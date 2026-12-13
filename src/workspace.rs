use crate::{TResult, ToolError};
use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _};
use cap_std::fs::{Dir, File, OpenOptions, Permissions};
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

const MAX_FILE: u64 = 32 * 1024 * 1024;

pub(crate) struct Workspace {
    original: PathBuf,
    root: PathBuf,
    dir: Dir,
    ambient: bool,
}

pub(crate) struct DirEntry {
    pub name: String,
    pub kind: &'static str,
    pub bytes: u64,
}

pub(crate) struct WorkspaceFile {
    parent: Dir,
    name: PathBuf,
    ambient: bool,
}

impl Workspace {
    pub fn open(root: &Path) -> TResult<Self> {
        let canonical = root.canonicalize().map_err(|e| io_error(root, e))?;
        let dir = Dir::open_ambient_dir(&canonical, cap_std::ambient_authority())
            .map_err(|e| io_error(root, e))?;
        Ok(Self {
            original: root.to_path_buf(),
            root: canonical,
            dir,
            ambient: false,
        })
    }

    /// Resolve an explicit file using the operator's OS permissions. Reuse
    /// the same atomic writer and stale-read ledger in both modes.
    pub fn ambient_file(root: &Path, path: &str, create: bool) -> TResult<(Self, PathBuf)> {
        let requested = root.join(path);
        let target = match requested.canonicalize() {
            Ok(path) => path,
            Err(e) if create && e.kind() == io::ErrorKind::NotFound => requested,
            Err(e) => return Err(io_error(&requested, e)),
        };
        let parent = target.parent().ok_or_else(|| blocked(&target))?;
        let name = target.file_name().ok_or_else(|| blocked(&target))?;
        if create {
            std::fs::create_dir_all(parent).map_err(|e| io_error(parent, e))?;
        }
        let mut workspace = Self::open(parent)?;
        workspace.ambient = true;
        Ok((workspace, name.into()))
    }

    #[cfg(target_os = "linux")]
    pub fn directory_handle(&self) -> io::Result<Dir> {
        self.dir.try_clone()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn relative(&self, path: &str) -> TResult<PathBuf> {
        let requested = Path::new(path);
        let path = if requested.is_absolute() {
            requested
                .strip_prefix(&self.root)
                .or_else(|_| requested.strip_prefix(&self.original))
                .map_err(|_| blocked(requested))?
        } else {
            requested
        };
        let mut relative = PathBuf::new();
        for component in path.components() {
            match component {
                Component::CurDir => {}
                Component::Normal(name) if !protected(name) => relative.push(name),
                _ => return Err(blocked(requested)),
            }
        }
        Ok(relative)
    }

    fn directory(&self, path: &Path, create: bool) -> TResult<Dir> {
        let mut dir = self.dir.try_clone().map_err(|e| io_error(path, e))?;
        for name in path {
            if create {
                match dir.create_dir(name) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(io_error(path, e)),
                }
            }
            dir = dir.open_dir_nofollow(name).map_err(|e| io_error(path, e))?;
        }
        Ok(dir)
    }

    pub fn file(&self, path: &Path, create_parent: bool) -> TResult<WorkspaceFile> {
        let name = path
            .file_name()
            .ok_or_else(|| ToolError::new("validation", "expected a file path"))?;
        let parent = self.directory(path.parent().expect("file has a parent"), create_parent)?;
        Ok(WorkspaceFile {
            parent,
            name: name.into(),
            ambient: self.ambient,
        })
    }

    pub fn files(&self, base: &Path, mut visit: impl FnMut(&Path) -> TResult<bool>) -> TResult<()> {
        if let Some((parent, name)) = base.parent().zip(base.file_name()) {
            let dir = self.directory(parent, false)?;
            let meta = dir.symlink_metadata(name).map_err(|e| io_error(base, e))?;
            if meta.is_file() {
                visit(base)?;
                return Ok(());
            }
            if !meta.is_dir() {
                return Err(blocked(base));
            }
        }
        let dir = self.directory(base, false)?;
        walk(&dir, base, &mut visit, 0)?;
        Ok(())
    }

    pub fn list_dir(&self, base: &Path, limit: usize) -> TResult<(Vec<DirEntry>, bool)> {
        let dir = self.directory(base, false)?;
        let entries = dir.entries().map_err(|e| io_error(base, e))?;
        let mut items = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| io_error(base, e))?;
            let name = entry.file_name();
            if protected(&name) {
                continue;
            }
            let kind_ft = entry.file_type().map_err(|e| io_error(base, e))?;
            let kind = if kind_ft.is_dir() {
                "dir"
            } else if kind_ft.is_file() {
                "file"
            } else {
                "other"
            };
            let bytes = if kind_ft.is_file() {
                entry.metadata().map(|m| m.len()).unwrap_or(0)
            } else {
                0
            };
            items.push(DirEntry {
                name: name.to_string_lossy().into_owned(),
                kind,
                bytes,
            });
        }
        items.sort_by(|a, b| a.name.cmp(&b.name));
        let truncated = items.len() > limit;
        items.truncate(limit);
        Ok((items, truncated))
    }

    pub fn rename_file(&self, from: &Path, to: &Path) -> TResult<()> {
        let src = self.file(from, false)?;
        let dst = self.file(to, true)?;
        let Some(opened) = src.open()? else {
            return Err(ToolError::new("not_found", format!("no file {}", from.display())));
        };
        drop(opened);
        dst.regular_or_missing()?;
        src.parent
            .rename(&src.name, &dst.parent, &dst.name)
            .map_err(|e| io_error(to, e))
    }
}

fn walk(
    dir: &Dir,
    prefix: &Path,
    visit: &mut impl FnMut(&Path) -> TResult<bool>,
    depth: usize,
) -> TResult<bool> {
    if depth > 64 {
        return Err(ToolError::new(
            "io",
            format!(
                "workspace search exceeded 64 levels at {}",
                prefix.display()
            ),
        ));
    }
    let entries = dir.entries().map_err(|e| io_error(prefix, e))?;
    let mut entries = entries
        .collect::<io::Result<Vec<_>>>()
        .map_err(|e| io_error(prefix, e))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name();
        if protected(&name) {
            continue;
        }
        let path = prefix.join(&name);
        let kind = entry.file_type().map_err(|e| io_error(&path, e))?;
        let keep_going = if kind.is_dir() {
            if matches!(
                name.to_str(),
                Some(
                    "target"
                        | "node_modules"
                        | ".venv"
                        | "venv"
                        | "__pycache__"
                        | "dist"
                        | "build"
                        | ".next"
                        | "vendor"
                        | ".cache"
                )
            ) {
                continue;
            }
            let child = dir
                .open_dir_nofollow(&name)
                .map_err(|e| io_error(&path, e))?;
            walk(&child, &path, visit, depth + 1)?
        } else if kind.is_file() {
            visit(&path)?
        } else {
            true
        };
        if !keep_going {
            return Ok(false);
        }
    }
    Ok(true)
}

impl WorkspaceFile {
    fn regular_or_missing(&self) -> TResult<bool> {
        match self.parent.symlink_metadata(&self.name) {
            Ok(meta) if meta.is_file() => Ok(true),
            Ok(_) => Err(blocked(&self.name)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io_error(&self.name, e)),
        }
    }

    fn open(&self) -> TResult<Option<File>> {
        if !self.regular_or_missing()? {
            return Ok(None);
        }
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
        }
        let file = self
            .parent
            .open_with(&self.name, &options)
            .map_err(|e| io_error(&self.name, e))?;
        // Check the opened descriptor, including the link count. An
        // ordinary-looking workspace file may alias a protected inode.
        use cap_fs_ext::MetadataExt as _;
        let opened = file.metadata().map_err(|e| io_error(&self.name, e))?;
        if !opened.is_file() || (!self.ambient && opened.nlink() != 1) {
            return Err(blocked(&self.name));
        }
        Ok(Some(file))
    }

    pub fn read(&self) -> TResult<Option<(Vec<u8>, Permissions)>> {
        let Some(file) = self.open()? else {
            return Ok(None);
        };
        let permissions = file
            .metadata()
            .map_err(|e| io_error(&self.name, e))?
            .permissions();
        let mut bytes = Vec::new();
        file.take(MAX_FILE + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| io_error(&self.name, e))?;
        if bytes.len() as u64 > MAX_FILE {
            return Err(ToolError::new(
                "file_too_large",
                format!("{} exceeds the 32 MiB file limit", self.name.display()),
            ));
        }
        Ok(Some((bytes, permissions)))
    }

    pub fn read_existing(&self) -> TResult<(Vec<u8>, Permissions)> {
        self.read()?
            .ok_or_else(|| ToolError::new("not_found", format!("no file {}", self.name.display())))
    }

    pub fn copy_to(&self, destination: &Path) -> TResult<()> {
        let input = self.open()?.ok_or_else(|| {
            ToolError::new("not_found", format!("no file {}", self.name.display()))
        })?;
        let source = input.into_std();
        let mut permissions = source
            .metadata()
            .map_err(|e| io_error(&self.name, e))?
            .permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        let result = (|| -> io::Result<()> {
            std::fs::create_dir_all(destination.parent().expect("copy has a parent"))?;
            let mut output = std::fs::File::create(destination)?;
            io::copy(&mut &source, &mut output)?;
            output.set_permissions(permissions)
        })();
        result.map_err(|e| io_error(destination, e))
    }

    pub fn is_likely_binary(&self) -> TResult<Option<bool>> {
        let Some(mut file) = self.open()? else {
            return Ok(None);
        };
        let mut buf = [0u8; 8192];
        let mut total = 0usize;
        while total < buf.len() {
            let n = file.read(&mut buf[total..]).map_err(|e| io_error(&self.name, e))?;
            if n == 0 {
                break;
            }
            total += n;
        }
        Ok(Some(buf[..total].contains(&0)))
    }

    pub fn remove(&self) -> TResult<()> {
        let Some(opened) = self.open()? else {
            return Err(ToolError::new("not_found", format!("no file {}", self.name.display())));
        };
        drop(opened);
        self.parent
            .remove_file(&self.name)
            .map_err(|e| io_error(&self.name, e))
    }

    pub fn write(&self, bytes: &[u8], permissions: Option<Permissions>) -> TResult<()> {
        // Renaming over a symlink would replace the link. Reject it even
        // when the caller has not opened the destination for reading.
        self.regular_or_missing()?;
        write_at(
            &self.parent,
            &self.name,
            bytes,
            WriteMode::Workspace(permissions),
        )
        .map_err(|e| io_error(&self.name, e))
    }
}

pub(crate) enum WriteMode {
    Private,
    Workspace(Option<Permissions>),
}

/// Stage beside the destination and replace it using the same directory
/// handle. Close the staging file before renaming it on Windows.
pub(crate) fn write_at(
    dir: &Dir,
    destination: &Path,
    bytes: &[u8],
    mode: WriteMode,
) -> io::Result<()> {
    let mut random = [0u8; 12];
    getrandom::fill(&mut random)
        .map_err(|e| io::Error::other(format!("temporary file name: {e}")))?;
    let suffix = random
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let name = format!(".airlock-write-{suffix}");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if matches!(mode, WriteMode::Private | WriteMode::Workspace(Some(_))) {
        use cap_std::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = dir.open_with(&name, &options)?;
    let staged = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        if let WriteMode::Workspace(Some(permissions)) = mode {
            file.set_permissions(permissions)?;
        }
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = staged.and_then(|()| dir.rename(&name, dir, destination)) {
        dir.remove_file(&name).map_err(|cleanup| {
            io::Error::other(format!(
                "write failed ({e}) and temporary file cleanup failed ({cleanup})"
            ))
        })?;
        return Err(e);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) enum ProtectedKind {
    Dir,
    File,
    Symlink,
}

#[cfg(target_os = "linux")]
pub(crate) fn collect_protected(dir: &Dir) -> io::Result<Vec<(PathBuf, ProtectedKind)>> {
    let mut out = Vec::new();
    let mut seen = 0usize;
    collect_protected_at(dir, Path::new(""), 0, &mut seen, &mut out)?;
    Ok(out)
}

#[cfg(target_os = "linux")]
fn collect_protected_at(
    dir: &Dir,
    prefix: &Path,
    depth: usize,
    seen: &mut usize,
    out: &mut Vec<(PathBuf, ProtectedKind)>,
) -> io::Result<()> {
    if depth > 64 {
        return Err(io::Error::other("workspace depth limit exceeded"));
    }
    for entry in dir.entries()? {
        *seen += 1;
        if *seen > 50_000 {
            return Err(io::Error::other("workspace entry limit exceeded"));
        }
        let entry = entry?;
        let name = entry.file_name();
        let rel = prefix.join(&name);
        let kind = entry.file_type()?;
        if protected(&name) {
            if kind.is_dir() {
                out.push((rel, ProtectedKind::Dir));
            } else if kind.is_file() {
                out.push((rel, ProtectedKind::File));
            } else {
                out.push((rel, ProtectedKind::Symlink));
            }
            continue;
        }
        if kind.is_dir() {
            let child = dir.open_dir_nofollow(&name)?;
            collect_protected_at(&child, &rel, depth + 1, seen, out)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn open_readonly_regular(dir: &Dir, name: &str) -> io::Result<Option<File>> {
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    match dir.open_with(name, &options) {
        Ok(file) => {
            if !file.metadata()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "policy file must be a regular file",
                ));
            }
            Ok(Some(file))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

const PROTECTED_NAMES: &[&str] = &[
    ".git",
    ".airlock",
    ".harness",
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".docker",
    ".kube",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    "credentials.json",
    "vault",
    "secrets.enc",
    "secrets.json",
];
const PROTECTED_PREFIXES: &[&str] = &[".env", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];
const PROTECTED_SUFFIXES: &[&str] = &[".pem", ".key", ".p12", ".pfx"];

pub(crate) fn protected(name: &OsStr) -> bool {
    let name = name.to_string_lossy().to_ascii_lowercase();
    #[cfg(windows)]
    if name.ends_with([' ', '.']) || name.contains(':') {
        return true;
    }
    PROTECTED_NAMES.contains(&name.as_str())
        || PROTECTED_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
        || PROTECTED_SUFFIXES
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

pub(crate) fn git_exclusions() -> impl Iterator<Item = String> {
    let names = PROTECTED_NAMES.iter().map(|name| name.to_string());
    let prefixes = PROTECTED_PREFIXES.iter().map(|prefix| format!("{prefix}*"));
    let suffixes = PROTECTED_SUFFIXES.iter().map(|suffix| format!("*{suffix}"));
    names.chain(prefixes).chain(suffixes).flat_map(|pattern| {
        [
            format!(":(exclude,glob,icase)**/{pattern}"),
            format!(":(exclude,glob,icase)**/{pattern}/**"),
        ]
    })
}

fn blocked(path: &Path) -> ToolError {
    ToolError::new(
        "blocked",
        format!(
            "path {} is protected, outside the workspace, or a non-regular file",
            path.display()
        ),
    )
}

fn io_error(path: &Path, error: io::Error) -> ToolError {
    ToolError::new("io", format!("{}: {error}", path.display()))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn file_rejects_symlink_to_sibling_on_read_and_write() {
        let workspace = tempfile::tempdir().unwrap();
        let sibling = tempfile::tempdir().unwrap();
        let target = sibling.path().join("hello.txt");
        let link = workspace.path().join("hello.txt");
        std::fs::write(&target, "hello").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let root = Workspace::open(workspace.path()).unwrap();
        let file = root.file(Path::new("hello.txt"), false).unwrap();
        assert_eq!(file.read().unwrap_err().code, "blocked");
        assert_eq!(file.write(b"changed", None).unwrap_err().code, "blocked");
        assert!(link.is_symlink());
        assert_eq!(std::fs::read_to_string(target).unwrap(), "hello");
    }
}
