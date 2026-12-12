//! Resolve session state relative to open directories. A path swap in the
//! workspace must not redirect an append, lock, or inbox truncation.
use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _};
use cap_std::fs::{Dir, DirBuilder, OpenOptions};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(super) fn create_directory(parent: &Dir, name: &str) -> io::Result<()> {
    #[allow(unused_mut)]
    let mut options = DirBuilder::new();
    #[cfg(unix)]
    {
        use cap_std::fs::DirBuilderExt as _;
        options.mode(0o700);
    }
    parent.create_dir_with(name, &options)
}

pub(super) fn directory(parent: &Dir, name: &str, create: bool) -> io::Result<Dir> {
    if create {
        match create_directory(parent, name) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    parent.open_dir_nofollow(name)
}

/// Keep prompts, tool output and this ignore file out of ordinary Git adds.
/// Only create a new rule inside sessions. Never edit a project's rules.
pub(super) fn ignore_sessions(sessions: &Dir) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    match sessions.open_with(".gitignore", &options) {
        Ok(mut file) => file.write_all(b"*\n"),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

#[derive(Clone)]
pub(crate) struct StatePath {
    pub(crate) path: PathBuf,
    parent: Option<Arc<Dir>>,
}

impl StatePath {
    pub(super) fn at(parent: Arc<Dir>, path: PathBuf) -> Self {
        Self {
            parent: Some(parent),
            path,
        }
    }

    // Standalone library callers choose their own directory. The CLI always
    // uses the session handle opened beneath the workspace.
    pub(crate) fn standalone(path: PathBuf) -> Self {
        Self { parent: None, path }
    }

    fn parent(&self, create: bool) -> io::Result<Arc<Dir>> {
        if let Some(parent) = &self.parent {
            return Ok(parent.clone());
        }
        let path = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if create {
            std::fs::create_dir_all(path)?;
        }
        Dir::open_ambient_dir(path, cap_std::ambient_authority()).map(Arc::new)
    }

    pub(super) fn open_dir(&self, create: bool) -> io::Result<Dir> {
        let dir = self.parent(create)?;
        let name = self
            .path
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or(io::ErrorKind::InvalidInput)?;
        directory(&dir, name, create)
    }

    pub(crate) fn read(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.open(false)?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    pub(crate) fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let dir = self.parent(true)?;
        let name = self.path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        crate::workspace::write_at(
            &dir,
            Path::new(name),
            bytes,
            crate::workspace::WriteMode::Private,
        )
    }

    pub(crate) fn open(&self, writable: bool) -> io::Result<File> {
        let dir = self.parent(writable)?;
        let name = self.path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(writable)
            .follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            // Never wait for another process if a state file was replaced by a FIFO.
            options
                .mode(0o600)
                .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
        }
        // A concurrent first openat(O_CREAT) can spuriously fail with ENOENT
        // on macOS. Open existing files in one call. For a new file, only
        // the exclusive creator wins and peers reopen the same entry.
        let file = match dir.open_with(name, &options) {
            Err(e) if writable && e.kind() == io::ErrorKind::NotFound => {
                match dir.open_with(name, options.clone().create_new(true)) {
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        dir.open_with(name, &options)
                    }
                    result => result,
                }
            }
            result => result,
        }?
        .into_std();
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::other("expected a regular session file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if metadata.nlink() != 1 {
                return Err(io::Error::other("refusing a linked session file"));
            }
        }
        Ok(file)
    }
}
