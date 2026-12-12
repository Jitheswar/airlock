//! Resolve session state relative to open directories. A path swap in the
//! workspace must not redirect an append, lock, or inbox truncation.
use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _};
use cap_std::fs::{Dir, DirBuilder, OpenOptions};
use std::fs::File;
use std::io;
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

#[derive(Clone)]
pub(crate) struct StateFile {
    pub(crate) path: PathBuf,
    parent: Option<Arc<Dir>>,
}

impl StateFile {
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

    pub(crate) fn open(&self, writable: bool) -> io::Result<File> {
        let dir = self.parent(writable)?;
        let name = self.path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(writable)
            .create(writable)
            .follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            // Never wait for another process if a state file was replaced by a FIFO.
            options
                .mode(0o600)
                .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
        }
        let file = dir.open_with(name, &options)?.into_std();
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
