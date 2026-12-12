//! Explicit folder trust gate. Repository-local instructions and config are
//! untrusted until the user runs `airlock trust [path]`. Trust is stored in
//! `~/.harness/trusted_dirs.json`; a trusted path also covers its children.

use crate::error::{TResult, ToolError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustState {
    #[serde(default, rename = "trusted_dirs")]
    pub trusted_dirs: Vec<PathBuf>,
}

pub fn trust_file() -> PathBuf {
    std::env::var_os("AIRLOCK_TRUST_FILE").filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| crate::fallback_home_dir().join(".harness").join("trusted_dirs.json"))
}

fn canon(p: &Path) -> PathBuf { std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()) }

impl TrustState {
    pub fn load() -> TResult<Self> {
        let path = trust_file();
        match std::fs::read(&path) {
            Ok(data) => serde_json::from_slice(&data).map_err(|e| ToolError::new("trust", format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(ToolError::new("trust", format!("{}: {e}", path.display()))),
        }
    }
    fn update(edit: impl FnOnce(&mut Self)) -> TResult<Self> {
        let path = trust_file();
        let lock = path.with_extension("lock");
        if let Some(parent) = lock.parent().filter(|p| !p.as_os_str().is_empty()) {
            crate::kv::ensure_private_dir(parent).map_err(|e| ToolError::new("trust", e.to_string()))?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let file = opts.open(&lock).map_err(|e| ToolError::new("trust", format!("{}: {e}", lock.display())))?;
        file.lock().map_err(|e| ToolError::new("trust", format!("{}: {e}", lock.display())))?;
        let mut state = Self::load()?;
        edit(&mut state);
        let serialized = serde_json::to_vec_pretty(&state).map_err(|e| ToolError::new("trust", e.to_string()))?;
        crate::kv::atomic_write_private(&path, &serialized).map_err(|e| ToolError::new("trust", format!("{}: {e}", path.display())))?;
        Ok(state)
    }
    pub fn is_trusted(&self, path: &Path) -> bool {
        let p = canon(path);
        self.trusted_dirs.iter().any(|t| p.starts_with(canon(t)))
    }
    pub fn trust(path: &Path) -> TResult<Self> {
        let path = path.canonicalize().map_err(|e| ToolError::new("trust", format!("{}: {e}", path.display())))?;
        if !path.is_dir() { return Err(ToolError::new("trust", format!("{} is not a directory", path.display()))); }
        Self::update(|state| {
            if !state.trusted_dirs.iter().any(|entry| canon(entry) == path) { state.trusted_dirs.push(path); }
        })
    }
    pub fn untrust(path: &Path) -> TResult<Self> {
        let path = canon(path);
        Self::update(|state| state.trusted_dirs.retain(|entry| canon(entry) != path))
    }
    pub fn render(&self) -> String {
        if self.trusted_dirs.is_empty() { "(none — repo-local config is skipped)".into() }
        else { self.trusted_dirs.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join("\n  ") }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trust_gate_exact_path_and_children() {
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().to_owned();
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let save = std::env::var_os("AIRLOCK_TRUST_FILE");
        std::env::set_var("AIRLOCK_TRUST_FILE", dir.join("trusted_dirs.json"));
        let empty = TrustState::load().unwrap();
        assert!(!empty.is_trusted(&dir));
        let s = TrustState::trust(&dir).unwrap();
        assert!(s.is_trusted(&dir));
        assert!(s.is_trusted(&dir.join("sub")));
        assert!(!s.is_trusted(Path::new("/definitely/not/trusted")));
        let s2 = TrustState::untrust(&dir).unwrap();
        assert!(!s2.is_trusted(&dir));
        match save { Some(v) => std::env::set_var("AIRLOCK_TRUST_FILE", v), None => std::env::remove_var("AIRLOCK_TRUST_FILE") }
    }
}
