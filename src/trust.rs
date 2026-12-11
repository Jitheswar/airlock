//! Explicit folder trust gate. Repository-local instructions and config are
//! untrusted until the user runs `harness trust [path]`. Trust is stored in
//! `~/.harness/trusted_dirs.json`; a trusted path also covers its children.

use crate::error::{TResult, ToolError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustState {
    #[serde(default, rename = "trusted_dirs")]
    pub trusted_dirs: Vec<PathBuf>,
}

fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/tmp"))
}
pub fn trust_file() -> PathBuf {
    if let Ok(p) = std::env::var("AIRLOCK_TRUST_FILE") { if !p.is_empty() { return PathBuf::from(p); } }
    home().join(".harness").join("trusted_dirs.json")
}

fn canon(p: &Path) -> PathBuf { std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()) }

impl TrustState {
    pub fn load() -> Self {
        std::fs::read_to_string(trust_file()).ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }
    pub fn save(&self) -> TResult<()> {
        let path = trust_file();
        if let Some(parent) = path.parent() { std::fs::create_dir_all(parent).map_err(|e| ToolError::new("io", e.to_string()))?; }
        std::fs::write(&path, serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".into()))
            .map_err(|e| ToolError::new("io", e.to_string()))
    }
    pub fn is_trusted(&self, path: &Path) -> bool {
        let p = canon(path);
        self.trusted_dirs.iter().any(|t| p.starts_with(canon(t)))
    }
    /// Trust `path` (exact canonical path plus descendants). Idempotent.
    pub fn trust(path: &Path) -> TResult<Self> {
        let mut s = Self::load();
        let c = canon(path);
        if !s.trusted_dirs.iter().any(|t| canon(t) == c) { s.trusted_dirs.push(c); }
        s.save()?;
        Ok(s)
    }
    pub fn untrust(path: &Path) -> TResult<Self> {
        let mut s = Self::load();
        let c = canon(path);
        s.trusted_dirs.retain(|t| canon(t) != c);
        s.save()?;
        Ok(s)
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
        let dir = std::env::temp_dir().join(format!("airlock-trust-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let save = std::env::var_os("AIRLOCK_TRUST_FILE");
        std::env::set_var("AIRLOCK_TRUST_FILE", dir.join("trusted_dirs.json"));
        let empty = TrustState::load();
        assert!(!empty.is_trusted(&dir));
        let s = TrustState::trust(&dir).unwrap();
        assert!(s.is_trusted(&dir));
        assert!(s.is_trusted(&dir.join("sub")));
        assert!(!s.is_trusted(Path::new("/definitely/not/trusted")));
        let s2 = TrustState::untrust(&dir).unwrap();
        assert!(!s2.is_trusted(&dir));
        match save { Some(v) => std::env::set_var("AIRLOCK_TRUST_FILE", v), None => std::env::remove_var("AIRLOCK_TRUST_FILE") }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
