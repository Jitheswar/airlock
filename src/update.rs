//! Self-update: `airlock update`.
//!
//! Checks the latest GitHub release, downloads the prebuilt asset for this
//! platform when one exists, and atomically replaces the running binary.
//! When no asset matches (unusual platform), falls back to a source build
//! via `cargo install --git`. `AIRLOCK_RELEASE_API_URL` overrides the
//! release endpoint (used by tests with a local mock server).

use crate::error::{ToolError, TResult};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const REPO: &str = "Jitheswar/airlock";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Deserialize)]
pub struct Asset {
    pub name: String,
    #[serde(default, alias = "browser_download_url")]
    pub url: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReleaseInfo {
    pub tag_name: String,
    #[serde(default)]
    pub assets: Vec<Asset>,
}

pub fn parse_version(s: &str) -> (u64, u64, u64) {
    let t = s.trim().trim_start_matches('v');
    let mut it = t.split('.');
    let n = |x: Option<&str>| -> u64 {
        x.and_then(|v| {
            let digits: String = v.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse().ok()
        }).unwrap_or(0)
    };
    (n(it.next()), n(it.next()), n(it.next()))
}

pub fn is_newer(latest: &str, current: &str) -> bool {
    parse_version(latest) > parse_version(current)
}

pub fn asset_name_for(os: &str, arch: &str) -> String {
    let os = match os {
        "macos" | "darwin" => "macos",
        "windows" => "windows",
        _ => "linux",
    };
    let ext = if os == "windows" { "zip" } else { "tar.gz" };
    format!("airlock-{os}-{arch}.{ext}")
}

pub fn select_asset<'a>(rel: &'a ReleaseInfo, os: &str, arch: &str) -> Option<&'a Asset> {
    let want = asset_name_for(os, arch);
    rel.assets.iter().find(|a| a.name == want)
}

fn api_url() -> String {
    std::env::var("AIRLOCK_RELEASE_API_URL")
        .unwrap_or_else(|_| format!("https://api.github.com/repos/{REPO}/releases/latest"))
}

pub fn fetch_latest() -> TResult<ReleaseInfo> {
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build().map_err(|e| ToolError::retry("update_http", e.to_string()))?;
    let resp = client.get(api_url())
        .header("user-agent", format!("airlock/{CURRENT_VERSION}"))
        .header("accept", "application/vnd.github+json")
        .send().map_err(|e| ToolError::retry("update_http", format!("could not reach GitHub releases: {e}")))?;
    let status = resp.status();
    let text = resp.text().map_err(|e| ToolError::retry("update_http", e.to_string()))?;
    if !status.is_success() {
        return Err(ToolError::retry("update_http", format!("GitHub releases HTTP {status}: {}", crate::tools::truncate(&text, 200))));
    }
    serde_json::from_str(&text).map_err(|e| ToolError::new("update_parse", format!("bad release response: {e}")))
}

fn download(url: &str, dest: &Path) -> TResult<()> {
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(600))
        .build().map_err(|e| ToolError::retry("update_http", e.to_string()))?;
    let resp = client.get(url)
        .header("user-agent", format!("airlock/{CURRENT_VERSION}"))
        .send().map_err(|e| ToolError::retry("update_http", format!("download failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(ToolError::retry("update_http", format!("download HTTP {}", resp.status())));
    }
    let bytes = resp.bytes().map_err(|e| ToolError::retry("update_http", e.to_string()))?;
    std::fs::write(dest, &bytes).map_err(|e| ToolError::new("update_io", e.to_string()))?;
    eprintln!("  downloaded {:.1} MB", bytes.len() as f64 / 1_000_000.0);
    Ok(())
}

fn extract(archive: &Path, into: &Path) -> TResult<()> {
    std::fs::create_dir_all(into).map_err(|e| ToolError::new("update_io", e.to_string()))?;
    let out = Command::new("tar").args(["-xf", &archive.to_string_lossy(), "-C", &into.to_string_lossy()])
        .output().map_err(|e| ToolError::retry("update_io", format!("tar spawn: {e}")))?;
    if out.status.success() { return Ok(()); }
    // Windows fallback: Expand-Archive
    let ps = format!("Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
        archive.display(), into.display());
    let out2 = Command::new("powershell").args(["-NoProfile", "-Command", &ps])
        .output().map_err(|e| ToolError::new("update_io", format!("extract failed (tar + Expand-Archive): {e}")))?;
    if out2.status.success() { Ok(()) }
    else { Err(ToolError::new("update_io", format!("extract failed: {}", String::from_utf8_lossy(&out2.stderr).trim()))) }
}

fn find_binary(dir: &Path) -> Option<PathBuf> {
    for name in ["airlock", "airlock.exe"] {
        let p = dir.join(name);
        if p.exists() { return Some(p); }
    }
    // one level down (some archives nest a folder)
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            for name in ["airlock", "airlock.exe"] {
                let p = e.path().join(name);
                if p.exists() { return Some(p); }
            }
        }
    }
    None
}

fn replace_exe(new_bin: &Path) -> TResult<PathBuf> {
    let exe = std::env::current_exe().map_err(|e| ToolError::new("update_io", e.to_string()))?;
    let dir = exe.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
    let staged = dir.join(format!(".airlock-update-{}", std::process::id()));
    std::fs::copy(new_bin, &staged).map_err(|e| ToolError::new("update_io", format!("stage binary: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755));
    }
    #[cfg(windows)]
    {
        let backup = exe.with_extension("old");
        let _ = std::fs::remove_file(&backup);
        std::fs::rename(&exe, &backup).map_err(|e| ToolError::new("update_io", format!("move current aside: {e}")))?;
        if let Err(e) = std::fs::rename(&staged, &exe) {
            let _ = std::fs::rename(&backup, &exe);
            return Err(ToolError::new("update_io", format!("install new binary: {e}")));
        }
        let _ = std::fs::remove_file(&backup);
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(&staged, &exe).map_err(|e| ToolError::new("update_io", format!("install new binary: {e}")))?;
    }
    Ok(exe)
}

fn update_via_cargo() -> anyhow::Result<String> {
    eprintln!("  no prebuilt asset for this platform — building from source (cargo install --git)…");
    let status = Command::new("cargo")
        .args(["install", "--git", &format!("https://github.com/{REPO}.git"), "--force"])
        .status();
    match status {
        Ok(s) if s.success() => Ok("✓ airlock rebuilt from latest source via cargo — restart airlock to use it".into()),
        Ok(s) => Err(anyhow::anyhow!("cargo install failed (exit {s}); install manually: https://github.com/{REPO}#install")),
        Err(e) => Err(anyhow::anyhow!("cargo not found ({e}) — install Rust from https://rustup.rs, then run `airlock update` again")),
    }
}


/// Detect a managed install: exe lives at <root>/releases/<version>/airlock
/// (root is e.g. ~/.local/share/airlock/install), where a launcher script
/// selects the version from <root>/current-version. Returns <root>.
pub fn managed_root(exe: &Path) -> Option<PathBuf> {
    let releases = exe.parent()?.parent()?;
    if releases.file_name().map(|n| n == "releases").unwrap_or(false) {
        releases.parent().map(|p| p.to_path_buf())
    } else { None }
}

fn install_managed(root: &Path, tag: &str, staged_bin: &Path) -> anyhow::Result<String> {
    let dest_dir = root.join("releases").join(tag);
    std::fs::create_dir_all(&dest_dir).map_err(|e| anyhow::anyhow!("create release dir: {e}"))?;
    let dest = dest_dir.join("airlock");
    std::fs::copy(staged_bin, &dest).map_err(|e| anyhow::anyhow!("install release binary: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755));
    }
    // smoke test before flipping current-version
    let (a, b, c) = parse_version(tag);
    let out = Command::new(&dest).arg("--version").output();
    let ok = out.map(|o| {
        let t = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        t.contains(&format!("{a}.{b}.{c}"))
    }).unwrap_or(false);
    if !ok {
        let _ = std::fs::remove_dir_all(&dest_dir);
        anyhow::bail!("staged binary failed its --version smoke test (expected {a}.{b}.{c})");
    }
    let tmp = root.join(format!("current-version.tmp-{}", std::process::id()));
    std::fs::write(&tmp, format!("{tag}\n")).map_err(|e| anyhow::anyhow!("write current-version: {e}"))?;
    std::fs::rename(&tmp, root.join("current-version")).map_err(|e| anyhow::anyhow!("activate version: {e}"))?;
    Ok(format!("✓ airlock updated {} → {} (managed install at {}) — restart airlock to use the new version", CURRENT_VERSION, tag, root.display()))
}

/// Returns a human-readable result message. With `check_only`, never modifies anything.
pub fn run_update(check_only: bool) -> anyhow::Result<String> {
    let rel = fetch_latest().map_err(|e| anyhow::anyhow!("{e} — check your connection, or update manually: https://github.com/{REPO}/releases"))?;
    if !is_newer(&rel.tag_name, CURRENT_VERSION) {
        return Ok(format!("✓ airlock {CURRENT_VERSION} is already the latest ({})", rel.tag_name));
    }
    if check_only {
        return Ok(format!("↑ airlock {} is available (you have {CURRENT_VERSION}) — run `airlock update` to upgrade", rel.tag_name));
    }
    eprintln!("↑ updating airlock {CURRENT_VERSION} → {}", rel.tag_name);
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let Some(asset) = select_asset(&rel, os, arch) else {
        return update_via_cargo();
    };
    let work = std::env::temp_dir().join(format!("airlock-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| anyhow::anyhow!("temp dir: {e}"))?;
    let archive = work.join(&asset.name);
    download(&asset.url, &archive).map_err(|e| anyhow::anyhow!("{e}"))?;
    let stage = work.join("stage");
    extract(&archive, &stage).map_err(|e| anyhow::anyhow!("{e}"))?;
    let Some(bin) = find_binary(&stage) else {
        let _ = std::fs::remove_dir_all(&work);
        return update_via_cargo();
    };
    if let Ok(cur) = std::env::current_exe() {
        if let Some(root) = managed_root(&cur) {
            let msg = install_managed(&root, &rel.tag_name, &bin)?;
            let _ = std::fs::remove_dir_all(&work);
            return Ok(msg);
        }
    }
    let exe = replace_exe(&bin).map_err(|e| anyhow::anyhow!("{e}"))?;
    let _ = std::fs::remove_dir_all(&work);
    Ok(format!("✓ airlock updated {} → {} ({}) — restart airlock to use the new version", CURRENT_VERSION, rel.tag_name, exe.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn version_compare() {
        assert!(is_newer("v1.2.0", "1.1.9"));
        assert!(is_newer("v2.0.0", "1.9.9"));
        assert!(!is_newer("v1.1.0", "1.1.0"));
        assert!(!is_newer("v1.0.9", "1.1.0"));
        assert_eq!(parse_version("v1.2.3"), (1, 2, 3));
    }
    #[test]
    fn asset_names_per_platform() {
        assert_eq!(asset_name_for("linux", "x86_64"), "airlock-linux-x86_64.tar.gz");
        assert_eq!(asset_name_for("macos", "aarch64"), "airlock-macos-aarch64.tar.gz");
        assert_eq!(asset_name_for("darwin", "x86_64"), "airlock-macos-x86_64.tar.gz");
        assert_eq!(asset_name_for("windows", "x86_64"), "airlock-windows-x86_64.zip");
    }
    #[test]
    fn managed_root_detection() {
        assert_eq!(
            managed_root(Path::new("/home/u/.local/share/airlock/install/releases/v1.2.0/airlock")),
            Some(PathBuf::from("/home/u/.local/share/airlock/install")));
        assert_eq!(managed_root(Path::new("/usr/local/bin/airlock")), None);
        assert_eq!(managed_root(Path::new("/tmp/airlock")), None);
    }
    #[test]
    fn select_asset_matches_exact_name() {
        let rel = ReleaseInfo { tag_name: "v1.2.0".into(), assets: vec![
            Asset { name: "airlock-linux-x86_64.tar.gz".into(), url: "u1".into() },
            Asset { name: "airlock-windows-x86_64.zip".into(), url: "u2".into() },
        ]};
        assert_eq!(select_asset(&rel, "linux", "x86_64").unwrap().url, "u1");
        assert!(select_asset(&rel, "macos", "aarch64").is_none());
    }
}
