use anyhow::{bail, Context as _, Result};
use reqwest::blocking::{Client, Response};
use reqwest::Url;
use semver::Version;
use serde::Deserialize;
use std::fs::{self, File};
use std::io::{self, IsTerminal as _, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

const REPO: &str = "Jitheswar/airlock";
const CURRENT: &str = env!("CARGO_PKG_VERSION");
const MAX_ASSET: u64 = 128 * 1024 * 1024;
const BIN: &str = if cfg!(windows) { "airlock.exe" } else { "airlock" };
const VERSION_FILE: &str = if cfg!(windows) { "current-version.txt" } else { "current-version" };

const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const EIGHTHS: [&str; 8] = [" ", "▏", "▎", "▍", "▌", "▋", "▊", "▉"];

struct UpdateUi {
    active: bool,
    color: bool,
    stage: usize,
    labels: [String; 5],
    detail: String,
    target_tag: Option<String>,
    pct: usize,
    tick: usize,
    drawn_lines: usize,
    last_draw: Instant,
    cursor_hidden: bool,
}

impl UpdateUi {
    fn new(enabled: bool) -> Self {
        let term_ok = std::env::var("TERM").ok().as_deref() != Some("dumb");
        let active = enabled && io::stderr().is_terminal() && term_ok;
        let color = active && std::env::var_os("NO_COLOR").is_none();
        Self {
            active,
            color,
            stage: 0,
            labels: [
                "Checking latest release".into(),
                "Downloading package".into(),
                "Verifying SHA-256 & extracting".into(),
                "Verifying binary".into(),
                "Activating release".into(),
            ],
            detail: String::new(),
            target_tag: None,
            pct: 0,
            tick: 0,
            drawn_lines: 0,
            last_draw: Instant::now() - Duration::from_secs(1),
            cursor_hidden: false,
        }
    }

    fn set_stage(&mut self, stage: usize, pct: usize, detail: impl Into<String>) {
        self.stage = stage.min(4);
        self.pct = pct.min(100);
        self.detail = detail.into();
        self.render(true, false);
    }

    fn set_progress(&mut self, pct: usize, detail: impl Into<String>) {
        self.pct = pct.min(100);
        self.detail = detail.into();
        self.render(false, false);
    }

    fn finish(&mut self) {
        self.stage = 4;
        self.pct = 100;
        self.detail.clear();
        self.render(true, false);
        self.restore_cursor();
    }

    fn fail(&mut self) {
        self.render(true, true);
        self.restore_cursor();
    }

    fn restore_cursor(&mut self) {
        if self.cursor_hidden {
            let mut err = io::stderr().lock();
            let _ = err.write_all(b"\x1b[?25h\x1b[0m");
            let _ = err.flush();
            self.cursor_hidden = false;
        }
    }

    fn render_bar(&self, width: usize) -> String {
        let units = (self.pct * width * 8) / 100;
        let full = units / 8;
        let rem = units % 8;
        let mut bar = String::with_capacity(width * 4);
        if self.color {
            bar.push_str("\x1b[36m");
        }
        for _ in 0..full {
            bar.push('█');
        }
        if full < width {
            if rem > 0 {
                bar.push_str(EIGHTHS[rem]);
            } else {
                bar.push('░');
            }
            if self.color {
                bar.push_str("\x1b[90m");
            }
            for _ in (full + 1)..width {
                bar.push('░');
            }
        }
        if self.color {
            bar.push_str("\x1b[0m");
        }
        bar
    }

    fn render(&mut self, force: bool, failed: bool) {
        if !self.active {
            return;
        }
        let now = Instant::now();
        if !force && now.duration_since(self.last_draw) < Duration::from_millis(33) {
            return;
        }
        self.last_draw = now;
        self.tick = self.tick.wrapping_add(1);

        let mut frame = self.build_frame(failed);
        if !self.cursor_hidden {
            frame.insert_str(7, "\x1b[?25l");
            self.cursor_hidden = true;
        }
        self.drawn_lines = 7;

        let mut err = io::stderr().lock();
        let _ = err.write_all(frame.as_bytes());
        let _ = err.flush();
    }

    fn build_frame(&self, failed: bool) -> String {
        let mut frame = String::with_capacity(1024);
        frame.push_str("\x1b[?2026h");
        if self.drawn_lines > 0 {
            use std::fmt::Write as _;
            let _ = write!(frame, "\x1b[{}A\r", self.drawn_lines);
        }

        let (bold, dim, cyan, green, red, rst) = if self.color {
            ("\x1b[1m", "\x1b[2m", "\x1b[36m", "\x1b[32m", "\x1b[31m", "\x1b[0m")
        } else {
            ("", "", "", "", "", "")
        };

        use std::fmt::Write as _;
        if let Some(tag) = &self.target_tag {
            let _ = writeln!(frame, "{cyan}◆{rst} {bold}Airlock update{rst}  {dim}v{CURRENT} → {tag}{rst}\x1b[K");
        } else {
            let _ = writeln!(frame, "{cyan}◆{rst} {bold}Airlock update{rst}  {dim}v{CURRENT}{rst}\x1b[K");
        }

        let bar = self.render_bar(28);
        if self.detail.is_empty() {
            let _ = writeln!(frame, "  {bar} {bold}{:>3}%{rst}\x1b[K", self.pct);
        } else {
            let _ = writeln!(frame, "  {bar} {bold}{:>3}%{rst}  {dim}{}{rst}\x1b[K", self.pct, self.detail);
        }

        let spinner = SPINNER[self.tick % SPINNER.len()];
        let all_done = self.pct == 100 && self.stage == 4 && !failed;
        for (idx, label) in self.labels.iter().enumerate() {
            if idx < self.stage || (all_done && idx == self.stage) {
                let _ = writeln!(frame, "  {green}✓{rst} {label}\x1b[K");
            } else if idx == self.stage {
                if failed {
                    let _ = writeln!(frame, "  {red}✖{rst} {bold}{label}{rst}\x1b[K");
                } else {
                    let _ = writeln!(frame, "  {cyan}{spinner}{rst} {bold}{label}{rst}\x1b[K");
                }
            } else {
                let _ = writeln!(frame, "  {dim}○ {label}{rst}\x1b[K");
            }
        }
        frame.push_str("\x1b[?2026l");
        frame
    }
}

impl Drop for UpdateUi {
    fn drop(&mut self) {
        self.restore_cursor();
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{} KB", bytes / 1024)
    }
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    digest: Option<String>,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

fn release_asset_name() -> String {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let suffix = if cfg!(windows) { "zip" } else { "tar.gz" };
    format!("airlock-{os}-{arch}.{suffix}")
}

fn response(client: &Client, url: &str) -> Result<Response> {
    let response = client.get(url).send().map_err(reqwest::Error::without_url)
        .context("could not reach the release server")?;
    if !response.status().is_success() { bail!("release server returned {}", response.status()); }
    Ok(response)
}

fn read_body(client: &Client, url: &str, max: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    response(client, url)?.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max { bail!("release download exceeds {max} bytes"); }
    Ok(bytes)
}

fn expected_digest(client: &Client, release: &Release, asset: &Asset) -> Result<String> {
    let raw = if let Some(digest) = &asset.digest {
        digest.strip_prefix("sha256:").context("release asset has an unsupported digest")?.to_owned()
    } else {
        let sums = release.assets.iter().find(|a| a.name == "SHA256SUMS")
            .context("release has no SHA-256 digest or checksum file")?;
        let bytes = read_body(client, &sums.browser_download_url, 64 * 1024)?;
        let sums = std::str::from_utf8(&bytes).context("invalid SHA256SUMS encoding")?;
        sums.lines().find_map(|line| {
            let (hash, name) = line.split_once(char::is_whitespace)?;
            (name.trim_start().trim_start_matches('*') == asset.name).then_some(hash.to_owned())
        }).with_context(|| format!("no checksum for {}", asset.name))?
    };
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("malformed SHA-256 digest for {}", asset.name);
    }
    Ok(raw.to_ascii_lowercase())
}

fn extract_binary(archive: &Path, binary: &Path) -> Result<()> {
    #[cfg(windows)]
    if let Some(sys_root) = std::env::var_os("SystemRoot") {
        let bsdtar = PathBuf::from(sys_root).join("System32").join("tar.exe");
        if bsdtar.is_file() {
            return extract_with_tar(&bsdtar, false, archive, binary);
        }
    }
    #[cfg(windows)]
    {
        let out_dir = binary.parent().context("binary has no temp directory")?;
        let extract_dir = out_dir.join("unzip");
        fs::create_dir_all(&extract_dir)?;
        let status = crate::security::child_command("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
                    archive.display().to_string().replace('\'', "''"),
                    extract_dir.display().to_string().replace('\'', "''")
                ),
            ])
            .stderr(Stdio::piped())
            .output()
            .context("start PowerShell Expand-Archive")?;
        if !status.status.success() {
            bail!(
                "extract {BIN}: {}",
                String::from_utf8_lossy(&status.stderr).trim()
            );
        }
        let extracted = extract_dir.join(BIN);
        let len = fs::metadata(&extracted)?.len();
        if len > MAX_ASSET {
            bail!("extracted binary exceeds {MAX_ASSET} bytes");
        }
        fs::rename(&extracted, binary)?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        extract_with_tar(Path::new("tar"), true, archive, binary)
    }
}

fn extract_with_tar(tar_bin: &Path, gzip: bool, archive: &Path, binary: &Path) -> Result<()> {
    let mut cmd = crate::security::child_command(tar_bin);
    if gzip {
        cmd.arg("-xOzf");
    } else {
        cmd.arg("-xOf");
    }
    let mut child = cmd
        .arg(archive)
        .args(["--", BIN])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("start tar")?;
    let mut stdout = child.stdout.take().context("capture tar stdout")?;
    let mut file = File::create(binary).context("stage extracted binary")?;
    let copied = io::copy(&mut (&mut stdout).take(MAX_ASSET + 1), &mut file)?;
    if copied > MAX_ASSET {
        let _ = child.kill();
        let _ = child.wait();
        bail!("extracted binary exceeds {MAX_ASSET} bytes");
    }
    file.sync_all()?;
    drop(file);
    let output = child.wait_with_output().context("wait for tar")?;
    if !output.status.success() {
        bail!("extract {BIN}: {}", String::from_utf8_lossy(&output.stderr).trim());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(binary, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

fn install_binary(binary: &Path, dest: &Path) -> Result<()> {
    let parent = dest.parent().context("binary has no installation directory")?;
    fs::create_dir_all(parent)?;
    let mut staged = tempfile::Builder::new().suffix(std::env::consts::EXE_SUFFIX).tempfile_in(parent)?;
    io::copy(&mut File::open(binary)?, &mut staged)?;
    staged.as_file().set_permissions(fs::metadata(binary)?.permissions())?;
    staged.as_file().sync_all()?;
    #[cfg(windows)]
    if dest == std::env::current_exe()? {
        // A running Windows executable can be renamed but cannot be replaced.
        let backup = dest.with_extension("old.exe");
        match fs::remove_file(&backup) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).context("remove previous backup"),
        }
        fs::rename(dest, &backup).context("move current executable to backup")?;
        if let Err(e) = staged.persist(dest) {
            return match fs::rename(&backup, dest) {
                Ok(()) => Err(e.error).context("install updated executable"),
                Err(rollback) => bail!("installation failed ({}) and restoration failed ({rollback}). Recover the executable at {}", e.error, backup.display()),
            };
        }
        return Ok(());
    }
    staged.persist(dest).map_err(|e| e.error)
        .with_context(|| format!("install {}", dest.display()))?;
    Ok(())
}

fn managed_root(exe: &Path) -> Option<&Path> {
    let releases = exe.parent()?.parent()?;
    let root = releases.parent()?;
    (releases.file_name()? == "releases" && root.join(VERSION_FILE).is_file()).then_some(root)
}

fn release_server(source: &str) -> Result<(Client, Release)> {
    let url = Url::parse(source).context("invalid release server URL")?;
    let builder = Client::builder()
        .user_agent(format!("airlock/{CURRENT}"))
        .timeout(Duration::from_secs(120));
    let client = if url.scheme() == "https" {
        // Enforce TLS on metadata, checksums, archives and every redirect.
        builder.https_only(true)
    } else if url.scheme() == "http" && crate::security::loopback_ip(&url) {
        // An explicitly configured local mirror must stay on loopback.
        builder.no_proxy().redirect(reqwest::redirect::Policy::none())
    } else {
        bail!("release server must use HTTPS or a loopback IP address");
    }.build()?;
    let release: Release = serde_json::from_slice(&read_body(&client, url.as_str(), 4 * 1024 * 1024)?)
        .context("invalid release metadata")?;
    if url.scheme() == "http" {
        for asset in &release.assets {
            let target = Url::parse(&asset.browser_download_url).context("invalid release asset URL")?;
            if target.origin() != url.origin() {
                bail!("local release assets must use the same loopback server");
            }
        }
    }
    Ok((client, release))
}

fn prune_old_releases(releases_dir: &Path, keep_current: &str) {
    let Ok(entries) = fs::read_dir(releases_dir) else { return };
    let mut versions: Vec<(Option<Version>, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink() || !m.is_dir()) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == keep_current || !name.starts_with('v') {
            continue;
        }
        let ver = name.strip_prefix('v').and_then(|s| Version::parse(s).ok());
        versions.push((ver, name, path));
    }
    versions.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    // Keep 1 previous release for instant manual rollback; prune older ones.
    for (_, _, old_dir) in versions.into_iter().skip(1) {
        let _ = fs::remove_dir_all(old_dir);
    }
}

pub fn run_update(check: bool) -> Result<String> {
    let mut ui = UpdateUi::new(!check);
    match run_update_inner(check, &mut ui) {
        Ok(msg) => {
            if !check {
                ui.finish();
            }
            Ok(msg)
        }
        Err(err) => {
            ui.fail();
            Err(err)
        }
    }
}

fn run_update_inner(check: bool, ui: &mut UpdateUi) -> Result<String> {
    let url = std::env::var("AIRLOCK_RELEASE_API_URL")
        .unwrap_or_else(|_| format!("https://api.github.com/repos/{REPO}/releases/latest"));
    ui.set_stage(0, 8, "Contacting release server");
    let (client, release) = release_server(&url)?;
    let tag = &release.tag_name;
    let version = Version::parse(tag.strip_prefix('v').unwrap_or(tag)).context("invalid release version")?;
    let current = Version::parse(CURRENT)?;
    if version.cmp_precedence(&current).is_le() {
        return Ok(format!("Airlock {CURRENT} is current. Latest release {tag}."));
    }
    if check { return Ok(format!("Airlock {tag} is available. Run airlock update.")); }
    ui.target_tag = Some(tag.clone());
    ui.labels[1] = format!("Downloading {tag}");
    ui.labels[4] = format!("Activating {tag}");

    let name = release_asset_name();
    let asset = release.assets.iter().find(|a| a.name == name)
        .with_context(|| format!("no release binary for this platform. See https://github.com/{REPO}/releases"))?;
    let expected = expected_digest(&client, &release, asset)?;
    let work = tempfile::tempdir()?;
    let archive = work.path().join(&name);
    let mut file = File::create(&archive)?;
    ui.set_stage(1, 15, name.clone());
    let resp = response(&client, &asset.browser_download_url)?;
    let total_bytes = resp.content_length().filter(|&n| n > 0 && n <= MAX_ASSET);
    let mut response = resp.take(MAX_ASSET + 1);
    let mut digest = sha2::Sha256::default();
    use sha2::Digest as _;
    let mut buffer = [0; 32 * 1024];
    let mut received = 0u64;
    let dl_start = Instant::now();
    loop {
        let n = response.read(&mut buffer)?;
        if n == 0 { break; }
        received += n as u64;
        if received > MAX_ASSET { bail!("release download exceeds {MAX_ASSET} bytes"); }
        file.write_all(&buffer[..n])?;
        digest.update(&buffer[..n]);

        let pct = match total_bytes {
            Some(total) => 15 + ((received.min(total) * 45) / total) as usize,
            None => 15 + ((42 * received) / (received + 2_000_000)) as usize,
        };
        let secs = dl_start.elapsed().as_secs_f64().max(0.001);
        let rate = (received as f64 / (1024.0 * 1024.0)) / secs;
        let detail = match total_bytes {
            Some(total) => format!("{} / {} · {rate:.1} MB/s", format_bytes(received), format_bytes(total)),
            None => format!("{} · {rate:.1} MB/s", format_bytes(received)),
        };
        ui.set_progress(pct, detail);
    }
    drop(file);
    ui.set_stage(2, 65, "Checking SHA-256 digest");
    if format!("{:x}", digest.finalize()) != expected { bail!("SHA-256 mismatch for {name}"); }

    let binary = work.path().join(BIN);
    extract_binary(&archive, &binary)?;
    ui.set_stage(3, 82, "Running smoke test");
    let mut check = crate::security::child_command(&binary);
    check.arg("--version").current_dir(work.path()).stdin(Stdio::null());
    let out = crate::process::run(check, Duration::from_secs(10))?;
    if out.code != 0 || out.stdout.split_whitespace().collect::<Vec<_>>() != ["airlock", &version.to_string()] {
        bail!("downloaded binary failed its version check. Expected airlock {version}");
    }

    let exe = std::env::current_exe()?;
    if let Some(root) = managed_root(&exe) {
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("update.lock"))?;
        lock.lock()?;
        let normalized_tag = if tag.starts_with('v') {
            tag.to_owned()
        } else {
            format!("v{version}")
        };
        ui.labels[4] = format!("Activating {normalized_tag}");
        ui.set_stage(4, 92, "Updating managed release");
        let releases_dir = root.join("releases");
        let dest = releases_dir.join(&normalized_tag).join(BIN);
        install_binary(&binary, &dest)?;
        crate::kv::atomic_write(&root.join(VERSION_FILE), format!("{normalized_tag}\n").as_bytes())?;
        prune_old_releases(&releases_dir, &normalized_tag);
        Ok(format!("Airlock updated from {CURRENT} to {normalized_tag} (managed install)."))
    } else {
        ui.set_stage(4, 92, "Replacing executable");
        install_binary(&binary, &exe)?;
        Ok(format!("Airlock updated from {CURRENT} to {tag}."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_old_releases_keeps_current_and_one_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let releases = dir.path().join("releases");
        for name in ["v1.0.0", "v1.1.0", "v1.2.0", "v1.3.0", "custom-dir"] {
            fs::create_dir_all(releases.join(name)).unwrap();
        }
        prune_old_releases(&releases, "v1.3.0");
        assert!(releases.join("v1.3.0").exists());
        assert!(releases.join("v1.2.0").exists());
        assert!(releases.join("custom-dir").exists());
        assert!(!releases.join("v1.1.0").exists());
        assert!(!releases.join("v1.0.0").exists());
    }

    #[test]
    fn update_ui_renders_synchronized_progress_frames() {
        let mut ui = UpdateUi::new(false);
        ui.color = false;
        ui.target_tag = Some("v9.9.9".into());
        ui.stage = 1;
        ui.pct = 50;
        ui.detail = format!("{} / {}", format_bytes(5 * 1024 * 1024), format_bytes(10 * 1024 * 1024));
        let frame = ui.build_frame(false);
        assert!(frame.starts_with("\x1b[?2026h"));
        assert!(frame.ends_with("\x1b[?2026l"));
        assert!(frame.contains("v9.9.9"));
        assert!(frame.contains("50%"));
        assert!(frame.contains("5.0 MB / 10.0 MB"));
        assert!(frame.contains("✓ Checking latest release"));
        assert!(frame.contains("○ Verifying binary"));
        assert_eq!(ui.render_bar(10).chars().count(), 10);

        ui.stage = 4;
        ui.pct = 100;
        let done = ui.build_frame(false);
        assert!(done.contains("✓ Activating release"));
        let err_frame = ui.build_frame(true);
        assert!(err_frame.contains("✖ Activating release"));
    }
}
