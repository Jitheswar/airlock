use anyhow::{bail, Context as _, Result};
use reqwest::blocking::{Client, Response};
use reqwest::Url;
use semver::Version;
use serde::Deserialize;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

const REPO: &str = "Jitheswar/airlock";
const CURRENT: &str = env!("CARGO_PKG_VERSION");
const MAX_ASSET: u64 = 128 * 1024 * 1024;
const BIN: &str = if cfg!(windows) { "airlock.exe" } else { "airlock" };
const VERSION_FILE: &str = if cfg!(windows) { "current-version.txt" } else { "current-version" };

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
    let file = File::create(binary).context("stage extracted binary")?;
    let output = crate::security::child_command("tar").arg("-xOf").arg(archive).args(["--", BIN])
        .stdout(file).stderr(Stdio::piped()).output().context("start tar")?;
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
    } else if url.scheme() == "http" && url.host_str()
        .and_then(|host| host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback())
    {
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

pub fn run_update(check: bool) -> Result<String> {
    let url = std::env::var("AIRLOCK_RELEASE_API_URL")
        .unwrap_or_else(|_| format!("https://api.github.com/repos/{REPO}/releases/latest"));
    let (client, release) = release_server(&url)?;
    let tag = &release.tag_name;
    let version = Version::parse(tag.strip_prefix('v').unwrap_or(tag)).context("invalid release version")?;
    let current = Version::parse(CURRENT)?;
    if version.cmp_precedence(&current).is_le() {
        return Ok(format!("Airlock {CURRENT} is current. Latest release {tag}."));
    }
    if check { return Ok(format!("Airlock {tag} is available. Run airlock update.")); }
    let name = release_asset_name();
    let asset = release.assets.iter().find(|a| a.name == name)
        .with_context(|| format!("no release binary for this platform. See https://github.com/{REPO}/releases"))?;
    let expected = expected_digest(&client, &release, asset)?;
    let work = tempfile::tempdir()?;
    let archive = work.path().join(&name);
    let mut file = File::create(&archive)?;
    let mut response = response(&client, &asset.browser_download_url)?.take(MAX_ASSET + 1);
    let mut digest = sha2::Sha256::default();
    use sha2::Digest as _;
    let mut buffer = [0; 32 * 1024];
    let mut received = 0;
    loop {
        let n = response.read(&mut buffer)?;
        if n == 0 { break; }
        received += n as u64;
        if received > MAX_ASSET { bail!("release download exceeds {MAX_ASSET} bytes"); }
        file.write_all(&buffer[..n])?;
        digest.update(&buffer[..n]);
    }
    drop(file);
    if format!("{:x}", digest.finalize()) != expected { bail!("SHA-256 mismatch for {name}"); }

    let binary = work.path().join(BIN);
    extract_binary(&archive, &binary)?;
    let mut check = crate::security::child_command(&binary);
    check.arg("--version").stdin(Stdio::null());
    let out = crate::process::run(check, Duration::from_secs(10))?;
    if out.code != 0 || out.stdout.split_whitespace().collect::<Vec<_>>() != ["airlock", &version.to_string()] {
        bail!("downloaded binary failed its version check. Expected airlock {version}");
    }

    let exe = std::env::current_exe()?;
    if let Some(root) = managed_root(&exe) {
        let dest = root.join("releases").join(tag).join(BIN);
        install_binary(&binary, &dest)?;
        crate::kv::atomic_write(&root.join(VERSION_FILE), format!("{tag}\n").as_bytes())?;
        Ok(format!("Airlock updated from {CURRENT} to {tag} (managed install)."))
    } else {
        install_binary(&binary, &exe)?;
        Ok(format!("Airlock updated from {CURRENT} to {tag}."))
    }
}
