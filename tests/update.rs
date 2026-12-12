//! Update real executable copies against a loopback release server.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::Command;

// A test harness is multithreaded. If another test forks during fs::copy,
// the new process may hold a writable descriptor and block exec (ETXTBSY).
// Copy in a dedicated child so that no sibling can inherit that descriptor.
fn stage_executable(source: &Path, dest: &Path) {
    let status = Command::new("cp").arg(source).arg(dest).status().unwrap();
    assert!(status.success());
}

fn update(root: &Path, exe: &Path) -> String {
    let staged = root.join("stage");
    fs::create_dir(&staged).unwrap();
    let fake = staged.join("airlock");
    fs::write(&fake, "#!/bin/sh\necho airlock 999.0.0\n").unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let archive = Command::new("tar")
        .args(["-czf", "-", "-C"])
        .arg(&staged)
        .arg("airlock")
        .output()
        .unwrap();
    assert!(archive.status.success());
    let bytes = archive.stdout;
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    let metadata = json!({
        "tag_name": "v999.0.0",
        "assets": [{
            "name": "airlock-linux-x86_64.tar.gz",
            "browser_download_url": format!("http://{addr}/asset"),
            "digest": format!("sha256:{:x}", Sha256::digest(&bytes)),
        }]
    })
    .to_string();
    let worker = std::thread::spawn(move || {
        for (path, body) in [
            ("/latest", metadata.as_bytes()),
            ("/asset", bytes.as_slice()),
        ] {
            let (mut socket, _) = server.accept().unwrap();
            let mut lines = BufReader::new(&socket).lines();
            assert_eq!(
                lines.next().unwrap().unwrap(),
                format!("GET {path} HTTP/1.1")
            );
            for line in lines {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            socket.write_all(body).unwrap();
        }
    });
    let out = Command::new(exe)
        .arg("update")
        .env("AIRLOCK_RELEASE_API_URL", format!("http://{addr}/latest"))
        .env("NO_PROXY", "127.0.0.1")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    worker.join().unwrap();
    let next = Command::new(exe).arg("--version").output().unwrap();
    assert!(next.status.success(), "{next:?}");
    assert_eq!(next.stdout, b"airlock 999.0.0\n");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn update_downloads_and_replaces_binary() {
    let root = tempfile::tempdir().unwrap();
    let exe = root.path().join("airlock");
    stage_executable(Path::new(env!("CARGO_BIN_EXE_airlock")), &exe);
    assert!(update(root.path(), &exe).contains("updated"));
}

#[test]
fn update_managed_install_flips_current_version() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let install = root.join("agent/install");
    let old = install.join("releases/v1.2.0");
    fs::create_dir_all(&old).unwrap();
    stage_executable(
        Path::new(env!("CARGO_BIN_EXE_airlock")),
        &old.join("airlock"),
    );
    fs::write(install.join("current-version"), "v1.2.0\n").unwrap();

    let launcher = root.join("agent/launcher");
    // Exercise the actual version-switching launcher installed on Unix.
    let script = include_str!("../install.sh")
        .split_once("<<'LAUNCHER'\n")
        .unwrap()
        .1
        .split_once("\nLAUNCHER\n")
        .unwrap()
        .0;
    let bin = root.join("agent/bin");
    fs::create_dir(&bin).unwrap();
    fs::write(&launcher, script).unwrap();
    fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755)).unwrap();
    let exe = root.join("airlock");
    stage_executable(&launcher, &bin.join("airlock"));
    symlink(bin.join("airlock"), &exe).unwrap();
    assert!(update(root, &exe).contains("managed"));
    assert_eq!(
        fs::read_to_string(install.join("current-version"))
            .unwrap()
            .trim(),
        "v999.0.0"
    );
    assert!(
        old.join("airlock").exists(),
        "old release kept for rollback"
    );
}
