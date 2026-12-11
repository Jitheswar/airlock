//! End-to-end tests driving the real binaries: one-tool MCP server over
//! stdio (CLI Bridge core) and the airlock CLI sandbox exec.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

fn tmp_root(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("airlock-e2e-{tag}-{}", std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn mcp_serve_exposes_only_exec() {
    let root = tmp_root("mcp");
    std::fs::write(root.join("hello.txt"), "from-mcp").unwrap();
    let bin = env!("CARGO_BIN_EXE_airlock");
    let mut child = Command::new(bin)
        .args(["--root", &root.to_string_lossy(), "__mcp-serve"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let send = |stdin: &mut std::process::ChildStdin, reader: &mut BufReader<_>, v: Value| -> Value {
        writeln!(stdin, "{v}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    let init = send(&mut stdin, &mut reader, json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}));
    assert_eq!(init["result"]["serverInfo"]["name"], "airlock");
    let list = send(&mut stdin, &mut reader, json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 1, "exactly one tool must be exposed");
    assert_eq!(tools[0]["name"], "exec");
    let call = send(&mut stdin, &mut reader, json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"exec","arguments":{"code":"const r=await tools.fs.read({path:\"hello.txt\"}); text(r.content);"}}}) );
    let text = call["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("from-mcp"), "{text}");
    drop(stdin);
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn airlock_cli_exec_runs_sandbox() {
    let root = tmp_root("cli");
    std::fs::write(root.join("a.txt"), "cli-ok").unwrap();
    let bin = env!("CARGO_BIN_EXE_airlock");
    let out = Command::new(bin)
        .args(["--root", &root.to_string_lossy(), "exec", "const r=await tools.fs.read({path:\"a.txt\"}); text(r.content);"])
        .output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("cli-ok"), "{stdout}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn mock_provider_http_end_to_end() {
    // A tiny stdlib HTTP server (OpenAI-compatible wire format) proves the
    // real reqwest transport + IR compile + sandbox loop end-to-end.
    use std::io::BufRead as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut step = 0;
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut reader = std::io::BufReader::new(s.try_clone().unwrap());
            let mut clen = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 { break; }
                let t = line.trim().to_lowercase();
                if let Some(v) = t.strip_prefix("content-length:") { clen = v.trim().parse().unwrap_or(0); }
                if line == "\r\n" || line == "\n" { break; }
            }
            if clen > 0 { let mut buf = vec![0u8; clen]; use std::io::Read as _; let _ = reader.read_exact(&mut buf); }
            let body = if step == 0 {
                step += 1;
                json!({"choices":[{"message":{"content":"","tool_calls":[{"id":"c9","type":"function","function":{"name":"exec","arguments":"{\"code\":\"text(\\\"via-http\\\")\"}"}}]}}]}).to_string()
            } else {
                json!({"choices":[{"message":{"content":"http-loop-done"}}]}).to_string()
            };
            let resp = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}", body.len(), body);
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let root = tmp_root("http");
    std::env::set_var("OPENAI_API_KEY", "test-key");
    let bin = env!("CARGO_BIN_EXE_airlock");
    let out = Command::new(bin)
        .args(["--root", &root.to_string_lossy(), "say via http",
               "--provider", &format!("openai:gpt-test:http://{addr}/v1")])
        .output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(stdout.contains("http-loop-done"), "stdout={stdout} stderr={stderr}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn mcp_stdio_client_against_airlock() {
    use airlock::mcp::McpStdio;
    use airlock::sandbox::{Sandbox, SandboxLimits};
    use airlock::tools::{Broker, McpClientDyn};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    let root = tmp_root("mcpclient");
    std::fs::write(root.join("hello.txt"), "via-mcp-client").unwrap();
    let bin = env!("CARGO_BIN_EXE_airlock");
    let client = McpStdio::spawn("ext", bin, &["--root".into(), root.to_string_lossy().into_owned(), "__mcp-serve".into()], Some(&root), &BTreeMap::new()).unwrap();
    let tools = client.list_tools().unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "exec");
    let broker = Broker::new(root.clone(), Arc::new(|_| true));
    broker.register_mcp("ext", Arc::new(client)).unwrap();
    let kv = airlock::kv::DiskKv::new(&root.join("kv"));
    let sb = Sandbox::new(broker, kv, SandboxLimits::default());
    let out = sb.run("const r = await tools.ext.exec({code: \"const f=await tools.fs.read({path:'hello.txt'}); text(f.content);\"}); text(JSON.stringify(r).slice(0,400));");
    assert!(out.error.is_none(), "ledger={:?}", out.ledger);
    assert!(out.texts.join("").contains("via-mcp-client"), "texts={:?}", out.texts);
    let _ = std::fs::remove_dir_all(&root);
}


#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn mock_release_server(tar_bytes: Vec<u8>, tag: &str) -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let tag = tag.to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut reader = BufReader::new(s.try_clone().unwrap());
            let mut first = String::new();
            if reader.read_line(&mut first).is_err() { continue; }
            loop {
                let mut l = String::new();
                let n = reader.read_line(&mut l).unwrap_or(0);
                if n == 0 || l == "\r\n" || l == "\n" { break; }
            }
            let (ctype, body): (&str, Vec<u8>) = if first.contains(".tar.gz") {
                ("application/gzip", tar_bytes.clone())
            } else {
                ("application/json", format!("{{\"tag_name\":\"{tag}\",\"assets\":[{{\"name\":\"airlock-linux-x86_64.tar.gz\",\"browser_download_url\":\"http://{addr}/airlock-linux-x86_64.tar.gz\"}}]}}").into_bytes())
            };
            let head = format!("HTTP/1.1 200 OK\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
            let _ = s.write_all(head.as_bytes());
            let _ = s.write_all(&body);
        }
    });
    addr
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn update_downloads_and_replaces_binary() {
    let root = tmp_root("update");
    // copy the real binary so the test replaces the copy, not the build artifact
    let real = std::fs::read(env!("CARGO_BIN_EXE_airlock")).unwrap();
    let exe = root.join("airlock");
    std::fs::write(&exe, &real).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // fake newer binary + tarball asset
    let stage = root.join("stage");
    std::fs::create_dir_all(&stage).unwrap();
    let fake = stage.join("airlock");
    std::fs::write(&fake, "#!/bin/sh\necho airlock 1.2.1-fake\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let tarball = root.join("airlock-linux-x86_64.tar.gz");
    let st = std::process::Command::new("tar").args(["-czf", &tarball.to_string_lossy(), "-C", &stage.to_string_lossy(), "airlock"]).status().unwrap();
    assert!(st.success());
    let tar_bytes = std::fs::read(&tarball).unwrap();
    let addr = mock_release_server(tar_bytes.clone(), "v1.2.1");
    let out = Command::new(&exe)
        .args(["update"])
        .env("AIRLOCK_RELEASE_API_URL", format!("http://{addr}/latest"))
        .output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("updated"), "stdout={stdout} stderr={stderr}");
    let rerun = Command::new(&exe).arg("--version").output().unwrap();
    assert!(String::from_utf8_lossy(&rerun.stdout).contains("1.2.1-fake"), "{rerun:?}");
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn update_managed_install_flips_current_version() {
    let root = tmp_root("upd-managed");
    let agent = root.join("agent");
    let install = agent.join("install");
    let rel = install.join("releases").join("v1.2.0");
    std::fs::create_dir_all(&rel).unwrap();
    std::fs::create_dir_all(agent.join("bin")).unwrap();
    std::fs::create_dir_all(root.join("bin")).unwrap();
    let real = std::fs::read(env!("CARGO_BIN_EXE_airlock")).unwrap();
    std::fs::write(rel.join("airlock"), &real).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(rel.join("airlock"), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(install.join("current-version"), "v1.2.0\n").unwrap();
    let launcher = agent.join("bin").join("airlock");
    std::fs::write(&launcher, "#!/bin/sh\nreal=$(readlink -f $0)\nagent_dir=$(dirname $(dirname $real))\nversion=$(cat $agent_dir/install/current-version)\nexec $agent_dir/install/releases/$version/airlock \"$@\"\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&launcher, root.join("bin").join("airlock")).unwrap();
    }
    // fake newer release asset
    let stage = root.join("stage");
    std::fs::create_dir_all(&stage).unwrap();
    let fake = stage.join("airlock");
    std::fs::write(&fake, "#!/bin/sh\necho airlock 1.2.1-fake\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let tarball = root.join("asset.tar.gz");
    let st = std::process::Command::new("tar").args(["-czf", &tarball.to_string_lossy(), "-C", &stage.to_string_lossy(), "airlock"]).status().unwrap();
    assert!(st.success());
    let addr = mock_release_server(std::fs::read(&tarball).unwrap(), "v1.2.1");
    let bin = root.join("bin").join("airlock");
    let out = Command::new(&bin).args(["update"]).env("AIRLOCK_RELEASE_API_URL", format!("http://{addr}/latest")).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("managed"), "stdout={stdout} stderr={stderr}");
    assert_eq!(std::fs::read_to_string(install.join("current-version")).unwrap().trim(), "v1.2.1");
    assert!(rel.join("airlock").exists(), "old release kept for rollback");
    let rerun = Command::new(&bin).arg("--version").output().unwrap();
    assert!(String::from_utf8_lossy(&rerun.stdout).contains("1.2.1-fake"), "{rerun:?}");
    let _ = std::fs::remove_dir_all(&root);
}
