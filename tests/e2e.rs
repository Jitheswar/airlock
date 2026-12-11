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
    std::fs::write(&fake, "#!/bin/sh\necho airlock 1.2.2-fake\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let tarball = root.join("airlock-linux-x86_64.tar.gz");
    let st = std::process::Command::new("tar").args(["-czf", &tarball.to_string_lossy(), "-C", &stage.to_string_lossy(), "airlock"]).status().unwrap();
    assert!(st.success());
    let tar_bytes = std::fs::read(&tarball).unwrap();
    let addr = mock_release_server(tar_bytes.clone(), "v1.2.2");
    let out = Command::new(&exe)
        .args(["update"])
        .env("AIRLOCK_RELEASE_API_URL", format!("http://{addr}/latest"))
        .output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("updated"), "stdout={stdout} stderr={stderr}");
    let rerun = Command::new(&exe).arg("--version").output().unwrap();
    assert!(String::from_utf8_lossy(&rerun.stdout).contains("1.2.2-fake"), "{rerun:?}");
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
    std::fs::write(&fake, "#!/bin/sh\necho airlock 1.2.2-fake\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let tarball = root.join("asset.tar.gz");
    let st = std::process::Command::new("tar").args(["-czf", &tarball.to_string_lossy(), "-C", &stage.to_string_lossy(), "airlock"]).status().unwrap();
    assert!(st.success());
    let addr = mock_release_server(std::fs::read(&tarball).unwrap(), "v1.2.2");
    let bin = root.join("bin").join("airlock");
    let out = Command::new(&bin).args(["update"]).env("AIRLOCK_RELEASE_API_URL", format!("http://{addr}/latest")).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("managed"), "stdout={stdout} stderr={stderr}");
    assert_eq!(std::fs::read_to_string(install.join("current-version")).unwrap().trim(), "v1.2.2");
    assert!(rel.join("airlock").exists(), "old release kept for rollback");
    let rerun = Command::new(&bin).arg("--version").output().unwrap();
    assert!(String::from_utf8_lossy(&rerun.stdout).contains("1.2.2-fake"), "{rerun:?}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn bench_analysis_cli_reports_cost_and_completion() {
    let root = tmp_root("bench");
    let sess = root.join(".airlock").join("sessions").join("benchdemo");
    std::fs::create_dir_all(&sess).unwrap();
    let evs = [
        json!({"seq":0,"ts_ms":1000,"kind":"user","data":{"text":"fix it"}}),
        json!({"seq":1,"ts_ms":1100,"kind":"assistant","data":{"msg":{"role":"assistant","content":[{"kind":"text","text":"ok"}]}}}),
        json!({"seq":2,"ts_ms":1200,"kind":"failover","data":{"from":0,"to":1,"status":429,"provider":"openai"}}),
        json!({"seq":3,"ts_ms":1300,"kind":"tool","data":{"tool_call_id":"c1","code":"text(1)","result":{"texts":["x"]},"is_error":false}}),
        json!({"seq":4,"ts_ms":2000,"kind":"assistant","data":{"msg":{"role":"assistant","content":[{"kind":"text","text":"done"}]}}}),
        json!({"seq":5,"ts_ms":3000,"kind":"user","data":{"text":"break it"}}),
        json!({"seq":6,"ts_ms":3100,"kind":"assistant","data":{"msg":{"role":"assistant","content":[{"kind":"text","text":"try"}]}}}),
        json!({"seq":7,"ts_ms":3200,"kind":"tool","data":{"tool_call_id":"c2","code":"text(2)","result":{"error":"x"},"is_error":true}}),
    ];
    let body = evs.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n") + "\n";
    std::fs::write(sess.join("events.jsonl"), body).unwrap();
    let bin = env!("CARGO_BIN_EXE_airlock");
    let out = Command::new(bin)
        .args(["--root", &root.to_string_lossy(), "bench", "--session", "benchdemo", "--json", "--check", "true"])
        .env("XDG_CONFIG_HOME", root.join("xdg"))
        .output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("bench --json must be JSON ({e}): {stdout}"));
    assert_eq!(v["mode"], "analysis");
    assert_eq!(v["totals"]["tasks"], 2);
    assert_eq!(v["totals"]["completed_tasks"], 1);
    assert_eq!(v["totals"]["failover_hops"], 1);
    assert_eq!(v["totals"]["errors"], 1);
    assert!(v["totals"]["tokens_per_completed_task"].as_u64().unwrap_or(0) > 0, "{v}");
    assert!(v["check"]["passed"].as_bool().unwrap_or(false), "{v}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn resource_meter_in_cli_exec_result() {
    let root = tmp_root("meter");
    let bin = env!("CARGO_BIN_EXE_airlock");
    let out = Command::new(bin)
        .args(["--root", &root.to_string_lossy(), "--deadline-secs", "60", "exec", "text('meter-ok')"])
        .output().unwrap();
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("meter-ok"), "{stdout}");
    assert!(stdout.contains("ctx:"), "resource meter must be in the exec result: {stdout}");
    assert!(stdout.contains("cache:") && stdout.contains("elapsed:"), "{stdout}");
    assert!(stdout.contains("zz_signal"), "dynamic signal field present: {stdout}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn external_boundary_skips_internal_hitl() {
    let root = tmp_root("boundary");
    let bin = env!("CARGO_BIN_EXE_airlock");
    let code = "try { await tools.sh.run({cmd:'rm -rf nowhere'}); text('ran'); } catch (e) { text(e.code); }";
    let host = Command::new(bin).args(["--root", &root.to_string_lossy(), "--hitl", "deny",
        "--boundary", "host", "exec", code]).output().unwrap();
    let host_out = String::from_utf8_lossy(&host.stdout);
    assert!(host_out.contains("hitl_denied"), "host HITL must fire: {host_out}");
    let external = Command::new(bin).args(["--root", &root.to_string_lossy(), "--hitl", "deny",
        "--boundary", "external", "exec", code]).output().unwrap();
    let ext_out = String::from_utf8_lossy(&external.stdout);
    assert!(ext_out.contains("ran"), "external boundary bypasses internal HITL: {ext_out}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn bench_compare_profiles_reports_metrics() {
    let root = tmp_root("compare");
    let events = root.join("workload.jsonl");
    let body = [
        json!({"seq":0,"ts_ms":1000,"kind":"user","data":{"text":"fix bug"}}),
        json!({"seq":1,"ts_ms":1100,"kind":"assistant","data":{"msg":{"role":"assistant","content":[{"kind":"text","text":"ok"}]}}}),
        json!({"seq":2,"ts_ms":1200,"kind":"tool","data":{"tool_call_id":"c1","code":"text(1)","result":{"texts":["x"]},"is_error":false}}),
        json!({"seq":3,"ts_ms":2000,"kind":"assistant","data":{"msg":{"role":"assistant","content":[{"kind":"text","text":"done"}]}}}),
    ].iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n") + "\n";
    std::fs::write(&events, body).unwrap();
    let config = root.join("pricing.toml");
    std::fs::write(&config, "[models.claude-sonnet-4-7]\ninput_per_mtok = 1.0\noutput_per_mtok = 2.0\n").unwrap();
    let bin = env!("CARGO_BIN_EXE_airlock");
    let out = Command::new(bin).args(["--root", &root.to_string_lossy(), "bench",
        "--events", &events.to_string_lossy(), "--compare-profiles", "--json",
        "--model", "claude-sonnet-4-7"])
        .env("AIRLOCK_CONFIG", &config).output().unwrap();
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("JSON expected ({e}): {stdout}"));
    let rows = v.as_array().expect("comparison rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["frontier"], true);
    assert!(rows[0]["minimal_self_prune"]["score"].as_f64().unwrap() > 0.0);
    assert!(rows[0]["minimal_self_prune"]["cost_per_completed_task"].is_number());
    assert!(rows[0]["minimal_self_prune"]["cache_hit_rate"].is_number());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn repo_config_skipped_until_explicit_trust() {
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = ENV_LOCK.lock().unwrap();
    let root = tmp_root("trust");
    let trust_file = root.join("trusted_dirs.json");
    std::fs::write(root.join(".harness.toml"), "[models.m]\ndefault_effort = \"high\"\n").unwrap();
    let events = root.join("workload.jsonl");
    std::fs::write(&events, "{\"seq\":0,\"ts_ms\":1000,\"kind\":\"user\",\"data\":{\"text\":\"x\"}}\n").unwrap();
    let bin = env!("CARGO_BIN_EXE_airlock");
    let bench = || Command::new(bin)
        .args(["--root", &root.to_string_lossy(), "bench", "--events", &events.to_string_lossy(),
               "--model", "anthropic:m", "--json"])
        .env("AIRLOCK_TRUST_FILE", &trust_file)
        .output().unwrap();
    let before = bench();
    assert!(before.status.success(), "stderr={}", String::from_utf8_lossy(&before.stderr));
    let before_v: serde_json::Value = serde_json::from_str(&String::from_utf8_lossy(&before.stdout)).unwrap();
    assert!(before_v["profile"].as_str().unwrap().contains("effort=medium"), "untrusted config skipped: {before_v}");
    let trusted = Command::new(bin).args(["--root", &root.to_string_lossy(), "trust", "."])
        .env("AIRLOCK_TRUST_FILE", &trust_file).output().unwrap();
    assert!(trusted.status.success() && String::from_utf8_lossy(&trusted.stdout).contains("trusted"), "{trusted:?}");
    let after = bench();
    let after_v: serde_json::Value = serde_json::from_str(&String::from_utf8_lossy(&after.stdout)).unwrap();
    assert!(after_v["profile"].as_str().unwrap().contains("effort=high"), "trusted config loaded: {after_v}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn repl_model_command_logs_in_inline() {
    // /model <provider> must pick AND log in inline — users are never
    // stranded on an auth error after choosing a provider in the REPL.
    let root = tmp_root("replmodel");
    let home = tmp_root("replmodel-home");
    let bin = env!("CARGO_BIN_EXE_airlock");
    let mut child = Command::new(bin)
        .args(["--root", &root.to_string_lossy()])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env_remove("ANTHROPIC_API_KEY").env_remove("OPENAI_API_KEY")
        .env_remove("XAI_API_KEY").env_remove("GLM_API_KEY")
        .env_remove("MINIMAX_API_KEY").env_remove("OPENROUTER_API_KEY")
        .env_remove("GEMINI_API_KEY").env_remove("COPILOT_TOKEN").env_remove("MUSE_API_KEY")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "/model anthropic").unwrap();
        writeln!(stdin, "fake-key-e2e").unwrap();
        writeln!(stdin, "/quit").unwrap();
        stdin.flush().unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "repl exited nonzero: {combined}");
    assert!(combined.contains("provider → anthropic"), "{combined}");
    assert!(combined.contains("stored anthropic credential"), "{combined}");
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&home);
}
