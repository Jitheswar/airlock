//! End-to-end tests driving the real binaries: one-tool MCP server over
//! stdio (CLI Bridge core) and the airlock CLI sandbox exec.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

#[test]
fn mcp_serve_exposes_only_exec() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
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
}

#[test]
fn airlock_cli_exec_runs_sandbox() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    std::fs::write(root.join("a.txt"), "cli-ok").unwrap();
    let bin = env!("CARGO_BIN_EXE_airlock");
    let out = Command::new(bin)
        .args(["--root", &root.to_string_lossy(), "exec", "const r=await tools.fs.read({path:\"a.txt\"}); text(r.content);"])
        .output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("cli-ok"), "{stdout}");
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
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    let bin = env!("CARGO_BIN_EXE_airlock");
    let out = Command::new(bin)
        .env("OPENAI_API_KEY", "test-key")
        .args(["--root", &root.to_string_lossy(), "say via http",
               "--provider", &format!("openai:gpt-test:http://{addr}/v1")])
        .output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(stdout.contains("http-loop-done"), "stdout={stdout} stderr={stderr}");
}

#[test]
fn mcp_stdio_client_against_airlock() {
    use airlock::mcp::McpStdio;
    use airlock::sandbox::{Sandbox, SandboxLimits};
    use airlock::tools::{Broker, McpClientDyn};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    std::fs::write(root.join("hello.txt"), "via-mcp-client").unwrap();
    let bin = env!("CARGO_BIN_EXE_airlock");
    let client = McpStdio::spawn("ext", bin, &["--root".into(), root.to_string_lossy().into_owned(), "__mcp-serve".into()], Some(root), &BTreeMap::new()).unwrap();
    let tools = client.list_tools().unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "exec");
    let broker = Broker::new(root.to_owned(), Arc::new(|_| true));
    broker.register_mcp("ext", Arc::new(client)).unwrap();
    let kv = airlock::kv::DiskKv::new(&root.join("kv"));
    let sb = Sandbox::new(broker, kv, SandboxLimits::default());
    let out = sb.run("const r = await tools.ext.exec({code: \"const f=await tools.fs.read({path:'hello.txt'}); text(f.content);\"}); text(JSON.stringify(r).slice(0,400));");
    assert!(out.error.is_none(), "ledger={:?}", out.ledger);
    assert!(out.texts.join("").contains("via-mcp-client"), "texts={:?}", out.texts);
}


#[test]
fn bench_analysis_cli_reports_cost_and_completion() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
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
}

#[test]
fn resource_meter_in_cli_exec_result() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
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
}

#[test]
fn harness_status_and_manual_checkpoint_share_the_real_exec_limits_and_rewind() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert!(Command::new("git").args(["init", "-q"]).current_dir(root).status().unwrap().success());
    std::fs::write(root.join("file"), "before").unwrap();
    let exec = |code: &str| {
        let out = airlock_cli(root).args(["--hitl","deny","exec",code,"--session","checkpoint"]).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let result = exec(r#"
        const s = await tools.harness.status({});
        text(JSON.stringify(s));
        try { await tools.harness.request({maxTurns:99}); } catch(e) { text(e.code); }
        tools.harness.snapshot({});
        image("AQID", "image/png");
        text(JSON.stringify((await tools.harness.status({})).sandbox));
    "#);
    let s: Value = serde_json::from_str(result["texts"][0].as_str().unwrap()).unwrap();
    let after: Value = serde_json::from_str(result["texts"][2].as_str().unwrap()).unwrap();
    assert_eq!(s["boundary"], "host");
    assert!(s["run"].is_null() && s["snapshotTurn"].is_null());
    assert_eq!(s["sandbox"]["heapLimitBytes"], airlock::sandbox::SandboxLimits::default().heap_bytes);
    for key in ["hostCallsLeft", "hostBytesLeft", "replyBytesLeft", "textBytesLeft", "mediaBytesLeft", "mediaItemsLeft"] {
        assert!(after[key].as_u64().unwrap() < s["sandbox"][key].as_u64().unwrap(), "{key}");
    }
    assert_eq!(result["texts"][1], "harness_unavailable");
    let store = airlock::kv::SessionStore::open(root, "checkpoint").unwrap();
    assert!(store.snapshots().unwrap().is_empty());
    let result = exec(r#"
        text((await tools.harness.snapshot({})).turn);
        text((await tools.harness.status({})).snapshotTurn);
        await tools.fs.write({path:'file',content:'after'});
        text((await tools.harness.snapshot({})).turn);
    "#);
    assert_eq!(result["texts"], json!(["0","0","0"]));
    assert_eq!(result["done"], json!(["fs.write"]));
    assert_eq!(store.read_all().unwrap().iter().filter(|e| e.kind == "snapshot").count(), 1);
    airlock::session::git_rewind(root, &store, 0).unwrap();
    assert_eq!(std::fs::read_to_string(root.join("file")).unwrap(), "before");
}

#[test]
fn external_boundary_skips_internal_hitl() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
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
}

#[test]
fn repo_config_skipped_until_explicit_trust() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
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
}

#[test]
fn repl_model_requires_login_and_never_consumes_the_next_command_as_a_key() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    let isolated = tempfile::tempdir().unwrap();
    let home = isolated.path();
    let bin = env!("CARGO_BIN_EXE_airlock");
    let mut child = Command::new(bin)
        .args(["--root", &root.to_string_lossy(), "repl"])
        .env("HOME", home)
        .env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={}", home.join("absent-bus").display()))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env_remove("ANTHROPIC_API_KEY").env_remove("OPENAI_API_KEY")
        .env_remove("XAI_API_KEY").env_remove("GLM_API_KEY")
        .env_remove("MINIMAX_API_KEY").env_remove("OPENROUTER_API_KEY")
        .env_remove("GEMINI_API_KEY").env_remove("COPILOT_TOKEN").env_remove("MUSE_API_KEY")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "/model anthropic:claude-sonnet-4-5").unwrap();
        writeln!(stdin, "/login anthropic").unwrap();
        writeln!(stdin, "fake-key-e2e").unwrap();
        writeln!(stdin, "/models").unwrap();
        writeln!(stdin, "/model anthropic:claude-haiku-4-5").unwrap();
        writeln!(stdin, "/quit").unwrap();
        stdin.flush().unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "repl exited nonzero: {combined}");
    assert!(combined.contains("Sign in with /login anthropic"), "{combined}");
    assert!(combined.contains("Model → claude-haiku-4-5"), "{combined}");
    assert!(!combined.contains("fake-key-e2e"), "{combined}");
    assert!(combined.contains("stored anthropic credential"), "{combined}");
}

fn airlock_cli(root: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_airlock"));
    cmd.arg("--root").arg(root).env("XDG_CONFIG_HOME", root.join("test-config"));
    cmd
}

#[test]
fn cli_rejects_invalid_flags_and_unknown_resume() {
    let root = tempfile::tempdir().unwrap();
    for flag in ["--boundary", "--tier", "--speed", "--hitl"] {
        let result = airlock_cli(root.path()).args([flag, "typo", "exec", "text(123)"]).output().unwrap();
        assert!(!result.status.success(), "{flag} was accepted");
        assert!(String::from_utf8_lossy(&result.stderr).contains("invalid value"));
    }
    let result = airlock_cli(root.path()).args(["resume", "missing", "test"]).output().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("no session \"missing\""));
    assert!(!root.path().join(".airlock").exists());
}

#[test]
fn repl_sessions_status_and_multiline_work_over_piped_input() {
    let root = tempfile::tempdir().unwrap();
    let mut child = airlock_cli(root.path()).arg("repl").stdin(Stdio::piped())
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "/help\n/status\n/resume missing\n/exec text(6 + \\").unwrap();
    writeln!(stdin, "7)\n/new\n/sessions\n/quit").unwrap();
    drop(stdin);
    let result = child.wait_with_output().unwrap();
    let output = String::from_utf8_lossy(&result.stdout);
    let errors = String::from_utf8_lossy(&result.stderr);
    assert!(result.status.success(), "{errors}");
    assert!(output.contains("/resume <session-id>") && output.lines().any(|l| l == "13"), "{output}\n{errors}");
    assert!(output.contains("no session \"missing\""), "{output}");
    assert!(errors.contains("not a git repository"), "{errors}");
    assert!(!output.contains("Working tree clean."));
    assert_eq!(airlock::kv::list_sessions(root.path()).unwrap().len(), 2);
}

#[test]
fn git_add_excludes_sessions_but_keeps_project_config() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let git = |args: &[&str]| {
        let out = Command::new("git").current_dir(root).args(args).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    git(&["init", "-q"]);
    std::fs::write(root.join(".gitignore"), "*.local\n").unwrap();
    let session = airlock::kv::SessionStore::create(root).unwrap();
    session.append("user", json!({"text":"private prompt"})).unwrap();
    session.kv().put_str("result", "private output").unwrap();
    session.steering().submit_text("private note").unwrap();
    std::fs::write(root.join(".airlock/config.toml"), "# project settings\n").unwrap();
    git(&["add", "."]);
    assert_eq!(git(&["ls-files"]), ".airlock/config.toml\n.gitignore\n");
    assert_eq!(std::fs::read_to_string(root.join(".gitignore")).unwrap(), "*.local\n");
}

#[cfg(unix)]
#[test]
fn shell_floods_stop_early_and_the_next_command_still_works() {
    let root = tempfile::tempdir().unwrap();
    let output = airlock_cli(root.path()).args(["--boundary", "external", "exec", r#"
        for (const cmd of ["yes fixture", "yes fixture >&2"]) {
            try { await tools.sh.run(cmd, {timeoutMs:5000}); }
            catch (e) { text(e.code); }
        }
        text((await tools.sh.run("echo ready")).stdout.trim());
    "#]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["texts"], json!(["output_limit", "output_limit", "ready"]));
    assert!(result["elapsed_ms"].as_u64().unwrap() < 5000);
}

#[cfg(unix)]
#[test]
fn shell_drains_large_output_and_cleans_up_timed_out_commands() {
    let root = tempfile::tempdir().unwrap();
    let output = airlock_cli(root.path()).args(["--boundary", "external", "exec", r#"
        const output = await tools.sh.run({cmd:"head -c 170000 /dev/zero; head -c 190000 /dev/zero >&2", timeoutMs:3000});
        text(JSON.stringify([output.exit_code, output.stdout.length, output.stderr.length, output.stdout.includes("truncated"), output.stderr.includes("truncated")]));
        const timeout = await tools.sh.run({cmd:"(sleep 0.4; touch should-not-exist) & wait", timeoutMs:80});
        text(JSON.stringify([timeout.exit_code, timeout.stderr]));
    "#]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let ledger: Value = serde_json::from_slice(&output.stdout).unwrap();
    let big: Value = serde_json::from_str(ledger["texts"][0].as_str().unwrap()).unwrap();
    assert_eq!(big[0], 0);
    assert!(big[1].as_u64().unwrap() >= 65_536 && big[2].as_u64().unwrap() >= 65_536);
    assert_eq!(&big.as_array().unwrap()[3..], &[true, true]);
    let timeout: Value = serde_json::from_str(ledger["texts"][1].as_str().unwrap()).unwrap();
    assert_eq!(timeout[0], -1);
    assert!(timeout[1].as_str().unwrap().contains("80 ms"));
    std::thread::sleep(std::time::Duration::from_millis(450));
    assert!(!root.path().join("should-not-exist").exists());
}

#[test]
fn network_enabled_shell_cannot_skip_host_approval() {
    let root = tempfile::tempdir().unwrap();
    let output = airlock_cli(root.path()).args(["--hitl", "deny", "exec", r#"
        try {
            await tools.sh.run({cmd:"touch unexpected", network:true});
        } catch (e) { text(e.code); }
    "#]).output().unwrap();
    let ledger: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(ledger["texts"], json!(["hitl_denied"]));
    assert!(!root.path().join("unexpected").exists());
}

#[test]
fn a_failed_exec_keeps_one_rewind_point_before_its_first_write() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert!(Command::new("git").args(["init", "-q"]).current_dir(root).status().unwrap().success());
    let session = airlock::kv::SessionStore::open(root, "changes").unwrap();
    let exec = |code: &str| airlock_cli(root)
        .args(["--hitl", "deny", "exec", code, "--session", "changes"]).output().unwrap();
    std::fs::write(root.join("a"), "original").unwrap();
    assert!(exec("text((await tools.fs.read({path:'a'})).content)").status.success());
    assert!(!exec("await tools.sh.run('echo nope',{network:true})").status.success());
    assert!(session.snapshots().unwrap().is_empty());

    let result = exec(r#"
        await tools.fs.write({path:"a", content:"modified"});
        await tools.fs.write({path:"sub/new", content:"new"});
        throw Error("stopped");
    "#);
    let out: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(out["error"]["message"], "stopped");
    assert!(out["ledger"].to_string().contains("airlock rewind 0 --session changes"));
    assert_eq!(session.snapshots().unwrap().len(), 1);
    assert_eq!(std::fs::read_to_string(root.join("a")).unwrap(), "modified");
    assert!(root.join("sub/new").exists());
    let rewind = airlock_cli(root).args(["rewind", "0", "--session", "changes"]).output().unwrap();
    assert!(rewind.status.success(), "{rewind:?}");
    assert_eq!(std::fs::read_to_string(root.join("a")).unwrap(), "original");
    assert!(!root.join("sub/new").exists());
    let history = airlock::session::events_to_history(&session.read_all().unwrap());
    assert!(history.last().unwrap().text_only().contains("rewound to before turn 0"));
    // No stale hash from the reverted edit may block the next turn.
    let next = exec("await tools.fs.edit({path:'a',search:'original',replace:'next'})");
    assert!(next.status.success(), "{next:?}");
    assert!(session.snapshots().unwrap().contains_key(&1));
}

#[test]
fn rewind_preserves_session_and_real_index() {
    let root = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let result = Command::new("git").current_dir(root.path()).args(args).output().unwrap();
        assert!(result.status.success(), "{result:?}");
        result.stdout
    };
    git(&["init", "-q"]);
    std::fs::write(root.path().join("staged.txt"), "index
").unwrap();
    git(&["add", "--", "staged.txt"]);
    let real_index = git(&["ls-files", "--stage"]);
    std::fs::write(root.path().join("staged.txt"), "working
").unwrap();
    let name = if cfg!(windows) { "space name.txt" } else { "line
break.txt" };
    std::fs::write(root.path().join(name), "original
").unwrap();
    let store = airlock::kv::SessionStore::create(root.path()).unwrap();
    airlock::session::git_snapshot(root.path(), &store, 0).unwrap().unwrap();
    store.append("user", json!({"text":"a later message"})).unwrap();
    std::fs::write(root.path().join(name), "changed
").unwrap();
    std::fs::write(root.path().join("extra.txt"), "new
").unwrap();
    let result = airlock_cli(root.path()).args(["rewind", "0", "--session", &store.id]).output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(std::fs::read_to_string(root.path().join(name)).unwrap(), "original
");
    assert_eq!(std::fs::read_to_string(root.path().join("staged.txt")).unwrap(), "working
");
    assert!(!root.path().join("extra.txt").exists());
    assert_eq!(store.read_all().unwrap()[1].data["text"], "a later message");
    assert_eq!(git(&["ls-files", "--stage"]), real_index);
}

#[cfg(unix)]
#[test]
fn bridge_disables_vendor_tools_and_keeps_diagnostics_private() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let launcher = bin.join("claude");
    std::fs::write(&launcher, r#"#!/bin/sh
if [ "$*" = 'auth status --json' ]; then echo '{"loggedIn":true,"authMethod":"claude.ai"}'; exit 0; fi
while [ "$#" -ne 0 ]; do
    case "$1" in
        --mcp-config|--allowedTools) exit 10 ;;
        --strict-mcp-config) strict=yes ;;
        --tools) test -z "$2" || exit 11; restricted=yes; shift ;;
        --json-schema) schema=yes; shift ;;
    esac
    shift
done
test "$strict$restricted$schema" = yesyesyes || exit 12
grep -q 'fixture prompt' || exit 14
echo '{"type":"assistant","error":"model_not_found","message":"fixture prompt"}'
echo '{"type":"result","is_error":true,"result":"fixture prompt"}'
echo "private diagnostic: fixture prompt" >&2
exit 42
"#).unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap()))).unwrap();
    let result = airlock_cli(root.path()).args(["bridge", "claude", "fixture prompt", "--session", "bridge-test"])
        .env("PATH", path).output().unwrap();
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!result.status.success(), "{result:?}");
    assert!(stderr.contains("code 42"), "{stderr}");
    assert!(stderr.contains("airlock models"), "{stderr}");
    assert!(!stderr.contains("fixture prompt"));
    assert!(result.stdout.is_empty());
    let store = airlock::kv::SessionStore::resume(root.path(), "bridge-test").unwrap();
    let events = store.read_all().unwrap();
    assert_eq!(events.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["user", "provider_error"]);
    assert!(!events[1].data.to_string().contains("fixture prompt"));
}

#[test]
fn session_concurrent_writers_keep_unique_contiguous_events() {
    let root = tempfile::tempdir().unwrap();
    let session = airlock::kv::SessionStore::create(root.path()).unwrap();
    let payload = "a".repeat(6000);
    std::thread::scope(|scope| {
        for writer in 0..6 {
            let session = &session;
            let payload = &payload;
            scope.spawn(move || {
                for slot in 0..15 {
                    session.append("fixture", json!({"writer": writer, "slot": slot, "payload": payload})).unwrap();
                }
            });
        }
    });
    let all = session.read_all().unwrap();
    assert_eq!(all.len(), 90);
    assert!(all.iter().enumerate().all(|(i, event)| event.seq == i as u64 && event.data["payload"] == payload));
    assert_eq!(all.iter().map(|e| (e.data["writer"].as_u64().unwrap(), e.data["slot"].as_u64().unwrap())).collect::<std::collections::HashSet<_>>().len(), all.len());
}

#[test]
fn file_tools_bound_unicode_and_hide_protected_files() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("unicode.txt"), "aèz").unwrap();
    std::fs::write(root.path().join(".env"), "fixture-value").unwrap();
    std::fs::write(root.path().join("ordinary.txt"), "fixture-value").unwrap();
    let output = airlock_cli(root.path()).args(["exec", r#"
        const read = await tools.fs.read({path:"unicode.txt",max_bytes:2});
        const matches = await tools.fs.grep({pattern:"fixture-value"});
        const files = await tools.fs.glob({pattern:"**"});
        text(JSON.stringify({read,matches:matches.matches,files:files.matches}));
    "#]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    let data: Value = serde_json::from_str(result["texts"][0].as_str().unwrap()).unwrap();
    assert_eq!(data["read"]["content"], "a");
    assert_eq!(data["read"]["truncated"], true);
    assert_eq!(data["matches"], json!([{"path":"ordinary.txt","line":1,"text":"fixture-value"}]));
    assert_eq!(data["files"], json!(["ordinary.txt","unicode.txt"]));
}

#[test]
fn spilled_text_is_restorable_after_two_exec_turns() {
    let root = tempfile::tempdir().unwrap();
    let exec = |source: &str| {
        let output = airlock_cli(root.path()).args(["exec", "--session", "spill-test", source]).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        result["texts"][0].as_str().unwrap().to_owned()
    };
    let a = exec("text('A'.repeat(10000))");
    let b = exec("text('B'.repeat(11000))");
    let key = |output: &str| output.split("load(\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
    let (a, b) = (key(&a), key(&b));
    assert_ne!(a, b);
    assert_eq!(exec(&format!("text(load({a:?}).length + ':' + load({b:?}).length + ':' + load({a:?})[0])")), "10000:11000:A");
}

struct HttpRequest {
    path: String,
    headers: std::collections::BTreeMap<String, String>,
    body: Value,
}

fn http_fixture(
    count: usize,
    mut reply: impl FnMut(usize, HttpRequest) -> (u16, &'static str, String) + Send + 'static,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    use std::io::Read as _;
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let addr = server.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        for step in 0..count {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut stream = loop {
                match server.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && std::time::Instant::now() < deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(3));
                    }
                    Err(e) => panic!("fixture request {step} did not arrive: {e}"),
                }
            };
            // The listener polls for connections. The accepted stream uses
            // blocking reads with a deadline on every platform.
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            let path = first.split_whitespace().nth(1).unwrap().to_owned();
            let mut headers = std::collections::BTreeMap::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap();
                assert!(n > 0);
                if line.trim().is_empty() { break; }
                let (key, value) = line.split_once(':').unwrap();
                headers.insert(key.to_ascii_lowercase(), value.trim().to_owned());
            }
            let mut bytes = vec![0u8; headers["content-length"].parse().unwrap()];
            reader.read_exact(&mut bytes).unwrap();
            let body = serde_json::from_slice(&bytes).unwrap();
            let (status, kind, reply) = reply(step, HttpRequest { path, headers, body });
            write!(stream, "HTTP/1.1 {status} Test\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).unwrap_or_else(|e| {
                assert!(
                    matches!(
                        e.kind(),
                        std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    ),
                    "{e}"
                );
            });
        }
    });
    (addr, worker)
}

#[test]
fn local_provider_bypasses_environment_proxies() {
    let root = tempfile::tempdir().unwrap();
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    proxy.set_nonblocking(true).unwrap();
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    let (addr, server) = http_fixture(2, |_, req| {
        assert_eq!(req.headers["authorization"], "Bearer local-token");
        (200, "application/json", json!({"choices":[{"message":{"content":"local"}}]}).to_string())
    });
    for host in ["localhost", "127.0.0.1"] {
        let spec = format!("openai:local:http://{host}:{}/v1", addr.port());
        let result = airlock_cli(root.path()).args(["--new", "--provider", &spec, "--deadline-secs", "3", "task"])
            .env("OPENAI_API_KEY", "local-token")
            .env("HTTP_PROXY", &proxy_url).env("http_proxy", &proxy_url)
            .env("NO_PROXY", "").env("no_proxy", "")
            .output().unwrap();
        assert!(result.status.success(), "{result:?}");
        assert_eq!(String::from_utf8(result.stdout).unwrap().trim(), "local");
    }
    server.join().unwrap();
    assert_eq!(proxy.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
}

#[test]
fn provider_errors_keep_instructions_and_never_echo_the_response() {
    let root = tempfile::tempdir().unwrap();
    let (addr, server) = http_fixture(5, |step, req| {
        let key = &req.headers["authorization"];
        match step {
            0 => (401, "text/plain", format!("Unrecognized key {key}")),
            1 => (400, "application/json", json!({"error":{
                "code":"context_length_exceeded","message":format!("input data {key}")
            }}).to_string()),
            2 => (503, "text/html", format!("<p>{key}</p>")),
            3 => (429, "text/plain\r\nRetry-After: 3600", format!("Limit reached {key}")),
            _ => (429, "application/json\r\nRetry-After: 3600", json!({"error":{
                "code":"insufficient_quota","message":key
            }}).to_string()),
        }
    });
    let spec = format!("openai:local:http://{addr}/v1");
    for (id, expected) in [
        ("auth", "HTTP 401. Check the API key"),
        ("context", "HTTP 400. Shorten the prompt"),
        ("transient", "HTTP 503. The provider"),
        ("reset", "Usage limit reached. Try again at"),
        ("billing", "HTTP 429. Check the billing limits"),
    ] {
        let result = airlock_cli(root.path()).args(["run", "task", "--session", id, "--provider", &spec])
            .env("OPENAI_API_KEY", "private-fixture-token").output().unwrap();
        assert!(!result.status.success());
        let errors = String::from_utf8(result.stderr).unwrap();
        let events = airlock::kv::SessionStore::history(root.path(), id).unwrap();
        let log = serde_json::to_string(&events).unwrap();
        for output in [errors, log] {
            assert!(output.contains(expected), "{output}");
            assert!(!output.contains("private-fixture-token"));
        }
        assert_eq!(events.last().unwrap().data["retryable"], matches!(id, "transient" | "billing"));
    }
    server.join().unwrap();
}

#[test]
fn harness_exception_uses_one_cli_approval_and_one_native_route() {
    let root = tempfile::tempdir().unwrap();
    let mut prefix = Value::Null;
    let (addr, server) = http_fixture(3, move |step, req| {
        assert_eq!(req.body["tools"].as_array().unwrap().len(), 1);
        assert_eq!(req.body["tools"][0]["name"], "exec");
        if step == 0 {
            prefix = req.body["instructions"].clone();
            assert!(prefix.as_str().unwrap().contains("tools.harness.request"));
        }
        assert_eq!(req.body["instructions"], prefix);
        assert_eq!(req.body["reasoning"]["effort"], ["low","xhigh","low"][step]);
        assert_eq!(req.body.get("service_tier").and_then(Value::as_str), (step == 1).then_some("priority"));
        let output = if step == 2 {
            json!({"type":"message","content":[{"type":"output_text","text":"finished"}]})
        } else {
            let code = if step == 0 {
                "await tools.harness.request({maxTurns:3,deadlineMs:90000,effort:'xhigh',speed:'fast'})"
            } else {
                "text(JSON.stringify((await tools.harness.status({})).run))"
            };
            json!({"type":"function_call","call_id":format!("call{step}"),"name":"exec","arguments":json!({"code":code}).to_string()})
        };
        (200, "application/json", json!({"status":"completed","output":[output]}).to_string())
    });
    let spec = format!("openai:gpt-6-fixture:http://{addr}/v1");
    let mut child = airlock_cli(root.path())
        .args(["--provider",&spec,"--effort","low","--speed","standard","--deadline-secs","60",
            "--hitl","prompt","run","control","--session","approve","--max-turns","1"])
        .env("OPENAI_API_KEY","fixture-token")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"y\n").unwrap();
    let result = child.wait_with_output().unwrap();
    server.join().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "finished");
    let prompt = String::from_utf8(result.stderr).unwrap();
    assert_eq!(prompt.matches("[HITL] harness.request").count(), 1, "{prompt}");
    assert!(prompt.contains("90000") && prompt.contains("xhigh") && prompt.contains("fast"));
    let store = airlock::kv::SessionStore::open(root.path(), "approve").unwrap();
    let result = store.kv().get("context/t1").unwrap();
    let run: Value = serde_json::from_str(result["texts"][0].as_str().unwrap()).unwrap();
    assert_eq!(run["deadlineMs"], 90000);
    assert_eq!(run["ceilings"]["deadlineMs"], 60000);
    assert_eq!(run["ceilings"]["maxTurns"], 1);
    assert_eq!(run["effort"], "xhigh");
    assert_eq!(run["speed"], "fast");
}

#[test]
fn responses_wire_exec_and_cross_process_steering() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("readme.txt"), "office-hours").unwrap();
    let ws = root.path().to_owned();
    let (addr, server) = http_fixture(2, move |step, request| {
        assert_eq!(request.path, "/v1/responses");
        assert_eq!(request.body["tool_choice"], Value::Null);
        assert_eq!(request.body["tools"][0]["name"], "exec");
        assert!(request.body.get("previous_response_id").is_none());
        assert!(request.body.get("messages").is_none());
        if step == 0 {
            let queued = airlock_cli(&ws).args(["steer","--session","conversation","Use the short title"]).output().unwrap();
            assert!(queued.status.success(), "{queued:?}");
            let arguments = json!({"code":"const r = await tools.fs.read({path:'readme.txt'}); text(r.content); image('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+XHsUAAAAASUVORK5CYII=','image/png');"}).to_string();
            (200, "application/json", json!({
                "status":"completed",
                "output":[{"type":"function_call","call_id":"call1","name":"exec","arguments":arguments}],
                "usage":{"input_tokens":1000,"output_tokens":50,"input_tokens_details":{"cached_tokens":250}},
            }).to_string())
        } else {
            let inputs = request.body["input"].as_array().unwrap();
            let output = inputs.iter().find(|part| part["type"] == "function_call_output").unwrap();
            assert_eq!(output["call_id"], "call1");
            let parts = output["output"].as_array().unwrap();
            assert_eq!(parts[0]["type"], "input_image");
            assert!(parts[0]["image_url"].as_str().unwrap().starts_with("data:image/png;base64,iVBOR"));
            let text = parts[1]["text"].as_str().unwrap();
            assert!(text.contains("office-hours") && text.contains("cache: 25%"), "{text}");
            assert!(!text.contains("iVBOR"));
            assert!(inputs.iter().any(|part| part["content"] == "[steering] Use the short title"));
            (200, "application/json", json!({
                "status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"Office hours"}]}]
            }).to_string())
        }
    });
    let spec = format!("openai:gpt-6-fixture:http://{addr}/v1");
    let result = airlock_cli(root.path()).args(["run", "Read the schedule", "--session","conversation","--provider",&spec])
        .env("OPENAI_API_KEY","fixture-token").output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "Office hours");
    server.join().unwrap();
}

#[test]
fn prompt_deadline_times_out_an_inflight_http_request() {
    let root = tempfile::tempdir().unwrap();
    let (addr, server) = http_fixture(1, |_, _| {
        std::thread::sleep(std::time::Duration::from_secs(2));
        (200, "application/json", json!({"choices":[{"message":{"content":"too late"}}]}).to_string())
    });
    let spec = format!("openai:gpt-test:http://{addr}/v1");
    let start = std::time::Instant::now();
    let result = airlock_cli(root.path()).args(["--deadline-secs","1","run","say hello","--session","deadline","--provider",&spec])
        .env("OPENAI_API_KEY","fixture-token").output().unwrap();
    assert!(!result.status.success(), "{result:?}");
    assert!(start.elapsed() < std::time::Duration::from_millis(1850));
    assert!(String::from_utf8_lossy(&result.stderr).contains("[deadline]"), "{result:?}");
    let store = airlock::kv::SessionStore::resume(root.path(), "deadline").unwrap();
    assert!(store.read_all().unwrap().iter().any(|e| e.kind == "deadline"));
    server.join().unwrap();
}

#[test]
fn piped_prompt_runs_once_and_keeps_output_clean() {
    let root = tempfile::tempdir().unwrap();
    let (addr, server) = http_fixture(1, |_, request| {
        assert!(request.body["messages"].as_array().unwrap().iter()
            .any(|message| message["role"] == "user" && message["content"] == "/status\nReview this"));
        (200, "application/json", json!({"choices":[{"message":{"content":"Reviewed"}}]}).to_string())
    });
    let spec = format!("openai:gpt-test:http://{addr}/v1");
    let mut child = airlock_cli(root.path()).args(["--provider", &spec])
        .env("OPENAI_API_KEY", "fixture-token")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"/status\nReview this\n").unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, b"Reviewed\n");
    assert!(result.stderr.is_empty(), "{result:?}");
    server.join().unwrap();
}

#[test]
fn empty_stdin_fails_without_creating_a_session() {
    let root = tempfile::tempdir().unwrap();
    let result = airlock_cli(root.path()).stdin(Stdio::null()).output().unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("empty prompt"));
    assert!(!root.path().join(".airlock").exists());
}

#[test]
fn mcp_http_paginates_and_dispatches_original_tool_name() {
    use airlock::tools::McpClientDyn as _;
    let (addr, server) = http_fixture(5, |step, request| {
        if step > 0 { assert_eq!(request.headers["mcp-protocol-version"], "2025-11-25"); }
        let id = &request.body["id"];
        assert_eq!(request.path, "/mcp");
        let result = match step {
            0 => {
                assert_eq!(request.body["method"], "initialize");
                json!({"protocolVersion":"2025-11-25","capabilities":{"tools":{}}})
            }
            1 => {
                assert_eq!(request.body["method"], "notifications/initialized");
                return (202, "application/json", String::new());
            }
            2 => {
                assert_eq!(request.body["method"], "tools/list");
                json!({"tools":[{"name":"get-item","inputSchema":{"type":"object"}}],"nextCursor":"next"})
            }
            3 => {
                assert_eq!(request.body["params"]["cursor"], "next");
                json!({"tools":[{"name":"next-tool","inputSchema":{"type":"object"}}]})
            }
            _ => {
                assert_eq!(request.body["method"], "tools/call");
                assert_eq!(request.body["params"]["name"], "get-item");
                let selected = json!({"jsonrpc":"2.0","id":id,"result":{"structuredContent":{"item":"returned"}}});
                return (200, "text/event-stream", format!("data: {{\"jsonrpc\":\"2.0\",\"id\":123,\"result\":{{}}}}\n\ndata: {selected}\n\n"));
            }
        };
        (200, "application/json", json!({"jsonrpc":"2.0","id":id,"result":result}).to_string())
    });
    let client = airlock::mcp::HttpClient::new("fixture", &format!("http://{addr}/mcp"), None);
    let definitions = client.list_tools().unwrap();
    assert_eq!(definitions.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(), ["get_item", "next_tool"]);
    assert_eq!(client.call_tool("get_item", &json!({})).unwrap(), json!({"item":"returned"}));
    server.join().unwrap();
}

#[test]
fn profile_comparison_replays_both_profiles_in_separate_workspaces() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("task.txt"), "original").unwrap();
    let store = airlock::kv::SessionStore::open(root.path(), "benchmark").unwrap();
    store.append("user", json!({"text":"Update the file"})).unwrap();
    let mut first_prefix = None;
    let (addr, server) = http_fixture(4, move |step, request| {
        let system = request.body["messages"][0]["content"].as_str().unwrap().to_owned();
        if step == 0 { first_prefix = Some(system.clone()); }
        if step == 2 { assert_ne!(first_prefix.as_ref().unwrap(), &system); }
        let response = if step % 2 == 0 {
            let args = json!({"code":"await tools.fs.edit({path:'task.txt',search:'original',replace:'changed'});"}).to_string();
            json!({"choices":[{"message":{"tool_calls":[{"id":"call1","function":{"name":"exec","arguments":args}}]}}]})
        } else {
            assert!(request.body.to_string().contains("[DONE] fs.edit"));
            json!({"choices":[{"message":{"content":"updated"}}]})
        };
        (200,"application/json",response.to_string())
    });
    let model = format!("openai:gpt-test:http://{addr}/v1");
    let result = airlock_cli(root.path()).args(["bench","--session","benchmark","--compare-profiles","--model",&model,"--check","grep -q changed task.txt","--json"])
        .env("OPENAI_API_KEY","fixture-token").output().unwrap();
    assert!(result.status.success(), "{result:?}");
    let reports: Vec<Value> = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(reports.len(),2);
    assert!(reports[0]["profile"].as_str().unwrap().contains("prompt=minimal"));
    assert!(reports[1]["profile"].as_str().unwrap().contains("prompt=guided"));
    assert!(reports.iter().all(|r| r["check"]["passed"] == true && r["totals"]["completed_tasks"] == 1));
    assert_eq!(std::fs::read_to_string(root.path().join("task.txt")).unwrap(), "original");
    server.join().unwrap();
}

#[cfg(all(unix, any(target_os = "linux", target_os = "macos")))]
#[test]
fn installer_requires_checksum_and_activates_verified_release() {
    use std::os::unix::fs::PermissionsExt as _;
    use sha2::{Digest as _, Sha256};
    let test = tempfile::tempdir().unwrap();
    let root = test.path();
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let asset = format!("airlock-{os}-{arch}.tar.gz");
    let staged = root.join("airlock");
    std::fs::write(&staged, "#!/bin/sh\nprintf 'airlock 1.2.2\\n'\n").unwrap();
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).unwrap();
    let archive = root.join(&asset);
    assert!(Command::new("tar").arg("-czf").arg(&archive).arg("-C").arg(root).arg("airlock").status().unwrap().success());
    let tools = root.join("tools");
    std::fs::create_dir(&tools).unwrap();
    let curl = tools.join("curl");
    std::fs::write(&curl, r#"#!/bin/sh
while [ "$1" != "-o" ]; do shift; done
cp "$AIRLOCK_FIXTURE/${3##*/}" "$2"
"#).unwrap();
    std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o755)).unwrap();
    let paths = std::env::join_paths(std::iter::once(tools).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap()))).unwrap();
    let install = || {
        let mut cmd = Command::new("sh");
        cmd.arg(concat!(env!("CARGO_MANIFEST_DIR"), "/install.sh"))
            .env("PATH",&paths).env("HOME",root).env("XDG_DATA_HOME",root.join("data"))
            .env("AIRLOCK_INSTALL_DIR",root.join("bin")).env("AIRLOCK_FIXTURE",root)
            .env("AIRLOCK_VERSION","v1.2.2").env_remove("AIRLOCK_UNINSTALL");
        cmd
    };
    let menu = |input: &[u8]| {
        let mut child = install().arg("--menu").stdin(Stdio::piped())
            .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    assert!(menu(b"bad\n3\n").contains("Enter 1, 2, or 3"));
    assert!(menu(b"").contains("2) Uninstall"));
    assert!(!root.join("bin/airlock").exists());
    let metadata = root.join("latest");
    std::fs::write(&metadata, r#"{"tag_name":"main"}"#).unwrap();
    let invalid = install().env_remove("AIRLOCK_VERSION").output().unwrap();
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("invalid latest release metadata"));
    std::fs::write(metadata, r#"{"tag_name":"v1.2.2"}"#).unwrap();
    let sums = root.join("SHA256SUMS");
    std::fs::write(&sums, format!("{}  {asset}\n", "0".repeat(64))).unwrap();
    let result = install().output().unwrap();
    assert!(!result.status.success() && String::from_utf8_lossy(&result.stderr).contains("SHA-256 mismatch"));
    assert!(!root.join("bin/airlock").exists());

    let digest = format!("{:x}", Sha256::digest(std::fs::read(archive).unwrap()));
    std::fs::write(sums, format!("{digest}  {asset}\n")).unwrap();
    let result = install().env_remove("AIRLOCK_VERSION").output().unwrap();
    assert!(result.status.success(), "{result:?}");
    let exe = root.join("bin/airlock");
    assert_eq!(Command::new(&exe).arg("--version").output().unwrap().stdout, b"airlock 1.2.2\n");
    let help = install().arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--uninstall"));
    assert_eq!(install().arg("--unknown").output().unwrap().status.code(), Some(2));

    let data = root.join("data/airlock");
    let state = data.join("keep-me");
    std::fs::write(&state, "user data").unwrap();
    assert!(menu(b"1\n").contains("Installed Airlock"));
    assert!(menu(b"2\n\n").contains("Nothing removed"));
    assert!(exe.is_symlink());
    assert!(menu(b"2\ny\n").contains("Removed managed binaries"));
    assert!(!exe.is_symlink());
    assert!(install().arg("--install").output().unwrap().status.success());
    let removed = install().arg("--uninstall").output().unwrap();
    assert!(removed.status.success(), "{removed:?}");
    assert!(String::from_utf8_lossy(&removed.stdout).contains("Settings and sessions kept"));
    assert!(!exe.is_symlink());
    assert!(!data.join("install").exists());
    assert_eq!(std::fs::read_to_string(state).unwrap(), "user data");

    std::fs::write(&exe, "unmanaged").unwrap();
    let again = install().env("AIRLOCK_UNINSTALL", "1").output().unwrap();
    assert!(again.status.success(), "{again:?}");
    assert!(String::from_utf8_lossy(&again.stdout).contains("No managed binaries found"));
    assert_eq!(std::fs::read_to_string(exe).unwrap(), "unmanaged");
}

#[cfg(unix)]
#[test]
fn confined_file_tools_skip_symlinks() {
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    let external = temp.path().join("separate-dir");
    std::fs::create_dir(&external).unwrap();
    std::fs::write(external.join("external.txt"), "fixture text").unwrap();
    symlink(&external, root.join("external-link")).unwrap();
    symlink(external.join("external.txt"), root.join("external.txt")).unwrap();
    symlink(external.join("not-yet-created"), root.join("dangling")).unwrap();
    let result = airlock_cli(&root).args(["exec", r#"
        const files = await tools.fs.glob({pattern:"**"});
        const matches = await tools.fs.grep({pattern:"fixture"});
        const rejects = [];
        for (const path of ["external.txt","external-link/external.txt","dangling","external-link/new/file"]) {
            try { await tools.fs.read({path}); } catch (e) { rejects.push(e.code); }
            try { await tools.fs.write({path,content:"bad"}); } catch (e) { rejects.push(e.code); }
            try { await tools.fs.edit({path,search:"fixture",replace:"bad"}); } catch (e) { rejects.push(e.code); }
        }
        text(JSON.stringify({files:files.matches,matches:matches.matches,rejects}));
    "#]).output().unwrap();
    assert!(result.status.success(), "{result:?}");
    let data: Value = serde_json::from_slice(&result.stdout).unwrap();
    let output: Value = serde_json::from_str(data["texts"][0].as_str().unwrap()).unwrap();
    assert_eq!(output["files"], json!([]));
    assert_eq!(output["matches"], json!([]));
    assert_eq!(output["rejects"].as_array().unwrap().len(), 12);
    assert_eq!(std::fs::read_to_string(external.join("external.txt")).unwrap(), "fixture text");
    assert!(!external.join("not-yet-created").exists() && !external.join("new").exists());
    assert!(root.join("dangling").is_symlink());
}

#[test]
fn linked_regular_files_cannot_alias_protected_files() {
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join(".env");
    std::fs::write(&secret, "private fixture").unwrap();
    std::fs::hard_link(&secret, dir.path().join("innocent")).unwrap();
    let result = airlock_cli(dir.path()).args(["exec", r#"
        try { await tools.fs.read({path:"innocent"}); } catch (e) { text(e.code); }
        try { await tools.fs.write({path:"innocent",content:"bad"}); } catch (e) { text(e.code); }
        text((await tools.fs.grep({pattern:"fixture"})).matches.length);
    "#]).output().unwrap();
    assert!(result.status.success(), "{result:?}");
    let ledger: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(ledger["texts"], json!(["blocked","blocked","0"]));
    assert_eq!(std::fs::read_to_string(secret).unwrap(), "private fixture");
}

#[cfg(unix)]
#[test]
fn daemon_refuses_cross_workspace_clients_and_preserves_socket_conflicts() {
    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            self.0.wait().unwrap();
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("a");
    let other = temp.path().join("b");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(&other).unwrap();
    let socket = temp.path().join("daemon.sock");
    std::fs::write(&socket, b"do not replace").unwrap();
    let refuse = airlock_cli(&root).args(["__daemon","--socket"]).arg(&socket).output().unwrap();
    assert!(!refuse.status.success(), "{refuse:?}");
    assert_eq!(std::fs::read(&socket).unwrap(), b"do not replace");
    std::fs::remove_file(&socket).unwrap();
    let _daemon = Daemon(airlock_cli(&root).args(["__daemon","--socket"]).arg(&socket).spawn().unwrap());
    let end = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while !socket.exists() {
        assert!(std::time::Instant::now() < end, "daemon failed to start");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let result = airlock_cli(&root).args(["exec", "text(37)", "--daemon"]).arg(&socket).output().unwrap();
    assert!(result.status.success(), "{result:?}");
    let data: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(data["texts"], json!(["37"]));
    let refuse = airlock_cli(&other).args(["exec", "text(38)", "--daemon"]).arg(&socket).output().unwrap();
    assert!(!refuse.status.success());
    assert!(String::from_utf8_lossy(&refuse.stderr).contains("different workspace or policy"));
    let failed = airlock_cli(&root).args(["exec", "throw new Error('fixture');", "--daemon"]).arg(&socket).output().unwrap();
    assert_eq!(failed.status.code(), Some(2));
}

#[test]
fn cli_exits_cleanly_when_output_pipe_closes() {
    let root = tempfile::tempdir().unwrap();
    let mut process = airlock_cli(root.path()).arg("providers").stdout(Stdio::piped())
        .stderr(Stdio::piped()).spawn().unwrap();
    drop(process.stdout.take().unwrap());
    let output = process.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(!String::from_utf8_lossy(&output.stderr).contains("panicked"));
}

#[test]
fn gemini_replays_the_signed_function_call_and_selected_effort() {
    let root = tempfile::tempdir().unwrap();
    let (addr, server) = http_fixture(2, |step, req| {
        assert_eq!(req.path, "/v1beta/models/gemini-4-neon:generateContent");
        assert_eq!(req.headers["x-goog-api-key"], "fixture");
        assert_eq!(req.body["generationConfig"]["thinkingConfig"], json!({"thinkingLevel":"XHIGH"}));
        let exec = &req.body["tools"][0]["functionDeclarations"][0];
        assert_eq!(exec["name"], "exec");
        assert_eq!(exec["parametersJsonSchema"]["additionalProperties"], false);
        let call = json!({"functionCall":{"name":"exec","id":"gemini-call","args":{"code":"text('local observation')"}},"thoughtSignature":"opaque=="});
        let parts = if step == 0 {
            json!([call])
        } else {
            assert_eq!(req.body["contents"][1]["parts"][0], call);
            let answer = &req.body["contents"][2]["parts"][0]["functionResponse"];
            assert_eq!(answer["id"], "gemini-call");
            assert!(answer["response"].to_string().contains("local observation"));
            json!([{"thought":true,"text":"hidden"},{"text":"final answer"}])
        };
        (200, "application/json", json!({"candidates":[{"content":{"parts":parts}}]}).to_string())
    });
    let spec = format!("gemini:gemini-4-neon:http://{addr}/v1beta");
    let result = airlock_cli(root.path()).env("GEMINI_API_KEY", "fixture")
        .args(["--provider", &spec, "--effort", "xhigh", "use exec"]).output().unwrap();
    server.join().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "final answer");
}

#[test]
fn minimal_prompt_preserves_the_model_budget_until_an_explicit_override() {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("profiles.toml");
    std::fs::write(&config, "[models.claude-sonnet-5-5]\ndefault_effort = \"low\"\n").unwrap();
    let (addr, server) = http_fixture(3, |step, req| {
        assert_eq!(req.body["system"][0]["text"], airlock::ir::SYSTEM_PROMPT);
        assert_eq!(req.body["output_config"]["effort"], ["low", "high", "medium"][step]);
        (200, "application/json", json!({"content":[{"type":"text","text":"done"}]}).to_string())
    });
    let spec = format!("anthropic:claude-sonnet-5-5:http://{addr}/v1");
    for extra in [vec![], vec!["--tier", "heavy"], vec!["--tier", "heavy", "--effort", "medium"]] {
        let output = airlock_cli(root.path()).env("ANTHROPIC_API_KEY", "fixture")
            .env("AIRLOCK_CONFIG", &config).env_remove("AIRLOCK_TIER")
            .args(["--new", "--provider", &spec]).args(extra).arg("short answer").output().unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    server.join().unwrap();
}

#[test]
fn latest_follows_conversation_activity_and_ignores_empty_sessions() {
    use airlock::kv::SessionStore;
    use std::time::{Duration, UNIX_EPOCH};

    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    let write = |id, seconds| {
        let store = SessionStore::open(root, id).unwrap();
        store.append("user", json!({"text":id})).unwrap();
        std::fs::File::options().write(true).open(store.events_path()).unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(seconds)).unwrap();
        store
    };
    let old = write("z-old", 1_700_000_000);
    let new = write("a-recent", 1_710_000_000);
    SessionStore::open(root, "zz-empty").unwrap();
    let list = airlock_cli(root).arg("sessions").output().unwrap();
    assert_eq!(String::from_utf8(list.stdout).unwrap().lines().collect::<Vec<_>>(),
        ["a-recent", "z-old", "zz-empty"]);
    let steer = airlock_cli(root).args(["steer", "follow up"]).output().unwrap();
    assert!(steer.status.success(), "{steer:?}");
    assert!(new.dir().join("steering.jsonl").exists());
    assert!(!old.dir().join("steering.jsonl").exists());

    old.append("user", json!({"text":"back to this topic"})).unwrap();
    let follow = airlock_cli(root).args(["steer", "--session", "latest", "now here"]).output().unwrap();
    assert!(follow.status.success(), "{follow:?}");
    assert!(old.dir().join("steering.jsonl").exists());
}

#[test]
fn repl_and_cli_resume_show_past_conversation() {
    let root = tempfile::tempdir().unwrap();
    let saved = airlock::kv::SessionStore::open(root.path(), "saved-chat").unwrap();
    saved.append("user", json!({"text": "explain the parser"})).unwrap();
    saved
        .append(
            "assistant",
            json!({ "msg": airlock::ir::Msg::assistant_text("It uses a recursive descent pass.").to_value() }),
        )
        .unwrap();

    // REPL /resume prints the saved conversation and bare /resume lists previews.
    let mut child = airlock_cli(root.path())
        .args(["--new", "repl"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "/resume\n/resume saved-chat\n/quit").unwrap();
    drop(stdin);
    let repl_out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&repl_out.stdout);
    let stderr = String::from_utf8_lossy(&repl_out.stderr);
    assert!(repl_out.status.success(), "{stderr}");
    assert!(stdout.contains("saved-chat") && stdout.contains("explain the parser"), "{stdout}");
    assert!(stdout.contains("resumed saved-chat"), "{stdout}");
    assert!(stdout.contains("You: explain the parser"), "{stdout}");
    assert!(stdout.contains("Airlock: It uses a recursive descent pass."), "{stdout}");

    // Non-TTY `airlock resume <id>` without a prompt prints the past conversation.
    let cli_out = airlock_cli(root.path())
        .args(["resume", "saved-chat"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(cli_out.status.success(), "{}", String::from_utf8_lossy(&cli_out.stderr));
    let cli_stdout = String::from_utf8_lossy(&cli_out.stdout);
    assert!(cli_stdout.contains("You: explain the parser"), "{cli_stdout}");
    assert!(cli_stdout.contains("Airlock: It uses a recursive descent pass."), "{cli_stdout}");
}
