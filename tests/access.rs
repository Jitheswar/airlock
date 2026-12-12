use std::io::Write;
use std::process::{Command, Stdio};

fn cli(root: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_airlock"));
    cmd.current_dir(root)
        .env_remove("AIRLOCK_BOUNDARY")
        .env_remove("AIRLOCK_HITL")
        .env_remove("AIRLOCK_ROOT");
    cmd
}

#[test]
fn tool_results_and_spills_never_echo_known_credentials() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let marker = "synthetic-marker-123456";
    std::fs::write(
        root.join("config.txt"),
        format!("note: {marker}\napi_key=hidden-value\nok"),
    )
    .unwrap();
    let code = r#"
        const path = "config.txt";
        const file = await tools.fs.read({path});
        if (file.content.includes("synthetic") || file.content.includes("hidden")) throw Error("raw read");
        text(file.content);
        text((await tools.fs.read({path, max_bytes: 14})).content);
        text(JSON.stringify(await tools.fs.grep({path, pattern:"note"})));
        try { await tools.fs.edit({path, search:"nothing", replace:"x"}); }
        catch(e) { text(JSON.stringify(e.details)); }
        store("task", {password:"opaque-passphrase", value:"synthetic-marker-123456"});
        text(JSON.stringify(load("task")));
        setPlan("synthetic-marker-123456");
        tools.fs.write({path:"skip",content:"sensitive-orphan"});
        text("synthetic-marker-123456" + "x".repeat(20000));
        throw Error("problem: synthetic-marker-123456");
    "#;
    let output = cli(root)
        .env("EXAMPLE_ACCESS_TOKEN", marker)
        .args(["exec", code])
        .output()
        .unwrap();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["error"]["message"], "problem: [REDACTED]");
    let text = result.to_string();
    assert!(text.contains("[spilled:") && text.contains("note:") && text.contains("ok"));
    let check = |bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes);
        for fragment in [
            "synthetic",
            "hidden-value",
            "opaque-passphrase",
            "sensitive-orphan",
        ] {
            assert!(!text.contains(fragment), "leaked {fragment}");
        }
    };
    check(&output.stdout);
    check(&output.stderr);
    let session = std::fs::read_dir(root.join(".airlock/sessions"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut scanned = 0;
    for item in std::fs::read_dir(session.join("kv")).unwrap() {
        check(&std::fs::read(item.unwrap().path()).unwrap());
        scanned += 1;
    }
    assert!(scanned >= 2);
}

#[cfg(unix)]
#[test]
fn subprocess_drops_secret_environment_and_keeps_normal_variables() {
    let temp = tempfile::tempdir().unwrap();
    let output = cli(temp.path())
        .env("EXAMPLE_ACCESS_TOKEN", "synthetic-token")
        .env("NORMAL_FIXTURE", "visible")
        .args(["--boundary", "external", "exec",
            r#"text((await tools.sh.run('echo "$EXAMPLE_ACCESS_TOKEN:$NORMAL_FIXTURE"')).stdout.trim())"#])
        .output().unwrap();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["texts"], serde_json::json!([":visible"]));
}

#[test]
fn full_access_is_explicit_and_does_not_change_the_next_run() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("project");
    std::fs::create_dir(&root).unwrap();
    let code = r#"
        const path="../outside/sample.txt";
        await tools.fs.write({path,content:"first"});
        await tools.fs.edit({path,search:"first",replace:"second"});
        text((await tools.fs.read({path})).content);
        const r=await tools.sh.run({cmd:"echo connected",network:true});
        text(r.stdout.trim());
        text(String((await tools.sh.run({cmd:"echo local"})).network_jailed));
    "#;
    let result = cli(&root)
        .args(["exec", code, "--full-access"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("FULL ACCESS"));
    let ledger: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        ledger["texts"],
        serde_json::json!(["second", "connected", "false"])
    );
    let file = temp.path().join("outside/sample.txt");
    assert_eq!(std::fs::read_to_string(file).unwrap(), "second");
    let result = cli(&root)
        .args([
            "exec",
            "await tools.fs.read({path:'../outside/sample.txt'})",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("blocked"));
    assert!(!cli(&root)
        .args(["--boundary", "host", "--full-access", "exec", "text(1)"])
        .status()
        .unwrap()
        .success());
}

#[test]
fn repl_can_enable_then_revoke_full_access() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join(".env"), "fixture").unwrap();
    let mut child = cli(temp.path())
        .arg("repl")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let code="/exec try { text((await tools.fs.read({path:'.env'})).content) } catch (e) { text(e.code) }";
    writeln!(
        child.stdin.take().unwrap(),
        "{code}\n/access full\n{code}\n/access host\n{code}"
    )
    .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert_eq!(
        stdout
            .lines()
            .filter(|s| matches!(*s, "blocked" | "fixture"))
            .collect::<Vec<_>>(),
        ["blocked", "fixture", "blocked"]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn offline_shell_sees_project_but_not_host_files_or_session_state() {
    let workspace = tempfile::tempdir().unwrap();
    let sibling = tempfile::tempdir().unwrap();
    let target = sibling.path().join("hello.txt");
    std::fs::write(&target, "private").unwrap();
    std::fs::write(workspace.path().join("hello.txt"), "project").unwrap();
    std::fs::write(workspace.path().join(".env"), "private").unwrap();
    std::fs::create_dir(workspace.path().join(".airlock")).unwrap();
    std::fs::write(workspace.path().join(".airlock/private"), "private").unwrap();
    let cmd = format!(
        r#"test -z "$TEST_HOST_VALUE" || exit 21
           test ! -r "$HOME/hello.txt" || exit 22
           test ! -r '{}' || exit 23
           test ! -r .airlock/private || exit 24
           if cat .env | grep -q private; then exit 25; fi
           cat hello.txt && printf ok > changed"#,
        target.to_string_lossy().replace('\'', "'\\''")
    );
    let code = format!(
        "text(JSON.stringify(await tools.sh.run({})))",
        serde_json::to_string(&cmd).unwrap()
    );
    let result = cli(workspace.path())
        .env("HOME", sibling.path())
        .env("TEST_HOST_VALUE", "private")
        .args(["exec", &code])
        .output()
        .unwrap();
    let data: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let changed = workspace.path().join("changed");
    if !result.status.success() {
        // Restricted CI runners may forbid namespaces. Never fall back to
        // an unrestricted command in that case.
        assert_eq!(data["error"]["code"], "network_isolation", "{result:?}");
        assert!(!changed.exists());
        return;
    }
    let out: serde_json::Value = serde_json::from_str(data["texts"][0].as_str().unwrap()).unwrap();
    assert_eq!(out["exit_code"], 0, "{out}");
    assert_eq!(out["stdout"], "project");
    assert_eq!(std::fs::read_to_string(changed).unwrap(), "ok");
    assert_eq!(std::fs::read_to_string(target).unwrap(), "private");
}
