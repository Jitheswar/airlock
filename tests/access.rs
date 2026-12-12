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
