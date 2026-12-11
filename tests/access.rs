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
