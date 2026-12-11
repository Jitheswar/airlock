use std::process::Command;

#[test]
fn login_lists_subscriptions_before_api_keys() {
    let root = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_airlock"))
        .current_dir(root.path())
        .env("XDG_CONFIG_HOME", root.path())
        .arg("login")
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let list = String::from_utf8(result.stdout).unwrap();
    assert!(list.find("sub:claude").unwrap() < list.find("anthropic").unwrap());
}

#[cfg(unix)]
#[test]
fn subscription_sign_in_and_turn_ignore_api_credentials() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    let root = tempfile::tempdir().unwrap();
    let launcher = root.path().join("claude");
    std::fs::write(
        &launcher,
        r#"#!/bin/sh
test -z "$ANTHROPIC_API_KEY$ANTHROPIC_AUTH_TOKEN$ANTHROPIC_BASE_URL" || exit 11
if test "$*" = 'auth login --claudeai'; then exit 0; fi
test "$1" = --print || exit 12
case "$*" in *"--model opus") ;; *) exit 14 ;; esac
grep -q 'hello fixture' || exit 13
echo 'Subscription reply'
"#,
    )
    .unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_airlock"));
    cmd.current_dir(root.path())
        .env("XDG_CONFIG_HOME", root.path())
        .env(
            "PATH",
            std::env::join_paths(
                std::iter::once(root.path().to_owned())
                    .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
            )
            .unwrap(),
        )
        .env("ANTHROPIC_API_KEY", "fixture")
        .env("ANTHROPIC_AUTH_TOKEN", "fixture")
        .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:1")
        .args(["--provider", "anthropic", "repl"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"/login sub:claude\n/model opus\nhello fixture\n/quit\n")
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(
        String::from_utf8_lossy(&result.stdout).contains("Subscription reply"),
        "{result:?}"
    );
}

#[test]
fn model_presets_and_login_targets_are_distinct() {
    let root = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_airlock"))
        .current_dir(root.path())
        .args(["models", "--all"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let list = String::from_utf8(output.stdout).unwrap();
    assert!(list
        .lines()
        .any(|l| l.split_whitespace().eq(["gpt-5-mini", "openai"])));
    assert!(list
        .lines()
        .any(|l| l.split_whitespace().eq(["opus", "sub:claude"])));
    assert!(!list.contains("API key"));
}
