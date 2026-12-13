use std::process::Command;

#[cfg(unix)]
#[test]
fn shell_and_git_drop_provider_secrets_but_keep_project_variables() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    let git = root.path().join("git");
    let probe = r#"test -z "$OPENAI_API_KEY$CLAUDE_CODE_OAUTH_TOKEN$CODEX_ACCESS_TOKEN$AGY_API_KEY$ANTHROPIC_AUTH_TOKEN$GOOGLE_API_KEY" && test "$PROJECT_VAR" = kept"#;
    std::fs::write(
        &git,
        format!("#!/bin/sh\n{probe} || exit 9\necho '## checked'\n"),
    )
    .unwrap();
    std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths([root.path(), std::path::Path::new("/bin")]).unwrap();
    let code = format!(
        "text((await tools.sh.run({{cmd:{}}})).exit_code); text((await tools.git.status({{}})).branch)",
        serde_json::to_string(probe).unwrap()
    );
    let result = Command::new(env!("CARGO_BIN_EXE_airlock"))
        .current_dir(root.path())
        .env("XDG_CONFIG_HOME", root.path())
        .env("PATH", path)
        .env("PROJECT_VAR", "kept")
        .env("OPENAI_API_KEY", "fixture")
        .env("CLAUDE_CODE_OAUTH_TOKEN", "fixture")
        .env("CODEX_ACCESS_TOKEN", "fixture")
        .env("AGY_API_KEY", "fixture")
        .env("ANTHROPIC_AUTH_TOKEN", "fixture")
        .env("GOOGLE_API_KEY", "fixture")
        .args(["--full-access", "exec", &code])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let ledger: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(ledger["texts"], serde_json::json!(["0", "checked"]));
}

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
    for name in [
        "sub:claude",
        "sub:codex",
        "sub:gemini",
        "ChatGPT subscription",
        "Gemini subscription",
    ] {
        assert!(list.find(name).unwrap() < list.find("anthropic").unwrap());
    }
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
if test "$*" = 'auth login --claudeai'; then test -z "$DISABLE_AUTO_COMPACT"; exit $?; fi
if test "$*" = 'auth status --json'; then test -z "$DISABLE_AUTO_COMPACT" || exit 18; echo '{"loggedIn":true,"authMethod":"claude.ai"}'; exit 0; fi
test "$1" = --print || exit 12
test "$DISABLE_AUTO_COMPACT" = 1 || exit 19
case "$*" in *"--model opus --effort max") ;; *) exit 14 ;; esac
grep -q 'hello fixture' || exit 13
echo '{"structured_output":{"action":"reply","content":"Subscription reply"}}'
"#,
    )
    .unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_airlock"));
    cmd.current_dir(root.path())
        .env_remove("DISABLE_AUTO_COMPACT")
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
        .write_all(b"/login sub:claude\n/model opus\n/effort max\nhello fixture\n/quit\n")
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
        .env("XDG_CONFIG_HOME", root.path())
        .env("CODEX_HOME", root.path())
        .args(["models", "--all"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let list = String::from_utf8(output.stdout).unwrap();
    assert!(list
        .lines()
        .any(|l| l.split_whitespace().eq(["gpt-6.3-astra", "openai"])));
    assert!(!list.contains("sub:") && !list.contains("API key") && !list.contains("subscription"));
    // The same model can be offered by multiple providers.
    let mut pairs = std::collections::HashSet::new();
    for row in list.lines().skip(1) {
        let mut columns = row.split_whitespace();
        let pair = (columns.next().unwrap(), columns.next().unwrap());
        assert!(pairs.insert(pair), "duplicate model and provider: {row}");
        assert!(columns.next().is_none());
    }
    for (model, provider) in [
        ("gemini-4-neon", "gemini"),
        ("claude-sonnet-5-5", "anthropic"),
        ("MiniMax-M4", "minimax"),
    ] {
        assert!(list
            .lines()
            .any(|l| l.split_whitespace().eq([model, provider])));
    }
}

#[cfg(unix)]
#[test]
fn subscription_exec_obeys_airlock_boundaries_and_records_tools() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    std::fs::create_dir(&project).unwrap();
    std::fs::write(dir.path().join("outside"), "private-123").unwrap();
    let launcher = dir.path().join("claude");
    std::fs::write(&launcher, r#"#!/bin/sh
if [ "$*" = 'auth status --json' ]; then echo '{"loggedIn":true,"authMethod":"claude.ai"}'; exit 0; fi
test "$PWD" != "$WORKSPACE" || exit 11
input=$(cat)
case "$input" in
  *'["tool"'*'private-123'*) echo '{"structured_output":{"action":"reply","content":"full"}}' ;;
  *'["tool"'*'blocked'*) echo '{"structured_output":{"action":"reply","content":"blocked"}}' ;;
  *'["tool"'*) exit 12 ;;
  *) echo '{"structured_output":{"action":"exec","content":"try {text((await tools.fs.read({path:\u0027../outside\u0027})).content)} catch (e) {text(e.code)}"}}' ;;
esac
"#).unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths(
        std::iter::once(dir.path().to_path_buf())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    for (id, full, expected) in [
        ("before", false, "blocked"),
        ("during", true, "full"),
        ("after", false, "blocked"),
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_airlock"));
        cmd.current_dir(&project)
            .env("WORKSPACE", &project)
            .env("PATH", &path)
            .env("XDG_CONFIG_HOME", dir.path())
            .args(["--hitl", "deny"]);
        if full {
            cmd.arg("--full-access");
        }
        let out = cmd
            .args(["bridge", "claude", "check file", "--session", id])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expected);
        let store = airlock::kv::SessionStore::resume(&project, id).unwrap();
        let events = store.read_all().unwrap();
        assert_eq!(events.iter().filter(|e| e.kind == "tool").count(), 1);
        assert_eq!(events.last().unwrap().kind, "completed");
    }
}

#[cfg(unix)]
#[test]
fn api_only_vendor_login_cannot_charge_a_subscription_turn() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let launcher = root.path().join("claude");
    std::fs::write(&launcher, r#"#!/bin/sh
if [ "$*" = 'auth status --json' ]; then echo '{"loggedIn":true,"authMethod":"api_key","email":"private@example.org"}'; exit 0; fi
touch "$CALLED"
exit 42
"#).unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths(
        std::iter::once(root.path().to_path_buf())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let called = root.path().join("called");
    let out = Command::new(env!("CARGO_BIN_EXE_airlock"))
        .current_dir(root.path())
        .env("XDG_CONFIG_HOME", root.path())
        .env("PATH", path)
        .env("CALLED", &called)
        .args(["--provider", "sub:claude", "no charge"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("login sub:claude"), "{out:?}");
    assert!(!error.contains("private@"));
    assert!(!called.exists());
}

#[cfg(unix)]
#[test]
fn subscription_harness_changes_one_invocation_and_keeps_vendor_defaults() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cli = root.join("codex");
    std::fs::write(&cli, r#"#!/bin/sh
if [ "$*" = "login status" ]; then echo 'Logged in using ChatGPT'; exit 0; fi
cat >/dev/null
case "$(cat "$TRACE")" in
  '') printf '%s\n' '{"action":"exec","content":"await tools.harness.request({effort:\"low\"})"}' ;;
  default|high) echo '{"action":"exec","content":"text((await tools.harness.status({})).run.effort)"}' ;;
  *) echo '{"action":"reply","content":"done"}' ;;
esac
case "$*" in
  *'model_reasoning_effort="low"'*) echo low ;;
  *'model_reasoning_effort="high"'*) echo high ;;
  *'model_reasoning_effort='*) echo unexpected ;;
  *) echo default ;;
esac >> "$TRACE"
"#).unwrap();
    std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
    let trace = root.join("calls");
    let path = std::env::join_paths([root, std::path::Path::new("/bin")]).unwrap();
    for (session, flags, initial, second) in [
        ("auto", vec![], "default", "low"),
        ("tier", vec!["--tier", "heavy"], "high", "low"),
        ("pin", vec!["--effort", "high"], "high", "high"),
    ] {
        std::fs::write(&trace, "").unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_airlock"))
            .current_dir(root)
            .env("PATH", &path)
            .env("XDG_CONFIG_HOME", root)
            .env("CODEX_HOME", root)
            .env("TRACE", &trace)
            .env_remove("AIRLOCK_TIER")
            .args(flags)
            .args(["--provider", "sub:codex", "--hitl", "deny", "run", "test", "--session", session])
            .output().unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(std::fs::read_to_string(&trace).unwrap(), format!("{initial}\n{second}\n{initial}\n"), "{session}");
        let store = airlock::kv::SessionStore::resume(root, session).unwrap();
        assert_eq!(store.kv().get("context/t1").unwrap()["texts"][0], second);
    }
}

#[cfg(unix)]
#[test]
fn codex_uses_chatgpt_and_an_isolated_read_only_session() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let launcher = root.path().join("codex");
    std::fs::write(&launcher, r#"#!/bin/sh
set -e
test -z "$OPENAI_API_KEY$CODEX_API_KEY$OPENAI_BASE_URL$ANTHROPIC_API_KEY"
case "$*" in
  login) touch "$SIGNED_IN"; exit 0 ;;
  "login status")
    if [ "$API_ONLY" = 1 ]; then echo 'Logged in using an API key' >&2
    else test -f "$SIGNED_IN"; echo 'Logged in using ChatGPT' >&2; fi
    exit 0 ;;
esac
test "$1" = exec
case "$*" in *"model_post_turn_compact_threshold_percent=0"*) ;; *) exit 23 ;; esac
case "$*" in *"--ignore-user-config"*"--ephemeral"*"--sandbox read-only"*"--json"*"agents.enabled=false"*"features.sleep_tool=false"*"skills.include_instructions=false"*"--output-schema"*"--disable shell_tool"*) ;; *) exit 21 ;; esac
if [ -n "$EXPECTED_EFFORT" ]; then
    case "$*" in *"model_reasoning_effort=\"$EXPECTED_EFFORT\""*) ;; *) exit 24 ;; esac
fi
case "$*" in *"--model gpt-6.3-astra"*) reply="ChatGPT fixture" ;; *"--model"*) exit 22 ;; *) reply="ChatGPT default" ;; esac
test -f response.json
grep -q 'exec' response.json
grep -q 'test subscription'
printf '{"action":"reply","content":"%s"}\n' "$reply"
"#).unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths(
        std::iter::once(root.path().to_path_buf())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let airlock = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_airlock"));
        cmd.current_dir(root.path())
            .env("PATH", &path)
            .env("XDG_CONFIG_HOME", root.path())
            .env("SIGNED_IN", root.path().join("login"))
            .env("OPENAI_API_KEY", "fixture")
            .env("CODEX_API_KEY", "fixture")
            .env("ANTHROPIC_API_KEY", "fixture")
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("OPENAI_BASE_URL", "https://example.invalid");
        cmd
    };
    let signed_in = airlock().args(["login", "sub:codex"]).output().unwrap();
    assert!(signed_in.status.success(), "{signed_in:?}");
    let default = airlock().arg("test subscription").output().unwrap();
    assert!(default.status.success(), "{default:?}");
    assert_eq!(
        String::from_utf8_lossy(&default.stdout).trim(),
        "ChatGPT default"
    );
    for args in [
        [
            "--provider",
            "sub:codex:gpt-6.3-astra",
            "run",
            "test subscription",
        ],
        [
            "run",
            "--provider",
            "sub:codex:gpt-6.3-astra",
            "test subscription",
        ],
    ] {
        let explicit = airlock().args(args).output().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&explicit.stdout).trim(),
            "ChatGPT fixture",
            "{explicit:?}"
        );
    }
    let args = ["--provider", "sub:codex:gpt-6.3-astra", "test subscription"];
    let out = airlock()
        .env("EXPECTED_EFFORT", "low")
        .args(["--effort", "low"])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "ChatGPT fixture"
    );
    let config = root.path().join("custom.toml");
    std::fs::write(
        &config,
        "[models.\"gpt-6.3-astra\"]\ndefault_effort = \"low\"\n",
    )
    .unwrap();
    for (extra, expected) in [
        (vec![], "low"),
        (vec!["--tier", "heavy"], "high"),
        (vec!["--tier", "heavy", "--effort", "medium"], "medium"),
    ] {
        let result = airlock()
            .env("AIRLOCK_CONFIG", &config)
            .env_remove("AIRLOCK_TIER")
            .env("EXPECTED_EFFORT", expected)
            .args(extra)
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
    }
    let rejected = airlock().env("API_ONLY", "1").args(args).output().unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("login sub:codex"));
}

#[cfg(unix)]
#[test]
fn gemini_uses_google_sign_in_and_only_airlock_can_read_the_workspace() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("project");
    std::fs::create_dir(&workspace).unwrap();
    std::fs::write(workspace.join("marker"), "read-via-airlock").unwrap();
    let launcher = dir.path().join("agy");
    std::fs::write(&launcher, r#"#!/bin/sh
set -eu
test -z "${GOOGLE_API_KEY-}${GEMINI_API_KEY-}${GOOGLE_APPLICATION_CREDENTIALS-}${GOOGLE_GENAI_USE_VERTEXAI-}"
test "$HOME" = "$PROFILE"
test "$PWD" != "$WORKSPACE"
case "$*" in
    login) test "${CANCEL-}" != 1; touch "$HOME/signed-in"; exit 0 ;;
    "login --status") test -f "$HOME/signed-in"; exit 0 ;;
esac
case "$*" in *"--input-format stream-json"*"--output-format stream-json"*"--disable-slash-commands"*"--json-schema"*"--settings"*"--model gemini-4-neon-xhigh --effort xhigh"*) ;; *) exit 31 ;; esac
case "$*" in *"--dangerously-skip-permissions"*|*"read the marker"*) exit 32 ;; esac
for deny in 'read_file(*)' 'write_file(*)' 'command(*)' 'mcp(*)' 'read_url(*)'; do
    case "$*" in *"$deny"*) ;; *) exit 33 ;; esac
done
IFS= read -r line
case "$line" in *'"event":"user"'*'"message":{"content":'*'read the marker'*) ;; *) exit 34 ;; esac
if IFS= read -r extra; then exit 35; fi
echo '{"event":"init","init":{"permission_mode":"strict"}}'
case "$line" in
    *read-via-airlock*)
        # A stream of partial events can be larger than the shell output cap.
        i=0
        while [ "$i" -lt 1050 ]; do
            echo '{"event":"step_update","step_update":{"step_type":"agent_response","text_delta":"data"}}'
            i=$((i+1))
        done
        echo '{"event":"result","result":{"status":"SUCCESS","structured_output":{"action":"reply","content":"Gemini fixture"}}}' ;;
    *)
        echo '{"event":"result","result":{"status":"SUCCESS","structured_output":{"action":"exec","content":"text((await tools.fs.read({path:\u0027marker\u0027})).content)"}}}' ;;
esac
"#).unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths(
        std::iter::once(dir.path().to_path_buf())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let airlock = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_airlock"));
        cmd.current_dir(&workspace)
            .env("PATH", &path)
            .env("WORKSPACE", &workspace)
            .env("PROFILE", dir.path().join("airlock/antigravity"))
            .env("XDG_CONFIG_HOME", dir.path())
            .env("GOOGLE_API_KEY", "fixture")
            .env("GEMINI_API_KEY", "fixture")
            .env("GOOGLE_APPLICATION_CREDENTIALS", "unrelated.json")
            .env("GOOGLE_GENAI_USE_VERTEXAI", "true");
        cmd
    };
    let login = ["login", "sub:gemini"];
    let cancelled = airlock().env("CANCEL", "1").args(login).output().unwrap();
    assert!(!cancelled.status.success());
    let args = [
        "--provider",
        "sub:gemini:gemini-4-neon-medium",
        "--effort",
        "xhigh",
        "read the marker",
    ];
    let out = airlock().args(args).output().unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("login sub:gemini"));
    let signed_in = airlock().args(login).output().unwrap();
    assert!(signed_in.status.success(), "{signed_in:?}");
    let out = airlock().args(args).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "Gemini fixture"
    );
}

#[test]
fn unsupported_effort_is_rejected_before_launching_a_provider() {
    let dir = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_airlock"))
        .current_dir(dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .env("PATH", dir.path())
        .args([
            "--provider",
            "sub:gemini:gemini-4-hydrogen-medium",
            "--effort",
            "max",
            "hello",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("auto, low, medium, high, xhigh"),
        "{stderr}"
    );
}

#[test]
fn codex_picker_respects_model_efforts_without_enabling_autonomous_cli_modes() {
    use std::io::Write;
    use std::process::Stdio;
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("models_cache.json"),
        r#"{"models":[
            {"slug":"gpt-6-custom","visibility":"list","supported_reasoning_levels":[
              {"effort":"max"},{"effort":"low"},{"effort":"persistent"},{"effort":"ultra"},{"effort":"low"}
            ]},
            {"slug":"gpt-6-auto","visibility":"list","supported_reasoning_levels":[]},
            {"slug":"gpt-6-legacy","visibility":"list"}
        ]}"#,
    ).unwrap();
    for (model, expected) in [
        ("gpt-6-custom", "auto, low, max"),
        ("gpt-6-auto", "auto"),
        ("gpt-6-legacy", "auto, low, medium, high, xhigh, max"),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_airlock"))
            .current_dir(root.path())
            .env("XDG_CONFIG_HOME", root.path())
            .env("CODEX_HOME", root.path())
            .args(["--provider", &format!("sub:codex:{model}"), "repl"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"/effort\n/quit\n")
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let out = String::from_utf8(output.stdout).unwrap();
        assert_eq!(out.trim(), format!("Effort auto · available {expected}"));
    }
}

#[cfg(unix)]
#[test]
fn explicit_cli_refresh_keeps_only_model_ids_and_levels_and_preserves_good_lists() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    let root = tempfile::tempdir().unwrap();
    for cli in ["codex", "agy"] {
        let path = root.path().join(cli);
        std::fs::write(&path, r#"#!/bin/sh
test -z "$GEMINI_API_KEY$OPENAI_API_KEY$ANTHROPIC_API_KEY" || exit 10
test "$PWD" != "$WORKSPACE" || exit 11
test -z "$FAIL_AUTH" || exit 12
case "$*" in
    "login status") echo 'Logged in using ChatGPT' >&2; exit 0;;
    "login --status") exit 0;;
esac
test -z "$FAIL_FETCH" || { echo account-secret; exit 0; }
case "$*" in
    "debug models") echo '{"identity":"account-secret","models":[{"visibility":"list","slug":"future-codex","base_instructions":"account-secret","supported_reasoning_levels":[{"effort":"low"},{"effort":"high"}]}]}' ;;
    "models") printf 'Fetching available models...\naccount-secret\nGemini (gemini-9-example-low)\ngemini-9-example-high\n';;
    *) exit 13;;
esac
"#).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let airlock = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_airlock"));
        cmd.current_dir(root.path())
            .env("XDG_CONFIG_HOME", root.path())
            .env("WORKSPACE", root.path())
            .env("CODEX_HOME", root.path())
            .env("PATH", root.path())
            .env("OPENAI_API_KEY", "fixture")
            .env("GEMINI_API_KEY", "fixture");
        cmd
    };
    for (vendor, model) in [("codex", "future-codex"), ("gemini", "gemini-9-example")] {
        let args = ["models", "--refresh", vendor];
        let result = airlock().args(args).output().unwrap();
        assert!(result.status.success(), "{result:?}");
        let stdout = String::from_utf8(result.stdout).unwrap();
        assert!(stdout.lines().any(|l| l == model), "{stdout}");
        assert!(!stdout.contains("account-secret"));
        let cache = root
            .path()
            .join("airlock")
            .join(format!("models-{vendor}.json"));
        let valid = std::fs::read_to_string(&cache).unwrap();
        assert!(!valid.contains("account-secret"));
        for fail in ["FAIL_AUTH", "FAIL_FETCH"] {
            let result = airlock().args(args).env(fail, "1").output().unwrap();
            assert!(!result.status.success());
            assert!(!String::from_utf8_lossy(&result.stderr).contains("account-secret"));
            assert_eq!(std::fs::read_to_string(&cache).unwrap(), valid);
        }
        let mut child = airlock()
            .args(["--provider", &format!("sub:{vendor}:{model}"), "repl"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(
            child.stdin.take().unwrap(),
            "/models refresh {vendor}\n/effort\n/quit"
        )
        .unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success(), "{result:?}");
        let stdout = String::from_utf8(result.stdout).unwrap();
        assert!(
            stdout.contains("Updated 1 model ID from")
                && stdout.contains("available auto, low, high"),
            "{stdout}"
        );
    }
}

#[test]
fn model_lists_only_contain_names_for_the_chosen_provider() {
    let root = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_airlock"));
    cmd.current_dir(root.path())
        .env("XDG_CONFIG_HOME", root.path())
        .env("CODEX_HOME", root.path())
        .env("OPENAI_API_KEY", "fixture")
        .env("GEMINI_API_KEY", "fixture")
        .env("ANTHROPIC_API_KEY", "fixture");
    std::fs::write(
        root.path().join("models_cache.json"),
        r#"{"models":[{"slug":"gpt-6-live","visibility":"list"}]}"#,
    )
    .unwrap();
    let airlock = root.path().join("airlock");
    std::fs::create_dir(&airlock).unwrap();
    cmd.arg("models");
    for (provider, expected, prefix) in [
        ("sub:claude", "claude-sonnet-5-5", "claude-"),
        ("sub:codex", "gpt-6-live", "gpt-6-live"),
        ("sub:gemini", "gemini-4-neon", "gemini-"),
        ("anthropic", "claude-sonnet-5-5", "claude-"),
        ("gemini", "gemini-4-hydrogen", "gemini-"),
    ] {
        std::fs::write(airlock.join("active-provider"), provider).unwrap();
        let output = cmd.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let names = String::from_utf8(output.stdout).unwrap();
        assert!(names.lines().any(|name| name == expected), "{names}");
        assert!(
            names.lines().all(|name| {
                let belongs = name.starts_with(prefix)
                    || (provider == "gemini" && name.starts_with("gemma-"));
                belongs && !name.contains(char::is_whitespace) && !name.contains("sub:")
            }),
            "{names}"
        );
    }
}
