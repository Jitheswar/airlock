use crate::kv::SessionStore;
use crate::security::Boundary;
use crate::session::events_to_history;
use crate::{TResult, ToolError};
use serde_json::json;
use std::io::{Seek as _, Write as _};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

pub const CLI: &str = "claude";

/// Subscription turns must not silently bill an inherited API credential.
pub fn command() -> Command {
    let mut cmd = Command::new(CLI);
    for name in [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_BASE_URL",
        "CLAUDE_CODE_USE_BEDROCK",
        "CLAUDE_CODE_USE_VERTEX",
        "CLAUDE_CODE_USE_FOUNDRY",
    ] {
        cmd.env_remove(name);
    }
    cmd
}

pub fn turn(
    workspace: &Path,
    session: &SessionStore,
    prompt: &str,
    hitl: &str,
    boundary: Boundary,
    deadline: Duration,
    model: Option<&str>,
) -> TResult<String> {
    let error = |e: std::io::Error| ToolError::new("bridge", e.to_string());
    let _run = session.lock_run()?;
    let history = session.read_all()?;
    let mut context = String::new();
    for msg in events_to_history(&history) {
        let role = match msg.role {
            crate::ir::Role::User => "User",
            crate::ir::Role::Assistant => "Assistant",
            _ => continue,
        };
        let text = msg.text_only();
        if !text.trim().is_empty() {
            context.push_str(&format!(
                "{role}: {}\n",
                crate::tools::truncate(&text, 2000)
            ));
        }
    }
    let tail: String = context
        .chars()
        .skip(context.chars().count().saturating_sub(12_000))
        .collect();
    let mut input = tempfile::tempfile().map_err(error)?;
    write!(
        input,
        "Conversation so far:\n{tail}\nUser request:\n{prompt}"
    )
    .map_err(error)?;
    input.rewind().map_err(error)?;

    let exe = std::env::current_exe().map_err(error)?;
    let temporary = tempfile::tempdir().map_err(error)?;
    let config = temporary.path().join("mcp.json");
    let workspace_path = workspace.to_string_lossy();
    let mut args = vec!["__mcp-serve", "--root", &workspace_path, "--session", &session.id,
        "--hitl", if hitl == "prompt" { "deny" } else { hitl }];
    args.extend_from_slice(boundary.child_args());
    let cfg = json!({"mcpServers": {"airlock": {"command": exe, "args": args}}});
    std::fs::write(&config, cfg.to_string()).map_err(error)?;

    let turn = history
        .iter()
        .filter_map(|e| e.data["turn"].as_u64())
        .max()
        .map_or(0, |n| n.saturating_add(1));
    crate::session::git_snapshot(workspace, session, turn)?;
    session.append("user", json!({"text": prompt}))?;
    let mut command = command();
    command.current_dir(temporary.path()).stdin(input)
        .args(["--print", "--no-session-persistence", "--no-chrome", "--disable-slash-commands",
               "--setting-sources", "", "--settings", r#"{"disableAllHooks":true}"#,
               "--strict-mcp-config", "--mcp-config"]).arg(config)
        .args(["--tools", "", "--permission-mode", "dontAsk", "--allowedTools", "mcp__airlock__exec",
               "--system-prompt", "Use the airlock MCP exec tool for workspace operations. Supply ES2023 JavaScript in its code argument. Call tools through await tools.<namespace>.<name>(args). Use text() to return observations."]);
    if let Some(model) = model {
        command.args(["--model", model]);
    }
    let out = match crate::process::run(command, deadline) {
        Ok(out) if out.code == 0 => out,
        Ok(out) => {
            let diagnostic = if out.stderr.trim().is_empty() {
                &out.stdout
            } else {
                &out.stderr
            };
            let message = format!(
                "{CLI} exited with code {}: {}",
                out.code,
                crate::tools::truncate(diagnostic.trim(), 500)
            );
            session.append("bridge_error", json!({"message": message}))?;
            return Err(ToolError::new("bridge", message));
        }
        Err(e) => {
            session.append("bridge_error", json!({"message": e.to_string()}))?;
            return Err(ToolError::new(
                "bridge",
                format!("could not run {CLI}: {e}"),
            ));
        }
    };
    let reply = out.stdout.trim();
    if reply.is_empty() {
        return Err(ToolError::new(
            "bridge",
            format!(
                "{CLI} returned an empty reply: {}",
                crate::tools::truncate(out.stderr.trim(), 500)
            ),
        ));
    }
    session.append(
        "assistant",
        json!({"msg": crate::ir::Msg::assistant_text(reply).to_value()}),
    )?;
    Ok(reply.into())
}
