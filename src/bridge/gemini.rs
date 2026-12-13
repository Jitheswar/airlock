//! Google Antigravity's headless JSON protocol. Keep global agents, hooks,
//! tools and MCP servers out of the Airlock-specific CLI profile.
use super::{io_error, parse_action, INSTRUCTIONS, SCHEMA};
use crate::provider::{reported_model, Completion, Usage, Vault};
use crate::{TResult, ToolError};
use serde_json::{json, Value};
use std::io::Write;
use std::process::Command;

pub(super) fn configure(cmd: &mut Command) -> TResult<()> {
    let home = Vault::default_dir().join("antigravity");
    if !home.is_absolute() {
        return Err(ToolError::new(
            "auth",
            "Gemini requires an absolute config directory",
        ));
    }
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(&home).map_err(io_error)?;
    cmd.env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("GEMINI_HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_STATE_HOME", home.join(".local/state"));
    Ok(())
}

/// Antigravity publishes an ID per reasoning variant. Keep the model
/// picker independent of the effort control and resolve both together.
pub(super) fn model_id(model: &str, level: Option<crate::ir::Effort>) -> String {
    const FAMILIES: &[&str] = &["gemini-4-neon", "gemini-4-hydrogen", "gemini-4-carbon"];
    for family in FAMILIES {
        if model == *family {
            return level.map_or_else(|| model.to_owned(), |e| format!("{family}-{}", e.as_str()));
        }
        if let Some(variant) = model
            .strip_prefix(family)
            .and_then(|suffix| suffix.strip_prefix('-'))
        {
            if let (Some(requested), Some(_)) = (level, crate::ir::Effort::parse(variant)) {
                return format!("{family}-{}", requested.as_str());
            }
        }
    }
    if model.starts_with("gemini-") {
        if let (Some(requested), Some((prefix, variant))) = (level, model.rsplit_once('-')) {
            if crate::ir::Effort::parse(variant).is_some() {
                return format!("{prefix}-{}", requested.as_str());
            }
        }
    }
    model.to_owned()
}

pub(super) fn inference(cmd: &mut Command) {
    // These are per-invocation restrictions even in Airlock full access.
    // Only the Airlock broker can grant extra capabilities to an exec.
    let settings = json!({
        "toolPermission": "strict",
        "permissions": {"deny": [
            "read_file(*)", "write_file(*)", "command(*)", "unsandboxed(*)",
            "read_url(*)", "execute_url(*)", "download_url(*)", "mcp(*)"
        ]}
    });
    cmd.args([
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
        "--disable-slash-commands",
        "--json-schema",
        SCHEMA,
        "--settings",
    ])
    .arg(settings.to_string());
}

pub(super) fn write_input(mut writer: impl Write, transcript: &str) -> std::io::Result<()> {
    let msg = json!({"event":"user","message":{"content":format!("{INSTRUCTIONS}\n{transcript}")}});
    writeln!(writer, "{msg}")
}

pub(super) fn parse(output: &str) -> TResult<Completion> {
    let invalid = || ToolError::new("provider_parse", "expected one successful Gemini result");
    let mut result = None;
    let mut model = None;
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        let event: Value = serde_json::from_str(line).map_err(|_| invalid())?;
        if result.is_some() {
            return Err(invalid());
        }
        match event["event"].as_str() {
            Some("init") if event["init"]["permission_mode"] != "always-proceed" => {
                model = reported_model("gemini", &event["init"]);
            }
            Some("step_update") => {
                let step = &event["step_update"];
                if step["step_type"] == "tool" || !step["subagent_info"].is_null() {
                    return Err(ToolError::new(
                        "bridge",
                        "Gemini attempted a native tool outside Airlock",
                    ));
                }
            }
            Some("result") if event["result"]["status"] == "SUCCESS" => {
                let msg = &event["result"];
                result = Some(Completion {
                    message: parse_action(&msg["structured_output"])?,
                    usage: usage(&msg["usage"]),
                    estimated_cost: None,
                    failover: vec![],
                    truncated: false,
                    model: reported_model("gemini", msg).or_else(|| model.take()).unwrap_or_default(),
                    effort: None,
                    speed: Default::default(),
                });
            }
            _ => return Err(invalid()),
        }
    }
    result.ok_or_else(invalid)
}

fn usage(data: &Value) -> Option<Usage> {
    let input_tokens = data["input_tokens"].as_u64()?;
    Some(Usage {
        input_tokens,
        output_tokens: data["output_tokens"]
            .as_u64()?
            .saturating_add(data["thinking_tokens"].as_u64().unwrap_or(0)),
        cached_tokens: data["cache_read_tokens"]
            .as_u64()
            .map(|n| n.min(input_tokens)),
        cache_write_tokens: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const RESULT: &str = r#"{"event":"result","result":{"status":"SUCCESS","structured_output":{"action":"reply","content":"ok"},"usage":{"input_tokens":120,"cache_read_tokens":36,"output_tokens":20,"thinking_tokens":50}}}"#;

    #[test]
    fn only_use_model_ids_from_provider_metadata() {
        let stream = |id| format!(r#"{{"event":"init","init":{{"model":"{id}"}}}}
{RESULT}"#);
        assert_eq!(parse(&stream("gemini-4-neon")).unwrap().model, "gemini-4-neon");
        assert!(parse(&stream("https://host/key")).unwrap().model.is_empty());
        assert!(parse(RESULT).unwrap().model.is_empty());
    }

    #[test]
    fn effort_and_explicit_variants_never_conflict() {
        use crate::ir::Effort;
        assert_eq!(model_id("gemini-4-neon", None), "gemini-4-neon");
        assert_eq!(
            model_id("gemini-4-carbon-high", None),
            "gemini-4-carbon-high"
        );
        assert_eq!(
            model_id("gemini-4-neon-medium", Some(Effort::XHigh)),
            "gemini-4-neon-xhigh"
        );
        assert_eq!(model_id("custom-model", None), "custom-model");
    }

    #[test]
    fn require_one_terminal_result_and_reject_native_actions() {
        let response = parse(RESULT).unwrap();
        let usage = response.usage.unwrap();
        assert_eq!(usage.output_tokens, 70);
        assert_eq!(usage.cached_tokens, Some(36));
        for prefix in [
            RESULT,
            r#"{"event":"init","init":{"permission_mode":"always-proceed"}}"#,
            r#"{"event":"step_update","step_update":{"step_type":"tool"}}"#,
            r#"{"event":"step_update","step_update":{"subagent_info":{}}}"#,
            "invalid",
        ] {
            assert!(parse(&format!("{prefix}\n{RESULT}")).is_err());
        }
        assert!(parse(&RESULT.replace("SUCCESS", "ERROR")).is_err());
    }
}
