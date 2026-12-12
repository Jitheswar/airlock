//! Turn known CLI failure events into guidance. Neither stream is safe to
//! echo, even when the CLI labels a field as an error or a diagnostic.
use super::Vendor;
use crate::process::ShellOutput;
use crate::ToolError;
use serde_json::Value;

pub(super) fn explain(
    vendor: Vendor,
    out: &ShellOutput,
    parse_error: Option<ToolError>,
) -> ToolError {
    let cli = vendor.binary();
    let hint = guidance(vendor, &out.stdout).or_else(|| {
        out.stderr
            .lines()
            .any(|s| {
                let s = s.trim_start();
                let s = s.strip_prefix("error: ").unwrap_or(s);
                [
                    "unknown option",
                    "unknown flag",
                    "unexpected argument",
                    "flag provided but not defined",
                    "unrecognized option",
                ]
                .iter()
                .any(|prefix| s.starts_with(prefix))
            })
            .then_some("Unsupported command-line option. Check the CLI version.")
    });
    if out.code == 0 && hint.is_none() {
        if let Some(mut error) = parse_error {
            error.message = format!("{cli}: {}", error.message);
            return error;
        }
    }
    let status = match out.code {
        -1 => "stopped before completing the request".to_owned(),
        0 => "reported an error".to_owned(),
        code => format!("exited with code {code}"),
    };
    if hint == Some(UNAVAILABLE) {
        return ToolError::retry("bridge", format!("{cli} {status}. {UNAVAILABLE}"));
    }
    let hint = hint.unwrap_or("Check your subscription, model and CLI version.");
    ToolError::new("bridge", format!("{cli} {status}. {hint}"))
}

fn guidance(vendor: Vendor, output: &str) -> Option<&'static str> {
    let mut events = output
        .lines()
        .rev()
        .filter(|s| !s.trim().is_empty())
        .filter_map(|s| serde_json::from_str::<Value>(s).ok());
    let last = events.next()?;
    let error = match vendor {
        Vendor::Codex if last["type"] == "turn.failed" => {
            let error = &last["error"];
            let msg = error["message"].as_str().unwrap_or_default();
            if msg.starts_with("Codex ran out of room in the model's context window") {
                return Some(CONTEXT);
            }
            if msg.starts_with("We’re currently experiencing high demand")
                || msg.starts_with("We're currently experiencing high demand")
            {
                return Some(UNAVAILABLE);
            }
            if let Some(status) = msg.strip_prefix("unexpected status ") {
                return match status.split_whitespace().next()? {
                    "401" => Some(LOGIN),
                    "403" | "404" => Some(MODEL),
                    "413" => Some(CONTEXT),
                    "429" | "500" | "502" | "503" | "504" => Some(UNAVAILABLE),
                    _ => None,
                };
            }
            error["code"].as_str().or_else(|| error["type"].as_str())?
        }
        Vendor::Claude if last["type"] == "result" && last["is_error"] == true => {
            if matches!(
                last["subtype"].as_str(),
                Some("error_max_turns" | "error_max_structured_output_retries")
            ) {
                return Some("No structured reply within the turn limit. Try a simpler request.");
            }
            for event in events {
                if event["type"] == "rate_limit_event"
                    && event["rate_limit_info"]["errorCode"] == "credits_required"
                {
                    return Some("Check the billing limits on your account.");
                }
                if event["type"] == "assistant" {
                    if let Some(hint) = classify(event["error"].as_str().unwrap_or_default()) {
                        return Some(hint);
                    }
                }
            }
            return None;
        }
        Vendor::Gemini if last["event"] == "result" && last["result"]["status"] != "SUCCESS" => {
            let error = &last["result"]["error"];
            error["code"].as_str().or_else(|| error.as_str())?
        }
        _ => return None,
    };
    classify(error)
}

const LOGIN: &str = "Authentication failed. Sign in again with airlock login.";
const MODEL: &str = "Check your model name and account access with airlock models.";
const CONTEXT: &str = "Context window exceeded. Shorten the prompt or start a new session.";
const UNAVAILABLE: &str = "Service temporarily unavailable. Try again later.";

fn classify(code: &str) -> Option<&'static str> {
    match code {
        "authentication_failed" | "invalid_api_key" | "UNAUTHENTICATED" => Some(LOGIN),
        "model_not_found" | "access_denied" | "PERMISSION_DENIED" | "NOT_FOUND" => Some(MODEL),
        "context_length_exceeded" | "prompt_too_long" | "CONTEXT_LENGTH_EXCEEDED" => Some(CONTEXT),
        "server_error" | "overloaded" | "UNAVAILABLE" | "DEADLINE_EXCEEDED" => Some(UNAVAILABLE),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_failures_use_fixed_text_and_only_diagnostic_fields() {
        for (vendor, event, hint) in [
            (
                Vendor::Codex,
                r#"{"type":"turn.failed","error":{"message":"unexpected status 401 Unauthorized: private diagnostic"}}"#,
                LOGIN,
            ),
            (
                Vendor::Codex,
                r#"{"type":"turn.failed","error":{"message":"Codex ran out of room in the model's context window. private"}}"#,
                CONTEXT,
            ),
            (
                Vendor::Claude,
                r#"{"type":"assistant","error":"model_not_found","message":"private"}
{"type":"result","is_error":true,"result":"private"}"#,
                MODEL,
            ),
            (
                Vendor::Gemini,
                r#"{"event":"result","result":{"status":"ERROR","error":{"code":"UNAVAILABLE","message":"private"}}}"#,
                UNAVAILABLE,
            ),
        ] {
            assert_eq!(guidance(vendor, event), Some(hint));
            let out = ShellOutput {
                code: 23,
                stdout: event.into(),
                stderr: "private".into(),
            };
            let err = explain(vendor, &out, None);
            assert!(err.message.contains("code 23"));
            assert!(!err.to_value().to_string().contains("private"));
        }
        assert!(guidance(
            Vendor::Claude,
            r#"{"type":"assistant","error":"authentication_failed"}
{"type":"result","is_error":false}"#
        )
        .is_none());
        assert!(guidance(
            Vendor::Codex,
            r#"{"type":"item.completed","error":{"code":"server_error"}}"#
        )
        .is_none());
        let out = ShellOutput {
            code: 2,
            stdout: String::new(),
            stderr: "error: unexpected argument '--private'".into(),
        };
        let err = explain(Vendor::Codex, &out, None);
        assert!(err.message.contains("Unsupported command-line option"));
        assert!(!err.message.contains("private"));
        let retry_out = ShellOutput {
            code: 1,
            stdout: r#"{"type":"turn.failed","error":{"message":"We're currently experiencing high demand"}}"#.into(),
            stderr: String::new(),
        };
        assert!(explain(Vendor::Codex, &retry_out, None).retryable);
    }
}
