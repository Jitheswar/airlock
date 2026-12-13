//! Autonomous multi-round goal execution loop (`/goal` and `airlock goal`).
//!
//! Runs bounded agent rounds via [`Runner`], preserves conversation continuity,
//! enforces optional `--check` verification before accepting completion, and
//! stops on explicit completion/block markers, cancellation, max rounds, or
//! diminishing returns (two consecutive no-op rounds).

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::kv::{Event, SessionStore, content_hash};
use crate::session::{Runner, TurnNotice, TurnObserver};
use crate::tools::run_git;
use crate::usage_limit::UsageLimit;

/// Marker emitted by the model when the goal and any required checks pass.
pub const GOAL_COMPLETE: &str = "<!-- GOAL_COMPLETE -->";
/// Marker emitted by the model when external blockers prevent completion.
pub const GOAL_BLOCKED: &str = "<!-- GOAL_BLOCKED -->";

pub const DEFAULT_MAX_ROUNDS: usize = 8;
pub const DEFAULT_TURNS_PER_ROUND: usize = 25;
const MAX_CHECK_OUTPUT_CHARS: usize = 4_000;
const STALL_ROUND_LIMIT: usize = 2;

/// Configuration parsed from `/goal ...` or `airlock goal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalConfig {
    pub objective: String,
    pub max_rounds: usize,
    pub turns_per_round: usize,
    pub check_cmd: Option<String>,
}

impl GoalConfig {
    /// Constructs a goal configuration with sensible default round budgets.
    pub fn new(objective: impl Into<String>) -> Self {
        Self {
            objective: objective.into(),
            max_rounds: DEFAULT_MAX_ROUNDS,
            turns_per_round: DEFAULT_TURNS_PER_ROUND,
            check_cmd: None,
        }
    }
}

/// Terminal or active status of a `/goal` execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalState {
    Running,
    Completed,
    Blocked,
    Stalled,
    MaxRoundsReached,
    Cancelled,
}

impl GoalState {
    /// Returns a concise human/JSON label for the state.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Blocked => "blocked",
            Self::Stalled => "stalled",
            Self::MaxRoundsReached => "max_rounds_reached",
            Self::Cancelled => "cancelled",
        }
    }
}

impl fmt::Display for GoalState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Final outcome returned by [`run_goal`] and recorded into session telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalSummary {
    pub state: GoalState,
    pub rounds_used: usize,
    pub max_rounds: usize,
    pub last_reply: String,
    pub check_passed: Option<bool>,
    pub check_output: Option<String>,
    pub reason: String,
}

/// Parses `/goal [--max-rounds N] [--turns-per-round N] [--check CMD] <objective>`.
pub fn parse_goal_args(raw: &str) -> Result<GoalConfig, String> {
    let tokens = split_shell_words(raw)?;
    let mut cfg = GoalConfig::new("");
    let mut objective_parts = Vec::new();
    let mut literal_rest = false;
    let mut i = 0;

    while i < tokens.len() {
        let tok = &tokens[i];
        if literal_rest {
            objective_parts.push(tok.clone());
            i += 1;
            continue;
        }
        if tok == "--" {
            literal_rest = true;
            i += 1;
            continue;
        }
        if let Some(val) = tok.strip_prefix("--max-rounds=") {
            cfg.max_rounds = parse_positive_usize("--max-rounds", val)?;
            i += 1;
            continue;
        }
        if tok == "--max-rounds" {
            let val = tokens
                .get(i + 1)
                .ok_or_else(|| "--max-rounds requires a positive integer".to_owned())?;
            cfg.max_rounds = parse_positive_usize("--max-rounds", val)?;
            i += 2;
            continue;
        }
        if let Some(val) = tok.strip_prefix("--turns-per-round=") {
            cfg.turns_per_round = parse_positive_usize("--turns-per-round", val)?;
            i += 1;
            continue;
        }
        if tok == "--turns-per-round" {
            let val = tokens
                .get(i + 1)
                .ok_or_else(|| "--turns-per-round requires a positive integer".to_owned())?;
            cfg.turns_per_round = parse_positive_usize("--turns-per-round", val)?;
            i += 2;
            continue;
        }
        if let Some(val) = tok.strip_prefix("--check=") {
            cfg.check_cmd = Some(require_non_empty("--check", val)?);
            i += 1;
            continue;
        }
        if tok == "--check" {
            let val = tokens
                .get(i + 1)
                .ok_or_else(|| "--check requires a command string".to_owned())?;
            cfg.check_cmd = Some(require_non_empty("--check", val)?);
            i += 2;
            continue;
        }
        if tok.starts_with("--") {
            return Err(format!("unknown /goal flag: {tok}"));
        }
        objective_parts.push(tok.clone());
        i += 1;
    }

    let objective = objective_parts.join(" ").trim().to_owned();
    if objective.is_empty() {
        return Err(
            "usage: /goal [--max-rounds N] [--turns-per-round N] [--check CMD] <objective>"
                .to_owned(),
        );
    }
    cfg.objective = objective;
    Ok(cfg)
}

fn parse_positive_usize(flag: &str, raw: &str) -> Result<usize, String> {
    let n: usize = raw
        .trim()
        .parse()
        .map_err(|_| format!("{flag} expects a positive integer, got {raw:?}"))?;
    if n == 0 {
        return Err(format!("{flag} must be at least 1"));
    }
    Ok(n)
}

fn require_non_empty(flag: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{flag} command cannot be empty"));
    }
    Ok(trimmed.to_owned())
}

fn split_shell_words(input: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    current.push(c);
                }
            }
            Some('"') => match c {
                '"' => quote = None,
                '\\' => {
                    if let Some(&next) = chars.peek() {
                        if matches!(next, '"' | '\\' | '$' | '`') {
                            current.push(chars.next().unwrap_or(next));
                        } else {
                            current.push(c);
                        }
                    } else {
                        return Err("unterminated escape sequence in /goal arguments".to_owned());
                    }
                }
                _ => current.push(c),
            },
            None => match c {
                c if c.is_whitespace() => {
                    if in_token {
                        words.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                '\'' | '"' => {
                    quote = Some(c);
                    in_token = true;
                }
                '\\' => {
                    let next = chars
                        .next()
                        .ok_or_else(|| "unterminated escape sequence in /goal arguments".to_owned())?;
                    current.push(next);
                    in_token = true;
                }
                _ => {
                    current.push(c);
                    in_token = true;
                }
            },
            Some(_) => unreachable!(),
        }
    }

    if quote.is_some() {
        return Err("unterminated quote in /goal arguments".to_owned());
    }
    if in_token {
        words.push(current);
    }
    Ok(words)
}

/// Runs an autonomous multi-round goal loop on top of `runner`.
pub fn run_goal(
    runner: &Runner,
    cfg: &GoalConfig,
    observer: Option<&TurnObserver>,
    stream: bool,
    wait: Option<&dyn Fn(UsageLimit) -> bool>,
) -> Result<GoalSummary, String> {
    let objective = cfg.objective.trim();
    if objective.is_empty() {
        return Err("goal objective cannot be empty".to_owned());
    }
    let max_rounds = cfg.max_rounds.max(1);

    let _ = runner.store.append(
        "goal_start",
        json!({
            "objective": objective,
            "max_rounds": max_rounds,
            "turns_per_round": cfg.turns_per_round,
            "check_cmd": cfg.check_cmd,
        }),
    );

    let mut last_reply = String::new();
    let mut last_check_passed: Option<bool> = None;
    let mut last_check_output: Option<String> = None;
    let mut last_hit_budget = false;
    let mut stall_rounds = 0usize;

    for round in 1..=max_rounds {
        if runner.broker.cancellation().is_cancelled() {
            return finish_goal(
                &runner.store,
                GoalSummary {
                    state: GoalState::Cancelled,
                    rounds_used: round - 1,
                    max_rounds,
                    last_reply,
                    check_passed: last_check_passed,
                    check_output: last_check_output,
                    reason: "goal stopped by user".to_owned(),
                },
            );
        }

        notify_progress(
            observer,
            round,
            max_rounds,
            format!("Round {round}/{max_rounds}"),
        );

        let prompt = build_round_prompt(
            objective,
            round,
            max_rounds,
            cfg.check_cmd.as_deref(),
            last_check_passed,
            last_check_output.as_deref(),
            last_hit_budget,
        );

        let before_events = runner.store.read_all().map(|v| v.len()).unwrap_or(0);
        let before_fp = workspace_fingerprint(&runner.root);

        let mut round_hit_budget = false;
        match runner.run_prompt_with_wait(&prompt, observer.cloned(), stream, wait) {
            Ok(reply) => {
                last_reply = reply;
            }
            Err(err) if err.code == "cancelled" => {
                return finish_goal(
                    &runner.store,
                    GoalSummary {
                        state: GoalState::Cancelled,
                        rounds_used: round,
                        max_rounds,
                        last_reply,
                        check_passed: last_check_passed,
                        check_output: last_check_output,
                        reason: "goal stopped by user".to_owned(),
                    },
                );
            }
            Err(err)
                if matches!(
                    err.code.as_str(),
                    "turn_limit" | "deadline" | "output_truncated"
                ) =>
            {
                round_hit_budget = true;
                if !err.message.trim().is_empty() {
                    last_reply = err.message;
                }
            }
            Err(err) => {
                let _ = finish_goal(
                    &runner.store,
                    GoalSummary {
                        state: GoalState::Blocked,
                        rounds_used: round,
                        max_rounds,
                        last_reply,
                        check_passed: last_check_passed,
                        check_output: last_check_output,
                        reason: err.to_string(),
                    },
                );
                return Err(err.to_string());
            }
        }

        if runner.broker.cancellation().is_cancelled()
            || ended_with_cancel(&runner.store, before_events)
        {
            return finish_goal(
                &runner.store,
                GoalSummary {
                    state: GoalState::Cancelled,
                    rounds_used: round,
                    max_rounds,
                    last_reply,
                    check_passed: last_check_passed,
                    check_output: last_check_output,
                    reason: "goal stopped by user".to_owned(),
                },
            );
        }

        if ended_with_clarify(&runner.store, before_events) {
            return finish_goal(
                &runner.store,
                GoalSummary {
                    state: GoalState::Blocked,
                    rounds_used: round,
                    max_rounds,
                    last_reply,
                    check_passed: last_check_passed,
                    check_output: last_check_output,
                    reason: "clarification requested from user".to_owned(),
                },
            );
        }

        if has_blocked_marker(&last_reply) && !has_complete_marker(&last_reply) {
            return finish_goal(
                &runner.store,
                GoalSummary {
                    state: GoalState::Blocked,
                    rounds_used: round,
                    max_rounds,
                    last_reply,
                    check_passed: last_check_passed,
                    check_output: last_check_output,
                    reason: format!("agent signaled {GOAL_BLOCKED}"),
                },
            );
        }

        if has_complete_marker(&last_reply) {
            if let Some(cmd) = cfg.check_cmd.as_deref() {
                notify_progress(
                    observer,
                    round,
                    max_rounds,
                    format!("Round {round}/{max_rounds} · verifying"),
                );
                let (passed, output) = run_verification_check(runner, cmd);
                last_check_passed = Some(passed);
                last_check_output = Some(output);
                if passed {
                    return finish_goal(
                        &runner.store,
                        GoalSummary {
                            state: GoalState::Completed,
                            rounds_used: round,
                            max_rounds,
                            last_reply,
                            check_passed: last_check_passed,
                            check_output: last_check_output,
                            reason: "goal completed and verification check passed".to_owned(),
                        },
                    );
                }
            } else {
                return finish_goal(
                    &runner.store,
                    GoalSummary {
                        state: GoalState::Completed,
                        rounds_used: round,
                        max_rounds,
                        last_reply,
                        check_passed: None,
                        check_output: None,
                        reason: "goal completed".to_owned(),
                    },
                );
            }
        }

        last_hit_budget = round_hit_budget || ended_with_budget_limit(&runner.store, before_events);
        let after_fp = workspace_fingerprint(&runner.root);
        let mutating_tool = ran_mutating_tool(&runner.store, before_events);

        if before_fp.is_some() && after_fp == before_fp && !mutating_tool {
            stall_rounds += 1;
            if stall_rounds >= STALL_ROUND_LIMIT {
                return finish_goal(
                    &runner.store,
                    GoalSummary {
                        state: GoalState::Stalled,
                        rounds_used: round,
                        max_rounds,
                        last_reply,
                        check_passed: last_check_passed,
                        check_output: last_check_output,
                        reason: format!(
                            "diminishing returns: {stall_rounds} consecutive rounds with no workspace or mutating tool changes"
                        ),
                    },
                );
            }
        } else {
            stall_rounds = 0;
        }
    }

    finish_goal(
        &runner.store,
        GoalSummary {
            state: GoalState::MaxRoundsReached,
            rounds_used: max_rounds,
            max_rounds,
            last_reply,
            check_passed: last_check_passed,
            check_output: last_check_output,
            reason: format!("reached maximum goal rounds ({max_rounds})"),
        },
    )
}

fn finish_goal(store: &SessionStore, summary: GoalSummary) -> Result<GoalSummary, String> {
    let _ = store.append(
        "goal_end",
        json!({
            "state": summary.state.as_str(),
            "rounds_used": summary.rounds_used,
            "max_rounds": summary.max_rounds,
            "check_passed": summary.check_passed,
            "reason": summary.reason,
        }),
    );
    Ok(summary)
}

fn notify_progress(observer: Option<&TurnObserver>, round: usize, max_rounds: usize, status: String) {
    if let Some(obs) = observer {
        obs(&TurnNotice::GoalProgress {
            round,
            max_rounds,
            status,
        });
    }
}

fn has_complete_marker(reply: &str) -> bool {
    reply.contains(GOAL_COMPLETE) || reply.contains("HANDOFF\n- changed:")
}

fn has_blocked_marker(reply: &str) -> bool {
    reply.contains(GOAL_BLOCKED)
}

fn build_round_prompt(
    objective: &str,
    round: usize,
    max_rounds: usize,
    check_cmd: Option<&str>,
    last_check_passed: Option<bool>,
    last_check_output: Option<&str>,
    last_hit_budget: bool,
) -> String {
    let check_line = check_cmd
        .map(|cmd| format!("Verification command: `{cmd}` (must exit 0 before completion)\n"))
        .unwrap_or_default();

    if round == 1 {
        return format!(
            "Autonomous Goal Mode (round {round}/{max_rounds}).\n\
Objective: {objective}\n\
{check_line}\n\
Work steadily toward the objective, inspect before editing, and verify your changes thoroughly.\n\
Only emit {GOAL_COMPLETE} on its own line once the objective is completely finished and verified.\n\
If you are genuinely blocked by missing credentials, permissions, or ambiguous requirements, explain what is needed and emit {GOAL_BLOCKED}."
        );
    }

    let mut prompt = format!(
        "Autonomous Goal Mode — continue (round {round}/{max_rounds}).\n\
Objective: {objective}\n\
{check_line}"
    );
    if last_check_passed == Some(false) {
        let output = last_check_output.unwrap_or("(no output)");
        prompt.push_str(&format!(
            "\nThe verification gate FAILED after the previous round. Fix the issues before claiming completion:\n```\n{output}\n```\n"
        ));
    } else if last_hit_budget {
        prompt.push_str(
            "\nThe previous round hit its per-round turn or time budget while working. Continue from where you left off without repeating completed work.\n",
        );
    } else {
        prompt.push_str(
            "\nContinue making concrete progress toward the objective, or emit <!-- GOAL_COMPLETE --> once everything is verified (or <!-- GOAL_BLOCKED --> if blocked).\n",
        );
    }
    prompt
}

fn run_verification_check(runner: &Runner, cmd: &str) -> (bool, String) {
    match runner
        .broker
        .call("sh", "run", &json!({ "cmd": cmd, "timeoutMs": 120_000 }))
    {
        Ok(val) => format_check_outcome(&val),
        Err(err) => (false, format!("verification error: {err}")),
    }
}

fn format_check_outcome(val: &Value) -> (bool, String) {
    let exit_code = val
        .get("code")
        .or_else(|| val.get("exitCode"))
        .or_else(|| val.get("exit_code"))
        .and_then(|v| v.as_i64())
        .unwrap_or(-1);
    let stdout = val.get("stdout").and_then(|v| v.as_str()).unwrap_or("");
    let stderr = val.get("stderr").and_then(|v| v.as_str()).unwrap_or("");
    let mut combined = String::new();
    if !stdout.trim().is_empty() {
        combined.push_str(stdout.trim_end());
    }
    if !stderr.trim().is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(stderr.trim_end());
    }
    if combined.is_empty() {
        combined = format!("exit code {exit_code}");
    } else if exit_code != 0 {
        combined = format!("exit code {exit_code}\n{combined}");
    }
    (exit_code == 0, truncate_chars(&combined, MAX_CHECK_OUTPUT_CHARS))
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut end = text.len();
    if let Some((idx, _)) = text.char_indices().nth(max_chars) {
        end = idx;
    }
    if end == text.len() {
        return text.to_owned();
    }
    let mut out = text[..end].to_owned();
    out.push_str("\n...(truncated)");
    out
}

fn workspace_fingerprint(root: &Path) -> Option<String> {
    let inside = run_git(root, &["rev-parse", "--is-inside-work-tree"]).ok()?;
    if inside.trim() != "true" {
        return None;
    }
    let head = run_git(root, &["rev-parse", "HEAD"]).unwrap_or_default();
    let status = run_git(root, &["status", "--porcelain=v1", "-uall"]).unwrap_or_default();
    let diff = run_git(root, &["diff", "HEAD"]).unwrap_or_default();
    let mut untracked = String::new();
    for line in status.lines() {
        if let Some(rel) = line.strip_prefix("?? ") {
            let clean = rel.trim().trim_matches('"');
            let path = root.join(clean);
            if let Ok(bytes) = std::fs::read(&path) {
                untracked.push_str(clean);
                untracked.push(':');
                untracked.push_str(&content_hash(&bytes));
                untracked.push('\n');
            }
        }
    }
    let composite = format!("{head}\n--\n{status}\n--\n{diff}\n--\n{untracked}");
    Some(content_hash(composite.as_bytes()))
}

fn events_since(store: &SessionStore, since_idx: usize) -> Vec<Event> {
    store
        .read_all()
        .map(|events| events.into_iter().skip(since_idx).collect())
        .unwrap_or_default()
}

fn ended_with_budget_limit(store: &SessionStore, since_idx: usize) -> bool {
    events_since(store, since_idx)
        .iter()
        .any(|ev| matches!(ev.kind.as_str(), "turn_limit" | "deadline"))
}

fn ended_with_cancel(store: &SessionStore, since_idx: usize) -> bool {
    events_since(store, since_idx)
        .iter()
        .any(|ev| ev.kind == "cancelled")
}

fn ended_with_clarify(store: &SessionStore, since_idx: usize) -> bool {
    events_since(store, since_idx)
        .iter()
        .any(|ev| ev.kind == "clarify")
}

fn ran_mutating_tool(store: &SessionStore, since_idx: usize) -> bool {
    events_since(store, since_idx).iter().any(|ev| {
        if ev.kind != "tool" {
            return false;
        }
        let result = &ev.data["result"];
        let ledger_wait = result["ledger"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
            .any(|line| line.contains("[JOB_WAIT]"));
        if ledger_wait {
            return false;
        }
        result["calls"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
            .any(|tool| {
                if tool == "agent.wait" || tool.contains("WAIT") {
                    return false;
                }
                matches!(
                    tool,
                    "fs.write" | "fs.edit" | "fs.delete" | "fs.rename" | "sh.run"
                ) || tool.starts_with("mcp.")
            })
    })
}

/// Returns a human-readable summary of the latest `/goal` state recorded in `store`.
pub fn last_goal_status(store: &SessionStore) -> String {
    let Ok(events) = store.read_all() else {
        return "no goal recorded in this session".to_owned();
    };
    let mut start: Option<&Value> = None;
    let mut end: Option<&Value> = None;
    for ev in &events {
        if ev.kind == "goal_start" {
            start = Some(&ev.data);
            end = None;
        } else if ev.kind == "goal_end" {
            end = Some(&ev.data);
        }
    }
    match (start, end) {
        (None, _) => "no goal recorded in this session".to_owned(),
        (Some(s), None) => {
            let obj = s
                .get("objective")
                .and_then(|v| v.as_str())
                .unwrap_or("(unknown)");
            let max = s.get("max_rounds").and_then(|v| v.as_u64()).unwrap_or(0);
            format!("goal running (max {max} rounds): {obj}")
        }
        (Some(s), Some(e)) => {
            let obj = s
                .get("objective")
                .and_then(|v| v.as_str())
                .unwrap_or("(unknown)");
            let state = e
                .get("state")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let used = e.get("rounds_used").and_then(|v| v.as_u64()).unwrap_or(0);
            let max = e.get("max_rounds").and_then(|v| v.as_u64()).unwrap_or(0);
            let reason = e.get("reason").and_then(|v| v.as_str()).unwrap_or("");
            if reason.is_empty() {
                format!("last goal {state} ({used}/{max} rounds): {obj}")
            } else {
                format!("last goal {state} ({used}/{max} rounds, {reason}): {obj}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use tempfile::TempDir;

    use crate::error::TResult;
    use crate::ir::{ProviderCapabilities, WireKind};
    use crate::profiles::{Ablation, Profiles};
    use crate::provider::{Endpoint, HttpTransport, ProviderChain};
    use crate::sandbox::SandboxLimits;
    use crate::security::Boundary;
    use crate::tools::{Approver, Broker};

    struct SeqMock {
        bodies: Mutex<Vec<Value>>,
        prompts: Mutex<Vec<String>>,
    }

    impl SeqMock {
        fn new(bodies: Vec<Value>) -> Arc<Self> {
            Arc::new(Self {
                bodies: Mutex::new(bodies),
                prompts: Mutex::new(Vec::new()),
            })
        }
    }

    impl HttpTransport for SeqMock {
        fn post_json(
            &self,
            _url: &str,
            body: &Value,
            _headers: &[(String, String)],
        ) -> TResult<(u16, Value, String)> {
            if let Some(last_user) = body["messages"]
                .as_array()
                .into_iter()
                .flatten()
                .rev()
                .find(|m| m["role"] == "user")
                .and_then(|m| {
                    m["content"].as_str().map(str::to_owned).or_else(|| {
                        m["content"]
                            .as_array()?
                            .iter()
                            .find_map(|part| part["text"].as_str().map(str::to_owned))
                    })
                })
            {
                self.prompts.lock().unwrap().push(last_user);
            }
            let mut bodies = self.bodies.lock().unwrap();
            let v = if bodies.is_empty() {
                text_response("ok")
            } else {
                bodies.remove(0)
            };
            Ok((200, v.clone(), v.to_string()))
        }
    }

    fn exec_response(code: &str) -> Value {
        json!({
            "choices": [{
                "message": {
                    "content": "",
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "exec",
                            "arguments": serde_json::to_string(&json!({"code": code})).unwrap()
                        }
                    }]
                }
            }]
        })
    }

    fn text_response(s: &str) -> Value {
        json!({"choices": [{"message": {"content": s}}]})
    }

    fn init_git_repo(root: &Path) {
        let out = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .output()
            .expect("git init");
        assert!(out.status.success());
        let _ = std::process::Command::new("git")
            .args(["config", "user.email", "test@example.com"])
            .current_dir(root)
            .output();
        let _ = std::process::Command::new("git")
            .args(["config", "user.name", "Test"])
            .current_dir(root)
            .output();
        std::fs::write(root.join("README.md"), "seed\n").unwrap();
        let _ = std::process::Command::new("git")
            .args(["add", "README.md"])
            .current_dir(root)
            .output();
        let _ = std::process::Command::new("git")
            .args(["commit", "-q", "-m", "init"])
            .current_dir(root)
            .output();
    }

    fn make_runner(root: &Path, mock: Arc<SeqMock>, max_turns: usize) -> Runner {
        let store = SessionStore::create(root).expect("session store");
        let chain = ProviderChain::with_transport(
            vec![Endpoint {
                provider: "mock".into(),
                kind: WireKind::OpenAiCompat,
                base: "http://mock/v1".into(),
                model: "gpt-mock".into(),
                fast_model: None,
                api_key: "k".into(),
                caps: ProviderCapabilities::openai_chat(),
            }],
            mock,
        )
        .with_profiles(Profiles::empty());
        let approver: Approver = Arc::new(|_| true);
        let broker = Broker::new(root.to_path_buf(), approver).with_boundary(Boundary::External);
        let steering = store.steering();
        Runner {
            root: root.to_path_buf(),
            store,
            broker,
            chain,
            limits: SandboxLimits::default(),
            max_turns,
            deadline_ms: 0,
            ablation: Ablation::default(),
            routing: Default::default(),
            steering,
            boundary: Boundary::External,
            policy: Default::default(),
        }
    }

    #[test]
    fn parse_goal_args_handles_flags_quotes_and_defaults() {
        let cfg = parse_goal_args(
            r#"--max-rounds 5 --turns-per-round=12 --check "cargo test --locked" fix the flaky test"#,
        )
        .expect("parse");
        assert_eq!(cfg.max_rounds, 5);
        assert_eq!(cfg.turns_per_round, 12);
        assert_eq!(cfg.check_cmd.as_deref(), Some("cargo test --locked"));
        assert_eq!(cfg.objective, "fix the flaky test");

        let bare = parse_goal_args("harden parser").expect("bare");
        assert_eq!(bare.max_rounds, DEFAULT_MAX_ROUNDS);
        assert_eq!(bare.turns_per_round, DEFAULT_TURNS_PER_ROUND);
        assert_eq!(bare.check_cmd, None);
        assert_eq!(bare.objective, "harden parser");

        assert!(parse_goal_args("").is_err());
        assert!(parse_goal_args("--max-rounds 0 do thing").is_err());
        assert!(parse_goal_args("--unknown-flag do thing").is_err());
        assert!(parse_goal_args("\"unclosed quote").is_err());
    }

    #[test]
    fn run_goal_continues_after_turn_limit_until_complete() {
        let dir = TempDir::new().unwrap();
        init_git_repo(dir.path());

        let mock = SeqMock::new(vec![
            exec_response(
                "await tools.fs.write({path: 'note.txt', content: 'progress'}); text('wrote');",
            ),
            text_response(&format!("All done!\n{GOAL_COMPLETE}")),
        ]);
        let runner = make_runner(dir.path(), mock.clone(), 1);
        let mut cfg = GoalConfig::new("write note.txt");
        cfg.max_rounds = 4;

        let summary = run_goal(&runner, &cfg, None, false, None).expect("goal");
        assert_eq!(summary.state, GoalState::Completed);
        assert_eq!(summary.rounds_used, 2);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("note.txt")).unwrap(),
            "progress"
        );
        let prompts = mock.prompts.lock().unwrap();
        assert_eq!(prompts.len(), 2);
        assert!(prompts[1].contains("continue (round 2/4)"));
    }

    #[test]
    fn run_goal_verification_gate_rejects_failure_then_passes() {
        let dir = TempDir::new().unwrap();
        init_git_repo(dir.path());
        std::fs::write(dir.path().join("flag.txt"), "bad").unwrap();

        let mock = SeqMock::new(vec![
            text_response(&format!("Done early\n{GOAL_COMPLETE}")),
            exec_response(
                "await tools.fs.write({path: 'flag.txt', content: 'ok'}); text('fixed');",
            ),
            text_response(&format!("Verified!\n{GOAL_COMPLETE}")),
        ]);
        let runner = make_runner(dir.path(), mock.clone(), 5);
        let mut cfg = GoalConfig::new("make flag.txt say ok");
        cfg.max_rounds = 4;
        #[cfg(windows)]
        let check = "git grep --no-index -q \"^ok$\" flag.txt";
        #[cfg(not(windows))]
        let check = "grep -qx ok flag.txt";
        cfg.check_cmd = Some(check.to_owned());

        let summary = run_goal(&runner, &cfg, None, false, None).expect("goal");
        assert_eq!(summary.state, GoalState::Completed);
        assert_eq!(summary.rounds_used, 2);
        assert_eq!(summary.check_passed, Some(true));
        let prompts = mock.prompts.lock().unwrap();
        assert!(prompts[1].contains("verification gate FAILED"));
    }

    #[test]
    fn run_goal_stops_on_blocked_marker() {
        let dir = TempDir::new().unwrap();
        let mock = SeqMock::new(vec![text_response(&format!(
            "Need API credentials to continue.\n{GOAL_BLOCKED}"
        ))]);
        let runner = make_runner(dir.path(), mock, 5);
        let cfg = GoalConfig::new("deploy service");

        let summary = run_goal(&runner, &cfg, None, false, None).expect("goal");
        assert_eq!(summary.state, GoalState::Blocked);
        assert_eq!(summary.rounds_used, 1);
        assert!(last_goal_status(&runner.store).contains("blocked"));
    }

    #[test]
    fn run_goal_stops_on_diminishing_returns_after_two_noop_rounds() {
        let dir = TempDir::new().unwrap();
        init_git_repo(dir.path());
        let mock = SeqMock::new(vec![
            text_response("still thinking about options"),
            text_response("still thinking without editing"),
            text_response("should never reach round 3"),
        ]);
        let runner = make_runner(dir.path(), mock, 5);
        let mut cfg = GoalConfig::new("refactor nothing");
        cfg.max_rounds = 5;

        let summary = run_goal(&runner, &cfg, None, false, None).expect("goal");
        assert_eq!(summary.state, GoalState::Stalled);
        assert_eq!(summary.rounds_used, 2);
        assert!(summary.reason.contains("diminishing returns"));
    }

    #[test]
    fn run_goal_stops_cleanly_on_cancellation() {
        let dir = TempDir::new().unwrap();
        let mock = SeqMock::new(vec![text_response("unused")]);
        let runner = make_runner(dir.path(), mock, 5);
        runner.broker.cancellation().cancel();
        let cfg = GoalConfig::new("never starts");

        let summary = run_goal(&runner, &cfg, None, false, None).expect("goal");
        assert_eq!(summary.state, GoalState::Cancelled);
        assert_eq!(summary.rounds_used, 0);
    }
}
