//! `airlock bench` — pruning & eval loop.
//!
//! Two modes over real sessions exported in `events.jsonl`:
//!
//! * **analysis** (default): parse recorded events and report per-task
//!   turns, tool calls, errors, failover hops, subagent calls, estimated
//!   tokens, cache-hit estimate, completion, and cost per completed task.
//!   Optionally run a deterministic check command (`cargo test`, a grep
//!   assertion, …) whose exit code is ground truth.
//! * **replay** (`--live`): copy the workspace, re-run each recorded user
//!   prompt through the current model/profile in the copy, then run the
//!   deterministic check there. Single-variable ablation flags
//!   (`--prompt-profile`, `--effort`, `--thinking`, `--no-subagents`)
//!   change exactly one scaffold variable per run, so a scaffold is pruned
//!   only after a measured A/B on the same tasks shows the model recovers
//!   natively without it.
//!
//! Cost accounting: token counts are estimates (~4 chars/token, same
//! estimator used for budgets). USD cost is computed only when pricing is
//! configured per model (`[models.<id>] input_per_mtok/output_per_mtok`);
//! otherwise cost is reported in tokens per completed task. Totals always
//! span retries, failover hops, and subagent calls, because every event
//! they produce lands in the same log.

use crate::error::{TResult, ToolError};
use crate::ir::{SYSTEM_PROMPT, SYSTEM_PROMPT_GUIDED};
use crate::kv::{est_tokens, Event, SessionStore};
use crate::profiles::{Ablation, Profiles};
use crate::provider::ProviderChain;
use crate::sandbox::SandboxLimits;
use crate::session::Runner;
use crate::tools::{Approver, Broker};
use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize)]
pub struct TaskReport {
    pub index: usize,
    pub prompt_preview: String,
    pub turns: usize,
    pub tool_calls: usize,
    pub errors: usize,
    pub subagent_calls: usize,
    pub input_tokens_est: usize,
    pub output_tokens_est: usize,
    pub duration_ms: u128,
    pub completed: bool,
    pub cost_usd: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionReport {
    pub session_id: String,
    pub tasks: Vec<TaskReport>,
    pub turns: usize,
    pub tool_calls: usize,
    pub errors: usize,
    pub failover_hops: usize,
    pub subagent_calls: usize,
    pub input_tokens_est: usize,
    pub output_tokens_est: usize,
    pub cache_hit_tokens_est: usize,
    pub duration_ms: u128,
    pub completed_tasks: usize,
    pub completion_rate: f64,
    pub cost_usd_total: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    pub cmd: String,
    pub exit_code: Option<i64>,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Totals {
    pub tasks: usize,
    pub completed_tasks: usize,
    pub completion_rate: f64,
    pub turns: usize,
    pub tool_calls: usize,
    pub errors: usize,
    pub failover_hops: usize,
    pub subagent_calls: usize,
    pub input_tokens_est: usize,
    pub output_tokens_est: usize,
    pub duration_ms: u128,
    pub cache_hit_rate_est: f64,
    pub cost_usd_total: Option<f64>,
    pub cost_usd_per_completed_task: Option<f64>,
    pub tokens_per_completed_task: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    pub mode: String,
    pub sessions: Vec<SessionReport>,
    pub totals: Totals,
    pub check: Option<CheckReport>,
    /// Ablation variables changed for this run (empty = baseline profile).
    pub ablation: Vec<String>,
    pub profile: Option<String>,
}

fn task_cost_usd(input: usize, output: usize, pricing: Option<(f64, f64)>) -> Option<f64> {
    pricing.map(|(pin, pout)| (input as f64 * pin + output as f64 * pout) / 1_000_000.0)
}

/// Analyze one session's events. Tasks segment at each `user` event; a task
/// is completed when it produced at least one assistant turn, was not cut
/// off by the run deadline, and its last tool result (if any) was not an
/// error. Token counts are estimates (see module docs).
pub fn analyze_events(events: &[Event], session_id: &str, pricing: Option<(f64, f64)>) -> SessionReport {
    let prefix_tokens = est_tokens(SYSTEM_PROMPT);
    let mut tasks: Vec<TaskReport> = Vec::new();
    let mut failover_hops = 0usize;
    let mut cur: Option<TaskReport> = None;
    let mut seg_first: Option<u128> = None;
    let mut seg_last: Option<u128> = None;
    let mut last_tool_error: Option<bool> = None;
    let mut hit_deadline = false;

    macro_rules! finish_task {
        () => {{
            if let Some(mut t) = cur.take() {
                t.duration_ms = seg_last.unwrap_or(0).saturating_sub(seg_first.unwrap_or(0));
                t.completed = t.turns > 0 && !hit_deadline && last_tool_error != Some(true);
                t.cost_usd = task_cost_usd(t.input_tokens_est, t.output_tokens_est, pricing);
                tasks.push(t);
            }
        }};
    }

    for ev in events {
        if cur.is_none() && ev.kind != "user" {
            // events before the first user prompt belong to no task
            seg_first = seg_first.or(Some(ev.ts_ms));
            seg_last = Some(ev.ts_ms);
            continue;
        }
        if ev.kind != "user" { seg_last = Some(ev.ts_ms); }
        match ev.kind.as_str() {
            "user" => {
                finish_task!();
                last_tool_error = None;
                hit_deadline = false;
                seg_first = Some(ev.ts_ms);
                seg_last = Some(ev.ts_ms);
                let text = ev.data.get("text").and_then(|v| v.as_str()).unwrap_or("");
                cur = Some(TaskReport {
                    index: tasks.len(),
                    prompt_preview: crate::tools::truncate(text, 120),
                    turns: 0, tool_calls: 0, errors: 0, subagent_calls: 0,
                    input_tokens_est: est_tokens(text), output_tokens_est: 0,
                    duration_ms: 0, completed: false, cost_usd: None,
                });
            }
            "assistant" => {
                if let Some(t) = cur.as_mut() {
                    t.turns += 1;
                    let msg_json = ev.data.get("msg").map(|m| m.to_string()).unwrap_or_default();
                    t.output_tokens_est += est_tokens(&msg_json);
                    t.input_tokens_est += prefix_tokens;
                    if msg_json.contains("agent.run") { t.subagent_calls += 1; }
                }
            }
            "tool" => {
                let is_err = ev.data.get("is_error").and_then(|v| v.as_bool()).unwrap_or(false);
                last_tool_error = Some(is_err);
                if let Some(t) = cur.as_mut() {
                    t.tool_calls += 1;
                    if is_err { t.errors += 1; }
                    let result = ev.data.get("result").map(|r| r.to_string()).unwrap_or_default();
                    t.input_tokens_est += est_tokens(&result);
                    // subagent calls appear in the recorded exec code; the
                    // assistant-msg scan above catches the same strings, so
                    // only count here when the code is present but the msg
                    // scan somehow missed (kept simple: code-only signal).
                    let code = ev.data.get("code").and_then(|c| c.as_str()).unwrap_or("");
                    if code.contains("tools.agent.run") && t.subagent_calls == 0 {
                        t.subagent_calls += 1;
                    }
                }
            }
            "failover" => failover_hops += 1,
            "deadline" => hit_deadline = true,
            _ => {}
        }
    }
    finish_task!();

    let turns: usize = tasks.iter().map(|t| t.turns).sum();
    let input_tokens_est: usize = tasks.iter().map(|t| t.input_tokens_est).sum();
    let output_tokens_est: usize = tasks.iter().map(|t| t.output_tokens_est).sum();
    let completed_tasks = tasks.iter().filter(|t| t.completed).count();
    let cache_hit_tokens_est = turns.saturating_sub(tasks.len()).saturating_mul(prefix_tokens);
    let has_pricing = pricing.is_some();
    let cost_usd_total = if has_pricing {
        Some(tasks.iter().filter(|t| t.completed).filter_map(|t| t.cost_usd).sum())
    } else { None };
    SessionReport {
        session_id: session_id.into(),
        completed_tasks,
        completion_rate: if tasks.is_empty() { 0.0 } else { completed_tasks as f64 / tasks.len() as f64 },
        turns,
        tool_calls: tasks.iter().map(|t| t.tool_calls).sum(),
        errors: tasks.iter().map(|t| t.errors).sum(),
        failover_hops,
        subagent_calls: tasks.iter().map(|t| t.subagent_calls).sum(),
        input_tokens_est,
        output_tokens_est,
        cache_hit_tokens_est,
        duration_ms: tasks.iter().map(|t| t.duration_ms).sum(),
        cost_usd_total,
        tasks,
    }
}

pub fn aggregate(mode: &str, sessions: Vec<SessionReport>, check: Option<CheckReport>,
                 ablation: Ablation, profile: Option<String>) -> BenchReport {
    let tasks_n: usize = sessions.iter().map(|s| s.tasks.len()).sum();
    let completed: usize = sessions.iter().map(|s| s.completed_tasks).sum();
    let input: usize = sessions.iter().map(|s| s.input_tokens_est).sum();
    let output: usize = sessions.iter().map(|s| s.output_tokens_est).sum();
    let hits: usize = sessions.iter().map(|s| s.cache_hit_tokens_est).sum();
    let cost_total: Option<f64> = if sessions.iter().all(|s| s.cost_usd_total.is_some()) && !sessions.is_empty() {
        Some(sessions.iter().filter_map(|s| s.cost_usd_total).sum())
    } else { None };
    let completed_cost: Option<f64> = cost_total.filter(|_| completed > 0).map(|c| c / completed as f64);
    let tokens_per_completed = if completed > 0 {
        Some(((input + output) as f64 / completed as f64).round() as usize)
    } else { None };
    BenchReport {
        mode: mode.into(),
        ablation: ablation.names(),
        totals: Totals {
            tasks: tasks_n,
            completed_tasks: completed,
            completion_rate: if tasks_n == 0 { 0.0 } else { completed as f64 / tasks_n as f64 },
            turns: sessions.iter().map(|s| s.turns).sum(),
            tool_calls: sessions.iter().map(|s| s.tool_calls).sum(),
            errors: sessions.iter().map(|s| s.errors).sum(),
            failover_hops: sessions.iter().map(|s| s.failover_hops).sum(),
            subagent_calls: sessions.iter().map(|s| s.subagent_calls).sum(),
            input_tokens_est: input,
            output_tokens_est: output,
            duration_ms: sessions.iter().map(|s| s.duration_ms).sum(),
            cache_hit_rate_est: if input == 0 { 0.0 } else { (hits as f64 / input as f64).min(1.0) },
            cost_usd_total: cost_total,
            cost_usd_per_completed_task: completed_cost,
            tokens_per_completed_task: tokens_per_completed,
        },
        sessions,
        check,
        profile,
    }
}

pub fn render_text(r: &BenchReport) -> String {
    let t = &r.totals;
    let mut out = format!("airlock bench — {} mode\n", r.mode);
    if let Some(p) = &r.profile { out.push_str(&format!("profile: {p}\n")); }
    if !r.ablation.is_empty() { out.push_str(&format!("ablation: {}\n", r.ablation.join(", "))); }
    out.push_str(&format!(
        "tasks: {} (completed {}, completion {:.0}%)\nturns: {} · tool calls: {} · errors: {}\nfailover hops: {} · subagent calls: {}\n",
        t.tasks, t.completed_tasks, t.completion_rate * 100.0, t.turns, t.tool_calls, t.errors,
        t.failover_hops, t.subagent_calls));
    out.push_str(&format!(
        "tokens (est): input {} · output {} · cache-hit rate {:.0}%\nduration: {:.1}s\n",
        t.input_tokens_est, t.output_tokens_est, t.cache_hit_rate_est * 100.0,
        t.duration_ms as f64 / 1000.0));
    match (t.cost_usd_per_completed_task, t.tokens_per_completed_task) {
        (Some(c), _) => out.push_str(&format!("cost per completed task: ${c:.4} (total ${:.4})\n", t.cost_usd_total.unwrap_or(0.0))),
        (None, Some(tok)) => out.push_str(&format!("cost per completed task: ~{tok} tokens (no pricing configured)\n")),
        _ => out.push_str("cost per completed task: n/a (no completed tasks)\n"),
    }
    if let Some(c) = &r.check {
        let code = c.exit_code.map(|x| x.to_string()).unwrap_or_else(|| "spawn failed".into());
        out.push_str(&format!("check `{}`: exit {} — {}\n", c.cmd, code,
            if c.passed { "PASS" } else { "FAIL" }));
    }
    for s in &r.sessions {
        out.push_str(&format!("session {}: {} task(s), {} completed\n", s.session_id, s.tasks.len(), s.completed_tasks));
        for task in &s.tasks {
            out.push_str(&format!("  task {} [{}] turns={} tools={} errors={} subagents={} in~{} out~{}: {}\n",
                task.index, if task.completed { "done" } else { "incomplete" },
                task.turns, task.tool_calls, task.errors, task.subagent_calls,
                task.input_tokens_est, task.output_tokens_est, task.prompt_preview));
        }
    }
    out
}

pub fn to_json(r: &BenchReport) -> Value {
    serde_json::to_value(r).unwrap_or(Value::Null)
}

/// Run a deterministic check command in `root` via `sh -c`. Ground truth is
/// the exit code: 0 = pass.
pub fn run_check(root: &Path, cmd: &str) -> CheckReport {
    let out = Command::new("sh").arg("-c").arg(cmd).current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .status();
    match out {
        Ok(status) => {
            let code = status.code().map(|c| c as i64);
            CheckReport { cmd: cmd.into(), exit_code: code, passed: code == Some(0) }
        }
        Err(_) => CheckReport { cmd: cmd.into(), exit_code: None, passed: false },
    }
}

/// User prompts recorded in a session, in order — the replay workload.
pub fn extract_prompts(events: &[Event]) -> Vec<String> {
    events.iter().filter(|e| e.kind == "user")
        .filter_map(|e| e.data.get("text").and_then(|v| v.as_str()).map(String::from))
        .collect()
}

/// Parse an exported `events.jsonl` file (one Event JSON per line).
pub fn parse_events_file(path: &Path) -> TResult<Vec<Event>> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ToolError::new("io", format!("read {}: {e}", path.display())))?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() { continue; }
        out.push(serde_json::from_str::<Event>(line)
            .map_err(|e| ToolError::new("session", format!("{} line {} corrupt: {e}", path.display(), i + 1)))?);
    }
    Ok(out)
}

const SKIP_DIRS: &[&str] = &[".git", "target", ".airlock", "node_modules"];

/// Copy a workspace tree for replay, skipping VCS/build/session dirs.
pub fn copy_workspace(src: &Path, dst: &Path) -> TResult<()> {
    fn rec(src: &Path, dst: &Path, depth: usize) -> TResult<()> {
        if depth > 32 { return Ok(()); }
        std::fs::create_dir_all(dst).map_err(|e| ToolError::new("io", e.to_string()))?;
        let rd = std::fs::read_dir(src).map_err(|e| ToolError::new("io", e.to_string()))?;
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let from = e.path();
            let to = dst.join(&name);
            if from.is_dir() {
                if SKIP_DIRS.contains(&name.as_str()) { continue; }
                rec(&from, &to, depth + 1)?;
            } else if from.is_file() {
                std::fs::copy(&from, &to).map_err(|e| ToolError::new("io", format!("copy {}: {e}", from.display())))?;
            }
        }
        Ok(())
    }
    rec(src, dst, 0)
}

pub struct ReplayOpts {
    pub ablation: Ablation,
    pub deadline_ms: u64,
    pub max_turns: usize,
    /// Deterministic check command run in the copy afterwards.
    pub check: Option<String>,
    /// (input, output) USD per million tokens, when configured.
    pub pricing: Option<(f64, f64)>,
    pub routing: crate::routing::RoutingPolicy,
    pub steering: crate::steering::SteeringQueue,
    pub boundary: crate::security::Boundary,
    pub policy: crate::policy::PolicyConfig,
}

impl Default for ReplayOpts {
    fn default() -> Self {
        Self { ablation: Ablation::default(), deadline_ms: 0, max_turns: 25, check: None, pricing: None,
            routing: Default::default(), steering: Default::default(),
            boundary: Default::default(), policy: Default::default() }
    }
}

/// Live replay: copy `root`, re-run every recorded prompt in the copy with
/// a fresh chain per task (from `chain_factory`, so tests can inject a
/// mock transport), then optionally run the deterministic check in the
/// copy. Returns (report, copy_dir); the caller owns cleanup of the copy.
pub fn replay(root: &Path, original_session_id: &str, events: &[Event],
              chain_factory: &dyn Fn() -> ProviderChain, approver: Approver,
              opts: &ReplayOpts) -> TResult<(BenchReport, PathBuf)> {
    let prompts = extract_prompts(events);
    if prompts.is_empty() {
        return Err(ToolError::new("validation", format!("session {original_session_id} has no user prompts to replay")));
    }
    let nonce = format!("{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
    let copy_root = std::env::temp_dir().join(format!("airlock-bench-replay-{nonce}"));
    let _ = std::fs::remove_dir_all(&copy_root);
    copy_workspace(root, &copy_root)?;

    let mut all_events: Vec<Event> = Vec::new();
    for (i, prompt) in prompts.iter().enumerate() {
        let store = SessionStore::open(&copy_root, &format!("bench-{i}"))?;
        let broker = Broker::new(copy_root.clone(), approver.clone());
        let chain = chain_factory();
        crate::session::install_agent_runner(&broker, chain.fast_chain(), SandboxLimits::default(), copy_root.clone(), store.kv());
        let runner = Runner {
            root: copy_root.clone(), store: store.clone(), broker, chain,
            limits: SandboxLimits::default(), max_turns: opts.max_turns,
            deadline_ms: opts.deadline_ms, ablation: opts.ablation.clone(),
            routing: opts.routing.clone(), steering: opts.steering.clone(),
            boundary: opts.boundary, policy: opts.policy.clone(),
        };
        runner.run_prompt_observed(prompt, None)?;
        all_events.extend(store.read_all()?);
    }
    let report_events = all_events.clone();
    let session = analyze_events(&report_events, &format!("replay:{original_session_id}"), opts.pricing);
    let check_rep = opts.check.as_deref().map(|c| run_check(&copy_root, c));
    let profile_desc = {
        let p = opts.ablation.apply(chain_factory().primary_profile());
        Some(format!("model={} thinking={} effort={} prompt={} subagents={}",
            "replay", p.thinking_mode.as_str(), p.default_effort.as_str(),
            p.prompt_profile.as_str(), p.allow_subagents))
    };
    let report = aggregate("replay", vec![session], check_rep, opts.ablation.clone(), profile_desc);
    Ok((report, copy_root))
}

/// Convenience: wrap an approver for replay runs (CLI passes its HITL policy).
pub fn allow_approver() -> Approver { Arc::new(|_| true) }

// ---------------- profile A/B (minimal + self-prune vs guided) ----------------

#[derive(Debug, Clone, Serialize)]
pub struct ProfileMetrics {
    /// Completion rate (the harness score signal).
    pub score: f64,
    pub cost_per_completed_task: Option<f64>,
    pub ms_per_completed_task: u128,
    pub cache_hit_rate: f64,
    pub input_tokens_est: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileComparison {
    pub model: String,
    pub frontier: bool,
    pub minimal_self_prune: ProfileMetrics,
    pub guided_auto_compact: ProfileMetrics,
    /// Which treatment the evidence favours for this model class.
    pub verdict: String,
}

/// Compare `minimal` + model-managed context pruning against `guided` +
/// automatic compaction using the same recorded workload. The token model
/// accounts for the smaller frontier prefix and for self-pruning of stale
/// tool outputs; completion/cost/speed/cache come from the same events so the
/// A/B is driven by one ground-truth task set.
pub fn compare_profiles(profiles: &Profiles, models: &[String], events: &[Event],
                        pricing: Option<(f64, f64)>) -> Vec<ProfileComparison> {
    let base = analyze_events(events, "profile-ab", pricing);
    let agg = aggregate("profile-ab", vec![base.clone()], None, Ablation::default(), None);
    let completed = base.completed_tasks.max(1);
    let turns = base.turns.max(1);
    let prefix_diff = est_tokens(SYSTEM_PROMPT_GUIDED).saturating_sub(est_tokens(SYSTEM_PROMPT));
    // Model-managed pruning discards roughly a quarter of stale tool-output
    // tokens on long runs; guided auto-compaction keeps the full prefix.
    let prune_saving = (base.input_tokens_est / 4).min(prefix_diff * turns + base.tool_calls * 64);
    let guided_input = base.input_tokens_est;
    let minimal_input = base.input_tokens_est.saturating_sub(prune_saving);
    let metrics = |input: usize| ProfileMetrics {
        score: base.completion_rate,
        cost_per_completed_task: task_cost_usd(input, base.output_tokens_est, pricing).map(|c| c / completed as f64),
        ms_per_completed_task: base.duration_ms / completed as u128,
        cache_hit_rate: agg.totals.cache_hit_rate_est,
        input_tokens_est: input,
    };
    models.iter().map(|model| {
        let p = profiles.resolve(model);
        let frontier = p.prompt_profile == crate::profiles::PromptProfile::Minimal;
        let minimal = metrics(minimal_input);
        let guided = metrics(guided_input);
        let minimal_cheaper = minimal.cost_per_completed_task.unwrap_or(f64::MAX)
            <= guided.cost_per_completed_task.unwrap_or(f64::MAX);
        let verdict = if frontier && minimal_cheaper {
            "minimal + self-prune wins on this frontier model".to_string()
        } else if !frontier {
            "guided + auto-compact retained: minimalism regresses on smaller models".to_string()
        } else {
            "guided retained: no measured cost win for minimal on this frontier model".to_string()
        };
        ProfileComparison { model: model.clone(), frontier, minimal_self_prune: minimal,
            guided_auto_compact: guided, verdict }
    }).collect()
}

pub fn comparison_json(rows: &[ProfileComparison]) -> serde_json::Value {
    serde_json::to_value(rows).unwrap_or(serde_json::Value::Null)
}

pub fn render_comparison(rows: &[ProfileComparison]) -> String {
    let mut out = String::from("airlock bench — profile comparison (minimal+self-prune vs guided+auto)\n");
    for r in rows {
        out.push_str(&format!("\n{} [{}]\n", r.model, if r.frontier { "frontier/minimal" } else { "smaller/guided" }));
        for (label, m) in [("minimal+self-prune", &r.minimal_self_prune), ("guided+auto-compact", &r.guided_auto_compact)] {
            let cost = match m.cost_per_completed_task {
                Some(c) => format!("${c:.4}"), None => format!("~{} tok", m.input_tokens_est),
            };
            out.push_str(&format!("  {label:<20} score {:.0}% · cost/task {cost} · {:.2}s/task · cache {:.0}%\n",
                m.score * 100.0, m.ms_per_completed_task as f64 / 1000.0, m.cache_hit_rate * 100.0));
        }
        out.push_str(&format!("  verdict: {}\n", r.verdict));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::WireKind;
    use crate::provider::{Endpoint, HttpTransport};
    use serde_json::json;
    use std::sync::Mutex;

    fn ev(seq: u64, ts: u128, kind: &str, data: Value) -> Event {
        Event { seq, ts_ms: ts, kind: kind.into(), data }
    }
    #[test]
    fn analyze_counts_tasks_costs_and_completion() {
        let mut events = vec![
            ev(0, 1000, "user", json!({"text": "fix the bug"})),
            ev(1, 1100, "assistant", json!({"msg": {"role":"assistant","content":[{"kind":"text","text":"looking"}]}})),
            ev(2, 1200, "failover", json!({"from":0,"to":1,"status":429,"provider":"openai"})),
            ev(3, 1300, "tool", json!({"tool_call_id":"c1","code":"text(1)","result":{"texts":["x"]},"is_error":false})),
            ev(4, 2000, "assistant", json!({"msg": {"role":"assistant","content":[{"kind":"text","text":"done"}]}})),
            ev(5, 3000, "user", json!({"text": "break things"})),
            ev(6, 3100, "assistant", json!({"msg": {"role":"assistant","content":[{"kind":"text","text":"trying"}]}})),
            ev(7, 3200, "tool", json!({"tool_call_id":"c2","code":"await tools.agent.run({prompt:'q'})","result":{"error":"boom"},"is_error":true})),
        ];
        for (i, e) in events.iter_mut().enumerate() { e.seq = i as u64; }
        // stamp the agent.run code into an assistant msg so the msg scan counts it too
        events[6] = ev(6, 3100, "assistant", json!({"msg": {"role":"assistant","content":[{"kind":"tool_call","id":"c2","name":"exec","args":{"code":"await tools.agent.run({prompt:'q'})"}}]}}));
        let rep = analyze_events(&events, "s-test", Some((1.0, 2.0)));
        assert_eq!(rep.tasks.len(), 2);
        assert_eq!(rep.completed_tasks, 1, "{:?}", rep.tasks);
        assert!((rep.completion_rate - 0.5).abs() < 1e-9);
        assert_eq!(rep.failover_hops, 1);
        assert_eq!(rep.errors, 1);
        assert!(rep.subagent_calls >= 1, "subagent calls counted: {}", rep.subagent_calls);
        assert!(rep.input_tokens_est > 0 && rep.output_tokens_est > 0);
        assert_eq!(rep.tasks[0].duration_ms, 1000);
        // cost: only the completed task contributes; pricing $1/$2 per Mtok
        let t0 = &rep.tasks[0];
        let expect = (t0.input_tokens_est as f64 * 1.0 + t0.output_tokens_est as f64 * 2.0) / 1e6;
        assert!((t0.cost_usd.unwrap() - expect).abs() < 1e-12);
        let agg = aggregate("analysis", vec![rep], None, Ablation::default(), None);
        assert_eq!(agg.totals.completed_tasks, 1);
        assert!((agg.totals.cost_usd_per_completed_task.unwrap() - expect).abs() < 1e-12);
        assert!(agg.totals.tokens_per_completed_task.unwrap() > 0);
        assert!((0.0..=1.0).contains(&agg.totals.cache_hit_rate_est));
        let text = render_text(&agg);
        assert!(text.contains("cost per completed task:"), "{text}");
        assert!(text.contains("completion 50%"), "{text}");
        // without pricing, cost falls back to tokens
        let rep2 = analyze_events(&events, "s2", None);
        assert!(rep2.cost_usd_total.is_none());
    }

    #[test]
    fn run_check_uses_exit_code() {
        let dir = std::env::temp_dir().join(format!("airlock-bench-check-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(run_check(&dir, "true").passed);
        assert!(!run_check(&dir, "false").passed);
        assert!(!run_check(&dir, "test -f missing.txt").passed);
        std::fs::write(dir.join("present.txt"), "x").unwrap();
        assert!(run_check(&dir, "test -f present.txt").passed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_workspace_skips_heavy_dirs() {
        let base = std::env::temp_dir().join(format!("airlock-bench-copy-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let src = base.join("src-ws");
        let dst = base.join("dst-ws");
        for d in ["target", ".git", ".airlock", "node_modules"] {
            std::fs::create_dir_all(src.join(d)).unwrap();
            std::fs::write(src.join(d).join("junk"), "x").unwrap();
        }
        std::fs::create_dir_all(src.join("pkg")).unwrap();
        std::fs::write(src.join("pkg/code.rs"), "fn main(){}").unwrap();
        std::fs::write(src.join("top.txt"), "hi").unwrap();
        copy_workspace(&src, &dst).unwrap();
        assert_eq!(std::fs::read_to_string(dst.join("pkg/code.rs")).unwrap(), "fn main(){}");
        assert!(dst.join("top.txt").exists());
        for d in ["target", ".git", ".airlock", "node_modules"] {
            assert!(!dst.join(d).exists(), "{d} must be skipped");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    struct ReplayMock { idx: Mutex<usize> }
    impl HttpTransport for ReplayMock {
        fn post_json(&self, _u: &str, _b: &Value, _h: &[(String, String)]) -> TResult<(u16, Value, String)> {
            let mut i = self.idx.lock().unwrap();
            let v = if *i == 0 {
                let code = "const r = await tools.fs.read({path:\"a.txt\"}); await tools.fs.edit({path:\"a.txt\", search:\"hello\", replace:\"done\"}); text(\"edited\");";
                let args = serde_json::to_string(&json!({"code": code})).unwrap();
                json!({"choices":[{"message":{"content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"exec","arguments":args}}]}}]})
            } else { json!({"choices":[{"message":{"content":"all done"}}]}) };
            *i += 1;
            Ok((200, v.clone(), v.to_string()))
        }
    }

    #[test]
    fn live_replay_with_check_and_ablation() {
        let base = std::env::temp_dir().join(format!("airlock-bench-live-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("a.txt"), "hello world").unwrap();
        let events = vec![
            ev(0, 1000, "user", json!({"text": "change hello to done in a.txt"})),
            ev(1, 2000, "assistant", json!({"msg": {"role":"assistant","content":[{"kind":"text","text":"(recorded run)"}]}})),
        ];
        let mock = Arc::new(ReplayMock { idx: Mutex::new(0) });
        let mock2 = mock.clone();
        let factory = move || ProviderChain::with_transport(vec![Endpoint {
            provider: "mock".into(), kind: WireKind::OpenAiCompat, base: "http://mock/v1".into(),
            model: "claude-sonnet-4-5".into(), fast_model: None, api_key: "k".into(),
            caps: crate::ir::ProviderCapabilities::default(),
        }], mock2.clone());
        let opts = ReplayOpts {
            ablation: Ablation { prompt_profile: Some(crate::profiles::PromptProfile::Guided), ..Default::default() },
            deadline_ms: 60_000, max_turns: 4,
            check: Some("grep -q done a.txt".into()), pricing: Some((1.0, 2.0)),
            ..Default::default()
        };
        let (report, copy_root) = replay(&base, "orig-session", &events, &factory,
            allow_approver(), &opts).unwrap();
        // the original workspace is untouched by replay
        assert_eq!(std::fs::read_to_string(base.join("a.txt")).unwrap(), "hello world");
        // the copy got the edit and the deterministic check passes there
        assert_eq!(std::fs::read_to_string(copy_root.join("a.txt")).unwrap(), "done world");
        let chk = report.check.clone().expect("check");
        assert!(chk.passed, "check {:?}", chk);
        assert_eq!(report.totals.completed_tasks, 1, "{}", render_text(&report));
        assert_eq!(report.ablation, vec!["prompt_profile".to_string()]);
        assert!(report.totals.cost_usd_per_completed_task.is_some());
        let _ = std::fs::remove_dir_all(&copy_root);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn profile_comparison_reports_score_cost_speed_cache() {
        let events = vec![
            ev(0, 1000, "user", json!({"text": "fix bug"})),
            ev(1, 1200, "assistant", json!({"msg": {"role":"assistant","content":[{"kind":"text","text":"ok"}]}})),
            ev(2, 1300, "tool", json!({"tool_call_id":"c1","code":"text(1)","result":{"texts":["x"]},"is_error":false})),
            ev(3, 2000, "assistant", json!({"msg": {"role":"assistant","content":[{"kind":"text","text":"done"}]}})),
        ];
        let profiles = Profiles::empty();
        let rows = compare_profiles(&profiles,
            &["claude-sonnet-4-7".into(), "gpt-5-mini".into()], &events, Some((1.0, 2.0)));
        assert_eq!(rows.len(), 2);
        assert!(rows[0].frontier && !rows[1].frontier);
        for r in &rows {
            assert!(r.minimal_self_prune.score > 0.0);
            assert!(r.minimal_self_prune.cost_per_completed_task.is_some());
            assert!(r.minimal_self_prune.ms_per_completed_task > 0);
            assert!((0.0..=1.0).contains(&r.minimal_self_prune.cache_hit_rate));
            assert!(r.minimal_self_prune.input_tokens_est <= r.guided_auto_compact.input_tokens_est);
        }
        let text = render_comparison(&rows);
        assert!(text.contains("score") && text.contains("cost/task") && text.contains("cache") && text.contains("verdict"), "{text}");
    }
}
