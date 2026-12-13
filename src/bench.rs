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
use crate::ir::SYSTEM_PROMPT;
use crate::kv::{est_tokens, Event, SessionStore};
use crate::profiles::Ablation;
use crate::provider::ProviderChain;
use crate::sandbox::SandboxLimits;
use crate::session::Runner;
use crate::tools::{Approver, Broker};
use serde::Serialize;
use std::path::Path;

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
    pub cached_input_tokens: u64,
    pub measured_cache_input_tokens: u64,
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
    pub diagnostic: Option<String>,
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
    pub cache_hit_rate: Option<f64>,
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
    let mut stopped = false;
    let mut finished = false;
    let mut cached_input_tokens = 0u64;
    let mut measured_cache_input_tokens = 0u64;
    let mut observed = (0u64, 0u64, 0usize);
    let mut task_cache = (0u64, 0u64);
    let mut measured_cost = Some(0.0f64);

    macro_rules! finish_task {
        () => {{
            if let Some(mut t) = cur.take() {
                t.duration_ms = seg_last.unwrap_or(0).saturating_sub(seg_first.unwrap_or(0));
                t.completed = finished && !stopped && last_tool_error != Some(true);
                if observed.2 == t.turns && t.turns > 0 {
                    t.input_tokens_est = observed.0 as usize;
                    t.output_tokens_est = observed.1 as usize;
                    cached_input_tokens = cached_input_tokens.saturating_add(task_cache.0);
                    measured_cache_input_tokens = measured_cache_input_tokens.saturating_add(task_cache.1);
                }
                t.cost_usd = if t.turns == 0 { pricing.map(|_| 0.0) }
                    else if pricing.is_some() { task_cost_usd(t.input_tokens_est, t.output_tokens_est, pricing).or(measured_cost) }
                    else { measured_cost };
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
                stopped = false;
                finished = false;
                observed = (0, 0, 0);
                task_cache = (0, 0);
                measured_cost = Some(0.0);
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
                    let usage = &ev.data["usage"];
                    if let (Some(input), Some(output)) = (usage["input_tokens"].as_u64(), usage["output_tokens"].as_u64()) {
                        observed.0 = observed.0.saturating_add(input);
                        observed.1 = observed.1.saturating_add(output);
                        observed.2 += 1;
                        if let Some(cached) = usage["cached_tokens"].as_u64() {
                            task_cache.0 = task_cache.0.saturating_add(cached.min(input));
                            task_cache.1 = task_cache.1.saturating_add(input);
                        }
                    }
                    measured_cost = measured_cost.zip(ev.data["estimated_cost"].as_f64()).map(|(sum, cost)| sum + cost);
                    finished = ev.data["msg"]["content"].as_array().is_some_and(|blocks| {
                        !blocks.iter().any(|b| b["kind"] == "tool_call")
                            && blocks.iter().any(|b| b["kind"] == "text" && b["text"].as_str().is_some_and(|s| !s.trim().is_empty()))
                    });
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
                    t.subagent_calls += ev.data["result"]["calls"].as_array().into_iter().flatten()
                        .filter(|v| *v == "agent.run").count();
                    finished = false;
                }
            }
            "failover" => failover_hops += 1,
            "completed" | "handoff" => { finished = true; last_tool_error = None; }
            "cancelled" | "deadline" | "turn_limit" | "context_limit" | "usage_limit" | "provider_error" | "bridge_error" | "clarify" => stopped = true,
            _ => {}
        }
    }
    finish_task!();

    let turns: usize = tasks.iter().map(|t| t.turns).sum();
    let input_tokens_est: usize = tasks.iter().map(|t| t.input_tokens_est).sum();
    let output_tokens_est: usize = tasks.iter().map(|t| t.output_tokens_est).sum();
    let completed_tasks = tasks.iter().filter(|t| t.completed).count();
    let cost_usd_total = (!tasks.is_empty()).then(|| tasks.iter().map(|t| t.cost_usd).sum::<Option<f64>>()).flatten();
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
        cached_input_tokens, measured_cache_input_tokens,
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
    let hits: u64 = sessions.iter().map(|s| s.cached_input_tokens).sum();
    let cache_input: u64 = sessions.iter().map(|s| s.measured_cache_input_tokens).sum();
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
            cache_hit_rate: (cache_input != 0).then(|| hits as f64 / cache_input as f64),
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
    let cache = t.cache_hit_rate.map_or_else(|| "n/a".into(), |rate| format!("{:.0}%", rate * 100.0));
    out.push_str(&format!("tokens: input {} · output {} · cache hits {cache}\nduration: {:.1}s\n",
        t.input_tokens_est, t.output_tokens_est, t.duration_ms as f64 / 1000.0));
    match (t.cost_usd_per_completed_task, t.tokens_per_completed_task) {
        (Some(c), _) => out.push_str(&format!("cost per completed task: ${c:.4} (total ${:.4})\n", t.cost_usd_total.unwrap_or(0.0))),
        (None, Some(tok)) => out.push_str(&format!("cost per completed task: ~{tok} tokens (no pricing configured)\n")),
        _ => out.push_str("cost per completed task: n/a (no completed tasks)\n"),
    }
    if let Some(c) = &r.check {
        let code = c.exit_code.map(|x| x.to_string()).unwrap_or_else(|| "spawn failed".into());
        out.push_str(&format!("check `{}`: exit {} — {}\n", c.cmd, code,
            if c.passed { "PASS" } else { "FAIL" }));
        if let Some(info) = c.diagnostic.as_deref().filter(|s| !s.trim().is_empty()) { out.push_str(&format!("  {}\n", info.trim())); }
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

/// Run the caller's verification command in its selected workspace.
pub fn run_check(root: &Path, source: &str) -> CheckReport {
    run_check_with_timeout(root, source, std::time::Duration::from_secs(300))
}

/// Run the caller's verification command with an explicit timeout.
pub fn run_check_with_timeout(root: &Path, source: &str, timeout: std::time::Duration) -> CheckReport {
    let outcome = crate::process::shell(root, source, timeout, None, &Default::default());
    match outcome {
        Ok(out) => {
            let diagnostic = (out.code != 0).then(|| crate::tools::truncate(
                if out.stderr.trim().is_empty() { &out.stdout } else { &out.stderr }, 500));
            CheckReport { cmd: source.into(), exit_code: Some(i64::from(out.code)), passed: out.code == 0, diagnostic }
        }
        Err(e) => CheckReport { cmd: source.into(), exit_code: None, passed: false, diagnostic: Some(e.to_string()) },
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
    let file = std::fs::File::open(path)
        .map_err(|e| ToolError::new("io", format!("open {}: {e}", path.display())))?;
    crate::kv::read_events(path, file)
}

pub fn copy_workspace(root: &Path, destination: &Path) -> TResult<()> {
    let workspace = crate::workspace::Workspace::open(root)?;
    workspace.files(Path::new(""), |relative| {
        workspace.file(relative, false)?.copy_to(&destination.join(relative))?;
        Ok(true)
    })
}

#[derive(Clone)]
pub struct ReplayOpts {
    pub ablation: Ablation,
    pub deadline_ms: u64,
    pub max_turns: usize,
    /// Deterministic check command run in the copy afterwards.
    pub check: Option<String>,
    /// (input, output) USD per million tokens, when configured.
    pub pricing: Option<(f64, f64)>,
    pub routing: crate::routing::RoutingPolicy,
    pub boundary: crate::security::Boundary,
    pub policy: crate::policy::PolicyConfig,
}

impl Default for ReplayOpts {
    fn default() -> Self {
        Self { ablation: Ablation::default(), deadline_ms: 0, max_turns: 25, check: None, pricing: None,
            routing: Default::default(),
            boundary: Default::default(), policy: Default::default() }
    }
}

/// Live replay: copy `root`, re-run every recorded prompt in the copy with
/// a fresh chain per task (from `chain_factory`, so tests can inject a
/// mock transport), then optionally run the deterministic check in the
/// copy. Returns (report, copy_dir); the caller owns cleanup of the copy.
pub fn replay(root: &Path, original_session_id: &str, events: &[Event],
              chain_factory: &dyn Fn() -> TResult<ProviderChain>, approver: Approver,
              opts: &ReplayOpts) -> TResult<(BenchReport, tempfile::TempDir)> {
    let prompts = extract_prompts(events);
    if prompts.is_empty() {
        return Err(ToolError::new("validation", format!("session {original_session_id} has no user prompts to replay")));
    }
    let copy = tempfile::Builder::new().prefix("airlock-replay-").tempdir()
        .map_err(|e| ToolError::new("io", format!("create replay workspace: {e}")))?;
    let copy_root = copy.path().to_path_buf();
    copy_workspace(root, &copy_root)?;

    let store = SessionStore::open(&copy_root, "bench")?;
    let mut profile_desc = None;
    for prompt in &prompts {
        let broker = Broker::new(copy_root.clone(), approver.clone());
        let chain = chain_factory()?;
        if profile_desc.is_none() {
            let profile = opts.ablation.apply(chain.primary_profile());
            profile_desc = Some(format!("model={} prompt={}", profile.model, profile.prompt_profile.as_str()));
        }
        crate::session::install_agent_runner(&broker, chain.fast_chain(), SandboxLimits::default(), store.kv());
        let runner = Runner {
            root: copy_root.clone(), store: store.clone(), broker, chain,
            limits: SandboxLimits::default(), max_turns: opts.max_turns,
            deadline_ms: opts.deadline_ms, ablation: opts.ablation.clone(),
            routing: opts.routing.clone(), steering: Default::default(),
            boundary: opts.boundary, policy: opts.policy.clone(),
        };
        if let Err(e) = runner.run_prompt_observed(prompt, None) {
            let events = store.read_all()?;
            if !events.iter().any(|event| matches!(event.kind.as_str(), "cancelled" | "deadline" | "turn_limit" | "provider_error")) {
                store.append("provider_error", serde_json::json!(e))?;
            }
        }
    }
    let all_events = store.read_all()?;
    let session = analyze_events(&all_events, &format!("replay:{original_session_id}"), opts.pricing);
    let check_timeout = if opts.deadline_ms > 0 {
        std::time::Duration::from_millis(opts.deadline_ms).min(std::time::Duration::from_secs(300))
    } else {
        std::time::Duration::from_secs(300)
    };
    let check_rep = opts.check.as_deref().map(|c| run_check_with_timeout(&copy_root, c, check_timeout));
    let report = aggregate("replay", vec![session], check_rep, opts.ablation.clone(), profile_desc);
    Ok((report, copy))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::WireKind;
    use crate::provider::{Endpoint, HttpTransport};
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};

    fn ev(seq: u64, ts: u128, kind: &str, data: Value) -> Event {
        Event { seq, ts_ms: ts, kind: kind.into(), data }
    }
    #[test]
    fn analyze_counts_tasks_costs_and_completion() {
        let events = vec![
            ev(0, 1000, "user", json!({"text": "fix the bug"})),
            ev(1, 1100, "assistant", json!({"msg": {"role":"assistant","content":[{"kind":"text","text":"looking"}]}})),
            ev(2, 1200, "failover", json!({"from":0,"to":1,"status":429,"provider":"openai"})),
            ev(3, 1300, "tool", json!({"tool_call_id":"c1","code":"text(1)","result":{"texts":["x"]},"is_error":false})),
            ev(4, 2000, "assistant", json!({"msg": {"role":"assistant","content":[{"kind":"text","text":"done"}]}})),
            ev(5, 3000, "user", json!({"text": "break things"})),
            ev(6, 3100, "assistant", json!({"msg": {"role":"assistant","content":[{"kind":"tool_call","id":"c2","name":"exec","args":{"code":"await tools.agent.run({prompt:'q'})"}}]}})),
            ev(7, 3200, "tool", json!({"tool_call_id":"c2","code":"await tools.agent.run({prompt:'q'})","result":{"error":"boom","calls":["agent.run"]},"is_error":true})),
        ];
        let rep = analyze_events(&events, "s-test", Some((1.0, 2.0)));
        assert_eq!(rep.tasks.len(), 2);
        assert_eq!(rep.completed_tasks, 1, "{:?}", rep.tasks);
        assert!((rep.completion_rate - 0.5).abs() < 1e-9);
        assert_eq!(rep.failover_hops, 1);
        assert_eq!(rep.errors, 1);
        assert!(rep.subagent_calls >= 1, "subagent calls counted: {}", rep.subagent_calls);
        assert!(rep.input_tokens_est > 0 && rep.output_tokens_est > 0);
        assert_eq!(rep.tasks[0].duration_ms, 1000);
        // This fixture uses estimated token counts from a legacy log.
        let t0 = &rep.tasks[0];
        let expect = (t0.input_tokens_est as f64 * 1.0 + t0.output_tokens_est as f64 * 2.0) / 1e6;
        assert!((t0.cost_usd.unwrap() - expect).abs() < 1e-12);
        let total = rep.tasks.iter().map(|t| t.cost_usd.unwrap()).sum::<f64>();
        let agg = aggregate("analysis", vec![rep], None, Ablation::default(), None);
        assert_eq!(agg.totals.completed_tasks, 1);
        assert!((agg.totals.cost_usd_per_completed_task.unwrap() - total).abs() < 1e-12);
        assert!(agg.totals.tokens_per_completed_task.unwrap() > 0);
        assert_eq!(agg.totals.cache_hit_rate, None);
        let text = render_text(&agg);
        assert!(text.contains("cost per completed task:"), "{text}");
        assert!(text.contains("completion 50%"), "{text}");
        // without pricing, cost falls back to tokens
        let rep2 = analyze_events(&events, "s2", None);
        assert!(rep2.cost_usd_total.is_none());
    }

    #[test]
    fn run_check_uses_exit_code() {
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().to_owned();
        assert!(run_check(&dir, "true").passed);
        assert!(!run_check(&dir, "false").passed);
        assert!(!run_check(&dir, "test -f missing.txt").passed);
        std::fs::write(dir.join("present.txt"), "x").unwrap();
        assert!(run_check(&dir, "test -f present.txt").passed);
    }

    #[test]
    fn copy_workspace_skips_heavy_dirs() {
        let fixture = tempfile::tempdir().unwrap();
        let base = fixture.path().to_owned();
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
        let fixture = tempfile::tempdir().unwrap();
        let base = fixture.path().to_owned();
        std::fs::write(base.join("a.txt"), "hello world").unwrap();
        let events = vec![
            ev(0, 1000, "user", json!({"text": "change hello to done in a.txt"})),
            ev(1, 2000, "assistant", json!({"msg": {"role":"assistant","content":[{"kind":"text","text":"(recorded run)"}]}})),
        ];
        let mock = Arc::new(ReplayMock { idx: Mutex::new(0) });
        let mock2 = mock.clone();
        let factory = move || Ok(ProviderChain::with_transport(vec![Endpoint {
            provider: "mock".into(), kind: WireKind::OpenAiCompat, base: "http://mock/v1".into(),
            model: "claude-sonnet-4-5".into(), fast_model: None, api_key: "k".into(),
            caps: crate::ir::ProviderCapabilities::default(),
        }], mock2.clone()));
        let opts = ReplayOpts {
            ablation: Ablation { prompt_profile: Some(crate::profiles::PromptProfile::Guided), ..Default::default() },
            deadline_ms: 60_000, max_turns: 4,
            check: Some("grep -q done a.txt".into()), pricing: Some((1.0, 2.0)),
            ..Default::default()
        };
        let (report, copy_root) = replay(&base, "orig-session", &events, &factory,
            crate::allow_approver(), &opts).unwrap();
        // the original workspace is untouched by replay
        assert_eq!(std::fs::read_to_string(base.join("a.txt")).unwrap(), "hello world");
        // the copy got the edit and the deterministic check passes there
        assert_eq!(std::fs::read_to_string(copy_root.path().join("a.txt")).unwrap(), "done world");
        let chk = report.check.clone().expect("check");
        assert!(chk.passed, "check {:?}", chk);
        assert_eq!(report.totals.completed_tasks, 1, "{}", render_text(&report));
        assert_eq!(report.ablation, vec!["prompt_profile".to_string()]);
        assert!(report.totals.cost_usd_per_completed_task.is_some());
    }

    #[test]
    fn analyze_handles_context_limit_and_zero_turn_cost() {
        let events = vec![
            ev(0, 1000, "user", json!({"text": "no turns yet"})),
            ev(1, 2000, "user", json!({"text": "overflowed"})),
            ev(2, 2100, "assistant", json!({"msg": {"role":"assistant","content":[{"kind":"text","text":"working"}]}})),
            ev(3, 2200, "context_limit", json!({"message": "too long"})),
        ];
        let without_pricing = analyze_events(&events, "s-lim", None);
        assert_eq!(without_pricing.tasks[0].cost_usd, None);
        assert!(!without_pricing.tasks[1].completed);
    }

    struct MultiTurnReplayMock {
        requests: Mutex<Vec<Value>>,
    }
    impl HttpTransport for MultiTurnReplayMock {
        fn post_json(&self, _u: &str, b: &Value, _h: &[(String, String)]) -> TResult<(u16, Value, String)> {
            self.requests.lock().unwrap().push(b.clone());
            let v = json!({"choices":[{"message":{"content":"ok"}}]});
            Ok((200, v.clone(), v.to_string()))
        }
    }

    #[test]
    fn multi_prompt_replay_preserves_session_continuity() {
        let fixture = tempfile::tempdir().unwrap();
        let events = vec![
            ev(0, 1000, "user", json!({"text": "first question"})),
            ev(1, 1500, "assistant", json!({"msg": {"role":"assistant","content":[{"kind":"text","text":"first reply"}]}})),
            ev(2, 2000, "user", json!({"text": "follow up"})),
        ];
        let mock = Arc::new(MultiTurnReplayMock { requests: Mutex::new(Vec::new()) });
        let mock2 = mock.clone();
        let factory = move || Ok(ProviderChain::with_transport(vec![Endpoint {
            provider: "mock".into(), kind: WireKind::OpenAiCompat, base: "http://mock/v1".into(),
            model: "gpt-mock".into(), fast_model: None, api_key: "k".into(),
            caps: crate::ir::ProviderCapabilities::default(),
        }], mock2.clone()));
        let opts = ReplayOpts { max_turns: 2, ..Default::default() };
        let (_rep, _copy) = replay(fixture.path(), "s-multi", &events, &factory, crate::allow_approver(), &opts).unwrap();
        let reqs = mock.requests.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        let second_msgs = reqs[1]["messages"].as_array().unwrap();
        assert!(
            second_msgs.iter().any(|m| m["content"].as_str() == Some("first question")),
            "follow-up prompt lost prior conversation history: {second_msgs:?}"
        );
    }
}
