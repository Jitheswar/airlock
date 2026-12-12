//! Session runner: Canonical-IR loop around the single `exec` tool, git
//! `write-tree` snapshots before mutating turns, subagents, and resume.

mod budget;

use crate::context::{ContextManager, DEFAULT_WINDOW};
use crate::error::{ToolError, TResult};
use crate::handoff::Handoff;
use crate::ir::{extract_exec_code, Block, Msg, Role};
use crate::kv::{DiskKv, SessionStore};
use crate::profiles::{Ablation, ModelProfile};
use crate::provider::{CompleteOpts, ProviderChain};
use crate::routing::{Route, RoutingPolicy, TurnSignal};
use crate::sandbox::{Sandbox, SandboxLimits, SandboxOutcome};
use crate::security::Boundary;
use crate::steering::SteeringQueue;
use crate::policy::PolicyConfig;
use crate::tools::Broker;
use crate::usage_limit::UsageLimit;
use serde_json::{json, Value};
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(test)]
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;

pub const INLINE_TOOL_LIMIT: usize = 20;

pub use crate::snapshots::{git_rewind, git_snapshot};

/// Live notice emitted during a turn (used by the interactive UI to show
/// what the model is doing, Claude-Code style).
#[derive(Clone)]
pub enum TurnNotice {
    ResponseStarted,
    TextDelta(String),
    Message(String),
    Meter(ResourceMeter),
    Exec { code: String, outcome: Box<SandboxOutcome> },
}
pub type TurnObserver = std::sync::Arc<dyn Fn(&TurnNotice) + Send + Sync>;

pub fn render_ledger_value(out: &SandboxOutcome) -> Value {
    let mut result = json!({
        "status": out.status_line,
        "elapsed_ms": out.elapsed_ms,
        "texts": out.texts,
        "media": out.media,
        "plan": out.plan,
        "done": out.done,
        "calls": out.calls,
        "aborted_orphans": out.aborted_orphans,
        "error": out.error,
        "ledger": out.ledger,
        // Sorted-last key: the dynamic meter is appended at the very end of
        // the tool result by the IR compiler, never into the static prefix.
        "zz_signal": out.status_line,
    });
    if let Some(failure) = &out.command_failure { result["command_failure"] = json!(failure); }
    result
}

/// Stamp the full per-turn resource meter onto a direct exec result (CLI
/// `exec`, daemon `exec`) so every exec() return carries the same footer as
/// an agent turn.
pub fn apply_exec_meter(out: &mut SandboxOutcome, turn: usize, deadline_ms: u64, ctx_limit: usize) {
    let ctx_tokens = out.texts.iter().map(|t| crate::kv::est_tokens(t)).sum();
    let meter = ResourceMeter { ctx_tokens, ctx_limit, cache_hit_rate: None, cost_usd: None };
    let status = meter.render(turn, out.elapsed_ms, deadline_ms);
    out.status_line = Some(status.clone());
    out.ledger.push(status);
}

/// Measure the same serialized bytes as the event representation without
/// building a temporary JSON tree and string for every historical message.
fn history_size(messages: &[Msg]) -> usize {
    #[derive(Default)]
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    let mut counter = Counter::default();
    for message in messages {
        serde_json::to_writer(&mut counter, message).expect("canonical message is serializable");
    }
    counter.0
}

pub fn events_to_history(events: &[crate::kv::Event]) -> Vec<Msg> {
    let mut out = Vec::new();
    let mut prompt_start = None;
    for (index, ev) in events.iter().enumerate() {
        // A terminal can disappear while the worker is parked. A saved
        // pause is never permission to retry in a later conversation.
        let abandoned = ev.kind == "usage_limit"
            && !events.get(index + 1).is_some_and(|next| matches!(next.kind.as_str(), "usage_resumed" | "cancelled"));
        if matches!(ev.kind.as_str(), "user" | "assistant" | "steering" | "clarify" | "rewind") {
            close_unfinished_tool_call(&mut out);
        }
        match ev.kind.as_str() {
            "user" => {
                prompt_start = Some(out.len());
                if let Some(t) = ev.data.get("text").and_then(|v| v.as_str()) { out.push(Msg::user(t)); }
            }
            kind if kind == "cancelled" || kind == "context_limit" || abandoned || (kind == "provider_error" && ev.data["code"] == "usage_limit") => {
                if let Some(start) = prompt_start.take() {
                    // Unanswered prompts must not become instructions on resume.
                    // Retain executed tools and their results as a complete pair.
                    if out[start..].iter().any(|m| m.role == Role::Tool) {
                        let message = if kind == "context_limit" {
                            "[Turn stopped at the context limit. Check current files before continuing.]"
                        } else if kind == "cancelled" {
                            "[Turn cancelled by user. Do not resume unless asked.]"
                        } else {
                            "[Turn stopped at a usage limit. Do not resume unless asked.]"
                        };
                        out.push(Msg::assistant_text(message));
                    } else {
                        out.truncate(start);
                    }
                }
            }
            "compaction" => { prompt_start = Some(budget::replay(&mut out, &ev.data)); }
            "rewind" => {
                if let Some(turn) = ev.data["turn"].as_u64() {
                    out.push(Msg::assistant_text(&format!("[Workspace rewound to before turn {turn}. Recheck files before editing.]")));
                }
            }
            "steering" => {
                if let Some(t) = ev.data.get("text").and_then(|v| v.as_str()) {
                    out.push(Msg::user(&format!("[steering] {t}")));
                }
            }
            "clarify" => {
                if let Some(q) = ev.data.get("question").and_then(|v| v.as_str()) {
                    let bg = ev.data.get("background").and_then(|v| v.as_array())
                        .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
                    out.push(Msg::user(&format!("[clarification requested] {q} — background tasks allowed to continue: {}",
                        if bg.is_empty() { "none" } else { &bg })));
                }
            }
            "assistant" => {
                if let Some(m) = ev.data.get("msg").and_then(Msg::from_value) { out.push(m); }
            }
            "tool" => {
                let id = ev.data.get("tool_call_id").and_then(|v| v.as_str()).unwrap_or("call");
                let result = ev.data.get("result").cloned().unwrap_or(Value::Null);
                let is_err = ev.data.get("is_error").and_then(|v| v.as_bool()).unwrap_or(false);
                out.push(Msg::tool_result(id, result, is_err));
            }
            _ => {}
        }
    }
    close_unfinished_tool_call(&mut out);
    out
}

fn close_unfinished_tool_call(history: &mut Vec<Msg>) {
    if let Some(message) = history.last().filter(|m| m.role == Role::Assistant) {
        let calls = message.content.iter().filter_map(|block| {
            if let crate::ir::Block::ToolCall { id, .. } = block {
                Some(Msg::tool_result(id, json!({
                    "interrupted": true,
                    "error": "The prior process ended before recording the tool result. Verify the workspace before retrying."
                }), true))
            } else { None }
        }).collect::<Vec<_>>();
        history.extend(calls);
    }
}

/// One-line per-turn resource meter. It is appended only to the latest
/// `exec()` result (see `render_ledger_value` / `ir::tool_result_signal`), so
/// provider KV caches over the static system+tool prefix stay intact.
#[derive(Debug, Clone)]
pub struct ResourceMeter {
    pub ctx_tokens: usize,
    pub ctx_limit: usize,
    pub cache_hit_rate: Option<f64>,
    pub cost_usd: Option<f64>,
}

impl Default for ResourceMeter {
    fn default() -> Self { Self { ctx_tokens: 0, ctx_limit: DEFAULT_WINDOW, cache_hit_rate: None, cost_usd: None } }
}

impl ResourceMeter {
    pub fn render(&self, turn: usize, elapsed_ms: u64, deadline_ms: u64) -> String {
        let ctx_k = self.ctx_tokens / 1000;
        let limit_k = self.ctx_limit / 1000;
        let cost = match self.cost_usd { Some(c) => format!("${c:.4}"), None => "n/a".into() };
        let elapsed = elapsed_ms as f64 / 1000.0;
        let deadline = if deadline_ms > 0 { format!("{:.1}s", deadline_ms as f64 / 1000.0) } else { "no deadline".into() };
        let cache = self.cache_hit_rate.map_or_else(|| "n/a".into(), |rate| format!("{:.0}%", rate * 100.0));
        format!("[turn {turn} | ctx: {ctx_k}k/{limit_k}k | cache: {cache} | cost: {cost} | elapsed: {elapsed:.1}s/{deadline}]")
    }
}

pub struct TurnClock {
    start: Instant,
    pub deadline_ms: u64,
    pub meter: ResourceMeter,
}

impl TurnClock {
    pub fn new(deadline_ms: u64) -> Self { Self { start: Instant::now(), deadline_ms, meter: ResourceMeter::default() } }
    pub fn elapsed_ms(&self) -> u64 { self.start.elapsed().as_millis() as u64 }
    pub fn deadline(&self) -> Option<Instant> {
        (self.deadline_ms != 0).then(|| self.start.checked_add(std::time::Duration::from_millis(self.deadline_ms))).flatten()
    }
    pub fn status(&self, turn: usize) -> String {
        self.meter.render(turn, self.elapsed_ms(), self.deadline_ms)
    }
}

pub struct Runner {
    pub root: PathBuf,
    pub store: SessionStore,
    pub broker: Broker,
    pub chain: ProviderChain,
    pub limits: SandboxLimits,
    pub max_turns: usize,
    /// Run deadline in ms (0 = none); surfaced on every exec result.
    pub deadline_ms: u64,
    /// Single-variable ablation overrides (bench). Empty in normal runs:
    /// prompt/effort/thinking/subagents all come from the per-model profile.
    pub ablation: Ablation,
    /// 3-axis routing policy (default = derive from the resolved profile).
    pub routing: RoutingPolicy,
    /// Live steering inbox injected at turn boundaries.
    pub steering: SteeringQueue,
    /// host (isolated) vs external (container) security boundary.
    pub boundary: Boundary,
    /// Explicit three-bucket decision policy.
    pub policy: PolicyConfig,
}

impl Runner {
    pub fn signatures_for_prompt(&self) -> Vec<String> {
        let tools = self.broker.all_tools();
        if tools.len() <= INLINE_TOOL_LIMIT {
            let mut sigs = self.broker.signatures();
            sigs.sort();
            sigs
        } else {
            vec![
                "tools.search(q:string):Promise<string[]>".into(),
                "tools.describe(name:string):Promise<string>".into(),
                format!("({} tools total — search before use)", tools.len()),
            ]
        }
    }

    /// Effective profile for this run: the chain's primary-model profile
    /// with any bench ablation applied on top.
    pub fn effective_profile(&self) -> ModelProfile {
        self.ablation.apply(self.chain.primary_profile())
    }

    pub fn run_prompt(&self, prompt: &str) -> TResult<String> {
        self.run_prompt_observed(prompt, None)
    }

    pub fn run_prompt_observed(&self, prompt: &str, observer: Option<TurnObserver>) -> TResult<String> {
        self.run_prompt_with_stream(prompt, observer, false)
    }

    pub fn run_prompt_with_stream(&self, prompt: &str, observer: Option<TurnObserver>, stream: bool) -> TResult<String> {
        self.run_prompt_with_wait(prompt, observer, stream, None)
    }

    /// The wait handler blocks until the user permits one retry or cancels.
    /// Keep the run lock, context, policy, turn budget and tool results alive.
    pub fn run_prompt_with_wait(&self, prompt: &str, observer: Option<TurnObserver>, stream: bool,
        wait: Option<&dyn Fn(UsageLimit) -> bool>,
    ) -> TResult<String> {
        let _run = self.store.lock_run()?;
        let events = self.store.read_all()?;
        let profile = self.effective_profile();
        let sys_prompt: &'static str = profile.prompt_profile.prompt();
        let caps = self.chain.primary_caps();
        // A default routing policy derives tier/context mode from the model
        // profile; explicit CLI policy wins.
        let routing = if self.routing == RoutingPolicy::default() {
            RoutingPolicy::for_profile(profile.prompt_profile, profile.default_effort,
                caps.may_switch_effort(), None, crate::ir::Speed::Standard)
        } else { self.routing.clone() };
        let broker = self.broker.clone().with_boundary(self.boundary)
            .with_policy(self.policy.clone()).with_subagents(profile.allow_subagents);
        for event in &events {
            for source in event.data["taint"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                broker.force_taint(source);
            }
        }
        broker.attach_session(&self.store)?;
        let kv = self.store.kv();
        let cm = ContextManager::resume(kv.clone(), &events)?;
        broker.set_context_manager(cm.clone());
        let prompt = crate::security::redact(prompt);
        self.store.append("user", json!({"text": prompt}))?;
        let mut history = events_to_history(&events);
        let mut active = history.len();
        history.push(Msg::user(&prompt));
        let mut signatures = self.signatures_for_prompt();
        if self.boundary == Boundary::FullAccess {
            signatures.push("Full access: shell runs as the user with network and no approval. Explicit file paths may leave the workspace. Rewind covers only eligible workspace files.".into());
        }
        let mut clock = TurnClock::new(self.deadline_ms);
        let start_turn = crate::snapshots::next_turn(&events);
        let mut final_text = String::new();
        let mut signal = TurnSignal::Normal;
        let mut estimated_cost = Some(0.0);
        let mut session_cost = events.iter().filter(|e| e.kind == "assistant").try_fold(0.0, |sum, event| {
            event.data["estimated_cost"].as_f64().map(|cost| sum + cost)
        });
        let mut budget = budget::Budget::new(self.chain.context_window(), profile.auto_compact,
            routing.self_manage_context, sys_prompt, &signatures);
        budget.resume(&events, &profile.model);
        drop(events);
        let mut completed = false;

        let check_turn = |turn: u64, clock: &TurnClock| -> TResult<()> {
            if broker.cancellation().is_cancelled() {
                broker.settle_cancelled_jobs();
                let pending = self.steering.drain()?;
                self.store.append("cancelled", json!({
                    "turn":turn, "elapsed_ms":clock.elapsed_ms(), "discarded_steering":pending.len(),
                }))?;
                return Err(ToolError::cancelled());
            }
            if clock.deadline().is_some_and(|d| Instant::now() >= d) {
                self.store.append("deadline", json!({"turn":turn,"elapsed_ms":clock.elapsed_ms()}))?;
                return Err(ToolError::new("deadline", "prompt deadline reached"));
            }
            Ok(())
        };

        let drain_notes = |history: &mut Vec<Msg>| -> TResult<()> {
            for note in self.steering.drain()? {
                self.store.append("steering", json!({"text": note.text}))?;
                history.push(Msg::user(&format!("[steering] {}", note.text)));
            }
            Ok(())
        };

        for turn in start_turn..start_turn.saturating_add(self.max_turns as u64) {
            check_turn(turn, &clock)?;
            drain_notes(&mut history)?;

            let turn_no = (turn - start_turn + 1) as usize;
            let route: Route = routing.decide(signal);
            let observe_text = |text: Option<&str>| {
                if let Some(obs) = &observer {
                    match text {
                        Some(text) => obs(&TurnNotice::TextDelta(text.to_owned())),
                        None => obs(&TurnNotice::ResponseStarted),
                    }
                }
            };
            let (response, prompt_bytes) = loop {
                let prompt_bytes = match budget.prepare(&self.store, &cm, &mut history, &mut active) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        self.store.append("context_limit", json!(error))?;
                        return Err(error);
                    }
                };
                check_turn(turn, &clock)?;
                let mut msgs = vec![Msg::system(sys_prompt)];
                msgs.extend(history.iter().cloned());
                let opts = CompleteOpts {
                    effort_override: self.ablation.effort,
                    thinking_override: self.ablation.thinking_mode,
                    speed: Some(route.speed),
                    routed_effort: Some(route.effort),
                    managed_context: budget.automatic,
                    max_output_tokens: Some(budget.output),
                    cancel: broker.cancellation().clone(),
                    deadline: clock.deadline(),
                };
                let error = match self.chain.complete_observed(
                    &msgs, &signatures, opts,
                    (stream && observer.is_some()).then_some(&observe_text), budget.estimate(prompt_bytes),
                ) {
                    Ok(response) => break (response, prompt_bytes),
                    Err(error) => error,
                };
                check_turn(turn, &clock)?;
                let (Some(wait), Some(limit)) = (wait, UsageLimit::from_error(&error)) else {
                    self.store.append(if error.code == "deadline" { "deadline" } else { "provider_error" }, json!(error))?;
                    return Err(error);
                };
                self.store.append("usage_limit", json!({"turn": turn, "limit": limit}))?;
                let paused = Instant::now();
                if !wait(limit) {
                    broker.cancellation().cancel();
                }
                clock.start += paused.elapsed();
                check_turn(turn, &clock)?;
                self.store.append("usage_resumed", json!({"turn": turn}))?;
                // A second terminal may have sent instructions during the wait.
                drain_notes(&mut history)?;
            };
            estimated_cost = estimated_cost.zip(response.estimated_cost).map(|(total, next)| total + next);
            if let Some(usage) = &response.usage {
                budget.observe(prompt_bytes, usage.input_tokens);
            }
            clock.meter = ResourceMeter {
                ctx_tokens: budget.estimate(prompt_bytes),
                ctx_limit: budget.window,
                cache_hit_rate: response.usage.as_ref().and_then(|u| u.cache_rate()),
                cost_usd: estimated_cost,
            };
            session_cost = session_cost.zip(response.estimated_cost).map(|(total, next)| total + next);
            if let Some(obs) = &observer {
                let meter = ResourceMeter { cost_usd: session_cost, ..clock.meter.clone() };
                obs(&TurnNotice::Meter(meter));
            }
            for h in &response.failover { self.store.append("failover", json!(h))?; }
            let mut assistant = response.message;
            let exec = extract_exec_code(&assistant)?;
            for block in &mut assistant.content {
                match block {
                    Block::Text { text } => crate::security::clean(text),
                    Block::ToolCall { args, .. } => crate::security::scrub(args),
                    _ => (),
                }
            }
            final_text = assistant.text_only();
            check_turn(turn, &clock)?;
            self.store.append("assistant", json!({
                "msg": assistant.to_value(), "usage": response.usage, "estimated_cost": response.estimated_cost,
                "model": if response.model.is_empty() { profile.model.clone() } else { response.model.clone() },
                "prompt_bytes": prompt_bytes,
            }))?;
            history.push(assistant);
            let Some((call_id, code)) = exec else {
                if response.truncated {
                    self.store.append("truncated", json!({"turn": turn}))?;
                    return Err(ToolError::retry(
                        "output_truncated",
                        "response truncated at max output tokens; resume to continue",
                    ));
                }
                completed = true;
                break;
            };
            if let Some(obs) = &observer { obs(&TurnNotice::Message(final_text.clone())); }
            let checkpoint = crate::snapshots::Checkpoint::new(&self.store, Some(turn));
            let step = broker.clone().with_deadline(clock.deadline()).with_checkpoint(std::sync::Arc::new(checkpoint));
            let mut outcome = Sandbox::new(step, kv.clone(), self.limits.clone()).run(&code);
            let status = clock.status(turn_no);
            outcome.status_line = Some(status.clone());
            outcome.ledger.push(status);
            if let Some(obs) = &observer {
                obs(&TurnNotice::Exec { code: code.clone(), outcome: Box::new(outcome.clone()) });
            }
            if let Some(plan) = &outcome.plan { budget.plan = Some(plan.clone()); }
            let result = render_ledger_value(&outcome);
            let is_err = outcome.error.is_some();
            let result_bytes = cm.record_size(turn, &call_id, &result)?;
            let mut tool = json!({
                "turn": turn, "tool_call_id": call_id, "code": code, "result": result,
                "result_bytes": result_bytes, "is_error": is_err, "taint": broker.taint_sources()
            });
            let changes = cm.take_changes();
            if !changes.is_empty() { tool["pruned"] = json!(changes); }
            self.store.append("tool", tool)?;
            check_turn(turn, &clock)?;
            if !final_text.is_empty() { final_text.push('\n'); }
            for t in &outcome.texts { final_text.push_str(t); final_text.push('\n'); }
            history.push(Msg::tool_result(&call_id, result, is_err));

            // Structured handoff on completion: only a validated handoff ends
            // the run early; malformed ones are reported and the loop goes on.
            if let Some(hv) = outcome.handoff.clone() {
                match serde_json::from_value::<Handoff>(hv) {
                    Ok(h) if h.validate().is_ok() => {
                        let rendered = h.render();
                        self.store.append("handoff", json!(h))?;
                        final_text.push('\n');
                        final_text.push_str(&rendered);
                        completed = true;
                        break;
                    }
                    Ok(h) => {
                        self.store.append("handoff_invalid", json!({"error": "handoff exceeds limits or has empty items", "received": h}))?;
                    }
                    Err(e) => { self.store.append("handoff_invalid", json!({"error": e.to_string()}))?; }
                }
            }
            // Non-blocking clarification: background jobs keep running.
            if let Some(c) = broker.take_clarification() {
                self.store.append("clarify", json!(c))?;
                final_text.push_str(&format!("\n[awaiting clarification] {} — allowed background tasks: {}",
                    c.question, if c.background.is_empty() { "none".into() } else { c.background.join(", ") }));
                return Ok(final_text);
            }
            let mutating = outcome.done.iter().filter(|d| !d.starts_with("[JOB_WAIT]")).count();
            let text_bytes: usize = outcome.texts.iter().map(|t| t.len()).sum();
            signal = if is_err { TurnSignal::CrashRecovery }
                else if mutating == 0 && text_bytes < 2000 { TurnSignal::MechanicalRead }
                else { TurnSignal::Normal };
        }
        if !completed {
            self.store.append("turn_limit", json!({"max_turns":self.max_turns}))?;
            return Err(ToolError::retry("turn_limit", format!("reached {} model turns; resume the session to continue", self.max_turns)));
        }
        self.store.append("completed", json!({}))?;
        Ok(final_text)
    }
}

pub fn install_agent_runner(broker: &Broker, chain: ProviderChain, limits: SandboxLimits, kv: DiskKv) {
    broker.set_agent_runner(Arc::new(move |parent, prompt, schema| {
        let broker = parent.clone().with_subagents(false).without_background();
        let base = chain.primary_profile().prompt_profile.prompt();
        let system = format!("{base}\nYou are a subagent. Return JSON matching this schema: {}.", crate::ir::deterministic_json(schema));
        let mut messages = vec![Msg::system(&system), Msg::user(prompt)];
        let options = CompleteOpts {
            deadline: broker.deadline(), cancel: broker.cancellation().clone(), ..Default::default()
        };
        let assistant = chain.complete(&messages, &[], options.clone())?.message;
        let reply = if let Some((id, code)) = extract_exec_code(&assistant)? {
            let outcome = Sandbox::new(broker, kv.clone(), limits.clone()).run(&code);
            messages.push(assistant);
            messages.push(Msg::tool_result(&id, render_ledger_value(&outcome), outcome.error.is_some()));
            let reply = chain.complete(&messages, &[], options)?.message;
            if extract_exec_code(&reply)?.is_some() {
                return Err(ToolError::new("agent_turn_limit", "subagent can execute at most one tool call"));
            }
            reply
        } else {
            assistant
        };
        parse_json_value(&reply.text_only(), schema)
    }));
}

fn parse_json_value(text: &str, schema: &Value) -> TResult<Value> {
    let cleaned = text.trim().trim_start_matches("```json").trim_start_matches("```").trim_end_matches("```").trim();
    let v: Value = serde_json::from_str(cleaned)
        .map_err(|e| ToolError::retry("agent_output", format!("subagent did not return JSON: {e}: {}", crate::tools::truncate(text, 300))))?;
    crate::schema::validate(&v, schema)?;
    Ok(v)
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{Endpoint, HttpTransport, ProviderChain};
    use crate::ir::WireKind;
    use crate::tools::Broker;
    use std::sync::{Arc as StdArc, Mutex};

    struct ScriptMock { bodies: Mutex<Vec<Value>>, idx: Mutex<usize> }
    impl HttpTransport for ScriptMock {
        fn post_json(&self, _u: &str, _b: &Value, _h: &[(String, String)]) -> TResult<(u16, Value, String)> {
            let mut i = self.idx.lock().unwrap();
            let v = self.bodies.lock().unwrap().get(*i).cloned()
                .unwrap_or(json!({"choices":[{"message":{"content":"ok"}}]}));
            *i += 1;
            Ok((200, v.clone(), v.to_string()))
        }
    }
    fn git_init(root: &Path) {
        for a in [&["init", "-q"][..], &["config", "user.email", "t@t"][..], &["config", "user.name", "t"][..]] {
            Command::new("git").args(a).current_dir(root).output().unwrap();
        }
    }
    #[test]
    fn snapshot_and_rewind() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        git_init(root);
        std::fs::write(root.join("a.txt"), "v1").unwrap();
        let store = SessionStore::open(root, "snap1").unwrap();
        let tree = git_snapshot(root, &store, 0).unwrap().unwrap();
        assert!(!tree.is_empty());
        std::fs::write(root.join("a.txt"), "v2").unwrap();
        std::fs::write(root.join("b.txt"), "new").unwrap();
        let active_job = store.lock_jobs(true).unwrap();
        assert_eq!(git_rewind(root, &store, 0).unwrap_err().code, "session_busy");
        drop(active_job);
        git_rewind(root, &store, 0).unwrap();
        assert_eq!(std::fs::read_to_string(root.join("a.txt")).unwrap(), "v1");
        assert!(!root.join("b.txt").exists(), "file added after snapshot must be removed");
    }
    #[test]
    fn runner_exec_loop_and_resume() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        git_init(root);
        std::fs::write(root.join("hello.txt"), "world").unwrap();
        let store = SessionStore::open(root, "run1").unwrap();
        let broker = Broker::new(root.to_owned(), StdArc::new(|_| true));
        let call_body = json!({"choices":[{"message":{"content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"exec","arguments": "{\"code\":\"const r=await tools.fs.read({path:\\\"hello.txt\\\"}); text(r.content);\"}"}}]}}]});
        let final_body = json!({"choices":[{"message":{"content":"done-loop"}}]});
        let mock = StdArc::new(ScriptMock { bodies: Mutex::new(vec![call_body, final_body]), idx: Mutex::new(0) });
        let chain = ProviderChain::with_transport(vec![Endpoint {
            provider: "mock".into(), kind: WireKind::OpenAiCompat, base: "http://mock/v1".into(),
            model: "m".into(), fast_model: None, api_key: "k".into(), caps: crate::ir::ProviderCapabilities::default(),
        }], mock);
        let runner = Runner { root: root.to_owned(), store: store.clone(), broker, chain, limits: SandboxLimits::default(), max_turns: 4, deadline_ms: 0, ablation: Ablation::default(), routing: Default::default(), steering: Default::default(), boundary: Default::default(), policy: Default::default() };
        let out = runner.run_prompt("read hello").unwrap();
        assert!(out.contains("done-loop"), "{out}");
        let evs = store.read_all().unwrap();
        assert!(evs.iter().any(|e| e.kind == "tool"));
        assert!(evs.iter().all(|e| e.kind != "snapshot"));
        assert!(evs.iter().any(|e| e.kind == "user"));
        // resume: history rebuilds without error
        let hist = events_to_history(&evs);
        assert!(hist.len() >= 3);
    }
    #[test]
    fn turn_clock_formats_real_signals() {
        let c = TurnClock::new(90_000);
        let st = c.status(3);
        assert!(st.starts_with("[turn 3 | ctx: "), "{st}");
        assert!(st.contains(" | cache: n/a | cost: n/a | elapsed: "), "{st}");
        assert!(st.contains("/90.0s]"), "{st}");
        let c0 = TurnClock::new(0);
        assert!(c0.status(1).contains("no deadline"), "{}", c0.status(1));
        let past = TurnClock { start: Instant::now() - std::time::Duration::from_secs(5), deadline_ms: 1000, meter: ResourceMeter::default() };
        assert!(past.deadline().is_some_and(|d| Instant::now() > d));
        assert!(TurnClock::new(0).deadline().is_none());
    }

    struct CaptureMock { requests: Mutex<Vec<Value>>, idx: Mutex<usize> }
    impl HttpTransport for CaptureMock {
        fn post_json(&self, _u: &str, b: &Value, _h: &[(String, String)]) -> TResult<(u16, Value, String)> {
            self.requests.lock().unwrap().push(b.clone());
            let mut i = self.idx.lock().unwrap();
            let v = if *i == 0 {
                let code = "try { await tools.agent.run({prompt:'x'}); text('ran'); } catch (e) { text('err:' + e.code); }";
                let args = serde_json::to_string(&json!({"code": code})).unwrap();
                json!({"choices":[{"message":{"content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"exec","arguments":args}}]}}]})
            } else { json!({"choices":[{"message":{"content":"final-answer"}}]}) };
            *i += 1;
            Ok((200, v.clone(), v.to_string()))
        }
    }

    #[test]
    fn runner_surfaces_elapsed_and_profile_prompt() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        std::fs::write(root.join("hello.txt"), "world").unwrap();
        let store = SessionStore::open(root, "timing1").unwrap();
        let broker = Broker::new(root.to_owned(), StdArc::new(|_| true));
        let mock = StdArc::new(CaptureMock { requests: Mutex::new(vec![]), idx: Mutex::new(0) });
        let chain = ProviderChain::with_transport(vec![Endpoint {
            provider: "mock".into(), kind: WireKind::OpenAiCompat, base: "http://mock/v1".into(),
            model: "some-small-model".into(), fast_model: None, api_key: "k".into(), caps: crate::ir::ProviderCapabilities::default(),
        }], mock.clone());
        // guided ablation + subagents off, deadline set: all visible on the wire/result
        let runner = Runner { root: root.to_owned(), store: store.clone(), broker: broker.clone(), chain,
            limits: SandboxLimits::default(), max_turns: 4, deadline_ms: 120_000,
            ablation: Ablation { prompt_profile: Some(crate::profiles::PromptProfile::Guided),
                allow_subagents: Some(false), ..Default::default() },
            routing: Default::default(), steering: Default::default(),
            boundary: Default::default(), policy: Default::default() };
        let out = runner.run_prompt("do a thing").unwrap();
        assert!(out.contains("final-answer"), "{out}");
        // guided prompt went out (small-model tier text), not the minimal one
        let req = mock.requests.lock().unwrap()[0].to_string();
        assert!(req.contains("no direct filesystem"), "guided prompt expected in request");
        // every exec result carries the real timing signal
        let evs = store.read_all().unwrap();
        let tool = evs.iter().find(|e| e.kind == "tool").expect("tool event");
        let status = tool.data["result"]["status"].as_str().unwrap_or("");
        assert!(status.starts_with("[turn 1 | ctx: "), "status={status}");
        assert!(status.contains(" | cache: ") && status.contains("/120.0s]"), "status={status}");
        // subagent gate from the profile fired inside the sandbox exec
        let texts = tool.data["result"]["texts"].to_string();
        assert!(texts.contains("err:subagents_disabled"), "subagent gate must fire in exec, texts={texts}");
    }

    #[test]
    fn deadline_stops_loop() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let store = SessionStore::open(root, "dl1").unwrap();
        let broker = Broker::new(root.to_owned(), StdArc::new(|_| true));
        // model always asks for another exec; a 1ms deadline must stop it
        // long before max_turns (25) is reached.
        let args = serde_json::to_string(&json!({"code": "text(1)"})).unwrap();
        let call_body = json!({"choices":[{"message":{"content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"exec","arguments":args}}]}}]});
        let mock = StdArc::new(ScriptMock { bodies: Mutex::new(vec![call_body]), idx: Mutex::new(0) });
        let chain = ProviderChain::with_transport(vec![Endpoint {
            provider: "mock".into(), kind: WireKind::OpenAiCompat, base: "http://mock/v1".into(),
            model: "m".into(), fast_model: None, api_key: "k".into(), caps: crate::ir::ProviderCapabilities::default(),
        }], mock);
        let runner = Runner { root: root.to_owned(), store: store.clone(), broker, chain,
            limits: SandboxLimits::default(), max_turns: 25, deadline_ms: 1, ablation: Ablation::default(), routing: Default::default(), steering: Default::default(), boundary: Default::default(), policy: Default::default() };
        assert_eq!(runner.run_prompt("loop forever").unwrap_err().code, "deadline");
        let evs = store.read_all().unwrap();
        let tools = evs.iter().filter(|e| e.kind == "tool").count();
        assert!(tools < 25, "deadline must stop the loop, ran {tools} execs");
        assert!(evs.iter().any(|e| e.kind == "deadline"), "deadline event recorded");
    }

    struct SeqMock { bodies: Mutex<Vec<Value>>, requests: Mutex<Vec<Value>> }
    impl HttpTransport for SeqMock {
        fn post_json(&self, _u: &str, b: &Value, _h: &[(String, String)]) -> TResult<(u16, Value, String)> {
            let mut reqs = self.requests.lock().unwrap();
            reqs.push(b.clone());
            let i = reqs.len() - 1;
            let v = self.bodies.lock().unwrap().get(i).cloned()
                .unwrap_or_else(|| json!({"choices":[{"message":{"content":"final"}}]}));
            let status = if v["error"]["type"] == "usage_limit_reached" { 429 } else { 200 };
            Ok((status, v.clone(), v.to_string()))
        }
    }
    fn exec_response(code: &str) -> Value {
        json!({"choices":[{"message":{"content":"","tool_calls":[{"id":"c","type":"function","function":{"name":"exec","arguments":serde_json::to_string(&json!({"code":code})).unwrap()}}]}}]})
    }
    fn text_response(s: &str) -> Value { json!({"choices":[{"message":{"content":s}}]}) }
    fn seq_chain(mock: StdArc<SeqMock>, model: &str, caps: crate::ir::ProviderCapabilities, profiles: crate::profiles::Profiles) -> ProviderChain {
        ProviderChain::with_transport(vec![Endpoint {
            provider: "mock".into(), kind: WireKind::OpenAiCompat, base: "http://mock/v1".into(),
            model: model.into(), fast_model: None, api_key: "k".into(), caps,
        }], mock).with_profiles(profiles)
    }
    fn full_runner(root: &Path, store: SessionStore, broker: Broker, chain: ProviderChain) -> Runner {
        Runner { root: root.to_path_buf(), store, broker, chain, limits: SandboxLimits::default(),
            max_turns: 6, deadline_ms: 0, ablation: Ablation::default(),
            routing: Default::default(), steering: Default::default(),
            boundary: Default::default(), policy: Default::default() }
    }

    #[test]
    fn waiting_retries_only_the_interrupted_request_without_spending_another_turn() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::open(dir.path(), "pause").unwrap();
        let broker = Broker::new(dir.path().to_owned(), StdArc::new(|_| false));
        let limited = json!({"error":{"type":"usage_limit_reached","resets_in_seconds":200}});
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![
            exec_response("text('once')"), limited.clone(), limited, text_response("done")
        ]), requests: Mutex::new(vec![]) });
        let chain = seq_chain(mock.clone(), "m", Default::default(), crate::profiles::Profiles::empty());
        let mut runner = full_runner(dir.path(), store.clone(), broker, chain);
        runner.max_turns = 2;
        let waits = std::cell::Cell::new(0);
        let wait = |limit: UsageLimit| {
            assert!(limit.reset_at.is_some());
            assert!(store.lock_run().is_err());
            waits.set(waits.get() + 1);
            if waits.get() == 2 { runner.steering.submit_text("keep edits small").unwrap(); }
            true
        };
        assert_eq!(runner.run_prompt_with_wait("start", None, false, Some(&wait)).unwrap(), "done");
        let requests = mock.requests.lock().unwrap();
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[1], requests[2]);
        assert!(requests[3].to_string().contains("keep edits small"));
        let events = store.read_all().unwrap();
        for (kind, expected) in [("user",1),("tool",1),("assistant",2),("usage_limit",2),("usage_resumed",2),("completed",1)] {
            assert_eq!(events.iter().filter(|e| e.kind == kind).count(), expected, "{kind}");
        }
    }

    #[test]
    fn cancelling_a_wait_never_retries_or_replays_the_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::open(dir.path(), "cancel-wait").unwrap();
        let broker = Broker::new(dir.path().to_owned(), StdArc::new(|_| false));
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![
            json!({"error":{"type":"usage_limit_reached"}})
        ]), requests: Mutex::new(vec![]) });
        let chain = seq_chain(mock.clone(), "m", Default::default(), crate::profiles::Profiles::empty());
        let runner = full_runner(dir.path(), store.clone(), broker, chain);
        let error = runner.run_prompt_with_wait("do not retry", None, false, Some(&|_| false)).unwrap_err();
        assert_eq!(error.code, "cancelled");
        assert_eq!(mock.requests.lock().unwrap().len(), 1);
        let events = store.read_all().unwrap();
        assert_eq!(events.last().unwrap().kind, "cancelled");
        assert!(events_to_history(&events).is_empty());
        assert!(events_to_history(&events[..events.len() - 1]).is_empty(), "terminal closed before cancel");
    }

    #[test]
    fn cancellation_during_approval_stops_tools_and_keeps_history_paired() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let store = SessionStore::open(root, "stop").unwrap();
        let token = crate::CancellationToken::new();
        let stop = token.clone();
        let queue = SteeringQueue::in_memory();
        let notes = queue.clone();
        let broker = Broker::new(root.to_owned(), StdArc::new(move |_| {
            notes.submit_text("now obsolete").unwrap();
            stop.cancel();
            true // A racing approval must not start the command.
        })).with_cancellation(token);
        let call = exec_response("try { await tools.sh.run({cmd:'echo ran > marker',network:true}); } catch {} await tools.fs.write({path:'later',content:'no'});");
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![call]), requests: Mutex::new(vec![]) });
        let chain = seq_chain(mock.clone(), "m", Default::default(), crate::profiles::Profiles::empty());
        let mut runner = full_runner(root, store.clone(), broker, chain);
        runner.steering = queue;
        assert_eq!(runner.run_prompt("start").unwrap_err().code, "cancelled");
        assert!(!root.join("marker").exists() && !root.join("later").exists());
        assert_eq!(runner.steering.pending().unwrap(), 0);
        let events = store.read_all().unwrap();
        assert_eq!(events.last().unwrap().kind, "cancelled");
        assert_eq!(events.last().unwrap().data["discarded_steering"], 1);
        assert!(events.iter().any(|e| e.kind == "tool" && e.data["is_error"] == true));
        let history = events_to_history(&events);
        assert_eq!(history.iter().map(|m| m.role).collect::<Vec<_>>(),
            [Role::User, Role::Assistant, Role::Tool, Role::Assistant]);
        assert!(history[3].text_only().contains("cancelled"));
        assert_eq!(mock.requests.lock().unwrap().len(), 1);
        runner.broker = runner.broker.with_cancellation(Default::default());
        assert_eq!(runner.run_prompt("new prompt").unwrap(), "final");
        assert!(!mock.requests.lock().unwrap()[1].to_string().contains("now obsolete"));
    }

    #[test]
    fn interrupted_provider_prompt_is_never_replayed_on_resume() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::open(dir.path(), "cancel").unwrap();
        let stop = crate::CancellationToken::new();
        let broker = Broker::new(dir.path().to_owned(), StdArc::new(|_| false))
            .with_cancellation(stop.clone());
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![]), requests: Mutex::new(vec![]) });
        let chain = seq_chain(mock.clone(), "m", Default::default(), crate::profiles::Profiles::empty());
        let mut runner = full_runner(dir.path(), store.clone(), broker, chain);
        runner.run_prompt("first").unwrap();
        let observer = StdArc::new(move |notice: &TurnNotice| {
            if matches!(notice, TurnNotice::ResponseStarted) { stop.cancel(); }
        });
        let err = runner.run_prompt_with_stream("discard me", Some(observer), true).unwrap_err();
        assert_eq!(err.code, "cancelled");
        let events = store.read_all().unwrap();
        assert_eq!(events.last().unwrap().kind, "cancelled");
        assert!(!events.iter().any(|e| e.kind == "provider_error"));
        runner.broker = runner.broker.with_cancellation(Default::default());
        assert_eq!(runner.run_prompt("third").unwrap(), "final");
        let requests = mock.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        let last = requests.last().unwrap().to_string();
        assert!(last.contains("first") && last.contains("third") && !last.contains("discard me"));
    }

    #[test]
    fn resource_meter_includes_ctx_cache_cost_and_is_last_in_result() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        std::fs::write(root.join("hello.txt"), "world").unwrap();
        let store = SessionStore::open(root, "meter").unwrap();
        let broker = Broker::new(root.to_owned(), StdArc::new(|_| true));
        let mut call = exec_response("const r=await tools.fs.read({path:'hello.txt'}); text(r.content);");
        call["usage"] = json!({"prompt_tokens":1000,"completion_tokens":200,"prompt_tokens_details":{"cached_tokens":500}});
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![
            call,
            text_response("done")]), requests: Mutex::new(vec![]) });
        let profiles = crate::profiles::parse_config("[models.m]\ninput_per_mtok=1.0\noutput_per_mtok=2.0\n").unwrap();
        let chain = seq_chain(mock.clone(), "m", crate::ir::ProviderCapabilities::default(), profiles);
        let out = full_runner(root, store.clone(), broker, chain).run_prompt("read file").unwrap();
        assert!(out.contains("done"), "{out}");
        let evs = store.read_all().unwrap();
        let tool = evs.iter().find(|e| e.kind == "tool").unwrap();
        let sig = tool.data["result"]["zz_signal"].as_str().unwrap();
        assert!(sig.starts_with("[turn 1 | ctx: "), "{sig}");
        assert!(sig.contains(" | cache: 50% | cost: $0.0009"), "{sig}");
        assert!(sig.contains("elapsed: "), "{sig}");
        assert_eq!(tool.data["result"]["status"].as_str(), Some(sig));
        let reqs = mock.requests.lock().unwrap();
        let wire = reqs[1].to_string();
        assert!(wire.ends_with(&format!("{}\"", sig.replace('"', "\\\""))) || wire.contains(sig), "meter reaches the wire");
    }

    #[test]
    fn history_size_matches_canonical_bytes_with_escaping_and_unicode() {
        let messages = [
            Msg::system("instructions"),
            Msg::user("λ\n\"quoted\""),
            Msg::tool_result("call", json!({"texts":["a\tb", "🚀"]}), false),
        ];
        let canonical: usize = messages.iter().map(|m| m.to_value().to_string().len()).sum();
        assert_eq!(history_size(&messages), canonical);
    }

    #[test]
    fn scrub_secrets_in_requests_events_steering_and_recall() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let store = SessionStore::open(root, "private").unwrap();
        let broker = Broker::new(root.to_owned(), crate::deny_approver());
        let code = r#"text('password=private-output'); setPlan('token=private-plan')"#;
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![
            exec_response(code), text_response("success")]), requests: Mutex::new(vec![]) });
        let chain = seq_chain(mock.clone(), "m", Default::default(), crate::profiles::Profiles::empty());
        let mut runner = full_runner(root, store.clone(), broker, chain);
        runner.steering = store.steering();
        runner.steering.submit_text("Authorization: Bearer private-steer").unwrap();
        assert!(!String::from_utf8(store.file("steering.jsonl").read().unwrap()).unwrap().contains("private-steer"));
        runner.run_prompt("api_key=private-input").unwrap();
        let requests = mock.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        let log = std::fs::read_to_string(store.events_path()).unwrap();
        let recall = store.kv().get_str("context/t0").unwrap();
        for data in [&log, &recall, &requests[1].to_string()] {
            assert!(data.contains("[REDACTED]"), "{data}");
            for secret in ["private-input", "private-steer", "private-output", "private-plan"] {
                assert!(!data.contains(secret), "leaked {secret}");
            }
        }
    }

    #[test]
    fn steering_note_injected_at_next_turn_boundary() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let store = SessionStore::open(root, "steer").unwrap();
        let broker = Broker::new(root.to_owned(), StdArc::new(|_| true));
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![
            exec_response("text('turn-one')"), text_response("done")]), requests: Mutex::new(vec![]) });
        let chain = seq_chain(mock.clone(), "m", crate::ir::ProviderCapabilities::default(), crate::profiles::Profiles::empty());
        let mut runner = full_runner(root, store.clone(), broker, chain);
        runner.steering = crate::steering::SteeringQueue::in_memory();
        runner.steering.submit_text("prefer the smaller patch").unwrap();
        runner.run_prompt("do work").unwrap();
        assert!(store.read_all().unwrap().iter().any(|e| e.kind == "steering"));
        let reqs = mock.requests.lock().unwrap();
        assert!(reqs[1].to_string().contains("[steering] prefer the smaller patch"), "note injected at boundary");
    }

    #[test]
    fn structured_handoff_enforced_on_completion() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let store = SessionStore::open(root, "handoff").unwrap();
        let broker = Broker::new(root.to_owned(), StdArc::new(|_| true));
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![
            exec_response("handoff({what_changed:['a.rs'],what_checked:['cargo test'],needs_attention:['review diff']}); text('working');"),
            text_response("should not be reached")]), requests: Mutex::new(vec![]) });
        let chain = seq_chain(mock.clone(), "m", crate::ir::ProviderCapabilities::default(), crate::profiles::Profiles::empty());
        let out = full_runner(root, store.clone(), broker, chain).run_prompt("fix a.rs").unwrap();
        assert!(out.contains("HANDOFF") && out.contains("- changed: a.rs") && out.contains("- attention: review diff"), "{out}");
        assert!(!out.contains("should not be reached"), "valid handoff ends the run");
        assert!(store.read_all().unwrap().iter().any(|e| e.kind == "handoff"));
    }

    #[test]
    fn dynamic_effort_dials_only_with_cache_safe_caps() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let store = SessionStore::open(root, "effort").unwrap();
        let broker = Broker::new(root.to_owned(), StdArc::new(|_| true));
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![
            exec_response("const r=await tools.fs.read({path:'hello.txt'}); text(r.content);"),
            exec_response("const r=await tools.fs.read({path:'hello.txt'}); text(r.content);"),
            text_response("done")]), requests: Mutex::new(vec![]) });
        std::fs::write(root.join("hello.txt"), "world").unwrap();
        let chain = seq_chain(mock.clone(), "claude-sonnet-4-7", crate::ir::ProviderCapabilities::claude_frontier(), crate::profiles::Profiles::empty());
        let mut runner = full_runner(root, store, broker, chain);
        runner.routing = crate::routing::RoutingPolicy::new(
            crate::routing::Tier::Heavy, crate::ir::Speed::Standard, crate::ir::Effort::High, true, true);
        runner.run_prompt("reads").unwrap();
        let reqs = mock.requests.lock().unwrap();
        assert_eq!(reqs[0]["reasoning_effort"], "high");
        assert_eq!(reqs[1]["reasoning_effort"], "low", "mechanical reads dial down when cache-safe");
    }

    #[test]
    fn model_pruning_replaces_stale_turn_with_load_ref() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let store = SessionStore::open(root, "prune").unwrap();
        let broker = Broker::new(root.to_owned(), StdArc::new(|_| true));
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![
            exec_response("text('a'.repeat(500));"),
            exec_response("text('b'.repeat(500));"),
            exec_response("text('c'.repeat(500));"),
            exec_response("const r=context.prune(['t0']); text(JSON.stringify(r));"),
            text_response("done")]), requests: Mutex::new(vec![]) });
        let chain = seq_chain(mock.clone(), "m", crate::ir::ProviderCapabilities::default(), crate::profiles::Profiles::empty());
        let runner = full_runner(root, store.clone(), broker, chain);
        runner.run_prompt("prune old").unwrap();
        let saved: Value = store.kv().get("context/t0").unwrap();
        assert_eq!(saved["texts"][0], "a".repeat(500));
        runner.run_prompt("continue").unwrap();
        let reqs = mock.requests.lock().unwrap();
        let resumed = reqs[5].to_string();
        assert!(resumed.contains("context/t0") && !resumed.contains(&"a".repeat(500)));
        let wire = reqs[4].to_string();
        assert!(wire.contains("context/t0") && wire.contains("pruned"), "pruned turn became a disk ref: {wire}");
        assert!(wire.contains("\"role\":\"system\""), "prefix cache breakpoint preserved");
    }

    #[test]
    fn inline_vs_search_signatures() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let store = SessionStore::open(root, "sig1").unwrap();
        let broker = Broker::new(root.to_owned(), StdArc::new(|_| true));
        let chain = ProviderChain::new(vec![]);
        let r = Runner { root: root.to_owned(), store, broker: broker.clone(), chain, limits: SandboxLimits::default(), max_turns: 1, deadline_ms: 0, ablation: Ablation::default(), routing: Default::default(), steering: Default::default(), boundary: Default::default(), policy: Default::default() };
        assert!(r.signatures_for_prompt().len() <= INLINE_TOOL_LIMIT);
        for i in 0..25 { broker.register(crate::tools::ToolDef::new("x", &format!("t{i}"), "d", json!({"type":"object"}))); }
        let sigs = r.signatures_for_prompt();
        assert!(sigs.iter().any(|s| s.contains("tools.search")));
    }
}
