//! Session runner: Canonical-IR loop around the single `exec` tool, git
//! `write-tree` snapshots before mutating turns, subagents, and resume.

use crate::context::ContextManager;
use crate::error::{ToolError, TResult};
use crate::handoff::Handoff;
use crate::ir::{extract_exec_code, Msg, Role};
use crate::kv::{est_tokens, mask_observations, DiskKv, SessionStore, CONTEXT_HIGH_WATER_CHARS};
use crate::profiles::{Ablation, ModelProfile};
use crate::provider::{CompleteOpts, ProviderChain};
use crate::routing::{Route, RoutingPolicy, TurnSignal};
use crate::sandbox::{Sandbox, SandboxLimits, SandboxOutcome};
use crate::security::Boundary;
use crate::steering::SteeringQueue;
use crate::policy::PolicyConfig;
use crate::tools::Broker;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

pub const INLINE_TOOL_LIMIT: usize = 20;
pub const MAX_AGENT_DEPTH: usize = 2;
pub const MAX_AGENT_CONCURRENCY: usize = 4;
/// Edge-of-window fallback threshold for self-managing (frontier) profiles.
pub const CONTEXT_HARD_LIMIT_CHARS: usize = 240_000;

pub fn git_is_repo(root: &Path) -> bool {
    Command::new("git").args(["rev-parse", "--is-inside-work-tree"]).current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "true").unwrap_or(false)
}

fn git_env(root: &Path, index: &Path, args: &[&str]) -> TResult<String> {
    let out = Command::new("git").args(args).current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_INDEX_FILE", index)
        .output().map_err(|e| ToolError::new("git", e.to_string()))?;
    if !out.status.success() {
        return Err(ToolError::new("git", format!("git {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Snapshot the working tree via a scratch index + `git write-tree`.
/// Returns the tree hash, or None when root is not a git repository.
pub fn git_snapshot(root: &Path, store: &SessionStore, turn: u64) -> TResult<Option<String>> {
    if !git_is_repo(root) { return Ok(None); }
    let index = store.path_for_snapshot_index(turn);
    let _ = std::fs::remove_file(&index);
    git_env(root, &index, &["add", "-A"])?;
    let tree = git_env(root, &index, &["write-tree"])?.trim().to_string();
    store.append("snapshot", json!({"turn": turn, "tree": tree}))?;
    Ok(Some(tree))
}

pub fn git_rewind(root: &Path, store: &SessionStore, turn: u64) -> TResult<String> {
    let snaps = store.snapshots()?;
    let tree = snaps.get(&turn).cloned()
        .ok_or_else(|| ToolError::new("not_found", format!("no snapshot for turn {turn}")))?;
    if !git_is_repo(root) { return Err(ToolError::new("git", "workspace is not a git repository")); }
    let tmp_index = store.dir().join(format!("rewind-index.{turn}"));
    let _ = std::fs::remove_file(&tmp_index);
    git_env(root, &tmp_index, &["read-tree", &tree])?;
    // Files present now but absent in the snapshot tree must be deleted.
    // Enumerate via a scratch `add -A` index so untracked files (never added
    // to the real index) are seen too.
    let scan_index = store.dir().join(format!("scan-index.{turn}"));
    let _ = std::fs::remove_file(&scan_index);
    let _ = git_env(root, &scan_index, &["add", "-A"]);
    let now_files: Vec<String> = git_env(root, &scan_index, &["ls-files"]).unwrap_or_default()
        .lines().map(|s| s.to_string()).collect();
    let _ = std::fs::remove_file(&scan_index);
    let tree_files: std::collections::HashSet<String> = git_env(root, &tmp_index, &["ls-tree", "-r", "--name-only", &tree])?
        .lines().map(|s| s.to_string()).collect();
    // restore snapshot contents
    let out = Command::new("git").args(["checkout-index", "-f", "-a"]).current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_INDEX_FILE", &tmp_index)
        .output().map_err(|e| ToolError::new("git", e.to_string()))?;
    if !out.status.success() {
        return Err(ToolError::new("git", format!("checkout-index: {}", String::from_utf8_lossy(&out.stderr))));
    }
    for f in &now_files {
        if !tree_files.contains(f) {
            let p = root.join(f);
            if p.is_file() { let _ = std::fs::remove_file(&p); }
        }
    }
    let _ = std::fs::remove_file(&tmp_index);
    Ok(tree)
}

/// Live notice emitted during a turn (used by the interactive UI to show
/// what the model is doing, Claude-Code style).
#[derive(Clone)]
pub enum TurnNotice {
    Exec { code: String, outcome: SandboxOutcome },
}
pub type TurnObserver = std::sync::Arc<dyn Fn(&TurnNotice) + Send + Sync>;

pub fn render_ledger_value(out: &SandboxOutcome) -> Value {
    json!({
        "status": out.status_line,
        "elapsed_ms": out.elapsed_ms,
        "texts": out.texts,
        "media": out.media.iter().map(|m| json!({"kind": m.get("kind"), "mime": m.get("mime")})).collect::<Vec<_>>(),
        "plan": out.plan,
        "done": out.done,
        "aborted_orphans": out.aborted_orphans,
        "error": out.error,
        "ledger": out.ledger,
        // Sorted-last key: the dynamic meter is appended at the very end of
        // the tool result by the IR compiler, never into the static prefix.
        "zz_signal": out.status_line,
    })
}

/// Stamp the full per-turn resource meter onto a direct exec result (CLI
/// `exec`, daemon `exec`) so every exec() return carries the same footer as
/// an agent turn.
pub fn apply_exec_meter(out: &mut SandboxOutcome, turn: usize, deadline_ms: u64, ctx_limit: usize) {
    let ctx_chars = out.status_line.as_deref().unwrap_or("").len()
        + out.texts.iter().map(|t| t.len()).sum::<usize>();
    let meter = ResourceMeter { ctx_chars, ctx_limit, cache_hit_rate: 0.0, cost_usd: None };
    let status = meter.render(turn, out.elapsed_ms, deadline_ms);
    out.status_line = Some(status.clone());
    out.ledger.push(status);
}

pub fn events_to_history(events: &[crate::kv::Event]) -> Vec<Msg> {
    let mut out = Vec::new();
    for ev in events {
        match ev.kind.as_str() {
            "user" => {
                if let Some(t) = ev.data.get("text").and_then(|v| v.as_str()) { out.push(Msg::user(t)); }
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
    out
}

/// One-line per-turn resource meter. It is appended only to the latest
/// `exec()` result (see `render_ledger_value` / `ir::tool_result_signal`), so
/// provider KV caches over the static system+tool prefix stay intact.
#[derive(Debug, Clone)]
pub struct ResourceMeter {
    pub ctx_chars: usize,
    pub ctx_limit: usize,
    pub cache_hit_rate: f64,
    pub cost_usd: Option<f64>,
}

impl Default for ResourceMeter {
    fn default() -> Self { Self { ctx_chars: 0, ctx_limit: CONTEXT_HIGH_WATER_CHARS, cache_hit_rate: 0.0, cost_usd: None } }
}

impl ResourceMeter {
    pub fn render(&self, turn: usize, elapsed_ms: u64, deadline_ms: u64) -> String {
        let ctx_k = self.ctx_chars / 1024;
        let limit_k = self.ctx_limit / 1024;
        let cost = match self.cost_usd { Some(c) => format!("${c:.4}"), None => "n/a".into() };
        let elapsed = elapsed_ms as f64 / 1000.0;
        let deadline = if deadline_ms > 0 { format!("{:.1}s", deadline_ms as f64 / 1000.0) } else { "no deadline".into() };
        format!("[turn {turn} | ctx: {ctx_k}k/{limit_k}k | cache: {:.0}% | cost: {cost} | elapsed: {elapsed:.1}s/{deadline}]",
            (self.cache_hit_rate * 100.0).round())
    }
}

/// Real resource signal clock for one prompt run. Every exec result carries
/// the full meter above: actual elapsed time against the run's deadline,
/// context usage, cache-hit estimate, and cost so far.
/// Cumulative estimated USD from recorded events and the model's pricing.
fn cumulative_cost(store: &SessionStore, profile: &ModelProfile) -> Option<f64> {
    let (pin, pout) = (profile.input_per_mtok?, profile.output_per_mtok?);
    let mut input = 0usize;
    let mut output = 0usize;
    for e in store.read_all().unwrap_or_default() {
        match e.kind.as_str() {
            "user" => input += e.data.get("text").and_then(|v| v.as_str()).map(est_tokens).unwrap_or(0),
            "assistant" => {
                output += e.data.get("msg").map(|m| m.to_string()).map(|s| est_tokens(&s)).unwrap_or(0);
                input += est_tokens(crate::ir::SYSTEM_PROMPT);
            }
            "tool" => input += e.data.get("result").map(|r| r.to_string()).map(|s| est_tokens(&s)).unwrap_or(0),
            _ => {}
        }
    }
    Some((input as f64 * pin + output as f64 * pout) / 1_000_000.0)
}

/// Synthesize a concise handoff from recorded evidence when the model did
/// not emit one explicitly.
fn synthesize_handoff(store: &SessionStore) -> Handoff {
    let mut changed = Vec::new();
    let mut checked = Vec::new();
    let mut attention = Vec::new();
    for e in store.read_all().unwrap_or_default() {
        if e.kind != "tool" { continue; }
        let is_err = e.data.get("is_error").and_then(|v| v.as_bool()).unwrap_or(false);
        if is_err {
            let err = e.data.get("result").and_then(|r| r.get("error")).and_then(|v| v.as_str()).unwrap_or("tool error");
            let item = crate::tools::truncate(err, 160);
            if !attention.contains(&item) { attention.push(item); }
        }
        let done = e.data.get("result").and_then(|r| r.get("done")).and_then(|v| v.as_array());
        for d in done.into_iter().flatten().filter_map(|v| v.as_str()) {
            let item = if d == "sh.run" || d == "git.status" || d == "git.diff" || d == "fs.read" {
                format!("{d} (read-only/check)")
            } else { d.to_string() };
            let bucket = if d == "sh.run" || d == "git.status" || d == "git.diff" || d == "fs.read" { &mut checked } else { &mut changed };
            if !bucket.contains(&item) { bucket.push(item); }
        }
    }
    Handoff { what_changed: changed, what_checked: checked, needs_attention: attention }
}

pub struct TurnClock {
    start: Instant,
    pub deadline_ms: u64,
    pub meter: ResourceMeter,
}

impl TurnClock {
    pub fn new(deadline_ms: u64) -> Self { Self { start: Instant::now(), deadline_ms, meter: ResourceMeter::default() } }
    pub fn elapsed_ms(&self) -> u64 { self.start.elapsed().as_millis() as u64 }
    pub fn past_deadline(&self) -> bool {
        self.deadline_ms > 0 && self.elapsed_ms() > self.deadline_ms
    }
    pub fn status(&self, turn: usize, _exec_ms: u64) -> String {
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
        let profile = self.effective_profile();
        let sys_prompt: &'static str = profile.prompt_profile.prompt();
        let caps = self.chain.primary_caps();
        // A default routing policy derives tier/context mode from the model
        // profile; explicit CLI policy wins.
        let routing = if self.routing == RoutingPolicy::default() {
            RoutingPolicy::for_profile(profile.prompt_profile, profile.default_effort,
                caps.may_switch_effort(), None, crate::ir::Speed::Standard)
        } else { self.routing.clone() };
        let broker = self.broker.clone().with_boundary(self.boundary).with_policy(self.policy.clone());
        broker.set_allow_subagents(profile.allow_subagents);
        broker.attach_read_ledger(self.store.dir().join("read-hashes.json"));
        let kv = self.store.kv();
        let cm = ContextManager::new(kv.clone());
        broker.set_context_manager(cm.clone());
        self.store.append("user", json!({"text": prompt}))?;
        let mut history = events_to_history(&self.store.read_all()?);
        let signatures = self.signatures_for_prompt();
        let mut clock = TurnClock::new(self.deadline_ms);
        let start_turn = self.store.snapshots()?.keys().max().map(|m| m + 1).unwrap_or(0);
        let mut final_text = String::new();
        let mut signal = TurnSignal::Normal;
        let mut completed_handoff = false;
        let mut previous_response_id: Option<String> = None;
        let threshold = if routing.self_manage_context { CONTEXT_HARD_LIMIT_CHARS } else { CONTEXT_HIGH_WATER_CHARS };
        let cost = cumulative_cost(&self.store, &profile);
        for turn in start_turn..start_turn.saturating_add(self.max_turns as u64) {
            if turn > start_turn && clock.past_deadline() {
                let _ = self.store.append("deadline", json!({
                    "turn": turn, "elapsed_ms": clock.elapsed_ms(), "deadline_ms": clock.deadline_ms}));
                break;
            }
            // Drain live steering notes without cancelling in-flight work.
            let notes: Vec<String> = self.steering.drain().into_iter().map(|n| n.text).collect();
            if !notes.is_empty() {
                for n in &notes { let _ = self.store.append("steering", json!({"text": n})); }
                history = events_to_history(&self.store.read_all()?);
            }
            let mut msgs = vec![Msg::system(sys_prompt)];
            msgs.extend(history.iter().cloned());
            // Model-managed pruning: replace stale outputs with load() refs.
            cm.apply(&mut msgs);
            let joined: usize = msgs.iter().map(|m| m.to_value().to_string().len()).sum();
            // Automatic masking is only an edge-of-window fallback: guided
            // profiles use the high-water mark; self-managing frontier
            // profiles only fall back at the hard limit.
            if joined > threshold {
                let mut vals: Vec<Value> = msgs.iter().map(|m| m.to_value()).collect();
                let n = mask_observations(&mut vals, &kv, 2);
                if n > 0 { let _ = self.store.append("masking", json!({"masked": n, "fallback": true})); }
                msgs = vals.iter().filter_map(Msg::from_value).collect();
                if msgs.first().map(|m| m.role) != Some(Role::System) {
                    msgs.insert(0, Msg::system(sys_prompt));
                }
            }
            let turn_no = (turn - start_turn + 1) as usize;
            clock.meter = ResourceMeter {
                ctx_chars: joined, ctx_limit: threshold,
                cache_hit_rate: if turn_no > 1 { (turn_no - 1) as f64 / turn_no as f64 } else { 0.0 },
                cost_usd: cost,
            };
            let route: Route = routing.decide(signal);
            // Abstract intent -> capability-filtered wire controls.
            let complete_opts = CompleteOpts {
                effort_override: self.ablation.effort.or(Some(route.effort)),
                thinking_override: self.ablation.thinking_mode,
                speed: Some(route.speed), caps: Some(caps),
                steering_queue: notes, previous_response_id: previous_response_id.clone(),
            };
            let (assistant, hits) = self.chain.complete(&msgs, &signatures, complete_opts)?;
            if assistant.response_id.is_some() { previous_response_id = assistant.response_id.clone(); }
            for h in &hits {
                let _ = self.store.append("failover", json!({"from": h.from, "to": h.to, "status": h.status, "provider": h.provider}));
            }
            final_text = assistant.text_only();
            let _ = self.store.append("assistant", json!({"msg": assistant.to_value()}));
            history.push(assistant.clone());
            let Some((call_id, code)) = extract_exec_code(&assistant) else { break };
            let _ = git_snapshot(&self.root, &self.store, turn);
            let mut outcome = Sandbox::new(broker.clone(), kv.clone(), self.limits.clone()).run(&code);
            let status = clock.status(turn_no, outcome.elapsed_ms);
            outcome.status_line = Some(status.clone());
            outcome.ledger.push(status);
            if let Some(obs) = &observer {
                obs(&TurnNotice::Exec { code: code.clone(), outcome: outcome.clone() });
            }
            let result = render_ledger_value(&outcome);
            let is_err = outcome.error.is_some();
            let _ = cm.record(turn, &call_id, &result);
            let _ = self.store.append("tool", json!({
                "tool_call_id": call_id, "code": code, "result": result, "is_error": is_err}));
            if !final_text.is_empty() { final_text.push('\n'); }
            for t in &outcome.texts { final_text.push_str(t); final_text.push('\n'); }
            history.push(Msg::tool_result(&call_id, result, is_err));

            // Structured handoff on completion: only a validated handoff ends
            // the run early; malformed ones are reported and the loop goes on.
            if let Some(hv) = outcome.handoff.clone() {
                match serde_json::from_value::<Handoff>(hv) {
                    Ok(h) if h.validate().is_ok() => {
                        let rendered = h.render();
                        let _ = self.store.append("handoff", serde_json::to_value(&h).unwrap_or(Value::Null));
                        final_text.push('\n');
                        final_text.push_str(&rendered);
                        completed_handoff = true;
                        break;
                    }
                    Ok(h) => {
                        let _ = self.store.append("handoff_invalid", json!({"error": "handoff exceeds limits or has empty items", "received": h}));
                    }
                    Err(e) => { let _ = self.store.append("handoff_invalid", json!({"error": e.to_string()})); }
                }
            }
            // Non-blocking clarification: background jobs keep running.
            if let Some(c) = broker.take_clarification() {
                let _ = self.store.append("clarify", serde_json::to_value(&c).unwrap_or(Value::Null));
                final_text.push_str(&format!("\n[awaiting clarification] {} — allowed background tasks: {}",
                    c.question, if c.background.is_empty() { "none".into() } else { c.background.join(", ") }));
                break;
            }
            let mutating = outcome.done.iter().filter(|d| !d.starts_with("[JOB_WAIT]")).count();
            let text_bytes: usize = outcome.texts.iter().map(|t| t.len()).sum();
            signal = if is_err { TurnSignal::CrashRecovery }
                else if mutating == 0 && text_bytes < 2000 { TurnSignal::MechanicalRead }
                else { TurnSignal::Normal };
        }
        if !completed_handoff {
            let h = synthesize_handoff(&self.store);
            if !final_text.is_empty() { final_text.push('\n'); }
            final_text.push_str(&h.render());
        }
        Ok(final_text)
    }
}

// ---------------- subagents ----------------
pub struct AgentCtx { running: AtomicUsize }

pub fn install_agent_runner(broker: &Broker, chain: ProviderChain, limits: SandboxLimits, root: PathBuf, kv: DiskKv) {
    let ctx = Arc::new(AgentCtx { running: AtomicUsize::new(0) });
    let runner = make_agent_runner(chain, limits, broker.clone(), root, kv, 0, ctx);
    broker.set_agent_runner(runner);
}

fn make_agent_runner(chain: ProviderChain, limits: SandboxLimits, broker: Broker, _root: PathBuf, kv: DiskKv, depth: usize, ctx: Arc<AgentCtx>) -> crate::tools::AgentRunner {
    let fast = chain.fast_chain();
    Arc::new(move |prompt: &str, schema: &Value| {
        if depth >= MAX_AGENT_DEPTH {
            return Err(ToolError::new("agent_depth", format!("subagent depth limit ({MAX_AGENT_DEPTH}) reached")));
        }
        let cur = ctx.running.fetch_add(1, Ordering::SeqCst);
        if cur >= MAX_AGENT_CONCURRENCY {
            ctx.running.fetch_sub(1, Ordering::SeqCst);
            return Err(ToolError::retry("agent_concurrency", format!("subagent concurrency limit ({MAX_AGENT_CONCURRENCY}) reached")));
        }
        let sub = SubCtx { chain: &fast, broker: &broker, limits: &limits, kv: &kv };
        let result = run_subagent_once(&sub, prompt, schema);
        ctx.running.fetch_sub(1, Ordering::SeqCst);
        result
    })
}

struct SubCtx<'a> { chain: &'a ProviderChain, broker: &'a Broker, limits: &'a SandboxLimits, kv: &'a DiskKv }

fn run_subagent_once(ctx: &SubCtx, prompt: &str, schema: &Value) -> TResult<Value> {
    let (chain, broker, limits, kv) = (ctx.chain, ctx.broker, ctx.limits, ctx.kv);
    // The subagent runs on the fast tier: its prompt profile follows the
    // fast model's resolved profile, and effort/thinking resolve per
    // endpoint inside the chain (CompleteOpts::default = profile values).
    let base = chain.primary_profile().prompt_profile.prompt();
    let sys = format!("{base}\nYou are a subagent. Answer with ONLY a JSON value matching this schema: {}.", crate::ir::deterministic_json(schema));
    let msgs = vec![Msg::system(&sys), Msg::user(prompt)];
    let (assistant, _hits) = chain.complete(&msgs, &[], CompleteOpts::default())?;
    if let Some((_id, code)) = extract_exec_code(&assistant) {
        // one exec round, then a final completion
        let outcome = Sandbox::new(broker.clone(), kv.clone(), limits.clone()).run(&code);
        let ledger = render_ledger_value(&outcome);
        let msgs2 = vec![Msg::system(&sys), Msg::user(prompt), assistant.clone(), Msg::tool_result("subexec", ledger, outcome.error.is_some())];
        let (a2, _) = chain.complete(&msgs2, &[], CompleteOpts::default())?;
        return parse_json_value(&a2.text_only(), schema);
    }
    parse_json_value(&assistant.text_only(), schema)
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
    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("airlock-sess-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }
    fn git_init(root: &Path) {
        for a in [&["init", "-q"][..], &["config", "user.email", "t@t"][..], &["config", "user.name", "t"][..]] {
            Command::new("git").args(a).current_dir(root).output().unwrap();
        }
    }
    #[test]
    fn snapshot_and_rewind() {
        let root = tmp();
        git_init(&root);
        std::fs::write(root.join("a.txt"), "v1").unwrap();
        let store = SessionStore::open(&root, "snap1").unwrap();
        let tree = git_snapshot(&root, &store, 0).unwrap().unwrap();
        assert!(!tree.is_empty());
        std::fs::write(root.join("a.txt"), "v2").unwrap();
        std::fs::write(root.join("b.txt"), "new").unwrap();
        git_rewind(&root, &store, 0).unwrap();
        assert_eq!(std::fs::read_to_string(root.join("a.txt")).unwrap(), "v1");
        assert!(!root.join("b.txt").exists(), "file added after snapshot must be removed");
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn runner_exec_loop_and_resume() {
        let root = tmp();
        std::fs::write(root.join("hello.txt"), "world").unwrap();
        let store = SessionStore::open(&root, "run1").unwrap();
        let broker = Broker::new(root.clone(), StdArc::new(|_| true));
        let call_body = json!({"choices":[{"message":{"content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"exec","arguments": "{\"code\":\"const r=await tools.fs.read({path:\\\"hello.txt\\\"}); text(r.content);\"}"}}]}}]});
        let final_body = json!({"choices":[{"message":{"content":"done-loop"}}]});
        let mock = StdArc::new(ScriptMock { bodies: Mutex::new(vec![call_body, final_body]), idx: Mutex::new(0) });
        let chain = ProviderChain::with_transport(vec![Endpoint {
            provider: "mock".into(), kind: WireKind::OpenAiCompat, base: "http://mock/v1".into(),
            model: "m".into(), fast_model: None, api_key: "k".into(), caps: crate::ir::ProviderCapabilities::default(),
        }], mock);
        let runner = Runner { root: root.clone(), store: store.clone(), broker, chain, limits: SandboxLimits::default(), max_turns: 4, deadline_ms: 0, ablation: Ablation::default(), routing: Default::default(), steering: Default::default(), boundary: Default::default(), policy: Default::default() };
        let out = runner.run_prompt("read hello").unwrap();
        assert!(out.contains("done-loop"), "{out}");
        let evs = store.read_all().unwrap();
        assert!(evs.iter().any(|e| e.kind == "tool"));
        assert!(evs.iter().any(|e| e.kind == "user"));
        // resume: history rebuilds without error
        let hist = events_to_history(&evs);
        assert!(hist.len() >= 3);
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn turn_clock_formats_real_signals() {
        let c = TurnClock::new(90_000);
        let st = c.status(3, 450);
        assert!(st.starts_with("[turn 3 | ctx: "), "{st}");
        assert!(st.contains(" | cache: 0% | cost: n/a | elapsed: "), "{st}");
        assert!(st.contains("/90.0s]"), "{st}");
        let c0 = TurnClock::new(0);
        assert!(c0.status(1, 0).contains("no deadline"), "{}", c0.status(1, 0));
        let past = TurnClock { start: Instant::now() - std::time::Duration::from_secs(5), deadline_ms: 1000, meter: ResourceMeter::default() };
        assert!(past.past_deadline());
        assert!(!TurnClock::new(0).past_deadline());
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
        let root = tmp();
        std::fs::write(root.join("hello.txt"), "world").unwrap();
        let store = SessionStore::open(&root, "timing1").unwrap();
        let broker = Broker::new(root.clone(), StdArc::new(|_| true));
        let mock = StdArc::new(CaptureMock { requests: Mutex::new(vec![]), idx: Mutex::new(0) });
        let chain = ProviderChain::with_transport(vec![Endpoint {
            provider: "mock".into(), kind: WireKind::OpenAiCompat, base: "http://mock/v1".into(),
            model: "some-small-model".into(), fast_model: None, api_key: "k".into(), caps: crate::ir::ProviderCapabilities::default(),
        }], mock.clone());
        // guided ablation + subagents off, deadline set: all visible on the wire/result
        let runner = Runner { root: root.clone(), store: store.clone(), broker: broker.clone(), chain,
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
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn deadline_stops_loop() {
        let root = tmp();
        let store = SessionStore::open(&root, "dl1").unwrap();
        let broker = Broker::new(root.clone(), StdArc::new(|_| true));
        // model always asks for another exec; a 1ms deadline must stop it
        // long before max_turns (25) is reached.
        let args = serde_json::to_string(&json!({"code": "text(1)"})).unwrap();
        let call_body = json!({"choices":[{"message":{"content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"exec","arguments":args}}]}}]});
        let mock = StdArc::new(ScriptMock { bodies: Mutex::new(vec![call_body]), idx: Mutex::new(0) });
        let chain = ProviderChain::with_transport(vec![Endpoint {
            provider: "mock".into(), kind: WireKind::OpenAiCompat, base: "http://mock/v1".into(),
            model: "m".into(), fast_model: None, api_key: "k".into(), caps: crate::ir::ProviderCapabilities::default(),
        }], mock);
        let runner = Runner { root: root.clone(), store: store.clone(), broker, chain,
            limits: SandboxLimits::default(), max_turns: 25, deadline_ms: 1, ablation: Ablation::default(), routing: Default::default(), steering: Default::default(), boundary: Default::default(), policy: Default::default() };
        runner.run_prompt("loop forever").unwrap();
        let evs = store.read_all().unwrap();
        let tools = evs.iter().filter(|e| e.kind == "tool").count();
        assert!(tools < 25, "deadline must stop the loop, ran {tools} execs");
        assert!(evs.iter().any(|e| e.kind == "deadline"), "deadline event recorded");
        let _ = std::fs::remove_dir_all(&root);
    }

    struct SeqMock { bodies: Mutex<Vec<Value>>, requests: Mutex<Vec<Value>> }
    impl HttpTransport for SeqMock {
        fn post_json(&self, _u: &str, b: &Value, _h: &[(String, String)]) -> TResult<(u16, Value, String)> {
            let mut reqs = self.requests.lock().unwrap();
            reqs.push(b.clone());
            let i = reqs.len() - 1;
            let v = self.bodies.lock().unwrap().get(i).cloned()
                .unwrap_or_else(|| json!({"choices":[{"message":{"content":"final"}}]}));
            Ok((200, v.clone(), v.to_string()))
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
    fn resource_meter_includes_ctx_cache_cost_and_is_last_in_result() {
        let root = tmp();
        std::fs::write(root.join("hello.txt"), "world").unwrap();
        let store = SessionStore::open(&root, "meter").unwrap();
        let broker = Broker::new(root.clone(), StdArc::new(|_| true));
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![
            exec_response("const r=await tools.fs.read({path:'hello.txt'}); text(r.content);"),
            text_response("done")]), requests: Mutex::new(vec![]) });
        let profiles = crate::profiles::parse_config("[models.m]\ninput_per_mtok=1.0\noutput_per_mtok=2.0\n").unwrap();
        let chain = seq_chain(mock.clone(), "m", crate::ir::ProviderCapabilities::default(), profiles);
        let out = full_runner(&root, store.clone(), broker, chain).run_prompt("read file").unwrap();
        assert!(out.contains("done"), "{out}");
        let evs = store.read_all().unwrap();
        let tool = evs.iter().find(|e| e.kind == "tool").unwrap();
        let sig = tool.data["result"]["zz_signal"].as_str().unwrap();
        assert!(sig.starts_with("[turn 1 | ctx: "), "{sig}");
        assert!(sig.contains(" | cache: 0% | cost: $"), "{sig}");
        assert!(sig.contains("elapsed: "), "{sig}");
        assert_eq!(tool.data["result"]["status"].as_str(), Some(sig));
        let reqs = mock.requests.lock().unwrap();
        let wire = reqs[1].to_string();
        assert!(wire.ends_with(&format!("{}\"", sig.replace('"', "\\\""))) || wire.contains(sig), "meter reaches the wire");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn steering_note_injected_at_next_turn_boundary() {
        let root = tmp();
        let store = SessionStore::open(&root, "steer").unwrap();
        let broker = Broker::new(root.clone(), StdArc::new(|_| true));
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![
            exec_response("text('turn-one')"), text_response("done")]), requests: Mutex::new(vec![]) });
        let chain = seq_chain(mock.clone(), "m", crate::ir::ProviderCapabilities::default(), crate::profiles::Profiles::empty());
        let mut runner = full_runner(&root, store.clone(), broker, chain);
        runner.steering = crate::steering::SteeringQueue::in_memory();
        runner.steering.submit_text("prefer the smaller patch").unwrap();
        runner.run_prompt("do work").unwrap();
        assert!(store.read_all().unwrap().iter().any(|e| e.kind == "steering"));
        let reqs = mock.requests.lock().unwrap();
        assert!(reqs[1].to_string().contains("[steering] prefer the smaller patch"), "note injected at boundary");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn structured_handoff_enforced_on_completion() {
        let root = tmp();
        let store = SessionStore::open(&root, "handoff").unwrap();
        let broker = Broker::new(root.clone(), StdArc::new(|_| true));
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![
            exec_response("handoff({what_changed:['a.rs'],what_checked:['cargo test'],needs_attention:['review diff']}); text('working');"),
            text_response("should not be reached")]), requests: Mutex::new(vec![]) });
        let chain = seq_chain(mock.clone(), "m", crate::ir::ProviderCapabilities::default(), crate::profiles::Profiles::empty());
        let out = full_runner(&root, store.clone(), broker, chain).run_prompt("fix a.rs").unwrap();
        assert!(out.contains("HANDOFF") && out.contains("- changed: a.rs") && out.contains("- attention: review diff"), "{out}");
        assert!(!out.contains("should not be reached"), "valid handoff ends the run");
        assert!(store.read_all().unwrap().iter().any(|e| e.kind == "handoff"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn dynamic_effort_dials_only_with_cache_safe_caps() {
        let root = tmp();
        let store = SessionStore::open(&root, "effort").unwrap();
        let broker = Broker::new(root.clone(), StdArc::new(|_| true));
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![
            exec_response("const r=await tools.fs.read({path:'hello.txt'}); text(r.content);"),
            exec_response("const r=await tools.fs.read({path:'hello.txt'}); text(r.content);"),
            text_response("done")]), requests: Mutex::new(vec![]) });
        std::fs::write(root.join("hello.txt"), "world").unwrap();
        let chain = seq_chain(mock.clone(), "claude-sonnet-4-7", crate::ir::ProviderCapabilities::claude_frontier(), crate::profiles::Profiles::empty());
        let mut runner = full_runner(&root, store, broker, chain);
        runner.routing = crate::routing::RoutingPolicy::new(
            crate::routing::Tier::Heavy, crate::ir::Speed::Standard, crate::ir::Effort::High, true, true);
        runner.run_prompt("reads").unwrap();
        let reqs = mock.requests.lock().unwrap();
        assert_eq!(reqs[0]["reasoning_effort"], "high");
        assert_eq!(reqs[1]["reasoning_effort"], "low", "mechanical reads dial down when cache-safe");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn model_pruning_replaces_stale_turn_with_load_ref() {
        let root = tmp();
        let store = SessionStore::open(&root, "prune").unwrap();
        let broker = Broker::new(root.clone(), StdArc::new(|_| true));
        let mock = StdArc::new(SeqMock { bodies: Mutex::new(vec![
            exec_response("text('a'.repeat(500));"),
            exec_response("text('b'.repeat(500));"),
            exec_response("text('c'.repeat(500));"),
            exec_response("const r=context.prune(['t0']); text(JSON.stringify(r));"),
            text_response("done")]), requests: Mutex::new(vec![]) });
        let chain = seq_chain(mock.clone(), "m", crate::ir::ProviderCapabilities::default(), crate::profiles::Profiles::empty());
        full_runner(&root, store, broker, chain).run_prompt("prune old").unwrap();
        let reqs = mock.requests.lock().unwrap();
        let wire = reqs[4].to_string();
        assert!(wire.contains("context/t0") && wire.contains("pruned"), "pruned turn became a disk ref: {wire}");
        assert!(wire.contains("\"role\":\"system\""), "prefix cache breakpoint preserved");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn inline_vs_search_signatures() {
        let root = tmp();
        let store = SessionStore::open(&root, "sig1").unwrap();
        let broker = Broker::new(root.clone(), StdArc::new(|_| true));
        let chain = ProviderChain::new(vec![]);
        let r = Runner { root: root.clone(), store, broker: broker.clone(), chain, limits: SandboxLimits::default(), max_turns: 1, deadline_ms: 0, ablation: Ablation::default(), routing: Default::default(), steering: Default::default(), boundary: Default::default(), policy: Default::default() };
        assert!(r.signatures_for_prompt().len() <= INLINE_TOOL_LIMIT);
        for i in 0..25 { broker.register(crate::tools::ToolDef::new("x", &format!("t{i}"), "d", json!({"type":"object"}))); }
        let sigs = r.signatures_for_prompt();
        assert!(sigs.iter().any(|s| s.contains("tools.search")));
        let _ = std::fs::remove_dir_all(&root);
    }
}
