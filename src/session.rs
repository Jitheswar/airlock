//! Session runner: Canonical-IR loop around the single `exec` tool, git
//! `write-tree` snapshots before mutating turns, subagents, and resume.

use crate::error::{ToolError, TResult};
use crate::ir::{effort_for, extract_exec_code, Effort, Msg, Role, SYSTEM_PROMPT};
use crate::kv::{mask_observations, DiskKv, SessionStore, CONTEXT_HIGH_WATER_CHARS};
use crate::provider::ProviderChain;
use crate::sandbox::{Sandbox, SandboxLimits, SandboxOutcome};
use crate::tools::Broker;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const INLINE_TOOL_LIMIT: usize = 20;
pub const MAX_AGENT_DEPTH: usize = 2;
pub const MAX_AGENT_CONCURRENCY: usize = 4;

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
        "texts": out.texts,
        "media": out.media.iter().map(|m| json!({"kind": m.get("kind"), "mime": m.get("mime")})).collect::<Vec<_>>(),
        "plan": out.plan,
        "done": out.done,
        "aborted_orphans": out.aborted_orphans,
        "error": out.error,
        "ledger": out.ledger,
    })
}

pub fn events_to_history(events: &[crate::kv::Event]) -> Vec<Msg> {
    let mut out = Vec::new();
    for ev in events {
        match ev.kind.as_str() {
            "user" => {
                if let Some(t) = ev.data.get("text").and_then(|v| v.as_str()) { out.push(Msg::user(t)); }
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

pub struct Runner {
    pub root: PathBuf,
    pub store: SessionStore,
    pub broker: Broker,
    pub chain: ProviderChain,
    pub limits: SandboxLimits,
    pub max_turns: usize,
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

    pub fn run_prompt(&self, prompt: &str) -> TResult<String> {
        self.run_prompt_observed(prompt, None)
    }

    pub fn run_prompt_observed(&self, prompt: &str, observer: Option<TurnObserver>) -> TResult<String> {
        self.store.append("user", json!({"text": prompt}))?;
        let mut history = events_to_history(&self.store.read_all()?);
        let kv = self.store.kv();
        let signatures = self.signatures_for_prompt();
        let mut last_error = false;
        let start_turn = self.store.snapshots()?.keys().max().map(|m| m + 1).unwrap_or(0);
        let mut final_text = String::new();
        for turn in start_turn..start_turn.saturating_add(self.max_turns as u64) {
            let mut msgs = vec![Msg::system(SYSTEM_PROMPT)];
            msgs.extend(history.iter().cloned());
            // Restorable Observation Masking above the high-water mark.
            let mut vals: Vec<Value> = msgs.iter().map(|m| m.to_value()).collect();
            let joined: usize = vals.iter().map(|v| v.to_string().len()).sum();
            if joined > CONTEXT_HIGH_WATER_CHARS {
                let n = mask_observations(&mut vals, &kv, 2);
                if n > 0 { let _ = self.store.append("masking", json!({"masked": n})); }
                msgs = vals.iter().filter_map(Msg::from_value).collect();
                if msgs.first().map(|m| m.role) != Some(Role::System) {
                    msgs.insert(0, Msg::system(SYSTEM_PROMPT));
                }
            }
            let effort = effort_for(last_error, prompt);
            let (assistant, hits) = self.chain.complete(&msgs, &signatures, effort)?;
            for h in &hits {
                let _ = self.store.append("failover", json!({"from": h.from, "to": h.to, "status": h.status, "provider": h.provider}));
            }
            final_text = assistant.text_only();
            let _ = self.store.append("assistant", json!({"msg": assistant.to_value()}));
            history.push(assistant.clone());
            let Some((call_id, code)) = extract_exec_code(&assistant) else { break };
            // Snapshot before the (potentially mutating) exec turn.
            let _ = git_snapshot(&self.root, &self.store, turn);
            let outcome = Sandbox::new(self.broker.clone(), kv.clone(), self.limits.clone()).run(&code);
            if let Some(obs) = &observer {
                obs(&TurnNotice::Exec { code: code.clone(), outcome: outcome.clone() });
            }
            let result = render_ledger_value(&outcome);
            let is_err = outcome.error.is_some();
            last_error = is_err;
            let _ = self.store.append("tool", json!({
                "tool_call_id": call_id, "code": code, "result": result, "is_error": is_err}));
            if !final_text.is_empty() { final_text.push('\n'); }
            for t in &outcome.texts { final_text.push_str(t); final_text.push('\n'); }
            history.push(Msg::tool_result(&call_id, result, is_err));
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
        let result = run_subagent_once(&sub, prompt, schema, effort_for(false, prompt));
        ctx.running.fetch_sub(1, Ordering::SeqCst);
        result
    })
}

struct SubCtx<'a> { chain: &'a ProviderChain, broker: &'a Broker, limits: &'a SandboxLimits, kv: &'a DiskKv }

fn run_subagent_once(ctx: &SubCtx, prompt: &str, schema: &Value, effort: Effort) -> TResult<Value> {
    let (chain, broker, limits, kv) = (ctx.chain, ctx.broker, ctx.limits, ctx.kv);
    let sys = format!("{SYSTEM_PROMPT}\nYou are a subagent. Answer with ONLY a JSON value matching this schema: {}.", crate::ir::deterministic_json(schema));
    let msgs = vec![Msg::system(&sys), Msg::user(prompt)];
    let (assistant, _hits) = chain.complete(&msgs, &[], effort)?;
    if let Some((_id, code)) = extract_exec_code(&assistant) {
        // one exec round, then a final completion
        let outcome = Sandbox::new(broker.clone(), kv.clone(), limits.clone()).run(&code);
        let ledger = render_ledger_value(&outcome);
        let msgs2 = vec![Msg::system(&sys), Msg::user(prompt), assistant.clone(), Msg::tool_result("subexec", ledger, outcome.error.is_some())];
        let (a2, _) = chain.complete(&msgs2, &[], effort)?;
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
            model: "m".into(), fast_model: None, api_key: "k".into(),
        }], mock);
        let runner = Runner { root: root.clone(), store: store.clone(), broker, chain, limits: SandboxLimits::default(), max_turns: 4 };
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
    fn inline_vs_search_signatures() {
        let root = tmp();
        let store = SessionStore::open(&root, "sig1").unwrap();
        let broker = Broker::new(root.clone(), StdArc::new(|_| true));
        let chain = ProviderChain::new(vec![]);
        let r = Runner { root: root.clone(), store, broker: broker.clone(), chain, limits: SandboxLimits::default(), max_turns: 1 };
        assert!(r.signatures_for_prompt().len() <= INLINE_TOOL_LIMIT);
        for i in 0..25 { broker.register(crate::tools::ToolDef::new("x", &format!("t{i}"), "d", json!({"type":"object"}))); }
        let sigs = r.signatures_for_prompt();
        assert!(sigs.iter().any(|s| s.contains("tools.search")));
        let _ = std::fs::remove_dir_all(&root);
    }
}
