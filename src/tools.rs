//! Host control plane: tool registry, broker, built-in local tools, CaMeL-style
//! provenance taint + HITL escalation, schema validation on both directions.
//!
//! Guest JS has zero authority: every capability crosses this broker, which
//! validates args against the tool's JSON Schema, checks taint policy, and
//! only then dispatches to a handler (builtin process/filesystem or an
//! MCP client). Credentials never pass through here to the guest.

use crate::context::ContextManager;
use crate::error::{err_blocked, err_denied, ToolError, TResult};
use crate::ir::deterministic_json;
use crate::policy::{Bucket, PolicyConfig};
use crate::security::Boundary;
use crate::steering::ClarificationRequest;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct ToolDef {
    pub ns: String,
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub output_schema: Option<Value>,
    pub mutating: bool,
    pub egress: bool,
    pub untrusted_source: bool,
    /// Rich contract surfaced by `tools.describe()` (3-4+ sentences:
    /// semantics, edge cases, caveats, when to use/skip). The 1-line
    /// micro-signature stays in the static prefix; this text is on-demand
    /// only, so baseline tokens and KV-cache hits stay minimal.
    pub contract: Option<String>,
}

impl ToolDef {
    pub fn full(&self) -> String { format!("{}.{}", self.ns, self.name) }
    pub fn new(ns: &str, name: &str, desc: &str, input: Value) -> Self {
        Self { ns: ns.into(), name: name.into(), description: desc.into(), input_schema: input,
               output_schema: None, mutating: false, egress: false, untrusted_source: false, contract: None }
    }
    pub fn mutating(mut self) -> Self { self.mutating = true; self }
    pub fn egress(mut self) -> Self { self.egress = true; self }
    pub fn untrusted(mut self) -> Self { self.untrusted_source = true; self }
    pub fn contract(mut self, text: &str) -> Self { self.contract = Some(text.into()); self }

    /// Full contract text: the authored contract when present, otherwise a
    /// synthesized multi-sentence contract from the flags + schemas so MCP
    /// tools still describe richly without host-side prose.
    pub fn rich_contract(&self) -> String {
        if let Some(c) = &self.contract { return c.clone(); }
        let mut flags = Vec::new();
        if self.mutating { flags.push("mutating"); }
        if self.egress { flags.push("network-egress capable"); }
        if self.untrusted_source { flags.push("returns untrusted content that taints later mutating calls"); }
        let flags_txt = if flags.is_empty() { "read-only, with no side effects".to_string() }
            else { format!("flagged as {}", flags.join(" + ")) };
        format!("{} — {}. This tool is {}. Arguments are validated against the input schema shown below before anything runs, and unknown fields are rejected, so match the schema exactly. {} For caveats and exact return fields, rely on the schemas below; if a call fails validation the error names the offending field.",
            self.full(), self.description, flags_txt,
            if self.mutating { "Mutating calls are snapshotted before execution and escalate to your approval when the session is tainted by untrusted content." }
            else { "Prefer it directly in exec; it is safe to call repeatedly and in parallel with other read-only calls." })
    }
}

#[derive(Debug, Clone)]
pub struct HitlRequest {
    pub tool: String,
    pub args_summary: String,
    pub reason: String,
    pub tainted: bool,
}

pub type Approver = Arc<dyn Fn(&HitlRequest) -> bool + Send + Sync>;
pub type AgentRunner = Arc<dyn Fn(&str, &Value) -> TResult<Value> + Send + Sync>;
pub type McpLoader = Arc<dyn Fn() -> TResult<Arc<dyn McpClientDyn>> + Send + Sync>;
/// Optional code-driven browser/UI bridge (Playwright/CDP over MCP): returns
/// a screenshot as (base64, mime) which the guest pipes into image(b64, mime).
pub type VisualProvider = Arc<dyn Fn(&Value) -> TResult<(String, String)> + Send + Sync>;

#[derive(Clone)]
struct JobState { done: bool, value: Option<Value>, error: Option<String> }

#[derive(Default)]
struct JobInner { jobs: Mutex<HashMap<String, JobState>>, seq: AtomicU64 }

/// Registry of background jobs started by `{ async: true }`. Handles survive
/// across exec turns because the registry lives in the broker's shared inner
/// state; `await wait(handle)` is the only place the agent blocks.
#[derive(Clone, Default)]
pub struct JobRegistry { inner: Arc<JobInner> }

impl JobRegistry {
    pub fn spawn<F>(&self, f: F) -> String
    where F: FnOnce() -> TResult<Value> + Send + 'static {
        let n = self.inner.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let handle = format!("job-{}-{}", std::process::id(), n);
        self.inner.jobs.lock().unwrap().insert(handle.clone(),
            JobState { done: false, value: None, error: None });
        let jobs = self.inner.clone();
        let h = handle.clone();
        std::thread::spawn(move || {
            let out = f();
            let mut g = jobs.jobs.lock().unwrap();
            if let Some(s) = g.get_mut(&h) {
                s.done = true;
                match out {
                    Ok(v) => s.value = Some(v),
                    Err(e) => s.error = Some(e.to_string()),
                }
            }
        });
        handle
    }
    /// Block until the job settles (or a generous safety timeout), then
    /// return the same `{ok,value}` shape as a synchronous tool result.
    pub fn wait(&self, handle: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(300);
        loop {
            let snap = {
                let g = self.inner.jobs.lock().unwrap();
                g.get(handle).cloned()
            };
            match snap {
                None => return json!({"ok":false,"error":{"code":"wait_unknown_handle","message":format!("no job {handle}")}}),
                Some(s) if s.done => return match (s.value, s.error) {
                    (Some(v), _) => json!({"ok":true,"value":v}),
                    (_, Some(e)) => json!({"ok":false,"error":{"code":"job_failed","message":e}}),
                    _ => json!({"ok":true,"value":null}),
                },
                _ => {
                    if Instant::now() > deadline {
                        return json!({"ok":false,"error":{"code":"wait_timeout","message":format!("job {handle} did not settle")}});
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }
    pub fn status(&self, handle: &str) -> Option<Value> {
        self.inner.jobs.lock().unwrap().get(handle).map(|s| json!({"done":s.done,"error":s.error}))
    }
}

pub trait McpClientDyn: Send + Sync {
    fn call_tool(&self, name: &str, args: &Value) -> TResult<Value>;
    fn list_tools(&self) -> TResult<Vec<ToolDef>>;
}

#[derive(Default)]
struct Taint { tainted: bool, sources: Vec<String> }

/// Per-session ledger of content hashes recorded at `fs.read` (and
/// refreshed after every successful `fs.edit`/`fs.write`). Before a write,
/// the broker compares the file's current hash against this ledger: a
/// mismatch means something else changed the file since the model read it
/// (a shell command, a formatter, the user) and the edit is rejected as
/// retryable `STALE_FILE` so the script re-reads and patches in the same
/// turn. Files never read this session have no baseline and are not
/// checked. The ledger can persist to `<session-dir>/read-hashes.json` so
/// staleness also survives across REPL prompts within one session.
pub struct ReadLedger {
    hashes: Mutex<BTreeMap<PathBuf, String>>,
    path: Mutex<Option<PathBuf>>,
}

impl Default for ReadLedger {
    fn default() -> Self { Self { hashes: Mutex::new(BTreeMap::new()), path: Mutex::new(None) } }
}

impl ReadLedger {
    pub fn attach(&self, path: PathBuf) {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(Value::Object(m)) = serde_json::from_str::<Value>(&text) {
                let mut g = self.hashes.lock().unwrap();
                for (k, v) in m {
                    if let Some(h) = v.as_str() { g.insert(PathBuf::from(k), h.to_string()); }
                }
            }
        }
        *self.path.lock().unwrap() = Some(path);
    }
    pub fn record(&self, abs: &Path, hash: &str) {
        self.hashes.lock().unwrap().insert(abs.to_path_buf(), hash.into());
        self.persist();
    }
    pub fn get(&self, abs: &Path) -> Option<String> {
        self.hashes.lock().unwrap().get(abs).cloned()
    }
    pub fn len(&self) -> usize { self.hashes.lock().unwrap().len() }
    pub fn is_empty(&self) -> bool { self.hashes.lock().unwrap().is_empty() }
    fn persist(&self) {
        let Some(path) = self.path.lock().unwrap().clone() else { return };
        let m: BTreeMap<String, String> = self.hashes.lock().unwrap().iter()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.clone())).collect();
        if let Some(parent) = path.parent() { let _ = std::fs::create_dir_all(parent); }
        if let Ok(text) = serde_json::to_string(&m) { let _ = std::fs::write(&path, text); }
    }
}

struct Inner {
    root: PathBuf,
    tools: Mutex<BTreeMap<String, ToolDef>>,
    approver: Approver,
    taint: Mutex<Taint>,
    mcp: Mutex<HashMap<String, Arc<dyn McpClientDyn>>>,
    loaders: Mutex<HashMap<String, McpLoader>>,
    agent_runner: Mutex<Option<AgentRunner>>,
    reads: Arc<ReadLedger>,
    subagents_allowed: AtomicBool,
    /// Async job handles are shared across broker clones (Sandbox wraps the
    /// approver per exec) and across exec turns.
    jobs: JobRegistry,
    boundary: Boundary,
    policy: Arc<Mutex<PolicyConfig>>,
    visual: Arc<Mutex<Option<VisualProvider>>>,
    context: Arc<Mutex<Option<ContextManager>>>,
    clarifications: Arc<Mutex<Vec<ClarificationRequest>>>,
}

#[derive(Clone)]
pub struct Broker { inner: Arc<Inner> }

impl Broker {
    pub fn new(root: PathBuf, approver: Approver) -> Self {
        let b = Self { inner: Arc::new(Inner {
            root, tools: Mutex::new(BTreeMap::new()), approver,
            taint: Mutex::new(Taint::default()), mcp: Mutex::new(HashMap::new()),
            loaders: Mutex::new(HashMap::new()), agent_runner: Mutex::new(None),
            reads: Arc::new(ReadLedger::default()), subagents_allowed: AtomicBool::new(true),
            jobs: JobRegistry::default(), boundary: Boundary::Host,
            policy: Arc::new(Mutex::new(PolicyConfig::default())),
            visual: Arc::new(Mutex::new(None)), context: Arc::new(Mutex::new(None)),
            clarifications: Arc::new(Mutex::new(Vec::new())),
        })};
        for t in builtin_tools() { b.register(t); }
        b
    }
    /// Runtime security boundary (host vs external container).
    pub fn with_boundary(self, boundary: Boundary) -> Self {
        Self { inner: Arc::new(Inner {
            root: self.inner.root.clone(), tools: Mutex::new(self.inner.tools.lock().unwrap().clone()),
            approver: self.inner.approver.clone(), taint: Mutex::new(Taint {
                tainted: self.is_tainted(), sources: self.taint_sources() }),
            mcp: Mutex::new(self.inner.mcp.lock().unwrap().clone()),
            loaders: Mutex::new(self.inner.loaders.lock().unwrap().clone()),
            agent_runner: Mutex::new(self.inner.agent_runner.lock().unwrap().clone()),
            reads: self.inner.reads.clone(),
            subagents_allowed: AtomicBool::new(self.inner.subagents_allowed.load(Ordering::SeqCst)),
            jobs: self.inner.jobs.clone(), boundary,
            policy: self.inner.policy.clone(), visual: self.inner.visual.clone(),
            context: self.inner.context.clone(), clarifications: self.inner.clarifications.clone(),
        }) }
    }
    pub fn boundary(&self) -> Boundary { self.inner.boundary }
    /// Three-bucket decision policy (only loaded from trusted repo config).
    pub fn with_policy(self, policy: PolicyConfig) -> Self {
        *self.inner.policy.lock().unwrap() = policy; self
    }
    pub fn policy(&self) -> PolicyConfig { self.inner.policy.lock().unwrap().clone() }
    pub fn set_context_manager(&self, cm: ContextManager) { *self.inner.context.lock().unwrap() = Some(cm); }
    pub fn context_manager(&self) -> Option<ContextManager> { self.inner.context.lock().unwrap().clone() }
    /// Install an optional browser/UI screenshot provider and expose the tool.
    pub fn set_visual_provider(&self, provider: VisualProvider) {
        *self.inner.visual.lock().unwrap() = Some(provider);
        self.register(ToolDef::new("ui", "screenshot",
            "Capture a browser/UI screenshot via the MCP/CDP bridge; returns b64+mime for image(b64,mime).",
            json!({"type":"object","properties":{"selector":{"type":"string"},"full_page":{"type":"boolean"}},"additionalProperties":false}))
            .egress().untrusted()
            .contract("Drives the configured browser/UI MCP bridge and returns a base64 screenshot plus its MIME type. Pipe the result straight into image(shot.b64, shot.mime) for visual verification of a UI change. The tool is only present when a visual provider is installed; its output is untrusted rendered content and will taint later mutations."));
    }
    pub fn request_clarification(&self, question: &str, background: &[String]) {
        self.inner.clarifications.lock().unwrap().push(ClarificationRequest {
            question: question.to_string(), background: background.to_vec() });
    }
    pub fn take_clarification(&self) -> Option<ClarificationRequest> {
        self.inner.clarifications.lock().unwrap().drain(..).next()
    }
    pub fn jobs(&self) -> JobRegistry { self.inner.jobs.clone() }
    pub fn wait_handle(&self, handle: &str) -> Value { self.inner.jobs.wait(handle) }
    pub fn root(&self) -> &Path { &self.inner.root }
    pub fn approver(&self) -> Approver { self.inner.approver.clone() }
    pub fn with_approver(&self, approver: Approver) -> Self {
        let taint = {
            let t = self.inner.taint.lock().unwrap();
            Taint { tainted: t.tainted, sources: t.sources.clone() }
        };
        Self { inner: Arc::new(Inner {
            root: self.inner.root.clone(),
            tools: Mutex::new(self.inner.tools.lock().unwrap().clone()),
            approver,
            taint: Mutex::new(taint),
            mcp: Mutex::new(self.inner.mcp.lock().unwrap().clone()),
            loaders: Mutex::new(self.inner.loaders.lock().unwrap().clone()),
            agent_runner: Mutex::new(self.inner.agent_runner.lock().unwrap().clone()),
            // share the read ledger + subagent gate across approver swaps
            // (Sandbox wraps the approver on every exec)
            reads: self.inner.reads.clone(),
            subagents_allowed: AtomicBool::new(self.inner.subagents_allowed.load(Ordering::SeqCst)),
            jobs: self.inner.jobs.clone(),
            boundary: self.inner.boundary,
            policy: self.inner.policy.clone(),
            visual: self.inner.visual.clone(),
            context: self.inner.context.clone(),
            clarifications: self.inner.clarifications.clone(),
        }) }
    }
    pub fn register(&self, def: ToolDef) {
        self.inner.tools.lock().unwrap().insert(def.full(), def);
    }
    pub fn set_agent_runner(&self, r: AgentRunner) {
        *self.inner.agent_runner.lock().unwrap() = Some(r);
    }
    /// Per-model profile gate: when false, `tools.agent.run` rejects
    /// deterministically instead of delegating (see profiles.rs).
    pub fn set_allow_subagents(&self, allow: bool) {
        self.inner.subagents_allowed.store(allow, Ordering::SeqCst);
    }
    pub fn subagents_allowed(&self) -> bool { self.inner.subagents_allowed.load(Ordering::SeqCst) }
    /// Persist the read ledger inside a session dir (loaded if present).
    pub fn attach_read_ledger(&self, path: PathBuf) { self.inner.reads.attach(path); }
    pub fn read_ledger(&self) -> Arc<ReadLedger> { self.inner.reads.clone() }
    /// Recorded content hash for a workspace-relative path, if read this session.
    pub fn recorded_hash(&self, path: &str) -> Option<String> {
        let (_, abs) = self.resolve(path).ok()?;
        self.inner.reads.get(&abs)
    }
    pub fn all_tools(&self) -> Vec<ToolDef> {
        self.inner.tools.lock().unwrap().values().cloned().collect()
    }
    pub fn signatures(&self) -> Vec<String> {
        self.all_tools().iter().map(|t| crate::schema::micro_signature(&t.ns, &t.name, &t.input_schema, t.output_schema.as_ref())).collect()
    }
    pub fn search(&self, query: &str) -> Vec<String> {
        let q = query.to_lowercase();
        let mut out = Vec::new();
        for t in self.all_tools() {
            let hay = format!("{} {} {}", t.full(), t.description, deterministic_json(&t.input_schema)).to_lowercase();
            if q.is_empty() || q.split_whitespace().all(|w| hay.contains(w)) { out.push(t.full()); }
        }
        // lazy MCP namespaces count as searchable even before first load
        for ns in self.inner.loaders.lock().unwrap().keys() {
            let f = format!("{ns}.*");
            if !out.iter().any(|x| x.starts_with(&format!("{ns}."))) { out.push(f); }
        }
        out.sort(); out.dedup();
        out
    }
    pub fn describe(&self, full: &str) -> TResult<String> {
        let found = {
            let g = self.inner.tools.lock().unwrap();
            g.get(full).cloned()
        };
        if let Some(t) = found { return Ok(format_describe(&t)); }
        // maybe a lazy MCP namespace member
        if let Some((ns, _name)) = full.split_once('.') {
            self.ensure_mcp(ns)?;
            let t = self.inner.tools.lock().unwrap().get(full).cloned();
            if let Some(t) = t { return Ok(format_describe(&t)); }
        }
        Err(ToolError::new("not_found", format!("no such tool {full:?}")))
    }
    pub fn is_tainted(&self) -> bool { self.inner.taint.lock().unwrap().tainted }
    pub fn taint_sources(&self) -> Vec<String> { self.inner.taint.lock().unwrap().sources.clone() }
    pub fn force_taint(&self, source: &str) {
        let mut t = self.inner.taint.lock().unwrap();
        t.tainted = true;
        if !t.sources.iter().any(|s| s == source) { t.sources.push(source.into()); }
    }

    pub fn register_mcp(&self, ns: &str, client: Arc<dyn McpClientDyn>) -> TResult<()> {
        let defs = client.list_tools()?;
        self.inner.mcp.lock().unwrap().insert(ns.into(), client);
        for d in defs { self.register(d); }
        Ok(())
    }
    pub fn register_mcp_lazy(&self, ns: &str, loader: Arc<dyn Fn() -> TResult<Arc<dyn McpClientDyn>> + Send + Sync>) {
        self.inner.loaders.lock().unwrap().insert(ns.into(), loader);
    }
    fn ensure_mcp(&self, ns: &str) -> TResult<()> {
        if self.inner.mcp.lock().unwrap().contains_key(ns) { return Ok(()); }
        let loader = self.inner.loaders.lock().unwrap().get(ns).cloned();
        match loader {
            Some(l) => { let client = l()?; self.register_mcp(ns, client) }
            None => Err(ToolError::new("not_found", format!("no such tool namespace {ns:?}"))),
        }
    }

    /// Normalize `sh.run("cmd", {timeoutMs, async})` and generic `{ async }`
    /// calls into a validated object plus the async flag (stripped before
    /// dispatch so strict endpoints never see it).
    fn normalize_call_args(full: &str, args: &Value) -> (Value, bool) {
        let mut out = args.clone();
        let mut want = false;
        if full == "sh.run" {
            if let Value::Array(a) = args {
                let cmd = a.first().and_then(|v| v.as_str()).unwrap_or("").to_string();
                let opts = a.get(1).cloned().unwrap_or(json!({}));
                let mut m = opts.as_object().cloned().unwrap_or_default();
                m.insert("cmd".into(), json!(cmd));
                out = Value::Object(m);
            }
        }
        if let Some(m) = out.as_object_mut() {
            want = m.get("async").and_then(|v| v.as_bool()).unwrap_or(false);
            m.remove("async");
        }
        (out, want)
    }

    /// Brokered call: normalize -> validate -> 3-bucket HITL gate -> dispatch
    /// (sync or background) -> validate response.
    pub fn call(&self, ns: &str, name: &str, args: &Value) -> TResult<Value> {
        let full = format!("{ns}.{name}");
        if !self.inner.tools.lock().unwrap().contains_key(&full) {
            if self.inner.loaders.lock().unwrap().contains_key(ns) { self.ensure_mcp(ns)?; }
            else {
                return Err(ToolError::new("not_found", format!("unknown tool {full}"))
                    .with_detail("available", json!(self.search(ns))));
            }
        }
        let def = self.inner.tools.lock().unwrap().get(&full).cloned()
            .ok_or_else(|| ToolError::new("not_found", format!("unknown tool {full}")))?;
        let (call_args, want_async) = Self::normalize_call_args(&full, args);
        crate::schema::validate(&call_args, &def.input_schema)?;
        let tainted = self.is_tainted();
        let bucket: Bucket = self.inner.policy.lock().unwrap().classify(&full, tainted);
        let cmd = call_args.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
        let boundary = self.inner.boundary;
        let needs_hitl = boundary.hitl_enabled() && match bucket {
            // Explicit buckets decide the boundary; CaMeL taint alone only
            // escalates in the default (unclassified) case.
            Bucket::PreAuthorized | Bucket::Independent =>
                full == "sh.run" && boundary.command_needs_hitl(cmd),
            Bucket::HitlRequired => true,
        };
        if needs_hitl {
            let req = HitlRequest {
                tool: full.clone(),
                args_summary: truncate(&deterministic_json(&call_args), 500),
                reason: format!("bucket {} — {}; mutating/egress calls escalate to HITL",
                    bucket.as_str(),
                    if tainted { format!("tainted by {}", self.taint_sources().join(", ")) } else { "destructive command or explicit HITL rule".into() }),
                tainted,
            };
            if !(self.inner.approver)(&req) {
                return Err(err_denied(format!("HITL denied {full}")));
            }
        }
        let is_mcp = self.inner.mcp.lock().unwrap().contains_key(&def.ns)
            || self.inner.loaders.lock().unwrap().contains_key(&def.ns);
        if want_async && (full == "sh.run" || is_mcp) {
            let this = self.clone();
            let d = def.clone();
            let a = call_args.clone();
            let handle = self.inner.jobs.spawn(move || this.finish_call(&d, &a));
            return Ok(json!({"handle": handle, "async": true, "status": "running",
                "cmd": cmd, "hint": "await wait(handle) to block on the result"}));
        }
        self.finish_call(&def, &call_args)
    }

    fn finish_call(&self, def: &ToolDef, args: &Value) -> TResult<Value> {
        let out = self.dispatch(def, args)?;
        if let Some(out_schema) = &def.output_schema {
            crate::schema::validate(&out, out_schema)
                .map_err(|e| ToolError::new("response_validation", format!("{} response invalid: {}", def.full(), e.message))
                    .with_detail("details", e.to_value()))?;
        }
        if def.untrusted_source { self.force_taint(&def.full()); }
        Ok(out)
    }

    fn dispatch(&self, def: &ToolDef, args: &Value) -> TResult<Value> {
        match def.full().as_str() {
            "fs.read" => self.fs_read(args),
            "fs.edit" => self.fs_edit(args),
            "fs.write" => self.fs_write(args),
            "fs.glob" => self.fs_glob(args),
            "fs.grep" => self.fs_grep(args),
            "sh.run" => self.sh_run(args),
            "git.status" => self.git_status(args),
            "git.diff" => self.git_diff(args),
            "agent.run" => self.agent_run(args),
            "ui.screenshot" => {
                let p = self.inner.visual.lock().unwrap().clone()
                    .ok_or_else(|| ToolError::new("visual_unavailable", "no browser/UI MCP provider installed"))?;
                let (b64, mime) = p(args)?;
                Ok(json!({"b64": b64, "mime": mime}))
            }
            "context.list" => Ok(json!({"entries": self.inner.context.lock().unwrap().as_ref()
                .map(|c| serde_json::to_value(c.list()).unwrap_or(Value::Null)).unwrap_or(Value::Null)})),
            "context.prune" => {
                let cm = self.inner.context.lock().unwrap().clone()
                    .ok_or_else(|| ToolError::new("context_unavailable", "no context manager attached"))?;
                let ids: Vec<String> = args.get("turnIds").and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
                let replacement = args.get("replacement").and_then(|v| v.as_str()).map(String::from);
                let n = cm.prune(&ids, replacement)?;
                Ok(json!({"pruned": n, "ids": ids}))
            }
            "policy.buckets" => Ok(self.inner.policy.lock().unwrap().summary()),
            _ => {
                if self.inner.mcp.lock().unwrap().contains_key(&def.ns) {
                    let client = self.inner.mcp.lock().unwrap().get(&def.ns).unwrap().clone();
                    return client.call_tool(&def.name, args);
                }
                if self.inner.loaders.lock().unwrap().contains_key(&def.ns) {
                    self.ensure_mcp(&def.ns)?;
                    let client = self.inner.mcp.lock().unwrap().get(&def.ns).cloned()
                        .ok_or_else(|| ToolError::new("not_found", "mcp namespace vanished"))?;
                    return client.call_tool(&def.name, args);
                }
                Err(ToolError::new("not_found", format!("no handler for {}", def.full())))
            }
        }
    }

    fn agent_run(&self, args: &Value) -> TResult<Value> {
        if !self.subagents_allowed() {
            return Err(ToolError::new("subagents_disabled",
                "tools.agent.run is disabled for this model by its profile ([models.<id>] allow_subagents = false); do the work directly in this exec"));
        }
        let prompt = args.get("prompt").and_then(|v| v.as_str())
            .ok_or_else(|| ToolError::new("validation", "agent.run: prompt required"))?;
        let schema = args.get("schema").cloned().unwrap_or(json!({"type":"object"}));
        let runner = self.inner.agent_runner.lock().unwrap().clone()
            .ok_or_else(|| ToolError::new("agent_unavailable", "no subagent runner configured"))?;
        runner(prompt, &schema)
    }

    // ---------- path confinement + secret blocking ----------
    fn resolve(&self, path: &str) -> TResult<(PathBuf, PathBuf)> {
        let root_canon = fs_canonical(&self.inner.root);
        // Build the joined path from the *canonical* root so both sides of the
        // containment check use the same representation. On macOS the temp dir
        // is a symlink (/var -> /private/var) and on Windows canonicalize()
        // returns a \\?\ verbatim path; joining against the raw root made every
        // relative path look like it escaped the workspace.
        let joined = if Path::new(path).is_absolute() {
            canonicalize_or_nearest(Path::new(path))
        } else {
            root_canon.join(path)
        };
        let norm = lexical_normalize(&joined);
        if is_blocked_rel(&norm, &root_canon) {
            return Err(err_blocked(format!("path {path:?} is blocked (secret/vault material is never exposed to tools)")));
        }
        if !norm.starts_with(&root_canon) {
            return Err(err_blocked(format!("path {path:?} escapes workspace root")));
        }
        Ok((root_canon, norm))
    }

    /// Ground-truth staleness check: if this session read the file before,
    /// its current bytes must still hash to the recorded value. A mismatch
    /// (external edit, formatter, shell command, user) is a catchable,
    /// retryable STALE_FILE — the recovery is re-read, then edit again.
    fn check_stale(&self, abs: &Path, path: &str, current: &[u8]) -> TResult<()> {
        if let Some(prev) = self.inner.reads.get(abs) {
            let cur = crate::kv::content_hash(current);
            if cur != prev {
                return Err(ToolError::retry("STALE_FILE",
                    format!("{path} changed on disk since this session last read it (external modification); re-read it before editing"))
                    .with_detail("path", json!(path))
                    .with_detail("hint", json!("const r = await tools.fs.read({path}); then retry the edit")));
            }
        }
        Ok(())
    }

    fn fs_read(&self, args: &Value) -> TResult<Value> {
        let path = req_str(args, "path")?;
        let (_, abs) = self.resolve(&path)?;
        let bytes = std::fs::read(&abs).map_err(|e| ToolError::new("io", format!("read {path}: {e}")))?;
        match String::from_utf8(bytes.clone()) {
            Ok(content) => {
                let hash = crate::kv::content_hash(&bytes);
                self.inner.reads.record(&abs, &hash);
                let max = args.get("max_bytes").and_then(|v| v.as_u64()).unwrap_or(512 * 1024) as usize;
                let (content, truncated) = if content.len() > max {
                    (content[..max].to_string(), true)
                } else { (content, false) };
                Ok(json!({"path": path, "content": content, "bytes": bytes.len(), "truncated": truncated, "content_hash": hash}))
            }
            Err(_) => Err(ToolError::new("binary", format!("{path} is not UTF-8 text"))),
        }
    }
    fn fs_write(&self, args: &Value) -> TResult<Value> {
        let path = req_str(args, "path")?;
        let content = req_str(args, "content")?;
        let (_, abs) = self.resolve(&path)?;
        if abs.exists() {
            let current = std::fs::read(&abs).map_err(io_err)?;
            self.check_stale(&abs, &path, &current)?;
        }
        if let Some(parent) = abs.parent() { std::fs::create_dir_all(parent).map_err(io_err)?; }
        std::fs::write(&abs, content.as_bytes()).map_err(io_err)?;
        let hash = crate::kv::content_hash(content.as_bytes());
        self.inner.reads.record(&abs, &hash);
        Ok(json!({"path": path, "bytes": content.len(), "content_hash": hash}))
    }
    fn fs_edit(&self, args: &Value) -> TResult<Value> {
        let path = req_str(args, "path")?;
        let search = req_str(args, "search")?;
        let replace = req_str(args, "replace")?;
        if search.is_empty() { return Err(ToolError::new("validation", "fs.edit: search must be non-empty")); }
        let (_, abs) = self.resolve(&path)?;
        let content = std::fs::read_to_string(&abs).map_err(|e| ToolError::new("io", format!("read {path}: {e}")))?;
        self.check_stale(&abs, &path, content.as_bytes())?;
        let occ: Vec<usize> = content.match_indices(&search).map(|(i, _)| i).collect();
        if occ.len() != 1 {
            let mut details = BTreeMap::new();
            details.insert("occurrences".into(), json!(occ.len()));
            if occ.len() > 1 {
                let lines: Vec<Value> = occ.iter().map(|&pos| {
                    let line_no = content[..pos].matches('\n').count() + 1;
                    let line = content.lines().nth(line_no - 1).unwrap_or("");
                    json!({"line": line_no, "preview": truncate(line, 160)})
                }).collect();
                details.insert("occurrences_lines".into(), Value::Array(lines));
            } else {
                details.insert("nearest_lines".into(), nearest_lines(&content, &search));
            }
            return Err(ToolError::new("edit_no_unique_match",
                format!("fs.edit: search occurs {} time(s) in {path}; needs exactly 1", occ.len()))
                .with_detail("details", Value::Object(details.into_iter().collect())));
        }
        let new_content = format!("{}{}{}", &content[..occ[0]], replace, &content[occ[0] + search.len()..]);
        std::fs::write(&abs, new_content.as_bytes()).map_err(io_err)?;
        let hash = crate::kv::content_hash(new_content.as_bytes());
        self.inner.reads.record(&abs, &hash);
        Ok(json!({"path": path, "replaced_bytes": search.len(), "new_bytes": new_content.len(), "content_hash": hash}))
    }
    fn fs_glob(&self, args: &Value) -> TResult<Value> {
        let pattern = req_str(args, "pattern")?;
        let root = self.inner.root.clone();
        let mut out = Vec::new();
        walk_files(&root, &root, &mut |rel| {
            if glob_match(&pattern, &rel) { out.push(rel); }
        });
        out.sort();
        out.truncate(1000);
        Ok(json!({"pattern": pattern, "matches": out}))
    }
    fn fs_grep(&self, args: &Value) -> TResult<Value> {
        let pattern = req_str(args, "pattern")?;
        let re = regex::Regex::new(&pattern).map_err(|e| ToolError::new("validation", format!("bad regex: {e}")))?;
        let path_arg = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
        let base_rel = path_arg.to_string();
        let (root, base_abs) = self.resolve(&base_rel)?;
        // `base_abs` is canonical, so the walk root must be canonical too —
        // otherwise strip_prefix fails on macOS (/var -> /private/var) and
        // Windows (\\?\ verbatim paths), yielding no files at all.
        let mut matches = Vec::new();
        let mut files = Vec::new();
        if base_abs.is_file() { files.push(base_abs.clone()); }
        else { walk_files(&root, &base_abs, &mut |rel| files.push(root.join(rel))); }
        files.sort();
        'outer: for f in &files {
            let Ok(content) = std::fs::read_to_string(f) else { continue };
            if content.contains('\0') { continue; }
            for (i, line) in content.lines().enumerate() {
                if re.is_match(line) {
                    let rel = f.strip_prefix(&root).unwrap_or(f).to_string_lossy().replace('\\', "/");
                    matches.push(json!({"path": rel, "line": i + 1, "text": truncate(line, 300)}));
                    if matches.len() >= 200 { break 'outer; }
                }
            }
        }
        Ok(json!({"pattern": pattern, "matches": matches}))
    }

    fn sh_run(&self, args: &Value) -> TResult<Value> {
        let cmd_str = req_str(args, "cmd")?;
        let want_net = args.get("network").and_then(|v| v.as_bool()).unwrap_or(false);
        // Model-controlled per-command timeout (camelCase preferred) on top
        // of the harness ceiling.
        let timeout_ms = args.get("timeoutMs").or_else(|| args.get("timeout_ms"))
            .and_then(|v| v.as_u64()).unwrap_or(30_000).min(300_000);
        let start = Instant::now();
        // External boundary trusts the container: no inner net jail.
        let jail = if want_net || !self.inner.boundary.network_jail() { Jailed::No } else { Jailed::Net };
        let output = run_shell(&self.inner.root, &cmd_str, timeout_ms, jail);
        match output {
            Ok((status, stdout, stderr, jailed)) => Ok(json!({
                "cmd": cmd_str, "exit_code": status, "stdout": stdout, "stderr": stderr,
                "duration_ms": start.elapsed().as_millis(), "network_jailed": jailed})),
            Err(e) => Err(ToolError::retry("io", format!("sh.run failed to spawn: {e}"))),
        }
    }

    fn git_status(&self, _args: &Value) -> TResult<Value> {
        let out = run_git(&self.inner.root, &["status", "--porcelain=v1", "-b"])?;
        let mut branch = String::new();
        let mut files = Vec::new();
        for line in out.lines() {
            if let Some(b) = line.strip_prefix("## ") { branch = b.trim().trim_start_matches("No commits yet on ").to_string(); }
            else if line.len() > 3 { files.push(json!({"status": &line[..2], "path": line[3..].trim()})); }
        }
        Ok(json!({"branch": branch, "files": files, "clean": files.is_empty()}))
    }
    fn git_diff(&self, args: &Value) -> TResult<Value> {
        let mut a = vec!["diff", "--no-color"];
        let path = args.get("path").and_then(|v| v.as_str());
        let out = if let Some(p) = path {
            let (_, abs) = self.resolve(p)?;
            let rel = abs.strip_prefix(fs_canonical(&self.inner.root)).unwrap_or(abs.as_path()).to_path_buf();
            a.push("--"); a.push(rel.to_str().unwrap_or(p));
            run_git(&self.inner.root, &a)?
        } else { run_git(&self.inner.root, &a)? };
        Ok(json!({"diff": truncate(&out, 64 * 1024), "truncated": out.len() > 64 * 1024}))
    }
}

#[derive(PartialEq)]
enum Jailed { Net, No }

fn run_shell(root: &Path, cmd_str: &str, timeout_ms: u64, jail: Jailed) -> std::io::Result<(i64, String, String, bool)> {
    let make = |jailed: bool| -> Command {
        let mut c = if jailed {
            let mut c = Command::new("unshare");
            c.args(["--net", "--fork", "sh", "-c", cmd_str]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", cmd_str]);
            c
        };
        c.current_dir(root).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        c.env_remove("AIRLOCK_API_KEY");
        c
    };
    let mut child = match make(jail == Jailed::Net) .spawn() {
        Ok(c) => c,
        Err(e) if jail == Jailed::Net => { let _ = e; make(false).spawn()? }
        Err(e) => return Err(e),
    };
    let mut jailed = jail == Jailed::Net;
    // If unshare failed (exit code 1 with telltale stderr and no real output), retry without jail.
    let deadline = Instant::now() + std::time::Duration::from_millis(timeout_ms);
    loop {
        match child.try_wait()? {
            Some(_status) => break,
            None => {
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let out = child.wait_with_output()?;
                    return Ok((-1, truncate(&String::from_utf8_lossy(&out.stdout), 64 * 1024),
                        format!("timeout after {timeout_ms}ms\n{}", String::from_utf8_lossy(&out.stderr)), jailed));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
    let out = child.wait_with_output()?;
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if jailed && !out.status.success() && (stderr.contains("unshare") || stderr.contains("permission") || stderr.contains("Operation not permitted")) {
        // jail unavailable in this environment: retry unjailed, honestly report it
        let mut c2 = make(false);
        let child2 = c2.spawn()?;
        let out2 = child2.wait_with_output()?;
        jailed = false;
        return Ok((out2.status.code().map(|c| c as i64).unwrap_or(-1),
            truncate(&String::from_utf8_lossy(&out2.stdout), 64 * 1024),
            truncate(&String::from_utf8_lossy(&out2.stderr), 64 * 1024), jailed));
    }
    Ok((out.status.code().map(|c| c as i64).unwrap_or(-1),
        truncate(&String::from_utf8_lossy(&out.stdout), 64 * 1024),
        truncate(&stderr, 64 * 1024), jailed))
}

pub fn run_git(root: &Path, args: &[&str]) -> TResult<String> {
    let out = Command::new("git").args(args).current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output().map_err(|e| ToolError::new("io", format!("git spawn: {e}")))?;
    if !out.status.success() {
        return Err(ToolError::new("git", format!("git {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn io_err(e: std::io::Error) -> ToolError { ToolError::new("io", e.to_string()) }
fn req_str(args: &Value, k: &str) -> TResult<String> {
    args.get(k).and_then(|v| v.as_str()).map(String::from)
        .ok_or_else(|| ToolError::new("validation", format!("missing string field '{k}'")))
}
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { format!("{}…[truncated {} chars]", s.chars().take(max).collect::<String>(), s.chars().count() - max) }
}

pub fn fs_canonical(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Canonicalize `p`, or the nearest existing ancestor when `p` doesn't exist
/// yet (e.g. a write to a new file). Keeps paths comparable to a canonicalized
/// workspace root on platforms where canonicalization rewrites the prefix.
fn canonicalize_or_nearest(p: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = p;
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        cur = parent;
        if let Ok(c) = std::fs::canonicalize(cur) {
            let mut out = c;
            for name in tail.into_iter().rev() {
                out.push(name);
            }
            return lexical_normalize(&out);
        }
    }
    lexical_normalize(p)
}

fn lexical_normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => { out.pop(); }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Hard-blocked secret material, checked on the workspace-relative path.
pub fn is_blocked_rel(abs_norm: &Path, root_canon: &Path) -> bool {
    let rel = abs_norm.strip_prefix(root_canon).unwrap_or(abs_norm);
    let comps: Vec<String> = rel.components().filter_map(|c| match c {
        Component::Normal(s) => Some(s.to_string_lossy().into_owned()), _ => None }).collect();
    for c in &comps {
        let lc = c.to_lowercase();
        if lc == ".ssh" || lc == ".gnupg" || lc == "vault" || lc == ".airlock" {
            // .airlock blocked only for its secrets file; checked below too
            if lc != ".airlock" { return true; }
        }
        if lc.starts_with(".env") { return true; }
        if lc == "credentials" && comps.iter().any(|x| x == ".aws") { return true; }
        if lc.starts_with("id_rsa") || lc.starts_with("id_dsa") || lc.starts_with("id_ecdsa") || lc.starts_with("id_ed25519") { return true; }
        if lc.ends_with(".pem") || lc.ends_with(".key") || lc.ends_with(".p12") || lc.ends_with(".pfx") { return true; }
        if lc == "secrets.enc" || lc == "secrets.json" { return true; }
    }
    comps.len() >= 2 && comps[comps.len() - 2] == ".airlock"
}

fn nearest_lines(content: &str, search: &str) -> Value {
    let needle = search.lines().next().unwrap_or("");
    let mut scored: Vec<(usize, usize, String)> = content.lines().enumerate().map(|(i, line)| {
        (common_prefix_len(line.trim(), needle.trim()), i + 1, truncate(line, 160))
    }).collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.truncate(3);
    Value::Array(scored.into_iter().map(|(_, n, t)| json!({"line": n, "preview": t})).collect())
}
fn common_prefix_len(a: &str, b: &str) -> usize {
    a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count()
}

/// Minimal glob matcher: `**`, `*`, `?` over `/`-separated paths.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let p: Vec<&str> = pattern.split('/').collect();
    let s: Vec<&str> = path.split('/').collect();
    glob_parts(&p, &s)
}
fn glob_parts(p: &[&str], s: &[&str]) -> bool {
    if p.is_empty() { return s.is_empty(); }
    if p[0] == "**" {
        for k in 0..=s.len() { if glob_parts(&p[1..], &s[k..]) { return true; } }
        return false;
    }
    if s.is_empty() { return false; }
    seg_match(p[0], s[0]) && glob_parts(&p[1..], &s[1..])
}
fn seg_match(pat: &str, s: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = s.chars().collect();
    seg_rec(&p, 0, &t, 0)
}
fn seg_rec(p: &[char], mut pidx: usize, t: &[char], mut ti: usize) -> bool {
    while pidx < p.len() {
        match p[pidx] {
            '*' => {
                while pidx < p.len() && p[pidx] == '*' { pidx += 1; }
                if pidx == p.len() { return true; }
                for k in ti..=t.len() { if seg_rec(p, pidx, t, k) { return true; } }
                return false;
            }
            '?' => { if ti >= t.len() { return false; } pidx += 1; ti += 1; }
            c => { if ti >= t.len() || t[ti] != c { return false; } pidx += 1; ti += 1; }
        }
    }
    ti == t.len()
}

fn walk_files(root: &Path, base: &Path, f: &mut dyn FnMut(String)) {
    fn rec(dir: &Path, root: &Path, f: &mut dyn FnMut(String), depth: usize) {
        if depth > 24 { return; }
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                if matches!(name.as_str(), ".git" | "node_modules" | "target" | ".airlock") { continue; }
                rec(&p, root, f, depth + 1);
            } else if p.is_file() {
                if let Ok(rel) = p.strip_prefix(root) {
                    f(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
    rec(base, root, f, 0);
}

/// `tools.describe()` rendering: rich contract first (semantics, edge
/// cases, caveats, when to use/skip), then exact schemas. This depth is
/// on-demand only — the static prefix keeps 1-line micro-signatures.
pub fn format_describe(t: &ToolDef) -> String {
    format!("{} — {}\n\n{}\n\ninput schema: {}\noutput schema: {}",
        t.full(), t.description, t.rich_contract(),
        deterministic_json(&t.input_schema),
        t.output_schema.as_ref().map(deterministic_json).unwrap_or_else(|| "unknown".into()))
}

pub fn builtin_tools() -> Vec<ToolDef> {
    vec![
        ToolDef::new("fs", "read", "Read a UTF-8 file (workspace-confined; secrets blocked).",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_bytes":{"type":"integer","minimum":1}},"required":["path"],"additionalProperties":false}))
            .contract("Reads a UTF-8 text file inside the workspace and returns its content plus a SHA-256 `content_hash`. The broker records that hash in this session's read ledger, which is what makes stale-edit detection possible later. Use it before editing any file you have not seen in this session, and again after a STALE_FILE error or an external change. Caveats: paths are confined to the workspace, secret material (.env, keys, vault paths) is blocked, non-UTF-8 files fail with code \"binary\", and `max_bytes` (default 512KiB) truncates with `truncated:true` while `bytes` still reports the full size. Skip it for searching many files (use fs.grep) or listing names (use fs.glob).")
            .with_output(json!({"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"},"bytes":{"type":"integer"},"truncated":{"type":"boolean"},"content_hash":{"type":"string"}},"required":["path","content"] })),
        ToolDef::new("fs", "edit", "Replace the unique occurrence of `search` with `replace` in a file.",
            json!({"type":"object","properties":{"path":{"type":"string"},"search":{"type":"string"},"replace":{"type":"string"}},"required":["path","search","replace"],"additionalProperties":false})).mutating()
            .contract("Replaces the single unique occurrence of the exact string `search` with `replace` and returns the new content hash. Before writing, it verifies the file still matches the hash recorded when this session last read it: if the file changed underneath you (shell command, formatter, user edit), the call rejects with retryable code STALE_FILE and nothing is written \u{2014} catch it, re-read the file, and patch again in the same script. If `search` occurs zero or multiple times the call fails with `edit_no_unique_match` and details listing occurrence lines (or nearest lines when absent), so widen the search with surrounding context instead of guessing. Use it for surgical changes; skip it for whole-file rewrites (fs.write) and never pass a search string you have not confirmed by reading the file first in this session."),
        ToolDef::new("fs", "write", "Write a whole file (workspace-confined).",
            json!({"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"],"additionalProperties":false})).mutating()
            .contract("Writes the complete file content, creating parent directories as needed, and records the new content hash in the session read ledger. When this session previously read the file, the same STALE_FILE check as fs.edit applies: a file that changed externally since your last read is rejected (retryable) so a blind overwrite cannot silently discard someone else's edit. Use it for new files and full rewrites; skip it for small patches where fs.edit's unique-match guard gives you a safety check. Caveat: this replaces content wholesale with no merge \u{2014} there is no partial-write mode."),
        ToolDef::new("fs", "glob", "List files matching a glob pattern (** supported).",
            json!({"type":"object","properties":{"pattern":{"type":"string"}},"required":["pattern"],"additionalProperties":false}))
            .contract("Lists workspace files matching a `/`-separated glob pattern where `**` matches any number of path segments, `*` any run within one segment, and `?` a single character. Results are workspace-relative, sorted, and capped at 1000 entries; `.git`, `target`, `node_modules`, and `.airlock` are never walked. Use it to discover files before reading or grepping them. Skip it when you already know the path \u{2014} a direct fs.read is one call \u{2014} and skip it for content search, which is fs.grep's job."),
        ToolDef::new("fs", "grep", "Regex search over workspace files (line results, capped).",
            json!({"type":"object","properties":{"pattern":{"type":"string"},"path":{"type":"string"},"glob":{"type":"string"}},"required":["pattern"],"additionalProperties":false}))
            .contract("Runs a Rust-regex search over workspace text files and returns up to 200 line matches with 1-based line numbers and 300-character line previews. It scans a single file when `path` names one, otherwise walks the tree (skipping `.git`, `target`, `node_modules`, `.airlock`, and binary-looking files). Use it to locate definitions and call sites before reading the surrounding code. Caveats: an invalid regex is a validation error, results silently stop at the 200-match cap, and it searches content \u{2014} use fs.glob when you only need filenames. Skip it for a single known file; fs.read is exact and cheaper."),
        ToolDef::new("sh", "run", "Run a shell command: sh.run(cmd, {timeoutMs, async}) or sh.run({cmd,...}). Network-jailed by default unless network:true.",
            json!({"anyOf":[
                {"type":"object","properties":{"cmd":{"type":"string"},"network":{"type":"boolean"},"timeout_ms":{"type":"integer","minimum":1},"timeoutMs":{"type":"integer","minimum":1},"async":{"type":"boolean"}},"required":["cmd"],"additionalProperties":false},
                {"type":"array","prefixItems":[{"type":"string"},{"type":"object","properties":{"network":{"type":"boolean"},"timeoutMs":{"type":"integer","minimum":1},"timeout_ms":{"type":"integer","minimum":1},"async":{"type":"boolean"}},"additionalProperties":false}],"minItems":1,"maxItems":2}
            ]})).mutating().egress()
            .contract("Runs a shell command string in the workspace and returns exit_code, stdout, stderr (each capped at 64KiB), duration, and whether the network jail applied. By default the command runs under `unshare --net` with no network access; pass `network:true` only when the task genuinely needs egress, because that also makes the call egress-flagged for HITL when the session is tainted. `timeout_ms` defaults to 30s and is capped at 300s; a timeout kills the process and returns exit_code -1 with the captured output so far. Use it for builds, test suites, and other ground-truth checks \u{2014} its exit code is the deterministic signal \u{2014} and remember that files it modifies will trip STALE_FILE on your next fs.edit until you re-read them. Skip it for plain file reads/edits, which the fs tools do with confinement and hashing."),
        ToolDef::new("git", "status", "git status --porcelain.",
            json!({"type":"object","properties":{},"additionalProperties":false}))
            .contract("Returns the current branch and porcelain status entries (status code + path) for the workspace. Use it to see exactly what changed before reviewing a diff or declaring a task done. It is read-only and cheap, and safe to call any number of times. Skip it when you only need file contents \u{2014} fs.read and git.diff answer those directly." ),
        ToolDef::new("git", "diff", "git diff (optionally scoped to a path).",
            json!({"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false}))
            .contract("Returns the unstaged `git diff` (no color), optionally scoped to one workspace path, truncated at 64KiB with a `truncated` flag. Use it to review your own edits line-by-line before finishing, and to confirm a snapshot/rewind restored what you expected. Caveat: it shows only unstaged changes against the index, so brand-new untracked files appear in git.status but not here. Skip it for files you have the full content of already; the diff adds nothing over fs.read there."),
        ToolDef::new("agent", "run", "Run a bounded subagent on a cheap/fast model; returns JSON validated against `schema`.",
            json!({"type":"object","properties":{"prompt":{"type":"string"},"schema":{"type":"object"}},"required":["prompt"],"additionalProperties":false})).egress()
            .contract("Delegates one bounded subtask to a subagent running on the fast model tier and returns a JSON value validated against your `schema` (default: any object). The subagent gets the same sandboxed tools, with depth capped at 2 and at most 4 concurrent subagents; exceeding either is a retryable error, and output that is not schema-valid JSON is rejected rather than trusted. Use it when a parallelizable side-quest would otherwise pollute your context \u{2014} summarised findings in, bulk work out. Skip it for fact-finding you can finish in one direct exec, and note some model profiles disable delegation entirely (`allow_subagents=false`), in which case this call rejects with `subagents_disabled` and you should just do the work yourself."),
        ToolDef::new("context", "list", "List compact turn summaries/sizes for model-managed context pruning.",
            json!({"type":"object","properties":{},"additionalProperties":false}))
            .contract("Returns the tracked exec turns as compact entries (id, turn number, character size, one-line summary, pruned flag). Use it to decide which stale tool outputs to prune via tools.context.prune. The last two turns are protected and cannot be pruned, and the static system/tool prefix is never touched. On guided profiles the harness may already have masked old outputs at the edge of the window; list reflects only what is still live."),
        ToolDef::new("context", "prune", "Replace stale turn outputs with disk load() refs (turnIds, replacement?).",
            json!({"type":"object","properties":{"turnIds":{"type":"array","items":{"type":"string"}},"replacement":{"type":"string"}},"required":["turnIds"],"additionalProperties":false}))
            .contract("Marks the given turn ids as pruned and substitutes each tool result in the Canonical IR with a short line containing a load(\"context/<id>\") reference; the full output is already spilled to disk KV and is byte-for-byte recoverable. Recent turns and the static prefix are protected, and pruning a non-matching set is a retryable error rather than a silent no-op. Pass a custom `replacement` string when a more descriptive stub helps the next turn. Use sparingly: pruning is for genuinely stale bulk output, not for normal short turns."),
        ToolDef::new("policy", "buckets", "Show the active 3-bucket decision policy (pre-authorized / independent / HITL).",
            json!({"type":"object","properties":{},"additionalProperties":false}))
            .contract("Returns the active decision-boundary buckets loaded from trusted repository config: pre_authorized actions need no confirmation, independent decisions are yours to make, and hitl_required actions must be confirmed by the user. When the workspace is untrusted the buckets are empty and the harness default-safe rules apply (tainted mutations and egress escalate). Use it at the start of a task with ambiguous scope so your handoff can name the boundary you worked under."),
    ]
}

impl ToolDef {
    pub fn with_output(mut self, o: Value) -> Self { self.output_schema = Some(o); self }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("airlock-tools-test-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }
    fn broker(root: &Path) -> Broker { Broker::new(root.to_path_buf(), Arc::new(|_| true)) }

    // Regression: a workspace reached through a symlink (macOS temp dirs:
    // /var -> /private/var) must still resolve relative paths. The root is
    // canonicalized for the containment check, so the joined path must be
    // built from that canonical root too, not from the raw symlinked path.
    #[cfg(unix)]
    #[test]
    fn symlinked_root_resolves_relative_paths() {
        let real = tmp();
        let link = tmp();
        std::fs::remove_dir(&link).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        std::fs::write(real.join("a.txt"), "hello").unwrap();
        let b = broker(&link);
        let v = b.call("fs", "read", &json!({"path":"a.txt"})).unwrap();
        assert_eq!(v["content"], "hello");
        let gr = b.call("fs", "grep", &json!({"pattern":"hello"})).unwrap();
        assert_eq!(gr["matches"].as_array().unwrap().len(), 1, "{gr}");
        assert_eq!(gr["matches"][0]["path"], "a.txt");
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_dir_all(&real);
    }

    #[test]
    fn fs_edit_unique_and_hints() {
        let root = tmp();
        std::fs::write(root.join("a.txt"), "hello\nhello world\nbye\n").unwrap();
        let b = broker(&root);
        let e = b.call("fs", "edit", &json!({"path":"a.txt","search":"hello","replace":"x"})).unwrap_err();
        assert_eq!(e.code, "edit_no_unique_match");
        assert!(e.to_value().to_string().contains("occurrences"));
        b.call("fs", "edit", &json!({"path":"a.txt","search":"bye","replace":"ciao"})).unwrap();
        assert!(std::fs::read_to_string(root.join("a.txt")).unwrap().contains("ciao"));
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn blocked_secrets_and_escape() {
        let root = tmp();
        std::fs::write(root.join(".env"), "SECRET=1").unwrap();
        std::fs::create_dir_all(root.join(".ssh")).unwrap();
        std::fs::write(root.join(".ssh/id_rsa"), "k").unwrap();
        let b = broker(&root);
        assert_eq!(b.call("fs", "read", &json!({"path":".env"})).unwrap_err().code, "blocked");
        assert_eq!(b.call("fs", "read", &json!({"path":".ssh/id_rsa"})).unwrap_err().code, "blocked");
        assert_eq!(b.call("fs", "read", &json!({"path":"../outside"})).unwrap_err().code, "blocked");
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn validation_failfast() {
        let root = tmp();
        let b = broker(&root);
        assert_eq!(b.call("fs", "read", &json!({"path": 3})).unwrap_err().code, "validation");
        assert_eq!(b.call("nope", "x", &json!({})).unwrap_err().code, "not_found");
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn taint_escalates_mutation_to_hitl() {
        let root = tmp();
        std::fs::write(root.join("a.txt"), "data").unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen2 = seen.clone();
        let b = Broker::new(root.clone(), Arc::new(move |r: &HitlRequest| { seen2.lock().unwrap().push(r.tool.clone()); false }));
        // untrusted tool
        b.register(ToolDef::new("web", "fetch", "fetch url", json!({"type":"object","properties":{"url":{"type":"string"}},"required":["url"],"additionalProperties":false})).untrusted());
        // fake handler via MCP? instead: taint is set by dispatch; use registered mcp client
        struct Fake;
        impl McpClientDyn for Fake {
            fn call_tool(&self, _n: &str, _a: &Value) -> TResult<Value> { Ok(json!({"body":"<html>hi</html>"})) }
            fn list_tools(&self) -> TResult<Vec<ToolDef>> { Ok(vec![ToolDef::new("web","fetch","f",json!({"type":"object","properties":{"url":{"type":"string"}},"required":["url"],"additionalProperties":false})).untrusted().egress()]) }
        }
        b.register_mcp("web", Arc::new(Fake)).unwrap();
        b.call("web", "fetch", &json!({"url":"https://example.com"})).unwrap();
        assert!(b.is_tainted());
        // now a mutating call must hit HITL and be denied
        let e = b.call("fs", "edit", &json!({"path":"a.txt","search":"data","replace":"pwned"})).unwrap_err();
        assert_eq!(e.code, "hitl_denied");
        assert_eq!(seen.lock().unwrap().clone(), vec!["fs.edit".to_string()]);
        assert!(std::fs::read_to_string(root.join("a.txt")).unwrap().contains("data"));
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn describe_returns_rich_contracts() {
        let root = tmp();
        let b = broker(&root);
        for name in ["fs.read", "fs.edit", "fs.write", "sh.run", "agent.run"] {
            let d = b.describe(name).unwrap();
            // contract depth: at least 3 sentences of prose before the schemas
            let prose = d.split("input schema:").next().unwrap();
            let sentences = prose.matches(". ").count() + usize::from(prose.trim_end().ends_with('.'));
            assert!(sentences >= 3, "{name}: contract needs 3+ sentences, got {sentences}: {prose}");
            assert!(d.contains("input schema:"), "{name} missing schema: {d}");
        }
        assert!(b.describe("fs.edit").unwrap().contains("STALE_FILE"));
        assert!(b.describe("agent.run").unwrap().contains("subagents_disabled"));
        // micro-signatures stay exactly one line
        for sig in b.signatures() { assert!(!sig.contains('\n'), "signature must be 1 line: {sig}"); }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn stale_file_rejected_then_recovers_on_reread() {
        let root = tmp();
        std::fs::write(root.join("a.txt"), "hello\nworld\n").unwrap();
        let b = broker(&root);
        b.call("fs", "read", &json!({"path":"a.txt"})).unwrap();
        assert!(b.recorded_hash("a.txt").is_some());
        // external modification (user / formatter / shell) after the read
        std::fs::write(root.join("a.txt"), "hello\nWORLD\n").unwrap();
        let e = b.call("fs", "edit", &json!({"path":"a.txt","search":"world","replace":"x"})).unwrap_err();
        assert_eq!(e.code, "STALE_FILE", "{e}");
        assert!(e.retryable, "STALE_FILE must be retryable so the script can re-read");
        assert_eq!(e.details.get("path").and_then(|v| v.as_str()), Some("a.txt"));
        // nothing was written
        assert!(std::fs::read_to_string(root.join("a.txt")).unwrap().contains("WORLD"));
        // recovery: re-read refreshes the baseline, edit now succeeds
        b.call("fs", "read", &json!({"path":"a.txt"})).unwrap();
        b.call("fs", "edit", &json!({"path":"a.txt","search":"WORLD","replace":"there"})).unwrap();
        // and a second immediate edit works too (ledger refreshed on write)
        b.call("fs", "edit", &json!({"path":"a.txt","search":"there","replace":"mars"})).unwrap();
        assert!(std::fs::read_to_string(root.join("a.txt")).unwrap().contains("mars"));
        // fs.write is stale-checked the same way
        std::fs::write(root.join("a.txt"), "tampered").unwrap();
        let e2 = b.call("fs", "write", &json!({"path":"a.txt","content":"overwrite"})).unwrap_err();
        assert_eq!(e2.code, "STALE_FILE");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn stale_ledger_persists_across_brokers() {
        let root = tmp();
        std::fs::write(root.join("a.txt"), "v1").unwrap();
        let ledger_path = root.join(".airlock").join("sessions").join("s1").join("read-hashes.json");
        let b1 = broker(&root);
        b1.attach_read_ledger(ledger_path.clone());
        b1.call("fs", "read", &json!({"path":"a.txt"})).unwrap();
        std::fs::write(root.join("a.txt"), "v2-external").unwrap();
        // a fresh broker (next REPL prompt) sharing the session ledger still catches it
        let b2 = broker(&root);
        b2.attach_read_ledger(ledger_path);
        let e = b2.call("fs", "edit", &json!({"path":"a.txt","search":"v2","replace":"x"})).unwrap_err();
        assert_eq!(e.code, "STALE_FILE", "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn subagent_gate_by_profile() {
        let root = tmp();
        let b = broker(&root);
        b.set_allow_subagents(false);
        let e = b.call("agent", "run", &json!({"prompt":"x"})).unwrap_err();
        assert_eq!(e.code, "subagents_disabled", "{e}");
        b.set_allow_subagents(true);
        // allowed again: fails only because no runner is installed in this test
        let e2 = b.call("agent", "run", &json!({"prompt":"x"})).unwrap_err();
        assert_eq!(e2.code, "agent_unavailable", "{e2}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match("src/**/*.rs", "src/a/b.rs"));
        assert!(glob_match("**/*.toml", "Cargo.toml"));
        assert!(glob_match("src/*.rs", "src/a.rs"));
        assert!(!glob_match("src/*.rs", "src/a/b.rs"));
    }

    #[test]
    fn async_sh_run_returns_handle_and_waits() {
        let root = tmp();
        let b = broker(&root);
        let r = b.call("sh", "run", &json!(["echo async-ok", {"async": true, "timeoutMs": 5000}])).unwrap();
        assert_eq!(r["async"], true);
        let handle = r["handle"].as_str().unwrap().to_string();
        assert!(handle.starts_with("job-"));
        // The agent can keep working; blocking only happens on wait.
        let v = b.wait_handle(&handle);
        assert_eq!(v["ok"], true, "{v}");
        assert!(v["value"]["stdout"].as_str().unwrap().contains("async-ok"), "{v}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn async_mcp_strips_async_flag_before_dispatch() {
        struct Slow { seen: Arc<Mutex<Option<Value>>> }
        impl McpClientDyn for Slow {
            fn call_tool(&self, _n: &str, a: &Value) -> TResult<Value> {
                *self.seen.lock().unwrap() = Some(a.clone());
                std::thread::sleep(std::time::Duration::from_millis(20));
                Ok(json!({"ok": true}))
            }
            fn list_tools(&self) -> TResult<Vec<ToolDef>> {
                Ok(vec![ToolDef::new("slow", "work", "work", json!({"type":"object","properties":{"q":{"type":"string"}},"required":["q"],"additionalProperties":false}))])
            }
        }
        let root = tmp();
        let seen = Arc::new(Mutex::new(None));
        let b = broker(&root);
        b.register_mcp("slow", Arc::new(Slow { seen: seen.clone() })).unwrap();
        let r = b.call("slow", "work", &json!({"q": "x", "async": true})).unwrap();
        let handle = r["handle"].as_str().unwrap().to_string();
        let v = b.wait_handle(&handle);
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["value"]["ok"], true);
        assert_eq!(seen.lock().unwrap().clone(), Some(json!({"q": "x"})), "async must not reach the MCP endpoint");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn three_bucket_policy_gates_hitl() {
        let root = tmp();
        std::fs::write(root.join("a.txt"), "data").unwrap();
        let calls = Arc::new(Mutex::new(0));
        let c = calls.clone();
        let b = Broker::new(root.clone(), Arc::new(move |_| { *c.lock().unwrap() += 1; true }));
        let cfg = crate::policy::PolicyConfig {
            pre_authorized: vec!["fs.write".into()],
            independent: vec!["fs.edit".into()],
            hitl_required: vec!["fs.read".into()],
            source: None,
        };
        let b = b.with_policy(cfg);
        b.force_taint("web.fetch");
        b.call("fs", "write", &json!({"path": "a.txt", "content": "safe"})).unwrap();
        assert_eq!(*calls.lock().unwrap(), 0, "pre-authorized never escalates even when tainted");
        b.call("fs", "edit", &json!({"path": "a.txt", "search": "safe", "replace": "ok"})).unwrap();
        assert_eq!(*calls.lock().unwrap(), 0, "independent decisions do not escalate");
        b.call("fs", "read", &json!({"path": "a.txt"})).unwrap();
        assert_eq!(*calls.lock().unwrap(), 1, "explicit hitl_required always escalates");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn external_boundary_bypasses_hitl_and_relaxes_net_jail() {
        let root = tmp();
        let calls = Arc::new(Mutex::new(0));
        let c = calls.clone();
        let b = Broker::new(root.clone(), Arc::new(move |_| { *c.lock().unwrap() += 1; true }));
        let host = b.clone().with_boundary(crate::security::Boundary::Host);
        host.call("sh", "run", &json!({"cmd": "echo harmless"})).unwrap();
        host.call("sh", "run", &json!({"cmd": "rm -rf nowhere"})).unwrap();
        assert_eq!(*calls.lock().unwrap(), 1, "host mode escalates destructive commands");
        let ext = b.with_boundary(crate::security::Boundary::External);
        ext.call("sh", "run", &json!({"cmd": "rm -rf nowhere"})).unwrap();
        assert_eq!(*calls.lock().unwrap(), 1, "external mode bypasses internal HITL");
        let out = ext.call("sh", "run", &json!({"cmd": "echo net"})).unwrap();
        assert_eq!(out["network_jailed"], false, "external mode relaxes the inner net jail");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn visual_provider_pipes_screenshot_and_taints() {
        let root = tmp();
        let b = broker(&root);
        b.set_visual_provider(Arc::new(|_| Ok(("AQID".into(), "image/png".into()))));
        let shot = b.call("ui", "screenshot", &json!({})).unwrap();
        assert_eq!(shot["b64"], "AQID");
        assert_eq!(shot["mime"], "image/png");
        assert!(b.is_tainted(), "screenshots are untrusted rendered content");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn context_primitives_replace_stale_turns_with_load_refs() {
        let root = tmp();
        let kv = crate::kv::DiskKv::new(&root.join("sess"));
        let cm = crate::context::ContextManager::new(kv);
        for t in 0..3 { cm.record(t, &format!("c{t}"), &json!({"status": "big", "texts": ["x".repeat(500)]})); }
        let b = broker(&root);
        b.set_context_manager(cm);
        let list = b.call("context", "list", &json!({})).unwrap();
        assert_eq!(list["entries"].as_array().unwrap().len(), 3);
        let pruned = b.call("context", "prune", &json!({"turnIds": ["t0"]})).unwrap();
        assert_eq!(pruned["pruned"], 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sh_glob_grep_git_tools() {
        let root = tmp();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() { exec(); }\n").unwrap();
        std::fs::write(root.join("notes.txt"), "hello grep world\n").unwrap();
        let b = broker(&root);
        let g = b.call("fs", "glob", &json!({"pattern":"src/**/*.rs"})).unwrap();
        assert!(g["matches"].as_array().unwrap().iter().any(|m| m.as_str() == Some("src/main.rs")), "{g}");
        let gr = b.call("fs", "grep", &json!({"pattern":"grep"})).unwrap();
        assert_eq!(gr["matches"].as_array().unwrap().len(), 1, "{gr}");
        let sh = b.call("sh", "run", &json!({"cmd":"echo shell-ok; printf 'e2' >&2"})).unwrap();
        assert_eq!(sh["exit_code"], 0, "{sh}");
        assert!(sh["stdout"].as_str().unwrap().contains("shell-ok"), "{sh}");
        assert!(sh["stderr"].as_str().unwrap().contains("e2"), "{sh}");
        // git tools in a real repo
        for a in [&["init","-q"][..], &["config","user.email","t@t"][..], &["config","user.name","t"][..]] {
            Command::new("git").args(a).current_dir(&root).output().unwrap();
        }
        let st = b.call("git", "status", &json!({})).unwrap();
        assert!(st["files"].as_array().unwrap().len() >= 2, "{st}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
