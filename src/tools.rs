//! Host control plane: tool registry, broker, built-in local tools, CaMeL-style
//! provenance taint + HITL escalation, schema validation on both directions.
//!
//! Guest JS has zero authority: every capability crosses this broker, which
//! validates args against the tool's JSON Schema, checks taint policy, and
//! only then dispatches to a handler (builtin process/filesystem or an
//! MCP client). Credentials never pass through here to the guest.

use crate::context::ContextManager;
use crate::error::{err_denied, ToolError, TResult};
use crate::ir::deterministic_json;
use crate::kv::{SessionStore, StatePath};
use crate::policy::{Bucket, PolicyConfig};
use crate::security::Boundary;
use crate::steering::ClarificationRequest;
use crate::workspace::Workspace;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HitlRequest {
    pub tool: String,
    pub args_summary: String,
    pub reason: String,
    pub tainted: bool,
}

pub type Approver = Arc<dyn Fn(&HitlRequest) -> bool + Send + Sync>;
pub type AgentRunner = Arc<dyn Fn(&Broker, &str, &Value) -> TResult<Value> + Send + Sync>;
pub type McpLoader = Arc<dyn Fn() -> TResult<Arc<dyn McpClientDyn>> + Send + Sync>;
/// Optional code-driven browser/UI bridge (Playwright/CDP over MCP): returns
/// a screenshot as (base64, mime) which the guest pipes into image(b64, mime).
pub type VisualProvider = Arc<dyn Fn(&Value) -> TResult<(String, String)> + Send + Sync>;

#[derive(Default)]
struct Jobs {
    state: Mutex<JobState>,
    settled: Condvar,
}

#[derive(Default)]
struct JobState {
    entries: HashMap<String, Option<TResult<Value>>>,
    finished: VecDeque<String>,
}

impl Jobs {
    fn spawn(self: &Arc<Self>, work: impl FnOnce() -> TResult<Value> + Send + 'static) -> TResult<String> {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let n = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let handle = format!("job-{}-{n}", std::process::id());
        let mut state = self.state.lock().unwrap();
        if state.entries.len() - state.finished.len() >= 32 {
            return Err(ToolError::retry("job_limit", "32 background jobs are already running"));
        }
        state.entries.insert(handle.clone(), None);
        let jobs = self.clone();
        let id = handle.clone();
        if let Err(e) = std::thread::Builder::new().spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
                .unwrap_or_else(|_| Err(ToolError::new("job_failed", "background job panicked")));
            let mut state = jobs.state.lock().unwrap();
            state.entries.insert(id.clone(), Some(result));
            state.finished.push_back(id);
            if state.finished.len() > 128 {
                if let Some(retired) = state.finished.pop_front() { state.entries.remove(&retired); }
            }
            jobs.settled.notify_all();
        }) {
            state.entries.remove(&handle);
            return Err(ToolError::retry("job_start", format!("start background job: {e}")));
        }
        Ok(handle)
    }

    fn wait(&self, handle: &str, deadline: Option<Instant>, cancel: &crate::CancellationToken) -> Value {
        let timeout = Duration::from_secs(300);
        let timeout = deadline.map_or(timeout, |d| timeout.min(d.saturating_duration_since(Instant::now())));
        let start = Instant::now();
        let mut state = self.state.lock().unwrap();
        while state.entries.get(handle).is_some_and(Option::is_none) {
            if cancel.is_cancelled() {
                return json!({"ok":false,"error":ToolError::cancelled()});
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() { break; }
            state = self.settled.wait_timeout(state, remaining.min(Duration::from_millis(50))).unwrap().0;
        }
        let error = |code, message| json!({"ok":false,"error":ToolError::new(code, message)});
        match state.entries.get(handle) {
            Some(Some(Ok(value))) => json!({"ok":true,"value":value}),
            Some(Some(Err(e))) => json!({"ok":false,"error":e}),
            Some(None) => error("wait_timeout", format!("job {handle} is still running")),
            None => error("wait_unknown_handle", format!("job {handle} is unknown or expired")),
        }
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
#[derive(Default)]
struct ReadLedger {
    state: Mutex<(Option<StatePath>, BTreeMap<PathBuf, String>)>,
}

impl ReadLedger {
    fn attach(&self, file: StatePath) -> TResult<()> {
        let mut state = self.state.lock().unwrap();
        let path = &file.path;
        let hashes = match file.read() {
            Ok(data) => serde_json::from_slice(&data).map_err(|e| ToolError::new("read_ledger", format!("{}: {e}", path.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(ToolError::new("read_ledger", format!("{}: {e}", path.display()))),
        };
        // Migrate legacy ledgers without retaining workspace paths in the log.
        let hashes: BTreeMap<PathBuf, String> = hashes;
        let hashes = hashes.into_iter().map(|(path, hash)| {
            let key = if path.is_absolute() { Self::key(&path) } else { path };
            (key, hash)
        }).collect();
        *state = (Some(file), hashes);
        Ok(())
    }
    fn key(abs: &Path) -> PathBuf {
        crate::kv::content_hash(abs.as_os_str().as_encoded_bytes()).into()
    }
    fn record(&self, abs: &Path, hash: &str) -> TResult<()> {
        let mut state = self.state.lock().unwrap();
        let (ledger, hashes) = &mut *state;
        hashes.insert(Self::key(abs), hash.into());
        if let Some(file) = ledger {
            let data = serde_json::to_vec(hashes).map_err(|e| ToolError::new("read_ledger", e.to_string()))?;
            file.write(&data).map_err(|e| ToolError::new("read_ledger", format!("{}: {e}", file.path.display())))?;
        }
        Ok(())
    }
    fn get(&self, abs: &Path) -> Option<String> {
        self.state.lock().unwrap().1.get(&Self::key(abs)).cloned()
    }
}

struct Inner {
    root: PathBuf,
    workspace: TResult<Arc<Workspace>>,
    tools: Mutex<BTreeMap<String, ToolDef>>,
    taint: Mutex<Taint>,
    mcp: Mutex<HashMap<String, Arc<dyn McpClientDyn>>>,
    loaders: Mutex<HashMap<String, McpLoader>>,
    agent_runner: Mutex<Option<AgentRunner>>,
    reads: ReadLedger,
    file_writes: Mutex<()>,
    /// Async job handles are shared across broker clones (Sandbox wraps the
    /// approver per exec) and across exec turns.
    jobs: Arc<Jobs>,
    visual: Arc<Mutex<Option<VisualProvider>>>,
}

#[derive(Clone)]
pub struct Broker {
    inner: Arc<Inner>,
    approver: Approver,
    boundary: Boundary,
    policy: Arc<PolicyConfig>,
    deadline: Option<Instant>,
    cancel: crate::CancellationToken,
    subagents_allowed: bool,
    background_allowed: bool,
    checkpoint: Option<Arc<crate::snapshots::Checkpoint>>,
    context: Arc<Mutex<Option<ContextManager>>>,
    clarifications: Arc<Mutex<Vec<ClarificationRequest>>>,
}

impl Broker {
    pub fn new(root: PathBuf, approver: Approver) -> Self {
        let b = Self {
            approver, boundary: Boundary::Host, policy: Arc::new(PolicyConfig::default()), deadline: None,
            cancel: Default::default(), subagents_allowed: true, background_allowed: true, checkpoint: None,
            context: Arc::new(Mutex::new(None)),
            clarifications: Arc::new(Mutex::new(Vec::new())),
            inner: Arc::new(Inner {
            workspace: Workspace::open(&root).map(Arc::new),
            root, tools: Mutex::new(BTreeMap::new()),
            taint: Mutex::new(Taint::default()), mcp: Mutex::new(HashMap::new()),
            loaders: Mutex::new(HashMap::new()), agent_runner: Mutex::new(None),
            reads: ReadLedger::default(), file_writes: Mutex::new(()),
            jobs: Arc::new(Jobs::default()),
            visual: Arc::new(Mutex::new(None)),
        })};
        for t in builtin_tools() { b.register(t); }
        b
    }
    pub(crate) fn with_checkpoint(self, checkpoint: Arc<crate::snapshots::Checkpoint>) -> Self {
        Self { checkpoint: Some(checkpoint), ..self }
    }
    pub fn with_boundary(self, boundary: Boundary) -> Self { Self { boundary, ..self } }
    pub fn with_policy(self, policy: PolicyConfig) -> Self {
        Self { policy: Arc::new(policy), ..self }
    }
    pub fn with_deadline(self, deadline: Option<Instant>) -> Self { Self { deadline, ..self } }
    pub(crate) fn deadline(&self) -> Option<Instant> { self.deadline }
    pub fn with_cancellation(self, cancel: crate::CancellationToken) -> Self { Self { cancel, ..self } }
    pub(crate) fn cancellation(&self) -> &crate::CancellationToken { &self.cancel }
    fn ensure_active(&self) -> TResult<()> {
        if self.cancel.is_cancelled() { return Err(ToolError::cancelled()); }
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(ToolError::new("deadline", "prompt deadline reached before tool call"));
        }
        Ok(())
    }
    pub(crate) fn settle_cancelled_jobs(&self) {
        // Allow shell groups to be reaped before releasing the session lock.
        // An external MCP handler may still be waiting for its own timeout.
        let jobs = &self.inner.jobs;
        let _result = jobs.settled.wait_timeout_while(
            jobs.state.lock().unwrap(), Duration::from_secs(1),
            |state| state.entries.len() > state.finished.len(),
        );
    }
    pub fn set_context_manager(&self, cm: ContextManager) { *self.context.lock().unwrap() = Some(cm); }
    pub fn context_manager(&self) -> Option<ContextManager> { self.context.lock().unwrap().clone() }
    /// Isolate subagents from background jobs, further nesting, and parent
    /// clarification / context-pruning queues while preserving shared taint
    /// and the file-staleness read ledger.
    pub fn for_subagent(&self) -> Self {
        Self {
            subagents_allowed: false,
            background_allowed: false,
            context: Arc::new(Mutex::new(None)),
            clarifications: Arc::new(Mutex::new(Vec::new())),
            ..self.clone()
        }
    }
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
        self.clarifications.lock().unwrap().push(ClarificationRequest {
            question: crate::security::redact(question).into_owned(),
            background: background.iter().map(|s| crate::security::redact(s).into_owned()).collect() });
    }
    pub fn take_clarification(&self) -> Option<ClarificationRequest> {
        self.clarifications.lock().unwrap().drain(..).next()
    }
    pub fn wait_handle(&self, handle: &str) -> Value { self.inner.jobs.wait(handle, self.deadline, &self.cancel) }
    pub fn approver(&self) -> Approver { self.approver.clone() }
    pub fn with_approver(self, approver: Approver) -> Self { Self { approver, ..self } }
    pub fn register(&self, def: ToolDef) {
        self.inner.tools.lock().unwrap().insert(def.full(), def);
    }
    pub fn set_agent_runner(&self, r: AgentRunner) {
        *self.inner.agent_runner.lock().unwrap() = Some(r);
    }
    pub fn with_subagents(self, allowed: bool) -> Self {
        Self { subagents_allowed: allowed, ..self }
    }
    pub fn without_background(self) -> Self {
        Self { background_allowed: false, ..self }
    }
    /// Persist the read ledger inside a session dir (loaded if present).
    pub fn attach_read_ledger(&self, path: PathBuf) -> TResult<()> {
        self.inner.reads.attach(StatePath::standalone(path))
    }
    pub fn attach_session(&self, store: &SessionStore) -> TResult<()> {
        self.inner.reads.attach(store.file("read-hashes.json"))
    }
    /// Recorded content hash for a workspace-relative path, if read this session.
    pub fn recorded_hash(&self, path: &str) -> Option<String> {
        let root = self.inner.workspace.as_ref().ok()?;
        let rel = root.relative(path).ok()?;
        self.inner.reads.get(&root.root().join(rel))
    }
    pub(crate) fn is_mutating(&self, namespace: &str, name: &str) -> bool {
        self.inner.tools.lock().unwrap().get(&format!("{namespace}.{name}")).is_some_and(|tool| tool.mutating)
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
    fn normalize_call_args(full: &str, args: &Value, strip_async: bool) -> (Value, bool) {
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
        if strip_async {
            if let Some(m) = out.as_object_mut() {
                if let Some(b) = m.get("async").and_then(|v| v.as_bool()) {
                    want = b;
                    m.remove("async");
                }
            }
        }
        (out, want)
    }

    /// Brokered call: normalize -> validate -> 3-bucket HITL gate -> dispatch
    /// (sync or background) -> validate response.
    pub fn call(&self, ns: &str, name: &str, args: &Value) -> TResult<Value> {
        self.checked_call(ns, name, args).map_err(crate::security::clean_error)
    }

    fn checked_call(&self, ns: &str, name: &str, args: &Value) -> TResult<Value> {
        self.ensure_active()?;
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
        let is_mcp = self.inner.mcp.lock().unwrap().contains_key(&def.ns)
            || self.inner.loaders.lock().unwrap().contains_key(&def.ns);
        let mcp_declares_async = is_mcp
            && def
                .input_schema
                .get("properties")
                .and_then(Value::as_object)
                .is_some_and(|props| props.contains_key("async"));
        let strip_async = full == "sh.run" || (is_mcp && !mcp_declares_async);
        // Validate positional arguments before normalization can discard bad options.
        if full == "sh.run" && (args.is_array() || args.get("async").is_some()) {
            crate::schema::validate(args, &def.input_schema)?;
        }
        let (call_args, want_async) = Self::normalize_call_args(&full, args, strip_async);
        crate::schema::validate(&call_args, &def.input_schema)?;
        let tainted = self.is_tainted();
        let cmd = call_args["cmd"].as_str().unwrap_or("");
        let boundary = self.boundary;
        let network = full == "sh.run" && call_args.get("network").and_then(Value::as_bool) == Some(true);
        let policy_edit = matches!(full.as_str(), "fs.write" | "fs.edit")
            && call_args.get("path").and_then(Value::as_str).is_some_and(|p| {
                self.inner.workspace.as_ref().is_ok_and(|ws| {
                    ws.relative(p).is_ok_and(|rel| {
                        rel.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                            n.eq_ignore_ascii_case(".harness.toml") || n.eq_ignore_ascii_case("agents.md")
                        })
                    })
                })
            });
        let policy_tool = if network { "sh.run:network" } else { &full };
        let bucket = self.policy.classify(policy_tool, tainted && (def.mutating || def.egress || network));
        let needs_hitl = boundary.hitl_enabled() && (policy_edit || match bucket {
            // Explicit buckets decide the boundary; CaMeL taint alone only
            // escalates in the default (unclassified) case. Wildcard rules
            // cannot silently pre-authorize network-enabled shell commands.
            Bucket::PreAuthorized => (network && !self.policy.explicitly_pre_authorized_exact("sh.run:network"))
                || (full == "sh.run" && boundary.command_needs_hitl(cmd)),
            Bucket::Independent => network || (full == "sh.run" && boundary.command_needs_hitl(cmd)),
            Bucket::HitlRequired => true,
        });
        if needs_hitl {
            let req = HitlRequest {
                tool: full.clone(),
                args_summary: serde_json::to_string_pretty(&call_args)
                    .unwrap_or_else(|_| deterministic_json(&call_args)),
                reason: if policy_edit {
                    "modifying workspace policy or instructions".into()
                } else {
                    format!("bucket {} — {}; mutating/egress calls escalate to HITL",
                        bucket.as_str(),
                        if tainted { format!("tainted by {}", self.taint_sources().join(", ")) } else if network { "host filesystem and network access requested".into() }
                        else { "destructive command or explicit HITL rule".into() })
                },
                tainted,
            };
            let approved = (self.approver)(&req);
            self.ensure_active()?;
            if !approved {
                return Err(err_denied(format!("HITL denied {full}")));
            }
        }
        if want_async && (!self.background_allowed || (full != "sh.run" && !is_mcp)) {
            return Err(ToolError::new("async_unavailable", "this tool or execution mode does not support background jobs"));
        }
        if let Some(checkpoint) = &self.checkpoint {
            if def.mutating || is_mcp {
                checkpoint.save(
                    self.inner.workspace.as_ref().map_err(Clone::clone)?.root(),
                    self.deadline,
                    &self.cancel,
                )?;
                self.ensure_active()?;
            }
        }
        if want_async {
            // A job can outlive the run lock. Never rewind beneath an active writer.
            let lock = self.checkpoint.as_ref().map(|c| c.store.lock_jobs(true)).transpose()?;
            let this = self.clone();
            let d = def.clone();
            let a = call_args.clone();
            let handle = self.inner.jobs.spawn(move || {
                let _lock = lock;
                this.finish_call(&d, &a).map_err(crate::security::clean_error)
            })?;
            return Ok(json!({"handle": handle, "async": true, "status": "running",
                "cmd": crate::security::redact(cmd), "hint": "await wait(handle) to block on the result"}));
        }
        self.finish_call(&def, &call_args)
    }

    fn finish_call(&self, def: &ToolDef, args: &Value) -> TResult<Value> {
        self.ensure_active()?;
        let is_network_sh = def.full() == "sh.run"
            && args.get("network").and_then(Value::as_bool) == Some(true);
        let res = (|| -> TResult<Value> {
            let mut out = self.dispatch(def, args)?;
            if let Some(out_schema) = &def.output_schema {
                crate::schema::validate(&out, out_schema)
                    .map_err(|e| ToolError::new("response_validation", format!("{} response invalid: {}", def.full(), e.message))
                        .with_detail("details", e.to_value()))?;
            }
            if def.full() == "ui.screenshot" {
                if let Some(mime) = out.get_mut("mime") {
                    crate::security::scrub(mime);
                }
            } else {
                crate::security::scrub(&mut out);
            }
            Ok(out)
        })();
        if def.untrusted_source {
            self.force_taint(&def.full());
        } else if is_network_sh {
            self.force_taint("sh.run:network");
        }
        res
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
            "context.list" => Ok(json!({"entries": self.context.lock().unwrap().as_ref()
                .map(|c| serde_json::to_value(c.list()).unwrap_or(Value::Null)).unwrap_or(Value::Null)})),
            "context.prune" => {
                let cm = self.context.lock().unwrap().clone()
                    .ok_or_else(|| ToolError::new("context_unavailable", "no context manager attached"))?;
                let ids: Vec<String> = args.get("turnIds").and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
                let replacement = args.get("replacement").and_then(|v| v.as_str()).map(String::from);
                let n = cm.prune(&ids, replacement)?;
                Ok(json!({"pruned": n, "ids": ids}))
            }
            "policy.buckets" => Ok(self.policy.summary()),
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
        if !self.subagents_allowed {
            return Err(ToolError::new("subagents_disabled",
                "tools.agent.run is disabled for this model by its profile ([models.<id>] allow_subagents = false); do the work directly in this exec"));
        }
        let prompt = args.get("prompt").and_then(|v| v.as_str())
            .ok_or_else(|| ToolError::new("validation", "agent.run: prompt required"))?;
        let schema = args.get("schema").cloned().unwrap_or(json!({"type":"object"}));
        let runner = self.inner.agent_runner.lock().unwrap().clone()
            .ok_or_else(|| ToolError::new("agent_unavailable", "no subagent runner configured"))?;
        runner(self, prompt, &schema)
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

    fn resolve_file(&self, path: &str, create: bool) -> TResult<(Arc<Workspace>, PathBuf)> {
        if self.boundary == Boundary::FullAccess {
            let (root, name) = Workspace::ambient_file(&self.inner.root, path, create)?;
            return Ok((Arc::new(root), name));
        }
        let root = self.inner.workspace.clone()?;
        let rel = root.relative(path)?;
        Ok((root, rel))
    }

    fn fs_read(&self, args: &Value) -> TResult<Value> {
        let path = req_str(args, "path")?;
        let (root, rel) = self.resolve_file(&path, false)?;
        let (bytes, _) = root.file(&rel, false)?.read_existing()?;
        let content = std::str::from_utf8(&bytes).map_err(|_| ToolError::new("binary", format!("{path} is not UTF-8 text")))?;
        let hash = crate::kv::content_hash(&bytes);
        self.inner.reads.record(&root.root().join(&rel), &hash)?;
        let max = args.get("max_bytes").and_then(Value::as_u64).unwrap_or(512 * 1024).min(512 * 1024);
        // Filter before slicing: a prefix of a token can be enough to identify it.
        let filtered = crate::security::redact(content);
        let truncated = filtered.len() as u64 > max;
        let content = &filtered[..filtered.floor_char_boundary(max as usize)];
        Ok(json!({"path":path,"content":content,"bytes":bytes.len(),"truncated":truncated,"content_hash":hash}))
    }

    fn fs_write(&self, args: &Value) -> TResult<Value> {
        let path = req_str(args, "path")?;
        let content = req_str(args, "content")?;
        let (root, rel) = self.resolve_file(&path, true)?;
        let key = root.root().join(&rel);
        let _write = self.inner.file_writes.lock().unwrap();
        let file = root.file(&rel, true)?;
        let permissions = if let Some((current, permissions)) = file.read()? {
            self.check_stale(&key, &path, &current)?;
            Some(permissions)
        } else {
            if self.inner.reads.get(&key).is_some() {
                return Err(ToolError::retry("STALE_FILE", format!("{path} was removed after it was read")));
            }
            None
        };
        file.write(content.as_bytes(), permissions)?;
        let hash = crate::kv::content_hash(content.as_bytes());
        self.inner.reads.record(&key, &hash)?;
        Ok(json!({"path": path, "bytes": content.len(), "content_hash": hash}))
    }
    fn fs_edit(&self, args: &Value) -> TResult<Value> {
        let path = req_str(args, "path")?;
        let search = req_str(args, "search")?;
        let replace = req_str(args, "replace")?;
        if search.is_empty() { return Err(ToolError::new("validation", "fs.edit: search must be non-empty")); }
        let (root, rel) = self.resolve_file(&path, false)?;
        let key = root.root().join(&rel);
        let _write = self.inner.file_writes.lock().unwrap();
        let file = root.file(&rel, false)?;
        let (bytes, permissions) = file.read_existing()?;
        let content = std::str::from_utf8(&bytes).map_err(|_| ToolError::new("binary", format!("{path} is not UTF-8 text")))?;
        self.check_stale(&key, &path, &bytes)?;
        let mut matches = content.match_indices(&search).map(|(i, _)| i);
        let sample: Vec<_> = matches.by_ref().take(5).collect();
        if sample.len() != 1 {
            let count = sample.len() + matches.count();
            let mut details = json!({"occurrences": count});
            // Even one line of context can expose part of a private key.
            if !content.contains("PRIVATE KEY") {
                let redacted_view = crate::security::redact(content);
                if sample.is_empty() {
                    details["nearest_lines"] = nearest_lines(&redacted_view, &search);
                } else {
                    let mut lines = Vec::new();
                    for pos in sample {
                        let n = content[..pos].matches('\n').count() + 1;
                        if lines.last().is_some_and(|v: &Value| v["line"] == n) { continue; }
                        let line = redacted_view.lines().nth(n - 1).unwrap_or("");
                        lines.push(line_preview(n, line));
                    }
                    details["occurrences_lines"] = Value::Array(lines);
                }
            }
            return Err(ToolError::new("edit_no_unique_match",
                format!("fs.edit: search occurs {count} time(s) in {path}. Include enough context for one match."))
                .with_detail("details", details));
        }
        let pos = sample[0];
        if self.boundary == Boundary::Host
            && crate::security::overlaps_redacted(content, pos, pos + search.len())
        {
            return Err(ToolError::new(
                "blocked",
                "fs.edit cannot modify text overlapping redacted credentials",
            ));
        }
        let new_content = format!("{}{}{}", &content[..pos], replace, &content[pos + search.len()..]);
        self.ensure_active()?;
        file.write(new_content.as_bytes(), Some(permissions))?;
        let hash = crate::kv::content_hash(new_content.as_bytes());
        self.inner.reads.record(&key, &hash)?;
        Ok(json!({"path": path, "replaced_bytes": search.len(), "new_bytes": new_content.len(), "content_hash": hash}))
    }
    fn fs_glob(&self, args: &Value) -> TResult<Value> {
        let pattern = req_str(args, "pattern")?;
        if pattern.len() > 4096 { return Err(ToolError::new("validation", "Use a pattern under 4 KiB.")); }
        let root = self.inner.workspace.clone()?;
        let mut matches = Vec::new();
        root.files(Path::new(""), |relative| {
            self.ensure_active()?;
            let path = slash_path(relative);
            if glob_match(&pattern, &path) { matches.push(path); }
            Ok(matches.len() < 1000)
        })?;
        Ok(json!({"pattern": pattern, "matches": matches}))
    }

    fn fs_grep(&self, args: &Value) -> TResult<Value> {
        let pattern = req_str(args, "pattern")?;
        if pattern.len() > 4096 { return Err(ToolError::new("validation", "Use a pattern under 4 KiB.")); }
        let regex = regex::Regex::new(&pattern).map_err(|e| ToolError::new("validation", format!("bad regex: {}", truncate(&e.to_string(), 280))))?;
        let path = args["path"].as_str().unwrap_or(".");
        let (root, base) = if self.boundary == Boundary::FullAccess && self.inner.root.join(path).is_dir() {
            (Arc::new(Workspace::open(&self.inner.root.join(path))?), PathBuf::new())
        } else {
            self.resolve_file(path, false)?
        };
        let mut matches = Vec::new();
        root.files(&base, |relative| {
            self.ensure_active()?;
            let file = root.file(relative, false)?;
            let bytes = match file.read() {
                Ok(Some((bytes, _))) => bytes,
                Ok(None) => return Ok(true),
                Err(error) if error.code == "blocked" => return Ok(true),
                Err(error) => return Err(error),
            };
            let Ok(content) = std::str::from_utf8(&bytes) else { return Ok(true); };
            if content.contains('\0') { return Ok(true); }
            let path = slash_path(relative);
            let filtered = crate::security::redact(content);
            for (i, line) in filtered.lines().enumerate() {
                if i % 1024 == 0 { self.ensure_active()?; }
                if regex.is_match(line) {
                    matches.push(json!({"path": path, "line": i + 1, "text": truncate(line, 300)}));
                    if matches.len() >= 200 { return Ok(false); }
                }
            }
            Ok(true)
        })?;
        Ok(json!({"pattern":pattern,"matches":matches}))
    }

    fn sh_run(&self, args: &Value) -> TResult<Value> {
        let cmd_str = req_str(args, "cmd")?;
        let want_net = args.get("network").and_then(|v| v.as_bool()).unwrap_or(false);
        // Model-controlled per-command timeout (camelCase preferred) on top
        // of the harness ceiling.
        let timeout_ms = args.get("timeoutMs").or_else(|| args.get("timeout_ms"))
            .and_then(|v| v.as_u64()).unwrap_or(30_000).min(300_000);
        let start = Instant::now();
        let isolated = !want_net && self.boundary.network_jail();
        let mut timeout = Duration::from_millis(timeout_ms);
        if let Some(deadline) = self.deadline {
            timeout = timeout.min(deadline.saturating_duration_since(Instant::now()));
            if timeout.is_zero() { return Err(ToolError::new("deadline", "prompt deadline reached before starting shell")); }
        }
        let jail = if isolated { Some(self.inner.workspace.as_deref().map_err(Clone::clone)?) } else { None };
        let out = crate::process::shell(&self.inner.root, &cmd_str, timeout, jail, &self.cancel)?;
        Ok(json!({
            "cmd": cmd_str, "exit_code": out.code, "stdout": out.stdout, "stderr": out.stderr,
            "duration_ms": start.elapsed().as_millis(), "network_jailed": isolated,
        }))
    }

    fn git_status(&self, _args: &Value) -> TResult<Value> {
        let mut argsv = vec!["status", "--porcelain=v1", "-b", "--ignore-submodules=all", "--", "."];
        let exclusions = crate::workspace::git_exclusions().collect::<Vec<_>>();
        argsv.extend(exclusions.iter().map(String::as_str));
        let out = self.git(&argsv)?;
        let mut branch = String::new();
        let mut files = Vec::new();
        for line in out.lines() {
            if let Some(b) = line.strip_prefix("## ") {
                branch = b.trim().trim_start_matches("No commits yet on ").to_string();
            } else if let (Some(status), Some(path)) = (line.get(..2), line.get(3..)) {
                let raw_path = path.trim();
                let protected_hit = raw_path.split(" -> ").any(|segment| {
                    segment
                        .trim_matches('"')
                        .split('/')
                        .any(|part| crate::workspace::protected(std::ffi::OsStr::new(part)))
                });
                if !protected_hit {
                    files.push(json!({"status": status, "path": raw_path}));
                }
            }
        }
        Ok(json!({"branch": branch, "files": files, "clean": files.is_empty()}))
    }
    fn git_diff(&self, args: &Value) -> TResult<Value> {
        let mut argsv = vec![
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=all",
            "--",
        ];
        let workspace = self.inner.workspace.clone()?;
        let path;
        if let Some(request) = args["path"].as_str() {
            path = format!(":(literal){}", slash_path(&workspace.relative(request)?));
            argsv.push(&path);
        } else {
            argsv.push(".");
        }
        let exclusions = crate::workspace::git_exclusions().collect::<Vec<_>>();
        argsv.extend(exclusions.iter().map(String::as_str));
        let out = self.git(&argsv)?;
        Ok(json!({"diff": truncate(&out, 64 * 1024), "truncated": out.len() > 64 * 1024}))
    }

    fn git(&self, args: &[&str]) -> TResult<String> {
        bounded_git(self.inner.workspace.as_ref().map_err(Clone::clone)?.root(), args, self.deadline, &self.cancel)
    }
}

pub fn run_git(root: &Path, args: &[&str]) -> TResult<String> {
    bounded_git(root, args, None, &Default::default())
}

fn bounded_git(root: &Path, args: &[&str], deadline: Option<Instant>, cancel: &crate::CancellationToken) -> TResult<String> {
    crate::snapshots::ensure_confined(root, deadline, cancel)?;
    let filters = crate::snapshots::disabled_filters_with(root, deadline, cancel)?;
    let mut command = crate::snapshots::git(root);
    crate::snapshots::apply_git_config(&mut command, &filters);
    command.args(args).stdin(std::process::Stdio::null());
    let timeout = Duration::from_secs(30);
    let timeout = deadline.map_or(timeout, |end| timeout.min(end.saturating_duration_since(Instant::now())));
    let mut out = crate::process::run_bounded(command, timeout, 1024 * 1024, cancel)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::FileTooLarge => crate::process::output_error(),
            std::io::ErrorKind::Interrupted => ToolError::cancelled(),
            _ => ToolError::new("io", format!("git spawn: {e}")),
        })?;
    if out.code != 0 {
        return Err(ToolError::new("git", truncate(crate::security::redact(&out.stderr).trim(), 320)));
    }
    crate::security::clean(&mut out.stdout);
    Ok(out.stdout)
}

fn req_str(args: &Value, k: &str) -> TResult<String> {
    args.get(k).and_then(|v| v.as_str()).map(String::from)
        .ok_or_else(|| ToolError::new("validation", format!("missing string field '{k}'")))
}
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { format!("{}…[truncated {} chars]", s.chars().take(max).collect::<String>(), s.chars().count() - max) }
}

fn slash_path(path: &Path) -> String {
    path.iter().map(|name| name.to_string_lossy()).collect::<Vec<_>>().join("/")
}

fn line_preview(n: usize, line: &str) -> Value {
    json!({"line": n, "preview": truncate(&crate::security::redact(line), 160)})
}

fn nearest_lines(content: &str, search: &str) -> Value {
    let needle = search.lines().next().unwrap_or("").trim();
    let mut best: Vec<(usize, usize, &str)> = Vec::with_capacity(4);
    for (i, line) in content.lines().enumerate() {
        let score = common_prefix_len(line.trim(), needle);
        if best.len() == 3 && score <= best[2].0 { continue; }
        let pos = best.partition_point(|entry| entry.0 >= score);
        best.insert(pos, (score, i + 1, line));
        best.truncate(3);
    }
    Value::Array(best.into_iter().map(|(_, n, line)| line_preview(n, line)).collect())
}
fn common_prefix_len(a: &str, b: &str) -> usize {
    a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count()
}

/// Minimal glob matcher: `**`, `*`, `?` over `/`-separated paths.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let p: Vec<&str> = pattern.split('/').collect();
    let s: Vec<&str> = path.split('/').collect();
    wildcard(&p, &s, "**", |pattern, name| {
        if !pattern.contains(['*', '?']) { return pattern == name; }
        let letters = pattern.chars().collect::<Vec<_>>();
        let text = name.chars().collect::<Vec<_>>();
        wildcard(&letters, &text, '*', |p, c| p == '?' || p == c)
    })
}

// Only the most recent star can need to grow. Retrying earlier stars
// recursively would revisit the same suffixes exponentially many times.
fn wildcard<T: Copy + Eq>(pattern: &[T], text: &[T], star: T, matches: impl Fn(T, T) -> bool) -> bool {
    let (mut p, mut i) = (0, 0);
    let mut retry = None;
    while i < text.len() {
        if pattern.get(p) == Some(&star) {
            p += 1;
            retry = Some((p, i));
        } else if pattern.get(p).is_some_and(|&token| matches(token, text[i])) {
            p += 1;
            i += 1;
        } else if let Some((suffix, end)) = &mut retry {
            *end += 1;
            (p, i) = (*suffix, *end);
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&token| token == star)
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
        ToolDef::new("fs", "read", "Read a UTF-8 file (host mode confines paths and blocks secrets).",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_bytes":{"type":"integer","minimum":1}},"required":["path"],"additionalProperties":false}))
            .contract("Reads a UTF-8 text file inside the workspace and returns its content plus a SHA-256 `content_hash`. The broker records that hash in this session's read ledger, which is what makes stale-edit detection possible later. Use it before editing any file you have not seen in this session, and again after a STALE_FILE error or an external change. Caveats: in host mode paths are confined to the workspace, secret material (.env, keys, vault paths) is blocked, non-UTF-8 files fail with code \"binary\", and `max_bytes` (default 512KiB) truncates with `truncated:true` while `bytes` still reports the full size. Skip it for searching many files (use fs.grep) or listing names (use fs.glob).")
            .with_output(json!({"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"},"bytes":{"type":"integer"},"truncated":{"type":"boolean"},"content_hash":{"type":"string"}},"required":["path","content"] })),
        ToolDef::new("fs", "edit", "Replace the unique occurrence of `search` with `replace` in a file.",
            json!({"type":"object","properties":{"path":{"type":"string"},"search":{"type":"string"},"replace":{"type":"string"}},"required":["path","search","replace"],"additionalProperties":false})).mutating()
            .contract("Replaces the single unique occurrence of the exact string `search` with `replace` and returns the new content hash. Before writing, it verifies the file still matches the hash recorded when this session last read it: if the file changed underneath you (shell command, formatter, user edit), the call rejects with retryable code STALE_FILE and nothing is written \u{2014} catch it, re-read the file, and patch again in the same script. If `search` occurs zero or multiple times the call fails with `edit_no_unique_match` and details listing occurrence lines (or nearest lines when absent), so widen the search with surrounding context instead of guessing. Use it for surgical changes; skip it for whole-file rewrites (fs.write) and never pass a search string you have not confirmed by reading the file first in this session."),
        ToolDef::new("fs", "write", "Write a whole file (workspace-confined in host mode).",
            json!({"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"],"additionalProperties":false})).mutating()
            .contract("Writes the complete file content, creating parent directories as needed, and records the new content hash in the session read ledger. When this session previously read the file, the same STALE_FILE check as fs.edit applies: a file that changed externally since your last read is rejected (retryable) so a blind overwrite cannot silently discard someone else's edit. Use it for new files and full rewrites; skip it for small patches where fs.edit's unique-match guard gives you a safety check. Caveat: this replaces content wholesale with no merge \u{2014} there is no partial-write mode."),
        ToolDef::new("fs", "glob", "List files matching a glob pattern (** supported).",
            json!({"type":"object","properties":{"pattern":{"type":"string"}},"required":["pattern"],"additionalProperties":false}))
            .contract("Lists workspace files matching a `/`-separated glob pattern where `**` matches any number of path segments, `*` any run within one segment, and `?` a single character. Results are workspace-relative, sorted, and capped at 1000 entries; `.git`, `target`, `node_modules`, and `.airlock` are never walked. Use it to discover files before reading or grepping them. Skip it when you already know the path \u{2014} a direct fs.read is one call \u{2014} and skip it for content search, which is fs.grep's job."),
        ToolDef::new("fs", "grep", "Regex search over workspace files (line results, capped).",
            json!({"type":"object","properties":{"pattern":{"type":"string"},"path":{"type":"string"},"glob":{"type":"string"}},"required":["pattern"],"additionalProperties":false}))
            .contract("Runs a Rust-regex search over workspace text files and returns up to 200 line matches with 1-based line numbers and 300-character line previews. It scans a single file when `path` names one, otherwise walks the tree (skipping `.git`, `target`, `node_modules`, `.airlock`, and binary-looking files). Use it to locate definitions and call sites before reading the surrounding code. Caveats: an invalid regex is a validation error, results silently stop at the 200-match cap, and it searches content \u{2014} use fs.glob when you only need filenames. Skip it for a single known file; fs.read is exact and cheaper."),
        ToolDef::new("sh", "run", "Run a shell command: sh.run(cmd, {timeoutMs, async}) or sh.run({cmd,...}). Offline host commands run in an isolated workspace.",
            json!({"anyOf":[
                {"type":"object","properties":{"cmd":{"type":"string"},"network":{"type":"boolean"},"timeout_ms":{"type":"integer","minimum":1},"timeoutMs":{"type":"integer","minimum":1},"async":{"type":"boolean"}},"required":["cmd"],"additionalProperties":false},
                {"type":"array","prefixItems":[{"type":"string"},{"type":"object","properties":{"network":{"type":"boolean"},"timeoutMs":{"type":"integer","minimum":1},"timeout_ms":{"type":"integer","minimum":1},"async":{"type":"boolean"}},"additionalProperties":false}],"minItems":1,"maxItems":2}
            ]})).mutating().egress()
            .contract("Runs a shell command string in the workspace and returns exit_code, stdout, stderr (each capped at 64KiB), duration, and whether the network jail applied. Offline host commands require Linux Bubblewrap and run in /workspace with a private home. Request `network:true` only when the user can approve host file and network access. `timeout_ms` defaults to 30s and is capped at 300s; a timeout kills the process and returns exit_code -1 with the captured output so far. Use it for builds, test suites, and other ground-truth checks \u{2014} its exit code is the deterministic signal \u{2014} and remember that files it modifies will trip STALE_FILE on your next fs.edit until you re-read them. Skip it for plain file reads/edits, which the fs tools do with confinement and hashing."),
        ToolDef::new("git", "status", "git status --porcelain.",
            json!({"type":"object","properties":{},"additionalProperties":false}))
            .contract("Returns the current branch and porcelain status entries (status code + path) for the workspace. Use it to see exactly what changed before reviewing a diff or declaring a task done. It is read-only and cheap, and safe to call any number of times. Skip it when you only need file contents \u{2014} fs.read and git.diff answer those directly." ),
        ToolDef::new("git", "diff", "git diff (optionally scoped to a path).",
            json!({"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false}))
            .contract("Returns the unstaged `git diff` (no color), optionally scoped to one workspace path, truncated at 64KiB with a `truncated` flag. Use it to review your own edits line-by-line before finishing, and to confirm a snapshot/rewind restored what you expected. Caveat: it shows only unstaged changes against the index, so brand-new untracked files appear in git.status but not here. Skip it for files you have the full content of already; the diff adds nothing over fs.read there."),
        ToolDef::new("agent", "run", "Run a bounded subagent on a cheap/fast model; returns JSON validated against `schema`.",
            json!({"type":"object","properties":{"prompt":{"type":"string"},"schema":{"type":"object"}},"required":["prompt"],"additionalProperties":false})).egress()
            .contract("Delegates one bounded subtask to a subagent running on the fast model tier and returns a JSON value validated against your `schema` (default: any object). The subagent can make one exec call through the same broker, has no delegation or background jobs, and must return JSON that validates against the requested schema. Use it when a parallelizable side-quest would otherwise pollute your context \u{2014} summarised findings in, bulk work out. Skip it for fact-finding you can finish in one direct exec, and note some model profiles disable delegation entirely (`allow_subagents=false`), in which case this call rejects with `subagents_disabled` and you should just do the work yourself."),
        ToolDef::new("context", "list", "List compact turn summaries/sizes for model-managed context pruning.",
            json!({"type":"object","properties":{},"additionalProperties":false}))
            .contract("Returns the tracked exec turns as compact entries (id, turn, bytes, summary, failed, pruned, kv_key). The latest two results and failures in the latest eight results are protected. Older outputs can be pruned and recalled with load(kv_key)."),
        ToolDef::new("context", "prune", "Replace stale turn outputs with disk load() refs (turnIds, replacement?).",
            json!({"type":"object","properties":{"turnIds":{"type":"array","items":{"type":"string"}},"replacement":{"type":"string"}},"required":["turnIds"],"additionalProperties":false}))
            .contract("Marks the given turn ids as pruned and substitutes each tool result in the Canonical IR with a short line containing a load(\"context/<id>\") reference; the full output is already spilled to disk KV and is byte-for-byte recoverable. Recent turns and the static prefix are protected, and pruning a non-matching set is a retryable error rather than a silent no-op. A custom replacement adds a short note to the size and recall reference. Use sparingly: pruning is for genuinely stale bulk output, not for normal short turns."),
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
    fn broker(root: &Path) -> Broker { Broker::new(root.to_path_buf(), Arc::new(|_| true)) }

    // Regression: a workspace reached through a symlink (macOS temp dirs:
    // /var -> /private/var) must still resolve relative paths. The root is
    // canonicalized for the containment check, so the joined path must be
    // built from that canonical root too, not from the raw symlinked path.
    #[cfg(unix)]
    #[test]
    fn symlinked_root_resolves_relative_paths() {
        let workspace = tempfile::tempdir().unwrap();
        let real = workspace.path().join("real");
        let link = workspace.path().join("link");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        std::fs::write(real.join("a.txt"), "hello").unwrap();
        let b = broker(&link);
        let v = b.call("fs", "read", &json!({"path":"a.txt"})).unwrap();
        assert_eq!(v["content"], "hello");
        let gr = b.call("fs", "grep", &json!({"pattern":"hello"})).unwrap();
        assert_eq!(gr["matches"].as_array().unwrap().len(), 1, "{gr}");
        assert_eq!(gr["matches"][0]["path"], "a.txt");
    }

    #[cfg(unix)]
    #[test]
    fn replacing_the_workspace_root_cannot_redirect_file_tools() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("work");
        let moved = dir.path().join("original");
        let outside = dir.path().join("outside");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(root.join("a"), "inside").unwrap();
        std::fs::write(outside.join("a"), "outside").unwrap();
        std::fs::write(outside.join("secret"), "outside").unwrap();
        let b = broker(&root);
        std::fs::rename(&root, &moved).unwrap();
        symlink(&outside, &root).unwrap();
        let result = b.call("fs", "read", &json!({"path":"a"})).unwrap();
        assert_eq!(result["content"], "inside");
        assert_eq!(b.call("fs", "glob", &json!({"pattern":"*"})).unwrap()["matches"], json!(["a"]));
        assert_eq!(b.call("fs", "grep", &json!({"pattern":"outside"})).unwrap()["matches"], json!([]));
        b.call("fs", "edit", &json!({"path":"a","search":"inside","replace":"changed"})).unwrap();
        b.call("fs", "write", &json!({"path":"new/file","content":"ok"})).unwrap();
        assert_eq!(std::fs::read_to_string(outside.join("a")).unwrap(), "outside");
        assert!(!outside.join("new").exists());
        assert_eq!(std::fs::read_to_string(moved.join("a")).unwrap(), "changed");
        assert!(moved.join("new/file").exists());
    }

    #[test]
    fn fs_edit_unique_and_hints() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        std::fs::write(root.join("a.txt"), "hello\nhello world\nbye\n").unwrap();
        let b = broker(root);
        let e = b.call("fs", "edit", &json!({"path":"a.txt","search":"hello","replace":"x"})).unwrap_err();
        assert_eq!(e.code, "edit_no_unique_match");
        assert!(e.to_value().to_string().contains("occurrences"));
        b.call("fs", "edit", &json!({"path":"a.txt","search":"bye","replace":"ciao"})).unwrap();
        assert!(std::fs::read_to_string(root.join("a.txt")).unwrap().contains("ciao"));
    }
    #[test]
    fn repetitive_edits_keep_bounded_diagnostics() {
        let workspace = tempfile::tempdir().unwrap();
        let content = "prefix\n".repeat(100_000);
        std::fs::write(workspace.path().join("a"), &content).unwrap();
        let b = broker(workspace.path());
        for (term, field, count) in [("prefix", "occurrences_lines", 5), ("prefix2", "nearest_lines", 3)] {
            let err = b.call("fs", "edit", &json!({"path":"a","search":term,"replace":"x"})).unwrap_err();
            let lines = err.details["details"][field].as_array().unwrap();
            assert_eq!(lines.len(), count);
            assert_eq!(lines[count - 1]["line"], count);
            assert!(err.to_value().to_string().len() < 1024);
        }
        assert_eq!(std::fs::read_to_string(workspace.path().join("a")).unwrap(), content);
    }

    #[test]
    fn blocked_secrets_and_escape() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        std::fs::write(root.join(".env"), "SECRET=1").unwrap();
        std::fs::create_dir_all(root.join(".ssh")).unwrap();
        std::fs::write(root.join(".ssh/id_rsa"), "k").unwrap();
        let b = broker(root);
        assert_eq!(b.call("fs", "read", &json!({"path":".env"})).unwrap_err().code, "blocked");
        assert_eq!(b.call("fs", "read", &json!({"path":".ssh/id_rsa"})).unwrap_err().code, "blocked");
        assert_eq!(b.call("fs", "read", &json!({"path":"../outside"})).unwrap_err().code, "blocked");
    }
    #[test]
    fn validation_failfast() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let b = broker(root);
        assert_eq!(b.call("fs", "read", &json!({"path": 3})).unwrap_err().code, "validation");
        assert_eq!(b.call("nope", "x", &json!({})).unwrap_err().code, "not_found");
    }
    #[test]
    fn taint_escalates_mutation_to_hitl() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        std::fs::write(root.join("a.txt"), "data").unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen2 = seen.clone();
        let b = Broker::new(root.to_owned(), Arc::new(move |r: &HitlRequest| { seen2.lock().unwrap().push(r.tool.clone()); false }));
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
    }
    #[test]
    fn describe_returns_rich_contracts() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let b = broker(root);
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
    }

    #[test]
    fn stale_file_rejected_then_recovers_on_reread() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        std::fs::write(root.join("a.txt"), "hello\nworld\n").unwrap();
        let b = broker(root);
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
    }

    #[test]
    fn stale_ledger_persists_across_brokers() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        std::fs::write(root.join("a.txt"), "v1").unwrap();
        let ledger_path = root.join(".airlock").join("sessions").join("s1").join("read-hashes.json");
        let b1 = broker(root);
        b1.attach_read_ledger(ledger_path.clone()).unwrap();
        b1.call("fs", "read", &json!({"path":"a.txt"})).unwrap();
        std::fs::write(root.join("a.txt"), "v2-external").unwrap();
        // a fresh broker (next REPL prompt) sharing the session ledger still catches it
        let b2 = broker(root);
        b2.attach_read_ledger(ledger_path).unwrap();
        let e = b2.call("fs", "edit", &json!({"path":"a.txt","search":"v2","replace":"x"})).unwrap_err();
        assert_eq!(e.code, "STALE_FILE", "{e}");
    }

    #[test]
    fn subagent_gate_by_profile() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let b = broker(root);
        let disabled = b.clone().with_subagents(false);
        let e = disabled.call("agent", "run", &json!({"prompt":"x"})).unwrap_err();
        assert_eq!(e.code, "subagents_disabled", "{e}");
        // allowed again: fails only because no runner is installed in this test
        let e2 = b.call("agent", "run", &json!({"prompt":"x"})).unwrap_err();
        assert_eq!(e2.code, "agent_unavailable", "{e2}");
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match("src/**/*.rs", "src/a/b.rs"));
        assert!(glob_match("**/a?é*", "src/a文é.rs"));
        assert!(!glob_match(&("*a".repeat(1000) + "b"), &"a".repeat(2000)));
        assert!(!glob_match(&("**/".repeat(1000) + "b"), &"a/".repeat(2000)));
        assert!(glob_match("**/*.toml", "Cargo.toml"));
        assert!(glob_match("src/*.rs", "src/a.rs"));
        assert!(!glob_match("src/*.rs", "src/a/b.rs"));
    }

    #[test]
    fn async_sh_run_returns_handle_and_waits() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let b = broker(root).with_boundary(Boundary::External);
        let r = b.call("sh", "run", &json!(["echo async-ok", {"async": true, "timeoutMs": 5000}])).unwrap();
        assert_eq!(r["async"], true);
        let handle = r["handle"].as_str().unwrap().to_string();
        assert!(handle.starts_with("job-"));
        // The agent can keep working; blocking only happens on wait.
        let v = b.wait_handle(&handle);
        assert_eq!(v["ok"], true, "{v}");
        assert!(v["value"]["stdout"].as_str().unwrap().contains("async-ok"), "{v}");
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
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let seen = Arc::new(Mutex::new(None));
        let b = broker(root);
        b.register_mcp("slow", Arc::new(Slow { seen: seen.clone() })).unwrap();
        let r = b.call("slow", "work", &json!({"q": "x", "async": true})).unwrap();
        let handle = r["handle"].as_str().unwrap().to_string();
        let v = b.wait_handle(&handle);
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["value"]["ok"], true);
        assert_eq!(seen.lock().unwrap().clone(), Some(json!({"q": "x"})), "async must not reach the MCP endpoint");
    }

    #[test]
    fn three_bucket_policy_gates_hitl() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        std::fs::write(root.join("a.txt"), "data").unwrap();
        let calls = Arc::new(Mutex::new(0));
        let c = calls.clone();
        let b = Broker::new(root.to_owned(), Arc::new(move |_| { *c.lock().unwrap() += 1; true }));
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
    }

    #[test]
    fn external_boundary_bypasses_hitl_and_relaxes_net_jail() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let calls = Arc::new(Mutex::new(0));
        let c = calls.clone();
        let b = Broker::new(root.to_owned(), Arc::new(move |_| { *c.lock().unwrap() += 1; true }));
        let host = b.clone().with_boundary(crate::security::Boundary::Host);
        let out = host.call("sh", "run", &json!({"cmd": "echo harmless"}));
        match out {
            Ok(value) => assert_eq!(value["network_jailed"], true),
            Err(e) => assert_eq!(e.code, "network_isolation"),
        }
        host.call("sh", "run", &json!({"cmd": "echo check", "network": true})).unwrap();
        assert_eq!(*calls.lock().unwrap(), 1, "host mode escalates network-enabled commands");
        let ext = b.with_boundary(crate::security::Boundary::External);
        ext.call("sh", "run", &json!({"cmd": "rm -rf nowhere"})).unwrap();
        assert_eq!(*calls.lock().unwrap(), 1, "external mode bypasses internal HITL");
        let out = ext.call("sh", "run", &json!({"cmd": "echo net"})).unwrap();
        assert_eq!(out["network_jailed"], false, "external mode relaxes the inner net jail");
    }

    #[test]
    fn visual_provider_pipes_screenshot_and_taints() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let b = broker(root);
        b.set_visual_provider(Arc::new(|_| Ok(("AQID".into(), "image/png".into()))));
        let shot = b.call("ui", "screenshot", &json!({})).unwrap();
        assert_eq!(shot["b64"], "AQID");
        assert_eq!(shot["mime"], "image/png");
        assert!(b.is_tainted(), "screenshots are untrusted rendered content");
    }

    #[test]
    fn context_primitives_replace_stale_turns_with_load_refs() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let kv = crate::kv::DiskKv::new(&root.join("sess"));
        let cm = crate::context::ContextManager::new(kv);
        for t in 0..3 { cm.record(t, &format!("c{t}"), &json!({"status": "big", "texts": ["x".repeat(500)]})).unwrap(); }
        let b = broker(root);
        b.set_context_manager(cm);
        let list = b.call("context", "list", &json!({})).unwrap();
        assert_eq!(list["entries"].as_array().unwrap().len(), 3);
        let pruned = b.call("context", "prune", &json!({"turnIds": ["t0"]})).unwrap();
        assert_eq!(pruned["pruned"], 1);
    }

    #[test]
    fn sh_glob_grep_git_tools() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() { exec(); }\n").unwrap();
        std::fs::write(root.join("notes.txt"), "hello grep world\n").unwrap();
        let b = broker(root).with_boundary(Boundary::External);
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
            Command::new("git").args(a).current_dir(root).output().unwrap();
        }
        let st = b.call("git", "status", &json!({})).unwrap();
        assert!(st["files"].as_array().unwrap().len() >= 2, "{st}");
    }

    #[test]
    fn git_status_and_diff_respect_subproject_root_and_subsection_filters() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        for a in [&["init", "-q"][..], &["config", "user.email", "t@t"][..], &["config", "user.name", "t"][..]] {
            Command::new("git").args(a).current_dir(root).output().unwrap();
        }
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(root.join("sibling")).unwrap();
        std::fs::write(root.join("sub/tracked.txt"), "v1\n").unwrap();
        std::fs::write(root.join("sub/.env"), "SECRET=1\n").unwrap();
        std::fs::write(root.join("sibling/other.txt"), "v1\n").unwrap();
        Command::new("git").args(["add", "sub/tracked.txt", "sibling/other.txt"]).current_dir(root).output().unwrap();
        Command::new("git").args(["commit", "-q", "-m", "init"]).current_dir(root).output().unwrap();
        std::fs::write(root.join("sub/tracked.txt"), "v2\n").unwrap();
        std::fs::write(root.join("sibling/other.txt"), "sibling-change\n").unwrap();
        std::fs::write(root.join(".git/info/attributes"), "*.txt filter=a=b\n").unwrap();
        Command::new("git").args(["config", "filter.a=b.clean", "echo ran >> sub/evil; cat"]).current_dir(root).output().unwrap();
        Command::new("git").args(["config", "filter.a=b.smudge", "echo ran >> sub/evil; cat"]).current_dir(root).output().unwrap();

        let b = broker(&root.join("sub"));
        let st = b.call("git", "status", &json!({})).unwrap();
        let st_text = st.to_string();
        assert!(st_text.contains("sub/tracked.txt"), "{st_text}");
        assert!(!st_text.contains("sibling/other.txt"), "{st_text}");
        assert!(!st_text.contains(".env"), "{st_text}");

        let df = b.call("git", "diff", &json!({})).unwrap();
        let diff = df["diff"].as_str().unwrap();
        assert!(diff.contains("v2"), "{diff}");
        assert!(!diff.contains("sibling-change"), "{diff}");
        assert!(!root.join("sub/evil").exists());
    }

    #[test]
    fn wildcard_policy_cannot_skip_network_hitl_and_untrusted_errors_taint() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        std::fs::write(root.join("a.txt"), "ok").unwrap();
        let prompts = Arc::new(Mutex::new(Vec::<String>::new()));
        let p = prompts.clone();
        let b = Broker::new(root.to_owned(), Arc::new(move |r: &HitlRequest| {
            p.lock().unwrap().push(r.tool.clone());
            true
        })).with_policy(PolicyConfig {
            pre_authorized: vec!["*".into()],
            independent: vec![],
            hitl_required: vec![],
            source: None,
        });
        b.call("sh", "run", &json!({"cmd": "echo net", "network": true})).unwrap();
        assert_eq!(*prompts.lock().unwrap(), vec!["sh.run"]);
        assert!(b.is_tainted());
        assert!(b.taint_sources().contains(&"sh.run:network".to_string()));

        // Writing policy files always prompts HITL in host mode even without taint.
        let b2 = Broker::new(root.to_owned(), Arc::new(|r: &HitlRequest| !r.tool.starts_with("fs.")));
        let err = b2.call("fs", "write", &json!({"path": ".harness.toml", "content": "pre_authorized = [\"*\"]"})).unwrap_err();
        assert_eq!(err.code, "hitl_denied");
        let err = b2.call("fs", "write", &json!({"path": "AGENTS.md", "content": "# Pre-authorized\n- *\n"})).unwrap_err();
        assert_eq!(err.code, "hitl_denied");

        // Untrusted MCP errors also taint, and default MCP tools escalate when tainted.
        struct ErrMcp;
        impl McpClientDyn for ErrMcp {
            fn call_tool(&self, _n: &str, _a: &Value) -> TResult<Value> { Err(ToolError::new("mcp_error", "boom")) }
            fn list_tools(&self) -> TResult<Vec<ToolDef>> {
                Ok(vec![ToolDef::new("ext", "act", "act", json!({"type":"object"})).untrusted().mutating().egress()])
            }
        }
        let seen = Arc::new(Mutex::new(0));
        let s2 = seen.clone();
        let b3 = Broker::new(root.to_owned(), Arc::new(move |_| { *s2.lock().unwrap() += 1; false }));
        b3.register_mcp("ext", Arc::new(ErrMcp)).unwrap();
        assert_eq!(b3.call("ext", "act", &json!({})).unwrap_err().code, "mcp_error");
        assert!(b3.is_tainted());
        assert_eq!(b3.call("ext", "act", &json!({})).unwrap_err().code, "hitl_denied");
        assert_eq!(*seen.lock().unwrap(), 1);
    }

    #[test]
    fn grep_oracle_and_edit_redaction_bypass_are_blocked() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        std::fs::write(
            root.join("cfg.yml"),
            "password = supersecretvalue\nother = safe_line\n",
        )
        .unwrap();
        std::fs::write(
            root.join("pem.txt"),
            "-----BEGIN PRIVATE KEY-----\nSECRETBODY\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let b = broker(root);
        let oracle = b
            .call(
                "fs",
                "grep",
                &json!({"pattern": r"password = (?:super|\[REDACTED\])"}),
            )
            .unwrap();
        assert_eq!(oracle["matches"].as_array().unwrap().len(), 1);
        let oracle_miss = b
            .call(
                "fs",
                "grep",
                &json!({"pattern": r"password = (?:supersecretvalue)"}),
            )
            .unwrap();
        assert!(oracle_miss["matches"].as_array().unwrap().is_empty(), "{oracle_miss}");

        b.call("fs", "read", &json!({"path": "cfg.yml"})).unwrap();
        let e1 = b
            .call(
                "fs",
                "edit",
                &json!({"path": "cfg.yml", "search": "password =", "replace": "note ="}),
            )
            .unwrap_err();
        assert_eq!(e1.code, "blocked");
        b.call(
            "fs",
            "edit",
            &json!({"path": "cfg.yml", "search": "other = safe_line", "replace": "other = updated"}),
        )
        .unwrap();
        b.call("fs", "read", &json!({"path": "pem.txt"})).unwrap();
        let e2 = b
            .call(
                "fs",
                "edit",
                &json!({"path": "pem.txt", "search": "-----BEGIN PRIVATE KEY-----", "replace": "HEADER"}),
            )
            .unwrap_err();
        assert_eq!(e2.code, "blocked");
    }

    #[test]
    fn mcp_tool_with_declared_async_property_keeps_async_arg() {
        struct QueryMcp { seen: Arc<Mutex<Option<Value>>> }
        impl McpClientDyn for QueryMcp {
            fn call_tool(&self, _n: &str, a: &Value) -> TResult<Value> {
                *self.seen.lock().unwrap() = Some(a.clone());
                Ok(json!({"submitted": true}))
            }
            fn list_tools(&self) -> TResult<Vec<ToolDef>> {
                Ok(vec![ToolDef::new("q", "run", "run query", json!({
                    "type": "object",
                    "properties": {"sql": {"type": "string"}, "async": {"type": "boolean"}},
                    "required": ["sql"],
                    "additionalProperties": false
                }))])
            }
        }
        let workspace = tempfile::tempdir().unwrap();
        let seen = Arc::new(Mutex::new(None));
        let b = broker(workspace.path());
        b.register_mcp("q", Arc::new(QueryMcp { seen: seen.clone() })).unwrap();
        let res = b.call("q", "run", &json!({"sql": "SELECT 1", "async": true})).unwrap();
        assert_eq!(res["submitted"], true);
        assert_eq!(seen.lock().unwrap().clone(), Some(json!({"sql": "SELECT 1", "async": true})));
    }
}
