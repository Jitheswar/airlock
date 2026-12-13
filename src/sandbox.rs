//! Single-tool Code Mode sandbox: plain ES2023 JS in an embedded QuickJS
//! isolate with zero ambient authority (no fs/net/env/import — QuickJS has no
//! host globals and we install no module loader, so `import` always fails).
//!
//! Tool calls are *lazy thenables*: `tools.ns.fn(args)` only registers a
//! pending call. The host executes it when JS awaits it (`.then` accessed).
//! Calls still pending at settlement were never awaited → they are cancelled
//! and reported as `[ABORTED_ORPHAN]` in the ledger, executing no side effects.
//!
//! Limits: heap (memory limit), CPU (interrupt-handler tick budget), wall
//! clock (interrupt handler; time spent paused in HITL approval is excluded),
//! stack. Only explicit emissions — text()/image()/audio()/setPlan() and the
//! ledger — enter the LLM context.

mod error;

use crate::kv::{DiskKv, TEXT_TURN_CAP};
use crate::ToolError;
use crate::tools::Broker;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct SandboxLimits {
    pub heap_bytes: usize,
    pub cpu_ticks: u64,
    pub wall_ms: u64,
    pub max_stack: usize,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self { heap_bytes: 16 * 1024 * 1024, cpu_ticks: 10_000, wall_ms: 30_000, max_stack: 1024 * 1024 }
    }
}

const MIB: usize = 1024 * 1024;
const HOST_CALL_LIMIT: usize = 512;
const HOST_BYTE_LIMIT: usize = 8 * MIB;
const REPLY_BYTE_LIMIT: usize = 16 * MIB;
const MEDIA_BYTE_LIMIT: usize = 4 * MIB;
const MEDIA_ITEM_LIMIT: usize = 16;

struct PendingCall {
    namespace: String,
    name: String,
    args_json: String,
}

#[derive(Default)]
struct SharedInner {
    pending: BTreeMap<i64, PendingCall>,
    host_calls: usize,
    host_bytes: usize,
    reply_bytes: usize,
    limited: bool,
    next_id: i64,
    texts: Vec<String>,
    text_bytes: usize,
    media: Vec<Value>,
    media_bytes: usize,
    plan: Option<String>,
    done: Vec<String>,
    calls: Vec<String>,
    command_failure: Option<String>,
    handoff: Option<Value>,
    paused: Duration,
    host_errors: HashMap<u64, ToolError>,
    next_err_id: u64,
}

struct Shared { inner: Mutex<SharedInner> }

impl Shared {
    fn new() -> Self { Self { inner: Mutex::new(SharedInner::default()) } }
    // QuickJS cannot account for allocations retained in Rust or on disk.
    // Charge every crossing, including empty writes and calls that are never awaited.
    // Once exhausted, catching the JS error cannot authorize more mutations.
    fn charge(&self, bytes: usize, per_call: usize) -> crate::TResult<()> {
        let mut state = self.inner.lock().unwrap();
        if state.limited || state.host_calls >= HOST_CALL_LIMIT || bytes > per_call || bytes > HOST_BYTE_LIMIT - state.host_bytes {
            state.limited = true;
            return Err(error::resources());
        }
        state.host_calls += 1;
        state.host_bytes += bytes;
        Ok(())
    }
    fn reply(&self, encoded: String) -> String {
        let mut state = self.inner.lock().unwrap();
        if encoded.len() > REPLY_BYTE_LIMIT - state.reply_bytes {
            state.limited = true;
            return host_result(Err(error::resources()));
        }
        state.reply_bytes += encoded.len();
        encoded
    }
    fn limited(&self) -> bool { self.inner.lock().unwrap().limited }

    // The interrupt, promise loop and meter must charge the same amount.
    // Subtract at full precision so repeated short pauses do not accumulate.
    fn active_ms(&self, elapsed: Duration) -> u64 {
        elapsed.saturating_sub(self.inner.lock().unwrap().paused).as_millis() as u64
    }
    fn resources(&self, limits: &SandboxLimits, start: Instant, ticks: u64) -> Value {
        let active = self.active_ms(start.elapsed());
        let state = self.inner.lock().unwrap();
        json!({
            "wallMsLeft": limits.wall_ms.saturating_sub(active),
            "cpuTicksLeft": limits.cpu_ticks.saturating_sub(ticks),
            "heapLimitBytes": limits.heap_bytes,
            "stackLimitBytes": limits.max_stack,
            "hostCallsLeft": HOST_CALL_LIMIT - state.host_calls,
            "hostBytesLeft": HOST_BYTE_LIMIT - state.host_bytes,
            "replyBytesLeft": REPLY_BYTE_LIMIT - state.reply_bytes,
            "textBytesLeft": TEXT_TURN_CAP.saturating_sub(state.text_bytes),
            "mediaBytesLeft": MEDIA_BYTE_LIMIT - state.media_bytes,
            "mediaItemsLeft": MEDIA_ITEM_LIMIT - state.media.len(),
        })
    }
    // JS may successfully handle a failing build. Keep the exit signal even
    // when the script emits only a selected excerpt or no text at all.
    fn observe_command(&self, value: &Value) {
        let Some(code) = value["exit_code"].as_i64() else { return; };
        let mut words = value["cmd"].as_str().unwrap_or("").split_whitespace();
        let label = match (words.next(), words.next()) {
            (Some("cargo"), Some("test")) => "cargo test",
            (Some("cargo"), Some("check")) => "cargo check",
            (Some("cargo"), Some("build")) => "cargo build",
            (Some("cargo"), Some("clippy")) => "cargo clippy",
            (Some("go" | "npm" | "pnpm" | "yarn" | "make"), Some("test")) | (Some("pytest"), _) => "tests",
            (Some("make" | "rustc" | "gcc" | "clang" | "tsc"), _) => "build",
            _ => "sh.run",
        };
        let mut state = self.inner.lock().unwrap();
        if code == 0 {
            if state.command_failure.as_ref().is_some_and(|existing| {
                existing.starts_with(&format!("{label} ")) || existing.starts_with("sh.run ")
            }) {
                state.command_failure = None;
            }
        } else if state.command_failure.is_none() || label != "sh.run" {
            state.command_failure = Some(format!("{label} exited {code}"));
        }
    }
    fn add_pause(&self, duration: Duration) { self.inner.lock().unwrap().paused += duration; }
    fn record_host_error(&self, err: &ToolError) -> Option<u64> {
        let mut state = self.inner.lock().unwrap();
        if state.host_errors.len() >= 64 {
            return None;
        }
        state.next_err_id += 1;
        let id = state.next_err_id;
        state.host_errors.insert(id, err.clone());
        Some(id)
    }
    fn lookup_host_error(&self, id: u64) -> Option<ToolError> {
        self.inner.lock().unwrap().host_errors.get(&id).cloned()
    }
}

#[derive(Clone)]
pub struct SandboxOutcome {
    pub ledger: Vec<String>,        // rendered ledger lines for LLM context
    pub texts: Vec<String>,
    pub media: Vec<Value>,
    pub plan: Option<String>,
    pub done: Vec<String>,
    pub calls: Vec<String>,
    pub command_failure: Option<String>,
    pub aborted_orphans: Vec<String>,
    /// Structured completion handoff emitted via handoff({...}).
    pub handoff: Option<Value>,
    pub error: Option<ToolError>,   // bounded diagnostic with guest line and column
    /// Effective exec wall time in ms (HITL pause time excluded).
    pub elapsed_ms: u64,
    /// Real resource signal for the model, e.g. `[exec: 0.4s / 30.0s]` from
    /// the sandbox, upgraded by the session runner to
    /// `[turn N | elapsed: Xs / Ys | exec: Zs]` against the run deadline.
    pub status_line: Option<String>,
}

pub struct Sandbox {
    broker: Broker,
    kv: DiskKv,
    limits: SandboxLimits,
}

const PRELUDE: &str = r#"
(function(host) {
"use strict";
const __byId = new Map();
function __toError(errObj) {
  const copy = Object.assign({}, errObj);
  const errId = copy.__airlock_err_id;
  delete copy.__airlock_err_id;
  const err = Object.assign(new Error(copy.message || "Tool error"), copy);
  if (typeof errId === "number") {
    Object.defineProperty(err, "__airlock_err_id", { value: errId, enumerable: false });
  }
  return err;
}
function __make(ns, fn) {
  return function(args) {
    if (ns === "sh" && fn === "run" && (typeof args === "string" || arguments.length > 1)) {
      args = Array.from(arguments);
    }
    const id = host.register(ns, fn, JSON.stringify(args === undefined ? null : args));
    if (id === 0) throw new Error("Tool call budget exhausted");
    let p = null;
    const thenable = {
      __hid: id,
      then(onF, onR) {
        if (!p) {
          const raw = JSON.parse(host.exec(id));
          p = raw.ok ? Promise.resolve(raw.value)
                     : Promise.reject(__toError(raw.error));
        }
        return p.then(onF, onR);
      },
      catch(onR) { return this.then(undefined, onR); },
      finally(onF) { return this.then(undefined, undefined).finally(onF); }
    };
    __byId.set(id, thenable);
    return thenable;
  };
}
globalThis.tools = Object.create(null);
globalThis.wait = function(h) {
  if (h && typeof h === "object" && h.__hid !== undefined) return h;
  if (typeof h === "number" && __byId.has(h)) return __byId.get(h);
  if (typeof h === "string" && h.startsWith("job-")) {
    const raw = JSON.parse(host.wait(h));
    return raw.ok ? Promise.resolve(raw.value)
                  : Promise.reject(__toError(raw.error));
  }
  return Promise.reject(new Error("wait(): unknown handle " + h));
};
function __readResult(encoded) {
  const result = JSON.parse(encoded);
  if (!result.ok) throw __toError(result.error);
  return result.value;
}
globalThis.text = function(s) { __readResult(host.text(String(s))); };
globalThis.image = function(b64, mime) { __readResult(host.media("image", String(b64), String(mime || "image/png"))); };
globalThis.audio = function(b64, mime) { __readResult(host.media("audio", String(b64), String(mime || "audio/mpeg"))); };
globalThis.store = function(k, v) { __readResult(host.store(String(k), JSON.stringify(v === undefined ? null : v))); };
globalThis.load = function(k) {
  const data = __readResult(host.load(String(k)));
  return data.found ? data.value : undefined;
};
globalThis.setPlan = function(s) { host.plan(String(s)); };
globalThis.context = {
  list() { return JSON.parse(host.context_list()); },
  prune(ids, replacement) { return JSON.parse(host.context_prune(JSON.stringify(ids || []), replacement === undefined ? null : String(replacement))); }
};
globalThis.clarify = function(question, background) { host.clarify(String(question), JSON.stringify(background || [])); };
globalThis.handoff = function(o) { host.handoff(JSON.stringify(o === undefined ? {} : o)); };
globalThis.tools.search = function(q) { return JSON.parse(host.search(String(q || ""))); };
globalThis.tools.describe = function(name) { return host.describe(String(name)); };
function namespace(ns, target) {
  return new Proxy(target || Object.create(null), {
    get(t, name) {
      if (typeof name !== "string" || name === "then") return undefined;
      return name in t ? t[name] : __make(ns, name);
    }
  });
}
for (const [ns, names] of Object.entries(JSON.parse(host.toolmap()))) {
  if (ns === "search" || ns === "describe") continue;
  const group = Object.create(null);
  for (const name of names) group[name] = __make(ns, name);
  tools[ns] = namespace(ns, group);
}
globalThis.tools = new Proxy(tools, {
  get(target, ns) {
    if (typeof ns !== "string" || ns === "then") return undefined;
    if (!(ns in target)) target[ns] = namespace(ns);
    return target[ns];
  }
});
})
"#;

impl Sandbox {
    /// Standalone exec paths share the same session lock, read ledger and
    /// once-per-exec checkpoint as the model loop.
    pub fn run_in_session(broker: Broker, store: &crate::kv::SessionStore, limits: SandboxLimits, code: &str) -> crate::TResult<SandboxOutcome> {
        let _run = store.lock_run()?;
        broker.attach_session(store)?;
        let checkpoint = Arc::new(crate::snapshots::Checkpoint::new(store, None));
        let step = broker.with_checkpoint(checkpoint.clone());
        let mut outcome = Self::new(step, store.kv(), limits).run(code);
        if let Some(turn) = checkpoint.saved_turn() {
            outcome.ledger.push(format!("[SNAPSHOT] airlock rewind {turn} --session {}", store.id));
        }
        Ok(outcome)
    }

    pub fn new(broker: Broker, kv: DiskKv, limits: SandboxLimits) -> Self {
        Self { broker, kv, limits }
    }
}

fn host_result(result: crate::TResult<Value>) -> String {
    match result {
        Ok(value) => json!({"ok":true,"value":value}),
        Err(error) => json!({"ok":false,"error":error}),
    }.to_string()
}

fn host_result_tracked(shared: &Shared, result: crate::TResult<Value>) -> String {
    match result {
        Ok(value) => json!({"ok":true,"value":value}).to_string(),
        Err(error) => {
            let mut err_val = json!(error);
            if let (Some(id), Some(obj)) = (shared.record_host_error(&error), err_val.as_object_mut()) {
                obj.insert("__airlock_err_id".into(), json!(id));
            }
            json!({"ok":false,"error":err_val}).to_string()
        }
    }
}

fn host_exec(broker: &Broker, shared: &Shared, id: i64, resources: impl FnOnce() -> Value) -> crate::TResult<Value> {
    shared.charge(0, 0)?;
    let call = shared.inner.lock().unwrap().pending.remove(&id)
        .ok_or_else(|| crate::ToolError::new("orphan_expired", format!("call {id} is no longer pending")))?;
    let args: Value = serde_json::from_str(&call.args_json)
        .map_err(|e| crate::ToolError::new("validation", format!("tool arguments: {e}")))?;
    shared.inner.lock().unwrap().calls.push(format!("{}.{}", call.namespace, call.name));
    let t = Instant::now();
    let result = broker.call(&call.namespace, &call.name, &args);
    shared.add_pause(t.elapsed());
    let mut result = result?;
    if call.namespace == "harness" && call.name == "status" {
        result["sandbox"] = resources();
    }
    if call.namespace == "sh" && call.name == "run" { shared.observe_command(&result); }
    if broker.is_mutating(&call.namespace, &call.name) {
        shared.inner.lock().unwrap().done.push(format!("{}.{}", call.namespace, call.name));
    }
    Ok(result)
}

fn emit_text(shared: &Shared, kv: &DiskKv, mut text: String) -> crate::TResult<Value> {
    shared.charge(text.len(), 4 * MIB)?;
    crate::security::clean(&mut text);
    let mut state = shared.inner.lock().unwrap();
    let remaining = TEXT_TURN_CAP.saturating_sub(state.text_bytes);
    let output = if text.len() <= remaining.saturating_sub(256) {
        text
    } else {
        let key = format!("spill/{}", crate::kv::content_hash(text.as_bytes()));
        let reference = format!("[spilled: load({key:?})]");
        if reference.len() > remaining {
            return Err(crate::ToolError::new("output_limit", "text output exceeded the per-turn limit"));
        }
        let preview = text.floor_char_boundary((remaining - reference.len()).saturating_sub(1).min(1024).min(text.len()));
        let output = if preview == 0 { reference } else { format!("{}\n{reference}", &text[..preview]) };
        kv.put_str(&key, &text)?;
        output
    };
    state.text_bytes += output.len();
    state.texts.push(output);
    Ok(Value::Null)
}

impl Sandbox {
    pub fn run(&self, code: &str) -> SandboxOutcome {
        use rquickjs::{function::Func, CatchResultExt, Context, Runtime};
        if self.broker.cancellation().is_cancelled() { return self.fail("Turn cancelled"); }
        if code.len() > MIB { return self.finish(&Shared::new(), Some(error::resources()), 0); }
        let runtime = match Runtime::new() {
            Ok(r) => r,
            Err(e) => return self.fail(&format!("runtime init: {e}")),
        };
        runtime.set_memory_limit(self.limits.heap_bytes);
        runtime.set_max_stack_size(self.limits.max_stack);
        let start = Instant::now();
        let shared = Arc::new(Shared::new());
        let ticks = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let limits = self.limits.clone();
        {
            let ticks = ticks.clone();
            let shared = shared.clone();
            let broker = self.broker.clone();
            runtime.set_interrupt_handler(Some(Box::new(move || {
                ticks.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= limits.cpu_ticks
                    || broker.cancellation().is_cancelled()
                    || shared.limited()
                    || broker.deadline().is_some_and(|deadline| Instant::now() >= deadline)
                    || shared.active_ms(start.elapsed()) >= limits.wall_ms
            })));
        }
        let ctx = match Context::full(&runtime) {
            Ok(c) => c,
            Err(e) => return self.fail(&format!("context init: {e}")),
        };
        // NOTE: no module loader is installed and no host fs/net/env globals exist.
        let kv = self.kv.clone();
        let broker = self.broker.clone();
        let reg_err = ctx.with(|ctx| -> Result<(), rquickjs::Error> {
            // Give the bootstrap private callbacks. Only its public API enters globalThis.
            let g = rquickjs::Object::new(ctx.clone())?;
            {
                let sh = shared.clone();
                g.set("register", Func::from(move |ns: String, name: String, args_json: String| {
                    if sh.charge(ns.len() + name.len(), 256).is_err() || sh.charge(args_json.len(), MIB).is_err() {
                        return 0;
                    }
                    let mut inner = sh.inner.lock().unwrap();
                    inner.next_id += 1;
                    let id = inner.next_id;
                    inner.pending.insert(id, PendingCall { namespace: ns, name, args_json });
                    id
                }))?;
            }
            {
                // Blocking wait on a background job is excluded from the
                // sandbox wall clock, just like a HITL approval pause.
                let sh = shared.clone();
                let b = broker.clone();
                g.set("wait", Func::from(move |handle: String| {
                    if let Err(e) = sh.charge(handle.len(), 256) { return host_result(Err(e)); }
                    let t = Instant::now();
                    let mut v = b.wait_handle(&handle);
                    sh.add_pause(t.elapsed());
                    if v.get("ok").and_then(|x| x.as_bool()) == Some(true) {
                        sh.observe_command(&v["value"]);
                        sh.inner.lock().unwrap().done.push(format!("[JOB_WAIT] {handle}"));
                    } else if let Ok(err) = serde_json::from_value::<ToolError>(v["error"].clone()) {
                        if let (Some(id), Some(obj)) = (sh.record_host_error(&err), v.get_mut("error").and_then(Value::as_object_mut)) {
                            obj.insert("__airlock_err_id".into(), json!(id));
                        }
                    }
                    sh.reply(v.to_string())
                }))?;
            }
            {
                let b = broker.clone();
                let sh = shared.clone();
                g.set("context_list", Func::from(move || {
                    if sh.charge(0, 0).is_err() { return "[]".into(); }
                    match b.context_manager() {
                        Some(cm) => serde_json::to_string(&cm.list()).unwrap_or_else(|_| "[]".into()),
                        None => "[]".into(),
                    }
                }))?;
                let b = broker.clone();
                let sh = shared.clone();
                g.set("context_prune", Func::from(move |ids_json: String, replacement: Option<String>| {
                    if let Err(e) = sh.charge(ids_json.len(), 16 * 1024)
                        .and_then(|_| sh.charge(replacement.as_ref().map_or(0, String::len), 1024)) {
                        return host_result(Err(e));
                    }
                    let ids: Vec<String> = serde_json::from_str(&ids_json).unwrap_or_default();
                    match b.context_manager() {
                        Some(cm) => match cm.prune(&ids, replacement) {
                            Ok(n) => json!({"ok": true, "pruned": n}).to_string(),
                            Err(e) => json!({"ok": false, "error": e.to_value()}).to_string(),
                        },
                        None => json!({"ok": false, "error": {"code": "context_unavailable"}}).to_string(),
                    }
                }))?;
            }
            {
                let b = broker.clone();
                let sh = shared.clone();
                g.set("clarify", Func::from(move |question: String, bg_json: String| {
                    if let Err(e) = sh.charge(question.len() + bg_json.len(), 8192) { return host_result(Err(e)); }
                    let bg: Vec<String> = serde_json::from_str(&bg_json).unwrap_or_default();
                    b.request_clarification(&question, &bg);
                    json!({"ok": true, "background": bg}).to_string()
                }))?;
            }
            {
                let sh = shared.clone();
                g.set("handoff", Func::from(move |json_text: String| {
                    if sh.charge(json_text.len(), 32 * 1024).is_err() { return; }
                    let mut v: Value = serde_json::from_str(&json_text).unwrap_or(Value::Null);
                    crate::security::scrub(&mut v);
                    sh.inner.lock().unwrap().handoff = Some(v);
                }))?;
            }
            {
                let mut names: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for tool in broker.all_tools() {
                    names.entry(tool.ns).or_default().push(tool.name);
                }
                let toolmap = json!(names).to_string();
                let sh = shared.clone();
                g.set("toolmap", Func::from(move || {
                    if sh.charge(toolmap.len(), MIB).is_err() { return "{}".into(); }
                    toolmap.clone()
                }))?;
            }
            {
                let hb = broker.clone();
                let hs = shared.clone();
                let limits = self.limits.clone();
                let ticks = ticks.clone();
                g.set("exec", Func::from(move |id: i64| {
                    let resources = || hs.resources(&limits, start, ticks.load(std::sync::atomic::Ordering::Relaxed));
                    hs.reply(host_result_tracked(&hs, host_exec(&hb, &hs, id, resources)))
                }))?;
            }
            {
                let sh = shared.clone();
                let kv2 = kv.clone();
                g.set("text", Func::from(move |s: String| host_result_tracked(&sh, emit_text(&sh, &kv2, s))))?;
            }
            {
                let sh = shared.clone();
                g.set("media", Func::from(move |kind: String, b64: String, mime: String| {
                    if let Err(e) = sh.charge(kind.len() + mime.len(), 256)
                        .and_then(|_| sh.charge(b64.len(), 4 * MIB)) { return host_result_tracked(&sh, Err(e)); }
                    let mut state = sh.inner.lock().unwrap();
                    let result = if b64.len() > MEDIA_BYTE_LIMIT - state.media_bytes || state.media.len() >= MEDIA_ITEM_LIMIT {
                        Err(crate::ToolError::new("output_limit", "media exceeds the per-turn output limit"))
                    } else if !matches!(kind.as_str(), "image" | "audio") || !mime.starts_with(&format!("{kind}/")) {
                        Err(crate::ToolError::new("validation", "invalid media type"))
                    } else if !crate::security::is_valid_base64(&b64) {
                        Err(crate::ToolError::new("validation", "invalid base64 media payload"))
                    } else {
                        state.media_bytes += b64.len();
                        state.media.push(json!({"kind": kind, "mime": crate::security::redact(&mime),
                            "data_b64": b64}));
                        Ok(Value::Null)
                    };
                    drop(state);
                    host_result_tracked(&sh, result)
                }))?;
            }
            {
                let sh = shared.clone();
                let kv_s = kv.clone();
                g.set("store", Func::from(move |key: String, value: String| {
                    host_result_tracked(&sh, (|| {
                        sh.charge(key.len(), 1024)?;
                        sh.charge(value.len(), MIB)?;
                        if ["context/", "mask/", "spill/", "history/"].iter().any(|prefix| key.starts_with(prefix)) {
                            return Err(crate::ToolError::new("validation", format!("reserved KV key {key:?}")));
                        }
                        let mut value = serde_json::from_str(&value)
                            .map_err(|e| crate::ToolError::new("validation", format!("KV value: {e}")))?;
                        crate::security::scrub(&mut value);
                        kv_s.put(&key, &value)?;
                        Ok(Value::Null)
                    })())
                }))?;
            }
            {
                let kv2 = kv.clone();
                let sh = shared.clone();
                g.set("load", Func::from(move |key: String| {
                    if let Err(e) = sh.charge(key.len(), 1024) { return host_result_tracked(&sh, Err(e)); }
                    let data = if key.starts_with("spill/") {
                        kv2.get_str(&key).map(Value::String)
                    } else {
                        kv2.get(&key)
                    };
                    sh.reply(host_result_tracked(&sh, match data {
                        Ok(mut value) => {
                            crate::security::scrub(&mut value);
                            Ok(json!({"found":true,"value":value}))
                        }
                        Err(e) if e.code == "kv_not_found" => Ok(json!({"found":false})),
                        Err(e) => Err(e),
                    }))
                }))?;
            }
            {
                let sh = shared.clone();
                g.set("plan", Func::from(move |s: String| {
                    if sh.charge(s.len(), 4096).is_err() { return; }
                    sh.inner.lock().unwrap().plan = Some(crate::security::redact(&s).into_owned());
                }))?;
            }
            {
                let b2 = broker.clone();
                let sh = shared.clone();
                g.set("search", Func::from(move |q: String| {
                    if sh.charge(q.len(), 4096).is_err() { return "[]".into(); }
                    serde_json::to_string(&b2.search(&q)).unwrap_or_else(|_| "[]".into())
                }))?;
                let b3 = broker.clone();
                let sh = shared.clone();
                g.set("describe", Func::from(move |name: String| -> String {
                    if sh.charge(name.len(), 256).is_err() { return String::new(); }
                    match b3.describe(&name) {
                        Ok(d) => d,
                        Err(e) => format!("[error] {}: {}", e.code, e.message),
                    }
                }))?;
            }
            ctx.eval::<rquickjs::Function, _>(PRELUDE)?.call((g,))
        });
        if let Err(e) = reg_err { return self.fail(&format!("sandbox bootstrap: {e}")); }

        // Let QuickJS return the actual thrown value. A leading newline
        // makes guest line numbers independent of the async wrapper.
        let wrapped = format!("(async () => {{\n{code}\n}})()");
        let exceeded = || {
            if self.broker.cancellation().is_cancelled() {
                Some(ToolError::cancelled())
            } else if shared.limited() {
                Some(error::resources())
            } else if ticks.load(std::sync::atomic::Ordering::Relaxed) >= self.limits.cpu_ticks {
                Some(error::cpu())
            } else if self.broker.deadline().is_some_and(|d| Instant::now() >= d) || shared.active_ms(start.elapsed()) >= self.limits.wall_ms {
                Some(error::timeout())
            } else {
                None
            }
        };
        let lookup = |id| shared.lookup_host_error(id);
        let result = {
            let saved = ctx.with(|ctx| -> crate::TResult<rquickjs::Persistent<rquickjs::Promise<'static>>> {
                let promise: rquickjs::Promise = ctx
                    .eval(wrapped.as_str())
                    .catch(&ctx)
                    .map_err(|e| error::exception(e, &lookup))?;
                Ok(rquickjs::Persistent::save(&ctx, promise))
            });
            saved.and_then(|saved| loop {
                if let Some(reason) = exceeded() {
                    return Err(reason);
                }
                let settled = ctx.with(|ctx| -> crate::TResult<Option<()>> {
                    let promise = saved
                        .clone()
                        .restore(&ctx)
                        .catch(&ctx)
                        .map_err(|e| error::exception(e, &lookup))?;
                    if let Some(res) = promise.result::<rquickjs::Value>() {
                        res.catch(&ctx)
                            .map(drop)
                            .map_err(|e| error::exception(e, &lookup))?;
                        return Ok(Some(()));
                    }
                    Ok(None)
                })?;
                if settled.is_some() {
                    return Ok(());
                }
                match runtime.execute_pending_job() {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(ToolError::new(
                            "stalled",
                            "Promise cannot settle. Await a tool call or resolve it explicitly.",
                        ));
                    }
                    Err(job_err) => {
                        return Err(job_err.0.with(|c| {
                            let caught = rquickjs::CaughtError::from_error(&c, rquickjs::Error::Exception);
                            error::exception(caught, &lookup)
                        }));
                    }
                }
            })
        };
        let err = exceeded().or_else(|| result.err());
        self.finish(&shared, err, shared.active_ms(start.elapsed()))
    }

    fn finish(&self, shared: &Shared, error: Option<ToolError>, elapsed_ms: u64) -> SandboxOutcome {
        let mut state = shared.inner.lock().unwrap();
        let orphan_count = state.pending.len();
        let mut aborted = std::mem::take(&mut state.pending).into_iter().take(8).map(|(id, call)| {
            crate::security::redact(&format!("{}.{}#{id}", call.namespace, call.name)).into_owned()
        }).collect::<Vec<_>>();
        if orphan_count > aborted.len() {
            aborted.push(format!("{} more unawaited calls", orphan_count - aborted.len()));
        }
        let texts = std::mem::take(&mut state.texts);
        let media = std::mem::take(&mut state.media);
        let plan = state.plan.take();
        let mut done = std::mem::take(&mut state.done);
        let mut calls = std::mem::take(&mut state.calls);
        done.iter_mut().chain(&mut calls).for_each(crate::security::clean);
        let error = error.map(crate::security::clean_error);
        let handoff = state.handoff.take();
        let command_failure = state.command_failure.take();
        drop(state);
        let mut ledger: Vec<String> = Vec::new();
        for d in &done { ledger.push(format!("[DONE] {d}")); }
        for a in &aborted { ledger.push(format!("[ABORTED_ORPHAN] {a}")); }
        if let Some(p) = &plan { ledger.push(format!("[PLAN] {p}")); }
        if let Some(h) = &handoff { ledger.push(format!("[HANDOFF] {}", crate::tools::truncate(&h.to_string(), 240))); }
        if let Some(e) = &error { ledger.push(format!("[ERROR] {e}")); }
        let status_line = Some(format!("[exec: {:.1}s / {:.1}s]",
            elapsed_ms as f64 / 1000.0, self.limits.wall_ms as f64 / 1000.0));
        SandboxOutcome {
            ledger, texts, media, plan, done, calls, command_failure, aborted_orphans: aborted, handoff, error,
            elapsed_ms, status_line,
        }
    }
    fn fail(&self, msg: &str) -> SandboxOutcome {
        let error = if self.broker.cancellation().is_cancelled() { ToolError::cancelled() }
            else { ToolError::new("sandbox", msg) };
        SandboxOutcome {
            ledger: vec![format!("[ERROR] {error}")], texts: vec![], media: vec![], plan: None,
            done: vec![], calls: vec![], command_failure: None, aborted_orphans: vec![], handoff: None, error: Some(error),
            elapsed_ms: 0,
            status_line: Some(format!("[exec: 0.0s / {:.1}s]", self.limits.wall_ms as f64 / 1000.0)),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::Broker;
    fn setup() -> (tempfile::TempDir, Broker, DiskKv) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("hello.txt"), "world").unwrap();
        let kv = DiskKv::new(&root.join(".airlock/sessions/t"));
        let b = Broker::new(root.to_owned(), Arc::new(|_| true));
        (dir, b, kv)
    }
    #[test]
    fn basic_exec_text_and_tools() {
        let (_dir, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run(r#"const r = await tools.fs.read({path:"hello.txt"}); text(r.content);"#);
        assert!(out.error.is_none(), "ledger: {:?}", out.ledger);
        assert_eq!(out.texts, vec!["world".to_string()]);
    }
    #[test]
    fn shell_shorthand_passes_options_and_rejects_malformed_calls() {
        let (_dir, broker, kv) = setup();
        let sb = Sandbox::new(broker.with_boundary(crate::security::Boundary::External), kv, SandboxLimits::default());
        let out = sb.run(r#"
            text((await tools.sh.run("echo one")).stdout.trim());
            const job = await tools.sh.run("echo two", {async:true, timeoutMs:5000});
            text((await wait(job.handle)).stdout.trim());
            for (const args of [["echo bad", null], ["echo bad", {}, {}], ["echo bad", {async:"yes"}]]) {
                try { await tools.sh.run(...args); } catch(e) { text(e.code); }
            }
        "#);
        assert!(out.error.is_none(), "{:?}", out.ledger);
        assert_eq!(out.texts, ["one", "two", "validation", "validation", "validation"]);
    }

    #[test]
    fn command_failures_survive_successful_scripts_and_job_waits() {
        let (_dir, b, kv) = setup();
        let sb = Sandbox::new(b.with_boundary(crate::security::Boundary::External), kv, Default::default());
        for code in ["await tools.sh.run('exit 23')", "await wait((await tools.sh.run('exit 23', {async:true})).handle)"] {
            let out = sb.run(code);
            assert!(out.error.is_none(), "{:?}", out.ledger);
            assert_eq!(out.command_failure.as_deref(), Some("sh.run exited 23"));
        }
        let shared = Shared::new();
        shared.observe_command(&json!({"cmd":"cargo test --private-option", "exit_code":101}));
        assert_eq!(shared.inner.lock().unwrap().command_failure.as_deref(), Some("cargo test exited 101"));
    }

    #[test]
    fn no_ambient_authority() {
        let (_dir, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run(r#"text(typeof process + "/" + typeof require + "/" + typeof fetch);"#);
        assert_eq!(out.texts.join(""), "undefined/undefined/undefined");
        let internal = sb.run("text(Object.getOwnPropertyNames(globalThis).filter(k=>k.startsWith('__host_')).length); text(typeof host); text(typeof __byId)");
        assert_eq!(internal.texts, ["0", "undefined", "undefined"]);
        let out2 = sb.run(r#"await import("fs"); text("no");"#);
        assert!(out2.error.is_some(), "import must fail: {:?}", out2.ledger);
    }
    #[test]
    fn orphan_cancelled_and_done_tracked() {
        let (dir, b, kv) = setup();
        let sb = Sandbox::new(b.clone(), kv.clone(), SandboxLimits::default());
        let out = sb.run(r#"tools.fs.edit({path:"hello.txt", search:"world", replace:"there"}); text("hi");"#);
        assert_eq!(out.done.len(), 0);
        assert_eq!(out.aborted_orphans.len(), 1);
        assert!(std::fs::read_to_string(dir.path().join("hello.txt")).unwrap().contains("world"), "orphan must not execute");
        let sb2 = Sandbox::new(b, kv, SandboxLimits::default());
        let out2 = sb2.run(r#"await tools.fs.edit({path:"hello.txt", search:"world", replace:"there"}); text("done");"#);
        assert!(out2.done.iter().any(|d| d == "fs.edit"), "{:?}", out2.ledger);
        assert!(std::fs::read_to_string(dir.path().join("hello.txt")).unwrap().contains("there"));
    }
    #[test]
    fn text_spills_after_cap() {
        let (_dir, b, kv) = setup();
        let sb = Sandbox::new(b.clone(), kv.clone(), SandboxLimits::default());
        // kv passed to sandbox is cloned DiskKv over same dir via setup kv; use fresh sandbox sharing dir
        let big = "y".repeat(20_000);
        let code = format!(r#"text({big:?});"#);
        let out = sb.run(&code);
        assert!(out.texts.join("").contains("[spilled:"), "must spill: {}", out.texts.join("").len());
        let key = out.texts.join("").split("load(\"").nth(1).unwrap().split('"').next().unwrap().to_string();
        assert_eq!(kv.get_str(&key).unwrap().len(), 20_000);
    }
    #[test]
    fn error_is_line_mapped() {
        let (_dir, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run("const x = 1;\nthrow new Error('boom');");
        let e = out.error.unwrap();
        assert_eq!(e.message, "boom");
        assert_eq!(e.details["line"], 2);
        assert!(!e.to_value().to_string().contains("eval_script"));
        let syntax = sb.run("const x = ;").error.unwrap();
        assert_eq!(syntax.code, "js_syntax", "{syntax}");
        assert_eq!(syntax.details["line"], 1);
        let tool = sb.run("await tools.fs.read({path:'../secret'})").error.unwrap();
        assert_eq!(tool.code, "blocked");
        let unicode = sb.run("throw new Error('😺'.repeat(3000))").error.unwrap();
        assert!(unicode.message.len() < 330);
        let thrown = sb.run("throw 'plain failure'").error.unwrap();
        assert_eq!(thrown.message, "plain failure");
    }
    #[test]
    fn store_load_and_plan() {
        let (_dir, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run(r#"setPlan("p1"); store("k", {a:1}); const v = load("k"); text(JSON.stringify(v));"#);
        assert!(out.error.is_none(), "{:?}", out.ledger);
        assert_eq!(out.texts.join(""), "{\"a\":1}");
        assert_eq!(out.plan.as_deref(), Some("p1"));
    }

    #[test]
    fn search_and_describe_in_sandbox() {
        let (_dir, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run(r#"const hits = tools.search("fs.read"); const d = tools.describe("fs.read"); text(hits.join(",") + "|" + d.slice(0,40));"#);
        assert!(out.error.is_none(), "{:?}", out.ledger);
        assert!(out.texts.join("").contains("fs.read"), "{:?}", out.texts);
    }
    #[test]
    fn exec_reports_real_timing() {
        let (_dir, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run("let s=0; for (let i=0;i<200000;i++) s+=i; text(s);");
        assert!(out.error.is_none(), "{:?}", out.ledger);
        let st = out.status_line.clone().expect("status line");
        assert!(st.starts_with("[exec: ") && st.contains("s / 30.0s]"), "status: {st}");
    }

    #[test]
    fn stale_file_recovery_in_one_script() {
        let (dir, b, kv) = setup();
        let b = b.with_boundary(crate::security::Boundary::External);
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        // read -> external change via sh.run -> edit must reject STALE_FILE
        // -> catch, re-read, edit succeeds, all in a single exec turn.
        let code = r#"
          const r = await tools.fs.read({path:"hello.txt"});
          await tools.sh.run({cmd:"printf 'changed externally' > hello.txt"});
          try {
            await tools.fs.edit({path:"hello.txt", search:"world", replace:"x"});
            text("NO-STALE-DETECTED");
          } catch (e) {
            text("caught:" + e.code + ":" + e.retryable);
            const r2 = await tools.fs.read({path:"hello.txt"});
            await tools.fs.edit({path:"hello.txt", search:"externally", replace:"internally"});
            text("recovered");
          }
        "#;
        let out = sb.run(code);
        assert!(out.error.is_none(), "ledger: {:?}", out.ledger);
        let joined = out.texts.join("\n");
        assert!(joined.contains("caught:STALE_FILE:true"), "{joined}");
        assert!(joined.contains("recovered"), "{joined}");
        assert!(!joined.contains("NO-STALE-DETECTED"), "{joined}");
        assert_eq!(std::fs::read_to_string(dir.path().join("hello.txt")).unwrap(), "changed internally");
    }

    #[test]
    fn cpu_limit_interrupts_infinite_loop() {
        let (_dir, b, kv) = setup();
        let limits = SandboxLimits { heap_bytes: 16 * 1024 * 1024, cpu_ticks: 200, wall_ms: 10_000, max_stack: 1024 * 1024 };
        let sb = Sandbox::new(b, kv, limits);
        let t0 = std::time::Instant::now();
        let out = sb.run("while (true) {}");
        assert_eq!(out.error.unwrap().code, "cpu_limit");
        assert!(t0.elapsed() < std::time::Duration::from_secs(5), "took {:?}", t0.elapsed());
    }

    #[test]
    fn host_allocations_are_bounded_even_when_the_guest_catches_errors() {
        let (dir, broker, kv) = setup();
        let sandbox = Sandbox::new(broker, kv.clone(), Default::default());
        for code in [
            "for(let i=0;i<2000;i++)tools.fs.write({path:'skip',content:'unused'})",
            "for(let i=0;i<2000;i++)try { text('') } catch {}",
            "const s='a'.repeat(500000); while(true) tools.fs.write({path:'skip',content:s})",
            "try {store('too-big','x'.repeat(1100000))} catch {}",
            "setPlan('x'.repeat(5000))",
        ] {
            let script = format!("{code}; await tools.fs.write({{path:'skip',content:'must not run'}})");
            let out = sandbox.run(&script);
            assert_eq!(out.error.unwrap().code, "resource_limit", "{:?}", out.ledger);
            assert!(out.aborted_orphans.len() <= 9);
            assert!(!dir.path().join("skip").exists());
            assert!(!kv.has("too-big"));
        }
        assert_eq!(sandbox.run(&" ".repeat(MIB + 1)).error.unwrap().code, "resource_limit");
        kv.put_str("oversize", "{}").unwrap();
        let file = kv.dir().join(crate::kv::content_hash(b"oversize"));
        std::fs::File::create(file).unwrap().set_len(32 * MIB as u64).unwrap();
        assert_eq!(sandbox.run("load('oversize')").error.unwrap().code, "resource_limit");
        assert_eq!(sandbox.run("text('ready')").texts, ["ready"]);
    }

    #[test]
    fn failed_isolates_release_memory_and_the_next_run_starts_clean() {
        let (_dir, broker, kv) = setup();
        let sandbox = Sandbox::new(broker, kv, Default::default());
        for (code, reason) in [
            ("const a = 'x'.repeat(50000000)", "memory_limit"),
            ("new ArrayBuffer(256 * 1024 * 1024)", "memory_limit"),
            ("await new Promise(()=>{})", "stalled"),
            ("const f=()=>f(); f()", "stack_limit"),
        ] {
            let error = sandbox.run(code).error.unwrap();
            assert_eq!(error.code, reason, "{error}");
            assert_eq!(sandbox.run("text('ok')").texts, ["ok"]);
        }
    }
    #[test]
    fn wait_async_job_across_exec_turns() {
        let (_dir, b, kv) = setup();
        let b = b.with_boundary(crate::security::Boundary::External);
        let r = b.call("sh", "run", &json!(["echo job-done", {"async": true}])).unwrap();
        let handle = r["handle"].as_str().unwrap().to_string();
        let limits = SandboxLimits::default();
        // Turn 1 only submits and persists the handle.
        let out1 = Sandbox::new(b.clone(), kv.clone(), limits.clone())
            .run(&format!("store('h', {handle:?}); text('submitted');"));
        assert!(out1.error.is_none(), "{:?}", out1.ledger);
        // Turn 2 is a fresh sandbox: the job registry lives in the broker.
        let out2 = Sandbox::new(b, kv, limits)
            .run("const h = load('h'); const r = await wait(h); text(r.stdout.trim());");
        assert!(out2.error.is_none(), "{:?}", out2.ledger);
        assert!(out2.texts.iter().any(|t| t.contains("job-done")), "{:?}", out2.texts);
    }

    #[test]
    fn handoff_and_clarify_primitives() {
        let (_dir, b, kv) = setup();
        let out = Sandbox::new(b.clone(), kv, SandboxLimits::default()).run(
            "handoff({what_changed:['a.rs'],what_checked:['cargo test'],needs_attention:['review']}); clarify('which db?', ['build']); text('ok');");
        assert!(out.error.is_none(), "{:?}", out.ledger);
        let h = out.handoff.expect("handoff recorded");
        assert_eq!(h["what_changed"][0], "a.rs");
        let c = b.take_clarification().expect("clarification recorded");
        assert_eq!(c.question, "which db?");
        assert_eq!(c.background, vec!["build"]);
    }

    #[test]
    fn context_list_and_prune_from_guest() {
        let (_dir, b, kv) = setup();
        let cm = crate::context::ContextManager::new(kv.clone());
        cm.record(0, "c0", &json!({"status": "turn 0"})).unwrap();
        cm.record(1, "c1", &json!({"status": "turn 1"})).unwrap();
        cm.record(2, "c2", &json!({"status": "turn 2"})).unwrap();
        b.set_context_manager(cm);
        let out = Sandbox::new(b, kv, SandboxLimits::default()).run(
            "const l = context.list(); text('n=' + l.length); const r = context.prune(['t0']); text('p=' + r.pruned);");
        assert!(out.error.is_none(), "{:?}", out.ledger);
        assert!(out.texts.iter().any(|t| t == "n=3"), "{:?}", out.texts);
        assert!(out.texts.iter().any(|t| t == "p=1"), "{:?}", out.texts);
    }

    #[test]
    fn screenshot_pipes_into_image() {
        let (_dir, b, kv) = setup();
        b.set_visual_provider(Arc::new(|_| Ok(("AQID".into(), "image/png".into()))));
        let out = Sandbox::new(b, kv, SandboxLimits::default()).run(
            "const s = await tools.ui.screenshot({}); image(s.b64, s.mime);");
        assert!(out.error.is_none(), "{:?}", out.ledger);
        assert_eq!(out.media.len(), 1, "{:?}", out.media);
        assert_eq!(out.media[0]["mime"], "image/png");
        assert_eq!(out.media[0]["data_b64"], "AQID");
    }

    #[test]
    fn wall_clock_subtracts_pauses_before_rounding_at_the_limit() {
        let clock = Shared::new();
        clock.add_pause(Duration::from_micros(399_500));
        clock.add_pause(Duration::from_micros(500));
        assert_eq!(clock.active_ms(Duration::from_micros(519_999)), 119);
        assert_eq!(clock.active_ms(Duration::from_millis(520)), 120);
    }

    #[test]
    fn wall_clock_excludes_hitl_pause() {
        let (_dir, b, kv) = setup();
        b.force_taint("test-untrusted");
        // Check time actually deducted, independent of filesystem latency.
        let waited = Arc::new(Mutex::new(None));
        let approval = waited.clone();
        let broker = b.with_approver(Arc::new(move |_| {
            let start = Instant::now();
            std::thread::sleep(Duration::from_millis(30));
            *approval.lock().unwrap() = Some(start.elapsed());
            true
        }));
        let deadline = Instant::now() + Duration::from_secs(30);
        let sb = Sandbox::new(broker.with_deadline(Some(deadline)), kv, SandboxLimits::default());
        let start = Instant::now();
        let out = sb.run(r#"await tools.fs.edit({path:"hello.txt", search:"world", replace:"paused-ok"}); text("survived");"#);
        let total = start.elapsed();
        let pause = waited.lock().unwrap().expect("approval requested");
        assert!(out.error.is_none(), "ledger: {:?}", out.ledger);
        assert!(out.texts.join("").contains("survived"));
        assert!(Duration::from_millis(out.elapsed_ms) + pause <= total);
        assert!(sb.broker.approval_time() >= pause);
        assert_eq!(sb.broker.deadline(), Some(deadline + sb.broker.approval_time()));
    }

    #[test]
    fn base64_media_containing_token_like_runs_is_not_corrupted() {
        let (_dir, b, kv) = setup();
        let payload = "AAAA/AKIA123456789012BBBB";
        b.set_visual_provider(Arc::new(move |_| Ok((payload.into(), "image/png".into()))));
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run("const s = await tools.ui.screenshot({}); image(s.b64, s.mime);");
        assert!(out.error.is_none(), "{:?}", out.ledger);
        assert_eq!(out.media[0]["data_b64"], payload);
        let bad = sb.run("image('not valid base64!!', 'image/png');");
        assert_eq!(bad.error.unwrap().code, "validation");
    }

    #[test]
    fn host_call_duration_is_excluded_from_js_wall_clock() {
        let (_dir, b, kv) = setup();
        b.set_visual_provider(Arc::new(|_| {
            std::thread::sleep(Duration::from_millis(60));
            Ok(("AQID".into(), "image/png".into()))
        }));
        let limits = SandboxLimits { wall_ms: 35, ..Default::default() };
        let sb = Sandbox::new(b, kv, limits);
        let out = sb.run("const s = await tools.ui.screenshot({}); image(s.b64, s.mime); text('ok');");
        assert!(out.error.is_none(), "ledger: {:?}", out.ledger);
        assert_eq!(out.texts, ["ok"]);
    }

    #[test]
    fn command_failure_clears_when_same_family_succeeds_but_not_on_unrelated_cmd() {
        let shared = Shared::new();
        shared.observe_command(&json!({"cmd": "cargo test", "exit_code": 101}));
        assert_eq!(shared.inner.lock().unwrap().command_failure.as_deref(), Some("cargo test exited 101"));
        shared.observe_command(&json!({"cmd": "echo ok", "exit_code": 0}));
        assert_eq!(shared.inner.lock().unwrap().command_failure.as_deref(), Some("cargo test exited 101"));
        shared.observe_command(&json!({"cmd": "cargo test --lib", "exit_code": 0}));
        assert_eq!(shared.inner.lock().unwrap().command_failure, None);
    }

    #[test]
    fn uncaught_host_error_preserves_details_and_hides_internal_tracking_key() {
        let (_dir, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run(r#"await tools.fs.read({path:"hello.txt"}); await tools.fs.edit({path:"hello.txt", search:"missing", replace:"x"});"#);
        let err = out.error.unwrap();
        assert_eq!(err.code, "edit_no_unique_match");
        assert!(err.details["details"]["nearest_lines"].is_array(), "expected nearest_lines details, got {:?}", err.details);

        let keys_out = sb.run(r#"await tools.fs.read({path:"hello.txt"}); try { await tools.fs.edit({path:"hello.txt", search:"missing", replace:"x"}); } catch(e) { text(JSON.stringify(Object.keys(e))); }"#);
        assert!(keys_out.error.is_none(), "{:?}", keys_out.ledger);
        assert!(!keys_out.texts[0].contains("__airlock_err_id"), "{:?}", keys_out.texts);
    }

    #[test]
    fn prelude_proxies_preserve_search_describe_thenable_safety_and_namespace_typos() {
        let (_dir, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let ok = sb.run(r#"const g = await tools.git; const t = await tools; text(typeof g.status + ":" + typeof t.search + ":" + typeof t.describe);"#);
        assert!(ok.error.is_none(), "{:?}", ok.ledger);
        assert_eq!(ok.texts, ["function:function:function"]);

        let typo = sb.run(r#"await tools.git.nonexistent({});"#);
        let err = typo.error.unwrap();
        assert_eq!(err.code, "not_found");
        let available = err.details["available"].as_array().unwrap();
        assert!(available.iter().any(|v| v == "git.status"), "{available:?}");
    }

    #[test]
    fn microtask_oom_reports_memory_limit_instead_of_stalled() {
        let (_dir, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run("await Promise.resolve().then(() => 'x'.repeat(50_000_000));");
        let err = out.error.unwrap();
        assert_eq!(err.code, "memory_limit", "{err:?}");
    }
}
