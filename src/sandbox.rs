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

use crate::kv::{DiskKv, TEXT_TURN_CAP};
use crate::tools::Broker;
use serde_json::{json, Value};
use std::collections::BTreeMap;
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
        Self { heap_bytes: 16 * 1024 * 1024, cpu_ticks: 2_000_000, wall_ms: 30_000, max_stack: 1024 * 1024 }
    }
}

struct PendingCall {
    namespace: String,
    name: String,
    args_json: String,
}

#[derive(Default)]
struct SharedInner {
    pending: BTreeMap<i64, PendingCall>,
    next_id: i64,
    texts: Vec<String>,
    text_bytes: usize,
    media: Vec<Value>,
    media_bytes: usize,
    plan: Option<String>,
    done: Vec<String>,
    calls: Vec<String>,
    handoff: Option<Value>,
    paused: Duration,
    caught: Option<String>,
}

struct Shared { inner: Mutex<SharedInner> }

impl Shared {
    fn new() -> Self { Self { inner: Mutex::new(SharedInner::default()) } }
    // The interrupt, promise loop and meter must charge the same amount.
    // Subtract at full precision so repeated short pauses do not accumulate.
    fn active_ms(&self, elapsed: Duration) -> u64 {
        elapsed.saturating_sub(self.inner.lock().unwrap().paused).as_millis() as u64
    }
    fn add_pause(&self, duration: Duration) { self.inner.lock().unwrap().paused += duration; }
}

#[derive(Clone)]
pub struct SandboxOutcome {
    pub ledger: Vec<String>,        // rendered ledger lines for LLM context
    pub texts: Vec<String>,
    pub media: Vec<Value>,
    pub plan: Option<String>,
    pub done: Vec<String>,
    pub calls: Vec<String>,
    pub aborted_orphans: Vec<String>,
    /// Structured completion handoff emitted via handoff({...}).
    pub handoff: Option<Value>,
    pub error: Option<String>,      // 1:1 line-mapped, host frames stripped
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
"use strict";
const __byId = new Map();
function __make(ns, fn) {
  return function(args) {
    if (ns === "sh" && fn === "run" && (typeof args === "string" || arguments.length > 1)) {
      args = Array.from(arguments);
    }
    const id = __host_register(ns, fn, JSON.stringify(args === undefined ? null : args));
    let p = null;
    const thenable = {
      __hid: id,
      then(onF, onR) {
        if (!p) {
          const raw = JSON.parse(__host_exec(id));
          p = raw.ok ? Promise.resolve(raw.value)
                     : Promise.reject(Object.assign(new Error(raw.error.message), raw.error));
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
    const raw = JSON.parse(__host_wait(h));
    return raw.ok ? Promise.resolve(raw.value)
                  : Promise.reject(Object.assign(new Error(raw.error.message), raw.error));
  }
  return Promise.reject(new Error("wait(): unknown handle " + h));
};
function __readResult(encoded) {
  const result = JSON.parse(encoded);
  if (!result.ok) throw Object.assign(new Error(result.error.message), result.error);
  return result.value;
}
globalThis.text = function(s) { __readResult(__host_text(String(s))); };
globalThis.image = function(b64, mime) { __readResult(__host_media("image", String(b64), String(mime || "image/png"))); };
globalThis.audio = function(b64, mime) { __readResult(__host_media("audio", String(b64), String(mime || "audio/mpeg"))); };
globalThis.store = function(k, v) { __readResult(__host_store(String(k), JSON.stringify(v === undefined ? null : v))); };
globalThis.load = function(k) {
  const data = __readResult(__host_load(String(k)));
  return data.found ? data.value : undefined;
};
globalThis.setPlan = function(s) { __host_plan(String(s)); };
globalThis.context = {
  list() { return JSON.parse(__host_context_list()); },
  prune(ids, replacement) { return JSON.parse(__host_context_prune(JSON.stringify(ids || []), replacement === undefined ? null : String(replacement))); }
};
globalThis.clarify = function(question, background) { __host_clarify(String(question), JSON.stringify(background || [])); };
globalThis.handoff = function(o) { __host_handoff(JSON.stringify(o === undefined ? {} : o)); };
globalThis.tools.search = function(q) { return JSON.parse(__host_search(String(q || ""))); };
globalThis.tools.describe = function(name) { return __host_describe(String(name)); };
for (const [ns, names] of Object.entries(JSON.parse(__host_toolmap()))) {
  const group = Object.create(null);
  for (const name of names) group[name] = __make(ns, name);
  tools[ns] = group;
}
function namespace(ns) {
  return new Proxy(Object.create(null), {
    get(_, name) { return typeof name === "string" ? __make(ns, name) : undefined; }
  });
}
globalThis.tools = new Proxy(tools, {
  get(target, ns) {
    if (typeof ns !== "string") return undefined;
    if (!(ns in target)) target[ns] = namespace(ns);
    return target[ns];
  }
});
"#;

impl Sandbox {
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

fn host_exec(broker: &Broker, shared: &Shared, id: i64) -> crate::TResult<Value> {
    let call = shared.inner.lock().unwrap().pending.remove(&id)
        .ok_or_else(|| crate::ToolError::new("orphan_expired", format!("call {id} is no longer pending")))?;
    let args: Value = serde_json::from_str(&call.args_json)
        .map_err(|e| crate::ToolError::new("validation", format!("tool arguments: {e}")))?;
    shared.inner.lock().unwrap().calls.push(format!("{}.{}", call.namespace, call.name));
    let result = broker.call(&call.namespace, &call.name, &args)?;
    if broker.is_mutating(&call.namespace, &call.name) {
        shared.inner.lock().unwrap().done.push(format!("{}.{}", call.namespace, call.name));
    }
    Ok(result)
}

fn emit_text(shared: &Shared, kv: &DiskKv, text: String) -> crate::TResult<Value> {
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
        use rquickjs::{function::Func, Context, Runtime};
        if self.broker.cancellation().is_cancelled() { return self.fail("Turn cancelled"); }
        let runtime = match Runtime::new() {
            Ok(r) => r,
            Err(e) => return self.fail(&format!("runtime init: {e}")),
        };
        runtime.set_memory_limit(self.limits.heap_bytes);
        runtime.set_max_stack_size(self.limits.max_stack);
        let start = Instant::now();
        let shared = Arc::new(Shared::new());
        let deadline = self.broker.deadline();
        let ticks = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let limits = self.limits.clone();
        {
            let ticks = ticks.clone();
            let shared = shared.clone();
            let cancel = self.broker.cancellation().clone();
            runtime.set_interrupt_handler(Some(Box::new(move || {
                ticks.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= limits.cpu_ticks
                    || cancel.is_cancelled()
                    || deadline.is_some_and(|deadline| Instant::now() >= deadline)
                    || shared.active_ms(start.elapsed()) >= limits.wall_ms
            })));
        }
        let ctx = match Context::full(&runtime) {
            Ok(c) => c,
            Err(e) => return self.fail(&format!("context init: {e}")),
        };
        // NOTE: no module loader is installed and no host fs/net/env globals exist.
        let kv = self.kv.clone();
        let old_approver = self.broker.approver();
        let pause = shared.clone();
        let broker = self.broker.clone().with_approver(Arc::new(move |request| {
            let start = Instant::now();
            let approved = old_approver(request);
            pause.add_pause(start.elapsed());
            approved
        }));
        let reg_err = ctx.with(|ctx| -> Result<(), rquickjs::Error> {
            let g = ctx.globals();
            {
                let sh = shared.clone();
                g.set("__host_register", Func::from(move |ns: String, name: String, args_json: String| {
                    let mut inner = sh.inner.lock().unwrap();
                    inner.next_id += 1;
                    let id = inner.next_id;
                    inner.pending.insert(id, PendingCall { namespace: ns, name, args_json });
                    id
                }))?;
            }
            {
                let sh = shared.clone();
                g.set("__host_caught", Func::from(move |txt: String| {
                    sh.inner.lock().unwrap().caught = Some(txt);
                }))?;
            }
            {
                // Blocking wait on a background job is excluded from the
                // sandbox wall clock, just like a HITL approval pause.
                let sh = shared.clone();
                let b = broker.clone();
                g.set("__host_wait", Func::from(move |handle: String| {
                    let t = Instant::now();
                    let v = b.wait_handle(&handle);
                    sh.add_pause(t.elapsed());
                    if v.get("ok").and_then(|x| x.as_bool()) == Some(true) {
                        sh.inner.lock().unwrap().done.push(format!("[JOB_WAIT] {handle}"));
                    }
                    serde_json::to_string(&v).unwrap_or_else(|_| "{\"ok\":false}".into())
                }))?;
            }
            {
                let b = broker.clone();
                g.set("__host_context_list", Func::from(move || {
                    match b.context_manager() {
                        Some(cm) => serde_json::to_string(&cm.list()).unwrap_or_else(|_| "[]".into()),
                        None => "[]".into(),
                    }
                }))?;
                let b = broker.clone();
                g.set("__host_context_prune", Func::from(move |ids_json: String, replacement: Option<String>| {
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
                g.set("__host_clarify", Func::from(move |question: String, bg_json: String| {
                    let bg: Vec<String> = serde_json::from_str(&bg_json).unwrap_or_default();
                    b.request_clarification(&question, &bg);
                    json!({"ok": true, "background": bg}).to_string()
                }))?;
            }
            {
                let sh = shared.clone();
                g.set("__host_handoff", Func::from(move |json_text: String| {
                    let v: Value = serde_json::from_str(&json_text).unwrap_or(Value::Null);
                    sh.inner.lock().unwrap().handoff = Some(v);
                }))?;
            }
            {
                let mut names: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for tool in broker.all_tools() {
                    names.entry(tool.ns).or_default().push(tool.name);
                }
                let toolmap = json!(names).to_string();
                g.set("__host_toolmap", Func::from(move || toolmap.clone()))?;
            }
            {
                let hb = broker.clone();
                let hs = shared.clone();
                g.set("__host_exec", Func::from(move |id: i64| {
                    host_result(host_exec(&hb, &hs, id))
                }))?;
            }
            {
                let sh = shared.clone();
                let kv2 = kv.clone();
                g.set("__host_text", Func::from(move |s: String| host_result(emit_text(&sh, &kv2, s))))?;
            }
            {
                let sh = shared.clone();
                g.set("__host_media", Func::from(move |kind: String, b64: String, mime: String| {
                    let mut state = sh.inner.lock().unwrap();
                    let result = if b64.len() > (4 * 1024 * 1024_usize).saturating_sub(state.media_bytes) || state.media.len() >= 16 {
                        Err(crate::ToolError::new("output_limit", "media exceeds the per-turn output limit"))
                    } else if !matches!(kind.as_str(), "image" | "audio") || !mime.starts_with(&format!("{kind}/")) {
                        Err(crate::ToolError::new("validation", "invalid media type"))
                    } else {
                        state.media_bytes += b64.len();
                        state.media.push(json!({"kind": kind, "mime": mime, "data_b64": b64}));
                        Ok(Value::Null)
                    };
                    host_result(result)
                }))?;
            }
            {
                let kv_s = kv.clone();
                g.set("__host_store", Func::from(move |key: String, value: String| {
                    host_result((|| {
                        if ["context/", "mask/", "spill/"].iter().any(|prefix| key.starts_with(prefix)) {
                            return Err(crate::ToolError::new("validation", format!("reserved KV key {key:?}")));
                        }
                        let value = serde_json::from_str(&value)
                            .map_err(|e| crate::ToolError::new("validation", format!("KV value: {e}")))?;
                        kv_s.put(&key, &value)?;
                        Ok(Value::Null)
                    })())
                }))?;
            }
            {
                let kv2 = kv.clone();
                g.set("__host_load", Func::from(move |key: String| {
                    let data = if key.starts_with("spill/") {
                        kv2.get_str(&key).map(Value::String)
                    } else {
                        kv2.get(&key)
                    };
                    host_result(match data {
                        Ok(value) => Ok(json!({"found":true,"value":value})),
                        Err(e) if e.code == "kv_not_found" => Ok(json!({"found":false})),
                        Err(e) => Err(e),
                    })
                }))?;
            }
            {
                let sh = shared.clone();
                g.set("__host_plan", Func::from(move |s: String| {
                    sh.inner.lock().unwrap().plan = Some(s);
                }))?;
            }
            {
                let b2 = broker.clone();
                g.set("__host_search", Func::from(move |q: String| {
                    serde_json::to_string(&b2.search(&q)).unwrap_or_else(|_| "[]".into())
                }))?;
                let b3 = broker.clone();
                g.set("__host_describe", Func::from(move |name: String| -> String {
                    match b3.describe(&name) {
                        Ok(d) => d,
                        Err(e) => format!("[error] {}: {}", e.code, e.message),
                    }
                }))?;
            }
            Ok(())
        });
        if let Err(e) = reg_err { return self.fail(&format!("host registration: {e}")); }

        if let Err(e) = ctx.with(|ctx| ctx.eval::<(), _>(PRELUDE)) {
            return self.fail(&format!("sandbox bootstrap: {e}"));
        }

        // Wrap in async IIFE; leading newline keeps user line numbers 1:1 after adjustment (-1).
        let wrapped = format!("(async () => {{ try {{\n{code}\n}} catch (e) {{ __host_caught(String(e) + ((e && e.code) ? ' ' + JSON.stringify({{code:e.code,retryable:!!e.retryable,details:e.details||null}}) : '') + '\\n' + ((e && e.stack) ? String(e.stack) : '')); }} }})()");
        let shared2 = shared.clone();
        let ticks2 = ticks.clone();
        let limits2 = self.limits.clone();
        let drive: Result<Option<String>, String> = ctx.with(|ctx| -> Result<Option<String>, String> {
            let promise: rquickjs::Promise = ctx.eval(wrapped.as_str()).map_err(|e| format!("{e:?}"))?;
            loop {
                if let Some(result) = promise.result::<rquickjs::Value>() {
                    return match result {
                        Ok(_) => Ok(None),
                        Err(e) => Ok(Some(map_js_error(&format!("{e:?}")))),
                    };
                }
                if self.broker.cancellation().is_cancelled() {
                    return Ok(Some("Turn cancelled".into()));
                }
                let elapsed = shared2.active_ms(start.elapsed());
                if deadline.is_some_and(|deadline| Instant::now() >= deadline) || elapsed >= limits2.wall_ms {
                    return Ok(Some("wall clock limit exceeded".into()));
                }
                if ticks2.load(std::sync::atomic::Ordering::Relaxed) >= limits2.cpu_ticks {
                    return Ok(Some("CPU limit exceeded".into()));
                }
                if !ctx.execute_pending_job() && promise.result::<rquickjs::Value>().is_none() {
                    return Ok(Some("sandbox stalled: pending promise has no runnable jobs".into()));
                }
            }
        });
        let mut err: Option<String> = match drive {
            Ok(mapped) => mapped,
            Err(raw) => Some(map_js_error(&raw)),
        };
        if err.is_none() {
            if let Some(raw_stack) = shared.inner.lock().unwrap().caught.take() {
                err = Some(map_js_error(&raw_stack));
            }
        }
        if self.broker.cancellation().is_cancelled() { err = Some("Turn cancelled".into()); }
        self.finish(&shared, err, shared.active_ms(start.elapsed()))
    }

    fn finish(&self, shared: &Shared, error: Option<String>, elapsed_ms: u64) -> SandboxOutcome {
        let mut state = shared.inner.lock().unwrap();
        let aborted = std::mem::take(&mut state.pending).into_iter().map(|(id, call)| {
            format!("{}.{name}#{id} {}", call.namespace, crate::tools::truncate(&call.args_json, 120), name = call.name)
        }).collect::<Vec<_>>();
        let texts = std::mem::take(&mut state.texts);
        let media = std::mem::take(&mut state.media);
        let plan = state.plan.take();
        let done = std::mem::take(&mut state.done);
        let calls = std::mem::take(&mut state.calls);
        let handoff = state.handoff.take();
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
            ledger, texts, media, plan, done, calls, aborted_orphans: aborted, handoff, error,
            elapsed_ms, status_line,
        }
    }
    fn fail(&self, msg: &str) -> SandboxOutcome {
        SandboxOutcome {
            ledger: vec![format!("[ERROR] {msg}")], texts: vec![], media: vec![], plan: None,
            done: vec![], calls: vec![], aborted_orphans: vec![], handoff: None, error: Some(msg.to_string()),
            elapsed_ms: 0,
            status_line: Some(format!("[exec: 0.0s / {:.1}s]", self.limits.wall_ms as f64 / 1000.0)),
        }
    }
}



/// Map a QuickJS error to a 1:1 line-mapped string with host frames stripped.
/// Our wrapper adds exactly one leading line, so guest lines = reported - 1.
pub fn map_js_error(raw: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.contains("__host_") || t.contains("PRELUDE") || t.starts_with("at <anonymous>") && t.contains("__mkTool") {
            continue;
        }
        // remap first :LINE: occurrence per line (guest lines = wrapped - 1)
        let mut out = String::new();
        let bytes: Vec<char> = line.chars().collect();
        let mut i = 0;
        let mut remapped = false;
        while i < bytes.len() {
            if !remapped && bytes[i] == ':' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
                let mut j = i + 1;
                let mut num = String::new();
                while j < bytes.len() && bytes[j].is_ascii_digit() { num.push(bytes[j]); j += 1; }
                if j < bytes.len() && bytes[j] == ':' {
                    if let Ok(n) = num.parse::<i64>() {
                        if n > 1 { out.push(':'); out.push_str(&(n - 1).to_string()); i = j; remapped = true; continue; }
                    }
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        let out = out.trim().to_string();
        if !out.is_empty() { lines.push(out); }
    }
    let mut s = lines.join("\n");
    if s.len() > 2000 { s.truncate(2000); }
    if s.is_empty() { s = raw.chars().take(500).collect(); }
    s
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::Broker;
    use std::path::PathBuf;
    fn setup() -> (PathBuf, Broker, DiskKv) {
        let root = std::env::temp_dir().join(format!("airlock-sbx-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("hello.txt"), "world").unwrap();
        let kv = DiskKv::new(root.join(".airlock").join("sessions").join("t").join("kv").parent().unwrap());
        let b = Broker::new(root.clone(), Arc::new(|_| true));
        (root, b, kv)
    }
    #[test]
    fn basic_exec_text_and_tools() {
        let (root, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run(r#"const r = await tools.fs.read({path:"hello.txt"}); text(r.content);"#);
        assert!(out.error.is_none(), "ledger: {:?}", out.ledger);
        assert_eq!(out.texts, vec!["world".to_string()]);
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn shell_shorthand_passes_options_and_rejects_malformed_calls() {
        let (root, broker, kv) = setup();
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
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn no_ambient_authority() {
        let (root, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run(r#"text(typeof process + "/" + typeof require + "/" + typeof fetch);"#);
        assert_eq!(out.texts.join(""), "undefined/undefined/undefined");
        let out2 = sb.run(r#"await import("fs"); text("no");"#);
        assert!(out2.error.is_some(), "import must fail: {:?}", out2.ledger);
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn orphan_cancelled_and_done_tracked() {
        let (root, b, kv) = setup();
        let sb = Sandbox::new(b.clone(), kv.clone(), SandboxLimits::default());
        let out = sb.run(r#"tools.fs.edit({path:"hello.txt", search:"world", replace:"there"}); text("hi");"#);
        assert_eq!(out.done.len(), 0);
        assert_eq!(out.aborted_orphans.len(), 1);
        assert!(std::fs::read_to_string(root.join("hello.txt")).unwrap().contains("world"), "orphan must not execute");
        let sb2 = Sandbox::new(b, kv, SandboxLimits::default());
        let out2 = sb2.run(r#"await tools.fs.edit({path:"hello.txt", search:"world", replace:"there"}); text("done");"#);
        assert!(out2.done.iter().any(|d| d == "fs.edit"), "{:?}", out2.ledger);
        assert!(std::fs::read_to_string(root.join("hello.txt")).unwrap().contains("there"));
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn text_spills_after_cap() {
        let (root, b, kv) = setup();
        let sb = Sandbox::new(b.clone(), kv.clone(), SandboxLimits::default());
        // kv passed to sandbox is cloned DiskKv over same dir via setup kv; use fresh sandbox sharing dir
        let big = "y".repeat(20_000);
        let code = format!(r#"text({big:?});"#);
        let out = sb.run(&code);
        assert!(out.texts.join("").contains("[spilled:"), "must spill: {}", out.texts.join("").len());
        let key = out.texts.join("").split("load(\"").nth(1).unwrap().split('"').next().unwrap().to_string();
        assert_eq!(kv.get_str(&key).unwrap().len(), 20_000);
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn error_is_line_mapped() {
        let (root, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run("const x = 1;\nthrow new Error('boom');");
        let e = out.error.unwrap();
        assert!(e.contains("boom"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn store_load_and_plan() {
        let (root, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run(r#"setPlan("p1"); store("k", {a:1}); const v = load("k"); text(JSON.stringify(v));"#);
        assert!(out.error.is_none(), "{:?}", out.ledger);
        assert_eq!(out.texts.join(""), "{\"a\":1}");
        assert_eq!(out.plan.as_deref(), Some("p1"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn search_and_describe_in_sandbox() {
        let (root, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run(r#"const hits = tools.search("fs.read"); const d = tools.describe("fs.read"); text(hits.join(",") + "|" + d.slice(0,40));"#);
        assert!(out.error.is_none(), "{:?}", out.ledger);
        assert!(out.texts.join("").contains("fs.read"), "{:?}", out.texts);
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn exec_reports_real_timing() {
        let (root, b, kv) = setup();
        let sb = Sandbox::new(b, kv, SandboxLimits::default());
        let out = sb.run("let s=0; for (let i=0;i<200000;i++) s+=i; text(s);");
        assert!(out.error.is_none(), "{:?}", out.ledger);
        let st = out.status_line.clone().expect("status line");
        assert!(st.starts_with("[exec: ") && st.contains("s / 30.0s]"), "status: {st}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn stale_file_recovery_in_one_script() {
        let (root, b, kv) = setup();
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
        assert_eq!(std::fs::read_to_string(root.join("hello.txt")).unwrap(), "changed internally");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cpu_limit_interrupts_infinite_loop() {
        let (root, b, kv) = setup();
        let limits = SandboxLimits { heap_bytes: 16 * 1024 * 1024, cpu_ticks: 200, wall_ms: 10_000, max_stack: 1024 * 1024 };
        let sb = Sandbox::new(b, kv, limits);
        let t0 = std::time::Instant::now();
        let out = sb.run("while (true) {}");
        assert!(out.error.is_some(), "infinite loop must be interrupted");
        assert!(t0.elapsed() < std::time::Duration::from_secs(20), "took {:?}", t0.elapsed());
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn wait_async_job_across_exec_turns() {
        let (root, b, kv) = setup();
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
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn handoff_and_clarify_primitives() {
        let (root, b, kv) = setup();
        let out = Sandbox::new(b.clone(), kv, SandboxLimits::default()).run(
            "handoff({what_changed:['a.rs'],what_checked:['cargo test'],needs_attention:['review']}); clarify('which db?', ['build']); text('ok');");
        assert!(out.error.is_none(), "{:?}", out.ledger);
        let h = out.handoff.expect("handoff recorded");
        assert_eq!(h["what_changed"][0], "a.rs");
        let c = b.take_clarification().expect("clarification recorded");
        assert_eq!(c.question, "which db?");
        assert_eq!(c.background, vec!["build"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn context_list_and_prune_from_guest() {
        let (root, b, kv) = setup();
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
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn screenshot_pipes_into_image() {
        let (root, b, kv) = setup();
        b.set_visual_provider(Arc::new(|_| Ok(("AQID".into(), "image/png".into()))));
        let out = Sandbox::new(b, kv, SandboxLimits::default()).run(
            "const s = await tools.ui.screenshot({}); image(s.b64, s.mime);");
        assert!(out.error.is_none(), "{:?}", out.ledger);
        assert_eq!(out.media.len(), 1, "{:?}", out.media);
        assert_eq!(out.media[0]["mime"], "image/png");
        assert_eq!(out.media[0]["data_b64"], "AQID");
        let _ = std::fs::remove_dir_all(&root);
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
        let (root, b, kv) = setup();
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
        let sb = Sandbox::new(broker, kv, SandboxLimits::default());
        let start = Instant::now();
        let out = sb.run(r#"await tools.fs.edit({path:"hello.txt", search:"world", replace:"paused-ok"}); text("survived");"#);
        let total = start.elapsed();
        let pause = waited.lock().unwrap().expect("approval requested");
        assert!(out.error.is_none(), "ledger: {:?}", out.ledger);
        assert!(out.texts.join("").contains("survived"));
        assert!(Duration::from_millis(out.elapsed_ms) + pause <= total);
        let _ = std::fs::remove_dir_all(&root);
    }
}
