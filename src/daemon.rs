//! airlockd: Unix-socket daemon holding broker/session state.
//!
//! Protocol: newline-delimited JSON, one request per line, one reply per
//! request. HITL approvals are relayed over the same connection: the daemon
//! emits `{"event":"hitl",...}` and blocks the sandbox thread (wall clock
//! paused) until the client replies `{"hitl_id":N,"decision":bool}`.

use crate::error::{ToolError, TResult};
use crate::kv::DiskKv;
use crate::sandbox::{Sandbox, SandboxLimits};
use crate::session::{apply_exec_meter, render_ledger_value};
use crate::steering::{SteeringNote, SteeringQueue};
use crate::tools::Broker;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

pub struct Conn {
    writer: Mutex<BufWriter<UnixStream>>,
    reader: Mutex<BufReader<UnixStream>>,
    hitl_seq: Mutex<u64>,
}

thread_local! {
    static CURRENT: std::cell::RefCell<Option<Arc<Conn>>> = const { std::cell::RefCell::new(None) };
}

pub fn conn_approver() -> crate::tools::Approver {
    Arc::new(|req: &crate::tools::HitlRequest| {
        CURRENT.with(|c| {
            let conn = match c.borrow().clone() { Some(x) => x, None => return false };
            let id = { let mut s = conn.hitl_seq.lock().unwrap(); *s += 1; *s };
            let ev = json!({"event":"hitl","hitl_id":id,"tool":req.tool,"reason":req.reason,"args_summary":req.args_summary,"tainted":req.tainted});
            {
                let mut w = conn.writer.lock().unwrap();
                if writeln!(w, "{ev}").is_err() { return false; }
                let _ = w.flush();
            }
            let mut line = String::new();
            {
                let mut r = conn.reader.lock().unwrap();
                match r.read_line(&mut line) {
                    Ok(0) | Err(_) => return false,
                    _ => {}
                }
            }
            let v: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
            v.get("decision").and_then(|d| d.as_bool()).unwrap_or(false)
        })
    })
}

pub struct DaemonState {
    pub broker: Broker,
    pub kvs: Mutex<HashMap<String, DiskKv>>,
    pub limits: SandboxLimits,
    pub root: std::path::PathBuf,
    /// Live steering inbox shared by all client connections.
    pub steering: SteeringQueue,
}

impl DaemonState {
    pub fn kv_for(&self, session: &str) -> DiskKv {
        let mut m = self.kvs.lock().unwrap();
        m.entry(session.to_string()).or_insert_with(|| {
            let dir = self.root.join(".airlock").join("sessions").join(session);
            let _ = std::fs::create_dir_all(&dir);
            DiskKv::new(&dir)
        }).clone()
    }
}

pub fn serve(socket_path: &Path, state: Arc<DaemonState>) -> TResult<()> {
    if let Some(parent) = socket_path.parent() { let _ = std::fs::create_dir_all(parent); }
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)
        .map_err(|e| ToolError::new("daemon", format!("bind {}: {e}", socket_path.display())))?;
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let st = state.clone();
        std::thread::spawn(move || { let _ = handle_conn(stream, st); });
    }
    Ok(())
}

fn handle_conn(stream: UnixStream, state: Arc<DaemonState>) -> TResult<()> {
    let writer_stream = stream.try_clone().map_err(|e| ToolError::new("daemon", e.to_string()))?;
    let conn = Arc::new(Conn {
        writer: Mutex::new(BufWriter::new(writer_stream)),
        reader: Mutex::new(BufReader::new(stream)),
        hitl_seq: Mutex::new(0),
    });
    CURRENT.with(|c| *c.borrow_mut() = Some(conn.clone()));
    loop {
        let mut line = String::new();
        let n = {
            let mut r = conn.reader.lock().unwrap();
            r.read_line(&mut line).map_err(|e| ToolError::new("daemon", e.to_string()))?
        };
        if n == 0 { break; }
        let req: Value = match serde_json::from_str(line.trim()) {
            Ok(v) => v,
            Err(e) => {
                reply(&conn, json!({"ok":false,"error":{"code":"validation","message":e.to_string()}}));
                continue;
            }
        };
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let result: Value = match method {
            "health" => json!({"ok":true,"result":{"version":env!("CARGO_PKG_VERSION"),"pid":std::process::id()}}),
            "steer" => {
                let note = req.get("params").and_then(|p| p.get("note")).and_then(|n| n.as_str()).unwrap_or("");
                if note.trim().is_empty() {
                    json!({"ok":false,"error":{"code":"validation","message":"note must be non-empty"}})
                } else {
                    let bg: Vec<String> = req.get("params").and_then(|p| p.get("background")).and_then(|v| v.as_array())
                        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
                    let n = SteeringNote { text: note.to_string(), allow_background: bg };
                    match state.steering.submit(n) {
                        Ok(()) => json!({"ok":true,"result":{"queued":state.steering.len(),"cancelled":false}}),
                        Err(e) => json!({"ok":false,"error":e.to_value()}),
                    }
                }
            }
            "steering" => json!({"ok":true,"result":{"pending":state.steering.len()}}),
            "wait" => {
                let handle = req.get("params").and_then(|p| p.get("handle")).and_then(|h| h.as_str()).unwrap_or("");
                json!({"ok":true,"result":state.broker.wait_handle(handle)})
            }
            "exec" => {
                let code = req.get("params").and_then(|p| p.get("code")).and_then(|c| c.as_str()).unwrap_or("");
                let session = req.get("params").and_then(|p| p.get("session")).and_then(|s| s.as_str()).unwrap_or("daemon");
                let kv = state.kv_for(session);
                let mut out = Sandbox::new(state.broker.clone(), kv, state.limits.clone()).run(code);
                apply_exec_meter(&mut out, 1, 0, crate::kv::CONTEXT_HIGH_WATER_CHARS);
                // Next-turn boundary: surface queued steering notes without
                // cancelling anything that already ran.
                let notes = state.steering.drain();
                for n in &notes { out.ledger.insert(0, format!("[STEERING] {}", n.text)); }
                json!({"ok": out.error.is_none(), "result": render_ledger_value(&out),
                    "steering": notes.iter().map(|n| json!({"text": n.text, "allow_background": n.allow_background})).collect::<Vec<_>>()})
            }
            _ => json!({"ok":false,"error":{"code":"validation","message":format!("unknown method {method:?}")}}),
        };
        let mut result = result;
        if !id.is_null() { result["id"] = id; }
        reply(&conn, result);
    }
    CURRENT.with(|c| *c.borrow_mut() = None);
    Ok(())
}

fn reply(conn: &Conn, v: Value) {
    let mut w = conn.writer.lock().unwrap();
    let _ = writeln!(w, "{v}");
    let _ = w.flush();
}

/// Minimal client used by `airlock --daemon` (and tests). HITL events are
/// answered via the `decide` callback.
pub fn client_request<F>(socket: &Path, req: &Value, mut decide: F) -> TResult<Value>
where F: FnMut(&Value) -> bool {
    let stream = UnixStream::connect(socket)
        .map_err(|e| ToolError::retry("daemon", format!("connect {}: {e}", socket.display())))?;
    let mut writer = BufWriter::new(stream.try_clone().map_err(|e| ToolError::new("daemon", e.to_string()))?);
    let mut reader = BufReader::new(stream);
    writeln!(writer, "{req}").map_err(|e| ToolError::new("daemon", e.to_string()))?;
    writer.flush().map_err(|e| ToolError::new("daemon", e.to_string()))?;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|e| ToolError::new("daemon", e.to_string()))?;
        if n == 0 { return Err(ToolError::retry("daemon", "daemon closed connection")); }
        let v: Value = serde_json::from_str(line.trim()).map_err(|e| ToolError::new("daemon", e.to_string()))?;
        if v.get("event").and_then(|e| e.as_str()) == Some("hitl") {
            let decision = decide(&v);
            let id = v.get("hitl_id").cloned().unwrap_or(Value::Null);
            writeln!(writer, "{}", json!({"hitl_id": id, "decision": decision}))
                .map_err(|e| ToolError::new("daemon", e.to_string()))?;
            writer.flush().map_err(|e| ToolError::new("daemon", e.to_string()))?;
            continue;
        }
        return Ok(v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::Approver;
    #[test]
    fn daemon_exec_end_to_end() {
        let root = std::env::temp_dir().join(format!("airlock-dae-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("x.txt"), "daemon-ok").unwrap();
        let sock = root.join("h.sock");
        let deny: Approver = Arc::new(|_| false);
        let broker = Broker::new(root.clone(), deny);
        let state = Arc::new(DaemonState { broker, kvs: Mutex::new(HashMap::new()), limits: SandboxLimits::default(), root: root.clone(), steering: SteeringQueue::in_memory() });
        let sock2 = sock.clone();
        std::thread::spawn(move || { let _ = serve(&sock2, state); });
        // wait for socket
        for _ in 0..100 { if sock.exists() { break; } std::thread::sleep(std::time::Duration::from_millis(20)); }
        let health = client_request(&sock, &json!({"method":"health","id":1}), |_| false).unwrap();
        assert_eq!(health["ok"], true);
        let exec = client_request(&sock, &json!({"method":"exec","id":2,"params":{"code":"const r=await tools.fs.read({path:\"x.txt\"}); text(r.content);","session":"d1"}}), |_| false).unwrap();
        assert_eq!(exec["ok"], true, "{exec}");
        assert!(exec["result"]["texts"][0].as_str().unwrap().contains("daemon-ok"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn daemon_steering_queue_and_async_wait() {
        let root = std::env::temp_dir().join(format!("airlock-dae-steer-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&root).unwrap();
        let sock = root.join("s.sock");
        let broker = Broker::new(root.clone(), crate::allow_approver());
        let state = Arc::new(DaemonState { broker, kvs: Mutex::new(HashMap::new()),
            limits: SandboxLimits::default(), root: root.clone(), steering: SteeringQueue::in_memory() });
        let sock2 = sock.clone();
        std::thread::spawn(move || { let _ = serve(&sock2, state); });
        for _ in 0..100 { if sock.exists() { break; } std::thread::sleep(std::time::Duration::from_millis(20)); }
        let q = client_request(&sock, &json!({"method":"steer","id":1,"params":{"note":"change course","background":["build"]}}), |_| false).unwrap();
        assert_eq!(q["ok"], true, "{q}");
        assert_eq!(q["result"]["queued"], 1);
        let exec = client_request(&sock, &json!({"method":"exec","id":2,"params":{"code":"text('ok')","session":"s"}}), |_| false).unwrap();
        assert_eq!(exec["steering"][0]["text"], "change course", "{exec}");
        assert!(exec["result"]["ledger"][0].as_str().unwrap().contains("[STEERING]"), "{exec}");
        let started = client_request(&sock, &json!({"method":"exec","id":3,"params":{"code":"const h=await tools.sh.run({cmd:'echo bg',async:true}); text(h.handle);","session":"s"}}), |_| false).unwrap();
        let handle = started["result"]["texts"][0].as_str().unwrap().to_string();
        let waited = client_request(&sock, &json!({"method":"wait","id":4,"params":{"handle":handle}}), |_| false).unwrap();
        assert_eq!(waited["result"]["ok"], true, "{waited}");
        assert!(waited["result"]["value"]["stdout"].as_str().unwrap().contains("bg"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
