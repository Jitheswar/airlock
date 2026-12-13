//! airlockd: Unix-socket daemon holding broker/session state.
//!
//! Protocol: newline-delimited JSON, one request per line, one reply per
//! request. HITL approvals are relayed over the same connection: the daemon
//! emits `{"event":"hitl",...}` and blocks the sandbox thread (wall clock
//! paused) until the client replies `{"hitl_id":N,"decision":bool}`.

use crate::error::{ToolError, TResult};
use crate::kv::{sanitize_id, SessionStore};
use crate::policy::PolicyConfig;
use crate::security::Boundary;
use crate::tools::Approver;
use crate::sandbox::{Sandbox, SandboxLimits};
use crate::session::{apply_exec_meter, render_ledger_value};
use crate::steering::SteeringNote;
use crate::tools::Broker;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::fs;
use std::io::{self, Read as _};
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::time::{Duration, Instant};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct Conn {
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
                if writeln!(w, "{ev}").and_then(|()| w.flush()).is_err() { return false; }
            }
            let mut line = String::new();
            {
                let mut r = conn.reader.lock().unwrap();
                match r.by_ref().take(MAX_REQUEST).read_line(&mut line) {
                    Ok(0) | Err(_) => return false,
                    _ => {}
                }
            }
            let v: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
            v["hitl_id"].as_u64() == Some(id) && v["decision"].as_bool() == Some(true)
        })
    })
}

const MAX_REQUEST: u64 = 1024 * 1024;
const MAX_REPLY: u64 = 16 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 64;
const MAX_BROKERS: usize = 32;
const IDLE_SHUTDOWN: Duration = Duration::from_secs(1800);

pub fn policy_digest(policy: &PolicyConfig) -> String {
    let bytes = serde_json::to_vec(policy).unwrap_or_default();
    crate::kv::content_hash(&bytes)
}

pub struct DaemonState {
    root: PathBuf,
    boundary: Boundary,
    hitl: String,
    approver: Approver,
    policy: PolicyConfig,
    policy_hash: String,
    shutdown: AtomicBool,
    brokers: Mutex<HashMap<String, (Broker, Instant)>>,
}

impl DaemonState {
    pub fn new(root: PathBuf, boundary: Boundary, hitl: String, policy: PolicyConfig) -> Self {
        let approver = match hitl.as_str() {
            "allow" => crate::allow_approver(),
            "deny" => crate::deny_approver(),
            _ => conn_approver(),
        };
        let policy_hash = policy_digest(&policy);
        Self {
            root,
            boundary,
            hitl,
            approver,
            policy,
            policy_hash,
            shutdown: AtomicBool::new(false),
            brokers: Mutex::new(HashMap::new()),
        }
    }

    fn broker(&self, session: &SessionStore) -> TResult<Broker> {
        let mut brokers = self.brokers.lock().unwrap();
        let now = Instant::now();
        if let Some((broker, last_used)) = brokers.get_mut(&session.id) {
            *last_used = now;
            return Ok(broker.clone());
        }
        if brokers.len() >= MAX_BROKERS {
            if let Some(oldest) = brokers
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| k.clone())
            {
                brokers.remove(&oldest);
            }
        }
        let broker = Broker::new(self.root.clone(), self.approver.clone())
            .with_boundary(self.boundary).with_policy(self.policy.clone());
        brokers.insert(session.id.clone(), (broker.clone(), now));
        Ok(broker)
    }

    fn run(&self, method: &str, params: &Value) -> TResult<Value> {
        if method == "health" {
            return Ok(json!({"version":env!("CARGO_PKG_VERSION"), "pid":std::process::id(),
                "root": self.root, "boundary": self.boundary.as_str(), "hitl": self.hitl,
                "policy_hash": self.policy_hash}));
        }
        if method == "shutdown" {
            self.shutdown.store(true, Ordering::Release);
            return Ok(json!({"stopping": true}));
        }
        let id = params["session"].as_str().unwrap_or("cli");
        sanitize_id(id)?;
        let store = SessionStore::open(&self.root, id)?;
        let steering = store.steering();
        match method {
            "steer" => {
                let text = required_string(params, "note")?.to_owned();
                let allow_background = params.get("background").map(|v| serde_json::from_value(v.clone()))
                    .transpose().map_err(|e| ToolError::new("validation", format!("background: {e}")))?
                    .unwrap_or_default();
                steering.submit(SteeringNote { text, allow_background })?;
                Ok(json!({"queued": steering.pending()?}))
            }
            "steering" => Ok(json!({"pending": steering.pending()?})),
            "wait" => Ok(self.broker(&store)?.wait_handle(required_string(params, "handle")?)),
            "exec" => {
                let code = required_string(params, "code")?;
                let deadline = params["deadline_ms"].as_u64().unwrap_or(0);
                let instant = if deadline == 0 { None } else { std::time::Instant::now().checked_add(Duration::from_millis(deadline)) };
                let mut outcome = Sandbox::run_in_session(self.broker(&store)?.with_deadline(instant), &store, SandboxLimits::default(), code)?;
                apply_exec_meter(&mut outcome, 1, deadline, crate::context::DEFAULT_WINDOW);
                let notes = steering.drain()?;
                for note in &notes {
                    outcome.ledger.insert(0, format!("[STEERING] {}", note.text));
                }
                Ok(json!({"exec": render_ledger_value(&outcome), "steering": notes}))
            }
            _ => Err(ToolError::new("validation", format!("unknown method {method:?}"))),
        }
    }
}

fn required_string<'a>(v: &'a Value, field: &str) -> TResult<&'a str> {
    v[field].as_str().ok_or_else(|| ToolError::new("validation", format!("missing string field {field:?}")))
}

fn socket_error(path: &Path, e: impl std::fmt::Display) -> ToolError {
    ToolError::new("daemon", format!("{}: {e}", path.display()))
}

pub fn serve(socket_path: &Path, state: Arc<DaemonState>) -> TResult<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let fail = |e| socket_error(socket_path, e);
    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    crate::kv::ensure_private_dir(parent).map_err(fail)?;
    let mut lock_name = socket_path.as_os_str().to_os_string();
    lock_name.push(".lock");
    let socket_lock = PathBuf::from(lock_name);
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(socket_lock)
        .map_err(fail)?;
    lock.try_lock().map_err(|e| socket_error(socket_path, e))?;
    match fs::symlink_metadata(socket_path) {
        Ok(meta) if meta.file_type().is_socket() => match UnixStream::connect(socket_path) {
            Ok(_) => return Err(socket_error(socket_path, "already in use")),
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(socket_path).map_err(fail)?,
            Err(e) => return Err(fail(e)),
        },
        Ok(_) => return Err(socket_error(socket_path, "existing path is not a socket")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(fail(e)),
    }
    let staging = tempfile::Builder::new()
        .prefix(".airlock-sock-")
        .tempdir_in(parent)
        .map_err(fail)?;
    fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700)).map_err(fail)?;
    let staged_socket = staging.path().join("s");
    let listener = UnixListener::bind(&staged_socket).map_err(fail)?;
    fs::set_permissions(&staged_socket, fs::Permissions::from_mode(0o600)).map_err(fail)?;
    fs::rename(&staged_socket, socket_path).map_err(fail)?;
    drop(staging);
    listener.set_nonblocking(true).map_err(fail)?;
    let active_conns = Arc::new(AtomicUsize::new(0));
    let mut last_activity = Instant::now();
    loop {
        if state.shutdown.load(Ordering::Acquire) {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                last_activity = Instant::now();
                if active_conns.load(Ordering::Acquire) >= MAX_CONNECTIONS {
                    drop(stream);
                    continue;
                }
                let state = state.clone();
                let conns = active_conns.clone();
                conns.fetch_add(1, Ordering::AcqRel);
                if let Err(e) = std::thread::Builder::new().spawn(move || {
                    struct ConnGuard(Arc<AtomicUsize>);
                    impl Drop for ConnGuard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    let _guard = ConnGuard(conns);
                    if let Err(e) = handle_conn(stream, state) { eprintln!("{e}"); }
                }) {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    eprintln!("daemon spawn connection worker: {e}");
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => {
                if active_conns.load(Ordering::Acquire) == 0 && last_activity.elapsed() >= IDLE_SHUTDOWN {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = fs::remove_file(socket_path);
                return Err(fail(e));
            }
        }
    }
    let _ = fs::remove_file(socket_path);
    Ok(())
}

fn handle_conn(stream: UnixStream, state: Arc<DaemonState>) -> TResult<()> {
    stream.set_read_timeout(Some(Duration::from_secs(300)))
        .map_err(|e| ToolError::new("daemon", e.to_string()))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| ToolError::new("daemon", e.to_string()))?;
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
            r.by_ref().take(MAX_REQUEST).read_line(&mut line).map_err(|e| ToolError::new("daemon", e.to_string()))?
        };
        if n == 0 { break; }
        if !line.ends_with('\n') { return Err(ToolError::new("daemon", "unterminated or oversized request")); }
        let req: Value = match serde_json::from_str(line.trim()) {
            Ok(v) => v,
            Err(e) => {
                reply(&conn, json!({"ok":false,"error":{"code":"validation","message":e.to_string()}}))?;
                continue;
            }
        };
        let method = req["method"].as_str().unwrap_or("");
        let id = &req["id"];
        let mut result = match state.run(method, &req["params"]) {
            Ok(result) if method == "exec" => json!({
                "ok": result["exec"]["error"].is_null(), "result": result["exec"], "steering": result["steering"]
            }),
            Ok(result) => json!({"ok": true, "result": result}),
            Err(e) => json!({"ok": false, "error": e.to_value()}),
        };
        if !id.is_null() { result["id"] = id.clone(); }
        reply(&conn, result)?;
    }
    CURRENT.with(|c| *c.borrow_mut() = None);
    Ok(())
}

fn reply(conn: &Conn, v: Value) -> TResult<()> {
    let mut w = conn.writer.lock().unwrap();
    writeln!(w, "{v}").and_then(|()| w.flush()).map_err(|e| ToolError::new("daemon", e.to_string()))
}

/// Minimal client used by `airlock --daemon` (and tests). HITL events are
/// answered via the `decide` callback.
pub fn client_request<F>(socket: &Path, req: &Value, mut decide: F) -> TResult<Value>
where F: FnMut(&Value) -> bool {
    let stream = UnixStream::connect(socket)
        .map_err(|e| ToolError::retry("daemon", format!("connect {}: {e}", socket.display())))?;
    let timeout = if req["method"] == "exec" {
        req["params"]["deadline_ms"]
            .as_u64()
            .filter(|&ms| ms > 0)
            .map_or(330, |ms| (ms / 1000).saturating_add(30).clamp(330, 3660))
    } else {
        5
    };
    stream.set_read_timeout(Some(Duration::from_secs(timeout)))
        .map_err(|e| socket_error(socket, e))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| socket_error(socket, e))?;
    let mut writer = BufWriter::new(stream.try_clone().map_err(|e| ToolError::new("daemon", e.to_string()))?);
    let mut reader = BufReader::new(stream);
    writeln!(writer, "{req}").map_err(|e| ToolError::new("daemon", e.to_string()))?;
    writer.flush().map_err(|e| ToolError::new("daemon", e.to_string()))?;
    loop {
        let mut line = String::new();
        let n = reader.by_ref().take(MAX_REPLY).read_line(&mut line).map_err(|e| ToolError::new("daemon", e.to_string()))?;
        if n == 0 { return Err(ToolError::retry("daemon", "daemon closed connection")); }
        if !line.ends_with('\n') {
            return Err(ToolError::new("daemon", "daemon reply exceeds size limit or is unterminated"));
        }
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
    #[test]
    fn daemon_exec_end_to_end() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().to_owned();
        std::fs::write(root.join("x.txt"), "daemon-ok").unwrap();
        let sock = root.join("h.sock");
        let state = Arc::new(DaemonState::new(root.clone(), Boundary::Host, "deny".into(), PolicyConfig::default()));
        let sock2 = sock.clone();
        std::thread::spawn(move || { let _ = serve(&sock2, state); });
        // wait for socket
        for _ in 0..100 { if sock.exists() { break; } std::thread::sleep(std::time::Duration::from_millis(20)); }
        assert_eq!(fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777, 0o600);
        let health = client_request(&sock, &json!({"method":"health","id":1}), |_| false).unwrap();
        assert_eq!(health["ok"], true);
        let exec = client_request(&sock, &json!({"method":"exec","id":2,"params":{"code":"const r=await tools.fs.read({path:\"x.txt\"}); text(r.content);","session":"d1"}}), |_| false).unwrap();
        assert_eq!(exec["ok"], true, "{exec}");
        assert!(exec["result"]["texts"][0].as_str().unwrap().contains("daemon-ok"));
    }

    #[test]
    fn daemon_steering_queue_and_async_wait() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().to_owned();
        let sock = root.join("s.sock");
        let state = Arc::new(DaemonState::new(root.clone(), Boundary::External, "allow".into(), PolicyConfig::default()));
        let sock2 = sock.clone();
        std::thread::spawn(move || { let _ = serve(&sock2, state); });
        for _ in 0..100 { if sock.exists() { break; } std::thread::sleep(std::time::Duration::from_millis(20)); }
        let q = client_request(&sock, &json!({"method":"steer","id":1,"params":{"session":"s","note":"change course","background":["build"]}}), |_| false).unwrap();
        assert_eq!(q["ok"], true, "{q}");
        assert_eq!(q["result"]["queued"], 1);
        let exec = client_request(&sock, &json!({"method":"exec","id":2,"params":{"code":"text('ok')","session":"s"}}), |_| false).unwrap();
        assert_eq!(exec["steering"][0]["text"], "change course", "{exec}");
        assert!(exec["result"]["ledger"][0].as_str().unwrap().contains("[STEERING]"), "{exec}");
        let started = client_request(&sock, &json!({"method":"exec","id":3,"params":{"code":"const h=await tools.sh.run({cmd:'echo bg',async:true}); text(h.handle);","session":"s"}}), |_| false).unwrap();
        let handle = started["result"]["texts"][0].as_str().unwrap().to_string();
        let waited = client_request(&sock, &json!({"method":"wait","id":4,"params":{"session":"s","handle":handle}}), |_| false).unwrap();
        assert_eq!(waited["result"]["ok"], true, "{waited}");
        assert!(waited["result"]["value"]["stdout"].as_str().unwrap().contains("bg"));
    }

    #[test]
    fn daemon_health_policy_hash_and_graceful_shutdown() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().to_owned();
        let sock = root.join("g.sock");
        let policy = PolicyConfig::default();
        let expected_hash = policy_digest(&policy);
        let state = Arc::new(DaemonState::new(root, Boundary::Host, "deny".into(), policy));
        let sock2 = sock.clone();
        let server = std::thread::spawn(move || serve(&sock2, state));
        for _ in 0..100 { if sock.exists() { break; } std::thread::sleep(std::time::Duration::from_millis(20)); }
        let health = client_request(&sock, &json!({"method":"health","id":1}), |_| false).unwrap();
        assert_eq!(health["result"]["policy_hash"], expected_hash);
        let shut = client_request(&sock, &json!({"method":"shutdown","id":2}), |_| false).unwrap();
        assert_eq!(shut["result"]["stopping"], true);
        server.join().unwrap().unwrap();
        assert!(!sock.exists());
    }
}
