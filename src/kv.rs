//! Disk KV spill store, append-only session event log (`events.jsonl`) and
//! Restorable Observation Masking: old tool outputs are replaced in-context
//! by `load("<key>")` references pointing at disk KV. Nothing is summarised,
//! errors and user/system rules are never masked, and every masked value is
//! byte-for-byte recoverable via `load`.

use crate::error::{TResult, ToolError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const TEXT_TURN_CAP: usize = 8 * 1024;
pub const CONTEXT_HIGH_WATER_CHARS: usize = 120_000;

pub fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}

/// Rough token estimate (~4 chars/token). Only used for budgets, never exactness claims.
pub fn est_tokens(s: &str) -> usize { s.chars().count().div_ceil(4) }

/// SHA-256 hex digest of file bytes — the content identity used by the
/// broker's per-session read ledger for stale-edit detection.
pub fn content_hash(bytes: &[u8]) -> String { hex(bytes) }

fn hex(s: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(s);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone)]
pub struct DiskKv {
    dir: PathBuf,
}

impl DiskKv {
    pub fn new(session_dir: &Path) -> Self {
        Self { dir: session_dir.join("kv") }
    }
    pub fn dir(&self) -> &Path { &self.dir }
    fn path_for(&self, key: &str) -> PathBuf { self.dir.join(hex(key.as_bytes())) }
    pub fn put(&self, key: &str, value: &Value) -> TResult<String> {
        let raw = serde_json::to_vec(value).map_err(|e| ToolError::new("kv", e.to_string()))?;
        self.put_bytes(key, &raw)
    }
    pub fn put_str(&self, key: &str, value: &str) -> TResult<String> {
        self.put_bytes(key, value.as_bytes())
    }
    pub fn put_bytes(&self, key: &str, bytes: &[u8]) -> TResult<String> {
        atomic_write(&self.path_for(key), bytes)
            .map_err(|e| ToolError::new("kv", format!("write entry {key:?}: {e}")))?;
        Ok(key.to_string())
    }
    pub fn get(&self, key: &str) -> TResult<Value> {
        let b = self.get_bytes(key)?;
        serde_json::from_slice(&b).map_err(|e| ToolError::new("kv", format!("corrupt KV entry for {key}: {e}")))
    }
    pub fn get_str(&self, key: &str) -> TResult<String> {
        let b = self.get_bytes(key)?;
        String::from_utf8(b).map_err(|e| ToolError::new("kv", format!("KV entry {key} is not UTF-8: {e}")))
    }
    pub fn get_bytes(&self, key: &str) -> TResult<Vec<u8>> {
        fs::read(self.path_for(key)).map_err(|e| {
            let code = if e.kind() == io::ErrorKind::NotFound { "kv_not_found" } else { "kv" };
            ToolError::new(code, format!("read entry {key:?}: {e}")).with_detail("key", json!(key))
        })
    }
    pub fn has(&self, key: &str) -> bool { self.path_for(key).exists() }
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Append-only session event log.
#[derive(Clone)]
pub struct SessionStore {
    pub id: String,
    dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    pub ts_ms: u128,
    pub kind: String,
    pub data: Value,
}

/// Release explicitly. On Unix a concurrent fork may briefly retain the
/// same open file description even after the runner closes its descriptor.
#[derive(Debug)]
pub struct RunLock(fs::File);

impl Drop for RunLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

impl SessionStore {
    pub fn open(root: &Path, id: &str) -> TResult<Self> {
        sanitize_id(id)?;
        let dir = sessions_dir(root, true)?.expect("created sessions directory").join(id);
        ensure_directory(&dir, true)?;
        Ok(Self { id: id.into(), dir })
    }
    pub fn resume(root: &Path, id: &str) -> TResult<Self> {
        sanitize_id(id)?;
        let missing = || ToolError::new("not_found", format!("no session {id:?}; use /sessions or airlock sessions"));
        let dir = sessions_dir(root, false)?.ok_or_else(missing)?.join(id);
        if !ensure_directory(&dir, false)? { return Err(missing()); }
        Ok(Self { id: id.into(), dir })
    }
    pub fn create(root: &Path) -> TResult<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let sessions = sessions_dir(root, true)?.expect("created sessions directory");
        loop {
            let id = format!("s{}-{:08x}-{:016x}", now_ms(), std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
            let dir = sessions.join(&id);
            match fs::create_dir(&dir) {
                Ok(()) => return Ok(Self { id, dir }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(session_io(&dir, e)),
            }
        }
    }
    pub fn dir(&self) -> &Path { &self.dir }
    pub fn events_path(&self) -> PathBuf { self.dir.join("events.jsonl") }
    pub fn kv(&self) -> DiskKv { DiskKv::new(&self.dir) }

    pub fn lock_run(&self) -> TResult<RunLock> {
        let path = self.dir.join("run.lock");
        let file = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(&path).map_err(|e| session_io(&path, e))?;
        match file.try_lock() {
            Ok(()) => Ok(RunLock(file)),
            Err(fs::TryLockError::WouldBlock) => Err(ToolError::retry(
                "session_busy", format!("session {} is in use; wait or start a new session", self.id),
            )),
            Err(fs::TryLockError::Error(e)) => Err(session_io(&path, e)),
        }
    }

    pub fn append(&self, kind: &str, data: Value) -> TResult<Event> {
        let path = self.events_path();
        let mut file = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(&path).map_err(|e| session_io(&path, e))?;
        file.lock().map_err(|e| session_io(&path, e))?;
        let (seq, end, terminated) = log_tail(&mut file).map_err(|e| session_io(&path, e))?;
        let ev = Event { seq, ts_ms: now_ms(), kind: kind.into(), data };
        let mut line = serde_json::to_vec(&ev).map_err(|e| ToolError::new("session", e.to_string()))?;
        if !terminated { line.insert(0, b'\n'); }
        line.push(b'\n');
        file.seek(SeekFrom::End(0)).map_err(|e| session_io(&path, e))?;
        if let Err(e) = file.write_all(&line) {
            if let Err(rollback) = file.set_len(end) {
                return Err(ToolError::new("session", format!("{}: append failed ({e}) and rollback failed ({rollback})", path.display())));
            }
            return Err(session_io(&path, e));
        }
        Ok(ev)
    }
    pub fn read_all(&self) -> TResult<Vec<Event>> {
        let path = self.events_path();
        let file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(session_io(&path, e)),
        };
        file.lock_shared().map_err(|e| session_io(&path, e))?;
        read_events(&path, file)
    }
    /// Tree hashes recorded by `snapshot` events, indexed by turn.
    pub fn snapshots(&self) -> TResult<BTreeMap<u64, String>> {
        let mut m = BTreeMap::new();
        for ev in self.read_all()? {
            if ev.kind == "snapshot" {
                if let (Some(turn), Some(tree)) = (ev.data.get("turn").and_then(|v| v.as_u64()), ev.data.get("tree").and_then(|v| v.as_str())) {
                    m.insert(turn, tree.to_string());
                }
            }
        }
        Ok(m)
    }

}

fn sessions_dir(root: &Path, create: bool) -> TResult<Option<PathBuf>> {
    let state = root.join(".airlock");
    if !ensure_directory(&state, create)? { return Ok(None); }
    let sessions = state.join("sessions");
    Ok(ensure_directory(&sessions, create)?.then_some(sessions))
}

fn ensure_directory(path: &Path, create: bool) -> TResult<bool> {
    if create {
        match fs::create_dir(path) {
            Ok(()) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(session_io(path, e)),
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err(ToolError::new("session", format!("{} must be a real directory", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(session_io(path, e)),
    }
}

fn session_io(path: &Path, error: io::Error) -> ToolError {
    ToolError::new("session", format!("{}: {error}", path.display()))
}

pub(crate) fn read_events(path: &Path, reader: impl Read) -> TResult<Vec<Event>> {
    use io::BufRead as _;
    let mut events = Vec::new();
    for (i, line) in io::BufReader::new(reader).lines().enumerate() {
        let line = line.map_err(|e| session_io(path, e))?;
        if line.trim().is_empty() { continue; }
        events.push(serde_json::from_str(&line).map_err(|e| {
            ToolError::new("session", format!("{} line {} corrupt: {e}", path.display(), i + 1))
        })?);
    }
    Ok(events)
}

fn log_tail(file: &mut fs::File) -> io::Result<(u64, u64, bool)> {
    let end = file.seek(SeekFrom::End(0))?;
    let mut window = 4096;
    loop {
        let start = end.saturating_sub(window);
        let mut tail = Vec::new();
        file.seek(SeekFrom::Start(start))?;
        file.read_to_end(&mut tail)?;
        let terminated = tail.is_empty() || tail.ends_with(b"\n");
        let mut lines = tail.rsplit(|b| *b == b'\n').peekable();
        while let Some(line) = lines.next() {
            if start != 0 && lines.peek().is_none() { break; }
            if line.iter().all(u8::is_ascii_whitespace) { continue; }
            let ev: Event = serde_json::from_slice(line).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("last event corrupt: {e}"))
            })?;
            return Ok((ev.seq.checked_add(1).ok_or_else(|| io::Error::other("event sequence overflow"))?, end, terminated));
        }
        if start == 0 { return Ok((0, end, terminated)); }
        window = window.saturating_mul(2);
    }
}

pub fn sanitize_id(id: &str) -> TResult<()> {
    if id.is_empty() || id.len() > 80 || !id.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)) {
        return Err(ToolError::new("validation", format!("invalid session id {id:?}")));
    }
    Ok(())
}

/// Newest activity first. An empty session (for example, a local `exec`)
/// must not displace the last conversation. IDs break ties on coarse clocks.
pub fn list_sessions(root: &Path) -> TResult<Vec<String>> {
    let Some(base) = sessions_dir(root, false)? else { return Ok(Vec::new()); };
    let mut sessions = Vec::new();
    for entry in fs::read_dir(&base).map_err(|e| session_io(&base, e))? {
        let entry = entry.map_err(|e| session_io(&base, e))?;
        let Ok(id) = entry.file_name().into_string() else { continue };
        if sanitize_id(&id).is_err() || !entry.file_type().map_err(|e| session_io(&entry.path(), e))?.is_dir() {
            continue;
        }
        let log = entry.path().join("events.jsonl");
        let (has_events, modified) = match fs::symlink_metadata(&log) {
            Ok(meta) if meta.is_file() => (meta.len() > 0, meta.modified()),
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => (false, entry.metadata().and_then(|m| m.modified())),
            Err(e) => return Err(session_io(&log, e)),
        };
        sessions.push((has_events, modified.unwrap_or(UNIX_EPOCH), id));
    }
    sessions.sort_unstable_by(|a, b| b.cmp(a));
    Ok(sessions.into_iter().map(|(_, _, id)| id).collect())
}

/// Restorable Observation Masking over canonical message JSON-ish values.
/// `messages` are IR messages (see ir.rs). Old tool-result blocks beyond the
/// last `keep_recent` are spilled to KV and replaced with a load() ref.
/// System/user blocks and error results are never masked.
pub fn mask_observations(messages: &mut [Value], kv: &DiskKv, keep_recent: usize) -> TResult<usize> {
    let total_chars: usize = messages.iter().map(|m| m.to_string().len()).sum();
    if total_chars <= CONTEXT_HIGH_WATER_CHARS { return Ok(0); }
    // collect indices of tool-role messages / tool_result blocks, newest first
    let mut masked = 0usize;
    let mut seen_recent = 0usize;
    // iterate newest -> oldest, skipping the most recent `keep_recent` tool results
    for idx in (0..messages.len()).rev() {
        let is_tool_result = messages[idx].get("role").and_then(|r| r.as_str()) == Some("tool");
        if !is_tool_result { continue; }
        seen_recent += 1;
        if seen_recent <= keep_recent { continue; }
        let blocks = match messages[idx].get_mut("content").and_then(|c| c.as_array_mut()) {
            Some(b) => b, None => continue,
        };
        for block in blocks.iter_mut() {
            if block.get("kind").and_then(|k| k.as_str()) != Some("tool_result") { continue; }
            let content = block.get("content").cloned().unwrap_or(Value::Null);
            let text = content.to_string();
            if text.contains("[masked:") { continue; }
            let is_error = block.get("is_error").and_then(|v| v.as_bool()) == Some(true);
            if is_error { continue; } // keep errors intact
            let key = format!("mask/{}", &hex(text.as_bytes())[..16]);
            kv.put(&key, &content)?;
            *block = json!({
                "kind": "tool_result",
                "tool_call_id": block.get("tool_call_id").cloned().unwrap_or(Value::Null),
                "content": format!("[masked: load(\"{key}\") — {} chars spilled to disk KV]", text.chars().count()),
                "is_error": false,
            });
            masked += 1;
        }
    }
    Ok(masked)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn releasing_a_run_unlocks_even_with_a_duplicate_descriptor() {
        let root = tempfile::tempdir().unwrap();
        let store = SessionStore::open(root.path(), "lock").unwrap();
        let guard = store.lock_run().unwrap();
        let _duplicate = guard.0.try_clone().unwrap();
        assert_eq!(store.lock_run().unwrap_err().code, "session_busy");
        drop(guard);
        let _next = store.lock_run().unwrap();
    }

    #[test]
    fn kv_roundtrip_and_missing() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let s = SessionStore::create(root).unwrap();
        let kv = s.kv();
        kv.put("a", &json!({"x": 1})).unwrap();
        assert_eq!(kv.get("a").unwrap(), json!({"x": 1}));
        assert!(kv.get("nope").is_err());
        s.append("user", json!({"text": "hi"})).unwrap();
        s.append("snapshot", json!({"turn": 0, "tree": "abc"})).unwrap();
        let evs = s.read_all().unwrap();
        assert_eq!(evs.len(), 2);
        assert_eq!(s.snapshots().unwrap().get(&0).unwrap(), "abc");
    }
    #[test]
    fn masking_spills_and_keeps_errors() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let s = SessionStore::create(root).unwrap();
        let kv = s.kv();
        let big = "x".repeat(200_000);
        let mut msgs = vec![
            json!({"role":"system","content":[{"kind":"text","text":"rules"}]}),
            json!({"role":"user","content":[{"kind":"text","text":"go"}]}),
            json!({"role":"tool","content":[{"kind":"tool_result","tool_call_id":"1","content":big}]}),
            json!({"role":"tool","content":[{"kind":"tool_result","tool_call_id":"2","content":"{\"code\":\"x\"}","is_error":true}]}),
            json!({"role":"tool","content":[{"kind":"tool_result","tool_call_id":"3","content":"recent"}]}),
        ];
        let n = mask_observations(&mut msgs, &kv, 1).unwrap();
        assert_eq!(n, 1);
        let masked_text = msgs[2]["content"][0]["content"].as_str().unwrap();
        assert!(masked_text.contains("load(\"mask/"));
        // error kept intact
        assert!(msgs[3]["content"][0]["content"].as_str().unwrap().contains("code"));
        // restorable
        let key = masked_text.split("load(\"").nth(1).unwrap().split('"').next().unwrap();
        assert_eq!(kv.get(key).unwrap().as_str().unwrap().len(), 200_000);
    }
    #[test]
    fn session_id_sanitized() {
        assert!(sanitize_id("../evil").is_err());
        assert!(sanitize_id("s1-ok").is_ok());
    }
}
