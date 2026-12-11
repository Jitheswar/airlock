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
use std::io::Write;
use std::path::{Path, PathBuf};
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
        let dir = session_dir.join("kv");
        let _ = fs::create_dir_all(&dir);
        Self { dir }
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
        fs::create_dir_all(&self.dir).map_err(|e| ToolError::new("kv", e.to_string()))?;
        let p = self.path_for(key);
        let tmp = p.with_extension("tmp");
        fs::write(&tmp, bytes).map_err(|e| ToolError::new("kv", e.to_string()))?;
        fs::rename(&tmp, &p).map_err(|e| ToolError::new("kv", e.to_string()))?;
        // sidecar index: human-readable key -> hash (sorted for determinism)
        let idx = self.dir.join("index.json");
        let mut m: BTreeMap<String, String> = fs::read(&idx).ok()
            .and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        m.insert(key.into(), hex(key.as_bytes()));
        if let Ok(b) = serde_json::to_vec(&m) { let _ = fs::write(&idx, b); }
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
            ToolError::new("kv_not_found", format!("no KV entry {key:?}: {e}")).with_detail("key", json!(key))
        })
    }
    pub fn has(&self, key: &str) -> bool { self.path_for(key).exists() }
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

impl SessionStore {
    pub fn open(root: &Path, id: &str) -> TResult<Self> {
        sanitize_id(id)?;
        let dir = root.join(".airlock").join("sessions").join(id);
        fs::create_dir_all(dir.join("kv")).map_err(|e| ToolError::new("session", e.to_string()))?;
        Ok(Self { id: id.into(), dir })
    }
    pub fn create(root: &Path) -> TResult<Self> {
        let id = format!("s{}-{}", now_ms(), &hex(format!("{:?}{}", std::process::id(), now_ms()).as_bytes())[..8]);
        Self::open(root, &id)
    }
    pub fn dir(&self) -> &Path { &self.dir }
    pub fn events_path(&self) -> PathBuf { self.dir.join("events.jsonl") }
    pub fn kv(&self) -> DiskKv { DiskKv::new(&self.dir) }

    pub fn append(&self, kind: &str, data: Value) -> TResult<Event> {
        let events = self.read_all()?;
        let ev = Event { seq: events.len() as u64, ts_ms: now_ms(), kind: kind.into(), data };
        let line = serde_json::to_string(&ev).map_err(|e| ToolError::new("session", e.to_string()))?;
        let mut f = fs::OpenOptions::new().create(true).append(true).open(self.events_path())
            .map_err(|e| ToolError::new("session", e.to_string()))?;
        writeln!(f, "{line}").map_err(|e| ToolError::new("session", e.to_string()))?;
        Ok(ev)
    }
    pub fn read_all(&self) -> TResult<Vec<Event>> {
        let p = self.events_path();
        if !p.exists() { return Ok(vec![]); }
        let text = fs::read_to_string(&p).map_err(|e| ToolError::new("session", e.to_string()))?;
        let mut out = Vec::new();
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() { continue; }
            out.push(serde_json::from_str::<Event>(line)
                .map_err(|e| ToolError::new("session", format!("events.jsonl line {} corrupt: {e}", i + 1)))?);
        }
        Ok(out)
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
    pub fn path_for_snapshot_index(&self, turn: u64) -> PathBuf {
        self.dir.join(format!("index.{turn}"))
    }
}

pub fn sanitize_id(id: &str) -> TResult<()> {
    if id.is_empty() || id.len() > 80 || !id.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)) {
        return Err(ToolError::new("validation", format!("invalid session id {id:?}")));
    }
    Ok(())
}

pub fn list_sessions(root: &Path) -> Vec<String> {
    let base = root.join(".airlock").join("sessions");
    let mut v: Vec<String> = fs::read_dir(&base).map(|rd| rd.filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok()).collect()).unwrap_or_default();
    v.sort();
    v
}

/// Restorable Observation Masking over canonical message JSON-ish values.
/// `messages` are IR messages (see ir.rs). Old tool-result blocks beyond the
/// last `keep_recent` are spilled to KV and replaced with a load() ref.
/// System/user blocks and error results are never masked.
pub fn mask_observations(messages: &mut [Value], kv: &DiskKv, keep_recent: usize) -> usize {
    let total_chars: usize = messages.iter().map(|m| m.to_string().len()).sum();
    if total_chars <= CONTEXT_HIGH_WATER_CHARS { return 0; }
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
            let is_error = block.get("is_error").and_then(|v| v.as_bool()) == Some(true)
                || text.contains("\"code\":");
            if is_error { continue; } // keep errors intact
            let key = format!("mask/{}", &hex(text.as_bytes())[..16]);
            if kv.put(&key, &content).is_err() { continue; }
            *block = json!({
                "kind": "tool_result",
                "tool_call_id": block.get("tool_call_id").cloned().unwrap_or(Value::Null),
                "content": format!("[masked: load(\"{key}\") — {} chars spilled to disk KV]", text.chars().count()),
                "is_error": false,
            });
            masked += 1;
        }
    }
    masked
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("airlock-kv-test-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }
    #[test]
    fn kv_roundtrip_and_missing() {
        let root = tmp();
        let s = SessionStore::create(&root).unwrap();
        let kv = s.kv();
        kv.put("a", &json!({"x": 1})).unwrap();
        assert_eq!(kv.get("a").unwrap(), json!({"x": 1}));
        assert!(kv.get("nope").is_err());
        s.append("user", json!({"text": "hi"})).unwrap();
        s.append("snapshot", json!({"turn": 0, "tree": "abc"})).unwrap();
        let evs = s.read_all().unwrap();
        assert_eq!(evs.len(), 2);
        assert_eq!(s.snapshots().unwrap().get(&0).unwrap(), "abc");
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn masking_spills_and_keeps_errors() {
        let root = tmp();
        let s = SessionStore::create(&root).unwrap();
        let kv = s.kv();
        let big = "x".repeat(200_000);
        let mut msgs = vec![
            json!({"role":"system","content":[{"kind":"text","text":"rules"}]}),
            json!({"role":"user","content":[{"kind":"text","text":"go"}]}),
            json!({"role":"tool","content":[{"kind":"tool_result","tool_call_id":"1","content":big}]}),
            json!({"role":"tool","content":[{"kind":"tool_result","tool_call_id":"2","content":"{\"code\":\"x\"}","is_error":true}]}),
            json!({"role":"tool","content":[{"kind":"tool_result","tool_call_id":"3","content":"recent"}]}),
        ];
        let n = mask_observations(&mut msgs, &kv, 1);
        assert_eq!(n, 1);
        let masked_text = msgs[2]["content"][0]["content"].as_str().unwrap();
        assert!(masked_text.contains("load(\"mask/"));
        // error kept intact
        assert!(msgs[3]["content"][0]["content"].as_str().unwrap().contains("code"));
        // restorable
        let key = masked_text.split("load(\"").nth(1).unwrap().split('"').next().unwrap();
        assert_eq!(kv.get(key).unwrap().as_str().unwrap().len(), 200_000);
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn session_id_sanitized() {
        assert!(sanitize_id("../evil").is_err());
        assert!(sanitize_id("s1-ok").is_ok());
    }
}
