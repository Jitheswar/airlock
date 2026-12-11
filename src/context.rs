//! Model-editable context window. `context.list()` returns compact turn
//! summaries; `context.prune(turnIds, replacement?)` replaces stale tool
//! outputs in the Canonical IR with disk `load()` refs. Recent turns and the
//! static system/tool prefix are never prunable, so cache breakpoints stay
//! valid. Automatic Restorable Observation Masking is only an edge-of-window
//! fallback for guided profiles (see `session`).

use crate::error::{TResult, ToolError};
use crate::ir::{Block, Msg, Role};
use crate::kv::DiskKv;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

pub const KEEP_RECENT: usize = 2;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextEntry {
    pub id: String,
    pub turn: u64,
    pub call_id: String,
    pub chars: usize,
    pub summary: String,
    #[serde(default)] pub pruned: bool,
    #[serde(default)] pub replacement: Option<String>,
    #[serde(default)] pub kv_key: Option<String>,
}

#[derive(Default)]
struct State { entries: Vec<ContextEntry> }

#[derive(Clone)]
pub struct ContextManager {
    state: Arc<Mutex<State>>,
    kv: DiskKv,
}

impl ContextManager {
    pub fn new(kv: DiskKv) -> Self { Self { state: Arc::new(Mutex::new(State::default())), kv } }

    /// Record one exec tool result, spilling its full payload to disk KV so a
    /// pruned turn can always be restored with `load("context/<id>")`.
    pub fn record(&self, turn: u64, call_id: &str, result: &serde_json::Value) -> String {
        let id = format!("t{turn}");
        let raw = serde_json::to_string(result).unwrap_or_else(|_| "null".into());
        let key = format!("context/{id}");
        let _ = self.kv.put_str(&key, &raw);
        let summary: String = result.get("status").and_then(|v| v.as_str()).unwrap_or("")
            .chars().take(120).collect();
        let summary = if summary.is_empty() {
            format!("{} bytes of tool output", raw.len())
        } else { summary };
        let mut g = self.state.lock().unwrap();
        g.entries.retain(|e| e.id != id);
        g.entries.push(ContextEntry {
            id: id.clone(), turn, call_id: call_id.to_string(), chars: raw.len(), summary,
            pruned: false, replacement: None, kv_key: Some(key),
        });
        id
    }

    pub fn list(&self) -> Vec<ContextEntry> { self.state.lock().unwrap().entries.clone() }

    /// Conservative pruning: the last `KEEP_RECENT` turns are protected, and
    /// unknown ids are ignored. Returns the number actually pruned.
    pub fn prune(&self, ids: &[String], replacement: Option<String>) -> TResult<usize> {
        let mut g = self.state.lock().unwrap();
        let cutoff = g.entries.len().saturating_sub(KEEP_RECENT);
        let requested: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
        let mut n = 0;
        for (i, e) in g.entries.iter_mut().enumerate() {
            if i >= cutoff || !requested.contains(e.id.as_str()) { continue; }
            e.pruned = true;
            e.replacement = Some(replacement.clone().unwrap_or_else(|| {
                format!("[pruned {} — full output in load(\"{}\")]", e.id, e.kv_key.as_deref().unwrap_or(""))
            }));
            n += 1;
        }
        if n == 0 && !requested.is_empty() {
            return Err(ToolError::retry("context_prune_rejected",
                format!("no prunable turns matched {ids:?}; the last {KEEP_RECENT} turns are protected")));
        }
        Ok(n)
    }

    /// Rewrite history in place so pruned tool results become short text
    /// blocks with a disk ref. The system prefix and recent turns are intact.
    pub fn apply(&self, history: &mut [Msg]) -> usize {
        let map: std::collections::HashMap<String, String> = self.state.lock().unwrap().entries.iter()
            .filter(|e| e.pruned)
            .filter_map(|e| e.replacement.as_ref().map(|r| (e.call_id.clone(), r.clone())))
            .collect();
        let mut n = 0;
        for m in history.iter_mut() {
            if m.role != Role::Tool { continue; }
            for b in m.content.iter_mut() {
                if let Block::ToolResult { tool_call_id, content, .. } = b {
                    if let Some(rep) = map.get(tool_call_id) {
                        *content = serde_json::Value::String(rep.clone());
                        n += 1;
                    }
                }
            }
        }
        n
    }

    pub fn is_empty(&self) -> bool { self.state.lock().unwrap().entries.is_empty() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn list_prune_and_restore_refs() {
        let dir = std::env::temp_dir().join(format!("airlock-ctx-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        let cm = ContextManager::new(DiskKv::new(&dir));
        for turn in 0..5 {
            cm.record(turn, &format!("c{turn}"), &json!({"status": format!("turn {turn}"), "texts": ["x".repeat(1000)]}));
        }
        assert_eq!(cm.list().len(), 5);
        // recent two cannot be pruned
        let err = cm.prune(&["t4".into()], None).unwrap_err();
        assert_eq!(err.code, "context_prune_rejected");
        let n = cm.prune(&["t0".into(), "t1".into()], None).unwrap();
        assert_eq!(n, 2);
        assert!(cm.list()[0].pruned);
        let full = cm.kv.get_str("context/t0").unwrap();
        assert!(full.contains("turn 0"));
        let mut hist = vec![Msg::system("s"), Msg::user("u")];
        for turn in 0..5 { hist.push(Msg::tool_result(&format!("c{turn}"), json!({"big": "x".repeat(1000)}), false)); }
        assert_eq!(cm.apply(&mut hist), 2);
        assert!(hist[2].content.iter().any(|b| matches!(b, Block::ToolResult { content, .. } if content.as_str().unwrap_or("").contains("load(\"context/t0\")"))));
        // prefix untouched
        assert_eq!(hist[0].text_only(), "s");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
