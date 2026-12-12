//! One index for automatic and model-requested pruning. Every marker points
//! to the original result, and repeated call IDs are paired by turn order.

use crate::error::{TResult, ToolError};
use crate::ir::{Block, Msg, Role};
use crate::kv::DiskKv;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

pub const DEFAULT_WINDOW: usize = 400_000;
pub const KEEP_RECENT: usize = 2;
const KEEP_FAILURES: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextEntry {
    pub id: String,
    pub turn: u64,
    pub call_id: String,
    pub bytes: usize,
    pub failed: bool,
    pub summary: String,
    #[serde(default)]
    pub pruned: bool,
    #[serde(default)]
    pub replacement: Option<String>,
    pub kv_key: String,
    #[serde(skip)]
    has_plan: bool,
}

fn brief(text: &str) -> String {
    text.split_whitespace()
        .take(20)
        .map(|s| &s[..s.floor_char_boundary(120)])
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(96)
        .collect()
}

impl ContextEntry {
    fn eligible(&self, newer: usize) -> bool {
        !self.pruned
            && newer
                >= if self.failed {
                    KEEP_FAILURES
                } else {
                    KEEP_RECENT
                }
    }

    fn marker(&self, note: Option<&str>) -> String {
        let size = if self.bytes < 1024 {
            format!("{} B", self.bytes)
        } else {
            format!("~{} KiB", self.bytes.div_ceil(1024))
        };
        let mut text = format!(
            "[pruned {} · {} · {size} · load({:?})]",
            self.id, self.summary, self.kv_key
        );
        if let Some(note) = note.filter(|s| !s.is_empty()) {
            text.push(' ');
            text.push_str(&brief(note));
        }
        text
    }
}

#[derive(Default)]
struct State {
    entries: Vec<ContextEntry>,
    pending: BTreeMap<String, String>,
}

#[derive(Clone)]
pub struct ContextManager {
    state: Arc<Mutex<State>>,
    kv: DiskKv,
}

impl ContextManager {
    pub fn new(kv: DiskKv) -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            kv,
        }
    }

    /// Rebuild the index from the durable tool log. Only missing spill files
    /// need repair, for example after an interrupted write in an older session.
    pub(crate) fn resume(kv: DiskKv, events: &[crate::kv::Event]) -> TResult<Self> {
        let mut entries = Vec::new();
        let mut replacements = BTreeMap::new();
        for event in events
            .iter()
            .filter(|e| matches!(e.kind.as_str(), "tool" | "masking" | "compaction"))
        {
            let data = &event.data;
            if event.kind == "compaction" {
                let count = data["tools"].as_u64().unwrap_or(0) as usize;
                entries.drain(..count.min(entries.len()));
                continue;
            }
            if let Some(changes) = data["pruned"].as_object() {
                for (id, replacement) in changes {
                    if let Some(text) = replacement.as_str() {
                        replacements.insert(id, text);
                    }
                }
            }
            if event.kind != "tool" {
                continue;
            }
            let Some(turn) = data["turn"].as_u64() else {
                continue;
            };
            let call_id = data["tool_call_id"].as_str().unwrap_or("call");
            let result = &data["result"];
            let key = format!("context/t{turn}");
            let size = if !kv.has(&key) {
                let raw = result.to_string();
                kv.put_str(&key, &raw)?;
                raw.len()
            } else {
                data["result_bytes"]
                    .as_u64()
                    .map_or_else(|| result.to_string().len(), |n| n as usize)
            };
            let mut entry = Self::entry(turn, call_id, result, size);
            entry.failed |= data["is_error"] == true;
            entries.push(entry);
        }
        for entry in &mut entries {
            if let Some(text) = replacements.get(&entry.id) {
                let marker = if text.starts_with("[pruned ")
                    && text.contains(&format!("load({:?})", entry.kv_key))
                {
                    (*text).to_owned()
                } else {
                    // Older custom replacements could drop the recall reference.
                    entry.marker(Some(text))
                };
                entry.replacement = Some(marker);
                entry.pruned = true;
            }
        }
        Ok(Self {
            state: Arc::new(Mutex::new(State {
                entries,
                ..State::default()
            })),
            kv,
        })
    }

    pub(crate) fn retire(&self, count: usize) {
        let mut state = self.state.lock().unwrap();
        let count = count.min(state.entries.len());
        state.entries.drain(..count);
    }

    pub(crate) fn take_changes(&self) -> BTreeMap<String, String> {
        std::mem::take(&mut self.state.lock().unwrap().pending)
    }

    fn entry(turn: u64, call_id: &str, result: &serde_json::Value, bytes: usize) -> ContextEntry {
        let mut calls = Vec::new();
        for name in result["calls"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
        {
            if !calls.contains(&name) {
                calls.push(name);
            }
            if calls.len() == 3 {
                break;
            }
        }
        let command = result["command_failure"].as_str();
        let error = &result["error"];
        let failed = command.is_some() || !error.is_null();
        let mut summary = if let Some(failure) = command {
            failure.to_owned()
        } else if !calls.is_empty() {
            calls.join(", ")
        } else if let Some(kind) = result["media"][0]["kind"].as_str() {
            format!("exec {kind}")
        } else {
            "exec text".into()
        };
        if let Some(code) = error["code"].as_str() {
            summary.push_str(&format!(" failed ({code})"));
        }
        if calls.is_empty() && !failed {
            if let Some(text) = result["texts"][0].as_str().or_else(|| result.as_str()) {
                summary.push_str(" · ");
                summary.push_str(&brief(text));
            }
        }
        ContextEntry {
            id: format!("t{turn}"),
            turn,
            call_id: call_id.to_owned(),
            bytes,
            failed,
            summary: brief(&summary),
            pruned: false,
            replacement: None,
            kv_key: format!("context/t{turn}"),
            has_plan: result["plan"].is_string(),
        }
    }

    /// Record one exec tool result, spilling its full payload to disk KV so a
    /// pruned turn can always be restored with `load("context/<id>")`.
    pub fn record(&self, turn: u64, call_id: &str, result: &serde_json::Value) -> TResult<()> {
        self.record_size(turn, call_id, result).map(|_| ())
    }

    pub(crate) fn record_size(
        &self,
        turn: u64,
        call_id: &str,
        result: &serde_json::Value,
    ) -> TResult<usize> {
        let raw = result.to_string();
        self.kv.put_str(&format!("context/t{turn}"), &raw)?;
        let mut g = self.state.lock().unwrap();
        if g.entries.last().is_some_and(|last| last.turn >= turn) {
            g.entries.retain(|e| e.turn != turn);
        }
        g.entries
            .push(Self::entry(turn, call_id, result, raw.len()));
        Ok(raw.len())
    }

    pub fn list(&self) -> Vec<ContextEntry> {
        self.state.lock().unwrap().entries.clone()
    }

    pub fn prune(&self, ids: &[String], replacement: Option<String>) -> TResult<usize> {
        let requested: HashSet<_> = ids.iter().map(String::as_str).collect();
        let note = replacement.as_deref().map(crate::security::redact);
        let count = self.replace(Some(&requested), note.as_deref(), usize::MAX);
        if count == 0 && !ids.is_empty() {
            return Err(ToolError::retry("context_prune_rejected",
                format!("No prunable IDs. Keep the latest {KEEP_RECENT} results and failures in the last {KEEP_FAILURES}. Check context.list().")));
        }
        Ok(count)
    }

    /// Cheap first tier. Prefer old reads/searches, then other successes.
    /// Even an old failure is pruned only if successes cannot free enough.
    pub(crate) fn reclaim(&self, bytes: usize) -> usize {
        self.replace(None, None, bytes)
    }

    fn replace(&self, ids: Option<&HashSet<&str>>, note: Option<&str>, mut target: usize) -> usize {
        let mut state = self.state.lock().unwrap();
        let State { entries, pending } = &mut *state;
        let mut candidates = Vec::new();
        let plan = entries.iter().rposition(|e| e.has_plan);
        for (i, entry) in entries.iter().enumerate() {
            if Some(i) == plan {
                continue;
            }
            if !entry.eligible(entries.len() - i - 1)
                || ids.is_some_and(|set| !set.contains(entry.id.as_str()))
            {
                continue;
            }
            let read = matches!(
                entry.summary.as_str(),
                "fs.read" | "fs.grep" | "fs.glob" | "git.diff"
            );
            candidates.push((entry.failed, !read, i));
        }
        candidates.sort_unstable();
        let mut count = 0;
        for (_, _, i) in candidates {
            if target == 0 {
                break;
            }
            let entry = &mut entries[i];
            let marker = entry.marker(note);
            if ids.is_none() && entry.bytes <= marker.len() + 128 {
                continue;
            }
            target = target.saturating_sub(entry.bytes.saturating_sub(marker.len()));
            pending.insert(entry.id.clone(), marker.clone());
            entry.replacement = Some(marker);
            entry.pruned = true;
            count += 1;
        }
        count
    }

    /// Rewrite history in place so pruned tool results become short text
    /// blocks with a disk ref. The system prefix and recent turns are intact.
    pub fn apply(&self, history: &mut [Msg]) -> usize {
        let state = self.state.lock().unwrap();
        let results = history.iter_mut().rev().filter(|m| {
            m.role == Role::Tool && !m.content.iter().any(|b|
            matches!(b, Block::ToolResult { content, .. } if content["interrupted"] == true)
        )
        });
        let mut n = 0;
        for (message, entry) in results.zip(state.entries.iter().rev()) {
            if let Some(replacement) = &entry.replacement {
                for block in &mut message.content {
                    if let Block::ToolResult {
                        tool_call_id,
                        content,
                        ..
                    } = block
                    {
                        if *tool_call_id == entry.call_id && content.as_str() != Some(replacement) {
                            *content = serde_json::Value::String(replacement.clone());
                            n += 1;
                        }
                    }
                }
            }
        }
        n
    }

    pub fn is_empty(&self) -> bool {
        self.state.lock().unwrap().entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn prioritize_reads_and_keep_recall_after_restart_with_reused_ids() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::kv::SessionStore::open(dir.path(), "context").unwrap();
        let cm = ContextManager::new(store.kv());
        let mut history = vec![Msg::system("rules"), Msg::user("goal")];
        let results = [
            json!({"calls":["sh.run"],"texts":["passed".repeat(1000)]}),
            json!({"calls":["fs.grep"],"texts":["α".repeat(1000)]}),
            json!({"calls":["sh.run"],"command_failure":"cargo test exited 101","texts":["FAILED".repeat(1500)]}),
            json!({"calls":["fs.read"],"texts":["content".repeat(500)]}),
            json!({"calls":["fs.edit"],"error":{"code":"STALE_FILE"}}),
            json!({"texts":["recent"]}),
            json!({"texts":["latest"]}),
        ];
        for (turn, result) in results.iter().enumerate() {
            cm.record(turn as u64, "same", result).unwrap();
            store
                .append(
                    "tool",
                    json!({"turn":turn,"tool_call_id":"same","result":result}),
                )
                .unwrap();
            history.push(Msg::tool_result("same", result.clone(), false));
        }
        assert_eq!(cm.reclaim(100), 1);
        assert!(cm.list()[1].pruned);
        assert!(cm
            .prune(&["t2".into(), "t4".into(), "t5".into()], None)
            .is_err());
        cm.prune(&["t3".into()], Some("old config".into())).unwrap();
        assert_eq!(cm.reclaim(usize::MAX), 1);
        assert_eq!(cm.reclaim(usize::MAX), 0);
        store
            .append("masking", json!({"pruned":cm.take_changes()}))
            .unwrap();
        let resumed = ContextManager::resume(store.kv(), &store.read_all().unwrap()).unwrap();
        assert_eq!(resumed.apply(&mut history), 3);
        assert_eq!(resumed.apply(&mut history), 0);
        let text = |index: usize| history[2 + index].to_value()["content"][0]["content"].clone();
        let marker = text(1).as_str().unwrap().to_string();
        assert!(
            marker.contains("fs.grep")
                && marker.contains("2 KiB")
                && marker.contains(r#"load("context/t1")"#),
            "{marker}"
        );
        assert!(text(3).as_str().unwrap().contains("old config"));
        assert!(text(3).as_str().unwrap().contains(r#"load("context/t3")"#));
        for i in [2, 4, 5, 6] {
            assert_eq!(text(i), results[i]);
        }
        assert_eq!(store.kv().get("context/t1").unwrap(), results[1]);
        assert_eq!(history[0].text_only(), "rules");
        assert_eq!(history[1].text_only(), "goal");
        assert_eq!(
            std::fs::read_dir(store.kv().dir()).unwrap().count(),
            results.len()
        );
    }

    #[test]
    fn older_failures_can_be_recalled_under_pressure() {
        let dir = tempfile::tempdir().unwrap();
        let cm = ContextManager::new(DiskKv::new(dir.path()));
        let failed =
            json!({"command_failure":"cargo check exited 101", "texts":["x".repeat(4096)]});
        cm.record(0, "failure", &failed).unwrap();
        for turn in 1..=KEEP_FAILURES {
            cm.record(turn as u64, "tiny", &json!({"texts":["ok"]}))
                .unwrap();
        }
        assert_eq!(cm.reclaim(1), 1);
        assert!(cm.list()[0]
            .replacement
            .as_ref()
            .unwrap()
            .contains("cargo check exited 101"));
        assert_eq!(cm.kv.get("context/t0").unwrap(), failed);
    }

    #[test]
    fn list_prune_and_restore_refs() {
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().to_owned();
        let cm = ContextManager::new(DiskKv::new(&dir));
        for turn in 0..5 {
            cm.record(
                turn,
                &format!("c{turn}"),
                &json!({"status": format!("turn {turn}"), "texts": ["x".repeat(1000)]}),
            )
            .unwrap();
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
        for turn in 0..5 {
            hist.push(Msg::tool_result(
                &format!("c{turn}"),
                json!({"big": "x".repeat(1000)}),
                false,
            ));
        }
        assert_eq!(cm.apply(&mut hist), 2);
        assert!(hist[2].content.iter().any(|b| matches!(b, Block::ToolResult { content, .. } if content.as_str().unwrap_or("").contains("load(\"context/t0\")"))));
        // prefix untouched
        assert_eq!(hist[0].text_only(), "s");
    }
}
