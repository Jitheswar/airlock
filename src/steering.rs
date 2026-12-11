//! Live mid-turn steering: notes queue without cancelling in-flight tools or
//! rolling back mutations, and are injected cleanly at the next turn boundary.
//! A file-backed queue lets a CLI/daemon client push into a run in another
//! process; an in-memory queue serves unit tests and embedded runs.

use crate::error::{TResult, ToolError};
use crate::ir::Msg;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteeringNote {
    pub text: String,
    /// Background task ids the user allows to keep running while the agent
    /// waits on a clarification.
    #[serde(default)]
    pub allow_background: Vec<String>,
}

impl SteeringNote {
    pub fn new(text: impl Into<String>) -> Self {
        Self { text: text.into(), allow_background: Vec::new() }
    }
    pub fn with_background(text: impl Into<String>, allow: &[&str]) -> Self {
        Self { text: text.into(), allow_background: allow.iter().map(|s| s.to_string()).collect() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClarificationRequest {
    pub question: String,
    /// Non-blocking: these background tasks may keep running while awaiting.
    #[serde(default)]
    pub background: Vec<String>,
}

#[derive(Default)]
struct Inner {
    mem: Mutex<Vec<SteeringNote>>,
    clarifications: Mutex<Vec<ClarificationRequest>>,
    file: Option<PathBuf>,
}

#[derive(Clone, Default)]
pub struct SteeringQueue { inner: Arc<Inner> }

impl SteeringQueue {
    pub fn in_memory() -> Self { Self::default() }
    pub fn file_backed(path: PathBuf) -> Self {
        Self { inner: Arc::new(Inner { file: Some(path), ..Inner::default() }) }
    }
    pub fn path(&self) -> Option<&Path> { self.inner.file.as_deref() }

    /// Queue a note. Returns immediately; nothing in-flight is cancelled.
    pub fn submit(&self, note: SteeringNote) -> TResult<()> {
        if let Some(path) = &self.inner.file {
            if let Some(parent) = path.parent() { std::fs::create_dir_all(parent).ok(); }
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)
                .map_err(|e| ToolError::new("io", format!("steering inbox: {e}")))?;
            let line = serde_json::to_string(&note).unwrap_or_else(|_| "{}".into());
            writeln!(f, "{line}").map_err(|e| ToolError::new("io", format!("steering inbox: {e}")))?;
        } else {
            self.inner.mem.lock().unwrap().push(note);
        }
        Ok(())
    }
    pub fn submit_text(&self, text: impl Into<String>) -> TResult<()> { self.submit(SteeringNote::new(text)) }

    pub fn request_clarification(&self, req: ClarificationRequest) {
        self.inner.clarifications.lock().unwrap().push(req);
    }
    pub fn clarification(&self) -> Option<ClarificationRequest> {
        self.inner.clarifications.lock().unwrap().first().cloned()
    }
    pub fn clear_clarification(&self) { self.inner.clarifications.lock().unwrap().clear(); }

    /// Drain all pending notes (memory + cross-process file).
    pub fn drain(&self) -> Vec<SteeringNote> {
        let mut out = std::mem::take(&mut *self.inner.mem.lock().unwrap());
        if let Some(path) = &self.inner.file {
            if let Ok(text) = std::fs::read_to_string(path) {
                for line in text.lines() {
                    if let Ok(note) = serde_json::from_str::<SteeringNote>(line) { out.push(note); }
                }
            }
            let _ = std::fs::write(path, "");
        }
        out
    }
    pub fn len(&self) -> usize {
        self.inner.mem.lock().unwrap().len() + self.inner.file.as_deref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|s| s.lines().count()).unwrap_or(0)
    }
    pub fn is_empty(&self) -> bool { self.len() == 0 }

    /// Inject queued notes as clean user messages at the turn boundary.
    pub fn inject_messages(&self) -> Vec<Msg> {
        self.drain().into_iter()
            .map(|n| Msg::user(&format!("[steering] {}", n.text)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn queue_drains_without_cancelling_any_work() {
        let q = SteeringQueue::in_memory();
        q.submit_text("focus on the parser").unwrap();
        q.submit_text("skip tests for now").unwrap();
        assert_eq!(q.len(), 2);
        let n = q.drain();
        assert_eq!(n.len(), 2);
        assert_eq!(n[0].text, "focus on the parser");
        assert!(q.is_empty());
        let msgs = q.inject_messages();
        assert!(msgs.is_empty());
    }

    #[test]
    fn file_backed_queue_crosses_process_boundaries() {
        let dir = std::env::temp_dir().join(format!("airlock-steer-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("steer.jsonl");
        let a = SteeringQueue::file_backed(path.clone());
        let b = SteeringQueue::file_backed(path);
        // "another process" submits while the run is in flight
        b.submit_text("from daemon").unwrap();
        assert_eq!(a.len(), 1);
        let msgs = a.inject_messages();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].text_only(), "[steering] from daemon");
        assert_eq!(a.len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clarification_lists_allowed_background_tasks() {
        let q = SteeringQueue::in_memory();
        q.request_clarification(ClarificationRequest { question: "which database?".into(), background: vec!["build".into()] });
        let c = q.clarification().unwrap();
        assert_eq!(c.question, "which database?");
        assert_eq!(c.background, vec!["build"]);
    }
}
