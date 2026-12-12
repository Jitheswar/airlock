//! Live mid-turn steering: notes queue without cancelling in-flight tools or
//! rolling back mutations, and are injected cleanly at the next turn boundary.
//! A file-backed queue lets a CLI/daemon client push into a run in another
//! process; an in-memory queue serves unit tests and embedded runs.

use crate::error::{TResult, ToolError};
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead as _, Seek as _, SeekFrom, Write as _};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteeringNote {
    pub text: String,
    /// Background task ids the user allows to keep running while the agent
    /// waits on a clarification.
    #[serde(default)]
    pub allow_background: Vec<String>,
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
    file: Option<crate::kv::StatePath>,
}

#[derive(Clone, Default)]
pub struct SteeringQueue { inner: Arc<Inner> }

impl SteeringQueue {
    pub fn in_memory() -> Self { Self::default() }
    pub fn file_backed(path: PathBuf) -> Self {
        Self::for_file(crate::kv::StatePath::standalone(path))
    }
    pub(crate) fn for_file(file: crate::kv::StatePath) -> Self {
        Self { inner: Arc::new(Inner { file: Some(file), ..Inner::default() }) }
    }
    fn inbox(&self) -> TResult<Option<std::fs::File>> {
        let Some(inbox) = self.inner.file.as_ref() else { return Ok(None); };
        let file = inbox.open(true).map_err(inbox_io)?;
        file.lock().map_err(inbox_io)?;
        Ok(Some(file))
    }

    pub fn submit(&self, mut note: SteeringNote) -> TResult<()> {
        crate::security::clean(&mut note.text);
        note.allow_background.iter_mut().for_each(crate::security::clean);
        if note.text.trim().is_empty() {
            return Err(ToolError::new("validation", "steering note must be non-empty"));
        }
        if note.text.len() > 64 * 1024 {
            return Err(ToolError::new("validation", "steering note exceeds 64 KiB"));
        }
        if let Some(mut file) = self.inbox()? {
            let end = file.seek(SeekFrom::End(0)).map_err(inbox_io)?;
            let mut line = serde_json::to_vec(&note).map_err(|e| ToolError::new("steering", e.to_string()))?;
            line.push(b'\n');
            if let Err(e) = file.write_all(&line) {
                file.set_len(end).map_err(|rollback| ToolError::new("steering", format!("append failed ({e}) and rollback failed ({rollback})")))?;
                return Err(inbox_io(e));
            }
        } else {
            self.inner.mem.lock().unwrap().push(note);
        }
        Ok(())
    }

    pub fn submit_text(&self, text: impl Into<String>) -> TResult<()> {
        self.submit(SteeringNote { text: text.into(), allow_background: Vec::new() })
    }

    pub fn drain(&self) -> TResult<Vec<SteeringNote>> {
        self.drain_with(|_| Ok(()))
    }

    pub fn drain_with(&self, f: impl FnOnce(&[SteeringNote]) -> TResult<()>) -> TResult<Vec<SteeringNote>> {
        if let Some(mut file) = self.inbox()? {
            let notes = read_notes(&mut file)?;
            if !notes.is_empty() {
                f(&notes)?;
                file.set_len(0).map_err(inbox_io)?;
            }
            Ok(notes)
        } else {
            let mut mem = self.inner.mem.lock().unwrap();
            if !mem.is_empty() {
                f(&mem)?;
            }
            Ok(std::mem::take(&mut *mem))
        }
    }

    // Idle cache checks must never create, drain or lock a session inbox.
    // On an unreadable inbox, skip the background request.
    pub(crate) fn has_pending(&self) -> bool {
        let Some(path) = &self.inner.file else {
            return !self.inner.mem.lock().unwrap().is_empty();
        };
        match path.open(false) {
            Ok(file) => file.metadata().map_or(true, |m| m.len() != 0),
            Err(e) => e.kind() != io::ErrorKind::NotFound,
        }
    }

    pub fn pending(&self) -> TResult<usize> {
        if let Some(mut file) = self.inbox()? {
            Ok(read_notes(&mut file)?.len())
        } else {
            Ok(self.inner.mem.lock().unwrap().len())
        }
    }
}

fn inbox_io(e: io::Error) -> ToolError {
    ToolError::new("steering", format!("steering inbox: {e}"))
}

fn read_notes(file: &mut std::fs::File) -> TResult<Vec<SteeringNote>> {
    file.seek(SeekFrom::Start(0)).map_err(inbox_io)?;
    let mut reader = io::BufReader::new(file);
    let mut notes = Vec::new();
    let mut line = String::new();
    let mut idx = 0usize;
    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(inbox_io)?;
        if n == 0 {
            break;
        }
        idx += 1;
        let has_newline = line.ends_with('\n');
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<SteeringNote>(trimmed) {
            Ok(mut note) => {
                crate::security::clean(&mut note.text);
                note.allow_background.iter_mut().for_each(crate::security::clean);
                notes.push(note);
            }
            Err(_) if !has_newline => break,
            Err(e) => {
                return Err(ToolError::new("steering", format!("inbox record {idx} is invalid: {e}")));
            }
        }
    }
    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn queue_drains_without_cancelling_any_work() {
        let q = SteeringQueue::in_memory();
        q.submit_text("focus on the parser").unwrap();
        q.submit_text("skip tests for now").unwrap();
        assert_eq!(q.pending().unwrap(), 2);
        let n = q.drain().unwrap();
        assert_eq!(n.len(), 2);
        assert_eq!(n[0].text, "focus on the parser");
        assert_eq!(q.pending().unwrap(), 0);
    }

    #[test]
    fn file_backed_queue_crosses_process_boundaries() {
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().to_owned();
        let path = dir.join("steer.jsonl");
        let a = SteeringQueue::file_backed(path.clone());
        let b = SteeringQueue::file_backed(path);
        // "another process" submits while the run is in flight
        b.submit_text("from daemon").unwrap();
        assert_eq!(a.pending().unwrap(), 1);
        let msgs = a.drain().unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].text, "from daemon");
        assert_eq!(a.pending().unwrap(), 0);
    }

    #[test]
    fn drain_with_preserves_notes_when_callback_fails() {
        let dir = tempfile::tempdir().unwrap();
        let q = SteeringQueue::file_backed(dir.path().join("steer.jsonl"));
        q.submit_text("keep me").unwrap();
        let err = q.drain_with(|_| Err(ToolError::new("io", "disk full"))).unwrap_err();
        assert_eq!(err.code, "io");
        assert_eq!(q.pending().unwrap(), 1);
        let drained = q.drain_with(|_| Ok(())).unwrap();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].text, "keep me");
        assert_eq!(q.pending().unwrap(), 0);
    }
}
