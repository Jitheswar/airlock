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
    file: Option<PathBuf>,
}

#[derive(Clone, Default)]
pub struct SteeringQueue { inner: Arc<Inner> }

impl SteeringQueue {
    pub fn in_memory() -> Self { Self::default() }
    pub fn file_backed(path: PathBuf) -> Self {
        Self { inner: Arc::new(Inner { file: Some(path), ..Inner::default() }) }
    }
    fn inbox(&self) -> TResult<Option<std::fs::File>> {
        let Some(path) = self.inner.file.as_ref() else { return Ok(None); };
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(inbox_io)?;
        }
        let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(path).map_err(inbox_io)?;
        file.lock().map_err(inbox_io)?;
        Ok(Some(file))
    }

    pub fn submit(&self, note: SteeringNote) -> TResult<()> {
        if note.text.trim().is_empty() {
            return Err(ToolError::new("validation", "steering note must be non-empty"));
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
        if let Some(file) = self.inbox()? {
            let notes = read_notes(&file)?;
            if !notes.is_empty() { file.set_len(0).map_err(inbox_io)?; }
            Ok(notes)
        } else {
            Ok(std::mem::take(&mut *self.inner.mem.lock().unwrap()))
        }
    }

    pub fn pending(&self) -> TResult<usize> {
        if let Some(file) = self.inbox()? {
            Ok(read_notes(&file)?.len())
        } else {
            Ok(self.inner.mem.lock().unwrap().len())
        }
    }
}

fn inbox_io(e: io::Error) -> ToolError {
    ToolError::new("steering", format!("steering inbox: {e}"))
}

fn read_notes(file: &std::fs::File) -> TResult<Vec<SteeringNote>> {
    io::BufReader::new(file).lines().enumerate().map(|(i, line)| {
        serde_json::from_str(&line.map_err(inbox_io)?)
            .map_err(|e| ToolError::new("steering", format!("inbox record {} is invalid: {e}", i + 1)))
    }).collect()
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
        let dir = std::env::temp_dir().join(format!("airlock-steer-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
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
        let _ = std::fs::remove_dir_all(&dir);
    }

}
