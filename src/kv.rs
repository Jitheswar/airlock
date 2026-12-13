//! Disk KV spill store and append-only session event log.
//! Context pruning reuses the durable tool results indexed by context.rs.

mod storage;
pub(crate) use storage::StatePath;
use cap_std::fs::Dir;
use std::sync::{Arc, OnceLock};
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

// A single KV item must fit alongside the script in the default 16 MiB isolate.
// Enforce this on read too, including externally replaced session files.
pub(crate) const MAX_ENTRY: usize = 8 * 1024 * 1024;

fn check_entry_size(bytes: usize) -> TResult<()> {
    if bytes > MAX_ENTRY {
        return Err(ToolError::new("resource_limit", "KV item exceeds 8 MiB. Use smaller chunks."));
    }
    Ok(())
}

pub const TEXT_TURN_CAP: usize = 8 * 1024;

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
    dir: StatePath,
    handle: Arc<OnceLock<Arc<Dir>>>,
}

impl DiskKv {
    pub fn new(session_dir: &Path) -> Self {
        Self::at(StatePath::standalone(session_dir.join("kv")))
    }
    fn at(dir: StatePath) -> Self { Self { dir, handle: Default::default() } }
    pub fn dir(&self) -> &Path { &self.dir.path }

    fn entry(&self, key: &str, create: bool) -> io::Result<StatePath> {
        // Open lazily so read-only sessions need no spill directory. All
        // clones subsequently refer to that directory even across a rename.
        let handle = match self.handle.get() {
            Some(handle) => handle,
            None => {
                let dir = self.dir.open_dir(create)?;
                self.handle.get_or_init(|| Arc::new(dir))
            }
        };
        Ok(StatePath::at(handle.clone(), self.dir().join(hex(key.as_bytes()))))
    }
    pub fn put(&self, key: &str, value: &Value) -> TResult<String> {
        let raw = serde_json::to_vec(value).map_err(|e| ToolError::new("kv", e.to_string()))?;
        self.put_bytes(key, &raw)
    }
    pub fn put_str(&self, key: &str, value: &str) -> TResult<String> {
        self.put_bytes(key, value.as_bytes())
    }
    pub fn put_bytes(&self, key: &str, bytes: &[u8]) -> TResult<String> {
        check_entry_size(bytes.len())?;
        self.entry(key, true).and_then(|entry| entry.write(bytes))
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
        let mut bytes = Vec::new();
        self.entry(key, false).and_then(|entry| entry.open(false))
            .and_then(|file| file.take(MAX_ENTRY as u64 + 1).read_to_end(&mut bytes)).map_err(|e| {
            let code = if e.kind() == io::ErrorKind::NotFound { "kv_not_found" } else { "kv" };
            ToolError::new(code, format!("read entry {key:?}: {e}")).with_detail("key", json!(key))
        })?;
        check_entry_size(bytes.len())?;
        Ok(bytes)
    }
    pub fn has(&self, key: &str) -> bool { self.entry(key, false).and_then(|entry| entry.open(false)).is_ok() }
}

pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    let existed = dir.exists();
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    ensure_private_dir(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        tmp.as_file().set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Append-only session event log.
#[derive(Clone)]
pub struct SessionStore {
    pub id: String,
    dir: PathBuf,
    handle: Arc<Dir>,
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

enum SessionMode { Open, Resume, Inspect }

impl SessionStore {
    pub fn open(root: &Path, id: &str) -> TResult<Self> {
        Self::load(root, id, SessionMode::Open)
    }
    pub fn resume(root: &Path, id: &str) -> TResult<Self> {
        Self::load(root, id, SessionMode::Resume)
    }
    /// Read a saved conversation without changing the workspace.
    pub fn history(root: &Path, id: &str) -> TResult<Vec<Event>> {
        Self::load(root, id, SessionMode::Inspect)?.read_all()
    }
    fn load(root: &Path, id: &str, mode: SessionMode) -> TResult<Self> {
        sanitize_id(id)?;
        let create = matches!(mode, SessionMode::Open);
        let dir = sessions_path(root).join(id);
        let handle = sessions_dir(root, create)
            .and_then(|base| {
                let handle = storage::directory(&base, id, create)?;
                if !matches!(mode, SessionMode::Inspect) { storage::ignore_sessions(&base)?; }
                Ok(handle)
            })
            .map_err(|e| {
                if !create && e.kind() == io::ErrorKind::NotFound {
                    ToolError::new("not_found", format!("no session {id:?}; use /sessions or airlock sessions"))
                } else { session_io(&dir, e) }
            })?;
        Ok(Self { id: id.into(), dir, handle: Arc::new(handle) })
    }
    pub fn create(root: &Path) -> TResult<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let base = sessions_path(root);
        let sessions = sessions_dir(root, true).map_err(|e| session_io(&base, e))?;
        storage::ignore_sessions(&sessions).map_err(|e| session_io(&base.join(".gitignore"), e))?;
        loop {
            let id = format!("s{}-{:08x}-{:016x}", now_ms(), std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
            let dir = base.join(&id);
            match storage::create_directory(&sessions, &id) {
                Ok(()) => {
                    let handle = storage::directory(&sessions, &id, false).map_err(|e| session_io(&dir, e))?;
                    return Ok(Self { id, dir, handle: Arc::new(handle) });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(session_io(&dir, e)),
            }
        }
    }
    pub(crate) fn file(&self, name: &str) -> StatePath {
        StatePath::at(self.handle.clone(), self.dir.join(name))
    }
    pub fn steering(&self) -> crate::steering::SteeringQueue {
        crate::steering::SteeringQueue::for_file(self.file("steering.jsonl"))
    }
    pub fn dir(&self) -> &Path { &self.dir }
    pub fn events_path(&self) -> PathBuf { self.dir.join("events.jsonl") }
    pub fn kv(&self) -> DiskKv { DiskKv::at(self.file("kv")) }

    pub fn lock_run(&self) -> TResult<RunLock> {
        self.lock("run.lock", false)
    }
    pub(crate) fn lock_jobs(&self, shared: bool) -> TResult<RunLock> {
        self.lock("jobs.lock", shared)
    }
    fn lock(&self, name: &str, shared: bool) -> TResult<RunLock> {
        let lock = self.file(name);
        let path = lock.path.as_path();
        let file = lock.open(true).map_err(|e| session_io(path, e))?;
        let result = if shared { file.try_lock_shared() } else { file.try_lock() };
        match result {
            Ok(()) => Ok(RunLock(file)),
            Err(fs::TryLockError::WouldBlock) => Err(ToolError::retry(
                "session_busy", format!("session {} is in use; wait or start a new session", self.id),
            )),
            Err(fs::TryLockError::Error(e)) => Err(session_io(path, e)),
        }
    }

    pub fn append(&self, kind: &str, mut data: Value) -> TResult<Event> {
        crate::security::scrub(&mut data);
        let path = self.events_path();
        let mut file = self.file("events.jsonl").open(true).map_err(|e| session_io(&path, e))?;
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
        let file = match self.file("events.jsonl").open(false) {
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

fn sessions_path(root: &Path) -> PathBuf { root.join(".airlock/sessions") }

fn sessions_dir(root: &Path, create: bool) -> io::Result<Dir> {
    let workspace = Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
    let state = storage::directory(&workspace, ".airlock", create)?;
    storage::directory(&state, "sessions", create)
}

fn session_io(path: &Path, error: io::Error) -> ToolError {
    ToolError::new("session", format!("{}: {error}", path.display()))
}

pub(crate) fn read_events(path: &Path, reader: impl Read) -> TResult<Vec<Event>> {
    use io::BufRead as _;
    let mut events = Vec::new();
    let mut buf = io::BufReader::new(reader);
    let mut line = String::new();
    let mut i = 0usize;
    loop {
        line.clear();
        let n = buf.read_line(&mut line).map_err(|e| session_io(path, e))?;
        if n == 0 { break; }
        i += 1;
        let has_newline = line.ends_with('\n');
        let trimmed = line.trim();
        if trimmed.is_empty() { continue; }
        match serde_json::from_str::<Event>(trimmed) {
            Ok(mut event) => {
                // Older sessions can predate credential filtering.
                crate::security::scrub(&mut event.data);
                events.push(event);
            }
            Err(_) if !has_newline => {
                // Tolerate an incomplete trailing write from an unexpected crash.
                break;
            }
            Err(e) => {
                return Err(ToolError::new("session", format!("{} line {} corrupt: {e}", path.display(), i)));
            }
        }
    }
    Ok(events)
}

fn log_tail(file: &mut fs::File) -> io::Result<(u64, u64, bool)> {
    let mut end = file.seek(SeekFrom::End(0))?;
    let mut window = 4096u64;
    let mut checked_torn_tail = false;
    loop {
        let start = end.saturating_sub(window);
        let mut tail = Vec::new();
        file.seek(SeekFrom::Start(start))?;
        file.read_to_end(&mut tail)?;
        tail.truncate((end - start) as usize);
        let terminated = tail.is_empty() || tail.ends_with(b"\n");
        if !terminated && !checked_torn_tail {
            if let Some(pos) = tail.iter().rposition(|b| *b == b'\n') {
                let frag = &tail[pos + 1..];
                if !frag.iter().all(u8::is_ascii_whitespace) && serde_json::from_slice::<Event>(frag).is_err() {
                    end = start + (pos as u64) + 1;
                    file.set_len(end)?;
                    window = 4096;
                    checked_torn_tail = true;
                    continue;
                }
                checked_torn_tail = true;
            } else if start == 0 {
                if !tail.iter().all(u8::is_ascii_whitespace) && serde_json::from_slice::<Event>(&tail).is_err() {
                    file.set_len(0)?;
                    return Ok((0, 0, true));
                }
                checked_torn_tail = true;
            }
        }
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
    let base = sessions_path(root);
    let dir = match sessions_dir(root, false) {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(session_io(&base, e)),
    };
    let mut sessions = Vec::new();
    for entry in dir.entries().map_err(|e| session_io(&base, e))? {
        let entry = entry.map_err(|e| session_io(&base, e))?;
        let Ok(id) = entry.file_name().into_string() else { continue };
        if sanitize_id(&id).is_err() || !entry.file_type().map_err(|e| session_io(&base, e))?.is_dir() {
            continue;
        }
        let session = storage::directory(&dir, &id, false).map_err(|e| session_io(&base.join(&id), e))?;
        let (has_events, modified) = match session.symlink_metadata("events.jsonl") {
            Ok(meta) if meta.is_file() => (meta.len() > 0, meta.modified()),
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => (false, entry.metadata().and_then(|m| m.modified())),
            Err(e) => return Err(session_io(&base.join(&id), e)),
        };
        sessions.push((has_events, modified.map(|v| v.into_std()).unwrap_or(UNIX_EPOCH), id));
    }
    sessions.sort_unstable_by(|a, b| b.cmp(a));
    Ok(sessions.into_iter().map(|(_, _, id)| id).collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    pub id: String,
    pub messages: usize,
    pub events: usize,
    pub preview: Option<String>,
}

impl SessionSummary {
    pub fn label(&self, current: bool) -> String {
        let mut parts = Vec::new();
        if current {
            parts.push("current".to_owned());
        }
        if self.messages > 0 {
            let unit = if self.messages == 1 { "msg" } else { "msgs" };
            parts.push(format!("{} {unit}", self.messages));
        } else if self.events > 0 {
            let unit = if self.events == 1 { "event" } else { "events" };
            parts.push(format!("{} {unit}", self.events));
        } else {
            parts.push("(empty)".to_owned());
        }
        if let Some(preview) = &self.preview {
            parts.push(preview.clone());
        }
        parts.join(" · ")
    }
}

fn compact_preview(raw: &str, max_chars: usize) -> Option<String> {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let count = collapsed.chars().count();
    if count <= max_chars {
        Some(collapsed)
    } else {
        let truncated: String = collapsed.chars().take(max_chars.saturating_sub(1)).collect();
        Some(format!("{}…", truncated.trim_end()))
    }
}

/// Read-only summary of a saved session for pickers and listings.
pub fn session_summary(root: &Path, id: &str) -> SessionSummary {
    let events = SessionStore::history(root, id).unwrap_or_default();
    let mut messages = 0usize;
    let mut preview = None;
    for ev in &events {
        match ev.kind.as_str() {
            "user" => {
                if let Some(text) = ev.data["text"].as_str().filter(|t| !t.trim().is_empty()) {
                    messages += 1;
                    if preview.is_none() {
                        preview = compact_preview(text, 56);
                    }
                }
            }
            "goal_start" => {
                if let Some(obj) = ev.data["objective"].as_str().filter(|t| !t.trim().is_empty()) {
                    messages += 1;
                    if preview.is_none() {
                        preview = compact_preview(obj, 56);
                    }
                }
            }
            "assistant"
                if crate::ir::Msg::from_value(&ev.data["msg"])
                    .is_some_and(|m| !m.text_only().trim().is_empty()) =>
            {
                messages += 1;
            }
            _ => {}
        }
    }
    SessionSummary {
        id: id.to_owned(),
        messages,
        events: events.len(),
        preview,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simultaneous_first_opens_share_the_same_inbox() {
        const WRITERS: usize = 8;
        let root = tempfile::tempdir().unwrap();
        let sessions: Vec<_> = (0..24).map(|_| SessionStore::create(root.path()).unwrap()).collect();
        let start = std::sync::Barrier::new(WRITERS);
        std::thread::scope(|scope| {
            let mut writers = Vec::new();
            for writer in 0..WRITERS {
                let (sessions, start) = (&sessions, &start);
                writers.push(scope.spawn(move || {
                    sessions.iter().map(|session| {
                        start.wait();
                        session.steering().submit_text(writer.to_string())
                    }).collect::<Vec<_>>()
                }));
            }
            for writer in writers {
                for result in writer.join().unwrap() { result.unwrap(); }
            }
        });
        for session in sessions {
            let mut notes: Vec<_> = session.steering().drain().unwrap().into_iter().map(|n| n.text).collect();
            notes.sort();
            assert_eq!(notes, (0..WRITERS).map(|i| i.to_string()).collect::<Vec<_>>());
        }
    }

    #[test]
    fn resuming_a_legacy_session_adds_only_a_missing_ignore_rule() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let base = sessions_path(root);
        fs::create_dir_all(base.join("legacy")).unwrap();
        let ignore = base.join(".gitignore");
        assert!(SessionStore::history(root, "legacy").unwrap().is_empty());
        assert!(SessionStore::resume(root, "unknown").is_err());
        assert_eq!(list_sessions(root).unwrap(), ["legacy"]);
        assert!(!ignore.exists());
        SessionStore::resume(root, "legacy").unwrap();
        assert_eq!(fs::read(&ignore).unwrap(), b"*\n");
        fs::write(&ignore, "*\n# custom\n").unwrap();
        SessionStore::open(root, "other").unwrap();
        SessionStore::create(root).unwrap();
        assert_eq!(fs::read(&ignore).unwrap(), b"*\n# custom\n");
    }

    #[cfg(unix)]
    #[test]
    fn session_files_are_private_and_do_not_follow_links() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let store = SessionStore::create(root).unwrap();
        store.append("user", json!({"text":"hello"})).unwrap();
        store.steering().submit_text("note").unwrap();
        drop(store.lock_run().unwrap());
        let private = |path: &Path| assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
        private(&root.join(".airlock"));
        private(&root.join(".airlock/sessions"));
        private(&root.join(".airlock/sessions/.gitignore"));
        private(store.dir());
        let target = root.join("outside");
        fs::write(&target, b"").unwrap();
        for name in ["events.jsonl", "run.lock", "steering.jsonl"] {
            let file = store.dir().join(name);
            private(&file);
            fs::remove_file(&file).unwrap();
            symlink(&target, &file).unwrap();
        }
        assert!(store.read_all().is_err());
        assert!(store.append("user", json!({"text":"no"})).is_err());
        assert!(store.steering().submit_text("no").is_err());
        assert!(store.steering().drain().is_err());
        assert!(store.lock_run().is_err());
        fs::remove_file(store.events_path()).unwrap();
        fs::hard_link(&target, store.events_path()).unwrap();
        assert!(store.append("user", json!({"text":"no"})).is_err());
        assert!(fs::read(&target).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn renaming_the_session_cannot_redirect_writes() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path();
        let original = SessionStore::open(workspace, "original").unwrap();
        let renamed = workspace.join(".airlock/sessions/renamed");
        let other = workspace.join("other");
        fs::create_dir(&other).unwrap();
        fs::rename(original.dir(), &renamed).unwrap();
        symlink(&other, original.dir()).unwrap();
        assert!(SessionStore::open(workspace, "original").is_err());
        original.append("user", json!({"text":"first"})).unwrap();
        original.steering().submit_text("second").unwrap();
        let resumed = SessionStore::resume(workspace, "renamed").unwrap();
        assert_eq!(resumed.read_all().unwrap()[0].data["text"], "first");
        assert_eq!(resumed.steering().drain().unwrap()[0].text, "second");
        let _lock = original.lock_run().unwrap();
        assert_eq!(resumed.lock_run().unwrap_err().code, "session_busy");
        assert_eq!(fs::read_dir(&other).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn spill_files_and_read_hashes_stay_under_the_original_session() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path();
        let session = SessionStore::open(workspace, "one").unwrap();
        let moved = workspace.join(".airlock/sessions/moved");
        let outside = workspace.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(workspace.join("example"), "read me").unwrap();
        fs::rename(session.dir(), &moved).unwrap();
        symlink(&outside, session.dir()).unwrap();

        let broker = crate::tools::Broker::new(workspace.into(), crate::deny_approver());
        broker.attach_session(&session).unwrap();
        broker.call("fs", "read", &json!({"path":"example"})).unwrap();
        let ledger = moved.join("read-hashes.json");
        assert_eq!(fs::metadata(&ledger).unwrap().permissions().mode() & 0o777, 0o600);

        let kv = session.kv();
        assert!(!kv.has("key"));
        kv.put_str("key", "first").unwrap();
        let saved = moved.join("kv").join(content_hash(b"key"));
        assert_eq!(fs::metadata(&saved).unwrap().permissions().mode() & 0o777, 0o600);
        fs::rename(moved.join("kv"), moved.join("saved")).unwrap();
        symlink(&outside, moved.join("kv")).unwrap();
        kv.put_str("key", "second").unwrap();
        assert_eq!(kv.get_str("key").unwrap(), "second");
        assert!(session.kv().put_str("key", "third").is_err());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn linked_context_and_read_hashes_cannot_supply_data() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let session = SessionStore::create(root.path()).unwrap();
        let other = root.path().join("outside");
        fs::write(&other, "{}").unwrap();
        symlink(&other, session.dir().join("read-hashes.json")).unwrap();
        let broker = crate::tools::Broker::new(root.path().into(), crate::deny_approver());
        assert_eq!(broker.attach_session(&session).unwrap_err().code, "read_ledger");
        let kv = session.kv();
        fs::create_dir(kv.dir()).unwrap();
        symlink(&other, kv.dir().join(content_hash(b"key"))).unwrap();
        assert!(!kv.has("key"));
        assert!(kv.get_str("key").is_err());
        assert_eq!(fs::read_to_string(&other).unwrap(), "{}");
    }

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
    fn session_id_sanitized() {
        assert!(sanitize_id("../evil").is_err());
        assert!(sanitize_id("s1-ok").is_ok());
    }

    #[test]
    fn torn_trailing_event_line_recovers_on_read_and_append() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::open(dir.path(), "torn").unwrap();
        store.append("user", json!({"text": "first"})).unwrap();
        {
            use std::io::Write as _;
            let mut f = fs::OpenOptions::new().append(true).open(store.events_path()).unwrap();
            f.write_all(br#"{"seq":1,"ts_ms":1,"kind":"user","data":{"text":"unfin"#).unwrap();
        }
        let read = store.read_all().unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].data["text"], "first");
        let appended = store.append("user", json!({"text": "second"})).unwrap();
        assert_eq!(appended.seq, 1);
        let after = store.read_all().unwrap();
        assert_eq!(after.len(), 2);
        assert_eq!(after[1].data["text"], "second");

        // A corrupt line with a trailing newline is still rejected as corrupt.
        {
            use std::io::Write as _;
            let mut f = fs::OpenOptions::new().append(true).open(store.events_path()).unwrap();
            writeln!(f, "{{bad json").unwrap();
        }
        assert!(store.read_all().is_err());
    }
}
