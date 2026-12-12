use crate::kv::SessionStore;
use crate::{TResult, ToolError};
use serde_json::json;
use std::fs;
use std::io::{self, Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

pub(crate) fn next_turn(events: &[crate::kv::Event]) -> u64 {
    events
        .iter()
        .filter(|e| matches!(e.kind.as_str(), "snapshot" | "tool"))
        .filter_map(|e| e.data["turn"].as_u64())
        .max()
        .map_or_else(
            || events.iter().filter(|e| e.kind == "tool").count() as u64,
            |turn| turn.saturating_add(1),
        )
}

/// Shared by a single exec, including its subagent and any background work.
/// Never stage a repository for a read-only script or a rejected approval.
pub(crate) struct Checkpoint {
    pub store: SessionStore,
    turn: Option<u64>,
    saved: OnceLock<TResult<Option<u64>>>,
}

impl Checkpoint {
    pub fn new(store: &SessionStore, turn: Option<u64>) -> Self {
        Self {
            store: store.clone(),
            turn,
            saved: OnceLock::new(),
        }
    }

    pub fn save(&self, root: &Path) -> TResult<()> {
        self.saved
            .get_or_init(|| {
                let turn = match self.turn {
                    Some(turn) => turn,
                    None => next_turn(&self.store.read_all()?),
                };
                Ok(git_snapshot(root, &self.store, turn)?.map(|_| turn))
            })
            .clone()
            .map(drop)
    }

    pub fn saved_turn(&self) -> Option<u64> {
        self.saved
            .get()
            .and_then(|result| result.as_ref().ok())
            .copied()
            .flatten()
    }
}

struct Repository {
    top: PathBuf,
    scope: Vec<u8>,
}

pub(crate) fn git(root: &Path) -> Command {
    let mut command = crate::security::child_command("git");
    command
        .current_dir(root)
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
        ])
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE");
    command
}

fn git_output(command: &mut Command) -> TResult<Vec<u8>> {
    let output = command
        .output()
        .map_err(|e| ToolError::new("git", format!("{command:?}: {e}")))?;
    if !output.status.success() {
        return Err(ToolError::new(
            "git",
            format!(
                "{command:?}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    Ok(output.stdout)
}

impl Repository {
    fn find(root: &Path) -> TResult<Option<Self>> {
        let root = root
            .canonicalize()
            .map_err(|e| ToolError::new("git", format!("{}: {e}", root.display())))?;
        if !root.ancestors().any(|path| path.join(".git").exists()) {
            return Ok(None);
        }
        let result = git(&root)
            .args(["rev-parse", "--show-prefix"])
            .output()
            .map_err(|e| ToolError::new("git", format!("could not locate Git workspace: {e}")))?;
        if !result.status.success() {
            let error = String::from_utf8_lossy(&result.stderr);
            if error.contains("not a git repository") {
                return Ok(None);
            }
            return Err(ToolError::new("git", error.trim()));
        }
        let scope = result.stdout.strip_suffix(b"\n").unwrap_or(&result.stdout);
        let scope = scope.strip_suffix(b"\r").unwrap_or(scope).to_vec();
        let count = scope.iter().filter(|c| **c == b'/').count();
        let top = root
            .ancestors()
            .nth(count)
            .ok_or_else(|| ToolError::new("git", "invalid workspace prefix"))?;
        Ok(Some(Self {
            top: top.to_path_buf(),
            scope,
        }))
    }

    fn index(&self, path: &Path) -> Command {
        let mut command = git(&self.top);
        command.env("GIT_INDEX_FILE", path);
        command
    }

    fn keep(&self, path: &[u8]) -> bool {
        path.strip_prefix(self.scope.as_slice())
            .is_some_and(|rest| {
                !rest.split(|b| *b == b'/').any(|name| {
                    crate::workspace::protected(std::ffi::OsStr::new(
                        String::from_utf8_lossy(name).as_ref(),
                    ))
                })
            })
    }

    fn restrict_index(&self, index: &Path) -> TResult<()> {
        let files = git_output(self.index(index).args(["ls-files", "-z"]))?;
        let mut remove = files
            .split(|b| *b == 0)
            .filter(|p| !p.is_empty() && !self.keep(p))
            .peekable();
        if remove.peek().is_none() {
            return Ok(());
        }
        let mut input = tempfile::tempfile().map_err(scratch_error)?;
        for path in remove {
            input
                .write_all(path)
                .and_then(|()| input.write_all(&[0]))
                .map_err(scratch_error)?;
        }
        input.rewind().map_err(scratch_error)?;
        git_output(
            self.index(index)
                .args(["update-index", "--force-remove", "-z", "--stdin"])
                .stdin(input),
        )?;
        Ok(())
    }

    fn stage_workspace(&self, root: &Path, index: &Path) -> TResult<()> {
        let source = git_output(git(&self.top).args([
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "index",
        ]))?;
        let source = index_path(source);
        match fs::copy(source, index) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(scratch_error(e)),
        }
        self.restrict_index(index)?;
        let mut command = git(root);
        command
            .env("GIT_INDEX_FILE", index)
            .args(["add", "--all", "--", "."])
            .args(crate::workspace::git_exclusions());
        git_output(&mut command)?;
        Ok(())
    }
}

fn index_path(mut output: Vec<u8>) -> PathBuf {
    if output.last() == Some(&b'\n') {
        output.pop();
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        std::ffi::OsString::from_vec(output).into()
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(&output).trim_end_matches('\r'))
    }
}

fn scratch_error(e: io::Error) -> ToolError {
    ToolError::new("git", format!("snapshot scratch space: {e}"))
}

pub fn git_snapshot(root: &Path, store: &SessionStore, turn: u64) -> TResult<Option<String>> {
    let Some(repo) = Repository::find(root)? else {
        return Ok(None);
    };
    let scratch = tempfile::tempdir().map_err(scratch_error)?;
    let index = scratch.path().join("index");
    repo.stage_workspace(root, &index)?;
    let tree = git_output(repo.index(&index).arg("write-tree"))?;
    let tree = String::from_utf8_lossy(&tree).trim().to_owned();
    let reference = format!("refs/airlock/snapshots/{}/{turn}", store.id);
    git_output(git(&repo.top).args(["update-ref", &reference, &tree]))?;
    store.append("snapshot", json!({"turn": turn, "tree": tree}))?;
    Ok(Some(tree))
}

pub fn git_rewind(root: &Path, store: &SessionStore, turn: u64) -> TResult<String> {
    let _run = store.lock_run()?;
    let _jobs = store.lock_jobs(false)?;
    let tree = store
        .snapshots()?
        .remove(&turn)
        .ok_or_else(|| ToolError::new("not_found", format!("no snapshot for turn {turn}")))?;
    if !matches!(tree.len(), 40 | 64) || !tree.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ToolError::new("git", "invalid snapshot tree hash"));
    }
    let repo = Repository::find(root)?
        .ok_or_else(|| ToolError::new("git", "workspace is not a Git repository"))?;
    let scratch = tempfile::tempdir().map_err(scratch_error)?;
    let current = scratch.path().join("current");
    let target = scratch.path().join("target");
    repo.stage_workspace(root, &current)?;
    git_output(repo.index(&target).args(["read-tree", &tree]))?;
    repo.restrict_index(&target)?;
    let filtered = git_output(repo.index(&target).arg("write-tree"))?;
    git_output(repo.index(&current).args([
        "read-tree",
        "--reset",
        "-u",
        String::from_utf8_lossy(&filtered).trim(),
    ]))?;
    Ok(tree)
}
