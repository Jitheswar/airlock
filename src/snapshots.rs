use crate::kv::SessionStore;
use crate::{TResult, ToolError};
use serde_json::json;
use std::io::{self, Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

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
    saved: Mutex<Option<Option<u64>>>,
}

impl Checkpoint {
    pub fn new(store: &SessionStore, turn: Option<u64>) -> Self {
        Self {
            store: store.clone(),
            turn,
            saved: Mutex::new(None),
        }
    }

    pub fn save(
        &self,
        root: &Path,
        deadline: Option<Instant>,
        cancel: &crate::CancellationToken,
    ) -> TResult<()> {
        let mut guard = self.saved.lock().unwrap();
        if guard.is_some() {
            return Ok(());
        }
        let turn = match self.turn {
            Some(turn) => turn,
            None => next_turn(&self.store.read_all()?),
        };
        let tree = git_snapshot_with(root, &self.store, turn, deadline, cancel)?;
        *guard = Some(tree.map(|_| turn));
        Ok(())
    }

    pub fn saved_turn(&self) -> Option<u64> {
        self.saved.lock().unwrap().flatten()
    }
}

struct Repository {
    top: PathBuf,
    scope: Vec<u8>,
    empty_tree: String,
    filters: Vec<(String, String)>,
}

pub(crate) fn git(root: &Path) -> Command {
    let mut command = crate::security::child_command("git");
    command
        .current_dir(root)
        .stdin(Stdio::null())
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env_remove("GIT_CONFIG")
        .env_remove("GIT_EXEC_PATH")
        .env_remove("GIT_ATTR_SOURCE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .args([
            "-c",
            if cfg!(windows) {
                "core.hooksPath=NUL"
            } else {
                "core.hooksPath=/dev/null"
            },
            "-c",
            "core.fsmonitor=false",
        ])
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE");
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name.starts_with("GIT_CONFIG_KEY_") || name.starts_with("GIT_CONFIG_VALUE_") {
            command.env_remove(key);
        }
    }
    command
}

/// Apply key/value Git config overrides safely via `GIT_CONFIG_COUNT`.
/// Unlike `-c key=value`, this handles `=` inside filter subsection names.
pub(crate) fn apply_git_config(command: &mut Command, overrides: &[(String, String)]) {
    if overrides.is_empty() {
        return;
    }
    command.env("GIT_CONFIG_COUNT", overrides.len().to_string());
    for (index, (key, value)) in overrides.iter().enumerate() {
        command.env(format!("GIT_CONFIG_KEY_{index}"), key);
        command.env(format!("GIT_CONFIG_VALUE_{index}"), value);
    }
}

// Even with an empty attribute source, Git honors info/attributes.
// Inspect names only, never credential values, and disable external filters.
pub(crate) fn disabled_filters_with(
    root: &Path,
    deadline: Option<Instant>,
    cancel: &crate::CancellationToken,
) -> TResult<Vec<(String, String)>> {
    let mut cmd = git(root);
    cmd.args(["config", "--name-only", "--null", "--list"]);
    let names = git_output_with(cmd, deadline, cancel)?;
    let mut overrides = Vec::new();
    for name in names
        .split(|b| *b == 0)
        .filter(|n| n.starts_with(b"filter."))
    {
        let name = std::str::from_utf8(name)
            .map_err(|_| ToolError::new("git", "Invalid Git filter name."))?;
        let value = match name.rsplit('.').next() {
            Some("process" | "smudge" | "clean") => "",
            Some("required") => "false",
            _ => continue,
        };
        overrides.push((name.to_owned(), value.to_owned()));
    }
    Ok(overrides)
}

fn git_timeout(deadline: Option<Instant>) -> TResult<Duration> {
    let base = Duration::from_secs(60);
    match deadline {
        Some(end) => {
            let rem = end.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(ToolError::new(
                    "deadline",
                    "prompt deadline reached before running Git",
                ));
            }
            Ok(base.min(rem))
        }
        None => Ok(base),
    }
}

fn git_output_with(
    command: Command,
    deadline: Option<Instant>,
    cancel: &crate::CancellationToken,
) -> TResult<Vec<u8>> {
    let timeout = git_timeout(deadline)?;
    let out = crate::process::run_raw(command, timeout, 16 * 1024 * 1024, cancel).map_err(|e| {
        match e.kind() {
            io::ErrorKind::FileTooLarge => crate::process::output_error(),
            io::ErrorKind::Interrupted => ToolError::cancelled(),
            _ => ToolError::new("git", format!("Could not run Git: {e}")),
        }
    })?;
    if out.timed_out {
        return Err(ToolError::new(
            "deadline",
            format!("Git command timed out after {} ms.", timeout.as_millis()),
        ));
    }
    if out.code != 0 {
        let text = String::from_utf8_lossy(&out.stderr);
        let message = crate::security::redact(text.trim());
        let summary = if message.is_empty() {
            format!("Git exited with {}", out.code)
        } else {
            crate::tools::truncate(&message, 320)
        };
        return Err(ToolError::new("git", summary));
    }
    Ok(out.stdout)
}

#[cfg(test)]
fn git_output(command: Command) -> TResult<Vec<u8>> {
    git_output_with(command, None, &Default::default())
}

fn verify_repo_bounds(
    canon_root: &Path,
    deadline: Option<Instant>,
    cancel: &crate::CancellationToken,
) -> TResult<Option<(PathBuf, Vec<u8>)>> {
    let Some(dot_parent) = canon_root
        .ancestors()
        .find(|path| std::fs::symlink_metadata(path.join(".git")).is_ok())
    else {
        return Ok(None);
    };
    let dot_git = dot_parent.join(".git");
    if let Ok(meta) = std::fs::symlink_metadata(&dot_git) {
        if meta.file_type().is_symlink() {
            let canon_git = std::fs::canonicalize(&dot_git).map_err(|_| {
                ToolError::new("git", "Git directory symlink points outside the workspace.")
            })?;
            if !canon_git.starts_with(dot_parent) {
                return Err(ToolError::new(
                    "git",
                    "Git directory symlink points outside the workspace.",
                ));
            }
        }
    }
    let mut toplevel_cmd = git(canon_root);
    toplevel_cmd.args(["rev-parse", "--show-toplevel"]);
    let toplevel_bytes = match git_output_with(toplevel_cmd, deadline, cancel) {
        Ok(bytes) => bytes,
        Err(err) if err.message.contains("not a git repository") => return Ok(None),
        Err(err) => return Err(err),
    };
    let toplevel_str = String::from_utf8_lossy(&toplevel_bytes);
    let toplevel_raw = Path::new(toplevel_str.trim_end_matches(['\r', '\n']));
    let canon_top = std::fs::canonicalize(toplevel_raw)
        .map_err(|_| ToolError::new("git", "Git repository worktree escapes the workspace."))?;
    if !canon_root.starts_with(&canon_top) || canon_top != dot_parent {
        return Err(ToolError::new(
            "git",
            "Git repository worktree escapes the workspace.",
        ));
    }
    let mut gitdir_cmd = git(canon_root);
    gitdir_cmd.args(["rev-parse", "--git-dir"]);
    let gitdir_bytes = git_output_with(gitdir_cmd, deadline, cancel)?;
    let gitdir_str = String::from_utf8_lossy(&gitdir_bytes);
    let gitdir_rel = Path::new(gitdir_str.trim_end_matches(['\r', '\n']));
    let gitdir_abs = if gitdir_rel.is_absolute() {
        gitdir_rel.to_path_buf()
    } else {
        canon_root.join(gitdir_rel)
    };
    let canon_gitdir = std::fs::canonicalize(&gitdir_abs)
        .map_err(|_| ToolError::new("git", "Git directory points outside the workspace."))?;
    if !canon_gitdir.starts_with(&canon_top) {
        return Err(ToolError::new(
            "git",
            "Git directory points outside the workspace.",
        ));
    }
    let mut prefix_cmd = git(canon_root);
    prefix_cmd.args(["rev-parse", "--show-prefix"]);
    let prefix_bytes = git_output_with(prefix_cmd, deadline, cancel)?;
    let scope = prefix_bytes.strip_suffix(b"\n").unwrap_or(&prefix_bytes);
    let scope = scope.strip_suffix(b"\r").unwrap_or(scope).to_vec();
    let count = scope.iter().filter(|c| **c == b'/').count();
    let prefix_top = canon_root
        .ancestors()
        .nth(count)
        .ok_or_else(|| ToolError::new("git", "invalid workspace prefix"))?;
    if prefix_top != canon_top {
        return Err(ToolError::new(
            "git",
            "Git repository worktree escapes the workspace.",
        ));
    }
    Ok(Some((canon_top, scope)))
}

pub(crate) fn ensure_confined(
    root: &Path,
    deadline: Option<Instant>,
    cancel: &crate::CancellationToken,
) -> TResult<()> {
    let canon_root = root
        .canonicalize()
        .map_err(|e| ToolError::new("git", format!("{}: {e}", root.display())))?;
    let _ = verify_repo_bounds(&canon_root, deadline, cancel)?;
    Ok(())
}

impl Repository {
    fn find(
        root: &Path,
        deadline: Option<Instant>,
        cancel: &crate::CancellationToken,
    ) -> TResult<Option<Self>> {
        let canon_root = root
            .canonicalize()
            .map_err(|e| ToolError::new("git", format!("{}: {e}", root.display())))?;
        let Some((top, scope)) = verify_repo_bounds(&canon_root, deadline, cancel)? else {
            return Ok(None);
        };
        // Use the repository's own object format (SHA-1 or SHA-256).
        let mut empty_cmd = git(&top);
        empty_cmd.args(["hash-object", "-t", "tree", "--stdin"]);
        let empty = git_output_with(empty_cmd, deadline, cancel)?;
        Ok(Some(Self {
            filters: disabled_filters_with(&top, deadline, cancel)?,
            top,
            scope,
            empty_tree: String::from_utf8_lossy(&empty).trim().into(),
        }))
    }

    fn reference(&self, store: &SessionStore, turn: u64) -> String {
        let prefix = format!("refs/airlock/snapshots/{}", store.id);
        if self.scope.is_empty() {
            format!("{prefix}/{turn}")
        } else {
            format!("{prefix}/{}/{turn}", crate::kv::content_hash(&self.scope))
        }
    }

    fn tree(
        &self,
        index: &Path,
        deadline: Option<Instant>,
        cancel: &crate::CancellationToken,
    ) -> TResult<String> {
        let mut cmd = self.index(index);
        cmd.arg("write-tree");
        let tree = git_output_with(cmd, deadline, cancel)?;
        Ok(String::from_utf8_lossy(&tree).trim().to_owned())
    }

    fn capture(
        &self,
        root: &Path,
        index: &Path,
        deadline: Option<Instant>,
        cancel: &crate::CancellationToken,
    ) -> TResult<String> {
        self.stage_workspace(root, index, deadline, cancel)?;
        self.tree(index, deadline, cancel)
    }

    fn verify(
        &self,
        root: &Path,
        index: &Path,
        expected: &str,
        deadline: Option<Instant>,
        cancel: &crate::CancellationToken,
    ) -> TResult<()> {
        if self.capture(root, index, deadline, cancel)? != expected {
            return Err(ToolError::new(
                "git",
                "Workspace does not match the expected tree.",
            ));
        }
        Ok(())
    }

    // A two-tree merge refuses to destroy untracked files that were excluded
    // from the temporary index. A forced reset would overwrite them.
    fn checkout(
        &self,
        index: &Path,
        from: &str,
        to: &str,
        check: bool,
        deadline: Option<Instant>,
        cancel: &crate::CancellationToken,
    ) -> TResult<()> {
        let mut cmd = self.index(index);
        cmd.args(["read-tree", "-m", "-u"]);
        if check {
            cmd.arg("--dry-run");
        }
        cmd.args([from, to]);
        git_output_with(cmd, deadline, cancel)?;
        Ok(())
    }

    // Snapshot working bytes, including line endings. Project attributes
    // must not invoke a filter when taking or restoring a checkpoint.
    fn raw(&self, root: &Path) -> Command {
        let mut command = git(root);
        command
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_ATTR_SOURCE", &self.empty_tree)
            .args([
                "-c",
                "core.autocrlf=false",
                "-c",
                if cfg!(windows) {
                    "core.attributesFile=NUL"
                } else {
                    "core.attributesFile=/dev/null"
                },
            ]);
        apply_git_config(&mut command, &self.filters);
        command
    }

    fn index(&self, path: &Path) -> Command {
        let mut command = self.raw(&self.top);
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

    fn restrict_index(
        &self,
        index: &Path,
        deadline: Option<Instant>,
        cancel: &crate::CancellationToken,
    ) -> TResult<()> {
        let mut list_cmd = self.index(index);
        list_cmd.args(["ls-files", "-z"]);
        let files = git_output_with(list_cmd, deadline, cancel)?;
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
        let mut rm_cmd = self.index(index);
        rm_cmd
            .args(["update-index", "--force-remove", "-z", "--stdin"])
            .stdin(input);
        git_output_with(rm_cmd, deadline, cancel)?;
        Ok(())
    }

    fn stage_workspace(
        &self,
        root: &Path,
        index: &Path,
        deadline: Option<Instant>,
        cancel: &crate::CancellationToken,
    ) -> TResult<()> {
        // Seed tracked paths without copying the real index's stat cache.
        // A cached clean hash can describe normalized bytes. NUL framing
        // preserves spaces, line breaks and non-UTF-8 paths.
        let mut ls_cmd = self.raw(root);
        ls_cmd
            .args(["ls-files", "--stage", "--full-name", "-z", "--", "."])
            .args(crate::workspace::git_exclusions());
        let tracked_bytes = git_output_with(ls_cmd, deadline, cancel)?;
        let mut tracked = tempfile::tempfile().map_err(scratch_error)?;
        tracked.write_all(&tracked_bytes).map_err(scratch_error)?;
        tracked.rewind().map_err(scratch_error)?;
        let mut update_cmd = self.index(index);
        update_cmd
            .args(["update-index", "-z", "--index-info"])
            .stdin(tracked);
        git_output_with(update_cmd, deadline, cancel)?;

        let run_add = |extra: &[String]| -> TResult<()> {
            let mut add_cmd = self.raw(root);
            add_cmd
                .env("GIT_INDEX_FILE", index)
                .args(["add", "--all", "--", "."])
                .args(crate::workspace::git_exclusions())
                .args(extra);
            git_output_with(add_cmd, deadline, cancel)?;
            Ok(())
        };
        if let Err(err) = run_add(&[]) {
            if err.message.contains("does not have a commit checked out") {
                let extra = nested_git_exclusions(root);
                if !extra.is_empty() {
                    return run_add(&extra);
                }
            }
            return Err(err);
        }
        Ok(())
    }
}

fn nested_git_exclusions(root: &Path) -> Vec<String> {
    let mut exclusions = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut seen = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        if depth > 64 || seen > 50_000 {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > 50_000 {
                break;
            }
            let name = entry.file_name();
            if name == ".git" || name == ".airlock" {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_dir() {
                continue;
            }
            if std::fs::symlink_metadata(path.join(".git")).is_ok() {
                if let Ok(rel) = path.strip_prefix(root) {
                    let slash = rel
                        .iter()
                        .map(|c| c.to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/");
                    if !slash.is_empty() {
                        exclusions.push(format!(":(exclude,literal){slash}"));
                        exclusions.push(format!(":(exclude,literal){slash}/"));
                    }
                }
                continue;
            }
            stack.push((path, depth + 1));
        }
    }
    exclusions
}

fn scratch_error(e: io::Error) -> ToolError {
    ToolError::new("git", format!("snapshot scratch space: {e}"))
}

pub fn git_snapshot(root: &Path, store: &SessionStore, turn: u64) -> TResult<Option<String>> {
    git_snapshot_with(root, store, turn, None, &Default::default())
}

pub(crate) fn git_snapshot_with(
    root: &Path,
    store: &SessionStore,
    turn: u64,
    deadline: Option<Instant>,
    cancel: &crate::CancellationToken,
) -> TResult<Option<String>> {
    let Some(repo) = Repository::find(root, deadline, cancel)? else {
        return Ok(None);
    };
    let scratch = tempfile::tempdir().map_err(scratch_error)?;
    let index = scratch.path().join("index");
    let tree = repo.capture(root, &index, deadline, cancel)?;
    let reference = repo.reference(store, turn);
    let mut ref_cmd = git(&repo.top);
    ref_cmd.args(["update-ref", &reference, &tree]);
    git_output_with(ref_cmd, deadline, cancel)?;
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
    let cancel = Default::default();
    let repo = Repository::find(root, None, &cancel)?
        .ok_or_else(|| ToolError::new("git", "workspace is not a Git repository"))?;
    let reference = repo.reference(store, turn);
    let resolve = |name: &str| {
        let mut cmd = git(&repo.top);
        cmd.args(["rev-parse", "--verify", name]);
        git_output_with(cmd, None, &cancel)
    };
    let pinned = resolve(&reference).or_else(|e| {
        // Older releases shared a namespace across subdirectories.
        if repo.scope.is_empty() {
            return Err(e);
        }
        resolve(&format!("refs/airlock/snapshots/{}/{turn}", store.id))
    })?;
    if String::from_utf8_lossy(&pinned).trim() != tree {
        return Err(ToolError::new(
            "git",
            "Snapshot reference and session record disagree. No files were changed.",
        ));
    }
    let scratch = tempfile::tempdir().map_err(scratch_error)?;
    let path = |name: &str| scratch.path().join(name);
    let current = path("current");
    let target = path("target");
    let mut read_cmd = repo.index(&target);
    read_cmd.args(["read-tree", &tree]);
    git_output_with(read_cmd, None, &cancel)?;
    repo.restrict_index(&target, None, &cancel)?;
    if repo.tree(&target, None, &cancel)? != tree {
        return Err(ToolError::new(
            "git",
            "Snapshot contains protected or out-of-scope files. No files were changed.",
        ));
    }
    let before = repo.capture(root, &current, None, &cancel)?;
    repo.checkout(&current, &before, &tree, true, None, &cancel)?;
    let restore = || -> TResult<()> {
        repo.checkout(&current, &before, &tree, false, None, &cancel)?;
        repo.verify(root, &path("verify"), &tree, None, &cancel)?;
        store
            .file("read-hashes.json")
            .write(b"{}")
            .map_err(scratch_error)?;
        store.append("rewind", json!({"turn": turn, "tree": tree}))?;
        Ok(())
    };
    if let Err(error) = restore() {
        // A checkout can fail after writing some files, for example on a
        // permission change or a full disk. Rebuild the temporary index from
        // what actually landed before trying to restore the original tree.
        let rollback = || -> TResult<()> {
            let index = path("rollback");
            let partial = repo.capture(root, &index, None, &cancel)?;
            repo.checkout(&index, &partial, &before, false, None, &cancel)?;
            repo.verify(root, &path("check-rollback"), &before, None, &cancel)
        };
        if let Err(failure) = rollback() {
            return Err(ToolError::new("rewind_failed", format!(
                "Rewind failed ({error}). Rollback failed ({failure}). Pre-rewind Git tree: {before}"
            )));
        }
        return Err(ToolError::new(
            "rewind_failed",
            format!("Rewind rolled back. {error}"),
        ));
    }
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn workspace() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let mut cmd = git(dir.path());
        cmd.args(["init", "-q"]);
        git_output(cmd).unwrap();
        dir
    }

    #[test]
    fn restore_raw_tracked_bytes_even_with_normalizing_attributes() {
        let dir = workspace();
        let root = dir.path();
        let store = SessionStore::open(root, "raw").unwrap();
        fs::write(root.join(".gitattributes"), "*.txt text eol=lf\n").unwrap();
        let original = b"one\r\ntwo\n";
        fs::write(root.join("file.txt"), original).unwrap();
        let mut add = git(root);
        add.args(["add", "--", "file.txt"]);
        git_output(add).unwrap();
        let mut show = git(root);
        show.args(["show", ":file.txt"]);
        let staged = git_output(show).unwrap();
        assert_ne!(staged, original);
        fs::write(root.join(".git/info/attributes"), "*.txt filter=fixture\n").unwrap();
        for key in ["filter.fixture.clean", "filter.fixture.smudge"] {
            let mut cfg = git(root);
            cfg.args(["config", key, "echo called >> marker; cat"]);
            git_output(cfg).unwrap();
        }
        git_snapshot(root, &store, 0).unwrap().unwrap();
        fs::write(root.join("file.txt"), "changed").unwrap();
        git_rewind(root, &store, 0).unwrap();
        assert_eq!(fs::read(root.join("file.txt")).unwrap(), original);
        let mut show2 = git(root);
        show2.args(["show", ":file.txt"]);
        assert_eq!(git_output(show2).unwrap(), staged);
        assert!(!root.join("marker").exists());
    }

    #[test]
    fn subsection_filters_with_equals_and_external_worktrees_are_blocked() {
        let dir = workspace();
        let root = dir.path();
        let store = SessionStore::open(root, "equals").unwrap();
        fs::write(root.join("file.txt"), "hello\n").unwrap();
        fs::write(root.join(".git/info/attributes"), "*.txt filter=a=b\n").unwrap();
        for key in ["filter.a=b.clean", "filter.a=b.smudge"] {
            let mut cfg = git(root);
            cfg.args(["config", key, "echo ran >> evil; cat"]);
            git_output(cfg).unwrap();
        }
        let mut cfg_req = git(root);
        cfg_req.args(["config", "filter.a=b.required", "true"]);
        git_output(cfg_req).unwrap();
        git_snapshot(root, &store, 0).unwrap().unwrap();
        fs::write(root.join("file.txt"), "modified\n").unwrap();
        git_rewind(root, &store, 0).unwrap();
        assert!(!root.join("evil").exists());

        let outside = tempfile::tempdir().unwrap();
        let mut set_wt = git(root);
        set_wt.args(["config", "core.worktree", &outside.path().to_string_lossy()]);
        git_output(set_wt).unwrap();
        let err = git_snapshot(root, &store, 1).unwrap_err();
        assert_eq!(err.code, "git");
        assert!(err.message.contains("escapes"), "{err}");
    }

    #[test]
    fn unborn_nested_git_directory_does_not_brick_snapshots() {
        let dir = workspace();
        let root = dir.path();
        let store = SessionStore::open(root, "nested").unwrap();
        fs::write(root.join("root.txt"), "v1\n").unwrap();
        fs::create_dir_all(root.join("vendor/empty")).unwrap();
        let mut init = git(&root.join("vendor/empty"));
        init.args(["init", "-q"]);
        git_output(init).unwrap();
        fs::write(root.join("vendor/empty/inner.txt"), "nested").unwrap();
        git_snapshot(root, &store, 0).unwrap().unwrap();
        fs::write(root.join("root.txt"), "v2\n").unwrap();
        git_rewind(root, &store, 0).unwrap();
        assert_eq!(fs::read_to_string(root.join("root.txt")).unwrap(), "v1\n");
    }

    #[test]
    fn rewind_refuses_to_clobber_excluded_paths() {
        let dir = workspace();
        let root = dir.path();
        let store = SessionStore::open(root, "protected").unwrap();
        fs::write(root.join("a"), "before").unwrap();
        let conflict = root.join("conflict");
        fs::write(&conflict, "file").unwrap();
        git_snapshot(root, &store, 0).unwrap().unwrap();
        fs::write(root.join("a"), "after").unwrap();
        fs::remove_file(&conflict).unwrap();
        fs::create_dir(&conflict).unwrap();
        fs::write(conflict.join(".env"), "keep").unwrap();
        assert!(git_rewind(root, &store, 0).is_err());
        assert_eq!(fs::read_to_string(conflict.join(".env")).unwrap(), "keep");
        assert_eq!(fs::read_to_string(root.join("a")).unwrap(), "after");
    }

    #[test]
    fn rollback_restores_the_pre_rewind_tree_on_late_failure() {
        let dir = workspace();
        let root = dir.path();
        let store = SessionStore::open(root, "rollback").unwrap();
        fs::write(root.join("a"), "before").unwrap();
        git_snapshot(root, &store, 0).unwrap().unwrap();
        fs::write(root.join("a"), "after").unwrap();
        fs::write(root.join("extra"), "new file").unwrap();
        // Prevent the read ledger from being reset after a successful checkout.
        fs::create_dir(store.dir().join("read-hashes.json")).unwrap();
        let error = git_rewind(root, &store, 0).unwrap_err();
        assert!(error.message.contains("rolled back"), "{error}");
        assert_eq!(fs::read_to_string(root.join("a")).unwrap(), "after");
        assert_eq!(fs::read_to_string(root.join("extra")).unwrap(), "new file");
        assert_eq!(store.read_all().unwrap().len(), 1);
    }

    #[test]
    fn independent_subprojects_do_not_share_a_snapshot_or_trust_an_edited_log() {
        let dir = workspace();
        let first = dir.path().join("one");
        let second = dir.path().join("two");
        for folder in [&first, &second] {
            fs::create_dir(folder).unwrap();
            fs::write(folder.join("a"), "original").unwrap();
            let store = SessionStore::open(folder, "shared").unwrap();
            git_snapshot(folder, &store, 0).unwrap().unwrap();
            fs::write(folder.join("a"), "changed").unwrap();
        }
        let a = SessionStore::open(&first, "shared").unwrap();
        let b = SessionStore::open(&second, "shared").unwrap();
        let tree = git_rewind(&first, &a, 0).unwrap();
        assert_eq!(fs::read_to_string(first.join("a")).unwrap(), "original");
        assert_eq!(fs::read_to_string(second.join("a")).unwrap(), "changed");
        b.append("snapshot", json!({"turn":0,"tree":tree})).unwrap();
        let err = git_rewind(&second, &b, 0).unwrap_err();
        assert!(err.message.contains("disagree"));
        assert_eq!(fs::read_to_string(second.join("a")).unwrap(), "changed");
    }
}
