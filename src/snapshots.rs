use crate::kv::SessionStore;
use crate::{TResult, ToolError};
use serde_json::json;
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
    empty_tree: String,
    filters: Vec<String>,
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
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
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

// Even with an empty attribute source, Git honors info/attributes.
// Inspect names only, never credential values, and disable external filters.
pub(crate) fn disabled_filters(root: &Path) -> TResult<Vec<String>> {
    let names = git_output(git(root).args(["config", "--name-only", "--null", "--list"]))?;
    let mut options = Vec::new();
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
        options.extend(["-c".into(), format!("{name}={value}")]);
    }
    Ok(options)
}

fn git_output(command: &mut Command) -> TResult<Vec<u8>> {
    let output = command
        .output()
        .map_err(|e| ToolError::new("git", format!("Could not run Git: {e}")))?;
    if !output.status.success() {
        let text = String::from_utf8_lossy(&output.stderr);
        let message = crate::security::redact(text.trim());
        let summary = if message.is_empty() {
            format!("Git exited with {}", output.status)
        } else {
            crate::tools::truncate(&message, 320)
        };
        return Err(ToolError::new("git", summary));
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
            return Err(ToolError::new(
                "git",
                crate::tools::truncate(&crate::security::redact(error.trim()), 320),
            ));
        }
        let scope = result.stdout.strip_suffix(b"\n").unwrap_or(&result.stdout);
        let scope = scope.strip_suffix(b"\r").unwrap_or(scope).to_vec();
        let count = scope.iter().filter(|c| **c == b'/').count();
        let top = root
            .ancestors()
            .nth(count)
            .ok_or_else(|| ToolError::new("git", "invalid workspace prefix"))?;
        // Use the repository's own object format (SHA-1 or SHA-256).
        let empty = git_output(git(top).args(["hash-object", "-t", "tree", "--stdin"]))?;
        Ok(Some(Self {
            top: top.to_path_buf(),
            scope,
            empty_tree: String::from_utf8_lossy(&empty).trim().into(),
            filters: disabled_filters(top)?,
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

    fn tree(&self, index: &Path) -> TResult<String> {
        let tree = git_output(self.index(index).arg("write-tree"))?;
        Ok(String::from_utf8_lossy(&tree).trim().to_owned())
    }

    fn capture(&self, root: &Path, index: &Path) -> TResult<String> {
        self.stage_workspace(root, index)?;
        self.tree(index)
    }

    fn verify(&self, root: &Path, index: &Path, expected: &str) -> TResult<()> {
        if self.capture(root, index)? != expected {
            return Err(ToolError::new(
                "git",
                "Workspace does not match the expected tree.",
            ));
        }
        Ok(())
    }

    // A two-tree merge refuses to destroy untracked files that were excluded
    // from the temporary index. A forced reset would overwrite them.
    fn checkout(&self, index: &Path, from: &str, to: &str, check: bool) -> TResult<()> {
        let mut cmd = self.index(index);
        cmd.args(["read-tree", "-m", "-u"]);
        if check {
            cmd.arg("--dry-run");
        }
        git_output(cmd.args([from, to]))?;
        Ok(())
    }

    // Snapshot working bytes, including line endings. Project attributes
    // must not invoke a filter when taking or restoring a checkpoint.
    fn raw(&self, root: &Path) -> Command {
        let mut command = git(root);
        command
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_ATTR_SOURCE", &self.empty_tree)
            .args(&self.filters)
            .args([
                "-c",
                "core.autocrlf=false",
                "-c",
                "core.attributesFile=/dev/null",
            ]);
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
        // Seed tracked paths without copying the real index's stat cache.
        // A cached clean hash can describe normalized bytes. NUL framing
        // preserves spaces, line breaks and non-UTF-8 paths.
        let mut tracked = tempfile::tempfile().map_err(scratch_error)?;
        git_output(
            self.raw(root)
                .args(["ls-files", "--stage", "--full-name", "-z", "--", "."])
                .args(crate::workspace::git_exclusions())
                .stdout(tracked.try_clone().map_err(scratch_error)?),
        )?;
        tracked.rewind().map_err(scratch_error)?;
        git_output(
            self.index(index)
                .args(["update-index", "-z", "--index-info"])
                .stdin(tracked),
        )?;
        git_output(
            self.raw(root)
                .env("GIT_INDEX_FILE", index)
                .args(["add", "--all", "--", "."])
                .args(crate::workspace::git_exclusions()),
        )?;
        Ok(())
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
    let tree = repo.capture(root, &index)?;
    let reference = repo.reference(store, turn);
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
    let reference = repo.reference(store, turn);
    let resolve = |name: &str| git_output(git(&repo.top).args(["rev-parse", "--verify", name]));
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
    git_output(repo.index(&target).args(["read-tree", &tree]))?;
    repo.restrict_index(&target)?;
    if repo.tree(&target)? != tree {
        return Err(ToolError::new(
            "git",
            "Snapshot contains protected or out-of-scope files. No files were changed.",
        ));
    }
    let before = repo.capture(root, &current)?;
    repo.checkout(&current, &before, &tree, true)?;
    let restore = || -> TResult<()> {
        repo.checkout(&current, &before, &tree, false)?;
        repo.verify(root, &path("verify"), &tree)?;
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
            let partial = repo.capture(root, &index)?;
            repo.checkout(&index, &partial, &before, false)?;
            repo.verify(root, &path("check-rollback"), &before)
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
        git_output(git(dir.path()).args(["init", "-q"])).unwrap();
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
        git_output(git(root).args(["add", "--", "file.txt"])).unwrap();
        let staged = git_output(git(root).args(["show", ":file.txt"])).unwrap();
        assert_ne!(staged, original);
        fs::write(root.join(".git/info/attributes"), "*.txt filter=fixture\n").unwrap();
        for key in ["filter.fixture.clean", "filter.fixture.smudge"] {
            git_output(git(root).args(["config", key, "echo called >> marker; cat"])).unwrap();
        }
        git_snapshot(root, &store, 0).unwrap().unwrap();
        fs::write(root.join("file.txt"), "changed").unwrap();
        git_rewind(root, &store, 0).unwrap();
        assert_eq!(fs::read(root.join("file.txt")).unwrap(), original);
        assert_eq!(
            git_output(git(root).args(["show", ":file.txt"])).unwrap(),
            staged
        );
        assert!(!root.join("marker").exists());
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
