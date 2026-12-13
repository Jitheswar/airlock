use crate::{TResult, ToolError};
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) const OUTPUT_LIMIT: usize = 64 * 1024;

// Keep useful compiler diagnostics even if the display limit is exceeded,
// but stop a runaway writer instead of draining it until the timeout.
const FLOOD_LIMIT: usize = 1024 * 1024;

fn check_size(bytes: u64, limit: usize) -> io::Result<()> {
    if bytes > limit.max(FLOOD_LIMIT) as u64 {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(())
}

pub(crate) fn output_error() -> ToolError {
    ToolError::new(
        "output_limit",
        "Process output exceeded the safety limit. Filter it or request fewer lines.",
    )
}

#[derive(Default)]
struct Capture {
    bytes: Vec<u8>,
}

impl Capture {
    #[cfg(unix)]
    fn collect(&mut self, reader: &mut impl Read, limit: usize) -> io::Result<bool> {
        let mut buffer = [0; 8192];
        for _ in 0..8 {
            match reader.read(&mut buffer) {
                Ok(0) => return Ok(true),
                Ok(n) => {
                    check_size((self.bytes.len() + n) as u64, limit)?;
                    self.bytes.extend_from_slice(&buffer[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    fn finish(self, limit: usize) -> String {
        let text = String::from_utf8_lossy(&self.bytes);
        if self.bytes.len() <= limit {
            return text.into_owned();
        }
        // A credential might straddle the preview boundary.
        let filtered = crate::security::redact(&text);
        let end = filtered.floor_char_boundary(limit);
        format!(
            "{}…[truncated {} bytes]",
            &filtered[..end],
            self.bytes.len() - limit
        )
    }
}

pub(crate) struct ShellOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub(crate) struct RawOutput {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

pub(crate) fn shell(
    root: &Path,
    source: &str,
    timeout: Duration,
    jail: Option<&crate::workspace::Workspace>,
    cancel: &crate::CancellationToken,
) -> TResult<ShellOutput> {
    let mut command = match jail {
        Some(workspace) => offline_command(workspace, source)?,
        None => {
            let mut command = shell_command(source);
            command.current_dir(root);
            command
        }
    };
    command.stdin(Stdio::null());
    let output = run_bounded(command, timeout, OUTPUT_LIMIT, cancel).map_err(|e| {
        if cancel.is_cancelled() {
            ToolError::cancelled()
        } else if e.kind() == io::ErrorKind::FileTooLarge {
            output_error()
        } else if jail.is_some() {
            isolation_error()
        } else {
            ToolError::retry("shell_io", format!("sh.run: {e}"))
        }
    })?;
    if jail.is_some() && output.code != 0 && output.stderr.starts_with("bwrap:") {
        return Err(isolation_error());
    }
    Ok(output)
}

fn shell_command(source: &str) -> Command {
    #[cfg(windows)]
    {
        let sh = std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .map(|dir| dir.join("sh.exe"))
                .find(|exe| exe.is_file())
        });
        if sh.is_none() {
            let mut command = crate::security::child_command("powershell.exe");
            command.args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                source,
            ]);
            return command;
        }
    }
    let mut command = crate::security::child_command("sh");
    command.args(["-c", source]);
    command
}

fn isolation_error() -> ToolError {
    ToolError::new("network_isolation", "Offline shell needs Bubblewrap and Linux user namespaces. Use file tools or an isolated workspace.")
}

#[cfg(not(target_os = "linux"))]
fn offline_command(_: &crate::workspace::Workspace, _: &str) -> TResult<Command> {
    Err(isolation_error())
}

#[cfg(target_os = "linux")]
fn find_bwrap() -> &'static str {
    for candidate in ["/usr/bin/bwrap", "/bin/bwrap", "/run/current-system/sw/bin/bwrap"] {
        if Path::new(candidate).is_file() {
            return candidate;
        }
    }
    "/usr/bin/bwrap"
}

#[cfg(target_os = "linux")]
fn bwrap_supports_size(bin: &str) -> bool {
    static SUPPORTS_SIZE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTS_SIZE.get_or_init(|| {
        Command::new(bin)
            .arg("--help")
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("--size"))
    })
}

#[cfg(target_os = "linux")]
fn offline_command(workspace: &crate::workspace::Workspace, source: &str) -> TResult<Command> {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt as _;

    // Start with an empty mount namespace. Never expose the host home,
    // temporary directory, configuration, sockets or environment. Use a
    // trusted system path so a project PATH entry cannot impersonate it.
    let bwrap = find_bwrap();
    let mut command = Command::new(bwrap);
    command.env_clear().current_dir("/").args([
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--setenv",
        "HOME",
        "/tmp/home",
        "--setenv",
        "TMPDIR",
        "/tmp",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
    ]);
    if bwrap_supports_size(bwrap) {
        command.args(["--size", "268435456", "--tmpfs", "/tmp"]);
    } else {
        command.args(["--tmpfs", "/tmp"]);
    }
    command.args(["--dir", "/tmp/home"]);
    for path in [
        "/bin",
        "/lib",
        "/lib64",
        "/usr/bin",
        "/usr/lib",
        "/usr/lib64",
        "/usr/share",
    ] {
        command.args(["--ro-bind-try", path, path]);
    }
    // Resolve the workspace once. Bubblewrap consumes and closes these
    // descriptors before starting the shell. Keep CLOEXEC in the parent.
    let dir = workspace
        .directory_handle()
        .map_err(|_| isolation_error())?;
    command
        .arg("--bind-fd")
        .arg(dir.as_raw_fd().to_string())
        .arg("/workspace");
    let protected = crate::workspace::collect_protected(&dir).map_err(|_| isolation_error())?;
    for (rel, kind) in protected {
        let path = Path::new("/workspace").join(rel);
        match kind {
            crate::workspace::ProtectedKind::Dir => {
                command
                    .arg("--tmpfs")
                    .arg(&path)
                    .arg("--remount-ro")
                    .arg(&path);
            }
            crate::workspace::ProtectedKind::File => {
                command.args(["--ro-bind", "/dev/null"]).arg(&path);
            }
            crate::workspace::ProtectedKind::Symlink => {
                return Err(ToolError::new(
                    "network_isolation",
                    "protected symlink cannot be safely masked in offline shell",
                ));
            }
        }
    }
    let mut ro_files = Vec::new();
    for policy_file in ["AGENTS.md", ".harness.toml"] {
        match crate::workspace::open_readonly_regular(&dir, policy_file) {
            Ok(Some(file)) => {
                command
                    .arg("--ro-bind-fd")
                    .arg(file.as_raw_fd().to_string())
                    .arg(Path::new("/workspace").join(policy_file));
                ro_files.push(file);
            }
            Ok(None) => {}
            Err(_) => return Err(isolation_error()),
        }
    }
    command.args(["--chdir", "/workspace", "--", "/bin/sh", "-c", source]);
    // SAFETY: only async-signal-safe syscalls (fcntl, getrlimit, setrlimit) run after fork.
    unsafe {
        command.pre_exec(move || {
            use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
            rustix::io::fcntl_setfd(&dir, rustix::io::FdFlags::empty()).map_err(io::Error::from)?;
            for file in &ro_files {
                rustix::io::fcntl_setfd(file, rustix::io::FdFlags::empty())
                    .map_err(io::Error::from)?;
            }
            let fsize_cap = 256 * 1024 * 1024;
            let prev = getrlimit(Resource::Fsize);
            let cur = prev.current.map_or(fsize_cap, |c| c.min(fsize_cap));
            let max = prev.maximum.map_or(fsize_cap, |m| m.min(fsize_cap));
            setrlimit(
                Resource::Fsize,
                Rlimit {
                    current: Some(cur),
                    maximum: Some(max),
                },
            )
            .map_err(io::Error::from)?;
            setrlimit(
                Resource::Core,
                Rlimit {
                    current: Some(0),
                    maximum: Some(0),
                },
            )
            .map_err(io::Error::from)?;
            Ok(())
        });
    }
    Ok(command)
}

pub(crate) fn run(command: Command, timeout: Duration) -> io::Result<ShellOutput> {
    run_bounded(command, timeout, OUTPUT_LIMIT, &Default::default())
}

pub(crate) fn run_bounded(
    command: Command,
    timeout: Duration,
    stdout_limit: usize,
    cancel: &crate::CancellationToken,
) -> io::Result<ShellOutput> {
    let raw = run_raw(command, timeout, stdout_limit, cancel)?;
    let mut stderr = Capture { bytes: raw.stderr }.finish(OUTPUT_LIMIT);
    if raw.timed_out {
        stderr.insert_str(0, &format!("Timed out after {} ms.\n", timeout.as_millis()));
    }
    Ok(ShellOutput {
        code: raw.code,
        stdout: Capture { bytes: raw.stdout }.finish(stdout_limit),
        stderr,
    })
}

pub(crate) fn run_raw(
    command: Command,
    timeout: Duration,
    stdout_limit: usize,
    cancel: &crate::CancellationToken,
) -> io::Result<RawOutput> {
    if cancel.is_cancelled() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let result = run_child(command, timeout, stdout_limit, cancel);
    // Both paths reap the child and stop its group before returning.
    if cancel.is_cancelled() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    result
}

#[cfg(unix)]
fn child_exited_unreaped(child: &mut std::process::Child, group: rustix::process::Pid) -> io::Result<bool> {
    #[cfg(not(any(
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox",
        target_os = "wasi",
        target_os = "cygwin"
    )))]
    {
        use rustix::process::{waitid, WaitId, WaitIdOptions};
        match waitid(
            WaitId::Pid(group),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        ) {
            Ok(Some(_)) => return Ok(true),
            Ok(None) => return Ok(false),
            Err(_) => {}
        }
    }
    Ok(child.try_wait()?.is_some())
}

#[cfg(unix)]
fn run_child(
    mut command: Command,
    timeout: Duration,
    stdout_limit: usize,
    cancel: &crate::CancellationToken,
) -> io::Result<RawOutput> {
    use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
    use rustix::process::{kill_process_group, Pid, Signal};
    use std::os::unix::process::CommandExt as _;

    let mut child = command
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let group = Pid::from_child(&child);
    let mut out = Capture::default();
    let mut err = Capture::default();
    let deadline = Instant::now() + timeout;
    let mut out_eof = false;
    let mut err_eof = false;
    let completion = (|| -> io::Result<bool> {
        fcntl_setfl(&stdout, fcntl_getfl(&stdout)? | OFlags::NONBLOCK)?;
        fcntl_setfl(&stderr, fcntl_getfl(&stderr)? | OFlags::NONBLOCK)?;
        loop {
            if !out_eof {
                out_eof = out.collect(&mut stdout, stdout_limit)?;
            }
            if !err_eof {
                err_eof = err.collect(&mut stderr, OUTPUT_LIMIT)?;
            }
            if child_exited_unreaped(&mut child, group)? {
                return Ok(false);
            }
            if cancel.is_cancelled() || Instant::now() >= deadline {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    })();
    match kill_process_group(group, Signal::KILL) {
        Ok(()) | Err(rustix::io::Errno::SRCH) => {}
        Err(rustix::io::Errno::PERM) => {
            let _ = child.kill();
        }
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e.into());
        }
    }
    let status = child.wait()?;
    let timed_out = completion?;
    // Once the group has stopped, drain remaining pipe data until EOF/WouldBlock.
    for _ in 0..1024 {
        let mut progressed = false;
        if !out_eof {
            let prev = out.bytes.len();
            out_eof = out.collect(&mut stdout, stdout_limit)?;
            progressed |= out.bytes.len() > prev;
        }
        if !err_eof {
            let prev = err.bytes.len();
            err_eof = err.collect(&mut stderr, OUTPUT_LIMIT)?;
            progressed |= err.bytes.len() > prev;
        }
        if (out_eof && err_eof) || !progressed {
            break;
        }
    }
    Ok(RawOutput {
        code: if timed_out {
            -1
        } else {
            status.code().unwrap_or(-1)
        },
        stdout: out.bytes,
        stderr: err.bytes,
        timed_out,
    })
}

#[cfg(not(unix))]
fn run_child(
    mut command: Command,
    timeout: Duration,
    stdout_limit: usize,
    cancel: &crate::CancellationToken,
) -> io::Result<RawOutput> {
    use std::io::{Seek as _, SeekFrom};
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    let mut child = command
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()?;
    #[cfg(windows)]
    let job = match WindowsJob::create(&child) {
        Ok(job) => Some(job),
        Err(_) if child.try_wait()?.is_some() => None,
        Err(e) => {
            child.kill()?;
            child.wait()?;
            return Err(e);
        }
    };
    let deadline = Instant::now() + timeout;
    let (code, timed_out) = loop {
        if let Some(status) = child.try_wait()? {
            break (status.code().unwrap_or(-1), false);
        }
        let size = stdout
            .metadata()
            .and_then(|m| check_size(m.len(), stdout_limit))
            .and_then(|()| stderr.metadata())
            .and_then(|m| check_size(m.len(), OUTPUT_LIMIT));
        if size.is_err() || cancel.is_cancelled() || Instant::now() >= deadline {
            #[cfg(windows)]
            if let Some(job) = &job {
                job.terminate()?;
            }
            #[cfg(not(windows))]
            child.kill()?;
            child.wait()?;
            size?;
            break (-1, true);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    #[cfg(windows)]
    drop(job);
    let read = |file: &mut std::fs::File, limit: usize| -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let bytes = file.metadata()?.len();
        check_size(bytes, limit)?;
        file.seek(SeekFrom::Start(0))?;
        file.take(bytes).read_to_end(&mut out)?;
        Ok(out)
    };
    Ok(RawOutput {
        code,
        stdout: read(&mut stdout, stdout_limit)?,
        stderr: read(&mut stderr, OUTPUT_LIMIT)?,
        timed_out,
    })
}

#[cfg(windows)]
pub(crate) struct WindowsJob(std::os::windows::io::OwnedHandle);

#[cfg(windows)]
impl WindowsJob {
    pub(crate) fn create(child: &std::process::Child) -> io::Result<Self> {
        use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
        use windows_sys::Win32::System::JobObjects::*;
        // The returned handle uniquely owns the unnamed job.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self(unsafe { OwnedHandle::from_raw_handle(handle) });
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // The structure and its exact size are required by this information class.
        let configured = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&info).cast(),
                std::mem::size_of_val(&info) as u32,
            )
        };
        if configured == 0 {
            return Err(io::Error::last_os_error());
        }
        // Both job and child process handles are valid for this call.
        if unsafe { AssignProcessToJobObject(handle, child.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    fn terminate(&self) -> io::Result<()> {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        // The OwnedHandle keeps the job valid through termination.
        if unsafe { TerminateJobObject(self.0.as_raw_handle(), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_normal_diagnostics_and_reject_a_flood() {
        let sample = Capture {
            bytes: b"before token=opaque-credential after".to_vec(),
        };
        assert!(!sample.finish(19).contains("opaque"));
        assert!(check_size(200_000, OUTPUT_LIMIT).is_ok());
        assert_eq!(
            check_size(2_000_000, OUTPUT_LIMIT).unwrap_err().kind(),
            io::ErrorKind::FileTooLarge
        );
        assert!(check_size(2_000_000, 4 * 1024 * 1024).is_ok());
    }

    #[test]
    fn cancelled_launch_does_not_try_to_spawn() {
        let cancel = crate::CancellationToken::new();
        cancel.cancel();
        let command = Command::new("airlock-nonexistent-program");
        let result = run_bounded(command, Duration::from_secs(1), OUTPUT_LIMIT, &cancel);
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn cancellation_stops_an_active_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("ready");
        let cancel = crate::CancellationToken::new();
        let token = cancel.clone();
        let mut cmd = shell_command("echo started > ready; sleep 30");
        cmd.current_dir(dir.path()).stdin(Stdio::null());
        let worker = std::thread::spawn(move || {
            run_bounded(cmd, Duration::from_secs(15), OUTPUT_LIMIT, &token)
        });
        let start = Instant::now();
        while !ready.exists() && !worker.is_finished() && start.elapsed() < Duration::from_secs(8) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let stopped = Instant::now();
        cancel.cancel();
        let result = worker.join().unwrap();
        assert!(ready.exists(), "child did not start before cancellation");
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::Interrupted);
        assert!(stopped.elapsed() < Duration::from_secs(3));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn offline_bwrap_masks_nested_secrets_and_protects_policy_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("services/api")).unwrap();
        std::fs::write(root.join("services/api/.env"), "API_SECRET=topsecret\n").unwrap();
        std::fs::write(root.join(".harness.toml"), "[policy]\nhitl_required = [\"sh.run\"]\n").unwrap();
        let ws = crate::workspace::Workspace::open(root).unwrap();
        match shell(root, "cat services/api/.env; echo '#tamper' >> .harness.toml 2>&1 || true", Duration::from_secs(5), Some(&ws), &Default::default()) {
            Ok(out) => {
                assert!(!out.stdout.contains("topsecret"), "nested secret leaked: {}", out.stdout);
                assert_eq!(std::fs::read_to_string(root.join(".harness.toml")).unwrap(), "[policy]\nhitl_required = [\"sh.run\"]\n");
            }
            Err(e) => assert_eq!(e.code, "network_isolation"),
        }
    }
}
