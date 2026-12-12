use crate::{TResult, ToolError};
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) const OUTPUT_LIMIT: usize = 64 * 1024;

#[derive(Default)]
struct Capture {
    bytes: Vec<u8>,
    omitted: usize,
}

impl Capture {
    #[cfg(unix)]
    fn collect(&mut self, reader: &mut impl Read, limit: usize) -> io::Result<()> {
        let mut buffer = [0; 8192];
        for _ in 0..8 {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    let take = n.min(limit - self.bytes.len());
                    self.bytes.extend_from_slice(&buffer[..take]);
                    self.omitted += n - take;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn finish(self) -> String {
        let mut text = String::from_utf8_lossy(&self.bytes).into_owned();
        if self.omitted != 0 {
            text.push_str(&format!("…[truncated {} bytes]", self.omitted));
        }
        text
    }
}

pub(crate) struct ShellOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub(crate) fn shell(
    root: &Path,
    source: &str,
    timeout: Duration,
    isolated: bool,
    cancel: &crate::CancellationToken,
) -> TResult<ShellOutput> {
    let failed = |e| ToolError::retry("shell_io", format!("sh.run: {e}"));
    let mut command = shell_command(source);
    command.current_dir(root).stdin(Stdio::null());
    command.env_remove("AIRLOCK_API_KEY");
    for provider in crate::provider::catalogue() {
        command.env_remove(provider.env_var);
    }
    if isolated {
        isolate_network(&mut command)?;
    }
    run_bounded(command, timeout, OUTPUT_LIMIT, cancel).map_err(|e| {
        if cancel.is_cancelled() {
            ToolError::cancelled()
        } else if isolated && matches!(e.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported) {
            ToolError::new("network_isolation", format!("could not create a network namespace: {e}. Use an isolated Linux workspace or explicitly approve a network-enabled command."))
        } else {
            failed(e)
        }
    })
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
            let mut command = Command::new("powershell.exe");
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
    let mut command = Command::new("sh");
    command.args(["-c", source]);
    command
}

#[cfg(target_os = "linux")]
fn isolate_network(command: &mut Command) -> TResult<()> {
    use rustix::thread::{unshare_unsafe, UnshareFlags};
    use std::os::unix::process::CommandExt as _;
    // Runs after fork and before exec. The child makes one system call and
    // changes only its network namespace.
    unsafe {
        command.pre_exec(|| unshare_unsafe(UnshareFlags::NEWNET).map_err(io::Error::from));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn isolate_network(_: &mut Command) -> TResult<()> {
    Err(ToolError::new("network_isolation", "network isolation requires Linux. Explicitly approve a network-enabled command or use an isolated workspace with --boundary external."))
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
fn run_child(
    mut command: Command,
    timeout: Duration,
    stdout_limit: usize,
    cancel: &crate::CancellationToken,
) -> io::Result<ShellOutput> {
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
    let completion = (|| -> io::Result<bool> {
        fcntl_setfl(&stdout, fcntl_getfl(&stdout)? | OFlags::NONBLOCK)?;
        fcntl_setfl(&stderr, fcntl_getfl(&stderr)? | OFlags::NONBLOCK)?;
        loop {
            out.collect(&mut stdout, stdout_limit)?;
            err.collect(&mut stderr, OUTPUT_LIMIT)?;
            if child.try_wait()?.is_some() {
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
        Err(e) => {
            child.kill()?;
            child.wait()?;
            return Err(e.into());
        }
    }
    let status = child.wait()?;
    let timed_out = completion?;
    // Once the group has stopped, only data buffered in the pipes remains.
    for _ in 0..16 {
        out.collect(&mut stdout, stdout_limit)?;
        err.collect(&mut stderr, OUTPUT_LIMIT)?;
    }
    let mut stderr = err.finish();
    if timed_out {
        stderr.insert_str(0, &format!("Timed out after {} ms.\n", timeout.as_millis()));
    }
    Ok(ShellOutput {
        code: if timed_out {
            -1
        } else {
            status.code().unwrap_or(-1)
        },
        stdout: out.finish(),
        stderr,
    })
}

#[cfg(not(unix))]
fn run_child(
    mut command: Command,
    timeout: Duration,
    stdout_limit: usize,
    cancel: &crate::CancellationToken,
) -> io::Result<ShellOutput> {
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
        if cancel.is_cancelled() || Instant::now() >= deadline {
            #[cfg(windows)]
            if let Some(job) = &job {
                job.terminate()?;
            }
            #[cfg(not(windows))]
            child.kill()?;
            child.wait()?;
            break (-1, true);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    #[cfg(windows)]
    drop(job);
    let read = |file: &mut std::fs::File, limit: usize| -> io::Result<String> {
        let mut capture = Capture::default();
        let bytes = file.metadata()?.len() as usize;
        file.seek(SeekFrom::Start(0))?;
        file.take(limit as u64).read_to_end(&mut capture.bytes)?;
        capture.omitted = bytes.saturating_sub(capture.bytes.len());
        Ok(capture.finish())
    };
    let mut err = read(&mut stderr, OUTPUT_LIMIT)?;
    if timed_out {
        err.insert_str(0, &format!("Timed out after {} ms.\n", timeout.as_millis()));
    }
    Ok(ShellOutput {
        code,
        stdout: read(&mut stdout, stdout_limit)?,
        stderr: err,
    })
}

#[cfg(windows)]
struct WindowsJob(std::os::windows::io::OwnedHandle);

#[cfg(windows)]
impl WindowsJob {
    fn create(child: &std::process::Child) -> io::Result<Self> {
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
}
