//! Capturing bounded stdout/stderr tails and exit statuses of local-VM
//! `install_command` and `startup_script`, and serving them to the host over
//! the authenticated boot progress vsock port (#5475).

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::pipe::{PipeFlags, pipe_with};
use tokio_vsock::VsockStream;
use uuid::Uuid;

use super::{POWEROFF_REQUESTED, read_bounded};
use crate::setup_log::{
    BoundedTail, MAX_SETUP_LOG_FILE_BYTES, SetupExitStatus, SetupLogFrame, SetupLogRecord,
    SetupLogRequest,
};

pub(super) const GUEST_SETUP_LOG_PATH: &str = "/state/codewire/setup-log";
pub(super) const CONTAINER_SETUP_LOG_PATH: &str = "/run/codewire-runtime/setup.log";

static SETUP_LOG_SERVED: AtomicBool = AtomicBool::new(false);

/// Creates or truncates the guest's `0600` setup log file before launching the
/// workspace container, and resets the served flag for this boot.
pub(super) fn prepare_guest_setup_log() -> Result<()> {
    SETUP_LOG_SERVED.store(false, Ordering::Release);
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options
        .open(GUEST_SETUP_LOG_PATH)
        .context("prepare bounded guest setup log")?;
    let metadata = file.metadata().context("inspect bounded guest setup log")?;
    ensure!(
        metadata.file_type().is_file(),
        "guest setup log is not a regular file"
    );
    Ok(())
}

/// Writes `record` from container PID 1 into the bind-mounted setup log file.
/// Best-effort: a logging failure never changes the workspace exit outcome.
pub(super) fn write_container_setup_log(record: &SetupLogRecord) {
    let Ok(encoded) = record.encode_file() else {
        return;
    };
    let mut options = OpenOptions::new();
    options
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let Ok(mut file) = options.open(CONTAINER_SETUP_LOG_PATH) else {
        return;
    };
    let Ok(metadata) = file.metadata() else {
        return;
    };
    if !metadata.file_type().is_file() {
        return;
    }
    if file.write_all(&encoded).is_ok() {
        // Best effort: ensure the guest PID 1 sees the written bytes before
        // container PID 1 writes the failure/ready frame.
        let _ = file.sync_data();
    }
}

/// Reads the bounded setup log written by container PID 1, if present and valid.
pub(super) fn read_guest_setup_log() -> Option<SetupLogRecord> {
    let bytes = read_bounded(
        Path::new(GUEST_SETUP_LOG_PATH),
        MAX_SETUP_LOG_FILE_BYTES + 1,
    )
    .ok()?;
    if bytes.is_empty() {
        return None;
    }
    SetupLogRecord::decode_file(&bytes).ok()
}

/// Creates a close-on-exec pipe whose read end is nonblocking so the install
/// wait loop can drain output without blocking deadline/cancellation checks.
pub(super) fn create_output_pipe() -> Result<(File, File)> {
    let (read_fd, write_fd) =
        pipe_with(PipeFlags::CLOEXEC).context("create workspace setup output pipe")?;
    let flags = fcntl_getfl(&read_fd).context("read setup output pipe flags")?;
    fcntl_setfl(&read_fd, flags | OFlags::NONBLOCK)
        .context("mark setup output pipe nonblocking")?;
    Ok((File::from(read_fd), File::from(write_fd)))
}

/// Drains currently available bytes from `reader` into `tail`.
pub(super) fn drain_nonblocking(reader: &mut File, tail: &mut BoundedTail) {
    // Cap reads per tick so a noisy command cannot starve the deadline loop.
    drain_nonblocking_bounded(reader, tail, 32);
}

/// Drains remaining buffered bytes after the setup command has exited or been
/// stopped, using a higher bound so a large pipe buffer cannot drop the tail.
pub(super) fn drain_remaining_nonblocking(reader: &mut File, tail: &mut BoundedTail) {
    drain_nonblocking_bounded(reader, tail, 256);
}

fn drain_nonblocking_bounded(reader: &mut File, tail: &mut BoundedTail, max_reads: usize) {
    let mut buffer = [0_u8; 4096];
    for _ in 0..max_reads {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => tail.push(&buffer[..n]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

pub(super) fn exit_status_from_std(status: std::process::ExitStatus) -> SetupExitStatus {
    if let Some(code) = status.code() {
        SetupExitStatus::Exited(code)
    } else if let Some(signal) = status.signal() {
        SetupExitStatus::Signaled(signal)
    } else {
        SetupExitStatus::FailedToStart
    }
}

/// Serves one authenticated setup-log request on `GUEST_PROGRESS_VSOCK_PORT`.
pub(super) async fn serve_setup_log_connection(
    mut stream: VsockStream,
    raw_request: &[u8],
    vm_id: Uuid,
    generation: u64,
    token: &str,
) -> Result<()> {
    let request = SetupLogRequest::decode(raw_request).context("decode guest setup log request")?;
    ensure!(
        request.vm_id == vm_id && request.generation == generation,
        "guest setup log request identity mismatch"
    );
    let frame = SetupLogFrame {
        vm_id,
        generation,
        record: read_guest_setup_log(),
    }
    .encode(&request.challenge, token)
    .context("encode authenticated guest setup log")?;
    tokio::io::AsyncWriteExt::write_all(&mut stream, &frame)
        .await
        .context("write authenticated guest setup log")?;
    tokio::io::AsyncWriteExt::flush(&mut stream)
        .await
        .context("flush guest setup log")?;
    SETUP_LOG_SERVED.store(true, Ordering::Release);
    Ok(())
}

/// Waits briefly after a setup failure so the host runner can fetch the
/// bounded setup log before guest PID 1 powers off.
pub(super) fn wait_for_setup_log_served(timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !SETUP_LOG_SERVED.load(Ordering::Acquire)
        && !POWEROFF_REQUESTED.load(Ordering::Acquire)
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;
    use crate::setup_log::{MAX_SETUP_LOG_BYTES, SetupPhase, sanitize_terminal_output};

    #[test]
    fn pipe_captures_combined_stdout_stderr_and_exit_code_with_truncation() {
        let (mut reader, writer) = create_output_pipe().unwrap();
        let stderr_writer = writer.try_clone().unwrap();
        let mut child = Command::new("/bin/sh")
            .args(["-c", "echo stdout-marker; echo stderr-marker >&2; exit 42"])
            .stdout(writer)
            .stderr(stderr_writer)
            .spawn()
            .unwrap();
        let mut tail = BoundedTail::new(MAX_SETUP_LOG_BYTES);
        let status = loop {
            drain_nonblocking(&mut reader, &mut tail);
            if let Some(status) = child.try_wait().unwrap() {
                drain_nonblocking(&mut reader, &mut tail);
                break status;
            }
            thread::sleep(Duration::from_millis(10));
        };
        let (output, truncated) = tail.into_parts();
        let record = SetupLogRecord {
            phase: SetupPhase::Install,
            status: exit_status_from_std(status),
            truncated,
            output,
        };
        assert_eq!(record.status, SetupExitStatus::Exited(42));
        assert!(!record.truncated);
        let text = sanitize_terminal_output(&record.output);
        assert!(text.contains("stdout-marker"), "{text}");
        assert!(text.contains("stderr-marker"), "{text}");
    }

    #[test]
    fn pipe_truncates_output_beyond_64kib_keeping_the_tail() {
        let (mut reader, writer) = create_output_pipe().unwrap();
        let stderr_writer = writer.try_clone().unwrap();
        // Emit > 80 KiB of leading filler followed by a distinct final marker.
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                "head -c 81920 /dev/zero | tr '\\0' 'A'; printf '\\nTAIL_MARKER_5475\\n'; exit 7",
            ])
            .stdout(writer)
            .stderr(stderr_writer)
            .spawn()
            .unwrap();
        let mut tail = BoundedTail::new(MAX_SETUP_LOG_BYTES);
        let status = loop {
            drain_nonblocking(&mut reader, &mut tail);
            if let Some(status) = child.try_wait().unwrap() {
                drain_nonblocking(&mut reader, &mut tail);
                break status;
            }
            thread::sleep(Duration::from_millis(10));
        };
        let (output, truncated) = tail.into_parts();
        assert_eq!(exit_status_from_std(status), SetupExitStatus::Exited(7));
        assert!(truncated);
        assert_eq!(output.len(), MAX_SETUP_LOG_BYTES);
        let text = sanitize_terminal_output(&output);
        assert!(text.ends_with("TAIL_MARKER_5475\n"), "tail missing marker");
    }
}
