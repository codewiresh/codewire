//! The hosted workload's output, out to the host (#5602, cw-security's
//! conditions on comment 134050). Under Kata the hosted daemon's stdout and
//! stderr are its container's log; in a standard Pod's boot they reach the Pod
//! log this way instead.
//!
//! Guest init holds a pipe for the guest's life. Its write end is passed into
//! the workspace container, whose init gives it to the hosted workload alone
//! as stdout and stderr. Guest init reads the other end in whole lines and
//! writes them to [`HOSTED_LOG_VSOCK_PORT`] on the host, connecting out; the
//! host never writes back. Nothing here waits on the host: a line that finds
//! the buffer full is dropped, so a slow or absent reader never blocks the
//! workload.

use std::collections::VecDeque;
use std::io::BufReader;
use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::io::{AsyncWrite, AsyncWriteExt as _};
use tokio_vsock::{VMADDR_CID_HOST, VsockAddr, VsockStream};

use crate::hosted_control::{HOSTED_LOG_MAX_LINE, HOSTED_LOG_VSOCK_PORT, hosted_guest};

/// Lines held while the host is not reading; more are dropped.
const BUFFERED_LINES: usize = 256;
/// Bounded ring of recent workload lines retained in memory for startup
/// readiness failure diagnostics.
const RECENT_DIAGNOSTIC_LINES: usize = 32;
/// Maximum bytes kept per line in the in-memory diagnostic ring.
const RECENT_DIAGNOSTIC_LINE_BYTES: usize = 256;
/// Maximum lines sent for a single guest boot failure report (#6501).
const BOOT_FAILURE_MAX_LINES: usize = 16;
/// Bounded wait to connect and flush a guest boot failure to the host log
/// channel before exiting or halting.
const BOOT_FAILURE_SEND_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum `/proc/cmdline` bytes read to check whether this is a hosted guest.
const CMDLINE_MAX_BYTES: usize = 8 * 1024;
/// How long to wait before connecting again after a failure.
const RECONNECT: Duration = Duration::from_millis(500);
/// How long to wait before reading again after a read error.
const READ_RETRY: Duration = Duration::from_millis(100);

/// The pipe's write end, which the workspace container receives.
static WRITER: OnceLock<OwnedFd> = OnceLock::new();
/// Bounded tail of recent workload output for timeout diagnostics.
static RECENT_LINES: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

/// Makes the pipe and starts forwarding it, once, in a standard Pod's boot; a
/// local VM's boot makes neither.
pub(in crate::guest) fn hold(command_line: &str) -> Result<()> {
    if !hosted_guest(command_line) || WRITER.get().is_some() {
        return Ok(());
    }
    let (reader, writer) = pipe().context("make the log pipe")?;
    // Above every descriptor runc's child places (3 to 5), so placing the
    // others can never overwrite it.
    let writer = rustix::io::fcntl_dupfd_cloexec(&writer, 10).context("move the log pipe")?;
    let (lines, pending) = std::sync::mpsc::sync_channel(BUFFERED_LINES);
    std::thread::Builder::new()
        .name("codewire-hosted-log-read".to_owned())
        .spawn(move || read_lines(BufReader::new(std::fs::File::from(reader)), &lines))
        .context("spawn the hosted log reader")?;
    std::thread::Builder::new()
        .name("codewire-hosted-log-send".to_owned())
        .spawn(move || send_lines(pending))
        .context("spawn the hosted log sender")?;
    // Set once here; `hold` returned above if it was set.
    let _ = WRITER.set(writer);
    Ok(())
}

/// A close-on-exec pipe: its read end, then its write end.
fn pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut ends = [0; 2];
    // SAFETY: `ends` has room for the two descriptors pipe2 writes.
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: pipe2 succeeded, so both are open descriptors owned here alone.
    Ok(unsafe {
        (
            <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(ends[0]),
            <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(ends[1]),
        )
    })
}

/// The pipe's write end, which runc passes into the container as descriptor
/// 5, after the readiness channel and the daemon's listener.
pub(in crate::guest) fn writer_fd() -> Option<RawFd> {
    WRITER.get().map(|writer| writer.as_raw_fd())
}

/// Returns the bounded tail of recent hosted workload lines captured from the
/// log pipe, for inclusion in startup readiness failure diagnostics.
pub(in crate::guest) fn recent_lines() -> Vec<String> {
    RECENT_LINES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .cloned()
        .collect()
}

fn record_recent_line(line: &[u8]) {
    let mut ring = RECENT_LINES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    record_recent_line_in(&mut ring, line);
}

fn record_recent_line_in(ring: &mut VecDeque<String>, line: &[u8]) {
    let text = String::from_utf8_lossy(line);
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return;
    }
    let sanitized: String = trimmed
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let bounded = if sanitized.len() > RECENT_DIAGNOSTIC_LINE_BYTES {
        let mut end = RECENT_DIAGNOSTIC_LINE_BYTES;
        while !sanitized.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &sanitized[..end])
    } else {
        sanitized
    };
    if ring.len() >= RECENT_DIAGNOSTIC_LINES {
        ring.pop_front();
    }
    ring.push_back(bounded);
}

/// Reads whole lines and queues them without ever waiting: a full queue
/// drops the line. This holds the pipe's only read end, and the workload's
/// stdout and stderr would fail with EPIPE once it closed, so it returns only
/// at the end of the input: with nothing left to send to, or after a read
/// error, it reads on and drops what it reads.
fn read_lines(mut reader: impl std::io::BufRead, lines: &SyncSender<Vec<u8>>) {
    let mut queue = Some(lines);
    loop {
        match read_line(&mut reader) {
            Ok(Some(line)) => {
                record_recent_line(&line);
                if let Some(sender) = queue
                    && let Err(TrySendError::Disconnected(_)) = sender.try_send(line)
                {
                    queue = None;
                }
            }
            Ok(None) => return,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => std::thread::sleep(READ_RETRY),
        }
    }
}

/// One line with its newline, at most one byte more than
/// [`HOSTED_LOG_MAX_LINE`] before it, so the host can tell a longer line and
/// mark it truncated; the rest is read and dropped. `None` at the end.
fn read_line(reader: &mut impl std::io::BufRead) -> std::io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let mut seen = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if !seen {
                return Ok(None);
            }
            break;
        }
        seen = true;
        let (taken, ended) = match available.iter().position(|byte| *byte == b'\n') {
            Some(newline) => (newline + 1, true),
            None => (available.len(), false),
        };
        let room = (HOSTED_LOG_MAX_LINE + 1).saturating_sub(line.len());
        let kept = available[..taken]
            .iter()
            .take(room)
            .filter(|byte| **byte != b'\n');
        line.extend(kept);
        reader.consume(taken);
        if ended {
            break;
        }
    }
    line.push(b'\n');
    Ok(Some(line))
}

/// Connects to the host and writes each queued line, connecting again after
/// any failure. Only ever writes.
fn send_lines(pending: Receiver<Vec<u8>>) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        // Without a runtime nothing is sent; the reader drains the pipe and
        // drops every line.
        return;
    };
    runtime.block_on(async move {
        let mut host: Option<VsockStream> = None;
        while let Ok(line) = pending.recv() {
            if host.is_none() {
                host = VsockStream::connect(VsockAddr::new(VMADDR_CID_HOST, HOSTED_LOG_VSOCK_PORT))
                    .await
                    .ok();
            }
            let Some(stream) = host.as_mut() else {
                // The host is not listening yet: this line is dropped.
                tokio::time::sleep(RECONNECT).await;
                continue;
            };
            if stream.write_all(&line).await.is_err() {
                host = None;
            }
        }
    });
}

/// Formats a guest boot failure message into bounded newline-terminated lines,
/// each keeping at most one byte over [`HOSTED_LOG_MAX_LINE`] so the host log
/// forwarder still detects truncation and escapes every byte uniformly (#6501).
fn format_boot_failure_lines(message: &str) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    for raw in message.as_bytes().split(|byte| *byte == b'\n') {
        if lines.len() >= BOOT_FAILURE_MAX_LINES {
            break;
        }
        if raw.is_empty() {
            continue;
        }
        let kept = &raw[..raw.len().min(HOSTED_LOG_MAX_LINE + 1)];
        let mut line = Vec::with_capacity(kept.len() + 1);
        line.extend_from_slice(kept);
        line.push(b'\n');
        lines.push(line);
    }
    lines
}

/// Writes a bounded guest boot failure message to an already-open log stream,
/// flushes it, and shuts down the write half.
pub async fn send_boot_failure_to<W: AsyncWrite + Unpin>(
    mut writer: W,
    message: &str,
) -> std::io::Result<()> {
    for line in format_boot_failure_lines(message) {
        writer.write_all(&line).await?;
    }
    writer.flush().await?;
    writer.shutdown().await
}

/// Best-effort delivery of a guest boot failure's error chain to the host log
/// channel ([`HOSTED_LOG_VSOCK_PORT`]) when running inside a hosted standard
/// guest. Bounded by [`BOOT_FAILURE_SEND_TIMEOUT`] and ignored if unavailable
/// so it never blocks exit or halt (#6501).
pub fn report_boot_failure(message: &str) {
    let Ok(cmdline) = std::fs::read("/proc/cmdline") else {
        return;
    };
    let bounded = &cmdline[..cmdline.len().min(CMDLINE_MAX_BYTES)];
    let Ok(command_line) = std::str::from_utf8(bounded) else {
        return;
    };
    if !hosted_guest(command_line) {
        return;
    }
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    runtime.block_on(async {
        // Best-effort diagnostic forwarding on fatal boot error; exit/halt proceeds either way.
        let _ = tokio::time::timeout(BOOT_FAILURE_SEND_TIMEOUT, async {
            let stream =
                VsockStream::connect(VsockAddr::new(VMADDR_CID_HOST, HOSTED_LOG_VSOCK_PORT))
                    .await?;
            send_boot_failure_to(stream, message).await
        })
        .await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines_of(input: &[u8]) -> Vec<Vec<u8>> {
        let mut reader = BufReader::with_capacity(16, input);
        std::iter::from_fn(|| read_line(&mut reader).unwrap()).collect()
    }

    #[test]
    fn lines_are_cut_whole_and_a_long_one_keeps_one_byte_over_its_limit() {
        let long = vec![b'a'; HOSTED_LOG_MAX_LINE + 100];
        let mut input = b"one\ntwo\n".to_vec();
        input.extend(&long);
        input.extend(b"\nlast");
        let lines = lines_of(&input);
        assert_eq!(lines[0], b"one\n");
        assert_eq!(lines[1], b"two\n");
        assert_eq!(lines[2].len(), HOSTED_LOG_MAX_LINE + 2);
        assert_eq!(lines[3], b"last\n");
        assert_eq!(lines.len(), 4);
    }

    #[test]
    fn a_full_queue_drops_lines_instead_of_waiting() {
        let (lines, pending) = std::sync::mpsc::sync_channel(2);
        let input = b"1\n2\n3\n4\n".to_vec();
        // Nothing receives until the reader has finished: it must not wait.
        read_lines(BufReader::new(&input[..]), &lines);
        drop(lines);
        assert_eq!(
            pending.iter().collect::<Vec<_>>(),
            [b"1\n".to_vec(), b"2\n".to_vec()]
        );
    }

    #[test]
    fn with_nothing_left_to_send_to_the_reader_still_drains_its_input() {
        let (lines, pending) = std::sync::mpsc::sync_channel(2);
        drop(pending);
        let input = b"1\n2\n3\n".to_vec();
        let mut reader = BufReader::new(&input[..]);
        read_lines(&mut reader, &lines);
        assert!(std::io::BufRead::fill_buf(&mut reader).unwrap().is_empty());
    }

    /// Fails its first read as interrupted, then reads its input.
    struct InterruptedOnce<'a>(bool, &'a [u8]);

    impl std::io::Read for InterruptedOnce<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if !self.0 {
                self.0 = true;
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            self.1.read(buffer)
        }
    }

    #[test]
    fn an_interrupted_read_is_read_again() {
        let (lines, pending) = std::sync::mpsc::sync_channel(4);
        read_lines(BufReader::new(InterruptedOnce(false, b"1\n2\n")), &lines);
        drop(lines);
        assert_eq!(
            pending.iter().collect::<Vec<_>>(),
            [b"1\n".to_vec(), b"2\n".to_vec()]
        );
    }

    #[test]
    fn a_local_vms_boot_makes_no_pipe() {
        hold("console=ttyS0 rdinit=/init panic=-1").unwrap();
        assert_eq!(writer_fd(), None);
    }

    #[tokio::test]
    async fn boot_failure_lines_are_bounded_and_written_to_log_stream() {
        let long = "x".repeat(HOSTED_LOG_MAX_LINE + 200);
        let mut message = format!("codewire guest probe failed: topology check\n{long}");
        for index in 0..(BOOT_FAILURE_MAX_LINES + 5) {
            message.push_str(&format!("\nline-{index}"));
        }
        let mut output = Vec::new();
        send_boot_failure_to(&mut output, &message).await.unwrap();
        let written: Vec<&[u8]> = output
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .collect();
        assert_eq!(written.len(), BOOT_FAILURE_MAX_LINES);
        assert_eq!(written[0], b"codewire guest probe failed: topology check");
        assert_eq!(written[1].len(), HOSTED_LOG_MAX_LINE + 1);
    }

    #[test]
    fn diagnostic_ring_keeps_bounded_tail_and_truncates_long_lines() {
        let mut ring = VecDeque::new();
        for idx in 0..(RECENT_DIAGNOSTIC_LINES + 5) {
            record_recent_line_in(&mut ring, format!("line-{idx}\n").as_bytes());
        }
        assert_eq!(ring.len(), RECENT_DIAGNOSTIC_LINES);
        assert_eq!(ring.front().map(String::as_str), Some("line-5"));
        assert_eq!(
            ring.back().map(String::as_str),
            Some(format!("line-{}", RECENT_DIAGNOSTIC_LINES + 4).as_str())
        );

        let long = format!("{}\r\n", "x".repeat(RECENT_DIAGNOSTIC_LINE_BYTES + 20));
        record_recent_line_in(&mut ring, long.as_bytes());
        let tail = ring.back().unwrap();
        assert!(tail.ends_with("..."));
        assert_eq!(tail.len(), RECENT_DIAGNOSTIC_LINE_BYTES + 3);
    }
}
