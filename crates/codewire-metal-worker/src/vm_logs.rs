//! Bounded, UTF-8 safe per-VM serial and supervisor log capture for
//! `GET /v1/vms/{vm_id}/logs` (#8109).
//!
//! Captures the unprivileged hosted-supervisor stderr stream (which carries
//! both supervisor lifecycle diagnostics and `guest-daemon: ` lines forwarded
//! from the guest's vsock log port) into a bounded per-VM ring buffer, and
//! provides a symlink-safe tail fallback for bare Cloud Hypervisor
//! `ch.stderr.log` files.

use std::collections::{HashMap, VecDeque};
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncBufReadExt as _, BufReader};
use tokio::process::ChildStderr;

/// Default number of trailing lines returned by `GET /v1/vms/{vm_id}/logs`.
pub const DEFAULT_VM_LOG_TAIL_LINES: usize = 500;
/// Hard upper bound on `tail` lines accepted by `GET /v1/vms/{vm_id}/logs`.
pub use codewire_metal_types::vm_logs::MAX_VM_LOG_TAIL_LINES;
/// Hard upper bound on response bytes (and per-VM in-memory log retention).
pub const MAX_VM_LOG_BYTES: usize = 512 * 1024;
/// Maximum retained byte length of a single sanitized log line.
const MAX_VM_LOG_LINE_BYTES: usize = 4 * 1024;
/// Maximum raw bytes read for a single line before discarding the remainder
/// until the next newline (prevents unbounded memory growth on newline-free
/// streams).
const MAX_RAW_READ_LINE_BYTES: usize = 8 * 1024;
/// Maximum number of lines retained per VM in memory.
const MAX_VM_LOG_STORED_LINES: usize = 2_000;
const TRUNCATED_SUFFIX: &str = "…[truncated]";

#[derive(Default)]
struct VmLogBufferInner {
    entries: VecDeque<(OffsetDateTime, String)>,
    total_bytes: usize,
}

/// Thread-safe bounded ring buffer of timestamped, sanitized UTF-8 log lines
/// for a single VM.
#[derive(Default)]
pub struct VmLogBuffer {
    inner: Mutex<VmLogBufferInner>,
}

impl VmLogBuffer {
    /// Creates an empty per-VM log buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sanitizes and appends a single raw log line with the current UTC
    /// timestamp, evicting oldest entries to stay within [`MAX_VM_LOG_BYTES`]
    /// and [`MAX_VM_LOG_STORED_LINES`].
    pub fn push_line(&self, raw_line: &[u8]) {
        self.push_line_at(OffsetDateTime::now_utc(), raw_line);
    }

    /// Like [`Self::push_line`], with an explicit timestamp (used by tests).
    pub fn push_line_at(&self, at: OffsetDateTime, raw_line: &[u8]) {
        let Some(clean) = sanitize_log_line(raw_line) else {
            return;
        };
        let entry_bytes = clean.len();
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        while inner.entries.len() >= MAX_VM_LOG_STORED_LINES
            || inner.total_bytes.saturating_add(entry_bytes) > MAX_VM_LOG_BYTES
        {
            let Some((_, oldest)) = inner.entries.pop_front() else {
                break;
            };
            inner.total_bytes = inner.total_bytes.saturating_sub(oldest.len());
        }
        inner.total_bytes = inner.total_bytes.saturating_add(entry_bytes);
        inner.entries.push_back((at, clean));
    }

    /// Returns the last `tail_lines` timestamped log lines, strictly capped at
    /// `max_bytes` (clamped to [`MAX_VM_LOG_BYTES`]) and guaranteed valid UTF-8.
    pub fn tail(&self, tail_lines: usize, max_bytes: usize) -> Vec<u8> {
        let tail_limit = tail_lines.min(MAX_VM_LOG_TAIL_LINES);
        let byte_limit = max_bytes.min(MAX_VM_LOG_BYTES);
        if tail_limit == 0 || byte_limit == 0 {
            return Vec::new();
        }
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.entries.is_empty() {
            return Vec::new();
        }
        let start = inner.entries.len().saturating_sub(tail_limit);
        let mut formatted: Vec<String> = Vec::with_capacity(inner.entries.len() - start);
        for (ts, line) in inner.entries.iter().skip(start) {
            if let Ok(ts_str) = ts.format(&Rfc3339) {
                formatted.push(format!("{ts_str} {line}\n"));
            }
        }
        pack_tail_lines(&formatted, byte_limit)
    }
}

/// Per-worker registry mapping active `vm_id`s to their bounded [`VmLogBuffer`].
#[derive(Default)]
pub struct VmLogStore {
    by_vm: Mutex<HashMap<String, Arc<VmLogBuffer>>>,
}

impl VmLogStore {
    /// Attaches an existing [`VmLogBuffer`] (for example from a spawned
    /// supervisor child or claimed warm-pool standby) to `vm_id`.
    pub fn attach(&self, vm_id: &str, buf: Arc<VmLogBuffer>) {
        self.by_vm
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), buf);
    }

    /// Appends a sanitized line to `vm_id`'s buffer, creating one if absent.
    pub fn record_line(&self, vm_id: &str, line: &str) {
        let buf = {
            let mut map = self.by_vm.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(
                map.entry(vm_id.to_owned())
                    .or_insert_with(|| Arc::new(VmLogBuffer::new())),
            )
        };
        buf.push_line(line.as_bytes());
    }

    /// Reads the tail of `vm_id`'s log buffer, bounded to `tail_lines` and
    /// `max_bytes`.
    pub fn tail(&self, vm_id: &str, tail_lines: usize, max_bytes: usize) -> Vec<u8> {
        let buf = {
            let map = self.by_vm.lock().unwrap_or_else(PoisonError::into_inner);
            map.get(vm_id).cloned()
        };
        match buf {
            Some(buf) => buf.tail(tail_lines, max_bytes),
            None => Vec::new(),
        }
    }

    /// Drops the log buffer for `vm_id` on VM destroy.
    pub fn remove(&self, vm_id: &str) {
        self.by_vm
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
    }
}

/// Spawns a background task that continuously drains a supervisor child's
/// piped `stderr` into `buf` so the pipe never stalls and every line is
/// captured in bounded memory.
pub fn spawn_stderr_drain(
    stderr: ChildStderr,
    buf: Arc<VmLogBuffer>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut reader = BufReader::new(stderr);
        let mut line = Vec::with_capacity(512);
        let mut discarding = false;
        loop {
            let chunk = match reader.fill_buf().await {
                Ok([]) | Err(_) => break,
                Ok(c) => c,
            };
            if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
                if !discarding {
                    let remaining = MAX_RAW_READ_LINE_BYTES.saturating_sub(line.len());
                    let take = nl_pos.min(remaining);
                    line.extend_from_slice(&chunk[..take]);
                    buf.push_line(&line);
                }
                line.clear();
                discarding = false;
                reader.consume(nl_pos + 1);
            } else {
                let len = chunk.len();
                if !discarding {
                    let remaining = MAX_RAW_READ_LINE_BYTES.saturating_sub(line.len());
                    let take = len.min(remaining);
                    line.extend_from_slice(&chunk[..take]);
                    if line.len() >= MAX_RAW_READ_LINE_BYTES {
                        buf.push_line(&line);
                        line.clear();
                        discarding = true;
                    }
                }
                reader.consume(len);
            }
        }
        if !discarding && !line.is_empty() {
            buf.push_line(&line);
        }
    })
}

/// Active background tasks draining re-attached holder stdout/stderr pipes into
/// a bounded [`VmLogBuffer`] so holder-owned VMMs writing >64 KiB never block
/// on full OS pipe buffers (#8109).
#[cfg(target_os = "linux")]
pub struct AdoptedLogDrains {
    handles: Vec<tokio::task::JoinHandle<()>>,
    _buffer: Arc<VmLogBuffer>,
}

#[cfg(target_os = "linux")]
impl AdoptedLogDrains {
    /// Spawns asynchronous drain tasks for any present stdout/stderr `OwnedFd`
    /// pipes, returning `None` when both descriptors are absent.
    pub fn from_reattached(
        stdout: Option<std::os::fd::OwnedFd>,
        stderr: Option<std::os::fd::OwnedFd>,
        buf: Arc<VmLogBuffer>,
    ) -> Option<Self> {
        let mut handles = Vec::new();
        for fd in [stdout, stderr].into_iter().flatten() {
            if let Some(handle) = spawn_owned_fd_drain(fd, Arc::clone(&buf)) {
                handles.push(handle);
            }
        }
        if handles.is_empty() {
            None
        } else {
            Some(Self {
                handles,
                _buffer: buf,
            })
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for AdoptedLogDrains {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

/// Spawns a background task draining an `OwnedFd` pipe into `buf`.
#[cfg(target_os = "linux")]
pub fn spawn_owned_fd_drain(
    fd: std::os::fd::OwnedFd,
    buf: Arc<VmLogBuffer>,
) -> Option<tokio::task::JoinHandle<()>> {
    let std_stderr = std::process::ChildStderr::from(fd);
    match ChildStderr::from_std(std_stderr) {
        Ok(async_pipe) => Some(spawn_stderr_drain(async_pipe, buf)),
        Err(err) => {
            tracing::warn!(
                error = %err,
                "failed converting reattached holder log pipe to async reader"
            );
            None
        }
    }
}

/// Reads the trailing `tail_lines` of a regular log file (such as
/// `<vm_state_dir>/ch.stderr.log`), bounded strictly to `max_bytes`, without
/// following symlinks or hardlinks.
pub fn tail_file_bytes(path: &Path, tail_lines: usize, max_bytes: usize) -> Vec<u8> {
    let tail_limit = tail_lines.min(MAX_VM_LOG_TAIL_LINES);
    let byte_limit = max_bytes.min(MAX_VM_LOG_BYTES);
    if tail_limit == 0 || byte_limit == 0 {
        return Vec::new();
    }
    #[cfg(target_os = "linux")]
    let mut file = match crate::fs_guard::open_regular_no_follow(path, libc::O_RDONLY, true) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };
    #[cfg(not(target_os = "linux"))]
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };

    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let file_len = meta.len();
    if file_len == 0 {
        return Vec::new();
    }
    // Read at most `byte_limit` bytes from the end of the file.
    let read_window = u64::try_from(byte_limit).unwrap_or(u64::MAX);
    let start_offset = file_len.saturating_sub(read_window);
    if file.seek(SeekFrom::Start(start_offset)).is_err() {
        return Vec::new();
    }
    let mut raw = Vec::new();
    if file.take(read_window).read_to_end(&mut raw).is_err() {
        return Vec::new();
    }

    // If we started mid-line, drop the partial leading line when there is a
    // following newline so output begins cleanly on a line boundary.
    let slice = if start_offset > 0
        && let Some(pos) = raw.iter().position(|&b| b == b'\n')
        && pos + 1 < raw.len()
    {
        &raw[pos + 1..]
    } else {
        &raw[..]
    };

    let mut lines: Vec<String> = Vec::new();
    for raw_line in slice.split(|&b| b == b'\n') {
        if let Some(clean) = sanitize_log_line(raw_line) {
            lines.push(format!("{clean}\n"));
        }
    }
    if lines.len() > tail_limit {
        lines.drain(..lines.len() - tail_limit);
    }
    pack_tail_lines(&lines, byte_limit)
}

fn sanitize_log_line(raw: &[u8]) -> Option<String> {
    let trimmed = trim_line_endings(raw);
    if trimmed.is_empty() {
        return None;
    }
    let decoded = String::from_utf8_lossy(trimmed);
    let mut cleaned = String::with_capacity(decoded.len().min(MAX_VM_LOG_LINE_BYTES));
    let mut truncated = false;
    let body_cap = MAX_VM_LOG_LINE_BYTES.saturating_sub(TRUNCATED_SUFFIX.len());
    for ch in decoded.chars() {
        let out_ch = if ch == '\t' || (!ch.is_control() && ch != '\u{7f}') {
            ch
        } else {
            '?'
        };
        if cleaned.len().saturating_add(out_ch.len_utf8()) > body_cap {
            truncated = true;
            break;
        }
        cleaned.push(out_ch);
    }
    if truncated {
        cleaned.push_str(TRUNCATED_SUFFIX);
    }
    if cleaned.trim().is_empty() {
        return None;
    }
    Some(cleaned)
}

fn trim_line_endings(mut raw: &[u8]) -> &[u8] {
    while let Some(&last) = raw.last() {
        if last == b'\n' || last == b'\r' {
            raw = &raw[..raw.len() - 1];
        } else {
            break;
        }
    }
    raw
}

fn pack_tail_lines(lines: &[String], byte_limit: usize) -> Vec<u8> {
    if lines.is_empty() || byte_limit == 0 {
        return Vec::new();
    }
    let mut kept: Vec<&str> = Vec::new();
    let mut total = 0usize;
    for entry in lines.iter().rev() {
        if total.saturating_add(entry.len()) > byte_limit {
            break;
        }
        total = total.saturating_add(entry.len());
        kept.push(entry.as_str());
    }
    if kept.is_empty() {
        // Even the single newest line exceeds `byte_limit`: return a UTF-8
        // char-boundary-safe prefix so callers never get silent empty output.
        let newest = lines[lines.len() - 1].as_str();
        let cut = floor_char_boundary(newest, byte_limit);
        return newest.as_bytes()[..cut].to_vec();
    }
    kept.reverse();
    let mut out = Vec::with_capacity(total);
    for entry in kept {
        out.extend_from_slice(entry.as_bytes());
    }
    out
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_respects_line_limit_and_byte_cap_and_utf8_boundaries() {
        let buf = VmLogBuffer::new();
        let base = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_700_000_000);
        for i in 0..10 {
            buf.push_line_at(
                base + time::Duration::seconds(i),
                format!("guest-daemon: line-{i} 日本語").as_bytes(),
            );
        }

        let tail3 = buf.tail(3, MAX_VM_LOG_BYTES);
        let text = std::str::from_utf8(&tail3).expect("valid utf-8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("line-7"));
        assert!(lines[1].contains("line-8"));
        assert!(lines[2].contains("line-9"));

        // Tight byte cap must stay <= cap and remain valid UTF-8 even across
        // multibyte characters.
        for cap in [1, 5, 20, 45, 80] {
            let bounded = buf.tail(10, cap);
            assert!(bounded.len() <= cap, "cap={cap} len={}", bounded.len());
            assert!(
                std::str::from_utf8(&bounded).is_ok(),
                "cap={cap} must produce valid UTF-8"
            );
        }
    }

    #[test]
    fn sanitizes_invalid_utf8_and_control_bytes() {
        let buf = VmLogBuffer::new();
        buf.push_line(b"hello\x00\x1b[31m\xff\xfeworld\r\n");
        let out = buf.tail(10, 4096);
        let text = std::str::from_utf8(&out).expect("valid utf-8");
        assert!(text.contains("hello"));
        assert!(text.contains("world"));
        assert!(!text.contains('\x00'));
        assert!(!text.contains('\x1b'));
    }

    #[test]
    fn tail_file_bytes_reads_regular_file_and_refuses_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("ch.stderr.log");
        std::fs::write(&log_path, "first\nsecond\nthird\nfourth\n").expect("write");

        let out = tail_file_bytes(&log_path, 2, 4096);
        assert_eq!(std::str::from_utf8(&out).unwrap(), "third\nfourth\n");

        #[cfg(target_os = "linux")]
        {
            let link_path = dir.path().join("link.log");
            std::os::unix::fs::symlink(&log_path, &link_path).expect("symlink");
            assert!(tail_file_bytes(&link_path, 10, 4096).is_empty());
        }
    }
}
