//! Host-side runtime record log buffer and live supervisor control bridge for
//! `metal-v2` suspend/resume and hibernate/restore (#8109 Gate 1).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{ChildStdin, ChildStdout};
use tokio::sync::oneshot;

use crate::error::WorkerError;

/// Maximum host-observed runtime record lines retained per VM in memory.
const MAX_LINES_PER_VM: usize = 512;
/// Timeout waiting for the per-VM supervisor child to acknowledge a `Wake`.
const WAKE_REPLY_TIMEOUT: Duration = Duration::from_secs(15);
/// Grace period to drain trailing `RuntimeRecord` lines from the supervisor
/// child's stdout after it exits on SIGTERM (e.g. `vm-hibernate-record`).
const READER_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Live control commands sent from `cw-metal-worker` to a running per-VM
/// hosted supervisor child over stdin after `Ready`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub(crate) enum HostedSupervisorLiveCommand {
    /// Wake a paused VM (`Suspender::wake()`), resuming Cloud Hypervisor and
    /// thawing `/workload` inside the guest.
    Wake,
}

/// Bounded per-VM ring buffer of host-emitted runtime record lines
/// (`vm-pause-record`, `vm-pause-state`, `vm-hibernate-record`), formatted
/// with RFC 3339 UTC timestamps matching `pause_records::read` and
/// `hibernate_records::read`.
#[derive(Default)]
pub(crate) struct RuntimeLogStore {
    by_vm: Mutex<HashMap<String, VecDeque<(OffsetDateTime, String)>>>,
}

impl RuntimeLogStore {
    pub(crate) fn record(&self, vm_id: &str, line: String) {
        self.record_at(vm_id, OffsetDateTime::now_utc(), line);
    }

    pub(crate) fn record_at(&self, vm_id: &str, at: OffsetDateTime, line: String) {
        let mut map = self.by_vm.lock().unwrap_or_else(PoisonError::into_inner);
        let buf = map.entry(vm_id.to_owned()).or_default();
        if buf.len() >= MAX_LINES_PER_VM {
            buf.pop_front();
        }
        buf.push_back((at, line));
    }

    pub(crate) fn remove(&self, vm_id: &str) {
        self.by_vm
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
    }

    pub(crate) fn read_since(&self, vm_id: &str, since: Duration, limit_bytes: usize) -> Vec<u8> {
        let now = OffsetDateTime::now_utc();
        let cutoff = now - time::Duration::try_from(since).unwrap_or(time::Duration::MAX);
        self.read_since_cutoff(vm_id, cutoff, limit_bytes)
    }

    fn read_since_cutoff(
        &self,
        vm_id: &str,
        cutoff: OffsetDateTime,
        limit_bytes: usize,
    ) -> Vec<u8> {
        if limit_bytes == 0 {
            return Vec::new();
        }
        let map = self.by_vm.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entries) = map.get(vm_id) else {
            return Vec::new();
        };
        let mut formatted: Vec<String> = Vec::new();
        for (ts, line) in entries {
            if *ts < cutoff {
                continue;
            }
            if let Ok(ts_str) = ts.format(&Rfc3339) {
                formatted.push(format!("{ts_str} {line}\n"));
            }
        }
        // Keep the newest lines fitting inside `limit_bytes`.
        let mut kept: Vec<&str> = Vec::new();
        let mut total = 0usize;
        for entry in formatted.iter().rev() {
            if total.saturating_add(entry.len()) > limit_bytes {
                break;
            }
            total = total.saturating_add(entry.len());
            kept.push(entry.as_str());
        }
        kept.reverse();
        let mut out = Vec::with_capacity(total);
        for entry in kept {
            out.extend_from_slice(entry.as_bytes());
        }
        out
    }
}

type WakeWaiter = oneshot::Sender<Result<(), String>>;

/// Live stdin/stdout control bridge to an active per-VM hosted supervisor
/// child, tracking pause and hibernate-armed state from host-emitted records.
pub(crate) struct SupervisorLiveBridge {
    stdin: tokio::sync::Mutex<ChildStdin>,
    wake_waiters: Arc<Mutex<VecDeque<WakeWaiter>>>,
    may_be_paused: Arc<AtomicBool>,
    hibernate_armed: Arc<AtomicBool>,
    reader_task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl SupervisorLiveBridge {
    pub(crate) fn spawn(
        vm_id: String,
        stdin: ChildStdin,
        stdout_reader: BufReader<ChildStdout>,
        runtime_logs: Arc<RuntimeLogStore>,
    ) -> Arc<Self> {
        let wake_waiters: Arc<Mutex<VecDeque<WakeWaiter>>> = Arc::new(Mutex::new(VecDeque::new()));
        let may_be_paused = Arc::new(AtomicBool::new(false));
        let hibernate_armed = Arc::new(AtomicBool::new(false));

        let waiters_bg = Arc::clone(&wake_waiters);
        let paused_bg = Arc::clone(&may_be_paused);
        let armed_bg = Arc::clone(&hibernate_armed);
        let reader_task = tokio::spawn(async move {
            let mut reader = stdout_reader;
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        match serde_json::from_str::<super::hosted_guest::HostedSupervisorReply>(
                            trimmed,
                        ) {
                            Ok(super::hosted_guest::HostedSupervisorReply::RuntimeRecord {
                                line: record,
                            }) => {
                                if record.contains("\"event\":\"paused\"") {
                                    paused_bg.store(true, Ordering::Release);
                                } else if record.contains("\"event\":\"resumed\"") {
                                    paused_bg.store(false, Ordering::Release);
                                }
                                runtime_logs.record(&vm_id, record);
                            }
                            Ok(super::hosted_guest::HostedSupervisorReply::HibernateArmed) => {
                                armed_bg.store(true, Ordering::Release);
                            }
                            Ok(super::hosted_guest::HostedSupervisorReply::Woke) => {
                                paused_bg.store(false, Ordering::Release);
                                if let Some(tx) = waiters_bg
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .pop_front()
                                {
                                    let _ = tx.send(Ok(()));
                                }
                            }
                            Ok(super::hosted_guest::HostedSupervisorReply::Error { message }) => {
                                if let Some(tx) = waiters_bg
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .pop_front()
                                {
                                    let _ = tx.send(Err(message));
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            let mut pending = waiters_bg.lock().unwrap_or_else(PoisonError::into_inner);
            while let Some(tx) = pending.pop_front() {
                let _ = tx.send(Err("hosted supervisor exited before replying".to_owned()));
            }
        });

        Arc::new(Self {
            stdin: tokio::sync::Mutex::new(stdin),
            wake_waiters,
            may_be_paused,
            hibernate_armed,
            reader_task: tokio::sync::Mutex::new(Some(reader_task)),
        })
    }

    pub(crate) fn may_be_paused(&self) -> bool {
        self.may_be_paused.load(Ordering::Acquire)
    }

    pub(crate) fn is_hibernate_armed(&self) -> bool {
        self.hibernate_armed.load(Ordering::Acquire)
    }

    /// Sends a live `Wake` command to the supervisor child and waits for it to
    /// resume Cloud Hypervisor and thaw guest `/workload`.
    pub(crate) async fn wake(&self) -> Result<(), WorkerError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut stdin = self.stdin.lock().await;
            self.wake_waiters
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push_back(tx);
            let mut payload = serde_json::to_string(&HostedSupervisorLiveCommand::Wake)
                .map_err(|err| WorkerError::Vmm(format!("encode supervisor wake: {err}")))?;
            payload.push('\n');
            if let Err(err) = stdin.write_all(payload.as_bytes()).await {
                let _ = self
                    .wake_waiters
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                return Err(WorkerError::Vmm(format!("write supervisor wake: {err}")));
            }
            if let Err(err) = stdin.flush().await {
                let _ = self
                    .wake_waiters
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                return Err(WorkerError::Vmm(format!("flush supervisor wake: {err}")));
            }
        }
        match tokio::time::timeout(WAKE_REPLY_TIMEOUT, rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(message))) => Err(WorkerError::Vmm(format!(
                "supervisor wake failed: {message}"
            ))),
            Ok(Err(_)) => Err(WorkerError::Vmm(
                "supervisor wake reply channel closed".to_owned(),
            )),
            Err(_) => Err(WorkerError::Vmm(
                "timed out waiting for supervisor wake".to_owned(),
            )),
        }
    }

    /// Waits briefly for the stdout reader task to drain any final
    /// `RuntimeRecord` lines (such as `vm-hibernate-record`) after the
    /// supervisor child exits.
    pub(crate) async fn finish_reader(&self) {
        let handle = self.reader_task.lock().await.take();
        if let Some(handle) = handle {
            let _ = tokio::time::timeout(READER_DRAIN_TIMEOUT, handle).await;
        }
    }
}

/// Reads line-delimited [`HostedSupervisorReply`] messages from a newly
/// launched supervisor child until a non-`RuntimeRecord` reply arrives,
/// recording any pre-`Ready` host runtime records (such as
/// `vm-hibernate-record {"event":"restored",...}` or `fallback`) into
/// `runtime_logs`.
pub(crate) async fn read_supervisor_reply_capturing_records(
    reader: &mut BufReader<ChildStdout>,
    runtime_logs: &RuntimeLogStore,
    vm_id: &str,
) -> Result<Option<super::hosted_guest::HostedSupervisorReply>, WorkerError> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await.map_err(|err| {
            WorkerError::Vmm(format!("read hosted supervisor reply for {vm_id}: {err}"))
        })?;
        if n == 0 {
            return Ok(None);
        }
        let reply: super::hosted_guest::HostedSupervisorReply = serde_json::from_str(line.trim())
            .map_err(|err| {
            WorkerError::Vmm(format!("decode hosted supervisor reply for {vm_id}: {err}"))
        })?;
        match reply {
            super::hosted_guest::HostedSupervisorReply::RuntimeRecord { line: record } => {
                runtime_logs.record(vm_id, record);
            }
            other => return Ok(Some(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_log_store_formats_rfc3339_filters_since_and_bounds_bytes() {
        let store = RuntimeLogStore::default();
        let now = OffsetDateTime::now_utc();
        let old = now - time::Duration::seconds(300);
        let recent = now - time::Duration::seconds(5);
        store.record_at(
            "vm-1",
            old,
            "standard runtime: vm-pause-record {\"event\":\"paused\",\"generation\":1,\"sequence\":1,\"at_unix_ms\":1}".into(),
        );
        store.record_at(
            "vm-1",
            recent,
            "standard runtime: vm-pause-record {\"event\":\"resumed\",\"generation\":1,\"sequence\":2,\"at_unix_ms\":2}".into(),
        );

        let log = store.read_since("vm-1", Duration::from_secs(60), 8 * 1024 * 1024);
        let text = String::from_utf8(log).unwrap();
        assert!(!text.contains("\"event\":\"paused\""));
        assert!(text.contains("standard runtime: vm-pause-record {\"event\":\"resumed\""));
        let (ts, rest) = text.trim().split_once(' ').unwrap();
        assert!(OffsetDateTime::parse(ts, &Rfc3339).is_ok());
        assert!(rest.starts_with("standard runtime: vm-pause-record "));

        // Tiny limit keeps 0 lines when even the newest line exceeds it.
        assert!(
            store
                .read_since("vm-1", Duration::from_secs(60), 5)
                .is_empty()
        );

        store.remove("vm-1");
        assert!(
            store
                .read_since("vm-1", Duration::from_secs(600), 8192)
                .is_empty()
        );
    }
}
