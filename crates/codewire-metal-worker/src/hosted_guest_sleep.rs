//! Host-side runtime record log buffer and live supervisor control bridge for
//! `metal-v2` suspend/resume and hibernate/restore (#8109 Gate 1).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub(crate) enum HostedSupervisorLiveCommand {
    /// Wake a paused VM (`Suspender::wake()`), resuming Cloud Hypervisor and
    /// thawing `/workload` inside the guest.
    Wake,
    /// Sync and cleanly unmount all persistent volumes inside the guest before
    /// VMM teardown so immediate reattach observes clean ext4 state (#8109).
    DetachVolumes,
    /// Run a bounded `syncfs` + `FITRIM` pass inside the guest before sparse
    /// snapshot capture or direct suspend (#9045).
    TrimFilesystems { budget_ms: u64 },
    /// Expand the guest `/state` (`CWSTATE1`) ext4 filesystem online after
    /// host-side Cloud Hypervisor `PUT /api/v1/vm.resize-disk` (#9109).
    ResizeStateFilesystem { target_bytes: u64 },
    /// Update the supervisor's recorded live vCPU and memory shape after an
    /// in-place `PUT /api/v1/vm.resize` hotplug so subsequent checkpoints and
    /// hibernations record the active topology (#9041).
    UpdateResources {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vcpus: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        memory_mib: Option<u32>,
    },
    /// Start a per-VM host-terminated Direct-UDP WireGuard peer inside
    /// `__metal-hosted-supervisor` so active `cw shell` sessions survive
    /// `cw-metal-worker` restarts with zero dropped packets (#8109).
    StartDirectUdp {
        spec: Box<crate::direct_udp::SupervisorDirectUdpSpec>,
    },
    /// Permanently destroy the VM, skipping guest ACPI poweroff and
    /// hibernation so Cloud Hypervisor exits cleanly via `vmm.shutdown` /
    /// `SIGTERM` without waiting on guest poweroff or getting `SIGKILL`ed.
    Destroy,
}

/// Bounded timeout waiting for guest volume sync + unmount during destroy.
pub(crate) const DETACH_VOLUMES_TIMEOUT: Duration = Duration::from_secs(2);
/// Extra headroom added to a guest `TrimFilesystems` budget for local
/// supervisor pipe round-trip latency.
const TRIM_FILESYSTEMS_REPLY_SLACK: Duration = Duration::from_millis(500);
/// Bounded timeout waiting for the supervisor child to acknowledge a live
/// resource metadata update over the local stdin/stdout pipe.
const UPDATE_RESOURCES_TIMEOUT: Duration = Duration::from_secs(2);
/// Bounded timeout waiting for guest online `/state` ext4 expansion after
/// host-side `vm.resize-disk` (#9109).
const RESIZE_STATE_FILESYSTEM_TIMEOUT: Duration = Duration::from_secs(15);

/// Bounded timeout for sending a fire-and-forget `Destroy` command over stdin.
const DESTROY_WRITE_TIMEOUT: Duration = Duration::from_millis(250);

/// Structured sub-phase timings for the `rebind-ok` restore tail (#8540):
/// vsock handshake, guest clock step, credential rotation, and network rekey.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebindOkSubPhaseTimings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vsock_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_step_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_rotation_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_rekey_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_rebind_ms: Option<u64>,
}

impl RebindOkSubPhaseTimings {
    /// Returns `true` if at least one sub-phase or total timing was captured.
    pub fn has_any(&self) -> bool {
        self.vsock_ms.is_some()
            || self.clock_step_ms.is_some()
            || self.credential_rotation_ms.is_some()
            || self.network_rekey_ms.is_some()
            || self.total_rebind_ms.is_some()
    }

    /// Residual time (ms) inside `total_rebind_ms` not accounted for by the
    /// four named sub-phases.
    pub fn unaccounted_ms(&self) -> Option<u64> {
        let total = self.total_rebind_ms?;
        let known = self
            .vsock_ms
            .unwrap_or(0)
            .saturating_add(self.clock_step_ms.unwrap_or(0))
            .saturating_add(self.credential_rotation_ms.unwrap_or(0))
            .saturating_add(self.network_rekey_ms.unwrap_or(0));
        Some(total.saturating_sub(known))
    }

    /// Extract structured `rebind-ok` sub-phase timings from a host runtime
    /// record line (`vm-hibernate-record` or `vm-rebind-record`).
    pub fn parse_from_runtime_record(line: &str) -> Option<Self> {
        let json_start = line.find('{')?;
        let val: serde_json::Value = serde_json::from_str(&line[json_start..]).ok()?;
        let obj = val.as_object()?;
        let phases = obj.get("rebind_phases").and_then(|v| v.as_object());

        let pick = |nested_key: &str, flat_key: &str| -> Option<u64> {
            phases
                .and_then(|p| p.get(nested_key))
                .and_then(|v| v.as_u64())
                .or_else(|| obj.get(flat_key).and_then(|v| v.as_u64()))
        };

        let timings = Self {
            vsock_ms: pick("vsock_ms", "rebind_vsock_ms"),
            clock_step_ms: pick("clock_step_ms", "rebind_clock_step_ms"),
            credential_rotation_ms: pick("credential_rotation_ms", "rebind_credential_rotation_ms"),
            network_rekey_ms: pick("network_rekey_ms", "rebind_network_rekey_ms"),
            total_rebind_ms: phases
                .and_then(|p| p.get("total_rebind_ms"))
                .and_then(|v| v.as_u64())
                .or_else(|| obj.get("rebind_total_ms").and_then(|v| v.as_u64()))
                .or_else(|| obj.get("rebind_ms").and_then(|v| v.as_u64())),
        };
        timings.has_any().then_some(timings)
    }

    /// Format a structured `vm-rebind-record` runtime log line carrying the
    /// `rebind-ok` sub-phase breakdown.
    pub fn format_runtime_record(&self, vm_id: &str, generation: u64) -> String {
        let payload = serde_json::json!({
            "event": "rebind_ok_profile",
            "vm_id": vm_id,
            "generation": generation,
            "rebind_phases": {
                "vsock_ms": self.vsock_ms,
                "clock_step_ms": self.clock_step_ms,
                "credential_rotation_ms": self.credential_rotation_ms,
                "network_rekey_ms": self.network_rekey_ms,
                "total_rebind_ms": self.total_rebind_ms,
                "unaccounted_ms": self.unaccounted_ms(),
            }
        });
        format!("standard runtime: vm-rebind-record {payload}")
    }

    /// Emit a structured tracing event for `rebind-ok` tail profiling.
    pub fn emit_tracing(&self, vm_id: &str) {
        tracing::info!(
            target: "codewire_metal_worker::rebind_profile",
            vm_id = %vm_id,
            vsock_ms = ?self.vsock_ms,
            clock_step_ms = ?self.clock_step_ms,
            credential_rotation_ms = ?self.credential_rotation_ms,
            network_rekey_ms = ?self.network_rekey_ms,
            total_rebind_ms = ?self.total_rebind_ms,
            unaccounted_ms = ?self.unaccounted_ms(),
            "metal-v2 rebind-ok sub-phase profile"
        );
    }
}

/// Monotonic sub-phase timer for profiling a single `rebind-ok` sequence.
#[derive(Debug)]
pub struct RebindOkTimer {
    started: Instant,
    vsock_ms: Option<u64>,
    clock_step_ms: Option<u64>,
    credential_rotation_ms: Option<u64>,
    network_rekey_ms: Option<u64>,
}

impl Default for RebindOkTimer {
    fn default() -> Self {
        Self::start()
    }
}

impl RebindOkTimer {
    pub fn start() -> Self {
        Self {
            started: Instant::now(),
            vsock_ms: None,
            clock_step_ms: None,
            credential_rotation_ms: None,
            network_rekey_ms: None,
        }
    }

    pub fn record_vsock(&mut self, duration: Duration) {
        self.vsock_ms = Some(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX));
    }

    pub fn record_clock_step(&mut self, duration: Duration) {
        self.clock_step_ms = Some(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX));
    }

    pub fn record_credential_rotation(&mut self, duration: Duration) {
        self.credential_rotation_ms = Some(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX));
    }

    pub fn record_network_rekey(&mut self, duration: Duration) {
        self.network_rekey_ms = Some(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX));
    }

    pub fn finish(self) -> RebindOkSubPhaseTimings {
        let total_rebind_ms =
            Some(u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX));
        RebindOkSubPhaseTimings {
            vsock_ms: self.vsock_ms,
            clock_step_ms: self.clock_step_ms,
            credential_rotation_ms: self.credential_rotation_ms,
            network_rekey_ms: self.network_rekey_ms,
            total_rebind_ms,
        }
    }
}

/// Bounded per-VM ring buffer of host-emitted runtime record lines
/// (`vm-pause-record`, `vm-pause-state`, `vm-hibernate-record`,
/// `vm-rebind-record`), formatted with RFC 3339 UTC timestamps matching
/// `pause_records::read` and `hibernate_records::read`.
#[derive(Default)]
pub struct RuntimeLogStore {
    by_vm: Mutex<HashMap<String, VecDeque<(OffsetDateTime, String)>>>,
    rebind_profiles: Mutex<HashMap<String, RebindOkSubPhaseTimings>>,
}

impl RuntimeLogStore {
    pub fn record(&self, vm_id: &str, line: String) {
        self.record_at(vm_id, OffsetDateTime::now_utc(), line);
    }

    pub fn record_at(&self, vm_id: &str, at: OffsetDateTime, line: String) {
        if let Some(timings) = RebindOkSubPhaseTimings::parse_from_runtime_record(&line) {
            timings.emit_tracing(vm_id);
            self.rebind_profiles
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(vm_id.to_owned(), timings);
        }
        let mut map = self.by_vm.lock().unwrap_or_else(PoisonError::into_inner);
        let buf = map.entry(vm_id.to_owned()).or_default();
        if buf.len() >= MAX_LINES_PER_VM {
            buf.pop_front();
        }
        buf.push_back((at, line));
    }

    /// Record an explicit structured `rebind-ok` sub-phase profile for `vm_id`,
    /// emitting a structured tracing event and appending a `vm-rebind-record`
    /// line to the VM's runtime log buffer.
    pub fn record_rebind_profile(
        &self,
        vm_id: &str,
        generation: u64,
        timings: RebindOkSubPhaseTimings,
    ) {
        let line = timings.format_runtime_record(vm_id, generation);
        self.record(vm_id, line);
    }

    /// Return the most recent parsed `rebind-ok` sub-phase timings for `vm_id`.
    pub fn last_rebind_timings(&self, vm_id: &str) -> Option<RebindOkSubPhaseTimings> {
        self.rebind_profiles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .copied()
    }

    pub fn remove(&self, vm_id: &str) {
        self.by_vm
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        self.rebind_profiles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
    }

    pub fn read_since(&self, vm_id: &str, since: Duration, limit_bytes: usize) -> Vec<u8> {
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
    detach_waiters: Arc<Mutex<VecDeque<WakeWaiter>>>,
    trim_waiters: Arc<Mutex<VecDeque<WakeWaiter>>>,
    resize_fs_waiters: Arc<Mutex<VecDeque<WakeWaiter>>>,
    resources_waiters: Arc<Mutex<VecDeque<WakeWaiter>>>,
    direct_udp_waiters: Arc<Mutex<VecDeque<WakeWaiter>>>,
    may_be_paused: Arc<AtomicBool>,
    hibernate_armed: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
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
        let detach_waiters: Arc<Mutex<VecDeque<WakeWaiter>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let trim_waiters: Arc<Mutex<VecDeque<WakeWaiter>>> = Arc::new(Mutex::new(VecDeque::new()));
        let resize_fs_waiters: Arc<Mutex<VecDeque<WakeWaiter>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let resources_waiters: Arc<Mutex<VecDeque<WakeWaiter>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let direct_udp_waiters: Arc<Mutex<VecDeque<WakeWaiter>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let may_be_paused = Arc::new(AtomicBool::new(false));
        let hibernate_armed = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));

        let waiters_bg = Arc::clone(&wake_waiters);
        let detach_bg = Arc::clone(&detach_waiters);
        let trim_bg = Arc::clone(&trim_waiters);
        let resize_fs_bg = Arc::clone(&resize_fs_waiters);
        let resources_bg = Arc::clone(&resources_waiters);
        let direct_udp_bg = Arc::clone(&direct_udp_waiters);
        let paused_bg = Arc::clone(&may_be_paused);
        let armed_bg = Arc::clone(&hibernate_armed);
        let exited_bg = Arc::clone(&exited);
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
                            Ok(super::hosted_guest::HostedSupervisorReply::VolumesDetached) => {
                                if let Some(tx) = detach_bg
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .pop_front()
                                {
                                    let _ = tx.send(Ok(()));
                                }
                            }
                            Ok(super::hosted_guest::HostedSupervisorReply::FilesystemsTrimmed) => {
                                if let Some(tx) = trim_bg
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .pop_front()
                                {
                                    let _ = tx.send(Ok(()));
                                }
                            }
                            Ok(
                                super::hosted_guest::HostedSupervisorReply::StateFilesystemResized,
                            ) => {
                                if let Some(tx) = resize_fs_bg
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .pop_front()
                                {
                                    let _ = tx.send(Ok(()));
                                }
                            }
                            Ok(super::hosted_guest::HostedSupervisorReply::ResourcesUpdated) => {
                                if let Some(tx) = resources_bg
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .pop_front()
                                {
                                    let _ = tx.send(Ok(()));
                                }
                            }
                            Ok(super::hosted_guest::HostedSupervisorReply::DirectUdpStarted {
                                ..
                            }) => {
                                if let Some(tx) = direct_udp_bg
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
                                } else if let Some(tx) = detach_bg
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .pop_front()
                                {
                                    let _ = tx.send(Err(message));
                                } else if let Some(tx) = trim_bg
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .pop_front()
                                {
                                    let _ = tx.send(Err(message));
                                } else if let Some(tx) = resize_fs_bg
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .pop_front()
                                {
                                    let _ = tx.send(Err(message));
                                } else if let Some(tx) = resources_bg
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .pop_front()
                                {
                                    let _ = tx.send(Err(message));
                                } else if let Some(tx) = direct_udp_bg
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
            exited_bg.store(true, Ordering::Release);
            let mut pending = waiters_bg.lock().unwrap_or_else(PoisonError::into_inner);
            while let Some(tx) = pending.pop_front() {
                let _ = tx.send(Err("hosted supervisor exited before replying".to_owned()));
            }
            let mut pending_detach = detach_bg.lock().unwrap_or_else(PoisonError::into_inner);
            while let Some(tx) = pending_detach.pop_front() {
                let _ = tx.send(Err("hosted supervisor exited before replying".to_owned()));
            }
            let mut pending_trim = trim_bg.lock().unwrap_or_else(PoisonError::into_inner);
            while let Some(tx) = pending_trim.pop_front() {
                let _ = tx.send(Err("hosted supervisor exited before replying".to_owned()));
            }
            let mut pending_resize_fs = resize_fs_bg.lock().unwrap_or_else(PoisonError::into_inner);
            while let Some(tx) = pending_resize_fs.pop_front() {
                let _ = tx.send(Err("hosted supervisor exited before replying".to_owned()));
            }
            let mut pending_resources = resources_bg.lock().unwrap_or_else(PoisonError::into_inner);
            while let Some(tx) = pending_resources.pop_front() {
                let _ = tx.send(Err("hosted supervisor exited before replying".to_owned()));
            }
            let mut pending_direct_udp =
                direct_udp_bg.lock().unwrap_or_else(PoisonError::into_inner);
            while let Some(tx) = pending_direct_udp.pop_front() {
                let _ = tx.send(Err("hosted supervisor exited before replying".to_owned()));
            }
        });

        Arc::new(Self {
            stdin: tokio::sync::Mutex::new(stdin),
            wake_waiters,
            detach_waiters,
            trim_waiters,
            resize_fs_waiters,
            resources_waiters,
            direct_udp_waiters,
            may_be_paused,
            hibernate_armed,
            exited,
            reader_task: tokio::sync::Mutex::new(Some(reader_task)),
        })
    }

    pub(crate) fn may_be_paused(&self) -> bool {
        self.may_be_paused.load(Ordering::Acquire)
    }

    pub(crate) fn is_hibernate_armed(&self) -> bool {
        self.hibernate_armed.load(Ordering::Acquire)
    }

    pub(crate) fn has_exited(&self) -> bool {
        self.exited.load(Ordering::Acquire)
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

    /// Synchronizes the supervisor child's live vCPU / memory metadata after an
    /// in-place `PUT /api/v1/vm.resize` hotplug so subsequent live checkpoints
    /// and hibernations record the updated shape (#9041).
    pub(crate) async fn update_resources(
        &self,
        vcpus: Option<u32>,
        memory_mib: Option<u32>,
    ) -> Result<(), WorkerError> {
        if vcpus.is_none() && memory_mib.is_none() {
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        {
            let mut stdin = self.stdin.lock().await;
            self.resources_waiters
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push_back(tx);
            let mut payload =
                serde_json::to_string(&HostedSupervisorLiveCommand::UpdateResources {
                    vcpus,
                    memory_mib,
                })
                .map_err(|err| {
                    WorkerError::Vmm(format!("encode supervisor update_resources: {err}"))
                })?;
            payload.push('\n');
            if let Err(err) = stdin.write_all(payload.as_bytes()).await {
                let _ = self
                    .resources_waiters
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                return Err(WorkerError::Vmm(format!(
                    "write supervisor update_resources: {err}"
                )));
            }
            if let Err(err) = stdin.flush().await {
                let _ = self
                    .resources_waiters
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                return Err(WorkerError::Vmm(format!(
                    "flush supervisor update_resources: {err}"
                )));
            }
        }
        match tokio::time::timeout(UPDATE_RESOURCES_TIMEOUT, rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(message))) => Err(WorkerError::Vmm(format!(
                "supervisor update_resources failed: {message}"
            ))),
            Ok(Err(_)) => Err(WorkerError::Vmm(
                "supervisor update_resources reply channel closed".to_owned(),
            )),
            Err(_) => Err(WorkerError::Vmm(
                "timed out waiting for supervisor update_resources".to_owned(),
            )),
        }
    }

    /// Best-effort bounded request for the guest to sync and cleanly unmount
    /// persistent volumes before VMM teardown (#8109).
    pub(crate) async fn detach_volumes_best_effort(&self, timeout: Duration) {
        let Ok(mut payload) = serde_json::to_string(&HostedSupervisorLiveCommand::DetachVolumes)
        else {
            return;
        };
        payload.push('\n');
        let (tx, rx) = oneshot::channel();
        {
            let mut stdin = self.stdin.lock().await;
            self.detach_waiters
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push_back(tx);
            if stdin.write_all(payload.as_bytes()).await.is_err() || stdin.flush().await.is_err() {
                let _ = self
                    .detach_waiters
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                return;
            }
        }
        // Best-effort bounded wait: if the guest already exited or predates
        // `DetachVolumes`, CH shutdown + host-side fsync/detach still run next.
        let _ = tokio::time::timeout(timeout, rx).await;
    }

    /// Sends a bounded `TrimFilesystems` command to the supervisor child so the
    /// guest runs `syncfs` + `FITRIM` before sparse snapshot capture or direct
    /// suspend (#9045).
    pub(crate) async fn trim_filesystems(&self, budget: Duration) -> Result<(), WorkerError> {
        let budget_ms = u64::try_from(budget.as_millis())
            .unwrap_or(10_000)
            .clamp(1, 10_000);
        let (tx, rx) = oneshot::channel();
        {
            let mut stdin = self.stdin.lock().await;
            self.trim_waiters
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push_back(tx);
            let mut payload =
                serde_json::to_string(&HostedSupervisorLiveCommand::TrimFilesystems { budget_ms })
                    .map_err(|err| {
                        WorkerError::Vmm(format!("encode supervisor trim_filesystems: {err}"))
                    })?;
            payload.push('\n');
            if let Err(err) = stdin.write_all(payload.as_bytes()).await {
                let _ = self
                    .trim_waiters
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                return Err(WorkerError::Vmm(format!(
                    "write supervisor trim_filesystems: {err}"
                )));
            }
            if let Err(err) = stdin.flush().await {
                let _ = self
                    .trim_waiters
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                return Err(WorkerError::Vmm(format!(
                    "flush supervisor trim_filesystems: {err}"
                )));
            }
        }
        let wait = Duration::from_millis(budget_ms).saturating_add(TRIM_FILESYSTEMS_REPLY_SLACK);
        match tokio::time::timeout(wait, rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(message))) => Err(WorkerError::Vmm(format!(
                "supervisor trim_filesystems failed: {message}"
            ))),
            Ok(Err(_)) => Err(WorkerError::Vmm(
                "supervisor trim_filesystems reply channel closed".to_owned(),
            )),
            Err(_) => Err(WorkerError::Vmm(
                "timed out waiting for supervisor trim_filesystems".to_owned(),
            )),
        }
    }

    /// Sends a `ResizeStateFilesystem` command to the supervisor child so the
    /// guest expands `/state` (`CWSTATE1`) online via `resize2fs` /
    /// `EXT4_IOC_RESIZE_FS` after host-side `vm.resize-disk` (#9109).
    pub(crate) async fn resize_state_filesystem(
        &self,
        target_bytes: u64,
    ) -> Result<(), WorkerError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut stdin = self.stdin.lock().await;
            self.resize_fs_waiters
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push_back(tx);
            let mut payload =
                serde_json::to_string(&HostedSupervisorLiveCommand::ResizeStateFilesystem {
                    target_bytes,
                })
                .map_err(|err| {
                    WorkerError::Vmm(format!("encode supervisor resize_state_filesystem: {err}"))
                })?;
            payload.push('\n');
            if let Err(err) = stdin.write_all(payload.as_bytes()).await {
                let _ = self
                    .resize_fs_waiters
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                return Err(WorkerError::Vmm(format!(
                    "write supervisor resize_state_filesystem: {err}"
                )));
            }
            if let Err(err) = stdin.flush().await {
                let _ = self
                    .resize_fs_waiters
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                return Err(WorkerError::Vmm(format!(
                    "flush supervisor resize_state_filesystem: {err}"
                )));
            }
        }
        match tokio::time::timeout(RESIZE_STATE_FILESYSTEM_TIMEOUT, rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(message))) => Err(WorkerError::Vmm(format!(
                "supervisor resize_state_filesystem failed: {message}"
            ))),
            Ok(Err(_)) => Err(WorkerError::Vmm(
                "supervisor resize_state_filesystem reply channel closed".to_owned(),
            )),
            Err(_) => Err(WorkerError::Vmm(
                "timed out waiting for supervisor resize_state_filesystem".to_owned(),
            )),
        }
    }

    /// Starts the per-VM Direct-UDP WireGuard peer inside
    /// `__metal-hosted-supervisor` so active `cw shell` sessions survive
    /// `cw-metal-worker` restarts (#8109).
    pub(crate) async fn start_direct_udp(
        &self,
        spec: crate::direct_udp::SupervisorDirectUdpSpec,
    ) -> Result<(), WorkerError> {
        if self.exited.load(Ordering::Acquire) {
            return Err(WorkerError::Vmm(
                "hosted supervisor already exited before start_direct_udp".to_owned(),
            ));
        }
        let mut payload = serde_json::to_string(&HostedSupervisorLiveCommand::StartDirectUdp {
            spec: Box::new(spec),
        })
        .map_err(|err| WorkerError::Vmm(format!("serialize start_direct_udp: {err}")))?;
        payload.push('\n');
        let (tx, rx) = oneshot::channel();
        self.direct_udp_waiters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(tx);
        {
            let mut stdin = self.stdin.lock().await;
            if let Err(err) = stdin.write_all(payload.as_bytes()).await {
                let _ = self
                    .direct_udp_waiters
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                return Err(WorkerError::Vmm(format!(
                    "write supervisor start_direct_udp: {err}"
                )));
            }
            if let Err(err) = stdin.flush().await {
                let _ = self
                    .direct_udp_waiters
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                return Err(WorkerError::Vmm(format!(
                    "flush supervisor start_direct_udp: {err}"
                )));
            }
        }
        match tokio::time::timeout(UPDATE_RESOURCES_TIMEOUT, rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(message))) => Err(WorkerError::Vmm(format!(
                "supervisor start_direct_udp failed: {message}"
            ))),
            Ok(Err(_)) => Err(WorkerError::Vmm(
                "supervisor start_direct_udp reply channel closed".to_owned(),
            )),
            Err(_) => Err(WorkerError::Vmm(
                "timed out waiting for supervisor start_direct_udp".to_owned(),
            )),
        }
    }

    /// Sends a best-effort `Destroy` command to the supervisor child so it
    /// skips guest ACPI poweroff and hibernation and tears down Cloud
    /// Hypervisor cleanly via `stop_discarding_guest_state`.
    pub(crate) async fn request_destroy(&self) {
        let Ok(mut payload) = serde_json::to_string(&HostedSupervisorLiveCommand::Destroy) else {
            return;
        };
        payload.push('\n');
        // Best-effort bounded write: if the supervisor already exited or is
        // wedged, direct CH API shutdown + SIGTERM/SIGKILL still run next.
        let _ = tokio::time::timeout(DESTROY_WRITE_TIMEOUT, async {
            let mut stdin = self.stdin.lock().await;
            let _ = stdin.write_all(payload.as_bytes()).await;
            let _ = stdin.flush().await;
        })
        .await;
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

    #[test]
    fn rebind_ok_sub_phase_timings_parse_format_and_store_profiles() {
        let mut timer = RebindOkTimer::start();
        timer.record_vsock(Duration::from_millis(18));
        timer.record_clock_step(Duration::from_millis(7));
        timer.record_credential_rotation(Duration::from_millis(31));
        timer.record_network_rekey(Duration::from_millis(14));
        let mut timings = timer.finish();
        timings.total_rebind_ms = Some(85);
        assert_eq!(timings.unaccounted_ms(), Some(15));

        let store = RuntimeLogStore::default();
        store.record_rebind_profile("vm-rebind-1", 3, timings);
        assert_eq!(store.last_rebind_timings("vm-rebind-1"), Some(timings));

        let log = String::from_utf8(store.read_since("vm-rebind-1", Duration::from_secs(60), 8192))
            .unwrap();
        assert!(log.contains("vm-rebind-record"));
        assert!(log.contains("\"vsock_ms\":18"));
        assert!(log.contains("\"clock_step_ms\":7"));
        assert!(log.contains("\"credential_rotation_ms\":31"));
        assert!(log.contains("\"network_rekey_ms\":14"));

        // Flat hibernate-record fields also parse cleanly.
        let flat = "standard runtime: vm-hibernate-record {\"event\":\"restored\",\"rebind_vsock_ms\":12,\"rebind_clock_step_ms\":5,\"rebind_credential_rotation_ms\":20,\"rebind_network_rekey_ms\":9,\"rebind_total_ms\":50}";
        store.record("vm-rebind-2", flat.to_owned());
        let parsed = store
            .last_rebind_timings("vm-rebind-2")
            .expect("parsed flat rebind profile");
        assert_eq!(parsed.vsock_ms, Some(12));
        assert_eq!(parsed.clock_step_ms, Some(5));
        assert_eq!(parsed.credential_rotation_ms, Some(20));
        assert_eq!(parsed.network_rekey_ms, Some(9));
        assert_eq!(parsed.total_rebind_ms, Some(50));
        assert_eq!(parsed.unaccounted_ms(), Some(4));

        store.remove("vm-rebind-1");
        assert_eq!(store.last_rebind_timings("vm-rebind-1"), None);
    }

    #[tokio::test]
    async fn live_bridge_request_destroy_sends_destroy_command_without_blocking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_path = dir.path().join("destroy-cmd.json");
        let mut child = tokio::process::Command::new("sh")
            .arg("-c")
            .arg("read line; printf '%s\\n' \"$line\" > \"$1\"")
            .arg("sh")
            .arg(&out_path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sh");

        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let bridge = SupervisorLiveBridge::spawn(
            "vm-destroy-test".to_owned(),
            stdin,
            stdout,
            Arc::new(RuntimeLogStore::default()),
        );
        bridge.request_destroy().await;
        let status = tokio::time::timeout(Duration::from_secs(2), child.wait())
            .await
            .expect("child exits after reading destroy command")
            .expect("wait");
        assert!(status.success());
        bridge.finish_reader().await;

        let raw = std::fs::read_to_string(&out_path).expect("read captured destroy command");
        let decoded: HostedSupervisorLiveCommand =
            serde_json::from_str(raw.trim()).expect("decode destroy command");
        assert_eq!(decoded, HostedSupervisorLiveCommand::Destroy);
    }

    #[tokio::test]
    async fn live_bridge_trim_filesystems_round_trips_command_and_reply() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_path = dir.path().join("trim-cmd.json");
        let mut child = tokio::process::Command::new("sh")
            .arg("-c")
            .arg("read line; printf '%s\\n' \"$line\" > \"$1\"; printf '{\"status\":\"filesystems_trimmed\"}\\n'")
            .arg("sh")
            .arg(&out_path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sh");

        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let bridge = SupervisorLiveBridge::spawn(
            "vm-trim-test".to_owned(),
            stdin,
            stdout,
            Arc::new(RuntimeLogStore::default()),
        );
        bridge
            .trim_filesystems(Duration::from_millis(350))
            .await
            .expect("trim_filesystems should succeed");
        let status = tokio::time::timeout(Duration::from_secs(2), child.wait())
            .await
            .expect("child exits")
            .expect("wait");
        assert!(status.success());
        bridge.finish_reader().await;

        let raw = std::fs::read_to_string(&out_path).expect("read captured trim command");
        let decoded: HostedSupervisorLiveCommand =
            serde_json::from_str(raw.trim()).expect("decode trim command");
        assert_eq!(
            decoded,
            HostedSupervisorLiveCommand::TrimFilesystems { budget_ms: 350 }
        );
    }
}
