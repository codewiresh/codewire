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
    /// Upgrade the running Cloud Hypervisor VMM binary in place on the same
    /// node via sparse `MAP_PRIVATE` local `unix:` migration (#8109 Pillar 3).
    UpgradeVmm {
        target_vmm_binary: std::path::PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_vmm_sha256: Option<String>,
        timeout_ms: u64,
    },
}

/// Bounded timeout waiting for guest volume sync + unmount during destroy.
/// Per-volume `syncfs` + unmount completes in <20 ms in the common case; the
/// 10 s bound also covers older guest initramfs releases using global `sync(2)`
/// under post-resize `/state` I/O so `vm.shutdown` never drops dirty volume data.
pub(crate) const DETACH_VOLUMES_TIMEOUT: Duration = Duration::from_secs(10);

/// Outcome of requesting clean guest-side persistent volume sync + unmount
/// prior to VMM teardown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DetachVolumesOutcome {
    /// Guest confirmed every persistent volume was synced and unmounted.
    Detached,
    /// Supervisor or guest failed to cleanly detach volumes.
    Failed,
    /// Guest did not acknowledge volume detach within the bounded timeout.
    TimedOut,
}
/// Extra headroom added to a guest `TrimFilesystems` budget for local
/// supervisor pipe round-trip latency.
const TRIM_FILESYSTEMS_REPLY_SLACK: Duration = Duration::from_millis(500);
/// Bounded timeout waiting for the supervisor child to acknowledge a live
/// resource metadata update over the local stdin/stdout pipe.
const UPDATE_RESOURCES_TIMEOUT: Duration = Duration::from_secs(2);
/// Bounded timeout waiting for guest online `/state` ext4 expansion after
/// host-side `vm.resize-disk` (#9109).
const RESIZE_STATE_FILESYSTEM_TIMEOUT: Duration = Duration::from_secs(15);
/// Bounded timeout inside the supervisor for respawning and reattaching
/// `__native-network-worker` onto CH v2's `vsock.sock:7775` after cutover.
pub(crate) const VMM_UPGRADE_NETWORK_REATTACH_TIMEOUT: Duration = Duration::from_secs(15);
/// Extra slack added to an in-place `UpgradeVmm` timeout for local supervisor
/// pipe round-trip + `VMM_UPGRADE_NETWORK_REATTACH_TIMEOUT` + rollback
/// completion. Must strictly exceed `VMM_UPGRADE_NETWORK_REATTACH_TIMEOUT`.
pub(crate) const UPGRADE_VMM_REPLY_SLACK: Duration = Duration::from_secs(25);

const _: () =
    assert!(UPGRADE_VMM_REPLY_SLACK.as_millis() > VMM_UPGRADE_NETWORK_REATTACH_TIMEOUT.as_millis());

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LiveReplyKind {
    Wake,
    DetachVolumes,
    TrimFilesystems,
    ResizeStateFilesystem,
    UpdateResources,
    StartDirectUdp,
    UpgradeVmm,
}

type UpgradeVmmWaiter = oneshot::Sender<Result<crate::vmm::VmmUpgradeOutcome, String>>;

struct PendingLiveReply {
    kind: LiveReplyKind,
    tx: WakeWaiter,
}

fn pop_pending_reply(
    pending: &Mutex<VecDeque<PendingLiveReply>>,
    expected: Option<LiveReplyKind>,
) -> Option<WakeWaiter> {
    let mut guard = pending.lock().unwrap_or_else(PoisonError::into_inner);
    match expected {
        None => guard.pop_front().map(|entry| entry.tx),
        Some(kind) => {
            let idx = guard.iter().position(|entry| entry.kind == kind)?;
            guard.remove(idx).map(|entry| entry.tx)
        }
    }
}

/// Live stdin/stdout control bridge to an active per-VM hosted supervisor
/// child, tracking pause and hibernate-armed state from host-emitted records.
pub(crate) struct SupervisorLiveBridge {
    stdin: tokio::sync::Mutex<ChildStdin>,
    pending_replies: Arc<Mutex<VecDeque<PendingLiveReply>>>,
    pending_vmm_upgrades: Arc<Mutex<VecDeque<UpgradeVmmWaiter>>>,
    may_be_paused: Arc<AtomicBool>,
    hibernate_armed: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    reader_task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    reader_abort: tokio::task::AbortHandle,
}

impl SupervisorLiveBridge {
    /// Rebuild a live supervisor control bridge from re-attached holder
    /// `SCM_RIGHTS` `stdin` and `stdout` pipe descriptors after worker restart.
    #[cfg(target_os = "linux")]
    pub(crate) fn spawn_from_reattached_fds(
        vm_id: String,
        stdin_fd: std::os::fd::OwnedFd,
        stdout_fd: std::os::fd::OwnedFd,
        runtime_logs: Arc<RuntimeLogStore>,
    ) -> Result<Arc<Self>, WorkerError> {
        let std_stdin = std::process::ChildStdin::from(stdin_fd);
        let std_stdout = std::process::ChildStdout::from(stdout_fd);
        let stdin = ChildStdin::from_std(std_stdin).map_err(|err| {
            WorkerError::Vmm(format!(
                "convert reattached supervisor stdin pipe for {vm_id}: {err}"
            ))
        })?;
        let stdout = ChildStdout::from_std(std_stdout).map_err(|err| {
            WorkerError::Vmm(format!(
                "convert reattached supervisor stdout pipe for {vm_id}: {err}"
            ))
        })?;
        Ok(Self::spawn(
            vm_id,
            stdin,
            BufReader::new(stdout),
            runtime_logs,
        ))
    }

    /// Abort the background stdout reader task immediately (used when an
    /// adopted VM is unregistered or torn down).
    pub(crate) fn abort_reader(&self) {
        self.reader_abort.abort();
    }

    pub(crate) fn spawn(
        vm_id: String,
        stdin: ChildStdin,
        stdout_reader: BufReader<ChildStdout>,
        runtime_logs: Arc<RuntimeLogStore>,
    ) -> Arc<Self> {
        let pending_replies: Arc<Mutex<VecDeque<PendingLiveReply>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let pending_vmm_upgrades: Arc<Mutex<VecDeque<UpgradeVmmWaiter>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let may_be_paused = Arc::new(AtomicBool::new(false));
        let hibernate_armed = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));

        let pending_bg = Arc::clone(&pending_replies);
        let upgrades_bg = Arc::clone(&pending_vmm_upgrades);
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
                                if let Some(tx) =
                                    pop_pending_reply(&pending_bg, Some(LiveReplyKind::Wake))
                                {
                                    let _ = tx.send(Ok(()));
                                }
                            }
                            Ok(super::hosted_guest::HostedSupervisorReply::VolumesDetached) => {
                                if let Some(tx) = pop_pending_reply(
                                    &pending_bg,
                                    Some(LiveReplyKind::DetachVolumes),
                                ) {
                                    let _ = tx.send(Ok(()));
                                }
                            }
                            Ok(super::hosted_guest::HostedSupervisorReply::FilesystemsTrimmed) => {
                                if let Some(tx) = pop_pending_reply(
                                    &pending_bg,
                                    Some(LiveReplyKind::TrimFilesystems),
                                ) {
                                    let _ = tx.send(Ok(()));
                                }
                            }
                            Ok(
                                super::hosted_guest::HostedSupervisorReply::StateFilesystemResized,
                            ) => {
                                if let Some(tx) = pop_pending_reply(
                                    &pending_bg,
                                    Some(LiveReplyKind::ResizeStateFilesystem),
                                ) {
                                    let _ = tx.send(Ok(()));
                                }
                            }
                            Ok(super::hosted_guest::HostedSupervisorReply::ResourcesUpdated) => {
                                if let Some(tx) = pop_pending_reply(
                                    &pending_bg,
                                    Some(LiveReplyKind::UpdateResources),
                                ) {
                                    let _ = tx.send(Ok(()));
                                }
                            }
                            Ok(super::hosted_guest::HostedSupervisorReply::DirectUdpStarted {
                                ..
                            }) => {
                                if let Some(tx) = pop_pending_reply(
                                    &pending_bg,
                                    Some(LiveReplyKind::StartDirectUdp),
                                ) {
                                    let _ = tx.send(Ok(()));
                                }
                            }
                            Ok(super::hosted_guest::HostedSupervisorReply::VmmUpgraded {
                                old_pid,
                                new_pid,
                                api_socket,
                                vsock_socket,
                                transfer_ms,
                                cutover_ms,
                                network_reattach_ms,
                                total_ms,
                                network_worker_respawned,
                                vmm_sha256,
                            }) => {
                                let _ =
                                    pop_pending_reply(&pending_bg, Some(LiveReplyKind::UpgradeVmm));
                                if let Some(tx) = upgrades_bg
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .pop_front()
                                {
                                    let _ = tx.send(Ok(crate::vmm::VmmUpgradeOutcome {
                                        old_pid,
                                        new_pid,
                                        api_socket,
                                        vsock_socket,
                                        transfer_ms,
                                        cutover_ms,
                                        network_reattach_ms,
                                        total_ms,
                                        network_worker_respawned,
                                        vmm_sha256,
                                        post_commit_error: None,
                                    }));
                                }
                            }
                            Ok(
                                super::hosted_guest::HostedSupervisorReply::VmmUpgradePartialCommit {
                                    new_pid,
                                    api_socket,
                                    vsock_socket,
                                    vmm_sha256,
                                    message,
                                },
                            ) => {
                                let _ =
                                    pop_pending_reply(&pending_bg, Some(LiveReplyKind::UpgradeVmm));
                                if let Some(tx) = upgrades_bg
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .pop_front()
                                {
                                    let _ = tx.send(Ok(crate::vmm::VmmUpgradeOutcome {
                                        old_pid: 0,
                                        new_pid,
                                        api_socket,
                                        vsock_socket,
                                        transfer_ms: 0,
                                        cutover_ms: 0,
                                        network_reattach_ms: 0,
                                        total_ms: 0,
                                        network_worker_respawned: false,
                                        vmm_sha256,
                                        post_commit_error: Some(message),
                                    }));
                                }
                            }
                            Ok(super::hosted_guest::HostedSupervisorReply::Error { message }) => {
                                // The supervisor executes live commands strictly sequentially
                                // on one stdin/stdout pipe, so an `Error` reply always belongs
                                // to the oldest in-flight command (even if its caller timed out).
                                let oldest_kind = pending_bg
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .front()
                                    .map(|entry| entry.kind);
                                if oldest_kind == Some(LiveReplyKind::UpgradeVmm) {
                                    let _ = pop_pending_reply(&pending_bg, None);
                                    if let Some(tx) = upgrades_bg
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner)
                                        .pop_front()
                                    {
                                        let _ = tx.send(Err(message));
                                    }
                                } else if let Some(tx) = pop_pending_reply(&pending_bg, None) {
                                    let _ = tx.send(Err(message));
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            exited_bg.store(true, Ordering::Release);
            let mut pending = pending_bg.lock().unwrap_or_else(PoisonError::into_inner);
            while let Some(entry) = pending.pop_front() {
                let _ = entry
                    .tx
                    .send(Err("hosted supervisor exited before replying".to_owned()));
            }
            let mut upgrades = upgrades_bg.lock().unwrap_or_else(PoisonError::into_inner);
            while let Some(tx) = upgrades.pop_front() {
                let _ = tx.send(Err("hosted supervisor exited before replying".to_owned()));
            }
        });

        let reader_abort = reader_task.abort_handle();
        Arc::new(Self {
            stdin: tokio::sync::Mutex::new(stdin),
            pending_replies,
            pending_vmm_upgrades,
            may_be_paused,
            hibernate_armed,
            exited,
            reader_task: tokio::sync::Mutex::new(Some(reader_task)),
            reader_abort,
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

    async fn send_live_command(
        &self,
        kind: LiveReplyKind,
        label: &str,
        command: &HostedSupervisorLiveCommand,
    ) -> Result<oneshot::Receiver<Result<(), String>>, WorkerError> {
        let mut payload = serde_json::to_string(command)
            .map_err(|err| WorkerError::Vmm(format!("encode supervisor {label}: {err}")))?;
        payload.push('\n');
        let (tx, rx) = oneshot::channel();
        let mut stdin = self.stdin.lock().await;
        self.pending_replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(PendingLiveReply { kind, tx });
        if let Err(err) = stdin.write_all(payload.as_bytes()).await {
            let _ = self
                .pending_replies
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_back();
            return Err(WorkerError::Vmm(format!("write supervisor {label}: {err}")));
        }
        if let Err(err) = stdin.flush().await {
            let _ = self
                .pending_replies
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_back();
            return Err(WorkerError::Vmm(format!("flush supervisor {label}: {err}")));
        }
        Ok(rx)
    }

    /// Sends a live `Wake` command to the supervisor child and waits for it to
    /// resume Cloud Hypervisor and thaw guest `/workload`.
    pub(crate) async fn wake(&self) -> Result<(), WorkerError> {
        let rx = self
            .send_live_command(
                LiveReplyKind::Wake,
                "wake",
                &HostedSupervisorLiveCommand::Wake,
            )
            .await?;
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
        let rx = self
            .send_live_command(
                LiveReplyKind::UpdateResources,
                "update_resources",
                &HostedSupervisorLiveCommand::UpdateResources { vcpus, memory_mib },
            )
            .await?;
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
    ///
    /// Callers with attached persistent volumes should only issue fast
    /// `request_destroy()` + `vm.shutdown` when this returns
    /// [`DetachVolumesOutcome::Detached`]; otherwise they must fall back to a
    /// graceful supervisor stop so guest ACPI poweroff flushes ext4 buffers.
    pub(crate) async fn detach_volumes_best_effort(
        &self,
        timeout: Duration,
    ) -> DetachVolumesOutcome {
        let rx = match self
            .send_live_command(
                LiveReplyKind::DetachVolumes,
                "detach_volumes",
                &HostedSupervisorLiveCommand::DetachVolumes,
            )
            .await
        {
            Ok(rx) => rx,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "failed to send detach_volumes command to hosted supervisor"
                );
                return DetachVolumesOutcome::Failed;
            }
        };
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(()))) => DetachVolumesOutcome::Detached,
            Ok(Ok(Err(message))) => {
                tracing::warn!(
                    error = %message,
                    "guest detach_volumes failed before VMM teardown"
                );
                DetachVolumesOutcome::Failed
            }
            Ok(Err(_)) => {
                tracing::warn!("hosted supervisor exited before acknowledging detach_volumes");
                DetachVolumesOutcome::Failed
            }
            Err(_) => {
                tracing::warn!(
                    timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                    "timed out waiting for guest detach_volumes before VMM teardown"
                );
                DetachVolumesOutcome::TimedOut
            }
        }
    }

    /// Sends a bounded `TrimFilesystems` command to the supervisor child so the
    /// guest runs `syncfs` + `FITRIM` before sparse snapshot capture or direct
    /// suspend (#9045).
    pub(crate) async fn trim_filesystems(&self, budget: Duration) -> Result<(), WorkerError> {
        let budget_ms = u64::try_from(budget.as_millis())
            .unwrap_or(10_000)
            .clamp(1, 10_000);
        let rx = self
            .send_live_command(
                LiveReplyKind::TrimFilesystems,
                "trim_filesystems",
                &HostedSupervisorLiveCommand::TrimFilesystems { budget_ms },
            )
            .await?;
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
        let rx = self
            .send_live_command(
                LiveReplyKind::ResizeStateFilesystem,
                "resize_state_filesystem",
                &HostedSupervisorLiveCommand::ResizeStateFilesystem { target_bytes },
            )
            .await?;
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
        let rx = self
            .send_live_command(
                LiveReplyKind::StartDirectUdp,
                "start_direct_udp",
                &HostedSupervisorLiveCommand::StartDirectUdp {
                    spec: Box::new(spec),
                },
            )
            .await?;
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

    /// Upgrades the supervisor's running Cloud Hypervisor VMM in place on the
    /// same node (`CH v1 -> CH v2`) with bounded timeout and rollback (#8109
    /// Pillar 3).
    pub(crate) async fn upgrade_vmm(
        &self,
        spec: &crate::vmm::VmmUpgradeSpec,
    ) -> Result<crate::vmm::VmmUpgradeOutcome, WorkerError> {
        if self.exited.load(Ordering::Acquire) {
            return Err(WorkerError::Vmm(
                "hosted supervisor already exited before upgrade_vmm".to_owned(),
            ));
        }
        let timeout_ms = u64::try_from(spec.timeout.as_millis())
            .unwrap_or(crate::types::MAX_VMM_UPGRADE_TIMEOUT_MS)
            .clamp(
                crate::types::MIN_VMM_UPGRADE_TIMEOUT_MS,
                crate::types::MAX_VMM_UPGRADE_TIMEOUT_MS,
            );
        let command = HostedSupervisorLiveCommand::UpgradeVmm {
            target_vmm_binary: spec.target_vmm_binary.clone(),
            target_vmm_sha256: Some(spec.target_vmm_sha256.clone()),
            timeout_ms,
        };
        let mut payload = serde_json::to_string(&command)
            .map_err(|err| WorkerError::Vmm(format!("encode supervisor upgrade_vmm: {err}")))?;
        payload.push('\n');
        let (dummy_tx, _dummy_rx) = oneshot::channel();
        let (upgrade_tx, upgrade_rx) = oneshot::channel();
        {
            let mut stdin = self.stdin.lock().await;
            self.pending_replies
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push_back(PendingLiveReply {
                    kind: LiveReplyKind::UpgradeVmm,
                    tx: dummy_tx,
                });
            self.pending_vmm_upgrades
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push_back(upgrade_tx);
            if let Err(err) = stdin.write_all(payload.as_bytes()).await {
                let _ = self
                    .pending_replies
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                let _ = self
                    .pending_vmm_upgrades
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                return Err(WorkerError::Vmm(format!(
                    "write supervisor upgrade_vmm: {err}"
                )));
            }
            if let Err(err) = stdin.flush().await {
                let _ = self
                    .pending_replies
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                let _ = self
                    .pending_vmm_upgrades
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                return Err(WorkerError::Vmm(format!(
                    "flush supervisor upgrade_vmm: {err}"
                )));
            }
        }
        let wait = Duration::from_millis(timeout_ms).saturating_add(UPGRADE_VMM_REPLY_SLACK);
        match tokio::time::timeout(wait, upgrade_rx).await {
            Ok(Ok(Ok(outcome))) => Ok(outcome),
            Ok(Ok(Err(message))) => Err(WorkerError::Vmm(format!(
                "supervisor upgrade_vmm failed: {message}"
            ))),
            Ok(Err(_)) => Err(WorkerError::Vmm(
                "supervisor upgrade_vmm reply channel closed".to_owned(),
            )),
            Err(_) => Err(WorkerError::Vmm(
                "timed out waiting for supervisor upgrade_vmm".to_owned(),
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

    #[tokio::test]
    async fn live_bridge_timed_out_trim_error_does_not_steal_subsequent_wake_reply() {
        // Simulate a paused supervisor whose `TrimFilesystems` hits a 2s vsock
        // timeout after the worker's trim waiter already timed out, then handles
        // the queued `Wake` command cleanly.
        let mut child = tokio::process::Command::new("sh")
            .arg("-c")
            .arg(
                "read trim_cmd; sleep 0.7; \
                 printf '{\"status\":\"error\",\"message\":\"hybrid-vsock handshake timed out\"}\\n'; \
                 read wake_cmd; \
                 printf '{\"status\":\"woke\"}\\n'",
            )
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sh");

        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let bridge = SupervisorLiveBridge::spawn(
            "vm-fifo-test".to_owned(),
            stdin,
            stdout,
            Arc::new(RuntimeLogStore::default()),
        );

        let trim_err = bridge
            .trim_filesystems(Duration::from_millis(1))
            .await
            .expect_err("short trim budget should time out before delayed error reply");
        assert!(
            trim_err.to_string().contains("timed out"),
            "unexpected trim error: {trim_err}"
        );

        bridge
            .wake()
            .await
            .expect("subsequent wake must not receive the timed-out trim's late error");

        let status = tokio::time::timeout(Duration::from_secs(2), child.wait())
            .await
            .expect("child exits")
            .expect("wait");
        assert!(status.success());
        bridge.finish_reader().await;
    }

    #[tokio::test]
    async fn detach_volumes_best_effort_reports_detached_failed_and_timed_out() {
        // 1. Confirmed Detached.
        let mut child_ok = tokio::process::Command::new("sh")
            .arg("-c")
            .arg("read cmd; printf '{\"status\":\"volumes_detached\"}\\n'")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn ok");
        let bridge_ok = SupervisorLiveBridge::spawn(
            "vm-detach-ok".to_owned(),
            child_ok.stdin.take().unwrap(),
            BufReader::new(child_ok.stdout.take().unwrap()),
            Arc::new(RuntimeLogStore::default()),
        );
        assert_eq!(
            bridge_ok
                .detach_volumes_best_effort(Duration::from_secs(2))
                .await,
            DetachVolumesOutcome::Detached
        );
        let _ = child_ok.wait().await;
        bridge_ok.finish_reader().await;

        // 2. Explicit guest error -> Failed.
        let mut child_err = tokio::process::Command::new("sh")
            .arg("-c")
            .arg("read cmd; printf '{\"status\":\"error\",\"message\":\"umount busy\"}\\n'")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn err");
        let bridge_err = SupervisorLiveBridge::spawn(
            "vm-detach-err".to_owned(),
            child_err.stdin.take().unwrap(),
            BufReader::new(child_err.stdout.take().unwrap()),
            Arc::new(RuntimeLogStore::default()),
        );
        assert_eq!(
            bridge_err
                .detach_volumes_best_effort(Duration::from_secs(2))
                .await,
            DetachVolumesOutcome::Failed
        );
        let _ = child_err.wait().await;
        bridge_err.finish_reader().await;

        // 3. Stalled guest -> TimedOut.
        let mut child_hang = tokio::process::Command::new("sh")
            .arg("-c")
            .arg("read cmd; sleep 10")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn hang");
        let bridge_hang = SupervisorLiveBridge::spawn(
            "vm-detach-hang".to_owned(),
            child_hang.stdin.take().unwrap(),
            BufReader::new(child_hang.stdout.take().unwrap()),
            Arc::new(RuntimeLogStore::default()),
        );
        assert_eq!(
            bridge_hang
                .detach_volumes_best_effort(Duration::from_millis(50))
                .await,
            DetachVolumesOutcome::TimedOut
        );
        let _ = child_hang.kill().await;
        let _ = child_hang.wait().await;
        bridge_hang.finish_reader().await;
    }
}
