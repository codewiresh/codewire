//! `MetalVmManager` sleep helpers: hibernate restore generation, host-observed
//! runtime record logs, direct suspend/resume pause-record tracking, and tunnel
//! auto-wake (#8109 Gate 1 & Phase 1 L4).

use std::collections::VecDeque;
use std::sync::PoisonError;
use std::time::Duration;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::WorkerError;
use crate::manager::{MetalVmManager, ShardSlot};
use crate::types::VmPhase;

/// Maximum direct host-side `vm-pause-record` lines retained per VM.
const MAX_DIRECT_SLEEP_RECORDS: usize = 64;

/// Host-observed pause/resume state recorded when a VM is paused or resumed
/// directly through `POST /v1/vms/{vm_id}/suspend` and `/resume` (#8109 L4).
///
/// Emits `vm-pause-record` and `vm-pause-state` lines matching
/// `codewire_orchestration_core::pause_records` so idle-suspend reconciliation
/// and billing remain accurate even hours after direct suspend.
#[derive(Debug, Default)]
pub(crate) struct DirectSleepTracker {
    sequence: u64,
    latest_state: Option<(VmPhase, u64, u64)>,
    records: VecDeque<(OffsetDateTime, &'static str, u64)>,
}

impl DirectSleepTracker {
    pub(crate) fn record_paused(&mut self) {
        self.record_transition(VmPhase::Paused, "paused");
    }

    pub(crate) fn record_resumed(&mut self) {
        self.record_transition(VmPhase::Running, "resumed");
    }

    fn record_transition(&mut self, phase: VmPhase, event: &'static str) {
        let now = OffsetDateTime::now_utc();
        let at_unix_ms =
            u64::try_from((now.unix_timestamp_nanos() / 1_000_000).max(0)).unwrap_or(u64::MAX);
        self.sequence = self.sequence.saturating_add(1);
        let seq = self.sequence;
        if self.records.len() >= MAX_DIRECT_SLEEP_RECORDS {
            self.records.pop_front();
        }
        self.records.push_back((now, event, at_unix_ms));
        self.latest_state = Some((phase, seq, at_unix_ms));
    }

    fn snapshot_since(&self, since: Duration) -> DirectSleepSnapshot {
        let now = OffsetDateTime::now_utc();
        let cutoff = now - time::Duration::try_from(since).unwrap_or(time::Duration::MAX);
        let mut visible = Vec::new();
        for &(ts, event, at_unix_ms) in &self.records {
            if ts >= cutoff {
                visible.push((ts, event, at_unix_ms));
            }
        }
        let dropped_before_window = self.sequence.saturating_sub(visible.len() as u64);
        DirectSleepSnapshot {
            now,
            dropped_before_window,
            visible,
            latest_state: self.latest_state,
        }
    }
}

struct DirectSleepSnapshot {
    now: OffsetDateTime,
    dropped_before_window: u64,
    visible: Vec<(OffsetDateTime, &'static str, u64)>,
    latest_state: Option<(VmPhase, u64, u64)>,
}

const PAUSE_RECORD_MARKER: &str = "standard runtime: vm-pause-record ";
const PAUSE_STATE_MARKER: &str = "standard runtime: vm-pause-state ";

fn parse_line_timestamp_ms(line: &str) -> Option<u64> {
    let (ts, _) = line.split_once(' ')?;
    let parsed = OffsetDateTime::parse(ts, &Rfc3339).ok()?;
    u64::try_from((parsed.unix_timestamp_nanos() / 1_000_000).max(0)).ok()
}

fn rewrite_pause_record_sequence(line: &str, sequence: u64) -> Option<(String, u64)> {
    let (ts, rest) = line.split_once(' ')?;
    let json = rest.strip_prefix(PAUSE_RECORD_MARKER)?;
    let mut val: serde_json::Value = serde_json::from_str(json).ok()?;
    let obj = val.as_object_mut()?;
    let at_unix_ms = obj.get("at_unix_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    obj.insert("sequence".to_owned(), serde_json::Value::from(sequence));
    let encoded = serde_json::to_string(&val).ok()?;
    Some((format!("{ts} {PAUSE_RECORD_MARKER}{encoded}\n"), at_unix_ms))
}

fn merge_runtime_and_direct_logs(
    base: Vec<u8>,
    snapshot: DirectSleepSnapshot,
    limit_bytes: usize,
) -> Vec<u8> {
    let Some((latest_phase, latest_seq, latest_since_ms)) = snapshot.latest_state else {
        return base;
    };
    if limit_bytes == 0 {
        return base;
    }

    // Collect `base` lines alongside direct sleep transitions, ordered
    // chronologically so a `Suspender` pause/resume after a direct resume is
    // never shadowed by a stale `DirectSleepTracker` `vm-pause-state` line, and
    // pause-record sequences stay strictly monotonic across both sources.
    #[derive(Clone)]
    enum Entry {
        BaseLine(String),
        DirectPause {
            ts: OffsetDateTime,
            event: &'static str,
            at_unix_ms: u64,
        },
    }

    let mut items: Vec<(u64, usize, Entry)> = Vec::new();
    let mut order = 0usize;
    let base_text = String::from_utf8_lossy(&base);
    let mut latest_base_pause_ms: Option<u64> = None;
    for raw_line in base_text.lines() {
        if raw_line.is_empty() {
            continue;
        }
        let ts_ms = parse_line_timestamp_ms(raw_line).unwrap_or(0);
        if let Some((_, rest)) = raw_line.split_once(' ')
            && let Some(json) = rest.strip_prefix(PAUSE_RECORD_MARKER)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(json)
        {
            let at_ms = val
                .get("at_unix_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(ts_ms);
            latest_base_pause_ms = Some(latest_base_pause_ms.map_or(at_ms, |prev| prev.max(at_ms)));
        }
        items.push((ts_ms, order, Entry::BaseLine(raw_line.to_owned())));
        order += 1;
    }
    for (ts, event, at_unix_ms) in snapshot.visible {
        items.push((
            at_unix_ms,
            order,
            Entry::DirectPause {
                ts,
                event,
                at_unix_ms,
            },
        ));
        order += 1;
    }
    items.sort_by_key(|(ts_ms, idx, _)| (*ts_ms, *idx));

    let mut next_seq = snapshot.dropped_before_window;
    let mut rendered: Vec<String> = Vec::with_capacity(items.len() + 1);
    for (_, _, entry) in items {
        match entry {
            Entry::DirectPause {
                ts,
                event,
                at_unix_ms,
            } => {
                next_seq = next_seq.saturating_add(1);
                if let Ok(ts_str) = ts.format(&Rfc3339) {
                    rendered.push(format!(
                        "{ts_str} {PAUSE_RECORD_MARKER}{{\"event\":\"{event}\",\"generation\":1,\"sequence\":{next_seq},\"at_unix_ms\":{at_unix_ms}}}\n"
                    ));
                }
            }
            Entry::BaseLine(line) => {
                if let Some((rewritten, _)) =
                    rewrite_pause_record_sequence(&line, next_seq.saturating_add(1))
                {
                    next_seq = next_seq.saturating_add(1);
                    rendered.push(rewritten);
                } else if line
                    .split_once(' ')
                    .is_some_and(|(_, rest)| rest.starts_with(PAUSE_STATE_MARKER))
                {
                    // Skip stale state lines if a direct transition happened later.
                    if latest_base_pause_ms.is_some_and(|ms| ms >= latest_since_ms) {
                        rendered.push(format!("{line}\n"));
                    }
                } else {
                    rendered.push(format!("{line}\n"));
                }
            }
        }
    }

    // Emit the synthetic direct `vm-pause-state` heartbeat only when no newer
    // supervisor `vm-pause-record` has superseded the last direct transition.
    if latest_base_pause_ms.is_none_or(|ms| ms < latest_since_ms) {
        let state_str = match latest_phase {
            VmPhase::Paused => "paused",
            _ => "running",
        };
        let state_seq = next_seq.max(latest_seq);
        if let Ok(ts_str) = snapshot.now.format(&Rfc3339) {
            rendered.push(format!(
                "{ts_str} {PAUSE_STATE_MARKER}{{\"generation\":1,\"sequence\":{state_seq},\"state\":\"{state_str}\",\"since_unix_ms\":{latest_since_ms}}}\n"
            ));
        }
    }

    let mut kept: Vec<&str> = Vec::new();
    let mut total = 0usize;
    for entry in rendered.iter().rev() {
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

impl MetalVmManager {
    /// Records or clears the hibernate restore generation to use on the next
    /// `start_vm` for `vm_id`.
    pub fn set_restore_generation(
        &self,
        vm_id: &str,
        generation: Option<u64>,
    ) -> Result<(), WorkerError> {
        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get_mut(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
        };
        if vm.record.confidential && generation.is_some() {
            return Err(WorkerError::InvalidRequest(
                "VM hibernate/restore is forbidden for confidential SEV-SNP VMs".into(),
            ));
        }
        vm.restore_generation = generation;
        vm.record.restore_generation = generation;
        Ok(())
    }

    /// Reads host-observed runtime records (`vm-pause-record`,
    /// `vm-pause-state`, `vm-hibernate-record`) for `vm_id` from the last
    /// `since` window, bounded to `limit_bytes`.
    pub fn runtime_logs_since(
        &self,
        vm_id: &str,
        since: Duration,
        limit_bytes: usize,
    ) -> Result<Vec<u8>, WorkerError> {
        let direct_snapshot = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm.direct_sleep.snapshot_since(since),
                Some(ShardSlot::Launching(_)) => DirectSleepSnapshot {
                    now: OffsetDateTime::now_utc(),
                    dropped_before_window: 0,
                    visible: Vec::new(),
                    latest_state: None,
                },
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            }
        };
        let base = self.vmm.runtime_logs_since(vm_id, since, limit_bytes);
        Ok(merge_runtime_and_direct_logs(
            base,
            direct_snapshot,
            limit_bytes,
        ))
    }

    /// Reads the bounded, UTF-8 safe serial/supervisor log tail for `vm_id`,
    /// failing closed on invalid or unknown VM IDs.
    pub fn vm_logs(
        &self,
        vm_id: &str,
        tail_lines: usize,
        max_bytes: usize,
    ) -> Result<Vec<u8>, WorkerError> {
        crate::types::validate_vm_id(vm_id).map_err(WorkerError::InvalidRequest)?;
        let vm_state_dir = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => Some(vm.vm_state_dir.clone()),
                Some(ShardSlot::Launching(_)) => None,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            }
        };
        let tail_limit = tail_lines.min(crate::vm_logs::MAX_VM_LOG_TAIL_LINES);
        let byte_limit = max_bytes.min(crate::vm_logs::MAX_VM_LOG_BYTES);
        let from_vmm = self.vmm.vm_logs_tail(vm_id, tail_limit, byte_limit);
        if !from_vmm.is_empty() {
            return Ok(from_vmm);
        }
        if let Some(dir) = vm_state_dir {
            return Ok(crate::vm_logs::tail_file_bytes(
                &dir.join("ch.stderr.log"),
                tail_limit,
                byte_limit,
            ));
        }
        Ok(Vec::new())
    }

    /// Fast-path wake before dialing an inbound `daemon` or `ssh` tunnel:
    /// wakes the VM if it was directly paused via `suspend_vm` or if the
    /// supervisor reported it paused.
    #[tracing::instrument(
        name = "metal_worker.wake_vm_if_paused",
        level = "debug",
        skip_all,
        fields(vm_id)
    )]
    pub async fn wake_vm_if_paused(&self, vm_id: &str) -> Result<(), WorkerError> {
        let directly_paused = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => {
                    vm.record.phase == VmPhase::Paused
                        && !vm.record.confidential
                        && vm.pending_migration.is_none()
                        && !vm.stopping
                }
                _ => false,
            }
        };
        if directly_paused {
            let _ = self.resume_vm(vm_id).await?;
            return Ok(());
        }
        self.vmm.wake_if_paused(vm_id).await
    }

    /// Unconditional wake fallback when an inbound tunnel dial fails while a
    /// pause transition may have raced the fast-path flag.
    #[tracing::instrument(
        name = "metal_worker.wake_vm_force",
        level = "debug",
        skip_all,
        fields(vm_id)
    )]
    pub async fn wake_vm_force(&self, vm_id: &str) -> Result<(), WorkerError> {
        let directly_paused = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => {
                    vm.record.phase == VmPhase::Paused
                        && !vm.record.confidential
                        && vm.pending_migration.is_none()
                        && !vm.stopping
                }
                _ => false,
            }
        };
        if directly_paused {
            let _ = self.resume_vm(vm_id).await?;
            return Ok(());
        }
        self.vmm.wake_force(vm_id).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;

    use crate::cgroup::InMemoryCgroupManager;
    use crate::error::WorkerError;
    use crate::manager::{MetalVmManager, WorkerConfig};
    use crate::netns::InMemoryNetnsManager;
    use crate::types::{CreateVmRequest, VmPhase};
    use crate::vmm::{MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec};

    struct CountingSleepVmm {
        pauses: AtomicUsize,
        resumes: AtomicUsize,
        wakes: AtomicUsize,
    }

    impl CountingSleepVmm {
        fn new() -> Self {
            Self {
                pauses: AtomicUsize::new(0),
                resumes: AtomicUsize::new(0),
                wakes: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl VmmBackend for CountingSleepVmm {
        async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
            Ok(VmmHandle {
                pid: 5151,
                api_socket: spec.vm_state_dir.join("ch.sock"),
            })
        }

        async fn pause(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            self.pauses.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn resume(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            self.resumes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn wake_if_paused(&self, _vm_id: &str) -> Result<(), WorkerError> {
            self.wakes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn snapshot(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination_dir: &std::path::Path,
        ) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn receive_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _receiver_url: &crate::ch_api::MigrationTransportUrl,
        ) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn send_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination_url: &crate::ch_api::MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, WorkerError> {
            Ok(MigrationTransferStats {
                bytes_transferred: 0,
                transfer_duration_ms: 0,
                sparse_pagemap_enabled: true,
            })
        }

        async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }

        fn verify_pagemap(&self) -> Result<bool, WorkerError> {
            Ok(true)
        }

        fn requires_existing_artifact_paths(&self) -> bool {
            false
        }
    }

    fn test_manager(vmm: Arc<CountingSleepVmm>) -> (tempfile::TempDir, MetalVmManager) {
        let tmp = tempfile::tempdir().unwrap();
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-direct-sleep-test".into(),
                state_root: tmp.path().join("state"),
                kernel_path: tmp.path().join("vmlinux"),
                snapshot_root: tmp.path().join("snaps"),
                total_vcpus: 8,
                total_memory_mib: 16_384,
                max_vms: 8,
                uid_base: 210_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .unwrap();
        (tmp, manager)
    }

    fn create_req(vm_id: &str) -> CreateVmRequest {
        CreateVmRequest {
            vm_id: vm_id.into(),
            environment_id: "env-direct-sleep".into(),
            organization_id: "org-metal".into(),
            claim_uid: "claim-direct-sleep".into(),
            operation_generation: 1,
            resources: crate::types::VmResources {
                vcpus: 2,
                memory_mib: 1024,
                disk_gib: 10,
            },
            launch_mode: crate::types::LaunchMode::ColdBoot,
            daemon_token: "daemon-tok-direct-sleep".into(),
            egress_token: "egress-tok-direct-sleep".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        }
    }

    #[tokio::test]
    async fn direct_suspend_resume_emits_pause_records_and_auto_wakes_on_tunnel() {
        let vmm = Arc::new(CountingSleepVmm::new());
        let (_tmp, manager) = test_manager(Arc::clone(&vmm));
        manager
            .create_vm(create_req("vm-direct-1"))
            .await
            .expect("create vm");

        let paused = manager.suspend_vm("vm-direct-1").await.expect("suspend");
        assert_eq!(paused.phase, VmPhase::Paused);
        assert_eq!(vmm.pauses.load(Ordering::SeqCst), 1);

        let log_paused = String::from_utf8(
            manager
                .runtime_logs_since("vm-direct-1", Duration::from_secs(60), 8192)
                .unwrap(),
        )
        .unwrap();
        assert!(log_paused.contains("standard runtime: vm-pause-record {\"event\":\"paused\""));
        assert!(log_paused.contains("standard runtime: vm-pause-state"));
        assert!(log_paused.contains("\"state\":\"paused\""));

        // Inbound tunnel wake resumes a directly-paused VM cleanly.
        manager
            .wake_vm_if_paused("vm-direct-1")
            .await
            .expect("tunnel wake");
        assert_eq!(vmm.resumes.load(Ordering::SeqCst), 1);
        assert_eq!(
            manager.get_vm("vm-direct-1").unwrap().phase,
            VmPhase::Running
        );

        let log_resumed = String::from_utf8(
            manager
                .runtime_logs_since("vm-direct-1", Duration::from_secs(60), 8192)
                .unwrap(),
        )
        .unwrap();
        assert!(log_resumed.contains("standard runtime: vm-pause-record {\"event\":\"resumed\""));
        assert!(log_resumed.contains("\"state\":\"running\""));

        // Calling resume_vm on an already-running VM also wakes any legacy
        // supervisor-paused state via `vmm.wake_if_paused`.
        let running = manager
            .resume_vm("vm-direct-1")
            .await
            .expect("idempotent resume");
        assert_eq!(running.phase, VmPhase::Running);
        assert_eq!(vmm.wakes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn merge_runtime_and_direct_logs_preserves_newer_supervisor_pause_with_monotonic_sequence() {
        use super::{DirectSleepTracker, OffsetDateTime, Rfc3339, merge_runtime_and_direct_logs};

        let mut tracker = DirectSleepTracker::default();
        tracker.record_paused();
        tracker.record_resumed();
        let snapshot = tracker.snapshot_since(Duration::from_secs(60));
        let (_, _, last_direct_ms) = snapshot.latest_state.expect("direct state recorded");

        // Simulate a `Suspender` live-snapshot pause occurring AFTER the direct
        // resume (as in suspended `cw fork`: direct suspend -> tunnel wake ->
        // guest daemon Suspend(capture_memory=true)).
        let sup_ts = OffsetDateTime::now_utc() + time::Duration::seconds(2);
        let sup_ms = last_direct_ms + 2_000;
        let sup_ts_str = sup_ts.format(&Rfc3339).unwrap();
        let base = format!(
            "{sup_ts_str} standard runtime: vm-snapshot-record {{\"event\":\"captured\",\"restore_generation\":1}}\n\
             {sup_ts_str} standard runtime: vm-pause-record {{\"event\":\"paused\",\"generation\":1,\"sequence\":1,\"at_unix_ms\":{sup_ms}}}\n"
        )
        .into_bytes();

        let merged =
            String::from_utf8(merge_runtime_and_direct_logs(base, snapshot, 8192)).unwrap();
        let lines: Vec<&str> = merged.lines().collect();
        // No stale `vm-pause-state {"state":"running"}` trailing after the newer pause.
        assert!(
            !merged.contains("vm-pause-state"),
            "stale direct running state must not shadow newer supervisor pause: {merged}"
        );
        let last = lines.last().expect("non-empty merged logs");
        assert!(
            last.contains("\"event\":\"paused\"") && last.contains("\"sequence\":3"),
            "newest line must be supervisor pause with monotonic sequence=3: {merged}"
        );
    }
}
