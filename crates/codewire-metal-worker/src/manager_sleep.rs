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
    records: VecDeque<(OffsetDateTime, String)>,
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
        let line = format!(
            "standard runtime: vm-pause-record {{\"event\":\"{event}\",\"generation\":1,\"sequence\":{seq},\"at_unix_ms\":{at_unix_ms}}}"
        );
        if self.records.len() >= MAX_DIRECT_SLEEP_RECORDS {
            self.records.pop_front();
        }
        self.records.push_back((now, line));
        self.latest_state = Some((phase, seq, at_unix_ms));
    }

    fn format_since(&self, since: Duration) -> Vec<String> {
        let now = OffsetDateTime::now_utc();
        let cutoff = now - time::Duration::try_from(since).unwrap_or(time::Duration::MAX);
        let mut lines = Vec::new();
        for (ts, line) in &self.records {
            if *ts >= cutoff
                && let Ok(ts_str) = ts.format(&Rfc3339)
            {
                lines.push(format!("{ts_str} {line}\n"));
            }
        }
        if let Some((phase, seq, since_unix_ms)) = self.latest_state {
            let state_str = match phase {
                VmPhase::Paused => "paused",
                _ => "running",
            };
            if let Ok(ts_str) = now.format(&Rfc3339) {
                lines.push(format!(
                    "{ts_str} standard runtime: vm-pause-state {{\"generation\":1,\"sequence\":{seq},\"state\":\"{state_str}\",\"since_unix_ms\":{since_unix_ms}}}\n"
                ));
            }
        }
        lines
    }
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
        let direct_lines = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm.direct_sleep.format_since(since),
                Some(ShardSlot::Launching(_)) => Vec::new(),
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            }
        };
        let mut base = self.vmm.runtime_logs_since(vm_id, since, limit_bytes);
        if direct_lines.is_empty() || limit_bytes == 0 {
            return Ok(base);
        }
        let mut direct_bytes = Vec::new();
        for line in &direct_lines {
            direct_bytes.extend_from_slice(line.as_bytes());
        }
        if direct_bytes.len() >= limit_bytes {
            // Keep the newest direct lines fitting inside `limit_bytes`.
            let mut kept: Vec<&str> = Vec::new();
            let mut total = 0usize;
            for entry in direct_lines.iter().rev() {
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
            return Ok(out);
        }
        let allowed_base = limit_bytes - direct_bytes.len();
        if base.len() > allowed_base {
            let drop_prefix = base.len() - allowed_base;
            let cut = base[drop_prefix..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|idx| drop_prefix + idx + 1)
                .unwrap_or(base.len());
            base.drain(..cut);
        }
        base.extend_from_slice(&direct_bytes);
        Ok(base)
    }

    /// Fast-path wake before dialing an inbound `daemon` or `ssh` tunnel:
    /// wakes the VM if it was directly paused via `suspend_vm` or if the
    /// supervisor reported it paused.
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
}
