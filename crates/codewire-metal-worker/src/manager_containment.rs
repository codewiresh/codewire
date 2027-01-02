//! Host-side VM telemetry polling and anti-abuse containment (`throttle` /
//! `quarantine` / `unquarantine`) for [`MetalVmManager`] (#8552).

use std::sync::{Arc, PoisonError};

use time::OffsetDateTime;

use crate::cgroup::{CgroupHandle, MIN_CPU_QUOTA_US};
use crate::ch_api::VmCounters;
use crate::error::WorkerError;
use crate::manager::{MetalVmManager, ShardSlot};
use crate::telemetry::{
    QuarantineVmRequest, QuarantineVmResponse, ThrottleVmRequest, ThrottleVmResponse,
    UnquarantineVmRequest, VmTelemetrySnapshot,
};
use crate::types::{SnapshotVmRequest, VmPhase};
use crate::vmm::VmmHandle;

struct TelemetryPollTarget {
    vm_id: String,
    pod_uid: String,
    environment_id: String,
    organization_id: String,
    phase: VmPhase,
    confidential: bool,
    cgroup: CgroupHandle,
    baseline_cpu_quota_us: u64,
    vmm: Option<VmmHandle>,
    throttled_cpu_percent: Option<u8>,
    quarantined: bool,
}

enum TargetPollOutcome {
    /// VM was removed or its incarnation changed while the poll target was in flight.
    Stale,
    /// VM is still the same managed incarnation; `had_error` is `true` iff a
    /// genuine telemetry failure occurred on a live VM.
    Polled {
        snapshot: Box<VmTelemetrySnapshot>,
        had_error: bool,
    },
}

impl MetalVmManager {
    /// Collect a fresh host-side telemetry snapshot (cgroup v2 + PSI +
    /// Cloud Hypervisor `GET /api/v1/vm.counters` + TAP eBPF drop count)
    /// across all supervised VMs, updating bounded-cardinality Prometheus
    /// gauges and the latest-snapshot cache.
    pub async fn poll_telemetry_once(&self) -> Vec<VmTelemetrySnapshot> {
        use futures::stream::{self, StreamExt as _};

        const TELEMETRY_POLL_CONCURRENCY: usize = 32;

        let targets = self.collect_telemetry_targets();
        let outcomes: Vec<TargetPollOutcome> = stream::iter(targets)
            .map(|target| self.poll_target(target))
            .buffer_unordered(TELEMETRY_POLL_CONCURRENCY)
            .collect()
            .await;

        let mut snapshots = Vec::with_capacity(outcomes.len());
        let mut had_errors = false;

        for outcome in outcomes {
            match outcome {
                TargetPollOutcome::Stale => {}
                TargetPollOutcome::Polled {
                    snapshot,
                    had_error,
                } => {
                    if had_error {
                        had_errors = true;
                    }
                    snapshots.push(*snapshot);
                }
            }
        }

        {
            let mut cache = self
                .latest_telemetry
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            cache.clear();
            for snap in &snapshots {
                cache.insert(snap.vm_id.clone(), snap.clone());
            }
        }
        self.telemetry_metrics
            .record_poll_snapshots(&snapshots, had_errors);
        snapshots
    }

    /// Return the latest cached telemetry snapshots for all supervised VMs.
    pub fn list_vm_telemetry(&self) -> Vec<VmTelemetrySnapshot> {
        let cache = self
            .latest_telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<VmTelemetrySnapshot> = cache.values().cloned().collect();
        out.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));
        out
    }

    /// Poll fresh host-side telemetry for a single VM (`GET /v1/vms/{vm_id}/telemetry`).
    pub async fn vm_telemetry(&self, vm_id: &str) -> Result<VmTelemetrySnapshot, WorkerError> {
        let target = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm))
                    if !matches!(vm.record.phase, VmPhase::Terminated | VmPhase::Fenced) =>
                {
                    Self::build_telemetry_target(vm)
                }
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            }
        };

        let TargetPollOutcome::Polled { snapshot, .. } = self.poll_target(target).await else {
            return Err(WorkerError::NotFound(vm_id.to_owned()));
        };
        let snapshot = *snapshot;
        self.latest_telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(snapshot.vm_id.clone(), snapshot.clone());
        Ok(snapshot)
    }

    /// Host-enforced live CPU throttling via cgroup v2 `cpu.max`
    /// (`POST /v1/vms/{vm_id}/throttle`).
    ///
    /// `cpu_quota_percent` must be in `1..=100`: `1..=99` tightens `cpu.max`
    /// to that percentage of the VM's baseline allocation (clamped to
    /// [`MIN_CPU_QUOTA_US`]); `100` restores the baseline allocation.
    pub fn throttle_vm(
        &self,
        vm_id: &str,
        req: ThrottleVmRequest,
    ) -> Result<ThrottleVmResponse, WorkerError> {
        if req.cpu_quota_percent == 0 || req.cpu_quota_percent > 100 {
            return Err(WorkerError::InvalidRequest(format!(
                "cpu_quota_percent {} must be in 1..=100",
                req.cpu_quota_percent
            )));
        }

        let (cgroup, baseline_quota, period_us) = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(ShardSlot::Ready(vm)) = shard.get(vm_id) else {
                return Err(WorkerError::NotFound(vm_id.to_owned()));
            };
            if matches!(vm.record.phase, VmPhase::Terminated | VmPhase::Fenced) {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "throttle",
                });
            }
            (
                vm.cgroup.clone(),
                vm.baseline_cpu_quota_us,
                vm.cgroup.cpu_period_us,
            )
        };

        let target_quota_us = if req.cpu_quota_percent == 100 {
            baseline_quota
        } else {
            let scaled = baseline_quota.saturating_mul(u64::from(req.cpu_quota_percent)) / 100;
            scaled.max(MIN_CPU_QUOTA_US).min(baseline_quota)
        };

        self.cgroups
            .update_cpu_max(&cgroup, target_quota_us, period_us)?;

        let throttled = req.cpu_quota_percent < 100;
        {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(ShardSlot::Ready(vm)) = shard.get_mut(vm_id) else {
                return Err(WorkerError::NotFound(vm_id.to_owned()));
            };
            vm.cgroup.cpu_quota_us = target_quota_us;
            vm.throttled_cpu_percent = throttled.then_some(req.cpu_quota_percent);
        }

        let action = if throttled { "throttle" } else { "unthrottle" };
        self.telemetry_metrics.record_containment_action(action);
        tracing::warn!(
            vm_id = %vm_id,
            action = action,
            cpu_quota_percent = req.cpu_quota_percent,
            cpu_quota_us = target_quota_us,
            baseline_cpu_quota_us = baseline_quota,
            reason = req.reason.as_deref().unwrap_or("unspecified"),
            "host-enforced VM CPU containment applied"
        );

        Ok(ThrottleVmResponse {
            vm_id: vm_id.to_owned(),
            cpu_quota_us: target_quota_us,
            cpu_period_us: period_us,
            baseline_cpu_quota_us: baseline_quota,
            cpu_quota_percent: req.cpu_quota_percent,
            throttled,
            reason: req.reason,
        })
    }

    /// Host-enforced VM quarantine (`POST /v1/vms/{vm_id}/quarantine`):
    /// locks down the TAP eBPF filter (dropping all guest ingress frames),
    /// pauses the Cloud Hypervisor VMM (`vm.pause`), and optionally captures
    /// a forensic snapshot without alerting or trusting the guest.
    pub async fn quarantine_vm(
        &self,
        vm_id: &str,
        req: QuarantineVmRequest,
    ) -> Result<QuarantineVmResponse, WorkerError> {
        let (phase, vmm_handle) = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(ShardSlot::Ready(vm)) = shard.get(vm_id) else {
                return Err(WorkerError::NotFound(vm_id.to_owned()));
            };
            if matches!(vm.record.phase, VmPhase::Terminated | VmPhase::Fenced) {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "quarantine",
                });
            }
            if self.is_upgrading_vmm(vm_id) {
                return Err(WorkerError::InvalidStateTransition {
                    from: "upgrading_vmm",
                    action: "quarantine",
                });
            }
            (vm.record.phase, vm.vmm.clone())
        };

        let mut tap_locked = self.tap_ebpf.is_vm_quarantined(vm_id);
        if req.lock_tap {
            match self.tap_ebpf.set_vm_quarantined(vm_id, true) {
                Ok(()) => tap_locked = true,
                Err(WorkerError::NotFound(_)) => {
                    // VMs without an attached TAP policy still proceed with VMM pause.
                    tap_locked = false;
                }
                Err(err) => return Err(err),
            }
        }

        let mut paused = phase == VmPhase::Paused;
        if req.pause_vm && phase == VmPhase::Running {
            let handle = vmm_handle.ok_or_else(|| WorkerError::InvalidStateTransition {
                from: phase.as_str(),
                action: "quarantine",
            })?;
            self.vmm.pause(vm_id, &handle).await?;
            paused = true;
            let manifest = {
                let mut shard = self
                    .shard_for(vm_id)
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(ShardSlot::Ready(vm)) = shard.get_mut(vm_id) {
                    vm.record.phase = VmPhase::Paused;
                    Some(self.snapshot_control_manifest(vm))
                } else {
                    None
                }
            };
            if let Some(manifest) = manifest {
                self.persist_control_manifest(&manifest);
            }
        }

        let forensic_snapshot_id = if req.capture_forensic_snapshot {
            let snapshot_id = req.snapshot_id.unwrap_or_else(|| {
                format!(
                    "forensic-{vm_id}-{}",
                    OffsetDateTime::now_utc().unix_timestamp()
                )
            });
            let snap = self
                .snapshot_vm(
                    vm_id,
                    SnapshotVmRequest {
                        snapshot_id: snapshot_id.clone(),
                    },
                )
                .await?;
            Some(snap.snapshot_id)
        } else {
            None
        };

        let final_phase = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(ShardSlot::Ready(vm)) = shard.get_mut(vm_id) else {
                return Err(WorkerError::NotFound(vm_id.to_owned()));
            };
            vm.quarantined = true;
            vm.record.phase
        };

        self.telemetry_metrics
            .record_containment_action("quarantine");
        tracing::warn!(
            vm_id = %vm_id,
            phase = final_phase.as_str(),
            paused,
            tap_locked,
            forensic_snapshot_id = forensic_snapshot_id.as_deref().unwrap_or("none"),
            reason = req.reason.as_deref().unwrap_or("unspecified"),
            "host-enforced VM quarantine containment applied"
        );

        Ok(QuarantineVmResponse {
            vm_id: vm_id.to_owned(),
            phase: final_phase,
            paused,
            tap_locked,
            forensic_snapshot_id,
            quarantined: true,
            reason: req.reason,
        })
    }

    /// Release a quarantined VM (`POST /v1/vms/{vm_id}/unquarantine`),
    /// optionally unlocking its TAP filter and resuming its VMM.
    pub async fn unquarantine_vm(
        &self,
        vm_id: &str,
        req: UnquarantineVmRequest,
    ) -> Result<QuarantineVmResponse, WorkerError> {
        let (phase, vmm_handle) = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(ShardSlot::Ready(vm)) = shard.get(vm_id) else {
                return Err(WorkerError::NotFound(vm_id.to_owned()));
            };
            if matches!(vm.record.phase, VmPhase::Terminated | VmPhase::Fenced) {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "unquarantine",
                });
            }
            if self.is_upgrading_vmm(vm_id) {
                return Err(WorkerError::InvalidStateTransition {
                    from: "upgrading_vmm",
                    action: "unquarantine",
                });
            }
            (vm.record.phase, vm.vmm.clone())
        };

        if req.unlock_tap {
            match self.tap_ebpf.set_vm_quarantined(vm_id, false) {
                Ok(()) | Err(WorkerError::NotFound(_)) => {}
                Err(err) => return Err(err),
            }
        }
        let tap_locked = self.tap_ebpf.is_vm_quarantined(vm_id);

        let mut paused = phase == VmPhase::Paused;
        if req.resume_vm && phase == VmPhase::Paused {
            let handle = vmm_handle.ok_or_else(|| WorkerError::InvalidStateTransition {
                from: phase.as_str(),
                action: "unquarantine",
            })?;
            self.vmm.resume(vm_id, &handle).await?;
            paused = false;
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(ShardSlot::Ready(vm)) = shard.get_mut(vm_id) {
                vm.record.phase = VmPhase::Running;
            }
        }

        let (final_phase, manifest) = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(ShardSlot::Ready(vm)) = shard.get_mut(vm_id) else {
                return Err(WorkerError::NotFound(vm_id.to_owned()));
            };
            vm.quarantined = false;
            (vm.record.phase, self.snapshot_control_manifest(vm))
        };
        self.persist_control_manifest(&manifest);

        self.telemetry_metrics
            .record_containment_action("unquarantine");
        tracing::info!(
            vm_id = %vm_id,
            phase = final_phase.as_str(),
            paused,
            tap_locked,
            "host-enforced VM quarantine lifted"
        );

        Ok(QuarantineVmResponse {
            vm_id: vm_id.to_owned(),
            phase: final_phase,
            paused,
            tap_locked,
            forensic_snapshot_id: None,
            quarantined: false,
            reason: None,
        })
    }

    fn build_telemetry_target(vm: &crate::manager::ManagedVm) -> TelemetryPollTarget {
        let pollable_vmm = if !vm.stopping
            && !vm.replacing
            && matches!(vm.record.phase, VmPhase::Running | VmPhase::Paused)
        {
            vm.vmm.clone()
        } else {
            None
        };
        TelemetryPollTarget {
            vm_id: vm.record.vm_id.clone(),
            pod_uid: vm.record.pod_uid().to_owned(),
            environment_id: vm.record.environment_id.clone(),
            organization_id: vm.record.organization_id.clone(),
            phase: vm.record.phase,
            confidential: vm.record.confidential,
            cgroup: vm.cgroup.clone(),
            baseline_cpu_quota_us: vm.baseline_cpu_quota_us,
            vmm: pollable_vmm,
            throttled_cpu_percent: vm.throttled_cpu_percent,
            quarantined: vm.quarantined,
        }
    }

    fn collect_telemetry_targets(&self) -> Vec<TelemetryPollTarget> {
        let mut targets = Vec::new();
        for shard in &self.shards {
            let guard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            for slot in guard.values() {
                if let ShardSlot::Ready(vm) = slot
                    && !matches!(vm.record.phase, VmPhase::Terminated | VmPhase::Fenced)
                {
                    targets.push(Self::build_telemetry_target(vm));
                }
            }
        }
        targets
    }

    fn is_telemetry_target_current(&self, target: &TelemetryPollTarget) -> bool {
        let shard = self
            .shard_for(&target.vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        matches!(
            shard.get(&target.vm_id),
            Some(ShardSlot::Ready(vm))
                if vm.record.pod_uid() == target.pod_uid
                    && vm.cgroup.path == target.cgroup.path
                    && !matches!(vm.record.phase, VmPhase::Terminated | VmPhase::Fenced)
        )
    }

    fn is_telemetry_vmm_handle_current(
        &self,
        target: &TelemetryPollTarget,
        handle: &VmmHandle,
    ) -> bool {
        let shard = self
            .shard_for(&target.vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        matches!(
            shard.get(&target.vm_id),
            Some(ShardSlot::Ready(vm))
                if vm.record.pod_uid() == target.pod_uid
                    && !vm.stopping
                    && !vm.replacing
                    && matches!(vm.record.phase, VmPhase::Running | VmPhase::Paused)
                    && vm.vmm.as_ref() == Some(handle)
        )
    }

    async fn poll_target(&self, target: TelemetryPollTarget) -> TargetPollOutcome {
        if !self.is_telemetry_target_current(&target) {
            return TargetPollOutcome::Stale;
        }

        let mut had_error = false;
        let cgroups = Arc::clone(&self.cgroups);
        let cgroup_handle = target.cgroup.clone();
        let cgroup_read = tokio::task::spawn_blocking(move || cgroups.read_stats(&cgroup_handle))
            .await
            .map_err(|err| WorkerError::Cgroup(format!("cgroup telemetry task panicked: {err}")))
            .and_then(|res| res);
        let cgroup_stats = match cgroup_read {
            Ok(stats) => stats,
            Err(err) => {
                if !self.is_telemetry_target_current(&target) {
                    tracing::debug!(
                        vm_id = %target.vm_id,
                        error = %err,
                        "ignoring cgroup v2 telemetry error for removed or replaced VM target"
                    );
                    return TargetPollOutcome::Stale;
                }
                had_error = true;
                tracing::warn!(
                    vm_id = %target.vm_id,
                    error = %err,
                    "failed reading per-VM cgroup v2 telemetry"
                );
                Default::default()
            }
        };

        let counters = match self.poll_target_counters(&target, &mut had_error).await {
            Some(counters) => counters,
            None => return TargetPollOutcome::Stale,
        };

        if !self.is_telemetry_target_current(&target) {
            return TargetPollOutcome::Stale;
        }

        let tap_drops_total = self.tap_ebpf.vm_drop_count(&target.vm_id);
        let snapshot = VmTelemetrySnapshot {
            vm_id: target.vm_id,
            environment_id: target.environment_id,
            organization_id: target.organization_id,
            node_name: self.config.node_name.clone(),
            phase: target.phase,
            confidential: target.confidential,
            collected_at: OffsetDateTime::now_utc(),
            cpu_quota_us: target.cgroup.cpu_quota_us,
            cpu_period_us: target.cgroup.cpu_period_us,
            baseline_cpu_quota_us: target.baseline_cpu_quota_us,
            memory_max_bytes: target.cgroup.memory_max_bytes,
            cgroup: cgroup_stats,
            counters,
            tap_drops_total,
            throttled: target.throttled_cpu_percent.is_some(),
            throttled_cpu_percent: target.throttled_cpu_percent,
            quarantined: target.quarantined,
        };
        TargetPollOutcome::Polled {
            snapshot: Box::new(snapshot),
            had_error,
        }
    }

    /// Poll `vm.counters` for `target`, returning `None` if the VM was removed
    /// or its incarnation rotated mid-poll, or `Some(counters)` otherwise.
    async fn poll_target_counters(
        &self,
        target: &TelemetryPollTarget,
        had_error: &mut bool,
    ) -> Option<VmCounters> {
        let (VmPhase::Running | VmPhase::Paused, Some(handle)) = (target.phase, &target.vmm) else {
            return Some(VmCounters::default());
        };
        if !self.is_telemetry_vmm_handle_current(target, handle) {
            return self
                .is_telemetry_target_current(target)
                .then(VmCounters::default);
        }
        if self.vmm.is_vmm_exited(&target.vm_id, handle) {
            tracing::debug!(
                vm_id = %target.vm_id,
                pid = handle.pid,
                "skipping vm.counters poll for exited VMM awaiting slot cleanup"
            );
            return Some(VmCounters::default());
        }

        match self.vmm.counters(&target.vm_id, handle).await {
            Ok(counters) => Some(counters),
            Err(err) => {
                if !self.is_telemetry_vmm_handle_current(target, handle) {
                    if !self.is_telemetry_target_current(target) {
                        tracing::debug!(
                            vm_id = %target.vm_id,
                            error = %err,
                            "ignoring vm.counters error for removed or replaced VM target"
                        );
                        return None;
                    }
                    tracing::debug!(
                        vm_id = %target.vm_id,
                        error = %err,
                        "ignoring vm.counters error for stopping or stopped VM"
                    );
                    return Some(VmCounters::default());
                }
                if self.vmm.is_vmm_exited(&target.vm_id, handle) {
                    tracing::debug!(
                        vm_id = %target.vm_id,
                        pid = handle.pid,
                        error = %err,
                        "ignoring vm.counters error for exited VMM awaiting slot cleanup"
                    );
                    return Some(VmCounters::default());
                }
                *had_error = true;
                tracing::warn!(
                    vm_id = %target.vm_id,
                    error = %err,
                    "failed polling Cloud Hypervisor vm.counters"
                );
                Some(VmCounters::default())
            }
        }
    }
}

#[cfg(test)]
#[path = "manager_containment_tests.rs"]
mod tests;
