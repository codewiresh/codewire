//! Bounded same-node in-place Cloud Hypervisor VMM binary upgrades on
//! `MetalVmManager` (`POST /v1/vms/{vm_id}/upgrade-vmm`, #8109 Pillar 3).
//!
//! Enforces:
//! - Node-wide concurrency cap (`vmm_upgrade_semaphore`, default 2) so at most
//!   1–2 VMs temporarily duplicate active RSS during sparse `unix:` pre-copy;
//! - Per-VM exclusion (`upgrading_vmm_ids`) rejecting concurrent upgrades on the
//!   same VM;
//! - Temporary per-VM cgroup memory headroom boost via `cw-metal-holder`
//!   `UpgradeVmm` lease (with automatic timeout rollback) or direct worker
//!   cgroup update, restored deterministically on commit, error, or timeout;
//! - Atomic `ControlManifest` update with CH v2's new PID and start ticks so
//!   worker restarts adopt CH v2 cleanly.

use std::sync::{Arc, PoisonError};
use std::time::Duration;

use crate::cgroup::CgroupHandle;
use crate::error::WorkerError;
use crate::manager::{MetalVmManager, ShardSlot};
use crate::types::{
    DEFAULT_VMM_UPGRADE_TIMEOUT_MS, MAX_VMM_UPGRADE_TIMEOUT_MS, MIN_VMM_UPGRADE_TIMEOUT_MS,
    UpgradeVmmRequest, UpgradeVmmResponse, VmPhase, VmResources, VmmBackend as VmVmmBackend,
};
use crate::vmm::{VmmHandle, VmmUpgradeSpec};

/// Extra wall-clock slack above the inner transfer timeout for supervisor
/// rollback and cleanup before the worker's outer timeout fires.
const OUTER_UPGRADE_TIMEOUT_SLACK: Duration = Duration::from_secs(5);

struct UpgradingVmGuard<'a> {
    manager: &'a MetalVmManager,
    vm_id: String,
}

impl Drop for UpgradingVmGuard<'_> {
    fn drop(&mut self) {
        self.manager
            .upgrading_vmm_ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.vm_id);
    }
}

struct UpgradePrecheck {
    handle: VmmHandle,
    resources: VmResources,
    cgroup: CgroupHandle,
    holder_vm_id: String,
}

impl MetalVmManager {
    /// Returns `true` when `vm_id` currently has an in-place VMM upgrade in
    /// flight.
    pub(crate) fn is_upgrading_vmm(&self, vm_id: &str) -> bool {
        self.upgrading_vmm_ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(vm_id)
    }

    /// Upgrade a running VM's Cloud Hypervisor VMM binary in place on this
    /// node with bounded concurrency, temporary cgroup memory headroom, and
    /// automatic rollback on timeout or error (#8109 Pillar 3).
    #[tracing::instrument(
        name = "metal_worker.upgrade_vm_vmm",
        level = "info",
        skip_all,
        fields(vm_id)
    )]
    pub async fn upgrade_vm_vmm(
        &self,
        vm_id: &str,
        req: UpgradeVmmRequest,
    ) -> Result<UpgradeVmmResponse, WorkerError> {
        let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_VMM_UPGRADE_TIMEOUT_MS);
        if !(MIN_VMM_UPGRADE_TIMEOUT_MS..=MAX_VMM_UPGRADE_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(WorkerError::InvalidRequest(format!(
                "timeout_ms {timeout_ms} must be in {MIN_VMM_UPGRADE_TIMEOUT_MS}..={MAX_VMM_UPGRADE_TIMEOUT_MS}"
            )));
        }

        let target_vmm_binary = match req.target_vmm_binary {
            Some(path) => {
                if !path.is_absolute() {
                    return Err(WorkerError::InvalidRequest(format!(
                        "target_vmm_binary must be an absolute path: {}",
                        path.display()
                    )));
                }
                path
            }
            None => self.vmm.default_vmm_upgrade_binary().ok_or_else(|| {
                WorkerError::InvalidRequest(
                    "target_vmm_binary is required when backend has no default Cloud Hypervisor path"
                        .into(),
                )
            })?,
        };

        // 1. Validate VM eligibility before acquiring a concurrency permit.
        let precheck = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            if let Some(expected_uid) = req.expected_incarnation_uid.as_deref()
                && !expected_uid.trim().is_empty()
                && vm.record.pod_uid() != expected_uid
            {
                return Err(WorkerError::InvalidStateTransition {
                    from: "replaced",
                    action: "upgrade_vmm",
                });
            }
            if vm.record.confidential {
                return Err(WorkerError::InvalidRequest(
                    "in-place VMM upgrade is forbidden for confidential SEV-SNP VMs".into(),
                ));
            }
            if vm.record.vmm_backend != VmVmmBackend::CloudHypervisor {
                return Err(WorkerError::InvalidRequest(format!(
                    "in-place VMM upgrade currently requires Cloud Hypervisor (VM {vm_id} uses {:?})",
                    vm.record.vmm_backend
                )));
            }
            if vm.pending_migration.is_some() {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "VM {vm_id} is migrating and cannot run in-place VMM upgrade"
                )));
            }
            if vm.stopping || vm.replacing {
                return Err(WorkerError::InvalidStateTransition {
                    from: "transitioning",
                    action: "upgrade_vmm",
                });
            }
            if vm.record.phase != VmPhase::Running {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "upgrade_vmm",
                });
            }
            let handle = vm.vmm.clone().ok_or_else(|| {
                WorkerError::Vmm(format!("running VM {vm_id} is missing its VMM handle"))
            })?;
            UpgradePrecheck {
                handle,
                resources: vm.record.resources,
                cgroup: vm.cgroup.clone(),
                holder_vm_id: vm.effective_holder_vm_id().to_owned(),
            }
        };

        // 2. Enforce per-VM exclusion before consuming a node-wide slot.
        {
            let mut in_flight = self
                .upgrading_vmm_ids
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !in_flight.insert(vm_id.to_owned()) {
                return Err(WorkerError::Conflict(format!(
                    "VM {vm_id} already has an in-place VMM upgrade in progress"
                )));
            }
        }
        let _vm_guard = UpgradingVmGuard {
            manager: self,
            vm_id: vm_id.to_owned(),
        };

        // 3. Enforce bounded node-wide concurrency cap (fail-fast when busy).
        let _permit = Arc::clone(&self.vmm_upgrade_semaphore)
            .try_acquire_owned()
            .map_err(|_| {
                WorkerError::CapacityExhausted(format!(
                    "node VMM upgrade concurrency limit reached (max {})",
                    self.vmm_upgrade_max_concurrent
                ))
            })?;

        // 4. Acquire temporary per-VM cgroup headroom (1x guest RAM) so CH v1
        //    and CH v2 can coexist during sparse pre-copy without cgroup OOM.
        let extra_memory_bytes =
            u64::from(precheck.resources.memory_mib).saturating_mul(1024 * 1024);
        let holder_lease_ms = timeout_ms
            .saturating_add(u64::try_from(OUTER_UPGRADE_TIMEOUT_SLACK.as_millis()).unwrap_or(5_000))
            .min(codewire_metal_holder::protocol::MAX_VMM_UPGRADE_LEASE_MS);
        let mut holder_lease_acquired = false;
        let mut direct_cgroup_boosted: Option<CgroupHandle> = None;

        if let Some(holder) = self.holder.as_ref() {
            holder
                .upgrade_vmm_async(codewire_metal_holder::protocol::UpgradeVmmRequest {
                    vm_id: precheck.holder_vm_id.clone(),
                    action: codewire_metal_holder::protocol::UpgradeVmmPhase::Begin {
                        extra_memory_bytes,
                        timeout_ms: holder_lease_ms,
                        target_runtime_artifact_sha256: req.target_vmm_sha256.clone(),
                    },
                })
                .await?;
            holder_lease_acquired = true;
        } else {
            let boosted_resources = VmResources {
                vcpus: precheck.resources.vcpus,
                memory_mib: precheck
                    .resources
                    .memory_mib
                    .saturating_mul(2)
                    .min(1_048_576),
                disk_gib: precheck.resources.disk_gib,
            };
            let boosted = self.cgroups.update(&precheck.cgroup, boosted_resources)?;
            direct_cgroup_boosted = Some(boosted);
        }

        // 5. Execute bounded CH v1 -> CH v2 in-place upgrade via VmmBackend.
        let spec = VmmUpgradeSpec {
            target_vmm_binary,
            target_vmm_sha256: req.target_vmm_sha256.clone(),
            timeout: Duration::from_millis(timeout_ms),
        };
        let outer_timeout =
            Duration::from_millis(timeout_ms).saturating_add(OUTER_UPGRADE_TIMEOUT_SLACK);
        let upgrade_result = tokio::time::timeout(
            outer_timeout,
            self.vmm.upgrade_vmm(vm_id, &precheck.handle, &spec),
        )
        .await;

        let outcome = match upgrade_result {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(err)) => {
                self.rollback_upgrade_headroom(
                    vm_id,
                    &precheck.holder_vm_id,
                    holder_lease_acquired,
                    direct_cgroup_boosted.as_ref(),
                    precheck.resources,
                )
                .await;
                return Err(err);
            }
            Err(_) => {
                self.rollback_upgrade_headroom(
                    vm_id,
                    &precheck.holder_vm_id,
                    holder_lease_acquired,
                    direct_cgroup_boosted.as_ref(),
                    precheck.resources,
                )
                .await;
                return Err(WorkerError::Vmm(format!(
                    "in-place VMM upgrade for VM {vm_id} timed out after {timeout_ms} ms (rolled back)"
                )));
            }
        };

        // 6. Commit holder upgrade lease / restore baseline cgroup memory limits.
        let mut holder_ch_start_ticks = None;
        if holder_lease_acquired && let Some(holder) = self.holder.as_ref() {
            match holder
                .upgrade_vmm_async(codewire_metal_holder::protocol::UpgradeVmmRequest {
                    vm_id: precheck.holder_vm_id.clone(),
                    action: codewire_metal_holder::protocol::UpgradeVmmPhase::Commit {
                        target_runtime_artifact_sha256: outcome
                            .vmm_sha256
                            .clone()
                            .or_else(|| req.target_vmm_sha256.clone()),
                    },
                })
                .await
            {
                Ok(resp) => {
                    holder_ch_start_ticks = resp.ch_start_ticks;
                }
                Err(err) => {
                    tracing::warn!(
                        vm_id,
                        holder_vm_id = %precheck.holder_vm_id,
                        error = %err,
                        "holder UpgradeVmm Commit failed after CH v2 commit; issuing best-effort Rollback to restore cgroup limits"
                    );
                    let _ = holder
                        .upgrade_vmm_async(codewire_metal_holder::protocol::UpgradeVmmRequest {
                            vm_id: precheck.holder_vm_id.clone(),
                            action: codewire_metal_holder::protocol::UpgradeVmmPhase::Rollback,
                        })
                        .await;
                }
            }
        } else if let Some(boosted) = direct_cgroup_boosted.as_ref()
            && let Err(err) = self.cgroups.update(boosted, precheck.resources)
        {
            tracing::warn!(
                vm_id,
                error = %err,
                "failed to restore baseline cgroup memory limits after CH v2 commit"
            );
        }

        // 7. Update ManagedVm handle + start_ticks and persist ControlManifest.
        let new_ch_start_ticks = holder_ch_start_ticks
            .or_else(|| crate::control_manifest::read_proc_start_ticks(outcome.new_pid));
        let (record, manifest) = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            vm.vmm = Some(VmmHandle {
                pid: outcome.new_pid,
                api_socket: outcome.api_socket.clone(),
            });
            vm.ch_start_ticks = new_ch_start_ticks;
            let manifest = self.snapshot_control_manifest(vm);
            (vm.record.clone(), manifest)
        };
        self.persist_control_manifest(&manifest);

        Ok(UpgradeVmmResponse {
            vm_id: vm_id.to_owned(),
            old_pid: outcome.old_pid,
            new_pid: outcome.new_pid,
            transfer_ms: outcome.transfer_ms,
            cutover_ms: outcome.cutover_ms,
            network_reattach_ms: outcome.network_reattach_ms,
            total_ms: outcome.total_ms,
            network_worker_respawned: outcome.network_worker_respawned,
            vmm_sha256: outcome.vmm_sha256,
            record,
        })
    }

    async fn rollback_upgrade_headroom(
        &self,
        vm_id: &str,
        holder_vm_id: &str,
        holder_lease_acquired: bool,
        direct_cgroup_boosted: Option<&CgroupHandle>,
        baseline_resources: VmResources,
    ) {
        if holder_lease_acquired && let Some(holder) = self.holder.as_ref() {
            if let Err(err) = holder
                .upgrade_vmm_async(codewire_metal_holder::protocol::UpgradeVmmRequest {
                    vm_id: holder_vm_id.to_owned(),
                    action: codewire_metal_holder::protocol::UpgradeVmmPhase::Rollback,
                })
                .await
            {
                tracing::warn!(
                    vm_id,
                    holder_vm_id,
                    error = %err,
                    "holder UpgradeVmm Rollback failed; holder lease timer will restore baseline limits"
                );
            }
        } else if let Some(boosted) = direct_cgroup_boosted
            && let Err(err) = self.cgroups.update(boosted, baseline_resources)
        {
            tracing::warn!(
                vm_id,
                error = %err,
                "failed to restore baseline cgroup memory limits during upgrade rollback"
            );
        }
    }
}
