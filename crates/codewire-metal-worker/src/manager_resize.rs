//! `MetalVmManager` live CPU/RAM resize, persistent disk growth, and
//! UID-fenced member replacement (#8550).

use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};

use time::OffsetDateTime;

use crate::admission::VmAdmissionRequest;
use crate::cgroup::{CgroupHandle, DEFAULT_CPU_PERIOD_US, cgroup_memory_max_bytes};
use crate::error::WorkerError;
use crate::manager::{ManagedVm, MetalVmManager, ShardSlot};
use crate::types::{
    GrowDiskRequest, GrowDiskResponse, LaunchMode, ReplaceVmRequest, ReplaceVmResponse,
    ReplaceVmStatus, ResizeVmRequest, SetDesiredSizeRequest, VmPhase, VmRecord, VmResources,
};
use crate::vmm::{DiskResizeOutcome, VmmHandle, VmmLaunchSpec};

struct ReplacingGuard<'a> {
    manager: &'a MetalVmManager,
    vm_id: String,
}

impl Drop for ReplacingGuard<'_> {
    fn drop(&mut self) {
        let mut shard = self
            .manager
            .shard_for(&self.vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(ShardSlot::Ready(vm)) = shard.get_mut(&self.vm_id) {
            vm.replacing = false;
        }
    }
}

struct ReplaceAcquisition {
    record: VmRecord,
    old_handle: Option<VmmHandle>,
    old_resources: VmResources,
    was_active_compute: bool,
}

enum ReplaceOutcome {
    AlreadyReplaced(VmRecord),
    AlreadyInFlight(VmRecord),
    Acquired(Box<ReplaceAcquisition>),
}

impl MetalVmManager {
    /// Record desired CPU, memory, and disk resources to be applied on the
    /// next `start_vm` or `replace_vm` for `vm_id`.
    pub fn set_desired_size(
        &self,
        vm_id: &str,
        req: SetDesiredSizeRequest,
    ) -> Result<VmRecord, WorkerError> {
        let desired = VmResources {
            vcpus: req.vcpus,
            memory_mib: req.memory_mib,
            disk_gib: req.disk_gib,
        };
        desired.validate().map_err(WorkerError::InvalidRequest)?;

        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get_mut(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
        };
        if vm.record.confidential {
            if desired.disk_gib != vm.record.resources.disk_gib {
                return Err(WorkerError::InvalidRequest(
                    "disk resize is forbidden for confidential SEV-SNP VMs".into(),
                ));
            }
            crate::confidential::validate_sev_snp_resources(desired)
                .map_err(WorkerError::InvalidRequest)?;
        }
        if desired.disk_gib < vm.record.resources.disk_gib {
            return Err(WorkerError::InvalidRequest(format!(
                "workspace disk cannot be shrunk from {} GiB to {} GiB",
                vm.record.resources.disk_gib, desired.disk_gib
            )));
        }
        if desired == vm.record.resources {
            vm.record.desired_resources = None;
            return Ok(vm.record.clone());
        }
        vm.record.desired_resources = Some(desired);
        if vm.record.phase == VmPhase::Stopped {
            // A pre-resize hibernate snapshot cannot be resumed with changed
            // CPU, RAM, or disk geometry.
            vm.restore_generation = None;
            vm.record.restore_generation = None;
        }
        Ok(vm.record.clone())
    }

    /// Resize a running VM's CPU and memory in place via Cloud Hypervisor
    /// `PUT /api/v1/vm.resize`, updating per-VM cgroup v2 `cpu.max` /
    /// `memory.max` and re-running admission checks with rollback on failure.
    #[tracing::instrument(
        name = "metal_worker.resize_vm",
        level = "debug",
        skip_all,
        fields(vm_id)
    )]
    pub async fn resize_vm(
        &self,
        vm_id: &str,
        req: ResizeVmRequest,
    ) -> Result<VmRecord, WorkerError> {
        let (
            handle,
            old_resources,
            old_cgroup,
            dedicated_cpu,
            organization_id,
            launch_spec_base,
            old_burst_vcpus,
        ) = {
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
                    action: "resize",
                });
            }
            if vm.record.confidential {
                return Err(WorkerError::InvalidRequest(
                    "live resize is forbidden for confidential SEV-SNP VMs".into(),
                ));
            }
            if vm.pending_migration.is_some() {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "VM {vm_id} is migrating and cannot be resized"
                )));
            }
            if vm.stopping || vm.replacing {
                return Err(WorkerError::InvalidStateTransition {
                    from: "transitioning",
                    action: "resize",
                });
            }
            if vm.record.phase != VmPhase::Running {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "resize",
                });
            }
            let target = VmResources {
                vcpus: req.vcpus,
                memory_mib: req.memory_mib,
                disk_gib: vm.record.resources.disk_gib,
            };
            target.validate().map_err(WorkerError::InvalidRequest)?;
            if target == vm.record.resources {
                return Ok(vm.record.clone());
            }
            let handle = vm.vmm.clone().ok_or(WorkerError::InvalidStateTransition {
                from: "stopped",
                action: "resize",
            })?;
            let snapshot_dir = match &vm.launch_mode {
                LaunchMode::ColdBoot
                | LaunchMode::ReceiveMigration
                | LaunchMode::CaptureRestore { .. } => None,
                LaunchMode::GoldenSnapshotFork { snapshot_id }
                | LaunchMode::UffdLazyWake { snapshot_id, .. } => {
                    Some(self.config.snapshot_root.join(snapshot_id))
                }
            };
            let dedicated_cpu = vm.dedicated_cpu;
            let spec = VmmLaunchSpec {
                vm_id: vm_id.to_owned(),
                vm_state_dir: vm.vm_state_dir.clone(),
                uid_slot: vm.uid_slot,
                resources: target,
                launch_mode: vm.launch_mode.clone(),
                kernel_path: self.config.kernel_path.clone(),
                disk_path: vm.vm_state_dir.join("disk.raw"),
                snapshot_dir,
                netns_path: vm.netns.as_ref().map(|n| n.path.clone()),
                cgroup_path: Some(vm.cgroup.path.clone()),
                image_ref: vm.record.image_ref.clone(),
                restore_generation: None,
                inline_binding: None,
                confidential: None,
                nested_kvm: vm.record.nested_kvm,
                extra_volumes: Vec::new(),
            };
            (
                handle,
                vm.record.resources,
                vm.cgroup.clone(),
                dedicated_cpu,
                vm.record.organization_id.clone(),
                spec,
                vm.record.burst_vcpus,
            )
        };

        let new_resources = VmResources {
            vcpus: req.vcpus,
            memory_mib: req.memory_mib,
            disk_gib: old_resources.disk_gib,
        };
        let effective_vcpus = Self::effective_burst_vcpus(
            new_resources.vcpus,
            dedicated_cpu,
            self.cpu_burst_max_vcpus,
            self.config.total_vcpus,
        );
        let effective_resources = VmResources {
            vcpus: effective_vcpus,
            ..new_resources
        };
        let new_burst_vcpus = (effective_vcpus > new_resources.vcpus).then_some(effective_vcpus);

        // Atomically reserve any positive vCPU / memory delta before mutating
        // cgroups or invoking Cloud Hypervisor.
        self.reserve_compute_delta(old_resources, new_resources)?;

        // Run admission re-check against the prospective cgroup bounds before
        // touching the live VMM.
        let prospective_cgroup = CgroupHandle {
            path: old_cgroup.path.clone(),
            cpu_quota_us: u64::from(effective_resources.vcpus)
                .saturating_mul(DEFAULT_CPU_PERIOD_US),
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            memory_max_bytes: cgroup_memory_max_bytes(effective_resources.memory_mib),
            pids_max: old_cgroup.pids_max,
        };
        let mut admission_spec = launch_spec_base;
        admission_spec.resources = effective_resources;
        let io_limits = self.disk_io_limits;
        let confinement = self.vmm.confinement_posture(&admission_spec, io_limits);
        let admission_req = VmAdmissionRequest::for_launch(
            &self.config.node_name,
            &organization_id,
            &admission_spec,
            &prospective_cgroup,
            io_limits,
            confinement,
        );
        if let Err(err) = self.admission.admit(&admission_req) {
            self.rollback_positive_compute_delta(old_resources, new_resources);
            return Err(err);
        }

        let growing = new_resources.vcpus > old_resources.vcpus
            || new_resources.memory_mib > old_resources.memory_mib;
        let updated_cgroup = if growing {
            match self.cgroups.update(&old_cgroup, effective_resources) {
                Ok(cg) => Some(cg),
                Err(err) => {
                    self.rollback_positive_compute_delta(old_resources, new_resources);
                    return Err(err);
                }
            }
        } else {
            None
        };

        let old_effective_vcpus = old_burst_vcpus.unwrap_or(old_resources.vcpus);
        let desired_vcpus =
            (effective_resources.vcpus != old_effective_vcpus).then_some(effective_resources.vcpus);
        let desired_memory_mib = (new_resources.memory_mib != old_resources.memory_mib)
            .then_some(new_resources.memory_mib);

        if (desired_vcpus.is_some() || desired_memory_mib.is_some())
            && let Err(err) = self
                .vmm
                .resize(vm_id, &handle, desired_vcpus, desired_memory_mib)
                .await
        {
            if updated_cgroup.is_some() {
                let old_effective = VmResources {
                    vcpus: old_effective_vcpus,
                    ..old_resources
                };
                // Best-effort rollback of cgroup limits on failed VMM resize.
                let _ = self.cgroups.update(&old_cgroup, old_effective);
            }
            self.rollback_positive_compute_delta(old_resources, new_resources);
            return Err(err);
        }

        let final_cgroup = match updated_cgroup {
            Some(cg) => cg,
            None => self.cgroups.update(&old_cgroup, effective_resources)?,
        };
        if new_burst_vcpus.is_some() {
            let weight = new_resources.vcpus.saturating_mul(100).clamp(1, 10_000);
            let _ = self.cgroups.set_cpu_weight(&final_cgroup, weight);
        }
        if effective_resources.vcpus != old_effective_vcpus
            && let Err(err) = self.net_egress.update_vm(vm_id, effective_resources)
        {
            tracing::warn!(
                vm_id = %vm_id,
                vcpus = effective_resources.vcpus,
                error = %err,
                "failed to update per-VM TC network egress shaping after live resize"
            );
        }

        let record = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => {
                    self.rollback_positive_compute_delta(old_resources, new_resources);
                    return Err(WorkerError::NotFound(vm_id.to_owned()));
                }
            };
            vm.cgroup = final_cgroup;
            vm.record.resources = new_resources;
            vm.record.burst_vcpus = new_burst_vcpus;
            if vm.record.desired_resources == Some(new_resources) {
                vm.record.desired_resources = None;
            }
            vm.record.clone()
        };

        // Release any negative vCPU / memory delta only after live commit.
        self.release_negative_compute_delta(old_resources, new_resources);
        Ok(record)
    }

    /// Expand a VM's persistent workspace disk. Stopped VMs update their
    /// target size immediately for next boot (`grow_hosted_disks` expands
    /// `state.raw` + ext4 before Cloud Hypervisor launches); running VMs
    /// attempt `VmmBackend::resize_disk` and fall back to staging
    /// `desired_resources.disk_gib` for offline expansion on member replacement.
    #[tracing::instrument(
        name = "metal_worker.grow_disk",
        level = "debug",
        skip_all,
        fields(vm_id, disk_gib = req.disk_gib)
    )]
    pub async fn grow_disk(
        &self,
        vm_id: &str,
        req: GrowDiskRequest,
    ) -> Result<GrowDiskResponse, WorkerError> {
        if req.disk_gib == 0 || req.disk_gib > 16_384 {
            return Err(WorkerError::InvalidRequest(format!(
                "disk_gib {} must be in 1..=16384",
                req.disk_gib
            )));
        }

        let running_handle = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            if let Some(expected_claim) = req.expected_claim_uid.as_deref()
                && !expected_claim.trim().is_empty()
                && vm.record.claim_uid != expected_claim
            {
                return Err(WorkerError::InvalidStateTransition {
                    from: "claim_mismatch",
                    action: "grow_disk",
                });
            }
            if vm.record.confidential {
                return Err(WorkerError::InvalidRequest(
                    "disk growth is forbidden for confidential SEV-SNP VMs".into(),
                ));
            }
            if req.disk_gib < vm.record.resources.disk_gib {
                return Err(WorkerError::InvalidRequest(format!(
                    "workspace disk cannot be shrunk from {} GiB to {} GiB",
                    vm.record.resources.disk_gib, req.disk_gib
                )));
            }
            if req.disk_gib == vm.record.resources.disk_gib {
                return Ok(GrowDiskResponse {
                    record: vm.record.clone(),
                    applied_online: true,
                });
            }
            match vm.record.phase {
                VmPhase::Stopped => {
                    vm.record.resources.disk_gib = req.disk_gib;
                    if let Some(desired) = vm.record.desired_resources.as_mut() {
                        desired.disk_gib = desired.disk_gib.max(req.disk_gib);
                        if *desired == vm.record.resources {
                            vm.record.desired_resources = None;
                        }
                    }
                    vm.restore_generation = None;
                    vm.record.restore_generation = None;
                    return Ok(GrowDiskResponse {
                        record: vm.record.clone(),
                        applied_online: true,
                    });
                }
                VmPhase::Running => vm.vmm.clone().ok_or(WorkerError::InvalidStateTransition {
                    from: "stopped",
                    action: "grow_disk",
                })?,
                other => {
                    return Err(WorkerError::InvalidStateTransition {
                        from: other.as_str(),
                        action: "grow_disk",
                    });
                }
            }
        };

        let outcome = self
            .vmm
            .resize_disk(vm_id, &running_handle, req.disk_gib)
            .await?;

        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get_mut(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
        };
        match outcome {
            DiskResizeOutcome::AppliedOnline => {
                vm.record.resources.disk_gib = req.disk_gib;
                if let Some(desired) = vm.record.desired_resources.as_mut() {
                    desired.disk_gib = desired.disk_gib.max(req.disk_gib);
                    if *desired == vm.record.resources {
                        vm.record.desired_resources = None;
                    }
                }
                Ok(GrowDiskResponse {
                    record: vm.record.clone(),
                    applied_online: true,
                })
            }
            DiskResizeOutcome::RequiresRestart => {
                let mut desired = vm.record.desired_resources.unwrap_or(vm.record.resources);
                desired.disk_gib = desired.disk_gib.max(req.disk_gib);
                vm.record.desired_resources = Some(desired);
                Ok(GrowDiskResponse {
                    record: vm.record.clone(),
                    applied_online: false,
                })
            }
        }
    }

    /// Synchronously replace one exact VM incarnation (`expected_incarnation_uid`),
    /// applying any staged `desired_resources` and rotating `incarnation_uid`.
    #[tracing::instrument(
        name = "metal_worker.replace_vm",
        level = "debug",
        skip_all,
        fields(vm_id)
    )]
    pub async fn replace_vm(
        &self,
        vm_id: &str,
        req: ReplaceVmRequest,
    ) -> Result<ReplaceVmResponse, WorkerError> {
        match self.begin_replace_vm(vm_id, &req)? {
            ReplaceOutcome::AlreadyReplaced(record) => Ok(ReplaceVmResponse {
                status: ReplaceVmStatus::AlreadyReplaced,
                record,
            }),
            ReplaceOutcome::AlreadyInFlight(record) => Ok(ReplaceVmResponse {
                status: ReplaceVmStatus::Replaced,
                record,
            }),
            ReplaceOutcome::Acquired(acq) => {
                let record = self.finish_replace_vm(vm_id, *acq).await?;
                Ok(ReplaceVmResponse {
                    status: ReplaceVmStatus::Replaced,
                    record,
                })
            }
        }
    }

    /// Initiate UID-fenced member replacement asynchronously so orchestration
    /// `replace_member` returns within its external-mutation timeout and
    /// callers poll `GET /v1/vms/{vm_id}` via `wait_replacement`.
    pub fn replace_vm_async(
        self: &Arc<Self>,
        vm_id: &str,
        req: ReplaceVmRequest,
    ) -> Result<ReplaceVmResponse, WorkerError> {
        match self.begin_replace_vm(vm_id, &req)? {
            ReplaceOutcome::AlreadyReplaced(record) => Ok(ReplaceVmResponse {
                status: ReplaceVmStatus::AlreadyReplaced,
                record,
            }),
            ReplaceOutcome::AlreadyInFlight(record) => Ok(ReplaceVmResponse {
                status: ReplaceVmStatus::Replaced,
                record,
            }),
            ReplaceOutcome::Acquired(acq) => {
                let record = acq.record.clone();
                let manager = Arc::clone(self);
                let vm_id_owned = vm_id.to_owned();
                tokio::spawn(async move {
                    if let Err(err) = manager.finish_replace_vm(&vm_id_owned, *acq).await {
                        tracing::warn!(
                            vm_id = %vm_id_owned,
                            error = %err,
                            "async replace_vm failed"
                        );
                    }
                });
                Ok(ReplaceVmResponse {
                    status: ReplaceVmStatus::Replaced,
                    record,
                })
            }
        }
    }

    fn begin_replace_vm(
        &self,
        vm_id: &str,
        req: &ReplaceVmRequest,
    ) -> Result<ReplaceOutcome, WorkerError> {
        if req.expected_incarnation_uid.trim().is_empty() {
            return Err(WorkerError::InvalidRequest(
                "expected_incarnation_uid is required".into(),
            ));
        }
        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get_mut(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
        };
        if vm.record.confidential {
            return Err(WorkerError::InvalidRequest(
                "VM member replacement is forbidden for confidential SEV-SNP VMs".into(),
            ));
        }
        if vm.pending_migration.is_some() {
            return Err(WorkerError::EpochFencingViolation(format!(
                "VM {vm_id} is staged for live migration and cannot be replaced"
            )));
        }
        if vm.record.pod_uid() != req.expected_incarnation_uid {
            return Ok(ReplaceOutcome::AlreadyReplaced(vm.record.clone()));
        }
        if vm.replacing {
            return Ok(ReplaceOutcome::AlreadyInFlight(vm.record.clone()));
        }
        if vm.stopping {
            return Err(WorkerError::InvalidStateTransition {
                from: "stopping",
                action: "replace",
            });
        }
        let was_active_compute = matches!(
            vm.record.phase,
            VmPhase::Running | VmPhase::Paused | VmPhase::Creating
        );
        vm.replacing = true;
        let old_handle = vm.vmm.take();
        vm.balloon_target_mib = 0;
        vm.last_fstrim_at = None;
        vm.last_fstrim_io_sample = None;
        Ok(ReplaceOutcome::Acquired(Box::new(ReplaceAcquisition {
            record: vm.record.clone(),
            old_handle,
            old_resources: vm.record.resources,
            was_active_compute,
        })))
    }

    async fn finish_replace_vm(
        &self,
        vm_id: &str,
        acq: ReplaceAcquisition,
    ) -> Result<VmRecord, WorkerError> {
        let _guard = ReplacingGuard {
            manager: self,
            vm_id: vm_id.to_owned(),
        };

        if let Some(handle) = acq.old_handle {
            let _ = self.vmm.stop(vm_id, &handle).await;
        }

        let stopped_manifest = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            if let Some(session) = vm.uffd_session.take() {
                session.cancel_and_abort();
            }
            vm.record.phase = VmPhase::Stopped;
            vm.record.stopped_at = Some(OffsetDateTime::now_utc());
            // Member replacement always boots a fresh incarnation rather than
            // resuming a pre-replacement hibernate checkpoint.
            vm.restore_generation = None;
            vm.record.restore_generation = None;
            if acq.was_active_compute {
                self.release_compute(acq.old_resources.vcpus, acq.old_resources.memory_mib);
            }
            self.apply_pending_desired_resources_locked(vm)?;
            self.snapshot_control_manifest(vm)
        };
        self.persist_control_manifest(&stopped_manifest);

        self.start_vm(vm_id).await
    }

    /// Apply any staged `desired_resources` to a stopped `ManagedVm`, updating
    /// its per-VM cgroup v2 `cpu.max` / `memory.max` / `cpu.weight` before
    /// `start_vm` reserves compute and boots the new VMM.
    pub(crate) fn apply_pending_desired_resources_locked(
        &self,
        vm: &mut ManagedVm,
    ) -> Result<(), WorkerError> {
        let Some(desired) = vm.record.desired_resources else {
            return Ok(());
        };
        desired.validate().map_err(WorkerError::InvalidRequest)?;
        // Confidential SEV-SNP vCPU counts are measured (--cpus boot=N,max=N)
        // and must never receive dynamic CPU burst overcommit.
        let effective_vcpus = if vm.record.confidential {
            desired.vcpus
        } else {
            Self::effective_burst_vcpus(
                desired.vcpus,
                vm.dedicated_cpu,
                self.cpu_burst_max_vcpus,
                self.config.total_vcpus,
            )
        };
        let effective_resources = VmResources {
            vcpus: effective_vcpus,
            ..desired
        };
        let new_burst = (effective_vcpus > desired.vcpus).then_some(effective_vcpus);
        let updated_cgroup = if self.holder.is_some() {
            // Stopped holder-backed VMs have already had their previous holder
            // cgroup torn down; `start_vm` will create a fresh holder cgroup
            // with `effective_resources` via `SpawnVm`.
            CgroupHandle {
                path: vm.cgroup.path.clone(),
                cpu_quota_us: u64::from(effective_resources.vcpus)
                    .saturating_mul(DEFAULT_CPU_PERIOD_US),
                cpu_period_us: DEFAULT_CPU_PERIOD_US,
                memory_max_bytes: cgroup_memory_max_bytes(effective_resources.memory_mib),
                pids_max: vm.cgroup.pids_max,
            }
        } else {
            let updated = self.cgroups.update(&vm.cgroup, effective_resources)?;
            if new_burst.is_some() {
                let weight = desired.vcpus.saturating_mul(100).clamp(1, 10_000);
                let _ = self.cgroups.set_cpu_weight(&updated, weight);
            }
            updated
        };
        vm.cgroup = updated_cgroup;
        vm.record.resources = desired;
        vm.record.burst_vcpus = new_burst;
        vm.record.desired_resources = None;
        Ok(())
    }

    fn reserve_compute_delta(&self, old: VmResources, new: VmResources) -> Result<(), WorkerError> {
        let add_vcpus = new.vcpus.saturating_sub(old.vcpus);
        let old_footprint =
            crate::memory_budget::vm_proportional_memory_footprint_mib(old.memory_mib);
        let new_footprint =
            crate::memory_budget::vm_proportional_memory_footprint_mib(new.memory_mib);
        let add_mem = new_footprint.saturating_sub(old_footprint);
        if add_vcpus > 0 {
            let prev = self.used_vcpus.fetch_add(add_vcpus, Ordering::AcqRel);
            if prev.saturating_add(add_vcpus) > self.config.total_vcpus {
                self.used_vcpus.fetch_sub(add_vcpus, Ordering::AcqRel);
                return Err(WorkerError::CapacityExhausted(format!(
                    "vCPU capacity ({}) exceeded on {}",
                    self.config.total_vcpus, self.config.node_name
                )));
            }
        }
        if add_mem > 0 {
            let effective_total_mib = self.refresh_effective_total_memory_mib();
            let pressure = self.cgroups.worker_memory_pressure();
            self.memory_budget_metrics.record_pressure(pressure);
            let budget = self.memory_budget();
            let spillover = budget.is_spillover_active(pressure);
            self.memory_budget_metrics.set_spillover_active(spillover);
            if !budget.real_rss_within_admission_bound(pressure) {
                if spillover {
                    self.memory_budget_metrics.record_spillover_rejection();
                }
                if add_vcpus > 0 {
                    self.used_vcpus.fetch_sub(add_vcpus, Ordering::AcqRel);
                }
                if spillover {
                    return Err(WorkerError::CapacityExhausted(format!(
                        "memory spillover active on {}: real cgroup RSS ({} MiB) reached {}% of ceiling ({} MiB)",
                        self.config.node_name,
                        pressure.memory_current_mib.unwrap_or(0),
                        crate::memory_budget::MEMORY_SPILLOVER_ADMISSION_RSS_PERCENT,
                        effective_total_mib,
                    )));
                }
                if pressure.memory_current_mib.is_none() {
                    return Err(WorkerError::CapacityExhausted(format!(
                        "holder memory telemetry unavailable on {} (failing closed)",
                        self.config.node_name,
                    )));
                }
                return Err(WorkerError::CapacityExhausted(format!(
                    "real cgroup RSS ({} MiB) within {} MiB headroom of memory ceiling ({} MiB) on {}",
                    pressure.memory_current_mib.unwrap_or(0),
                    self.worker_memory_headroom_mib,
                    effective_total_mib,
                    self.config.node_name,
                )));
            }
            let (effective_ratio, gate_reason) = budget.effective_overcommit_ratio(false, pressure);
            self.memory_budget_metrics.record_overcommit_decision(
                false,
                effective_ratio,
                gate_reason,
            );
            let physical_node_allocatable_mib =
                effective_total_mib.saturating_sub(self.worker_memory_headroom_mib);
            if new_footprint > physical_node_allocatable_mib {
                if add_vcpus > 0 {
                    self.used_vcpus.fetch_sub(add_vcpus, Ordering::AcqRel);
                }
                return Err(WorkerError::CapacityExhausted(format!(
                    "resized VM footprint ({new_footprint} MiB) exceeds physical allocatable memory ({physical_node_allocatable_mib} MiB) on {}",
                    self.config.node_name
                )));
            }
            let warm_pool_mib = self
                .vmm
                .warm_pool_memory_mib(self.per_vm_memory_overhead_mib);
            let reserved_base_mib = self
                .worker_memory_headroom_mib
                .saturating_add(warm_pool_mib);
            let physical_allocatable = effective_total_mib.saturating_sub(reserved_base_mib);
            let allocatable = effective_ratio.scale_mib(physical_allocatable);
            let update =
                self.used_memory_mib
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        let next = cur.checked_add(add_mem)?;
                        (next <= allocatable).then_some(next)
                    });
            if update.is_err() {
                if add_vcpus > 0 {
                    self.used_vcpus.fetch_sub(add_vcpus, Ordering::AcqRel);
                }
                return Err(WorkerError::CapacityExhausted(format!(
                    "memory capacity ({} MiB) exceeded on {}: additional {} MiB requested",
                    effective_total_mib, self.config.node_name, add_mem
                )));
            }
        }
        if add_vcpus > 0 || add_mem > 0 {
            self.notify_capacity_changed();
        }
        Ok(())
    }

    fn rollback_positive_compute_delta(&self, old: VmResources, new: VmResources) {
        let add_vcpus = new.vcpus.saturating_sub(old.vcpus);
        let old_footprint =
            crate::memory_budget::vm_proportional_memory_footprint_mib(old.memory_mib);
        let new_footprint =
            crate::memory_budget::vm_proportional_memory_footprint_mib(new.memory_mib);
        let add_mem = new_footprint.saturating_sub(old_footprint);
        if add_vcpus > 0 {
            let _ = self
                .used_vcpus
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    Some(cur.saturating_sub(add_vcpus))
                });
        }
        if add_mem > 0 {
            let _ = self
                .used_memory_mib
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    Some(cur.saturating_sub(add_mem))
                });
        }
        if add_vcpus > 0 || add_mem > 0 {
            self.notify_capacity_changed();
        }
    }

    fn release_negative_compute_delta(&self, old: VmResources, new: VmResources) {
        let sub_vcpus = old.vcpus.saturating_sub(new.vcpus);
        let old_footprint =
            crate::memory_budget::vm_proportional_memory_footprint_mib(old.memory_mib);
        let new_footprint =
            crate::memory_budget::vm_proportional_memory_footprint_mib(new.memory_mib);
        let sub_mem = old_footprint.saturating_sub(new_footprint);
        if sub_vcpus > 0 {
            let _ = self
                .used_vcpus
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    Some(cur.saturating_sub(sub_vcpus))
                });
        }
        if sub_mem > 0 {
            let _ = self
                .used_memory_mib
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    Some(cur.saturating_sub(sub_mem))
                });
        }
        if sub_vcpus > 0 || sub_mem > 0 {
            self.vmm.notify_capacity_available();
        }
    }
}
