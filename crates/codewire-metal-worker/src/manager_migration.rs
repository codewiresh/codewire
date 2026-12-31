//! Cross-node live migration lifecycle methods for [`MetalVmManager`] (#8109 M2).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};

use time::OffsetDateTime;

use crate::ch_api::{DEFAULT_CH_MIGRATION_TIMEOUT, MigrationTransportUrl};
use crate::error::WorkerError;
use crate::manager::{MetalVmManager, ShardSlot, StagedMigration};
use crate::migration::{
    AbortMigrationRequest, CommitMigrationRequest, CommitMigrationResponse,
    PrepareMigrationRequest, PrepareMigrationResponse, QuiesceAndFenceRequest, SourceFenceReceipt,
    TransferMigrationRequest, TransferMigrationResponse, compute_state_digest,
};
use crate::migration_disk::{DiskSyncStats, SourceDiskPass1Session, start_target_disk_receive};
use crate::migration_tunnel::{
    MigrationStreamContext, MigrationStreamKey, run_source_transfer, start_target_receive,
};
use crate::overlay::derive_tenant_vni;
use crate::types::{CreateVmRequest, LaunchMode, VmPhase, validate_vm_id};

impl MetalVmManager {
    fn resolve_vm_writable_disk_path(&self, vm_id: &str, vm_state_dir: &Path) -> PathBuf {
        if let Some(path) = self.vmm.writable_disk_path(vm_id) {
            return path;
        }
        if let Some(pool) = &self.dm_thin
            && let Ok(lv) = crate::dm_thin::vm_lv_name(vm_id)
            && pool.lv_exists(&lv).unwrap_or(false)
            && let Ok(path) = pool.lv_device_path(&lv)
        {
            return path;
        }
        vm_state_dir.join("disk.raw")
    }
    /// Stage a paused receiver VMM on this target worker holding the migrating
    /// VM's stable `(tenant_vni, virtual_ip)`.
    ///
    /// For real stream-speaking VMMs, spawns `vm.receive-migration` and the
    /// one-shot AES-256-GCM tunnel listener asynchronously so this RPC returns
    /// immediately with `cwmig://<advertise_ip>:<port>`.
    #[tracing::instrument(
        name = "metal_worker.migrate_prepare",
        level = "debug",
        skip_all,
        fields(vm_id = %req.vm_id, migration_id = %req.migration_id)
    )]
    pub async fn prepare_migration_target(
        &self,
        req: PrepareMigrationRequest,
    ) -> Result<PrepareMigrationResponse, WorkerError> {
        validate_vm_id(&req.vm_id).map_err(WorkerError::InvalidRequest)?;
        if self.is_cordoned() {
            return Err(WorkerError::CapacityExhausted(format!(
                "node {} is cordoned for maintenance; refusing incoming live migration",
                self.config.node_name
            )));
        }
        req.resources
            .validate()
            .map_err(WorkerError::InvalidRequest)?;
        if req.migration_id.trim().is_empty() || req.source_node.trim().is_empty() {
            return Err(WorkerError::InvalidRequest(
                "migration_id and source_node must be non-empty".into(),
            ));
        }
        if req.source_node == self.config.node_name {
            return Err(WorkerError::InvalidRequest(format!(
                "target node {} cannot equal source node",
                self.config.node_name
            )));
        }
        let expected_target_epoch = req
            .source_epoch
            .checked_add(1)
            .ok_or_else(|| WorkerError::EpochFencingViolation("migration epoch overflow".into()))?;
        if req.target_epoch != expected_target_epoch {
            return Err(WorkerError::EpochFencingViolation(format!(
                "target_epoch {} must equal source_epoch + 1 ({expected_target_epoch})",
                req.target_epoch
            )));
        }
        let expected_vni = derive_tenant_vni(&req.organization_id);
        if req.tenant_vni != expected_vni {
            return Err(WorkerError::EpochFencingViolation(format!(
                "tenant_vni {} does not match organization {} VNI {}",
                req.tenant_vni, req.organization_id, expected_vni
            )));
        }
        if let Some(fenced_epoch) = self.fenced_epoch_for(&req.vm_id)
            && req.target_epoch <= fenced_epoch
        {
            return Err(WorkerError::StaleEpoch {
                vm_id: req.vm_id,
                active_epoch: fenced_epoch,
                presented_epoch: req.target_epoch,
            });
        }

        let host_public_key_openssh = req.host_public_key_openssh.clone();
        let create_req = CreateVmRequest {
            vm_id: req.vm_id.clone(),
            environment_id: req.environment_id,
            organization_id: req.organization_id,
            claim_uid: req.claim_uid,
            operation_generation: req.operation_generation,
            resources: req.resources,
            launch_mode: LaunchMode::ReceiveMigration,
            daemon_token: req.daemon_token,
            egress_token: req.egress_token,
            sandbox_api_token: req.sandbox_api_token,
            image_digest: req.image_digest,
            image_ref: None,
            virtual_ip: Some(req.virtual_ip),
            tenant_vni: Some(req.tenant_vni),
            migration_epoch: Some(req.target_epoch),
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
        };

        let _ = self.create_vm(create_req).await?;
        let (handle, vm_state_dir, uid_slot) = {
            let shard = self
                .shard_for(&req.vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.get(&req.vm_id) {
                Some(ShardSlot::Ready(vm)) => {
                    (vm.vmm.clone(), vm.vm_state_dir.clone(), vm.uid_slot)
                }
                _ => return Err(WorkerError::NotFound(req.vm_id)),
            }
        };

        let stream_ctx = MigrationStreamContext {
            migration_id: req.migration_id.clone(),
            vm_id: req.vm_id.clone(),
            target_epoch: req.target_epoch,
        };
        let (receiver_url, receive_task) = match start_target_receive(
            Arc::clone(&self.vmm),
            req.vm_id.clone(),
            handle,
            vm_state_dir.clone(),
            self.migration_bind_ip,
            self.migration_advertise_ip,
            self.migration_port_range,
            req.stream_key_hex.as_deref(),
            stream_ctx.clone(),
        )
        .await
        {
            Ok(started) => started,
            Err(err) => {
                // Best-effort cleanup of the staged receiver VM if setup fails.
                let _ = self.destroy_vm(&req.vm_id).await;
                return Err(err);
            }
        };

        let (disk_receiver_url, disk_receive_task) = if req.sync_disk
            && let Some(key_hex) = req.stream_key_hex.as_deref()
            && self.vmm.uses_stream_transport()
        {
            let target_disk_path = self.resolve_vm_writable_disk_path(&req.vm_id, &vm_state_dir);
            match start_target_disk_receive(
                target_disk_path,
                uid_slot.uid,
                uid_slot.gid,
                self.migration_bind_ip,
                self.migration_advertise_ip,
                self.migration_port_range,
                key_hex,
                stream_ctx,
            )
            .await
            {
                Ok((disk_url, task)) => (Some(disk_url.to_ch_url()), Some(task)),
                Err(err) => {
                    if let Some(task) = receive_task {
                        task.abort();
                    }
                    let _ = self.destroy_vm(&req.vm_id).await;
                    return Err(err);
                }
            }
        } else {
            (None, None)
        };

        let mut shard = self
            .shard_for(&req.vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get_mut(&req.vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => {
                if let Some(task) = receive_task {
                    task.abort();
                }
                if let Some(task) = disk_receive_task {
                    task.abort();
                }
                return Err(WorkerError::NotFound(req.vm_id));
            }
        };
        vm.record.phase = VmPhase::Paused;
        if host_public_key_openssh.is_some() {
            vm.record.host_public_key_openssh = host_public_key_openssh;
        }
        vm.pending_migration = Some(StagedMigration {
            migration_id: req.migration_id.clone(),
            source_node: req.source_node,
            source_epoch: req.source_epoch,
            target_epoch: req.target_epoch,
            tenant_vni: req.tenant_vni,
            virtual_ip: req.virtual_ip,
            receive_task,
            disk_receive_task,
        });
        let manifest = self.snapshot_control_manifest(vm);
        drop(shard);
        self.persist_control_manifest(&manifest);

        let worker_ip = self.worker_ip.or(match self.migration_advertise_ip {
            std::net::IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
            _ => None,
        });

        Ok(PrepareMigrationResponse {
            migration_id: req.migration_id,
            vm_id: req.vm_id,
            target_node: self.config.node_name.clone(),
            target_epoch: req.target_epoch,
            tenant_vni: req.tenant_vni,
            virtual_ip: req.virtual_ip,
            staged_phase: VmPhase::Paused,
            receiver_url: receiver_url.to_ch_url(),
            disk_receiver_url,
            worker_ip,
        })
    }

    /// Stream live VM memory and device state from this source worker to
    /// `req.destination_url` via Cloud Hypervisor `vm.send-migration` (bridged
    /// through the authenticated AES-256-GCM tunnel when `cwmig://` is used).
    ///
    /// If transfer fails before fencing, the VM cleanly rolls back from
    /// [`VmPhase::Migrating`] to [`VmPhase::Running`] without fencing the epoch.
    #[tracing::instrument(
        name = "metal_worker.migrate_transfer",
        level = "debug",
        skip_all,
        fields(vm_id, migration_id = %req.migration_id)
    )]
    pub async fn transfer_migration_source(
        &self,
        vm_id: &str,
        req: TransferMigrationRequest,
    ) -> Result<TransferMigrationResponse, WorkerError> {
        if req.migration_id.trim().is_empty() {
            return Err(WorkerError::InvalidRequest(
                "migration_id must be non-empty".into(),
            ));
        }
        let destination_url = MigrationTransportUrl::parse(&req.destination_url)?;
        let target_epoch = req
            .expected_epoch
            .checked_add(1)
            .ok_or_else(|| WorkerError::EpochFencingViolation("migration epoch overflow".into()))?;

        let (handle, virtual_ip, vm_state_dir, uid_slot, migrating_manifest) = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => {
                    if let Some(fenced_epoch) = self.fenced_epoch_for(vm_id) {
                        return Err(WorkerError::StaleEpoch {
                            vm_id: vm_id.to_owned(),
                            active_epoch: fenced_epoch.saturating_add(1),
                            presented_epoch: req.expected_epoch,
                        });
                    }
                    return Err(WorkerError::NotFound(vm_id.to_owned()));
                }
            };
            if vm.record.confidential {
                return Err(WorkerError::InvalidRequest(
                    "VM live migration is forbidden for confidential SEV-SNP VMs".into(),
                ));
            }
            if vm.record.nested_kvm {
                return Err(WorkerError::InvalidRequest(
                    "VM live migration is forbidden for nested KVM VMs".into(),
                ));
            }
            if vm.record.migration_epoch != req.expected_epoch {
                return Err(WorkerError::StaleEpoch {
                    vm_id: vm_id.to_owned(),
                    active_epoch: vm.record.migration_epoch,
                    presented_epoch: req.expected_epoch,
                });
            }
            if vm.record.phase != VmPhase::Running {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "transfer_migration",
                });
            }
            let handle = vm.vmm.clone().ok_or_else(|| {
                WorkerError::Migration(format!("VM {vm_id} has no running VMM handle"))
            })?;
            vm.record.phase = VmPhase::Migrating;
            (
                handle,
                vm.record.virtual_ip,
                vm.vm_state_dir.clone(),
                vm.uid_slot,
                self.snapshot_control_manifest(vm),
            )
        };
        self.persist_control_manifest(&migrating_manifest);

        let stream_ctx = MigrationStreamContext {
            migration_id: req.migration_id.clone(),
            vm_id: vm_id.to_owned(),
            target_epoch,
        };
        let mut disk_stats = DiskSyncStats::default();
        let mut paused_for_transfer = false;
        let transfer_result: Result<crate::vmm::MigrationTransferStats, WorkerError> = async {
            if let Some(raw_disk_url) = req.disk_destination_url.as_deref() {
                let disk_url = MigrationTransportUrl::parse(raw_disk_url)?;
                let MigrationTransportUrl::EncryptedTunnel(disk_addr) = disk_url else {
                    return Err(WorkerError::InvalidRequest(
                        "disk_destination_url must use the encrypted cwmig:// scheme".into(),
                    ));
                };
                let key_hex = req.stream_key_hex.as_deref().ok_or_else(|| {
                    WorkerError::EpochFencingViolation(
                        "stream_key_hex is required for cwmig:// two-pass disk sync".into(),
                    )
                })?;
                let key = MigrationStreamKey::from_hex(key_hex)?;
                let source_disk_path = self.resolve_vm_writable_disk_path(vm_id, &vm_state_dir);
                let dm_thin_ref = self.dm_thin.as_ref().map(|pool| (pool, vm_id));

                // Pass 1: live disk pre-copy while source VM stays Running.
                let pass1 = SourceDiskPass1Session::run_pass1(
                    disk_addr,
                    &source_disk_path,
                    dm_thin_ref,
                    key,
                    stream_ctx.clone(),
                )
                .await?;

                // Pause source vCPUs before Pass-2 dirty disk flush so no guest
                // writes land after the last dirty block is flushed.
                self.vmm.pause(vm_id, &handle).await?;
                paused_for_transfer = true;

                disk_stats = pass1.finish_pass2(&source_disk_path).await?;
            }

            run_source_transfer(
                self.vmm.as_ref(),
                vm_id,
                &handle,
                &vm_state_dir,
                uid_slot.uid,
                uid_slot.gid,
                &destination_url,
                req.stream_key_hex.as_deref(),
                stream_ctx,
            )
            .await
        }
        .await;

        let stats = match transfer_result {
            Ok(stats) => stats,
            Err(err) => {
                // Pre-cutover rollback: source was not fenced, so resume vCPUs
                // if paused and return phase to Running.
                if paused_for_transfer {
                    let _ = self.vmm.resume(vm_id, &handle).await;
                }
                let rollback_manifest = {
                    let mut shard = self
                        .shard_for(vm_id)
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if let Some(ShardSlot::Ready(vm)) = shard.get_mut(vm_id)
                        && vm.record.phase == VmPhase::Migrating
                    {
                        vm.record.phase = VmPhase::Running;
                        Some(self.snapshot_control_manifest(vm))
                    } else {
                        None
                    }
                };
                if let Some(manifest) = rollback_manifest {
                    self.persist_control_manifest(&manifest);
                }
                return Err(err);
            }
        };

        let state_digest_sha256 =
            compute_state_digest(vm_id, &req.migration_id, req.expected_epoch, virtual_ip);
        Ok(TransferMigrationResponse {
            migration_id: req.migration_id,
            vm_id: vm_id.to_owned(),
            source_epoch: req.expected_epoch,
            bytes_transferred: stats.bytes_transferred,
            transfer_duration_ms: stats.transfer_duration_ms,
            sparse_pagemap_enabled: stats.sparse_pagemap_enabled,
            state_digest_sha256,
            disk_bytes_transferred: disk_stats.total_bytes_sent(),
            disk_pass1_bytes: disk_stats.pass1_bytes_sent,
            disk_pass2_dirty_bytes: disk_stats.pass2_dirty_bytes_sent,
        })
    }

    /// Quiesce the source VM, record its final state digest, and permanently
    /// fence `expected_epoch` on this source node (killing the VMM, wiping
    /// scoped credentials, and recording the fenced epoch watermark).
    #[tracing::instrument(
        name = "metal_worker.migrate_quiesce_and_fence",
        level = "debug",
        skip_all,
        fields(vm_id, migration_id = %req.migration_id)
    )]
    pub async fn quiesce_and_fence_source(
        &self,
        vm_id: &str,
        req: QuiesceAndFenceRequest,
    ) -> Result<SourceFenceReceipt, WorkerError> {
        if req.migration_id.trim().is_empty() || req.target_node.trim().is_empty() {
            return Err(WorkerError::InvalidRequest(
                "migration_id and target_node must be non-empty".into(),
            ));
        }

        let managed = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => {
                    if vm.record.confidential {
                        return Err(WorkerError::InvalidRequest(
                            "VM live migration is forbidden for confidential SEV-SNP VMs".into(),
                        ));
                    }
                    if vm.record.nested_kvm {
                        return Err(WorkerError::InvalidRequest(
                            "VM live migration is forbidden for nested KVM VMs".into(),
                        ));
                    }
                    if vm.record.migration_epoch != req.expected_epoch {
                        return Err(WorkerError::StaleEpoch {
                            vm_id: vm_id.to_owned(),
                            active_epoch: vm.record.migration_epoch,
                            presented_epoch: req.expected_epoch,
                        });
                    }
                    if !matches!(
                        vm.record.phase,
                        VmPhase::Running | VmPhase::Paused | VmPhase::Migrating
                    ) {
                        return Err(WorkerError::InvalidStateTransition {
                            from: vm.record.phase.as_str(),
                            action: "quiesce_and_fence",
                        });
                    }
                }
                _ => {
                    if let Some(fenced_epoch) = self.fenced_epoch_for(vm_id) {
                        return Err(WorkerError::StaleEpoch {
                            vm_id: vm_id.to_owned(),
                            active_epoch: fenced_epoch.saturating_add(1),
                            presented_epoch: req.expected_epoch,
                        });
                    }
                    return Err(WorkerError::NotFound(vm_id.to_owned()));
                }
            }
            match shard.remove(vm_id) {
                Some(ShardSlot::Ready(vm)) => *vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            }
        };

        if let Some(session) = &managed.uffd_session {
            session.cancel_and_abort();
        }
        if let Some(handle) = &managed.vmm {
            // Pause first to quiesce guest vCPUs cleanly before teardown.
            let _ = self.vmm.pause(vm_id, handle).await;
            // Best-effort VMM termination after pause during source fencing.
            let _ = self.vmm.destroy(vm_id, handle).await;
        }
        let state_digest_sha256 = compute_state_digest(
            vm_id,
            &req.migration_id,
            req.expected_epoch,
            managed.record.virtual_ip,
        );

        // Permanently fence this epoch on the source node BEFORE returning
        // the fence receipt so source cannot replay or attest post-cutover.
        self.tap_ebpf.detach_vm(vm_id);
        self.net_egress.detach_vm(vm_id);
        self.remove_control_manifest(vm_id);
        // Verify cgroup teardown before releasing the UID/GID slot; quarantine
        // on failure so no surviving process can collide with a future tenant.
        let cgroup_destroyed = match self.cgroups.destroy(&managed.cgroup) {
            Ok(()) => true,
            Err(err) => {
                tracing::error!(
                    vm_id = %vm_id,
                    uid = managed.uid_slot.uid,
                    cgroup = %managed.cgroup.path.display(),
                    error = %err,
                    "cgroup teardown failed during quiesce_and_fence; quarantining UID slot"
                );
                false
            }
        };
        if let Some(vm_netns) = managed.netns {
            let _ = self.netns.destroy(&vm_netns);
        }
        managed.credentials.wipe();
        let _ = fs::remove_dir_all(&managed.vm_state_dir);
        if cgroup_destroyed {
            self.uid_pool.release(managed.uid_slot);
        } else {
            self.uid_pool.quarantine(managed.uid_slot);
        }
        self.release_capacity(
            managed.record.resources.vcpus,
            managed.record.resources.memory_mib,
        );
        self.record_fenced_epoch(vm_id, req.expected_epoch);

        Ok(SourceFenceReceipt {
            vm_id: vm_id.to_owned(),
            migration_id: req.migration_id,
            source_node: self.config.node_name.clone(),
            fenced_epoch: req.expected_epoch,
            state_digest_sha256,
            fenced_at: OffsetDateTime::now_utc(),
        })
    }

    /// Verify cryptographic epoch fencing (Guardrail #4), confirm target stream
    /// reception completed cleanly, and unpause the staged target VM.
    #[tracing::instrument(
        name = "metal_worker.migrate_commit",
        level = "debug",
        skip_all,
        fields(vm_id, migration_id = %req.migration_id)
    )]
    pub async fn commit_migration_target(
        &self,
        vm_id: &str,
        req: CommitMigrationRequest,
    ) -> Result<CommitMigrationResponse, WorkerError> {
        let verifier = self.epoch_verifier.as_ref().ok_or_else(|| {
            WorkerError::EpochFencingViolation(
                "worker has no EpochVerifier configured; refusing unverified migration commit"
                    .into(),
            )
        })?;
        verifier
            .verify_certificate(&req.certificate, OffsetDateTime::now_utc().unix_timestamp())?;
        if let Some(fenced_epoch) = self.fenced_epoch_for(vm_id)
            && req.certificate.epoch <= fenced_epoch
        {
            return Err(WorkerError::StaleEpoch {
                vm_id: vm_id.to_owned(),
                active_epoch: fenced_epoch.saturating_add(1),
                presented_epoch: req.certificate.epoch,
            });
        }

        let (handle, receive_task, disk_receive_task) = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            let staged = vm.pending_migration.as_mut().ok_or_else(|| {
                WorkerError::EpochFencingViolation(format!(
                    "VM {vm_id} has no staged live migration to commit"
                ))
            })?;

            if req.migration_id != staged.migration_id
                || req.certificate.migration_id != staged.migration_id
            {
                return Err(WorkerError::EpochFencingViolation(
                    "migration_id mismatch on commit".into(),
                ));
            }
            if req.source_fence_receipt.vm_id != vm_id
                || req.source_fence_receipt.migration_id != staged.migration_id
                || req.source_fence_receipt.source_node != staged.source_node
                || req.source_fence_receipt.fenced_epoch != staged.source_epoch
            {
                return Err(WorkerError::EpochFencingViolation(
                    "source fence receipt does not prove fencing of source_epoch".into(),
                ));
            }
            if req.certificate.epoch != staged.target_epoch {
                return Err(WorkerError::StaleEpoch {
                    vm_id: vm_id.to_owned(),
                    active_epoch: staged.target_epoch,
                    presented_epoch: req.certificate.epoch,
                });
            }
            if req.certificate.vm_id != vm_id
                || req.certificate.organization_id != vm.record.organization_id
                || req.certificate.owner_node != self.config.node_name
                || req.certificate.virtual_ip != staged.virtual_ip
                || req.certificate.tenant_vni != staged.tenant_vni
            {
                return Err(WorkerError::EpochFencingViolation(
                    "epoch certificate does not match staged target VM identity".into(),
                ));
            }
            if let Some(overlay) = &self.overlay
                && let Some(route) = overlay.lookup_route(staged.tenant_vni, staged.virtual_ip)
                && (route.active_epoch != staged.target_epoch
                    || route.owner_node != self.config.node_name)
            {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "worker overlay route for VNI {} VIP {} is still at ({}, epoch {}), refusing unpause before overlay cutover to ({}, epoch {})",
                    staged.tenant_vni,
                    staged.virtual_ip,
                    route.owner_node,
                    route.active_epoch,
                    self.config.node_name,
                    staged.target_epoch
                )));
            }
            (
                vm.vmm.clone(),
                staged.receive_task.take(),
                staged.disk_receive_task.take(),
            )
        };

        if let Some(disk_task) = disk_receive_task {
            disk_task.wait_ready(DEFAULT_CH_MIGRATION_TIMEOUT).await?;
        }
        if let Some(receive_task) = receive_task {
            receive_task
                .wait_ready(DEFAULT_CH_MIGRATION_TIMEOUT)
                .await?;
        }
        if let Some(handle) = handle {
            self.vmm.resume(vm_id, &handle).await?;
        }

        let (resp, manifest) = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            vm.pending_migration = None;
            vm.record.phase = VmPhase::Running;
            vm.record.migration_epoch = req.certificate.epoch;
            let manifest = self.snapshot_control_manifest(vm);
            (
                CommitMigrationResponse {
                    active_epoch: vm.record.migration_epoch,
                    tenant_vni: vm.record.tenant_vni,
                    virtual_ip: vm.record.virtual_ip,
                    record: vm.record.clone(),
                    fenced_before_unpause: true,
                },
                manifest,
            )
        };
        self.persist_control_manifest(&manifest);
        Ok(resp)
    }

    /// Abort and tear down a staged target VM if migration failed before
    /// overlay cutover. Refuses to abort an already-committed running VM.
    #[tracing::instrument(
        name = "metal_worker.migrate_abort",
        level = "debug",
        skip_all,
        fields(vm_id, migration_id = %req.migration_id)
    )]
    pub async fn abort_migration_target(
        &self,
        vm_id: &str,
        req: AbortMigrationRequest,
    ) -> Result<(), WorkerError> {
        {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => match vm.pending_migration.as_mut() {
                    Some(staged) if staged.migration_id == req.migration_id => {
                        if let Some(task) = staged.receive_task.take() {
                            task.abort();
                        }
                        if let Some(task) = staged.disk_receive_task.take() {
                            task.abort();
                        }
                    }
                    Some(_) => {
                        return Err(WorkerError::EpochFencingViolation(
                            "abort migration_id mismatch".into(),
                        ));
                    }
                    None => {
                        return Err(WorkerError::EpochFencingViolation(format!(
                            "cannot abort VM {vm_id}: migration already committed or not staged"
                        )));
                    }
                },
                _ => return Ok(()),
            }
        }
        self.destroy_vm(vm_id).await
    }
}
