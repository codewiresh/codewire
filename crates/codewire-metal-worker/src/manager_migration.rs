//! Cross-node live migration lifecycle methods for [`MetalVmManager`] (#8109 M2).

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};

use time::OffsetDateTime;

use crate::ch_api::{DEFAULT_CH_MIGRATION_TIMEOUT, MigrationMuxKind, MigrationTransportUrl};
use crate::error::WorkerError;
use crate::manager::{MetalVmManager, ShardSlot, StagedMigration};
use crate::migration::{
    AbortMigrationRequest, CommitMigrationRequest, CommitMigrationResponse, GcFencedSourceRequest,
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
            dedicated_cpu: req.dedicated_cpu,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: crate::types::VmmBackend::CloudHypervisor,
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
            self.migration_mux_server.as_ref(),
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
                self.migration_mux_server.as_ref(),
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
            if self.is_upgrading_vmm(vm_id) {
                return Err(WorkerError::InvalidStateTransition {
                    from: "upgrading_vmm",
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
                let key_hex = req.stream_key_hex.as_deref().ok_or_else(|| {
                    WorkerError::EpochFencingViolation(
                        "stream_key_hex is required for encrypted two-pass disk sync".into(),
                    )
                })?;
                let key = MigrationStreamKey::from_hex(key_hex)?;
                let source_disk_path = self.resolve_vm_writable_disk_path(vm_id, &vm_state_dir);
                let dm_thin_ref = self.dm_thin.as_ref().map(|pool| (pool, vm_id));

                // Pass 1: live disk pre-copy while source VM stays Running.
                let pass1 = match disk_url {
                    MigrationTransportUrl::EncryptedTunnel(disk_addr) => {
                        SourceDiskPass1Session::run_pass1(
                            disk_addr,
                            &source_disk_path,
                            dm_thin_ref,
                            key,
                            stream_ctx.clone(),
                        )
                        .await?
                    }
                    MigrationTransportUrl::MuxedH2 {
                        addr,
                        kind: MigrationMuxKind::Disk,
                        migration_id,
                    } => {
                        let pool = self.migration_mux_client.as_ref().ok_or_else(|| {
                            WorkerError::Migration(
                                "cwmig-h2:// disk migration requires peer mTLS client configuration"
                                    .into(),
                            )
                        })?;
                        SourceDiskPass1Session::run_pass1_h2(
                            pool,
                            addr,
                            &migration_id,
                            &source_disk_path,
                            dm_thin_ref,
                            key,
                            stream_ctx.clone(),
                        )
                        .await?
                    }
                    MigrationTransportUrl::MuxedH2 {
                        kind: MigrationMuxKind::Ram,
                        ..
                    } => {
                        return Err(WorkerError::InvalidRequest(
                            "disk_destination_url cannot target a cwmig-h2://.../ram/... endpoint"
                                .into(),
                        ));
                    }
                    MigrationTransportUrl::UnixSocket(_) | MigrationTransportUrl::Tcp(_) => {
                        return Err(WorkerError::InvalidRequest(
                            "disk_destination_url must use the encrypted cwmig:// or cwmig-h2:// scheme"
                                .into(),
                        ));
                    }
                };

                // Pause source vCPUs before Pass-2 dirty disk flush so no guest
                // writes land after the last dirty block is flushed.
                self.vmm.pause(vm_id, &handle).await?;
                paused_for_transfer = true;

                disk_stats = pass1.finish_pass2(&source_disk_path).await?;
            }

            let (source_uid, source_gid) = self.effective_vmm_uid_gid(vm_id, &uid_slot);
            run_source_transfer(
                self.vmm.as_ref(),
                vm_id,
                &handle,
                &vm_state_dir,
                source_uid,
                source_gid,
                &destination_url,
                self.migration_mux_client.as_ref(),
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

    fn fence_receipt_path(&self, vm_id: &str) -> PathBuf {
        self.config
            .state_root
            .join("control")
            .join("fences")
            .join(format!("{vm_id}.json"))
    }

    fn persist_fence_receipt_atomic(
        &self,
        receipt: &SourceFenceReceipt,
    ) -> Result<(), WorkerError> {
        let path = self.fence_receipt_path(&receipt.vm_id);
        let dir = path
            .parent()
            .ok_or_else(|| WorkerError::Migration("fence receipt path missing parent".into()))?;
        fs::create_dir_all(dir).map_err(WorkerError::Io)?;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        let bytes = serde_json::to_vec_pretty(receipt)
            .map_err(|err| WorkerError::Migration(format!("encode fence receipt: {err}")))?;
        let tmp_path = dir.join(format!(
            ".tmp-{}-{}.json",
            receipt.vm_id,
            uuid::Uuid::new_v4()
        ));
        {
            let mut file = {
                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .mode(0o600)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                        .open(&tmp_path)
                        .map_err(WorkerError::Io)?
                }
                #[cfg(not(target_os = "linux"))]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .mode(0o600)
                        .open(&tmp_path)
                        .map_err(WorkerError::Io)?
                }
            };
            file.write_all(&bytes).map_err(WorkerError::Io)?;
            file.sync_all().map_err(WorkerError::Io)?;
        }
        fs::rename(&tmp_path, &path).map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            WorkerError::Io(err)
        })?;
        if let Ok(dir_file) = fs::File::open(dir) {
            let _ = dir_file.sync_all();
        }
        Ok(())
    }

    fn load_fence_receipt(&self, vm_id: &str) -> Result<Option<SourceFenceReceipt>, WorkerError> {
        if let Some(cached) = self
            .fenced_receipts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .cloned()
        {
            return Ok(Some(cached));
        }
        let path = self.fence_receipt_path(vm_id);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(WorkerError::Io(err)),
        };
        let receipt: SourceFenceReceipt = serde_json::from_slice(&bytes)
            .map_err(|err| WorkerError::Migration(format!("decode fence receipt: {err}")))?;
        self.fenced_receipts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), receipt.clone());
        Ok(Some(receipt))
    }

    /// Return the persisted [`SourceFenceReceipt`] for `vm_id`, if this source
    /// worker has fenced it for an in-flight or recently committed migration.
    pub fn get_fence_receipt(
        &self,
        vm_id: &str,
    ) -> Result<Option<SourceFenceReceipt>, WorkerError> {
        validate_vm_id(vm_id).map_err(WorkerError::InvalidRequest)?;
        self.load_fence_receipt(vm_id)
    }

    /// Quiesce the source VM, record its final state digest, and permanently
    /// fence `expected_epoch` on this source node (killing the VMM, wiping
    /// scoped credentials, persisting the fence receipt, and recording the
    /// fenced epoch watermark).
    ///
    /// Idempotent for retries carrying the same `(vm_id, migration_id,
    /// expected_epoch)`. Retains `vm_state_dir` on disk until an explicit
    /// post-commit [`Self::gc_fenced_source`] call succeeds so a dropped HTTP
    /// 200 response can never double-delete both source and target.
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
        validate_vm_id(vm_id).map_err(WorkerError::InvalidRequest)?;
        if req.migration_id.trim().is_empty() || req.target_node.trim().is_empty() {
            return Err(WorkerError::InvalidRequest(
                "migration_id and target_node must be non-empty".into(),
            ));
        }

        // Idempotent retry: if this exact migration and epoch were already
        // fenced on this worker, return the persisted receipt without error.
        if let Some(existing) = self.load_fence_receipt(vm_id)?
            && existing.migration_id == req.migration_id
            && existing.fenced_epoch == req.expected_epoch
        {
            return Ok(existing);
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
                    if self.is_upgrading_vmm(vm_id) {
                        return Err(WorkerError::InvalidStateTransition {
                            from: "upgrading_vmm",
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
        let receipt = SourceFenceReceipt {
            vm_id: vm_id.to_owned(),
            migration_id: req.migration_id,
            source_node: self.config.node_name.clone(),
            fenced_epoch: req.expected_epoch,
            state_digest_sha256,
            fenced_at: OffsetDateTime::now_utc(),
        };

        // Permanently fence this epoch on the source node BEFORE returning
        // the fence receipt so source cannot replay or attest post-cutover.
        self.tap_ebpf.detach_vm(vm_id);
        self.net_egress.detach_vm(vm_id);
        self.remove_control_manifest(vm_id);
        self.latest_telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        self.periodic_r2_backup_tracker.remove_vm(vm_id);
        self.periodic_r2_backup_hook.on_vm_destroyed(vm_id);
        self.teardown_queue
            .enqueue_dir_remove(crate::periodic_r2_backup::vm_backup_parent_dir(
                &self.config.snapshot_root,
                vm_id,
            ));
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
        self.vmm.on_vm_cgroup_destroyed(vm_id, cgroup_destroyed);
        if cgroup_destroyed {
            self.uid_pool.release(managed.uid_slot);
        } else {
            self.uid_pool.quarantine(managed.uid_slot);
        }
        self.release_capacity(
            managed.record.resources.vcpus,
            managed.record.resources.memory_mib,
            managed.dedicated_cpu || managed.record.confidential,
        );
        // Persist the fence receipt BEFORE any disk GC and retain
        // `managed.vm_state_dir` until explicit post-commit GC runs so a
        // dropped HTTP 200 can never cause a double-delete.
        if let Err(err) = self.persist_fence_receipt_atomic(&receipt) {
            tracing::error!(
                vm_id = %vm_id,
                error = %err,
                "failed to persist source fence receipt to disk; caching in memory"
            );
        }
        {
            self.fenced_receipts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(vm_id.to_owned(), receipt.clone());
        }
        self.record_fenced_epoch(vm_id, req.expected_epoch);

        Ok(receipt)
    }

    /// Post-commit garbage collection for a fenced migration source: deletes
    /// the retained `vm_state_dir` and persisted fence receipt once target
    /// commit has succeeded, while preserving the monotonic `fenced_epochs`
    /// watermark so the stale epoch can never replay.
    #[tracing::instrument(
        name = "metal_worker.migrate_gc_source",
        level = "debug",
        skip_all,
        fields(vm_id, migration_id = %req.migration_id)
    )]
    pub async fn gc_fenced_source(
        &self,
        vm_id: &str,
        req: GcFencedSourceRequest,
    ) -> Result<(), WorkerError> {
        validate_vm_id(vm_id).map_err(WorkerError::InvalidRequest)?;
        if req.migration_id.trim().is_empty() {
            return Err(WorkerError::InvalidRequest(
                "migration_id must be non-empty".into(),
            ));
        }

        let Some(receipt) = self.load_fence_receipt(vm_id)? else {
            return Ok(());
        };
        if receipt.migration_id != req.migration_id {
            return Err(WorkerError::EpochFencingViolation(format!(
                "gc_fenced_source migration_id mismatch for VM {vm_id}"
            )));
        }

        self.fenced_receipts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        let vm_state_dir = self.config.state_root.join("vms").join(vm_id);
        let receipt_path = self.fence_receipt_path(vm_id);
        let _ = tokio::task::spawn_blocking(move || {
            // Best-effort post-commit cleanup of retained source disk and receipt.
            let _ = fs::remove_dir_all(&vm_state_dir);
            let _ = fs::remove_file(&receipt_path);
        })
        .await;
        Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cgroup::InMemoryCgroupManager;
    use crate::manager::WorkerConfig;
    use crate::netns::InMemoryNetnsManager;
    use crate::types::VmResources;
    use crate::vmm::InProcessVmmBackend;

    #[tokio::test]
    async fn quiesce_and_fence_is_idempotent_persists_receipt_and_retains_disk_until_gc() {
        let dir = tempfile::tempdir().unwrap();
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "node-src".into(),
                state_root: dir.path().to_path_buf(),
                snapshot_root: dir.path().join("snaps"),
                kernel_path: dir.path().join("vmlinux"),
                total_vcpus: 4,
                total_memory_mib: 8192,
                max_vms: 4,
                uid_base: 200_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::default()),
        )
        .unwrap();

        let vm_id = "sandbox-fence-idemp-1";
        manager
            .create_vm(CreateVmRequest {
                vm_id: vm_id.into(),
                environment_id: "env-1".into(),
                organization_id: "org-1".into(),
                claim_uid: "claim-1".into(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 512,
                    disk_gib: 10,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: "daemon-tok".into(),
                egress_token: "egress-tok".into(),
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
            })
            .await
            .unwrap();

        let vm_state_dir = dir.path().join("vms").join(vm_id);
        fs::write(vm_state_dir.join("disk.raw"), b"important-vm-disk").unwrap();

        let fence_req = QuiesceAndFenceRequest {
            migration_id: "mig-idemp-1".into(),
            expected_epoch: 1,
            target_node: "node-dst".into(),
        };
        let receipt_1 = manager
            .quiesce_and_fence_source(vm_id, fence_req.clone())
            .await
            .expect("first fence must succeed");

        // Receipt must be persisted on disk and queryable via `get_fence_receipt`.
        let receipt_file = dir
            .path()
            .join("control")
            .join("fences")
            .join(format!("{vm_id}.json"));
        assert!(
            receipt_file.is_file(),
            "fence receipt must be persisted atomically on disk"
        );
        assert_eq!(
            manager.get_fence_receipt(vm_id).unwrap(),
            Some(receipt_1.clone())
        );

        // `vm_state_dir` MUST still be retained on disk until explicit post-commit GC.
        assert!(
            vm_state_dir.join("disk.raw").is_file(),
            "vm_state_dir must be retained until post-commit GC succeeds"
        );

        // Idempotent retry with identical migration_id + expected_epoch returns
        // the exact same receipt (never StaleEpoch).
        let receipt_2 = manager
            .quiesce_and_fence_source(vm_id, fence_req)
            .await
            .expect("idempotent retry of quiesce_and_fence_source must succeed");
        assert_eq!(receipt_1, receipt_2);

        // Mismatched migration_id GC is rejected.
        let bad_gc = manager
            .gc_fenced_source(
                vm_id,
                GcFencedSourceRequest {
                    migration_id: "mig-other".into(),
                },
            )
            .await;
        assert!(matches!(bad_gc, Err(WorkerError::EpochFencingViolation(_))));
        assert!(vm_state_dir.join("disk.raw").is_file());

        // Post-commit GC deletes `vm_state_dir` and receipt while keeping the
        // monotonic `fenced_epochs` watermark.
        manager
            .gc_fenced_source(
                vm_id,
                GcFencedSourceRequest {
                    migration_id: "mig-idemp-1".into(),
                },
            )
            .await
            .expect("post-commit GC must succeed");
        assert!(
            !vm_state_dir.exists(),
            "post-commit GC must remove vm_state_dir"
        );
        assert!(
            !receipt_file.exists(),
            "post-commit GC must remove fence receipt"
        );
        assert_eq!(manager.fenced_epoch_for(vm_id), Some(1));
    }
}
