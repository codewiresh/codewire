//! UFFD lazy-paging, disk-backed sparse snapshot serving, NVMe read-through
//! caching, and R2 AEAD cold-wake/upload methods for [`MetalVmManager`]
//! (#8109 Milestone 3).

use std::collections::HashMap;
use std::sync::{Arc, PoisonError};

use crate::error::WorkerError;
use crate::manager::{MetalVmManager, ShardSlot};
use crate::nvme_cache::{
    NvmeCacheStats, NvmeChunkCache, NvmeReadThroughChunkSource, NvmeRetainStats,
};
use crate::types::LaunchMode;
use crate::uffd::{
    CachedChunkSource, ChunkManifest, ChunkSource, InMemoryChunkStore, UffdPagerStats,
};
use crate::uffd_bridge::{FatalFaultCallback, UffdBridgeMode, UffdFallbackPolicy};
use crate::uffd_peer::{
    ActiveUffdSession, DEFAULT_PEER_FETCH_TIMEOUT, DemandFaultResponse, FaultResolutionKind,
    HttpPeerChunkSource, PeerTlsConfig,
};
use crate::uffd_r2::{
    DEFAULT_R2_FETCH_TIMEOUT, HttpR2ObjectStore, R2AeadChunkSource, R2ObjectStore,
    UploadSnapshotR2Request, UploadSnapshotR2Response, decode_r2_dek_hex, generate_r2_base_nonce,
};
use crate::uffd_scheduler::{DownloadScheduler, DownloadSchedulerStats};
use crate::uffd_snapshot::{
    CombinedLocalChunkSource, MEMORY_RANGES_FILENAME, SparseSnapshotStore,
    upload_sparse_snapshot_to_r2,
};
use crate::vmm::{ClaimUidSelectedCallback, VmmLaunchOutcome, VmmLaunchSpec};

impl MetalVmManager {
    /// Configure a bounded local NVMe read-through cache for remote (peer or
    /// R2) UFFD chunk fetches.
    pub fn with_nvme_cache(mut self, cache: Arc<NvmeChunkCache>) -> Self {
        self.nvme_cache = Some(cache);
        self
    }

    /// Override the host-wide shared [`DownloadScheduler`] used by all waking
    /// UFFD VMs on this worker.
    pub fn with_download_scheduler(mut self, scheduler: Arc<DownloadScheduler>) -> Self {
        self.download_scheduler = scheduler;
        self
    }

    /// Reference to this worker's host-wide shared [`DownloadScheduler`].
    pub fn download_scheduler(&self) -> &Arc<DownloadScheduler> {
        &self.download_scheduler
    }

    /// Snapshot telemetry of this worker's host-wide [`DownloadScheduler`].
    pub fn download_scheduler_stats(&self) -> DownloadSchedulerStats {
        self.download_scheduler.stats()
    }

    /// Explicitly retain an indexed local snapshot's chunks into the optional
    /// bounded LRU [`NvmeChunkCache`] for same-host wake affinity.
    pub fn retain_snapshot_in_nvme_cache(
        &self,
        organization_id: &str,
        snapshot_id: &str,
    ) -> Result<Option<NvmeRetainStats>, WorkerError> {
        let Some(cache) = &self.nvme_cache else {
            return Ok(None);
        };
        let manifest = self.get_snapshot_manifest(organization_id, snapshot_id)?;
        let mem_path = self
            .config
            .snapshot_root
            .join(snapshot_id)
            .join(MEMORY_RANGES_FILENAME);
        let stats = cache.retain_snapshot_from_file(&manifest, &mem_path)?;
        Ok(Some(stats))
    }

    /// Override the UFFD fallback policy when host kernel `userfaultfd` is
    /// unavailable (default: [`UffdFallbackPolicy::InMemoryFallback`]).
    pub fn with_uffd_fallback_policy(mut self, policy: UffdFallbackPolicy) -> Self {
        self.uffd_fallback_policy = policy;
        self
    }

    /// Configure mTLS client material for worker-to-worker UFFD snapshot
    /// manifest and chunk fetches over `https://`.
    pub fn with_peer_tls(mut self, tls: PeerTlsConfig) -> Self {
        self.peer_tls = Some(tls);
        self
    }

    /// Configure the bearer token presented when fetching or uploading AEAD
    /// RAM chunks against an internal R2 HTTP gateway.
    pub fn with_r2_auth_token(mut self, token: impl Into<String>) -> Self {
        let token = token.into();
        if !token.trim().is_empty() {
            self.r2_auth_token = Some(Arc::new(token));
        }
        self
    }

    /// Override the sparse snapshot chunk size used when indexing `memory-ranges`
    /// files on `snapshot_vm` (default: 1 MiB).
    pub fn with_uffd_chunk_size(mut self, chunk_size_bytes: u32) -> Self {
        self.disk_snapshots = Arc::new(SparseSnapshotStore::with_chunk_size(
            self.config.snapshot_root.clone(),
            chunk_size_bytes,
        ));
        self
    }

    /// Reference to this worker's in-memory sparse snapshot chunk store.
    pub fn chunk_store(&self) -> &Arc<InMemoryChunkStore> {
        &self.chunk_store
    }

    /// Reference to this worker's disk-backed sparse snapshot store.
    pub fn disk_snapshots(&self) -> &Arc<SparseSnapshotStore> {
        &self.disk_snapshots
    }

    /// Snapshot telemetry of the optional local NVMe read-through chunk cache.
    pub fn nvme_cache_stats(&self) -> Option<NvmeCacheStats> {
        self.nvme_cache.as_ref().map(|c| c.stats())
    }

    /// Block until any queued async NVMe chunk cache writes have completed.
    pub fn flush_nvme_cache_writes(&self) {
        if let Some(cache) = &self.nvme_cache {
            cache.flush_pending_writes();
        }
    }

    /// Register a verified sparse snapshot manifest and its present chunks on
    /// this worker so peer nodes can demand-page them over UFFD.
    pub fn register_snapshot_chunks(
        &self,
        manifest: ChunkManifest,
        chunks: HashMap<u32, Vec<u8>>,
    ) -> Result<(), WorkerError> {
        self.chunk_store.register_snapshot(manifest, chunks)
    }

    /// Fetch a snapshot's sparse chunk manifest, checking the in-memory store
    /// first and falling back to the disk-backed [`SparseSnapshotStore`] while
    /// enforcing strict tenant isolation.
    pub fn get_snapshot_manifest(
        &self,
        organization_id: &str,
        snapshot_id: &str,
    ) -> Result<ChunkManifest, WorkerError> {
        match self.chunk_store.get_manifest(organization_id, snapshot_id) {
            Ok(manifest) => Ok(manifest),
            Err(WorkerError::NotFound(_)) => self
                .disk_snapshots
                .get_manifest(organization_id, snapshot_id),
            Err(err) => Err(err),
        }
    }

    /// Fetch one verified chunk and its SHA-256 hex digest, checking the
    /// in-memory store first and falling back to disk-backed `pread` while
    /// enforcing strict tenant isolation.
    pub fn fetch_snapshot_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<(Vec<u8>, String), WorkerError> {
        match self
            .chunk_store
            .get_chunk(organization_id, snapshot_id, chunk_index)
        {
            Ok(pair) => Ok(pair),
            Err(WorkerError::NotFound(_)) => {
                self.disk_snapshots
                    .get_chunk(organization_id, snapshot_id, chunk_index)
            }
            Err(err) => Err(err),
        }
    }

    /// Stream an indexed sparse snapshot's present chunks through AES-256-GCM
    /// AEAD encryption and upload them to an internal R2 HTTP gateway.
    #[tracing::instrument(
        name = "metal_worker.upload_snapshot_r2",
        level = "debug",
        skip_all,
        fields(snapshot_id)
    )]
    pub async fn upload_snapshot_to_r2(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        req: UploadSnapshotR2Request,
    ) -> Result<UploadSnapshotR2Response, WorkerError> {
        let manifest = self.get_snapshot_manifest(organization_id, snapshot_id)?;
        let dek = decode_r2_dek_hex(&req.dek_hex)?;
        let base_nonce = generate_r2_base_nonce();
        let store = HttpR2ObjectStore::new(
            &req.r2_gateway_url,
            self.r2_auth_token.clone(),
            DEFAULT_R2_FETCH_TIMEOUT,
        )?;
        let local_source = CombinedLocalChunkSource::new(
            Arc::clone(&self.chunk_store),
            Arc::clone(&self.disk_snapshots),
        );
        upload_sparse_snapshot_to_r2(
            &store,
            &local_source,
            &req.key_prefix,
            &manifest,
            &dek,
            base_nonce,
        )
        .await
    }
}

pub(crate) struct PreparedUffdSource {
    pub(crate) manifest: ChunkManifest,
    pub(crate) cached: Arc<CachedChunkSource>,
}

impl MetalVmManager {
    pub(crate) async fn prepare_uffd_source(
        &self,
        organization_id: &str,
        launch_mode: &LaunchMode,
    ) -> Result<Option<PreparedUffdSource>, WorkerError> {
        let LaunchMode::UffdLazyWake {
            snapshot_id,
            peer_worker_url,
            r2_source,
        } = launch_mode
        else {
            return Ok(None);
        };

        let (manifest, remote_source, is_remote): (ChunkManifest, Arc<dyn ChunkSource>, bool) =
            if let Some(r2) = r2_source {
                r2.manifest.validate()?;
                if r2.manifest.organization_id != organization_id
                    || r2.manifest.snapshot_id != *snapshot_id
                {
                    return Err(WorkerError::EpochFencingViolation(format!(
                        "R2 wake manifest identity mismatch for org={organization_id} snapshot={snapshot_id}"
                    )));
                }
                let dek = decode_r2_dek_hex(&r2.dek_hex)?;
                let store = Arc::new(HttpR2ObjectStore::new(
                    &r2.r2_gateway_url,
                    self.r2_auth_token.clone(),
                    DEFAULT_R2_FETCH_TIMEOUT,
                )?) as Arc<dyn R2ObjectStore>;
                let source = Arc::new(R2AeadChunkSource::new(
                    store,
                    r2.manifest.clone(),
                    dek,
                    &r2.key_prefix,
                )?) as Arc<dyn ChunkSource>;
                (r2.manifest.clone(), source, true)
            } else if let Some(peer_url) = peer_worker_url {
                let peer = Arc::new(HttpPeerChunkSource::new_with_tls(
                    peer_url,
                    self.peer_auth_token.clone(),
                    DEFAULT_PEER_FETCH_TIMEOUT,
                    self.peer_tls.as_ref(),
                )?);
                let manifest = peer.fetch_manifest(organization_id, snapshot_id).await?;
                (manifest, peer as Arc<dyn ChunkSource>, true)
            } else {
                let manifest = self.get_snapshot_manifest(organization_id, snapshot_id)?;
                let local = Arc::new(CombinedLocalChunkSource::new(
                    Arc::clone(&self.chunk_store),
                    Arc::clone(&self.disk_snapshots),
                )) as Arc<dyn ChunkSource>;
                (manifest, local, false)
            };

        let upstream: Arc<dyn ChunkSource> = if let Some(cache) = &self.nvme_cache {
            Arc::new(NvmeReadThroughChunkSource::with_manifest(
                remote_source,
                Arc::clone(cache),
                manifest.clone(),
            )) as Arc<dyn ChunkSource>
        } else {
            remote_source
        };

        let cached = Arc::new(CachedChunkSource::with_shared_cache(
            upstream,
            Arc::clone(&self.uffd_ram_cache),
        ));
        // Pre-warm the initial REAP hot chunk (or first present chunk)
        // concurrently with Cloud Hypervisor process setup so the first guest
        // fault hits RAM cache immediately.
        if is_remote
            && let Some(first_idx) = manifest.prefetch_order().first().copied()
            && let Some(first_chunk) = manifest.descriptor(first_idx)
            && let Err(err) = cached
                .fetch_verified(organization_id, snapshot_id, first_chunk)
                .await
        {
            tracing::debug!(
                organization_id,
                snapshot_id,
                chunk_index = first_chunk.chunk_index,
                error = %err,
                "initial UFFD hot-chunk pre-warm deferred to demand-fault path"
            );
        }

        Ok(Some(PreparedUffdSource { manifest, cached }))
    }

    /// Launch the VMM, overlapping Cloud Hypervisor process setup with UFFD
    /// manifest validation and initial hot-chunk fetch when `launch_mode` is
    /// [`LaunchMode::UffdLazyWake`], then wiring the `UffdBridge` (external
    /// `vm.restore` handover or in-process bridge) and fail-closed
    /// [`FatalFaultCallback`].
    pub(crate) async fn launch_vm_with_uffd_overlap(
        &self,
        organization_id: &str,
        launch_spec: &VmmLaunchSpec,
        on_claim_uid_selected: Option<ClaimUidSelectedCallback>,
    ) -> Result<(VmmLaunchOutcome, Option<Arc<ActiveUffdSession>>), WorkerError> {
        if !matches!(launch_spec.launch_mode, LaunchMode::UffdLazyWake { .. }) {
            let outcome = self
                .vmm
                .launch_with_claim_uid(launch_spec, on_claim_uid_selected)
                .await?;
            return Ok((outcome, None));
        }

        // Overlap manifest validation + hot-chunk fetch with VMM process spawn.
        let (uffd_res, launch_res) = tokio::join!(
            self.prepare_uffd_source(organization_id, &launch_spec.launch_mode),
            self.vmm
                .launch_with_claim_uid(launch_spec, on_claim_uid_selected),
        );

        let outcome = match (uffd_res, launch_res) {
            (Ok(Some(prepared)), Ok(outcome)) => {
                let on_fatal_fault = self
                    .build_fatal_uffd_callback(launch_spec.vm_id.clone(), outcome.handle.clone());
                let session = match self
                    .attach_uffd_to_vmm(launch_spec, &outcome.handle, prepared, on_fatal_fault)
                    .await
                {
                    Ok(session) => session,
                    Err(err) => {
                        let _ = self.vmm.destroy(&launch_spec.vm_id, &outcome.handle).await;
                        return Err(err);
                    }
                };
                return Ok((outcome, Some(session)));
            }
            (Ok(None), Ok(outcome)) => outcome,
            (Err(uffd_err), Ok(outcome)) => {
                let _ = self.vmm.destroy(&launch_spec.vm_id, &outcome.handle).await;
                return Err(uffd_err);
            }
            (_, Err(launch_err)) => return Err(launch_err),
        };
        Ok((outcome, None))
    }

    fn build_fatal_uffd_callback(
        &self,
        vm_id: String,
        handle: crate::vmm::VmmHandle,
    ) -> FatalFaultCallback {
        let vmm = Arc::clone(&self.vmm);
        let rt_handle = tokio::runtime::Handle::current();
        Arc::new(move |reason: &str| {
            tracing::error!(
                vm_id = %vm_id,
                reason = %reason,
                "unrecoverable UFFD/AEAD/R2 fault; terminating guest VMM fail-closed"
            );
            let vmm = Arc::clone(&vmm);
            let vm_id = vm_id.clone();
            let handle = handle.clone();
            rt_handle.spawn(async move {
                if let Err(err) = vmm.destroy(&vm_id, &handle).await {
                    tracing::warn!(
                        vm_id = %vm_id,
                        error = %err,
                        "fail-closed VMM termination after fatal UFFD fault returned error"
                    );
                }
            });
        })
    }

    async fn attach_uffd_to_vmm(
        &self,
        launch_spec: &VmmLaunchSpec,
        handle: &crate::vmm::VmmHandle,
        prepared: PreparedUffdSource,
        on_fatal_fault: FatalFaultCallback,
    ) -> Result<Arc<ActiveUffdSession>, WorkerError> {
        #[cfg(target_os = "linux")]
        if self.vmm.supports_external_uffd_restore() {
            let snapshot_dir = launch_spec.snapshot_dir.as_ref().ok_or_else(|| {
                WorkerError::Vmm("UFFD lazy wake requires snapshot_dir for vm.restore".into())
            })?;
            let uffd_socket = launch_spec.vm_state_dir.join("uffd.sock");
            let expected_peer_uid = self
                .vmm
                .requires_existing_artifact_paths()
                .then_some(launch_spec.uid_slot.uid);
            let listener = crate::uffd_bridge::UffdHandoverListener::bind(
                &uffd_socket,
                launch_spec.uid_slot.uid,
                launch_spec.uid_slot.gid,
                expected_peer_uid,
            )?;
            let (bridge, ()) = tokio::try_join!(
                listener.accept_and_attach_with_scheduler(
                    prepared.manifest,
                    prepared.cached,
                    Some(on_fatal_fault),
                    true,
                    crate::uffd_bridge::DEFAULT_UFFD_HANDOVER_TIMEOUT,
                    Some((
                        launch_spec.vm_id.clone(),
                        Arc::clone(&self.download_scheduler),
                    )),
                ),
                self.vmm
                    .restore_uffd(&launch_spec.vm_id, handle, snapshot_dir, &uffd_socket),
            )?;
            return Ok(Arc::new(ActiveUffdSession::from_bridge(bridge)));
        }

        let _ = handle;
        let session = ActiveUffdSession::start_with_cached_source_and_scheduler(
            prepared.manifest,
            prepared.cached,
            self.uffd_fallback_policy,
            Some(on_fatal_fault),
            Some((
                launch_spec.vm_id.clone(),
                Arc::clone(&self.download_scheduler),
            )),
        )?;
        Ok(Arc::new(session))
    }

    /// Active UFFD bridge mode (`KernelUffd`, `ExternalKernelUffd`, or
    /// `InMemoryFallback`) for `vm_id`.
    pub fn vm_uffd_bridge_mode(&self, vm_id: &str) -> Result<UffdBridgeMode, WorkerError> {
        let shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
        };
        let session = vm
            .uffd_session
            .as_ref()
            .ok_or_else(|| WorkerError::NotFound(format!("{vm_id}:uffd")))?;
        Ok(session.bridge_mode())
    }

    /// Ordered non-zero chunk IDs demand-faulted by `vm_id` during its active
    /// UFFD wake session (REAP working-set capture).
    pub fn vm_uffd_hot_chunks(&self, vm_id: &str) -> Result<Vec<u32>, WorkerError> {
        let shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
        };
        let session = vm
            .uffd_session
            .as_ref()
            .ok_or_else(|| WorkerError::NotFound(format!("{vm_id}:uffd")))?;
        Ok(session.recorded_hot_chunks())
    }

    /// Snapshot live UFFD lazy-paging telemetry for `vm_id`.
    pub fn vm_uffd_stats(&self, vm_id: &str) -> Result<UffdPagerStats, WorkerError> {
        let shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
        };
        let session = vm
            .uffd_session
            .as_ref()
            .ok_or_else(|| WorkerError::NotFound(format!("{vm_id}:uffd")))?;
        Ok(session.stats())
    }

    /// Trigger demand-priority UFFD resolution at `guest_offset` for `vm_id`.
    pub async fn handle_vm_uffd_fault(
        &self,
        vm_id: &str,
        guest_offset: u64,
    ) -> Result<DemandFaultResponse, WorkerError> {
        let session = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            vm.uffd_session
                .as_ref()
                .cloned()
                .ok_or_else(|| WorkerError::NotFound(format!("{vm_id}:uffd")))?
        };
        let resolution = session.handle_demand_fault(guest_offset).await?;
        Ok(DemandFaultResponse {
            resolution: FaultResolutionKind::from(resolution),
            stats: session.stats(),
        })
    }

    /// Read guest-RAM bytes populated by `vm_id`'s active UFFD session.
    pub fn read_vm_uffd_slice(
        &self,
        vm_id: &str,
        offset: usize,
        len: usize,
    ) -> Result<Option<Vec<u8>>, WorkerError> {
        let shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
        };
        let session = vm
            .uffd_session
            .as_ref()
            .ok_or_else(|| WorkerError::NotFound(format!("{vm_id}:uffd")))?;
        Ok(session.read_guest_slice(offset, len))
    }
}
