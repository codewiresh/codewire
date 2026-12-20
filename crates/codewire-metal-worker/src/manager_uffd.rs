//! UFFD lazy-paging, disk-backed sparse snapshot serving, NVMe read-through
//! caching, and R2 AEAD cold-wake/upload methods for [`MetalVmManager`]
//! (#8109 Milestone 3).

use std::collections::HashMap;
use std::sync::{Arc, PoisonError};

use crate::error::WorkerError;
use crate::manager::{MetalVmManager, ShardSlot};
use crate::nvme_cache::{NvmeCacheStats, NvmeChunkCache, NvmeReadThroughChunkSource};
use crate::types::LaunchMode;
use crate::uffd::{ChunkManifest, ChunkSource, InMemoryChunkStore, UffdPagerStats};
use crate::uffd_bridge::{UffdBridgeMode, UffdFallbackPolicy};
use crate::uffd_peer::{
    ActiveUffdSession, DEFAULT_PEER_FETCH_TIMEOUT, DEFAULT_UFFD_CACHE_BYTES, DemandFaultResponse,
    FaultResolutionKind, HttpPeerChunkSource,
};
use crate::uffd_r2::{
    DEFAULT_R2_FETCH_TIMEOUT, HttpR2ObjectStore, R2AeadChunkSource, R2ObjectStore,
    UploadSnapshotR2Request, UploadSnapshotR2Response, decode_r2_dek_hex, generate_r2_base_nonce,
};
use crate::uffd_snapshot::{
    CombinedLocalChunkSource, SparseSnapshotStore, upload_sparse_snapshot_to_r2,
};

impl MetalVmManager {
    /// Configure a bounded local NVMe read-through cache for remote (peer or
    /// R2) UFFD chunk fetches.
    pub fn with_nvme_cache(mut self, cache: Arc<NvmeChunkCache>) -> Self {
        self.nvme_cache = Some(cache);
        self
    }

    /// Override the UFFD fallback policy when host kernel `userfaultfd` is
    /// unavailable (default: [`UffdFallbackPolicy::InMemoryFallback`]).
    pub fn with_uffd_fallback_policy(mut self, policy: UffdFallbackPolicy) -> Self {
        self.uffd_fallback_policy = policy;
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

    pub(crate) async fn prepare_uffd_session(
        &self,
        organization_id: &str,
        launch_mode: &LaunchMode,
    ) -> Result<Option<Arc<ActiveUffdSession>>, WorkerError> {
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
                let peer = Arc::new(HttpPeerChunkSource::new(
                    peer_url,
                    self.peer_auth_token.clone(),
                    DEFAULT_PEER_FETCH_TIMEOUT,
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

        let upstream: Arc<dyn ChunkSource> = if is_remote {
            if let Some(cache) = &self.nvme_cache {
                Arc::new(NvmeReadThroughChunkSource::new(
                    remote_source,
                    Arc::clone(cache),
                )) as Arc<dyn ChunkSource>
            } else {
                remote_source
            }
        } else {
            remote_source
        };

        let session = ActiveUffdSession::start_with_policy(
            manifest,
            upstream,
            DEFAULT_UFFD_CACHE_BYTES,
            self.uffd_fallback_policy,
        )?;
        Ok(Some(Arc::new(session)))
    }

    /// Active UFFD bridge mode (`KernelUffd` vs `InMemoryFallback`) for `vm_id`.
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
