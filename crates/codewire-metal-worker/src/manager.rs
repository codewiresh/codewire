//! Sharded high-concurrency VM lifecycle manager for `cw-metal-worker` (#8109).
//!
//! Designed for `>500 creates/sec` and `1,000+ VMs/node` with zero Kubernetes
//! control-plane calls on the create/fork hot path.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash as _, Hasher as _};
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use chrono::Utc;

use crate::admission::{VmAdmissionGate, VmAdmissionPolicy, VmAdmissionRequest};
use crate::cgroup::{CgroupHandle, CgroupManager};
use crate::ch_api::MigrationTransportUrl;
use crate::credentials::{ScopedVmCredentials, chown_if_root};
use crate::error::WorkerError;
use crate::migration::{
    AbortMigrationRequest, CommitMigrationRequest, CommitMigrationResponse, EpochVerifier,
    INITIAL_MIGRATION_EPOCH, OverlayRoutesResponse, PrepareMigrationRequest,
    PrepareMigrationResponse, QuiesceAndFenceRequest, RemoveOverlayRouteRequest,
    SourceFenceReceipt, SyncOverlayRouteRequest, TransferMigrationRequest,
    TransferMigrationResponse, compute_state_digest,
};
use crate::netns::{GUEST_DAEMON_PORT, GUEST_SSH_PORT, NetnsHandle, NetnsManager};
use crate::overlay::{
    InMemoryOverlayDataplane, OverlayDataplane, OverlayRouteEntry, derive_tenant_vni,
};
use crate::tap_ebpf::{TapIsolationConfig, TapIsolationEnforcer};
use crate::types::{
    AttestRequest, AttestResponse, CreateVmRequest, LaunchMode, NodeCapacity, SnapshotVmRequest,
    SnapshotVmResponse, VmPhase, VmRecord, validate_vm_id,
};
use crate::uffd::{ChunkManifest, ChunkSource, InMemoryChunkStore, UffdPagerStats};
use crate::uffd_peer::{
    ActiveUffdSession, DEFAULT_PEER_FETCH_TIMEOUT, DEFAULT_UFFD_CACHE_BYTES, DemandFaultResponse,
    FaultResolutionKind, HttpPeerChunkSource,
};
use crate::uid_pool::{UidPool, UidSlot};
use crate::vmm::{DiskIoLimits, VmmBackend, VmmHandle, VmmLaunchSpec};

const NUM_SHARDS: usize = 64;

/// Static configuration for a `cw-metal-worker` node.
#[derive(Clone, Debug)]
pub struct WorkerConfig {
    pub node_name: String,
    pub state_root: PathBuf,
    pub kernel_path: PathBuf,
    pub snapshot_root: PathBuf,
    pub total_vcpus: u32,
    pub total_memory_mib: u32,
    pub max_vms: u32,
    pub uid_base: u32,
}

struct StagedMigration {
    migration_id: String,
    source_node: String,
    source_epoch: u64,
    target_epoch: u64,
    tenant_vni: u32,
    virtual_ip: Ipv4Addr,
}

struct ManagedVm {
    record: VmRecord,
    uid_slot: UidSlot,
    cgroup: CgroupHandle,
    netns: NetnsHandle,
    vmm: Option<VmmHandle>,
    credentials: ScopedVmCredentials,
    vm_state_dir: PathBuf,
    launch_mode: LaunchMode,
    pending_migration: Option<StagedMigration>,
    uffd_session: Option<Arc<ActiveUffdSession>>,
}

enum ShardSlot {
    /// Reserved before provisioning touches disk, cgroups, or netns so a
    /// racing duplicate create is rejected immediately without clobbering
    /// live VM resources.
    Provisioning,
    Ready(Box<ManagedVm>),
}

/// High-concurrency sharded VM manager for a single bare-metal Talos node.
pub struct MetalVmManager {
    config: WorkerConfig,
    uid_pool: UidPool,
    cgroups: Arc<dyn CgroupManager>,
    netns: Arc<dyn NetnsManager>,
    vmm: Arc<dyn VmmBackend>,
    admission: Arc<VmAdmissionGate>,
    tap_ebpf: Arc<TapIsolationEnforcer>,
    shards: Vec<Mutex<HashMap<String, ShardSlot>>>,
    /// Per-VM highest locally fenced epoch so a fenced source VM can never be
    /// resumed, attested, or replayed at a stale epoch on this node.
    fenced_epochs: Mutex<HashMap<String, u64>>,
    /// Public-key-only Ed25519 verifier for cryptographic epoch fencing
    /// (Guardrail #4). Required before any staged migration target can unpause.
    epoch_verifier: Option<EpochVerifier>,
    /// Worker-local eBPF-ready overlay dataplane synced by `MetalDriver` via
    /// Ed25519-signed [`EpochCertificate`]s before target unpause.
    overlay: Option<Arc<dyn OverlayDataplane>>,
    /// Worker-local sparse snapshot chunk store for peer UFFD lazy wakes.
    chunk_store: Arc<InMemoryChunkStore>,
    /// Optional bearer token used when fetching UFFD chunks from peer workers.
    peer_auth_token: Option<Arc<String>>,
    active_vms: AtomicU32,
    used_vcpus: AtomicU32,
    used_memory_mib: AtomicU32,
    pagemap_verified: bool,
    uffd_available: bool,
}

impl MetalVmManager {
    pub fn new(
        config: WorkerConfig,
        cgroups: Arc<dyn CgroupManager>,
        netns: Arc<dyn NetnsManager>,
        vmm: Arc<dyn VmmBackend>,
    ) -> Result<Self, WorkerError> {
        Self::new_with_epoch_verifier(config, cgroups, netns, vmm, None)
    }

    pub fn new_with_epoch_verifier(
        config: WorkerConfig,
        cgroups: Arc<dyn CgroupManager>,
        netns: Arc<dyn NetnsManager>,
        vmm: Arc<dyn VmmBackend>,
        epoch_verifier: Option<EpochVerifier>,
    ) -> Result<Self, WorkerError> {
        fs::create_dir_all(config.state_root.join("vms"))?;
        let uid_pool = UidPool::new(config.uid_base, config.max_vms)?;
        let pagemap_verified = vmm.verify_pagemap()?;
        let uffd_available = vmm.verify_uffd().unwrap_or(false);
        let mut shards = Vec::with_capacity(NUM_SHARDS);
        for _ in 0..NUM_SHARDS {
            shards.push(Mutex::new(HashMap::new()));
        }
        let overlay = epoch_verifier.as_ref().map(|v| {
            Arc::new(InMemoryOverlayDataplane::new(v.clone())) as Arc<dyn OverlayDataplane>
        });
        let admission = Arc::new(VmAdmissionGate::new(
            VmAdmissionPolicy::from_worker_config(&config, vmm.requires_existing_artifact_paths()),
        )?);
        let tap_ebpf = Arc::new(TapIsolationEnforcer::new(TapIsolationConfig::for_node(
            &config.node_name,
        ))?);
        Ok(Self {
            config,
            uid_pool,
            cgroups,
            netns,
            vmm,
            admission,
            tap_ebpf,
            shards,
            fenced_epochs: Mutex::new(HashMap::new()),
            epoch_verifier,
            overlay,
            chunk_store: Arc::new(InMemoryChunkStore::new()),
            peer_auth_token: None,
            active_vms: AtomicU32::new(0),
            used_vcpus: AtomicU32::new(0),
            used_memory_mib: AtomicU32::new(0),
            pagemap_verified,
            uffd_available,
        })
    }

    pub fn node_name(&self) -> &str {
        &self.config.node_name
    }

    /// Override the fail-closed VM admission gate (used in tests to inject
    /// custom policies or in-memory audit sinks).
    pub fn with_admission_gate(mut self, gate: Arc<VmAdmissionGate>) -> Self {
        self.admission = gate;
        self
    }

    pub fn admission_gate(&self) -> &Arc<VmAdmissionGate> {
        &self.admission
    }

    /// Override the TAP eBPF isolation enforcer (used in tests to inject
    /// custom policies or in-memory audit sinks).
    pub fn with_tap_isolation(mut self, tap_ebpf: Arc<TapIsolationEnforcer>) -> Self {
        self.tap_ebpf = tap_ebpf;
        self
    }

    pub fn tap_isolation(&self) -> &Arc<TapIsolationEnforcer> {
        &self.tap_ebpf
    }

    /// Encode Prometheus telemetry registered on this worker (admission gate +
    /// TAP eBPF isolation counters and conntrack gauges).
    pub fn render_metrics(&self) -> Result<String, WorkerError> {
        let mut out = self.admission.metrics().render_prometheus()?;
        let tap_metrics = self.tap_ebpf.metrics().render_prometheus()?;
        out.push_str(&tap_metrics);
        Ok(out)
    }

    /// Configure the bearer token presented when fetching snapshot manifests
    /// and chunks from peer `cw-metal-worker` nodes during UFFD lazy wakes.
    pub fn with_peer_auth_token(mut self, token: impl Into<String>) -> Self {
        let token = token.into();
        if !token.trim().is_empty() {
            self.peer_auth_token = Some(Arc::new(token));
        }
        self
    }

    pub fn fenced_epoch_for(&self, vm_id: &str) -> Option<u64> {
        self.fenced_epochs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .copied()
    }

    /// Reference to this worker's local eBPF-ready overlay dataplane, when
    /// configured with an [`EpochVerifier`].
    pub fn overlay_dataplane(&self) -> Option<&Arc<dyn OverlayDataplane>> {
        self.overlay.as_ref()
    }

    /// Reference to this worker's tenant-scoped sparse snapshot chunk store.
    pub fn chunk_store(&self) -> &Arc<InMemoryChunkStore> {
        &self.chunk_store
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

    /// Fetch a snapshot's sparse chunk manifest, enforcing tenant isolation.
    pub fn get_snapshot_manifest(
        &self,
        organization_id: &str,
        snapshot_id: &str,
    ) -> Result<ChunkManifest, WorkerError> {
        self.chunk_store.get_manifest(organization_id, snapshot_id)
    }

    /// Fetch one verified chunk and its SHA-256 hex digest, enforcing tenant isolation.
    pub fn fetch_snapshot_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<(Vec<u8>, String), WorkerError> {
        self.chunk_store
            .get_chunk(organization_id, snapshot_id, chunk_index)
    }

    /// Install or atomically cut over a VM's virtual-IP route in this worker's
    /// local overlay dataplane after verifying the Ed25519 [`EpochCertificate`].
    pub fn sync_overlay_route(
        &self,
        req: SyncOverlayRouteRequest,
    ) -> Result<OverlayRouteEntry, WorkerError> {
        let overlay = self.overlay.as_ref().ok_or_else(|| {
            WorkerError::EpochFencingViolation(
                "worker has no EpochVerifier configured; refusing overlay route sync".into(),
            )
        })?;
        let update = overlay.upsert_route(
            &req.certificate,
            req.owner_node_ip,
            req.geneve_port,
            Utc::now().timestamp(),
        )?;
        Ok(update.entry)
    }

    /// Remove a VM's virtual-IP route from this worker's local overlay
    /// dataplane on permanent teardown after verifying the signed
    /// [`EpochCertificate`]. Preserves the monotonic epoch watermark.
    pub fn remove_overlay_route(&self, req: RemoveOverlayRouteRequest) -> Result<(), WorkerError> {
        let overlay = self.overlay.as_ref().ok_or_else(|| {
            WorkerError::EpochFencingViolation(
                "worker has no EpochVerifier configured; refusing overlay route removal".into(),
            )
        })?;
        overlay.remove_route(&req.certificate, Utc::now().timestamp())
    }

    /// Return all active routes in this worker's local overlay dataplane.
    pub fn list_overlay_routes(&self) -> OverlayRoutesResponse {
        match &self.overlay {
            Some(overlay) => {
                let routes = overlay.list_routes();
                let bpf_entry_count = overlay.export_bpf_map_entries().len();
                OverlayRoutesResponse {
                    routes,
                    bpf_entry_count,
                }
            }
            None => OverlayRoutesResponse {
                routes: Vec::new(),
                bpf_entry_count: 0,
            },
        }
    }

    fn shard_for(&self, vm_id: &str) -> &Mutex<HashMap<String, ShardSlot>> {
        let mut hasher = DefaultHasher::new();
        vm_id.hash(&mut hasher);
        let idx = usize::try_from(hasher.finish() % (NUM_SHARDS as u64)).unwrap_or(0);
        &self.shards[idx]
    }

    fn reserve_capacity(&self, vcpus: u32, memory_mib: u32) -> Result<(), WorkerError> {
        let prev_vms = self.active_vms.fetch_add(1, Ordering::AcqRel);
        if prev_vms >= self.config.max_vms {
            self.active_vms.fetch_sub(1, Ordering::AcqRel);
            return Err(WorkerError::CapacityExhausted(format!(
                "max_vms ({}) reached on {}",
                self.config.max_vms, self.config.node_name
            )));
        }
        let prev_vcpus = self.used_vcpus.fetch_add(vcpus, Ordering::AcqRel);
        if prev_vcpus.saturating_add(vcpus) > self.config.total_vcpus {
            self.used_vcpus.fetch_sub(vcpus, Ordering::AcqRel);
            self.active_vms.fetch_sub(1, Ordering::AcqRel);
            return Err(WorkerError::CapacityExhausted(format!(
                "vCPU capacity ({}) exceeded on {}",
                self.config.total_vcpus, self.config.node_name
            )));
        }
        let prev_mem = self.used_memory_mib.fetch_add(memory_mib, Ordering::AcqRel);
        if prev_mem.saturating_add(memory_mib) > self.config.total_memory_mib {
            self.used_memory_mib.fetch_sub(memory_mib, Ordering::AcqRel);
            self.used_vcpus.fetch_sub(vcpus, Ordering::AcqRel);
            self.active_vms.fetch_sub(1, Ordering::AcqRel);
            return Err(WorkerError::CapacityExhausted(format!(
                "memory capacity ({} MiB) exceeded on {}",
                self.config.total_memory_mib, self.config.node_name
            )));
        }
        Ok(())
    }

    fn release_capacity(&self, vcpus: u32, memory_mib: u32) {
        self.used_memory_mib.fetch_sub(memory_mib, Ordering::AcqRel);
        self.used_vcpus.fetch_sub(vcpus, Ordering::AcqRel);
        self.active_vms.fetch_sub(1, Ordering::AcqRel);
    }

    /// Create or `MAP_PRIVATE` CoW-fork a confined VM on this metal node.
    pub async fn create_vm(&self, req: CreateVmRequest) -> Result<VmRecord, WorkerError> {
        validate_vm_id(&req.vm_id).map_err(WorkerError::InvalidRequest)?;
        req.resources
            .validate()
            .map_err(WorkerError::InvalidRequest)?;
        if req.environment_id.is_empty() || req.organization_id.is_empty() {
            return Err(WorkerError::InvalidRequest(
                "environment_id and organization_id must be non-empty".into(),
            ));
        }

        // Atomically reserve `vm_id` in its shard BEFORE touching disk,
        // credentials, cgroups, or netns so a racing duplicate create fails
        // immediately and can never clobber a live VM's resources.
        {
            let mut shard = self
                .shard_for(&req.vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if shard.contains_key(&req.vm_id) {
                return Err(WorkerError::AlreadyExists(req.vm_id));
            }
            shard.insert(req.vm_id.clone(), ShardSlot::Provisioning);
        }

        if let Err(err) = self.reserve_capacity(req.resources.vcpus, req.resources.memory_mib) {
            self.release_provisioning_slot(&req.vm_id);
            return Err(err);
        }
        let uid_slot = match self.uid_pool.allocate() {
            Ok(slot) => slot,
            Err(err) => {
                self.release_capacity(req.resources.vcpus, req.resources.memory_mib);
                self.release_provisioning_slot(&req.vm_id);
                return Err(err);
            }
        };

        let vm_id_for_cleanup = req.vm_id.clone();
        let result = self.provision_vm(req, uid_slot).await;
        match result {
            Ok(record) => Ok(record),
            Err((err, resources)) => {
                self.uid_pool.release(uid_slot);
                self.release_capacity(resources.vcpus, resources.memory_mib);
                self.release_provisioning_slot(&vm_id_for_cleanup);
                Err(err)
            }
        }
    }

    fn release_provisioning_slot(&self, vm_id: &str) {
        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if matches!(shard.get(vm_id), Some(ShardSlot::Provisioning)) {
            shard.remove(vm_id);
        }
    }

    async fn provision_vm(
        &self,
        req: CreateVmRequest,
        uid_slot: UidSlot,
    ) -> Result<VmRecord, (WorkerError, crate::types::VmResources)> {
        let resources = req.resources;
        let vm_state_dir = self.config.state_root.join("vms").join(&req.vm_id);
        if let Err(err) = fs::create_dir_all(&vm_state_dir)
            .and_then(|()| fs::set_permissions(&vm_state_dir, fs::Permissions::from_mode(0o700)))
        {
            return Err((WorkerError::Io(err), resources));
        }
        if let Err(err) = chown_if_root(&vm_state_dir, uid_slot.uid, uid_slot.gid) {
            // Best-effort cleanup of the newly created state dir on rollback.
            let _ = fs::remove_dir_all(&vm_state_dir);
            return Err((err, resources));
        }

        let credentials = match ScopedVmCredentials::materialize(
            &vm_state_dir,
            &req.daemon_token,
            &req.egress_token,
            uid_slot.uid,
            uid_slot.gid,
        ) {
            Ok(creds) => creds,
            Err(err) => {
                // Best-effort cleanup of the newly created state dir on rollback.
                let _ = fs::remove_dir_all(&vm_state_dir);
                return Err((err, resources));
            }
        };

        let cgroup = match self.cgroups.create(&req.vm_id, resources) {
            Ok(cg) => cg,
            Err(err) => {
                credentials.wipe();
                let _ = fs::remove_dir_all(&vm_state_dir);
                return Err((err, resources));
            }
        };

        let netns = match self.netns.create(&req.vm_id, uid_slot.slot_index) {
            Ok(ns) => ns,
            Err(err) => {
                let _ = self.cgroups.destroy(&cgroup);
                credentials.wipe();
                let _ = fs::remove_dir_all(&vm_state_dir);
                return Err((err, resources));
            }
        };

        let disk_path = vm_state_dir.join("disk.raw");
        let snapshot_dir = match &req.launch_mode {
            LaunchMode::ColdBoot | LaunchMode::ReceiveMigration => None,
            LaunchMode::GoldenSnapshotFork { snapshot_id } => {
                if validate_vm_id(snapshot_id).is_err() {
                    let _ = self.netns.destroy(&netns);
                    let _ = self.cgroups.destroy(&cgroup);
                    credentials.wipe();
                    let _ = fs::remove_dir_all(&vm_state_dir);
                    return Err((
                        WorkerError::InvalidRequest(format!("invalid snapshot_id {snapshot_id:?}")),
                        resources,
                    ));
                }
                let golden_dir = self.config.snapshot_root.join(snapshot_id);
                if golden_dir.join("config.json").exists() {
                    match prepare_cow_restore_dir(&golden_dir, &vm_state_dir, &disk_path, uid_slot)
                    {
                        Ok(restore_dir) => Some(restore_dir),
                        Err(err) => {
                            let _ = self.netns.destroy(&netns);
                            let _ = self.cgroups.destroy(&cgroup);
                            credentials.wipe();
                            let _ = fs::remove_dir_all(&vm_state_dir);
                            return Err((err, resources));
                        }
                    }
                } else {
                    Some(golden_dir)
                }
            }
            LaunchMode::UffdLazyWake { snapshot_id, .. } => {
                if validate_vm_id(snapshot_id).is_err() {
                    let _ = self.netns.destroy(&netns);
                    let _ = self.cgroups.destroy(&cgroup);
                    credentials.wipe();
                    let _ = fs::remove_dir_all(&vm_state_dir);
                    return Err((
                        WorkerError::InvalidRequest(format!("invalid snapshot_id {snapshot_id:?}")),
                        resources,
                    ));
                }
                Some(self.config.snapshot_root.join(snapshot_id))
            }
        };

        let uffd_session = match self
            .prepare_uffd_session(&req.organization_id, &req.launch_mode)
            .await
        {
            Ok(session) => session,
            Err(err) => {
                let _ = self.netns.destroy(&netns);
                let _ = self.cgroups.destroy(&cgroup);
                credentials.wipe();
                let _ = fs::remove_dir_all(&vm_state_dir);
                return Err((err, resources));
            }
        };

        if matches!(req.launch_mode, LaunchMode::ColdBoot) && !disk_path.exists() {
            const DEFAULT_SPARSE_DISK_BYTES: u64 = 64 * 1024 * 1024;
            let init_disk = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&disk_path)
                .and_then(|file| {
                    file.set_len(DEFAULT_SPARSE_DISK_BYTES)?;
                    fs::set_permissions(&disk_path, fs::Permissions::from_mode(0o600))
                });
            if let Err(err) = init_disk {
                if let Some(session) = &uffd_session {
                    session.cancel_and_abort();
                }
                let _ = self.netns.destroy(&netns);
                let _ = self.cgroups.destroy(&cgroup);
                credentials.wipe();
                let _ = fs::remove_dir_all(&vm_state_dir);
                return Err((WorkerError::Io(err), resources));
            }
            if let Err(err) = chown_if_root(&disk_path, uid_slot.uid, uid_slot.gid) {
                if let Some(session) = &uffd_session {
                    session.cancel_and_abort();
                }
                let _ = self.netns.destroy(&netns);
                let _ = self.cgroups.destroy(&cgroup);
                credentials.wipe();
                let _ = fs::remove_dir_all(&vm_state_dir);
                return Err((err, resources));
            }
        }

        let launch_spec = VmmLaunchSpec {
            vm_id: req.vm_id.clone(),
            vm_state_dir: vm_state_dir.clone(),
            uid_slot,
            resources,
            launch_mode: req.launch_mode.clone(),
            kernel_path: self.config.kernel_path.clone(),
            disk_path,
            snapshot_dir,
        };

        let admission_req = VmAdmissionRequest::for_launch(
            &self.config.node_name,
            &req.organization_id,
            &launch_spec,
            &cgroup,
            DiskIoLimits::default(),
        );
        if let Err(err) = self.admission.admit(&admission_req) {
            if let Some(session) = &uffd_session {
                session.cancel_and_abort();
            }
            let _ = self.netns.destroy(&netns);
            let _ = self.cgroups.destroy(&cgroup);
            credentials.wipe();
            let _ = fs::remove_dir_all(&vm_state_dir);
            return Err((err, resources));
        }

        let tenant_vni = req
            .tenant_vni
            .unwrap_or_else(|| derive_tenant_vni(&req.organization_id));
        let guest_ip_v4: Ipv4Addr = netns
            .guest_ip
            .parse()
            .unwrap_or(Ipv4Addr::new(100, 64, 1, 1));
        let virtual_ip = req.virtual_ip.unwrap_or(guest_ip_v4);
        if let Err(err) = self.tap_ebpf.attach_vm(
            &req.vm_id,
            &req.organization_id,
            tenant_vni,
            guest_ip_v4,
            virtual_ip,
        ) {
            if let Some(session) = &uffd_session {
                session.cancel_and_abort();
            }
            let _ = self.netns.destroy(&netns);
            let _ = self.cgroups.destroy(&cgroup);
            credentials.wipe();
            let _ = fs::remove_dir_all(&vm_state_dir);
            return Err((err, resources));
        }

        let vmm_handle = match self.vmm.launch(&launch_spec).await {
            Ok(handle) => handle,
            Err(err) => {
                self.tap_ebpf.detach_vm(&req.vm_id);
                if let Some(session) = &uffd_session {
                    session.cancel_and_abort();
                }
                let _ = self.netns.destroy(&netns);
                let _ = self.cgroups.destroy(&cgroup);
                credentials.wipe();
                let _ = fs::remove_dir_all(&vm_state_dir);
                return Err((err, resources));
            }
        };

        if let Err(err) = self.cgroups.attach_pid(&cgroup, vmm_handle.pid) {
            self.tap_ebpf.detach_vm(&req.vm_id);
            if let Some(session) = &uffd_session {
                session.cancel_and_abort();
            }
            let _ = self.vmm.destroy(&req.vm_id, &vmm_handle).await;
            let _ = self.netns.destroy(&netns);
            let _ = self.cgroups.destroy(&cgroup);
            credentials.wipe();
            let _ = fs::remove_dir_all(&vm_state_dir);
            return Err((err, resources));
        }

        let migration_epoch = req.migration_epoch.unwrap_or(INITIAL_MIGRATION_EPOCH);
        let daemon_addr = if req.virtual_ip.is_some() {
            format!("{virtual_ip}:{GUEST_DAEMON_PORT}")
        } else {
            netns.daemon_addr.clone()
        };
        let ssh_addr = if req.virtual_ip.is_some() {
            format!("{virtual_ip}:{GUEST_SSH_PORT}")
        } else {
            netns.ssh_addr.clone()
        };

        let record = VmRecord {
            vm_id: req.vm_id.clone(),
            environment_id: req.environment_id,
            organization_id: req.organization_id,
            claim_uid: req.claim_uid,
            operation_generation: req.operation_generation,
            node_name: self.config.node_name.clone(),
            phase: VmPhase::Running,
            resources,
            uid: uid_slot.uid,
            gid: uid_slot.gid,
            cgroup_path: cgroup.path.display().to_string(),
            netns_name: netns.name.clone(),
            guest_ip: netns.guest_ip.clone(),
            virtual_ip,
            tenant_vni,
            migration_epoch,
            daemon_addr,
            ssh_addr,
            shared_memory_disabled: true,
            pagemap_verified: self.pagemap_verified,
            image_digest: req.image_digest,
            created_at: Utc::now(),
            stopped_at: None,
        };

        let managed = ManagedVm {
            record: record.clone(),
            uid_slot,
            cgroup,
            netns,
            vmm: Some(vmm_handle),
            credentials,
            vm_state_dir,
            launch_mode: req.launch_mode,
            pending_migration: None,
            uffd_session,
        };

        {
            let mut shard = self
                .shard_for(&req.vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            shard.insert(req.vm_id, ShardSlot::Ready(Box::new(managed)));
        }
        Ok(record)
    }

    async fn prepare_uffd_session(
        &self,
        organization_id: &str,
        launch_mode: &LaunchMode,
    ) -> Result<Option<Arc<ActiveUffdSession>>, WorkerError> {
        let LaunchMode::UffdLazyWake {
            snapshot_id,
            peer_worker_url,
        } = launch_mode
        else {
            return Ok(None);
        };
        let (manifest, upstream): (ChunkManifest, Arc<dyn ChunkSource>) = if let Some(peer_url) =
            peer_worker_url
        {
            let peer = Arc::new(HttpPeerChunkSource::new(
                peer_url,
                self.peer_auth_token.clone(),
                DEFAULT_PEER_FETCH_TIMEOUT,
            )?);
            let manifest = peer.fetch_manifest(organization_id, snapshot_id).await?;
            (manifest, peer)
        } else {
            let manifest = self
                .chunk_store
                .get_manifest(organization_id, snapshot_id)?;
            let store: Arc<dyn ChunkSource> = Arc::clone(&self.chunk_store) as Arc<dyn ChunkSource>;
            (manifest, store)
        };
        let session = ActiveUffdSession::start(manifest, upstream, DEFAULT_UFFD_CACHE_BYTES)?;
        Ok(Some(Arc::new(session)))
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

    pub fn get_vm(&self, vm_id: &str) -> Result<VmRecord, WorkerError> {
        let shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match shard.get(vm_id) {
            Some(ShardSlot::Ready(vm)) => Ok(vm.record.clone()),
            _ => Err(WorkerError::NotFound(vm_id.to_owned())),
        }
    }

    pub fn list_vms(&self) -> Vec<VmRecord> {
        let mut records = Vec::new();
        for shard in &self.shards {
            let guard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            records.extend(guard.values().filter_map(|slot| match slot {
                ShardSlot::Ready(vm) => Some(vm.record.clone()),
                ShardSlot::Provisioning => None,
            }));
        }
        records
    }

    pub async fn stop_vm(&self, vm_id: &str) -> Result<VmRecord, WorkerError> {
        let handle = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            if vm.record.phase == VmPhase::Stopped {
                return Ok(vm.record.clone());
            }
            if let Some(session) = vm.uffd_session.take() {
                session.cancel_and_abort();
            }
            vm.vmm.take()
        };
        if let Some(handle) = handle {
            self.vmm.stop(vm_id, &handle).await?;
        }
        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get_mut(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
        };
        vm.record.phase = VmPhase::Stopped;
        vm.record.stopped_at = Some(Utc::now());
        Ok(vm.record.clone())
    }

    pub async fn start_vm(&self, vm_id: &str) -> Result<VmRecord, WorkerError> {
        let (launch_spec, organization_id, cgroup) = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            if vm.pending_migration.is_some() {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "VM {vm_id} is staged for live migration and cannot unpause without a verified EpochCertificate"
                )));
            }
            if vm.record.phase == VmPhase::Running {
                return Ok(vm.record.clone());
            }
            if vm.record.phase != VmPhase::Stopped {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "start",
                });
            }
            let snapshot_dir = match &vm.launch_mode {
                LaunchMode::ColdBoot | LaunchMode::ReceiveMigration => None,
                LaunchMode::GoldenSnapshotFork { snapshot_id }
                | LaunchMode::UffdLazyWake { snapshot_id, .. } => {
                    Some(self.config.snapshot_root.join(snapshot_id))
                }
            };
            (
                VmmLaunchSpec {
                    vm_id: vm_id.to_owned(),
                    vm_state_dir: vm.vm_state_dir.clone(),
                    uid_slot: vm.uid_slot,
                    resources: vm.record.resources,
                    launch_mode: vm.launch_mode.clone(),
                    kernel_path: self.config.kernel_path.clone(),
                    disk_path: vm.vm_state_dir.join("disk.raw"),
                    snapshot_dir,
                },
                vm.record.organization_id.clone(),
                vm.cgroup.clone(),
            )
        };

        let admission_req = VmAdmissionRequest::for_launch(
            &self.config.node_name,
            &organization_id,
            &launch_spec,
            &cgroup,
            DiskIoLimits::default(),
        );
        self.admission.admit(&admission_req)?;

        let uffd_session = self
            .prepare_uffd_session(&organization_id, &launch_spec.launch_mode)
            .await?;
        let handle = match self.vmm.launch(&launch_spec).await {
            Ok(handle) => handle,
            Err(err) => {
                if let Some(session) = &uffd_session {
                    session.cancel_and_abort();
                }
                return Err(err);
            }
        };
        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get_mut(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => {
                if let Some(session) = &uffd_session {
                    session.cancel_and_abort();
                }
                return Err(WorkerError::NotFound(vm_id.to_owned()));
            }
        };
        if let Err(err) = self.cgroups.attach_pid(&vm.cgroup, handle.pid) {
            if let Some(session) = &uffd_session {
                session.cancel_and_abort();
            }
            return Err(err);
        }
        vm.uffd_session = uffd_session;
        vm.vmm = Some(handle);
        vm.record.phase = VmPhase::Running;
        vm.record.stopped_at = None;
        Ok(vm.record.clone())
    }

    pub async fn suspend_vm(&self, vm_id: &str) -> Result<VmRecord, WorkerError> {
        let handle = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            if vm.record.phase == VmPhase::Paused {
                return Ok(vm.record.clone());
            }
            if vm.record.phase != VmPhase::Running {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "suspend",
                });
            }
            vm.vmm.clone()
        };
        if let Some(handle) = handle {
            self.vmm.pause(vm_id, &handle).await?;
        }
        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get_mut(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
        };
        vm.record.phase = VmPhase::Paused;
        Ok(vm.record.clone())
    }

    pub async fn resume_vm(&self, vm_id: &str) -> Result<VmRecord, WorkerError> {
        let handle = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            if vm.pending_migration.is_some() {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "VM {vm_id} is staged for live migration and cannot unpause without a verified EpochCertificate"
                )));
            }
            if vm.record.phase == VmPhase::Running {
                return Ok(vm.record.clone());
            }
            if vm.record.phase != VmPhase::Paused {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "resume",
                });
            }
            vm.vmm.clone()
        };
        if let Some(handle) = handle {
            self.vmm.resume(vm_id, &handle).await?;
        }
        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get_mut(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
        };
        vm.record.phase = VmPhase::Running;
        Ok(vm.record.clone())
    }

    /// Capture a sparse `shared=off` Cloud Hypervisor snapshot of a paused VM
    /// into `snapshot_root/{snapshot_id}` and report nominal vs disk-allocated
    /// memory bytes.
    pub async fn snapshot_vm(
        &self,
        vm_id: &str,
        req: SnapshotVmRequest,
    ) -> Result<SnapshotVmResponse, WorkerError> {
        validate_vm_id(&req.snapshot_id).map_err(WorkerError::InvalidRequest)?;
        let target_dir = self.config.snapshot_root.join(&req.snapshot_id);
        if target_dir.exists() {
            return Err(WorkerError::AlreadyExists(format!(
                "snapshot {}",
                req.snapshot_id
            )));
        }

        let (handle, vm_state_dir, uid_slot, memory_mib) = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            if vm.record.phase != VmPhase::Paused {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "snapshot",
                });
            }
            let handle = vm.vmm.clone().ok_or_else(|| {
                WorkerError::Vmm(format!("VM {vm_id} has no active VMM handle to snapshot"))
            })?;
            (
                handle,
                vm.vm_state_dir.clone(),
                vm.uid_slot,
                vm.record.resources.memory_mib,
            )
        };

        // Stage inside the VM's Landlock-admitted state directory so the
        // confined VMM can write snapshot files without widening Landlock.
        let staging_parent = vm_state_dir.join("snapshots");
        fs::create_dir_all(&staging_parent).map_err(WorkerError::Io)?;
        // Reclaim ownership to root before `chmod` so repeated snapshots of
        // the same VM succeed without `CAP_FOWNER`.
        chown_if_root(&staging_parent, 0, 0)?;
        fs::set_permissions(&staging_parent, fs::Permissions::from_mode(0o700))
            .map_err(WorkerError::Io)?;
        chown_if_root(&staging_parent, uid_slot.uid, uid_slot.gid)?;

        let staging_dir = staging_parent.join(&req.snapshot_id);
        if staging_dir.exists() {
            fs::remove_dir_all(&staging_dir).map_err(WorkerError::Io)?;
        }
        fs::create_dir(&staging_dir).map_err(WorkerError::Io)?;
        fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700))
            .map_err(WorkerError::Io)?;
        chown_if_root(&staging_dir, uid_slot.uid, uid_slot.gid)?;

        if let Err(err) = self.vmm.snapshot(vm_id, &handle, &staging_dir).await {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }

        let publish_result: Result<(u64, u64), WorkerError> = (|| {
            let (memory_nominal_bytes, memory_allocated_bytes) =
                measure_snapshot_memory(&staging_dir, memory_mib)?;

            // Copy the VM's disk image into the golden snapshot directory so
            // subsequent CoW forks are self-contained even after the source VM
            // is destroyed.
            let source_disk = vm_state_dir.join("disk.raw");
            let staged_disk = staging_dir.join("disk.raw");
            if source_disk.exists() && !staged_disk.exists() {
                fs::copy(&source_disk, &staged_disk).map_err(WorkerError::Io)?;
            }

            // Seal snapshot files read-only (owned by root) so any unprivileged
            // VM UID slot can CoW-restore from them without `CAP_FOWNER` and
            // under `fs.protected_hardlinks=1`.
            seal_snapshot_dir_readonly(&staging_dir)?;

            fs::create_dir_all(&self.config.snapshot_root).map_err(WorkerError::Io)?;
            fs::set_permissions(
                &self.config.snapshot_root,
                fs::Permissions::from_mode(0o755),
            )
            .map_err(WorkerError::Io)?;
            fs::rename(&staging_dir, &target_dir).map_err(WorkerError::Io)?;
            Ok((memory_nominal_bytes, memory_allocated_bytes))
        })();

        let (memory_nominal_bytes, memory_allocated_bytes) = match publish_result {
            Ok(stats) => stats,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(err);
            }
        };

        Ok(SnapshotVmResponse {
            vm_id: vm_id.to_owned(),
            snapshot_id: req.snapshot_id,
            snapshot_dir: target_dir.display().to_string(),
            memory_nominal_bytes,
            memory_allocated_bytes,
            sparse: memory_allocated_bytes < memory_nominal_bytes,
        })
    }

    /// Delete a published golden snapshot directory from `snapshot_root`.
    pub fn delete_snapshot(&self, snapshot_id: &str) -> Result<(), WorkerError> {
        validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
        let target_dir = self.config.snapshot_root.join(snapshot_id);
        if !target_dir.exists() {
            return Err(WorkerError::NotFound(format!("snapshot {snapshot_id}")));
        }
        // Snapshot files are sealed read-only (`0o444`/`0o555`); restore write
        // permission on the directory before recursive removal.
        let _ = fs::set_permissions(&target_dir, fs::Permissions::from_mode(0o755));
        fs::remove_dir_all(&target_dir).map_err(WorkerError::Io)?;
        Ok(())
    }

    pub async fn destroy_vm(&self, vm_id: &str) -> Result<(), WorkerError> {
        let managed = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.get(vm_id) {
                Some(ShardSlot::Provisioning) => {
                    return Err(WorkerError::InvalidStateTransition {
                        from: "creating",
                        action: "destroy",
                    });
                }
                Some(ShardSlot::Ready(_)) => match shard.remove(vm_id) {
                    Some(ShardSlot::Ready(vm)) => Some(*vm),
                    _ => None,
                },
                None => None,
            }
        };
        let Some(managed) = managed else {
            return Ok(());
        };
        if let Some(session) = &managed.uffd_session {
            session.cancel_and_abort();
        }
        if let Some(handle) = managed.vmm {
            // Best-effort VMM termination during destroy.
            let _ = self.vmm.destroy(vm_id, &handle).await;
        }
        // Best-effort TAP eBPF, cgroup, netns, credential, and directory teardown.
        self.tap_ebpf.detach_vm(vm_id);
        let _ = self.cgroups.destroy(&managed.cgroup);
        let _ = self.netns.destroy(&managed.netns);
        managed.credentials.wipe();
        let _ = fs::remove_dir_all(&managed.vm_state_dir);
        self.uid_pool.release(managed.uid_slot);
        self.release_capacity(
            managed.record.resources.vcpus,
            managed.record.resources.memory_mib,
        );
        Ok(())
    }

    pub fn attest_vm(&self, req: &AttestRequest) -> Result<AttestResponse, WorkerError> {
        let shard = self
            .shard_for(&req.vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get(&req.vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => {
                if let Some(fenced_epoch) = self.fenced_epoch_for(&req.vm_id) {
                    return Err(WorkerError::StaleEpoch {
                        vm_id: req.vm_id.clone(),
                        active_epoch: fenced_epoch.saturating_add(1),
                        presented_epoch: fenced_epoch,
                    });
                }
                return Err(WorkerError::NotFound(req.vm_id.clone()));
            }
        };
        if vm.pending_migration.is_some() {
            return Err(WorkerError::EpochFencingViolation(format!(
                "VM {} is staged for migration and not yet epoch-committed",
                req.vm_id
            )));
        }
        if !vm.credentials.verify_daemon_token(&req.daemon_token) {
            return Err(WorkerError::Unauthorized);
        }
        Ok(AttestResponse {
            record: vm.record.clone(),
        })
    }

    /// Stage a paused receiver VMM on this target worker for zero-drop live
    /// migration. The VMM remains paused until [`Self::commit_migration_target`]
    /// verifies a cryptographically signed [`EpochCertificate`] and source fence
    /// receipt (Guardrail #4).
    pub async fn prepare_migration_target(
        &self,
        req: PrepareMigrationRequest,
    ) -> Result<PrepareMigrationResponse, WorkerError> {
        validate_vm_id(&req.vm_id).map_err(WorkerError::InvalidRequest)?;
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
            image_digest: req.image_digest,
            virtual_ip: Some(req.virtual_ip),
            tenant_vni: Some(req.tenant_vni),
            migration_epoch: Some(req.target_epoch),
        };

        let _ = self.create_vm(create_req).await?;
        let (handle, vm_state_dir) = {
            let shard = self
                .shard_for(&req.vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.get(&req.vm_id) {
                Some(ShardSlot::Ready(vm)) => (vm.vmm.clone(), vm.vm_state_dir.clone()),
                _ => return Err(WorkerError::NotFound(req.vm_id)),
            }
        };
        let receiver_url = MigrationTransportUrl::UnixSocket(vm_state_dir.join("migrate-rx.sock"));
        if let Some(handle) = handle
            && let Err(err) = self
                .vmm
                .receive_migration(&req.vm_id, &handle, &receiver_url)
                .await
        {
            // Best-effort cleanup of the staged receiver VM if `vm.receive-migration` fails.
            let _ = self.destroy_vm(&req.vm_id).await;
            return Err(err);
        }

        let mut shard = self
            .shard_for(&req.vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get_mut(&req.vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(req.vm_id)),
        };
        vm.record.phase = VmPhase::Paused;
        vm.pending_migration = Some(StagedMigration {
            migration_id: req.migration_id.clone(),
            source_node: req.source_node,
            source_epoch: req.source_epoch,
            target_epoch: req.target_epoch,
            tenant_vni: req.tenant_vni,
            virtual_ip: req.virtual_ip,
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
        })
    }

    /// Stream live VM memory and device state from this source worker to
    /// `req.destination_url` via Cloud Hypervisor `vm.send-migration`.
    ///
    /// If transfer fails before fencing, the VM cleanly rolls back from
    /// [`VmPhase::Migrating`] to [`VmPhase::Running`] without fencing the epoch.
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

        let (handle, virtual_ip) = {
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
            (handle, vm.record.virtual_ip)
        };

        let stats = match self
            .vmm
            .send_migration(vm_id, &handle, &destination_url)
            .await
        {
            Ok(stats) => stats,
            Err(err) => {
                // Pre-cutover rollback: source was not fenced, so return to Running.
                let mut shard = self
                    .shard_for(vm_id)
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(ShardSlot::Ready(vm)) = shard.get_mut(vm_id)
                    && vm.record.phase == VmPhase::Migrating
                {
                    vm.record.phase = VmPhase::Running;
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
        })
    }

    /// Quiesce the source VM, record its final state digest, and permanently
    /// fence `expected_epoch` on this source node (killing the VMM, wiping
    /// scoped credentials, and recording the fenced epoch watermark).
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
        let _ = self.cgroups.destroy(&managed.cgroup);
        let _ = self.netns.destroy(&managed.netns);
        managed.credentials.wipe();
        let _ = fs::remove_dir_all(&managed.vm_state_dir);
        self.uid_pool.release(managed.uid_slot);
        self.release_capacity(
            managed.record.resources.vcpus,
            managed.record.resources.memory_mib,
        );
        {
            let mut fenced = self
                .fenced_epochs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let entry = fenced.entry(vm_id.to_owned()).or_insert(0);
            *entry = (*entry).max(req.expected_epoch);
        }

        Ok(SourceFenceReceipt {
            vm_id: vm_id.to_owned(),
            migration_id: req.migration_id,
            source_node: self.config.node_name.clone(),
            fenced_epoch: req.expected_epoch,
            state_digest_sha256,
            fenced_at: Utc::now(),
        })
    }

    /// Verify cryptographic epoch fencing (Guardrail #4) and unpause the staged
    /// target VM. Refuses to unpause if the Ed25519 signature, epoch progression,
    /// node ownership, virtual IP, tenant VNI, or source fence receipt do not
    /// strictly match.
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
        verifier.verify_certificate(&req.certificate, Utc::now().timestamp())?;

        let handle = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            let staged = vm.pending_migration.as_ref().ok_or_else(|| {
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
            vm.vmm.clone()
        };

        if let Some(handle) = handle {
            self.vmm.resume(vm_id, &handle).await?;
        }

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

        Ok(CommitMigrationResponse {
            active_epoch: vm.record.migration_epoch,
            tenant_vni: vm.record.tenant_vni,
            virtual_ip: vm.record.virtual_ip,
            record: vm.record.clone(),
            fenced_before_unpause: true,
        })
    }

    /// Abort and tear down a staged target VM if migration failed before
    /// overlay cutover. Refuses to abort an already-committed running VM.
    pub async fn abort_migration_target(
        &self,
        vm_id: &str,
        req: AbortMigrationRequest,
    ) -> Result<(), WorkerError> {
        {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => match &vm.pending_migration {
                    Some(staged) if staged.migration_id == req.migration_id => {}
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

    pub fn capacity(&self) -> NodeCapacity {
        NodeCapacity {
            node_name: self.config.node_name.clone(),
            total_vcpus: self.config.total_vcpus,
            used_vcpus: self.used_vcpus.load(Ordering::Acquire),
            total_memory_mib: self.config.total_memory_mib,
            used_memory_mib: self.used_memory_mib.load(Ordering::Acquire),
            max_vms: self.config.max_vms,
            active_vms: self.active_vms.load(Ordering::Acquire),
            pagemap_verified: self.pagemap_verified,
            uffd_available: self.uffd_available,
            shared_memory_disabled: true,
            custom_kernel_modules: false,
        }
    }
}

fn measure_snapshot_memory(
    snapshot_dir: &Path,
    memory_mib: u32,
) -> Result<(u64, u64), WorkerError> {
    let mem_path = snapshot_dir.join("memory-ranges");
    if mem_path.exists() {
        let meta = fs::metadata(&mem_path).map_err(WorkerError::Io)?;
        return Ok((meta.len(), meta.blocks().saturating_mul(512)));
    }
    let mut nominal = 0_u64;
    let mut allocated = 0_u64;
    for entry in fs::read_dir(snapshot_dir).map_err(WorkerError::Io)? {
        let entry = entry.map_err(WorkerError::Io)?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with("memory-range") {
            let meta = entry.metadata().map_err(WorkerError::Io)?;
            nominal = nominal.saturating_add(meta.len());
            allocated = allocated.saturating_add(meta.blocks().saturating_mul(512));
        }
    }
    if nominal > 0 {
        return Ok((nominal, allocated));
    }
    let fallback = u64::from(memory_mib).saturating_mul(1024 * 1024);
    Ok((fallback, fallback))
}

fn seal_snapshot_dir_readonly(dir: &Path) -> Result<(), WorkerError> {
    for entry in fs::read_dir(dir).map_err(WorkerError::Io)? {
        let entry = entry.map_err(WorkerError::Io)?;
        let path = entry.path();
        if entry.file_type().map_err(WorkerError::Io)?.is_file() {
            // Reclaim ownership to root before `chmod` so non-privileged
            // `cw-metal-worker` (which has `CAP_CHOWN` but deliberately lacks
            // `CAP_FOWNER`) can seal files written by a UID-dropped VMM, and
            // so `prepare_cow_restore_dir` can hardlink them under
            // `fs.protected_hardlinks=1`.
            chown_if_root(&path, 0, 0)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o444))
                .map_err(WorkerError::Io)?;
        }
    }
    chown_if_root(dir, 0, 0)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).map_err(WorkerError::Io)?;
    Ok(())
}

/// Prepare an isolated per-VM restore directory under `vm_state_dir/restore`
/// that hardlinks read-only golden memory/state files (preserving zero-copy
/// `MAP_PRIVATE` CoW page-cache sharing across forks) while giving the forked
/// VM its own private `disk.raw` and rewritten `config.json`.
fn prepare_cow_restore_dir(
    golden_dir: &Path,
    vm_state_dir: &Path,
    disk_path: &Path,
    uid_slot: UidSlot,
) -> Result<PathBuf, WorkerError> {
    let restore_dir = vm_state_dir.join("restore");
    fs::create_dir_all(&restore_dir).map_err(WorkerError::Io)?;
    chown_if_root(&restore_dir, 0, 0)?;
    fs::set_permissions(&restore_dir, fs::Permissions::from_mode(0o700))
        .map_err(WorkerError::Io)?;
    chown_if_root(&restore_dir, uid_slot.uid, uid_slot.gid)?;

    let golden_disk = golden_dir.join("disk.raw");
    if golden_disk.exists() {
        fs::copy(&golden_disk, disk_path).map_err(WorkerError::Io)?;
        fs::set_permissions(disk_path, fs::Permissions::from_mode(0o600))
            .map_err(WorkerError::Io)?;
        chown_if_root(disk_path, uid_slot.uid, uid_slot.gid)?;
    }

    for entry in fs::read_dir(golden_dir).map_err(WorkerError::Io)? {
        let entry = entry.map_err(WorkerError::Io)?;
        if !entry.file_type().map_err(WorkerError::Io)?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "disk.raw" {
            continue;
        }
        let src = entry.path();
        let dst = restore_dir.join(&name);
        if name_str == "config.json" {
            let raw = fs::read(&src).map_err(WorkerError::Io)?;
            let mut value: serde_json::Value = serde_json::from_slice(&raw)
                .map_err(|err| WorkerError::Vmm(format!("parse snapshot config.json: {err}")))?;
            if let Some(disks) = value
                .get_mut("disks")
                .and_then(serde_json::Value::as_array_mut)
            {
                let target_disk = disk_path.display().to_string();
                for disk in disks {
                    if let Some(obj) = disk.as_object_mut()
                        && obj.contains_key("path")
                    {
                        obj.insert(
                            "path".to_owned(),
                            serde_json::Value::String(target_disk.clone()),
                        );
                    }
                }
            }
            if let Some(rules) = value
                .get_mut("landlock_rules")
                .and_then(serde_json::Value::as_array_mut)
            {
                let target_state_dir = vm_state_dir.display().to_string();
                *rules = vec![serde_json::json!({
                    "path": target_state_dir,
                    "access": "rw"
                })];
            }
            let encoded = serde_json::to_vec(&value)
                .map_err(|err| WorkerError::Vmm(format!("encode restore config.json: {err}")))?;
            fs::write(&dst, encoded).map_err(WorkerError::Io)?;
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o400))
                .map_err(WorkerError::Io)?;
            chown_if_root(&dst, uid_slot.uid, uid_slot.gid)?;
        } else if fs::hard_link(&src, &dst).is_err() {
            fs::copy(&src, &dst).map_err(WorkerError::Io)?;
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o400))
                .map_err(WorkerError::Io)?;
            chown_if_root(&dst, uid_slot.uid, uid_slot.gid)?;
        }
    }

    Ok(restore_dir)
}
