//! Sharded high-concurrency VM lifecycle manager for `cw-metal-worker` (#8109).
//!
//! Designed for `>500 creates/sec` and `1,000+ VMs/node` with zero Kubernetes
//! control-plane calls on the create/fork hot path.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash as _, Hasher as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use chrono::Utc;

use crate::cgroup::{CgroupHandle, CgroupManager};
use crate::credentials::{ScopedVmCredentials, chown_if_root};
use crate::error::WorkerError;
use crate::netns::{NetnsHandle, NetnsManager};
use crate::types::{
    AttestRequest, AttestResponse, CreateVmRequest, LaunchMode, NodeCapacity, VmPhase, VmRecord,
    validate_vm_id,
};
use crate::uid_pool::{UidPool, UidSlot};
use crate::vmm::{VmmBackend, VmmHandle, VmmLaunchSpec};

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

struct ManagedVm {
    record: VmRecord,
    uid_slot: UidSlot,
    cgroup: CgroupHandle,
    netns: NetnsHandle,
    vmm: Option<VmmHandle>,
    credentials: ScopedVmCredentials,
    vm_state_dir: PathBuf,
    launch_mode: LaunchMode,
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
    shards: Vec<Mutex<HashMap<String, ShardSlot>>>,
    active_vms: AtomicU32,
    used_vcpus: AtomicU32,
    used_memory_mib: AtomicU32,
    pagemap_verified: bool,
}

impl MetalVmManager {
    pub fn new(
        config: WorkerConfig,
        cgroups: Arc<dyn CgroupManager>,
        netns: Arc<dyn NetnsManager>,
        vmm: Arc<dyn VmmBackend>,
    ) -> Result<Self, WorkerError> {
        fs::create_dir_all(config.state_root.join("vms"))?;
        let uid_pool = UidPool::new(config.uid_base, config.max_vms)?;
        let pagemap_verified = vmm.verify_pagemap()?;
        let mut shards = Vec::with_capacity(NUM_SHARDS);
        for _ in 0..NUM_SHARDS {
            shards.push(Mutex::new(HashMap::new()));
        }
        Ok(Self {
            config,
            uid_pool,
            cgroups,
            netns,
            vmm,
            shards,
            active_vms: AtomicU32::new(0),
            used_vcpus: AtomicU32::new(0),
            used_memory_mib: AtomicU32::new(0),
            pagemap_verified,
        })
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

        let snapshot_dir = match &req.launch_mode {
            LaunchMode::ColdBoot => None,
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
                Some(self.config.snapshot_root.join(snapshot_id))
            }
        };

        let launch_spec = VmmLaunchSpec {
            vm_id: req.vm_id.clone(),
            vm_state_dir: vm_state_dir.clone(),
            uid_slot,
            resources,
            launch_mode: req.launch_mode.clone(),
            kernel_path: self.config.kernel_path.clone(),
            disk_path: vm_state_dir.join("disk.raw"),
            snapshot_dir,
        };

        let vmm_handle = match self.vmm.launch(&launch_spec).await {
            Ok(handle) => handle,
            Err(err) => {
                let _ = self.netns.destroy(&netns);
                let _ = self.cgroups.destroy(&cgroup);
                credentials.wipe();
                let _ = fs::remove_dir_all(&vm_state_dir);
                return Err((err, resources));
            }
        };

        if let Err(err) = self.cgroups.attach_pid(&cgroup, vmm_handle.pid) {
            let _ = self.vmm.destroy(&req.vm_id, &vmm_handle).await;
            let _ = self.netns.destroy(&netns);
            let _ = self.cgroups.destroy(&cgroup);
            credentials.wipe();
            let _ = fs::remove_dir_all(&vm_state_dir);
            return Err((err, resources));
        }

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
            daemon_addr: netns.daemon_addr.clone(),
            ssh_addr: netns.ssh_addr.clone(),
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
        let launch_spec = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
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
                LaunchMode::ColdBoot => None,
                LaunchMode::GoldenSnapshotFork { snapshot_id } => {
                    Some(self.config.snapshot_root.join(snapshot_id))
                }
            };
            VmmLaunchSpec {
                vm_id: vm_id.to_owned(),
                vm_state_dir: vm.vm_state_dir.clone(),
                uid_slot: vm.uid_slot,
                resources: vm.record.resources,
                launch_mode: vm.launch_mode.clone(),
                kernel_path: self.config.kernel_path.clone(),
                disk_path: vm.vm_state_dir.join("disk.raw"),
                snapshot_dir,
            }
        };

        let handle = self.vmm.launch(&launch_spec).await?;
        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get_mut(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
        };
        self.cgroups.attach_pid(&vm.cgroup, handle.pid)?;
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
        if let Some(handle) = managed.vmm {
            // Best-effort VMM termination during destroy.
            let _ = self.vmm.destroy(vm_id, &handle).await;
        }
        // Best-effort cgroup, netns, credential, and directory teardown.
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
            _ => return Err(WorkerError::NotFound(req.vm_id.clone())),
        };
        if !vm.credentials.verify_daemon_token(&req.daemon_token) {
            return Err(WorkerError::Unauthorized);
        }
        Ok(AttestResponse {
            record: vm.record.clone(),
        })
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
            shared_memory_disabled: true,
            custom_kernel_modules: false,
        }
    }
}
