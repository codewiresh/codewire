#![allow(clippy::unwrap_used, clippy::expect_used)]

//! End-to-end contract tests proving that committed `create_vm` calls never
//! invoke `VmmBackend::on_vm_cgroup_destroyed` (via `ProvisioningGuard::defuse`)
//! and therefore preserve `engine_roots` and `standby_uid_slots` across:
//! 1. Standby-claimed VM persistent volume destroy -> re-attach (`nlink == 1`).
//! 2. Standby-claimed VM `StandardVmLiveCheckpoint` snapshot-fork and
//!    checkpoint-restore (`state.raw` + `checkpoints/snapshot`).
//! 3. Fail-closed `create_capture` when a hosted-guest VM's volume root or
//!    `state.raw` is missing.
//! 4. Single-finalization post-launch rollback (`on_vm_cgroup_destroyed` called
//!    exactly once with the real `teardown_clean` boolean).

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use codewire_metal_worker::cgroup::{CgroupHandle, CgroupManager, InMemoryCgroupManager};
use codewire_metal_worker::ch_api::MigrationTransportUrl;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::holder_client::HolderVmMetadata;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::types::{
    CaptureStageKind, CaptureVolumeMode, CreateCaptureRequest, CreateVmRequest, LaunchMode,
    VmResources, VmVolumeAttachment,
};
use codewire_metal_worker::uid_pool::{UidPool, UidSlot, WARM_POOL_UID_OFFSET};
use codewire_metal_worker::vmm::{
    ClaimUidSelectedCallback, MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchOutcome,
    VmmLaunchSpec,
};
use codewire_metal_worker::vmm_teardown::move_engine_root_to_trash;

const CHECKPOINT_VM_ID: &str = "5ead0001-0000-4000-8000-000000000001";

fn engine_state_disk_rel_path() -> PathBuf {
    PathBuf::from("vms")
        .join(CHECKPOINT_VM_ID)
        .join("disks")
        .join("state.raw")
}

fn engine_snapshot_record_rel_dir() -> PathBuf {
    PathBuf::from("snapshot-checkpoint")
}

fn engine_snapshot_checkpoint_rel_dir() -> PathBuf {
    PathBuf::from("vms")
        .join(CHECKPOINT_VM_ID)
        .join("checkpoints")
        .join("snapshot")
}

/// Hosted-guest-equivalent VMM backend mirroring `HostedGuestVmmBackend`'s
/// exact `engine_roots`, `standby_uid_slots`, hard-linked warm-attach volumes,
/// `destroy()`, and `on_vm_cgroup_destroyed()` state machine without requiring
/// `/dev/kvm`.
struct StandbyLifecycleVmm {
    state_root: PathBuf,
    warm_uid_pool: Arc<UidPool>,
    engine_roots: Mutex<HashMap<String, (PathBuf, u32)>>,
    standby_uid_slots: Mutex<HashMap<String, UidSlot>>,
    live_uids: Mutex<HashMap<String, u32>>,
    destroy_calls: Mutex<Vec<(String, bool)>>,
    cgroup_destroyed_calls: Mutex<Vec<(String, bool)>>,
    launched_extra_volume_counts: Mutex<HashMap<String, usize>>,
    require_artifacts: bool,
    fail_destroy: AtomicBool,
    omit_engine_root_on_launch: AtomicBool,
}

impl StandbyLifecycleVmm {
    fn new(state_root: PathBuf, uid_base: u32, require_artifacts: bool) -> Self {
        let warm_uid_pool =
            Arc::new(UidPool::new(uid_base + WARM_POOL_UID_OFFSET, 64).expect("warm uid pool"));
        Self {
            state_root,
            warm_uid_pool,
            engine_roots: Mutex::new(HashMap::new()),
            standby_uid_slots: Mutex::new(HashMap::new()),
            live_uids: Mutex::new(HashMap::new()),
            destroy_calls: Mutex::new(Vec::new()),
            cgroup_destroyed_calls: Mutex::new(Vec::new()),
            launched_extra_volume_counts: Mutex::new(HashMap::new()),
            require_artifacts,
            fail_destroy: AtomicBool::new(false),
            omit_engine_root_on_launch: AtomicBool::new(false),
        }
    }

    fn cleanup_staged_volumes(engine_root: &Path) {
        let hotplug_dir = engine_root.join("volumes");
        let Ok(entries) = fs::read_dir(&hotplug_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
                let _ = fs::remove_file(&path);
            }
        }
    }

    fn cgroup_destroyed_calls(&self) -> Vec<(String, bool)> {
        self.cgroup_destroyed_calls.lock().unwrap().clone()
    }

    fn destroy_calls(&self) -> Vec<(String, bool)> {
        self.destroy_calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl VmmBackend for StandbyLifecycleVmm {
    fn requires_existing_artifact_paths(&self) -> bool {
        self.require_artifacts
    }

    fn uses_host_disk_artifact(&self) -> bool {
        false
    }

    fn uses_host_netns(&self) -> bool {
        false
    }

    fn holder_vm_metadata(&self, vm_id: &str) -> Option<HolderVmMetadata> {
        // When `require_artifacts` is enabled, mirror split-Pod holder mode so
        // root CI runners do not reject this in-process mock PID's UID against
        // the synthetic standby UID.
        self.require_artifacts.then(|| HolderVmMetadata {
            holder_vm_id: None,
            holder_vm_token: format!("tok-{vm_id}"),
            supervisor_pid: std::process::id(),
            supervisor_start_ticks: 1,
            launcher_pid: None,
            launcher_start_ticks: None,
            cgroup_path: None,
        })
    }

    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        self.launch_with_claim_uid(spec, None)
            .await
            .map(|o| o.handle)
    }

    async fn launch_with_claim_uid(
        &self,
        spec: &VmmLaunchSpec,
        _on_claim_uid_selected: Option<ClaimUidSelectedCallback>,
    ) -> Result<VmmLaunchOutcome, WorkerError> {
        let pid = std::process::id();
        self.launched_extra_volume_counts
            .lock()
            .unwrap()
            .insert(spec.vm_id.clone(), spec.extra_volumes.len());

        let existing = self.engine_roots.lock().unwrap().get(&spec.vm_id).cloned();
        let (engine_root, owner_uid) = if let Some((root, uid)) = existing {
            (root, uid)
        } else {
            let standby_slot = self.warm_uid_pool.allocate()?;
            let root = self
                .state_root
                .join("r")
                .join(format!("wstandby-{}", spec.vm_id));
            fs::create_dir_all(root.join("volumes")).map_err(WorkerError::Io)?;
            let disk_path = root.join(engine_state_disk_rel_path());
            fs::create_dir_all(disk_path.parent().unwrap()).map_err(WorkerError::Io)?;
            fs::write(&disk_path, b"fresh-standby-state-disk").map_err(WorkerError::Io)?;
            self.standby_uid_slots
                .lock()
                .unwrap()
                .insert(spec.vm_id.clone(), standby_slot);
            if !self.omit_engine_root_on_launch.load(Ordering::Acquire) {
                self.engine_roots
                    .lock()
                    .unwrap()
                    .insert(spec.vm_id.clone(), (root.clone(), standby_slot.uid));
            }
            (root, standby_slot.uid)
        };

        // Stage persistent volumes as per-VM hard links under
        // `<engine_root>/volumes/<volume_id>.raw`, mirroring
        // `hosted_guest_volumes::stage_warm_attach_volumes`.
        if !spec.extra_volumes.is_empty() {
            let hotplug_dir = engine_root.join("volumes");
            fs::create_dir_all(&hotplug_dir).map_err(WorkerError::Io)?;
            for vol in &spec.extra_volumes {
                // Mirror `hosted_guest_volumes::stage_warm_attach_volumes`:
                // reject a canonical volume whose `nlink > 1` and transfer
                // ownership to root (0:0) before hard-linking under
                // `fs.protected_hardlinks=1`.
                let meta = fs::symlink_metadata(&vol.host_path).map_err(WorkerError::Io)?;
                if meta.nlink() != 1 {
                    return Err(WorkerError::Credentials(format!(
                        "fchown {} to 0:0: refusing hardlinked file {} (nlink={})",
                        vol.host_path.display(),
                        vol.host_path.display(),
                        meta.nlink()
                    )));
                }
                if meta.uid() != 0 {
                    // Best-effort root re-own before hard_link under fs.protected_hardlinks=1; EPERM as non-root is expected.
                    let _ = std::os::unix::fs::chown(&vol.host_path, Some(0), Some(0));
                }
                let staged = hotplug_dir.join(format!("{}.raw", vol.volume_id));
                fs::hard_link(&vol.host_path, &staged).map_err(WorkerError::Io)?;
            }
        }

        self.live_uids
            .lock()
            .unwrap()
            .insert(spec.vm_id.clone(), owner_uid);

        let api_socket = spec.vm_state_dir.join("ch-api.sock");
        fs::create_dir_all(&spec.vm_state_dir).map_err(WorkerError::Io)?;
        fs::write(&api_socket, b"").map_err(WorkerError::Io)?;

        Ok(VmmLaunchOutcome {
            handle: VmmHandle { pid, api_socket },
            claim_uid_override: None,
            tokens_ack: Default::default(),
            inline_binding_fallback: None,
            adopted_cgroup: None,
        })
    }

    async fn pause(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn resume(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn snapshot(
        &self,
        _vm_id: &str,
        _handle: &VmmHandle,
        _destination_dir: &Path,
    ) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn receive_migration(
        &self,
        _vm_id: &str,
        _handle: &VmmHandle,
        _receiver_url: &MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn send_migration(
        &self,
        _vm_id: &str,
        _handle: &VmmHandle,
        _destination_url: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        Ok(MigrationTransferStats {
            bytes_transferred: 0,
            transfer_duration_ms: 0,
            sparse_pagemap_enabled: true,
        })
    }

    async fn stop(&self, vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        self.live_uids.lock().unwrap().remove(vm_id);
        let tracked = self
            .engine_roots
            .lock()
            .unwrap()
            .get(vm_id)
            .map(|(root, _)| root.clone());
        if let Some(root) = tracked {
            Self::cleanup_staged_volumes(&root);
        }
        Ok(())
    }

    async fn destroy(&self, vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        self.live_uids.lock().unwrap().remove(vm_id);
        let tracked = self.engine_roots.lock().unwrap().remove(vm_id);
        self.destroy_calls
            .lock()
            .unwrap()
            .push((vm_id.to_owned(), tracked.is_some()));
        if self.fail_destroy.load(Ordering::Acquire) {
            return Err(WorkerError::Vmm(format!(
                "simulated destroy error for {vm_id}"
            )));
        }
        if let Some((engine_root, _)) = tracked {
            Self::cleanup_staged_volumes(&engine_root);
            if let Ok(Some(trash_dir)) = move_engine_root_to_trash(&self.state_root, &engine_root) {
                let _ = fs::remove_dir_all(trash_dir);
            }
        }
        Ok(())
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        Ok(true)
    }

    fn vmm_owner_uid(&self, vm_id: &str) -> Option<u32> {
        if let Some(uid) = self.live_uids.lock().unwrap().get(vm_id).copied() {
            return Some(uid);
        }
        if let Some(slot) = self.standby_uid_slots.lock().unwrap().get(vm_id).copied() {
            return Some(slot.uid);
        }
        self.engine_roots
            .lock()
            .unwrap()
            .get(vm_id)
            .map(|(_, uid)| *uid)
    }

    fn vsock_socket(&self, vm_id: &str) -> Option<(PathBuf, PathBuf, u32)> {
        let uid = self.live_uids.lock().unwrap().get(vm_id).copied()?;
        let root = self.state_root.join("vsock").join(vm_id);
        Some((root.clone(), root.join("vsock.sock"), uid))
    }

    fn vm_volume_root(&self, vm_id: &str) -> Option<PathBuf> {
        self.engine_roots
            .lock()
            .unwrap()
            .get(vm_id)
            .map(|(root, _)| root.clone())
    }

    fn prepare_restored_volume_root(
        &self,
        vm_id: &str,
        uid_slot: &UidSlot,
    ) -> Result<Option<PathBuf>, WorkerError> {
        let root = self
            .state_root
            .join("r")
            .join(format!("{}-restored", uid_slot.slot_index));
        if root.exists() {
            let _ = fs::remove_dir_all(&root);
        }
        fs::create_dir_all(&root).map_err(WorkerError::Io)?;
        self.engine_roots
            .lock()
            .unwrap()
            .insert(vm_id.to_owned(), (root.clone(), uid_slot.uid));
        Ok(Some(root))
    }

    fn cleanup_restored_volume_root(&self, vm_id: &str) {
        if let Some((root, _)) = self.engine_roots.lock().unwrap().remove(vm_id) {
            let _ = fs::remove_dir_all(root);
        }
    }

    fn on_vm_cgroup_destroyed(&self, vm_id: &str, cgroup_destroyed: bool) {
        self.cgroup_destroyed_calls
            .lock()
            .unwrap()
            .push((vm_id.to_owned(), cgroup_destroyed));
        let removed_root = self.engine_roots.lock().unwrap().remove(vm_id);
        if cgroup_destroyed && let Some((engine_root, _)) = removed_root {
            Self::cleanup_staged_volumes(&engine_root);
            if let Ok(Some(trash_dir)) = move_engine_root_to_trash(&self.state_root, &engine_root) {
                let _ = fs::remove_dir_all(trash_dir);
            }
        }
        if let Some(slot) = self.standby_uid_slots.lock().unwrap().remove(vm_id) {
            if cgroup_destroyed {
                self.warm_uid_pool.release(slot);
            } else {
                self.warm_uid_pool.quarantine(slot);
            }
        }
    }
}

struct FailingAttachCgroupManager {
    inner: InMemoryCgroupManager,
}

impl CgroupManager for FailingAttachCgroupManager {
    fn create(&self, vm_id: &str, resources: VmResources) -> Result<CgroupHandle, WorkerError> {
        self.inner.create(vm_id, resources)
    }

    fn attach_pid(&self, _handle: &CgroupHandle, _pid: u32) -> Result<(), WorkerError> {
        Err(WorkerError::Cgroup(
            "simulated cgroup attach failure".into(),
        ))
    }

    fn update(
        &self,
        handle: &CgroupHandle,
        resources: VmResources,
    ) -> Result<CgroupHandle, WorkerError> {
        self.inner.update(handle, resources)
    }

    fn destroy(&self, handle: &CgroupHandle) -> Result<(), WorkerError> {
        self.inner.destroy(handle)
    }
}

fn test_config(root: &Path) -> WorkerConfig {
    let kernel_path = root.join("vmlinux");
    fs::write(&kernel_path, b"fake-kernel").unwrap();
    let state_root = root.join("state");
    let snapshot_root = root.join("snapshots");
    fs::create_dir_all(&state_root).unwrap();
    fs::create_dir_all(&snapshot_root).unwrap();
    WorkerConfig {
        node_name: "metal-stateful-contract".into(),
        total_vcpus: 32,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: 200_000,
        kernel_path,
        state_root,
        snapshot_root,
    }
}

fn sample_create_req(
    vm_id: &str,
    launch_mode: LaunchMode,
    volumes: Vec<VmVolumeAttachment>,
) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.into(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-sweep".into(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 4_096,
            disk_gib: 32,
        },
        launch_mode,
        daemon_token: format!("daemon-{vm_id}"),
        egress_token: format!("egress-{vm_id}"),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        tenant_vni: None,
        virtual_ip: None,
        migration_epoch: None,
        dedicated_cpu: false,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        volumes,
        vmm_backend: Default::default(),
    }
}

#[tokio::test]
async fn committed_standby_create_preserves_engine_root_and_standby_uid_across_running_and_stopped()
{
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let state_root = cfg.state_root.clone();
    let vmm = Arc::new(StandbyLifecycleVmm::new(
        state_root.clone(),
        cfg.uid_base,
        false,
    ));
    let mgr = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&vmm) as Arc<dyn VmmBackend>,
    )
    .unwrap();

    mgr.create_vm(sample_create_req(
        "sandbox-standby-live",
        LaunchMode::ColdBoot,
        Vec::new(),
    ))
    .await
    .unwrap();

    // ProvisioningGuard::defuse() must NEVER call on_vm_cgroup_destroyed on a
    // committed VM; engine_root and standby UID must remain intact.
    assert!(
        vmm.cgroup_destroyed_calls().is_empty(),
        "committed create_vm must not invoke on_vm_cgroup_destroyed: {:?}",
        vmm.cgroup_destroyed_calls()
    );
    let engine_root = vmm
        .vm_volume_root("sandbox-standby-live")
        .expect("engine_root must stay tracked after create_vm commits");
    assert!(engine_root.is_dir());
    let standby_uid = vmm
        .vmm_owner_uid("sandbox-standby-live")
        .expect("standby owner UID must stay tracked after create_vm commits");
    assert_eq!(standby_uid, 200_000 + WARM_POOL_UID_OFFSET);
    assert_eq!(vmm.warm_uid_pool.active_count(), 1);

    // Stopping the VM must preserve both engine_root and standby UID (including
    // in the persisted control manifest).
    mgr.stop_vm("sandbox-standby-live").await.unwrap();
    assert!(vmm.cgroup_destroyed_calls().is_empty());
    assert_eq!(
        vmm.vm_volume_root("sandbox-standby-live"),
        Some(engine_root.clone())
    );
    assert_eq!(vmm.vmm_owner_uid("sandbox-standby-live"), Some(standby_uid));
    let stopped_manifest = mgr
        .control_manifests()
        .read("sandbox-standby-live")
        .unwrap()
        .expect("stopped control manifest");
    assert_eq!(stopped_manifest.vmm_uid, Some(standby_uid));

    // Destroying the stopped VM invokes on_vm_cgroup_destroyed once, releasing
    // the standby UID and trashing the leftover engine_root.
    mgr.destroy_vm("sandbox-standby-live").await.unwrap();
    assert_eq!(
        vmm.cgroup_destroyed_calls(),
        vec![("sandbox-standby-live".to_owned(), true)]
    );
    assert!(vmm.vm_volume_root("sandbox-standby-live").is_none());
    assert!(!engine_root.exists());
    assert_eq!(vmm.warm_uid_pool.active_count(), 0);
}

#[tokio::test]
async fn standby_claimed_vm_volume_destroy_unlinks_hardlink_before_reattach() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let state_root = cfg.state_root.clone();
    let vmm = Arc::new(StandbyLifecycleVmm::new(
        state_root.clone(),
        cfg.uid_base,
        false,
    ));
    let mgr = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::clone(&vmm) as Arc<dyn VmmBackend>,
        )
        .unwrap(),
    );

    let vol_attach = VmVolumeAttachment {
        volume_id: "ae0f0891-7f3c-4cd1-a70a-41a66cc4dd55".into(),
        serial: "CWVOL0".into(),
        mount_path: "/mnt/sweep-vol".into(),
        read_only: false,
        size_gib: 1,
    };
    let canonical_vol = state_root
        .join("volumes")
        .join(format!("{}.raw", vol_attach.volume_id));

    mgr.create_vm(sample_create_req(
        "sandbox-vol-a",
        LaunchMode::ColdBoot,
        vec![vol_attach.clone()],
    ))
    .await
    .unwrap();

    let root_a = vmm
        .vm_volume_root("sandbox-vol-a")
        .expect("standby engine_root must remain tracked for volume VM");
    let staged_a = root_a
        .join("volumes")
        .join(format!("{}.raw", vol_attach.volume_id));
    assert!(staged_a.is_file());
    assert_eq!(
        fs::symlink_metadata(&canonical_vol).unwrap().nlink(),
        2,
        "canonical volume must have nlink=2 while staged into standby engine_root"
    );

    // Simulate guest writing marker data through the staged hard-linked inode.
    use std::io::{Seek as _, SeekFrom, Write as _};
    let mut f = fs::OpenOptions::new().write(true).open(&staged_a).unwrap();
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(b"SWEEP-VOL-MARKER-OK").unwrap();
    f.sync_all().unwrap();
    drop(f);

    // Destroy via `destroy_vm_async` (the HTTP DELETE path used in Dev sweep):
    // attached volumes force synchronous VMM destroy + hardlink unlink BEFORE
    // VolumeStore detaches and before the call returns.
    assert!(mgr.destroy_vm_async("sandbox-vol-a").await.unwrap());
    assert_eq!(
        vmm.destroy_calls(),
        vec![("sandbox-vol-a".to_owned(), true)],
        "vmm.destroy must observe tracked engine_root for sandbox-vol-a"
    );
    assert!(
        !staged_a.exists(),
        "staged hard link must be unlinked on destroy"
    );
    assert!(
        !root_a.exists(),
        "destroyed standby engine_root must be trashed"
    );
    assert_eq!(
        fs::symlink_metadata(&canonical_vol).unwrap().nlink(),
        1,
        "canonical volume nlink must drop back to 1 before reattach"
    );

    // Immediately re-attach the exact same volume on a second standby-claimed VM.
    mgr.create_vm(sample_create_req(
        "sandbox-vol-b",
        LaunchMode::ColdBoot,
        vec![vol_attach.clone()],
    ))
    .await
    .expect("re-attaching volume after destroy must not fail with nlink=2");
    assert_eq!(
        vmm.launched_extra_volume_counts
            .lock()
            .unwrap()
            .get("sandbox-vol-b"),
        Some(&1),
        "second VM must attach the persistent volume (warm_volumes=1)"
    );

    // Verify marker data persisted across destroy -> re-attach.
    use std::io::Read as _;
    let root_b = vmm.vm_volume_root("sandbox-vol-b").unwrap();
    let staged_b = root_b
        .join("volumes")
        .join(format!("{}.raw", vol_attach.volume_id));
    let mut buf = [0u8; 19];
    fs::File::open(&staged_b)
        .unwrap()
        .read_exact(&mut buf)
        .unwrap();
    assert_eq!(&buf, b"SWEEP-VOL-MARKER-OK");
}

#[tokio::test]
async fn standby_claimed_vm_snapshot_fork_and_checkpoint_restore_preserve_disk_and_memory() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let state_root = cfg.state_root.clone();
    let vmm = Arc::new(StandbyLifecycleVmm::new(
        state_root.clone(),
        cfg.uid_base,
        false,
    ));
    let mgr = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&vmm) as Arc<dyn VmmBackend>,
    )
    .unwrap();

    mgr.create_vm(sample_create_req(
        "sandbox-snap-src",
        LaunchMode::ColdBoot,
        Vec::new(),
    ))
    .await
    .unwrap();

    let src_root = vmm
        .vm_volume_root("sandbox-snap-src")
        .expect("standby engine_root must remain tracked for capture");
    let src_disk = src_root.join(engine_state_disk_rel_path());
    fs::write(&src_disk, b"WORKSPACE-SWEEP-SNAP-MARKER").unwrap();
    fs::create_dir_all(src_root.join(engine_snapshot_record_rel_dir())).unwrap();
    fs::write(
        src_root
            .join(engine_snapshot_record_rel_dir())
            .join("generation"),
        b"1\n",
    )
    .unwrap();
    let src_ckpt = src_root.join(engine_snapshot_checkpoint_rel_dir());
    fs::create_dir_all(&src_ckpt).unwrap();
    fs::write(src_ckpt.join("config.json"), b"{\"cpus\":2}").unwrap();
    fs::write(src_ckpt.join("state.json"), b"{\"state\":\"paused\"}").unwrap();
    fs::write(src_ckpt.join("memory-ranges"), b"LIVE-MEMORY-PAGES").unwrap();

    // 1. Live fork capture + restore (`metal-v2-snapshot-fork`).
    let fork_cap = mgr
        .create_capture(CreateCaptureRequest {
            source_vm_id: "sandbox-snap-src".into(),
            capture_name: "cw-fork-standby".into(),
            organization_id: "org-sweep".into(),
            stage: CaptureStageKind::Kept,
            volume_mode: CaptureVolumeMode::StandardVmLiveCheckpoint,
        })
        .await
        .unwrap();
    assert_eq!(
        fork_cap.size_bytes,
        b"WORKSPACE-SWEEP-SNAP-MARKER".len() as u64
    );

    mgr.create_vm(sample_create_req(
        "sandbox-fork-dst",
        LaunchMode::CaptureRestore {
            capture_name: "cw-fork-standby".into(),
            restore_generation: Some(1),
        },
        Vec::new(),
    ))
    .await
    .unwrap();
    let fork_root = vmm
        .vm_volume_root("sandbox-fork-dst")
        .expect("restored fork engine_root must stay tracked after commit");
    assert_eq!(
        fs::read(fork_root.join(engine_state_disk_rel_path())).unwrap(),
        b"WORKSPACE-SWEEP-SNAP-MARKER"
    );
    assert_eq!(
        fs::read(
            fork_root
                .join(engine_snapshot_checkpoint_rel_dir())
                .join("memory-ranges")
        )
        .unwrap(),
        b"LIVE-MEMORY-PAGES"
    );

    // 2. Live checkpoint capture + stop source + restore (`metal-v2-checkpoint-restore`).
    let ckpt_cap = mgr
        .create_capture(CreateCaptureRequest {
            source_vm_id: "sandbox-snap-src".into(),
            capture_name: "cw-ckpt-standby".into(),
            organization_id: "org-sweep".into(),
            stage: CaptureStageKind::Kept,
            volume_mode: CaptureVolumeMode::StandardVmLiveCheckpoint,
        })
        .await
        .unwrap();
    assert_eq!(
        ckpt_cap.size_bytes,
        b"WORKSPACE-SWEEP-SNAP-MARKER".len() as u64
    );

    mgr.stop_vm("sandbox-snap-src").await.unwrap();
    mgr.create_vm(sample_create_req(
        "sandbox-snap-src-r1",
        LaunchMode::CaptureRestore {
            capture_name: "cw-ckpt-standby".into(),
            restore_generation: Some(1),
        },
        Vec::new(),
    ))
    .await
    .unwrap();
    let ckpt_root = vmm
        .vm_volume_root("sandbox-snap-src-r1")
        .expect("restored checkpoint engine_root must stay tracked after commit");
    assert_eq!(
        fs::read(ckpt_root.join(engine_state_disk_rel_path())).unwrap(),
        b"WORKSPACE-SWEEP-SNAP-MARKER"
    );
    assert_eq!(
        fs::read(
            ckpt_root
                .join(engine_snapshot_checkpoint_rel_dir())
                .join("state.json")
        )
        .unwrap(),
        b"{\"state\":\"paused\"}"
    );
    assert_eq!(
        fs::read(
            ckpt_root
                .join(engine_snapshot_record_rel_dir())
                .join("generation")
        )
        .unwrap(),
        b"1\n"
    );
}

#[tokio::test]
async fn create_capture_fails_closed_when_hosted_guest_volume_root_or_state_disk_missing() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let state_root = cfg.state_root.clone();
    let snapshot_root = cfg.snapshot_root.clone();

    // Case 1: real hosted-guest backend (`requires_existing_artifact_paths=true`,
    // `uses_host_disk_artifact=false`) whose `vm_volume_root` is missing.
    let vmm = Arc::new(StandbyLifecycleVmm::new(
        state_root.clone(),
        cfg.uid_base,
        true,
    ));
    vmm.omit_engine_root_on_launch
        .store(true, Ordering::Release);
    let mgr = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&vmm) as Arc<dyn VmmBackend>,
    )
    .unwrap();

    mgr.create_vm(sample_create_req(
        "sandbox-missing-root",
        LaunchMode::ColdBoot,
        Vec::new(),
    ))
    .await
    .unwrap();
    let err = mgr
        .create_capture(CreateCaptureRequest {
            source_vm_id: "sandbox-missing-root".into(),
            capture_name: "cw-snap-missing-root".into(),
            organization_id: "org-sweep".into(),
            stage: CaptureStageKind::Kept,
            volume_mode: CaptureVolumeMode::StandardVmLiveCheckpoint,
        })
        .await
        .expect_err("create_capture must fail closed when vm_volume_root is missing");
    assert!(
        err.to_string().contains("missing tracked VM volume root"),
        "unexpected error: {err}"
    );
    assert!(!snapshot_root.join("cw-snap-missing-root").exists());

    // Case 2: `vm_volume_root` exists, but `state.raw` is missing inside it.
    vmm.omit_engine_root_on_launch
        .store(false, Ordering::Release);
    mgr.create_vm(sample_create_req(
        "sandbox-missing-disk",
        LaunchMode::ColdBoot,
        Vec::new(),
    ))
    .await
    .unwrap();
    let root = vmm.vm_volume_root("sandbox-missing-disk").unwrap();
    fs::remove_file(root.join(engine_state_disk_rel_path())).unwrap();
    let err = mgr
        .create_capture(CreateCaptureRequest {
            source_vm_id: "sandbox-missing-disk".into(),
            capture_name: "cw-snap-missing-disk".into(),
            organization_id: "org-sweep".into(),
            stage: CaptureStageKind::Kept,
            volume_mode: CaptureVolumeMode::StandardVmLiveCheckpoint,
        })
        .await
        .expect_err("create_capture must fail closed when state.raw is missing");
    assert!(
        err.to_string().contains("missing source state disk"),
        "unexpected error: {err}"
    );
    assert!(!snapshot_root.join("cw-snap-missing-disk").exists());
}

#[tokio::test]
async fn post_launch_rollback_invokes_on_vm_cgroup_destroyed_once_with_failure_status() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let state_root = cfg.state_root.clone();
    let vmm = Arc::new(StandbyLifecycleVmm::new(state_root, cfg.uid_base, false));
    vmm.fail_destroy.store(true, Ordering::Release);
    let mgr = MetalVmManager::new(
        cfg,
        Arc::new(FailingAttachCgroupManager {
            inner: InMemoryCgroupManager::default(),
        }),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&vmm) as Arc<dyn VmmBackend>,
    )
    .unwrap();

    let err = mgr
        .create_vm(sample_create_req(
            "sandbox-rollback-once",
            LaunchMode::ColdBoot,
            Vec::new(),
        ))
        .await
        .expect_err("cgroup attach failure must roll back create_vm");
    assert!(err.to_string().contains("simulated cgroup attach failure"));

    assert_eq!(
        vmm.cgroup_destroyed_calls(),
        vec![("sandbox-rollback-once".to_owned(), false)],
        "post-launch rollback must report teardown_clean=false once without a second Drop call"
    );
    assert_eq!(
        vmm.warm_uid_pool.quarantined_count(),
        1,
        "failed post-launch VMM destroy must quarantine the standby UID slot"
    );
}
