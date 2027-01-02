#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Integration tests proving D4 async teardown behavior, non-blocking concurrent
//! create/claim paths, exact resource accounting, and UID quarantine on cgroup
//! failure (#8841).

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use codewire_metal_worker::cgroup::{
    CgroupHandle, CgroupManager, DEFAULT_CPU_PERIOD_US, DEFAULT_VMM_PIDS_MAX,
    cgroup_memory_max_bytes,
};
use codewire_metal_worker::ch_api::MigrationTransportUrl;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::migration::INITIAL_MIGRATION_EPOCH;
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::overlay::derive_tenant_vni;
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmResources};
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::{
    InProcessVmmBackend, MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec,
};
use tokio::sync::Notify;

struct SlowDestroyVmmBackend {
    inner: InProcessVmmBackend,
    destroy_gate: Arc<Notify>,
    destroy_started: Arc<AtomicBool>,
    destroy_calls: Arc<AtomicUsize>,
}

#[async_trait]
impl VmmBackend for SlowDestroyVmmBackend {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        self.inner.launch(spec).await
    }

    async fn pause(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.inner.pause(vm_id, handle).await
    }

    async fn resume(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.inner.resume(vm_id, handle).await
    }

    async fn snapshot(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        destination_dir: &Path,
    ) -> Result<(), WorkerError> {
        self.inner.snapshot(vm_id, handle, destination_dir).await
    }

    async fn receive_migration(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        destination_url: &MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        self.inner
            .receive_migration(vm_id, handle, destination_url)
            .await
    }

    async fn send_migration(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        destination_url: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        self.inner
            .send_migration(vm_id, handle, destination_url)
            .await
    }

    async fn stop(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.inner.stop(vm_id, handle).await
    }

    async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        let release = self.destroy_gate.notified();
        tokio::pin!(release);
        release.as_mut().enable();
        self.destroy_calls.fetch_add(1, Ordering::AcqRel);
        self.destroy_started.store(true, Ordering::Release);
        release.await;
        self.inner.destroy(vm_id, handle).await
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        self.inner.verify_pagemap()
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        false
    }
}

struct ToggleFailCgroupManager {
    root: PathBuf,
    fail_destroy: AtomicBool,
}

impl CgroupManager for ToggleFailCgroupManager {
    fn create(&self, vm_id: &str, resources: VmResources) -> Result<CgroupHandle, WorkerError> {
        Ok(CgroupHandle {
            path: self.root.join(vm_id),
            cpu_quota_us: u64::from(resources.vcpus) * DEFAULT_CPU_PERIOD_US,
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            memory_max_bytes: cgroup_memory_max_bytes(resources.memory_mib),
            pids_max: DEFAULT_VMM_PIDS_MAX,
        })
    }

    fn update(
        &self,
        handle: &CgroupHandle,
        resources: VmResources,
    ) -> Result<CgroupHandle, WorkerError> {
        Ok(CgroupHandle {
            path: handle.path.clone(),
            cpu_quota_us: u64::from(resources.vcpus) * DEFAULT_CPU_PERIOD_US,
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            memory_max_bytes: cgroup_memory_max_bytes(resources.memory_mib),
            pids_max: handle.pids_max,
        })
    }

    fn attach_pid(&self, _handle: &CgroupHandle, _pid: u32) -> Result<(), WorkerError> {
        Ok(())
    }

    fn destroy(&self, _handle: &CgroupHandle) -> Result<(), WorkerError> {
        if self.fail_destroy.load(Ordering::Acquire) {
            return Err(WorkerError::Cgroup(
                "simulated cgroup teardown failure".into(),
            ));
        }
        Ok(())
    }
}

fn test_config(root: &Path) -> WorkerConfig {
    WorkerConfig {
        node_name: "metal-d4-test".into(),
        state_root: root.join("state"),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: root.join("snapshots"),
        uid_base: DEFAULT_UID_BASE,
        max_vms: 4,
        total_vcpus: 8,
        total_memory_mib: 16_384,
    }
}

fn sample_req(vm_id: &str, ip_last: u8) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-d4".to_owned(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: format!("daemon-tok-{vm_id}"),
        egress_token: format!("egress-tok-{vm_id}"),
        sandbox_api_token: None,
        image_digest: Some("sha256:abcdef0123456789".into()),
        image_ref: None,
        virtual_ip: Some(Ipv4Addr::new(100, 96, 1, ip_last)),
        tenant_vni: Some(derive_tenant_vni("org-d4")),
        migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
        dedicated_cpu: false,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: Default::default(),
    }
}

#[tokio::test]
async fn destroy_vm_async_does_not_stall_concurrent_create_and_reclaims_all_resources() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let gate = Arc::new(Notify::new());
    let started = Arc::new(AtomicBool::new(false));
    let destroy_calls = Arc::new(AtomicUsize::new(0));
    let vmm = Arc::new(SlowDestroyVmmBackend {
        inner: InProcessVmmBackend::new(),
        destroy_gate: Arc::clone(&gate),
        destroy_started: Arc::clone(&started),
        destroy_calls: Arc::clone(&destroy_calls),
    });
    let cgroups = Arc::new(ToggleFailCgroupManager {
        root: dir.path().join("cgroups"),
        fail_destroy: AtomicBool::new(false),
    });
    let netns = Arc::new(InMemoryNetnsManager::default());

    let manager =
        Arc::new(MetalVmManager::new(cfg.clone(), cgroups, netns, vmm).expect("init manager"));
    let baseline_cap = manager.capacity();

    let vm1 = manager
        .create_vm(sample_req("vm-async-1", 10))
        .await
        .unwrap();
    let vm1_dir = cfg.state_root.join("vms").join("vm-async-1");
    assert!(vm1_dir.exists());

    // Async destroy returns without waiting for VmmBackend::destroy, which is
    // still blocked on `gate` until we explicitly release it below.
    let queued = tokio::time::timeout(
        Duration::from_secs(5),
        manager.destroy_vm_async("vm-async-1"),
    )
    .await
    .expect("destroy_vm_async must not block on slow VMM close(vm_fd)")
    .unwrap();
    assert!(queued);
    // VM is immediately removed from shard inventory.
    assert!(manager.get_vm("vm-async-1").is_err());

    // Concurrent create proceeds without stalling on vm-async-1 teardown
    // (whose VMM destroy is still blocked on `gate`) and gets a distinct UID
    // because vm-async-1's UID is still held until cgroup teardown.
    let vm2 = tokio::time::timeout(
        Duration::from_secs(5),
        manager.create_vm(sample_req("vm-async-2", 11)),
    )
    .await
    .expect("concurrent create_vm must not stall on slow VMM teardown")
    .unwrap();
    assert_ne!(vm2.uid, vm1.uid);

    // Unblock slow VMM destroy and drain the async teardown queue.
    let wait_start = Instant::now();
    while !started.load(Ordering::Acquire) && wait_start.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(started.load(Ordering::Acquire));
    gate.notify_waiters();
    manager.drain_teardown_queue().await;

    assert_eq!(destroy_calls.load(Ordering::Acquire), 1);
    assert!(
        !vm1_dir.exists(),
        "vm-async-1 state dir must be removed with zero leaks"
    );
    let cap = manager.capacity();
    assert_eq!(cap.active_vms, 1);
    assert_eq!(cap.used_vcpus, 2);
    assert!(cap.used_memory_mib > baseline_cap.used_memory_mib);

    // Destroy vm2 and verify exact zero-leak accounting.
    let queued2 = tokio::time::timeout(
        Duration::from_secs(5),
        manager.destroy_vm_async("vm-async-2"),
    )
    .await
    .expect("second destroy_vm_async must not block on slow VMM close(vm_fd)")
    .unwrap();
    assert!(queued2);
    let wait_second = Instant::now();
    while destroy_calls.load(Ordering::Acquire) < 2
        && wait_second.elapsed() < Duration::from_secs(10)
    {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(destroy_calls.load(Ordering::Acquire), 2);
    gate.notify_waiters();
    manager.drain_teardown_queue().await;

    let cap_after = manager.capacity();
    assert_eq!(cap_after.active_vms, baseline_cap.active_vms);
    assert_eq!(cap_after.used_vcpus, baseline_cap.used_vcpus);
    assert_eq!(cap_after.used_memory_mib, baseline_cap.used_memory_mib);
    assert_eq!(manager.quarantined_uid_count(), 0);
    assert!(!cfg.state_root.join("vms").join("vm-async-2").exists());
}

#[tokio::test]
async fn destroy_vm_async_quarantines_uid_on_cgroup_failure_without_leaking_capacity() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let cgroups = Arc::new(ToggleFailCgroupManager {
        root: dir.path().join("cgroups"),
        fail_destroy: AtomicBool::new(true),
    });
    let netns = Arc::new(InMemoryNetnsManager::default());
    let vmm = Arc::new(InProcessVmmBackend::new());

    let manager = Arc::new(MetalVmManager::new(cfg, cgroups, netns, vmm).expect("init manager"));
    let baseline_cap = manager.capacity();
    let _vm = manager
        .create_vm(sample_req("vm-quar-async", 20))
        .await
        .unwrap();
    assert!(manager.destroy_vm_async("vm-quar-async").await.unwrap());
    manager.drain_teardown_queue().await;

    assert_eq!(
        manager.quarantined_uid_count(),
        1,
        "failed cgroup teardown in async destroy must quarantine UID slot"
    );
    let cap = manager.capacity();
    assert_eq!(cap.active_vms, baseline_cap.active_vms);
    assert_eq!(cap.used_vcpus, baseline_cap.used_vcpus);
    assert_eq!(cap.used_memory_mib, baseline_cap.used_memory_mib);
}

struct GateCgroupManager {
    root: PathBuf,
    block_first_destroy: AtomicBool,
    destroy_entered: Arc<std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
    destroy_release: Arc<std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
}

impl CgroupManager for GateCgroupManager {
    fn create(&self, vm_id: &str, resources: VmResources) -> Result<CgroupHandle, WorkerError> {
        Ok(CgroupHandle {
            path: self.root.join(vm_id),
            cpu_quota_us: u64::from(resources.vcpus) * DEFAULT_CPU_PERIOD_US,
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            memory_max_bytes: cgroup_memory_max_bytes(resources.memory_mib),
            pids_max: DEFAULT_VMM_PIDS_MAX,
        })
    }

    fn update(
        &self,
        handle: &CgroupHandle,
        resources: VmResources,
    ) -> Result<CgroupHandle, WorkerError> {
        Ok(CgroupHandle {
            path: handle.path.clone(),
            cpu_quota_us: u64::from(resources.vcpus) * DEFAULT_CPU_PERIOD_US,
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            memory_max_bytes: cgroup_memory_max_bytes(resources.memory_mib),
            pids_max: handle.pids_max,
        })
    }

    fn attach_pid(&self, _handle: &CgroupHandle, _pid: u32) -> Result<(), WorkerError> {
        Ok(())
    }

    fn destroy(&self, _handle: &CgroupHandle) -> Result<(), WorkerError> {
        if self.block_first_destroy.swap(false, Ordering::AcqRel) {
            if let Some(tx) = self.destroy_entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.destroy_release.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn destroy_vm_async_does_not_double_detach_recreated_same_vm_id_volume_lock() {
    use codewire_metal_worker::types::VmVolumeAttachment;

    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let cgroups = Arc::new(GateCgroupManager {
        root: dir.path().join("cgroups"),
        block_first_destroy: AtomicBool::new(true),
        destroy_entered: Arc::new(std::sync::Mutex::new(Some(entered_tx))),
        destroy_release: Arc::new(std::sync::Mutex::new(Some(release_rx))),
    });
    let netns = Arc::new(InMemoryNetnsManager::default());
    let vmm = Arc::new(InProcessVmmBackend::new());
    let manager = Arc::new(MetalVmManager::new(cfg, cgroups, netns, vmm).expect("init manager"));

    let vol_attach = || VmVolumeAttachment {
        volume_id: "vol-p1-single-detach".to_owned(),
        size_gib: 1,
        mount_path: "/mnt/data".to_owned(),
        serial: "CWVOL0".to_owned(),
        read_only: false,
    };

    // 1. Create `vm-recreate` with persistent volume attached.
    let mut req1 = sample_req("vm-recreate", 30);
    req1.volumes = vec![vol_attach()];
    manager.create_vm(req1).await.expect("create initial vm");
    assert_eq!(
        manager
            .get_volume("vol-p1-single-detach")
            .unwrap()
            .attached_vm_id
            .as_deref(),
        Some("vm-recreate")
    );

    // 2. destroy_vm_async detaches the volume synchronously before returning,
    //    while async cgroup cleanup is parked in `teardown_queue`.
    assert!(manager.destroy_vm_async("vm-recreate").await.unwrap());
    assert_eq!(
        manager
            .get_volume("vol-p1-single-detach")
            .unwrap()
            .attached_vm_id,
        None,
        "volume must be detached synchronously before destroy_vm_async returns"
    );

    // Wait until the background teardown task is paused in cgroup.destroy().
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("async cgroup destroy must start")
        .expect("entered_tx must fire");

    // 3. Immediately recreate a NEW VM with the exact same vm_id and volume
    //    while the previous VM's async teardown closure is still in flight.
    let mut req2 = sample_req("vm-recreate", 31);
    req2.volumes = vec![vol_attach()];
    manager
        .create_vm(req2)
        .await
        .expect("recreating same vm_id with volume must succeed");
    assert_eq!(
        manager
            .get_volume("vol-p1-single-detach")
            .unwrap()
            .attached_vm_id
            .as_deref(),
        Some("vm-recreate")
    );

    // 4. Release the old VM's async teardown and drain teardown_queue.
    release_tx.send(()).unwrap();
    manager.drain_teardown_queue().await;

    // 5. The newly recreated VM's single-writer VolumeStore lock MUST remain intact.
    assert_eq!(
        manager
            .get_volume("vol-p1-single-detach")
            .unwrap()
            .attached_vm_id
            .as_deref(),
        Some("vm-recreate"),
        "async teardown of previous VM must not double-detach newly recreated same-vm_id volume lock"
    );
    let mut conflict = sample_req("vm-conflict", 32);
    conflict.volumes = vec![vol_attach()];
    let err = manager
        .create_vm(conflict)
        .await
        .expect_err("single-writer lock must still reject conflicting attach");
    assert!(
        matches!(err, WorkerError::Conflict(_)),
        "expected Conflict, got: {err:?}"
    );

    manager.destroy_vm("vm-recreate").await.expect("cleanup");
}

#[tokio::test]
async fn destroy_vm_async_without_volumes_does_not_detach_recreated_same_vm_id_volume_lock() {
    use codewire_metal_worker::types::VmVolumeAttachment;

    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let gate = Arc::new(Notify::new());
    let started = Arc::new(AtomicBool::new(false));
    let destroy_calls = Arc::new(AtomicUsize::new(0));
    let vmm = Arc::new(SlowDestroyVmmBackend {
        inner: InProcessVmmBackend::new(),
        destroy_gate: Arc::clone(&gate),
        destroy_started: Arc::clone(&started),
        destroy_calls: Arc::clone(&destroy_calls),
    });
    let cgroups = Arc::new(ToggleFailCgroupManager {
        root: dir.path().join("cgroups"),
        fail_destroy: AtomicBool::new(false),
    });
    let netns = Arc::new(InMemoryNetnsManager::default());
    let manager = Arc::new(MetalVmManager::new(cfg, cgroups, netns, vmm).expect("init manager"));

    // 1. Create `vm-novol-recreate` with NO volumes, then start async destroy
    //    (its VMM destroy stays paused on `gate`).
    manager
        .create_vm(sample_req("vm-novol-recreate", 35))
        .await
        .unwrap();
    assert!(manager.destroy_vm_async("vm-novol-recreate").await.unwrap());
    let wait_start = Instant::now();
    while !started.load(Ordering::Acquire) && wait_start.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(started.load(Ordering::Acquire));

    // 2. Recreate the SAME vm_id WITH a persistent volume while old async
    //    destroy is still running.
    let mut req2 = sample_req("vm-novol-recreate", 36);
    req2.volumes = vec![VmVolumeAttachment {
        volume_id: "vol-p1-novol-recreate".to_owned(),
        size_gib: 1,
        mount_path: "/mnt/data".to_owned(),
        serial: "CWVOL0".to_owned(),
        read_only: false,
    }];
    manager
        .create_vm(req2)
        .await
        .expect("recreate same vm_id with volume");

    // 3. Complete old VM's async VMM teardown; new VM's volume lock must survive.
    gate.notify_waiters();
    manager.drain_teardown_queue().await;

    assert_eq!(
        manager
            .get_volume("vol-p1-novol-recreate")
            .unwrap()
            .attached_vm_id
            .as_deref(),
        Some("vm-novol-recreate"),
        "async teardown of a volume-less VM must not strip a recreated same-vm_id VM's volume lock"
    );
}
