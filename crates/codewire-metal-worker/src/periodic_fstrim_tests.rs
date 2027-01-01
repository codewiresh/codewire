use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;

use crate::cgroup::InMemoryCgroupManager;
use crate::ch_api::VmCounters;
use crate::error::WorkerError;
use crate::manager::{MetalVmManager, ShardSlot, WorkerConfig};
use crate::netns::InMemoryNetnsManager;
use crate::nvme_evictor::{FsSpaceProbe, FsSpaceStats, NvmeEvictorConfig, NvmePressureEvictor};
use crate::types::{CreateVmRequest, LaunchMode, VmResources};
use crate::vmm::{
    InProcessVmmBackend, MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec,
};

use super::*;

type DiskPathHook = Box<dyn Fn(&str) + Send + Sync>;

struct TrimTrackingVmm {
    inner: InProcessVmmBackend,
    trimmed: Arc<Mutex<Vec<(String, Duration)>>>,
    write_bytes_by_vm: Arc<Mutex<HashMap<String, u64>>>,
    fail_vms: Arc<Mutex<Vec<String>>>,
    disk_paths_by_vm: Arc<Mutex<HashMap<String, std::path::PathBuf>>>,
    on_writable_disk_path: Arc<Mutex<Option<DiskPathHook>>>,
}

impl TrimTrackingVmm {
    fn new() -> Self {
        Self {
            inner: InProcessVmmBackend::new(),
            trimmed: Arc::new(Mutex::new(Vec::new())),
            write_bytes_by_vm: Arc::new(Mutex::new(HashMap::new())),
            fail_vms: Arc::new(Mutex::new(Vec::new())),
            disk_paths_by_vm: Arc::new(Mutex::new(HashMap::new())),
            on_writable_disk_path: Arc::new(Mutex::new(None)),
        }
    }

    fn set_write_bytes(&self, vm_id: &str, bytes: u64) {
        self.write_bytes_by_vm
            .lock()
            .unwrap()
            .insert(vm_id.to_owned(), bytes);
    }

    fn set_fail(&self, vm_id: &str) {
        self.fail_vms.lock().unwrap().push(vm_id.to_owned());
    }

    fn set_disk_path(&self, vm_id: &str, path: std::path::PathBuf) {
        self.disk_paths_by_vm
            .lock()
            .unwrap()
            .insert(vm_id.to_owned(), path);
    }

    fn set_on_writable_disk_path<F: Fn(&str) + Send + Sync + 'static>(&self, hook: F) {
        *self.on_writable_disk_path.lock().unwrap() = Some(Box::new(hook));
    }

    fn trimmed_ids(&self) -> Vec<String> {
        self.trimmed
            .lock()
            .unwrap()
            .iter()
            .map(|(id, _)| id.clone())
            .collect()
    }
}

#[async_trait]
impl VmmBackend for TrimTrackingVmm {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        self.inner.launch(spec).await
    }

    async fn pause(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.inner.pause(vm_id, handle).await
    }

    async fn resume(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.inner.resume(vm_id, handle).await
    }

    async fn trim_guest_filesystems(
        &self,
        vm_id: &str,
        budget: Duration,
    ) -> Result<(), WorkerError> {
        self.trimmed
            .lock()
            .unwrap()
            .push((vm_id.to_owned(), budget));
        if self.fail_vms.lock().unwrap().iter().any(|id| id == vm_id) {
            return Err(WorkerError::Vmm("simulated guest trim failure".into()));
        }
        Ok(())
    }

    async fn counters(&self, vm_id: &str, _handle: &VmmHandle) -> Result<VmCounters, WorkerError> {
        let write_bytes = self
            .write_bytes_by_vm
            .lock()
            .unwrap()
            .get(vm_id)
            .copied()
            .unwrap_or(0);
        Ok(VmCounters {
            block_write_bytes: write_bytes,
            ..VmCounters::default()
        })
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
        receiver_url: &crate::ch_api::MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        self.inner
            .receive_migration(vm_id, handle, receiver_url)
            .await
    }

    async fn send_migration(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        destination_url: &crate::ch_api::MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        self.inner
            .send_migration(vm_id, handle, destination_url)
            .await
    }

    async fn stop(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.inner.stop(vm_id, handle).await
    }

    async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.inner.destroy(vm_id, handle).await
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        self.inner.verify_pagemap()
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        self.inner.requires_existing_artifact_paths()
    }

    fn uses_stream_transport(&self) -> bool {
        self.inner.uses_stream_transport()
    }

    fn writable_disk_path(&self, vm_id: &str) -> Option<std::path::PathBuf> {
        if let Some(hook) = self.on_writable_disk_path.lock().unwrap().as_ref() {
            hook(vm_id);
        }
        self.disk_paths_by_vm.lock().unwrap().get(vm_id).cloned()
    }
}

struct FixedProbe(FsSpaceStats);

impl FsSpaceProbe for FixedProbe {
    fn probe(&self, _path: &Path) -> Result<FsSpaceStats, WorkerError> {
        Ok(self.0)
    }

    fn dev_id(&self, _path: &Path) -> Option<u64> {
        Some(1)
    }
}

fn make_manager(
    dir: &Path,
    vmm: Arc<TrimTrackingVmm>,
    nvme_stats: Option<FsSpaceStats>,
) -> MetalVmManager {
    std::fs::write(dir.join("vmlinux"), b"fake-kernel").unwrap();
    let config = WorkerConfig {
        node_name: "metal-node-fstrim".into(),
        state_root: dir.join("state"),
        kernel_path: dir.join("vmlinux"),
        snapshot_root: dir.join("snapshots"),
        total_vcpus: 64,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: 100_000,
    };
    let mut mgr = MetalVmManager::new(
        config,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm,
    )
    .expect("create manager");
    if let Some(stats) = nvme_stats {
        let evictor = Arc::new(NvmePressureEvictor::with_probe(
            NvmeEvictorConfig::default(),
            vec![dir.join("state")],
            Arc::new(FixedProbe(stats)),
            mgr.nvme_evictor_metrics(),
        ));
        mgr = mgr.with_nvme_evictor(evictor);
    }
    mgr
}

fn create_req(vm_id: &str) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-fstrim".into(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2_048,
            disk_gib: 32,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "d".repeat(48),
        egress_token: "e".repeat(48),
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
    }
}

fn age_vm_by(mgr: &MetalVmManager, vm_id: &str, age: time::Duration) {
    let mut shard = mgr.shard_for(vm_id).lock().unwrap();
    if let Some(ShardSlot::Ready(vm)) = shard.get_mut(vm_id) {
        vm.record.created_at = OffsetDateTime::now_utc() - age;
    }
}

#[test]
fn config_from_raw_parses_and_clamps_bounds() {
    let defaults = PeriodicFstrimConfig::from_raw(None, None, None, None, None, None);
    assert!(defaults.enabled);
    assert_eq!(
        defaults.poll_interval,
        Duration::from_secs(DEFAULT_PERIODIC_FSTRIM_INTERVAL_SECS)
    );
    assert_eq!(
        defaults.per_vm_cooldown,
        Duration::from_secs(DEFAULT_PERIODIC_FSTRIM_COOLDOWN_SECS)
    );
    assert_eq!(
        defaults.min_vm_age,
        Duration::from_secs(DEFAULT_PERIODIC_FSTRIM_MIN_VM_AGE_SECS)
    );
    assert_eq!(
        defaults.budget,
        Duration::from_millis(DEFAULT_PERIODIC_FSTRIM_BUDGET_MS)
    );
    assert_eq!(
        defaults.max_vms_per_tick,
        DEFAULT_PERIODIC_FSTRIM_MAX_VMS_PER_TICK
    );

    let clamped = PeriodicFstrimConfig::from_raw(
        Some("false"),
        Some("5"),
        Some("10"),
        Some("0"),
        Some("999999"),
        Some("999"),
    );
    assert!(!clamped.enabled);
    assert_eq!(clamped.poll_interval, Duration::from_secs(30));
    assert_eq!(clamped.per_vm_cooldown, Duration::from_secs(60));
    assert_eq!(clamped.min_vm_age, Duration::from_secs(0));
    assert_eq!(clamped.budget, Duration::from_millis(10_000));
    assert_eq!(clamped.max_vms_per_tick, 16);
}

#[test]
fn is_disk_io_busy_detects_high_write_throughput_and_allows_idle() {
    let t0 = Instant::now();
    let t1 = t0 + Duration::from_secs(10);
    // No prior sample or zero elapsed -> treated as busy (fail-closed until baseline exists).
    assert!(is_disk_io_busy(None, t0, 500_000_000, 1024 * 1024));
    assert!(is_disk_io_busy(Some((t0, 0)), t0, 0, 1024 * 1024));
    // 5 MiB over 10s = 512 KiB/s <= 1 MiB/s -> idle.
    assert!(!is_disk_io_busy(
        Some((t0, 1_000_000)),
        t1,
        1_000_000 + 5 * 1024 * 1024,
        1024 * 1024
    ));
    // 20 MiB over 10s = 2 MiB/s > 1 MiB/s -> busy.
    assert!(is_disk_io_busy(
        Some((t0, 1_000_000)),
        t1,
        1_000_000 + 20 * 1024 * 1024,
        1024 * 1024
    ));
}

fn seed_io_sample(mgr: &MetalVmManager, vm_id: &str, age: Duration, bytes: u64) {
    let mut shard = mgr.shard_for(vm_id).lock().unwrap();
    if let Some(ShardSlot::Ready(vm)) = shard.get_mut(vm_id) {
        vm.last_fstrim_io_sample = Some((Instant::now() - age, bytes));
    }
}

#[tokio::test]
async fn periodic_fstrim_respects_age_cooldown_busy_io_and_batch_cap() {
    let dir = tempfile::tempdir().unwrap();
    let vmm = Arc::new(TrimTrackingVmm::new());
    let mgr = make_manager(dir.path(), Arc::clone(&vmm), None);

    mgr.create_vm(create_req("vm-young")).await.unwrap();
    mgr.create_vm(create_req("vm-idle-1")).await.unwrap();
    mgr.create_vm(create_req("vm-idle-2")).await.unwrap();
    mgr.create_vm(create_req("vm-busy")).await.unwrap();
    mgr.create_vm(create_req("vm-fail")).await.unwrap();

    // Only age the 4 long-running VMs past min_vm_age (10m).
    for id in ["vm-idle-1", "vm-idle-2", "vm-busy", "vm-fail"] {
        age_vm_by(&mgr, id, time::Duration::minutes(20));
    }

    // Seed a prior I/O sample ONLY on vm-busy so it appears actively writing > 1 MiB/s.
    // vm-idle-1, vm-idle-2, and vm-fail have prev_sample == None on pass 1.
    seed_io_sample(&mgr, "vm-busy", Duration::from_secs(5), 0);
    vmm.set_write_bytes("vm-busy", 50 * 1024 * 1024); // 10 MiB/s -> busy
    vmm.set_fail("vm-fail");

    let cfg = PeriodicFstrimConfig {
        enabled: true,
        poll_interval: Duration::from_secs(60),
        per_vm_cooldown: Duration::from_secs(1800),
        min_vm_age: Duration::from_secs(600),
        budget: Duration::from_millis(1500),
        max_vms_per_tick: 4,
        max_busy_write_bytes_per_sec: 1024 * 1024,
    };

    // Pass 1: VMs with prev_sample == None must NOT be trimmed; they only
    // record their baseline I/O sample. vm-busy is skipped as busy.
    let report1 = mgr.run_periodic_fstrim_once(&cfg).await;
    assert_eq!(report1.candidates_considered, 4);
    assert_eq!(report1.trimmed_vms, 0);
    assert_eq!(report1.skipped_busy_vms, 1);
    assert_eq!(report1.failed_vms, 0);
    assert!(vmm.trimmed_ids().is_empty());

    // Advance elapsed time slightly so baseline samples have non-zero elapsed.
    tokio::time::sleep(Duration::from_millis(5)).await;
    // Keep vm-busy writing fast on pass 2 too.
    vmm.set_write_bytes("vm-busy", 150 * 1024 * 1024);

    // Pass 2: now vm-idle-1, vm-idle-2, and vm-fail have idle baselines -> trimmed/failed.
    let report2 = mgr.run_periodic_fstrim_once(&cfg).await;
    assert_eq!(report2.candidates_considered, 4);
    assert_eq!(report2.trimmed_vms, 2);
    assert_eq!(report2.skipped_busy_vms, 1);
    assert_eq!(report2.failed_vms, 1);

    let trimmed = vmm.trimmed_ids();
    assert!(!trimmed.contains(&"vm-young".to_owned()));
    assert!(!trimmed.contains(&"vm-busy".to_owned()));
    assert!(trimmed.contains(&"vm-idle-1".to_owned()));
    assert!(trimmed.contains(&"vm-idle-2".to_owned()));
    assert!(trimmed.contains(&"vm-fail".to_owned()));

    // Pass 3: vm-idle-1, vm-idle-2, vm-fail are on cooldown;
    // vm-busy is now idle (write_bytes unchanged) -> gets trimmed now!
    tokio::time::sleep(Duration::from_millis(5)).await;
    let report3 = mgr.run_periodic_fstrim_once(&cfg).await;
    assert_eq!(report3.candidates_considered, 1);
    assert_eq!(report3.trimmed_vms, 1);
    assert!(vmm.trimmed_ids().contains(&"vm-busy".to_owned()));

    // Prometheus exposition includes periodic fstrim counters.
    let prom = mgr.render_metrics().unwrap();
    assert!(prom.contains("metal_worker_periodic_fstrim_runs_total{result=\"ok\"} 3"));
    assert!(prom.contains("metal_worker_periodic_fstrim_runs_total{result=\"skipped_busy\"} 2"));
    assert!(prom.contains("metal_worker_periodic_fstrim_runs_total{result=\"error\"} 1"));
}

#[tokio::test]
async fn periodic_fstrim_busy_vms_do_not_starve_idle_vms_beyond_batch_cap() {
    let dir = tempfile::tempdir().unwrap();
    let vmm = Arc::new(TrimTrackingVmm::new());
    let mgr = make_manager(dir.path(), Arc::clone(&vmm), None);

    // Create 4 busy VMs with large allocated disks so they sort BEFORE the 2
    // smaller idle VMs (tie-breaking on largest allocated_disk_bytes).
    for i in 1..=4 {
        let id = format!("vm-busy-{i}");
        mgr.create_vm(create_req(&id)).await.unwrap();
        age_vm_by(&mgr, &id, time::Duration::minutes(20));
        seed_io_sample(&mgr, &id, Duration::from_secs(5), 0);
        vmm.set_write_bytes(&id, 50 * 1024 * 1024); // 10 MiB/s -> busy
        let disk = dir.path().join(format!("{id}.raw"));
        std::fs::write(&disk, vec![0xABu8; 64 * 1024]).unwrap();
        vmm.set_disk_path(&id, disk);
    }
    for i in 1..=2 {
        let id = format!("vm-idle-{i}");
        mgr.create_vm(create_req(&id)).await.unwrap();
        age_vm_by(&mgr, &id, time::Duration::minutes(20));
        seed_io_sample(&mgr, &id, Duration::from_secs(5), 1024);
        vmm.set_write_bytes(&id, 1024); // 0 B/s -> idle
        let disk = dir.path().join(format!("{id}.raw"));
        std::fs::write(&disk, vec![0xCDu8; 4 * 1024]).unwrap();
        vmm.set_disk_path(&id, disk);
    }

    let cfg = PeriodicFstrimConfig {
        enabled: true,
        poll_interval: Duration::from_secs(60),
        per_vm_cooldown: Duration::from_secs(1800),
        min_vm_age: Duration::from_secs(600),
        budget: Duration::from_millis(1500),
        max_vms_per_tick: 4,
        max_busy_write_bytes_per_sec: 1024 * 1024,
    };

    let report = mgr.run_periodic_fstrim_once(&cfg).await;
    assert_eq!(report.candidates_considered, 6);
    assert_eq!(report.skipped_busy_vms, 4);
    assert_eq!(report.trimmed_vms, 2);

    let trimmed = vmm.trimmed_ids();
    assert!(trimmed.contains(&"vm-idle-1".to_owned()));
    assert!(trimmed.contains(&"vm-idle-2".to_owned()));
    for i in 1..=4 {
        assert!(!trimmed.contains(&format!("vm-busy-{i}")));
    }
}

#[tokio::test]
async fn periodic_fstrim_resolves_disk_paths_outside_shard_mutex() {
    let dir = tempfile::tempdir().unwrap();
    let vmm = Arc::new(TrimTrackingVmm::new());
    let mgr = Arc::new(make_manager(dir.path(), Arc::clone(&vmm), None));

    mgr.create_vm(create_req("vm-lock-check")).await.unwrap();
    age_vm_by(&mgr, "vm-lock-check", time::Duration::minutes(20));
    seed_io_sample(&mgr, "vm-lock-check", Duration::from_secs(5), 0);
    let disk = dir.path().join("vm-lock-check.raw");
    std::fs::write(&disk, vec![0xEFu8; 8 * 1024]).unwrap();
    vmm.set_disk_path("vm-lock-check", disk);

    let probe_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let probe_calls_hook = Arc::clone(&probe_calls);
    let mgr_for_hook = Arc::clone(&mgr);
    vmm.set_on_writable_disk_path(move |vm_id| {
        probe_calls_hook.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        // Must succeed without blocking: no shard std::sync::Mutex may be held
        // during synchronous filesystem path/metadata probing.
        let shard = mgr_for_hook.shard_for(vm_id);
        let guard = shard
            .try_lock()
            .expect("writable_disk_path must run outside the shard std::sync::Mutex");
        drop(guard);
    });

    let cfg = PeriodicFstrimConfig {
        enabled: true,
        poll_interval: Duration::from_secs(60),
        per_vm_cooldown: Duration::from_secs(1800),
        min_vm_age: Duration::from_secs(600),
        budget: Duration::from_millis(1500),
        max_vms_per_tick: 4,
        max_busy_write_bytes_per_sec: 1024 * 1024,
    };

    let report = mgr.run_periodic_fstrim_once(&cfg).await;
    assert_eq!(report.trimmed_vms, 1);
    assert!(
        probe_calls.load(std::sync::atomic::Ordering::Acquire) >= 1,
        "writable_disk_path hook must have been invoked"
    );
}
