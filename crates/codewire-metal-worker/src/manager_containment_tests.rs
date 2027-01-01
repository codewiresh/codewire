//! Regression tests for host-side VM telemetry polling under VM turnover,
//! incarnation changes, exited VMMs with retained handles, and genuine live VM
//! errors (#8791).

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use tempfile::TempDir;
use tokio::sync::Notify;

use crate::cgroup::{
    CgroupHandle, CgroupManager, CgroupVmStats, DEFAULT_CPU_PERIOD_US, DEFAULT_VMM_PIDS_MAX,
    cgroup_memory_max_bytes,
};
use crate::ch_api::{MigrationTransportUrl, VmCounters};
use crate::error::WorkerError;
use crate::manager::{MetalVmManager, WorkerConfig};
use crate::netns::InMemoryNetnsManager;
use crate::telemetry::{TELEMETRY_POLLS_METRIC, VM_TRACKED_COUNT_METRIC};
use crate::types::{CreateVmRequest, LaunchMode, VmResources};
use crate::vmm::{
    CloudHypervisorArgs, MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec,
};

/// Configurable cgroup manager that optionally injects `read_stats` errors
/// per VM directory and tracks destroyed cgroups so post-delete reads fail
/// just like Linux cgroup v2 `ENOENT`.
#[derive(Default)]
struct ControlledCgroupManager {
    live_dirs: Mutex<HashSet<std::path::PathBuf>>,
    fail_paths: Mutex<HashSet<std::path::PathBuf>>,
}

impl ControlledCgroupManager {
    fn path_for_vm(vm_id: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(format!("/sys/fs/cgroup/test/vm-{vm_id}"))
    }

    fn fail_reads_for_vm(&self, vm_id: &str) {
        self.fail_paths
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(Self::path_for_vm(vm_id));
    }
}

impl CgroupManager for ControlledCgroupManager {
    fn create(&self, vm_id: &str, resources: VmResources) -> Result<CgroupHandle, WorkerError> {
        let path = Self::path_for_vm(vm_id);
        self.live_dirs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(path.clone());
        Ok(CgroupHandle {
            path,
            cpu_quota_us: u64::from(resources.vcpus).saturating_mul(DEFAULT_CPU_PERIOD_US),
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
            cpu_quota_us: u64::from(resources.vcpus).saturating_mul(DEFAULT_CPU_PERIOD_US),
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            memory_max_bytes: cgroup_memory_max_bytes(resources.memory_mib),
            pids_max: handle.pids_max,
        })
    }

    fn read_stats(&self, handle: &CgroupHandle) -> Result<CgroupVmStats, WorkerError> {
        if self
            .fail_paths
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&handle.path)
        {
            return Err(WorkerError::Cgroup(format!(
                "cgroup directory {} does not exist",
                handle.path.display()
            )));
        }
        if !self
            .live_dirs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&handle.path)
        {
            return Err(WorkerError::Cgroup(format!(
                "cgroup directory {} does not exist",
                handle.path.display()
            )));
        }
        Ok(CgroupVmStats::default())
    }

    fn attach_pid(&self, _handle: &CgroupHandle, _pid: u32) -> Result<(), WorkerError> {
        Ok(())
    }

    fn destroy(&self, handle: &CgroupHandle) -> Result<(), WorkerError> {
        self.live_dirs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&handle.path);
        Ok(())
    }
}

struct CounterGate {
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

/// Configurable VMM backend for deterministic telemetry race and VMM-exit tests.
struct TelemetryTestVmmBackend {
    next_pid: AtomicU32,
    last_pid_by_vm: Mutex<HashMap<String, u32>>,
    counters_by_pid: Mutex<HashMap<u32, Result<VmCounters, String>>>,
    exited_pids: Mutex<HashSet<u32>>,
    exit_during_counters_pid: Mutex<Option<u32>>,
    gates_by_vm: Mutex<HashMap<String, CounterGate>>,
    counters_calls: AtomicU32,
    fail_all_counters: AtomicBool,
    warm_hints: Mutex<Vec<crate::types::WarmPoolSlotHint>>,
}

impl TelemetryTestVmmBackend {
    fn new() -> Self {
        Self {
            next_pid: AtomicU32::new(20_000),
            last_pid_by_vm: Mutex::new(HashMap::new()),
            counters_by_pid: Mutex::new(HashMap::new()),
            exited_pids: Mutex::new(HashSet::new()),
            exit_during_counters_pid: Mutex::new(None),
            gates_by_vm: Mutex::new(HashMap::new()),
            counters_calls: AtomicU32::new(0),
            fail_all_counters: AtomicBool::new(false),
            warm_hints: Mutex::new(Vec::new()),
        }
    }

    fn set_warm_hints(&self, hints: Vec<crate::types::WarmPoolSlotHint>) {
        *self
            .warm_hints
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = hints;
    }

    fn last_pid(&self, vm_id: &str) -> u32 {
        *self
            .last_pid_by_vm
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .expect("vm pid recorded on launch")
    }

    fn set_counters_result(&self, pid: u32, result: Result<VmCounters, String>) {
        self.counters_by_pid
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(pid, result);
    }

    fn mark_exited(&self, pid: u32) {
        self.exited_pids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(pid);
    }

    fn mark_exit_during_counters(&self, pid: u32) {
        *self
            .exit_during_counters_pid
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(pid);
    }

    fn install_counter_gate(&self, vm_id: &str) -> (Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        self.gates_by_vm
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                vm_id.to_owned(),
                CounterGate {
                    entered: Arc::clone(&entered),
                    release: Arc::clone(&release),
                },
            );
        (entered, release)
    }

    fn counters_call_count(&self) -> u32 {
        self.counters_calls.load(Ordering::Acquire)
    }
}

#[async_trait]
impl VmmBackend for TelemetryTestVmmBackend {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        let built = CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), spec)?;
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        self.last_pid_by_vm
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(spec.vm_id.clone(), pid);
        Ok(VmmHandle {
            pid,
            api_socket: built.api_socket,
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

    async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    fn scheduler_hints(&self) -> (Vec<crate::types::WarmPoolSlotHint>, Vec<String>) {
        (
            self.warm_hints
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            Vec::new(),
        )
    }

    async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn counters(&self, vm_id: &str, handle: &VmmHandle) -> Result<VmCounters, WorkerError> {
        self.counters_calls.fetch_add(1, Ordering::AcqRel);
        let gate = self
            .gates_by_vm
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        if let Some(gate) = gate {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        if self
            .exit_during_counters_pid
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            == Some(handle.pid)
        {
            self.mark_exited(handle.pid);
            return Err(WorkerError::Vmm(format!(
                "connect {}: Connection refused (os error 111)",
                handle.api_socket.display()
            )));
        }
        if self.fail_all_counters.load(Ordering::Acquire) {
            return Err(WorkerError::Vmm("injected vm.counters failure".into()));
        }
        let configured = self
            .counters_by_pid
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&handle.pid)
            .cloned();
        match configured {
            Some(Ok(c)) => Ok(c),
            Some(Err(msg)) => Err(WorkerError::Vmm(msg)),
            None => Ok(VmCounters::default()),
        }
    }

    fn is_vmm_exited(&self, _vm_id: &str, handle: &VmmHandle) -> bool {
        self.exited_pids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&handle.pid)
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        Ok(true)
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        false
    }

    fn uses_stream_transport(&self) -> bool {
        false
    }
}

fn build_test_manager(
    cgroups: Arc<ControlledCgroupManager>,
    vmm: Arc<TelemetryTestVmmBackend>,
) -> (Arc<MetalVmManager>, TempDir) {
    let dir = TempDir::new().expect("tempdir");
    let config = WorkerConfig {
        node_name: "metal-telemetry-test".into(),
        state_root: dir.path().join("state"),
        kernel_path: dir.path().join("vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: 210_000,
    };
    let manager = Arc::new(
        MetalVmManager::new(
            config,
            cgroups,
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .expect("manager"),
    );
    (manager, dir)
}

fn create_req(vm_id: &str) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-test".to_owned(),
        claim_uid: uuid::Uuid::new_v4().to_string(),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 1024,
            disk_gib: 10,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: format!("cwmv2.daemon.{vm_id}.secret"),
        egress_token: format!("cwmv2.egress.{vm_id}.secret"),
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

fn metric_value(metrics: &str, line_prefix: &str) -> u64 {
    metrics
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix(line_prefix)?;
            rest.trim().parse::<u64>().ok()
        })
        .unwrap_or_else(|| panic!("missing metric {line_prefix:?} in:\n{metrics}"))
}

#[tokio::test]
async fn poll_telemetry_ignores_vm_deleted_mid_counters_call() {
    let cgroups = Arc::new(ControlledCgroupManager::default());
    let vmm = Arc::new(TelemetryTestVmmBackend::new());
    let (manager, _dir) = build_test_manager(Arc::clone(&cgroups), Arc::clone(&vmm));

    manager
        .create_vm(create_req("vm-mid-delete"))
        .await
        .unwrap();
    let pid = vmm.last_pid("vm-mid-delete");
    vmm.set_counters_result(
        pid,
        Err(
            "Cloud Hypervisor API /api/v1/vm.counters returned HTTP 500: channel send error".into(),
        ),
    );
    let (entered, release) = vmm.install_counter_gate("vm-mid-delete");

    let poll_manager = Arc::clone(&manager);
    let poll_task = tokio::spawn(async move { poll_manager.poll_telemetry_once().await });

    entered.notified().await;
    manager.destroy_vm("vm-mid-delete").await.unwrap();
    release.notify_one();

    let snapshots = poll_task.await.unwrap();
    assert!(
        snapshots.is_empty(),
        "deleted VM must not be emitted in telemetry snapshots"
    );
    assert!(
        manager.list_vm_telemetry().is_empty(),
        "deleted VM must not be resurrected in latest_telemetry cache"
    );

    let metrics = manager.render_metrics().unwrap();
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"error\"}} ")
        ),
        0,
        "in-flight deletion during vm.counters must not increment error polls"
    );
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"ok\"}} ")
        ),
        1
    );
    assert_eq!(
        metric_value(&metrics, &format!("{VM_TRACKED_COUNT_METRIC} ")),
        0
    );
}

#[tokio::test]
async fn poll_telemetry_ignores_sibling_vm_deleted_after_target_collection() {
    let cgroups = Arc::new(ControlledCgroupManager::default());
    let vmm = Arc::new(TelemetryTestVmmBackend::new());
    let (manager, _dir) = build_test_manager(Arc::clone(&cgroups), Arc::clone(&vmm));

    manager.create_vm(create_req("vm-turn-a")).await.unwrap();
    manager.create_vm(create_req("vm-turn-b")).await.unwrap();
    let pid_a = vmm.last_pid("vm-turn-a");
    let pid_b = vmm.last_pid("vm-turn-b");

    // Whichever VM is polled first pauses while the OTHER VM is destroyed
    // (removing its cgroup dir and shard slot) so the second target in the
    // pre-collected list hits the post-collection deletion path.
    let (entered_a, release_a) = vmm.install_counter_gate("vm-turn-a");
    let (entered_b, release_b) = vmm.install_counter_gate("vm-turn-b");
    vmm.set_counters_result(
        pid_a,
        Ok(VmCounters {
            net_rx_bytes: 111,
            ..Default::default()
        }),
    );
    vmm.set_counters_result(
        pid_b,
        Ok(VmCounters {
            net_rx_bytes: 222,
            ..Default::default()
        }),
    );

    let poll_manager = Arc::clone(&manager);
    let poll_task = tokio::spawn(async move { poll_manager.poll_telemetry_once().await });

    let (survivor_id, victim_id, release_first, release_second) = tokio::select! {
        _ = entered_a.notified() => ("vm-turn-a", "vm-turn-b", release_a, release_b),
        _ = entered_b.notified() => ("vm-turn-b", "vm-turn-a", release_b, release_a),
    };
    manager.destroy_vm(victim_id).await.unwrap();
    release_first.notify_one();
    // Concurrent polling may have already entered the victim's counter gate;
    // release it so `poll_target` completes its post-destroy staleness check.
    release_second.notify_one();

    let snapshots = poll_task.await.unwrap();
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].vm_id, survivor_id);

    let metrics = manager.render_metrics().unwrap();
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"error\"}} ")
        ),
        0,
        "deleted sibling target must be skipped without cgroup or counter poll errors"
    );
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"ok\"}} ")
        ),
        1
    );
    assert_eq!(
        metric_value(&metrics, &format!("{VM_TRACKED_COUNT_METRIC} ")),
        1
    );
}

#[tokio::test]
async fn poll_telemetry_ignores_incarnation_change_between_collection_and_counter_read() {
    let cgroups = Arc::new(ControlledCgroupManager::default());
    let vmm = Arc::new(TelemetryTestVmmBackend::new());
    let (manager, _dir) = build_test_manager(Arc::clone(&cgroups), Arc::clone(&vmm));

    let first = manager
        .create_vm(create_req("vm-incarnation"))
        .await
        .unwrap();
    let old_pid = vmm.last_pid("vm-incarnation");
    vmm.set_counters_result(
        old_pid,
        Err("connect ch.sock: No such file or directory (os error 2)".into()),
    );
    let (entered, release) = vmm.install_counter_gate("vm-incarnation");

    let poll_manager = Arc::clone(&manager);
    let poll_task = tokio::spawn(async move { poll_manager.poll_telemetry_once().await });

    entered.notified().await;
    // Rotate incarnation via stop_vm -> start_vm while the old poll target is in flight.
    manager.stop_vm("vm-incarnation").await.unwrap();
    let restarted = manager.start_vm("vm-incarnation").await.unwrap();
    let new_pid = vmm.last_pid("vm-incarnation");
    assert_ne!(old_pid, new_pid);
    assert_ne!(first.pod_uid(), restarted.pod_uid());
    vmm.set_counters_result(
        new_pid,
        Ok(VmCounters {
            net_tx_bytes: 9_001,
            ..Default::default()
        }),
    );
    release.notify_one();

    let first_snapshots = poll_task.await.unwrap();
    assert!(
        first_snapshots.is_empty(),
        "stale target from prior incarnation must be dropped"
    );

    let metrics = manager.render_metrics().unwrap();
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"error\"}} ")
        ),
        0,
        "incarnation rotation mid-poll must not record a poll error"
    );
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"ok\"}} ")
        ),
        1
    );

    // Next poll observes the new incarnation cleanly with its live counters.
    let next_snapshots = manager.poll_telemetry_once().await;
    assert_eq!(next_snapshots.len(), 1);
    assert_eq!(next_snapshots[0].counters.net_tx_bytes, 9_001);
    let metrics = manager.render_metrics().unwrap();
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"error\"}} ")
        ),
        0
    );
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"ok\"}} ")
        ),
        2
    );
}

#[tokio::test]
async fn poll_telemetry_ignores_exited_vmm_with_retained_handle_across_multiple_polls() {
    let cgroups = Arc::new(ControlledCgroupManager::default());
    let vmm = Arc::new(TelemetryTestVmmBackend::new());
    let (manager, _dir) = build_test_manager(Arc::clone(&cgroups), Arc::clone(&vmm));

    manager
        .create_vm(create_req("vm-exited-retained"))
        .await
        .unwrap();
    let pid = vmm.last_pid("vm-exited-retained");
    vmm.set_counters_result(
        pid,
        Err("connect ch.sock: Connection refused (os error 111)".into()),
    );

    // Poll 1: VMM exits *during* the in-flight vm.counters call (race).
    vmm.mark_exit_during_counters(pid);
    let snapshots = manager.poll_telemetry_once().await;
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].counters, VmCounters::default());
    assert_eq!(vmm.counters_call_count(), 1);

    // Polls 2..=5: manager slot and handle are still retained across multiple
    // polls (simulating ~60s before control-plane cleanup). `is_vmm_exited`
    // short-circuits before even dialing the dead socket.
    for _ in 0..4 {
        let snaps = manager.poll_telemetry_once().await;
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].counters, VmCounters::default());
    }
    assert_eq!(
        vmm.counters_call_count(),
        1,
        "already-exited VMM must not be repeatedly dialed across subsequent polls"
    );

    let metrics = manager.render_metrics().unwrap();
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"error\"}} ")
        ),
        0,
        "exited VMM with retained handle must not trigger poll errors"
    );
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"ok\"}} ")
        ),
        5
    );
    assert_eq!(
        metric_value(&metrics, &format!("{VM_TRACKED_COUNT_METRIC} ")),
        1
    );

    // Once slot cleanup runs, tracked count drops to 0 cleanly.
    manager.destroy_vm("vm-exited-retained").await.unwrap();
    let empty = manager.poll_telemetry_once().await;
    assert!(empty.is_empty());
    let metrics = manager.render_metrics().unwrap();
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"error\"}} ")
        ),
        0
    );
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"ok\"}} ")
        ),
        6
    );
    assert_eq!(
        metric_value(&metrics, &format!("{VM_TRACKED_COUNT_METRIC} ")),
        0
    );
}

#[tokio::test]
async fn poll_telemetry_surfaces_genuine_counter_error_on_still_running_live_vm() {
    let cgroups = Arc::new(ControlledCgroupManager::default());
    let vmm = Arc::new(TelemetryTestVmmBackend::new());
    let (manager, _dir) = build_test_manager(Arc::clone(&cgroups), Arc::clone(&vmm));

    manager
        .create_vm(create_req("vm-live-drift"))
        .await
        .unwrap();
    let pid = vmm.last_pid("vm-live-drift");
    // VMM is NOT marked exited, yet vm.counters fails (genuine handle drift or
    // unhealthy Cloud Hypervisor API on a live VM).
    vmm.set_counters_result(
        pid,
        Err("connect /stale/ch.sock: Connection refused (os error 111)".into()),
    );

    let snapshots = manager.poll_telemetry_once().await;
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].vm_id, "vm-live-drift");

    let metrics = manager.render_metrics().unwrap();
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"error\"}} ")
        ),
        1,
        "genuine vm.counters failure on a live VMM must remain visible"
    );
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"ok\"}} ")
        ),
        0
    );
}

#[tokio::test]
async fn poll_telemetry_surfaces_genuine_cgroup_error_on_still_running_live_vm() {
    let cgroups = Arc::new(ControlledCgroupManager::default());
    let vmm = Arc::new(TelemetryTestVmmBackend::new());
    let (manager, _dir) = build_test_manager(Arc::clone(&cgroups), Arc::clone(&vmm));

    manager
        .create_vm(create_req("vm-live-cgroup-err"))
        .await
        .unwrap();
    cgroups.fail_reads_for_vm("vm-live-cgroup-err");

    let snapshots = manager.poll_telemetry_once().await;
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].vm_id, "vm-live-cgroup-err");

    let metrics = manager.render_metrics().unwrap();
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"error\"}} ")
        ),
        1,
        "genuine cgroup read failure on a live VM must remain visible"
    );
    assert_eq!(
        metric_value(
            &metrics,
            &format!("{TELEMETRY_POLLS_METRIC}{{outcome=\"ok\"}} ")
        ),
        0
    );
}

#[test]
fn universal_warm_standby_credit_uses_canonical_standby_memory_not_requested_shape() {
    use crate::manager::WarmStandbyCreditKey;
    use crate::memory_budget::{idle_warm_slot_footprint_mib, proportional_vmm_overhead_mib};
    use crate::types::WarmPoolSlotHint;

    let cgroups = Arc::new(ControlledCgroupManager::default());
    let vmm = Arc::new(TelemetryTestVmmBackend::new());
    vmm.set_warm_hints(vec![WarmPoolSlotHint {
        vcpus: 1,
        memory_mib: 1_024,
        disk_gib: 32,
        max_vcpus: Some(32),
        max_memory_mib: Some(32_768),
        max_disk_gib: Some(120),
        image_ref: None,
        nested_kvm: false,
        ready_count: 4,
    }]);
    let (manager, _dir) = build_test_manager(Arc::clone(&cgroups), Arc::clone(&vmm));

    // Claiming a large 32c/32GiB shape against the canonical 1c/1024MiB universal
    // warm pool must credit ONLY the 1024 MiB standby slot's idle CoW footprint,
    // never the 32768 MiB requested shape's inflated proportional overhead.
    let large_key = WarmStandbyCreditKey {
        vcpus: 32,
        memory_mib: 32_768,
        disk_gib: 120,
        image_ref: None,
        nested_kvm: false,
    };
    let credited = manager
        .try_acquire_warm_standby_credit(&large_key)
        .expect("universal standby hint matches 32c/32GiB request");
    let expected_canonical = idle_warm_slot_footprint_mib(
        1_024,
        proportional_vmm_overhead_mib(1_024),
        vmm.warm_pool_cow_working_set_mib(),
    );
    let overestimated_large = idle_warm_slot_footprint_mib(
        32_768,
        proportional_vmm_overhead_mib(32_768),
        vmm.warm_pool_cow_working_set_mib(),
    );
    assert_eq!(credited, expected_canonical);
    assert!(
        credited < overestimated_large,
        "canonical warm credit ({credited} MiB) must be strictly less than requested-shape credit ({overestimated_large} MiB)"
    );
    manager.release_warm_standby_credit(&large_key, credited);
}
