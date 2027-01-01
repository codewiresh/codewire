//! Slice 8A contract tests for the fail-closed VM admission gate, structured
//! JSON audit logging (stdout -> Alloy -> Loki), and Prometheus metrics
//! (`metal_worker_admission_decisions_total{result,reason}`) (#8109).

#![allow(clippy::unwrap_used)]

use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use codewire_metal_worker::admission::{
    ADMISSION_DECISIONS_METRIC, ADMISSION_POLICY_NAME, AdmissionDenyReason, AdmissionMetrics,
    AdmissionResult, InMemoryAuditSink, PROMETHEUS_CONTENT_TYPE, VmAdmissionGate,
    VmAdmissionPolicy, VmAdmissionRequest, VmmConfinementPosture,
};
use codewire_metal_worker::cgroup::{
    CgroupHandle, DEFAULT_CPU_PERIOD_US, DEFAULT_VMM_PIDS_MAX, InMemoryCgroupManager,
    cgroup_memory_max_bytes,
};
use codewire_metal_worker::ch_api::MigrationTransportUrl;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_metrics_router, build_router};
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmResources};
use codewire_metal_worker::uid_pool::{DEFAULT_UID_BASE, UidSlot};
use codewire_metal_worker::vmm::{
    CloudHypervisorArgs, DiskIoLimits, InProcessVmmBackend, MAX_DISK_MAX_BW_BYTES_PER_SEC,
    MAX_DISK_MAX_IOPS, MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec,
};
use tower::ServiceExt as _;

const TEST_AUTH_TOKEN: &str = "m8-admission-test-token-4c8f1a2d";

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    kernel_path: PathBuf,
    snapshot_root: PathBuf,
    golden_snap_dir: PathBuf,
    vm_state_dir: PathBuf,
    disk_path: PathBuf,
    restore_dir: PathBuf,
    metrics: Arc<AdmissionMetrics>,
    sink: Arc<InMemoryAuditSink>,
    gate: VmAdmissionGate,
}

impl Fixture {
    fn new(require_existing_paths: bool) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().to_path_buf();
        let artifacts = root.join("artifacts");
        fs::create_dir_all(&artifacts).expect("artifacts dir");
        let kernel_path = artifacts.join("vmlinux");
        fs::write(&kernel_path, b"fake-vmlinux").expect("write kernel");

        let snapshot_root = root.join("snapshots");
        let golden_snap_dir = snapshot_root.join("std-v1");
        fs::create_dir_all(&golden_snap_dir).expect("golden snap dir");

        let vm_state_dir = root.join("vms").join("sandbox-1");
        fs::create_dir_all(&vm_state_dir).expect("vm state dir");
        let disk_path = vm_state_dir.join("disk.raw");
        fs::write(&disk_path, b"fake-disk").expect("write disk");
        let restore_dir = vm_state_dir.join("restore");
        fs::create_dir_all(&restore_dir).expect("restore dir");

        let policy = VmAdmissionPolicy {
            pinned_kernel_path: kernel_path.clone(),
            trusted_state_root: root.clone(),
            trusted_snapshot_root: snapshot_root.clone(),
            uid_range_start: DEFAULT_UID_BASE,
            uid_range_end: DEFAULT_UID_BASE + 128,
            require_existing_paths,
            require_host_disk_artifact: true,
            sev_snp_capable: false,
            pinned_igvm_path: None,
            pinned_igvm_sha256: None,
            trusted_dm_thin_vg_dir: None,
        };
        let metrics = Arc::new(AdmissionMetrics::new().expect("metrics"));
        let sink = Arc::new(InMemoryAuditSink::default());
        let gate = VmAdmissionGate::with_sink(policy, Arc::clone(&metrics), sink.clone());

        Self {
            _tmp: tmp,
            root,
            kernel_path,
            snapshot_root,
            golden_snap_dir,
            vm_state_dir,
            disk_path,
            restore_dir,
            metrics,
            sink,
            gate,
        }
    }

    fn valid_request(&self, launch_mode: LaunchMode) -> VmAdmissionRequest {
        let resources = VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        };
        let snapshot_dir = match &launch_mode {
            LaunchMode::ColdBoot
            | LaunchMode::ReceiveMigration
            | LaunchMode::CaptureRestore { .. } => None,
            LaunchMode::GoldenSnapshotFork { .. } | LaunchMode::UffdLazyWake { .. } => {
                Some(self.golden_snap_dir.clone())
            }
        };
        VmAdmissionRequest {
            node_name: "metal-node-1".into(),
            vm_id: "sandbox-1".into(),
            organization_id: "org-alpha".into(),
            vm_state_dir: self.vm_state_dir.clone(),
            uid_slot: UidSlot {
                slot_index: 3,
                uid: DEFAULT_UID_BASE + 3,
                gid: DEFAULT_UID_BASE + 3,
            },
            resources,
            launch_mode,
            kernel_path: self.kernel_path.clone(),
            disk_path: self.disk_path.clone(),
            snapshot_dir,
            cgroup: CgroupHandle {
                path: PathBuf::from("/sys/fs/cgroup/cw-metal-worker.slice/vm-sandbox-1"),
                cpu_quota_us: u64::from(resources.vcpus) * DEFAULT_CPU_PERIOD_US,
                cpu_period_us: DEFAULT_CPU_PERIOD_US,
                memory_max_bytes: cgroup_memory_max_bytes(resources.memory_mib),
                pids_max: DEFAULT_VMM_PIDS_MAX,
            },
            io_limits: DiskIoLimits::default(),
            confinement: VmmConfinementPosture::enforced(),
            confidential: None,
        }
    }
}

fn assert_denied(res: Result<(), WorkerError>, expected_reason: AdmissionDenyReason, fx: &Fixture) {
    match res {
        Err(WorkerError::AdmissionDenied { reason, .. }) => {
            assert_eq!(reason, expected_reason.as_str());
        }
        other => panic!(
            "expected AdmissionDenied({}), got {other:?}",
            expected_reason.as_str()
        ),
    }
    assert!(
        fx.metrics
            .count(AdmissionResult::Deny, expected_reason.as_str())
            >= 1,
        "expected Prometheus deny counter increment for {}",
        expected_reason.as_str()
    );
    let last = fx.sink.events().pop().expect("audit event recorded");
    assert_eq!(last.event, "vm_admission");
    assert_eq!(last.policy, ADMISSION_POLICY_NAME);
    assert_eq!(last.action, "enforce");
    assert_eq!(last.result, AdmissionResult::Deny);
    assert_eq!(last.reason, expected_reason.as_str());
}

#[test]
fn admits_valid_cold_boot_and_snapshot_restore_modes_with_audit_and_metrics() {
    let fx = Fixture::new(true);

    // ColdBoot
    fx.gate
        .admit(&fx.valid_request(LaunchMode::ColdBoot))
        .expect("cold boot admitted");

    // GoldenSnapshotFork from golden snapshot root
    fx.gate
        .admit(&fx.valid_request(LaunchMode::GoldenSnapshotFork {
            snapshot_id: "std-v1".into(),
        }))
        .expect("golden snapshot fork admitted");

    // GoldenSnapshotFork from per-VM CoW restore directory
    let mut cow_req = fx.valid_request(LaunchMode::GoldenSnapshotFork {
        snapshot_id: "std-v1".into(),
    });
    cow_req.snapshot_dir = Some(fx.restore_dir.clone());
    fx.gate.admit(&cow_req).expect("cow restore dir admitted");

    // UffdLazyWake + ReceiveMigration
    fx.gate
        .admit(&fx.valid_request(LaunchMode::UffdLazyWake {
            snapshot_id: "std-v1".into(),
            peer_worker_url: None,
            r2_source: None,
        }))
        .expect("uffd lazy wake admitted");
    fx.gate
        .admit(&fx.valid_request(LaunchMode::ReceiveMigration))
        .expect("receive migration admitted");

    assert_eq!(fx.metrics.count(AdmissionResult::Allow, "admitted"), 5);
    let rendered = fx.metrics.render_prometheus().expect("render metrics");
    assert!(
        rendered.contains(&format!(
            "{ADMISSION_DECISIONS_METRIC}{{reason=\"admitted\",result=\"allow\"}} 5"
        )),
        "unexpected prometheus output:\n{rendered}"
    );

    let events = fx.sink.events();
    assert_eq!(events.len(), 5);
    assert_eq!(events[0].launch_mode, "cold_boot");
    assert_eq!(events[1].launch_mode, "golden_snapshot_fork");
    assert_eq!(events[3].launch_mode, "uffd_lazy_wake");
    assert_eq!(events[4].launch_mode, "receive_migration");
    let json = serde_json::to_value(&events[0]).expect("serialize audit event");
    assert_eq!(json["event"], "vm_admission");
    assert_eq!(json["policy"], ADMISSION_POLICY_NAME);
    assert_eq!(json["action"], "enforce");
    assert_eq!(json["result"], "allow");
    assert_eq!(json["reason"], "admitted");
    assert_eq!(json["vm_id"], "sandbox-1");
    assert_eq!(json["organization_id"], "org-alpha");
}

#[test]
fn denies_path_traversal_untrusted_paths_and_symlink_escapes() {
    let fx = Fixture::new(true);

    // 1. Kernel path traversal (`..`)
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.kernel_path = fx.root.join("artifacts").join("..").join("vmlinux");
    assert_denied(fx.gate.admit(&req), AdmissionDenyReason::PathTraversal, &fx);

    // 2. Untrusted kernel path
    let evil_kernel = fx.root.join("evil-vmlinux");
    fs::write(&evil_kernel, b"evil").expect("write evil kernel");
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.kernel_path = evil_kernel;
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::UntrustedKernelPath,
        &fx,
    );

    // 3. Relative kernel path
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.kernel_path = PathBuf::from("artifacts/vmlinux");
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::UntrustedKernelPath,
        &fx,
    );

    // 4. Rootfs disk outside vm_state_dir
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.disk_path = fx.root.join("vms").join("other-vm").join("disk.raw");
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::UntrustedRootfsPath,
        &fx,
    );

    // 5. Rootfs disk symlink escape pointing outside vm_state_dir
    let outside_secret = fx.root.join("host-secret.raw");
    fs::write(&outside_secret, b"host-data").expect("write outside");
    let escaped_disk = fx.vm_state_dir.join("escaped-disk.raw");
    symlink(&outside_secret, &escaped_disk).expect("symlink disk");
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.disk_path = escaped_disk;
    assert_denied(fx.gate.admit(&req), AdmissionDenyReason::PathTraversal, &fx);

    // 6. Snapshot path missing on GoldenSnapshotFork
    let mut req = fx.valid_request(LaunchMode::GoldenSnapshotFork {
        snapshot_id: "std-v1".into(),
    });
    req.snapshot_dir = None;
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::UntrustedSnapshotPath,
        &fx,
    );

    // 7. Snapshot symlink escaping trusted_snapshot_root
    let outside_snap = fx.root.join("outside-snap");
    fs::create_dir_all(&outside_snap).expect("outside snap");
    let escaped_snap = fx.snapshot_root.join("escaped-snap");
    symlink(&outside_snap, &escaped_snap).expect("symlink snap");
    let mut req = fx.valid_request(LaunchMode::GoldenSnapshotFork {
        snapshot_id: "escaped-snap".into(),
    });
    req.snapshot_dir = Some(escaped_snap);
    assert_denied(fx.gate.admit(&req), AdmissionDenyReason::PathTraversal, &fx);

    // 8. Unexpected snapshot_dir on ColdBoot
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.snapshot_dir = Some(fx.golden_snap_dir.clone());
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::UntrustedSnapshotPath,
        &fx,
    );

    // 9. vm_state_dir mismatching vm_id
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.vm_state_dir = fx.root.join("vms").join("sandbox-other");
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::UntrustedStateDir,
        &fx,
    );

    // 10. Tampered restore/config.json with host disk path or widened Landlock rule
    let restore_cfg = fx.restore_dir.join("config.json");
    fs::write(
        &restore_cfg,
        serde_json::to_vec(&serde_json::json!({
            "disks": [{ "path": "/etc/passwd" }],
            "landlock_enable": true,
            "landlock_rules": [{ "path": fx.vm_state_dir.display().to_string(), "access": "rw" }]
        }))
        .unwrap(),
    )
    .unwrap();
    let mut req = fx.valid_request(LaunchMode::GoldenSnapshotFork {
        snapshot_id: "std-v1".into(),
    });
    req.snapshot_dir = Some(fx.restore_dir.clone());
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::UntrustedRootfsPath,
        &fx,
    );

    fs::write(
        &restore_cfg,
        serde_json::to_vec(&serde_json::json!({
            "disks": [{ "path": fx.disk_path.display().to_string() }],
            "landlock_enable": true,
            "landlock_rules": [{ "path": "/", "access": "rw" }]
        }))
        .unwrap(),
    )
    .unwrap();
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::UntrustedStateDir,
        &fx,
    );

    fs::write(
        &restore_cfg,
        serde_json::to_vec(&serde_json::json!({
            "disks": [{ "path": fx.disk_path.display().to_string() }],
            "landlock_enable": false,
            "landlock_rules": [{ "path": fx.vm_state_dir.display().to_string(), "access": "rw" }]
        }))
        .unwrap(),
    )
    .unwrap();
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::LandlockDisabled,
        &fx,
    );
}

#[test]
fn denies_uid_gid_bounds_violations() {
    let fx = Fixture::new(true);

    // Root UID/GID
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.uid_slot = UidSlot {
        slot_index: 0,
        uid: 0,
        gid: 0,
    };
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::UidGidOutOfBounds,
        &fx,
    );

    // System UID (< 1000)
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.uid_slot = UidSlot {
        slot_index: 0,
        uid: 500,
        gid: 500,
    };
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::UidGidOutOfBounds,
        &fx,
    );

    // Mismatched UID != GID
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.uid_slot = UidSlot {
        slot_index: 3,
        uid: DEFAULT_UID_BASE + 3,
        gid: DEFAULT_UID_BASE + 4,
    };
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::UidGidOutOfBounds,
        &fx,
    );

    // Outside configured pool range
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.uid_slot = UidSlot {
        slot_index: 200,
        uid: DEFAULT_UID_BASE + 200,
        gid: DEFAULT_UID_BASE + 200,
    };
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::UidGidOutOfBounds,
        &fx,
    );

    // Slot index mismatch
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.uid_slot = UidSlot {
        slot_index: 1,
        uid: DEFAULT_UID_BASE + 3,
        gid: DEFAULT_UID_BASE + 3,
    };
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::UidGidOutOfBounds,
        &fx,
    );
}

#[test]
fn denies_disabled_landlock_seccomp_or_shared_memory() {
    let fx = Fixture::new(true);

    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.confinement.landlock_enabled = false;
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::LandlockDisabled,
        &fx,
    );

    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.confinement.seccomp_enabled = false;
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::SeccompDisabled,
        &fx,
    );

    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.confinement.shared_memory_disabled = false;
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::SharedMemoryForbidden,
        &fx,
    );

    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.confinement.mergeable_memory_disabled = false;
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::MergeableMemoryForbidden,
        &fx,
    );

    // Also verify CloudHypervisorArgs::validate_guardrails refuses missing `--seccomp true`.
    let tampered = CloudHypervisorArgs {
        binary: PathBuf::from("/usr/bin/cloud-hypervisor"),
        args: vec![
            "--api-socket".into(),
            "/var/lib/cw-metal-worker/vms/vm-1/ch.sock".into(),
            "--seccomp".into(),
            "false".into(),
            "--landlock".into(),
        ],
        api_socket: PathBuf::from("/var/lib/cw-metal-worker/vms/vm-1/ch.sock"),
    };
    assert!(tampered.validate_guardrails().is_err());
}

#[test]
fn denies_unbounded_or_mismatched_cgroup_and_io_limits() {
    let fx = Fixture::new(true);

    // CPU quota mismatch
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.cgroup.cpu_quota_us = 0;
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::CgroupCpuLimitInvalid,
        &fx,
    );

    // Memory limit mismatch
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.cgroup.memory_max_bytes = 64 * 1024 * 1024;
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::CgroupMemoryLimitInvalid,
        &fx,
    );

    // PIDs limit out of bounds
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.cgroup.pids_max = DEFAULT_VMM_PIDS_MAX + 1;
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::CgroupPidsLimitInvalid,
        &fx,
    );

    // Cgroup path traversal
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.cgroup.path = PathBuf::from("/sys/fs/cgroup/../evil");
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::CgroupPathInvalid,
        &fx,
    );

    // Disk IO limits out of bounds
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.io_limits.max_bw_bytes_per_sec = MAX_DISK_MAX_BW_BYTES_PER_SEC + 1;
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::IoLimitInvalid,
        &fx,
    );

    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.io_limits.max_iops = MAX_DISK_MAX_IOPS + 1;
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::IoLimitInvalid,
        &fx,
    );

    // Invalid VM resources
    let mut req = fx.valid_request(LaunchMode::ColdBoot);
    req.resources.vcpus = 0;
    assert_denied(
        fx.gate.admit(&req),
        AdmissionDenyReason::ResourcesInvalid,
        &fx,
    );
}

/// Counting wrapper around [`InProcessVmmBackend`] to prove a denied VM never
/// reaches `VmmBackend::launch`.
struct CountingVmmBackend {
    inner: InProcessVmmBackend,
    launch_calls: AtomicUsize,
}

impl CountingVmmBackend {
    fn new() -> Self {
        Self {
            inner: InProcessVmmBackend::new(),
            launch_calls: AtomicUsize::new(0),
        }
    }

    fn launches(&self) -> usize {
        self.launch_calls.load(Ordering::Acquire)
    }
}

#[async_trait]
impl VmmBackend for CountingVmmBackend {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        self.launch_calls.fetch_add(1, Ordering::AcqRel);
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
        receiver_url: &MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        self.inner
            .receive_migration(vm_id, handle, receiver_url)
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
        self.inner.destroy(vm_id, handle).await
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        self.inner.verify_pagemap()
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        false
    }
}

fn create_request(vm_id: &str, launch_mode: LaunchMode) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-contract".into(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 1024,
            disk_gib: 10,
        },
        launch_mode,
        daemon_token: format!("daemon-{vm_id}"),
        egress_token: format!("egress-{vm_id}"),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        virtual_ip: Some(Ipv4Addr::new(100, 96, 0, 10)),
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

#[tokio::test]
async fn manager_and_http_metrics_enforce_admission_before_every_launch_and_rollback_on_deny() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: "metal-node-e2e".into(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 16_384,
        max_vms: 16,
        uid_base: DEFAULT_UID_BASE,
    };
    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let netns = Arc::new(InMemoryNetnsManager::default());
    let vmm = Arc::new(CountingVmmBackend::new());
    let sink = Arc::new(InMemoryAuditSink::default());
    let metrics = Arc::new(AdmissionMetrics::new().expect("metrics"));
    let gate = Arc::new(VmAdmissionGate::with_sink(
        VmAdmissionPolicy::from_worker_config(&cfg, false),
        Arc::clone(&metrics),
        sink.clone(),
    ));
    let manager = Arc::new(
        MetalVmManager::new(
            cfg.clone(),
            Arc::clone(&cgroups) as Arc<dyn codewire_metal_worker::cgroup::CgroupManager>,
            Arc::clone(&netns) as Arc<dyn codewire_metal_worker::netns::NetnsManager>,
            Arc::clone(&vmm) as Arc<dyn VmmBackend>,
        )
        .expect("init manager")
        .with_admission_gate(gate),
    );
    let state = ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new(TEST_AUTH_TOKEN.to_owned()),
    };
    let router = build_router(state.clone());
    let metrics_router = build_metrics_router(state);

    // 1. ColdBoot via HTTP -> 201 Created, admission allowed.
    let body = serde_json::to_vec(&create_request("vm-cold", LaunchMode::ColdBoot)).unwrap();
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_AUTH_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(vmm.launches(), 1);

    // 2. Stop + Start re-invokes admission gate before VMM launch.
    manager.stop_vm("vm-cold").await.expect("stop");
    manager.start_vm("vm-cold").await.expect("start");
    assert_eq!(vmm.launches(), 2);

    // 3. GoldenSnapshotFork via HTTP -> 201 Created, admission allowed.
    let body = serde_json::to_vec(&create_request(
        "vm-fork",
        LaunchMode::GoldenSnapshotFork {
            snapshot_id: "std-v1".into(),
        },
    ))
    .unwrap();
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_AUTH_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(vmm.launches(), 3);

    // 4. GET /metrics is served on the dedicated metrics router (not the control port).
    let control_metrics_resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(control_metrics_resp.status(), StatusCode::NOT_FOUND);

    let metrics_resp = metrics_router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    assert_eq!(
        metrics_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        PROMETHEUS_CONTENT_TYPE
    );
    let metrics_bytes = to_bytes(metrics_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let metrics_text = String::from_utf8(metrics_bytes.to_vec()).unwrap();
    assert!(
        metrics_text.contains(&format!(
            "{ADMISSION_DECISIONS_METRIC}{{reason=\"admitted\",result=\"allow\"}} 3"
        )),
        "metrics missing expected allow count:\n{metrics_text}"
    );
    assert_eq!(sink.events().len(), 3);

    // 5. Fail-closed deny path: mismatched pinned kernel refuses boot with 403
    //    Forbidden, never invokes VmmBackend::launch, and leaks zero resources.
    let deny_dir = tempfile::tempdir().expect("deny tempdir");
    let deny_cfg = WorkerConfig {
        node_name: "metal-node-deny".into(),
        state_root: deny_dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/tmp/untrusted-kernel"),
        snapshot_root: deny_dir.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 16_384,
        max_vms: 16,
        uid_base: DEFAULT_UID_BASE,
    };
    let deny_cgroups = Arc::new(InMemoryCgroupManager::default());
    let deny_netns = Arc::new(InMemoryNetnsManager::default());
    let deny_vmm = Arc::new(CountingVmmBackend::new());
    let deny_sink = Arc::new(InMemoryAuditSink::default());
    let deny_metrics = Arc::new(AdmissionMetrics::new().expect("deny metrics"));
    let mut strict_policy = VmAdmissionPolicy::from_worker_config(&deny_cfg, false);
    strict_policy.pinned_kernel_path = PathBuf::from("/opt/codewire/runtime/artifacts/vmlinux");
    let deny_gate = Arc::new(VmAdmissionGate::with_sink(
        strict_policy,
        Arc::clone(&deny_metrics),
        deny_sink.clone(),
    ));
    let deny_manager = Arc::new(
        MetalVmManager::new(
            deny_cfg,
            Arc::clone(&deny_cgroups) as Arc<dyn codewire_metal_worker::cgroup::CgroupManager>,
            Arc::clone(&deny_netns) as Arc<dyn codewire_metal_worker::netns::NetnsManager>,
            Arc::clone(&deny_vmm) as Arc<dyn VmmBackend>,
        )
        .expect("init deny manager")
        .with_admission_gate(deny_gate),
    );
    let deny_state = ServerState {
        manager: Arc::clone(&deny_manager),
        auth_token: Arc::new(TEST_AUTH_TOKEN.to_owned()),
    };
    let deny_router = build_router(deny_state.clone());
    let deny_metrics_router = build_metrics_router(deny_state);

    let body = serde_json::to_vec(&create_request("vm-blocked", LaunchMode::ColdBoot)).unwrap();
    let resp = deny_router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_AUTH_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        deny_vmm.launches(),
        0,
        "denied VM must NEVER invoke VmmBackend::launch"
    );
    assert_eq!(deny_manager.capacity().active_vms, 0);
    assert_eq!(deny_cgroups.active_count(), 0);
    assert_eq!(deny_netns.active_count(), 0);
    assert!(
        !deny_dir.path().join("vms").join("vm-blocked").exists(),
        "denied VM state dir must be rolled back"
    );

    let deny_metrics_resp = deny_metrics_router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let deny_metrics_text = String::from_utf8(
        to_bytes(deny_metrics_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        deny_metrics_text.contains(&format!(
            "{ADMISSION_DECISIONS_METRIC}{{reason=\"untrusted_kernel_path\",result=\"deny\"}} 1"
        )),
        "unexpected deny metrics:\n{deny_metrics_text}"
    );
    let deny_events = deny_sink.events();
    assert_eq!(deny_events.len(), 1);
    assert_eq!(deny_events[0].result, AdmissionResult::Deny);
    assert_eq!(deny_events[0].reason, "untrusted_kernel_path");
}

#[tokio::test]
async fn confinement_posture_derived_from_actual_cloud_hypervisor_args_and_backend() {
    let spec = VmmLaunchSpec {
        vm_id: "vm-posture".into(),
        vm_state_dir: PathBuf::from("/var/lib/cw-metal-worker/vms/vm-posture"),
        uid_slot: UidSlot {
            slot_index: 0,
            uid: DEFAULT_UID_BASE,
            gid: DEFAULT_UID_BASE,
        },
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode: LaunchMode::ColdBoot,
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        disk_path: PathBuf::from("/var/lib/cw-metal-worker/vms/vm-posture/disk.raw"),
        snapshot_dir: None,
        netns_path: Some(PathBuf::from(
            "/var/lib/cw-metal-worker/netns/cw-vm-vm-posture",
        )),
        cgroup_path: None,
        image_ref: None,
        restore_generation: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        extra_volumes: Vec::new(),
        vmm_backend: Default::default(),
    };

    let built = CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), &spec)
        .expect("valid args");
    assert_eq!(
        VmmConfinementPosture::from_cloud_hypervisor_args(&built),
        VmmConfinementPosture::enforced()
    );

    // Stripping --landlock flips landlock_enabled to false.
    let mut no_landlock = built.clone();
    no_landlock.args.retain(|a| a != "--landlock");
    assert!(!VmmConfinementPosture::from_cloud_hypervisor_args(&no_landlock).landlock_enabled);

    // Replacing `--seccomp true` with `false` flips seccomp_enabled to false.
    let mut no_seccomp = built.clone();
    for idx in 0..no_seccomp.args.len().saturating_sub(1) {
        if no_seccomp.args[idx] == "--seccomp" {
            no_seccomp.args[idx + 1] = "false".into();
        }
    }
    assert!(!VmmConfinementPosture::from_cloud_hypervisor_args(&no_seccomp).seccomp_enabled);

    // Flipping shared=off -> shared=on flips shared_memory_disabled to false.
    let mut shared_on = built.clone();
    for arg in &mut shared_on.args {
        if arg.contains("shared=off") {
            *arg = arg.replace("shared=off", "shared=on");
        }
    }
    assert!(!VmmConfinementPosture::from_cloud_hypervisor_args(&shared_on).shared_memory_disabled);

    // Flipping mergeable=off -> mergeable=on flips mergeable_memory_disabled to false.
    let mut mergeable_on = built;
    for arg in &mut mergeable_on.args {
        if arg.contains("mergeable=off") {
            *arg = arg.replace("mergeable=off", "mergeable=on");
        }
    }
    assert!(
        !VmmConfinementPosture::from_cloud_hypervisor_args(&mergeable_on).mergeable_memory_disabled
    );

    // MetalVmManager::create_vm consults VmmBackend::confinement_posture instead
    // of self-attesting enforced().
    let tmp = tempfile::tempdir().unwrap();
    let cfg = WorkerConfig {
        node_name: "metal-posture-1".into(),
        state_root: tmp.path().join("state"),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: tmp.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: DEFAULT_UID_BASE,
    };
    let vmm = Arc::new(InProcessVmmBackend::new());
    let manager = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&vmm) as Arc<dyn VmmBackend>,
    )
    .unwrap();

    for (posture, expected_reason) in [
        (
            VmmConfinementPosture {
                landlock_enabled: false,
                ..VmmConfinementPosture::enforced()
            },
            AdmissionDenyReason::LandlockDisabled,
        ),
        (
            VmmConfinementPosture {
                seccomp_enabled: false,
                ..VmmConfinementPosture::enforced()
            },
            AdmissionDenyReason::SeccompDisabled,
        ),
        (
            VmmConfinementPosture {
                shared_memory_disabled: false,
                ..VmmConfinementPosture::enforced()
            },
            AdmissionDenyReason::SharedMemoryForbidden,
        ),
        (
            VmmConfinementPosture {
                mergeable_memory_disabled: false,
                ..VmmConfinementPosture::enforced()
            },
            AdmissionDenyReason::MergeableMemoryForbidden,
        ),
    ] {
        vmm.set_confinement_posture(Some(posture));
        let err = manager
            .create_vm(CreateVmRequest {
                vm_id: format!("vm-deny-{}", expected_reason.as_str().replace('_', "-")),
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
                daemon_token: "d-tok".into(),
                egress_token: "e-tok".into(),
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
            .expect_err("weakened backend confinement posture must be denied");
        assert!(matches!(
            err,
            WorkerError::AdmissionDenied { reason, .. } if reason == expected_reason.as_str()
        ));
    }
}

#[tokio::test]
async fn manager_attaches_supervisor_and_vmm_pids_into_per_vm_cgroup() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = WorkerConfig {
        node_name: "metal-cg-1".into(),
        state_root: tmp.path().join("state"),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: tmp.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: DEFAULT_UID_BASE,
    };
    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_supervisor_pid("vm-sup-cg-1", 42_424);
    let manager = MetalVmManager::new(
        cfg,
        Arc::clone(&cgroups) as _,
        Arc::new(InMemoryNetnsManager::default()),
        vmm,
    )
    .unwrap();

    let rec = manager
        .create_vm(CreateVmRequest {
            vm_id: "vm-sup-cg-1".into(),
            environment_id: "env-cg-1".into(),
            organization_id: "org-cg-1".into(),
            claim_uid: "claim-cg-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 1024,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "d-tok".into(),
            egress_token: "e-tok".into(),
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
        .expect("create vm");

    let attached = cgroups.attached_pids(Path::new(&rec.cgroup_path));
    assert!(
        attached.contains(&42_424),
        "supervisor PID must be attached to per-VM cgroup; got {attached:?}"
    );
    assert!(
        attached.len() >= 2,
        "both supervisor PID and VMM PID must be attached; got {attached:?}"
    );
}

#[tokio::test]
async fn manager_attaches_auxiliary_vmm_launcher_pid_into_per_vm_cgroup_on_create_and_start() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = WorkerConfig {
        node_name: "metal-cg-aux-1".into(),
        state_root: tmp.path().join("state"),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: tmp.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: DEFAULT_UID_BASE,
    };
    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_supervisor_pid("vm-sup-aux-1", 43_001);
    vmm.set_auxiliary_supervisor_pids("vm-sup-aux-1", vec![43_002]);
    let manager = MetalVmManager::new(
        cfg,
        Arc::clone(&cgroups) as _,
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&vmm) as _,
    )
    .unwrap();

    let rec = manager
        .create_vm(CreateVmRequest {
            vm_id: "vm-sup-aux-1".into(),
            environment_id: "env-cg-aux-1".into(),
            organization_id: "org-cg-aux-1".into(),
            claim_uid: "claim-cg-aux-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 1024,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "d-tok".into(),
            egress_token: "e-tok".into(),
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
        .expect("create vm");

    let attached = cgroups.attached_pids(Path::new(&rec.cgroup_path));
    assert!(
        attached.contains(&43_001) && attached.contains(&43_002),
        "create_vm must attach both supervisor and auxiliary VMM netns launcher PIDs; got {attached:?}"
    );

    manager.stop_vm("vm-sup-aux-1").await.expect("stop vm");
    vmm.set_supervisor_pid("vm-sup-aux-1", 44_001);
    vmm.set_auxiliary_supervisor_pids("vm-sup-aux-1", vec![44_002]);
    manager.start_vm("vm-sup-aux-1").await.expect("start vm");

    let attached_after_start = cgroups.attached_pids(Path::new(&rec.cgroup_path));
    assert!(
        attached_after_start.contains(&44_001) && attached_after_start.contains(&44_002),
        "start_vm must attach both supervisor and auxiliary VMM netns launcher PIDs; got {attached_after_start:?}"
    );
}
