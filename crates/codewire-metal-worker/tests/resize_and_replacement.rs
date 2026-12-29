#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use codewire_metal_worker::cgroup::{
    DEFAULT_CPU_PERIOD_US, InMemoryCgroupManager, VMM_MEMORY_OVERHEAD_MIB,
};
use codewire_metal_worker::ch_api;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::types::{
    CreateVmRequest, GrowDiskRequest, LaunchMode, ReplaceVmRequest, ReplaceVmStatus,
    ResizeVmRequest, SetDesiredSizeRequest, VmPhase, VmResources,
};
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;

fn make_manager(
    total_vcpus: u32,
    total_memory_mib: u32,
) -> (
    tempfile::TempDir,
    Arc<MetalVmManager>,
    Arc<InMemoryCgroupManager>,
    Arc<InProcessVmmBackend>,
) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = WorkerConfig {
        node_name: "metal-resize-test-node".into(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus,
        total_memory_mib,
        max_vms: 64,
        uid_base: DEFAULT_UID_BASE,
    };
    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let netns = Arc::new(InMemoryNetnsManager::default());
    let vmm = Arc::new(InProcessVmmBackend::new());
    let manager = Arc::new(
        MetalVmManager::new(cfg, Arc::clone(&cgroups) as _, netns, Arc::clone(&vmm) as _).unwrap(),
    );
    (dir, manager, cgroups, vmm)
}

fn create_req(vm_id: &str, vcpus: u32, memory_mib: u32, disk_gib: u32) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.into(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-test".into(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus,
            memory_mib,
            disk_gib,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "cwmv2.daemon.test.secret1".into(),
        egress_token: "cwmv2.egress.test.secret2".into(),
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
    }
}

#[tokio::test]
async fn live_resize_updates_cgroup_capacity_and_rolls_back_on_vmm_failure() {
    let (_dir, manager, cgroups, vmm) = make_manager(8, 16_384);
    let created = manager
        .create_vm(create_req("vm-live-1", 2, 2_048, 20))
        .await
        .unwrap();
    let initial_cap = manager.capacity();
    assert_eq!(initial_cap.used_vcpus, 2);
    let initial_used_mem = initial_cap.used_memory_mib;

    // Grow CPU and RAM in place.
    let grown = manager
        .resize_vm(
            "vm-live-1",
            ResizeVmRequest {
                vcpus: 4,
                memory_mib: 4_096,
                expected_incarnation_uid: Some(created.pod_uid().to_owned()),
            },
        )
        .await
        .unwrap();
    assert_eq!(grown.resources.vcpus, 4);
    assert_eq!(grown.resources.memory_mib, 4_096);
    assert_eq!(grown.pod_uid(), created.pod_uid());

    let cg = cgroups.get(&PathBuf::from(&grown.cgroup_path)).unwrap();
    assert_eq!(cg.cpu_quota_us, 4 * DEFAULT_CPU_PERIOD_US);
    assert_eq!(
        cg.memory_max_bytes,
        (4_096 + VMM_MEMORY_OVERHEAD_MIB) * 1024 * 1024
    );

    let grow_delta_mib =
        codewire_metal_worker::memory_budget::vm_proportional_memory_footprint_mib(4_096)
            - codewire_metal_worker::memory_budget::vm_proportional_memory_footprint_mib(2_048);
    let after_grow_cap = manager.capacity();
    assert_eq!(after_grow_cap.used_vcpus, 4);
    assert_eq!(
        after_grow_cap.used_memory_mib,
        initial_used_mem + grow_delta_mib
    );

    // Failed VMM resize rolls back cgroup limits and node capacity.
    vmm.set_fail_resize(true);
    let err = manager
        .resize_vm(
            "vm-live-1",
            ResizeVmRequest {
                vcpus: 6,
                memory_mib: 6_144,
                expected_incarnation_uid: Some(created.pod_uid().to_owned()),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, WorkerError::Vmm(_)));
    let cg_after_fail = cgroups.get(&PathBuf::from(&grown.cgroup_path)).unwrap();
    assert_eq!(cg_after_fail.cpu_quota_us, 4 * DEFAULT_CPU_PERIOD_US);
    assert_eq!(
        cg_after_fail.memory_max_bytes,
        (4_096 + VMM_MEMORY_OVERHEAD_MIB) * 1024 * 1024
    );
    assert_eq!(manager.capacity().used_vcpus, 4);
    assert_eq!(
        manager.capacity().used_memory_mib,
        initial_used_mem + grow_delta_mib
    );
    vmm.set_fail_resize(false);

    // Exceeding node capacity fails with CapacityExhausted (HTTP 503).
    let cap_err = manager
        .resize_vm(
            "vm-live-1",
            ResizeVmRequest {
                vcpus: 16,
                memory_mib: 4_096,
                expected_incarnation_uid: Some(created.pod_uid().to_owned()),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(cap_err, WorkerError::CapacityExhausted(_)));

    // Stale incarnation UID is refused without mutation.
    let uid_err = manager
        .resize_vm(
            "vm-live-1",
            ResizeVmRequest {
                vcpus: 2,
                memory_mib: 2_048,
                expected_incarnation_uid: Some("wrong-incarnation-uid".into()),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        uid_err,
        WorkerError::InvalidStateTransition { .. }
    ));

    // Shrink CPU and RAM releases capacity cleanly.
    let shrunk = manager
        .resize_vm(
            "vm-live-1",
            ResizeVmRequest {
                vcpus: 1,
                memory_mib: 1_024,
                expected_incarnation_uid: Some(created.pod_uid().to_owned()),
            },
        )
        .await
        .unwrap();
    assert_eq!(shrunk.resources.vcpus, 1);
    assert_eq!(shrunk.resources.memory_mib, 1_024);
    let shrink_delta_mib =
        codewire_metal_worker::memory_budget::vm_proportional_memory_footprint_mib(2_048)
            - codewire_metal_worker::memory_budget::vm_proportional_memory_footprint_mib(1_024);
    assert_eq!(manager.capacity().used_vcpus, 1);
    assert_eq!(
        manager.capacity().used_memory_mib,
        initial_used_mem - shrink_delta_mib
    );
}

#[tokio::test]
async fn disk_growth_and_uid_fenced_replacement_apply_desired_resources() {
    let (_dir, manager, cgroups, _vmm) = make_manager(16, 32_768);
    let created = manager
        .create_vm(create_req("vm-disk-1", 2, 2_048, 20))
        .await
        .unwrap();
    let original_uid = created.pod_uid().to_owned();

    // Disk shrink is rejected.
    let shrink_err = manager
        .grow_disk(
            "vm-disk-1",
            GrowDiskRequest {
                disk_gib: 10,
                expected_claim_uid: Some(created.claim_uid.clone()),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(shrink_err, WorkerError::InvalidRequest(_)));

    // Wrong claim UID is rejected.
    let fence_err = manager
        .grow_disk(
            "vm-disk-1",
            GrowDiskRequest {
                disk_gib: 40,
                expected_claim_uid: Some("wrong-claim".into()),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        fence_err,
        WorkerError::InvalidStateTransition { .. }
    ));

    // Running VM with default restart-required backend stages desired disk size.
    let staged = manager
        .set_desired_size(
            "vm-disk-1",
            SetDesiredSizeRequest {
                vcpus: 4,
                memory_mib: 4_096,
                disk_gib: 50,
            },
        )
        .unwrap();
    assert_eq!(staged.resources.disk_gib, 20);
    assert_eq!(staged.desired_resources.unwrap().disk_gib, 50);

    let grow = manager
        .grow_disk(
            "vm-disk-1",
            GrowDiskRequest {
                disk_gib: 50,
                expected_claim_uid: Some(created.claim_uid.clone()),
            },
        )
        .await
        .unwrap();
    assert!(!grow.applied_online);
    assert_eq!(grow.record.resources.disk_gib, 20);
    assert_eq!(grow.record.desired_resources.unwrap().disk_gib, 50);

    // Replace exact incarnation applies staged CPU/RAM/disk and rotates pod_uid.
    let replaced = manager
        .replace_vm(
            "vm-disk-1",
            ReplaceVmRequest {
                expected_incarnation_uid: original_uid.clone(),
                support_image: Some("ghcr.io/codewire/daemon:v2".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(replaced.status, ReplaceVmStatus::Replaced);
    assert_eq!(replaced.record.phase, VmPhase::Running);
    assert_eq!(replaced.record.claim_uid, created.claim_uid);
    assert_ne!(replaced.record.pod_uid(), original_uid);
    assert_eq!(replaced.record.resources.vcpus, 4);
    assert_eq!(replaced.record.resources.memory_mib, 4_096);
    assert_eq!(replaced.record.resources.disk_gib, 50);
    assert!(replaced.record.desired_resources.is_none());

    let cg = cgroups
        .get(&PathBuf::from(&replaced.record.cgroup_path))
        .unwrap();
    assert_eq!(cg.cpu_quota_us, 4 * DEFAULT_CPU_PERIOD_US);
    assert_eq!(
        cg.memory_max_bytes,
        (4_096 + VMM_MEMORY_OVERHEAD_MIB) * 1024 * 1024
    );
    assert_eq!(manager.capacity().used_vcpus, 4);

    // Stale UID replacement returns AlreadyReplaced without disturbing the new incarnation.
    let stale = manager
        .replace_vm(
            "vm-disk-1",
            ReplaceVmRequest {
                expected_incarnation_uid: original_uid,
                support_image: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(stale.status, ReplaceVmStatus::AlreadyReplaced);
    assert_eq!(stale.record.pod_uid(), replaced.record.pod_uid());
}

#[tokio::test]
async fn stopped_vm_desired_size_and_disk_growth_apply_on_next_start() {
    let (_dir, manager, cgroups, _vmm) = make_manager(16, 32_768);
    let created = manager
        .create_vm(create_req("vm-stop-1", 2, 2_048, 20))
        .await
        .unwrap();
    manager.stop_vm("vm-stop-1").await.unwrap();
    assert_eq!(manager.capacity().used_vcpus, 0);

    manager
        .set_desired_size(
            "vm-stop-1",
            SetDesiredSizeRequest {
                vcpus: 4,
                memory_mib: 6_144,
                disk_gib: 80,
            },
        )
        .unwrap();
    let grow = manager
        .grow_disk(
            "vm-stop-1",
            GrowDiskRequest {
                disk_gib: 80,
                expected_claim_uid: Some(created.claim_uid.clone()),
            },
        )
        .await
        .unwrap();
    assert!(grow.applied_online);
    assert_eq!(grow.record.resources.disk_gib, 80);

    let started = manager.start_vm("vm-stop-1").await.unwrap();
    assert_eq!(started.phase, VmPhase::Running);
    assert_eq!(started.resources.vcpus, 4);
    assert_eq!(started.resources.memory_mib, 6_144);
    assert_eq!(started.resources.disk_gib, 80);
    assert!(started.desired_resources.is_none());
    assert_eq!(manager.capacity().used_vcpus, 4);

    let cg = cgroups.get(&PathBuf::from(&started.cgroup_path)).unwrap();
    assert_eq!(cg.cpu_quota_us, 4 * DEFAULT_CPU_PERIOD_US);
    assert_eq!(
        cg.memory_max_bytes,
        (6_144 + VMM_MEMORY_OVERHEAD_MIB) * 1024 * 1024
    );
}

#[tokio::test]
async fn ch_api_vm_resize_and_resize_disk_encode_valid_http_requests() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("ch.sock");
    let listener = UnixListener::bind(&sock).unwrap();

    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            requests.push(String::from_utf8_lossy(&buf[..n]).into_owned());
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        }
        requests
    });

    ch_api::vm_resize(
        &sock,
        Some(4),
        Some(4096 * 1024 * 1024),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    ch_api::vm_resize_disk(
        &sock,
        "cw-state",
        60 * 1024 * 1024 * 1024,
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    let requests = server.await.unwrap();
    assert!(requests[0].starts_with("PUT /api/v1/vm.resize HTTP/1.1\r\n"));
    assert!(requests[0].contains("\"desired_vcpus\":4"));
    assert!(requests[0].contains("\"desired_ram\":4294967296"));

    assert!(requests[1].starts_with("PUT /api/v1/vm.resize-disk HTTP/1.1\r\n"));
    assert!(requests[1].contains("\"id\":\"cw-state\""));
    assert!(requests[1].contains("\"desired_size\":64424509440"));
}

#[tokio::test]
async fn ch_api_vm_resize_omits_unchanged_dimensions() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("ch.sock");
    let listener = UnixListener::bind(&sock).unwrap();

    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            requests.push(String::from_utf8_lossy(&buf[..n]).into_owned());
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        }
        requests
    });

    ch_api::vm_resize(&sock, Some(4), None, Duration::from_secs(5))
        .await
        .unwrap();
    ch_api::vm_resize(
        &sock,
        None,
        Some(4096 * 1024 * 1024),
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    let requests = server.await.unwrap();
    assert!(requests[0].contains("\"desired_vcpus\":4"));
    assert!(!requests[0].contains("desired_ram"));
    assert!(requests[1].contains("\"desired_ram\":4294967296"));
    assert!(!requests[1].contains("desired_vcpus"));
}

#[tokio::test]
async fn warm_pool_claimed_vm_disk_growth_and_async_replacement_preserve_claim_uid() {
    use std::path::Path;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};

    use codewire_metal_worker::ch_api::MigrationTransportUrl;
    use codewire_metal_worker::vmm::{
        ClaimUidSelectedCallback, MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchOutcome,
        VmmLaunchSpec,
    };

    struct WarmClaimVmm {
        standby_claim_uid: String,
        launches: AtomicU32,
        observed_disk_gibs: Mutex<Vec<u32>>,
    }

    #[async_trait::async_trait]
    impl VmmBackend for WarmClaimVmm {
        async fn launch(&self, _spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
            unreachable!("create_vm and start_vm call launch_with_claim_uid")
        }

        async fn launch_with_claim_uid(
            &self,
            spec: &VmmLaunchSpec,
            on_claim_uid_selected: Option<ClaimUidSelectedCallback>,
        ) -> Result<VmmLaunchOutcome, WorkerError> {
            let launch_num = self.launches.fetch_add(1, Ordering::AcqRel);
            self.observed_disk_gibs
                .lock()
                .unwrap()
                .push(spec.resources.disk_gib);
            let claim_uid_override = if launch_num == 0 {
                if let Some(cb) = on_claim_uid_selected {
                    cb(&self.standby_claim_uid);
                }
                Some(self.standby_claim_uid.clone())
            } else {
                None
            };
            Ok(VmmLaunchOutcome {
                handle: VmmHandle {
                    pid: 20_000 + launch_num,
                    api_socket: spec.vm_state_dir.join("ch-api.sock"),
                },
                claim_uid_override,
                tokens_ack: Default::default(),
                inline_binding_fallback: None,
                adopted_cgroup: None,
            })
        }

        async fn pause(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn resume(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn snapshot(&self, _: &str, _: &VmmHandle, _: &Path) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn receive_migration(
            &self,
            _: &str,
            _: &VmmHandle,
            _: &MigrationTransportUrl,
        ) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn send_migration(
            &self,
            _: &str,
            _: &VmmHandle,
            _: &MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, WorkerError> {
            Ok(MigrationTransferStats {
                bytes_transferred: 0,
                transfer_duration_ms: 0,
                sparse_pagemap_enabled: true,
            })
        }
        async fn stop(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn destroy(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }
        fn verify_pagemap(&self) -> Result<bool, WorkerError> {
            Ok(true)
        }
        fn requires_existing_artifact_paths(&self) -> bool {
            false
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let cfg = WorkerConfig {
        node_name: "metal-warm-replace-node".into(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 64,
        uid_base: DEFAULT_UID_BASE,
    };
    let standby_uid = "11111111-2222-3333-4444-555555555555".to_owned();
    let vmm = Arc::new(WarmClaimVmm {
        standby_claim_uid: standby_uid.clone(),
        launches: AtomicU32::new(0),
        observed_disk_gibs: Mutex::new(Vec::new()),
    });
    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::clone(&cgroups) as _,
            Arc::new(InMemoryNetnsManager::default()),
            Arc::clone(&vmm) as _,
        )
        .unwrap(),
    );

    let created = manager
        .create_vm(create_req("vm-warm-1", 1, 1_024, 120))
        .await
        .unwrap();
    assert_eq!(created.claim_uid, standby_uid);
    assert_eq!(created.pod_uid(), standby_uid);

    // Stage disk growth anchored to the adopted standby claim_uid.
    let grow = manager
        .grow_disk(
            "vm-warm-1",
            GrowDiskRequest {
                disk_gib: 140,
                expected_claim_uid: Some(standby_uid.clone()),
            },
        )
        .await
        .unwrap();
    assert!(!grow.applied_online);
    assert_eq!(grow.record.resources.disk_gib, 120);
    assert_eq!(grow.record.desired_resources.unwrap().disk_gib, 140);

    // Async UID-fenced replacement rotates pod_uid, preserves claim_uid, and
    // boots the replacement with disk_gib=140 so grow_hosted_disks expands state.raw.
    let initiated = manager
        .replace_vm_async(
            "vm-warm-1",
            ReplaceVmRequest {
                expected_incarnation_uid: standby_uid.clone(),
                support_image: None,
            },
        )
        .unwrap();
    assert_eq!(initiated.status, ReplaceVmStatus::Replaced);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let replaced = loop {
        let rec = manager.get_vm("vm-warm-1").unwrap();
        if rec.phase == VmPhase::Running && rec.pod_uid() != standby_uid {
            break rec;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for async warm-pool VM replacement"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    assert_eq!(replaced.claim_uid, standby_uid);
    assert_ne!(replaced.pod_uid(), standby_uid);
    assert_eq!(replaced.resources.disk_gib, 140);
    assert!(replaced.desired_resources.is_none());
    assert_eq!(*vmm.observed_disk_gibs.lock().unwrap(), vec![120, 140]);

    let claim_uid_on_disk =
        std::fs::read_to_string(dir.path().join("vms/vm-warm-1/claim.uid")).unwrap();
    assert_eq!(claim_uid_on_disk.trim(), replaced.pod_uid());
}
