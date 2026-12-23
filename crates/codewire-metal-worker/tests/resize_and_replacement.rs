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
        image_digest: None,
        image_ref: None,
        virtual_ip: None,
        tenant_vni: None,
        migration_epoch: None,
        dedicated_cpu: false,
        inline_binding: None,
        confidential: None,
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

    let after_grow_cap = manager.capacity();
    assert_eq!(after_grow_cap.used_vcpus, 4);
    assert_eq!(after_grow_cap.used_memory_mib, initial_used_mem + 2_048);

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
    assert_eq!(manager.capacity().used_memory_mib, initial_used_mem + 2_048);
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
    assert_eq!(manager.capacity().used_vcpus, 1);
    assert_eq!(manager.capacity().used_memory_mib, initial_used_mem - 1_024);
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
