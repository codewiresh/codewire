#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::memory_budget::{
    DEFAULT_WORKER_MEMORY_HEADROOM_MIB, PER_VM_MEMORY_OVERHEAD_MIB,
};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{
    CreateVmRequest, LaunchMode, NodeCapacity, VmResources, WarmPoolSlotHint,
};
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;
use tower::ServiceExt as _;

const TEST_TOKEN: &str = "mem-headroom-test-token";

fn make_create_req(vm_id: &str, vcpus: u32, memory_mib: u32) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-mem-test".to_owned(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus,
            memory_mib,
            disk_gib: 20,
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
    }
}

async fn get_capacity(app: &axum::Router) -> NodeCapacity {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/capacity")
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

async fn post_create_vm(app: &axum::Router, req: &CreateVmRequest) -> StatusCode {
    let payload = serde_json::to_vec(req).unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/vms")
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    resp.status()
}

async fn delete_vm(app: &axum::Router, vm_id: &str) -> StatusCode {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/v1/vms/{vm_id}"))
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    resp.status()
}

#[tokio::test]
async fn warm_pool_and_cgroup_cap_reject_12gib_vm_with_503_instead_of_overcommit() {
    let dir = tempfile::tempdir().unwrap();
    let vmm = Arc::new(InProcessVmmBackend::new());
    // 8 resident warm-pool VMs of 1 GiB each (mirrors Dev cgroup OOM incident).
    vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 120,
            image_ref: None,
            ready_count: 8,
        }],
        Vec::new(),
    );

    // Worker config advertises 256 GiB host RAM, while the enclosing Pod
    // cgroup v2 `memory.max` is capped at 16 GiB (16,384 MiB).
    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-cgroup-16gi".into(),
                state_root: dir.path().join("state"),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 32,
                total_memory_mib: 262_144,
                max_vms: 64,
                uid_base: DEFAULT_UID_BASE,
            },
            Arc::new(InMemoryCgroupManager::with_memory_limit_mib(16_384)),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .unwrap(),
    );
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(TEST_TOKEN.to_owned()),
    });

    let expected_warm_and_base =
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB + 8 * (1024 + PER_VM_MEMORY_OVERHEAD_MIB);
    let cap = get_capacity(&app).await;
    assert_eq!(
        cap.total_memory_mib, 16_384,
        "/v1/capacity must clamp total_memory_mib to the Pod cgroup limit"
    );
    assert_eq!(
        cap.used_memory_mib, expected_warm_and_base,
        "/v1/capacity must reserve worker base headroom plus warm-pool VMs and per-VM overhead"
    );

    // 12 GiB guest VM would overcommit the 16 GiB Pod cgroup -> must reject with 503.
    let status_12g = post_create_vm(&app, &make_create_req("sandbox-12g", 4, 12_288)).await;
    assert_eq!(status_12g, StatusCode::SERVICE_UNAVAILABLE);

    // 4 GiB guest VM fits within the remaining 6,656 MiB headroom -> 201 Created.
    let status_4g_a = post_create_vm(&app, &make_create_req("sandbox-4g-a", 2, 4_096)).await;
    assert_eq!(status_4g_a, StatusCode::CREATED);

    let cap_after_a = get_capacity(&app).await;
    assert_eq!(
        cap_after_a.used_memory_mib,
        expected_warm_and_base + 4_096 + PER_VM_MEMORY_OVERHEAD_MIB
    );

    // Second 4 GiB guest VM exceeds remaining headroom -> 503 Service Unavailable.
    let status_4g_b = post_create_vm(&app, &make_create_req("sandbox-4g-b", 2, 4_096)).await;
    assert_eq!(status_4g_b, StatusCode::SERVICE_UNAVAILABLE);

    // Destroying the first 4 GiB VM releases its guest + overhead reservation cleanly.
    assert_eq!(
        delete_vm(&app, "sandbox-4g-a").await,
        StatusCode::NO_CONTENT
    );
    let cap_after_delete = get_capacity(&app).await;
    assert_eq!(cap_after_delete.used_memory_mib, expected_warm_and_base);
}

#[tokio::test]
async fn worker_base_and_vmm_overhead_prevent_full_cgroup_packing_even_without_warm_pool() {
    let dir = tempfile::tempdir().unwrap();
    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-overhead-16gi".into(),
                state_root: dir.path().join("state"),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 16,
                total_memory_mib: 16_384,
                max_vms: 16,
                uid_base: DEFAULT_UID_BASE,
            },
            Arc::new(InMemoryCgroupManager::with_memory_limit_mib(16_384)),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .unwrap(),
    );
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(TEST_TOKEN.to_owned()),
    });

    // 16 GiB guest VM leaves zero room for worker base (512 MiB) + VMM overhead (128 MiB).
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-16g", 4, 16_384)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // 15 GiB guest VM (512 + 15360 + 128 = 16000 MiB <= 16384 MiB) is admitted.
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-15g", 4, 15_360)).await,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn large_shape_warm_standby_is_admitted_without_double_counting_memory() {
    let dir = tempfile::tempdir().unwrap();
    let vmm = Arc::new(InProcessVmmBackend::new());
    // 32 GiB node with 1 ready 8c/16G warm standby (16,512 MiB) already resident.
    vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 8,
            memory_mib: 16_384,
            disk_gib: 20,
            image_ref: None,
            ready_count: 1,
        }],
        Vec::new(),
    );

    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-32gi-multishape".into(),
                state_root: dir.path().join("state"),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 32,
                total_memory_mib: 32_768,
                max_vms: 32,
                uid_base: DEFAULT_UID_BASE,
            },
            Arc::new(InMemoryCgroupManager::with_memory_limit_mib(32_768)),
            Arc::new(InMemoryNetnsManager::default()),
            vmm.clone(),
        )
        .unwrap(),
    );
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(TEST_TOKEN.to_owned()),
    });

    // Claiming the ready 8c/16G warm standby transfers its already-accounted
    // 16,512 MiB from warm_pool to active instead of double-counting (which
    // would exceed 32,768 - 512 = 32,256 MiB and falsely return 503).
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-8c-16g-warm", 8, 16_384)).await,
        StatusCode::CREATED
    );

    // Clear the warm standby hint to reflect the standby having been popped.
    vmm.set_scheduler_hints(Vec::new(), Vec::new());

    // A second 8c/16G cold boot exceeds 32,256 MiB (16,512 + 16,512 = 33,024)
    // and must still fail closed with 503.
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-8c-16g-second", 8, 16_384)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn matching_create_waits_for_in_flight_warm_standby_refill_instead_of_503() {
    let dir = tempfile::tempdir().unwrap();
    let vmm = Arc::new(InProcessVmmBackend::new());
    // Mirror Dev 16 GiB worker during the 2c/8G -> 4c/8G refill window (#8109):
    // 3x 1 GiB standbys ready (3 * 1152 = 3456 MiB) + 1x 8 GiB burst standby
    // (8c/8192MiB/20GiB) currently mid-boot (8320 MiB) = 11776 MiB warm_pool.
    vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 8,
            memory_mib: 1_024,
            disk_gib: 20,
            image_ref: None,
            ready_count: 3,
        }],
        Vec::new(),
    );
    vmm.start_in_flight_warm_standby(WarmPoolSlotHint {
        vcpus: 8,
        memory_mib: 8_192,
        disk_gib: 20,
        image_ref: None,
        ready_count: 1,
    });

    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-dev-16gi-refill".into(),
                state_root: dir.path().join("state"),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 8,
                total_memory_mib: 16_384,
                max_vms: 16,
                uid_base: DEFAULT_UID_BASE,
            },
            Arc::new(InMemoryCgroupManager::with_memory_limit_mib(16_384)),
            Arc::new(InMemoryNetnsManager::default()),
            vmm.clone(),
        )
        .unwrap()
        .with_cpu_burst_max_vcpus(8),
    );
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(TEST_TOKEN.to_owned()),
    });

    // Non-matching 12 GiB VM must fail closed immediately with 503 (never wait
    // on an unrelated 8 GiB refill).
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-12g-mismatch", 4, 12_288)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // Matching 4c/8G VM (burst-normalized to 8c/8192MiB/20GiB) waits for the
    // in-flight refill to promote into `ready`, claims its warm credit, and
    // succeeds with 201 Created without exceeding the 16 GiB cgroup ceiling.
    let vmm_bg = Arc::clone(&vmm);
    let refill_task = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        vmm_bg.finish_in_flight_warm_standby(true);
    });
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-4c-8g-refill", 4, 8_192)).await,
        StatusCode::CREATED
    );
    refill_task.await.unwrap();
}

#[tokio::test]
async fn failed_in_flight_warm_refill_wakes_waiter_and_falls_back_to_cold_boot() {
    let dir = tempfile::tempdir().unwrap();
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 8,
            memory_mib: 1_024,
            disk_gib: 20,
            image_ref: None,
            ready_count: 3,
        }],
        Vec::new(),
    );
    vmm.start_in_flight_warm_standby(WarmPoolSlotHint {
        vcpus: 8,
        memory_mib: 8_192,
        disk_gib: 20,
        image_ref: None,
        ready_count: 1,
    });

    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-dev-16gi-refill-fail".into(),
                state_root: dir.path().join("state"),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 8,
                total_memory_mib: 16_384,
                max_vms: 16,
                uid_base: DEFAULT_UID_BASE,
            },
            Arc::new(InMemoryCgroupManager::with_memory_limit_mib(16_384)),
            Arc::new(InMemoryNetnsManager::default()),
            vmm.clone(),
        )
        .unwrap()
        .with_cpu_burst_max_vcpus(8),
    );
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(TEST_TOKEN.to_owned()),
    });

    // When the in-flight 8 GiB refill fails, its 8320 MiB reservation drops to
    // 0 and the woken 4c/8G create succeeds as a cold boot (3456 + 8320 + 512
    // = 12288 <= 16384 MiB).
    let vmm_bg = Arc::clone(&vmm);
    let refill_task = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        vmm_bg.finish_in_flight_warm_standby(false);
    });
    assert_eq!(
        post_create_vm(
            &app,
            &make_create_req("sandbox-4c-8g-cold-fallback", 4, 8_192)
        )
        .await,
        StatusCode::CREATED
    );
    refill_task.await.unwrap();
}
