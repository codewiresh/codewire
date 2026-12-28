#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::memory_budget::{
    DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB, DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
    PER_VM_MEMORY_OVERHEAD_MIB, WorkerMemoryPressure, idle_warm_slot_footprint_mib,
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
        nested_kvm: false,
        volumes: Vec::new(),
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
async fn cow_warm_pool_accounts_idle_working_set_evicts_idle_first_and_never_overcommits_active() {
    let dir = tempfile::tempdir().unwrap();
    let vmm = Arc::new(InProcessVmmBackend::new());
    // 8 idle 1 GiB warm standbys: CoW footprint = 8 * (96 + 128) = 1,792 MiB
    // instead of 9,216 MiB nominal.
    vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 1,
            memory_mib: 1_024,
            disk_gib: 120,
            max_vcpus: None,
            max_memory_mib: None,
            image_ref: None,
            nested_kvm: false,
            ready_count: 8,
        }],
        Vec::new(),
    );

    // Worker config advertises 256 GiB host RAM while Pod cgroup caps at 16 GiB.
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
            vmm.clone(),
        )
        .unwrap(),
    );
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(TEST_TOKEN.to_owned()),
    });

    let slot_cow_mib = idle_warm_slot_footprint_mib(
        1_024,
        PER_VM_MEMORY_OVERHEAD_MIB,
        DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
    );
    let expected_warm_mib = 8 * slot_cow_mib;
    let expected_warm_and_base = DEFAULT_WORKER_MEMORY_HEADROOM_MIB + expected_warm_mib;
    let cap = get_capacity(&app).await;
    assert_eq!(
        cap.total_memory_mib, 16_384,
        "/v1/capacity must clamp total_memory_mib to the Pod cgroup limit"
    );
    assert_eq!(cap.warm_pool_memory_mib, Some(expected_warm_mib));
    assert_eq!(cap.warm_pool_slot_memory_mib, Some(slot_cow_mib));
    assert_eq!(
        cap.used_memory_mib, expected_warm_and_base,
        "/v1/capacity must reserve worker headroom plus CoW idle warm-pool working set"
    );

    // 12 GiB active VM (12,416 MiB nominal) fits cleanly alongside the 8 CoW
    // idle slots (512 + 1,792 + 12,416 = 14,720 <= 16,384) with zero eviction.
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-12g", 4, 12_288)).await,
        StatusCode::CREATED
    );
    assert_eq!(vmm.evicted_warm_standby_count(), 0);
    let cap_after_12g = get_capacity(&app).await;
    assert_eq!(
        cap_after_12g.used_memory_mib,
        expected_warm_and_base + 12_288 + PER_VM_MEMORY_OVERHEAD_MIB
    );

    // A 3 GiB active VM (3,200 MiB) needs 15,616 MiB total active, which fits
    // within 15,872 MiB allocatable ONLY after evicting idle warm standbys!
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-3g-evict", 2, 3_072)).await,
        StatusCode::CREATED
    );
    assert!(
        vmm.evicted_warm_standby_count() >= 7,
        "must evict enough idle warm slots to keep active + idle + headroom <= 16384 MiB"
    );

    // A further 1 GiB VM (1,152 MiB) would exceed 100% nominal active ceiling
    // (12,416 + 3,200 + 1,152 = 16,768 > 15,872) -> must fail closed with 503.
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-1g-over", 1, 1_024)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // Destroying both active VMs releases 100% of their nominal reservations.
    assert_eq!(delete_vm(&app, "sandbox-12g").await, StatusCode::NO_CONTENT);
    assert_eq!(
        delete_vm(&app, "sandbox-3g-evict").await,
        StatusCode::NO_CONTENT
    );
    let cap_after_delete = get_capacity(&app).await;
    let remaining_warm = cap_after_delete.warm_pool_memory_mib.unwrap_or(0);
    assert_eq!(
        cap_after_delete.used_memory_mib,
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB + remaining_warm
    );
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
async fn large_shape_warm_standby_reserves_100pct_active_ram_on_claim_and_evicts_non_matching_first()
 {
    let dir = tempfile::tempdir().unwrap();
    let vmm = Arc::new(InProcessVmmBackend::new());
    // 32 GiB node with 1 ready 8c/16G warm standby + 2 idle 1c/1G standbys.
    // Total CoW idle footprint = 3 * 224 = 672 MiB.
    vmm.set_scheduler_hints(
        vec![
            WarmPoolSlotHint {
                vcpus: 8,
                memory_mib: 16_384,
                disk_gib: 20,
                max_vcpus: None,
                max_memory_mib: None,
                image_ref: None,
                nested_kvm: false,
                ready_count: 1,
            },
            WarmPoolSlotHint {
                vcpus: 1,
                memory_mib: 1_024,
                disk_gib: 20,
                max_vcpus: None,
                max_memory_mib: None,
                image_ref: None,
                nested_kvm: false,
                ready_count: 2,
            },
        ],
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

    // Claiming the ready 8c/16G warm standby credits only its 224 MiB idle CoW
    // slot while strictly reserving 100% of its 16,512 MiB active footprint.
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-8c-16g-warm", 8, 16_384)).await,
        StatusCode::CREATED
    );

    // Pop the claimed 8c/16G slot while leaving the 2 idle 1c/1G slots resident.
    vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 1,
            memory_mib: 1_024,
            disk_gib: 20,
            max_vcpus: None,
            max_memory_mib: None,
            image_ref: None,
            nested_kvm: false,
            ready_count: 2,
        }],
        Vec::new(),
    );

    // A second 8c/16G VM exceeds 32,256 MiB allocatable (16,512 + 16,512 = 33,024)
    // and must fail closed with 503 even after evicting the 2 idle 1c/1G slots.
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-8c-16g-second", 8, 16_384)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn real_cgroup_rss_guardrail_fails_closed_even_when_nominal_accounting_has_headroom() {
    let dir = tempfile::tempdir().unwrap();
    let cgroups = Arc::new(InMemoryCgroupManager::with_memory_limit_mib(16_384));
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 1,
            memory_mib: 1_024,
            disk_gib: 20,
            max_vcpus: None,
            max_memory_mib: None,
            image_ref: None,
            nested_kvm: false,
            ready_count: 2,
        }],
        Vec::new(),
    );

    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-rss-guardrail".into(),
                state_root: dir.path().join("state"),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 16,
                total_memory_mib: 16_384,
                max_vms: 16,
                uid_base: DEFAULT_UID_BASE,
            },
            cgroups.clone(),
            Arc::new(InMemoryNetnsManager::default()),
            vmm.clone(),
        )
        .unwrap(),
    );
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(TEST_TOKEN.to_owned()),
    });

    // Simulate kernel cgroup real RSS already within 512 MiB headroom of the
    // 16 GiB ceiling (15,900 + 512 > 16,384) while active nominal = 0.
    // Admission evicts idle warm standbys first, then STILL fails closed with
    // 503 because real RSS remained above the safety ceiling.
    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(15_900),
        memory_psi_some_avg10_bps: Some(0),
    });
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-rss-blocked", 1, 1_024)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(
        vmm.evicted_warm_standby_count() > 0,
        "real RSS breach must evict idle warm standbys before failing closed"
    );

    // Once real cgroup RSS drops back below ceiling - headroom, admission succeeds.
    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(8_192),
        memory_psi_some_avg10_bps: Some(0),
    });
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-rss-ok", 1, 1_024)).await,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn matching_create_waits_for_in_flight_warm_standby_refill_instead_of_503() {
    let dir = tempfile::tempdir().unwrap();
    let vmm = Arc::new(InProcessVmmBackend::new());
    // Fill a 16 GiB node tightly with active VMs + 1 in-flight matching 4c/8G
    // warm standby (224 MiB CoW) so the remaining headroom (8,192 MiB) is
    // 128 MiB short of 8,320 MiB until the in-flight standby promotes and
    // supplies its 224 MiB CoW warm credit.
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
        .unwrap(),
    );
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(TEST_TOKEN.to_owned()),
    });

    // Active VM consumes 7,424 + 128 = 7,552 MiB, leaving 15,872 - 7,552 = 8,320 MiB.
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-active-base", 4, 7_424)).await,
        StatusCode::CREATED
    );
    // In-flight 4c/8G standby reserves 224 MiB CoW -> available drops to 8,096 MiB < 8,320 MiB.
    vmm.start_in_flight_warm_standby(WarmPoolSlotHint {
        vcpus: 4,
        memory_mib: 8_192,
        disk_gib: 20,
        max_vcpus: None,
        max_memory_mib: None,
        image_ref: None,
        nested_kvm: false,
        ready_count: 1,
    });

    // Non-matching 12 GiB VM fails closed immediately with 503.
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-12g-mismatch", 4, 12_288)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // Matching 4c/8G VM waits for the in-flight 4c/8G refill to promote,
    // claims its 224 MiB CoW credit, and reserves 100% of its 8,320 MiB nominal
    // footprint (7,552 + 8,320 = 15,872 <= 15,872 MiB).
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
        .unwrap(),
    );
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(TEST_TOKEN.to_owned()),
    });

    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-active-base", 4, 7_424)).await,
        StatusCode::CREATED
    );
    vmm.start_in_flight_warm_standby(WarmPoolSlotHint {
        vcpus: 4,
        memory_mib: 8_192,
        disk_gib: 20,
        max_vcpus: None,
        max_memory_mib: None,
        image_ref: None,
        nested_kvm: false,
        ready_count: 1,
    });

    // When the in-flight 4c/8G refill fails, its 224 MiB CoW reservation drops
    // to 0 and the woken 4c/8G create succeeds as a cold boot (7,552 + 8,320 = 15,872).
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
