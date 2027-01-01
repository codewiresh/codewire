#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::confidential::ConfidentialLaunchSpec;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::memory_budget::{
    DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB, DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
    MemoryOvercommitRatio, OvercommitGateReason, WorkerMemoryPressure,
    idle_warm_slot_footprint_mib, proportional_vmm_overhead_mib,
    vm_proportional_memory_footprint_mib,
};
use codewire_metal_worker::memory_budget_metrics::{
    MEMORY_CURRENT_MIB_METRIC, MEMORY_EFFECTIVE_TOTAL_MIB_METRIC,
    MEMORY_LIMIT_REFRESHES_TOTAL_METRIC, MEMORY_OVERCOMMIT_CLAMPS_TOTAL_METRIC,
    MEMORY_OVERCOMMIT_CONFIGURED_RATIO_METRIC, MEMORY_OVERCOMMIT_EFFECTIVE_RATIO_METRIC,
    MEMORY_PSI_SOME_AVG10_BPS_METRIC,
};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_metrics_router, build_router};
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
        vmm_backend: Default::default(),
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
            max_disk_gib: None,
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
        proportional_vmm_overhead_mib(1_024),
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

    // 12 GiB active VM fits cleanly alongside the 8 CoW idle slots with zero eviction.
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-12g", 4, 12_288)).await,
        StatusCode::CREATED
    );
    assert_eq!(vmm.evicted_warm_standby_count(), 0);
    let cap_after_12g = get_capacity(&app).await;
    assert_eq!(
        cap_after_12g.used_memory_mib,
        expected_warm_and_base + vm_proportional_memory_footprint_mib(12_288)
    );

    // A 3 GiB active VM needs 15,544 MiB total active, which fits within
    // 15,872 MiB allocatable ONLY after evicting idle warm standbys!
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-3g-evict", 2, 3_072)).await,
        StatusCode::CREATED
    );
    assert!(
        vmm.evicted_warm_standby_count() >= 6,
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
                max_disk_gib: None,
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
                max_disk_gib: None,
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
            max_disk_gib: None,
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
            max_disk_gib: None,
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

    // Active VM consumes 7,520 + 90 = 7,610 MiB, leaving 15,872 - 7,610 = 8,262 MiB
    // (< 8,288 MiB required for 8 GiB guest + 96 MiB proportional overhead, so the
    // in-flight 4c/8G standby's 192 MiB CoW reservation blocks admission until promoted).
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-active-base", 4, 7_494)).await,
        StatusCode::CREATED
    );
    // In-flight 4c/8G standby reserves 224 MiB CoW -> available drops to 8,096 MiB < 8,320 MiB.
    vmm.start_in_flight_warm_standby(WarmPoolSlotHint {
        vcpus: 4,
        memory_mib: 8_192,
        disk_gib: 20,
        max_vcpus: None,
        max_memory_mib: None,
        max_disk_gib: None,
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
        post_create_vm(&app, &make_create_req("sandbox-active-base", 4, 7_494)).await,
        StatusCode::CREATED
    );
    vmm.start_in_flight_warm_standby(WarmPoolSlotHint {
        vcpus: 4,
        memory_mib: 8_192,
        disk_gib: 20,
        max_vcpus: None,
        max_memory_mib: None,
        max_disk_gib: None,
        image_ref: None,
        nested_kvm: false,
        ready_count: 1,
    });

    // When the in-flight 4c/8G refill fails, its 192 MiB CoW reservation drops
    // to 0 and the woken 4c/8G create succeeds as a cold boot.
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

#[tokio::test]
async fn dynamic_cgroup_memory_max_refresh_updates_capacity_admission_and_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let cgroups = Arc::new(InMemoryCgroupManager::with_memory_limit_mib(16_384));
    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-dynamic-limit".into(),
                state_root: dir.path().join("state"),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 32,
                total_memory_mib: 65_536,
                max_vms: 64,
                uid_base: DEFAULT_UID_BASE,
            },
            cgroups.clone(),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .unwrap(),
    );
    let state = ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new(TEST_TOKEN.to_owned()),
    };
    let app = build_router(state.clone());
    let metrics_app = build_metrics_router(state);

    // Initially clamped to 16 GiB: 24 GiB VM is rejected.
    assert_eq!(get_capacity(&app).await.total_memory_mib, 16_384);
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-24g", 4, 24_576)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // Dynamically raise enclosing cgroup memory.max to 64 GiB without restarting worker.
    cgroups.set_memory_limit_mib(Some(65_536));
    assert_eq!(get_capacity(&app).await.total_memory_mib, 65_536);
    assert_eq!(
        post_create_vm(&app, &make_create_req("sandbox-24g", 4, 24_576)).await,
        StatusCode::CREATED
    );
    assert_eq!(manager.memory_budget_metrics().limit_refreshes_total(), 1);

    let metrics_resp = metrics_app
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
    let metrics_text = String::from_utf8(
        to_bytes(metrics_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_text.contains(&format!("{MEMORY_EFFECTIVE_TOTAL_MIB_METRIC} 65536")));
    assert!(metrics_text.contains(&format!("{MEMORY_LIMIT_REFRESHES_TOTAL_METRIC} 1")));
}

#[tokio::test]
async fn overcommit_allows_standard_vms_clamps_sev_snp_to_1x_and_gates_on_psi_with_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let cgroups = Arc::new(InMemoryCgroupManager::with_memory_limit_mib(16_384));
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_sev_snp_capable(true);
    let igvm_path = dir.path().join("coconut.igvm");
    std::fs::write(&igvm_path, b"synthetic-igvm-image").unwrap();
    let ratio = MemoryOvercommitRatio::parse("3.0").unwrap();
    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-overcommit-test".into(),
                state_root: dir.path().join("state"),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 32,
                total_memory_mib: 16_384,
                max_vms: 32,
                uid_base: DEFAULT_UID_BASE,
            },
            cgroups.clone(),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .unwrap()
        .with_igvm_path(igvm_path.clone())
        .with_memory_overcommit_ratio(ratio),
    );
    let state = ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new(TEST_TOKEN.to_owned()),
    };
    let app = build_router(state.clone());
    let metrics_app = build_metrics_router(state);

    // Confirm shared_memory_disabled remains true (shared=off,mergeable=off, no KSM).
    assert!(get_capacity(&app).await.shared_memory_disabled);

    // Healthy live cgroup RSS (25%) and low PSI (1.00% = 100 bps) enable 3.0x overcommit.
    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(4_096),
        memory_psi_some_avg10_bps: Some(100),
    });

    // Two 8 GiB standard VMs (2 * 8,288 = 16,576 MiB > 15,872 MiB physical allocatable)
    // succeed under 3.0x overcommit!
    assert_eq!(
        post_create_vm(&app, &make_create_req("std-8g-1", 2, 8_192)).await,
        StatusCode::CREATED
    );
    assert_eq!(
        post_create_vm(&app, &make_create_req("std-8g-2", 2, 8_192)).await,
        StatusCode::CREATED
    );

    // SEV-SNP confidential VM MUST be strictly clamped to 1.0x and rejected (503)
    // because active memory (16,576 MiB) already exceeds 1.0x physical allocatable (15,872 MiB).
    let mut conf_req = make_create_req("sev-2g-clamped", 2, 2_048);
    let init_data_toml = "version = \"0.1.0\"\nalgorithm = \"sha256\"\n".to_owned();
    conf_req.confidential = Some(
        ConfidentialLaunchSpec::from_init_data(
            init_data_toml,
            Some(igvm_path.display().to_string()),
        )
        .unwrap(),
    );
    assert_eq!(
        post_create_vm(&app, &conf_req).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        manager
            .memory_budget_metrics()
            .clamp_count(OvercommitGateReason::ConfidentialClamped),
        1
    );

    // Spike memory PSI to 10.00% (1000 bps) -> standard overcommit fails closed to 1.0x!
    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(4_096),
        memory_psi_some_avg10_bps: Some(1_000),
    });
    assert_eq!(
        post_create_vm(&app, &make_create_req("std-8g-psi-blocked", 2, 8_192)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        manager
            .memory_budget_metrics()
            .clamp_count(OvercommitGateReason::PsiPressure),
        1
    );

    // Verify Prometheus /metrics exports all memory budget & overcommit metrics.
    let metrics_resp = metrics_app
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
    let metrics_text = String::from_utf8(
        to_bytes(metrics_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_text.contains(&format!("{MEMORY_OVERCOMMIT_CONFIGURED_RATIO_METRIC} 3")));
    assert!(metrics_text.contains(&format!("{MEMORY_OVERCOMMIT_EFFECTIVE_RATIO_METRIC} 1")));
    assert!(metrics_text.contains(&format!("{MEMORY_CURRENT_MIB_METRIC} 4096")));
    assert!(metrics_text.contains(&format!("{MEMORY_PSI_SOME_AVG10_BPS_METRIC} 1000")));
    assert!(metrics_text.contains(&format!(
        "{MEMORY_OVERCOMMIT_CLAMPS_TOTAL_METRIC}{{reason=\"confidential_sev_snp\"}} 1"
    )));
    assert!(metrics_text.contains(&format!(
        "{MEMORY_OVERCOMMIT_CLAMPS_TOTAL_METRIC}{{reason=\"psi_pressure\"}} 1"
    )));
}

#[tokio::test]
async fn spillover_admission_rejects_new_vms_and_positive_resizes_at_82_percent_rss_with_metrics() {
    use codewire_metal_worker::memory_budget_metrics::{
        MEMORY_SPILLOVER_ACTIVE_METRIC, MEMORY_SPILLOVER_REJECTIONS_TOTAL_METRIC,
    };
    use codewire_metal_worker::types::ResizeVmRequest;

    let dir = tempfile::tempdir().unwrap();
    let cgroups = Arc::new(InMemoryCgroupManager::with_memory_limit_mib(16_384));
    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-spillover-test".into(),
                state_root: dir.path().join("state"),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 32,
                total_memory_mib: 16_384,
                max_vms: 32,
                uid_base: DEFAULT_UID_BASE,
            },
            cgroups.clone(),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .unwrap()
        .with_memory_overcommit_ratio(MemoryOvercommitRatio::parse("3.0").unwrap()),
    );
    let state = ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new(TEST_TOKEN.to_owned()),
    };
    let app = build_router(state.clone());
    let metrics_app = build_metrics_router(state);

    // Below spillover (50% RSS): VM creation succeeds.
    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(8_192),
        memory_psi_some_avg10_bps: Some(0),
    });
    assert_eq!(
        post_create_vm(&app, &make_create_req("vm-base", 2, 2_048)).await,
        StatusCode::CREATED
    );

    // At 82% RSS (13,435 / 16,384): spillover rejects both new VM placement and
    // positive memory resize even though nominal capacity has ample room.
    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(13_435),
        memory_psi_some_avg10_bps: Some(0),
    });
    assert_eq!(
        post_create_vm(&app, &make_create_req("vm-spilled", 2, 2_048)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let resize_err = manager
        .resize_vm(
            "vm-base",
            ResizeVmRequest {
                vcpus: 2,
                memory_mib: 4_096,
                expected_incarnation_uid: None,
            },
        )
        .await
        .expect_err("positive resize must fail closed during 82% spillover");
    assert!(
        resize_err.to_string().contains("memory spillover active"),
        "unexpected resize error: {resize_err}"
    );
    assert_eq!(
        manager.memory_budget_metrics().spillover_rejections_total(),
        2
    );

    let metrics_resp = metrics_app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let metrics_text = String::from_utf8(
        to_bytes(metrics_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_text.contains(&format!("{MEMORY_SPILLOVER_ACTIVE_METRIC} 1")));
    assert!(metrics_text.contains(&format!("{MEMORY_SPILLOVER_REJECTIONS_TOTAL_METRIC} 2")));

    // Dropping below 82% restores admission immediately.
    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(9_000),
        memory_psi_some_avg10_bps: Some(0),
    });
    assert_eq!(
        post_create_vm(&app, &make_create_req("vm-recovered", 2, 2_048)).await,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn closed_loop_balloon_reclaimer_inflates_holds_deflates_and_skips_sev_snp() {
    use codewire_metal_worker::balloon_reclaimer::{BalloonPressureZone, BalloonReclaimerConfig};
    use codewire_metal_worker::cgroup::CgroupVmStats;
    use codewire_metal_worker::memory_budget_metrics::{
        BALLOON_ADJUSTMENTS_TOTAL_METRIC, BALLOON_RECLAIM_CYCLES_TOTAL_METRIC,
        BALLOON_RECLAIMED_MIB_METRIC,
    };

    let dir = tempfile::tempdir().unwrap();
    let cgroups = Arc::new(InMemoryCgroupManager::with_memory_limit_mib(16_384));
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_sev_snp_capable(true);
    let igvm_path = dir.path().join("coconut.igvm");
    std::fs::write(&igvm_path, b"synthetic-igvm-image").unwrap();

    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-balloon-test".into(),
                state_root: dir.path().join("state"),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 32,
                total_memory_mib: 16_384,
                max_vms: 32,
                uid_base: DEFAULT_UID_BASE,
            },
            cgroups.clone(),
            Arc::new(InMemoryNetnsManager::default()),
            vmm.clone(),
        )
        .unwrap()
        .with_igvm_path(igvm_path.clone())
        .with_memory_overcommit_ratio(MemoryOvercommitRatio::parse("3.0").unwrap()),
    );
    let state = ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new(TEST_TOKEN.to_owned()),
    };
    let app = build_router(state.clone());
    let metrics_app = build_metrics_router(state);

    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(4_096),
        memory_psi_some_avg10_bps: Some(0),
    });

    // Launch an idle standard VM, a hot standard VM, and a confidential SEV-SNP VM.
    assert_eq!(
        post_create_vm(&app, &make_create_req("vm-idle", 2, 4_096)).await,
        StatusCode::CREATED
    );
    assert_eq!(
        post_create_vm(&app, &make_create_req("vm-hot", 2, 4_096)).await,
        StatusCode::CREATED
    );
    let mut conf_req = make_create_req("vm-sev", 2, 4_096);
    conf_req.confidential = Some(
        ConfidentialLaunchSpec::from_init_data(
            "version = \"0.1.0\"\nalgorithm = \"sha256\"\n".to_owned(),
            Some(igvm_path.display().to_string()),
        )
        .unwrap(),
    );
    assert_eq!(post_create_vm(&app, &conf_req).await, StatusCode::CREATED);

    let idle_cg = PathBuf::from("/sys/fs/cgroup/cw-metal-worker.slice/vm-vm-idle");
    let hot_cg = PathBuf::from("/sys/fs/cgroup/cw-metal-worker.slice/vm-vm-hot");
    let sev_cg = PathBuf::from("/sys/fs/cgroup/cw-metal-worker.slice/vm-vm-sev");
    cgroups.set_stats(
        &idle_cg,
        CgroupVmStats {
            memory_current_bytes: 512 * 1024 * 1024,
            ..CgroupVmStats::default()
        },
    );
    cgroups.set_stats(
        &hot_cg,
        CgroupVmStats {
            memory_current_bytes: 3_900 * 1024 * 1024,
            ..CgroupVmStats::default()
        },
    );
    cgroups.set_stats(
        &sev_cg,
        CgroupVmStats {
            memory_current_bytes: 512 * 1024 * 1024,
            ..CgroupVmStats::default()
        },
    );

    let cfg = BalloonReclaimerConfig {
        enabled: true,
        ..BalloonReclaimerConfig::default()
    };

    // 1. At 72% host RSS -> Reclaim inflates only `vm-idle` by 256 MiB.
    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(11_800),
        memory_psi_some_avg10_bps: Some(0),
    });
    let s1 = manager.reclaim_balloon_once(&cfg).await;
    assert_eq!(s1.zone, Some(BalloonPressureZone::Reclaim));
    assert_eq!(s1.succeeded, 1);
    assert_eq!(s1.failed, 0);
    assert_eq!(s1.total_reclaimed_mib, 256);
    assert_eq!(vmm.balloon_bytes("vm-idle"), 256 * 1024 * 1024);
    assert_eq!(vmm.balloon_bytes("vm-hot"), 0);
    assert_eq!(vmm.balloon_bytes("vm-sev"), 0);

    // 2. At 67% host RSS -> Hold band: no churn while `vm-idle` stays idle.
    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(11_000),
        memory_psi_some_avg10_bps: Some(0),
    });
    let s2 = manager.reclaim_balloon_once(&cfg).await;
    assert_eq!(s2.zone, Some(BalloonPressureZone::Hold));
    assert_eq!(s2.attempted, 0);
    assert_eq!(s2.total_reclaimed_mib, 256);

    // 3. `vm-idle` suddenly becomes hot (3,900 MiB RSS) while still in Hold ->
    // defensive deflation immediately returns its RAM.
    cgroups.set_stats(
        &idle_cg,
        CgroupVmStats {
            memory_current_bytes: 3_900 * 1024 * 1024,
            ..CgroupVmStats::default()
        },
    );
    let s3 = manager.reclaim_balloon_once(&cfg).await;
    assert_eq!(s3.zone, Some(BalloonPressureZone::Hold));
    assert_eq!(s3.succeeded, 1);
    assert_eq!(s3.total_reclaimed_mib, 0);
    assert_eq!(vmm.balloon_bytes("vm-idle"), 0);

    // 4. `vm-idle` cools down again, inflates at 72%, then host drops to 60% ->
    // Release band deflates back to 0.
    cgroups.set_stats(
        &idle_cg,
        CgroupVmStats {
            memory_current_bytes: 512 * 1024 * 1024,
            ..CgroupVmStats::default()
        },
    );
    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(11_800),
        memory_psi_some_avg10_bps: Some(0),
    });
    let s4 = manager.reclaim_balloon_once(&cfg).await;
    assert_eq!(s4.total_reclaimed_mib, 256);

    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(9_800), // 59.8% < 65%
        memory_psi_some_avg10_bps: Some(0),
    });
    let s5 = manager.reclaim_balloon_once(&cfg).await;
    assert_eq!(s5.zone, Some(BalloonPressureZone::Release));
    assert_eq!(s5.succeeded, 1);
    assert_eq!(s5.total_reclaimed_mib, 0);
    assert_eq!(vmm.balloon_bytes("vm-idle"), 0);
    assert_eq!(vmm.balloon_bytes("vm-sev"), 0);

    // Verify Prometheus /metrics exports all balloon reclaimer counters & gauge.
    let metrics_resp = metrics_app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let metrics_text = String::from_utf8(
        to_bytes(metrics_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_text.contains(&format!(
        "{BALLOON_RECLAIM_CYCLES_TOTAL_METRIC}{{zone=\"reclaim\"}} 2"
    )));
    assert!(metrics_text.contains(&format!(
        "{BALLOON_RECLAIM_CYCLES_TOTAL_METRIC}{{zone=\"hold\"}} 2"
    )));
    assert!(metrics_text.contains(&format!(
        "{BALLOON_RECLAIM_CYCLES_TOTAL_METRIC}{{zone=\"release\"}} 1"
    )));
    assert!(metrics_text.contains(&format!(
        "{BALLOON_ADJUSTMENTS_TOTAL_METRIC}{{direction=\"inflate\",result=\"ok\"}} 2"
    )));
    assert!(metrics_text.contains(&format!(
        "{BALLOON_ADJUSTMENTS_TOTAL_METRIC}{{direction=\"deflate\",result=\"ok\"}} 2"
    )));
    assert!(metrics_text.contains(&format!("{BALLOON_RECLAIMED_MIB_METRIC} 0")));
}

#[tokio::test]
async fn capacity_advertises_schedulable_memory_for_overcommit_and_clamps_under_pressure() {
    let dir = tempfile::tempdir().unwrap();
    let cgroups = Arc::new(InMemoryCgroupManager::default());
    // Healthy live cgroup RSS & PSI (well below 80% RSS / 10% PSI).
    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(4_096),
        memory_psi_some_avg10_bps: Some(50),
    });
    let cfg = WorkerConfig {
        node_name: "metal-cap-overcommit".to_owned(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 64,
        total_memory_mib: 16_384,
        max_vms: 64,
        uid_base: DEFAULT_UID_BASE,
    };
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            cgroups.clone(),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .unwrap()
        .with_memory_overcommit_ratio(MemoryOvercommitRatio::from_f64(3.0).unwrap()),
    );

    // 1. Healthy 3.0x overcommit: schedulable_memory_mib = headroom (512) + 3 * (16384 - 512) = 48128.
    let cap = manager.capacity();
    assert_eq!(cap.total_memory_mib, 16_384);
    assert_eq!(
        cap.schedulable_memory_mib,
        Some(
            DEFAULT_WORKER_MEMORY_HEADROOM_MIB + 3 * (16_384 - DEFAULT_WORKER_MEMORY_HEADROOM_MIB)
        )
    );
    assert_eq!(
        cap.effective_schedulable_memory_mib(false),
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB + 3 * (16_384 - DEFAULT_WORKER_MEMORY_HEADROOM_MIB)
    );
    assert_eq!(
        cap.effective_schedulable_memory_mib(true),
        16_384,
        "SEV-SNP confidential VMs stay strictly at 1.0x physical RAM"
    );

    // 2. PSI spike clamps effective overcommit to 1.0x (schedulable_memory_mib = None).
    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(4_096),
        memory_psi_some_avg10_bps: Some(1_000),
    });
    let cap_psi = manager.capacity();
    assert_eq!(cap_psi.schedulable_memory_mib, None);
    assert_eq!(cap_psi.effective_schedulable_memory_mib(false), 16_384);

    // 3. 82% RSS spillover (13,435 / 16,384 MiB) clamps schedulable_memory_mib to Some(0).
    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(13_435),
        memory_psi_some_avg10_bps: Some(0),
    });
    let cap_spill = manager.capacity();
    assert_eq!(cap_spill.schedulable_memory_mib, Some(0));
    assert_eq!(cap_spill.effective_schedulable_memory_mib(false), 0);
    assert_eq!(cap_spill.effective_schedulable_memory_mib(true), 0);
}
