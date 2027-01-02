#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::confidential::ConfidentialLaunchSpec;
use codewire_metal_worker::control_manifest::ControlManifestStore;
use codewire_metal_worker::cpu_budget::CpuOvercommitRatio;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::migration::PrepareMigrationRequest;
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::overlay::derive_tenant_vni;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{
    CreateVmRequest, LaunchMode, NodeCapacity, ResizeVmRequest, VmRecord, VmResources,
    WarmPoolSlotHint,
};
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;
use tower::ServiceExt as _;

const TEST_TOKEN: &str = "cpu-overcommit-test-token";

fn make_create_req(
    vm_id: &str,
    vcpus: u32,
    memory_mib: u32,
    dedicated_cpu: bool,
) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-cpu-test".to_owned(),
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
        dedicated_cpu,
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

async fn post_resize_vm(
    app: &axum::Router,
    vm_id: &str,
    vcpus: u32,
    memory_mib: u32,
) -> StatusCode {
    let payload = serde_json::to_vec(&ResizeVmRequest {
        vcpus,
        memory_mib,
        expected_incarnation_uid: None,
    })
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/vms/{vm_id}/resize"))
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    resp.status()
}

fn build_worker_app(
    tmp: &tempfile::TempDir,
    total_vcpus: u32,
    total_memory_mib: u32,
    cpu_overcommit_ratio: CpuOvercommitRatio,
    sev_snp_capable: bool,
) -> axum::Router {
    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let netns = Arc::new(InMemoryNetnsManager::default());
    let vmm = Arc::new(InProcessVmmBackend::new());
    let config = WorkerConfig {
        node_name: "fra-test".into(),
        state_root: tmp.path().join("state"),
        kernel_path: PathBuf::from("/boot/vmlinux"),
        snapshot_root: tmp.path().join("snapshots"),
        total_vcpus,
        total_memory_mib,
        max_vms: 512,
        uid_base: DEFAULT_UID_BASE,
    };
    let mut manager = MetalVmManager::new(config, cgroups, netns, vmm)
        .unwrap()
        .with_cpu_overcommit_ratio(cpu_overcommit_ratio);
    if sev_snp_capable {
        let igvm = tmp.path().join("stage0.igvm");
        std::fs::write(&igvm, b"igvm-test-fixture").unwrap();
        manager = manager
            .with_sev_snp_capable(true)
            .unwrap()
            .with_igvm_path(igvm);
    }
    build_router(ServerState {
        manager: Arc::new(manager),
        auth_token: Arc::new(TEST_TOKEN.into()),
    })
}

#[tokio::test]
async fn default_1x_cpu_overcommit_enforces_physical_vcpu_ceiling() {
    let tmp = tempfile::tempdir().unwrap();
    let app = build_worker_app(&tmp, 4, 32_768, CpuOvercommitRatio::ONE, false);

    let cap = get_capacity(&app).await;
    assert_eq!(cap.total_vcpus, 4);
    assert_eq!(cap.schedulable_vcpus, None);
    assert_eq!(cap.effective_schedulable_vcpus(false, false), 4);

    assert_eq!(
        post_create_vm(&app, &make_create_req("vm-1", 4, 1_024, false)).await,
        StatusCode::CREATED
    );
    assert_eq!(
        post_create_vm(&app, &make_create_req("vm-2", 1, 1_024, false)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn cpu_overcommit_4x_admits_shared_vms_past_physical_cores_and_reports_schedulable_vcpus() {
    let tmp = tempfile::tempdir().unwrap();
    let ratio = CpuOvercommitRatio::parse("4.0").unwrap();
    let app = build_worker_app(&tmp, 4, 65_536, ratio, false);

    let cap = get_capacity(&app).await;
    assert_eq!(cap.total_vcpus, 4);
    assert_eq!(cap.schedulable_vcpus, Some(16));
    assert_eq!(cap.effective_schedulable_vcpus(false, false), 16);
    assert_eq!(cap.effective_schedulable_vcpus(true, false), 4);
    assert_eq!(cap.effective_schedulable_vcpus(false, true), 4);

    // 4 shared VMs x 4 vCPUs = 16 vCPUs (4.0x of 4 physical vCPUs) must succeed.
    for idx in 1..=4 {
        assert_eq!(
            post_create_vm(
                &app,
                &make_create_req(&format!("shared-{idx}"), 4, 512, false)
            )
            .await,
            StatusCode::CREATED,
            "shared VM {idx} within 4.0x ceiling must be admitted"
        );
    }
    let cap_full = get_capacity(&app).await;
    assert_eq!(cap_full.used_vcpus, 16);

    // 17th vCPU exceeds 16 effective vCPUs and must be rejected.
    assert_eq!(
        post_create_vm(&app, &make_create_req("shared-5", 1, 512, false)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // A single VM requesting more than physical total_vcpus (5 > 4) must be rejected.
    let tmp_wide = tempfile::tempdir().unwrap();
    let app_wide = build_worker_app(&tmp_wide, 4, 65_536, ratio, false);
    assert_eq!(
        post_create_vm(&app_wide, &make_create_req("too-wide", 5, 512, false)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn reserved_cpu_and_confidential_vms_clamp_strictly_to_1x_physical_vcpus() {
    let tmp = tempfile::tempdir().unwrap();
    let ratio = CpuOvercommitRatio::parse("4.0").unwrap();
    let app = build_worker_app(&tmp, 4, 65_536, ratio, true);

    // Place a 2-vCPU reserved VM (within physical 4 vCPUs -> succeeds).
    assert_eq!(
        post_create_vm(&app, &make_create_req("res-1", 2, 1_024, true)).await,
        StatusCode::CREATED
    );
    // Place a 2-vCPU shared VM (total used_vcpus = 4 = physical ceiling -> succeeds).
    assert_eq!(
        post_create_vm(&app, &make_create_req("shared-1", 2, 1_024, false)).await,
        StatusCode::CREATED
    );

    // Now used_vcpus == 4 (physical 1.0x ceiling), while shared ceiling is 16.
    // A reserved-CPU VM MUST be rejected at 1.0x physical ceiling.
    assert_eq!(
        post_create_vm(&app, &make_create_req("res-over", 1, 1_024, true)).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "reserved-CPU VM must never oversubscribe physical cores"
    );

    // Live-resizing the existing reserved-CPU VM above physical ceiling (2 -> 3, total 5 > 4)
    // MUST also be rejected.
    assert_eq!(
        post_resize_vm(&app, "res-1", 3, 1_024).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "reserved-CPU VM resize must clamp to 1.0x physical cores"
    );

    // An AMD SEV-SNP confidential VM MUST also be rejected at 1.0x physical ceiling.
    let mut conf_req = make_create_req("conf-over", 1, 2_048, false);
    conf_req.confidential = Some(
        ConfidentialLaunchSpec::from_init_data(
            "version = \"0.1.0\"\nalgorithm = \"sha256\"\n".to_owned(),
            None,
        )
        .unwrap(),
    );
    assert_eq!(
        post_create_vm(&app, &conf_req).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "confidential SEV-SNP VM must never oversubscribe physical cores"
    );

    // Meanwhile, a shared-CPU VM is still admitted up to the 4.0x ceiling (used_vcpus 4 -> 8 <= 16).
    assert_eq!(
        post_create_vm(&app, &make_create_req("shared-2", 4, 1_024, false)).await,
        StatusCode::CREATED,
        "shared-CPU VM must still use 4.0x effective vCPU capacity"
    );
    // And resizing a shared-CPU VM within the 4.0x ceiling (2 -> 4, total 10 <= 16) succeeds.
    assert_eq!(
        post_resize_vm(&app, "shared-1", 4, 1_024).await,
        StatusCode::OK
    );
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
async fn warm_pool_eviction_gate_uses_effective_cpu_ceiling_above_1x_overcommit() {
    let tmp = tempfile::tempdir().unwrap();
    let vmm = Arc::new(InProcessVmmBackend::new());
    // 8 idle warm standbys consume 8 * (96 + 128) = 1,792 MiB of CoW idle RAM.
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
    let config = WorkerConfig {
        node_name: "fra-warm-overcommit".into(),
        state_root: tmp.path().join("state"),
        kernel_path: PathBuf::from("/boot/vmlinux"),
        snapshot_root: tmp.path().join("snapshots"),
        total_vcpus: 4,
        total_memory_mib: 7_680,
        max_vms: 64,
        uid_base: DEFAULT_UID_BASE,
    };
    let manager = Arc::new(
        MetalVmManager::new(
            config,
            Arc::new(InMemoryCgroupManager::with_memory_limit_mib(7_680)),
            Arc::new(InMemoryNetnsManager::default()),
            vmm.clone(),
        )
        .unwrap()
        .with_cpu_overcommit_ratio(CpuOvercommitRatio::parse("4.0").unwrap()),
    );
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(TEST_TOKEN.into()),
    });

    // Two 2-vCPU / 2 GiB shared VMs consume 4/4 physical cores (used_vcpus == total_vcpus)
    // and ~4,352 MiB active RAM alongside 512 MiB worker headroom + 1,792 MiB warm pool
    // = 6,656 MiB <= 8,192 MiB (no eviction needed yet).
    assert_eq!(
        post_create_vm(&app, &make_create_req("shared-a", 2, 2_048, false)).await,
        StatusCode::CREATED
    );
    assert_eq!(
        post_create_vm(&app, &make_create_req("shared-b", 2, 2_048, false)).await,
        StatusCode::CREATED
    );
    assert_eq!(vmm.evicted_warm_standby_count(), 0);
    assert_eq!(get_capacity(&app).await.used_vcpus, 4);

    // A dedicated-CPU VM cannot fit at 1.0x physical cores (4 + 1 > 4) and MUST
    // NOT evict idle warm standbys before returning 503.
    assert_eq!(
        post_create_vm(&app, &make_create_req("ded-reject", 1, 2_048, true)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        vmm.evicted_warm_standby_count(),
        0,
        "ineligible dedicated_cpu VM must not evict idle warm standbys"
    );

    // A 3rd 2-vCPU / 2 GiB shared VM pushes used_vcpus from 4 -> 6 (above 1.0x
    // physical cores, well within 4.0x = 16 ceiling) and needs warm-pool memory
    // eviction (4,352 + 2,176 + 512 = 7,040 MiB <= 8,192 MiB after evicting idle slots).
    assert_eq!(
        post_create_vm(&app, &make_create_req("shared-c-evict", 2, 2_048, false)).await,
        StatusCode::CREATED,
        "warm-pool eviction gate must use effective vCPU ceiling above 1.0x CPU overcommit"
    );
    assert!(
        vmm.evicted_warm_standby_count() > 0,
        "expected idle warm standbys to be evicted to admit shared VM above 1.0x physical vCPUs"
    );
}

#[tokio::test]
async fn mixed_node_shared_vms_cannot_oversubscribe_reserved_cores() {
    let tmp = tempfile::tempdir().unwrap();
    let ratio = CpuOvercommitRatio::parse("4.0").unwrap();
    let app = build_worker_app(&tmp, 4, 65_536, ratio, true);

    // 1. Place a 2-vCPU reserved VM -> 2 physical cores pinned 1:1, leaving 2
    //    unreserved physical cores -> shared pool ceiling = floor(2 * 4.0) = 8.
    assert_eq!(
        post_create_vm(&app, &make_create_req("res-2v", 2, 1_024, true)).await,
        StatusCode::CREATED
    );
    let cap = get_capacity(&app).await;
    assert_eq!(cap.reserved_vcpus, 2);
    assert_eq!(cap.used_vcpus, 2);
    assert_eq!(cap.schedulable_vcpus, Some(10));
    assert_eq!(cap.cpu_overcommit_ratio_bps, Some(40_000));
    assert_eq!(cap.effective_shared_pool_vcpus(0), 8);

    // 2. Fill the entire 8-vCPU shared pool (2 x 4-vCPU shared VMs).
    assert_eq!(
        post_create_vm(&app, &make_create_req("shared-1", 4, 512, false)).await,
        StatusCode::CREATED
    );
    assert_eq!(
        post_create_vm(&app, &make_create_req("shared-2", 4, 512, false)).await,
        StatusCode::CREATED
    );
    // 9th shared vCPU MUST be rejected even though total used_vcpus (10) < 16.
    assert_eq!(
        post_create_vm(&app, &make_create_req("shared-over", 1, 512, false)).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "shared VM must never oversubscribe physical cores reserved 1:1 by dedicated_cpu VM"
    );

    // 3. Destroying the reserved VM frees its 2 physical cores, restoring the
    //    full 16-vCPU shared pool so shared-over is now admitted.
    assert_eq!(delete_vm(&app, "res-2v").await, StatusCode::NO_CONTENT);
    let cap_after_del = get_capacity(&app).await;
    assert_eq!(cap_after_del.reserved_vcpus, 0);
    assert_eq!(cap_after_del.schedulable_vcpus, Some(16));
    assert_eq!(
        post_create_vm(&app, &make_create_req("shared-after", 1, 512, false)).await,
        StatusCode::CREATED
    );

    // 4. A 4-vCPU AMD SEV-SNP confidential VM on a fresh 4-vCPU 4.0x node pins
    //    all 4 physical cores -> shared pool ceiling is 0 -> 1-vCPU shared VM fails.
    let tmp_conf = tempfile::tempdir().unwrap();
    let app_conf = build_worker_app(&tmp_conf, 4, 65_536, ratio, true);
    let mut conf_req = make_create_req("conf-4v", 4, 2_048, false);
    conf_req.confidential = Some(
        ConfidentialLaunchSpec::from_init_data(
            "version = \"0.1.0\"\nalgorithm = \"sha256\"\n".to_owned(),
            None,
        )
        .unwrap(),
    );
    assert_eq!(
        post_create_vm(&app_conf, &conf_req).await,
        StatusCode::CREATED
    );
    let cap_conf = get_capacity(&app_conf).await;
    assert_eq!(cap_conf.reserved_vcpus, 4);
    assert_eq!(cap_conf.schedulable_vcpus, Some(4));
    assert_eq!(cap_conf.effective_shared_pool_vcpus(0), 0);
    assert_eq!(
        post_create_vm(&app_conf, &make_create_req("shared-on-conf", 1, 512, false)).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "shared VM must be rejected when SEV-SNP VM reserves all physical cores"
    );
}

#[tokio::test]
async fn dedicated_cpu_persists_in_manifest_record_and_enforces_clamp_on_migration_prepare() {
    let tmp = tempfile::tempdir().unwrap();
    let ratio = CpuOvercommitRatio::parse("4.0").unwrap();
    let config = WorkerConfig {
        node_name: "fra-mig-target".into(),
        state_root: tmp.path().join("state"),
        kernel_path: PathBuf::from("/boot/vmlinux"),
        snapshot_root: tmp.path().join("snapshots"),
        total_vcpus: 4,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: DEFAULT_UID_BASE,
    };
    let manager = Arc::new(
        MetalVmManager::new(
            config,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .unwrap()
        .with_cpu_overcommit_ratio(ratio),
    );

    // 1. Creating a dedicated_cpu VM persists dedicated_cpu=true in both
    //    VmRecord and the atomic on-disk VmControlManifest.
    let created = manager
        .create_vm(make_create_req("ded-persist", 2, 1_024, true))
        .await
        .expect("create dedicated VM");
    assert!(created.dedicated_cpu);
    let store = ControlManifestStore::new(tmp.path().join("state")).unwrap();
    let manifest = store
        .read("ded-persist")
        .unwrap()
        .expect("persisted control manifest");
    assert!(manifest.dedicated_cpu);

    // Wire/disk backwards-compat: omitting dedicated_cpu in JSON defaults to false.
    let mut legacy_manifest_json = serde_json::to_value(&manifest).unwrap();
    legacy_manifest_json
        .as_object_mut()
        .unwrap()
        .remove("dedicated_cpu");
    let decoded_manifest: codewire_metal_worker::control_manifest::VmControlManifest =
        serde_json::from_value(legacy_manifest_json).unwrap();
    assert!(!decoded_manifest.dedicated_cpu);

    let mut legacy_record_json = serde_json::to_value(&created).unwrap();
    legacy_record_json
        .as_object_mut()
        .unwrap()
        .remove("dedicated_cpu");
    let decoded_record: VmRecord = serde_json::from_value(legacy_record_json).unwrap();
    assert!(!decoded_record.dedicated_cpu);

    // 2. Fill remaining 2 physical cores with a shared VM (used_vcpus = 4 == total_vcpus,
    //    while shared ceiling is 10). A live migration of a dedicated_cpu=true VM
    //    must be REJECTED at 1.0x physical clamp, whereas a shared VM succeeds.
    manager
        .create_vm(make_create_req("shared-fill", 2, 1_024, false))
        .await
        .expect("create shared VM");

    let make_mig_req = |vm_id: &str, dedicated_cpu: bool| PrepareMigrationRequest {
        migration_id: format!("mig-{vm_id}"),
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-cpu-test".to_owned(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 1_024,
            disk_gib: 20,
        },
        launch_mode: LaunchMode::ReceiveMigration,
        source_node: "fra-source".to_owned(),
        source_epoch: 1,
        target_epoch: 2,
        tenant_vni: derive_tenant_vni("org-cpu-test"),
        virtual_ip: std::net::Ipv4Addr::new(100, 96, 1, 10),
        daemon_token: format!("cwmv2.daemon.{vm_id}.secret"),
        egress_token: format!("cwmv2.egress.{vm_id}.secret"),
        sandbox_api_token: None,
        host_public_key_openssh: None,
        image_digest: None,
        stream_key_hex: None,
        sync_disk: false,
        dedicated_cpu,
    };

    // Legacy PrepareMigrationRequest JSON omitting dedicated_cpu defaults to false.
    let mut legacy_mig_json = serde_json::to_value(make_mig_req("mig-legacy", true)).unwrap();
    legacy_mig_json
        .as_object_mut()
        .unwrap()
        .remove("dedicated_cpu");
    let decoded_mig: PrepareMigrationRequest = serde_json::from_value(legacy_mig_json).unwrap();
    assert!(!decoded_mig.dedicated_cpu);

    assert!(
        manager
            .prepare_migration_target(make_mig_req("mig-ded-over", true))
            .await
            .is_err(),
        "dedicated_cpu=true live migration must clamp to 1.0x physical cores on target"
    );
    assert!(
        manager
            .prepare_migration_target(make_mig_req("mig-shared-ok", false))
            .await
            .is_ok(),
        "shared live migration still uses remaining shared-pool headroom"
    );

    // 3. Free physical cores and verify dedicated_cpu=true migration target
    //    records dedicated_cpu=true and increments reserved_vcpus!
    manager.destroy_vm("ded-persist").await.unwrap();
    manager.destroy_vm("shared-fill").await.unwrap();
    manager.destroy_vm("mig-shared-ok").await.unwrap();
    manager
        .prepare_migration_target(make_mig_req("mig-ded-ok", true))
        .await
        .expect("dedicated migration succeeds when physical cores are free");
    let staged = manager.get_vm("mig-ded-ok").unwrap();
    assert!(staged.dedicated_cpu);
    assert_eq!(manager.capacity().reserved_vcpus, 2);
}
