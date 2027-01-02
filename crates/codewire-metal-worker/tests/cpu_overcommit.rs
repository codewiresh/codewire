#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::confidential::ConfidentialLaunchSpec;
use codewire_metal_worker::cpu_budget::CpuOvercommitRatio;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{
    CreateVmRequest, LaunchMode, NodeCapacity, ResizeVmRequest, VmResources,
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
