use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;

use super::*;
use crate::runtime::PodResizeInfeasible;

async fn spawn_resize_test_worker(
    auth_token: &str,
    total_vcpus: u32,
    total_memory_mib: u32,
) -> (tempfile::TempDir, String, Arc<InProcessVmmBackend>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: "metal-v2-resize-node-0".to_owned(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus,
        total_memory_mib,
        max_vms: 64,
        uid_base: DEFAULT_UID_BASE,
    };
    let vmm = Arc::new(InProcessVmmBackend::new());
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::clone(&vmm) as _,
        )
        .expect("init MetalVmManager"),
    );
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(auth_token.to_owned()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (dir, format!("http://{addr}"), vmm)
}

fn make_driver(base_url: String, auth_token: &str) -> MetalDriver {
    let cfg = MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-v2-resize-node-0".into(),
            base_url,
        }],
        discovery: None,
        auth_token: auth_token.into(),
        org_gate: MetalV2OrgGate::parse("org-metal").expect("org gate"),
        request_timeout: Duration::from_secs(10),
        default_golden_snapshot_id: None,
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    };
    MetalDriver::new(cfg).expect("MetalDriver")
}

fn claim_opts(env_id: &str) -> ClaimOpts {
    ClaimOpts {
        environment_id: env_id.to_owned(),
        org_id: "org-metal".to_owned(),
        operation_generation: 1,
        template_ref: String::new(),
        warm_pool_ref: String::new(),
        env_overrides: BTreeMap::new(),
        additional_pod_labels: BTreeMap::new(),
        cpu_millicores: 2_000,
        memory_mib: 2_048,
        disk_gib: 20,
        dedicated_cpu: false,
        nested_kvm: false,
        image_ref: None,
        claim_name_override: None,
        inline_binding: None,
        volumes: Vec::new(),
        required_node: None,
        ..Default::default()
    }
}

#[tokio::test]
async fn metal_driver_live_resize_infeasible_and_settle_failed_resize() {
    let token = "test-metal-resize-token";
    let (_dir, url, vmm) = spawn_resize_test_worker(token, 4, 8_192).await;
    let driver = make_driver(url, token);
    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);

    let claim = driver
        .claim(&placement, &claim_opts("env-live-resize"))
        .await
        .expect("claim");
    let state = driver
        .resize_state(&placement, "env-live-resize")
        .await
        .expect("resize_state");
    assert_eq!(state.runtime_class_name, RUNTIME_PROFILE_METAL_V2);
    assert!(state.live_resize_compatible);
    assert_eq!(state.identity.name, claim.name);

    // Live resize within node capacity succeeds on the same incarnation.
    let resized = driver
        .resize_in_place(
            &placement,
            "env-live-resize",
            &state.identity.uid,
            4_000,
            4_096,
            Duration::from_secs(5),
        )
        .await
        .expect("resize_in_place");
    assert_eq!(resized.identity.uid, state.identity.uid);

    // Exceeding node capacity maps to PodResizeInfeasible.
    let err = driver
        .resize_in_place(
            &placement,
            "env-live-resize",
            &state.identity.uid,
            8_000,
            4_096,
            Duration::from_secs(5),
        )
        .await
        .expect_err("must fail infeasible");
    assert!(
        err.downcast_ref::<PodResizeInfeasible>().is_some(),
        "expected PodResizeInfeasible, got: {err:#}"
    );

    // Settle reports Settled when VM remained at (4000m, 4096MiB).
    let settled = driver
        .settle_failed_resize(
            &placement,
            "env-live-resize",
            &state.identity.uid,
            (4_000, 4_096),
            (8_000, 4_096),
            Duration::from_secs(5),
        )
        .await;
    assert_eq!(settled, FailedLiveResize::Settled);

    // Settle reports Applied when requested size is already active.
    let applied = driver
        .settle_failed_resize(
            &placement,
            "env-live-resize",
            &state.identity.uid,
            (2_000, 2_048),
            (4_000, 4_096),
            Duration::from_secs(5),
        )
        .await;
    assert_eq!(applied, FailedLiveResize::Applied);

    // Settle reports Unknown when member UID does not match.
    let unknown = driver
        .settle_failed_resize(
            &placement,
            "env-live-resize",
            "stale-uid",
            (4_000, 4_096),
            (8_000, 4_096),
            Duration::from_secs(5),
        )
        .await;
    assert!(matches!(unknown, FailedLiveResize::Unknown(_)));

    // Failed VMM resize surfaces an error and leaves VM settled at previous size.
    vmm.set_fail_resize(true);
    assert!(
        driver
            .resize_in_place(
                &placement,
                "env-live-resize",
                &state.identity.uid,
                2_000,
                2_048,
                Duration::from_secs(5),
            )
            .await
            .is_err()
    );
    vmm.set_fail_resize(false);
    let settled_after_vmm_err = driver
        .settle_failed_resize(
            &placement,
            "env-live-resize",
            &state.identity.uid,
            (4_000, 4_096),
            (2_000, 2_048),
            Duration::from_secs(5),
        )
        .await;
    assert_eq!(settled_after_vmm_err, FailedLiveResize::Settled);
}

#[tokio::test]
async fn metal_driver_disk_growth_and_member_replacement_parity() {
    let token = "test-metal-replace-token";
    let (_dir, url, _vmm) = spawn_resize_test_worker(token, 16, 32_768).await;
    let driver = make_driver(url, token);
    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);

    let claim = driver
        .claim(&placement, &claim_opts("env-restart-resize"))
        .await
        .expect("claim");
    let before = driver
        .current_member(&placement, "env-restart-resize")
        .await
        .expect("current_member")
        .expect("member exists");
    let volume = VolumeRef {
        claim_name: claim.name.clone(),
        claim_uid: claim.uid.clone(),
        recorded_pvc_name: None,
        recorded_pvc_uid: None,
    };

    // Preflight storage check refuses shrink and accepts growth.
    assert!(
        driver
            .check_volume_growth(&placement, &volume, 10)
            .await
            .is_err()
    );
    let vol_info = driver
        .check_volume_growth(&placement, &volume, 60)
        .await
        .expect("check_volume_growth");
    assert_eq!(vol_info.pvc_name, claim.name);
    assert_eq!(vol_info.pvc_uid, claim.uid);
    assert_eq!(vol_info.applied_disk_gb, Some(20));

    // Stage desired resources + request disk growth (requires restart).
    driver
        .set_desired_size(&placement, "env-restart-resize", 4_000, 4_096, 60)
        .await
        .expect("set_desired_size");
    driver
        .grow_volume(&placement, &volume, 60)
        .await
        .expect("grow_volume");
    let growth = driver
        .wait_volume_growth(&placement, &volume, 60, Duration::from_secs(5))
        .await
        .expect("wait_volume_growth");
    assert_eq!(growth, VolumeGrowth::RequiresPodRestart);

    // Replace member and wait for rotated incarnation + grown capacity.
    let outcome = driver
        .replace_member(
            &placement,
            "env-restart-resize",
            &before,
            "ghcr.io/codewire/daemon:v2",
        )
        .await
        .expect("replace_member");
    assert_eq!(outcome, MemberReplacement::Replaced);

    let replacement = driver
        .wait_replacement(&placement, &before, Duration::from_secs(10))
        .await
        .expect("wait_replacement");
    assert_eq!(replacement.name, before.name);
    assert_ne!(replacement.uid, before.uid);

    driver
        .wait_volume_capacity(&placement, &volume, 60, Duration::from_secs(5))
        .await
        .expect("wait_volume_capacity");

    let members = driver.list_members(&placement).await.expect("list_members");
    let updated = members
        .iter()
        .find(|m| m.name == claim.name)
        .expect("updated member");
    assert_eq!(updated.uid, replacement.uid);
    assert_eq!(updated.declared.cpu_millicores, 4_000);
    assert_eq!(updated.declared.memory_mib, 4_096);
    assert_eq!(updated.declared.disk_gib, 60);

    // Re-invoking replace_member with the stale incarnation returns AlreadyReplaced.
    let stale_outcome = driver
        .replace_member(
            &placement,
            "env-restart-resize",
            &before,
            "ghcr.io/codewire/daemon:v2",
        )
        .await
        .expect("stale replace_member");
    assert_eq!(stale_outcome, MemberReplacement::AlreadyReplaced);
}

#[tokio::test]
async fn metal_driver_disk_growth_resolves_recorded_pvc_name_fallback() {
    let token = "test-metal-pvc-fallback-token";
    let (_dir, url, _vmm) = spawn_resize_test_worker(token, 16, 32_768).await;
    let driver = make_driver(url, token);
    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);

    let claim = driver
        .claim(&placement, &claim_opts("env-pvc-fallback"))
        .await
        .expect("claim");
    let before = driver
        .current_member(&placement, "env-pvc-fallback")
        .await
        .expect("current_member")
        .expect("member exists");
    let volume = VolumeRef {
        claim_name: String::new(),
        claim_uid: String::new(),
        recorded_pvc_name: Some(claim.name.clone()),
        recorded_pvc_uid: Some(claim.uid.clone()),
    };

    let vol_info = driver
        .check_volume_growth(&placement, &volume, 40)
        .await
        .expect("check_volume_growth via recorded_pvc_name");
    assert_eq!(vol_info.pvc_name, claim.name);
    assert_eq!(vol_info.pvc_uid, claim.uid);

    driver
        .grow_volume(&placement, &volume, 40)
        .await
        .expect("grow_volume via recorded_pvc_name");
    let growth = driver
        .wait_volume_growth(&placement, &volume, 40, Duration::from_secs(5))
        .await
        .expect("wait_volume_growth via recorded_pvc_name");
    assert_eq!(growth, VolumeGrowth::RequiresPodRestart);

    let outcome = driver
        .replace_member(
            &placement,
            "env-pvc-fallback",
            &before,
            "ghcr.io/codewire/daemon:v2",
        )
        .await
        .expect("replace_member");
    assert_eq!(outcome, MemberReplacement::Replaced);
    let replacement = driver
        .wait_replacement(&placement, &before, Duration::from_secs(10))
        .await
        .expect("wait_replacement");
    assert_ne!(replacement.uid, before.uid);

    driver
        .wait_volume_capacity(&placement, &volume, 40, Duration::from_secs(5))
        .await
        .expect("wait_volume_capacity via recorded_pvc_name");
}

#[tokio::test]
async fn metal_driver_replace_member_fails_closed_for_confidential_vm() {
    use codewire_metal_worker::confidential::ConfidentialLaunchSpec;
    use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmResources};

    let token = "test-metal-conf-replace-token";
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: "metal-v2-resize-node-0".to_owned(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 64,
        uid_base: DEFAULT_UID_BASE,
    };
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_sev_snp_capable(true);
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::clone(&vmm) as _,
        )
        .expect("init MetalVmManager")
        .with_igvm_path(PathBuf::from("/opt/codewire/runtime/artifacts/stage0.igvm")),
    );
    let conf = ConfidentialLaunchSpec::from_init_data(
        "version = \"0.1.0\"\nalgorithm = \"sha256\"\n[data]\n\"environment_id\" = \"env-conf-replace\"\n"
            .to_owned(),
        None,
    )
    .expect("confidential spec");
    let created = manager
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-conf-replace".into(),
            environment_id: "env-conf-replace".into(),
            organization_id: "org-metal".into(),
            claim_uid: "claim-conf-replace".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "cwmv2.daemon.conf".into(),
            egress_token: "cwmv2.egress.conf".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: Some(conf),
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect("create confidential VM");

    let app = build_router(ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new(token.to_owned()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let driver = make_driver(format!("http://{addr}"), token);
    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let member = Incarnation {
        name: created.vm_id.clone(),
        uid: created.pod_uid().to_owned(),
    };

    let err = driver
        .replace_member(&placement, "env-conf-replace", &member, "")
        .await
        .expect_err("replace_member must fail closed for confidential SEV-SNP VM");
    assert!(
        err.to_string().contains("confidential SEV-SNP"),
        "expected confidential refusal, got: {err:#}"
    );
    let after = manager
        .get_vm("sandbox-conf-replace")
        .expect("VM must remain intact");
    assert_eq!(after.pod_uid(), created.pod_uid());
    assert_eq!(after.phase, VmPhase::Running);
}
