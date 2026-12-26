//! Confidential AMD SEV-SNP rendering, Trustee B2c authorization, and strict
//! worker launch tests for [`super::MetalDriver`] (#8399 Slice 2).

use std::sync::Arc;
use std::time::Duration;

use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::vmm::InProcessVmmBackend;
use sha2::{Digest as _, Sha256};

use super::{MetalDriver, MetalDriverConfig, MetalWorkerEndpoint};
use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::runtime::{
    ClaimRef, Incarnation, Isolation, Placement, RenderingIdentity, RenderingIntent, RuntimeClaims,
    RuntimeLifecycle, ScaledDownRuntime, WorkspaceShape,
};
use crate::sandbox::ClaimOpts;
use crate::sandbox::runtime_config::WorkspaceDiskConfig;
use crate::sandbox::template::{
    CredentialRuntimeTemplateConfig, DOCKER_MODE_PROFILE_DEFAULT, GatewayPeer,
    HostedEgressTemplate, KbsPeer, MetalV2OrgGate, RUNTIME_PROFILE_COMMODITY,
    RUNTIME_PROFILE_METAL_V2, StandardRuntime,
};
use crate::worker_config::SandboxWorkerCfg;

const AUTH_TOKEN: &str = "test-metal-conf-token";
const ORG_ID: &str = "org_conf_metal_1";
const ENV_ID: &str = "3d6bb495-efac-419f-bf3a-91696e7c7ca4";

fn confidential_render_config() -> KubernetesRenderConfig {
    crate::egress::gateway_check::assume_verified();
    let workspace_image = crate::sandbox::canonical_workspace_runtime_image().to_owned();
    let runtime = StandardRuntime::from_config(
        &format!(
            "registry.example.invalid/codewire/pod-runtime@sha256:{}",
            "1".repeat(64)
        ),
        &[WorkspaceDiskConfig {
            workspace_image,
            disk_image: format!(
                "registry.example.invalid/codewire/workspace-disk@sha256:{}",
                "4".repeat(64)
            ),
            verity_root_hash: "5".repeat(64),
            verity_salt: "6".repeat(32),
            dm_verity_root_hash: Some("7".repeat(64)),
            dm_verity_data_blocks: Some(4096),
        }],
    )
    .expect("valid standard runtime");
    let pem = "-----BEGIN CERTIFICATE-----\nroots\n-----END CERTIFICATE-----\n";
    let cfg = SandboxWorkerCfg {
        sandbox_namespace: "dev-sandboxes".into(),
        credential_runtime: Some(CredentialRuntimeTemplateConfig::synthetic("dev-sandboxes")),
        daemon_image: "registry.example.invalid/codewire/daemon@sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
        dind_image: "docker.io/library/docker:29.7.1-dind@sha256:3333333333333333333333333333333333333333333333333333333333333333".into(),
        runtime_profile: RUNTIME_PROFILE_COMMODITY.into(),
        docker_mode: DOCKER_MODE_PROFILE_DEFAULT.into(),
        workspace_storage_class: "linstor-local".into(),
        network_policy_management: "Managed".into(),
        api_base_url: "https://codewire-dev.sh".into(),
        coordinator_url: "http://codewire-coordinator.dev.svc.cluster.local:8090".into(),
        pod_namespace: "dev".into(),
        hosted_egress: crate::egress::own_mode::HostedEgress {
            enabled: true,
            broker: Some(HostedEgressTemplate {
                stream_addr: "10.44.0.10:9443".into(),
                binding_addr: "10.44.0.87:8087".into(),
                fence_revision: "rev-test-1".into(),
                gateway: GatewayPeer {
                    namespace: "envoy-gateway-system".into(),
                    gateway_name: "codewire".into(),
                    gateway_namespace: "dev".into(),
                    port: 10443,
                },
                derp_tls_port: 8443,
                gateway_addr: "10.44.0.20:443".into(),
                derp_addr: "derp.example.invalid=10.44.0.30:8443".into(),
                cluster_dns_ip: "10.44.0.10".into(),
                udp_relay_peers: Vec::new(),
                oci_mirror_addr: None,
            }),
        },
        standard_runtime: Some(runtime),
        confidential_cw_runtime_catalog_sha256: Some("8".repeat(64)),
        kata_coco_kbs_url: "https://10.44.0.45:8080".into(),
        kata_coco_kbs_ca_pem: pem.into(),
        kata_coco_kbs_peer: Some(
            KbsPeer::parse("codewire-trustee:app.kubernetes.io/name=codewire-trustee-kbs")
                .expect("valid kbs peer"),
        ),
        // Intentionally empty to prove MetalDriver does not require a K8s PVC StorageClass.
        confidential_workspace_storage_class: String::new(),
        confidential_binding_roots_pem: pem.into(),
        ..Default::default()
    };
    let mut render: KubernetesRenderConfig = (&cfg).into();
    render.workspace_binding_url = "https://binding.example.invalid:8087".into();
    render
}

fn confidential_intent(isolation: Isolation, disk_gib: i64) -> RenderingIntent {
    RenderingIntent {
        image: crate::sandbox::canonical_workspace_runtime_image().into(),
        template_base: "workspace".into(),
        isolation,
        dedicated_cpu: false,
        systemd_workspace: false,
        systemd_opted_in: false,
        prewarm_browser: false,
        runtime_profile: RUNTIME_PROFILE_METAL_V2.into(),
        standard_storage_layout: Default::default(),
        shape: WorkspaceShape {
            cpu_millicores: 2_000,
            memory_mib: 2_048,
            disk_gib,
        },
        identity: RenderingIdentity {
            environment_id: ENV_ID.into(),
            organization_id: ORG_ID.into(),
            operation_generation: 1,
            projection_selection_sha256: None,
            earlier_projection_selection_sha256: Vec::new(),
            managed_credential_clients: Default::default(),
            source_snapshot_id: None,
            source_capture_kind: None,
            vm_restore_generation: None,
            confidential_storage_manifest_uri: format!(
                "kbs:///default/codewire-storage-manifests/sha256-{}",
                "9".repeat(64)
            ),
        },
    }
}

fn sample_claim() -> ClaimOpts {
    ClaimOpts {
        environment_id: ENV_ID.into(),
        org_id: ORG_ID.into(),
        operation_generation: 1,
        cpu_millicores: 2_000,
        memory_mib: 2_048,
        disk_gib: 20,
        ..Default::default()
    }
}

fn sample_placement() -> Placement {
    Placement {
        namespace: RUNTIME_PROFILE_METAL_V2.into(),
    }
}

async fn spawn_worker(
    node_name: &str,
    sev_snp_capable: bool,
) -> (tempfile::TempDir, String, Arc<MetalVmManager>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let kernel = dir.path().join("vmlinux");
    let igvm = dir.path().join("stage0.igvm");
    std::fs::write(&kernel, b"fake-kernel").expect("kernel");
    std::fs::write(&igvm, b"fake-igvm").expect("igvm");

    let cfg = WorkerConfig {
        node_name: node_name.to_owned(),
        state_root: dir.path().join("state"),
        snapshot_root: dir.path().join("snapshots"),
        kernel_path: kernel,
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: 200_000,
    };
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_sev_snp_capable(sev_snp_capable);
    let mgr = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .expect("manager")
        .with_sev_snp_capable(sev_snp_capable)
        .expect("sev_snp flag")
        .with_igvm_path(igvm),
    );
    let router = build_router(ServerState {
        manager: Arc::clone(&mgr),
        auth_token: Arc::new(AUTH_TOKEN.to_owned()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (dir, format!("http://{addr}"), mgr)
}

fn build_driver(
    endpoints: Vec<MetalWorkerEndpoint>,
    render: Option<KubernetesRenderConfig>,
    default_golden_snapshot_id: Option<String>,
) -> MetalDriver {
    MetalDriver::new(MetalDriverConfig {
        endpoints,
        auth_token: AUTH_TOKEN.into(),
        default_golden_snapshot_id,
        org_gate: MetalV2OrgGate::parse(ORG_ID).expect("org gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: render,
    })
    .expect("construct MetalDriver")
}

#[tokio::test]
async fn confidential_rendering_fails_closed_without_config_and_matches_b2c_lifecycle() {
    let (_d_std, url_std, mgr_std) = spawn_worker("metal-std", false).await;
    let (_d_snp, url_snp, mgr_snp) = spawn_worker("metal-snp", true).await;
    let endpoints = vec![
        MetalWorkerEndpoint {
            node_name: "metal-std".into(),
            base_url: url_std,
        },
        MetalWorkerEndpoint {
            node_name: "metal-snp".into(),
            base_url: url_snp,
        },
    ];

    // Without confidential_render configured, confidential rendering fails closed.
    let unconfigured = build_driver(endpoints.clone(), None, None);
    let intent = confidential_intent(Isolation::Confidential, 20);
    assert!(unconfigured.check_rendering(&intent).is_err());
    assert!(unconfigured.measured_init_data(&intent).is_err());

    // With confidential_render configured (even alongside a default golden snapshot),
    // confidential launches force ColdBoot, strip inline_binding, and place strictly
    // on the SEV-SNP-capable worker with zero fallback.
    let driver = build_driver(
        endpoints,
        Some(confidential_render_config()),
        Some("golden-snap-ignored-for-confidential".into()),
    );
    driver
        .check_rendering(&intent)
        .expect("confidential check_rendering succeeds");

    // Standard isolation produces None for measured_init_data.
    let std_intent = confidential_intent(Isolation::Standard, 20);
    assert_eq!(
        driver
            .measured_init_data(&std_intent)
            .expect("standard measured_init_data"),
        None
    );

    // Measured confidential intent produces deterministic init_data.toml
    // accepted by the guest ConfidentialInitData parser.
    let init_data = driver
        .measured_init_data(&intent)
        .expect("measured_init_data")
        .expect("confidential init_data present");
    let parsed =
        codewire_vmm_guest_probe::confidential::init_data::ConfidentialInitData::parse_raw(
            init_data.as_bytes(),
        )
        .expect("guest parser accepts MetalDriver init_data");
    assert_eq!(parsed.kbs_url, "https://10.44.0.45:8080");
    assert_eq!(parsed.environment_id.to_string(), ENV_ID);

    let authorized: [u8; 32] = Sha256::digest(init_data.as_bytes()).into();
    let wrong_digest = [0xAA; 32];
    let placement = sample_placement();
    let claim = sample_claim();

    // B2c guard: missing or mismatched authorization digest fails closed.
    assert!(
        driver
            .prepare_cold_claim(&placement, &intent, &claim, None)
            .await
            .is_err()
    );
    assert!(
        driver
            .prepare_cold_claim(&placement, &intent, &claim, Some(&wrong_digest))
            .await
            .is_err()
    );
    assert!(
        driver
            .prepare_cold_claim(&placement, &std_intent, &claim, Some(&authorized))
            .await
            .is_err()
    );

    // Authorized prepare_cold_claim stages ConfidentialLaunchSpec.
    driver
        .prepare_cold_claim(&placement, &intent, &claim, Some(&authorized))
        .await
        .expect("authorized prepare_cold_claim");

    // Non-empty image_ref is refused fail-closed for confidential claims.
    let mut oci_claim = claim.clone();
    oci_claim.image_ref = Some("docker.io/library/ubuntu:24.04".into());
    assert!(
        driver
            .claim_with_details(&placement, &oci_claim)
            .await
            .is_err()
    );

    // Valid confidential claim lands exclusively on the SEV-SNP node with confidential == true.
    let created = driver
        .claim_with_details(&placement, &claim)
        .await
        .expect("confidential claim succeeds");
    assert!(created.freshly_created);
    assert!(
        mgr_std.list_vms().is_empty(),
        "non-SEV-SNP worker must receive zero confidential VMs"
    );
    let snp_vms = mgr_snp.list_vms();
    assert_eq!(snp_vms.len(), 1);
    assert!(snp_vms[0].confidential);
    assert_eq!(snp_vms[0].vm_id, created.claim.name);

    // Observed MemberFacts must advertise `codewire.sh/isolation-tier=confidential`
    // so WorkspaceBindingService (BindWorkspace + ReportConfidentialAttestation)
    // and EgressService enforce confidential auth and passthrough defaults (#8399).
    let conf_facts = MetalDriver::record_to_member_facts(&placement, &snp_vms[0]);
    assert_eq!(
        conf_facts
            .labels
            .get(crate::sandbox::direct_pool::ISOLATION_TIER_LABEL)
            .map(String::as_str),
        Some(crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL),
    );
    assert_eq!(
        conf_facts.spec_json["confidential"],
        serde_json::json!(true)
    );

    let mut non_conf_rec = snp_vms[0].clone();
    non_conf_rec.confidential = false;
    let non_conf_facts = MetalDriver::record_to_member_facts(&placement, &non_conf_rec);
    assert!(
        !non_conf_facts
            .labels
            .contains_key(crate::sandbox::direct_pool::ISOLATION_TIER_LABEL),
        "non-confidential metal-v2 VM must not carry isolation-tier=confidential"
    );
    assert_eq!(
        non_conf_facts.spec_json["confidential"],
        serde_json::json!(false)
    );

    // publish_measured_runtime + wait_measured_runtime + refresh_bootstrap honor B2c.
    let published = driver
        .publish_measured_runtime(
            &placement,
            ENV_ID,
            &created.claim.name,
            &intent,
            &authorized,
        )
        .await
        .expect("publish_measured_runtime");
    assert_eq!(published, init_data);
    driver
        .wait_measured_runtime(
            &placement,
            &Incarnation {
                name: created.claim.name.clone(),
                uid: created.claim.uid.clone(),
            },
            &published,
            Duration::from_secs(1),
        )
        .await
        .expect("wait_measured_runtime");
    assert!(
        driver
            .refresh_bootstrap(
                &ClaimRef {
                    placement: placement.clone(),
                    environment_id: ENV_ID.into(),
                    organization_id: ORG_ID.into(),
                    operation_generation: 1,
                    name: created.claim.name.clone(),
                    uid: created.claim.uid.clone(),
                },
                &intent,
                &ScaledDownRuntime::synthetic(&created.claim.name, &created.claim.uid),
                Some(&wrong_digest),
            )
            .await
            .is_err()
    );

    // Stop/start locality + fresh RVPS authorization check (#8399 Phase 3b):
    // 1. scale_down stops the VM on the owning SEV-SNP node.
    let claim_ref = ClaimRef {
        placement: placement.clone(),
        environment_id: ENV_ID.into(),
        organization_id: ORG_ID.into(),
        operation_generation: 1,
        name: created.claim.name.clone(),
        uid: created.claim.uid.clone(),
    };
    driver.scale_down(&claim_ref).await.expect("scale_down");
    let suspended = driver
        .wait_scaled_down(&claim_ref, &created.claim.name, &[], Duration::from_secs(5))
        .await
        .expect("wait_scaled_down");

    // 2. Restarting without a freshly RVPS-authorized refresh_bootstrap fails closed
    //    (clear any previously staged entry from publish_measured_runtime first).
    driver
        .prepared_confidential
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&claim_ref.name);
    let err = driver
        .scale_up(&claim_ref, &suspended, "support-image")
        .await
        .expect_err("confidential restart without fresh RVPS refresh_bootstrap must fail closed");
    assert!(
        err.to_string().contains("refresh_bootstrap"),
        "unexpected error: {err}"
    );

    // 3. After refresh_bootstrap with valid RVPS digest, scale_up restarts strictly
    //    on the owning SEV-SNP node (never creating a blank disk on the sibling node).
    driver
        .refresh_bootstrap(&claim_ref, &intent, &suspended, Some(&authorized))
        .await
        .expect("refresh_bootstrap with fresh RVPS digest");
    driver
        .scale_up(&claim_ref, &suspended, "support-image")
        .await
        .expect("scale_up on owning SEV-SNP node");
    driver
        .wait_ready(&placement, ENV_ID, Duration::from_secs(5))
        .await
        .expect("wait_ready after confidential restart");
    assert!(
        mgr_std.list_vms().is_empty(),
        "sibling node must still have zero confidential VMs after stop/start"
    );
    assert_eq!(mgr_snp.list_vms().len(), 1);
    assert!(mgr_snp.list_vms()[0].confidential);
}
