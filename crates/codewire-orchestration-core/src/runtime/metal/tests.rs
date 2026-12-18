use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::migration::{EpochAuthority, EpochVerifier};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::overlay::InMemoryOverlayDataplane;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;

use super::*;

async fn spawn_test_worker(auth_token: &str) -> (tempfile::TempDir, String) {
    spawn_named_test_worker("metal-v2-test-node-0", auth_token, None).await
}

async fn spawn_named_test_worker(
    node_name: &str,
    auth_token: &str,
    verifier: Option<EpochVerifier>,
) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: node_name.to_owned(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 128,
        total_memory_mib: 262_144,
        max_vms: 1_500,
        uid_base: DEFAULT_UID_BASE,
    };
    let manager = Arc::new(
        MetalVmManager::new_with_epoch_verifier(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
            verifier,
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
    (dir, format!("http://{addr}"))
}

fn sample_claim(org_id: &str, env_id: &str) -> ClaimOpts {
    ClaimOpts {
        environment_id: env_id.to_owned(),
        org_id: org_id.to_owned(),
        operation_generation: 1,
        template_ref: String::new(),
        warm_pool_ref: String::new(),
        env_overrides: BTreeMap::new(),
        additional_pod_labels: BTreeMap::new(),
        cpu_millicores: 2_000,
        memory_mib: 2_048,
        disk_gib: 20,
        claim_name_override: None,
    }
}

#[test]
fn org_gate_is_fail_closed_and_refuses_wildcards() {
    let closed = MetalV2OrgGate::default();
    assert!(closed.is_empty());
    assert!(!closed.is_allowed("org-1"));

    assert!(MetalV2OrgGate::parse("*").is_err());
    assert!(MetalV2OrgGate::parse("org-1, *").is_err());

    let gate = MetalV2OrgGate::parse(" org-alpha , org-beta ").expect("valid allowlist");
    assert!(gate.is_allowed("org-alpha"));
    assert!(gate.is_allowed("org-beta"));
    assert!(!gate.is_allowed("org-gamma"));
    assert!(!gate.is_allowed(""));
}

#[tokio::test]
async fn metal_driver_enforces_org_gate_and_drives_full_runtime_driver_lifecycle() {
    let (_dir, base_url) = spawn_test_worker("test-metal-token").await;
    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-v2-test-node-0".into(),
            base_url,
        }],
        auth_token: "test-metal-token".into(),
        default_golden_snapshot_id: Some("std-v1".into()),
        org_gate: MetalV2OrgGate::parse("org-opted-in").expect("parse gate"),
        request_timeout: Duration::from_secs(5),
    })
    .expect("construct MetalDriver");

    let caps = driver.node_capacities().await.expect("query capacities");
    assert_eq!(caps.len(), 1);
    assert!(caps[0].shared_memory_disabled);
    assert!(caps[0].pagemap_verified);
    assert!(!caps[0].custom_kernel_modules);

    let runtime: Arc<dyn RuntimeDriver> = Arc::new(driver);
    let placement = Placement::new("metal-v2");

    // Non-opted-in org is refused fail-closed.
    let denied = runtime
        .claim_with_details(&placement, &sample_claim("org-uninvited", "env-denied"))
        .await;
    assert!(denied.is_err());
    assert!(
        runtime
            .list_members(&placement)
            .await
            .expect("list")
            .is_empty()
    );

    // Opted-in org creates, observes, stops, starts, and tears down cleanly.
    let created = runtime
        .claim_with_details(&placement, &sample_claim("org-opted-in", "env-1"))
        .await
        .expect("claim metal VM");
    assert!(created.freshly_created);

    let probe = runtime
        .probe(&placement, "env-1")
        .await
        .expect("probe metal VM");
    assert!(probe.claim_exists);
    assert!(probe.claim_ready);
    assert_eq!(probe.launch_type, "metal-v2");
    assert!(!probe.pod_ip.is_empty());

    let obs = runtime
        .observe(&created.claim)
        .await
        .expect("observe metal VM");
    assert!(obs.converged);
    assert!(obs.bind_ready);
    assert_eq!(obs.member.ip, probe.pod_ip);

    let evidence = runtime
        .member_evidence(&placement, &created.claim.name)
        .await
        .expect("member evidence");
    assert_eq!(evidence.runtime.as_deref(), Some("metal-v2"));
    assert_eq!(evidence.host.as_deref(), Some("metal-v2-test-node-0"));
    assert_eq!(evidence.address.as_deref(), Some(probe.pod_ip.as_str()));

    let members = runtime
        .list_members(&placement)
        .await
        .expect("list members");
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].phase, MemberPhase::Running);

    runtime
        .scale_down(&created.claim)
        .await
        .expect("stop metal VM");
    let stopped_probe = runtime
        .probe(&placement, "env-1")
        .await
        .expect("probe stopped");
    assert!(stopped_probe.sandbox_suspended);
    assert!(!stopped_probe.claim_ready);

    let scaled = runtime
        .wait_scaled_down(
            &created.claim,
            &created.claim.name,
            &[],
            Duration::from_secs(5),
        )
        .await
        .expect("wait scaled down");
    runtime
        .scale_up(&created.claim, &scaled, "")
        .await
        .expect("start metal VM");
    assert_eq!(
        runtime
            .claim_readiness(&placement, "env-1")
            .await
            .expect("readiness"),
        ClaimReadiness::Ready
    );

    runtime
        .tear_down(
            &placement,
            &RuntimeTeardown {
                environment_id: "env-1",
                known_member: &created.claim.name,
                per_environment_template: None,
                prove_confidential_storage_absent: false,
                recorded_volume_uid: None,
                timeout: Duration::from_secs(5),
            },
        )
        .await
        .expect("tear down metal VM");
    assert!(
        runtime
            .list_members(&placement)
            .await
            .expect("list after teardown")
            .is_empty()
    );
}

#[tokio::test]
async fn metal_driver_live_migrates_vm_preserving_stable_vip_and_enforcing_epoch_fencing() {
    let authority = EpochAuthority::from_seed([55_u8; 32]);
    let verifier = authority.verifier();
    let overlay = Arc::new(InMemoryOverlayDataplane::new(verifier.clone()));

    let (_dir_a, url_a) =
        spawn_named_test_worker("metal-v2-node-0", "m2-token", Some(verifier.clone())).await;
    let (_dir_b, url_b) =
        spawn_named_test_worker("metal-v2-node-1", "m2-token", Some(verifier)).await;

    let driver = MetalDriver::new_with_overlay(
        MetalDriverConfig {
            endpoints: vec![
                MetalWorkerEndpoint {
                    node_name: "metal-v2-node-0".into(),
                    base_url: url_a,
                },
                MetalWorkerEndpoint {
                    node_name: "metal-v2-node-1".into(),
                    base_url: url_b,
                },
            ],
            auth_token: "m2-token".into(),
            default_golden_snapshot_id: Some("std-v1".into()),
            org_gate: MetalV2OrgGate::parse("org-m2").expect("parse gate"),
            request_timeout: Duration::from_secs(5),
        },
        authority,
        overlay.clone(),
    )
    .expect("construct MetalDriver");

    let placement = Placement::new("metal-v2");
    let created = driver
        .claim_with_details(&placement, &sample_claim("org-m2", "env-live-1"))
        .await
        .expect("claim VM");
    let vm_id = created.claim.name.clone();

    let pre_probe = driver.probe(&placement, "env-live-1").await.expect("probe");
    assert_eq!(pre_probe.node_name, "metal-v2-node-0");
    let pre_session = driver
        .session_identity_for_vm(&vm_id)
        .expect("pre-migration session identity");
    assert_eq!(pre_session.migration_epoch, 1);
    assert_eq!(pre_probe.pod_ip, pre_session.virtual_ip.to_string());

    // Live migrate from metal-v2-node-0 -> metal-v2-node-1.
    let receipt = driver
        .live_migrate_vm(&vm_id, "metal-v2-node-1")
        .await
        .expect("live migrate VM");
    assert!(receipt.fenced_before_unpause);
    assert!(receipt.bytes_transferred > 0);
    assert_eq!(receipt.synced_worker_nodes, 2);
    assert_eq!(receipt.source_node, "metal-v2-node-0");
    assert_eq!(receipt.target_node, "metal-v2-node-1");
    assert_eq!(receipt.previous_epoch, 1);
    assert_eq!(receipt.new_epoch, 2);
    assert_eq!(receipt.virtual_ip, pre_session.virtual_ip);
    assert_eq!(receipt.tenant_vni, pre_session.tenant_vni);

    // Zero-drop continuity: stable VIP and tenant VNI are bit-for-bit identical.
    let post_probe = driver
        .probe(&placement, "env-live-1")
        .await
        .expect("post probe");
    assert!(post_probe.claim_ready);
    assert_eq!(post_probe.node_name, "metal-v2-node-1");
    assert_eq!(post_probe.pod_ip, pre_probe.pod_ip);
    let post_addr = driver
        .member_address(&placement, "env-live-1")
        .await
        .expect("post address");
    assert_eq!(post_addr, pre_probe.pod_ip);

    // Post-cutover fencing: stale epoch-1 packets from source node are rejected,
    // while epoch-2 packets from target node pass.
    assert!(matches!(
        overlay.verify_packet_epoch(receipt.tenant_vni, receipt.virtual_ip, 1, "metal-v2-node-0"),
        Err(WorkerError::StaleEpoch {
            active_epoch: 2,
            presented_epoch: 1,
            ..
        })
    ));
    overlay
        .verify_packet_epoch(receipt.tenant_vni, receipt.virtual_ip, 2, "metal-v2-node-1")
        .expect("epoch 2 packet from target node allowed");

    // Source node has 0 active VMs; target node has 1.
    let caps = driver.node_capacities().await.expect("capacities");
    assert_eq!(caps[0].active_vms, 0);
    assert_eq!(caps[1].active_vms, 1);

    // Second hop back to metal-v2-node-0 advances epoch 2 -> 3 with identical VIP.
    let hop2 = driver
        .live_migrate_vm(&vm_id, "metal-v2-node-0")
        .await
        .expect("second hop migration");
    assert!(hop2.fenced_before_unpause);
    assert_eq!(hop2.previous_epoch, 2);
    assert_eq!(hop2.new_epoch, 3);
    assert_eq!(hop2.virtual_ip, pre_session.virtual_ip);
    assert!(matches!(
        overlay.verify_packet_epoch(hop2.tenant_vni, hop2.virtual_ip, 2, "metal-v2-node-1"),
        Err(WorkerError::StaleEpoch {
            active_epoch: 3,
            presented_epoch: 2,
            ..
        })
    ));
}

#[tokio::test]
async fn metal_driver_rolls_back_cleanly_when_transfer_fails_before_fencing() {
    let authority = EpochAuthority::from_seed([77_u8; 32]);
    let verifier = authority.verifier();
    let overlay = Arc::new(InMemoryOverlayDataplane::new(verifier.clone()));

    let src_vmm = Arc::new(InProcessVmmBackend::new());
    let src_dir = tempfile::tempdir().expect("src tempdir");
    let src_manager = Arc::new(
        MetalVmManager::new_with_epoch_verifier(
            WorkerConfig {
                node_name: "metal-v2-rb-0".into(),
                state_root: src_dir.path().to_path_buf(),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: src_dir.path().join("snapshots"),
                total_vcpus: 64,
                total_memory_mib: 131_072,
                max_vms: 256,
                uid_base: DEFAULT_UID_BASE,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            src_vmm.clone(),
            Some(verifier.clone()),
        )
        .expect("init src manager"),
    );
    let src_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind src");
    let src_addr = src_listener.local_addr().expect("src addr");
    tokio::spawn(async move {
        let _ = axum::serve(
            src_listener,
            build_router(ServerState {
                manager: src_manager,
                auth_token: Arc::new("rb-token".into()),
            }),
        )
        .await;
    });

    let (_dst_dir, dst_url) =
        spawn_named_test_worker("metal-v2-rb-1", "rb-token", Some(verifier)).await;

    let driver = MetalDriver::new_with_overlay(
        MetalDriverConfig {
            endpoints: vec![
                MetalWorkerEndpoint {
                    node_name: "metal-v2-rb-0".into(),
                    base_url: format!("http://{src_addr}"),
                },
                MetalWorkerEndpoint {
                    node_name: "metal-v2-rb-1".into(),
                    base_url: dst_url,
                },
            ],
            auth_token: "rb-token".into(),
            default_golden_snapshot_id: Some("std-v1".into()),
            org_gate: MetalV2OrgGate::parse("org-rb").expect("parse gate"),
            request_timeout: Duration::from_secs(5),
        },
        authority,
        overlay.clone(),
    )
    .expect("construct driver");

    let placement = Placement::new("metal-v2");
    let created = driver
        .claim_with_details(&placement, &sample_claim("org-rb", "env-rb-1"))
        .await
        .expect("claim VM");
    let vm_id = created.claim.name.clone();
    let pre_session = driver.session_identity_for_vm(&vm_id).expect("pre session");

    // Inject vm.send-migration failure on source.
    src_vmm.set_fail_send_migration(true);
    let err = driver
        .live_migrate_vm(&vm_id, "metal-v2-rb-1")
        .await
        .expect_err("transfer failure must fail live migration");
    assert!(err.to_string().contains("/migrate/transfer"));

    // Source remains authoritative at epoch 1 and target has 0 active VMs.
    let post_probe = driver.probe(&placement, "env-rb-1").await.expect("probe");
    assert!(post_probe.claim_ready);
    assert_eq!(post_probe.node_name, "metal-v2-rb-0");
    assert_eq!(post_probe.pod_ip, pre_session.virtual_ip.to_string());
    overlay
        .verify_packet_epoch(
            pre_session.tenant_vni,
            pre_session.virtual_ip,
            1,
            "metal-v2-rb-0",
        )
        .expect("epoch 1 remains active on source after pre-cutover rollback");
    let caps = driver.node_capacities().await.expect("capacities");
    assert_eq!(caps[0].active_vms, 1);
    assert_eq!(caps[1].active_vms, 0);
}
