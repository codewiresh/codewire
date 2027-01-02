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
use codewire_metal_worker::session::{RegisterSessionParams, SessionKind};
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
        .expect("init MetalVmManager")
        .with_peer_auth_token(auth_token),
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

#[test]
fn org_gate_is_fail_closed_and_supports_explicit_wildcard() {
    let closed = MetalV2OrgGate::default();
    assert!(closed.is_empty());
    assert!(!closed.is_allow_all());
    assert!(!closed.is_allowed("org-1"));

    let wildcard = MetalV2OrgGate::parse("*").expect("sole wildcard");
    assert!(!wildcard.is_empty());
    assert!(wildcard.is_allow_all());
    assert!(wildcard.is_allowed("org-1"));
    assert!(!wildcard.is_allowed(""));

    assert!(MetalV2OrgGate::parse("org-1, *").is_err());
    assert!(MetalV2OrgGate::parse("*=invalid").is_err());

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
        discovery: None,
        auth_token: "test-metal-token".into(),
        default_golden_snapshot_id: Some("std-v1".into()),
        org_gate: MetalV2OrgGate::parse("org-opted-in").expect("parse gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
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
    assert!(created.member_ip.is_some());

    // Single-worker retry skips pre-POST GET and handles 409 Conflict
    // idempotently, returning the existing VM and its virtual IP.
    let retried = runtime
        .claim_with_details(&placement, &sample_claim("org-opted-in", "env-1"))
        .await
        .expect("idempotent retry on single-worker 409 Conflict");
    assert!(!retried.freshly_created);
    assert_eq!(retried.claim.uid, created.claim.uid);
    assert_eq!(retried.member_ip, created.member_ip);

    let probe = runtime
        .probe(&placement, "env-1")
        .await
        .expect("probe metal VM");
    assert!(probe.claim_exists);
    assert!(probe.claim_ready);
    assert_eq!(probe.launch_type, "metal-v2");
    assert!(!probe.pod_ip.is_empty());
    assert_eq!(created.member_ip.as_deref(), Some(probe.pod_ip.as_str()));

    let obs = runtime
        .observe(&created.claim)
        .await
        .expect("observe metal VM");
    assert!(obs.converged);
    assert!(obs.bind_ready);
    assert_eq!(obs.member.ip, probe.pod_ip);

    let volume_ref = VolumeRef {
        claim_name: created.claim.name.clone(),
        claim_uid: created.claim.uid.clone(),
        recorded_pvc_name: None,
        recorded_pvc_uid: None,
    };
    let resolved_volume = runtime
        .workspace_volume(&placement, &volume_ref)
        .await
        .expect("workspace_volume on metal-v2");
    assert_eq!(resolved_volume, WorkspaceVolume::VolumeLess);
    assert!(crate::workspace_binding::checks::volume_matches(
        &obs.member,
        &resolved_volume
    ));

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
    let resumed_obs = runtime
        .observe(&created.claim)
        .await
        .expect("observe resumed metal VM");
    assert!(resumed_obs.converged);
    assert!(resumed_obs.bind_ready);
    let resumed_volume = runtime
        .workspace_volume(&placement, &volume_ref)
        .await
        .expect("workspace_volume after stop -> start on metal-v2");
    assert_eq!(resumed_volume, WorkspaceVolume::VolumeLess);
    assert!(crate::workspace_binding::checks::volume_matches(
        &resumed_obs.member,
        &resumed_volume
    ));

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
            discovery: None,
            auth_token: "m2-token".into(),
            default_golden_snapshot_id: Some("std-v1".into()),
            org_gate: MetalV2OrgGate::parse("org-m2").expect("parse gate"),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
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
                total_vcpus: 128,
                total_memory_mib: 262_144,
                max_vms: 1_500,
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
            discovery: None,
            auth_token: "rb-token".into(),
            default_golden_snapshot_id: Some("std-v1".into()),
            org_gate: MetalV2OrgGate::parse("org-rb").expect("parse gate"),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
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

#[tokio::test]
async fn metal_driver_preserves_active_ssh_and_egress_sessions_across_three_node_live_migration_and_teardown()
 {
    let authority = EpochAuthority::from_seed([88_u8; 32]);
    let verifier = authority.verifier();
    let overlay = Arc::new(InMemoryOverlayDataplane::new(verifier.clone()));

    let (_d0, url0) =
        spawn_named_test_worker("metal-v2-s0", "s-token", Some(verifier.clone())).await;
    let (_d1, url1) =
        spawn_named_test_worker("metal-v2-s1", "s-token", Some(verifier.clone())).await;
    let (_d2, url2) = spawn_named_test_worker("metal-v2-s2", "s-token", Some(verifier)).await;

    let driver = MetalDriver::new_with_overlay(
        MetalDriverConfig {
            endpoints: vec![
                MetalWorkerEndpoint {
                    node_name: "metal-v2-s0".into(),
                    base_url: url0.clone(),
                },
                MetalWorkerEndpoint {
                    node_name: "metal-v2-s1".into(),
                    base_url: url1.clone(),
                },
                MetalWorkerEndpoint {
                    node_name: "metal-v2-s2".into(),
                    base_url: url2.clone(),
                },
            ],
            discovery: None,
            auth_token: "s-token".into(),
            default_golden_snapshot_id: Some("std-v1".into()),
            org_gate: MetalV2OrgGate::parse("org-sess").expect("parse gate"),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        },
        authority,
        overlay.clone(),
    )
    .expect("construct driver");

    let placement = Placement::new("metal-v2");
    let created = driver
        .claim_with_details(&placement, &sample_claim("org-sess", "env-sess-1"))
        .await
        .expect("claim VM");
    let vm_id = created.claim.name.clone();
    let pre_session = driver
        .session_identity_for_vm(&vm_id)
        .expect("session identity");

    let ssh_fp = "SHA256:9xQpL2mV7kN4wR1zT8cB5yH3dE6aU0gS9iO2uV4wX1y";
    let sessions = driver.session_registry();
    sessions
        .register_session(
            RegisterSessionParams {
                session_id: "ssh-live-1".into(),
                vm_id: vm_id.clone(),
                organization_id: "org-sess".into(),
                tenant_vni: pre_session.tenant_vni,
                virtual_ip: pre_session.virtual_ip,
                kind: SessionKind::Ssh,
                ssh_host_key_fingerprint: Some(ssh_fp.into()),
            },
            overlay.as_ref(),
        )
        .expect("register ssh");
    sessions
        .register_session(
            RegisterSessionParams {
                session_id: "egress-live-1".into(),
                vm_id: vm_id.clone(),
                organization_id: "org-sess".into(),
                tenant_vni: pre_session.tenant_vni,
                virtual_ip: pre_session.virtual_ip,
                kind: SessionKind::EgressHttp,
                ssh_host_key_fingerprint: None,
            },
            overlay.as_ref(),
        )
        .expect("register egress");
    sessions
        .register_session(
            RegisterSessionParams {
                session_id: "preview-live-1".into(),
                vm_id: vm_id.clone(),
                organization_id: "org-sess".into(),
                tenant_vni: pre_session.tenant_vni,
                virtual_ip: pre_session.virtual_ip,
                kind: SessionKind::PreviewIngress,
                ssh_host_key_fingerprint: None,
            },
            overlay.as_ref(),
        )
        .expect("register preview");

    // Verify 3-hop live migration s0 -> s1 -> s2 -> s0 preserves all 3 active
    // sessions and the SSH host key fingerprint while fencing every prior node.
    let hops = [
        ("metal-v2-s1", "metal-v2-s0", 2_u64),
        ("metal-v2-s2", "metal-v2-s1", 3_u64),
        ("metal-v2-s0", "metal-v2-s2", 4_u64),
    ];
    for (target_node, prev_node, expected_epoch) in hops {
        let receipt = driver
            .live_migrate_vm(&vm_id, target_node)
            .await
            .expect("live migrate hop");
        assert!(receipt.fenced_before_unpause);
        assert_eq!(receipt.new_epoch, expected_epoch);
        // O(1) migration cutover synchronously fences only source + target (2
        // nodes); remaining fleet peers converge asynchronously (#9048).
        assert_eq!(receipt.synced_worker_nodes, 2);
        assert_eq!(receipt.handed_off_sessions, 3);
        assert_eq!(receipt.preserved_ssh_host_keys, 1);
        assert_eq!(receipt.virtual_ip, pre_session.virtual_ip);

        let ssh = sessions
            .get_session("ssh-live-1")
            .expect("ssh survives hop");
        assert_eq!(ssh.bound_owner_node, target_node);
        assert_eq!(ssh.bound_epoch, expected_epoch);
        assert_eq!(ssh.ssh_host_key_fingerprint.as_deref(), Some(ssh_fp));

        sessions
            .authorize_frame("ssh-live-1", expected_epoch, target_node, overlay.as_ref())
            .expect("new owner frame allowed");
        sessions
            .authorize_frame(
                "egress-live-1",
                expected_epoch,
                target_node,
                overlay.as_ref(),
            )
            .expect("new owner egress frame allowed");
        assert!(matches!(
            sessions.authorize_frame(
                "ssh-live-1",
                expected_epoch - 1,
                prev_node,
                overlay.as_ref()
            ),
            Err(WorkerError::StaleEpoch { .. })
        ));
    }

    // Permanent teardown closes all VM sessions and removes overlay routes.
    driver
        .tear_down(
            &placement,
            &RuntimeTeardown {
                environment_id: "env-sess-1",
                known_member: &vm_id,
                per_environment_template: None,
                prove_confidential_storage_absent: false,
                recorded_volume_uid: None,
                timeout: Duration::from_secs(5),
            },
        )
        .await
        .expect("tear down VM");
    assert_eq!(sessions.active_session_count(), 0);
    assert!(overlay.list_routes().is_empty());
}

#[tokio::test]
async fn metal_driver_concurrent_multi_tenant_live_migrations_soak() {
    let authority = EpochAuthority::from_seed([99_u8; 32]);
    let verifier = authority.verifier();
    let overlay = Arc::new(InMemoryOverlayDataplane::new(verifier.clone()));

    let (_d0, url0) =
        spawn_named_test_worker("metal-soak-0", "soak-token", Some(verifier.clone())).await;
    let (_d1, url1) =
        spawn_named_test_worker("metal-soak-1", "soak-token", Some(verifier.clone())).await;
    let (_d2, url2) = spawn_named_test_worker("metal-soak-2", "soak-token", Some(verifier)).await;

    let driver = Arc::new(
        MetalDriver::new_with_overlay(
            MetalDriverConfig {
                endpoints: vec![
                    MetalWorkerEndpoint {
                        node_name: "metal-soak-0".into(),
                        base_url: url0,
                    },
                    MetalWorkerEndpoint {
                        node_name: "metal-soak-1".into(),
                        base_url: url1,
                    },
                    MetalWorkerEndpoint {
                        node_name: "metal-soak-2".into(),
                        base_url: url2,
                    },
                ],
                discovery: None,
                auth_token: "soak-token".into(),
                default_golden_snapshot_id: Some("std-v1".into()),
                org_gate: MetalV2OrgGate::parse("org-soak-a,org-soak-b").expect("parse gate"),
                request_timeout: Duration::from_secs(10),
                tls: None,
                epoch_authority: None,
                default_igvm_path: None,
                r2_gateway_url: None,
                confidential_render: None,
            },
            authority,
            overlay.clone(),
        )
        .expect("construct driver"),
    );

    let placement = Placement::new("metal-v2");
    let specs = [
        ("org-soak-a", "env-soak-0", "metal-soak-1"),
        ("org-soak-b", "env-soak-1", "metal-soak-2"),
        ("org-soak-a", "env-soak-2", "metal-soak-0"),
        ("org-soak-b", "env-soak-3", "metal-soak-1"),
        ("org-soak-a", "env-soak-4", "metal-soak-2"),
        ("org-soak-b", "env-soak-5", "metal-soak-0"),
    ];

    let mut vm_targets = Vec::with_capacity(specs.len());
    for (idx, (org, env_id, target_node)) in specs.iter().enumerate() {
        let created = driver
            .claim_with_details(&placement, &sample_claim(org, env_id))
            .await
            .expect("claim soak VM");
        let vm_id = created.claim.name;
        let ident = driver.session_identity_for_vm(&vm_id).expect("identity");
        driver
            .session_registry()
            .register_session(
                RegisterSessionParams {
                    session_id: format!("ssh-soak-{idx}"),
                    vm_id: vm_id.clone(),
                    organization_id: (*org).to_owned(),
                    tenant_vni: ident.tenant_vni,
                    virtual_ip: ident.virtual_ip,
                    kind: SessionKind::Ssh,
                    ssh_host_key_fingerprint: Some(format!("SHA256:soak-key-{idx}")),
                },
                overlay.as_ref(),
            )
            .expect("register soak ssh");
        vm_targets.push((idx, vm_id, (*target_node).to_owned(), ident.virtual_ip));
    }

    let mut handles = Vec::with_capacity(vm_targets.len());
    for (idx, vm_id, target_node, expected_vip) in vm_targets {
        let drv = driver.clone();
        handles.push(tokio::spawn(async move {
            let receipt = drv
                .live_migrate_vm(&vm_id, &target_node)
                .await
                .expect("concurrent live migration");
            assert!(receipt.fenced_before_unpause);
            assert_eq!(receipt.new_epoch, 2);
            assert_eq!(receipt.virtual_ip, expected_vip);
            assert_eq!(receipt.handed_off_sessions, 1);
            assert_eq!(receipt.preserved_ssh_host_keys, 1);
            (idx, target_node)
        }));
    }

    for handle in handles {
        let (idx, target_node) = handle.await.expect("join soak task");
        let session = driver
            .session_registry()
            .get_session(&format!("ssh-soak-{idx}"))
            .expect("soak session alive");
        assert_eq!(session.bound_owner_node, target_node);
        assert_eq!(session.bound_epoch, 2);
        assert_eq!(
            session.ssh_host_key_fingerprint.as_deref(),
            Some(format!("SHA256:soak-key-{idx}").as_str())
        );
    }

    let caps = driver.node_capacities().await.expect("capacities");
    let total_active: u32 = caps.iter().map(|c| c.active_vms).sum();
    assert_eq!(total_active, 6);
}

#[tokio::test]
async fn cordon_drain_migrates_all_vms_verifies_zero_remaining_and_uncordons() {
    let authority = EpochAuthority::generate();
    let verifier = authority.verifier();
    let overlay = Arc::new(InMemoryOverlayDataplane::new(verifier.clone()));

    let (_dir_a, url_a) =
        spawn_named_test_worker("drain-node-0", "drain-token", Some(verifier.clone())).await;
    let (_dir_b, url_b) =
        spawn_named_test_worker("drain-node-1", "drain-token", Some(verifier)).await;

    let driver = MetalDriver::new_with_overlay(
        MetalDriverConfig {
            endpoints: vec![
                MetalWorkerEndpoint {
                    node_name: "drain-node-0".into(),
                    base_url: url_a,
                },
                MetalWorkerEndpoint {
                    node_name: "drain-node-1".into(),
                    base_url: url_b,
                },
            ],
            discovery: None,
            auth_token: "drain-token".into(),
            default_golden_snapshot_id: Some("std-v1".into()),
            org_gate: MetalV2OrgGate::parse("org-drain").expect("parse gate"),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: Some(authority.clone()),
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        },
        authority,
        overlay,
    )
    .expect("construct MetalDriver");

    // Cordon node-1 briefly so all 3 VMs land on node-0.
    let c1 = driver.cordon_node("drain-node-1").await.expect("cordon 1");
    assert!(c1.cordoned);

    let placement = Placement::new("metal-v2");
    for idx in 0..3 {
        driver
            .claim_with_details(
                &placement,
                &sample_claim("org-drain", &format!("env-drain-{idx}")),
            )
            .await
            .expect("claim VM on node-0");
    }
    assert_eq!(
        driver
            .list_vms_on_node("drain-node-0")
            .await
            .expect("list node-0")
            .len(),
        3
    );

    // Uncordon node-1, then drain node-0 with concurrency 2.
    let u1 = driver
        .uncordon_node("drain-node-1")
        .await
        .expect("uncordon 1");
    assert!(!u1.cordoned);

    let report = driver
        .drain_node("drain-node-0", 2)
        .await
        .expect("drain node-0");
    assert!(report.cordoned);
    assert!(report.ready_for_reboot);
    assert_eq!(report.migrated.len(), 3);
    assert!(report.failed.is_empty());
    assert!(report.unmigratable_vms.is_empty());
    assert!(report.unplaced_vms.is_empty());
    assert_eq!(report.remaining_active_vms, 0);
    assert_eq!(
        driver
            .list_vms_on_node("drain-node-1")
            .await
            .expect("list node-1")
            .len(),
        3
    );

    // Uncordon node-0 after simulated Talos reboot.
    let u0 = driver
        .uncordon_node("drain-node-0")
        .await
        .expect("uncordon 0");
    assert!(!u0.cordoned);
    assert_eq!(u0.active_vms, 0);

    // Verify has_node / list_capacities and that migrating onto a cordoned
    // target fails closed before touching source.
    assert!(driver.has_node("drain-node-0"));
    assert!(driver.has_node("drain-node-1"));
    assert!(!driver.has_node("drain-node-missing"));
    assert_eq!(driver.list_capacities().await.len(), 2);

    let _ = driver
        .cordon_node("drain-node-0")
        .await
        .expect("re-cordon node-0");
    let vm_on_1 = driver
        .list_vms_on_node("drain-node-1")
        .await
        .expect("list node-1")
        .pop()
        .expect("at least one VM on node-1");
    let err = driver
        .live_migrate_vm(&vm_on_1.vm_id, "drain-node-0")
        .await
        .expect_err("live migration onto a cordoned target must fail closed");
    assert!(
        format!("{err:#}").contains("503") || format!("{err:#}").contains("cordoned"),
        "expected cordoned rejection, got: {err:#}"
    );
    assert_eq!(
        driver
            .list_vms_on_node("drain-node-1")
            .await
            .expect("list node-1 after failed move")
            .len(),
        3
    );
}

#[tokio::test]
async fn metal_driver_orchestrates_cross_node_uffd_fork_and_enforces_org_gate() {
    use codewire_metal_worker::uffd::{ChunkDescriptor, ChunkManifest, sha256_hex};
    use codewire_metal_worker::uffd_peer::FaultResolutionKind;

    let token = "m3-driver-test-token";
    let authority = EpochAuthority::generate();
    let verifier = authority.verifier();
    let overlay = Arc::new(InMemoryOverlayDataplane::new(verifier.clone()));

    // Spawn two real HTTP workers so node-b fetches chunks over HTTP from node-a.
    let dir_a = tempfile::tempdir().expect("tempdir a");
    let mgr_a = Arc::new(
        MetalVmManager::new_with_epoch_verifier(
            WorkerConfig {
                node_name: "metal-node-a".into(),
                state_root: dir_a.path().to_path_buf(),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: dir_a.path().join("snapshots"),
                total_vcpus: 64,
                total_memory_mib: 65_536,
                max_vms: 64,
                uid_base: DEFAULT_UID_BASE,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
            Some(verifier.clone()),
        )
        .expect("init node-a")
        .with_peer_auth_token(token),
    );

    let chunk_size: u32 = 64 * 1024;
    let present = [0u32, 3, 19];
    let mut descriptors = Vec::new();
    let mut chunks = HashMap::new();
    for &idx in &present {
        let mut data = vec![u8::try_from((idx % 200) + 1).expect("byte"); chunk_size as usize];
        data[0..4].copy_from_slice(&idx.to_le_bytes());
        descriptors.push(ChunkDescriptor {
            chunk_index: idx,
            byte_len: chunk_size,
            sha256_hex: sha256_hex(&data),
        });
        chunks.insert(idx, data);
    }
    let manifest = ChunkManifest {
        snapshot_id: "snap-fork-m3".into(),
        organization_id: "org-opted-in".into(),
        total_memory_bytes: u64::from(chunk_size) * 64,
        chunk_size_bytes: chunk_size,
        present_chunks: descriptors,
        hot_chunks: Vec::new(),
    };
    mgr_a
        .register_snapshot_chunks(manifest, chunks)
        .expect("register sparse snapshot on node-a");

    let app_a = build_router(ServerState {
        manager: Arc::clone(&mgr_a),
        auth_token: Arc::new(token.to_owned()),
    });
    let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind node-a");
    let url_a = format!("http://{}", listener_a.local_addr().expect("addr a"));
    tokio::spawn(async move {
        let _ = axum::serve(listener_a, app_a).await;
    });

    let (_dir_b, url_b) = spawn_named_test_worker("metal-node-b", token, Some(verifier)).await;

    let driver = MetalDriver::new_with_overlay(
        MetalDriverConfig {
            endpoints: vec![
                MetalWorkerEndpoint {
                    node_name: "metal-node-a".into(),
                    base_url: url_a.clone(),
                },
                MetalWorkerEndpoint {
                    node_name: "metal-node-b".into(),
                    base_url: url_b,
                },
            ],
            discovery: None,
            auth_token: token.into(),
            default_golden_snapshot_id: None,
            org_gate: MetalV2OrgGate::parse("org-opted-in,org-other-allowed").expect("gate"),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        },
        authority,
        overlay.clone(),
    )
    .expect("construct MetalDriver");

    // 1. Non-opted-in org is refused fail-closed before contacting any worker.
    let denied = driver
        .uffd_lazy_wake_vm(UffdLazyWakeRequest {
            environment_id: "env-denied".into(),
            organization_id: "org-not-allowed".into(),
            snapshot_id: "snap-fork-m3".into(),
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            source_node_name: Some("metal-node-a".into()),
            peer_worker_url: None,
            r2_source: None,
            target_node_name: Some("metal-node-b".into()),
            operation_generation: 1,
            image_digest: None,
            claim_name_override: None,
            dedicated_cpu: false,
        })
        .await;
    assert!(denied.is_err());

    // 2. Cross-tenant fork attempt by another allowed org is refused by source peer (403).
    let cross_tenant = driver
        .uffd_lazy_wake_vm(UffdLazyWakeRequest {
            environment_id: "env-cross-tenant".into(),
            organization_id: "org-other-allowed".into(),
            snapshot_id: "snap-fork-m3".into(),
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            source_node_name: Some("metal-node-a".into()),
            peer_worker_url: None,
            r2_source: None,
            target_node_name: Some("metal-node-b".into()),
            operation_generation: 1,
            image_digest: None,
            claim_name_override: None,
            dedicated_cpu: false,
        })
        .await;
    assert!(cross_tenant.is_err());

    // 3. Same-tenant cross-node UFFD fork succeeds on metal-node-b fetching from metal-node-a.
    let receipt = driver
        .uffd_lazy_wake_vm(UffdLazyWakeRequest {
            environment_id: "env-uffd-fork-1".into(),
            organization_id: "org-opted-in".into(),
            snapshot_id: "snap-fork-m3".into(),
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            source_node_name: Some("metal-node-a".into()),
            peer_worker_url: None,
            r2_source: None,
            target_node_name: Some("metal-node-b".into()),
            operation_generation: 1,
            image_digest: None,
            claim_name_override: None,
            dedicated_cpu: false,
        })
        .await
        .expect("cross-node UFFD fork");
    assert_eq!(receipt.target_node, "metal-node-b");
    assert_eq!(receipt.peer_worker_url.as_deref(), Some(url_a.as_str()));
    assert_eq!(receipt.uffd_stats.snapshot_id, "snap-fork-m3");
    assert_eq!(receipt.uffd_stats.present_chunks, present.len());

    // Overlay route is installed on metal-node-b at epoch 1.
    let route = overlay
        .lookup_by_vm(&receipt.vm_id)
        .expect("overlay route installed");
    assert_eq!(route.owner_node, "metal-node-b");
    assert_eq!(route.virtual_ip, receipt.virtual_ip);

    // Trigger a demand fault on a sparse zero chunk.
    let fault = driver
        .trigger_vm_uffd_fault(&receipt.vm_id, 10 * u64::from(chunk_size))
        .await
        .expect("trigger zero-page demand fault");
    assert_eq!(
        fault.resolution,
        FaultResolutionKind::ZeroPage {
            chunk_index: 10,
            byte_len: chunk_size as usize,
        }
    );

    // Wait for background prefetch on metal-node-b to finish streaming from metal-node-a.
    let mut completed = false;
    for _ in 0..100 {
        if let Some(stats) = driver
            .vm_uffd_stats(&receipt.vm_id)
            .await
            .expect("poll stats")
            && stats.background_complete
        {
            assert_eq!(stats.remote_fetches, present.len() as u64);
            assert_eq!(stats.integrity_failures, 0);
            completed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(completed, "background prefetch must complete");
    assert_eq!(mgr_a.chunk_store().fetch_count(), present.len() as u64);
}

#[test]
fn metal_driver_config_loads_persistent_epoch_authority_from_hex_and_file() {
    let seed_bytes = [0x42_u8; 32];
    let expected = EpochAuthority::from_seed(seed_bytes);
    let seed_hex = "42".repeat(32);

    // 1. Load from CW_METAL_EPOCH_AUTHORITY_SEED_HEX.
    let cfg_hex = MetalDriverConfig::from_env_lookup(|key| match key {
        CW_METAL_WORKER_ENDPOINTS_ENV => Some("node-a=https://127.0.0.1:9443".into()),
        CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
        CW_METAL_EPOCH_AUTHORITY_SEED_HEX_ENV => Some(seed_hex.clone()),
        _ => None,
    })
    .expect("parse env with hex seed")
    .expect("config present");
    let driver_hex = MetalDriver::new(cfg_hex).expect("construct driver from hex seed");
    assert_eq!(
        driver_hex.epoch_verifier().verifying_key_hex(),
        expected.verifying_key_hex()
    );

    // 2. Load from CW_METAL_EPOCH_AUTHORITY_SEED_FILE (with trailing newline).
    let dir = tempfile::tempdir().expect("tempdir");
    let seed_path = dir.path().join("epoch.seed");
    std::fs::write(&seed_path, format!("{seed_hex}\n")).expect("write seed file");
    let cfg_file = MetalDriverConfig::from_env_lookup(|key| match key {
        CW_METAL_WORKER_ENDPOINTS_ENV => Some("node-a=https://127.0.0.1:9443".into()),
        CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
        CW_METAL_EPOCH_AUTHORITY_SEED_FILE_ENV => Some(seed_path.display().to_string()),
        _ => None,
    })
    .expect("parse env with seed file")
    .expect("config present");
    let driver_file = MetalDriver::new(cfg_file).expect("construct driver from seed file");
    assert_eq!(
        driver_file.epoch_verifier().verifying_key_hex(),
        expected.verifying_key_hex()
    );

    // 3. Fail-closed when both FILE and HEX are set simultaneously.
    assert!(
        MetalDriverConfig::from_env_lookup(|key| match key {
            CW_METAL_WORKER_ENDPOINTS_ENV => Some("node-a=https://127.0.0.1:9443".into()),
            CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
            CW_METAL_EPOCH_AUTHORITY_SEED_FILE_ENV => Some(seed_path.display().to_string()),
            CW_METAL_EPOCH_AUTHORITY_SEED_HEX_ENV => Some(seed_hex.clone()),
            _ => None,
        })
        .is_err()
    );

    // 4. Fail-closed on malformed hex seed.
    assert!(
        MetalDriverConfig::from_env_lookup(|key| match key {
            CW_METAL_WORKER_ENDPOINTS_ENV => Some("node-a=https://127.0.0.1:9443".into()),
            CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
            CW_METAL_EPOCH_AUTHORITY_SEED_HEX_ENV => Some("deadbeef".into()),
            _ => None,
        })
        .is_err()
    );
}

#[test]
fn metal_driver_config_enforces_tls_and_rejects_plaintext_when_tls_configured() {
    // 0. Plaintext http:// endpoint fails closed by default without dev-only flag.
    let err = MetalDriverConfig::from_env_lookup(|key| match key {
        CW_METAL_WORKER_ENDPOINTS_ENV => Some("node-a=http://127.0.0.1:9443".into()),
        CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
        _ => None,
    })
    .expect_err("http:// endpoint without CW_METAL_ALLOW_INSECURE_HTTP must fail closed");
    assert!(err.to_string().contains(CW_METAL_ALLOW_INSECURE_HTTP_ENV));

    // 0b. Explicit dev-only CW_METAL_ALLOW_INSECURE_HTTP=true permits http:// when TLS is unset.
    let dev_cfg = MetalDriverConfig::from_env_lookup(|key| match key {
        CW_METAL_WORKER_ENDPOINTS_ENV => Some("node-a=http://127.0.0.1:9443".into()),
        CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
        CW_METAL_ALLOW_INSECURE_HTTP_ENV => Some("true".into()),
        _ => None,
    })
    .expect("dev insecure flag permits http://")
    .expect("config present");
    assert_eq!(dev_cfg.endpoints[0].base_url, "http://127.0.0.1:9443");

    // 0c. CW_METAL_ALLOW_INSECURE_HTTP=true cannot be combined with CW_METAL_REQUIRE_TLS or TLS paths.
    assert!(
        MetalDriverConfig::from_env_lookup(|key| match key {
            CW_METAL_WORKER_ENDPOINTS_ENV => Some("node-a=https://127.0.0.1:9443".into()),
            CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
            CW_METAL_REQUIRE_TLS_ENV => Some("true".into()),
            CW_METAL_ALLOW_INSECURE_HTTP_ENV => Some("true".into()),
            _ => None,
        })
        .is_err()
    );
    assert!(
        MetalDriverConfig::from_env_lookup(|key| match key {
            CW_METAL_WORKER_ENDPOINTS_ENV => Some("node-a=https://127.0.0.1:9443".into()),
            CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
            CW_METAL_TLS_CA_CERT_PATH_ENV => Some("/etc/tls/ca.crt".into()),
            CW_METAL_ALLOW_INSECURE_HTTP_ENV => Some("true".into()),
            _ => None,
        })
        .is_err()
    );

    // 1. CW_METAL_REQUIRE_TLS=true fails closed without mTLS files.
    let err = MetalDriverConfig::from_env_lookup(|key| match key {
        CW_METAL_WORKER_ENDPOINTS_ENV => Some("node-a=https://127.0.0.1:9443".into()),
        CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
        CW_METAL_REQUIRE_TLS_ENV => Some("true".into()),
        _ => None,
    })
    .expect_err("require_tls without mTLS paths must fail closed");
    assert!(err.to_string().contains(CW_METAL_REQUIRE_TLS_ENV));

    // 2. Plaintext http:// endpoint fails closed when TLS config is present.
    let err = MetalDriverConfig::from_env_lookup(|key| match key {
        CW_METAL_WORKER_ENDPOINTS_ENV => Some("node-a=http://127.0.0.1:9443".into()),
        CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
        CW_METAL_TLS_CA_CERT_PATH_ENV => Some("/etc/tls/ca.crt".into()),
        _ => None,
    })
    .expect_err("http:// endpoint with TLS config must fail closed");
    assert!(err.to_string().contains("plaintext http://"));

    // 3. Complete mTLS + https:// succeeds under CW_METAL_REQUIRE_TLS=true.
    let cfg = MetalDriverConfig::from_env_lookup(|key| match key {
        CW_METAL_WORKER_ENDPOINTS_ENV => Some("node-a=https://127.0.0.1:9443".into()),
        CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
        CW_METAL_REQUIRE_TLS_ENV => Some("true".into()),
        CW_METAL_TLS_CA_CERT_PATH_ENV => Some("/etc/tls/ca.crt".into()),
        CW_METAL_TLS_CLIENT_CERT_PATH_ENV => Some("/etc/tls/client.crt".into()),
        CW_METAL_TLS_CLIENT_KEY_PATH_ENV => Some("/etc/tls/client.key".into()),
        _ => None,
    })
    .expect("complete mTLS config must succeed")
    .expect("config present");
    assert!(cfg.tls.is_some());
}

#[tokio::test]
async fn metal_driver_vsock_tunnels_splice_daemon_and_ssh_streams_without_banner_loss() {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::UnixListener;

    let (dir, base_url) = spawn_test_worker("tunnel-token").await;
    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-v2-test-node-0".into(),
            base_url,
        }],
        discovery: None,
        auth_token: "tunnel-token".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-tunnel").expect("parse gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct MetalDriver");

    let placement = Placement::new("metal-v2");
    let created = driver
        .claim_with_details(&placement, &sample_claim("org-tunnel", "env-tunnel"))
        .await
        .expect("claim VM");
    let vm_id = created.claim.name.clone();

    // Bind a mock Cloud Hypervisor hybrid vsock listener at <vm_state_dir>/vsock.sock.
    let vsock_path = dir.path().join("vms").join(&vm_id).join("vsock.sock");
    let listener = UnixListener::bind(&vsock_path).expect("bind mock vsock.sock");
    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.expect("accept vsock");
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.expect("read CONNECT");
                let mut stream = reader.into_inner();
                match line.trim() {
                    "CONNECT 7781" => {
                        stream.write_all(b"OK 40001\n").await.expect("write OK");
                        let mut buf = [0_u8; 16];
                        let n = stream.read(&mut buf).await.expect("read payload");
                        stream
                            .write_all(
                                format!("daemon:{}", String::from_utf8_lossy(&buf[..n])).as_bytes(),
                            )
                            .await
                            .expect("write reply");
                    }
                    "CONNECT 7782" => {
                        // Send OK + immediate SSH banner in a single write to prove zero byte loss.
                        stream
                            .write_all(b"OK 40002\nSSH-2.0-Codewire\r\n")
                            .await
                            .expect("write OK+banner");
                        let mut buf = [0_u8; 16];
                        let n = stream.read(&mut buf).await.expect("read ssh client");
                        stream.write_all(&buf[..n]).await.expect("echo ssh payload");
                    }
                    other => panic!("unexpected vsock CONNECT line: {other:?}"),
                }
            });
        }
    });

    // 1. Daemon tunnel (vsock port 7781).
    let mut daemon_stream = driver
        .daemon_stream(&placement, "env-tunnel")
        .await
        .expect("open daemon tunnel");
    daemon_stream.write_all(b"ping").await.expect("write ping");
    let mut reply = [0_u8; 32];
    let n = daemon_stream.read(&mut reply).await.expect("read reply");
    assert_eq!(&reply[..n], b"daemon:ping");
    drop(daemon_stream);

    // 2. SSH tunnel (vsock port 7782) with immediate server banner.
    let mut ssh_stream = driver
        .ssh_stream(&placement, "env-tunnel")
        .await
        .expect("open ssh tunnel");
    let mut banner = [0_u8; 18];
    ssh_stream
        .read_exact(&mut banner)
        .await
        .expect("read SSH banner");
    assert_eq!(&banner, b"SSH-2.0-Codewire\r\n");
    ssh_stream.write_all(b"hello-ssh").await.expect("write ssh");
    let mut echoed = [0_u8; 9];
    ssh_stream
        .read_exact(&mut echoed)
        .await
        .expect("read ssh echo");
    assert_eq!(&echoed, b"hello-ssh");
    drop(ssh_stream);

    server_task.await.expect("vsock server task");
}

#[tokio::test]
async fn metal_driver_and_routing_attest_scoped_daemon_and_egress_tokens() {
    use axum::http::HeaderMap;
    use codewire_server_core::pod_identity::{PodIdentityError, PodIdentityPurpose};

    use crate::runtime::fake::FakeRuntimeDriver;
    use crate::runtime::routing::RoutingRuntimeDriver;

    let (dir, base_url) = spawn_test_worker("attest-token").await;
    let metal = Arc::new(
        MetalDriver::new(MetalDriverConfig {
            endpoints: vec![MetalWorkerEndpoint {
                node_name: "metal-v2-test-node-0".into(),
                base_url,
            }],
            discovery: None,
            auth_token: "attest-token".into(),
            default_golden_snapshot_id: None,
            org_gate: MetalV2OrgGate::parse("org-attest").expect("parse gate"),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        })
        .expect("construct MetalDriver"),
    );
    let primary = Arc::new(FakeRuntimeDriver::default());
    let router = RoutingRuntimeDriver::new(primary, Arc::clone(&metal) as Arc<dyn RuntimeDriver>);

    let placement = Placement::new("metal-v2");
    let created = router
        .claim_with_details(&placement, &sample_claim("org-attest", "env-attest"))
        .await
        .expect("claim VM");
    let vm_id = created.claim.name.clone();
    let creds_dir = dir.path().join("vms").join(&vm_id).join("credentials");
    let daemon_token =
        std::fs::read_to_string(creds_dir.join("daemon.token")).expect("read daemon.token");
    let egress_token =
        std::fs::read_to_string(creds_dir.join("egress.token")).expect("read egress.token");
    let sandbox_api_token = std::fs::read_to_string(creds_dir.join("sandbox_api.token"))
        .expect("read host-only sandbox_api.token");
    assert!(is_metal_v2_token(&daemon_token));
    assert!(is_metal_v2_token(&egress_token));
    assert!(is_metal_v2_token(&sandbox_api_token));
    assert!(sandbox_api_token.starts_with("cwmv2.sandbox-api."));

    // Daemon token attests via RoutingRuntimeDriver::review_member_credential.
    let mut daemon_headers = HeaderMap::new();
    daemon_headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {daemon_token}").parse().expect("header"),
    );
    let verified_member = router
        .review_member_credential(&daemon_headers)
        .await
        .expect("attest metal daemon token");
    assert_eq!(verified_member.namespace(), "metal-v2");
    assert_eq!(verified_member.pod_name(), vm_id);
    assert_eq!(verified_member.pod_uid(), created.claim.uid);
    assert_eq!(
        verified_member.purpose(),
        PodIdentityPurpose::WorkspaceBinding
    );

    // Host-only sandbox_api.token attests via review_sandbox_api_proxy_credential.
    let mut sandbox_api_headers = HeaderMap::new();
    sandbox_api_headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {sandbox_api_token}")
            .parse()
            .expect("header"),
    );
    let verified_api_proxy = router
        .review_sandbox_api_proxy_credential(&sandbox_api_headers)
        .await
        .expect("attest metal host-only sandbox_api token");
    assert_eq!(verified_api_proxy.namespace(), "metal-v2");
    assert_eq!(verified_api_proxy.pod_name(), vm_id);
    assert_eq!(verified_api_proxy.pod_uid(), created.claim.uid);
    assert_eq!(
        verified_api_proxy.purpose(),
        PodIdentityPurpose::SandboxApiProxy
    );

    // Egress token attests via RoutingRuntimeDriver::review_egress_guest.
    let verified_egress = router
        .review_egress_guest(&egress_token, "dev-sandboxes")
        .await
        .expect("attest metal egress token");
    assert_eq!(verified_egress.namespace(), "metal-v2");
    assert_eq!(verified_egress.pod_name(), vm_id);
    assert_eq!(verified_egress.purpose(), PodIdentityPurpose::Egress);

    // Cross-kind token substitution is refused fail-closed (#8587):
    // guest-mounted daemon/egress tokens cannot authenticate IssueSandboxApiToken,
    // and host-only sandbox_api token cannot authenticate BindWorkspace or Egress.
    let mut egress_as_member = HeaderMap::new();
    egress_as_member.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {egress_token}").parse().expect("header"),
    );
    assert_eq!(
        router.review_member_credential(&egress_as_member).await,
        Err(PodIdentityError::Unauthenticated)
    );
    assert_eq!(
        router.review_member_credential(&sandbox_api_headers).await,
        Err(PodIdentityError::Unauthenticated)
    );
    assert_eq!(
        router
            .review_sandbox_api_proxy_credential(&daemon_headers)
            .await,
        Err(PodIdentityError::Unauthenticated)
    );
    assert_eq!(
        router
            .review_sandbox_api_proxy_credential(&egress_as_member)
            .await,
        Err(PodIdentityError::Unauthenticated)
    );
    assert_eq!(
        router
            .review_egress_guest(&daemon_token, "dev-sandboxes")
            .await,
        Err(PodIdentityError::Unauthenticated)
    );
    assert_eq!(
        router
            .review_egress_guest(&sandbox_api_token, "dev-sandboxes")
            .await,
        Err(PodIdentityError::Unauthenticated)
    );

    // Attested metal-v2 MemberFacts pass egress stream admission on the owning
    // node (including broker mode label and sandbox service account).
    let member = router
        .attested_member(&verified_member)
        .await
        .expect("attested_member")
        .expect("member facts present");
    assert_eq!(
        member.service_account.as_deref(),
        Some(codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT)
    );
    let member_ip: std::net::IpAddr = member.ip.parse().expect("valid virtual ip");
    crate::egress::admission::admit_guest_for_stream(
        crate::egress::admission::Reviewed {
            namespace: verified_egress.namespace(),
            pod_name: verified_egress.pod_name(),
            pod_uid: verified_egress.pod_uid(),
        },
        &member,
        "metal-v2-test-node-0",
        member_ip,
        "dev-sandboxes",
        false,
    )
    .expect("attested metal-v2 VM must pass egress stream admission");

    // Stopping the VM makes observe_member return None so release_workspace_binding
    // observes the bound member absent and StopEnvironment transitions to stopped.
    router
        .scale_down(&created.claim)
        .await
        .expect("scale_down stops metal VM");
    assert!(
        router
            .observe_member(&created.claim.placement, &vm_id)
            .await
            .expect("observe_member after stop")
            .is_none(),
        "stopped metal-v2 VM must not be reported as a live member"
    );
}

#[test]
fn record_to_member_facts_creating_oci_pull_passes_egress_image_pull_admission() {
    let rec = VmRecord {
        vm_id: "sandbox-env-oci-pull-1".to_owned(),
        environment_id: "env-oci-pull-1".to_owned(),
        organization_id: "org-oci-pull-1".to_owned(),
        claim_uid: "11111111-2222-3333-4444-555555555555".to_owned(),
        incarnation_uid: None,
        operation_generation: 1,
        node_name: "node-oci-0".to_owned(),
        phase: VmPhase::Creating,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        burst_vcpus: None,
        uid: 200_000,
        gid: 200_000,
        cgroup_path: "/sys/fs/cgroup/cw/sandbox-env-oci-pull-1".to_owned(),
        netns_name: "cw-vm-0".to_owned(),
        guest_ip: "100.64.0.2".to_owned(),
        virtual_ip: std::net::Ipv4Addr::new(10, 92, 4, 22),
        worker_ip: Some(std::net::Ipv4Addr::new(10, 92, 4, 227)),
        tenant_vni: 1001,
        migration_epoch: 1,
        daemon_addr: "10.92.4.22:7777".to_owned(),
        ssh_addr: "10.92.4.22:2222".to_owned(),
        shared_memory_disabled: true,
        pagemap_verified: true,
        image_digest: None,
        image_ref: Some("ubuntu:24.04".to_owned()),
        created_at: time::OffsetDateTime::now_utc(),
        stopped_at: None,
        inline_bound: false,
        inline_interception: None,
        host_public_key_openssh: None,
        defaults_generation: None,
        daemon_ready: false,
        restore_generation: None,
        confidential: false,
        dedicated_cpu: false,
        nested_kvm: false,
        vmm_backend: Default::default(),
        desired_resources: None,
        transport_zone: None,
        direct_udp_endpoint: None,
    };

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let facts = MetalDriver::record_to_member_facts(&placement, &rec);
    assert_eq!(facts.phase.as_deref(), Some("Pending"));
    assert_eq!(
        facts
            .labels
            .get(crate::sandbox::LABEL_ORG_ID)
            .map(String::as_str),
        Some(rec.organization_id.as_str())
    );
    assert_eq!(
        facts
            .labels
            .get(crate::sandbox::LABEL_ENV_ID)
            .map(String::as_str),
        Some(rec.environment_id.as_str())
    );

    let identity = crate::egress::admission::Reviewed {
        namespace: RUNTIME_PROFILE_METAL_V2,
        pod_name: &rec.vm_id,
        pod_uid: &rec.claim_uid,
    };
    let peer: std::net::IpAddr = rec.virtual_ip.into();

    crate::egress::admission::admit_guest_for_stream(
        identity,
        &facts,
        &rec.node_name,
        peer,
        "dev-sandboxes",
        true,
    )
    .expect("Creating metal-v2 VM with image_ref must pass image_pull stream admission");
    crate::egress::admission::admit_image_pull(&facts)
        .expect("Creating metal-v2 VM with image_ref must pass admit_image_pull");

    assert_eq!(
        crate::egress::admission::admit_guest_for_stream(
            identity,
            &facts,
            &rec.node_name,
            peer,
            "dev-sandboxes",
            false,
        ),
        Err(crate::egress::admission::GuestRefusal::NotARunningWorkspace)
    );
}

#[tokio::test]
async fn metal_driver_fetches_telemetry_and_enforces_anti_abuse_containment_end_to_end() {
    let auth_token = "metal-v2-containment-test-token";
    let (_dir, base_url) = spawn_test_worker(auth_token).await;
    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-v2-test-node-0".to_owned(),
            base_url,
        }],
        discovery: None,
        auth_token: auth_token.to_owned(),
        org_gate: MetalV2OrgGate::parse("org-abuse").expect("parse gate"),
        request_timeout: Duration::from_secs(5),
        default_golden_snapshot_id: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
        epoch_authority: None,
        tls: None,
    })
    .expect("construct MetalDriver");

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let opts = sample_claim("org-abuse", "env-abuse-e2e");
    let _created = driver
        .claim_with_details(&placement, &opts)
        .await
        .expect("claim_with_details");

    let snap = driver
        .fetch_vm_telemetry("env-abuse-e2e")
        .await
        .expect("fetch_vm_telemetry");
    assert_eq!(snap.environment_id, "env-abuse-e2e");
    assert!(!snap.throttled);
    assert!(!snap.quarantined);

    let all = driver
        .list_node_telemetry("metal-v2-test-node-0")
        .await
        .expect("list_node_telemetry");
    assert_eq!(all.len(), 1);

    // Trigger automated throttle via correlated anti-abuse scorer.
    let scorer = AntiAbuseScorer::with_mode(AbusePolicyMode::EnforceFull);
    let throttle_input = AbuseScoreInput {
        window_secs: 15,
        cpu_usage_delta_usec: 10_000_000,
        cpu_quota_us: 200_000,
        cpu_period_us: 100_000,
        sustained_high_cpu_secs: 0,
        block_io_delta_bytes: 0,
        psi_cpu_some_avg10: 5.0,
        psi_memory_some_avg10: 0.0,
        tap_drops_delta: 60,
        egress: EgressAbuseSignals {
            egress_refusals: 35,
            ..Default::default()
        },
        has_active_interactive_session: false,
        trust_tier: OrgTrustTier::Payg,
        confidential: false,
    };
    let verdict = driver
        .evaluate_and_contain_vm("env-abuse-e2e", &scorer, &throttle_input)
        .await
        .expect("evaluate_and_contain_vm throttle");
    assert_eq!(
        verdict.effective_action,
        ContainmentAction::Throttle {
            cpu_quota_percent: 25
        }
    );
    let snap_after_throttle = driver
        .fetch_vm_telemetry("env-abuse-e2e")
        .await
        .expect("fetch_vm_telemetry after throttle");
    assert!(snap_after_throttle.throttled);
    assert_eq!(snap_after_throttle.throttled_cpu_percent, Some(25));

    // Escalate to automated quarantine on stratum pool detection.
    let quarantine_input = AbuseScoreInput {
        window_secs: 15,
        cpu_usage_delta_usec: 28_500_000,
        cpu_quota_us: 200_000,
        cpu_period_us: 100_000,
        sustained_high_cpu_secs: 900,
        block_io_delta_bytes: 1_024,
        psi_cpu_some_avg10: 30.0,
        psi_memory_some_avg10: 0.0,
        tap_drops_delta: 15,
        egress: EgressAbuseSignals {
            stratum_pool_hits: 2,
            ..Default::default()
        },
        has_active_interactive_session: false,
        trust_tier: OrgTrustTier::Payg,
        confidential: false,
    };
    let verdict = driver
        .evaluate_and_contain_vm("env-abuse-e2e", &scorer, &quarantine_input)
        .await
        .expect("evaluate_and_contain_vm quarantine");
    assert!(matches!(
        verdict.effective_action,
        ContainmentAction::Quarantine { .. }
    ));
    let snap_after_quarantine = driver
        .fetch_vm_telemetry("env-abuse-e2e")
        .await
        .expect("fetch_vm_telemetry after quarantine");
    assert!(snap_after_quarantine.quarantined);
    assert_eq!(snap_after_quarantine.phase, VmPhase::Paused);

    // Lift quarantine and verify recovery.
    let unquarantined = driver
        .unquarantine_vm("env-abuse-e2e", UnquarantineVmRequest::default())
        .await
        .expect("unquarantine_vm");
    assert!(!unquarantined.quarantined);
    assert_eq!(unquarantined.phase, VmPhase::Running);
}

#[tokio::test]
async fn metal_driver_mtls_enforces_pinned_ca_and_caller_san_roles() {
    use codewire_metal_worker::mtls::MtlsAuthorizer;
    use codewire_metal_worker::server::build_mtls_router;
    use codewire_tls::test_support::SyntheticPki;
    use codewire_tls::{PeerTlsListener, TlsPeer};

    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: "metal-mtls-e2e".into(),
        state_root: dir.path().join("state"),
        kernel_path: dir.path().join("vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 8,
        total_memory_mib: 16_384,
        max_vms: 8,
        uid_base: 210_000,
    };
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .expect("manager"),
    );

    let pki = SyntheticPki::new("localhost");
    let wrong_pki = SyntheticPki::new("localhost");
    let (control_cert, control_key) = pki.client_identity("codewire-orchestration");
    let (peer_cert, peer_key) = pki.client_identity("cw-metal-worker-peer");

    let server_files = pki
        .files
        .clone()
        .with_client_roots(pki.roots.clone())
        .expect("attach client roots");
    server_files.validate().await.expect("validate server TLS");

    let authorizer =
        MtlsAuthorizer::from_csv(Some("codewire-orchestration"), Some("cw-metal-worker-peer"))
            .expect("authorizer");

    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = tcp.local_addr().expect("local_addr").port();
    let tls_listener = PeerTlsListener::new(tcp, server_files).expect("PeerTlsListener");
    let state = ServerState {
        manager,
        auth_token: Arc::new("mtls-driver-tok".into()),
    };
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            tls_listener,
            build_mtls_router(state, authorizer).into_make_service_with_connect_info::<TlsPeer>(),
        )
        .await;
    });

    let base_url = format!("https://localhost:{port}");

    // 1. Authorized control-plane SAN + pinned CA succeeds.
    let ok_driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-mtls-e2e".into(),
            base_url: base_url.clone(),
        }],
        discovery: None,
        auth_token: "mtls-driver-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-mtls").expect("org gate"),
        request_timeout: Duration::from_secs(5),
        tls: Some(MetalTlsConfig {
            ca_cert_path: Some(pki.roots.clone()),
            client_cert_path: Some(control_cert.clone()),
            client_key_path: Some(control_key.clone()),
            server_dns_name: None,
        }),
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct authorized mTLS MetalDriver");
    let created = ok_driver
        .claim_with_details(
            &Placement::new(RUNTIME_PROFILE_METAL_V2),
            &sample_claim("org-mtls", "env-mtls-ok"),
        )
        .await
        .expect("authorized mTLS MetalDriver must claim VM");
    assert_eq!(created.claim.name, claim_name("env-mtls-ok"));

    // 2. Wrong pinned CA fails TLS handshake (built-in WebPKI roots disabled).
    let wrong_ca_driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-mtls-e2e".into(),
            base_url: base_url.clone(),
        }],
        discovery: None,
        auth_token: "mtls-driver-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-mtls").expect("org gate"),
        request_timeout: Duration::from_secs(5),
        tls: Some(MetalTlsConfig {
            ca_cert_path: Some(wrong_pki.roots.clone()),
            client_cert_path: Some(control_cert),
            client_key_path: Some(control_key),
            server_dns_name: None,
        }),
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct wrong-CA driver");
    assert!(
        wrong_ca_driver
            .claim_with_details(
                &Placement::new(RUNTIME_PROFILE_METAL_V2),
                &sample_claim("org-mtls", "env-mtls-wrong-ca"),
            )
            .await
            .is_err(),
        "mismatched pinned CA must fail TLS verification"
    );

    // 3. Peer-worker SAN is rejected on control-plane routes (403 Forbidden).
    let peer_driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-mtls-e2e".into(),
            base_url,
        }],
        discovery: None,
        auth_token: "mtls-driver-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-mtls").expect("org gate"),
        request_timeout: Duration::from_secs(5),
        tls: Some(MetalTlsConfig {
            ca_cert_path: Some(pki.roots.clone()),
            client_cert_path: Some(peer_cert),
            client_key_path: Some(peer_key),
            server_dns_name: None,
        }),
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct peer-SAN driver");
    let err = peer_driver
        .claim_with_details(
            &Placement::new(RUNTIME_PROFILE_METAL_V2),
            &sample_claim("org-mtls", "env-mtls-peer-denied"),
        )
        .await
        .expect_err("peer-worker SAN must be denied control-plane create_vm");
    let is_forbidden = err.chain().any(|cause| {
        cause
            .downcast_ref::<reqwest::Error>()
            .and_then(reqwest::Error::status)
            == Some(reqwest::StatusCode::FORBIDDEN)
    });
    assert!(
        is_forbidden,
        "expected 403 Forbidden for peer SAN on control-plane route, got: {err:#}"
    );

    server_task.abort();
}

#[tokio::test]
async fn routing_runtime_driver_delegates_metal_telemetry_and_non_metal_fails_closed() {
    use crate::runtime::fake::FakeRuntimeDriver;
    use crate::runtime::routing::RoutingRuntimeDriver;

    let auth_token = "metal-v2-routing-telemetry-token";
    let (_dir, base_url) = spawn_test_worker(auth_token).await;
    let metal = Arc::new(
        MetalDriver::new(MetalDriverConfig {
            endpoints: vec![
                MetalWorkerEndpoint {
                    node_name: "metal-v2-healthy-0".to_owned(),
                    base_url,
                },
                MetalWorkerEndpoint {
                    node_name: "metal-v2-unreachable-1".to_owned(),
                    base_url: "http://127.0.0.1:1".to_owned(),
                },
            ],
            discovery: None,
            auth_token: auth_token.to_owned(),
            org_gate: MetalV2OrgGate::parse("org-tel").expect("parse gate"),
            request_timeout: Duration::from_secs(2),
            default_golden_snapshot_id: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
            epoch_authority: None,
            tls: None,
        })
        .expect("construct MetalDriver"),
    );
    let primary: Arc<dyn RuntimeDriver> = Arc::new(FakeRuntimeDriver::default());
    let router = RoutingRuntimeDriver::new(
        Arc::clone(&primary),
        Arc::clone(&metal) as Arc<dyn RuntimeDriver>,
    );

    // Non-metal primary returns empty telemetry and fails closed on containment.
    assert!(
        primary
            .list_metal_telemetry()
            .await
            .expect("non-metal list_metal_telemetry")
            .is_empty()
    );
    let scorer = AntiAbuseScorer::with_mode(AbusePolicyMode::EnforceFull);
    let dummy_input = AbuseScoreInput {
        window_secs: 15,
        cpu_usage_delta_usec: 0,
        cpu_quota_us: 200_000,
        cpu_period_us: 100_000,
        sustained_high_cpu_secs: 0,
        block_io_delta_bytes: 0,
        psi_cpu_some_avg10: 0.0,
        psi_memory_some_avg10: 0.0,
        tap_drops_delta: 0,
        egress: EgressAbuseSignals::default(),
        has_active_interactive_session: false,
        trust_tier: OrgTrustTier::Payg,
        confidential: false,
    };
    primary
        .evaluate_and_contain_metal_vm("env-none", &scorer, &dummy_input)
        .await
        .expect_err("non-metal driver must fail closed on containment");

    // Claim a VM on the healthy metal node; RoutingRuntimeDriver aggregates
    // telemetry across nodes while tolerating the unreachable peer endpoint.
    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let _created = router
        .claim_with_details(&placement, &sample_claim("org-tel", "env-tel-1"))
        .await
        .expect("claim_with_details");

    let snaps = router
        .list_metal_telemetry()
        .await
        .expect("router list_metal_telemetry");
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].environment_id, "env-tel-1");

    let verdict = router
        .evaluate_and_contain_metal_vm("env-tel-1", &scorer, &dummy_input)
        .await
        .expect("router evaluate_and_contain_metal_vm");
    assert_eq!(verdict.effective_action, ContainmentAction::None);

    // Non-metal primary must fail closed on direct telemetry & containment methods.
    primary
        .fetch_metal_vm_telemetry("env-tel-1")
        .await
        .expect_err("non-metal driver must fail closed on fetch_metal_vm_telemetry");
    primary
        .throttle_metal_vm(
            "env-tel-1",
            ThrottleVmRequest {
                cpu_quota_percent: 25,
                reason: Some("test".into()),
            },
        )
        .await
        .expect_err("non-metal driver must fail closed on throttle_metal_vm");
    primary
        .quarantine_metal_vm("env-tel-1", QuarantineVmRequest::default())
        .await
        .expect_err("non-metal driver must fail closed on quarantine_metal_vm");
    primary
        .unquarantine_metal_vm("env-tel-1", UnquarantineVmRequest::default())
        .await
        .expect_err("non-metal driver must fail closed on unquarantine_metal_vm");

    // RoutingRuntimeDriver forwards direct telemetry, throttle, quarantine, and
    // unquarantine cleanly to MetalDriver.
    let single = router
        .fetch_metal_vm_telemetry("env-tel-1")
        .await
        .expect("router fetch_metal_vm_telemetry");
    assert_eq!(single.environment_id, "env-tel-1");
    assert!(!single.throttled);
    assert!(!single.quarantined);

    let throttled = router
        .throttle_metal_vm(
            "env-tel-1",
            ThrottleVmRequest {
                cpu_quota_percent: 25,
                reason: Some("admin throttle".into()),
            },
        )
        .await
        .expect("router throttle_metal_vm");
    assert!(throttled.throttled);
    assert_eq!(throttled.cpu_quota_percent, 25);

    let unthrottled = router
        .throttle_metal_vm(
            "env-tel-1",
            ThrottleVmRequest {
                cpu_quota_percent: 100,
                reason: Some("admin restore".into()),
            },
        )
        .await
        .expect("router unthrottle_metal_vm");
    assert!(!unthrottled.throttled);
    assert_eq!(unthrottled.cpu_quota_percent, 100);

    let quarantined = router
        .quarantine_metal_vm(
            "env-tel-1",
            QuarantineVmRequest {
                pause_vm: true,
                lock_tap: true,
                capture_forensic_snapshot: false,
                snapshot_id: None,
                reason: Some("admin quarantine".into()),
            },
        )
        .await
        .expect("router quarantine_metal_vm");
    assert!(quarantined.quarantined);
    assert!(quarantined.paused);
    assert!(quarantined.tap_locked);
    assert_eq!(quarantined.phase, VmPhase::Paused);

    let unquarantined = router
        .unquarantine_metal_vm("env-tel-1", UnquarantineVmRequest::default())
        .await
        .expect("router unquarantine_metal_vm");
    assert!(!unquarantined.quarantined);
    assert!(!unquarantined.paused);
    assert!(!unquarantined.tap_locked);
    assert_eq!(unquarantined.phase, VmPhase::Running);
}

#[tokio::test]
async fn nested_kvm_claim_forces_cold_boot_past_golden_snapshot_and_sets_flag_on_worker() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("snapshots").join("golden-default")).unwrap();
    let cfg = WorkerConfig {
        node_name: "metal-nested-0".to_owned(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 128,
        total_memory_mib: 262_144,
        max_vms: 1_500,
        uid_base: DEFAULT_UID_BASE,
    };
    let mgr = Arc::new(
        MetalVmManager::new_with_epoch_verifier(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
            None,
        )
        .expect("init MetalVmManager"),
    );
    let app = build_router(ServerState {
        manager: Arc::clone(&mgr),
        auth_token: Arc::new("test-nested-token".to_owned()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let base_url = format!("http://{}", listener.local_addr().expect("local addr"));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-nested-0".into(),
            base_url,
        }],
        discovery: None,
        auth_token: "test-nested-token".into(),
        default_golden_snapshot_id: Some("golden-default".into()),
        org_gate: MetalV2OrgGate::parse("org-nested").expect("parse gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct MetalDriver");
    let placement = Placement::new("metal-v2");

    // Default (nested_kvm = false) records nested_kvm = false.
    let default_claim = sample_claim("org-nested", "env-nested-off");
    assert!(!default_claim.nested_kvm);
    let created_off = driver
        .claim_with_details(&placement, &default_claim)
        .await
        .expect("default claim");
    let rec_off = mgr.get_vm(&created_off.claim.name).expect("vm record off");
    assert!(!rec_off.nested_kvm);

    // Opted-in (nested_kvm = true) forces ColdBoot even with default_golden_snapshot_id set
    // (worker refuses GoldenSnapshotFork + nested_kvm, so ColdBoot succeeds) and sets nested_kvm = true.
    let mut opted_in_claim = sample_claim("org-nested", "env-nested-on");
    opted_in_claim.nested_kvm = true;
    let created_on = driver
        .claim_with_details(&placement, &opted_in_claim)
        .await
        .expect("opted-in nested KVM claim must force ColdBoot and succeed");
    let rec_on = mgr.get_vm(&created_on.claim.name).expect("vm record on");
    assert!(rec_on.nested_kvm);
}

#[tokio::test]
async fn sync_overlay_route_to_workers_fans_out_concurrently() {
    use axum::{Json, Router};
    use codewire_metal_worker::migration::SyncOverlayRouteRequest;
    use codewire_metal_worker::overlay::OverlayRouteEntry;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (release_tx, release_rx) = tokio::sync::watch::channel(false);
    let peer_barrier = Arc::new(tokio::sync::Barrier::new(3));
    let hits = Arc::new(AtomicUsize::new(0));
    let mut endpoints = Vec::new();
    for i in 0..3 {
        let hits = Arc::clone(&hits);
        let release_rx = release_rx.clone();
        let peer_barrier = Arc::clone(&peer_barrier);
        let app = Router::new().fallback(move |Json(req): Json<SyncOverlayRouteRequest>| {
            let hits = Arc::clone(&hits);
            let mut release_rx = release_rx.clone();
            let peer_barrier = Arc::clone(&peer_barrier);
            async move {
                // Stay blocked until `register_initial_overlay_route` has returned,
                // then require all 3 peers to rendezvous simultaneously to prove
                // concurrent fan-out without wall-clock races.
                let _ = release_rx.wait_for(|&released| released).await;
                peer_barrier.wait().await;
                hits.fetch_add(1, Ordering::SeqCst);
                Json(OverlayRouteEntry {
                    vm_id: req.certificate.vm_id,
                    organization_id: req.certificate.organization_id,
                    tenant_vni: req.certificate.tenant_vni,
                    virtual_ip: req.certificate.virtual_ip,
                    active_epoch: req.certificate.epoch,
                    owner_node: req.certificate.owner_node,
                    owner_node_ip: req.owner_node_ip,
                    geneve_port: req.geneve_port,
                    flags: 0,
                    updated_at: time::OffsetDateTime::now_utc(),
                })
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let base_url = format!("http://{}", listener.local_addr().expect("local addr"));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        endpoints.push(MetalWorkerEndpoint {
            node_name: format!("metal-fanout-{i}"),
            base_url,
        });
    }

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints,
        discovery: None,
        auth_token: "test-fanout-token".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-fanout").expect("parse gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct MetalDriver");

    let record = codewire_metal_worker::types::VmRecord {
        vm_id: "vm-fanout-1".into(),
        environment_id: "env-fanout-1".into(),
        organization_id: "org-fanout".into(),
        claim_uid: "claim-fanout-1".into(),
        incarnation_uid: None,
        operation_generation: 1,
        node_name: "metal-fanout-0".into(),
        phase: codewire_metal_worker::types::VmPhase::Running,
        resources: codewire_metal_worker::types::VmResources {
            vcpus: 2,
            memory_mib: 1024,
            disk_gib: 10,
        },
        burst_vcpus: None,
        uid: 10000,
        gid: 10000,
        cgroup_path: "/sys/fs/cgroup/vm-fanout-1".into(),
        netns_name: "cw-vm-fanout-1".into(),
        guest_ip: "100.64.1.2".into(),
        virtual_ip: std::net::Ipv4Addr::new(100, 64, 1, 2),
        worker_ip: Some(std::net::Ipv4Addr::new(127, 0, 0, 1)),
        tenant_vni: derive_tenant_vni("org-fanout"),
        migration_epoch: 1,
        daemon_addr: "100.64.1.2:7777".into(),
        ssh_addr: "100.64.1.2:2222".into(),
        shared_memory_disabled: true,
        pagemap_verified: true,
        image_digest: None,
        image_ref: None,
        created_at: time::OffsetDateTime::now_utc(),
        stopped_at: None,
        inline_bound: false,
        inline_interception: None,
        host_public_key_openssh: None,
        defaults_generation: None,
        daemon_ready: false,
        restore_generation: None,
        confidential: false,
        dedicated_cpu: false,
        nested_kvm: false,
        vmm_backend: Default::default(),
        desired_resources: None,
        transport_zone: None,
        direct_udp_endpoint: None,
    };

    // Initial overlay route sync is 100% async on the create hot path (#8837):
    // local overlay registration returns while all 3 peer handlers are still
    // blocked on `release_tx`.
    tokio::time::timeout(
        Duration::from_secs(5),
        driver.register_initial_overlay_route(&record, &record.node_name),
    )
    .await
    .expect("register_initial_overlay_route must not block on worker broadcasts")
    .expect("register initial overlay route");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "local overlay registration must return before worker broadcasts complete"
    );

    // Release the gate; all 3 peers must reach `peer_barrier` concurrently for
    // any of them to finish.
    let _ = release_tx.send(true);
    let wait_start = std::time::Instant::now();
    while hits.load(Ordering::SeqCst) < 3 && wait_start.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    assert_eq!(
        hits.load(Ordering::SeqCst),
        3,
        "all 3 peers must rendezvous concurrently at peer_barrier"
    );
}

#[tokio::test]
async fn live_migration_overlay_fencing_is_o1_and_does_not_block_on_slow_third_peer() {
    use axum::{Json, Router};
    use codewire_metal_worker::migration::SyncOverlayRouteRequest;
    use codewire_metal_worker::overlay::OverlayRouteEntry;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let authority = EpochAuthority::generate();
    let verifier = authority.verifier();
    let token = "test-o1-mig-token";
    let (_dir0, url0) = spawn_named_test_worker("mig-o1-0", token, Some(verifier.clone())).await;
    let (_dir1, url1) = spawn_named_test_worker("mig-o1-1", token, Some(verifier)).await;

    // Third peer holds POST /v1/overlay/routes until released. O(1) live-migration
    // cutover must fence ONLY source + target synchronously and never block on
    // this unrelated 3rd peer.
    let (slow_release_tx, slow_release_rx) = tokio::sync::watch::channel(false);
    let slow_peer_hits = Arc::new(AtomicUsize::new(0));
    let slow_peer_hits_clone = Arc::clone(&slow_peer_hits);
    let slow_app = Router::new().fallback(move |Json(req): Json<SyncOverlayRouteRequest>| {
        let hits = Arc::clone(&slow_peer_hits_clone);
        let mut release_rx = slow_release_rx.clone();
        async move {
            let _ = release_rx.wait_for(|&released| released).await;
            hits.fetch_add(1, Ordering::SeqCst);
            Json(OverlayRouteEntry {
                vm_id: req.certificate.vm_id,
                organization_id: req.certificate.organization_id,
                tenant_vni: req.certificate.tenant_vni,
                virtual_ip: req.certificate.virtual_ip,
                active_epoch: req.certificate.epoch,
                owner_node: req.certificate.owner_node,
                owner_node_ip: req.owner_node_ip,
                geneve_port: req.geneve_port,
                flags: 0,
                updated_at: time::OffsetDateTime::now_utc(),
            })
        }
    });
    let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind slow peer");
    let slow_url = format!("http://{}", slow_listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(slow_listener, slow_app).await;
    });

    let overlay: Arc<dyn OverlayDataplane> =
        Arc::new(InMemoryOverlayDataplane::new(authority.verifier()));
    let driver = MetalDriver::new_with_overlay(
        MetalDriverConfig {
            endpoints: vec![
                MetalWorkerEndpoint {
                    node_name: "mig-o1-0".into(),
                    base_url: url0,
                },
                MetalWorkerEndpoint {
                    node_name: "mig-o1-1".into(),
                    base_url: url1,
                },
                MetalWorkerEndpoint {
                    node_name: "mig-o1-slow".into(),
                    base_url: slow_url,
                },
            ],
            discovery: None,
            auth_token: token.into(),
            default_golden_snapshot_id: None,
            org_gate: MetalV2OrgGate::parse("org-o1").unwrap(),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: Some(authority.clone()),
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        },
        authority,
        overlay,
    )
    .expect("construct driver")
    .with_overlay_publisher(None);

    let placement = Placement::new("metal-v2");
    let opts = ClaimOpts {
        environment_id: "env-o1-mig".into(),
        org_id: "org-o1".into(),
        operation_generation: 1,
        cpu_millicores: 2_000,
        memory_mib: 2_048,
        disk_gib: 10,
        required_node: Some("mig-o1-0".into()),
        ..Default::default()
    };
    let created = driver
        .claim_with_details(&placement, &opts)
        .await
        .expect("create VM on mig-o1-0");

    let receipt = tokio::time::timeout(
        Duration::from_secs(5),
        driver.live_migrate_vm(&created.claim.name, "mig-o1-1"),
    )
    .await
    .expect("live migration cutover must not block on held 3rd peer")
    .expect("live migrate to mig-o1-1");

    assert_eq!(receipt.synced_worker_nodes, 2);
    assert_eq!(
        slow_peer_hits.load(Ordering::SeqCst),
        0,
        "live migration cutover must complete while unrelated 3rd peer is still blocked"
    );
    let _ = slow_release_tx.send(true);
}

#[tokio::test]
async fn find_vm_fails_closed_when_one_node_errors_and_peer_returns_404() {
    let token = "test-find-vm-partial-err-token";
    let (_dir, healthy_url) = spawn_named_test_worker("metal-healthy", token, None).await;
    // Closed loopback port simulates a transiently unreachable worker node.
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let dead_addr = dead_listener.local_addr().expect("addr");
    drop(dead_listener);

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![
            MetalWorkerEndpoint {
                node_name: "metal-unreachable".into(),
                base_url: format!("http://{dead_addr}"),
            },
            MetalWorkerEndpoint {
                node_name: "metal-healthy".into(),
                base_url: healthy_url,
            },
        ],
        discovery: None,
        auth_token: token.into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-partial").unwrap(),
        request_timeout: Duration::from_secs(2),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct driver");

    let err = driver
        .find_vm("sandbox-env-on-unreachable-node")
        .await
        .expect_err(
            "partial node unreachable + peer 404 must fail closed instead of returning Ok(None)",
        );
    assert!(
        err.to_string().contains("GET http://"),
        "expected HTTP transport error, got: {err:#}"
    );
}

#[tokio::test]
async fn prove_access_returns_rotated_pod_uid_and_waits_for_matching_host_key() {
    struct MutableHostKeyStore {
        current: std::sync::Mutex<Option<(i64, Option<String>, String)>>,
    }

    #[async_trait::async_trait]
    impl crate::sandbox::host_keys::HostKeyStore for MutableHostKeyStore {
        async fn current_host_key(
            &self,
            _environment_id: &str,
        ) -> Result<Option<(i64, String)>, sqlx::Error> {
            Ok(self
                .current
                .lock()
                .unwrap()
                .as_ref()
                .map(|(generation, _, key)| (*generation, key.clone())))
        }

        async fn current_host_key_with_pod(
            &self,
            _environment_id: &str,
        ) -> Result<Option<(i64, Option<String>, String)>, sqlx::Error> {
            Ok(self.current.lock().unwrap().clone())
        }
    }

    let token = "test-prove-access-token";
    let (_dir, url) = spawn_test_worker(token).await;
    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-v2-test-node-0".into(),
            base_url: url,
        }],
        discovery: None,
        auth_token: token.into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-prove").unwrap(),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct driver");

    let placement = Placement::new("metal-v2");
    let env_id = "env-prove-rotated-1";
    let created = driver
        .claim_with_details(&placement, &sample_claim("org-prove", env_id))
        .await
        .expect("create VM");
    let initial_claim_uid = created.claim.uid.clone();

    // Stop and start the VM so cw-metal-worker rotates incarnation_uid (pod_uid).
    driver.scale_down(&created.claim).await.expect("stop VM");
    let scaled_down = driver
        .wait_scaled_down(
            &created.claim,
            &created.claim.name,
            &[],
            Duration::from_secs(5),
        )
        .await
        .expect("wait stopped");
    driver
        .scale_up(&created.claim, &scaled_down, "")
        .await
        .expect("start VM");
    let restarted = driver
        .wait_vm_ready(&created.claim.name, Duration::from_secs(5))
        .await
        .expect("wait running");
    let rotated_pod_uid = restarted.pod_uid().to_owned();
    assert_ne!(
        rotated_pod_uid, initial_claim_uid,
        "start_vm must rotate incarnation_uid away from initial claim_uid"
    );

    // Seed with the stale initial pod's host key; prove_access_fast must NOT
    // accept the stale key and must wait until the rotated pod_uid's key arrives.
    let valid_key =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    let store = Arc::new(MutableHostKeyStore {
        current: std::sync::Mutex::new(Some((1, Some(initial_claim_uid), valid_key.to_owned()))),
    });
    let hub = Arc::new(crate::workspace_binding::HostKeyNotifications::default());
    let store_bg = Arc::clone(&store);
    let hub_bg = Arc::clone(&hub);
    let rotated_for_bg = rotated_pod_uid.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        *store_bg.current.lock().unwrap() = Some((2, Some(rotated_for_bg), valid_key.to_owned()));
        hub_bg.notify(env_id);
    });

    let proven = driver
        .prove_access_fast(
            &placement,
            env_id,
            Duration::from_secs(2),
            store.as_ref(),
            Some(hub),
            None,
        )
        .await
        .expect("prove_access_fast must succeed once rotated pod_uid host key is recorded");
    assert_eq!(proven, rotated_pod_uid);
}

#[tokio::test]
async fn metal_driver_reports_transport_zone_and_direct_udp_endpoints_end_to_end() {
    use codewire_metal_worker::direct_udp::{DirectUdpConfig, DirectUdpPortPool};

    let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("probe free port");
    let base_port = probe.local_addr().unwrap().port().clamp(1024, u16::MAX - 4);
    drop(probe);
    let port_start = base_port;
    let port_end = base_port + 3;

    let pool = DirectUdpPortPool::new(DirectUdpConfig {
        advertise_ip: "203.0.113.39".parse().unwrap(),
        bind_ip: std::net::Ipv4Addr::LOCALHOST,
        port_start,
        port_end,
    })
    .expect("build direct-UDP pool");

    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: "metal-v2-zone-node-1".into(),
        state_root: dir.path().join("state"),
        kernel_path: dir.path().join("vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 64,
        uid_base: 200_000,
    };
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .expect("init manager")
        .with_transport_zone(Some("example-zone".into()))
        .with_direct_udp_pool(Arc::clone(&pool)),
    );
    let token = "test-metal-direct-udp-token";
    let app = build_router(ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new(token.to_owned()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-v2-zone-node-1".into(),
            base_url: format!("http://{addr}"),
        }],
        discovery: None,
        auth_token: token.into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-udp").unwrap(),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct driver");

    let placement = Placement::new("metal-v2");
    let env_id = "env-direct-udp-1";
    let created = driver
        .claim_with_details(&placement, &sample_claim("org-udp", env_id))
        .await
        .expect("create metal VM");
    assert_eq!(pool.active_leases(), 1);

    // 1. member_transport_zone resolves from attested MemberFacts labels AND
    //    from live worker NodeCapacity when labels are omitted.
    let member = driver
        .observe_member(&placement, &created.claim.name)
        .await
        .expect("observe member")
        .expect("member exists");
    assert_eq!(
        driver
            .member_transport_zone(&member)
            .await
            .expect("member_transport_zone from labels"),
        Some("example-zone".to_owned())
    );
    let mut member_without_zone_label = member.clone();
    member_without_zone_label
        .labels
        .remove(crate::runtime_transport::TRANSPORT_ZONE_LABEL);
    assert_eq!(
        driver
            .member_transport_zone(&member_without_zone_label)
            .await
            .expect("member_transport_zone from worker capacity"),
        Some("example-zone".to_owned())
    );

    // 2. direct_udp_endpoints returns the advertised VIP:port and the bound
    //    port is exclusively held (a competing bind on loopback fails).
    let endpoints = driver.direct_udp_endpoints(&placement, env_id).await;
    assert_eq!(
        endpoints.len(),
        1,
        "metal-v2 must publish a non-empty direct-UDP endpoint"
    );
    let advertised: std::net::SocketAddr = endpoints[0].parse().expect("valid socket addr");
    assert_eq!(
        advertised.ip(),
        "203.0.113.39".parse::<std::net::IpAddr>().unwrap()
    );
    assert!(
        (port_start..=port_end).contains(&advertised.port()),
        "port {} outside configured range {port_start}..={port_end}",
        advertised.port()
    );
    assert!(
        std::net::UdpSocket::bind(("127.0.0.1", advertised.port())).is_err(),
        "allocated direct-UDP port must be exclusively bound"
    );

    // 3. Stopping the VM releases the UDP lease and clears direct_udp_endpoints.
    driver.scale_down(&created.claim).await.expect("stop VM");
    let scaled_down = driver
        .wait_scaled_down(
            &created.claim,
            &created.claim.name,
            &[],
            Duration::from_secs(5),
        )
        .await
        .expect("wait stopped");
    assert_eq!(pool.active_leases(), 0);
    assert!(
        driver
            .direct_udp_endpoints(&placement, env_id)
            .await
            .is_empty(),
        "stopped metal-v2 VM must not advertise a direct-UDP endpoint"
    );

    // 4. Restarting re-allocates a live direct-UDP endpoint.
    driver
        .scale_up(&created.claim, &scaled_down, "")
        .await
        .expect("start VM");
    driver
        .wait_vm_ready(&created.claim.name, Duration::from_secs(5))
        .await
        .expect("wait running");
    assert_eq!(pool.active_leases(), 1);
    let restarted_endpoints = driver.direct_udp_endpoints(&placement, env_id).await;
    assert_eq!(restarted_endpoints.len(), 1);

    // 5. Destroying the VM releases the UDP lease cleanly.
    driver
        .delete_incarnation(
            &placement,
            env_id,
            &created.claim.name,
            None,
            Duration::from_secs(5),
        )
        .await
        .expect("destroy VM");
    assert_eq!(pool.active_leases(), 0);
    assert!(
        driver
            .direct_udp_endpoints(&placement, env_id)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn metal_driver_direct_udp_fails_closed_for_confidential_and_invalid_endpoints() {
    let token = "test-fail-closed-token";
    let (_dir, url) = spawn_test_worker(token).await;
    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-v2-test-node-0".into(),
            base_url: url,
        }],
        discovery: None,
        auth_token: token.into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-fc").unwrap(),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct driver");

    let placement = Placement::new("metal-v2");
    let make_record = |env_id: &str, confidential: bool, ep: Option<&str>| VmRecord {
        vm_id: format!("sandbox-{env_id}"),
        environment_id: env_id.into(),
        organization_id: "org-fc".into(),
        claim_uid: "11111111-2222-3333-4444-555555555555".into(),
        incarnation_uid: None,
        operation_generation: 1,
        node_name: "metal-v2-test-node-0".into(),
        phase: VmPhase::Running,
        resources: codewire_metal_worker::types::VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        burst_vcpus: None,
        uid: 200_000,
        gid: 200_000,
        cgroup_path: "/sys/fs/cgroup/test".into(),
        netns_name: "cw-vm-test".into(),
        guest_ip: "100.64.1.2".into(),
        virtual_ip: std::net::Ipv4Addr::new(100, 96, 0, 2),
        worker_ip: None,
        tenant_vni: 100,
        migration_epoch: 1,
        daemon_addr: "100.96.0.2:7777".into(),
        ssh_addr: "100.96.0.2:2222".into(),
        shared_memory_disabled: true,
        pagemap_verified: true,
        image_digest: None,
        image_ref: None,
        created_at: time::OffsetDateTime::now_utc(),
        stopped_at: None,
        inline_bound: false,
        inline_interception: None,
        host_public_key_openssh: None,
        defaults_generation: None,
        daemon_ready: true,
        restore_generation: None,
        confidential,
        dedicated_cpu: false,
        nested_kvm: false,
        vmm_backend: Default::default(),
        desired_resources: None,
        transport_zone: Some("example-zone".into()),
        direct_udp_endpoint: ep.map(str::to_owned),
    };

    // Confidential VM with an endpoint present must still fail closed.
    let conf = make_record("env-conf-1", true, Some("203.0.113.39:41641"));
    driver.record_verified_claim(
        &conf,
        &conf.vm_id,
        &conf.claim_uid,
        &conf.environment_id,
        &conf.organization_id,
        None,
    );
    assert!(
        driver
            .direct_udp_endpoints(&placement, "env-conf-1")
            .await
            .is_empty(),
        "confidential SEV-SNP VM must never advertise a host direct-UDP endpoint"
    );

    // Non-confidential VM with an invalid/unspecified endpoint must fail closed.
    for (idx, bad) in ["0.0.0.0:41641", "203.0.113.39:0", "not-a-socket-addr"]
        .into_iter()
        .enumerate()
    {
        let env_id = format!("env-bad-{idx}");
        let rec = make_record(&env_id, false, Some(bad));
        driver.record_verified_claim(
            &rec,
            &rec.vm_id,
            &rec.claim_uid,
            &rec.environment_id,
            &rec.organization_id,
            None,
        );
        assert!(
            driver
                .direct_udp_endpoints(&placement, &env_id)
                .await
                .is_empty(),
            "invalid direct_udp_endpoint {bad:?} must fail closed"
        );
    }
}

#[tokio::test]
async fn metal_driver_propagates_w3c_traceparent_to_metal_worker_control_api() {
    use codewire_server_core::obs::test_support::{SpanCapture, assert_no_secret_in_spans};
    use tracing::Instrument as _;

    let capture = SpanCapture::install("codewire-orchestration").await;
    let secret_token = "test-metal-otel-bearer-secret";
    let (_dir, base_url) = spawn_test_worker(secret_token).await;
    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-v2-test-node-0".into(),
            base_url,
        }],
        discovery: None,
        auth_token: secret_token.into(),
        default_golden_snapshot_id: Some("std-v1".into()),
        org_gate: MetalV2OrgGate::parse("org-otel").expect("parse gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("build MetalDriver");

    let runtime: Arc<dyn RuntimeDriver> = Arc::new(driver);
    let placement = Placement::new("metal-v2");

    let root_span = tracing::debug_span!(
        "orchestration.create_environment",
        otel.name = "CreateEnvironment",
        otel.kind = "server",
    );
    let created = runtime
        .claim_with_details(&placement, &sample_claim("org-otel", "env-otel-trace-1"))
        .instrument(root_span)
        .await
        .expect("create metal-v2 claim");
    assert!(created.freshly_created);

    let spans = capture.spans();
    let root = spans
        .iter()
        .find(|s| s.name == "CreateEnvironment")
        .unwrap_or_else(|| panic!("missing orchestration CreateEnvironment span in {spans:?}"));
    let worker_http = spans
        .iter()
        .find(|s| s.name == "POST /v1/vms")
        .unwrap_or_else(|| panic!("missing cw-metal-worker POST /v1/vms span in {spans:?}"));
    let worker_create = spans
        .iter()
        .find(|s| s.name == "metal_worker.create_vm")
        .unwrap_or_else(|| panic!("missing metal_worker.create_vm span in {spans:?}"));

    assert_eq!(
        worker_http.trace_id, root.trace_id,
        "cw-metal-worker HTTP span must share orchestration trace_id"
    );
    assert_eq!(
        worker_http.parent_span_id, root.span_id,
        "cw-metal-worker HTTP span must be a child of orchestration CreateEnvironment span"
    );
    assert_eq!(worker_create.trace_id, root.trace_id);
    assert_eq!(worker_create.parent_span_id, worker_http.span_id);
    assert_no_secret_in_spans(&spans, &[secret_token]);
}

#[tokio::test]
async fn routing_runtime_driver_attests_metal_vmm_holder_pod_ip_fail_closed() {
    use crate::egress::admission::{
        GuestRefusal, METAL_VMM_HOLDER_APP_NAME, Reviewed, admit_guest,
    };
    use crate::runtime::fake::FakeRuntimeDriver;
    use crate::runtime::routing::RoutingRuntimeDriver;
    use crate::workspace_binding::authorize::peer_is_pod;
    use axum::http::HeaderMap;
    use std::net::IpAddr;

    let (dir, base_url) = spawn_test_worker("holder-attest-token").await;
    let metal = Arc::new(
        MetalDriver::new(MetalDriverConfig {
            endpoints: vec![MetalWorkerEndpoint {
                node_name: "metal-v2-test-node-0".into(),
                base_url,
            }],
            discovery: None,
            auth_token: "holder-attest-token".into(),
            default_golden_snapshot_id: None,
            org_gate: MetalV2OrgGate::parse("org-holder").expect("parse gate"),
            request_timeout: Duration::from_secs(10),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        })
        .expect("construct MetalDriver"),
    );
    let primary = Arc::new(FakeRuntimeDriver::default());
    *primary.server_namespace.lock().unwrap() = "dev".to_owned();
    let router = RoutingRuntimeDriver::new(
        Arc::clone(&primary) as Arc<dyn RuntimeDriver>,
        Arc::clone(&metal) as Arc<dyn RuntimeDriver>,
    );

    let placement = Placement::new("metal-v2");
    let created = router
        .claim_with_details(&placement, &sample_claim("org-holder", "env-holder"))
        .await
        .expect("claim VM");
    let vm_id = created.claim.name.clone();
    let daemon_token = std::fs::read_to_string(
        dir.path()
            .join("vms")
            .join(&vm_id)
            .join("credentials")
            .join("daemon.token"),
    )
    .expect("read daemon.token");
    let mut daemon_headers = HeaderMap::new();
    daemon_headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {daemon_token}").parse().expect("header"),
    );
    let verified = router
        .review_member_credential(&daemon_headers)
        .await
        .expect("attest metal daemon token");
    let reviewed = Reviewed {
        namespace: "metal-v2",
        pod_name: &vm_id,
        pod_uid: &created.claim.uid,
    };
    let holder_ip: IpAddr = "10.92.4.36".parse().unwrap();

    // Direct mode (no holder Pod): virtual_ip is admitted, unattested holder_ip is refused.
    let direct_member = router
        .attested_member(&verified)
        .await
        .expect("attested_member")
        .expect("member present");
    let virtual_ip: IpAddr = direct_member.ip.parse().expect("virtual IP");
    assert!(peer_is_pod(&direct_member, virtual_ip));
    assert!(!peer_is_pod(&direct_member, holder_ip));
    assert_eq!(
        admit_guest(
            reviewed,
            &direct_member,
            "metal-v2-test-node-0",
            virtual_ip,
            "dev-sandboxes"
        ),
        Ok(())
    );
    assert_eq!(
        admit_guest(
            reviewed,
            &direct_member,
            "metal-v2-test-node-0",
            holder_ip,
            "dev-sandboxes"
        ),
        Err(GuestRefusal::PeerIsNotThePod)
    );

    let make_holder = |namespace: &str,
                       node: &str,
                       sa: &str,
                       app_label: Option<&str>,
                       phase: Option<&str>,
                       terminating: bool| {
        let mut labels = BTreeMap::new();
        if let Some(app) = app_label {
            labels.insert("app.kubernetes.io/name".to_owned(), app.to_owned());
        }
        MemberFacts {
            name: Some("cw-metal-vmm-holder-4287t".to_owned()),
            namespace: Some(namespace.to_owned()),
            uid: Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_owned()),
            terminating,
            service_account: Some(sa.to_owned()),
            controllers: Vec::new(),
            labels,
            annotations: BTreeMap::new(),
            has_spec: true,
            volumes: Vec::new(),
            containers: Vec::new(),
            init_containers: Vec::new(),
            image_ids: Vec::new(),
            ip: holder_ip.to_string(),
            ips: vec![holder_ip.to_string()],
            phase: phase.map(str::to_owned),
            node_name: Some(node.to_owned()),
            spec_json: serde_json::json!({}),
        }
    };

    // Holder mode: live running non-terminating cw-metal-vmm-holder on the SAME node is admitted
    // through both attested_member(_live) and attested_pod(_live).
    *primary.metal_vmm_holder_pods.lock().unwrap() = vec![make_holder(
        "dev",
        "metal-v2-test-node-0",
        codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
        Some(METAL_VMM_HOLDER_APP_NAME),
        Some("Running"),
        false,
    )];
    for facts in [
        router.attested_member(&verified).await.unwrap().unwrap(),
        router
            .attested_member_live(&verified)
            .await
            .unwrap()
            .unwrap(),
        router
            .attested_pod("metal-v2", &vm_id)
            .await
            .unwrap()
            .unwrap(),
        router
            .attested_pod_live("metal-v2", &vm_id)
            .await
            .unwrap()
            .unwrap(),
    ] {
        assert_eq!(facts.ip, virtual_ip.to_string());
        assert!(peer_is_pod(&facts, virtual_ip));
        assert!(peer_is_pod(&facts, holder_ip));
        assert_eq!(
            admit_guest(
                reviewed,
                &facts,
                "metal-v2-test-node-0",
                holder_ip,
                "dev-sandboxes"
            ),
            Ok(())
        );
    }

    // Fail-closed: wrong node, wrong namespace, wrong SA, wrong label, non-Running,
    // or terminating holder Pod IP is refused with PeerIsNotThePod.
    let bad_holders = [
        make_holder(
            "dev",
            "metal-v2-test-node-1",
            codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
            Some(METAL_VMM_HOLDER_APP_NAME),
            Some("Running"),
            false,
        ),
        make_holder(
            "prod",
            "metal-v2-test-node-0",
            codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
            Some(METAL_VMM_HOLDER_APP_NAME),
            Some("Running"),
            false,
        ),
        make_holder(
            "dev",
            "metal-v2-test-node-0",
            codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT,
            Some(METAL_VMM_HOLDER_APP_NAME),
            Some("Running"),
            false,
        ),
        make_holder(
            "dev",
            "metal-v2-test-node-0",
            codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
            Some("cw-metal-worker"),
            Some("Running"),
            false,
        ),
        make_holder(
            "dev",
            "metal-v2-test-node-0",
            codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
            Some(METAL_VMM_HOLDER_APP_NAME),
            Some("Pending"),
            false,
        ),
        make_holder(
            "dev",
            "metal-v2-test-node-0",
            codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
            Some(METAL_VMM_HOLDER_APP_NAME),
            Some("Running"),
            true,
        ),
    ];
    for bad in bad_holders {
        *primary.metal_vmm_holder_pods.lock().unwrap() = vec![bad];
        let member = router.attested_member(&verified).await.unwrap().unwrap();
        assert!(!peer_is_pod(&member, holder_ip));
        assert_eq!(
            admit_guest(
                reviewed,
                &member,
                "metal-v2-test-node-0",
                holder_ip,
                "dev-sandboxes"
            ),
            Err(GuestRefusal::PeerIsNotThePod)
        );
        let pod = router
            .attested_pod("metal-v2", &vm_id)
            .await
            .unwrap()
            .unwrap();
        assert!(!peer_is_pod(&pod, holder_ip));
        assert_eq!(
            admit_guest(
                reviewed,
                &pod,
                "metal-v2-test-node-0",
                holder_ip,
                "dev-sandboxes"
            ),
            Err(GuestRefusal::PeerIsNotThePod)
        );
    }
}

#[tokio::test]
async fn egress_review_rejects_stale_migration_epoch_after_live_migration_commit() {
    let authority = EpochAuthority::from_seed([66_u8; 32]);
    let verifier = authority.verifier();
    let overlay = Arc::new(InMemoryOverlayDataplane::new(verifier.clone()));

    let (dir_a, url_a) = spawn_named_test_worker(
        "metal-egress-node-0",
        "m2-egress-tok",
        Some(verifier.clone()),
    )
    .await;
    let (_dir_b, url_b) =
        spawn_named_test_worker("metal-egress-node-1", "m2-egress-tok", Some(verifier)).await;

    let driver = MetalDriver::new_with_overlay(
        MetalDriverConfig {
            endpoints: vec![
                MetalWorkerEndpoint {
                    node_name: "metal-egress-node-0".into(),
                    base_url: url_a,
                },
                MetalWorkerEndpoint {
                    node_name: "metal-egress-node-1".into(),
                    base_url: url_b,
                },
            ],
            discovery: None,
            auth_token: "m2-egress-tok".into(),
            default_golden_snapshot_id: Some("std-v1".into()),
            org_gate: MetalV2OrgGate::parse("org-egress-mig").expect("parse gate"),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        },
        authority,
        overlay,
    )
    .expect("construct MetalDriver");

    let placement = Placement::new("metal-v2");
    let created = driver
        .claim_with_details(
            &placement,
            &sample_claim("org-egress-mig", "env-egress-mig"),
        )
        .await
        .expect("claim VM");
    let vm_id = created.claim.name.clone();

    let egress_token = std::fs::read_to_string(
        dir_a
            .path()
            .join("vms")
            .join(&vm_id)
            .join("credentials")
            .join("egress.token"),
    )
    .expect("read scoped egress.token")
    .trim()
    .to_owned();

    // Before migration, epoch-1 egress token attests cleanly.
    let pre_verified = driver
        .review_egress_guest(&egress_token, "dev-sandboxes")
        .await
        .expect("pre-migration egress attestation succeeds");
    assert_eq!(pre_verified.pod_name(), vm_id);
    assert_eq!(pre_verified.purpose(), PodIdentityPurpose::Egress);

    // Live migrate VM from node-0 (epoch 1) -> node-1 (epoch 2).
    let receipt = driver
        .live_migrate_vm(&vm_id, "metal-egress-node-1")
        .await
        .expect("live migrate VM");
    assert_eq!(receipt.previous_epoch, 1);
    assert_eq!(receipt.new_epoch, 2);

    // A stale epoch-1 egress request is rejected fail-closed by review_egress_guest.
    let stale_epoch_token = format!("{egress_token}.e1");
    assert_eq!(
        driver
            .review_egress_guest(&stale_epoch_token, "dev-sandboxes")
            .await,
        Err(PodIdentityError::Unauthenticated)
    );

    // Even if a client tries to attest directly against the fenced source node,
    // both the source worker (persisted fenced_epochs + overlay) and MetalDriver
    // refuse the stale epoch.
    let post_verified = driver
        .review_egress_guest(&egress_token, "dev-sandboxes")
        .await
        .expect("target epoch-2 egress attestation succeeds");
    assert_eq!(post_verified.pod_name(), vm_id);
    assert_eq!(post_verified.purpose(), PodIdentityPurpose::Egress);
}
