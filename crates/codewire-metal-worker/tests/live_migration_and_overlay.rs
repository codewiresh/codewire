//! Unit and integration tests for Milestone 2 Slice 1 (#8109):
//! - Cryptographic Ed25519 epoch fencing before target unpause (Guardrail #4)
//! - Migration state machine transition enforcement & point-of-no-return abort
//! - Stable tenant-scoped virtual-IP overlay routing table & BPF map export
//! - Stale-epoch, cross-tenant, and non-owner packet rejection

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::migration::{
    AbortMigrationRequest, CommitMigrationRequest, DEFAULT_EPOCH_CERT_TTL_SECS, EpochAuthority,
    EpochIssueParams, EpochVerifier, INITIAL_MIGRATION_EPOCH, MigrationPhase, MigrationStartParams,
    MigrationStateMachine, PrepareMigrationRequest, QuiesceAndFenceRequest,
    RemoveOverlayRouteRequest, SourceFenceReceipt, SyncOverlayRouteRequest,
    TransferMigrationRequest,
};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::overlay::{
    DEFAULT_GENEVE_PORT, InMemoryOverlayDataplane, OVERLAY_FLAG_ACTIVE, OVERLAY_FLAG_EPOCH_FENCED,
    OverlayDataplane, VirtualIpAllocator, derive_tenant_vni,
};
use codewire_metal_worker::session::{RegisterSessionParams, SessionKind, SessionRegistry};
use codewire_metal_worker::types::{
    AttestRequest, CreateVmRequest, LaunchMode, VmPhase, VmResources,
};
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;

fn test_worker(
    node_name: &str,
    verifier: Option<EpochVerifier>,
) -> (tempfile::TempDir, Arc<MetalVmManager>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: node_name.to_owned(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 64,
        total_memory_mib: 131_072,
        max_vms: 256,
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
    (dir, manager)
}

#[test]
fn epoch_certificate_verifies_and_rejects_tampering_forgery_and_expiry() {
    let authority = EpochAuthority::from_seed([7_u8; 32]);
    let rogue = EpochAuthority::from_seed([9_u8; 32]);
    let verifier =
        EpochVerifier::from_public_key_hex(&authority.verifying_key_hex()).expect("parse pubkey");
    let vni = derive_tenant_vni("org-alpha");
    let vip = Ipv4Addr::new(100, 96, 1, 10);
    let now = 1_750_000_000_i64;

    let cert = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-vm1".into(),
            organization_id: "org-alpha".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "metal-node-b".into(),
            previous_owner_node: Some("metal-node-a".into()),
            migration_id: "mig-1".into(),
            now_unix_secs: now,
            ttl_secs: 60,
        })
        .expect("issue cert");

    verifier
        .verify_certificate(&cert, now + 30)
        .expect("valid cert within TTL");

    // Expired certificate must be rejected.
    assert!(matches!(
        verifier.verify_certificate(&cert, now + 61),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // Tampered epoch must fail Ed25519 verification.
    let mut tampered_epoch = cert.clone();
    tampered_epoch.epoch = 3;
    assert!(matches!(
        verifier.verify_certificate(&tampered_epoch, now + 10),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // Tampered owner_node must fail Ed25519 verification.
    let mut tampered_owner = cert.clone();
    tampered_owner.owner_node = "metal-node-a".into();
    assert!(matches!(
        verifier.verify_certificate(&tampered_owner, now + 10),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // Certificate minted by a rogue keypair (compromised source worker) must be rejected.
    let forged = rogue
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-vm1".into(),
            organization_id: "org-alpha".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 3,
            owner_node: "metal-node-a".into(),
            previous_owner_node: Some("metal-node-b".into()),
            migration_id: "mig-hijack".into(),
            now_unix_secs: now,
            ttl_secs: 60,
        })
        .expect("rogue mint");
    assert!(matches!(
        verifier.verify_certificate(&forged, now + 1),
        Err(WorkerError::EpochFencingViolation(_))
    ));
}

#[test]
fn state_machine_forbids_target_unpause_before_source_fence_and_overlay_cutover() {
    let authority = EpochAuthority::from_seed([11_u8; 32]);
    let verifier = authority.verifier();
    let vni = derive_tenant_vni("org-alpha");
    let vip = Ipv4Addr::new(100, 96, 2, 5);
    let now = Utc::now().timestamp();

    let mut sm = MigrationStateMachine::start(MigrationStartParams {
        migration_id: "mig-42".into(),
        vm_id: "sandbox-42".into(),
        organization_id: "org-alpha".into(),
        tenant_vni: vni,
        virtual_ip: vip,
        source_node: "node-a".into(),
        target_node: "node-b".into(),
        source_epoch: 1,
    })
    .expect("start state machine");

    // Cannot unpause in PreparingTarget.
    assert!(!sm.can_unpause_target());
    assert!(matches!(
        sm.mark_target_unpaused(),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    sm.mark_target_staged().expect("stage target");
    // Cannot unpause in TargetStaged or skip straight to overlay cutover.
    assert!(!sm.can_unpause_target());
    assert!(matches!(
        sm.mark_target_unpaused(),
        Err(WorkerError::EpochFencingViolation(_))
    ));
    let cert = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-42".into(),
            organization_id: "org-alpha".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "node-b".into(),
            previous_owner_node: Some("node-a".into()),
            migration_id: "mig-42".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue cert");
    assert!(matches!(
        sm.record_overlay_cutover(cert.clone(), &verifier, now),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    sm.begin_source_quiesce().expect("quiesce source");
    assert!(matches!(
        sm.mark_target_unpaused(),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    let receipt = SourceFenceReceipt {
        vm_id: "sandbox-42".into(),
        migration_id: "mig-42".into(),
        source_node: "node-a".into(),
        fenced_epoch: 1,
        state_digest_sha256: "abc123".into(),
        fenced_at: Utc::now(),
    };
    sm.record_source_fenced(receipt)
        .expect("record source fenced");
    // Still cannot unpause before overlay cutover is committed!
    assert!(!sm.can_unpause_target());
    assert!(matches!(
        sm.mark_target_unpaused(),
        Err(WorkerError::EpochFencingViolation(_))
    ));
    // Past fencing point of no return: abort must be refused.
    assert!(matches!(
        sm.abort(),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    sm.record_overlay_cutover(cert, &verifier, now)
        .expect("record overlay cutover");
    assert!(sm.can_unpause_target());
    sm.mark_target_unpaused().expect("unpause target");
    sm.mark_completed().expect("complete migration");
    assert_eq!(sm.phase(), MigrationPhase::Completed);
}

#[test]
fn overlay_dataplane_enforces_monotonic_epoch_fencing_tenant_isolation_and_bpf_export() {
    let authority = EpochAuthority::from_seed([23_u8; 32]);
    let dataplane = InMemoryOverlayDataplane::new(authority.verifier());
    let allocator = VirtualIpAllocator::default();
    let vni_alpha = derive_tenant_vni("org-alpha");
    let vni_beta = derive_tenant_vni("org-beta");
    assert_ne!(vni_alpha, 0);
    assert_ne!(vni_alpha, vni_beta);

    let vip = allocator.allocate(vni_alpha).expect("allocate VIP");
    assert_eq!(vip.octets()[0], 100);
    assert!((96..=111).contains(&vip.octets()[1]));
    let now = Utc::now().timestamp();

    // Epoch 1 installed on node-a.
    let cert_e1 = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-1".into(),
            organization_id: "org-alpha".into(),
            tenant_vni: vni_alpha,
            virtual_ip: vip,
            epoch: 1,
            owner_node: "node-a".into(),
            previous_owner_node: None,
            migration_id: "init-1".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("cert e1");
    dataplane
        .upsert_route(
            &cert_e1,
            Ipv4Addr::new(10, 240, 0, 1),
            DEFAULT_GENEVE_PORT,
            now,
        )
        .expect("install epoch 1 route");
    dataplane
        .verify_packet_epoch(vni_alpha, vip, 1, "node-a")
        .expect("epoch 1 packet from node-a allowed");

    // Atomic cutover to node-b at epoch 2.
    let cert_e2 = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-1".into(),
            organization_id: "org-alpha".into(),
            tenant_vni: vni_alpha,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "node-b".into(),
            previous_owner_node: Some("node-a".into()),
            migration_id: "mig-1".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("cert e2");
    let update = dataplane
        .upsert_route(
            &cert_e2,
            Ipv4Addr::new(10, 240, 0, 2),
            DEFAULT_GENEVE_PORT,
            now,
        )
        .expect("cutover to epoch 2");
    assert_eq!(update.previous_owner_node.as_deref(), Some("node-a"));
    assert_eq!(update.previous_epoch, Some(1));
    assert_eq!(update.entry.virtual_ip, vip);
    assert_eq!(update.entry.active_epoch, 2);

    // Post-cutover checks:
    // 1. Target node-b at epoch 2 succeeds.
    dataplane
        .verify_packet_epoch(vni_alpha, vip, 2, "node-b")
        .expect("epoch 2 packet from node-b allowed");
    // 2. Stale source node-a at epoch 1 is unconditionally rejected.
    assert!(matches!(
        dataplane.verify_packet_epoch(vni_alpha, vip, 1, "node-a"),
        Err(WorkerError::StaleEpoch {
            active_epoch: 2,
            presented_epoch: 1,
            ..
        })
    ));
    // 3. Source node-a spoofing epoch 2 is rejected (owner_node mismatch).
    assert!(matches!(
        dataplane.verify_packet_epoch(vni_alpha, vip, 2, "node-a"),
        Err(WorkerError::EpochFencingViolation(_))
    ));
    // 4. Cross-tenant VNI probe cannot see or route org-alpha's VIP.
    assert!(dataplane.lookup_route(vni_beta, vip).is_none());
    assert!(
        dataplane
            .verify_packet_epoch(vni_beta, vip, 2, "node-b")
            .is_err()
    );
    // 5. Replaying epoch 1 certificate to upsert_route or remove_route is rejected.
    assert!(matches!(
        dataplane.upsert_route(
            &cert_e1,
            Ipv4Addr::new(10, 240, 0, 1),
            DEFAULT_GENEVE_PORT,
            now
        ),
        Err(WorkerError::StaleEpoch { .. })
    ));
    assert!(matches!(
        dataplane.remove_route(&cert_e1, now),
        Err(WorkerError::StaleEpoch { .. })
    ));

    // 6. Exported BPF map entries carry exact big-endian IP, VNI, flags, and epoch.
    let bpf_entries = dataplane.export_bpf_map_entries();
    assert_eq!(bpf_entries.len(), 1);
    let (key, val) = bpf_entries[0];
    assert_eq!(key.tenant_vni, vni_alpha);
    assert_eq!(key.virtual_ip(), vip);
    assert_eq!(val.owner_node_ip(), Ipv4Addr::new(10, 240, 0, 2));
    assert_eq!(val.geneve_port, DEFAULT_GENEVE_PORT);
    assert_eq!(val.active_epoch, 2);
    assert_eq!(val.flags, OVERLAY_FLAG_ACTIVE | OVERLAY_FLAG_EPOCH_FENCED);
}

#[tokio::test]
async fn worker_blocks_unverified_target_unpause_and_permanently_fences_source_epoch() {
    let authority = EpochAuthority::from_seed([31_u8; 32]);
    let rogue = EpochAuthority::from_seed([99_u8; 32]);
    let (_src_dir, source) = test_worker("metal-node-src", Some(authority.verifier()));
    let (_dst_dir, target) = test_worker("metal-node-dst", Some(authority.verifier()));

    let vni = derive_tenant_vni("org-metal");
    let vip = Ipv4Addr::new(100, 96, 10, 42);

    // Create VM on source at epoch 1.
    let created = source
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-mig-1".into(),
            environment_id: "env-mig-1".into(),
            organization_id: "org-metal".into(),
            claim_uid: "claim-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "src-daemon-secret".into(),
            egress_token: "src-egress-secret".into(),
            image_digest: None,
            virtual_ip: Some(vip),
            tenant_vni: Some(vni),
            migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
        })
        .await
        .expect("create source VM");
    assert_eq!(created.virtual_ip, vip);
    assert_eq!(created.migration_epoch, 1);

    // Stage paused receiver VM on target for epoch 2.
    let staged = target
        .prepare_migration_target(PrepareMigrationRequest {
            migration_id: "mig-100".into(),
            vm_id: "sandbox-mig-1".into(),
            environment_id: "env-mig-1".into(),
            organization_id: "org-metal".into(),
            claim_uid: "claim-1".into(),
            operation_generation: 1,
            resources: created.resources,
            launch_mode: LaunchMode::ColdBoot,
            source_node: "metal-node-src".into(),
            source_epoch: 1,
            target_epoch: 2,
            tenant_vni: vni,
            virtual_ip: vip,
            daemon_token: "dst-daemon-secret".into(),
            egress_token: "dst-egress-secret".into(),
            image_digest: None,
        })
        .await
        .expect("prepare target");
    assert_eq!(staged.staged_phase, VmPhase::Paused);

    // Direct /resume and /attest on staged target MUST be refused before epoch commit.
    assert!(matches!(
        target.resume_vm("sandbox-mig-1").await,
        Err(WorkerError::EpochFencingViolation(_))
    ));
    assert!(matches!(
        target.attest_vm(&AttestRequest {
            vm_id: "sandbox-mig-1".into(),
            daemon_token: "dst-daemon-secret".into(),
        }),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // Quiesce and permanently fence source at epoch 1.
    let fence_receipt = source
        .quiesce_and_fence_source(
            "sandbox-mig-1",
            QuiesceAndFenceRequest {
                migration_id: "mig-100".into(),
                expected_epoch: 1,
                target_node: "metal-node-dst".into(),
            },
        )
        .await
        .expect("fence source");
    assert_eq!(fence_receipt.fenced_epoch, 1);
    assert_eq!(source.capacity().active_vms, 0);
    assert_eq!(source.fenced_epoch_for("sandbox-mig-1"), Some(1));

    // Source must now reject attestation with StaleEpoch.
    assert!(matches!(
        source.attest_vm(&AttestRequest {
            vm_id: "sandbox-mig-1".into(),
            daemon_token: "src-daemon-secret".into(),
        }),
        Err(WorkerError::StaleEpoch { .. })
    ));

    // Target must refuse a forged certificate from a rogue keypair and remain Paused.
    let now = Utc::now().timestamp();
    let forged_cert = rogue
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-mig-1".into(),
            organization_id: "org-metal".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "metal-node-dst".into(),
            previous_owner_node: Some("metal-node-src".into()),
            migration_id: "mig-100".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("rogue cert");
    assert!(matches!(
        target
            .commit_migration_target(
                "sandbox-mig-1",
                CommitMigrationRequest {
                    migration_id: "mig-100".into(),
                    certificate: forged_cert,
                    source_fence_receipt: fence_receipt.clone(),
                },
            )
            .await,
        Err(WorkerError::EpochFencingViolation(_))
    ));
    assert_eq!(
        target.get_vm("sandbox-mig-1").expect("still staged").phase,
        VmPhase::Paused
    );

    // Valid Ed25519 certificate + source fence receipt unlocks target unpause.
    let valid_cert = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-mig-1".into(),
            organization_id: "org-metal".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "metal-node-dst".into(),
            previous_owner_node: Some("metal-node-src".into()),
            migration_id: "mig-100".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("valid cert");
    let committed = target
        .commit_migration_target(
            "sandbox-mig-1",
            CommitMigrationRequest {
                migration_id: "mig-100".into(),
                certificate: valid_cert,
                source_fence_receipt: fence_receipt,
            },
        )
        .await
        .expect("commit target migration");
    assert!(committed.fenced_before_unpause);
    assert_eq!(committed.active_epoch, 2);
    assert_eq!(committed.virtual_ip, vip);
    assert_eq!(committed.record.phase, VmPhase::Running);

    // Once committed, abort_migration_target must be refused.
    assert!(matches!(
        target
            .abort_migration_target(
                "sandbox-mig-1",
                AbortMigrationRequest {
                    migration_id: "mig-100".into(),
                },
            )
            .await,
        Err(WorkerError::EpochFencingViolation(_))
    ));
}

#[tokio::test]
async fn transfer_failure_rolls_back_source_and_prepare_failure_cleans_target() {
    let authority = EpochAuthority::from_seed([41_u8; 32]);
    let src_vmm = Arc::new(InProcessVmmBackend::new());
    let dst_vmm = Arc::new(InProcessVmmBackend::new());

    let src_dir = tempfile::tempdir().expect("src tempdir");
    let source = Arc::new(
        MetalVmManager::new_with_epoch_verifier(
            WorkerConfig {
                node_name: "metal-src".into(),
                state_root: src_dir.path().to_path_buf(),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: src_dir.path().join("snapshots"),
                total_vcpus: 32,
                total_memory_mib: 65_536,
                max_vms: 128,
                uid_base: DEFAULT_UID_BASE,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            src_vmm.clone(),
            Some(authority.verifier()),
        )
        .expect("init source"),
    );

    let dst_dir = tempfile::tempdir().expect("dst tempdir");
    let target = Arc::new(
        MetalVmManager::new_with_epoch_verifier(
            WorkerConfig {
                node_name: "metal-dst".into(),
                state_root: dst_dir.path().to_path_buf(),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: dst_dir.path().join("snapshots"),
                total_vcpus: 32,
                total_memory_mib: 65_536,
                max_vms: 128,
                uid_base: DEFAULT_UID_BASE,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            dst_vmm.clone(),
            Some(authority.verifier()),
        )
        .expect("init target"),
    );

    let vni = derive_tenant_vni("org-rollback");
    let vip = Ipv4Addr::new(100, 96, 12, 7);
    let created = source
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-rb-1".into(),
            environment_id: "env-rb-1".into(),
            organization_id: "org-rollback".into(),
            claim_uid: "claim-rb-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "rb-daemon".into(),
            egress_token: "rb-egress".into(),
            image_digest: None,
            virtual_ip: Some(vip),
            tenant_vni: Some(vni),
            migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
        })
        .await
        .expect("create source vm");

    // 1. Injected vm.receive-migration failure on target must clean up all target capacity.
    dst_vmm.set_fail_receive_migration(true);
    assert!(matches!(
        target
            .prepare_migration_target(PrepareMigrationRequest {
                migration_id: "mig-fail-rx".into(),
                vm_id: "sandbox-rb-1".into(),
                environment_id: "env-rb-1".into(),
                organization_id: "org-rollback".into(),
                claim_uid: "claim-rb-1".into(),
                operation_generation: 1,
                resources: created.resources,
                launch_mode: LaunchMode::ReceiveMigration,
                source_node: "metal-src".into(),
                source_epoch: 1,
                target_epoch: 2,
                tenant_vni: vni,
                virtual_ip: vip,
                daemon_token: "dst-daemon".into(),
                egress_token: "dst-egress".into(),
                image_digest: None,
            })
            .await,
        Err(WorkerError::Migration(_))
    ));
    assert_eq!(target.capacity().active_vms, 0);
    dst_vmm.set_fail_receive_migration(false);

    // 2. Stage target cleanly, then inject vm.send-migration failure on source.
    let prepared = target
        .prepare_migration_target(PrepareMigrationRequest {
            migration_id: "mig-fail-tx".into(),
            vm_id: "sandbox-rb-1".into(),
            environment_id: "env-rb-1".into(),
            organization_id: "org-rollback".into(),
            claim_uid: "claim-rb-1".into(),
            operation_generation: 1,
            resources: created.resources,
            launch_mode: LaunchMode::ReceiveMigration,
            source_node: "metal-src".into(),
            source_epoch: 1,
            target_epoch: 2,
            tenant_vni: vni,
            virtual_ip: vip,
            daemon_token: "dst-daemon".into(),
            egress_token: "dst-egress".into(),
            image_digest: None,
        })
        .await
        .expect("prepare target");
    assert!(prepared.receiver_url.starts_with("unix:"));

    src_vmm.set_fail_send_migration(true);
    assert!(matches!(
        source
            .transfer_migration_source(
                "sandbox-rb-1",
                TransferMigrationRequest {
                    migration_id: "mig-fail-tx".into(),
                    expected_epoch: 1,
                    destination_url: prepared.receiver_url.clone(),
                },
            )
            .await,
        Err(WorkerError::Migration(_))
    ));

    // Source must roll back cleanly to Running with zero fencing and intact attestation.
    assert_eq!(
        source
            .get_vm("sandbox-rb-1")
            .expect("source still present")
            .phase,
        VmPhase::Running
    );
    assert_eq!(source.fenced_epoch_for("sandbox-rb-1"), None);
    source
        .attest_vm(&AttestRequest {
            vm_id: "sandbox-rb-1".into(),
            daemon_token: "rb-daemon".into(),
        })
        .expect("source attestation remains valid after transfer rollback");

    // Staged target can be aborted cleanly before cutover.
    target
        .abort_migration_target(
            "sandbox-rb-1",
            AbortMigrationRequest {
                migration_id: "mig-fail-tx".into(),
            },
        )
        .await
        .expect("abort staged target");
    assert_eq!(target.capacity().active_vms, 0);
}

#[test]
fn worker_overlay_sync_verifies_ed25519_and_rejects_stale_epoch_replays() {
    let authority = EpochAuthority::from_seed([61_u8; 32]);
    let rogue = EpochAuthority::from_seed([62_u8; 32]);
    let (_dir, worker) = test_worker("metal-overlay-0", Some(authority.verifier()));

    let vni = derive_tenant_vni("org-overlay");
    let vip = Ipv4Addr::new(100, 96, 20, 1);
    let now = Utc::now().timestamp();

    let cert_e2 = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-ov-1".into(),
            organization_id: "org-overlay".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "metal-overlay-0".into(),
            previous_owner_node: Some("metal-overlay-prev".into()),
            migration_id: "mig-ov-2".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue cert e2");

    let entry = worker
        .sync_overlay_route(SyncOverlayRouteRequest {
            certificate: cert_e2,
            owner_node_ip: Ipv4Addr::new(10, 240, 0, 2),
            geneve_port: DEFAULT_GENEVE_PORT,
        })
        .expect("sync valid cert e2");
    assert_eq!(entry.active_epoch, 2);
    assert_eq!(entry.virtual_ip, vip);

    let listing = worker.list_overlay_routes();
    assert_eq!(listing.routes.len(), 1);
    assert_eq!(listing.bpf_entry_count, 1);

    // Stale epoch 1 certificate must be rejected.
    let cert_e1 = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-ov-1".into(),
            organization_id: "org-overlay".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 1,
            owner_node: "metal-overlay-prev".into(),
            previous_owner_node: None,
            migration_id: "mig-ov-1".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue cert e1");
    assert!(matches!(
        worker.sync_overlay_route(SyncOverlayRouteRequest {
            certificate: cert_e1,
            owner_node_ip: Ipv4Addr::new(10, 240, 0, 1),
            geneve_port: DEFAULT_GENEVE_PORT,
        }),
        Err(WorkerError::StaleEpoch { .. })
    ));

    // Rogue certificate at epoch 3 must be rejected.
    let forged = rogue
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-ov-1".into(),
            organization_id: "org-overlay".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 3,
            owner_node: "metal-overlay-rogue".into(),
            previous_owner_node: Some("metal-overlay-0".into()),
            migration_id: "mig-ov-3".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("forged cert");
    assert!(matches!(
        worker.sync_overlay_route(SyncOverlayRouteRequest {
            certificate: forged,
            owner_node_ip: Ipv4Addr::new(10, 240, 0, 9),
            geneve_port: DEFAULT_GENEVE_PORT,
        }),
        Err(WorkerError::EpochFencingViolation(_))
    ));
}

#[test]
fn session_registry_preserves_ssh_and_egress_sessions_across_handoff_and_fences_stale_source() {
    let authority = EpochAuthority::from_seed([81_u8; 32]);
    let rogue = EpochAuthority::from_seed([82_u8; 32]);
    let verifier = authority.verifier();
    let overlay = InMemoryOverlayDataplane::new(verifier.clone());
    let registry = SessionRegistry::new();

    let vni = derive_tenant_vni("org-sessions");
    let vip = Ipv4Addr::new(100, 96, 30, 5);
    let now = Utc::now().timestamp();

    let cert_e1 = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-sess-1".into(),
            organization_id: "org-sessions".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 1,
            owner_node: "metal-a".into(),
            previous_owner_node: None,
            migration_id: "init-sess-1".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue e1");
    overlay
        .upsert_route(
            &cert_e1,
            Ipv4Addr::new(10, 240, 0, 1),
            DEFAULT_GENEVE_PORT,
            now,
        )
        .expect("install e1");

    let ssh_fp = "SHA256:k8fJ2x9vQ3mLpR7tW1nZ4cB6yH0dE5aU8gS2iO9uV3w";
    let ssh = registry
        .register_session(
            RegisterSessionParams {
                session_id: "ssh-1".into(),
                vm_id: "sandbox-sess-1".into(),
                organization_id: "org-sessions".into(),
                tenant_vni: vni,
                virtual_ip: vip,
                kind: SessionKind::Ssh,
                ssh_host_key_fingerprint: Some(ssh_fp.into()),
            },
            &overlay,
        )
        .expect("register ssh");
    assert_eq!(ssh.bound_epoch, 1);
    assert_eq!(ssh.bound_owner_node, "metal-a");

    registry
        .register_session(
            RegisterSessionParams {
                session_id: "egress-1".into(),
                vm_id: "sandbox-sess-1".into(),
                organization_id: "org-sessions".into(),
                tenant_vni: vni,
                virtual_ip: vip,
                kind: SessionKind::EgressHttp,
                ssh_host_key_fingerprint: None,
            },
            &overlay,
        )
        .expect("register egress");
    registry
        .register_session(
            RegisterSessionParams {
                session_id: "preview-1".into(),
                vm_id: "sandbox-sess-1".into(),
                organization_id: "org-sessions".into(),
                tenant_vni: vni,
                virtual_ip: vip,
                kind: SessionKind::PreviewIngress,
                ssh_host_key_fingerprint: None,
            },
            &overlay,
        )
        .expect("register preview");

    registry
        .authorize_frame("ssh-1", 1, "metal-a", &overlay)
        .expect("epoch-1 frame on metal-a allowed");
    assert!(matches!(
        registry.authorize_frame("ssh-1", 1, "metal-b", &overlay),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // Cut over overlay to epoch 2 on metal-b, then hand off all active sessions.
    let cert_e2 = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-sess-1".into(),
            organization_id: "org-sessions".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "metal-b".into(),
            previous_owner_node: Some("metal-a".into()),
            migration_id: "mig-sess-2".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue e2");
    overlay
        .upsert_route(
            &cert_e2,
            Ipv4Addr::new(10, 240, 0, 2),
            DEFAULT_GENEVE_PORT,
            now,
        )
        .expect("cutover e2");

    let receipt = registry
        .handoff_vm_sessions(&cert_e2, Ipv4Addr::new(10, 240, 0, 2), &verifier, now)
        .expect("handoff active sessions");
    assert_eq!(receipt.previous_epoch, Some(1));
    assert_eq!(receipt.new_epoch, 2);
    assert_eq!(receipt.handed_off_sessions, 3);
    assert_eq!(receipt.preserved_ssh_host_keys, 1);

    let ssh_after = registry.get_session("ssh-1").expect("ssh still active");
    assert_eq!(ssh_after.bound_owner_node, "metal-b");
    assert_eq!(ssh_after.bound_epoch, 2);
    assert_eq!(ssh_after.handoff_count, 1);
    assert_eq!(ssh_after.ssh_host_key_fingerprint.as_deref(), Some(ssh_fp));

    // Post-cutover fencing: stale source frames are immediately rejected while
    // target frames pass seamlessly.
    assert!(matches!(
        registry.authorize_frame("ssh-1", 1, "metal-a", &overlay),
        Err(WorkerError::StaleEpoch {
            active_epoch: 2,
            presented_epoch: 1,
            ..
        })
    ));
    registry
        .authorize_frame("ssh-1", 2, "metal-b", &overlay)
        .expect("epoch-2 ssh frame on metal-b allowed");
    registry
        .authorize_frame("egress-1", 2, "metal-b", &overlay)
        .expect("epoch-2 egress frame on metal-b allowed");

    // Stale and forged handoff attempts must fail without mutating active sessions.
    assert!(matches!(
        registry.handoff_vm_sessions(&cert_e1, Ipv4Addr::new(10, 240, 0, 1), &verifier, now),
        Err(WorkerError::StaleEpoch { .. })
    ));
    let forged = rogue
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-sess-1".into(),
            organization_id: "org-sessions".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 3,
            owner_node: "metal-rogue".into(),
            previous_owner_node: Some("metal-b".into()),
            migration_id: "mig-rogue".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("forged cert");
    assert!(matches!(
        registry.handoff_vm_sessions(&forged, Ipv4Addr::new(10, 240, 0, 9), &verifier, now),
        Err(WorkerError::EpochFencingViolation(_))
    ));
    assert_eq!(
        registry
            .get_session("ssh-1")
            .expect("ssh intact")
            .bound_owner_node,
        "metal-b"
    );
}

#[tokio::test]
async fn commit_migration_refuses_unpause_when_local_overlay_lags_behind_target_epoch() {
    let authority = EpochAuthority::from_seed([91_u8; 32]);
    let verifier = authority.verifier();
    let (_src_dir, source) = test_worker("metal-lag-src", Some(verifier.clone()));
    let (_dst_dir, target) = test_worker("metal-lag-dst", Some(verifier));

    let vni = derive_tenant_vni("org-lag");
    let vip = Ipv4Addr::new(100, 96, 40, 9);
    let now = Utc::now().timestamp();

    let created = source
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-lag-1".into(),
            environment_id: "env-lag-1".into(),
            organization_id: "org-lag".into(),
            claim_uid: "claim-lag-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "lag-src-daemon".into(),
            egress_token: "lag-src-egress".into(),
            image_digest: None,
            virtual_ip: Some(vip),
            tenant_vni: Some(vni),
            migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
        })
        .await
        .expect("create source");

    // Target worker already knows the epoch-1 route pointing at source.
    let cert_e1 = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-lag-1".into(),
            organization_id: "org-lag".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 1,
            owner_node: "metal-lag-src".into(),
            previous_owner_node: None,
            migration_id: "init-lag-1".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue e1");
    target
        .sync_overlay_route(SyncOverlayRouteRequest {
            certificate: cert_e1.clone(),
            owner_node_ip: Ipv4Addr::new(10, 240, 0, 1),
            geneve_port: DEFAULT_GENEVE_PORT,
        })
        .expect("sync e1 on target");

    let prepared = target
        .prepare_migration_target(PrepareMigrationRequest {
            migration_id: "mig-lag-2".into(),
            vm_id: "sandbox-lag-1".into(),
            environment_id: "env-lag-1".into(),
            organization_id: "org-lag".into(),
            claim_uid: "claim-lag-1".into(),
            operation_generation: 1,
            resources: created.resources,
            launch_mode: LaunchMode::ReceiveMigration,
            source_node: "metal-lag-src".into(),
            source_epoch: 1,
            target_epoch: 2,
            tenant_vni: vni,
            virtual_ip: vip,
            daemon_token: "lag-dst-daemon".into(),
            egress_token: "lag-dst-egress".into(),
            image_digest: None,
        })
        .await
        .expect("prepare target");
    source
        .transfer_migration_source(
            "sandbox-lag-1",
            TransferMigrationRequest {
                migration_id: "mig-lag-2".into(),
                expected_epoch: 1,
                destination_url: prepared.receiver_url,
            },
        )
        .await
        .expect("transfer");
    let fence = source
        .quiesce_and_fence_source(
            "sandbox-lag-1",
            QuiesceAndFenceRequest {
                migration_id: "mig-lag-2".into(),
                expected_epoch: 1,
                target_node: "metal-lag-dst".into(),
            },
        )
        .await
        .expect("fence source");
    let cert_e2 = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-lag-1".into(),
            organization_id: "org-lag".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "metal-lag-dst".into(),
            previous_owner_node: Some("metal-lag-src".into()),
            migration_id: "mig-lag-2".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue e2");

    // Target MUST refuse to unpause while its local overlay still points to epoch 1 on source.
    assert!(matches!(
        target
            .commit_migration_target(
                "sandbox-lag-1",
                CommitMigrationRequest {
                    migration_id: "mig-lag-2".into(),
                    certificate: cert_e2.clone(),
                    source_fence_receipt: fence.clone(),
                },
            )
            .await,
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // Once target's local overlay is synced to epoch 2, commit succeeds.
    target
        .sync_overlay_route(SyncOverlayRouteRequest {
            certificate: cert_e2.clone(),
            owner_node_ip: Ipv4Addr::new(10, 240, 0, 2),
            geneve_port: DEFAULT_GENEVE_PORT,
        })
        .expect("sync e2 on target");
    let committed = target
        .commit_migration_target(
            "sandbox-lag-1",
            CommitMigrationRequest {
                migration_id: "mig-lag-2".into(),
                certificate: cert_e2.clone(),
                source_fence_receipt: fence,
            },
        )
        .await
        .expect("commit after overlay sync");
    assert_eq!(committed.active_epoch, 2);

    // Teardown route removal removes the active entry while keeping epoch-2 watermark.
    target
        .remove_overlay_route(RemoveOverlayRouteRequest {
            certificate: cert_e2,
        })
        .expect("remove route");
    assert!(target.list_overlay_routes().routes.is_empty());
    assert!(matches!(
        target.sync_overlay_route(SyncOverlayRouteRequest {
            certificate: cert_e1,
            owner_node_ip: Ipv4Addr::new(10, 240, 0, 1),
            geneve_port: DEFAULT_GENEVE_PORT,
        }),
        Err(WorkerError::StaleEpoch { .. })
    ));
}
