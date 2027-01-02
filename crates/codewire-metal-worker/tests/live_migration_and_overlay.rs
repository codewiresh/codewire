//! Unit and integration tests for Milestone 2 Slice 1 (#8109):
//! - Cryptographic Ed25519 epoch fencing before target unpause (Guardrail #4)
//! - Migration state machine transition enforcement & point-of-no-return abort
//! - Stable tenant-scoped virtual-IP overlay routing table & BPF map export
//! - Stale-epoch, cross-tenant, and non-owner packet rejection

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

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
    AttestRequest, AttestTokenKind, CreateVmRequest, LaunchMode, VmPhase, VmResources,
};
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;
use time::OffsetDateTime;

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
    let now = OffsetDateTime::now_utc().unix_timestamp();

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
        fenced_at: OffsetDateTime::now_utc(),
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
    let now = OffsetDateTime::now_utc().unix_timestamp();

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
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: Some(vip),
            tenant_vni: Some(vni),
            migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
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
            sandbox_api_token: None,
            host_public_key_openssh: None,
            image_digest: None,
            stream_key_hex: None,
            sync_disk: false,
            dedicated_cpu: false,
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
            token_kind: Default::default(),
            presented_epoch: None,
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
            token_kind: Default::default(),
            presented_epoch: None,
        }),
        Err(WorkerError::StaleEpoch { .. })
    ));

    // Target must refuse a forged certificate from a rogue keypair and remain Paused.
    let now = OffsetDateTime::now_utc().unix_timestamp();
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
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: Some(vip),
            tenant_vni: Some(vni),
            migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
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
                sandbox_api_token: None,
                host_public_key_openssh: None,
                image_digest: None,
                stream_key_hex: None,
                sync_disk: false,
                dedicated_cpu: false,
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
            sandbox_api_token: None,
            host_public_key_openssh: None,
            image_digest: None,
            stream_key_hex: None,
            sync_disk: false,
            dedicated_cpu: false,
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
                    stream_key_hex: None,
                    disk_destination_url: None,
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
            token_kind: Default::default(),
            presented_epoch: None,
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
    let now = OffsetDateTime::now_utc().unix_timestamp();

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
    let now = OffsetDateTime::now_utc().unix_timestamp();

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
    let now = OffsetDateTime::now_utc().unix_timestamp();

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
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: Some(vip),
            tenant_vni: Some(vni),
            migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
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
            sandbox_api_token: None,
            host_public_key_openssh: None,
            image_digest: None,
            stream_key_hex: None,
            sync_disk: false,
            dedicated_cpu: false,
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
                stream_key_hex: None,
                disk_destination_url: None,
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

struct StreamingSocketVmmBackend {
    next_pid: std::sync::atomic::AtomicU32,
    tx_payload: Vec<u8>,
    received_payloads: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
}

impl StreamingSocketVmmBackend {
    fn new(tx_payload: Vec<u8>) -> Self {
        Self {
            next_pid: std::sync::atomic::AtomicU32::new(30_000),
            tx_payload,
            received_payloads: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn received_for(&self, vm_id: &str) -> Option<Vec<u8>> {
        self.received_payloads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(vm_id)
            .cloned()
    }
}

#[async_trait::async_trait]
impl codewire_metal_worker::vmm::VmmBackend for StreamingSocketVmmBackend {
    async fn launch(
        &self,
        spec: &codewire_metal_worker::vmm::VmmLaunchSpec,
    ) -> Result<codewire_metal_worker::vmm::VmmHandle, WorkerError> {
        let built = codewire_metal_worker::vmm::CloudHypervisorArgs::build(
            std::path::Path::new("/usr/bin/cloud-hypervisor"),
            spec,
        )?;
        let pid = self
            .next_pid
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(codewire_metal_worker::vmm::VmmHandle {
            pid,
            api_socket: built.api_socket,
        })
    }

    async fn pause(
        &self,
        _vm_id: &str,
        _handle: &codewire_metal_worker::vmm::VmmHandle,
    ) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn resume(
        &self,
        _vm_id: &str,
        _handle: &codewire_metal_worker::vmm::VmmHandle,
    ) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn snapshot(
        &self,
        _vm_id: &str,
        _handle: &codewire_metal_worker::vmm::VmmHandle,
        _destination_dir: &std::path::Path,
    ) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn receive_migration(
        &self,
        vm_id: &str,
        _handle: &codewire_metal_worker::vmm::VmmHandle,
        receiver_url: &codewire_metal_worker::ch_api::MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let codewire_metal_worker::ch_api::MigrationTransportUrl::UnixSocket(path) = receiver_url
        else {
            return Err(WorkerError::InvalidRequest(
                "streaming test VMM expects local unix: socket".into(),
            ));
        };
        if path.exists() {
            // Clean any stale socket in test state dir.
            let _ = std::fs::remove_file(path);
        }
        let listener = tokio::net::UnixListener::bind(path).map_err(WorkerError::Io)?;
        let (mut stream, _) = listener.accept().await.map_err(WorkerError::Io)?;
        let mut received = Vec::new();
        stream
            .read_to_end(&mut received)
            .await
            .map_err(WorkerError::Io)?;
        stream
            .write_all(b"ch-v55-rx-complete")
            .await
            .map_err(WorkerError::Io)?;
        stream.shutdown().await.map_err(WorkerError::Io)?;
        self.received_payloads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(vm_id.to_owned(), received);
        Ok(())
    }

    async fn send_migration(
        &self,
        _vm_id: &str,
        _handle: &codewire_metal_worker::vmm::VmmHandle,
        destination_url: &codewire_metal_worker::ch_api::MigrationTransportUrl,
    ) -> Result<codewire_metal_worker::vmm::MigrationTransferStats, WorkerError> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let codewire_metal_worker::ch_api::MigrationTransportUrl::UnixSocket(path) =
            destination_url
        else {
            return Err(WorkerError::InvalidRequest(
                "streaming test VMM expects local unix: socket".into(),
            ));
        };
        let mut stream = tokio::net::UnixStream::connect(path)
            .await
            .map_err(WorkerError::Io)?;
        stream
            .write_all(&self.tx_payload)
            .await
            .map_err(WorkerError::Io)?;
        stream.shutdown().await.map_err(WorkerError::Io)?;
        let mut ack = Vec::new();
        stream
            .read_to_end(&mut ack)
            .await
            .map_err(WorkerError::Io)?;
        if ack != b"ch-v55-rx-complete" {
            return Err(WorkerError::Migration("unexpected CH receiver ack".into()));
        }
        Ok(codewire_metal_worker::vmm::MigrationTransferStats {
            // Return 0 just like real CloudHypervisorBackend so the test proves
            // the encrypted tunnel measures real wire bytes transferred.
            bytes_transferred: 0,
            transfer_duration_ms: 1,
            sparse_pagemap_enabled: true,
        })
    }

    async fn stop(
        &self,
        _vm_id: &str,
        _handle: &codewire_metal_worker::vmm::VmmHandle,
    ) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn destroy(
        &self,
        _vm_id: &str,
        _handle: &codewire_metal_worker::vmm::VmmHandle,
    ) -> Result<(), WorkerError> {
        Ok(())
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        Ok(true)
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        false
    }

    fn uses_stream_transport(&self) -> bool {
        true
    }
}

fn streaming_test_worker(
    node_name: &str,
    verifier: EpochVerifier,
    vmm: Arc<StreamingSocketVmmBackend>,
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
            vmm,
            Some(verifier),
        )
        .expect("init streaming MetalVmManager"),
    );
    (dir, manager)
}

#[tokio::test]
async fn encrypted_cross_node_stream_migration_end_to_end_and_nonblocking_prepare() {
    let authority = EpochAuthority::from_seed([77_u8; 32]);
    let verifier = authority.verifier();
    let payload: Vec<u8> = (0..(300 * 1024 + 91))
        .map(|i| u8::try_from((i * 13) % 251).unwrap_or(0))
        .collect();
    let src_vmm = Arc::new(StreamingSocketVmmBackend::new(payload.clone()));
    let dst_vmm = Arc::new(StreamingSocketVmmBackend::new(Vec::new()));

    let (_dir_src, source) = streaming_test_worker("metal-stream-src", verifier.clone(), src_vmm);
    let (_dir_dst, target) =
        streaming_test_worker("metal-stream-dst", verifier, Arc::clone(&dst_vmm));

    let vni = derive_tenant_vni("org-stream");
    let vip = Ipv4Addr::new(100, 96, 88, 12);
    source
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-stream-1".into(),
            environment_id: "env-stream-1".into(),
            organization_id: "org-stream".into(),
            claim_uid: "uid-stream-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 1024,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "daemon-stream-tok".into(),
            egress_token: "egress-stream-tok".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: Some(vip),
            tenant_vni: Some(vni),
            migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect("create source VM");

    let stream_key = codewire_metal_worker::migration_tunnel::MigrationStreamKey::generate();
    let stream_key_hex = stream_key.to_hex();

    // prepare_migration_target MUST return immediately without deadlocking on
    // target VMM's blocking `receive_migration`, advertising `cwmig://`.
    let prepared = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        target.prepare_migration_target(PrepareMigrationRequest {
            migration_id: "mig-stream-1".into(),
            vm_id: "sandbox-stream-1".into(),
            environment_id: "env-stream-1".into(),
            organization_id: "org-stream".into(),
            claim_uid: "uid-stream-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 1024,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ReceiveMigration,
            source_node: "metal-stream-src".into(),
            source_epoch: 1,
            target_epoch: 2,
            tenant_vni: vni,
            virtual_ip: vip,
            daemon_token: "daemon-stream-tok-2".into(),
            egress_token: "egress-stream-tok-2".into(),
            sandbox_api_token: None,
            host_public_key_openssh: None,
            image_digest: None,
            stream_key_hex: Some(stream_key_hex.clone()),
            sync_disk: false,
            dedicated_cpu: false,
        }),
    )
    .await
    .expect("prepare must not deadlock on blocking receive_migration")
    .expect("prepare target");
    assert!(
        prepared.receiver_url.starts_with("cwmig://127.0.0.1:"),
        "expected encrypted cwmig:// URL, got {}",
        prepared.receiver_url
    );

    let transfer = source
        .transfer_migration_source(
            "sandbox-stream-1",
            TransferMigrationRequest {
                migration_id: "mig-stream-1".into(),
                expected_epoch: 1,
                destination_url: prepared.receiver_url.clone(),
                stream_key_hex: Some(stream_key_hex),
                disk_destination_url: None,
            },
        )
        .await
        .expect("encrypted cross-node transfer");
    assert_eq!(
        transfer.bytes_transferred,
        u64::try_from(payload.len()).unwrap()
    );

    let fence = source
        .quiesce_and_fence_source(
            "sandbox-stream-1",
            QuiesceAndFenceRequest {
                migration_id: "mig-stream-1".into(),
                expected_epoch: 1,
                target_node: "metal-stream-dst".into(),
            },
        )
        .await
        .expect("fence source");

    let now = OffsetDateTime::now_utc().unix_timestamp();
    let cert = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-stream-1".into(),
            organization_id: "org-stream".into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "metal-stream-dst".into(),
            previous_owner_node: Some("metal-stream-src".into()),
            migration_id: "mig-stream-1".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue epoch 2 cert");
    target
        .sync_overlay_route(SyncOverlayRouteRequest {
            certificate: cert.clone(),
            owner_node_ip: Ipv4Addr::new(10, 240, 0, 2),
            geneve_port: DEFAULT_GENEVE_PORT,
        })
        .expect("sync target overlay");

    let committed = target
        .commit_migration_target(
            "sandbox-stream-1",
            CommitMigrationRequest {
                migration_id: "mig-stream-1".into(),
                certificate: cert,
                source_fence_receipt: fence,
            },
        )
        .await
        .expect("commit target after stream completion");
    assert_eq!(committed.active_epoch, 2);
    assert_eq!(committed.record.phase, VmPhase::Running);
    assert_eq!(
        dst_vmm.received_for("sandbox-stream-1").as_deref(),
        Some(payload.as_slice()),
        "target CH must receive bit-for-bit identical payload through AES-256-GCM tunnel"
    );
}

#[tokio::test]
async fn encrypted_stream_migration_fails_closed_on_missing_or_wrong_key_and_aborts_cleanly() {
    let authority = EpochAuthority::from_seed([78_u8; 32]);
    let verifier = authority.verifier();
    let src_vmm = Arc::new(StreamingSocketVmmBackend::new(b"vm-state-bytes".to_vec()));
    let dst_vmm = Arc::new(StreamingSocketVmmBackend::new(Vec::new()));

    let (_dir_src, source) = streaming_test_worker("metal-fail-src", verifier.clone(), src_vmm);
    let (_dir_dst, target) = streaming_test_worker("metal-fail-dst", verifier, dst_vmm);

    let vni = derive_tenant_vni("org-fail");
    let vip = Ipv4Addr::new(100, 96, 89, 5);
    source
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-fail-1".into(),
            environment_id: "env-fail-1".into(),
            organization_id: "org-fail".into(),
            claim_uid: "uid-fail-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 512,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "tok-d".into(),
            egress_token: "tok-e".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: Some(vip),
            tenant_vni: Some(vni),
            migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect("create source VM");

    // 1. Prepare without stream_key_hex must fail closed and leave 0 VMs on target.
    let missing_key_err = target
        .prepare_migration_target(PrepareMigrationRequest {
            migration_id: "mig-nokey".into(),
            vm_id: "sandbox-fail-1".into(),
            environment_id: "env-fail-1".into(),
            organization_id: "org-fail".into(),
            claim_uid: "uid-fail-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 512,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ReceiveMigration,
            source_node: "metal-fail-src".into(),
            source_epoch: 1,
            target_epoch: 2,
            tenant_vni: vni,
            virtual_ip: vip,
            daemon_token: "tok-d2".into(),
            egress_token: "tok-e2".into(),
            sandbox_api_token: None,
            host_public_key_openssh: None,
            image_digest: None,
            stream_key_hex: None,
            sync_disk: false,
            dedicated_cpu: false,
        })
        .await
        .expect_err("missing stream_key_hex must fail closed");
    assert!(matches!(
        missing_key_err,
        WorkerError::EpochFencingViolation(_)
    ));
    assert_eq!(target.capacity().active_vms, 0);

    // 2. Stage with valid key, then attempt transfer with WRONG key -> source
    // rolls back to Running and target aborts cleanly with 0 leaked VMs.
    let target_key = codewire_metal_worker::migration_tunnel::MigrationStreamKey::generate();
    let wrong_key = codewire_metal_worker::migration_tunnel::MigrationStreamKey::generate();
    let prepared = target
        .prepare_migration_target(PrepareMigrationRequest {
            migration_id: "mig-wrongkey".into(),
            vm_id: "sandbox-fail-1".into(),
            environment_id: "env-fail-1".into(),
            organization_id: "org-fail".into(),
            claim_uid: "uid-fail-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 512,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ReceiveMigration,
            source_node: "metal-fail-src".into(),
            source_epoch: 1,
            target_epoch: 2,
            tenant_vni: vni,
            virtual_ip: vip,
            daemon_token: "tok-d2".into(),
            egress_token: "tok-e2".into(),
            sandbox_api_token: None,
            host_public_key_openssh: None,
            image_digest: None,
            stream_key_hex: Some(target_key.to_hex()),
            sync_disk: false,
            dedicated_cpu: false,
        })
        .await
        .expect("stage target");

    let wrong_key_err = source
        .transfer_migration_source(
            "sandbox-fail-1",
            TransferMigrationRequest {
                migration_id: "mig-wrongkey".into(),
                expected_epoch: 1,
                destination_url: prepared.receiver_url,
                stream_key_hex: Some(wrong_key.to_hex()),
                disk_destination_url: None,
            },
        )
        .await
        .expect_err("wrong stream key must fail transfer");
    assert!(matches!(
        wrong_key_err,
        WorkerError::EpochFencingViolation(_) | WorkerError::Migration(_)
    ));
    assert_eq!(
        source
            .get_vm("sandbox-fail-1")
            .expect("source still present")
            .phase,
        VmPhase::Running
    );

    target
        .abort_migration_target(
            "sandbox-fail-1",
            AbortMigrationRequest {
                migration_id: "mig-wrongkey".into(),
            },
        )
        .await
        .expect("abort target cleans receive task");
    assert_eq!(target.capacity().active_vms, 0);
}

#[tokio::test]
async fn cordoned_target_refuses_prepare_migration_and_propagates_worker_ip() {
    let authority = EpochAuthority::from_seed([0x6b_u8; 32]);
    let verifier = authority.verifier();
    let dir = tempfile::tempdir().expect("tempdir");
    let target_ip = Ipv4Addr::new(10, 60, 240, 22);
    let target = MetalVmManager::new_with_epoch_verifier(
        WorkerConfig {
            node_name: "metal-cordon-dst".into(),
            state_root: dir.path().to_path_buf(),
            kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
            snapshot_root: dir.path().join("snapshots"),
            total_vcpus: 16,
            total_memory_mib: 16_384,
            max_vms: 16,
            uid_base: DEFAULT_UID_BASE,
        },
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(InProcessVmmBackend::new()),
        Some(verifier),
    )
    .expect("init target")
    .with_worker_ip(target_ip);

    let vni = derive_tenant_vni("org-cordon");
    let vip = Ipv4Addr::new(100, 96, 12, 9);
    let make_req = || PrepareMigrationRequest {
        migration_id: "mig-cordon-check".into(),
        vm_id: "sandbox-cordon-1".into(),
        environment_id: "env-cordon-1".into(),
        organization_id: "org-cordon".into(),
        claim_uid: "uid-cordon-1".into(),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 1024,
            disk_gib: 10,
        },
        launch_mode: LaunchMode::ReceiveMigration,
        source_node: "metal-cordon-src".into(),
        source_epoch: 1,
        target_epoch: 2,
        tenant_vni: vni,
        virtual_ip: vip,
        daemon_token: "tok-d".into(),
        egress_token: "tok-e".into(),
        sandbox_api_token: None,
        host_public_key_openssh: None,
        image_digest: None,
        stream_key_hex: None,
        sync_disk: false,
        dedicated_cpu: false,
    };

    // Cordoned target must refuse incoming live migration staging with 503.
    let cordon = target.cordon_node().await;
    assert!(cordon.cordoned);
    let err = target
        .prepare_migration_target(make_req())
        .await
        .expect_err("cordoned node must refuse incoming migration");
    assert!(matches!(err, WorkerError::CapacityExhausted(_)));
    assert_eq!(target.capacity().active_vms, 0);

    // Uncordoning restores migration staging and propagates real worker_ip.
    let uncordon = target.uncordon_node();
    assert!(!uncordon.cordoned);
    let prepared = target
        .prepare_migration_target(make_req())
        .await
        .expect("uncordoned target accepts migration");
    assert_eq!(prepared.worker_ip, Some(target_ip));

    target
        .abort_migration_target(
            "sandbox-cordon-1",
            AbortMigrationRequest {
                migration_id: "mig-cordon-check".into(),
            },
        )
        .await
        .expect("abort staged VM");
}

#[tokio::test]
async fn nested_kvm_vm_refuses_transfer_and_quiesce_without_killing_or_fencing() {
    let authority = EpochAuthority::from_seed([0x6c_u8; 32]);
    let verifier = authority.verifier();
    let dir = tempfile::tempdir().expect("tempdir");
    let source = MetalVmManager::new_with_epoch_verifier(
        WorkerConfig {
            node_name: "metal-nested-src".into(),
            state_root: dir.path().to_path_buf(),
            kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
            snapshot_root: dir.path().join("snapshots"),
            total_vcpus: 16,
            total_memory_mib: 16_384,
            max_vms: 16,
            uid_base: DEFAULT_UID_BASE,
        },
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(InProcessVmmBackend::new()),
        Some(verifier),
    )
    .expect("init source");

    let created = source
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-nested-1".into(),
            environment_id: "env-nested-1".into(),
            organization_id: "org-nested".into(),
            claim_uid: "uid-nested-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 1024,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "tok-d".into(),
            egress_token: "tok-e".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: true,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect("create nested_kvm VM");
    assert!(created.nested_kvm);
    assert_eq!(created.phase, VmPhase::Running);
    assert_eq!(created.migration_epoch, 1);

    let transfer_err = source
        .transfer_migration_source(
            "sandbox-nested-1",
            TransferMigrationRequest {
                migration_id: "mig-nested-1".into(),
                expected_epoch: 1,
                destination_url: "unix:/tmp/ignored.sock".into(),
                stream_key_hex: None,
                disk_destination_url: None,
            },
        )
        .await
        .expect_err("transfer must refuse nested_kvm VM");
    assert!(matches!(transfer_err, WorkerError::InvalidRequest(_)));

    let quiesce_err = source
        .quiesce_and_fence_source(
            "sandbox-nested-1",
            QuiesceAndFenceRequest {
                migration_id: "mig-nested-1".into(),
                expected_epoch: 1,
                target_node: "metal-nested-dst".into(),
            },
        )
        .await
        .expect_err("quiesce_and_fence must refuse nested_kvm VM");
    assert!(matches!(quiesce_err, WorkerError::InvalidRequest(_)));

    // VM remains Running at epoch 1 and was never fenced or torn down.
    let still_running = source
        .get_vm("sandbox-nested-1")
        .expect("nested_kvm VM must remain alive after refused quiesce");
    assert_eq!(still_running.phase, VmPhase::Running);
    assert_eq!(still_running.migration_epoch, 1);
    assert_eq!(source.fenced_epoch_for("sandbox-nested-1"), None);
    assert_eq!(source.capacity().active_vms, 1);
}

#[tokio::test]
async fn fenced_epochs_persist_across_worker_restart_and_reject_stale_attest_and_create() {
    let authority = EpochAuthority::from_seed([88_u8; 32]);
    let verifier = authority.verifier();
    let dir = tempfile::tempdir().unwrap();
    let state_root = dir.path().join("state");
    let snapshot_root = dir.path().join("snapshots");
    let kernel_path = dir.path().join("vmlinux");

    let build_worker = || {
        MetalVmManager::new_with_epoch_verifier(
            WorkerConfig {
                node_name: "metal-persist-src".into(),
                state_root: state_root.clone(),
                snapshot_root: snapshot_root.clone(),
                kernel_path: kernel_path.clone(),
                total_vcpus: 16,
                total_memory_mib: 16_384,
                max_vms: 16,
                uid_base: 120_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::default()),
            Some(verifier.clone()),
        )
        .unwrap()
    };

    let source = build_worker();
    let vni = derive_tenant_vni("org-persist");
    let vip = Ipv4Addr::new(100, 96, 10, 10);
    source
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-persist-1".into(),
            environment_id: "env-persist-1".into(),
            organization_id: "org-persist".into(),
            claim_uid: "claim-persist-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "persist-daemon-tok".into(),
            egress_token: "persist-egress-tok".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: Some(vip),
            tenant_vni: Some(vni),
            migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .unwrap();

    // Fence source at epoch 1 and simulate a full worker restart.
    source
        .quiesce_and_fence_source(
            "sandbox-persist-1",
            QuiesceAndFenceRequest {
                migration_id: "mig-persist-1".into(),
                expected_epoch: 1,
                target_node: "metal-persist-dst".into(),
            },
        )
        .await
        .unwrap();
    drop(source);

    let restarted = build_worker();
    assert_eq!(restarted.fenced_epoch_for("sandbox-persist-1"), Some(1));

    // Attesting the fenced VM after restart must fail closed with StaleEpoch.
    assert!(matches!(
        restarted.attest_vm(&AttestRequest {
            vm_id: "sandbox-persist-1".into(),
            daemon_token: "persist-egress-tok".into(),
            token_kind: AttestTokenKind::Egress,
            presented_epoch: Some(1),
        }),
        Err(WorkerError::StaleEpoch {
            active_epoch: 2,
            presented_epoch: 1,
            ..
        })
    ));

    // Re-creating the VM at the fenced epoch 1 must also be rejected.
    assert!(matches!(
        restarted
            .create_vm(CreateVmRequest {
                vm_id: "sandbox-persist-1".into(),
                environment_id: "env-persist-1".into(),
                organization_id: "org-persist".into(),
                claim_uid: "claim-persist-1".into(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 2,
                    memory_mib: 2048,
                    disk_gib: 20,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: "persist-daemon-tok".into(),
                egress_token: "persist-egress-tok".into(),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: Some(vip),
                tenant_vni: Some(vni),
                migration_epoch: Some(1),
                dedicated_cpu: false,
                inline_binding: None,
                confidential: None,
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await,
        Err(WorkerError::StaleEpoch {
            active_epoch: 2,
            presented_epoch: 1,
            ..
        })
    ));

    // A live VM at epoch 2 must reject an attestation presenting stale epoch 1.
    restarted
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-persist-1".into(),
            environment_id: "env-persist-1".into(),
            organization_id: "org-persist".into(),
            claim_uid: "claim-persist-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "persist-daemon-tok".into(),
            egress_token: "persist-egress-tok".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: Some(vip),
            tenant_vni: Some(vni),
            migration_epoch: Some(2),
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .unwrap();

    assert!(matches!(
        restarted.attest_vm(&AttestRequest {
            vm_id: "sandbox-persist-1".into(),
            daemon_token: "persist-egress-tok".into(),
            token_kind: AttestTokenKind::Egress,
            presented_epoch: Some(1),
        }),
        Err(WorkerError::StaleEpoch {
            active_epoch: 2,
            presented_epoch: 1,
            ..
        })
    ));
    let ok = restarted
        .attest_vm(&AttestRequest {
            vm_id: "sandbox-persist-1".into(),
            daemon_token: "persist-egress-tok".into(),
            token_kind: AttestTokenKind::Egress,
            presented_epoch: Some(2),
        })
        .expect("epoch-2 attestation succeeds");
    assert_eq!(ok.record.migration_epoch, 2);
}

#[test]
fn overlay_and_session_epoch_watermarks_stay_bounded_under_churn() {
    let authority = EpochAuthority::from_seed([91_u8; 32]);
    let verifier = authority.verifier();
    let overlay = InMemoryOverlayDataplane::with_watermark_limits(verifier.clone(), 4, 300);
    let sessions = SessionRegistry::with_watermark_limits(4, 300);
    let vni = derive_tenant_vni("org-bounded");
    let now = 1_700_000_000_i64;

    for idx in 1..=20_u32 {
        let vm_id = format!("sandbox-churn-{idx}");
        let vip = Ipv4Addr::new(100, 96, 1, u8::try_from(idx).unwrap());
        let cert = authority
            .issue_certificate(EpochIssueParams {
                vm_id: vm_id.clone(),
                organization_id: "org-bounded".into(),
                tenant_vni: vni,
                virtual_ip: vip,
                epoch: 1,
                owner_node: "node-a".into(),
                previous_owner_node: None,
                migration_id: format!("init-{idx}"),
                now_unix_secs: now + i64::from(idx),
                ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
            })
            .unwrap();
        overlay
            .upsert_route(
                &cert,
                Ipv4Addr::new(10, 0, 0, 1),
                DEFAULT_GENEVE_PORT,
                now + i64::from(idx),
            )
            .unwrap();
        sessions
            .register_session(
                RegisterSessionParams {
                    session_id: format!("sess-{idx}"),
                    vm_id: vm_id.clone(),
                    organization_id: "org-bounded".into(),
                    tenant_vni: vni,
                    virtual_ip: vip,
                    kind: SessionKind::EgressHttp,
                    ssh_host_key_fingerprint: None,
                },
                &overlay,
            )
            .unwrap();
        // Close session and remove route so the watermark becomes eligible for LRU eviction.
        sessions.close_session(&format!("sess-{idx}"));
        overlay.remove_route(&cert, now + i64::from(idx)).unwrap();
    }

    assert!(overlay.watermark_count() <= 4);
    assert!(sessions.watermark_count() <= 4);
}
