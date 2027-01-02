//! Milestone 4 multi-tenant security-parity verification suite (#8109).
//!
//! Proves all five security-parity invariants required before Prod canary
//! evaluation and owner Go/No-Go:
//! 1. Cross-tenant R2/NVMe chunk & snapshot substitution fails closed (AAD + path isolation).
//! 2. Cryptographic epoch-fencing rejects stale/replayed RPCs and split-brain state transitions.
//! 3. Unprivileged UID/GID + Landlock + seccomp confinement rejects forbidden host paths and syscalls.
//! 4. Noisy-neighbor bounds reject unbounded cgroup v2 CPU/memory/PIDs and Cloud Hypervisor disk limits.
//! 5. Fail-closed auth middleware rejects missing, malformed, and constant-time-mismatched tokens.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use codewire_metal_worker::cgroup::{
    CgroupManager, DEFAULT_CPU_PERIOD_US, DEFAULT_VMM_PIDS_MAX, InMemoryCgroupManager,
    LinuxCgroupV2Manager, cgroup_memory_max_bytes, validate_cgroup_v2_limits,
};
use codewire_metal_worker::credentials::{ScopedVmCredentials, constant_time_token_eq};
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
use codewire_metal_worker::nvme_cache::{NvmeChunkCache, NvmeReadThroughChunkSource};
use codewire_metal_worker::overlay::{
    DEFAULT_GENEVE_PORT, InMemoryOverlayDataplane, OverlayDataplane, derive_tenant_vni,
};
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::session::{RegisterSessionParams, SessionKind, SessionRegistry};
use codewire_metal_worker::types::{AttestRequest, CreateVmRequest, LaunchMode, VmResources};
use codewire_metal_worker::uffd::{
    ChunkDescriptor, ChunkManifest, ChunkSource, SNAPSHOT_ORG_HEADER, sha256_hex,
};
use codewire_metal_worker::uffd_r2::{
    InMemoryR2ObjectStore, R2AeadChunkSource, R2ObjectStore, decrypt_r2_chunk, encrypt_r2_chunk,
    generate_r2_base_nonce, generate_r2_dek, r2_chunk_object_key,
};
use codewire_metal_worker::uid_pool::{DEFAULT_UID_BASE, UidPool, UidSlot};
use codewire_metal_worker::vmm::{
    CloudHypervisorArgs, DiskIoLimits, InProcessVmmBackend, MAX_DISK_MAX_BW_BYTES_PER_SEC,
    MAX_DISK_MAX_IOPS, MAX_DISK_REFILL_TIME_MS, MIN_DISK_MAX_BW_BYTES_PER_SEC, MIN_DISK_MAX_IOPS,
    MIN_DISK_REFILL_TIME_MS, VmmLaunchSpec,
};
use time::OffsetDateTime;
use tower::ServiceExt as _;

const CHUNK_SIZE: u32 = 16 * 1024;
const TOTAL_CHUNKS: u32 = 8;
const TOTAL_MEM_BYTES: u64 = (CHUNK_SIZE as u64) * (TOTAL_CHUNKS as u64);
const TEST_AUTH_TOKEN: &str = "m4-security-parity-bearer-token-9f3a7c1e";

fn build_worker(
    node_name: &str,
    verifier: Option<EpochVerifier>,
    max_vms: u32,
    total_vcpus: u32,
    total_memory_mib: u32,
) -> (tempfile::TempDir, Arc<MetalVmManager>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: node_name.to_owned(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus,
        total_memory_mib,
        max_vms,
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

fn build_snapshot_fixture(
    org_id: &str,
    snapshot_id: &str,
    present_indices: &[u32],
    salt: u8,
) -> (ChunkManifest, HashMap<u32, Vec<u8>>) {
    let mut descriptors = Vec::with_capacity(present_indices.len());
    let mut chunks = HashMap::with_capacity(present_indices.len());
    for &idx in present_indices {
        let fill = u8::try_from((idx % 200) + 1)
            .expect("fill byte")
            .wrapping_add(salt);
        let mut payload = vec![fill; CHUNK_SIZE as usize];
        payload[0..4].copy_from_slice(&idx.to_le_bytes());
        payload[4] = salt;
        let digest = sha256_hex(&payload);
        descriptors.push(ChunkDescriptor {
            chunk_index: idx,
            byte_len: CHUNK_SIZE,
            sha256_hex: digest,
        });
        chunks.insert(idx, payload);
    }
    let manifest = ChunkManifest {
        snapshot_id: snapshot_id.to_owned(),
        organization_id: org_id.to_owned(),
        total_memory_bytes: TOTAL_MEM_BYTES,
        chunk_size_bytes: CHUNK_SIZE,
        present_chunks: descriptors,
        hot_chunks: Vec::new(),
    };
    (manifest, chunks)
}

fn sample_create_request(vm_id: &str, org_id: &str, vip: Ipv4Addr) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: org_id.to_owned(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: format!("daemon-token-{vm_id}"),
        egress_token: format!("egress-token-{vm_id}"),
        sandbox_api_token: None,
        image_digest: Some("sha256:abcdef0123456789".into()),
        image_ref: None,
        virtual_ip: Some(vip),
        tenant_vni: Some(derive_tenant_vni(org_id)),
        migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
        dedicated_cpu: false,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: Default::default(),
    }
}

// ============================================================================
// 1. Cross-tenant R2/NVMe chunk & snapshot substitution fails closed
// ============================================================================

#[tokio::test]
async fn m4_r2_aead_and_nvme_cache_block_cross_tenant_and_snapshot_substitution() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (manifest_a, chunks_a) = build_snapshot_fixture("org-tenant-a", "snap-shared", &[0, 1], 1);
    let (manifest_b, chunks_b) = build_snapshot_fixture("org-tenant-b", "snap-shared", &[0, 1], 2);
    let (manifest_a_other, _chunks_a_other) =
        build_snapshot_fixture("org-tenant-a", "snap-other", &[0, 1], 1);

    // Deliberately reuse the SAME DEK across tenants/snapshots to prove AAD
    // binding alone defeats ciphertext substitution.
    let shared_dek = generate_r2_dek();
    let nonce = generate_r2_base_nonce();
    let r2_store = Arc::new(InMemoryR2ObjectStore::new());

    let sealed_a0 = encrypt_r2_chunk(
        &shared_dek,
        nonce,
        "org-tenant-a",
        "snap-shared",
        &manifest_a.present_chunks[0],
        &chunks_a[&0],
    )
    .expect("seal org-tenant-a chunk 0");
    let sealed_a1 = encrypt_r2_chunk(
        &shared_dek,
        nonce,
        "org-tenant-a",
        "snap-shared",
        &manifest_a.present_chunks[1],
        &chunks_a[&1],
    )
    .expect("seal org-tenant-a chunk 1");

    // (a) Direct AAD substitution: wrong org, wrong snapshot, wrong chunk index.
    assert!(matches!(
        decrypt_r2_chunk(
            &shared_dek,
            "org-tenant-b",
            "snap-shared",
            &manifest_a.present_chunks[0],
            &sealed_a0
        ),
        Err(WorkerError::EpochFencingViolation(_))
    ));
    assert!(matches!(
        decrypt_r2_chunk(
            &shared_dek,
            "org-tenant-a",
            "snap-other",
            &manifest_a_other.present_chunks[0],
            &sealed_a0
        ),
        Err(WorkerError::EpochFencingViolation(_))
    ));
    assert!(matches!(
        decrypt_r2_chunk(
            &shared_dek,
            "org-tenant-a",
            "snap-shared",
            &manifest_a.present_chunks[1],
            &sealed_a0
        ),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // (b) Header chunk-index tampering (forging header to claim chunk 1 using chunk 0 ciphertext).
    let mut forged_index_header = sealed_a0.clone();
    forged_index_header[16..20].copy_from_slice(&1_u32.to_be_bytes());
    assert!(matches!(
        decrypt_r2_chunk(
            &shared_dek,
            "org-tenant-a",
            "snap-shared",
            &manifest_a.present_chunks[1],
            &forged_index_header
        ),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // (c) Ciphertext bitflip, tag bitflip, bad magic, and truncation all fail closed.
    let mut bitflip_ct = sealed_a0.clone();
    bitflip_ct[32] ^= 0x80;
    assert!(matches!(
        decrypt_r2_chunk(
            &shared_dek,
            "org-tenant-a",
            "snap-shared",
            &manifest_a.present_chunks[0],
            &bitflip_ct
        ),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    let mut bitflip_tag = sealed_a0.clone();
    let last_idx = bitflip_tag.len() - 1;
    bitflip_tag[last_idx] ^= 0x01;
    assert!(matches!(
        decrypt_r2_chunk(
            &shared_dek,
            "org-tenant-a",
            "snap-shared",
            &manifest_a.present_chunks[0],
            &bitflip_tag
        ),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    let mut bad_magic = sealed_a0.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        decrypt_r2_chunk(
            &shared_dek,
            "org-tenant-a",
            "snap-shared",
            &manifest_a.present_chunks[0],
            &bad_magic
        ),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    let truncated = &sealed_a0[..sealed_a0.len() - 1];
    assert!(matches!(
        decrypt_r2_chunk(
            &shared_dek,
            "org-tenant-a",
            "snap-shared",
            &manifest_a.present_chunks[0],
            truncated
        ),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // (d) Object-store cross-tenant substitution via R2AeadChunkSource.
    let key_b0 = r2_chunk_object_key("ram", "org-tenant-b", "snap-shared", 0).expect("key b0");
    r2_store.overwrite_raw(&key_b0, sealed_a0.clone());
    // Also install a valid chunk for org-tenant-a under its own key.
    let key_a0 = r2_chunk_object_key("ram", "org-tenant-a", "snap-shared", 0).expect("key a0");
    let key_a1 = r2_chunk_object_key("ram", "org-tenant-a", "snap-shared", 1).expect("key a1");
    r2_store.overwrite_raw(&key_a0, sealed_a0);
    r2_store.overwrite_raw(&key_a1, sealed_a1);

    let r2_source_b = Arc::new(
        R2AeadChunkSource::new(
            Arc::clone(&r2_store) as Arc<dyn R2ObjectStore>,
            manifest_b.clone(),
            shared_dek.clone(),
            "ram",
        )
        .expect("create org-tenant-b source"),
    );
    let err = r2_source_b
        .fetch_chunk("org-tenant-b", "snap-shared", 0)
        .await
        .expect_err("substituted cross-tenant chunk must fail AEAD");
    assert!(matches!(err, WorkerError::EpochFencingViolation(_)));
    assert_eq!(r2_source_b.aead_failures(), 1);
    assert_eq!(r2_source_b.decrypted_chunks(), 0);

    // Requesting org-tenant-a through org-tenant-b's source fails closed before store read.
    let err_cross = r2_source_b
        .fetch_chunk("org-tenant-a", "snap-shared", 0)
        .await
        .expect_err("cross-tenant fetch_chunk must fail");
    assert!(matches!(err_cross, WorkerError::EpochFencingViolation(_)));
    assert_eq!(r2_source_b.aead_failures(), 2);

    // (e) Path traversal / injection rejection in R2 keys and NVMe cache paths.
    for bad_org in [
        "",
        "../org-a",
        "org/a",
        "org\\a",
        "-leading-dash",
        "_leading-underscore",
        "org\0null",
        "org\r\nheader",
    ] {
        assert!(
            r2_chunk_object_key("ram", bad_org, "snap-shared", 0).is_err(),
            "r2_chunk_object_key must reject org {bad_org:?}"
        );
    }
    for bad_snap in ["", "../snap", "snap/0", "snap\\0", "-snap", "_snap"] {
        assert!(
            r2_chunk_object_key("ram", "org-tenant-a", bad_snap, 0).is_err(),
            "r2_chunk_object_key must reject snap {bad_snap:?}"
        );
    }
    assert!(r2_chunk_object_key("../escape", "org-tenant-a", "snap-shared", 0).is_err());

    // (f) NVMe read-through cache isolates identical snapshot_id across tenants
    // and enforces strict 0700/0600 permissions.
    let cache_root = tmp.path().join("nvme-cache");
    let nvme_cache = Arc::new(NvmeChunkCache::new(cache_root.clone(), 1024 * 1024).expect("cache"));
    let path_a = nvme_cache
        .chunk_path("org-tenant-a", "snap-shared", 0)
        .expect("path a");
    let path_b = nvme_cache
        .chunk_path("org-tenant-b", "snap-shared", 0)
        .expect("path b");
    assert_ne!(path_a, path_b);

    let r2_source_a = Arc::new(
        R2AeadChunkSource::new(
            Arc::clone(&r2_store) as Arc<dyn R2ObjectStore>,
            manifest_a.clone(),
            shared_dek,
            "ram",
        )
        .expect("create org-tenant-a source"),
    );
    let read_through_a = NvmeReadThroughChunkSource::new(
        r2_source_a as Arc<dyn ChunkSource>,
        Arc::clone(&nvme_cache),
    );
    let fetched_a = read_through_a
        .fetch_chunk("org-tenant-a", "snap-shared", 0)
        .await
        .expect("org-tenant-a valid fetch");
    assert_eq!(fetched_a, chunks_a[&0]);
    nvme_cache.flush_pending_writes();

    // Verify on-disk permissions: cache_root 0700, content-addressed chunk file 0600.
    let root_mode = fs::metadata(&cache_root)
        .expect("root meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(root_mode, 0o700);
    let cas_path_a = nvme_cache
        .chunk_path_by_hash(
            "org-tenant-a",
            &codewire_metal_worker::uffd::sha256_hex(&chunks_a[&0]),
        )
        .expect("cas path a");
    let chunk_mode = fs::metadata(&cas_path_a)
        .expect("chunk meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(chunk_mode, 0o600);

    // org-tenant-b must NOT see org-tenant-a's cached chunk even with the same snapshot_id.
    assert_eq!(
        nvme_cache
            .get("org-tenant-b", "snap-shared", 0)
            .expect("get b"),
        None
    );
    // Traversal inputs on NVMe cache fail closed.
    assert!(nvme_cache.get("../org-tenant-a", "snap-shared", 0).is_err());
    assert!(
        nvme_cache
            .put("org-tenant-a", "../escape", 0, &chunks_b[&0])
            .is_err()
    );
    assert!(
        nvme_cache
            .invalidate("org-tenant-a", "../escape", 0)
            .is_err()
    );

    // (g) HTTP peer chunk API enforces tenant org header & cross-tenant isolation.
    let (_wdir, manager) = build_worker("metal-snap-0", None, 16, 32, 65_536);
    manager
        .register_snapshot_chunks(manifest_a.clone(), chunks_a.clone())
        .expect("register org-tenant-a snapshot");
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(TEST_AUTH_TOKEN.to_owned()),
    });

    // Missing org header -> 400 BAD_REQUEST.
    let missing_org = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/snapshots/snap-shared/manifest")
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(missing_org.status(), StatusCode::BAD_REQUEST);

    // Wrong tenant org header on manifest -> 403 FORBIDDEN (never leaks manifest).
    let wrong_org_manifest = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/snapshots/snap-shared/manifest")
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .header(SNAPSHOT_ORG_HEADER, "org-tenant-b")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(wrong_org_manifest.status(), StatusCode::FORBIDDEN);

    // Wrong tenant org header on chunk -> 403 FORBIDDEN (never leaks chunk bytes).
    let wrong_org_chunk = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/snapshots/snap-shared/chunks/0")
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .header(SNAPSHOT_ORG_HEADER, "org-tenant-b")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(wrong_org_chunk.status(), StatusCode::FORBIDDEN);

    // Owning tenant succeeds -> 200 OK.
    let ok_chunk = app
        .oneshot(
            Request::builder()
                .uri("/v1/snapshots/snap-shared/chunks/0")
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .header(SNAPSHOT_ORG_HEADER, "org-tenant-a")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(ok_chunk.status(), StatusCode::OK);
}

// ============================================================================
// 2. Epoch-fencing rejects stale/replayed RPCs and split-brain state transitions
// ============================================================================

#[tokio::test]
async fn m4_epoch_fencing_rejects_split_brain_and_stale_replayed_rpcs() {
    let authority = EpochAuthority::from_seed([0x42_u8; 32]);
    let rogue_authority = EpochAuthority::from_seed([0x99_u8; 32]);
    let verifier = authority.verifier();
    let org_id = "org-epoch-test";
    let vni = derive_tenant_vni(org_id);
    let vip = Ipv4Addr::new(100, 96, 4, 20);
    let vm_id = "sandbox-m4-mig";
    let mig_id = "mig-m4-001";
    let now = OffsetDateTime::now_utc().unix_timestamp();

    // (a) MigrationStateMachine split-brain transition guards.
    assert!(
        MigrationStateMachine::start(MigrationStartParams {
            migration_id: mig_id.into(),
            vm_id: vm_id.into(),
            organization_id: org_id.into(),
            tenant_vni: vni,
            virtual_ip: vip,
            source_node: "node-a".into(),
            target_node: "node-a".into(),
            source_epoch: 1,
        })
        .is_err(),
        "same-node migration must be rejected"
    );

    let mut sm = MigrationStateMachine::start(MigrationStartParams {
        migration_id: mig_id.into(),
        vm_id: vm_id.into(),
        organization_id: org_id.into(),
        tenant_vni: vni,
        virtual_ip: vip,
        source_node: "node-a".into(),
        target_node: "node-b".into(),
        source_epoch: 1,
    })
    .expect("start state machine");

    // Cannot unpause before fencing + overlay cutover.
    assert!(!sm.can_unpause_target());
    assert!(matches!(
        sm.mark_target_unpaused(),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    let cert_epoch2 = authority
        .issue_certificate(EpochIssueParams {
            vm_id: vm_id.into(),
            organization_id: org_id.into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "node-b".into(),
            previous_owner_node: Some("node-a".into()),
            migration_id: mig_id.into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue epoch 2 cert");

    // Cannot commit overlay cutover before source is fenced.
    assert!(matches!(
        sm.record_overlay_cutover(cert_epoch2.clone(), &verifier, now),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    sm.mark_target_staged().expect("stage");
    sm.begin_source_quiesce().expect("quiesce");
    let fence_receipt = SourceFenceReceipt {
        vm_id: vm_id.into(),
        migration_id: mig_id.into(),
        source_node: "node-a".into(),
        fenced_epoch: 1,
        state_digest_sha256: "a".repeat(64),
        fenced_at: OffsetDateTime::now_utc(),
    };
    sm.record_source_fenced(fence_receipt)
        .expect("source fenced");

    // Once SourceFenced, aborting is permanently refused (point of no return).
    assert!(matches!(
        sm.abort(),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // Forged cert, expired cert, and stale epoch cert all rejected at overlay cutover.
    let forged_cert = rogue_authority
        .issue_certificate(EpochIssueParams {
            vm_id: vm_id.into(),
            organization_id: org_id.into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "node-b".into(),
            previous_owner_node: Some("node-a".into()),
            migration_id: mig_id.into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue forged cert");
    assert!(matches!(
        sm.record_overlay_cutover(forged_cert.clone(), &verifier, now),
        Err(WorkerError::EpochFencingViolation(_))
    ));
    assert!(matches!(
        sm.record_overlay_cutover(
            cert_epoch2.clone(),
            &verifier,
            now + DEFAULT_EPOCH_CERT_TTL_SECS + 10
        ),
        Err(WorkerError::EpochFencingViolation(_))
    ));
    let stale_cert = authority
        .issue_certificate(EpochIssueParams {
            vm_id: vm_id.into(),
            organization_id: org_id.into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 1,
            owner_node: "node-b".into(),
            previous_owner_node: Some("node-a".into()),
            migration_id: mig_id.into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue stale epoch 1 cert");
    assert!(matches!(
        sm.record_overlay_cutover(stale_cert.clone(), &verifier, now),
        Err(WorkerError::StaleEpoch { .. })
    ));

    // Valid overlay cutover unlocks target unpause.
    sm.record_overlay_cutover(cert_epoch2.clone(), &verifier, now)
        .expect("valid overlay cutover");
    assert!(sm.can_unpause_target());
    sm.mark_target_unpaused().expect("unpause");
    sm.mark_completed().expect("complete");
    assert_eq!(sm.phase(), MigrationPhase::Completed);

    // (b) End-to-end HTTP RPC epoch fencing across source and target workers.
    let (_src_dir, src_mgr) = build_worker("node-a", Some(verifier.clone()), 16, 32, 65_536);
    let (_dst_dir, dst_mgr) = build_worker("node-b", Some(verifier.clone()), 16, 32, 65_536);
    let src_app = build_router(ServerState {
        manager: Arc::clone(&src_mgr),
        auth_token: Arc::new(TEST_AUTH_TOKEN.to_owned()),
    });
    let dst_app = build_router(ServerState {
        manager: Arc::clone(&dst_mgr),
        auth_token: Arc::new(TEST_AUTH_TOKEN.to_owned()),
    });

    // Create VM on source at epoch 1.
    let create_req = sample_create_request(vm_id, org_id, vip);
    let daemon_token = create_req.daemon_token.clone();
    let create_resp = src_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/vms")
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&create_req).expect("json")))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    // Prepare target at epoch 2.
    let prep_req = PrepareMigrationRequest {
        migration_id: mig_id.into(),
        vm_id: vm_id.into(),
        environment_id: format!("env-{vm_id}"),
        organization_id: org_id.into(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 2,
        resources: create_req.resources,
        launch_mode: LaunchMode::ReceiveMigration,
        source_node: "node-a".into(),
        source_epoch: 1,
        target_epoch: 2,
        tenant_vni: vni,
        virtual_ip: vip,
        daemon_token: daemon_token.clone(),
        egress_token: create_req.egress_token.clone(),
        sandbox_api_token: None,
        host_public_key_openssh: None,
        image_digest: create_req.image_digest.clone(),
        stream_key_hex: None,
        sync_disk: false,
        dedicated_cpu: false,
    };
    let prep_resp = dst_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/vms/{vm_id}/migrate/prepare"))
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&prep_req).expect("json")))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(prep_resp.status(), StatusCode::CREATED);

    // Quiesce and fence source at epoch 1.
    let qf_req = QuiesceAndFenceRequest {
        migration_id: mig_id.into(),
        expected_epoch: 1,
        target_node: "node-b".into(),
    };
    let qf_resp = src_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/vms/{vm_id}/migrate/quiesce-and-fence"))
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&qf_req).expect("json")))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(qf_resp.status(), StatusCode::OK);
    let qf_body = axum::body::to_bytes(qf_resp.into_body(), 1024 * 64)
        .await
        .expect("read body");
    let real_fence_receipt: SourceFenceReceipt =
        serde_json::from_slice(&qf_body).expect("parse receipt");

    // Retrying quiesce-and-fence with the identical (migration_id, expected_epoch)
    // is idempotent so a dropped HTTP 200 can be recovered safely without
    // double-deleting source and target.
    let idempotent_qf = src_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/vms/{vm_id}/migrate/quiesce-and-fence"))
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&qf_req).expect("json")))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(idempotent_qf.status(), StatusCode::OK);
    let idempotent_body = axum::body::to_bytes(idempotent_qf.into_body(), 1024 * 64)
        .await
        .expect("read body");
    let idempotent_receipt: SourceFenceReceipt =
        serde_json::from_slice(&idempotent_body).expect("parse receipt");
    assert_eq!(idempotent_receipt, real_fence_receipt);

    // Replaying quiesce-and-fence under a different migration_id, or start,
    // resume, or attest on fenced source MUST fail closed.
    let stale_replay_qf_req = QuiesceAndFenceRequest {
        migration_id: "mig-m4-stale-replay".into(),
        ..qf_req.clone()
    };
    let replay_qf = src_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/vms/{vm_id}/migrate/quiesce-and-fence"))
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&stale_replay_qf_req).expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(replay_qf.status(), StatusCode::CONFLICT);

    let replay_resume = src_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/vms/{vm_id}/resume"))
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(replay_resume.status(), StatusCode::NOT_FOUND);

    let replay_attest = src_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/attest")
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&AttestRequest {
                        vm_id: vm_id.into(),
                        daemon_token: daemon_token.clone(),
                        token_kind: Default::default(),
                        presented_epoch: None,
                    })
                    .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(replay_attest.status(), StatusCode::CONFLICT);

    // Target MUST refuse premature resume or attestation before verified epoch commit.
    let premature_resume = dst_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/vms/{vm_id}/resume"))
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(premature_resume.status(), StatusCode::FORBIDDEN);

    let premature_attest = dst_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/attest")
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&AttestRequest {
                        vm_id: vm_id.into(),
                        daemon_token,
                        token_kind: Default::default(),
                        presented_epoch: None,
                    })
                    .expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(premature_attest.status(), StatusCode::FORBIDDEN);

    // Target commit MUST reject forged certificate (403) and stale epoch certificate (409).
    let commit_forged = CommitMigrationRequest {
        migration_id: mig_id.into(),
        certificate: forged_cert,
        source_fence_receipt: real_fence_receipt.clone(),
    };
    let forged_resp = dst_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/vms/{vm_id}/migrate/commit"))
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&commit_forged).expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(forged_resp.status(), StatusCode::FORBIDDEN);

    let commit_stale = CommitMigrationRequest {
        migration_id: mig_id.into(),
        certificate: stale_cert,
        source_fence_receipt: real_fence_receipt.clone(),
    };
    let stale_resp = dst_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/vms/{vm_id}/migrate/commit"))
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&commit_stale).expect("json")))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(stale_resp.status(), StatusCode::CONFLICT);

    // Valid commit succeeds (200 OK).
    let commit_valid = CommitMigrationRequest {
        migration_id: mig_id.into(),
        certificate: cert_epoch2.clone(),
        source_fence_receipt: real_fence_receipt,
    };
    let valid_resp = dst_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/vms/{vm_id}/migrate/commit"))
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&commit_valid).expect("json")))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(valid_resp.status(), StatusCode::OK);

    // Replaying commit on already-committed target fails closed.
    let replay_commit = dst_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/vms/{vm_id}/migrate/commit"))
                .header("authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&commit_valid).expect("json")))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(replay_commit.status(), StatusCode::FORBIDDEN);

    // (c) Overlay dataplane + SessionRegistry packet/session epoch fencing & tenant isolation.
    let overlay = InMemoryOverlayDataplane::new(verifier.clone());
    let sessions = SessionRegistry::new();
    let cert_epoch1 = authority
        .issue_certificate(EpochIssueParams {
            vm_id: vm_id.into(),
            organization_id: org_id.into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 1,
            owner_node: "node-a".into(),
            previous_owner_node: None,
            migration_id: "initial".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue epoch 1 cert");
    overlay
        .upsert_route(
            &cert_epoch1,
            Ipv4Addr::new(10, 0, 1, 1),
            DEFAULT_GENEVE_PORT,
            now,
        )
        .expect("install epoch 1 route");

    sessions
        .register_session(
            RegisterSessionParams {
                session_id: "ssh-m4-1".into(),
                vm_id: vm_id.into(),
                organization_id: org_id.into(),
                tenant_vni: vni,
                virtual_ip: vip,
                kind: SessionKind::Ssh,
                ssh_host_key_fingerprint: Some("SHA256:m4-pinned-host-key".into()),
            },
            &overlay,
        )
        .expect("register ssh session");

    // Cut over overlay and hand off active session to epoch 2 on node-b.
    overlay
        .upsert_route(
            &cert_epoch2,
            Ipv4Addr::new(10, 0, 1, 2),
            DEFAULT_GENEVE_PORT,
            now,
        )
        .expect("cutover epoch 2 route");
    let handoff = sessions
        .handoff_vm_sessions(&cert_epoch2, Ipv4Addr::new(10, 0, 1, 2), &verifier, now)
        .expect("handoff sessions");
    assert_eq!(handoff.handed_off_sessions, 1);
    assert_eq!(handoff.preserved_ssh_host_keys, 1);

    // Fenced source worker (node-a, epoch 1) is rejected; spoofed node-a at epoch 2 is rejected;
    // uncommitted future epoch 3 is rejected; new owner (node-b, epoch 2) is authorized.
    assert!(matches!(
        sessions.authorize_frame("ssh-m4-1", 1, "node-a", &overlay),
        Err(WorkerError::StaleEpoch { .. })
    ));
    assert!(matches!(
        sessions.authorize_frame("ssh-m4-1", 2, "node-a", &overlay),
        Err(WorkerError::EpochFencingViolation(_))
    ));
    assert!(matches!(
        sessions.authorize_frame("ssh-m4-1", 3, "node-b", &overlay),
        Err(WorkerError::EpochFencingViolation(_))
    ));
    let authorized = sessions
        .authorize_frame("ssh-m4-1", 2, "node-b", &overlay)
        .expect("epoch 2 on node-b authorized");
    assert_eq!(
        authorized.ssh_host_key_fingerprint.as_deref(),
        Some("SHA256:m4-pinned-host-key")
    );

    // Replaying epoch 1 route upsert or removal after epoch 2 fails closed.
    assert!(matches!(
        overlay.upsert_route(
            &cert_epoch1,
            Ipv4Addr::new(10, 0, 1, 1),
            DEFAULT_GENEVE_PORT,
            now
        ),
        Err(WorkerError::StaleEpoch { .. })
    ));
    assert!(matches!(
        overlay.remove_route(&cert_epoch1, now),
        Err(WorkerError::StaleEpoch { .. })
    ));

    // Cross-VM VIP hijack attempt in the same tenant VNI fails closed.
    let hijack_cert = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-attacker".into(),
            organization_id: org_id.into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 10,
            owner_node: "node-c".into(),
            previous_owner_node: None,
            migration_id: "hijack".into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue hijack cert");
    assert!(matches!(
        overlay.upsert_route(
            &hijack_cert,
            Ipv4Addr::new(10, 0, 1, 3),
            DEFAULT_GENEVE_PORT,
            now
        ),
        Err(WorkerError::EpochFencingViolation(_))
    ));
}

// ============================================================================
// 3. Unprivileged UID/GID + Landlock + seccomp confinement
// ============================================================================

#[test]
fn m4_uid_pool_and_ch_args_enforce_unprivileged_confined_vmm_guardrails() {
    // Root and system UID bases (< 1000) are unconditionally refused.
    assert!(UidPool::new(0, 64).is_err());
    assert!(UidPool::new(999, 64).is_err());
    assert!(UidPool::new(DEFAULT_UID_BASE, 0).is_err());
    assert!(UidPool::new(u32::MAX, 2).is_err());

    let pool = UidPool::new(DEFAULT_UID_BASE, 16).expect("valid pool");
    let mut seen_uids = HashSet::new();
    for _ in 0..16 {
        let slot = pool.allocate().expect("allocate slot");
        assert!(slot.uid >= 1_000);
        assert!(slot.gid >= 1_000);
        assert!(seen_uids.insert(slot.uid), "duplicate UID allocated");
    }
    assert!(matches!(
        pool.allocate(),
        Err(WorkerError::UidPoolExhausted)
    ));

    // CloudHypervisorArgs enforces --seccomp true, --landlock, and shared=off across all modes.
    let base_spec = VmmLaunchSpec {
        vm_id: "sandbox-m4-conf".into(),
        vm_state_dir: PathBuf::from("/var/lib/cw-metal-worker/vms/sandbox-m4-conf"),
        uid_slot: UidSlot {
            slot_index: 0,
            uid: DEFAULT_UID_BASE,
            gid: DEFAULT_UID_BASE,
        },
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode: LaunchMode::ColdBoot,
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        disk_path: PathBuf::from("/dev/vg0/sandbox-m4-conf"),
        snapshot_dir: Some(PathBuf::from("/var/lib/cw-metal-worker/golden/std-v1")),
        netns_path: None,
        cgroup_path: None,
        image_ref: None,
        restore_generation: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        extra_volumes: Vec::new(),
        vmm_backend: Default::default(),
    };

    for mode in [
        LaunchMode::ColdBoot,
        LaunchMode::GoldenSnapshotFork {
            snapshot_id: "std-v1".into(),
        },
        LaunchMode::ReceiveMigration,
        LaunchMode::UffdLazyWake {
            snapshot_id: "std-v1".into(),
            peer_worker_url: None,
            r2_source: None,
        },
    ] {
        let mut spec = base_spec.clone();
        spec.launch_mode = mode;
        let built = CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), &spec)
            .expect("build");
        assert!(built.args.windows(2).any(|w| w == ["--seccomp", "true"]));
        assert!(built.args.iter().any(|a| a == "--landlock"));
        assert!(!built.args.iter().any(|a| a.contains("shared=on")));
        assert!(!built.args.iter().any(|a| a.contains("mergeable=on")));
    }

    // Tampering with --landlock, shared=on, or mergeable=on must fail validate_guardrails().
    let built = CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), &base_spec)
        .expect("build");
    let mut no_landlock = built.clone();
    no_landlock.args.retain(|a| a != "--landlock");
    assert!(no_landlock.validate_guardrails().is_err());

    let mut with_ksm = built.clone();
    for arg in &mut with_ksm.args {
        if arg.contains("mergeable=off") {
            *arg = arg.replace("mergeable=off", "mergeable=on");
        }
    }
    assert!(with_ksm.validate_guardrails().is_err());

    let mut with_shared = built;
    for arg in &mut with_shared.args {
        if arg.contains("shared=off") {
            *arg = arg.replace("shared=off", "shared=on");
        }
    }
    assert!(with_shared.validate_guardrails().is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn m4_linux_unprivileged_landlock_seccomp_rejects_forbidden_paths_and_syscalls() {
    use codewire_confinement::metal_vmm::{
        MetalVmmFilesystemSpec, MetalVmmIdentity, PAGEMAP_PRESENT_BIT,
        drop_to_unprivileged_identity, prepare_metal_vmm_filesystem_domain,
        prepare_metal_vmm_syscall_filter, verify_pagemap_present_bit,
    };

    const SUBPROCESS_ENV: &str = "CW_M4_CONFINEMENT_SUBPROCESS";
    const SUBPROCESS_DIR_ENV: &str = "CW_M4_CONFINEMENT_DIR";

    // Always verify identity rejection of root/system IDs.
    assert!(MetalVmmIdentity::new(0, 200_000).is_err());
    assert!(MetalVmmIdentity::new(200_000, 0).is_err());
    assert!(MetalVmmIdentity::new(999, 200_000).is_err());

    if let Some(base_dir) = std::env::var_os(SUBPROCESS_DIR_ENV) {
        assert!(std::env::var_os(SUBPROCESS_ENV).is_some());
        let base = PathBuf::from(base_dir);
        let vm_a_dir = base.join("vm-a");
        let vm_b_secret = base.join("vm-b").join("credentials").join("daemon.token");
        let ro_kernel = base.join("vmlinux");
        let exe = std::env::current_exe().expect("current exe");

        let spec = MetalVmmFilesystemSpec {
            vm_state_dir: vm_a_dir.clone(),
            executable: exe,
            read_only_files: vec![ro_kernel.clone()],
            read_write_files: vec![],
            allow_kvm: false,
            allow_tun: false,
        };
        let fs_domain =
            prepare_metal_vmm_filesystem_domain(&spec).expect("prepare Landlock domain");
        let mut seccomp = prepare_metal_vmm_syscall_filter();

        // SAFETY: `getuid`/`getgid` take no arguments and cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let (target_uid, target_gid) = if uid == 0 || gid == 0 {
            (200_010, 200_010)
        } else {
            (uid, gid)
        };
        let identity =
            MetalVmmIdentity::new(target_uid, target_gid).expect("valid unprivileged id");
        drop_to_unprivileged_identity(identity).expect("drop to unprivileged identity");
        fs_domain.restrict_self().expect("enforce Landlock");
        seccomp.install().expect("install seccomp");

        // 1. Verify non-root UID/GID and no_new_privs=1.
        // SAFETY: `geteuid` takes no arguments and cannot fail.
        assert_eq!(unsafe { libc::geteuid() }, target_uid);
        // SAFETY: `getegid` takes no arguments and cannot fail.
        assert_eq!(unsafe { libc::getegid() }, target_gid);
        // SAFETY: `prctl(PR_GET_NO_NEW_PRIVS)` takes integer arguments only.
        let no_new_privs = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
        assert_eq!(no_new_privs, 1);

        // 2. `/proc/self/pagemap` remains readable for sparse `shared=off` migration.
        let entry = verify_pagemap_present_bit().expect("pagemap must work under confinement");
        assert_ne!(entry & PAGEMAP_PRESENT_BIT, 0);

        // 3. Own state dir is RW; admitted RO artifact is read-only.
        let own_file = vm_a_dir.join("probe.state");
        fs::write(&own_file, b"ok").expect("write own state dir");
        assert_eq!(fs::read(&own_file).expect("read own state"), b"ok");
        assert_eq!(fs::read(&ro_kernel).expect("read ro kernel"), b"kernel");
        assert_eq!(
            fs::write(&ro_kernel, b"tamper").unwrap_err().raw_os_error(),
            Some(libc::EACCES)
        );

        // 4. Forbidden host paths and sibling VM credentials are rejected with EACCES.
        assert_eq!(
            fs::read(&vm_b_secret).unwrap_err().raw_os_error(),
            Some(libc::EACCES)
        );
        assert_eq!(
            fs::read("/etc/passwd").unwrap_err().raw_os_error(),
            Some(libc::EACCES)
        );
        assert_eq!(
            fs::read_dir("/proc").unwrap_err().raw_os_error(),
            Some(libc::EACCES)
        );

        // 5. Forbidden syscalls are denied by seccomp with EPERM.
        for domain in [libc::AF_VSOCK, libc::AF_PACKET] {
            // SAFETY: `socket` takes integer arguments only.
            let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            assert_eq!(fd, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
        }
        // SAFETY: `unshare` takes an integer flag word only.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWUSER) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        // SAFETY: `ptrace(PTRACE_TRACEME, 0, 0, 0)` takes no dereferenced pointers.
        assert_eq!(unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        // SAFETY: `syscall(SYS_bpf, ...)` with null attr pointer is blocked by seccomp before kernel reads args.
        assert_eq!(unsafe { libc::syscall(libc::SYS_bpf, 0, 0, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        return;
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let base = tmp.path();
    let vm_a = base.join("vm-a");
    let vm_b_creds = base.join("vm-b").join("credentials");
    fs::create_dir_all(&vm_a).expect("create vm-a");
    fs::create_dir_all(&vm_b_creds).expect("create vm-b/credentials");
    fs::set_permissions(base, fs::Permissions::from_mode(0o755)).expect("chmod base");
    fs::set_permissions(&vm_a, fs::Permissions::from_mode(0o755)).expect("chmod vm-a");
    fs::set_permissions(base.join("vm-b"), fs::Permissions::from_mode(0o755)).expect("chmod vm-b");
    fs::set_permissions(&vm_b_creds, fs::Permissions::from_mode(0o755)).expect("chmod creds");
    fs::write(vm_b_creds.join("daemon.token"), b"sibling-vm-secret").expect("write sibling token");
    fs::set_permissions(
        vm_b_creds.join("daemon.token"),
        fs::Permissions::from_mode(0o644),
    )
    .expect("chmod sibling token");
    fs::write(base.join("vmlinux"), b"kernel").expect("write kernel");
    fs::set_permissions(base.join("vmlinux"), fs::Permissions::from_mode(0o644))
        .expect("chmod kernel");

    // SAFETY: `geteuid` takes no arguments and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        let c_vm_a = std::ffi::CString::new(vm_a.to_string_lossy().as_bytes())
            .expect("vm_a path has no NUL");
        // SAFETY: `c_vm_a` is a valid NUL-terminated path owned by this scope.
        assert_eq!(unsafe { libc::chown(c_vm_a.as_ptr(), 200_010, 200_010) }, 0);
    }

    let exe = std::env::current_exe().expect("test binary path");
    let output = std::process::Command::new(exe)
        .arg("--exact")
        .arg("m4_linux_unprivileged_landlock_seccomp_rejects_forbidden_paths_and_syscalls")
        .arg("--nocapture")
        .env(SUBPROCESS_ENV, "1")
        .env(SUBPROCESS_DIR_ENV, base)
        .output()
        .expect("spawn confinement subprocess");

    assert!(
        output.status.success(),
        "confinement subprocess failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// ============================================================================
// 4. Noisy-neighbor bounds reject unbounded cgroup v2 & CH disk rate limits
// ============================================================================

#[tokio::test]
async fn m4_noisy_neighbor_bounds_reject_unbounded_cgroups_disk_limits_and_capacity() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let resources = VmResources {
        vcpus: 4,
        memory_mib: 2048,
        disk_gib: 40,
    };

    // (a) Cgroup v2 CPU/RAM/PIDs bounds and tampering checks.
    let cg_mgr = LinuxCgroupV2Manager::new(tmp.path().join("cgroup"));
    let handle = cg_mgr
        .create("sandbox-m4-nn", resources)
        .expect("create cgroup");
    validate_cgroup_v2_limits(&handle.path, resources).expect("initial limits valid");

    // Unbounded ("max") or inflated limits must fail closed.
    let expected_cpu = format!("{} {}\n", 4 * DEFAULT_CPU_PERIOD_US, DEFAULT_CPU_PERIOD_US);
    let expected_mem = format!("{}\n", cgroup_memory_max_bytes(2048));
    let expected_pids = format!("{DEFAULT_VMM_PIDS_MAX}\n");

    for (file, bad_val) in [
        ("cpu.max", "max 100000\n"),
        ("cpu.max", "800000 100000\n"),
        ("memory.max", "max\n"),
        ("memory.max", "999999999999\n"),
        ("pids.max", "max\n"),
        ("pids.max", "0\n"),
        ("pids.max", "4096\n"),
    ] {
        fs::write(handle.path.join(file), bad_val).expect("tamper control file");
        assert!(
            validate_cgroup_v2_limits(&handle.path, resources).is_err(),
            "validate_cgroup_v2_limits must reject {file}={bad_val:?}"
        );
        // Restore valid values before next case.
        fs::write(handle.path.join("cpu.max"), &expected_cpu).expect("restore cpu");
        fs::write(handle.path.join("memory.max"), &expected_mem).expect("restore mem");
        fs::write(handle.path.join("pids.max"), &expected_pids).expect("restore pids");
    }

    // Invalid VmResources bounds rejected.
    for bad_res in [
        VmResources {
            vcpus: 0,
            memory_mib: 2048,
            disk_gib: 20,
        },
        VmResources {
            vcpus: 257,
            memory_mib: 2048,
            disk_gib: 20,
        },
        VmResources {
            vcpus: 2,
            memory_mib: 64,
            disk_gib: 20,
        },
        VmResources {
            vcpus: 2,
            memory_mib: 524_289,
            disk_gib: 20,
        },
        VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 0,
        },
        VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 16_385,
        },
    ] {
        assert!(bad_res.validate().is_err());
        assert!(cg_mgr.create("sandbox-bad-res", bad_res).is_err());
    }

    // (b) Cloud Hypervisor DiskIoLimits and rate-limit-group guardrails.
    for bad_limits in [
        DiskIoLimits {
            max_bw_bytes_per_sec: MIN_DISK_MAX_BW_BYTES_PER_SEC - 1,
            max_iops: 3_000,
            refill_time_ms: 1_000,
        },
        DiskIoLimits {
            max_bw_bytes_per_sec: MAX_DISK_MAX_BW_BYTES_PER_SEC + 1,
            max_iops: 3_000,
            refill_time_ms: 1_000,
        },
        DiskIoLimits {
            max_bw_bytes_per_sec: 150 * 1024 * 1024,
            max_iops: MIN_DISK_MAX_IOPS - 1,
            refill_time_ms: 1_000,
        },
        DiskIoLimits {
            max_bw_bytes_per_sec: 150 * 1024 * 1024,
            max_iops: MAX_DISK_MAX_IOPS + 1,
            refill_time_ms: 1_000,
        },
        DiskIoLimits {
            max_bw_bytes_per_sec: 150 * 1024 * 1024,
            max_iops: 3_000,
            refill_time_ms: MIN_DISK_REFILL_TIME_MS - 1,
        },
        DiskIoLimits {
            max_bw_bytes_per_sec: 150 * 1024 * 1024,
            max_iops: 3_000,
            refill_time_ms: MAX_DISK_REFILL_TIME_MS + 1,
        },
    ] {
        assert!(bad_limits.validate().is_err());
    }
    assert!(
        DiskIoLimits::default()
            .to_ch_rate_limit_group_arg("")
            .is_err()
    );
    assert!(
        DiskIoLimits::default()
            .to_ch_rate_limit_group_arg("disk0,bw_size=999")
            .is_err()
    );

    let spec = VmmLaunchSpec {
        vm_id: "sandbox-m4-nn".into(),
        vm_state_dir: tmp.path().join("vm-nn"),
        uid_slot: UidSlot {
            slot_index: 0,
            uid: DEFAULT_UID_BASE,
            gid: DEFAULT_UID_BASE,
        },
        resources,
        launch_mode: LaunchMode::ColdBoot,
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        disk_path: PathBuf::from("/dev/vg0/sandbox-m4-nn"),
        snapshot_dir: None,
        netns_path: None,
        cgroup_path: None,
        image_ref: None,
        restore_generation: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        extra_volumes: Vec::new(),
        vmm_backend: Default::default(),
    };
    let built = CloudHypervisorArgs::build_with_io_limits(
        Path::new("/usr/bin/cloud-hypervisor"),
        &spec,
        DiskIoLimits::default(),
    )
    .expect("build rate-limited args");

    // Dangling rate_limit_group (removing --rate-limit-group definition) fails closed.
    let mut dangling_group = built.clone();
    let idx = dangling_group
        .args
        .iter()
        .position(|a| a == "--rate-limit-group")
        .expect("rate-limit-group present");
    dangling_group.args.drain(idx..=idx + 1);
    assert!(dangling_group.validate_guardrails().is_err());

    // Unbounded --disk (no inline limiter and no rate_limit_group) fails closed.
    let mut unbounded_disk = built;
    for arg in &mut unbounded_disk.args {
        if arg.contains("rate_limit_group=disk0") {
            *arg = "path=/dev/vg0/sandbox-m4-nn".into();
        }
    }
    assert!(unbounded_disk.validate_guardrails().is_err());

    // (c) Node-level capacity ceiling rejects noisy-neighbor over-allocation.
    // Size node memory for exactly 2 VMs of 2048 MiB each plus per-VM VMM
    // overhead (128 MiB each) and worker base headroom (512 MiB).
    let (_wdir, mgr) = build_worker("metal-cap-0", None, 2, 4, 4_864);
    mgr.create_vm(sample_create_request(
        "sandbox-cap-1",
        "org-cap",
        Ipv4Addr::new(100, 96, 8, 1),
    ))
    .await
    .expect("first VM fits");
    mgr.create_vm(sample_create_request(
        "sandbox-cap-2",
        "org-cap",
        Ipv4Addr::new(100, 96, 8, 2),
    ))
    .await
    .expect("second VM fits");
    let third = mgr
        .create_vm(sample_create_request(
            "sandbox-cap-3",
            "org-cap",
            Ipv4Addr::new(100, 96, 8, 3),
        ))
        .await
        .expect_err("third VM must fail capacity check");
    assert!(matches!(third, WorkerError::CapacityExhausted(_)));
}

// ============================================================================
// 5. Fail-closed auth middleware & per-VM scoped credentials
// ============================================================================

#[tokio::test]
async fn m4_auth_middleware_fails_closed_across_all_protected_routes_and_credentials() {
    // (a) Direct constant_time_token_eq checks.
    assert!(constant_time_token_eq(TEST_AUTH_TOKEN, TEST_AUTH_TOKEN));
    assert!(!constant_time_token_eq(TEST_AUTH_TOKEN, ""));
    assert!(!constant_time_token_eq(
        TEST_AUTH_TOKEN,
        &TEST_AUTH_TOKEN[..TEST_AUTH_TOKEN.len() - 1]
    ));
    assert!(!constant_time_token_eq(
        TEST_AUTH_TOKEN,
        &format!("{TEST_AUTH_TOKEN} ")
    ));
    assert!(!constant_time_token_eq(
        TEST_AUTH_TOKEN,
        "m4-security-parity-bearer-token-9f3a7c1f"
    ));

    // (b) ScopedVmCredentials permissions, constant-time verify, and wipe.
    let tmp = tempfile::tempdir().expect("tempdir");
    assert!(ScopedVmCredentials::materialize(tmp.path(), "", "egress", 200_000, 200_000).is_err());
    assert!(ScopedVmCredentials::materialize(tmp.path(), "daemon", "", 200_000, 200_000).is_err());

    let creds = ScopedVmCredentials::materialize(
        tmp.path(),
        "vm-a-daemon-secret",
        "vm-a-egress-secret",
        200_000,
        200_000,
    )
    .expect("materialize creds");
    assert!(creds.verify_daemon_token("vm-a-daemon-secret"));
    assert!(!creds.verify_daemon_token("vm-b-daemon-secret"));
    assert!(!creds.verify_daemon_token("vm-a-daemon-secre"));

    let cred_dir = tmp.path().join("credentials");
    assert_eq!(
        fs::metadata(&cred_dir)
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    for file in ["daemon.token", "egress.token"] {
        let mode = fs::metadata(cred_dir.join(file))
            .expect("file meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    creds.wipe();
    assert!(!cred_dir.join("daemon.token").exists());
    assert!(!cred_dir.join("egress.token").exists());

    // (c) Full HTTP router sweep: every protected route rejects missing, malformed,
    // and mismatched bearer tokens with 401 UNAUTHORIZED.
    let (_wdir, manager) = build_worker("metal-auth-0", None, 16, 32, 65_536);
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(TEST_AUTH_TOKEN.to_owned()),
    });

    // Healthz remains unauthenticated for kubelet probes.
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/healthz")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(health.status(), StatusCode::OK);

    let json_create = serde_json::to_vec(&sample_create_request(
        "sandbox-auth-1",
        "org-auth",
        Ipv4Addr::new(100, 96, 9, 1),
    ))
    .expect("json");
    let json_attest = serde_json::to_vec(&AttestRequest {
        vm_id: "sandbox-auth-1".into(),
        daemon_token: "tok".into(),
        token_kind: Default::default(),
        presented_epoch: None,
    })
    .expect("json");
    let json_transfer = serde_json::to_vec(&TransferMigrationRequest {
        migration_id: "m1".into(),
        expected_epoch: 1,
        destination_url: "unix:/tmp/x".into(),
        stream_key_hex: None,
        disk_destination_url: None,
    })
    .expect("json");
    let json_qf = serde_json::to_vec(&QuiesceAndFenceRequest {
        migration_id: "m1".into(),
        expected_epoch: 1,
        target_node: "node-b".into(),
    })
    .expect("json");
    let json_abort = serde_json::to_vec(&AbortMigrationRequest {
        migration_id: "m1".into(),
    })
    .expect("json");
    let authority = EpochAuthority::from_seed([0x11_u8; 32]);
    let dummy_cert = authority
        .issue_certificate(EpochIssueParams {
            vm_id: "sandbox-auth-1".into(),
            organization_id: "org-auth".into(),
            tenant_vni: derive_tenant_vni("org-auth"),
            virtual_ip: Ipv4Addr::new(100, 96, 9, 1),
            epoch: 2,
            owner_node: "node-b".into(),
            previous_owner_node: Some("node-a".into()),
            migration_id: "m1".into(),
            now_unix_secs: OffsetDateTime::now_utc().unix_timestamp(),
            ttl_secs: 60,
        })
        .expect("cert");
    let json_sync_route = serde_json::to_vec(&SyncOverlayRouteRequest {
        certificate: dummy_cert.clone(),
        owner_node_ip: Ipv4Addr::new(10, 0, 1, 2),
        geneve_port: DEFAULT_GENEVE_PORT,
    })
    .expect("json");
    let json_remove_route = serde_json::to_vec(&RemoveOverlayRouteRequest {
        certificate: dummy_cert.clone(),
    })
    .expect("json");
    let json_commit = serde_json::to_vec(&CommitMigrationRequest {
        migration_id: "m1".into(),
        certificate: dummy_cert,
        source_fence_receipt: SourceFenceReceipt {
            vm_id: "sandbox-auth-1".into(),
            migration_id: "m1".into(),
            source_node: "node-a".into(),
            fenced_epoch: 1,
            state_digest_sha256: "0".repeat(64),
            fenced_at: OffsetDateTime::now_utc(),
        },
    })
    .expect("json");
    let json_prepare = serde_json::to_vec(&PrepareMigrationRequest {
        migration_id: "m1".into(),
        vm_id: "sandbox-auth-1".into(),
        environment_id: "env-1".into(),
        organization_id: "org-auth".into(),
        claim_uid: "claim-1".into(),
        operation_generation: 2,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode: LaunchMode::ReceiveMigration,
        source_node: "node-a".into(),
        source_epoch: 1,
        target_epoch: 2,
        tenant_vni: derive_tenant_vni("org-auth"),
        virtual_ip: Ipv4Addr::new(100, 96, 9, 1),
        daemon_token: "d".into(),
        egress_token: "e".into(),
        sandbox_api_token: None,
        host_public_key_openssh: None,
        image_digest: None,
        stream_key_hex: None,
        sync_disk: false,
        dedicated_cpu: false,
    })
    .expect("json");
    let json_uffd_fault = br#"{"guest_offset":0}"#.to_vec();

    let protected_routes: Vec<(&str, &str, Vec<u8>)> = vec![
        ("GET", "/v1/capacity", vec![]),
        ("GET", "/v1/vms", vec![]),
        ("POST", "/v1/vms", json_create),
        ("GET", "/v1/vms/sandbox-auth-1", vec![]),
        ("DELETE", "/v1/vms/sandbox-auth-1", vec![]),
        ("POST", "/v1/vms/sandbox-auth-1/stop", vec![]),
        ("POST", "/v1/vms/sandbox-auth-1/start", vec![]),
        ("POST", "/v1/vms/sandbox-auth-1/suspend", vec![]),
        ("POST", "/v1/vms/sandbox-auth-1/resume", vec![]),
        ("GET", "/v1/vms/sandbox-auth-1/uffd/stats", vec![]),
        ("POST", "/v1/vms/sandbox-auth-1/uffd/fault", json_uffd_fault),
        (
            "POST",
            "/v1/vms/sandbox-auth-1/migrate/prepare",
            json_prepare,
        ),
        (
            "POST",
            "/v1/vms/sandbox-auth-1/migrate/transfer",
            json_transfer,
        ),
        (
            "POST",
            "/v1/vms/sandbox-auth-1/migrate/quiesce-and-fence",
            json_qf,
        ),
        ("POST", "/v1/vms/sandbox-auth-1/migrate/commit", json_commit),
        ("POST", "/v1/vms/sandbox-auth-1/migrate/abort", json_abort),
        ("GET", "/v1/overlay/routes", vec![]),
        ("POST", "/v1/overlay/routes", json_sync_route),
        ("POST", "/v1/overlay/routes/remove", json_remove_route),
        ("GET", "/v1/snapshots/snap-1/manifest", vec![]),
        ("GET", "/v1/snapshots/snap-1/chunks/0", vec![]),
        ("POST", "/v1/attest", json_attest),
    ];

    let bad_auth_headers: Vec<Option<String>> = vec![
        None,
        Some(String::new()),
        Some(TEST_AUTH_TOKEN.to_owned()),
        Some(format!("bearer {TEST_AUTH_TOKEN}")),
        Some(format!("Basic {TEST_AUTH_TOKEN}")),
        Some("Bearer".to_owned()),
        Some("Bearer ".to_owned()),
        Some(format!(
            "Bearer {}",
            &TEST_AUTH_TOKEN[..TEST_AUTH_TOKEN.len() - 1]
        )),
        Some(format!("Bearer {TEST_AUTH_TOKEN}x")),
        Some("Bearer m4-security-parity-bearer-token-9f3a7c1f".to_owned()),
    ];

    for (method, uri, body) in &protected_routes {
        for auth in &bad_auth_headers {
            let mut builder = Request::builder().method(*method).uri(*uri);
            if !body.is_empty() {
                builder = builder.header("content-type", "application/json");
            }
            if let Some(val) = auth {
                builder = builder.header("authorization", val.as_str());
            }
            let resp = app
                .clone()
                .oneshot(builder.body(Body::from(body.clone())).expect("req"))
                .await
                .expect("resp");
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "route {method} {uri} with auth={auth:?} must return 401 UNAUTHORIZED"
            );
        }
    }
}

// ============================================================================
// 6. M4 P0-5 & P0-8 regression proofs: mTLS control API & deterministic cwmig
//    port-range binding
// ============================================================================

#[tokio::test]
async fn m4_p0_5_mtls_server_enforces_client_certificates_and_allows_healthz() {
    use codewire_metal_worker::mtls::MtlsAuthorizer;
    use codewire_metal_worker::server::build_mtls_router;
    use codewire_metal_worker::uffd::ChunkSource as _;
    use codewire_metal_worker::uffd_peer::{
        DEFAULT_PEER_FETCH_TIMEOUT, HttpPeerChunkSource, PeerTlsConfig,
    };
    use codewire_tls::test_support::SyntheticPki;
    use codewire_tls::{PeerTlsListener, TlsPeer};

    let (_dir, manager) = build_worker("metal-mtls-node", None, 4, 8, 16_384);
    let (manifest, chunks) = build_snapshot_fixture("org-mtls", "snap-mtls", &[0], 0x5a);
    let chunk0 = chunks[&0].clone();
    manager
        .register_snapshot_chunks(manifest, chunks)
        .expect("register snapshot chunks");

    let pki = SyntheticPki::new("localhost");
    let (control_cert_path, control_key_path) = pki.client_identity("codewire-orchestration");
    let (peer_cert_path, peer_key_path) = pki.client_identity("cw-metal-worker-peer");
    let (rogue_cert_path, rogue_key_path) = pki.client_identity("rogue-caller");
    let (wildcard_cert_path, wildcard_key_path) = pki.client_identity_with_sans(
        "wildcard-caller",
        vec!["*.codewire.svc.cluster.local".into()],
    );

    let server_files = pki
        .files
        .clone()
        .with_client_roots(pki.roots.clone())
        .expect("attach client roots");
    server_files.validate().await.expect("validate server TLS");

    let authorizer =
        MtlsAuthorizer::from_csv(Some("codewire-orchestration"), Some("cw-metal-worker-peer"))
            .expect("build mTLS authorizer");

    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = tcp.local_addr().expect("local_addr");
    let tls_listener = PeerTlsListener::new(tcp, server_files).expect("PeerTlsListener");

    let state = ServerState {
        manager,
        auth_token: Arc::new(TEST_AUTH_TOKEN.to_owned()),
    };
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            tls_listener,
            build_mtls_router(state, authorizer).into_make_service_with_connect_info::<TlsPeer>(),
        )
        .await;
    });

    let ca_pem = fs::read(&pki.roots).expect("read ca");
    let ca_cert = reqwest::Certificate::from_pem(&ca_pem).expect("parse ca");

    let build_mtls_client = |cert_path: &std::path::Path, key_path: &std::path::Path| {
        let mut combined_pem = fs::read(cert_path).expect("read client cert");
        combined_pem.push(b'\n');
        combined_pem.extend_from_slice(&fs::read(key_path).expect("read client key"));
        let identity = reqwest::Identity::from_pem(&combined_pem).expect("parse client identity");
        reqwest::Client::builder()
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca_cert.clone())
            .identity(identity)
            .build()
            .expect("mtls client")
    };

    // 1. Client WITHOUT client cert: /v1/healthz succeeds (kubelet probe),
    //    /metrics is not exposed on the control port (404), and protected
    //    routes MUST be rejected with 401 even with a valid bearer token.
    let no_cert_client = reqwest::Client::builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(ca_cert.clone())
        .build()
        .expect("no-cert client");
    let health_resp = no_cert_client
        .get(format!("https://localhost:{}/v1/healthz", addr.port()))
        .send()
        .await
        .expect("healthz");
    assert_eq!(health_resp.status(), reqwest::StatusCode::OK);

    let metrics_resp = no_cert_client
        .get(format!("https://localhost:{}/metrics", addr.port()))
        .send()
        .await
        .expect("metrics on control port");
    assert_eq!(
        metrics_resp.status(),
        reqwest::StatusCode::NOT_FOUND,
        "/metrics must not be served on the control port"
    );

    let unauth_resp = no_cert_client
        .get(format!("https://localhost:{}/v1/capacity", addr.port()))
        .bearer_auth(TEST_AUTH_TOKEN)
        .send()
        .await
        .expect("capacity without client cert");
    assert_eq!(
        unauth_resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "mTLS server must reject protected routes without verified client cert"
    );

    // 2. Control-plane client (`codewire-orchestration`) has full control API access.
    let control_client = build_mtls_client(&control_cert_path, &control_key_path);
    let ok_resp = control_client
        .get(format!("https://localhost:{}/v1/capacity", addr.port()))
        .bearer_auth(TEST_AUTH_TOKEN)
        .send()
        .await
        .expect("capacity with control-plane mTLS cert");
    assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);

    // 3. Peer worker client (`cw-metal-worker-peer`) is FORBIDDEN (403) on
    //    control-plane routes, but ALLOWED on peer snapshot manifest/chunk routes.
    let peer_client = build_mtls_client(&peer_cert_path, &peer_key_path);
    let peer_capacity = peer_client
        .get(format!("https://localhost:{}/v1/capacity", addr.port()))
        .bearer_auth(TEST_AUTH_TOKEN)
        .send()
        .await
        .expect("peer capacity");
    assert_eq!(
        peer_capacity.status(),
        reqwest::StatusCode::FORBIDDEN,
        "peer worker SAN must be denied control-plane routes with 403"
    );
    let peer_delete_snap = peer_client
        .delete(format!(
            "https://localhost:{}/v1/snapshots/snap-mtls",
            addr.port()
        ))
        .bearer_auth(TEST_AUTH_TOKEN)
        .send()
        .await
        .expect("peer delete snapshot");
    assert_eq!(
        peer_delete_snap.status(),
        reqwest::StatusCode::FORBIDDEN,
        "peer worker SAN must not be allowed to delete snapshots"
    );

    // Worker-to-worker UFFD peer chunk fetch over mTLS succeeds with peer SAN.
    let peer_source = HttpPeerChunkSource::new_with_tls(
        &format!("https://localhost:{}", addr.port()),
        Some(Arc::new(TEST_AUTH_TOKEN.to_owned())),
        DEFAULT_PEER_FETCH_TIMEOUT,
        Some(&PeerTlsConfig {
            ca_cert_path: pki.roots.clone(),
            client_cert_path: peer_cert_path,
            client_key_path: peer_key_path,
            server_dns_name: None,
        }),
    )
    .expect("construct mTLS peer chunk source");
    let fetched_manifest = peer_source
        .fetch_manifest("org-mtls", "snap-mtls")
        .await
        .expect("peer worker fetches manifest over mTLS");
    assert_eq!(fetched_manifest.snapshot_id, "snap-mtls");
    let fetched_chunk = peer_source
        .fetch_chunk("org-mtls", "snap-mtls", 0)
        .await
        .expect("peer worker fetches chunk over mTLS");
    assert_eq!(fetched_chunk, chunk0);

    // 4. Unauthorized SAN and wildcard SAN (even signed by the same CA) get 403.
    let rogue_client = build_mtls_client(&rogue_cert_path, &rogue_key_path);
    for path in ["/v1/capacity", "/v1/snapshots/snap-mtls/manifest"] {
        let resp = rogue_client
            .get(format!("https://localhost:{}{path}", addr.port()))
            .bearer_auth(TEST_AUTH_TOKEN)
            .header("x-codewire-org-id", "org-mtls")
            .send()
            .await
            .expect("rogue caller");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::FORBIDDEN,
            "unauthorized SAN must be rejected with 403 on {path}"
        );
    }

    let wildcard_client = build_mtls_client(&wildcard_cert_path, &wildcard_key_path);
    let wildcard_resp = wildcard_client
        .get(format!("https://localhost:{}/v1/capacity", addr.port()))
        .bearer_auth(TEST_AUTH_TOKEN)
        .send()
        .await
        .expect("wildcard caller");
    assert_eq!(
        wildcard_resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "wildcard DNS SAN must be rejected fail-closed with 403"
    );

    server_task.abort();
}

#[tokio::test]
async fn m4_p0_8_migration_tunnel_binds_strictly_within_configured_port_range() {
    use std::net::IpAddr;

    use codewire_metal_worker::migration_tunnel::MigrationTunnelServer;

    // Bind directly without pre-binding probe sockets (which a concurrent
    // fork()-based confinement test in this binary could inherit across drop).
    let (base_port, end_port, first, second) = {
        let mut bound = None;
        for candidate in (22_000..=29_000).step_by(2) {
            let Ok(first) = MigrationTunnelServer::bind_in_port_range(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::new(10, 240, 0, 5)),
                candidate,
                candidate + 1,
            )
            .await
            else {
                continue;
            };
            let Ok(second) = MigrationTunnelServer::bind_in_port_range(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::new(10, 240, 0, 5)),
                candidate,
                candidate + 1,
            )
            .await
            else {
                drop(first);
                continue;
            };
            bound = Some((candidate, candidate + 1, first, second));
            break;
        }
        bound.expect("bind two migration tunnel servers in a 2-port range")
    };
    assert_eq!(
        first.advertise_addr().ip(),
        IpAddr::V4(Ipv4Addr::new(10, 240, 0, 5))
    );
    assert!((base_port..=end_port).contains(&first.advertise_addr().port()));
    assert_ne!(
        first.advertise_addr().port(),
        second.advertise_addr().port()
    );
    assert!((base_port..=end_port).contains(&second.advertise_addr().port()));

    // Third bind when range is full must fail closed rather than escaping to an ephemeral port.
    let err = MigrationTunnelServer::bind_in_port_range(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 240, 0, 5)),
        base_port,
        end_port,
    )
    .await
    .err()
    .expect("exhausted port range must fail closed");
    assert!(
        err.to_string().contains("are in use"),
        "unexpected error: {err}"
    );
    drop((first, second));
}

// ============================================================================
// 7. M4 P0-1, P0-2, P0-7 regression proofs: netns fail-closed, env scrubbing,
//    and UID slot quarantine on failed cgroup teardown
// ============================================================================

#[tokio::test]
async fn m4_p0_2_cloud_hypervisor_backend_fails_closed_without_valid_netns() {
    use codewire_metal_worker::vmm::{CloudHypervisorBackend, VmmBackend};

    let tmp = tempfile::tempdir().expect("tempdir");
    let vm_dir = tmp.path().join("vm-netns-test");
    fs::create_dir_all(&vm_dir).expect("mkdir");
    let kernel = tmp.path().join("vmlinux");
    fs::write(&kernel, b"kernel").expect("write kernel");
    let disk = vm_dir.join("disk.raw");
    fs::write(&disk, b"disk").expect("write disk");

    let backend = CloudHypervisorBackend::new(PathBuf::from("/usr/bin/cloud-hypervisor"));

    // Missing netns_path must fail closed before spawning any child process.
    let spec_missing = VmmLaunchSpec {
        vm_id: "sandbox-netns-missing".into(),
        vm_state_dir: vm_dir.clone(),
        uid_slot: UidSlot {
            slot_index: 0,
            uid: DEFAULT_UID_BASE,
            gid: DEFAULT_UID_BASE,
        },
        resources: VmResources {
            vcpus: 1,
            memory_mib: 512,
            disk_gib: 10,
        },
        launch_mode: LaunchMode::ColdBoot,
        kernel_path: kernel.clone(),
        disk_path: disk.clone(),
        snapshot_dir: None,
        netns_path: None,
        cgroup_path: None,
        image_ref: None,
        restore_generation: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        extra_volumes: Vec::new(),
        vmm_backend: Default::default(),
    };
    let err = backend
        .launch(&spec_missing)
        .await
        .expect_err("missing netns_path must fail closed");
    assert!(
        err.to_string().contains("netns_path"),
        "unexpected error: {err}"
    );

    // Non-existent netns_path must also fail closed before fork.
    let mut spec_bad_path = spec_missing;
    spec_bad_path.netns_path = Some(tmp.path().join("does-not-exist-netns"));
    let err = backend
        .launch(&spec_bad_path)
        .await
        .expect_err("non-existent netns_path must fail closed");
    assert!(
        err.to_string().contains("open per-VM netns"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn m4_p0_7_failed_cgroup_destroy_quarantines_uid_slot_instead_of_recycling() {
    use codewire_metal_worker::cgroup::CgroupHandle;

    #[derive(Default)]
    struct FailingDestroyCgroupManager;

    impl CgroupManager for FailingDestroyCgroupManager {
        fn create(&self, vm_id: &str, resources: VmResources) -> Result<CgroupHandle, WorkerError> {
            Ok(CgroupHandle {
                path: PathBuf::from(format!("/sys/fs/cgroup/cw-metal-worker.slice/vm-{vm_id}")),
                cpu_quota_us: u64::from(resources.vcpus) * DEFAULT_CPU_PERIOD_US,
                cpu_period_us: DEFAULT_CPU_PERIOD_US,
                memory_max_bytes: cgroup_memory_max_bytes(resources.memory_mib),
                pids_max: DEFAULT_VMM_PIDS_MAX,
            })
        }

        fn update(
            &self,
            handle: &CgroupHandle,
            resources: VmResources,
        ) -> Result<CgroupHandle, WorkerError> {
            Ok(CgroupHandle {
                path: handle.path.clone(),
                cpu_quota_us: u64::from(resources.vcpus) * DEFAULT_CPU_PERIOD_US,
                cpu_period_us: DEFAULT_CPU_PERIOD_US,
                memory_max_bytes: cgroup_memory_max_bytes(resources.memory_mib),
                pids_max: handle.pids_max,
            })
        }

        fn attach_pid(&self, _handle: &CgroupHandle, _pid: u32) -> Result<(), WorkerError> {
            Ok(())
        }

        fn destroy(&self, handle: &CgroupHandle) -> Result<(), WorkerError> {
            Err(WorkerError::Cgroup(format!(
                "simulated EBUSY lingering process in {}",
                handle.path.display()
            )))
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: "metal-quarantine-node".into(),
        state_root: tmp.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: tmp.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 2,
        uid_base: DEFAULT_UID_BASE,
    };
    let manager = MetalVmManager::new_with_epoch_verifier(
        cfg,
        Arc::new(FailingDestroyCgroupManager),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(InProcessVmmBackend::new()),
        None,
    )
    .expect("init manager");

    let vm_a = manager
        .create_vm(sample_create_request(
            "vm-quarantine-a",
            "org-a",
            Ipv4Addr::new(100, 96, 1, 1),
        ))
        .await
        .expect("create vm-a");
    assert_eq!(vm_a.uid, DEFAULT_UID_BASE);

    // Destroy triggers FailingDestroyCgroupManager -> UID slot MUST be quarantined.
    manager
        .destroy_vm("vm-quarantine-a")
        .await
        .expect("destroy vm-a");
    assert_eq!(manager.quarantined_uid_count(), 1);

    // Next tenant VM MUST receive a fresh UID, never vm-a's quarantined UID.
    let vm_b = manager
        .create_vm(sample_create_request(
            "vm-quarantine-b",
            "org-b",
            Ipv4Addr::new(100, 96, 1, 2),
        ))
        .await
        .expect("create vm-b");
    assert_ne!(vm_b.uid, vm_a.uid);
    assert_eq!(vm_b.uid, DEFAULT_UID_BASE + 1);

    // Destroying vm-b quarantines the second slot; pool is now exhausted rather
    // than ever recycling a quarantined UID.
    manager
        .destroy_vm("vm-quarantine-b")
        .await
        .expect("destroy vm-b");
    assert_eq!(manager.quarantined_uid_count(), 2);
    let err = manager
        .create_vm(sample_create_request(
            "vm-quarantine-c",
            "org-c",
            Ipv4Addr::new(100, 96, 1, 3),
        ))
        .await
        .expect_err("quarantined slots must never be reused");
    assert!(matches!(err, WorkerError::UidPoolExhausted));
}

// ============================================================================
// 8. P0 #8574 regression proofs: control API off loopback + per-VM netns
// ============================================================================

#[test]
fn m4_p0_8574_control_api_listen_addr_rejects_loopback_and_unspecified_and_binds_pod_ip() {
    use std::net::{IpAddr, SocketAddr};

    use codewire_metal_worker::server::{DEFAULT_CONTROL_API_PORT, resolve_control_listen_addr};

    let pod_ip = IpAddr::V4(Ipv4Addr::new(10, 244, 1, 17));

    // Unspecified listen addr with no Pod IP must fail closed.
    let err = resolve_control_listen_addr(Some("0.0.0.0:9443".parse().unwrap()), None, false)
        .expect_err("0.0.0.0 without POD_IP must fail closed");
    assert!(err.to_string().contains("unspecified"), "got: {err}");

    // Loopback listen addr must fail closed unless explicit local opt-in is set.
    let err =
        resolve_control_listen_addr(Some("127.0.0.1:9443".parse().unwrap()), Some(pod_ip), false)
            .expect_err("127.0.0.1 must fail closed");
    assert!(err.to_string().contains("loopback"), "got: {err}");

    let err = resolve_control_listen_addr(Some("[::1]:9443".parse().unwrap()), Some(pod_ip), false)
        .expect_err("::1 must fail closed");
    assert!(err.to_string().contains("loopback"), "got: {err}");

    // Missing both listen addr and Pod IP must fail closed.
    resolve_control_listen_addr(None, None, false)
        .expect_err("missing listen addr and POD_IP must fail closed");

    // Unspecified listen addr with Pod IP upgrades cleanly to <pod_ip>:<port>.
    let upgraded =
        resolve_control_listen_addr(Some("0.0.0.0:9443".parse().unwrap()), Some(pod_ip), false)
            .expect("0.0.0.0 with POD_IP upgrades to POD_IP");
    assert_eq!(upgraded, SocketAddr::new(pod_ip, DEFAULT_CONTROL_API_PORT));

    // Omitted listen addr with Pod IP defaults to <pod_ip>:9443.
    let defaulted = resolve_control_listen_addr(None, Some(pod_ip), false)
        .expect("default listen addr binds POD_IP");
    assert_eq!(defaulted, SocketAddr::new(pod_ip, DEFAULT_CONTROL_API_PORT));

    // Explicit Pod IP listen addr is preserved.
    let explicit = SocketAddr::new(pod_ip, 9445);
    assert_eq!(
        resolve_control_listen_addr(Some(explicit), Some(pod_ip), false).expect("explicit pod ip"),
        explicit
    );

    // Explicit local test opt-in permits 127.0.0.1.
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
    assert_eq!(
        resolve_control_listen_addr(Some(loopback), None, true).expect("test opt-in"),
        loopback
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn m4_p0_8574_isolated_vmm_cannot_reach_worker_control_api_on_loopback_or_sibling_sockets() {
    use std::io::Write as _;
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::{SocketAddr as UnixSocketAddr, UnixListener};
    use std::os::unix::process::CommandExt as _;

    // Start a real cw-metal-worker control API listener on host loopback to
    // prove that even if a listener exists on 127.0.0.1 in the worker Pod
    // netns, an isolated VMM child cannot reach it.
    let (_tmp, manager) = build_worker("metal-p0-8574", None, 4, 16, 32_768);
    let state = ServerState {
        manager,
        auth_token: Arc::new("p0-8574-test-token".into()),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind worker control API");
    let control_port = listener.local_addr().expect("local_addr").port();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    // Bind a sibling VM abstract Unix socket in the worker Pod netns.
    let sibling_abstract = format!("cw-metal-p0-8574-sibling-{}", std::process::id());
    let abstract_addr = UnixSocketAddr::from_abstract_name(sibling_abstract.as_bytes())
        .expect("abstract unix addr");
    let _sibling_listener =
        UnixListener::bind_addr(&abstract_addr).expect("bind sibling abstract socket");

    // Bind a per-VM filesystem Unix socket (simulating api.sock / vsock.sock).
    let vm_dir = tempfile::tempdir().expect("tempdir");
    let vfs_sock = vm_dir.path().join("vsock.sock");
    let _vfs_listener = UnixListener::bind(&vfs_sock).expect("bind vfs unix socket");

    let python_bin = if std::path::Path::new("/usr/bin/python3").exists() {
        "/usr/bin/python3"
    } else {
        server_task.abort();
        return;
    };

    // Enter a fresh per-VM netns via unshare(CLONE_NEWUSER | CLONE_NEWNET)
    // matching codewire-local-vmm's PreparedVmmNetnsIsolation, and verify:
    //  1. /proc/self/ns/net differs from the worker's netns;
    //  2. 127.0.0.1:<control_port> (/v1/healthz) is unreachable;
    //  3. sibling abstract Unix socket is unreachable;
    //  4. per-VM filesystem Unix socket (vsock.sock) remains reachable.
    let parent_netns = fs::read_link("/proc/self/ns/net")
        .expect("read parent netns")
        .to_string_lossy()
        .into_owned();
    // SAFETY: `geteuid` and `getegid` take no arguments and cannot fail.
    let euid = unsafe { libc::geteuid() };
    // SAFETY: `getegid` takes no arguments and cannot fail.
    let egid = unsafe { libc::getegid() };
    let uid_map = format!("{euid} {euid} 1\n");
    let gid_map = format!("{egid} {egid} 1\n");

    let probe_script = r#"
import os, socket, sys
parent_ns = sys.argv[1]
control_port = int(sys.argv[2])
sibling_abstract = sys.argv[3]
vfs_sock = sys.argv[4]

child_ns = os.readlink("/proc/self/ns/net")
if child_ns == parent_ns:
    sys.exit(10)

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.0)
try:
    s.connect(("127.0.0.1", control_port))
    sys.exit(11)
except OSError:
    pass
finally:
    s.close()

u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
u.settimeout(1.0)
try:
    u.connect("\0" + sibling_abstract)
    sys.exit(12)
except OSError:
    pass
finally:
    u.close()

v = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
v.settimeout(1.0)
try:
    v.connect(vfs_sock)
finally:
    v.close()
"#;

    let mut cmd = std::process::Command::new(python_bin);
    cmd.args([
        "-c",
        probe_script,
        &parent_netns,
        &control_port.to_string(),
        &sibling_abstract,
        vfs_sock.to_str().expect("utf-8 vfs sock"),
    ]);
    // SAFETY: pre_exec runs between fork and exec and only calls
    // unshare + procfs open/write/close on pre-formatted strings.
    unsafe {
        cmd.pre_exec(move || {
            if euid == 0 {
                if libc::unshare(libc::CLONE_NEWNET) == 0 {
                    return Ok(());
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EPERM) {
                    return Err(err);
                }
            }
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            for (path, data) in [
                ("/proc/self/setgroups", b"deny".as_slice()),
                ("/proc/self/uid_map", uid_map.as_bytes()),
                ("/proc/self/gid_map", gid_map.as_bytes()),
            ] {
                let mut f = fs::OpenOptions::new().write(true).open(path)?;
                f.write_all(data)?;
            }
            Ok(())
        });
    }

    let status = match cmd.status() {
        Ok(status) => status,
        Err(err) if err.raw_os_error() == Some(libc::EPERM) => {
            server_task.abort();
            eprintln!(
                "skipping live unshare netns probe: container seccomp/kernel denies unshare (EPERM)"
            );
            return;
        }
        Err(err) => {
            server_task.abort();
            panic!("run isolated VMM probe: {err}");
        }
    };
    server_task.abort();
    assert!(
        status.success(),
        "isolated VMM probe failed with {status:?} (10=shared netns, 11=reached worker control API on 127.0.0.1, 12=reached sibling abstract socket)"
    );
}

#[cfg(all(target_os = "linux", feature = "hosted-guest"))]
#[tokio::test]
async fn m4_p0_8109_vmm_netns_launcher_binary_fails_closed_on_invalid_fd_and_isolates_netns() {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;

    let bin = env!("CARGO_BIN_EXE_cw-metal-worker");

    // 1. Fail closed when `__metal-vmm-launcher` is invoked without a valid fd.
    let bad_status = std::process::Command::new(bin)
        .arg(codewire_metal_worker::hosted_guest_launcher::VMM_NETNS_LAUNCHER_ARG)
        .arg("not-a-fd")
        .status()
        .expect("run launcher with invalid fd");
    assert!(
        !bad_status.success(),
        "__metal-vmm-launcher must fail closed on invalid control fd"
    );

    // 2. Spawn `__metal-vmm-launcher` inside an isolated netns (matching
    //    `cw-metal-worker`'s pre_exec isolation before privilege drop), verify
    //    its `/proc/<pid>/ns/net` is distinct from the worker's netns while
    //    running, and verify it exits cleanly once the supervisor closes the
    //    control socket.
    let (client_fd, server_fd) = codewire_local_vmm::create_vmm_netns_launcher_socketpair()
        .expect("create launcher socketpair");
    let server_raw_fd = server_fd.as_raw_fd();
    let prepared_netns = codewire_local_vmm::PreparedVmmNetnsIsolation::prepare();

    let mut launcher_cmd = std::process::Command::new(bin);
    launcher_cmd
        .arg(codewire_metal_worker::hosted_guest_launcher::VMM_NETNS_LAUNCHER_ARG)
        .arg(server_raw_fd.to_string())
        .env_clear();
    // SAFETY: pre_exec runs between fork and exec and only enters a fresh
    // netns and clears FD_CLOEXEC on the inherited launcher socket.
    unsafe {
        launcher_cmd.pre_exec(move || {
            prepared_netns.enter_in_pre_exec()?;
            if libc::fcntl(server_raw_fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut launcher_child = match launcher_cmd.spawn() {
        Ok(child) => child,
        Err(err) if matches!(err.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) => {
            eprintln!(
                "skipping live __metal-vmm-launcher netns test: container denies unshare ({err})"
            );
            return;
        }
        Err(err) => panic!("spawn __metal-vmm-launcher: {err}"),
    };
    drop(server_fd);

    let parent_netns = fs::read_link("/proc/self/ns/net").expect("read parent netns");
    let launcher_netns = fs::read_link(format!("/proc/{}/ns/net", launcher_child.id()))
        .expect("read launcher netns");
    assert_ne!(
        launcher_netns, parent_netns,
        "__metal-vmm-launcher must run inside its own isolated netns"
    );
    assert!(
        launcher_child
            .try_wait()
            .expect("launcher try_wait")
            .is_none(),
        "__metal-vmm-launcher must stay alive while client control socket is open"
    );

    drop(client_fd);
    let exit = launcher_child.wait().expect("wait launcher exit");
    assert!(
        exit.success(),
        "__metal-vmm-launcher must exit cleanly when supervisor closes control socket: {exit:?}"
    );
}
