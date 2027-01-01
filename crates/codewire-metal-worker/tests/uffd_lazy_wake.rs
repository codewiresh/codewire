//! Integration tests for Milestone 3 Slice 1: userspace `userfaultfd` (UFFD)
//! lazy memory paging, sparse chunk manifests, SHA-256 verification,
//! single-flight coalescing, and tenant-isolated peer chunk serving (#8109).

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, NodeCapacity, VmResources};
use codewire_metal_worker::uffd::{
    CHUNK_SHA256_HEADER, CachedChunkSource, ChunkDescriptor, ChunkManifest, ChunkSource,
    FaultResolution, InMemoryChunkStore, InMemoryPageResolver, PageResolver, SNAPSHOT_ORG_HEADER,
    UffdPager, UffdPagerStats, probe_uffd_capability, sha256_hex,
};
use codewire_metal_worker::uffd_peer::{DemandFaultResponse, FaultResolutionKind};
use codewire_metal_worker::uid_pool::UidSlot;
use codewire_metal_worker::vmm::{CloudHypervisorArgs, InProcessVmmBackend, VmmLaunchSpec};
use tower::ServiceExt as _;

const CHUNK_SIZE: u32 = 64 * 1024; // 64 KiB page-aligned chunks for fast tests
const TOTAL_CHUNKS: u32 = 256; // 16 MiB virtual guest RAM
const TOTAL_MEM_BYTES: u64 = (CHUNK_SIZE as u64) * (TOTAL_CHUNKS as u64);

fn build_sparse_fixture(
    org_id: &str,
    snapshot_id: &str,
    present_indices: &[u32],
) -> (ChunkManifest, HashMap<u32, Vec<u8>>) {
    let mut descriptors = Vec::with_capacity(present_indices.len());
    let mut chunks = HashMap::with_capacity(present_indices.len());
    for &idx in present_indices {
        let fill = u8::try_from((idx % 251) + 1).expect("fill byte");
        let mut payload = vec![fill; CHUNK_SIZE as usize];
        // Stamp chunk index in first 4 bytes so every chunk is uniquely verifiable.
        payload[0..4].copy_from_slice(&idx.to_le_bytes());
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

fn test_manager(tmp: &Path) -> Arc<MetalVmManager> {
    let cfg = WorkerConfig {
        node_name: "metal-m3-test-01".into(),
        state_root: tmp.join("state"),
        kernel_path: tmp.join("vmlinux"),
        snapshot_root: tmp.join("snapshots"),
        total_vcpus: 64,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: 210_000,
    };
    Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .expect("create MetalVmManager"),
    )
}

#[test]
fn sparse_manifest_validation_enforces_bounds_alignment_and_uniqueness() {
    let (valid, _) = build_sparse_fixture("org-alpha", "snap-valid-1", &[0, 7, 255]);
    valid.validate().expect("valid manifest");
    assert_eq!(valid.total_chunks().expect("total"), 256);
    assert_eq!(valid.present_chunk_count(), 3);
    assert_eq!(valid.zero_chunk_count().expect("zero"), 253);

    // Non-power-of-two chunk size rejected.
    let mut bad_cs = valid.clone();
    bad_cs.chunk_size_bytes = 12_288;
    assert!(bad_cs.validate().is_err());

    // Out-of-range chunk index rejected.
    let mut bad_idx = valid.clone();
    bad_idx.present_chunks.push(ChunkDescriptor {
        chunk_index: 256,
        byte_len: CHUNK_SIZE,
        sha256_hex: sha256_hex(&vec![0u8; CHUNK_SIZE as usize]),
    });
    assert!(bad_idx.validate().is_err());

    // Duplicate chunk index rejected.
    let mut dup = valid.clone();
    dup.present_chunks.push(dup.present_chunks[0].clone());
    assert!(dup.validate().is_err());

    // Unaligned total_memory_bytes rejected.
    let mut bad_mem = valid;
    bad_mem.total_memory_bytes = 4097;
    assert!(bad_mem.validate().is_err());
}

#[tokio::test]
async fn demand_fault_resolves_only_hot_chunks_then_background_streams_rest() {
    let present = [0, 3, 12, 42, 99, 150, 200, 255];
    let (manifest, chunks) = build_sparse_fixture("org-alpha", "snap-sparse-1", &present);
    let store = Arc::new(InMemoryChunkStore::new());
    store
        .register_snapshot(manifest.clone(), chunks.clone())
        .expect("register snapshot");

    let cached = Arc::new(CachedChunkSource::new(store.clone(), 4 * 1024 * 1024));
    let resolver = Arc::new(InMemoryPageResolver::new(
        usize::try_from(TOTAL_MEM_BYTES).expect("mem usize"),
    ));
    let pager = UffdPager::new(manifest, cached, resolver.clone()).expect("create pager");

    // Demand-fault 2 hot present chunks and 2 sparse zero chunks.
    let res_hot_a = pager
        .handle_demand_fault(3 * u64::from(CHUNK_SIZE) + 128)
        .await
        .expect("fault hot chunk 3");
    assert_eq!(
        res_hot_a,
        FaultResolution::CopiedChunk {
            chunk_index: 3,
            byte_len: CHUNK_SIZE as usize,
        }
    );

    let res_hot_b = pager
        .handle_demand_fault(99 * u64::from(CHUNK_SIZE) + 4096)
        .await
        .expect("fault hot chunk 99");
    assert_eq!(
        res_hot_b,
        FaultResolution::CopiedChunk {
            chunk_index: 99,
            byte_len: CHUNK_SIZE as usize,
        }
    );

    let res_zero = pager
        .handle_demand_fault(5 * u64::from(CHUNK_SIZE))
        .await
        .expect("fault zero chunk 5");
    assert_eq!(
        res_zero,
        FaultResolution::ZeroPage {
            chunk_index: 5,
            byte_len: CHUNK_SIZE as usize,
        }
    );

    // Repeat fault on already-resolved chunk is a no-op with zero remote fetches.
    let res_dup = pager
        .handle_demand_fault(3 * u64::from(CHUNK_SIZE) + 8192)
        .await
        .expect("repeat fault chunk 3");
    assert_eq!(res_dup, FaultResolution::AlreadyResolved { chunk_index: 3 });

    let mid = pager.stats();
    assert_eq!(mid.demand_faults, 2);
    assert_eq!(mid.zero_page_faults, 1);
    assert_eq!(mid.remote_fetches, 2);
    assert_eq!(mid.remote_bytes_fetched, 2 * u64::from(CHUNK_SIZE));
    assert_eq!(resolver.copy_ops(), 2);
    assert_eq!(resolver.zero_ops(), 1);
    assert!(!mid.background_complete);

    // Verify guest RAM matches expected chunk bytes.
    let got_chunk_3 = resolver
        .read_slice(3 * CHUNK_SIZE as usize, CHUNK_SIZE as usize)
        .expect("read chunk 3");
    assert_eq!(got_chunk_3, chunks[&3]);

    // Now run background prefetch to stream the remaining 6 present chunks.
    let final_stats = pager
        .run_background_prefetch()
        .await
        .expect("background prefetch");
    assert!(final_stats.background_complete);
    assert_eq!(final_stats.demand_faults, 2);
    assert_eq!(final_stats.prefetch_chunks, 6);
    assert_eq!(final_stats.remote_fetches, present.len() as u64);
    assert_eq!(final_stats.integrity_failures, 0);
    assert_eq!(store.fetch_count(), present.len() as u64);

    // Every present chunk is now intact in guest RAM.
    for &idx in &present {
        let got = resolver
            .read_slice((idx as usize) * (CHUNK_SIZE as usize), CHUNK_SIZE as usize)
            .expect("read present chunk");
        assert_eq!(got, chunks[&idx]);
    }
}

struct SlowChunkSource {
    inner: Arc<InMemoryChunkStore>,
    upstream_calls: AtomicU64,
}

#[async_trait]
impl ChunkSource for SlowChunkSource {
    async fn fetch_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<Vec<u8>, WorkerError> {
        self.upstream_calls.fetch_add(1, Ordering::AcqRel);
        tokio::time::sleep(Duration::from_millis(25)).await;
        self.inner
            .fetch_chunk(organization_id, snapshot_id, chunk_index)
            .await
    }
}

#[tokio::test]
async fn concurrent_faults_coalesce_single_flight_and_populate_read_through_cache() {
    let (manifest, chunks) = build_sparse_fixture("org-alpha", "snap-coalesce-1", &[4]);
    let store = Arc::new(InMemoryChunkStore::new());
    store
        .register_snapshot(manifest.clone(), chunks.clone())
        .expect("register");
    let slow = Arc::new(SlowChunkSource {
        inner: store,
        upstream_calls: AtomicU64::new(0),
    });
    let cached = Arc::new(CachedChunkSource::new(slow.clone(), 2 * 1024 * 1024));
    let desc = manifest.descriptor(4).expect("desc 4").clone();

    let mut handles = Vec::new();
    for _ in 0..8 {
        let c = Arc::clone(&cached);
        let d = desc.clone();
        handles.push(tokio::spawn(async move {
            c.fetch_verified("org-alpha", "snap-coalesce-1", &d).await
        }));
    }
    for h in handles {
        let bytes = h.await.expect("join").expect("fetch_verified");
        assert_eq!(*bytes, chunks[&4]);
    }

    assert_eq!(slow.upstream_calls.load(Ordering::Acquire), 1);
    assert_eq!(cached.remote_fetches(), 1);
    assert_eq!(cached.coalesced_waiters(), 7);
    assert!(cached.cache_hits() >= 7);
}

struct CorruptChunkSource {
    payload: Vec<u8>,
}

#[async_trait]
impl ChunkSource for CorruptChunkSource {
    async fn fetch_chunk(
        &self,
        _organization_id: &str,
        _snapshot_id: &str,
        _chunk_index: u32,
    ) -> Result<Vec<u8>, WorkerError> {
        Ok(self.payload.clone())
    }
}

#[tokio::test]
async fn tampered_chunk_fails_sha256_and_never_touches_guest_memory() {
    let (manifest, chunks) = build_sparse_fixture("org-alpha", "snap-corrupt-1", &[1]);
    let mut tampered = chunks[&1].clone();
    tampered[0] ^= 0xFF;

    let cached = Arc::new(CachedChunkSource::new(
        Arc::new(CorruptChunkSource { payload: tampered }),
        1024 * 1024,
    ));
    let resolver = Arc::new(InMemoryPageResolver::new(
        usize::try_from(TOTAL_MEM_BYTES).expect("mem usize"),
    ));
    let pager = UffdPager::new(manifest, cached, resolver.clone()).expect("pager");

    let err = pager
        .handle_demand_fault(u64::from(CHUNK_SIZE))
        .await
        .expect_err("corrupt chunk must be rejected");
    assert!(matches!(err, WorkerError::Uffd(_)));
    assert_eq!(pager.stats().integrity_failures, 1);
    assert_eq!(resolver.copy_ops(), 0);
    // Guest memory remains untouched zeros.
    let slice = resolver
        .read_slice(CHUNK_SIZE as usize, 64)
        .expect("read slice");
    assert!(slice.iter().all(|&b| b == 0));
}

#[tokio::test]
async fn worker_http_peer_chunk_api_enforces_auth_and_tenant_isolation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let manager = test_manager(tmp.path());
    let (manifest, chunks) = build_sparse_fixture("org-tenant-a", "snap-peer-1", &[0, 9]);
    manager
        .register_snapshot_chunks(manifest.clone(), chunks.clone())
        .expect("register snapshot");

    let token = "test-metal-worker-token";
    let app = build_router(ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new(token.into()),
    });

    // 1. Unauthenticated request -> 401.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/snapshots/snap-peer-1/manifest")
                .header(SNAPSHOT_ORG_HEADER, "org-tenant-a")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Missing org header -> 400.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/snapshots/snap-peer-1/manifest")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 3. Cross-tenant access -> 403 Forbidden (both manifest and chunk).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/snapshots/snap-peer-1/manifest")
                .header("authorization", format!("Bearer {token}"))
                .header(SNAPSHOT_ORG_HEADER, "org-tenant-b")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/snapshots/snap-peer-1/chunks/9")
                .header("authorization", format!("Bearer {token}"))
                .header(SNAPSHOT_ORG_HEADER, "org-tenant-b")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 4. Same-tenant manifest fetch -> 200 OK with exact manifest.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/snapshots/snap-peer-1/manifest")
                .header("authorization", format!("Bearer {token}"))
                .header(SNAPSHOT_ORG_HEADER, "org-tenant-a")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let decoded: ChunkManifest = serde_json::from_slice(&body).expect("decode manifest");
    assert_eq!(decoded, manifest);

    // 5. Same-tenant chunk fetch -> 200 OK with exact bytes + SHA-256 header.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/snapshots/snap-peer-1/chunks/9")
                .header("authorization", format!("Bearer {token}"))
                .header(SNAPSHOT_ORG_HEADER, "org-tenant-a")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let header_sha = resp
        .headers()
        .get(CHUNK_SHA256_HEADER)
        .and_then(|v| v.to_str().ok())
        .expect("sha header")
        .to_owned();
    let chunk_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("chunk body");
    assert_eq!(chunk_bytes.as_ref(), chunks[&9].as_slice());
    assert_eq!(header_sha, sha256_hex(&chunk_bytes));

    // 6. Capacity endpoint exposes `uffd_available` alongside `pagemap_verified`.
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/v1/capacity")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let cap_bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .expect("cap body");
    let cap: NodeCapacity = serde_json::from_slice(&cap_bytes).expect("decode capacity");
    assert!(cap.shared_memory_disabled);
    assert!(!cap.custom_kernel_modules);
    assert_eq!(cap.uffd_available, probe_uffd_capability().supported);
}

#[tokio::test]
async fn uffd_lazy_wake_launch_mode_enforces_vmm_guardrails() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let manager = test_manager(tmp.path());

    let spec = VmmLaunchSpec {
        vm_id: "sandbox-uffd-1".into(),
        vm_state_dir: tmp.path().join("state/vms/sandbox-uffd-1"),
        uid_slot: UidSlot {
            slot_index: 0,
            uid: 210_000,
            gid: 210_000,
        },
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode: LaunchMode::UffdLazyWake {
            snapshot_id: "snap-lazy-1".into(),
            peer_worker_url: Some("https://metal-01.internal:9443".into()),
            r2_source: None,
        },
        kernel_path: tmp.path().join("vmlinux"),
        disk_path: tmp.path().join("disk.raw"),
        snapshot_dir: Some(tmp.path().join("snapshots/snap-lazy-1")),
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
    let built =
        CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), &spec).expect("args");
    assert!(built.args.iter().any(|a| a == "--seccomp"));
    assert!(built.args.iter().any(|a| a == "--landlock"));
    assert!(!built.args.iter().any(|a| a.contains("shared=on")));
    assert!(!built.args.iter().any(|a| a == "--restore"));
    assert!(built.args.iter().any(|a| a == "--api-socket"));

    let (manifest, chunks) = build_sparse_fixture("org-alpha", "snap-lazy-1", &[0, 4]);
    manager
        .register_snapshot_chunks(manifest, chunks)
        .expect("register local snapshot");

    let rec = manager
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-uffd-1".into(),
            environment_id: "env-uffd-1".into(),
            organization_id: "org-alpha".into(),
            claim_uid: "claim-uffd-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::UffdLazyWake {
                snapshot_id: "snap-lazy-1".into(),
                peer_worker_url: None,
                r2_source: None,
            },
            daemon_token: "daemon-tok-uffd-1".into(),
            egress_token: "egress-tok-uffd-1".into(),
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
        })
        .await
        .expect("create UFFD lazy wake VM");
    assert!(rec.shared_memory_disabled);
    let stats = manager
        .vm_uffd_stats("sandbox-uffd-1")
        .expect("active UFFD stats");
    assert_eq!(stats.snapshot_id, "snap-lazy-1");
    assert_eq!(stats.present_chunks, 2);
}

#[tokio::test]
async fn cross_node_http_peer_uffd_wake_fetches_verified_chunks_and_enforces_tenant_isolation() {
    let token = "peer-uffd-test-token";
    let tmp_a = tempfile::tempdir().expect("tempdir a");
    let tmp_b = tempfile::tempdir().expect("tempdir b");

    let source_mgr = test_manager(tmp_a.path());
    let present = [0, 5, 42, 200];
    let (manifest, chunks) = build_sparse_fixture("org-alpha", "snap-cross-node-1", &present);
    source_mgr
        .register_snapshot_chunks(manifest, chunks.clone())
        .expect("register snapshot on source worker");

    let source_app = build_router(ServerState {
        manager: Arc::clone(&source_mgr),
        auth_token: Arc::new(token.to_owned()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind source peer");
    let source_addr = listener.local_addr().expect("source addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, source_app).await;
    });
    let peer_url = format!("http://{source_addr}");

    let target_cfg = WorkerConfig {
        node_name: "metal-m3-target-02".into(),
        state_root: tmp_b.path().join("state"),
        kernel_path: tmp_b.path().join("vmlinux"),
        snapshot_root: tmp_b.path().join("snapshots"),
        total_vcpus: 64,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: 220_000,
    };
    let target_mgr = Arc::new(
        MetalVmManager::new(
            target_cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .expect("create target manager")
        .with_peer_auth_token(token),
    );

    // 1. Cross-tenant wake attempt must fail closed with EpochFencingViolation (HTTP 403).
    let cross_tenant_err = target_mgr
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-cross-tenant".into(),
            environment_id: "env-cross-tenant".into(),
            organization_id: "org-beta".into(),
            claim_uid: "claim-beta".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::UffdLazyWake {
                snapshot_id: "snap-cross-node-1".into(),
                peer_worker_url: Some(peer_url.clone()),
                r2_source: None,
            },
            daemon_token: "d-beta".into(),
            egress_token: "e-beta".into(),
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
        })
        .await
        .expect_err("cross-tenant peer wake must be refused");
    assert!(
        matches!(cross_tenant_err, WorkerError::EpochFencingViolation(_)),
        "expected EpochFencingViolation, got {cross_tenant_err:?}"
    );
    assert_eq!(target_mgr.capacity().active_vms, 0);

    // 2. Same-tenant cross-node wake succeeds and starts background prefetch.
    let rec = target_mgr
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-cross-ok".into(),
            environment_id: "env-cross-ok".into(),
            organization_id: "org-alpha".into(),
            claim_uid: "claim-alpha".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::UffdLazyWake {
                snapshot_id: "snap-cross-node-1".into(),
                peer_worker_url: Some(peer_url),
                r2_source: None,
            },
            daemon_token: "d-alpha".into(),
            egress_token: "e-alpha".into(),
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
        })
        .await
        .expect("same-tenant cross-node UFFD wake");
    assert_eq!(rec.vm_id, "sandbox-cross-ok");

    // 3. Exercise HTTP fault endpoint on a sparse zero chunk (zero network I/O).
    let target_app = build_router(ServerState {
        manager: Arc::clone(&target_mgr),
        auth_token: Arc::new(token.to_owned()),
    });
    let fault_resp = target_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/vms/sandbox-cross-ok/uffd/fault")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "guest_offset": 7 * u64::from(CHUNK_SIZE) }).to_string(),
                ))
                .expect("fault req"),
        )
        .await
        .expect("fault resp");
    assert_eq!(fault_resp.status(), StatusCode::OK);
    let fault_bytes = axum::body::to_bytes(fault_resp.into_body(), 64 * 1024)
        .await
        .expect("fault body");
    let fault: DemandFaultResponse = serde_json::from_slice(&fault_bytes).expect("decode fault");
    assert_eq!(
        fault.resolution,
        FaultResolutionKind::ZeroPage {
            chunk_index: 7,
            byte_len: CHUNK_SIZE as usize,
        }
    );

    // 4. Wait for background streaming prefetch to complete via GET /v1/vms/{id}/uffd/stats.
    let mut final_stats: Option<UffdPagerStats> = None;
    for _ in 0..100 {
        let stats_resp = target_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/vms/sandbox-cross-ok/uffd/stats")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("stats req"),
            )
            .await
            .expect("stats resp");
        assert_eq!(stats_resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(stats_resp.into_body(), 64 * 1024)
            .await
            .expect("stats body");
        let stats: UffdPagerStats = serde_json::from_slice(&body).expect("decode stats");
        if stats.background_complete {
            final_stats = Some(stats);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let stats = final_stats.expect("background prefetch completed within timeout");
    assert_eq!(stats.present_chunks, present.len());
    assert_eq!(stats.remote_fetches, present.len() as u64);
    assert_eq!(stats.integrity_failures, 0);
    assert_eq!(source_mgr.chunk_store().fetch_count(), present.len() as u64);

    // 5. Every present chunk matches source bytes exactly; sparse chunks remain zero.
    for &idx in &present {
        let off = (idx as usize) * (CHUNK_SIZE as usize);
        let got = target_mgr
            .read_vm_uffd_slice("sandbox-cross-ok", off, CHUNK_SIZE as usize)
            .expect("read slice")
            .expect("in bounds");
        assert_eq!(got, chunks[&idx]);
    }
    let sparse_chunk = target_mgr
        .read_vm_uffd_slice(
            "sandbox-cross-ok",
            7 * (CHUNK_SIZE as usize),
            CHUNK_SIZE as usize,
        )
        .expect("read sparse slice")
        .expect("in bounds");
    assert!(sparse_chunk.iter().all(|&b| b == 0));

    // 6. Stopping the VM cancels and removes its active UFFD session.
    target_mgr.stop_vm("sandbox-cross-ok").await.expect("stop");
    assert!(matches!(
        target_mgr.vm_uffd_stats("sandbox-cross-ok"),
        Err(WorkerError::NotFound(_))
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_kernel_uffd_probe_and_real_ioctl_roundtrip_when_permitted() {
    use codewire_metal_worker::uffd::HOST_PAGE_SIZE;
    use codewire_metal_worker::uffd::linux_uffd::LinuxUffdSession;

    let cap = probe_uffd_capability();
    assert!(!cap.reason.is_empty());
    if !cap.supported {
        // Host has `vm.unprivileged_userfaultfd=0`; graceful probe verified.
        return;
    }

    let len = 2 * HOST_PAGE_SIZE;
    // SAFETY: Standard anonymous private mapping of 2 pages for kernel UFFD test.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(ptr, libc::MAP_FAILED, "mmap failed");

    // SAFETY: `ptr` is a valid page-aligned anonymous mapping of `len` bytes
    // that outlives `session`.
    let session =
        unsafe { LinuxUffdSession::register_region(ptr as usize, len) }.expect("register_region");

    let page0 = vec![0x5Au8; HOST_PAGE_SIZE];
    session.copy_chunk(0, &page0).expect("UFFDIO_COPY page 0");
    session
        .zero_chunk(HOST_PAGE_SIZE as u64, HOST_PAGE_SIZE)
        .expect("UFFDIO_ZEROPAGE page 1");

    // SAFETY: Both pages were populated via UFFDIO_COPY / UFFDIO_ZEROPAGE above.
    let mapped = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    assert_eq!(&mapped[..HOST_PAGE_SIZE], page0.as_slice());
    assert!(mapped[HOST_PAGE_SIZE..].iter().all(|&b| b == 0));

    drop(session);
    // SAFETY: `ptr` was returned by `mmap` with length `len`.
    let rc = unsafe { libc::munmap(ptr, len) };
    assert_eq!(rc, 0, "munmap failed");
}
