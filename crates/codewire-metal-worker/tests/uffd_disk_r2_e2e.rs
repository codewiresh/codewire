//! End-to-end integration tests for Milestone 3 Track 3 (#8109):
//! - Automatic disk-backed sparse snapshot indexing (`SEEK_DATA`/`SEEK_HOLE` +
//!   sealed `uffd-manifest.json` + `pread` serving) on `snapshot_vm`, with
//!   cleanup on `delete_snapshot`.
//! - Cross-node peer UFFD lazy wake layered over bounded local `NvmeChunkCache`
//!   read-through caching.
//! - Streaming AEAD R2 snapshot upload (`POST /v1/snapshots/{id}/upload-r2`,
//!   `HttpR2ObjectStore::put_object`) and cold R2 AEAD UFFD lazy wake.
//! - `UffdBridge` wiring inside `ActiveUffdSession` (real kernel UFFD or
//!   explicit `UffdFallbackPolicy`).

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::get;
use axum::{Router, routing::put};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::nvme_cache::NvmeChunkCache;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, SnapshotVmRequest, VmResources};
use codewire_metal_worker::uffd::{SNAPSHOT_ORG_HEADER, probe_uffd_capability};
use codewire_metal_worker::uffd_bridge::{UffdBridgeMode, UffdFallbackPolicy};
use codewire_metal_worker::uffd_r2::{
    HttpR2ObjectStore, R2ObjectStore, R2WakeSource, UploadSnapshotR2Request,
    UploadSnapshotR2Response, encode_r2_dek_hex, generate_r2_dek,
};
use codewire_metal_worker::uffd_snapshot::UFFD_MANIFEST_FILENAME;
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;
use tokio::net::TcpListener;
use tower::ServiceExt as _;

fn worker_config(node: &str, tmp: &Path) -> WorkerConfig {
    WorkerConfig {
        node_name: node.to_owned(),
        state_root: tmp.join("state"),
        kernel_path: tmp.join("vmlinux"),
        snapshot_root: tmp.join("snapshots"),
        total_vcpus: 64,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: DEFAULT_UID_BASE,
    }
}

fn new_manager(node: &str, tmp: &Path) -> MetalVmManager {
    MetalVmManager::new(
        worker_config(node, tmp),
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(InProcessVmmBackend::default()),
    )
    .expect("create MetalVmManager")
}

fn cold_boot_request(vm_id: &str, org_id: &str) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: org_id.to_owned(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 256,
            disk_gib: 10,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: format!("daemon-{vm_id}"),
        egress_token: format!("egress-{vm_id}"),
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
    }
}

#[derive(Clone)]
struct MockR2GatewayState {
    expected_token: String,
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    put_calls: Arc<AtomicU32>,
    get_calls: Arc<AtomicU32>,
}

async fn spawn_mock_r2_gateway(
    expected_token: &str,
) -> (String, MockR2GatewayState, tokio::task::JoinHandle<()>) {
    let state = MockR2GatewayState {
        expected_token: expected_token.to_owned(),
        objects: Arc::new(Mutex::new(HashMap::new())),
        put_calls: Arc::new(AtomicU32::new(0)),
        get_calls: Arc::new(AtomicU32::new(0)),
    };

    let router = Router::new()
        .route(
            "/r2/{*key}",
            put(
                |State(st): State<MockR2GatewayState>,
                 headers: HeaderMap,
                 AxumPath(key): AxumPath<String>,
                 body: Bytes| async move {
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok());
                    if auth != Some(&format!("Bearer {}", st.expected_token)) {
                        return StatusCode::UNAUTHORIZED;
                    }
                    st.put_calls.fetch_add(1, Ordering::AcqRel);
                    st.objects
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(key, body.to_vec());
                    StatusCode::OK
                },
            )
            .get(
                |State(st): State<MockR2GatewayState>,
                 headers: HeaderMap,
                 AxumPath(key): AxumPath<String>| async move {
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok());
                    if auth != Some(&format!("Bearer {}", st.expected_token)) {
                        return (StatusCode::UNAUTHORIZED, Vec::new());
                    }
                    st.get_calls.fetch_add(1, Ordering::AcqRel);
                    let guard = st.objects.lock().unwrap_or_else(PoisonError::into_inner);
                    match guard.get(&key) {
                        Some(bytes) => (StatusCode::OK, bytes.clone()),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                },
            ),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock R2 gateway");
    let addr = listener.local_addr().expect("r2 local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}/r2"), state, handle)
}

#[tokio::test]
async fn snapshot_vm_indexes_sparse_memory_for_cross_node_peer_uffd_wake_and_nvme_cache() {
    let token = "peer-disk-snapshot-token";
    let tmp_a = tempfile::tempdir().expect("tmp_a");
    let tmp_b = tempfile::tempdir().expect("tmp_b");

    let source_mgr = Arc::new(new_manager("metal-a", tmp_a.path()));
    source_mgr
        .create_vm(cold_boot_request("vm-src-1", "org-alpha"))
        .await
        .expect("create source vm");
    source_mgr
        .suspend_vm("vm-src-1")
        .await
        .expect("suspend source vm");

    let snap_resp = source_mgr
        .snapshot_vm(
            "vm-src-1",
            SnapshotVmRequest {
                snapshot_id: "snap-disk-1".into(),
            },
        )
        .await
        .expect("snapshot vm");
    assert!(snap_resp.sparse);
    // MockVmmBackend writes a 256 MiB sparse memory-ranges file with 4 KiB
    // populated at offset 0 -> exactly 1 present 1 MiB chunk.
    assert_eq!(snap_resp.uffd_present_chunks, Some(1));
    assert!(
        tmp_a
            .path()
            .join("snapshots/snap-disk-1")
            .join(UFFD_MANIFEST_FILENAME)
            .is_file()
    );

    // Cross-tenant manifest read on disk-backed snapshot fails closed.
    let cross_err = source_mgr
        .get_snapshot_manifest("org-beta", "snap-disk-1")
        .expect_err("cross-tenant manifest must fail");
    assert!(matches!(cross_err, WorkerError::EpochFencingViolation(_)));

    // Serve worker-a HTTP API so worker-b can demand-page over HTTP + NVMe cache.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind worker-a");
    let peer_url = format!("http://{}", listener.local_addr().expect("addr"));
    let router_a = build_router(ServerState {
        manager: Arc::clone(&source_mgr),
        auth_token: Arc::new(token.to_owned()),
    });
    let server_a = tokio::spawn(async move {
        let _ = axum::serve(listener, router_a).await;
    });

    let nvme_cache = Arc::new(
        NvmeChunkCache::new(tmp_b.path().join("nvme-cache"), 16 * 1024 * 1024)
            .expect("create NVMe cache"),
    );
    let target_mgr = Arc::new(
        new_manager("metal-b", tmp_b.path())
            .with_peer_auth_token(token)
            .with_nvme_cache(Arc::clone(&nvme_cache)),
    );

    // Wake VM 1 on worker-b from worker-a's disk-backed sparse snapshot.
    target_mgr
        .create_vm(CreateVmRequest {
            vm_id: "vm-dst-1".into(),
            environment_id: "env-dst-1".into(),
            organization_id: "org-alpha".into(),
            claim_uid: "claim-dst-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 256,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::UffdLazyWake {
                snapshot_id: "snap-disk-1".into(),
                peer_worker_url: Some(peer_url.clone()),
                r2_source: None,
            },
            daemon_token: "d-dst-1".into(),
            egress_token: "e-dst-1".into(),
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
        .expect("wake vm-dst-1 from peer disk snapshot");

    // Demand-fault offset 0 and verify the exact bytes from MockVmmBackend's
    // sparse `memory-ranges` file ([0xA5; 4096] followed by zeros).
    let _fault = target_mgr
        .handle_vm_uffd_fault("vm-dst-1", 0)
        .await
        .expect("demand fault offset 0");
    let first_page = target_mgr
        .read_vm_uffd_slice("vm-dst-1", 0, 4096)
        .expect("read slice")
        .expect("bytes");
    assert_eq!(first_page, vec![0xA5_u8; 4096]);
    let second_page = target_mgr
        .read_vm_uffd_slice("vm-dst-1", 4096, 4096)
        .expect("read second page")
        .expect("bytes");
    assert_eq!(second_page, vec![0_u8; 4096]);

    // Verify bridge mode matches host kernel capability.
    let expected_mode = if probe_uffd_capability().supported {
        UffdBridgeMode::KernelUffd
    } else {
        UffdBridgeMode::InMemoryFallback
    };
    assert_eq!(
        target_mgr
            .vm_uffd_bridge_mode("vm-dst-1")
            .expect("bridge mode"),
        expected_mode
    );

    // Local NVMe cache should have cached chunk 0 on miss.
    nvme_cache.flush_pending_writes();
    let cache_after_first = target_mgr.nvme_cache_stats().expect("nvme stats");
    assert!(cache_after_first.writes >= 1);
    let peer_fetches_after_first = source_mgr.disk_snapshots().fetch_count();
    assert_eq!(peer_fetches_after_first, 1);

    // Wake VM 2 on worker-b for the same snapshot -> hits the host-wide shared
    // UFFD RAM cache with zero additional peer chunk fetches or NVMe reads.
    target_mgr
        .create_vm(CreateVmRequest {
            vm_id: "vm-dst-2".into(),
            environment_id: "env-dst-2".into(),
            organization_id: "org-alpha".into(),
            claim_uid: "claim-dst-2".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 256,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::UffdLazyWake {
                snapshot_id: "snap-disk-1".into(),
                peer_worker_url: Some(peer_url.clone()),
                r2_source: None,
            },
            daemon_token: "d-dst-2".into(),
            egress_token: "e-dst-2".into(),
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
        .expect("wake vm-dst-2");
    let _fault2 = target_mgr
        .handle_vm_uffd_fault("vm-dst-2", 0)
        .await
        .expect("demand fault vm-dst-2");
    assert_eq!(
        source_mgr.disk_snapshots().fetch_count(),
        peer_fetches_after_first,
        "second VM wake must serve chunk 0 from shared host RAM cache without hitting peer"
    );

    // Evict the host RAM cache and wake VM 3 -> falls through to the local NVMe
    // read-through cache with zero additional peer chunk fetches!
    target_mgr.clear_uffd_ram_cache();
    target_mgr
        .create_vm(CreateVmRequest {
            vm_id: "vm-dst-3".into(),
            environment_id: "env-dst-3".into(),
            organization_id: "org-alpha".into(),
            claim_uid: "claim-dst-3".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 256,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::UffdLazyWake {
                snapshot_id: "snap-disk-1".into(),
                peer_worker_url: Some(peer_url),
                r2_source: None,
            },
            daemon_token: "d-dst-3".into(),
            egress_token: "e-dst-3".into(),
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
        .expect("wake vm-dst-3");
    let _fault3 = target_mgr
        .handle_vm_uffd_fault("vm-dst-3", 0)
        .await
        .expect("demand fault vm-dst-3");
    let cache_after_evict = target_mgr.nvme_cache_stats().expect("nvme stats");
    assert!(cache_after_evict.hits >= 1);
    assert_eq!(
        source_mgr.disk_snapshots().fetch_count(),
        peer_fetches_after_first,
        "third VM wake after RAM cache eviction must serve chunk 0 from local NVMe cache without hitting peer"
    );

    // Delete snapshot on worker-a and verify disk index is cleaned up.
    source_mgr
        .delete_snapshot("snap-disk-1")
        .expect("delete snapshot");
    assert!(matches!(
        source_mgr.get_snapshot_manifest("org-alpha", "snap-disk-1"),
        Err(WorkerError::NotFound(_))
    ));

    target_mgr.destroy_vm("vm-dst-1").await.expect("destroy 1");
    target_mgr.destroy_vm("vm-dst-2").await.expect("destroy 2");
    target_mgr.destroy_vm("vm-dst-3").await.expect("destroy 3");
    server_a.abort();
}

#[tokio::test]
async fn snapshot_r2_aead_upload_and_cold_wake_with_nvme_read_through() {
    let worker_token = "worker-api-token";
    let r2_token = "r2-gateway-token";
    let tmp_a = tempfile::tempdir().expect("tmp_a");
    let tmp_b = tempfile::tempdir().expect("tmp_b");

    let (r2_url, r2_state, r2_server) = spawn_mock_r2_gateway(r2_token).await;

    let source_mgr = Arc::new(new_manager("metal-a", tmp_a.path()).with_r2_auth_token(r2_token));
    source_mgr
        .create_vm(cold_boot_request("vm-r2-src", "org-alpha"))
        .await
        .expect("create vm");
    source_mgr
        .suspend_vm("vm-r2-src")
        .await
        .expect("suspend vm");
    source_mgr
        .snapshot_vm(
            "vm-r2-src",
            SnapshotVmRequest {
                snapshot_id: "snap-r2-e2e".into(),
            },
        )
        .await
        .expect("snapshot vm");

    let dek = generate_r2_dek();
    let dek_hex = encode_r2_dek_hex(&dek);
    let upload_req = UploadSnapshotR2Request {
        r2_gateway_url: r2_url.clone(),
        key_prefix: "ram-chunks".into(),
        dek_hex: dek_hex.to_string(),
    };
    assert!(format!("{upload_req:?}").contains("[REDACTED]"));

    let router_a = build_router(ServerState {
        manager: Arc::clone(&source_mgr),
        auth_token: Arc::new(worker_token.to_owned()),
    });

    // 1. Cross-tenant R2 upload must be refused with 403 Forbidden.
    let cross_resp = router_a
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/snapshots/snap-r2-e2e/upload-r2")
                .header("authorization", format!("Bearer {worker_token}"))
                .header(SNAPSHOT_ORG_HEADER, "org-beta")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&upload_req).expect("encode upload req"),
                ))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(cross_resp.status(), StatusCode::FORBIDDEN);

    // 2. Same-tenant R2 upload seals and uploads the sparse chunk over HTTP PUT.
    let ok_resp = router_a
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/snapshots/snap-r2-e2e/upload-r2")
                .header("authorization", format!("Bearer {worker_token}"))
                .header(SNAPSHOT_ORG_HEADER, "org-alpha")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&upload_req).expect("encode upload req"),
                ))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(ok_resp.into_body(), 1024 * 1024)
        .await
        .expect("read body");
    let receipt: UploadSnapshotR2Response =
        serde_json::from_slice(&body).expect("decode upload receipt");
    assert_eq!(receipt.uploaded_chunks, 1);
    assert_eq!(r2_state.put_calls.load(Ordering::Acquire), 1);

    // Verify stored R2 object is encrypted (does not contain plaintext pattern).
    {
        let objects = r2_state
            .objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let sealed = objects
            .get("ram-chunks/org-alpha/snap-r2-e2e/chunks/00000000.cwe")
            .expect("sealed chunk object stored in R2");
        assert!(!sealed.windows(64).any(|w| w == [0xA5_u8; 64]));
    }

    // 3. Cold R2 wake on worker-b (with NVMe cache, no peer worker).
    let nvme_cache = Arc::new(
        NvmeChunkCache::new(tmp_b.path().join("nvme-cache"), 16 * 1024 * 1024).expect("nvme cache"),
    );
    let target_mgr = Arc::new(
        new_manager("metal-b", tmp_b.path())
            .with_r2_auth_token(r2_token)
            .with_nvme_cache(Arc::clone(&nvme_cache)),
    );

    let r2_source = R2WakeSource {
        r2_gateway_url: r2_url,
        key_prefix: "ram-chunks".into(),
        manifest: receipt.manifest.clone(),
        dek_hex: dek_hex.to_string(),
    };
    assert!(format!("{r2_source:?}").contains("[REDACTED]"));

    // Cross-tenant cold R2 wake attempt fails closed before booting VMM.
    let cross_wake = target_mgr
        .create_vm(CreateVmRequest {
            vm_id: "vm-r2-cross".into(),
            environment_id: "env-r2-cross".into(),
            organization_id: "org-beta".into(),
            claim_uid: "claim-r2-cross".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 256,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::UffdLazyWake {
                snapshot_id: "snap-r2-e2e".into(),
                peer_worker_url: None,
                r2_source: Some(Box::new(r2_source.clone())),
            },
            daemon_token: "d-cross".into(),
            egress_token: "e-cross".into(),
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
        .expect_err("cross-tenant R2 wake must fail");
    assert!(matches!(cross_wake, WorkerError::EpochFencingViolation(_)));
    assert_eq!(target_mgr.capacity().active_vms, 0);

    // Same-tenant cold R2 wake decrypts, verifies SHA-256 + AEAD, and populates NVMe cache.
    target_mgr
        .create_vm(CreateVmRequest {
            vm_id: "vm-r2-cold".into(),
            environment_id: "env-r2-cold".into(),
            organization_id: "org-alpha".into(),
            claim_uid: "claim-r2-cold".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 256,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::UffdLazyWake {
                snapshot_id: "snap-r2-e2e".into(),
                peer_worker_url: None,
                r2_source: Some(Box::new(r2_source)),
            },
            daemon_token: "d-cold".into(),
            egress_token: "e-cold".into(),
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
        .expect("cold R2 wake");

    let _fault = target_mgr
        .handle_vm_uffd_fault("vm-r2-cold", 0)
        .await
        .expect("cold R2 demand fault");
    let first_page = target_mgr
        .read_vm_uffd_slice("vm-r2-cold", 0, 4096)
        .expect("read slice")
        .expect("bytes");
    assert_eq!(first_page, vec![0xA5_u8; 4096]);
    assert!(r2_state.get_calls.load(Ordering::Acquire) >= 1);
    nvme_cache.flush_pending_writes();
    assert!(target_mgr.nvme_cache_stats().expect("nvme stats").writes >= 1);

    target_mgr
        .destroy_vm("vm-r2-cold")
        .await
        .expect("destroy cold vm");
    r2_server.abort();
}

#[tokio::test]
async fn http_r2_object_store_put_retries_transient_503_and_rejects_403() {
    let attempts = Arc::new(AtomicU32::new(0));
    let attempts_clone = Arc::clone(&attempts);
    let router = Router::new()
        .route(
            "/r2/retry-key",
            put(move |_body: Bytes| {
                let c = Arc::clone(&attempts_clone);
                async move {
                    if c.fetch_add(1, Ordering::AcqRel) == 0 {
                        StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        StatusCode::OK
                    }
                }
            }),
        )
        .route("/r2/forbidden-key", put(|| async { StatusCode::FORBIDDEN }))
        .route("/r2/health", get(|| async { StatusCode::OK }));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind retry server");
    let url = format!("http://{}/r2", listener.local_addr().expect("addr"));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let store = HttpR2ObjectStore::new(&url, None, Duration::from_secs(5))
        .expect("create store")
        .with_retry_policy(3, Duration::from_millis(5));

    store
        .put_object("retry-key", b"ciphertext".to_vec())
        .await
        .expect("PUT should succeed on second attempt");
    assert_eq!(attempts.load(Ordering::Acquire), 2);

    let err = store
        .put_object("forbidden-key", b"ciphertext".to_vec())
        .await
        .expect_err("403 must fail closed");
    assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

    server.abort();
}

#[tokio::test]
async fn manager_uffd_fallback_policy_fail_closed_behavior() {
    let tmp = tempfile::tempdir().expect("tmp");
    let mgr = Arc::new(
        new_manager("metal-fc", tmp.path())
            .with_uffd_fallback_policy(UffdFallbackPolicy::FailClosed),
    );
    mgr.create_vm(cold_boot_request("vm-fc-src", "org-alpha"))
        .await
        .expect("create");
    mgr.suspend_vm("vm-fc-src").await.expect("suspend");
    mgr.snapshot_vm(
        "vm-fc-src",
        SnapshotVmRequest {
            snapshot_id: "snap-fc".into(),
        },
    )
    .await
    .expect("snapshot");

    let res = mgr
        .create_vm(CreateVmRequest {
            vm_id: "vm-fc-wake".into(),
            environment_id: "env-fc-wake".into(),
            organization_id: "org-alpha".into(),
            claim_uid: "claim-fc-wake".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 256,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::UffdLazyWake {
                snapshot_id: "snap-fc".into(),
                peer_worker_url: None,
                r2_source: None,
            },
            daemon_token: "d-fc".into(),
            egress_token: "e-fc".into(),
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
        .await;

    if probe_uffd_capability().supported {
        res.expect("kernel UFFD available -> FailClosed wake succeeds");
        assert_eq!(
            mgr.vm_uffd_bridge_mode("vm-fc-wake").expect("mode"),
            UffdBridgeMode::KernelUffd
        );
        mgr.destroy_vm("vm-fc-wake").await.expect("destroy");
    } else {
        let err = res.expect_err("kernel UFFD unavailable -> FailClosed must refuse");
        assert!(matches!(err, WorkerError::Uffd(_)));
        assert_eq!(mgr.capacity().active_vms, 1); // only vm-fc-src remains
    }
}
