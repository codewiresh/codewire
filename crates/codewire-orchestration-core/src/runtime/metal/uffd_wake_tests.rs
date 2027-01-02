//! Unit and regression tests for `CW_METAL_R2_GATEWAY_URL`,
//! `MetalDriver::upload_snapshot_to_r2` (`POST /v1/snapshots/{id}/upload-r2`),
//! and `MetalDriver::uffd_lazy_wake_vm` fail-closed gating (#8538, #8539, #8540).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse as _;
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::nvme_cache::NvmeChunkCache;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::VmResources;
use codewire_metal_worker::uffd::{ChunkDescriptor, ChunkManifest, sha256_hex};
use codewire_metal_worker::uffd_peer::FaultResolutionKind;
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;

use super::{R2WakeSource, UffdLazyWakeRequest, UploadSnapshotR2Params};
use crate::runtime::RuntimeLifecycle as _;
use crate::runtime::metal::{
    CW_METAL_ALLOW_INSECURE_HTTP_ENV, CW_METAL_AUTH_TOKEN_ENV, CW_METAL_R2_GATEWAY_URL_ENV,
    CW_METAL_REQUIRE_TLS_ENV, CW_METAL_V2_ALLOWED_ORGS_ENV, CW_METAL_WORKER_ENDPOINTS_ENV,
    MetalDriver, MetalDriverConfig, MetalWorkerEndpoint,
};
use crate::sandbox::template::MetalV2OrgGate;

#[derive(Clone, Default)]
struct MockR2State {
    expected_token: Arc<String>,
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

async fn mock_r2_handler(
    State(state): State<MockR2State>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    let expected = format!("Bearer {}", state.expected_token);
    if headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some(expected.as_str())
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let key = uri.path().trim_start_matches('/').to_owned();
    match method {
        Method::PUT => {
            state
                .objects
                .lock()
                .expect("lock mock R2")
                .insert(key, body.to_vec());
            StatusCode::OK.into_response()
        }
        Method::GET => {
            let guard = state.objects.lock().expect("lock mock R2");
            match guard.get(&key).cloned() {
                Some(data) => (StatusCode::OK, Bytes::from(data)).into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

async fn spawn_mock_r2_gateway(r2_token: &str) -> (String, Arc<Mutex<HashMap<String, Vec<u8>>>>) {
    let state = MockR2State {
        expected_token: Arc::new(r2_token.to_owned()),
        objects: Arc::new(Mutex::new(HashMap::new())),
    };
    let objects = Arc::clone(&state.objects);
    let app = Router::new().fallback(mock_r2_handler).with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock R2 gateway");
    let addr = listener.local_addr().expect("mock R2 addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), objects)
}

async fn spawn_worker(
    node_name: &str,
    auth_token: &str,
    r2_token: Option<&str>,
    with_nvme: bool,
) -> (tempfile::TempDir, Arc<MetalVmManager>, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: node_name.to_owned(),
        state_root: dir.path().join("state"),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 32,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: DEFAULT_UID_BASE,
    };
    let mut manager = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(InProcessVmmBackend::new()),
    )
    .expect("init MetalVmManager");
    if let Some(tok) = r2_token {
        manager = manager.with_r2_auth_token(tok);
    }
    if with_nvme {
        let cache =
            NvmeChunkCache::new(dir.path().join("nvme-cache"), 64 * 1024 * 1024).expect("nvme");
        manager = manager.with_nvme_cache(Arc::new(cache));
    }
    let manager = Arc::new(manager);
    let app = build_router(ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new(auth_token.to_owned()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind worker");
    let addr = listener.local_addr().expect("worker addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (dir, manager, format!("http://{addr}"))
}

fn build_sparse_fixture(
    org_id: &str,
    snapshot_id: &str,
) -> (ChunkManifest, HashMap<u32, Vec<u8>>, u32) {
    let chunk_size: u32 = 4096;
    let total_chunks: u32 = 8;
    let present_indices = [0u32, 3, 7];
    let mut present_chunks = Vec::new();
    let mut chunks = HashMap::new();
    for idx in present_indices {
        let mut data = vec![0u8; chunk_size as usize];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((idx as usize).wrapping_mul(31).wrapping_add(i)) as u8;
        }
        present_chunks.push(ChunkDescriptor {
            chunk_index: idx,
            byte_len: chunk_size,
            sha256_hex: sha256_hex(&data),
        });
        chunks.insert(idx, data);
    }
    let manifest = ChunkManifest {
        snapshot_id: snapshot_id.to_owned(),
        organization_id: org_id.to_owned(),
        total_memory_bytes: u64::from(total_chunks) * u64::from(chunk_size),
        chunk_size_bytes: chunk_size,
        present_chunks,
        hot_chunks: vec![3, 0],
    };
    (manifest, chunks, chunk_size)
}

fn base_env_with<'a>(extra: Option<(&'a str, &'a str)>) -> impl Fn(&str) -> Option<String> + 'a {
    move |key: &str| -> Option<String> {
        if let Some((ek, ev)) = extra
            && key == ek
        {
            return Some(ev.to_owned());
        }
        match key {
            CW_METAL_WORKER_ENDPOINTS_ENV => Some("metal-0=http://127.0.0.1:9443".into()),
            CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
            CW_METAL_V2_ALLOWED_ORGS_ENV => Some("org-metal".into()),
            CW_METAL_ALLOW_INSECURE_HTTP_ENV => Some("true".into()),
            _ => None,
        }
    }
}

#[test]
fn config_parses_r2_gateway_url_and_fails_closed_on_invalid_or_insecure_urls() {
    // Unset -> None (disabled).
    let cfg = MetalDriverConfig::from_env_lookup(base_env_with(None))
        .expect("parse without R2 gateway")
        .expect("driver enabled");
    assert_eq!(cfg.r2_gateway_url, None);

    // Valid http:// allowed when CW_METAL_ALLOW_INSECURE_HTTP=true; trailing slash stripped.
    let cfg = MetalDriverConfig::from_env_lookup(base_env_with(Some((
        CW_METAL_R2_GATEWAY_URL_ENV,
        "http://127.0.0.1:9900/",
    ))))
    .expect("parse dev http R2 gateway")
    .expect("driver enabled");
    assert_eq!(cfg.r2_gateway_url.as_deref(), Some("http://127.0.0.1:9900"));

    // Valid https:// allowed without allow_insecure_http.
    let https_cfg = MetalDriverConfig::from_env_lookup(|key| match key {
        CW_METAL_WORKER_ENDPOINTS_ENV => Some("metal-0=https://worker.internal:9443".into()),
        CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
        CW_METAL_V2_ALLOWED_ORGS_ENV => Some("org-metal".into()),
        CW_METAL_R2_GATEWAY_URL_ENV => Some("https://r2-gw.internal:8443/v1/".into()),
        _ => None,
    })
    .expect("parse https R2 gateway")
    .expect("driver enabled");
    assert_eq!(
        https_cfg.r2_gateway_url.as_deref(),
        Some("https://r2-gw.internal:8443/v1")
    );

    // Plaintext http:// rejected when allow_insecure_http is false.
    let err = MetalDriverConfig::from_env_lookup(|key| match key {
        CW_METAL_WORKER_ENDPOINTS_ENV => Some("metal-0=https://worker.internal:9443".into()),
        CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
        CW_METAL_V2_ALLOWED_ORGS_ENV => Some("org-metal".into()),
        CW_METAL_R2_GATEWAY_URL_ENV => Some("http://r2-gw.internal:8080".into()),
        _ => None,
    })
    .expect_err("plaintext R2 gateway must fail closed without allow_insecure_http");
    assert!(err.to_string().contains(CW_METAL_R2_GATEWAY_URL_ENV));

    // Plaintext http:// rejected when CW_METAL_REQUIRE_TLS=true.
    let err = MetalDriverConfig::from_env_lookup(|key| match key {
        CW_METAL_WORKER_ENDPOINTS_ENV => Some("metal-0=https://worker.internal:9443".into()),
        CW_METAL_AUTH_TOKEN_ENV => Some("tok".into()),
        CW_METAL_V2_ALLOWED_ORGS_ENV => Some("org-metal".into()),
        CW_METAL_REQUIRE_TLS_ENV => Some("true".into()),
        CW_METAL_R2_GATEWAY_URL_ENV => Some("http://r2-gw.internal:8080".into()),
        _ => None,
    })
    .expect_err("require_tls must reject http R2 gateway");
    assert!(!err.to_string().is_empty());

    // Embedded credentials rejected.
    let err = MetalDriverConfig::from_env_lookup(base_env_with(Some((
        CW_METAL_R2_GATEWAY_URL_ENV,
        "https://user:pass@r2-gw.internal",
    ))))
    .expect_err("embedded credentials in R2 URL must fail closed");
    assert!(err.to_string().contains("credentials"));

    // Invalid scheme rejected.
    let err = MetalDriverConfig::from_env_lookup(base_env_with(Some((
        CW_METAL_R2_GATEWAY_URL_ENV,
        "ftp://r2-gw.internal/bucket",
    ))))
    .expect_err("non-http(s) scheme must fail closed");
    assert!(err.to_string().contains(CW_METAL_R2_GATEWAY_URL_ENV));
}

#[tokio::test]
async fn metal_driver_r2_upload_and_uffd_wake_fail_closed_when_gateway_unconfigured() {
    let (_dir, _mgr, url) = spawn_worker("metal-a", "worker-tok", None, false).await;
    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-a".into(),
            base_url: url,
        }],
        discovery: None,
        auth_token: "worker-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-metal").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("driver");

    assert!(!driver.r2_uffd_enabled());
    assert!(!driver.metal_r2_uffd_enabled());

    let dek_hex = "a".repeat(64);
    let upload_err = driver
        .upload_metal_snapshot_to_r2(UploadSnapshotR2Params {
            organization_id: "org-metal".into(),
            snapshot_id: "snap-1".into(),
            source_node_name: Some("metal-a".into()),
            key_prefix: "metal-v2/uffd".into(),
            dek_hex: dek_hex.clone(),
        })
        .await
        .expect_err("upload must fail closed when CW_METAL_R2_GATEWAY_URL is unset");
    assert!(upload_err.to_string().contains(CW_METAL_R2_GATEWAY_URL_ENV));

    let (manifest, _, _) = build_sparse_fixture("org-metal", "snap-1");
    let wake_err = driver
        .uffd_lazy_wake_metal_vm(UffdLazyWakeRequest {
            environment_id: "env-r2-disabled".into(),
            organization_id: "org-metal".into(),
            snapshot_id: "snap-1".into(),
            resources: VmResources {
                vcpus: 1,
                memory_mib: 512,
                disk_gib: 10,
            },
            source_node_name: None,
            peer_worker_url: None,
            r2_source: Some(R2WakeSource {
                r2_gateway_url: "http://127.0.0.1:9999".into(),
                key_prefix: "metal-v2/uffd".into(),
                manifest,
                dek_hex,
            }),
            target_node_name: Some("metal-a".into()),
            operation_generation: 1,
            image_digest: None,
            claim_name_override: None,
            dedicated_cpu: false,
        })
        .await
        .expect_err("R2 wake must fail closed when CW_METAL_R2_GATEWAY_URL is unset");
    assert!(wake_err.to_string().contains(CW_METAL_R2_GATEWAY_URL_ENV));
}

#[tokio::test]
async fn metal_driver_end_to_end_r2_upload_and_cross_node_uffd_lazy_wake_with_nvme_cache() {
    let r2_token = "r2-bearer-secret-m3";
    let (r2_url, r2_objects) = spawn_mock_r2_gateway(r2_token).await;
    let (_dir_a, mgr_a, url_a) = spawn_worker("metal-a", "worker-tok", Some(r2_token), false).await;
    let (_dir_b, mgr_b, url_b) = spawn_worker("metal-b", "worker-tok", Some(r2_token), true).await;

    let (manifest, chunks, chunk_size) = build_sparse_fixture("org-metal", "snap-r2-m3");
    mgr_a
        .register_snapshot_chunks(manifest, chunks)
        .expect("register snapshot on source worker");

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![
            MetalWorkerEndpoint {
                node_name: "metal-a".into(),
                base_url: url_a,
            },
            MetalWorkerEndpoint {
                node_name: "metal-b".into(),
                base_url: url_b,
            },
        ],
        discovery: None,
        auth_token: "worker-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-metal").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: Some(r2_url.clone()),
        confidential_render: None,
    })
    .expect("driver");

    assert!(driver.r2_uffd_enabled());
    assert!(driver.metal_r2_uffd_enabled());

    let dek_hex = "12".repeat(32);

    // 1. Disallowed org fails closed on upload.
    driver
        .upload_metal_snapshot_to_r2(UploadSnapshotR2Params {
            organization_id: "org-unlisted".into(),
            snapshot_id: "snap-r2-m3".into(),
            source_node_name: Some("metal-a".into()),
            key_prefix: "metal-v2/uffd".into(),
            dek_hex: dek_hex.clone(),
        })
        .await
        .expect_err("unlisted org must be rejected");

    // 2. Upload snapshot via POST /v1/snapshots/{id}/upload-r2 (auto-discovering source worker).
    let upload = driver
        .upload_metal_snapshot_to_r2(UploadSnapshotR2Params {
            organization_id: "org-metal".into(),
            snapshot_id: "snap-r2-m3".into(),
            source_node_name: None,
            key_prefix: "metal-v2/uffd".into(),
            dek_hex: dek_hex.clone(),
        })
        .await
        .expect("upload snapshot to R2");
    assert_eq!(upload.snapshot_id, "snap-r2-m3");
    assert_eq!(upload.organization_id, "org-metal");
    assert_eq!(upload.uploaded_chunks, 3);
    assert!(upload.total_ciphertext_bytes > 0);
    assert_eq!(r2_objects.lock().expect("r2 objects").len(), 3);

    // 3. Mismatched R2 gateway URL in R2WakeSource is rejected fail-closed.
    let mut spoofed_r2 = driver
        .build_r2_wake_source(&upload, dek_hex.clone())
        .expect("build r2 wake source");
    spoofed_r2.r2_gateway_url = "http://127.0.0.1:1".into();
    let spoof_err = driver
        .uffd_lazy_wake_metal_vm(UffdLazyWakeRequest {
            environment_id: "env-spoofed-r2".into(),
            organization_id: "org-metal".into(),
            snapshot_id: "snap-r2-m3".into(),
            resources: VmResources {
                vcpus: 1,
                memory_mib: 512,
                disk_gib: 10,
            },
            source_node_name: None,
            peer_worker_url: None,
            r2_source: Some(spoofed_r2),
            target_node_name: Some("metal-b".into()),
            operation_generation: 1,
            image_digest: None,
            claim_name_override: None,
            dedicated_cpu: false,
        })
        .await
        .expect_err("mismatched R2 gateway URL must fail closed");
    assert!(spoof_err.to_string().contains("does not match configured"));

    // 4. Wake on worker B from R2 using the verified upload manifest + NVMe read-through cache.
    let r2_source = driver
        .build_r2_wake_source(&upload, dek_hex)
        .expect("build r2 wake source");
    let receipt = driver
        .uffd_lazy_wake_metal_vm(UffdLazyWakeRequest {
            environment_id: "env-r2-wake-1".into(),
            organization_id: "org-metal".into(),
            snapshot_id: "snap-r2-m3".into(),
            resources: VmResources {
                vcpus: 1,
                memory_mib: 512,
                disk_gib: 10,
            },
            source_node_name: None,
            peer_worker_url: None,
            r2_source: Some(r2_source),
            target_node_name: Some("metal-b".into()),
            operation_generation: 2,
            image_digest: None,
            claim_name_override: None,
            dedicated_cpu: false,
        })
        .await
        .expect("wake VM from R2 over UFFD");
    assert_eq!(receipt.target_node, "metal-b");
    assert_eq!(receipt.snapshot_id, "snap-r2-m3");
    assert_eq!(receipt.uffd_stats.present_chunks, 3);

    // Demand-fault a non-zero chunk and a zero chunk on worker B.
    let present_fault = driver
        .trigger_vm_uffd_fault(&receipt.vm_id, 7 * u64::from(chunk_size))
        .await
        .expect("demand fault chunk 7");
    assert!(
        matches!(
            present_fault.resolution,
            FaultResolutionKind::CopiedChunk {
                chunk_index: 7,
                byte_len,
            } if byte_len == chunk_size as usize
        ) || matches!(
            present_fault.resolution,
            FaultResolutionKind::AlreadyResolved { chunk_index: 7 }
        ),
        "unexpected chunk 7 fault resolution: {:?}",
        present_fault.resolution
    );

    let zero_fault = driver
        .trigger_vm_uffd_fault(&receipt.vm_id, 2 * u64::from(chunk_size))
        .await
        .expect("demand fault zero chunk 2");
    assert_eq!(
        zero_fault.resolution,
        FaultResolutionKind::ZeroPage {
            chunk_index: 2,
            byte_len: chunk_size as usize,
        }
    );

    // Worker B's NVMe read-through cache recorded writes from the R2 fetches.
    mgr_b.flush_nvme_cache_writes();
    let nvme_stats = mgr_b
        .nvme_cache_stats()
        .expect("worker B has NVMe cache enabled");
    assert!(
        nvme_stats.writes >= 1,
        "expected NVMe read-through cache writes, got {nvme_stats:?}"
    );
}
