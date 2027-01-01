//! Chaos Scenarios 3, 4, and 5 (#9227):
//! - Scenario 3: Simulated NVMe >85% pressure refusal + cache eviction + recovery.
//! - Scenario 4: R2 HTTP 500 mid-snapshot & mid-multipart periodic backup abort
//!   without partial commits.
//! - Scenario 5: Warm-volume detach/reattach churn across worker restarts and
//!   unclean VM death with cross-tenant single-writer isolation.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, Request, StatusCode, Uri};
use axum::routing::put;
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::holder_client::HolderBridge;
use codewire_metal_worker::manager::MetalVmManager;
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::nvme_cache::NvmeChunkCache;
use codewire_metal_worker::nvme_evictor::{
    FsSpaceProbe, FsSpaceStats, NvmeEvictorConfig, NvmePressureEvictor, UffdChunkEvictionTier,
};
use codewire_metal_worker::periodic_r2_backup::{
    Cwds02R2BackupHook, PeriodicR2BackupConfig, PeriodicR2BackupTargetConfig,
};
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{SnapshotVmRequest, VmPhase, VmVolumeAttachment};
use codewire_metal_worker::uffd::SNAPSHOT_ORG_HEADER;
use codewire_metal_worker::uffd_r2::{
    UploadSnapshotR2Request, UploadSnapshotR2Response, encode_r2_dek_hex, generate_r2_dek,
};
use codewire_metal_worker::vmm::{
    InProcessVmmBackend, MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec,
};
use codewire_metal_worker::volumes::EnsureVolumeRequest;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt as _;
use zeroize::Zeroizing;

use crate::common::{
    CHAOS_RUNTIME_SHA, ChaosHolderVmmBackend, MockChApiControl, RunningHolder,
    assert_zero_manager_leaks, base_worker_config, cold_boot_req, is_pid_alive, new_chaos_cgroups,
    spawn_mock_ch_api,
};

// ---------------------------------------------------------------------------
// Scenario 3: Simulated NVMe >85% pressure refusal + recovery
// ---------------------------------------------------------------------------

struct SimulatedNvmeProbe {
    total_bytes: u64,
    available_bytes: AtomicU64,
}

impl SimulatedNvmeProbe {
    fn new(total_bytes: u64, available_bytes: u64) -> Self {
        Self {
            total_bytes,
            available_bytes: AtomicU64::new(available_bytes),
        }
    }

    fn set_available(&self, bytes: u64) {
        self.available_bytes.store(bytes, Ordering::Release);
    }
}

impl FsSpaceProbe for SimulatedNvmeProbe {
    fn probe(&self, _path: &Path) -> Result<FsSpaceStats, WorkerError> {
        Ok(FsSpaceStats {
            total_bytes: self.total_bytes,
            available_bytes: self.available_bytes.load(Ordering::Acquire),
        })
    }

    fn dev_id(&self, _path: &Path) -> Option<u64> {
        Some(42)
    }
}

async fn assert_all_uid_slots_reusable(
    manager: &MetalVmManager,
    cgroups: &InMemoryCgroupManager,
    netns: &InMemoryNetnsManager,
    state_root: &Path,
    slot_count: usize,
) {
    for idx in 0..slot_count {
        manager
            .create_vm(cold_boot_req(
                &format!("vm-post-recovery-{idx}"),
                "org-alpha",
                1,
                512,
                Vec::new(),
            ))
            .await
            .expect("post-recovery create");
    }
    for idx in 0..slot_count {
        manager
            .destroy_vm(&format!("vm-post-recovery-{idx}"))
            .await
            .expect("post-recovery destroy");
    }
    assert_zero_manager_leaks(manager, cgroups, netns, state_root);
}

#[tokio::test]
async fn chaos_nvme_pressure_above_85_percent_refuses_placement_and_recovers_cleanly() {
    let started = Instant::now();
    const GIB: u64 = 1024 * 1024 * 1024;

    let dir = TempDir::new().expect("tempdir");
    let state_root = dir.path().join("state");
    let cache_dir = dir.path().join("nvme-cache");
    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let netns = Arc::new(InMemoryNetnsManager::default());

    let cache = Arc::new(NvmeChunkCache::new(cache_dir, 16 * 1024 * 1024).expect("nvme cache"));
    // Seed evictable chunks so pressure tick exercises real eviction before refusing.
    cache
        .put("org-alpha", "snap-evict", 0, &[0xAB_u8; 4096])
        .expect("seed chunk 0");
    cache
        .put("org-alpha", "snap-evict", 1, &[0xCD_u8; 4096])
        .expect("seed chunk 1");
    cache.flush_pending_writes();

    let probe = Arc::new(SimulatedNvmeProbe::new(100 * GIB, 40 * GIB));
    let manager = MetalVmManager::new(
        base_worker_config("chaos-nvme-node", &state_root, 4),
        Arc::clone(&cgroups) as _,
        Arc::clone(&netns) as _,
        Arc::new(InProcessVmmBackend::new()),
    )
    .expect("init manager")
    .with_nvme_cache(Arc::clone(&cache));

    let evictor = Arc::new(NvmePressureEvictor::with_probe(
        NvmeEvictorConfig {
            high_watermark_pct: 85,
            low_watermark_pct: 75,
            admission_reject_pct: 85,
            min_free_bytes: 0,
            poll_interval: Duration::from_secs(30),
        },
        vec![state_root.clone()],
        Arc::clone(&probe) as Arc<dyn FsSpaceProbe>,
        manager.nvme_evictor_metrics(),
    ));
    evictor.register_tier(Arc::new(UffdChunkEvictionTier::new(Arc::clone(&cache))));
    let manager = Arc::new(manager.with_nvme_evictor(Arc::clone(&evictor)));

    // 1. Existing VM boots while NVMe is healthy (60% used).
    manager
        .create_vm(cold_boot_req(
            "vm-existing",
            "org-alpha",
            2,
            512,
            Vec::new(),
        ))
        .await
        .expect("healthy create");

    // 2. Drive NVMe usage to 91% (>85% ceiling).
    probe.set_available(9 * GIB);
    let cap_pressured = manager.capacity();
    assert!(cap_pressured.disk_pressured);
    assert_eq!(cap_pressured.nvme_used_percent, Some(91));

    // Fire a concurrent multi-tenant create burst under pressure: every one must fail closed.
    let mut handles = Vec::new();
    for idx in 0..4 {
        let mgr = Arc::clone(&manager);
        let org = if idx % 2 == 0 {
            "org-alpha"
        } else {
            "org-beta"
        };
        handles.push(tokio::spawn(async move {
            mgr.create_vm(cold_boot_req(
                &format!("vm-refused-{idx}"),
                org,
                1,
                512,
                Vec::new(),
            ))
            .await
        }));
    }
    for handle in handles {
        let err = handle
            .await
            .expect("join create")
            .expect_err("pressured create must fail closed");
        assert!(
            matches!(err, WorkerError::CapacityExhausted(_)),
            "expected CapacityExhausted under >85% NVMe pressure, got {err:?}"
        );
    }

    // Cache eviction ran, rejection counter recorded all 4 refusals, and existing VM stayed Running.
    assert!(evictor.metrics().admission_rejections() >= 4);
    let prom = manager.render_metrics().expect("render metrics");
    assert!(prom.contains("metal_worker_nvme_disk_pressured 1"));
    assert_eq!(manager.list_vms().len(), 1);
    assert_eq!(manager.list_vms()[0].vm_id, "vm-existing");
    assert_eq!(manager.list_vms()[0].phase, VmPhase::Running);
    assert_eq!(cgroups.active_count(), 1);
    assert_eq!(netns.active_count(), 1);

    // 3. Recover NVMe usage to 72% (<75% low watermark) and prove ALL 4 UID slots are free.
    probe.set_available(28 * GIB);
    assert!(!manager.capacity().disk_pressured);
    manager
        .destroy_vm("vm-existing")
        .await
        .expect("destroy existing");
    assert_zero_manager_leaks(&manager, &cgroups, &netns, &state_root);

    assert_all_uid_slots_reusable(&manager, &cgroups, &netns, &state_root, 4).await;
    assert!(started.elapsed() < Duration::from_secs(15));
}

// ---------------------------------------------------------------------------
// Scenario 4: R2 HTTP 500 mid-snapshot & mid-multipart backup without partials
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FaultyR2State {
    fail_put_500: AtomicBool,
    fail_part_num: AtomicU32,
    put_calls: AtomicU32,
    initiate_calls: AtomicU32,
    part_calls: AtomicU32,
    complete_calls: AtomicU32,
    abort_calls: AtomicU32,
    objects: Mutex<HashMap<String, Vec<u8>>>,
    staged_parts: Mutex<BTreeMap<u32, Vec<u8>>>,
}

async fn faulty_r2_put(
    State(st): State<Arc<FaultyR2State>>,
    AxumPath(key): AxumPath<String>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> (StatusCode, HeaderMap) {
    let mut headers = HeaderMap::new();
    if let (Some(part_str), Some(_upload_id)) = (query.get("partNumber"), query.get("uploadId")) {
        st.part_calls.fetch_add(1, Ordering::AcqRel);
        let part_num: u32 = part_str.parse().unwrap_or(0);
        if st.fail_part_num.load(Ordering::Acquire) == part_num {
            return (StatusCode::INTERNAL_SERVER_ERROR, headers);
        }
        st.staged_parts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(part_num, body.to_vec());
        headers.insert(
            reqwest::header::ETAG,
            format!("\"etag-{part_num}\"").parse().expect("etag"),
        );
        return (StatusCode::OK, headers);
    }

    st.put_calls.fetch_add(1, Ordering::AcqRel);
    if st.fail_put_500.load(Ordering::Acquire) {
        return (StatusCode::INTERNAL_SERVER_ERROR, headers);
    }
    st.objects
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, body.to_vec());
    (StatusCode::OK, headers)
}

async fn faulty_r2_post(
    State(st): State<Arc<FaultyR2State>>,
    uri: Uri,
    Query(query): Query<HashMap<String, String>>,
) -> (StatusCode, String) {
    if query.contains_key("uploads") {
        st.initiate_calls.fetch_add(1, Ordering::AcqRel);
        st.staged_parts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        return (
            StatusCode::OK,
            "<InitiateMultipartUploadResult><UploadId>chaos-mp-1</UploadId></InitiateMultipartUploadResult>".to_owned(),
        );
    }
    if query.get("uploadId").map(String::as_str) == Some("chaos-mp-1") {
        st.complete_calls.fetch_add(1, Ordering::AcqRel);
        let mut merged = Vec::new();
        for bytes in st
            .staged_parts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            merged.extend_from_slice(bytes);
        }
        st.objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(uri.path().trim_start_matches('/').to_owned(), merged);
        return (StatusCode::OK, String::new());
    }
    (StatusCode::BAD_REQUEST, String::new())
}

async fn faulty_r2_delete(
    State(st): State<Arc<FaultyR2State>>,
    Query(query): Query<HashMap<String, String>>,
) -> StatusCode {
    if query.get("uploadId").map(String::as_str) == Some("chaos-mp-1") {
        st.abort_calls.fetch_add(1, Ordering::AcqRel);
        st.staged_parts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        return StatusCode::NO_CONTENT;
    }
    StatusCode::BAD_REQUEST
}

struct DiskBackedInProcessVmm {
    inner: InProcessVmmBackend,
    disks: Mutex<HashMap<String, PathBuf>>,
}

impl DiskBackedInProcessVmm {
    fn new() -> Self {
        Self {
            inner: InProcessVmmBackend::new(),
            disks: Mutex::new(HashMap::new()),
        }
    }

    fn register_disk(&self, vm_id: &str, path: PathBuf) {
        self.disks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), path);
    }
}

#[async_trait]
impl VmmBackend for DiskBackedInProcessVmm {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        self.inner.launch(spec).await
    }
    async fn pause(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.inner.pause(vm_id, handle).await
    }
    async fn resume(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.inner.resume(vm_id, handle).await
    }
    async fn snapshot(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        destination_dir: &Path,
    ) -> Result<(), WorkerError> {
        self.inner.snapshot(vm_id, handle, destination_dir).await
    }
    async fn receive_migration(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        receiver_url: &codewire_metal_worker::ch_api::MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        self.inner
            .receive_migration(vm_id, handle, receiver_url)
            .await
    }
    async fn send_migration(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        destination_url: &codewire_metal_worker::ch_api::MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        self.inner
            .send_migration(vm_id, handle, destination_url)
            .await
    }
    async fn stop(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.inner.stop(vm_id, handle).await
    }
    async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.inner.destroy(vm_id, handle).await
    }
    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        self.inner.verify_pagemap()
    }
    fn requires_existing_artifact_paths(&self) -> bool {
        self.inner.requires_existing_artifact_paths()
    }
    fn writable_disk_path(&self, vm_id: &str) -> Option<PathBuf> {
        self.disks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .cloned()
    }
}

async fn exercise_uffd_snapshot_r2_500_and_retry(
    manager: &Arc<MetalVmManager>,
    r2_state: &FaultyR2State,
    r2_addr: std::net::SocketAddr,
    dek_hex: &str,
) {
    manager
        .suspend_vm("sandbox-r2-chaos")
        .await
        .expect("suspend vm");
    manager
        .snapshot_vm(
            "sandbox-r2-chaos",
            SnapshotVmRequest {
                snapshot_id: "snap-r2-500".into(),
            },
        )
        .await
        .expect("snapshot vm");

    let router = build_router(ServerState {
        manager: Arc::clone(manager),
        auth_token: Arc::new("worker-tok".to_owned()),
    });
    let upload_req = UploadSnapshotR2Request {
        r2_gateway_url: format!("http://{r2_addr}/r2"),
        key_prefix: "ram-chunks".into(),
        dek_hex: dek_hex.to_owned(),
    };

    // Inject HTTP 500 on PUT: upload must fail cleanly without claiming success.
    r2_state.fail_put_500.store(true, Ordering::Release);
    let fail_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/snapshots/snap-r2-500/upload-r2")
                .header("authorization", "Bearer worker-tok")
                .header(SNAPSHOT_ORG_HEADER, "org-alpha")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&upload_req).expect("encode req"),
                ))
                .expect("req"),
        )
        .await
        .expect("oneshot 500");
    assert!(
        fail_resp.status().is_server_error() || fail_resp.status() == StatusCode::BAD_GATEWAY,
        "expected error HTTP status when R2 returns 500, got {}",
        fail_resp.status()
    );
    assert!(
        !r2_state
            .objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .any(|k| k.contains("snap-r2-500")),
        "no partial UFFD snapshot object may exist after R2 500"
    );

    // Cross-tenant upload attempt remains strictly forbidden (403) even after fault.
    r2_state.fail_put_500.store(false, Ordering::Release);
    let cross_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/snapshots/snap-r2-500/upload-r2")
                .header("authorization", "Bearer worker-tok")
                .header(SNAPSHOT_ORG_HEADER, "org-beta")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&upload_req).expect("encode req"),
                ))
                .expect("req"),
        )
        .await
        .expect("oneshot cross-tenant");
    assert_eq!(cross_resp.status(), StatusCode::FORBIDDEN);

    // Same-tenant retry succeeds cleanly once R2 recovers.
    let retry_resp = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/snapshots/snap-r2-500/upload-r2")
                .header("authorization", "Bearer worker-tok")
                .header(SNAPSHOT_ORG_HEADER, "org-alpha")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&upload_req).expect("encode req"),
                ))
                .expect("req"),
        )
        .await
        .expect("oneshot retry");
    assert_eq!(retry_resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(retry_resp.into_body(), 1024 * 1024)
        .await
        .expect("read receipt");
    let receipt: UploadSnapshotR2Response = serde_json::from_slice(&body).expect("decode receipt");
    assert_eq!(receipt.uploaded_chunks, 1);

    manager
        .delete_snapshot("snap-r2-500")
        .expect("delete snapshot");
}

#[tokio::test]
async fn chaos_r2_500_mid_snapshot_and_backup_aborts_without_partial_commits() {
    let started = Instant::now();
    let dir = TempDir::new().expect("tempdir");
    let state_root = dir.path().join("state");
    let snapshot_root = state_root.join("snapshots");

    let r2_state = Arc::new(FaultyR2State::default());
    let app = Router::new()
        .route(
            "/{*key}",
            put(faulty_r2_put)
                .post(faulty_r2_post)
                .delete(faulty_r2_delete),
        )
        .with_state(Arc::clone(&r2_state));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind r2");
    let r2_addr = listener.local_addr().expect("r2 addr");
    let r2_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let netns = Arc::new(InMemoryNetnsManager::default());
    let vmm = Arc::new(DiskBackedInProcessVmm::new());

    // Prepare a 256 KiB incompressible dirty disk so even after zstd compression
    // multipart part_size=64 KiB streams 4+ real S3/R2 multipart parts.
    let disk_path = dir.path().join("sandbox-r2-chaos.raw");
    let mut disk_bytes = vec![0_u8; 256 * 1024];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let (chunks, _) = disk_bytes.as_chunks_mut::<8>();
    for chunk in chunks {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *chunk = state.to_le_bytes();
    }
    fs::write(&disk_path, &disk_bytes).expect("write dirty disk");
    vmm.register_disk("sandbox-r2-chaos", disk_path);

    let dek = generate_r2_dek();
    let dek_hex = encode_r2_dek_hex(&dek);
    let target = PeriodicR2BackupTargetConfig::new(
        format!("http://{r2_addr}"),
        "metal-disk-backups",
        Zeroizing::new(dek_hex.to_string()),
        Some(Arc::new("r2-chaos-tok".to_owned())),
    )
    .expect("backup target");
    let hook = Arc::new(
        Cwds02R2BackupHook::new(
            target,
            Arc::clone(&vmm) as _,
            snapshot_root.clone(),
            "chaos-r2-node".into(),
            0,
        )
        .expect("init backup hook")
        .with_multipart_part_size_bytes(64 * 1024),
    );
    let backup_cfg = PeriodicR2BackupConfig {
        enabled: true,
        min_dirty_bytes: 0,
        ..PeriodicR2BackupConfig::default()
    };

    let manager = Arc::new(
        MetalVmManager::new(
            base_worker_config("chaos-r2-node", &state_root, 8),
            Arc::clone(&cgroups) as _,
            Arc::clone(&netns) as _,
            Arc::clone(&vmm) as _,
        )
        .expect("init manager")
        .with_r2_auth_token("r2-chaos-tok")
        .with_periodic_r2_backup(backup_cfg, Arc::clone(&hook) as _),
    );

    manager
        .create_vm(cold_boot_req(
            "sandbox-r2-chaos",
            "org-alpha",
            2,
            256,
            Vec::new(),
        ))
        .await
        .expect("create vm");

    // --- Path A: Inject HTTP 500 on Part 2 of multipart CWDS02 periodic backup ---
    r2_state.fail_part_num.store(2, Ordering::Release);
    let failed_report = manager.run_periodic_r2_backup_once().await;
    assert_eq!(failed_report.completed_vms, 0);
    assert_eq!(failed_report.failed_vms, 1);
    assert_eq!(
        r2_state.complete_calls.load(Ordering::Acquire),
        0,
        "CompleteMultipartUpload MUST NOT be called after part 2 HTTP 500"
    );
    assert_eq!(
        r2_state.abort_calls.load(Ordering::Acquire),
        1,
        "AbortMultipartUpload must clean up orphan multipart upload on HTTP 500"
    );
    assert!(
        r2_state
            .objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty(),
        "no partial backup object may be committed to R2"
    );
    assert!(
        manager
            .periodic_r2_backup_tracker()
            .last_backup_for_vm("sandbox-r2-chaos")
            .is_none(),
        "failed backup must not advance tracker state"
    );
    assert_eq!(manager.periodic_r2_backup_metrics().runs_error(), 1);

    // Clear 500 fault -> retry commits cleanly!
    r2_state.fail_part_num.store(0, Ordering::Release);
    let ok_report = manager.run_periodic_r2_backup_once().await;
    assert_eq!(ok_report.completed_vms, 1);
    assert_eq!(ok_report.failed_vms, 0);
    assert_eq!(r2_state.complete_calls.load(Ordering::Acquire), 1);
    assert!(
        manager
            .periodic_r2_backup_tracker()
            .last_backup_for_vm("sandbox-r2-chaos")
            .is_some()
    );

    // --- Path B: Inject HTTP 500 during streaming AEAD UFFD snapshot upload ---
    exercise_uffd_snapshot_r2_500_and_retry(&manager, &r2_state, r2_addr, &dek_hex).await;

    manager
        .destroy_vm("sandbox-r2-chaos")
        .await
        .expect("destroy vm");
    r2_task.abort();

    assert_zero_manager_leaks(&manager, &cgroups, &netns, &state_root);
    assert!(started.elapsed() < Duration::from_secs(20));
}

// ---------------------------------------------------------------------------
// Scenario 5: Warm-volume detach/reattach churn across restarts & unclean death
// ---------------------------------------------------------------------------

fn build_holder_backed_volume_worker(
    holder_sock: &Path,
    state_root: &Path,
) -> (
    Arc<HolderBridge>,
    Arc<InMemoryCgroupManager>,
    Arc<InMemoryNetnsManager>,
    MetalVmManager,
) {
    let holder = Arc::new(HolderBridge::connect(holder_sock.to_path_buf()).expect("holder"));
    let cg = new_chaos_cgroups();
    let ns = Arc::new(InMemoryNetnsManager::default());
    let vmm = Arc::new(ChaosHolderVmmBackend::new(
        Arc::clone(&holder),
        CHAOS_RUNTIME_SHA,
    ));
    let worker = MetalVmManager::new(
        base_worker_config("chaos-vol-node", state_root, 8),
        Arc::clone(&cg) as _,
        Arc::clone(&ns) as _,
        vmm,
    )
    .expect("volume worker")
    .with_holder(Arc::clone(&holder))
    .with_runtime_artifact_sha256(CHAOS_RUNTIME_SHA.to_owned());
    (holder, cg, ns, worker)
}

#[tokio::test]
async fn chaos_volume_detach_reattach_churn_across_worker_restarts_and_cross_tenant_isolation() {
    let started = Instant::now();
    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(state_root.join("vms")).expect("vms dir");

    let holder = RunningHolder::start(tmp.path());
    let vol_spec = VmVolumeAttachment {
        volume_id: "vol-chaos-alpha-1".to_owned(),
        serial: "CWVOL0".to_owned(),
        mount_path: "/workspace/data".to_owned(),
        read_only: false,
        size_gib: 1,
    };

    // --- Worker #1 creates volume, writes marker bytes, attaches to vm-vol-a1 ---
    let (_h1, _cg1, _ns1, worker_1) =
        build_holder_backed_volume_worker(&holder.socket_path, &state_root);
    worker_1
        .ensure_volume(&EnsureVolumeRequest {
            volume_id: vol_spec.volume_id.clone(),
            organization_id: "org-alpha".to_owned(),
            size_gib: 1,
            source_volume_id: None,
        })
        .expect("ensure volume");

    let raw_vol_path = state_root.join("volumes").join("vol-chaos-alpha-1.raw");
    let marker = b"CODEWIRE-CHAOS-VOL-MARKER-9227";
    {
        let file = OpenOptions::new()
            .write(true)
            .open(&raw_vol_path)
            .expect("open volume raw file");
        file.write_all_at(marker, 4096).expect("write marker");
        file.sync_all().expect("sync marker");
    }

    let vm1_ch_ctrl = MockChApiControl::new(512 * 1024 * 1024, tmp.path().join("v1.rel"));
    let _vm1_ch = spawn_mock_ch_api(
        state_root.join("vms/vm-vol-a1/ch.sock"),
        Arc::clone(&vm1_ch_ctrl),
    );
    worker_1
        .create_vm(cold_boot_req(
            "vm-vol-a1",
            "org-alpha",
            2,
            512,
            vec![vol_spec.clone()],
        ))
        .await
        .expect("create vm-vol-a1 with volume");

    // Cross-tenant double-attach and delete-while-attached must fail closed with Conflict.
    assert!(matches!(
        worker_1
            .create_vm(cold_boot_req(
                "vm-vol-beta-steal",
                "org-beta",
                2,
                512,
                vec![vol_spec.clone()],
            ))
            .await
            .expect_err("cross-tenant double-attach must fail"),
        WorkerError::Conflict(_)
    ));
    assert!(matches!(
        worker_1
            .delete_volume(&vol_spec.volume_id)
            .expect_err("delete while attached must fail"),
        WorkerError::Conflict(_)
    ));

    // --- Worker #2 adopts vm-vol-a1 across restart, enforces lock, runs 3x churn ---
    assert_eq!(worker_1.graceful_detach_from_holder(), 1);
    drop(worker_1);
    let (holder_2, _cg2, _ns2, worker_2) =
        build_holder_backed_volume_worker(&holder.socket_path, &state_root);
    let adopt_2 = worker_2.adopt_from_holder().await.expect("adopt worker 2");
    assert_eq!(adopt_2.adopted_vms, vec!["vm-vol-a1"]);
    assert!(matches!(
        worker_2
            .create_vm(cold_boot_req(
                "vm-vol-beta-steal-2",
                "org-beta",
                2,
                512,
                vec![vol_spec.clone()],
            ))
            .await
            .expect_err("post-restart double-attach must fail"),
        WorkerError::Conflict(_)
    ));

    worker_2
        .destroy_vm("vm-vol-a1")
        .await
        .expect("destroy vm-vol-a1");
    assert_eq!(
        fs::metadata(&raw_vol_path)
            .expect("vol metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    for round in 1..=3 {
        let vm_id = format!("vm-vol-churn-{round}");
        worker_2
            .create_vm(cold_boot_req(
                &vm_id,
                "org-alpha",
                2,
                512,
                vec![vol_spec.clone()],
            ))
            .await
            .expect("churn attach");
        assert_eq!(
            worker_2
                .get_volume(&vol_spec.volume_id)
                .expect("get volume")
                .attached_vm_id
                .as_deref(),
            Some(vm_id.as_str())
        );
        worker_2.destroy_vm(&vm_id).await.expect("churn detach");
    }

    // --- Unclean VM death + Worker #3 restart: lock must NOT stay wedged ---
    worker_2
        .create_vm(cold_boot_req(
            "vm-vol-unclean",
            "org-alpha",
            2,
            512,
            vec![vol_spec.clone()],
        ))
        .await
        .expect("attach before unclean death");
    drop(worker_2);
    holder_2
        .teardown_vm_async("vm-vol-unclean".to_owned(), Some(0))
        .await
        .expect("simulate unclean holder VM death");

    let (holder_3, cg_3, ns_3, worker_3) =
        build_holder_backed_volume_worker(&holder.socket_path, &state_root);
    let adopt_3 = worker_3.adopt_from_holder().await.expect("adopt worker 3");
    assert!(adopt_3.adopted_vms.is_empty());
    assert!(
        adopt_3
            .skipped_manifests
            .iter()
            .any(|(id, _)| id == "vm-vol-unclean")
    );

    worker_3
        .create_vm(cold_boot_req(
            "vm-vol-recovered",
            "org-alpha",
            2,
            512,
            vec![vol_spec.clone()],
        ))
        .await
        .expect("reattach after unclean death must succeed");
    let mut read_back = vec![0_u8; marker.len()];
    OpenOptions::new()
        .read(true)
        .open(&raw_vol_path)
        .expect("open volume for readback")
        .read_exact_at(&mut read_back, 4096)
        .expect("read marker");
    assert_eq!(read_back.as_slice(), marker);

    worker_3
        .destroy_vm("vm-vol-recovered")
        .await
        .expect("destroy recovered vm");
    worker_3
        .delete_volume(&vol_spec.volume_id)
        .expect("delete volume cleanly");

    let final_inv = holder_3.adopt_inventory().expect("final inventory");
    assert!(
        final_inv.vms.is_empty(),
        "leaked holder VMs: {:?}",
        final_inv.vms
    );
    for vm in &final_inv.vms {
        assert!(!is_pid_alive(vm.supervisor_pid));
    }
    assert_zero_manager_leaks(&worker_3, &cg_3, &ns_3, &state_root);
    assert!(started.elapsed() < Duration::from_secs(20));
}
