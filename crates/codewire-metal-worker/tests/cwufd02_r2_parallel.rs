//! Integration tests for #8539:
//! - `CWUFD02\0` 16 MiB zero-page-stripped zstd-compressed AEAD packed chunks
//!   with >=50% payload reduction vs `CWUFD01\0` and full `CWUFD01\0` read
//!   compatibility.
//! - Pooled HTTP/2 / keep-alive R2 transport (`HttpR2ObjectStore`) reusing TCP
//!   connections across parallel chunk uploads and fetches.
//! - Parallel `upload_sparse_snapshot_to_r2` and `UffdPager::run_background_prefetch`
//!   overlapping concurrent in-flight R2 requests and outperforming the serial
//!   baseline while strictly preempting prefetch during active demand faults.
//! - 4 KiB `SEEK_DATA` sparse file indexing into 16 MiB logical `CWUFD02\0` chunks.

use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::get;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::uffd::{
    CachedChunkSource, ChunkDescriptor, ChunkManifest, ChunkSource, FaultResolution,
    HOST_PAGE_SIZE, InMemoryChunkStore, InMemoryPageResolver, UffdPager, sha256_hex,
};
use codewire_metal_worker::uffd_packed::{
    DEFAULT_PACKED_CHUNK_BYTES, R2_CHUNK_MAGIC_V2, R2ChunkFormat, encrypt_r2_chunk_v2,
};
use codewire_metal_worker::uffd_r2::{
    HttpR2ObjectStore, InMemoryR2ObjectStore, R2_CHUNK_MAGIC, R2AeadChunkSource, R2ObjectStore,
    encrypt_r2_chunk, generate_r2_base_nonce, generate_r2_dek, r2_chunk_object_key,
};
use codewire_metal_worker::uffd_snapshot::{
    MEMORY_RANGES_FILENAME, SparseSnapshotStore, upload_sparse_snapshot_to_r2,
    upload_sparse_snapshot_to_r2_with_options,
};
use tokio::net::TcpListener;
use tokio::sync::Notify;

const OVERLAP_GATE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct CountingR2GatewayState {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    inflight: AtomicUsize,
    peak_inflight: AtomicUsize,
    overlapped_requests: AtomicUsize,
    total_requests: AtomicUsize,
    overlap_target: AtomicUsize,
    overlap_gate_timed_out: AtomicBool,
    inflight_notify: Notify,
    artificial_delay: Duration,
}

struct InflightGuard<'a> {
    state: &'a CountingR2GatewayState,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.state.inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl CountingR2GatewayState {
    fn begin_phase(&self, overlap_target: usize) {
        self.peak_inflight.store(0, Ordering::Release);
        self.overlapped_requests.store(0, Ordering::Release);
        self.total_requests.store(0, Ordering::Release);
        self.overlap_gate_timed_out.store(false, Ordering::Release);
        self.overlap_target.store(overlap_target, Ordering::Release);
    }

    fn peak_inflight(&self) -> usize {
        self.peak_inflight.load(Ordering::Acquire)
    }

    fn overlapped_requests(&self) -> usize {
        self.overlapped_requests.load(Ordering::Acquire)
    }

    fn total_requests(&self) -> usize {
        self.total_requests.load(Ordering::Acquire)
    }

    fn enter(&self) -> InflightGuard<'_> {
        self.total_requests.fetch_add(1, Ordering::AcqRel);
        let cur = self.inflight.fetch_add(1, Ordering::AcqRel) + 1;
        if cur >= 2 {
            self.overlapped_requests.fetch_add(1, Ordering::AcqRel);
        }
        let mut prev = self.peak_inflight.load(Ordering::Acquire);
        while cur > prev {
            match self.peak_inflight.compare_exchange_weak(
                prev,
                cur,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
        let target = self.overlap_target.load(Ordering::Acquire);
        if target > 1 && cur >= target {
            self.inflight_notify.notify_waiters();
        }
        InflightGuard { state: self }
    }

    /// Hold parallel requests in flight until `overlap_target` concurrent
    /// requests have overlapped (or `OVERLAP_GATE_TIMEOUT` expires on a serial
    /// regression) while also sleeping `artificial_delay`.
    async fn simulate_request_delay(&self) {
        let sleep_fut = async {
            if !self.artificial_delay.is_zero() {
                tokio::time::sleep(self.artificial_delay).await;
            }
        };
        let gate_fut = self.wait_for_overlap_target();
        tokio::join!(sleep_fut, gate_fut);
    }

    async fn wait_for_overlap_target(&self) {
        let target = self.overlap_target.load(Ordering::Acquire);
        if target <= 1
            || self.peak_inflight.load(Ordering::Acquire) >= target
            || self.overlap_gate_timed_out.load(Ordering::Acquire)
        {
            return;
        }
        let deadline = tokio::time::Instant::now() + OVERLAP_GATE_TIMEOUT;
        loop {
            let notified = self.inflight_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.peak_inflight.load(Ordering::Acquire) >= target
                || self.overlap_gate_timed_out.load(Ordering::Acquire)
            {
                return;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() || tokio::time::timeout(remaining, notified).await.is_err() {
                self.overlap_gate_timed_out.store(true, Ordering::Release);
                self.inflight_notify.notify_waiters();
                return;
            }
        }
    }
}

async fn r2_get(
    State(state): State<Arc<CountingR2GatewayState>>,
    AxumPath(key): AxumPath<String>,
) -> Result<Bytes, StatusCode> {
    let _guard = state.enter();
    state.simulate_request_delay().await;
    state
        .objects
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
        .cloned()
        .map(Bytes::from)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn r2_put(
    State(state): State<Arc<CountingR2GatewayState>>,
    AxumPath(key): AxumPath<String>,
    body: Bytes,
) -> StatusCode {
    let _guard = state.enter();
    state.simulate_request_delay().await;
    state
        .objects
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, body.to_vec());
    StatusCode::OK
}

#[tokio::test]
async fn cwufd02_16mib_packed_chunk_achieves_over_50pct_reduction_and_keeps_v1_compat() {
    let chunk_size = DEFAULT_PACKED_CHUNK_BYTES; // 16 MiB
    let total_memory_bytes = u64::from(chunk_size) * 2; // 32 MiB

    // Build a realistic 16 MiB guest-RAM chunk: ~25% active non-zero 4 KiB pages
    // with structured/code-like data, ~75% freed/zero pages.
    let mut chunk0 = vec![0u8; chunk_size as usize];
    for page_idx in (0..(chunk_size as usize / HOST_PAGE_SIZE)).step_by(4) {
        let base = page_idx * HOST_PAGE_SIZE;
        for (off, byte) in chunk0[base..base + HOST_PAGE_SIZE].iter_mut().enumerate() {
            *byte = u8::try_from(((page_idx + off / 16) % 251) + 1).expect("byte");
        }
    }
    // Second chunk will be stored in legacy CWUFD01\0 format to prove dual-read compatibility.
    let mut chunk1 = vec![0u8; chunk_size as usize];
    chunk1[0..HOST_PAGE_SIZE].fill(0x5A);

    let desc0 = ChunkDescriptor {
        chunk_index: 0,
        byte_len: chunk_size,
        sha256_hex: sha256_hex(&chunk0),
    };
    let desc1 = ChunkDescriptor {
        chunk_index: 1,
        byte_len: chunk_size,
        sha256_hex: sha256_hex(&chunk1),
    };
    let manifest = ChunkManifest {
        snapshot_id: "snap-16m-mixed".into(),
        organization_id: "org-alpha".into(),
        total_memory_bytes,
        chunk_size_bytes: chunk_size,
        present_chunks: vec![desc0.clone(), desc1.clone()],
        hot_chunks: Vec::new(),
    };

    let dek = generate_r2_dek();
    let nonce = generate_r2_base_nonce();

    let v1_sealed_0 = encrypt_r2_chunk(&dek, nonce, "org-alpha", "snap-16m-mixed", &desc0, &chunk0)
        .expect("encrypt V1");
    let v2_sealed_0 = encrypt_r2_chunk_v2(
        &dek,
        nonce,
        "org-alpha",
        "snap-16m-mixed",
        chunk_size,
        &desc0,
        &chunk0,
    )
    .expect("encrypt V2");

    assert_eq!(&v1_sealed_0[..8], &R2_CHUNK_MAGIC);
    assert_eq!(&v2_sealed_0[..8], &R2_CHUNK_MAGIC_V2);
    // Must achieve >= 50% reduction in R2 payload size vs CWUFD01\0.
    assert!(
        v2_sealed_0.len() * 2 <= v1_sealed_0.len(),
        "expected >=50% payload reduction: v2={} bytes vs v1={} bytes",
        v2_sealed_0.len(),
        v1_sealed_0.len()
    );

    let v1_sealed_1 = encrypt_r2_chunk(&dek, nonce, "org-alpha", "snap-16m-mixed", &desc1, &chunk1)
        .expect("encrypt V1 chunk 1");

    // Store chunk 0 as CWUFD02\0 and chunk 1 as legacy CWUFD01\0 in the same R2 bucket.
    let store = Arc::new(InMemoryR2ObjectStore::new());
    let key0 = r2_chunk_object_key("ram", "org-alpha", "snap-16m-mixed", 0).expect("key0");
    let key1 = r2_chunk_object_key("ram", "org-alpha", "snap-16m-mixed", 1).expect("key1");
    store.put_object(&key0, v2_sealed_0).await.expect("put0");
    store.put_object(&key1, v1_sealed_1).await.expect("put1");

    let source = R2AeadChunkSource::new(
        Arc::clone(&store) as Arc<dyn R2ObjectStore>,
        manifest,
        dek,
        "ram",
    )
    .expect("create R2AeadChunkSource");

    let got0 = source
        .fetch_chunk("org-alpha", "snap-16m-mixed", 0)
        .await
        .expect("fetch CWUFD02 chunk 0");
    let got1 = source
        .fetch_chunk("org-alpha", "snap-16m-mixed", 1)
        .await
        .expect("fetch legacy CWUFD01 chunk 1");
    assert_eq!(got0, chunk0);
    assert_eq!(got1, chunk1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooled_http_r2_parallel_upload_and_prefetch_outperform_serial_baseline() {
    let chunk_size: u32 = 64 * 1024;
    let chunk_count: u32 = 16;
    let total_memory_bytes = u64::from(chunk_size) * u64::from(chunk_count);

    let mut descriptors = Vec::with_capacity(chunk_count as usize);
    let mut chunks = HashMap::with_capacity(chunk_count as usize);
    for idx in 0..chunk_count {
        let mut buf = vec![0u8; chunk_size as usize];
        // Leave 75% of pages zero, 25% populated.
        for p in 0..4 {
            let off = p * HOST_PAGE_SIZE;
            buf[off..off + HOST_PAGE_SIZE].fill(u8::try_from((idx % 200) + 1).expect("fill"));
            buf[off..off + 4].copy_from_slice(&idx.to_le_bytes());
        }
        descriptors.push(ChunkDescriptor {
            chunk_index: idx,
            byte_len: chunk_size,
            sha256_hex: sha256_hex(&buf),
        });
        chunks.insert(idx, buf);
    }
    let manifest = ChunkManifest {
        snapshot_id: "snap-par-bench".into(),
        organization_id: "org-alpha".into(),
        total_memory_bytes,
        chunk_size_bytes: chunk_size,
        present_chunks: descriptors,
        hot_chunks: Vec::new(),
    };
    let local_store = InMemoryChunkStore::new();
    local_store
        .register_snapshot(manifest.clone(), chunks.clone())
        .expect("register snapshot");

    // Start local HTTP/1.1 keep-alive R2 gateway with 60ms simulated R2 TTFB per request
    // so serial vs parallel overlap is unmistakable even under shared-vCPU contention.
    let state = Arc::new(CountingR2GatewayState {
        artificial_delay: Duration::from_millis(60),
        ..CountingR2GatewayState::default()
    });
    let router = Router::new()
        .route("/r2/{*key}", get(r2_get).put(r2_put))
        .with_state(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let http_store = Arc::new(
        HttpR2ObjectStore::new(&format!("http://{addr}/r2"), None, Duration::from_secs(10))
            .expect("build HttpR2ObjectStore"),
    );
    let dek = generate_r2_dek();
    let nonce = generate_r2_base_nonce();

    // Baseline: serial CWUFD01\0 upload (concurrency = 1).
    state.begin_phase(1);
    let t_serial_up = Instant::now();
    let serial_receipt = upload_sparse_snapshot_to_r2_with_options(
        http_store.as_ref(),
        &local_store,
        "v1",
        &manifest,
        &dek,
        nonce,
        R2ChunkFormat::V1Raw,
        1,
    )
    .await
    .expect("serial V1 upload");
    let serial_up_elapsed = t_serial_up.elapsed();
    assert_eq!(state.total_requests(), chunk_count as usize);
    assert_eq!(
        state.peak_inflight(),
        1,
        "serial R2 PUT baseline must keep peak in-flight concurrency at 1"
    );
    assert_eq!(
        state.overlapped_requests(),
        0,
        "serial R2 PUT baseline must not overlap requests"
    );

    // Parallel CWUFD02/V3 upload (default bounded concurrency = 12).
    state.begin_phase(4);
    let t_par_up = Instant::now();
    let par_receipt = upload_sparse_snapshot_to_r2(
        http_store.as_ref(),
        &local_store,
        "v2",
        &manifest,
        &dek,
        nonce,
    )
    .await
    .expect("parallel V2 upload");
    let par_up_elapsed = t_par_up.elapsed();

    assert_eq!(par_receipt.uploaded_chunks, chunk_count as usize);
    assert_eq!(state.total_requests(), chunk_count as usize);
    assert!(
        state.peak_inflight() >= 4,
        "expected parallel R2 PUT concurrency >= 4, got {}",
        state.peak_inflight()
    );
    assert!(
        state.overlapped_requests() >= 3,
        "expected >= 3 overlapping parallel R2 PUT requests, got {}",
        state.overlapped_requests()
    );
    assert!(
        par_receipt.total_ciphertext_bytes * 2 <= serial_receipt.total_ciphertext_bytes,
        "expected >=50% payload reduction: v2={} vs v1={}",
        par_receipt.total_ciphertext_bytes,
        serial_receipt.total_ciphertext_bytes
    );
    assert!(
        serial_up_elapsed * 2 >= par_up_elapsed * 3,
        "expected >=1.5x upload speedup: serial={serial_up_elapsed:?}, parallel={par_up_elapsed:?}"
    );

    // Compare serial prefetch (concurrency = 1) vs parallel prefetch (concurrency = 8) on R2 GETs.
    let v2_source = Arc::new(
        R2AeadChunkSource::new(
            Arc::clone(&http_store) as Arc<dyn R2ObjectStore>,
            manifest.clone(),
            dek.clone(),
            "v2",
        )
        .expect("v2 source"),
    );

    let serial_cache = Arc::new(CachedChunkSource::new(
        Arc::clone(&v2_source) as Arc<dyn ChunkSource>,
        0,
    ));
    let serial_resolver = Arc::new(InMemoryPageResolver::new(total_memory_bytes as usize));
    let serial_pager = UffdPager::new(manifest.clone(), serial_cache, serial_resolver)
        .expect("serial pager")
        .with_prefetch_concurrency(1);
    state.begin_phase(1);
    let t_serial_get = Instant::now();
    let serial_stats = serial_pager
        .run_background_prefetch()
        .await
        .expect("serial prefetch");
    let serial_get_elapsed = t_serial_get.elapsed();
    assert!(serial_stats.background_complete);
    assert_eq!(state.total_requests(), chunk_count as usize);
    assert_eq!(
        state.peak_inflight(),
        1,
        "serial R2 GET baseline must keep peak in-flight concurrency at 1"
    );
    assert_eq!(
        state.overlapped_requests(),
        0,
        "serial R2 GET baseline must not overlap requests"
    );

    state.begin_phase(4);
    let par_cache = Arc::new(CachedChunkSource::new(
        Arc::clone(&v2_source) as Arc<dyn ChunkSource>,
        0,
    ));
    let par_resolver = Arc::new(InMemoryPageResolver::new(total_memory_bytes as usize));
    let par_pager = UffdPager::new(
        manifest.clone(),
        par_cache,
        Arc::clone(&par_resolver) as Arc<dyn codewire_metal_worker::uffd::PageResolver>,
    )
    .expect("parallel pager")
    .with_prefetch_concurrency(8);
    let t_par_get = Instant::now();
    let par_stats = par_pager
        .run_background_prefetch()
        .await
        .expect("parallel prefetch");
    let par_get_elapsed = t_par_get.elapsed();
    assert!(par_stats.background_complete);
    assert_eq!(par_stats.resolved_chunks, u64::from(chunk_count));
    assert_eq!(state.total_requests(), chunk_count as usize);
    assert!(
        state.peak_inflight() >= 4,
        "expected parallel R2 GET concurrency >= 4, got {}",
        state.peak_inflight()
    );
    assert!(
        state.overlapped_requests() >= 3,
        "expected >= 3 overlapping parallel R2 GET requests, got {}",
        state.overlapped_requests()
    );
    assert!(
        serial_get_elapsed * 2 >= par_get_elapsed * 3,
        "expected >=1.5x prefetch speedup: serial={serial_get_elapsed:?}, parallel={par_get_elapsed:?}"
    );

    // Verify guest RAM matches original chunks byte-for-byte.
    for idx in 0..chunk_count {
        let off = (idx as usize) * (chunk_size as usize);
        let got = par_resolver
            .read_slice(off, chunk_size as usize)
            .expect("read guest slice");
        assert_eq!(got, chunks[&idx]);
    }

    server.abort();
}

struct GatedChunkSource {
    inner: InMemoryChunkStore,
    demand_chunk: u32,
    demand_entered: Arc<Notify>,
    demand_release: Arc<Notify>,
    prefetch_fetches_during_demand: AtomicUsize,
    demand_active: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl ChunkSource for GatedChunkSource {
    async fn fetch_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<Vec<u8>, WorkerError> {
        if chunk_index == self.demand_chunk {
            self.demand_active.store(true, Ordering::Release);
            self.demand_entered.notify_waiters();
            self.demand_release.notified().await;
            self.demand_active.store(false, Ordering::Release);
        } else if self.demand_active.load(Ordering::Acquire) {
            self.prefetch_fetches_during_demand
                .fetch_add(1, Ordering::AcqRel);
        }
        self.inner
            .fetch_chunk(organization_id, snapshot_id, chunk_index)
            .await
    }
}

#[tokio::test]
async fn demand_fault_preempts_parallel_background_prefetch() {
    let chunk_size: u32 = 16 * 1024;
    let chunk_count: u32 = 12;
    let total_memory_bytes = u64::from(chunk_size) * u64::from(chunk_count);

    let mut descriptors = Vec::new();
    let mut chunks = HashMap::new();
    for idx in 0..chunk_count {
        let data = vec![u8::try_from(idx + 1).expect("fill"); chunk_size as usize];
        descriptors.push(ChunkDescriptor {
            chunk_index: idx,
            byte_len: chunk_size,
            sha256_hex: sha256_hex(&data),
        });
        chunks.insert(idx, data);
    }
    let manifest = ChunkManifest {
        snapshot_id: "snap-preempt".into(),
        organization_id: "org-alpha".into(),
        total_memory_bytes,
        chunk_size_bytes: chunk_size,
        present_chunks: descriptors,
        hot_chunks: Vec::new(),
    };
    let inner = InMemoryChunkStore::new();
    inner
        .register_snapshot(manifest.clone(), chunks)
        .expect("register");

    let demand_entered = Arc::new(Notify::new());
    let demand_release = Arc::new(Notify::new());
    let gated = Arc::new(GatedChunkSource {
        inner,
        demand_chunk: 11,
        demand_entered: Arc::clone(&demand_entered),
        demand_release: Arc::clone(&demand_release),
        prefetch_fetches_during_demand: AtomicUsize::new(0),
        demand_active: std::sync::atomic::AtomicBool::new(false),
    });

    let cache = Arc::new(CachedChunkSource::new(
        Arc::clone(&gated) as Arc<dyn ChunkSource>,
        0,
    ));
    let resolver = Arc::new(InMemoryPageResolver::new(total_memory_bytes as usize));
    let pager = Arc::new(
        UffdPager::new(manifest, cache, resolver)
            .expect("pager")
            .with_prefetch_concurrency(4),
    );

    // Start demand fault on chunk 11 and wait until it is actively in flight.
    let pager_demand = Arc::clone(&pager);
    let demand_task = tokio::spawn(async move {
        pager_demand
            .handle_demand_fault(u64::from(chunk_size) * 11)
            .await
    });
    demand_entered.notified().await;

    // Launch background prefetch while demand fault is active.
    let pager_bg = Arc::clone(&pager);
    let bg_task = tokio::spawn(async move { pager_bg.run_background_prefetch().await });

    // Give background workers a chance to run; they must stay paused while demand is active.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        gated.prefetch_fetches_during_demand.load(Ordering::Acquire),
        0,
        "background prefetch must not launch new fetches while a demand fault is active"
    );

    // Release demand fault; both demand fault and background prefetch must complete cleanly.
    demand_release.notify_waiters();
    let demand_res = demand_task
        .await
        .expect("join demand")
        .expect("demand fault succeeds");
    assert_eq!(
        demand_res,
        FaultResolution::CopiedChunk {
            chunk_index: 11,
            byte_len: chunk_size as usize,
        }
    );
    let bg_stats = bg_task
        .await
        .expect("join prefetch")
        .expect("prefetch succeeds");
    assert!(bg_stats.background_complete);
    assert_eq!(bg_stats.resolved_chunks, u64::from(chunk_count));
}

#[tokio::test]
async fn sparse_16mib_file_seek_data_indexes_and_packs_into_tiny_cwufd02_object() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let snap_dir = tmp.path().join("snap-16m-sparse");
    std::fs::create_dir_all(&snap_dir).expect("mkdir");
    let mem_path = snap_dir.join(MEMORY_RANGES_FILENAME);

    let chunk_size = DEFAULT_PACKED_CHUNK_BYTES; // 16 MiB
    let file = File::create(&mem_path).expect("create sparse memory-ranges");
    file.set_len(u64::from(chunk_size)).expect("set_len 16 MiB");

    // Write only two non-zero 4 KiB pages and one explicit zero 4 KiB page inside 16 MiB.
    let page_a = vec![0x42u8; HOST_PAGE_SIZE];
    let page_b = vec![0x99u8; HOST_PAGE_SIZE];
    let page_zero = vec![0u8; HOST_PAGE_SIZE];
    file.write_all_at(&page_a, HOST_PAGE_SIZE as u64 * 3)
        .expect("write page_a");
    file.write_all_at(&page_zero, HOST_PAGE_SIZE as u64 * 500)
        .expect("write page_zero");
    file.write_all_at(&page_b, HOST_PAGE_SIZE as u64 * 3000)
        .expect("write page_b");
    drop(file);

    let disk_store = SparseSnapshotStore::with_chunk_size(tmp.path().to_path_buf(), chunk_size);
    let manifest = disk_store
        .index_snapshot_dir(&snap_dir, "org-alpha", "snap-16m-sparse")
        .expect("index 16 MiB sparse file");
    assert_eq!(manifest.present_chunks.len(), 1);

    let r2 = Arc::new(InMemoryR2ObjectStore::new());
    let dek = generate_r2_dek();
    let nonce = generate_r2_base_nonce();
    let receipt =
        upload_sparse_snapshot_to_r2(r2.as_ref(), &disk_store, "ram", &manifest, &dek, nonce)
            .await
            .expect("upload packed 16 MiB chunk");
    assert_eq!(receipt.uploaded_chunks, 1);
    // 16 MiB logical chunk with only two 4 KiB non-zero pages compresses to < 2 KiB!
    assert!(
        receipt.total_ciphertext_bytes < 4096,
        "expected tiny CWUFD02 object for sparse 16 MiB chunk, got {} bytes",
        receipt.total_ciphertext_bytes
    );

    // Cold wake via R2AeadChunkSource reconstructs exact 16 MiB chunk.
    let r2_source = R2AeadChunkSource::new(
        Arc::clone(&r2) as Arc<dyn R2ObjectStore>,
        manifest,
        dek,
        "ram",
    )
    .expect("create R2AeadChunkSource");
    let restored = r2_source
        .fetch_chunk("org-alpha", "snap-16m-sparse", 0)
        .await
        .expect("fetch and unpack 16 MiB chunk");
    assert_eq!(restored.len(), chunk_size as usize);
    assert_eq!(
        &restored[HOST_PAGE_SIZE * 3..HOST_PAGE_SIZE * 4],
        page_a.as_slice()
    );
    assert_eq!(
        &restored[HOST_PAGE_SIZE * 500..HOST_PAGE_SIZE * 501],
        page_zero.as_slice()
    );
    assert_eq!(
        &restored[HOST_PAGE_SIZE * 3000..HOST_PAGE_SIZE * 3001],
        page_b.as_slice()
    );
}
