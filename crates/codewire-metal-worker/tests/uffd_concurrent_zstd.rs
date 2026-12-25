//! Integration tests for Wave 1 P0 #2 (#8109, #8538):
//! - Bounded concurrent `AsyncFd` UFFD demand-fault workers eliminating
//!   single-threaded `block_on()` head-of-line serialization across vCPUs.
//! - Strict at-most-once fail-closed `FatalFaultCallback` termination under
//!   concurrent UFFD/AEAD/R2 errors without kernel `handle_userfault()` deadlock.
//! - Native `libzstd` + `ruzstd` cross-codec parity, `CWUFD01\0`/`CWUFD02\0`
//!   decode parity, strict zip-bomb output caps, and throughput sanity.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::uffd::{
    ChunkDescriptor, ChunkManifest, ChunkSource, HOST_PAGE_SIZE, probe_uffd_capability, sha256_hex,
};
use codewire_metal_worker::uffd_bridge::{UffdBridge, UffdFallbackPolicy};
use codewire_metal_worker::uffd_packed::{
    DEFAULT_PACKED_CHUNK_BYTES, R2_CHUNK_MAGIC_V2, compress_zstd_level1, decompress_zstd_bounded,
    decrypt_r2_chunk_v2, encrypt_r2_chunk_v2, zstd_backend_name,
};
use codewire_metal_worker::uffd_r2::{
    InMemoryR2ObjectStore, R2_CHUNK_MAGIC, R2AeadChunkSource, R2ObjectStore, decrypt_r2_chunk,
    encrypt_r2_chunk, generate_r2_base_nonce, generate_r2_dek, r2_chunk_object_key,
};

const TEST_CHUNK_SIZE: u32 = 64 * 1024;

struct DelayedChunkSource {
    chunks: HashMap<u32, Vec<u8>>,
    delay: Duration,
    fail_chunk: Option<u32>,
    inflight: AtomicUsize,
    peak_inflight: AtomicUsize,
}

impl DelayedChunkSource {
    fn new(chunks: HashMap<u32, Vec<u8>>, delay: Duration, fail_chunk: Option<u32>) -> Self {
        Self {
            chunks,
            delay,
            fail_chunk,
            inflight: AtomicUsize::new(0),
            peak_inflight: AtomicUsize::new(0),
        }
    }

    fn peak_inflight(&self) -> usize {
        self.peak_inflight.load(Ordering::Acquire)
    }

    fn record_enter(&self) {
        let cur = self.inflight.fetch_add(1, Ordering::AcqRel) + 1;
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
    }
}

#[async_trait]
impl ChunkSource for DelayedChunkSource {
    async fn fetch_chunk(
        &self,
        _organization_id: &str,
        _snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<Vec<u8>, WorkerError> {
        self.record_enter();
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        self.inflight.fetch_sub(1, Ordering::AcqRel);
        if self.fail_chunk == Some(chunk_index) {
            return Err(WorkerError::EpochFencingViolation(format!(
                "injected AEAD/R2 failure on chunk {chunk_index}"
            )));
        }
        self.chunks
            .get(&chunk_index)
            .cloned()
            .ok_or_else(|| WorkerError::NotFound(format!("chunk {chunk_index}")))
    }
}

fn make_fixture(snapshot_id: &str, chunk_count: u32) -> (ChunkManifest, HashMap<u32, Vec<u8>>) {
    let mut present_chunks = Vec::with_capacity(chunk_count as usize);
    let mut chunks = HashMap::with_capacity(chunk_count as usize);
    for idx in 0..chunk_count {
        let fill = u8::try_from((idx % 251) + 1).expect("fill byte");
        let mut data = vec![fill; TEST_CHUNK_SIZE as usize];
        data[0..4].copy_from_slice(&idx.to_le_bytes());
        present_chunks.push(ChunkDescriptor {
            chunk_index: idx,
            byte_len: TEST_CHUNK_SIZE,
            sha256_hex: sha256_hex(&data),
        });
        chunks.insert(idx, data);
    }
    let manifest = ChunkManifest {
        snapshot_id: snapshot_id.to_owned(),
        organization_id: "org-concurrent".to_owned(),
        total_memory_bytes: u64::from(TEST_CHUNK_SIZE) * u64::from(chunk_count),
        chunk_size_bytes: TEST_CHUNK_SIZE,
        present_chunks,
        hot_chunks: Vec::new(),
    };
    (manifest, chunks)
}

async fn run_concurrent_fault_scenario() {
    let cap = probe_uffd_capability();
    if !cap.supported {
        return;
    }

    let (manifest, chunks) = make_fixture("snap-concurrent-faults", 8);
    let delay = Duration::from_millis(80);
    let source = Arc::new(DelayedChunkSource::new(chunks.clone(), delay, None));

    let bridge = Arc::new(
        UffdBridge::start_with_capability(
            manifest,
            Arc::clone(&source) as Arc<dyn ChunkSource>,
            0,
            UffdFallbackPolicy::FailClosed,
            false,
            cap,
        )
        .expect("start real KernelUffd bridge"),
    );

    // Spawn 4 concurrent OS threads simulating 4 vCPUs faulting on 4 distinct
    // chunks simultaneously.
    let barrier = Arc::new(std::sync::Barrier::new(4));
    let start = Instant::now();
    let mut handles = Vec::with_capacity(4);
    for chunk_idx in [0u32, 2, 5, 7] {
        let bridge_c = Arc::clone(&bridge);
        let barrier_c = Arc::clone(&barrier);
        let expected = chunks[&chunk_idx].clone();
        handles.push(std::thread::spawn(move || {
            barrier_c.wait();
            let offset = (chunk_idx as usize) * (TEST_CHUNK_SIZE as usize);
            let got = bridge_c
                .read_guest_bytes(offset, TEST_CHUNK_SIZE as usize)
                .expect("concurrent kernel UFFD read");
            assert_eq!(got, expected);
        }));
    }

    for handle in handles {
        handle.join().expect("reader thread joined cleanly");
    }
    let elapsed = start.elapsed();

    // A single-threaded synchronous `block_on()` loop would cap `peak_inflight`
    // at 1 and take >= 4 * 80 ms = 320 ms. Concurrent `AsyncFd` fault workers
    // resolve all 4 faults in parallel.
    assert!(
        source.peak_inflight() >= 2,
        "expected concurrent UFFD fault resolution (peak_inflight >= 2), got {}",
        source.peak_inflight()
    );
    assert!(
        elapsed < Duration::from_millis(280),
        "expected parallel fault resolution (< 280 ms for 4x80 ms faults), elapsed={elapsed:?}"
    );
    assert_eq!(bridge.stats().demand_faults, 4);

    if let Ok(mut owned) = Arc::try_unwrap(bridge) {
        owned.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn async_fd_uffd_resolves_multi_vcpu_faults_concurrently_on_multithread_runtime() {
    run_concurrent_fault_scenario().await;
}

#[tokio::test]
async fn async_fd_uffd_resolves_multi_vcpu_faults_concurrently_on_current_thread_runtime() {
    run_concurrent_fault_scenario().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_fault_error_fires_fatal_callback_once_and_wakes_all_blocked_readers() {
    let cap = probe_uffd_capability();
    if !cap.supported {
        return;
    }

    let (manifest, chunks) = make_fixture("snap-concurrent-fatal", 4);
    let source = Arc::new(DelayedChunkSource::new(
        chunks,
        Duration::from_millis(40),
        Some(1),
    ));
    let fatal_calls = Arc::new(AtomicUsize::new(0));
    let fatal_calls_cb = Arc::clone(&fatal_calls);

    let bridge = Arc::new(
        UffdBridge::start_with_capability_and_fault_handler(
            manifest,
            Arc::clone(&source) as Arc<dyn ChunkSource>,
            0,
            UffdFallbackPolicy::FailClosed,
            false,
            cap,
            Some(Arc::new(move |_reason: &str| {
                fatal_calls_cb.fetch_add(1, Ordering::AcqRel);
            })),
        )
        .expect("start real KernelUffd bridge"),
    );

    let barrier = Arc::new(std::sync::Barrier::new(3));
    let mut join_handles = Vec::with_capacity(3);
    for chunk_idx in [0u32, 1, 2] {
        let bridge_c = Arc::clone(&bridge);
        let barrier_c = Arc::clone(&barrier);
        join_handles.push(tokio::task::spawn_blocking(move || {
            barrier_c.wait();
            let offset = (chunk_idx as usize) * (TEST_CHUNK_SIZE as usize);
            bridge_c.read_guest_bytes(offset, TEST_CHUNK_SIZE as usize)
        }));
    }

    let mut saw_err = false;
    for handle in join_handles {
        let res = tokio::time::timeout(Duration::from_secs(3), handle)
            .await
            .expect("reader must wake promptly on fatal UFFD abort (no kernel deadlock)")
            .expect("spawn_blocking join");
        if res.is_err() {
            saw_err = true;
        }
    }

    assert!(
        saw_err,
        "failing chunk reader must observe fatal UFFD error"
    );
    assert_eq!(
        fatal_calls.load(Ordering::Acquire),
        1,
        "FatalFaultCallback must fire exactly once"
    );
    assert!(bridge.fatal_error().is_some());
    assert!(bridge.pager().is_cancelled());

    if let Ok(mut owned) = Arc::try_unwrap(bridge) {
        owned.shutdown();
    }
}

#[tokio::test]
async fn cwufd01_and_cwufd02_decode_parity_and_zip_bomb_cap() {
    let chunk_size = DEFAULT_PACKED_CHUNK_BYTES; // 16 MiB
    let mut logical = vec![0u8; chunk_size as usize];
    // Populate 25% of pages with realistic structured data; leave 75% zero.
    for page_idx in (0..(chunk_size as usize / HOST_PAGE_SIZE)).step_by(4) {
        let base = page_idx * HOST_PAGE_SIZE;
        for (off, byte) in logical[base..base + HOST_PAGE_SIZE].iter_mut().enumerate() {
            *byte = u8::try_from(((page_idx * 17 + off / 8) % 251) + 1).expect("byte");
        }
    }

    let desc = ChunkDescriptor {
        chunk_index: 0,
        byte_len: chunk_size,
        sha256_hex: sha256_hex(&logical),
    };
    let manifest = ChunkManifest {
        snapshot_id: "snap-parity-16m".into(),
        organization_id: "org-parity".into(),
        total_memory_bytes: u64::from(chunk_size),
        chunk_size_bytes: chunk_size,
        present_chunks: vec![desc.clone()],
        hot_chunks: Vec::new(),
    };
    let dek = generate_r2_dek();
    let nonce = generate_r2_base_nonce();

    let v1_sealed = encrypt_r2_chunk(
        &dek,
        nonce,
        "org-parity",
        "snap-parity-16m",
        &desc,
        &logical,
    )
    .expect("encrypt CWUFD01");
    let v2_sealed = encrypt_r2_chunk_v2(
        &dek,
        nonce,
        "org-parity",
        "snap-parity-16m",
        chunk_size,
        &desc,
        &logical,
    )
    .expect("encrypt CWUFD02");

    assert_eq!(&v1_sealed[..8], &R2_CHUNK_MAGIC);
    assert_eq!(&v2_sealed[..8], &R2_CHUNK_MAGIC_V2);

    let v1_plain = decrypt_r2_chunk(&dek, "org-parity", "snap-parity-16m", &desc, &v1_sealed)
        .expect("decrypt CWUFD01");
    let t0 = Instant::now();
    let v2_plain = decrypt_r2_chunk_v2(
        &dek,
        "org-parity",
        "snap-parity-16m",
        chunk_size,
        &desc,
        &v2_sealed,
    )
    .expect("decrypt CWUFD02");
    let decode_elapsed = t0.elapsed();

    assert_eq!(v1_plain, logical);
    assert_eq!(v2_plain, logical);

    // Also verify `R2AeadChunkSource` (including spawn_blocking path for >64 KiB)
    // serves both CWUFD01 and CWUFD02 identically.
    let store = Arc::new(InMemoryR2ObjectStore::new());
    let key = r2_chunk_object_key("ram", "org-parity", "snap-parity-16m", 0).expect("key");
    let source = R2AeadChunkSource::new(
        Arc::clone(&store) as Arc<dyn R2ObjectStore>,
        manifest,
        dek,
        "ram",
    )
    .expect("R2AeadChunkSource");

    store.put_object(&key, v1_sealed).await.expect("put v1");
    let fetched_v1 = source
        .fetch_chunk("org-parity", "snap-parity-16m", 0)
        .await
        .expect("fetch v1");
    assert_eq!(fetched_v1, logical);

    store.put_object(&key, v2_sealed).await.expect("put v2");
    let fetched_v2 = source
        .fetch_chunk("org-parity", "snap-parity-16m", 0)
        .await
        .expect("fetch v2");
    assert_eq!(fetched_v2, logical);

    // Strict zip-bomb output-cap defense holds under active codec backend.
    let bomb = compress_zstd_level1(&vec![0u8; 1024 * 1024]);
    let err = decompress_zstd_bounded(&bomb, 64 * 1024)
        .expect_err("zip-bomb exceeding cap must fail closed");
    assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

    // Sanity print for benchmark visibility (`--nocapture`).
    let backend = zstd_backend_name();
    let mib_per_s = 16.0 / decode_elapsed.as_secs_f64().max(1e-6);
    eprintln!(
        "CWUFD02 16 MiB decode ({backend}): {:?} ({mib_per_s:.1} MiB/s)",
        decode_elapsed
    );
}
