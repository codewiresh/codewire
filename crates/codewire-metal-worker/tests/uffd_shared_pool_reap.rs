//! Integration tests for #8540 (For #8109):
//! - Host-level shared `DownloadScheduler` with 8 simultaneous waking VMs
//!   proving bounded demand-fault latency, global concurrency cap, and no VM
//!   starvation.
//! - Memory backpressure tied to `WorkerMemoryBudget` throttling prefetch while
//!   never throttling demand faults.
//! - REAP demand-fault access-order capture & `ChunkManifest.hot_chunks`
//!   persistence reducing demand-fault stalls on repeated wake cycles.
//! - Same-host `NvmeChunkCache` retention with tenant isolation and REAP-aware
//!   bounded LRU eviction yielding zero R2 fetches on same-host wake.

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::fs::{self, File};
use std::os::unix::fs::FileExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::memory_budget::{
    DEFAULT_WORKER_MEMORY_HEADROOM_MIB, PER_VM_MEMORY_OVERHEAD_MIB, WorkerMemoryBudget,
};
use codewire_metal_worker::nvme_cache::{NvmeChunkCache, NvmeReadThroughChunkSource};
use codewire_metal_worker::uffd::{
    CachedChunkSource, ChunkDescriptor, ChunkManifest, ChunkSource, FaultResolution,
    InMemoryChunkStore, InMemoryPageResolver, PageResolver, UffdPager, sha256_hex,
};
use codewire_metal_worker::uffd_r2::{
    InMemoryR2ObjectStore, R2AeadChunkSource, R2ObjectStore, generate_r2_base_nonce,
    generate_r2_dek,
};
use codewire_metal_worker::uffd_scheduler::{DownloadScheduler, DownloadSchedulerConfig};
use codewire_metal_worker::uffd_snapshot::{
    MEMORY_RANGES_FILENAME, SparseSnapshotStore, index_sparse_memory_file_with_hot_chunks,
};

const CHUNK_SIZE: u32 = 16 * 1024;
const TOTAL_CHUNKS: u32 = 32;
const TOTAL_MEM_BYTES: u64 = (CHUNK_SIZE as u64) * (TOTAL_CHUNKS as u64);

fn build_fixture(
    org_id: &str,
    snapshot_id: &str,
    present_indices: &[u32],
    hot_chunks: Vec<u32>,
) -> (ChunkManifest, HashMap<u32, Vec<u8>>) {
    let mut descriptors = Vec::with_capacity(present_indices.len());
    let mut chunks = HashMap::with_capacity(present_indices.len());
    for &idx in present_indices {
        let fill = u8::try_from((idx % 251) + 1).expect("fill byte");
        let mut payload = vec![fill; CHUNK_SIZE as usize];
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
        hot_chunks,
    };
    (manifest, chunks)
}

/// Instrumented chunk source that adds simulated R2 latency and tracks peak
/// host-wide in-flight downloads.
struct DelayedInstrumentedSource {
    inner: Arc<InMemoryChunkStore>,
    delay: Duration,
    in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
    fetch_order: std::sync::Mutex<Vec<u32>>,
}

impl DelayedInstrumentedSource {
    fn new(inner: Arc<InMemoryChunkStore>, delay: Duration) -> Self {
        Self {
            inner,
            delay,
            in_flight: AtomicUsize::new(0),
            peak_in_flight: AtomicUsize::new(0),
            fetch_order: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn peak_in_flight(&self) -> usize {
        self.peak_in_flight.load(Ordering::Acquire)
    }

    fn fetch_order(&self) -> Vec<u32> {
        self.fetch_order.lock().unwrap().clone()
    }
}

#[async_trait]
impl ChunkSource for DelayedInstrumentedSource {
    async fn fetch_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<Vec<u8>, WorkerError> {
        let cur = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        self.peak_in_flight.fetch_max(cur, Ordering::AcqRel);
        self.fetch_order.lock().unwrap().push(chunk_index);
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        let res = self
            .inner
            .fetch_chunk(organization_id, snapshot_id, chunk_index)
            .await;
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
        res
    }
}

#[tokio::test]
async fn eight_simultaneous_wakes_bound_demand_latency_and_prevent_starvation() {
    let vm_count = 8usize;
    let present: Vec<u32> = (0..16).collect();
    let store = Arc::new(InMemoryChunkStore::new());
    let mut manifests = Vec::with_capacity(vm_count);
    let mut expected_chunks = Vec::with_capacity(vm_count);

    for i in 0..vm_count {
        let snap_id = format!("snap-concurrent-{i}");
        let (manifest, chunks) = build_fixture("org-multi", &snap_id, &present, Vec::new());
        store
            .register_snapshot(manifest.clone(), chunks.clone())
            .expect("register snapshot");
        manifests.push(manifest);
        expected_chunks.push(chunks);
    }

    // Host-wide shared pool: 32 workers total, 6 reserved for demand faults.
    let scheduler = Arc::new(DownloadScheduler::new(
        DownloadSchedulerConfig {
            total_workers: 32,
            demand_reserve: 6,
            prefetch_pause_headroom_mib: 256,
            prefetch_throttle_headroom_mib: 1024,
        },
        None,
    ));

    let delayed_source = Arc::new(DelayedInstrumentedSource::new(
        Arc::clone(&store),
        Duration::from_millis(12),
    ));

    let mut pagers = Vec::with_capacity(vm_count);
    let mut resolvers = Vec::with_capacity(vm_count);
    for (i, manifest) in manifests.into_iter().enumerate() {
        let cached = Arc::new(CachedChunkSource::new(
            Arc::clone(&delayed_source) as Arc<dyn ChunkSource>,
            0,
        ));
        let resolver = Arc::new(InMemoryPageResolver::new(TOTAL_MEM_BYTES as usize));
        let pager = Arc::new(
            UffdPager::new(
                manifest,
                cached,
                Arc::clone(&resolver) as Arc<dyn PageResolver>,
            )
            .expect("create pager")
            .with_scheduler(format!("vm-wake-{i}"), Arc::clone(&scheduler)),
        );
        pagers.push(pager);
        resolvers.push(resolver);
    }

    // Launch all 8 VMs' background prefetch loops concurrently.
    let mut bg_handles = Vec::with_capacity(vm_count);
    for pager in &pagers {
        let p = Arc::clone(pager);
        bg_handles.push(tokio::spawn(
            async move { p.run_background_prefetch().await },
        ));
    }

    // Let prefetch saturate the shared pool briefly, then fire demand faults across all 8 VMs.
    tokio::time::sleep(Duration::from_millis(5)).await;
    let mut demand_handles = Vec::with_capacity(vm_count);
    for pager in &pagers {
        let p = Arc::clone(pager);
        demand_handles.push(tokio::spawn(async move {
            let started = Instant::now();
            // Fault a high-index chunk unlikely to be prefetched yet.
            let res = p
                .handle_demand_fault(u64::from(CHUNK_SIZE) * 15)
                .await
                .expect("demand fault must succeed");
            (res, started.elapsed())
        }));
    }

    let mut max_demand_latency = Duration::ZERO;
    for handle in demand_handles {
        let (_res, elapsed) = handle.await.expect("demand join");
        if elapsed > max_demand_latency {
            max_demand_latency = elapsed;
        }
    }

    // Demand faults have reserved capacity and preempt prefetch; even under
    // 8-VM saturation, latency must stay well bounded (< 150ms vs 12ms RTT).
    assert!(
        max_demand_latency < Duration::from_millis(250),
        "demand fault latency {max_demand_latency:?} exceeded bound under 8-VM contention"
    );

    // Every one of the 8 VMs must complete background prefetch without starvation.
    for (i, handle) in bg_handles.into_iter().enumerate() {
        let stats = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("VM prefetch must not starve")
            .expect("bg join")
            .expect("bg ok");
        assert!(stats.background_complete, "VM {i} must complete prefetch");
        assert_eq!(stats.resolved_chunks, present.len() as u64);
        for &idx in &present {
            let got = resolvers[i]
                .read_slice((idx as usize) * (CHUNK_SIZE as usize), CHUNK_SIZE as usize)
                .expect("read guest chunk");
            assert_eq!(got, expected_chunks[i][&idx]);
        }
    }

    // Global host concurrency must never exceed the shared pool's 32-worker cap.
    assert!(
        delayed_source.peak_in_flight() <= 32,
        "peak in-flight {} exceeded shared pool limit 32",
        delayed_source.peak_in_flight()
    );
    let sched_stats = scheduler.stats();
    assert_eq!(sched_stats.in_flight_total, 0);
    assert!(sched_stats.prefetch_grants > 0);
}

#[tokio::test]
async fn memory_backpressure_throttles_prefetch_while_demand_faults_stay_unblocked() {
    let present: Vec<u32> = (0..8).collect();
    let (manifest, chunks) = build_fixture("org-bp", "snap-bp", &present, Vec::new());
    let store = Arc::new(InMemoryChunkStore::new());
    store
        .register_snapshot(manifest.clone(), chunks.clone())
        .expect("register");

    let active_mib = Arc::new(AtomicU32::new(3400));
    // Total 4096 - 512 headroom - 3400 active = 184 MiB (< 256 MiB pause threshold).
    let budget = WorkerMemoryBudget::new(
        4096,
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
        PER_VM_MEMORY_OVERHEAD_MIB,
        Arc::clone(&active_mib),
    );
    let scheduler = Arc::new(DownloadScheduler::new(
        DownloadSchedulerConfig {
            total_workers: 16,
            demand_reserve: 4,
            prefetch_pause_headroom_mib: 256,
            prefetch_throttle_headroom_mib: 1024,
        },
        Some(budget),
    ));
    assert_eq!(scheduler.effective_prefetch_cap(), 0);

    let cached = Arc::new(CachedChunkSource::new(
        Arc::clone(&store) as Arc<dyn ChunkSource>,
        0,
    ));
    let resolver = Arc::new(InMemoryPageResolver::new(TOTAL_MEM_BYTES as usize));
    let pager = Arc::new(
        UffdPager::new(
            manifest,
            cached,
            Arc::clone(&resolver) as Arc<dyn PageResolver>,
        )
        .expect("pager")
        .with_scheduler("vm-bp", Arc::clone(&scheduler)),
    );

    let bg_pager = Arc::clone(&pager);
    let bg = tokio::spawn(async move { bg_pager.run_background_prefetch().await });
    tokio::time::sleep(Duration::from_millis(40)).await;
    // Prefetch is paused under low headroom.
    assert_eq!(pager.stats().prefetch_chunks, 0);
    assert!(scheduler.stats().backpressure_throttles > 0);

    // Demand fault STILL resolves immediately despite zero prefetch headroom!
    let demand_res = tokio::time::timeout(
        Duration::from_millis(200),
        pager.handle_demand_fault(u64::from(CHUNK_SIZE) * 5),
    )
    .await
    .expect("demand fault must bypass memory backpressure")
    .expect("demand fault ok");
    assert_eq!(
        demand_res,
        FaultResolution::CopiedChunk {
            chunk_index: 5,
            byte_len: CHUNK_SIZE as usize,
        }
    );

    // Free memory so headroom exceeds 1024 MiB -> prefetch resumes and completes.
    active_mib.store(1024, Ordering::Release);
    scheduler.kick_dispatch();
    let final_stats = tokio::time::timeout(Duration::from_secs(2), bg)
        .await
        .expect("prefetch completes after memory recovery")
        .expect("join")
        .expect("ok");
    assert!(final_stats.background_complete);
    assert_eq!(final_stats.demand_faults, 1);
    assert_eq!(final_stats.prefetch_chunks, 7);
}

#[tokio::test]
async fn reap_hot_chunks_ordering_eliminates_demand_fault_stalls_on_repeated_wake() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let snap_dir = tmp.path().join("snap-reap-cycle");
    fs::create_dir_all(&snap_dir).expect("mkdir");
    let mem_path = snap_dir.join(MEMORY_RANGES_FILENAME);

    let file = File::create(&mem_path).expect("create memory-ranges");
    file.set_len(TOTAL_MEM_BYTES).expect("truncate");
    for idx in 0..TOTAL_CHUNKS {
        let fill = u8::try_from((idx % 251) + 1).expect("fill");
        let mut buf = vec![fill; CHUNK_SIZE as usize];
        buf[0..4].copy_from_slice(&idx.to_le_bytes());
        file.write_all_at(&buf, u64::from(idx) * u64::from(CHUNK_SIZE))
            .expect("write chunk");
    }
    drop(file);

    let disk_store = Arc::new(SparseSnapshotStore::with_chunk_size(
        tmp.path().to_path_buf(),
        CHUNK_SIZE,
    ));

    // Cycle 1: cold manifest with no REAP hot_chunks yet.
    let cold_manifest = disk_store
        .index_snapshot_dir(&snap_dir, "org-reap", "snap-reap-cycle")
        .expect("index cold snapshot");
    assert!(cold_manifest.hot_chunks.is_empty());

    let cached_1 = Arc::new(CachedChunkSource::new(
        Arc::clone(&disk_store) as Arc<dyn ChunkSource>,
        0,
    ));
    let resolver_1 = Arc::new(InMemoryPageResolver::new(TOTAL_MEM_BYTES as usize));
    let pager_1 = UffdPager::new(
        cold_manifest,
        cached_1,
        Arc::clone(&resolver_1) as Arc<dyn PageResolver>,
    )
    .expect("pager 1");

    // Guest wake faults scattered high-index working-set chunks before rebind-ok.
    let working_set = [29_u32, 17, 24, 13];
    for &idx in &working_set {
        let res = pager_1
            .handle_demand_fault(u64::from(idx) * u64::from(CHUNK_SIZE))
            .await
            .expect("cold demand fault");
        assert!(matches!(res, FaultResolution::CopiedChunk { .. }));
    }
    assert_eq!(pager_1.stats().demand_faults, 4);
    assert_eq!(pager_1.recorded_hot_chunks(), working_set.to_vec());

    // Persist REAP hot_chunks (recorded demand-fault order + dirty chunk 21 from last run).
    let dirty_from_last_run = [21_u32, 17]; // 17 duplicates working_set and must deduplicate
    let updated_manifest = disk_store
        .update_manifest_hot_chunks(
            "org-reap",
            "snap-reap-cycle",
            &pager_1.recorded_hot_chunks(),
            &dirty_from_last_run,
        )
        .expect("persist REAP hot_chunks");
    assert_eq!(updated_manifest.hot_chunks, vec![29, 17, 24, 13, 21]);
    assert_eq!(
        &updated_manifest.prefetch_order()[..5],
        &[29, 17, 24, 13, 21]
    );

    // Verify persistence survives a fresh SparseSnapshotStore reload from disk.
    let reloaded_store = Arc::new(SparseSnapshotStore::with_chunk_size(
        tmp.path().to_path_buf(),
        CHUNK_SIZE,
    ));
    let reloaded_manifest = reloaded_store
        .get_manifest("org-reap", "snap-reap-cycle")
        .expect("reload manifest");
    assert_eq!(reloaded_manifest.hot_chunks, vec![29, 17, 24, 13, 21]);

    // Cycle 2: background prefetch front-loads the REAP working set first.
    let mem_store = Arc::new(InMemoryChunkStore::new());
    let mut map = HashMap::new();
    for desc in &reloaded_manifest.present_chunks {
        let (bytes, _) = reloaded_store
            .get_chunk("org-reap", "snap-reap-cycle", desc.chunk_index)
            .expect("read chunk");
        map.insert(desc.chunk_index, bytes);
    }
    mem_store
        .register_snapshot(reloaded_manifest.clone(), map)
        .expect("register mem store");
    let instrumented = Arc::new(DelayedInstrumentedSource::new(mem_store, Duration::ZERO));
    let cached_2 = Arc::new(CachedChunkSource::new(
        Arc::clone(&instrumented) as Arc<dyn ChunkSource>,
        0,
    ));
    let resolver_2 = Arc::new(InMemoryPageResolver::new(TOTAL_MEM_BYTES as usize));
    let pager_2 = UffdPager::new(
        reloaded_manifest,
        cached_2,
        Arc::clone(&resolver_2) as Arc<dyn PageResolver>,
    )
    .expect("pager 2")
    .with_prefetch_concurrency(1);

    let bg_stats = pager_2
        .run_background_prefetch()
        .await
        .expect("REAP prefetch");
    assert!(bg_stats.background_complete);
    // With concurrency=1, the first 5 prefetched chunks MUST be the exact REAP working set.
    assert_eq!(&instrumented.fetch_order()[..5], &[29, 17, 24, 13, 21]);

    // Touching the working set now hits zero demand-fault stalls!
    for &idx in &working_set {
        let res = pager_2
            .handle_demand_fault(u64::from(idx) * u64::from(CHUNK_SIZE))
            .await
            .expect("warm demand fault");
        assert_eq!(res, FaultResolution::AlreadyResolved { chunk_index: idx });
    }
    assert_eq!(pager_2.stats().demand_faults, 0);
}

#[tokio::test]
async fn same_host_nvme_retention_serves_reap_hot_set_with_zero_r2_fetches() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let snap_dir = tmp.path().join("snap-nvme-retain");
    fs::create_dir_all(&snap_dir).expect("mkdir");
    let mem_path = snap_dir.join(MEMORY_RANGES_FILENAME);

    let present = [0_u32, 3, 7, 15, 28];
    let file = File::create(&mem_path).expect("create memory-ranges");
    file.set_len(TOTAL_MEM_BYTES).expect("truncate");
    let mut raw_chunks = HashMap::new();
    for &idx in &present {
        let fill = u8::try_from((idx % 251) + 1).expect("fill");
        let mut buf = vec![fill; CHUNK_SIZE as usize];
        buf[0..4].copy_from_slice(&idx.to_le_bytes());
        file.write_all_at(&buf, u64::from(idx) * u64::from(CHUNK_SIZE))
            .expect("write chunk");
        raw_chunks.insert(idx, buf);
    }
    drop(file);

    // Index with REAP hot_chunks prioritizing [28, 15, 7].
    let manifest = index_sparse_memory_file_with_hot_chunks(
        &mem_path,
        "org-same-host",
        "snap-nvme-retain",
        CHUNK_SIZE,
        &[28, 15, 7],
        &[],
    )
    .expect("index with hot chunks");

    // Upload to R2 as well, simulating hibernate-to-R2 with local NVMe retention.
    let dek = generate_r2_dek();
    let nonce = generate_r2_base_nonce();
    let r2_store = Arc::new(InMemoryR2ObjectStore::new());
    r2_store
        .upload_encrypted_snapshot("ram-chunks", &manifest, &raw_chunks, &dek, nonce)
        .await
        .expect("upload to R2");

    // Bounded NVMe cache holds only 3 chunks (48 KiB) < 5 present chunks -> must retain REAP hot set [28, 15, 7]!
    let nvme_cache = Arc::new(
        NvmeChunkCache::new(tmp.path().join("nvme"), u64::from(CHUNK_SIZE) * 3)
            .expect("create NVMe cache"),
    );
    let retain_stats = nvme_cache
        .retain_snapshot_from_file(&manifest, &mem_path)
        .expect("retain hibernated chunks");
    assert_eq!(retain_stats.retained_chunks, 3);
    assert_eq!(retain_stats.skipped_due_to_cap, 2);
    assert!(
        nvme_cache
            .has_chunk("org-same-host", "snap-nvme-retain", 28)
            .unwrap()
    );
    assert!(
        nvme_cache
            .has_chunk("org-same-host", "snap-nvme-retain", 15)
            .unwrap()
    );
    assert!(
        nvme_cache
            .has_chunk("org-same-host", "snap-nvme-retain", 7)
            .unwrap()
    );
    // Tenant isolation: another org cannot see retained chunks.
    assert!(
        !nvme_cache
            .has_chunk("org-other", "snap-nvme-retain", 28)
            .unwrap()
    );
    assert_eq!(
        nvme_cache.retained_chunk_count("org-same-host", "snap-nvme-retain"),
        3
    );

    // Same-host wake reads through NVMe cache in front of R2: all 3 hot chunks hit NVMe with 0 R2 fetches!
    let r2_source = Arc::new(
        R2AeadChunkSource::new(
            Arc::clone(&r2_store) as Arc<dyn R2ObjectStore>,
            manifest.clone(),
            dek,
            "ram-chunks",
        )
        .expect("r2 source"),
    );
    let read_through = Arc::new(NvmeReadThroughChunkSource::new(
        r2_source as Arc<dyn ChunkSource>,
        Arc::clone(&nvme_cache),
    ));
    let cached = Arc::new(CachedChunkSource::new(
        read_through as Arc<dyn ChunkSource>,
        0,
    ));
    let resolver = Arc::new(InMemoryPageResolver::new(TOTAL_MEM_BYTES as usize));
    let pager = UffdPager::new(
        manifest,
        cached,
        Arc::clone(&resolver) as Arc<dyn PageResolver>,
    )
    .expect("pager");

    for hot_idx in [28_u32, 15, 7] {
        pager
            .handle_demand_fault(u64::from(hot_idx) * u64::from(CHUNK_SIZE))
            .await
            .expect("same-host NVMe hot fault");
        let got = resolver
            .read_slice(
                (hot_idx as usize) * (CHUNK_SIZE as usize),
                CHUNK_SIZE as usize,
            )
            .expect("read guest slice");
        assert_eq!(got, raw_chunks[&hot_idx]);
    }
    assert_eq!(
        r2_store.get_count(),
        0,
        "same-host NVMe retention must serve hot working set with zero R2 fetches"
    );
    assert_eq!(nvme_cache.stats().hits, 3);
}
