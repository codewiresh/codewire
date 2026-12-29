use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use super::*;

struct StaticUpstream {
    payload: Vec<u8>,
    fetches: AtomicUsize,
}

#[async_trait]
impl ChunkSource for StaticUpstream {
    async fn fetch_chunk(
        &self,
        _organization_id: &str,
        _snapshot_id: &str,
        _chunk_index: u32,
    ) -> Result<Vec<u8>, WorkerError> {
        self.fetches.fetch_add(1, Ordering::AcqRel);
        Ok(self.payload.clone())
    }
}

#[test]
fn nvme_cache_enforces_lru_cap_atomic_write_and_tenant_isolation() {
    let dir = tempfile::tempdir().expect("tempdir");
    // Capacity for exactly 2 x 4 KiB chunks.
    let cache = NvmeChunkCache::new(dir.path().to_path_buf(), 8192).expect("create cache");

    let c0 = vec![0x10; 4096];
    let c1 = vec![0x20; 4096];
    let c2 = vec![0x30; 4096];

    assert!(cache.put("org-a", "snap-1", 0, &c0).expect("put 0"));
    assert!(cache.put("org-a", "snap-1", 1, &c1).expect("put 1"));
    assert_eq!(cache.stats().current_bytes, 8192);

    // Touch chunk 0 so chunk 1 becomes the LRU victim.
    assert_eq!(
        cache.get("org-a", "snap-1", 0).expect("get 0"),
        Some(c0.clone())
    );
    assert_eq!(cache.stats().hits, 1);

    // Insert chunk 2: must evict chunk 1 (LRU), keeping chunk 0 and 2.
    assert!(cache.put("org-a", "snap-1", 2, &c2).expect("put 2"));
    assert_eq!(cache.stats().evictions, 1);
    assert_eq!(cache.stats().current_bytes, 8192);
    assert_eq!(cache.get("org-a", "snap-1", 1).expect("get 1"), None);
    assert_eq!(cache.get("org-a", "snap-1", 0).expect("get 0"), Some(c0));
    assert_eq!(cache.get("org-a", "snap-1", 2).expect("get 2"), Some(c2));

    // Different org with identical snapshot_id or identical chunk hash must be isolated.
    assert_eq!(cache.get("org-b", "snap-1", 0).expect("get org-b"), None);
    assert_eq!(
        cache
            .get_by_hash("org-b", &sha256_hex(&vec![0x10; 4096]))
            .expect("get_by_hash org-b"),
        None
    );
}

#[test]
fn nvme_cache_deduplicates_identical_chunks_within_org_and_isolates_across_orgs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = NvmeChunkCache::new(dir.path().to_path_buf(), 16384).expect("create cache");
    let data = vec![0xab; 4096];
    let digest = sha256_hex(&data);

    // Two snapshots of org-a storing the same chunk share one CAS entry (4096 bytes).
    assert!(cache.put("org-a", "snap-1", 0, &data).expect("put snap-1"));
    assert!(cache.put("org-a", "snap-2", 5, &data).expect("put snap-2"));
    assert_eq!(cache.stats().entry_count, 1);
    assert_eq!(cache.stats().current_bytes, 4096);
    assert_eq!(
        cache.get_by_hash("org-a", &digest).expect("get by hash"),
        Some(data.clone())
    );

    // org-b storing identical bytes gets its own isolated CAS entry (8192 bytes total).
    assert!(cache.put("org-b", "snap-1", 0, &data).expect("put org-b"));
    assert_eq!(cache.stats().entry_count, 2);
    assert_eq!(cache.stats().current_bytes, 8192);
    assert_ne!(
        cache.chunk_path_by_hash("org-a", &digest).unwrap(),
        cache.chunk_path_by_hash("org-b", &digest).unwrap()
    );
}

#[test]
fn nvme_cache_treats_corrupted_file_as_safe_miss_and_unlinks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = NvmeChunkCache::new(dir.path().to_path_buf(), 16384).expect("create cache");
    let data = vec![0x42; 4096];
    let digest = sha256_hex(&data);

    assert!(cache.put_by_hash("org-a", &digest, &data).expect("put"));
    let path = cache.chunk_path_by_hash("org-a", &digest).expect("path");
    assert!(path.is_file());

    // Simulate power-loss corruption (zeroed/partial bytes) without fsync.
    fs::write(&path, vec![0x00; 4096]).expect("corrupt chunk");

    assert_eq!(
        cache.get_by_hash("org-a", &digest).expect("get corrupted"),
        None
    );
    assert!(!path.exists(), "corrupted chunk file must be unlinked");
    assert_eq!(cache.stats().corrupt_misses, 1);
    assert_eq!(cache.stats().entry_count, 0);
    assert_eq!(cache.stats().current_bytes, 0);
}

#[test]
fn nvme_cache_rehydrates_from_disk_by_mtime_cleans_tmps_and_enforces_cap() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_path_buf();

    let c_old = vec![0x11; 4096];
    let c_mid = vec![0x22; 4096];
    let c_new = vec![0x33; 4096];
    let h_old = sha256_hex(&c_old);
    let h_mid = sha256_hex(&c_mid);
    let h_new = sha256_hex(&c_new);

    {
        let cache = NvmeChunkCache::new(root.clone(), 16384).expect("create initial cache");
        assert!(cache.put_by_hash("org-a", &h_old, &c_old).unwrap());
        assert!(cache.put_by_hash("org-a", &h_mid, &c_mid).unwrap());
        assert!(cache.put_by_hash("org-a", &h_new, &c_new).unwrap());

        // Set explicit mtimes: old < mid < new.
        let now = SystemTime::now();
        for (hash, age_secs) in [(&h_old, 300_u64), (&h_mid, 200), (&h_new, 100)] {
            let p = cache.chunk_path_by_hash("org-a", hash).unwrap();
            let f = OpenOptions::new().write(true).open(&p).unwrap();
            f.set_modified(now - Duration::from_secs(age_secs)).unwrap();
        }

        // Plant a stale crash-leftover temp file in one of the shard dirs.
        let parent = cache
            .chunk_path_by_hash("org-a", &h_new)
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        fs::write(parent.join(".deadbeef.tmp.999.1"), b"partial").unwrap();
    }

    // Restart worker with a tighter 8 KiB cap: must rehydrate mid + new,
    // evict oldest (old), and clean the stale `.tmp.` file.
    let restarted = NvmeChunkCache::new(root, 8192).expect("rehydrate cache");
    assert_eq!(restarted.stats().entry_count, 2);
    assert_eq!(restarted.stats().current_bytes, 8192);
    assert_eq!(restarted.get_by_hash("org-a", &h_old).unwrap(), None);
    assert_eq!(restarted.get_by_hash("org-a", &h_mid).unwrap(), Some(c_mid));
    assert_eq!(restarted.get_by_hash("org-a", &h_new).unwrap(), Some(c_new));
}

#[test]
fn nvme_cache_evict_bytes_reclaims_lru_entries_progressively() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = NvmeChunkCache::new(dir.path().to_path_buf(), 16384).expect("create cache");
    let c0 = vec![0x01; 4096];
    let c1 = vec![0x02; 4096];
    let c2 = vec![0x03; 4096];
    let h0 = sha256_hex(&c0);
    let h1 = sha256_hex(&c1);
    let h2 = sha256_hex(&c2);

    cache.put_by_hash("org-a", &h0, &c0).unwrap();
    cache.put_by_hash("org-a", &h1, &c1).unwrap();
    cache.put_by_hash("org-a", &h2, &c2).unwrap();
    // Touch h0 so eviction order is h1 -> h2 -> h0.
    assert_eq!(cache.get_by_hash("org-a", &h0).unwrap(), Some(c0.clone()));

    let (evicted, reclaimed) = cache.evict_bytes(4096);
    assert_eq!(evicted, 1);
    assert_eq!(reclaimed, 4096);
    assert_eq!(cache.get_by_hash("org-a", &h1).unwrap(), None);
    assert_eq!(cache.get_by_hash("org-a", &h2).unwrap(), Some(c2));
    assert_eq!(cache.get_by_hash("org-a", &h0).unwrap(), Some(c0));
}

#[tokio::test]
async fn nvme_read_through_writes_asynchronously_and_hits_by_content_hash_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_path_buf();
    let payload = vec![0x77; 4096];
    let digest = sha256_hex(&payload);

    let manifest = ChunkManifest {
        organization_id: "org-a".to_owned(),
        snapshot_id: "snap-1".to_owned(),
        total_memory_bytes: 4096,
        chunk_size_bytes: 4096,
        present_chunks: vec![crate::uffd::ChunkDescriptor {
            chunk_index: 0,
            byte_len: 4096,
            sha256_hex: digest.clone(),
        }],
        hot_chunks: vec![0],
    };

    let upstream = Arc::new(StaticUpstream {
        payload: payload.clone(),
        fetches: AtomicUsize::new(0),
    });

    {
        let cache = Arc::new(NvmeChunkCache::new(root.clone(), 16384).unwrap());
        let rt = NvmeReadThroughChunkSource::with_manifest(
            Arc::clone(&upstream) as Arc<dyn ChunkSource>,
            Arc::clone(&cache),
            manifest.clone(),
        );
        let got = rt.fetch_chunk("org-a", "snap-1", 0).await.unwrap();
        assert_eq!(got, payload);
        assert_eq!(upstream.fetches.load(Ordering::Acquire), 1);

        // Drain background writer before simulating restart.
        cache.flush_pending_writes();
        assert_eq!(cache.stats().writes, 1);
    }

    // After worker restart with a new snapshot_id referencing the same chunk hash,
    // read-through must hit rehydrated NVMe cache with 0 upstream fetches!
    let restarted = Arc::new(NvmeChunkCache::new(root, 16384).unwrap());
    let mut manifest2 = manifest;
    manifest2.snapshot_id = "snap-2".to_owned();
    let rt2 = NvmeReadThroughChunkSource::with_manifest(
        Arc::clone(&upstream) as Arc<dyn ChunkSource>,
        restarted,
        manifest2,
    );
    let hit = rt2.fetch_chunk("org-a", "snap-2", 0).await.unwrap();
    assert_eq!(hit, payload);
    assert_eq!(
        upstream.fetches.load(Ordering::Acquire),
        1,
        "rehydrated content-addressed NVMe cache must serve hit with 0 new upstream fetches"
    );
}

#[test]
fn nvme_cache_rejects_path_traversal_inputs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = NvmeChunkCache::new(dir.path().to_path_buf(), 8192).expect("create cache");

    assert!(cache.chunk_path("../escape", "snap-1", 0).is_err());
    assert!(cache.chunk_path("org-a", "../escape", 0).is_err());
    assert!(cache.chunk_path("org/a", "snap-1", 0).is_err());
    assert!(cache.chunk_path("org-a", "snap/1", 0).is_err());
    assert!(cache.chunk_path_by_hash("org-a", "../not-a-sha").is_err());
    assert!(cache.chunk_path_by_hash("org-a", &"G".repeat(64)).is_err());
    assert!(cache.put("../escape", "snap-1", 0, &[1u8; 4096]).is_err());
}

#[test]
fn snapshot_index_is_pruned_on_lru_and_pressure_eviction() {
    let dir = tempfile::tempdir().expect("tempdir");
    // Cap at 2 chunks (8 KiB).
    let cache = NvmeChunkCache::new(dir.path().to_path_buf(), 8192).expect("create cache");

    // Insert 10 distinct chunks across snapshots; LRU eviction must prune
    // evicted entries from both `snapshot_index` and `content_to_snapshots` so
    // memory stays strictly bounded to live entries.
    for i in 0..10u32 {
        let data = vec![u8::try_from(i + 1).unwrap(); 4096];
        assert!(cache.put("org-a", &format!("snap-{i}"), i, &data).unwrap());
    }
    assert_eq!(cache.stats().entry_count, 2);
    assert_eq!(
        cache.snapshot_index_len(),
        2,
        "snapshot_index must not leak entries after LRU eviction"
    );
    assert_eq!(cache.content_to_snapshots_len(), 2);

    // Bind a second snapshot to the same content hash as snap-9 (dedup), then
    // pressure-evict everything; all bindings must be pruned to 0.
    let dup_data = vec![10u8; 4096];
    assert!(cache.put("org-a", "snap-dup", 0, &dup_data).unwrap());
    assert_eq!(cache.stats().entry_count, 2);
    assert_eq!(cache.snapshot_index_len(), 3);

    let (evicted, _) = cache.evict_bytes(16384);
    assert_eq!(evicted, 2);
    assert_eq!(cache.stats().entry_count, 0);
    assert_eq!(
        cache.snapshot_index_len(),
        0,
        "pressure eviction must prune all snapshot_index bindings"
    );
    assert_eq!(cache.content_to_snapshots_len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_through_fetch_chunk_offloads_nvme_read_via_spawn_blocking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = Arc::new(NvmeChunkCache::new(dir.path().to_path_buf(), 16384).unwrap());
    let payload = vec![0x5a_u8; 4096];
    let digest = sha256_hex(&payload);
    cache.put_by_hash("org-a", &digest, &payload).unwrap();

    let manifest = ChunkManifest {
        organization_id: "org-a".to_owned(),
        snapshot_id: "snap-blocking".to_owned(),
        total_memory_bytes: 4096,
        chunk_size_bytes: 4096,
        present_chunks: vec![crate::uffd::ChunkDescriptor {
            chunk_index: 0,
            byte_len: 4096,
            sha256_hex: digest,
        }],
        hot_chunks: vec![0],
    };
    let upstream = Arc::new(StaticUpstream {
        payload: vec![0xff_u8; 4096],
        fetches: AtomicUsize::new(0),
    });
    let rt = NvmeReadThroughChunkSource::with_manifest(
        Arc::clone(&upstream) as Arc<dyn ChunkSource>,
        cache,
        manifest,
    );

    let got = rt.fetch_chunk("org-a", "snap-blocking", 0).await.unwrap();
    assert_eq!(got, payload);
    assert_eq!(upstream.fetches.load(Ordering::Acquire), 0);
}
