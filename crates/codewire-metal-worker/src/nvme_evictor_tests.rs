use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

struct SimulatedFsProbe {
    total_bytes: u64,
    available_bytes: AtomicU64,
}

impl SimulatedFsProbe {
    fn new(total_bytes: u64, available_bytes: u64) -> Self {
        Self {
            total_bytes,
            available_bytes: AtomicU64::new(available_bytes),
        }
    }

    fn set_available(&self, bytes: u64) {
        self.available_bytes.store(bytes, Ordering::Release);
    }

    fn add_available(&self, delta: u64) {
        let _ = self
            .available_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_add(delta).min(self.total_bytes))
            });
    }
}

impl FsSpaceProbe for SimulatedFsProbe {
    fn probe(&self, _path: &Path) -> Result<FsSpaceStats, WorkerError> {
        Ok(FsSpaceStats {
            total_bytes: self.total_bytes,
            available_bytes: self.available_bytes.load(Ordering::Acquire),
        })
    }
}

struct MockTier {
    tier: NvmeEvictionTier,
    entries: Mutex<Vec<u64>>,
    probe: Arc<SimulatedFsProbe>,
    call_log: Arc<Mutex<Vec<NvmeEvictionTier>>>,
}

impl MockTier {
    fn new(
        tier: NvmeEvictionTier,
        entry_sizes: Vec<u64>,
        probe: Arc<SimulatedFsProbe>,
        call_log: Arc<Mutex<Vec<NvmeEvictionTier>>>,
    ) -> Self {
        Self {
            tier,
            entries: Mutex::new(entry_sizes),
            probe,
            call_log,
        }
    }

    fn remaining(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl NvmeCacheEvictionTier for MockTier {
    fn tier(&self) -> NvmeEvictionTier {
        self.tier
    }

    fn evict_for_pressure(&self, target_reclaim_bytes: u64) -> TierEvictionOutcome {
        self.call_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(self.tier);
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut evicted_entries = 0usize;
        let mut reclaimed_bytes = 0u64;
        while reclaimed_bytes < target_reclaim_bytes && !guard.is_empty() {
            let sz = guard.remove(0);
            evicted_entries += 1;
            reclaimed_bytes = reclaimed_bytes.saturating_add(sz);
            self.probe.add_available(sz);
        }
        TierEvictionOutcome {
            evicted_entries,
            reclaimed_bytes,
        }
    }
}

#[test]
fn config_parses_defaults_and_clamps_watermarks_safely() {
    let def = NvmeEvictorConfig::from_raw(None, None, None, None);
    assert_eq!(def.high_watermark_pct, 85);
    assert_eq!(def.low_watermark_pct, 75);
    assert_eq!(def.min_free_bytes, DEFAULT_NVME_MIN_FREE_BYTES);
    assert_eq!(def.poll_interval, Duration::from_secs(30));

    // Low watermark is always clamped strictly below high watermark.
    let clamped = NvmeEvictorConfig::from_raw(Some("80"), Some("95"), Some("0"), Some("1"));
    assert_eq!(clamped.high_watermark_pct, 80);
    assert_eq!(clamped.low_watermark_pct, 79);
    assert_eq!(clamped.min_free_bytes, 0);
    assert_eq!(clamped.poll_interval, Duration::from_secs(5));
}

#[test]
fn pressure_evictor_enforces_hysteresis_and_strict_tier_order_and_metrics() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let total = 100 * GIB;
    // Start at 80% used (20 GiB free): between low (75%) and high (85%) -> MUST NOT evict!
    let probe = Arc::new(SimulatedFsProbe::new(total, 20 * GIB));
    let config = NvmeEvictorConfig {
        high_watermark_pct: 85,
        low_watermark_pct: 75,
        admission_reject_pct: 85,
        min_free_bytes: 5 * GIB,
        poll_interval: Duration::from_secs(30),
    };
    let metrics = Arc::new(NvmeEvictorMetrics::new().unwrap());
    let evictor = NvmePressureEvictor::with_probe(
        config,
        vec![PathBuf::from("/var/lib/cw-metal-worker")],
        Arc::clone(&probe) as Arc<dyn FsSpaceProbe>,
        Arc::clone(&metrics),
    );

    let call_log = Arc::new(Mutex::new(Vec::new()));
    // Register deliberately out of order to prove evictor enforces strict tier priority.
    let golden = Arc::new(MockTier::new(
        NvmeEvictionTier::GoldenSnapshots,
        vec![5 * GIB, 5 * GIB],
        Arc::clone(&probe),
        Arc::clone(&call_log),
    ));
    let oci = Arc::new(MockTier::new(
        NvmeEvictionTier::OciImages,
        vec![5 * GIB, 5 * GIB],
        Arc::clone(&probe),
        Arc::clone(&call_log),
    ));
    let erofs = Arc::new(MockTier::new(
        NvmeEvictionTier::ErofsLayers,
        vec![4 * GIB, 4 * GIB],
        Arc::clone(&probe),
        Arc::clone(&call_log),
    ));
    let uffd = Arc::new(MockTier::new(
        NvmeEvictionTier::UffdChunks,
        vec![3 * GIB, 3 * GIB],
        Arc::clone(&probe),
        Arc::clone(&call_log),
    ));
    evictor.register_tier(Arc::clone(&golden) as Arc<dyn NvmeCacheEvictionTier>);
    evictor.register_tier(Arc::clone(&oci) as Arc<dyn NvmeCacheEvictionTier>);
    evictor.register_tier(Arc::clone(&erofs) as Arc<dyn NvmeCacheEvictionTier>);
    evictor.register_tier(Arc::clone(&uffd) as Arc<dyn NvmeCacheEvictionTier>);

    // 1. At 80% used (hysteresis band): no eviction occurs.
    let idle = evictor.check_and_evict_if_pressured("periodic");
    assert!(!idle.triggered);
    assert_eq!(idle.evicted_entries_total, 0);
    assert!(call_log.lock().unwrap().is_empty());

    // 2. Push to 88% used (12 GiB free -> need 13 GiB to reach 75% / 25 GiB free).
    // Must evict UffdChunks (6 GiB) -> ErofsLayers (8 GiB) = 14 GiB -> 26 GiB free (74% <= 75%),
    // stopping BEFORE touching OciImages or GoldenSnapshots!
    probe.set_available(12 * GIB);
    let report = evictor.check_and_evict_if_pressured("vm_create");
    assert!(report.triggered);
    assert_eq!(report.evicted_entries_total, 4);
    assert_eq!(report.reclaimed_bytes_total, 14 * GIB);
    assert_eq!(report.after.available_bytes, 26 * GIB);
    assert_eq!(
        *call_log.lock().unwrap(),
        vec![NvmeEvictionTier::UffdChunks, NvmeEvictionTier::ErofsLayers]
    );
    assert_eq!(uffd.remaining(), 0);
    assert_eq!(erofs.remaining(), 0);
    assert_eq!(
        oci.remaining(),
        2,
        "OCI images must not be touched once low watermark is met"
    );
    assert_eq!(
        golden.remaining(),
        2,
        "Golden snapshots must not be touched once low watermark is met"
    );

    // 3. Re-running at 74% used (or even 84% used) does NOT trigger eviction (hysteresis!).
    probe.set_available(16 * GIB); // 84% used
    let post = evictor.check_and_evict_if_pressured("oci_pull");
    assert!(!post.triggered);
    assert_eq!(post.evicted_entries_total, 0);

    // 4. Verify Prometheus exposition contains all required metrics & tier labels.
    let prom = metrics.render_prometheus().unwrap();
    assert!(prom.contains("metal_worker_nvme_pressure_evictions_total{tier=\"uffd_chunks\"} 2"));
    assert!(prom.contains("metal_worker_nvme_pressure_evictions_total{tier=\"erofs_layers\"} 2"));
    assert!(prom.contains("metal_worker_nvme_pressure_evictions_total{tier=\"oci_images\"} 0"));
    assert!(
        prom.contains("metal_worker_nvme_pressure_evictions_total{tier=\"golden_snapshots\"} 0")
    );
    assert!(prom.contains("metal_worker_nvme_free_bytes "));
    assert!(prom.contains("metal_worker_nvme_used_percent 84"));
    assert_eq!(metrics.total_evictions(), 4);
    assert_eq!(metrics.total_evicted_bytes(), 14 * GIB);
}

#[test]
fn min_free_bytes_floor_triggers_eviction_even_below_high_watermark_pct() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let total = 20 * GIB;
    // 60% used (8 GiB free), below 85% high watermark, BUT below 10 GiB min_free_bytes floor!
    let probe = Arc::new(SimulatedFsProbe::new(total, 8 * GIB));
    let config = NvmeEvictorConfig {
        high_watermark_pct: 85,
        low_watermark_pct: 75,
        admission_reject_pct: 85,
        min_free_bytes: 10 * GIB,
        poll_interval: Duration::from_secs(30),
    };
    let metrics = Arc::new(NvmeEvictorMetrics::new().unwrap());
    let evictor = NvmePressureEvictor::with_probe(
        config,
        vec![PathBuf::from("/var/lib/cw-metal-worker")],
        Arc::clone(&probe) as Arc<dyn FsSpaceProbe>,
        metrics,
    );
    let call_log = Arc::new(Mutex::new(Vec::new()));
    evictor.register_tier(Arc::new(MockTier::new(
        NvmeEvictionTier::UffdChunks,
        vec![3 * GIB],
        Arc::clone(&probe),
        call_log,
    )));

    let report = evictor.check_and_evict_if_pressured("snapshot_capture");
    assert!(report.triggered);
    assert_eq!(report.evicted_entries_total, 1);
    assert_eq!(report.reclaimed_bytes_total, 3 * GIB);
    assert_eq!(report.after.available_bytes, 11 * GIB);
}

#[test]
fn real_uffd_cache_tier_evicts_lru_chunks_under_pressure() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(NvmeChunkCache::new(dir.path().to_path_buf(), 64 * 1024).unwrap());
    let c0 = vec![0xaa; 4096];
    let c1 = vec![0xbb; 4096];
    let c2 = vec![0xcc; 4096];
    let h0 = crate::uffd::sha256_hex(&c0);
    let h1 = crate::uffd::sha256_hex(&c1);
    let h2 = crate::uffd::sha256_hex(&c2);
    cache.put_by_hash("org-a", &h0, &c0).unwrap();
    cache.put_by_hash("org-a", &h1, &c1).unwrap();
    cache.put_by_hash("org-a", &h2, &c2).unwrap();

    // Simulate 100 KiB disk with 10 KiB free (90% used, target 75% -> need 15 KiB -> evicts all 12 KiB).
    let probe = Arc::new(SimulatedFsProbe::new(100 * 1024, 10 * 1024));
    let config = NvmeEvictorConfig {
        high_watermark_pct: 85,
        low_watermark_pct: 75,
        admission_reject_pct: 85,
        min_free_bytes: 0,
        poll_interval: Duration::from_secs(30),
    };
    let metrics = Arc::new(NvmeEvictorMetrics::new().unwrap());
    let evictor =
        NvmePressureEvictor::with_probe(config, vec![dir.path().to_path_buf()], probe, metrics);
    evictor.register_tier(Arc::new(UffdChunkEvictionTier::new(Arc::clone(&cache))));

    let report = evictor.check_and_evict_if_pressured("periodic");
    assert!(report.triggered);
    assert_eq!(report.evicted_entries_total, 3);
    assert_eq!(report.reclaimed_bytes_total, 12 * 1024);
    assert_eq!(cache.stats().entry_count, 0);
    assert_eq!(cache.stats().current_bytes, 0);
}

struct PartialReclaimTier {
    tier: NvmeEvictionTier,
    reported_bytes: u64,
    actual_freed_bytes: u64,
    probe: Arc<SimulatedFsProbe>,
    call_log: Arc<Mutex<Vec<NvmeEvictionTier>>>,
}

impl NvmeCacheEvictionTier for PartialReclaimTier {
    fn tier(&self) -> NvmeEvictionTier {
        self.tier
    }

    fn evict_for_pressure(&self, _target_reclaim_bytes: u64) -> TierEvictionOutcome {
        self.call_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(self.tier);
        self.probe.add_available(self.actual_freed_bytes);
        TierEvictionOutcome {
            evicted_entries: 1,
            reclaimed_bytes: self.reported_bytes,
        }
    }
}

#[test]
fn pressure_evictor_continues_to_next_tier_when_statvfs_recovers_less_than_reported() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let total = 100 * GIB;
    // 90% used (10 GiB free), need 15 GiB to reach 75% (25 GiB free).
    let probe = Arc::new(SimulatedFsProbe::new(total, 10 * GIB));
    let config = NvmeEvictorConfig {
        high_watermark_pct: 85,
        low_watermark_pct: 75,
        admission_reject_pct: 85,
        min_free_bytes: 0,
        poll_interval: Duration::from_secs(30),
    };
    let metrics = Arc::new(NvmeEvictorMetrics::new().unwrap());
    let evictor = NvmePressureEvictor::with_probe(
        config,
        vec![PathBuf::from("/var/lib/cw-metal-worker")],
        Arc::clone(&probe) as Arc<dyn FsSpaceProbe>,
        metrics,
    );
    let call_log = Arc::new(Mutex::new(Vec::new()));
    // Tier 1 reports 20 GiB reclaimed, but statvfs only frees 3 GiB (e.g. open fds / concurrent writes).
    // Evictor must refresh remaining_reclaim from statvfs (12 GiB) and continue into Tier 2.
    evictor.register_tier(Arc::new(PartialReclaimTier {
        tier: NvmeEvictionTier::UffdChunks,
        reported_bytes: 20 * GIB,
        actual_freed_bytes: 3 * GIB,
        probe: Arc::clone(&probe),
        call_log: Arc::clone(&call_log),
    }));
    evictor.register_tier(Arc::new(MockTier::new(
        NvmeEvictionTier::ErofsLayers,
        vec![12 * GIB],
        Arc::clone(&probe),
        Arc::clone(&call_log),
    )));
    evictor.register_tier(Arc::new(MockTier::new(
        NvmeEvictionTier::OciImages,
        vec![10 * GIB],
        Arc::clone(&probe),
        Arc::clone(&call_log),
    )));

    let report = evictor.check_and_evict_if_pressured("vm_create");
    assert!(report.triggered);
    assert_eq!(report.after.available_bytes, 25 * GIB);
    assert_eq!(
        *call_log.lock().unwrap(),
        vec![NvmeEvictionTier::UffdChunks, NvmeEvictionTier::ErofsLayers]
    );
}

struct MultiRootProbe {
    stats_by_root: Mutex<std::collections::HashMap<PathBuf, FsSpaceStats>>,
}

impl FsSpaceProbe for MultiRootProbe {
    fn probe(&self, path: &Path) -> Result<FsSpaceStats, WorkerError> {
        self.stats_by_root
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(path)
            .copied()
            .ok_or_else(|| WorkerError::NotFound(path.display().to_string()))
    }
}

#[test]
fn multi_root_probe_triggers_on_most_pressured_root() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let root_ok = PathBuf::from("/var/lib/cw-metal-worker");
    let root_hot = PathBuf::from("/mnt/nvme-cache");
    let mut map = std::collections::HashMap::new();
    map.insert(
        root_ok.clone(),
        FsSpaceStats {
            total_bytes: 100 * GIB,
            available_bytes: 60 * GIB, // 40% used
        },
    );
    map.insert(
        root_hot.clone(),
        FsSpaceStats {
            total_bytes: 100 * GIB,
            available_bytes: 10 * GIB, // 90% used
        },
    );
    let probe = Arc::new(MultiRootProbe {
        stats_by_root: Mutex::new(map),
    });
    let config = NvmeEvictorConfig {
        high_watermark_pct: 85,
        low_watermark_pct: 75,
        admission_reject_pct: 85,
        min_free_bytes: 0,
        poll_interval: Duration::from_secs(30),
    };
    let metrics = Arc::new(NvmeEvictorMetrics::new().unwrap());
    let evictor = NvmePressureEvictor::with_probe(
        config,
        vec![root_ok, root_hot],
        probe,
        Arc::clone(&metrics),
    );

    let report = evictor.check_and_evict_if_pressured("periodic");
    assert!(report.triggered);
    assert_eq!(report.before.used_percent(), 90);
    assert_eq!(report.before.available_bytes, 10 * GIB);
    let prom = metrics.render_prometheus().unwrap();
    assert!(prom.contains("metal_worker_nvme_used_percent 90"));
}

#[test]
fn concurrent_eviction_passes_serialize_and_do_not_double_evict() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let probe = Arc::new(SimulatedFsProbe::new(100 * GIB, 10 * GIB)); // 90% used
    let config = NvmeEvictorConfig {
        high_watermark_pct: 85,
        low_watermark_pct: 75,
        admission_reject_pct: 85,
        min_free_bytes: 0,
        poll_interval: Duration::from_secs(30),
    };
    let metrics = Arc::new(NvmeEvictorMetrics::new().unwrap());
    let evictor = Arc::new(NvmePressureEvictor::with_probe(
        config,
        vec![PathBuf::from("/var/lib/cw-metal-worker")],
        Arc::clone(&probe) as Arc<dyn FsSpaceProbe>,
        Arc::clone(&metrics),
    ));
    let call_log = Arc::new(Mutex::new(Vec::new()));
    evictor.register_tier(Arc::new(MockTier::new(
        NvmeEvictionTier::UffdChunks,
        vec![15 * GIB, 15 * GIB],
        Arc::clone(&probe),
        Arc::clone(&call_log),
    )));

    let handles: Vec<_> = (0..4)
        .map(|_| {
            let ev = Arc::clone(&evictor);
            std::thread::spawn(move || ev.check_and_evict_if_pressured("vm_create"))
        })
        .collect();
    let reports: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();

    let triggered_count = reports.iter().filter(|r| r.triggered).count();
    assert_eq!(
        triggered_count, 1,
        "only the first serialized pass should evict once low watermark is recovered"
    );
    assert_eq!(metrics.total_evictions(), 1);
    assert_eq!(metrics.total_evicted_bytes(), 15 * GIB);
}

#[test]
fn pressure_evictor_advances_to_next_tier_on_zero_statvfs_delta() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let total = 100 * GIB;
    // 90% used (10 GiB free), need 15 GiB to reach 75% (25 GiB free).
    let probe = Arc::new(SimulatedFsProbe::new(total, 10 * GIB));
    let config = NvmeEvictorConfig {
        high_watermark_pct: 85,
        low_watermark_pct: 75,
        admission_reject_pct: 85,
        min_free_bytes: 0,
        poll_interval: Duration::from_secs(30),
    };
    let metrics = Arc::new(NvmeEvictorMetrics::new().unwrap());
    let evictor = NvmePressureEvictor::with_probe(
        config,
        vec![PathBuf::from("/var/lib/cw-metal-worker")],
        Arc::clone(&probe) as Arc<dyn FsSpaceProbe>,
        metrics,
    );
    let call_log = Arc::new(Mutex::new(Vec::new()));
    // Tier 1 reports 20 GiB >= 15 GiB reclaimed, yet statvfs shows 0 bytes freed
    // (open FDs or deferred XFS reclaim). Evictor must refresh remaining_reclaim
    // and advance into Tier 2 instead of stalling with remaining_reclaim == 0.
    evictor.register_tier(Arc::new(PartialReclaimTier {
        tier: NvmeEvictionTier::UffdChunks,
        reported_bytes: 20 * GIB,
        actual_freed_bytes: 0,
        probe: Arc::clone(&probe),
        call_log: Arc::clone(&call_log),
    }));
    evictor.register_tier(Arc::new(MockTier::new(
        NvmeEvictionTier::ErofsLayers,
        vec![15 * GIB],
        Arc::clone(&probe),
        Arc::clone(&call_log),
    )));

    let report = evictor.check_and_evict_if_pressured("vm_create");
    assert!(report.triggered);
    assert_eq!(report.after.available_bytes, 25 * GIB);
    assert_eq!(
        *call_log.lock().unwrap(),
        vec![NvmeEvictionTier::UffdChunks, NvmeEvictionTier::ErofsLayers]
    );
}

struct MultiMountProbe {
    stats_by_root: Mutex<std::collections::HashMap<PathBuf, FsSpaceStats>>,
    devs_by_root: std::collections::HashMap<PathBuf, u64>,
}

impl FsSpaceProbe for MultiMountProbe {
    fn probe(&self, path: &Path) -> Result<FsSpaceStats, WorkerError> {
        self.stats_by_root
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(path)
            .copied()
            .ok_or_else(|| WorkerError::NotFound(path.display().to_string()))
    }

    fn dev_id(&self, path: &Path) -> Option<u64> {
        self.devs_by_root.get(path).copied()
    }
}

struct DevScopedMockTier {
    tier: NvmeEvictionTier,
    dev: u64,
    reclaim_bytes: u64,
    call_log: Arc<Mutex<Vec<NvmeEvictionTier>>>,
}

impl NvmeCacheEvictionTier for DevScopedMockTier {
    fn tier(&self) -> NvmeEvictionTier {
        self.tier
    }

    fn backing_dev(&self) -> Option<u64> {
        Some(self.dev)
    }

    fn evict_for_pressure(&self, _target_reclaim_bytes: u64) -> TierEvictionOutcome {
        self.call_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(self.tier);
        TierEvictionOutcome {
            evicted_entries: 1,
            reclaimed_bytes: self.reclaim_bytes,
        }
    }
}

#[test]
fn multi_mount_eviction_scopes_tiers_to_pressured_st_dev() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let root_main = PathBuf::from("/var/lib/cw-metal-worker");
    let root_cache = PathBuf::from("/mnt/nvme-cache");
    let mut stats = std::collections::HashMap::new();
    stats.insert(
        root_main.clone(),
        FsSpaceStats {
            total_bytes: 100 * GIB,
            available_bytes: 60 * GIB, // 40% used (healthy)
        },
    );
    stats.insert(
        root_cache.clone(),
        FsSpaceStats {
            total_bytes: 100 * GIB,
            available_bytes: 10 * GIB, // 90% used (pressured)
        },
    );
    let mut devs = std::collections::HashMap::new();
    devs.insert(root_main.clone(), 1);
    devs.insert(root_cache.clone(), 2);

    let probe = Arc::new(MultiMountProbe {
        stats_by_root: Mutex::new(stats),
        devs_by_root: devs,
    });
    let config = NvmeEvictorConfig {
        high_watermark_pct: 85,
        low_watermark_pct: 75,
        admission_reject_pct: 85,
        min_free_bytes: 0,
        poll_interval: Duration::from_secs(30),
    };
    let metrics = Arc::new(NvmeEvictorMetrics::new().unwrap());
    let evictor =
        NvmePressureEvictor::with_probe(config, vec![root_main, root_cache], probe, metrics);
    let call_log = Arc::new(Mutex::new(Vec::new()));
    // UffdChunks lives on dev 2 (pressured); ErofsLayers & OciImages live on dev 1 (healthy).
    evictor.register_tier(Arc::new(DevScopedMockTier {
        tier: NvmeEvictionTier::UffdChunks,
        dev: 2,
        reclaim_bytes: 5 * GIB,
        call_log: Arc::clone(&call_log),
    }));
    evictor.register_tier(Arc::new(DevScopedMockTier {
        tier: NvmeEvictionTier::ErofsLayers,
        dev: 1,
        reclaim_bytes: 10 * GIB,
        call_log: Arc::clone(&call_log),
    }));
    evictor.register_tier(Arc::new(DevScopedMockTier {
        tier: NvmeEvictionTier::OciImages,
        dev: 1,
        reclaim_bytes: 10 * GIB,
        call_log: Arc::clone(&call_log),
    }));

    let report = evictor.check_and_evict_if_pressured("vm_create");
    assert!(report.triggered);
    assert_eq!(
        *call_log.lock().unwrap(),
        vec![NvmeEvictionTier::UffdChunks],
        "tiers on healthy mount st_dev=1 must not be evicted when only st_dev=2 is pressured"
    );
}

#[tokio::test]
async fn check_and_evict_if_pressured_async_runs_on_blocking_pool() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let caller_thread = std::thread::current().id();
    let observed_thread = Arc::new(Mutex::new(None));

    struct ThreadRecordingTier {
        observed: Arc<Mutex<Option<std::thread::ThreadId>>>,
    }
    impl NvmeCacheEvictionTier for ThreadRecordingTier {
        fn tier(&self) -> NvmeEvictionTier {
            NvmeEvictionTier::UffdChunks
        }
        fn evict_for_pressure(&self, _target_reclaim_bytes: u64) -> TierEvictionOutcome {
            *self.observed.lock().unwrap_or_else(PoisonError::into_inner) =
                Some(std::thread::current().id());
            TierEvictionOutcome {
                evicted_entries: 1,
                reclaimed_bytes: 15 * GIB,
            }
        }
    }

    let probe = Arc::new(SimulatedFsProbe::new(100 * GIB, 10 * GIB));
    let config = NvmeEvictorConfig {
        high_watermark_pct: 85,
        low_watermark_pct: 75,
        admission_reject_pct: 85,
        min_free_bytes: 0,
        poll_interval: Duration::from_secs(30),
    };
    let metrics = Arc::new(NvmeEvictorMetrics::new().unwrap());
    let evictor = Arc::new(NvmePressureEvictor::with_probe(
        config,
        vec![PathBuf::from("/var/lib/cw-metal-worker")],
        probe,
        metrics,
    ));
    evictor.register_tier(Arc::new(ThreadRecordingTier {
        observed: Arc::clone(&observed_thread),
    }));

    let report = evictor
        .check_and_evict_if_pressured_async("vm_create")
        .await;
    assert!(report.triggered);
    let ran_on = observed_thread
        .lock()
        .unwrap()
        .expect("tier eviction must have run");
    assert_ne!(
        ran_on, caller_thread,
        "eviction must run off the Tokio async worker thread via spawn_blocking"
    );
}

#[tokio::test]
async fn admission_gate_fails_closed_above_85_pct_after_eviction_and_reports_disk_pressure() {
    use crate::cgroup::InMemoryCgroupManager;
    use crate::manager::{MetalVmManager, WorkerConfig};
    use crate::netns::InMemoryNetnsManager;
    use crate::types::{CreateVmRequest, LaunchMode, VmResources};
    use crate::vmm::InProcessVmmBackend;

    const GIB: u64 = 1024 * 1024 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let total = 100 * GIB;
    // 88% used (12 GiB free) with NO evictable cache entries -> remains >85% after eviction!
    let probe = Arc::new(SimulatedFsProbe::new(total, 12 * GIB));
    let config = NvmeEvictorConfig {
        high_watermark_pct: 85,
        low_watermark_pct: 75,
        admission_reject_pct: 85,
        min_free_bytes: 0,
        poll_interval: Duration::from_secs(30),
    };
    let worker_cfg = WorkerConfig {
        node_name: "metal-node-nvme-gate".into(),
        state_root: dir.path().join("state"),
        kernel_path: dir.path().join("vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 32,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: 100_000,
    };
    let mgr = MetalVmManager::new(
        worker_cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(InProcessVmmBackend::new()),
    )
    .unwrap();
    let evictor = Arc::new(NvmePressureEvictor::with_probe(
        config,
        vec![dir.path().join("state")],
        Arc::clone(&probe) as Arc<dyn FsSpaceProbe>,
        mgr.nvme_evictor_metrics(),
    ));
    let mgr = mgr.with_nvme_evictor(Arc::clone(&evictor));

    let make_req = |vm_id: &str| CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-nvme".into(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 1,
            memory_mib: 1_024,
            disk_gib: 32,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "d".repeat(48),
        egress_token: "e".repeat(48),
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
    };

    // 1. At 88% used: capacity advertises disk_pressured = true, create_vm refuses fail-closed.
    let cap_pressured = mgr.capacity();
    assert!(cap_pressured.disk_pressured);
    assert_eq!(cap_pressured.nvme_used_percent, Some(88));
    assert_eq!(cap_pressured.nvme_available_bytes, Some(12 * GIB));

    let err = mgr.create_vm(make_req("vm-refused")).await.unwrap_err();
    assert!(
        matches!(err, WorkerError::CapacityExhausted(_)),
        "expected CapacityExhausted, got {err:?}"
    );
    assert_eq!(evictor.metrics().admission_rejections(), 1);
    let prom = mgr.render_metrics().unwrap();
    assert!(prom.contains("metal_worker_nvme_admission_rejections_total 1"));
    assert!(prom.contains("metal_worker_nvme_disk_pressured 1"));

    // 2. Once space recovers to 80% used (20 GiB free <= 85%): capacity clears
    //    disk_pressured and create_vm succeeds.
    probe.set_available(20 * GIB);
    let cap_healthy = mgr.capacity();
    assert!(!cap_healthy.disk_pressured);
    assert_eq!(cap_healthy.nvme_used_percent, Some(80));
    mgr.create_vm(make_req("vm-admitted"))
        .await
        .expect("VM placement must succeed once NVMe recovers below 85%");
}

#[test]
fn admission_gate_fails_closed_when_statvfs_probe_errors() {
    struct FailingProbe;
    impl FsSpaceProbe for FailingProbe {
        fn probe(&self, _path: &Path) -> Result<FsSpaceStats, WorkerError> {
            Err(WorkerError::Io(std::io::Error::other("simulated EIO")))
        }
        fn dev_id(&self, _path: &Path) -> Option<u64> {
            None
        }
    }

    let metrics = Arc::new(NvmeEvictorMetrics::new().unwrap());
    let evictor = NvmePressureEvictor::with_probe(
        NvmeEvictorConfig::default(),
        vec![PathBuf::from("/var/lib/cw-metal-worker")],
        Arc::new(FailingProbe),
        Arc::clone(&metrics),
    );
    let snap = evictor.disk_pressure_snapshot();
    assert!(snap.pressured);
    assert!(snap.probe_failed);
    assert!(snap.stats.is_none());

    let report = evictor.check_and_evict_if_pressured("vm_create");
    assert!(report.admission_denied);
    assert!(report.probe_failed);
    assert_eq!(metrics.admission_rejections(), 1);
}

#[tokio::test]
async fn async_live_restore_and_capture_hydrate_enforce_nvme_admission_gate() {
    use crate::cgroup::InMemoryCgroupManager;
    use crate::manager::{MetalVmManager, WorkerConfig};
    use crate::netns::InMemoryNetnsManager;
    use crate::types::{
        CaptureClearingState, CaptureRecord, CaptureStageKind, CaptureVolumeMode, CreateVmRequest,
        HydrateCaptureDiskR2Request, LaunchMode, VmResources,
    };
    use crate::vmm::InProcessVmmBackend;

    const GIB: u64 = 1024 * 1024 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let total = 100 * GIB;
    // 88% used (12 GiB free) -> >85% admission gate active.
    let probe = Arc::new(SimulatedFsProbe::new(total, 12 * GIB));
    let config = NvmeEvictorConfig {
        high_watermark_pct: 85,
        low_watermark_pct: 75,
        admission_reject_pct: 85,
        min_free_bytes: 0,
        poll_interval: Duration::from_secs(30),
    };
    let snapshot_root = dir.path().join("snapshots");
    let worker_cfg = WorkerConfig {
        node_name: "metal-node-nvme-bypass".into(),
        state_root: dir.path().join("state"),
        kernel_path: dir.path().join("vmlinux"),
        snapshot_root: snapshot_root.clone(),
        total_vcpus: 32,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: 100_000,
    };
    let mgr = MetalVmManager::new(
        worker_cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(InProcessVmmBackend::new()),
    )
    .unwrap();
    let evictor = Arc::new(NvmePressureEvictor::with_probe(
        config,
        vec![dir.path().join("state")],
        Arc::clone(&probe) as Arc<dyn FsSpaceProbe>,
        mgr.nvme_evictor_metrics(),
    ));
    let mgr = Arc::new(mgr.with_nvme_evictor(Arc::clone(&evictor)));

    // 1. Async live-restore path in `create_vm_for_http_with_sync` must fail closed.
    let async_restore_req = CreateVmRequest {
        vm_id: "vm-async-restore-denied".into(),
        environment_id: "env-async-restore".into(),
        organization_id: "org-nvme".into(),
        claim_uid: "claim-async-restore".into(),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 1,
            memory_mib: 1_024,
            disk_gib: 32,
        },
        launch_mode: LaunchMode::CaptureRestore {
            capture_name: "cap-source".into(),
            restore_generation: Some(1),
        },
        daemon_token: "d".repeat(48),
        egress_token: "e".repeat(48),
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
    };
    let err = mgr
        .create_vm_for_http_with_sync(async_restore_req, false)
        .await
        .unwrap_err();
    assert!(
        matches!(err, WorkerError::CapacityExhausted(_)),
        "expected CapacityExhausted on async live-restore under >85% NVMe, got {err:?}"
    );
    assert_eq!(evictor.metrics().admission_rejections(), 1);

    // 2. `hydrate_capture_disk_from_r2` for a missing capture must fail closed
    //    before creating any staging directory.
    let hydrate_req = HydrateCaptureDiskR2Request {
        organization_id: "org-nvme".into(),
        presigned_get_url: "https://example.invalid/capture.raw.zst.enc".into(),
        dek_hex: zeroize::Zeroizing::new("a".repeat(64)),
        expected_sha256_hex: None,
        parent_capture_name: None,
    };
    let err = mgr
        .hydrate_capture_disk_from_r2("cap-hydrate-denied", &hydrate_req)
        .await
        .unwrap_err();
    assert!(
        matches!(err, WorkerError::CapacityExhausted(_)),
        "expected CapacityExhausted on R2 capture hydration under >85% NVMe, got {err:?}"
    );
    assert_eq!(evictor.metrics().admission_rejections(), 2);
    if snapshot_root.exists() {
        let staging_entries: Vec<_> = std::fs::read_dir(&snapshot_root)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".staging-hydrate-")
            })
            .collect();
        assert!(
            staging_entries.is_empty(),
            "denied hydration must not create staging directories"
        );
    }

    // 3. Idempotent hydration of an already-present local `Kept` capture for
    //    the same organization consumes no new NVMe space and still succeeds.
    let existing_dir = snapshot_root.join("cap-existing");
    std::fs::create_dir_all(&existing_dir).unwrap();
    let existing_record = CaptureRecord {
        capture_name: "cap-existing".into(),
        source_vm_id: "vm-src".into(),
        organization_id: "org-nvme".into(),
        node_name: "metal-node-nvme-bypass".into(),
        stage: CaptureStageKind::Kept,
        volume_mode: CaptureVolumeMode::StandardVm,
        size_bytes: 4096,
        clearing_state: CaptureClearingState::Succeeded { report: None },
        already_exists: false,
        dm_thin_snapshot: false,
    };
    std::fs::write(
        existing_dir.join("capture-meta.json"),
        serde_json::to_vec(&existing_record).unwrap(),
    )
    .unwrap();
    let hydrated = mgr
        .hydrate_capture_disk_from_r2("cap-existing", &hydrate_req)
        .await
        .expect("already-present local capture should return idempotently even under pressure");
    assert!(hydrated.already_exists);
}
