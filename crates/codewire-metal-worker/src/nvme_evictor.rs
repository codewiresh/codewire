//! Unified `statvfs` NVMe free-space watermark pressure evictor and Prometheus
//! telemetry across `cw-metal-worker` local caches (#9039).
//!
//! Monitors available space on `/var/lib/cw-metal-worker` (and any separately
//! mounted cache root such as `CW_METAL_NVME_CACHE_DIR`). When used capacity
//! reaches or exceeds `high_watermark_pct` (default 85%) or available bytes
//! drop below `min_free_bytes` (default 10 GiB), progressively evicts
//! unreferenced entries in strict priority order:
//!
//! 1. UFFD NVMe read-through chunk cache ([`crate::nvme_cache::NvmeChunkCache`])
//! 2. Shared EROFS layer cache (`erofs-layer-cache`)
//! 3. OCI image cache (`oci-images`)
//! 4. Golden snapshots (`golden`)
//!
//! until free space recovers to or below `low_watermark_pct` (default 75%) and
//! at least `min_free_bytes` free, while never evicting active, in-flight, or
//! pinned entries.

use std::collections::HashSet;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use prometheus::{Encoder as _, IntCounterVec, IntGauge, Opts, Registry, TextEncoder};

use crate::error::WorkerError;
use crate::nvme_cache::NvmeChunkCache;

/// Environment variables configuring the NVMe watermark pressure evictor.
pub const CW_METAL_NVME_EVICT_HIGH_WATERMARK_PCT_ENV: &str =
    "CW_METAL_NVME_EVICT_HIGH_WATERMARK_PCT";
pub const CW_METAL_NVME_EVICT_LOW_WATERMARK_PCT_ENV: &str = "CW_METAL_NVME_EVICT_LOW_WATERMARK_PCT";
pub const CW_METAL_NVME_EVICT_MIN_FREE_BYTES_ENV: &str = "CW_METAL_NVME_EVICT_MIN_FREE_BYTES";
pub const CW_METAL_NVME_EVICT_POLL_INTERVAL_SECS_ENV: &str =
    "CW_METAL_NVME_EVICT_POLL_INTERVAL_SECS";
pub const CW_METAL_NVME_ADMISSION_REJECT_PCT_ENV: &str = "CW_METAL_NVME_ADMISSION_REJECT_PCT";

/// Safe default thresholds matching #9039 and #9109.
pub const DEFAULT_NVME_HIGH_WATERMARK_PCT: u8 = 85;
pub const DEFAULT_NVME_LOW_WATERMARK_PCT: u8 = 75;
pub const DEFAULT_NVME_ADMISSION_REJECT_PCT: u8 = 85;
pub const DEFAULT_NVME_MIN_FREE_BYTES: u64 = 10 * 1024 * 1024 * 1024; // 10 GiB
pub const DEFAULT_NVME_POLL_INTERVAL_SECS: u64 = 30;

/// Prometheus metric names exported by [`NvmeEvictorMetrics`].
pub const NVME_PRESSURE_EVICTIONS_TOTAL_METRIC: &str = "metal_worker_nvme_pressure_evictions_total";
pub const NVME_PRESSURE_EVICTED_BYTES_TOTAL_METRIC: &str =
    "metal_worker_nvme_pressure_evicted_bytes_total";
pub const NVME_FREE_BYTES_METRIC: &str = "metal_worker_nvme_free_bytes";
pub const NVME_TOTAL_BYTES_METRIC: &str = "metal_worker_nvme_total_bytes";
pub const NVME_USED_PERCENT_METRIC: &str = "metal_worker_nvme_used_percent";
pub const NVME_ADMISSION_REJECTIONS_TOTAL_METRIC: &str =
    "metal_worker_nvme_admission_rejections_total";
pub const NVME_DISK_PRESSURED_METRIC: &str = "metal_worker_nvme_disk_pressured";

/// Closed set of cache eviction tiers, ordered from cheapest-to-rebuild to
/// most-expensive-to-rebuild.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NvmeEvictionTier {
    UffdChunks = 0,
    ErofsLayers = 1,
    OciImages = 2,
    GoldenSnapshots = 3,
}

impl NvmeEvictionTier {
    /// Bounded-cardinality Prometheus `tier` label value.
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::UffdChunks => "uffd_chunks",
            Self::ErofsLayers => "erofs_layers",
            Self::OciImages => "oci_images",
            Self::GoldenSnapshots => "golden_snapshots",
        }
    }

    pub const ALL: [Self; 4] = [
        Self::UffdChunks,
        Self::ErofsLayers,
        Self::OciImages,
        Self::GoldenSnapshots,
    ];
}

/// Configurable high/low watermark, fail-closed admission ceiling, and
/// minimum-free-bytes thresholds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvmeEvictorConfig {
    pub high_watermark_pct: u8,
    pub low_watermark_pct: u8,
    pub admission_reject_pct: u8,
    pub min_free_bytes: u64,
    pub poll_interval: Duration,
}

impl Default for NvmeEvictorConfig {
    fn default() -> Self {
        Self {
            high_watermark_pct: DEFAULT_NVME_HIGH_WATERMARK_PCT,
            low_watermark_pct: DEFAULT_NVME_LOW_WATERMARK_PCT,
            admission_reject_pct: DEFAULT_NVME_ADMISSION_REJECT_PCT,
            min_free_bytes: DEFAULT_NVME_MIN_FREE_BYTES,
            poll_interval: Duration::from_secs(DEFAULT_NVME_POLL_INTERVAL_SECS),
        }
    }
}

impl NvmeEvictorConfig {
    /// Parse configuration from environment variables with safe clamping.
    pub fn from_env() -> Self {
        Self::from_raw_with_admission(
            std::env::var(CW_METAL_NVME_EVICT_HIGH_WATERMARK_PCT_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_NVME_EVICT_LOW_WATERMARK_PCT_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_NVME_ADMISSION_REJECT_PCT_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_NVME_EVICT_MIN_FREE_BYTES_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_NVME_EVICT_POLL_INTERVAL_SECS_ENV)
                .ok()
                .as_deref(),
        )
    }

    pub fn from_raw(
        high_raw: Option<&str>,
        low_raw: Option<&str>,
        min_free_raw: Option<&str>,
        poll_secs_raw: Option<&str>,
    ) -> Self {
        Self::from_raw_with_admission(high_raw, low_raw, None, min_free_raw, poll_secs_raw)
    }

    pub fn from_raw_with_admission(
        high_raw: Option<&str>,
        low_raw: Option<&str>,
        admission_raw: Option<&str>,
        min_free_raw: Option<&str>,
        poll_secs_raw: Option<&str>,
    ) -> Self {
        let high_watermark_pct = high_raw
            .and_then(|s| s.trim().parse::<u8>().ok())
            .unwrap_or(DEFAULT_NVME_HIGH_WATERMARK_PCT)
            .clamp(50, 98);
        let max_low = high_watermark_pct.saturating_sub(1).max(10);
        let low_watermark_pct = low_raw
            .and_then(|s| s.trim().parse::<u8>().ok())
            .unwrap_or(DEFAULT_NVME_LOW_WATERMARK_PCT)
            .clamp(10, max_low);
        let admission_reject_pct = admission_raw
            .and_then(|s| s.trim().parse::<u8>().ok())
            .unwrap_or(DEFAULT_NVME_ADMISSION_REJECT_PCT)
            .clamp(50, 98)
            .max(high_watermark_pct);
        let min_free_bytes = min_free_raw
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_NVME_MIN_FREE_BYTES);
        let poll_secs = poll_secs_raw
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_NVME_POLL_INTERVAL_SECS)
            .clamp(5, 300);
        Self {
            high_watermark_pct,
            low_watermark_pct,
            admission_reject_pct,
            min_free_bytes,
            poll_interval: Duration::from_secs(poll_secs),
        }
    }

    /// Returns `true` when real NVMe usage strictly exceeds the fail-closed
    /// admission gate (`> admission_reject_pct`, default >85%) or available
    /// bytes fall below `min_free_bytes` (#9109).
    pub fn is_admission_pressured(&self, stats: FsSpaceStats) -> bool {
        if stats.total_bytes == 0 {
            return false;
        }
        if stats.available_bytes < self.min_free_bytes {
            return true;
        }
        let used_bytes = u128::from(stats.used_bytes());
        let total_bytes = u128::from(stats.total_bytes);
        used_bytes.saturating_mul(100)
            > total_bytes.saturating_mul(u128::from(self.admission_reject_pct))
    }

    /// Returns `true` when filesystem space exceeds the high watermark or
    /// falls below the minimum free bytes floor.
    pub fn is_above_high_watermark(&self, stats: FsSpaceStats) -> bool {
        if stats.total_bytes == 0 {
            return false;
        }
        if stats.available_bytes < self.min_free_bytes {
            return true;
        }
        let used_bytes = u128::from(stats.used_bytes());
        let total_bytes = u128::from(stats.total_bytes);
        used_bytes.saturating_mul(100)
            >= total_bytes.saturating_mul(u128::from(self.high_watermark_pct))
    }

    /// Returns `true` when filesystem space is at or below the low watermark
    /// AND at or above `min_free_bytes`.
    pub fn is_recovered_to_low_watermark(&self, stats: FsSpaceStats) -> bool {
        if stats.total_bytes == 0 {
            return true;
        }
        if stats.available_bytes < self.min_free_bytes {
            return false;
        }
        let used_bytes = u128::from(stats.used_bytes());
        let total_bytes = u128::from(stats.total_bytes);
        used_bytes.saturating_mul(100)
            <= total_bytes.saturating_mul(u128::from(self.low_watermark_pct))
    }

    /// Target free bytes required to satisfy both `low_watermark_pct` and
    /// `min_free_bytes`.
    pub fn target_free_bytes(&self, stats: FsSpaceStats) -> u64 {
        let low_free_pct = u128::from(100u8.saturating_sub(self.low_watermark_pct));
        let by_pct = u128::from(stats.total_bytes)
            .saturating_mul(low_free_pct)
            .div_ceil(100);
        let by_pct_u64 = u64::try_from(by_pct).unwrap_or(stats.total_bytes);
        by_pct_u64.max(self.min_free_bytes).min(stats.total_bytes)
    }

    /// Bytes to reclaim to recover from current `stats` down to the low
    /// watermark and minimum free bytes floor.
    pub fn bytes_to_reclaim(&self, stats: FsSpaceStats) -> u64 {
        if !self.is_above_high_watermark(stats) {
            return 0;
        }
        self.target_free_bytes(stats)
            .saturating_sub(stats.available_bytes)
    }
}

/// Filesystem capacity snapshot returned by [`FsSpaceProbe`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsSpaceStats {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

impl FsSpaceStats {
    pub fn used_bytes(self) -> u64 {
        self.total_bytes.saturating_sub(self.available_bytes)
    }

    /// Integer percentage used (`0..=100`).
    pub fn used_percent(self) -> u64 {
        if self.total_bytes == 0 {
            return 0;
        }
        let pct = u128::from(self.used_bytes()).saturating_mul(100) / u128::from(self.total_bytes);
        u64::try_from(pct.min(100)).unwrap_or(100)
    }
}

/// Abstraction over `statvfs` so unit tests can inject deterministic capacity
/// and hysteresis sequences without filling a real host disk.
pub trait FsSpaceProbe: Send + Sync {
    fn probe(&self, path: &Path) -> Result<FsSpaceStats, WorkerError>;

    /// Backing filesystem device ID (`st_dev`) for `path`, used to deduplicate
    /// monitored roots and scope eviction tiers to the pressured mount.
    fn dev_id(&self, path: &Path) -> Option<u64> {
        std::fs::metadata(path).ok().map(|m| m.dev())
    }
}

/// Live OS `statvfs(2)` probe.
#[derive(Clone, Copy, Debug, Default)]
pub struct StatvfsProbe;

impl FsSpaceProbe for StatvfsProbe {
    fn probe(&self, path: &Path) -> Result<FsSpaceStats, WorkerError> {
        statvfs_space(path)
    }
}

#[cfg(target_os = "linux")]
fn statvfs_space(path: &Path) -> Result<FsSpaceStats, WorkerError> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        WorkerError::InvalidRequest(format!("NVMe path contains NUL byte: {}", path.display()))
    })?;
    let mut vfs = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `c_path` is a valid NUL-terminated path and `vfs` is a valid
    // mutable pointer to an uninitialized `libc::statvfs` struct.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), vfs.as_mut_ptr()) };
    if rc != 0 {
        return Err(WorkerError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: `statvfs` returned 0, so `vfs` is fully initialized.
    let vfs = unsafe { vfs.assume_init() };
    // `statvfs` fields are `u64` on 64-bit Linux (`c_ulong` / `fsblkcnt_t`).
    #[allow(clippy::useless_conversion)]
    let block_size = if vfs.f_frsize > 0 {
        u64::from(vfs.f_frsize)
    } else {
        u64::from(vfs.f_bsize)
    };
    #[allow(clippy::useless_conversion)]
    let total_bytes = u64::from(vfs.f_blocks).saturating_mul(block_size);
    #[allow(clippy::useless_conversion)]
    let available_bytes = u64::from(vfs.f_bavail).saturating_mul(block_size);
    Ok(FsSpaceStats {
        total_bytes,
        available_bytes,
    })
}

#[cfg(not(target_os = "linux"))]
fn statvfs_space(_path: &Path) -> Result<FsSpaceStats, WorkerError> {
    Ok(FsSpaceStats::default())
}

/// Result of a single tier's eviction attempt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TierEvictionOutcome {
    pub evicted_entries: usize,
    pub reclaimed_bytes: u64,
}

/// Evictable cache tier registered with [`NvmePressureEvictor`].
pub trait NvmeCacheEvictionTier: Send + Sync {
    fn tier(&self) -> NvmeEvictionTier;

    /// Optional backing directory for this cache tier so multi-mount pressure
    /// passes only evict tiers residing on the pressured filesystem (`st_dev`).
    fn backing_root(&self) -> Option<PathBuf> {
        None
    }

    /// Backing filesystem device ID (`st_dev`) for this cache tier.
    fn backing_dev(&self) -> Option<u64> {
        self.backing_root()
            .and_then(|p| std::fs::metadata(p).ok().map(|m| m.dev()))
    }

    /// Evict oldest unreferenced entries until at least `target_reclaim_bytes`
    /// are freed or no evictable entries remain.
    fn evict_for_pressure(&self, target_reclaim_bytes: u64) -> TierEvictionOutcome;
}

/// Adapter registering [`NvmeChunkCache`] as Tier 1 (`uffd_chunks`).
pub struct UffdChunkEvictionTier {
    cache: Arc<NvmeChunkCache>,
}

impl UffdChunkEvictionTier {
    pub fn new(cache: Arc<NvmeChunkCache>) -> Self {
        Self { cache }
    }
}

impl NvmeCacheEvictionTier for UffdChunkEvictionTier {
    fn tier(&self) -> NvmeEvictionTier {
        NvmeEvictionTier::UffdChunks
    }

    fn backing_root(&self) -> Option<PathBuf> {
        Some(self.cache.cache_root().to_path_buf())
    }

    fn evict_for_pressure(&self, target_reclaim_bytes: u64) -> TierEvictionOutcome {
        let (evicted_entries, reclaimed_bytes) = self.cache.evict_bytes(target_reclaim_bytes);
        TierEvictionOutcome {
            evicted_entries,
            reclaimed_bytes,
        }
    }
}

/// Real-time NVMe disk-pressure snapshot evaluated by `statvfs` for
/// `NodeCapacity` reporting and fail-closed admission (#9109).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskPressureSnapshot {
    pub pressured: bool,
    pub probe_failed: bool,
    pub stats: Option<FsSpaceStats>,
}

/// Summary of one pressure-eviction pass across monitored roots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PressureEvictionReport {
    pub triggered: bool,
    /// True when real NVMe usage remains above the fail-closed admission gate
    /// after cache eviction (or `statvfs` failed on all monitored roots).
    pub admission_denied: bool,
    /// True when `statvfs` failed on every monitored root (fail-closed).
    pub probe_failed: bool,
    pub before: FsSpaceStats,
    pub after: FsSpaceStats,
    pub evicted_entries_total: usize,
    pub reclaimed_bytes_total: u64,
    pub per_tier: Vec<(NvmeEvictionTier, TierEvictionOutcome)>,
}

/// Bounded-cardinality Prometheus metrics for [`NvmePressureEvictor`].
pub struct NvmeEvictorMetrics {
    registry: Registry,
    evictions_total: IntCounterVec,
    evicted_bytes_total: IntCounterVec,
    free_bytes_gauge: IntGauge,
    total_bytes_gauge: IntGauge,
    used_percent_gauge: IntGauge,
    admission_rejections_total: prometheus::IntCounter,
    disk_pressured_gauge: IntGauge,
    evictions_count_atomic: AtomicU64,
    evicted_bytes_atomic: AtomicU64,
    admission_rejections_atomic: AtomicU64,
}

impl NvmeEvictorMetrics {
    pub fn new() -> Result<Self, WorkerError> {
        let registry = Registry::new();

        let evictions_total = IntCounterVec::new(
            Opts::new(
                NVME_PRESSURE_EVICTIONS_TOTAL_METRIC,
                "Total unreferenced cache entries evicted by NVMe free-space watermark pressure",
            ),
            &["tier"],
        )
        .map_err(|err| WorkerError::Vmm(format!("register nvme evictor metric: {err}")))?;

        let evicted_bytes_total = IntCounterVec::new(
            Opts::new(
                NVME_PRESSURE_EVICTED_BYTES_TOTAL_METRIC,
                "Total bytes reclaimed by NVMe free-space watermark pressure eviction",
            ),
            &["tier"],
        )
        .map_err(|err| WorkerError::Vmm(format!("register nvme evictor metric: {err}")))?;

        let free_bytes_gauge = IntGauge::with_opts(Opts::new(
            NVME_FREE_BYTES_METRIC,
            "Minimum available NVMe free bytes observed across monitored worker roots",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register nvme evictor metric: {err}")))?;

        let total_bytes_gauge = IntGauge::with_opts(Opts::new(
            NVME_TOTAL_BYTES_METRIC,
            "Total NVMe filesystem bytes for the most-pressured monitored worker root",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register nvme evictor metric: {err}")))?;

        let used_percent_gauge = IntGauge::with_opts(Opts::new(
            NVME_USED_PERCENT_METRIC,
            "Highest NVMe filesystem used percentage (0-100) across monitored worker roots",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register nvme evictor metric: {err}")))?;

        let admission_rejections_total = prometheus::IntCounter::with_opts(Opts::new(
            NVME_ADMISSION_REJECTIONS_TOTAL_METRIC,
            "Total VM create requests rejected by the fail-closed NVMe statvfs admission gate",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register nvme evictor metric: {err}")))?;

        let disk_pressured_gauge = IntGauge::with_opts(Opts::new(
            NVME_DISK_PRESSURED_METRIC,
            "1 when real NVMe usage exceeds the fail-closed admission gate (>85%) or statvfs fails, 0 otherwise",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register nvme evictor metric: {err}")))?;

        // Pre-initialize all 4 bounded tier series to 0 so Prometheus scrape
        // always exposes the full tier schema from boot.
        for tier in NvmeEvictionTier::ALL {
            evictions_total.with_label_values(&[tier.as_label()]);
            evicted_bytes_total.with_label_values(&[tier.as_label()]);
        }

        for collector in [
            Box::new(evictions_total.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(evicted_bytes_total.clone()),
            Box::new(free_bytes_gauge.clone()),
            Box::new(total_bytes_gauge.clone()),
            Box::new(used_percent_gauge.clone()),
            Box::new(admission_rejections_total.clone()),
            Box::new(disk_pressured_gauge.clone()),
        ] {
            registry
                .register(collector)
                .map_err(|err| WorkerError::Vmm(format!("register nvme evictor metric: {err}")))?;
        }

        Ok(Self {
            registry,
            evictions_total,
            evicted_bytes_total,
            free_bytes_gauge,
            total_bytes_gauge,
            used_percent_gauge,
            admission_rejections_total,
            disk_pressured_gauge,
            evictions_count_atomic: AtomicU64::new(0),
            evicted_bytes_atomic: AtomicU64::new(0),
            admission_rejections_atomic: AtomicU64::new(0),
        })
    }

    pub fn record_space(&self, stats: FsSpaceStats) {
        self.free_bytes_gauge
            .set(i64::try_from(stats.available_bytes).unwrap_or(i64::MAX));
        self.total_bytes_gauge
            .set(i64::try_from(stats.total_bytes).unwrap_or(i64::MAX));
        self.used_percent_gauge
            .set(i64::try_from(stats.used_percent()).unwrap_or(100));
    }

    pub fn set_disk_pressured(&self, pressured: bool) {
        self.disk_pressured_gauge.set(i64::from(pressured));
    }

    pub fn record_admission_rejection(&self) {
        self.admission_rejections_total.inc();
        self.admission_rejections_atomic
            .fetch_add(1, Ordering::AcqRel);
    }

    pub fn admission_rejections(&self) -> u64 {
        self.admission_rejections_atomic.load(Ordering::Acquire)
    }

    pub fn record_eviction(&self, tier: NvmeEvictionTier, entries: usize, bytes: u64) {
        if entries == 0 && bytes == 0 {
            return;
        }
        let entries_u64 = u64::try_from(entries).unwrap_or(u64::MAX);
        if entries_u64 > 0 {
            self.evictions_total
                .with_label_values(&[tier.as_label()])
                .inc_by(entries_u64);
            self.evictions_count_atomic
                .fetch_add(entries_u64, Ordering::AcqRel);
        }
        if bytes > 0 {
            self.evicted_bytes_total
                .with_label_values(&[tier.as_label()])
                .inc_by(bytes);
            self.evicted_bytes_atomic.fetch_add(bytes, Ordering::AcqRel);
        }
    }

    pub fn total_evictions(&self) -> u64 {
        self.evictions_count_atomic.load(Ordering::Acquire)
    }

    pub fn total_evicted_bytes(&self) -> u64 {
        self.evicted_bytes_atomic.load(Ordering::Acquire)
    }

    pub fn render_prometheus(&self) -> Result<String, WorkerError> {
        let families = self.registry.gather();
        let mut buf = Vec::new();
        TextEncoder::new()
            .encode(&families, &mut buf)
            .map_err(|err| WorkerError::Vmm(format!("encode nvme evictor metrics: {err}")))?;
        String::from_utf8(buf)
            .map_err(|err| WorkerError::Vmm(format!("utf8 encode nvme evictor metrics: {err}")))
    }
}

/// Unified `statvfs` NVMe free-space watermark pressure evictor.
pub struct NvmePressureEvictor {
    config: NvmeEvictorConfig,
    monitored_roots: Vec<PathBuf>,
    probe: Arc<dyn FsSpaceProbe>,
    tiers: Mutex<Vec<Arc<dyn NvmeCacheEvictionTier>>>,
    eviction_lock: Mutex<()>,
    metrics: Arc<NvmeEvictorMetrics>,
}

fn is_admission_trigger(trigger: &str) -> bool {
    matches!(trigger, "vm_create" | "capture_hydrate")
}

impl NvmePressureEvictor {
    pub fn new(
        config: NvmeEvictorConfig,
        monitored_roots: Vec<PathBuf>,
        metrics: Arc<NvmeEvictorMetrics>,
    ) -> Self {
        Self::with_probe(config, monitored_roots, Arc::new(StatvfsProbe), metrics)
    }

    pub fn with_probe(
        config: NvmeEvictorConfig,
        monitored_roots: Vec<PathBuf>,
        probe: Arc<dyn FsSpaceProbe>,
        metrics: Arc<NvmeEvictorMetrics>,
    ) -> Self {
        let monitored_roots = deduplicate_roots_by_dev(monitored_roots, probe.as_ref());
        Self {
            config,
            monitored_roots,
            probe,
            tiers: Mutex::new(Vec::new()),
            eviction_lock: Mutex::new(()),
            metrics,
        }
    }

    pub fn config(&self) -> &NvmeEvictorConfig {
        &self.config
    }

    pub fn metrics(&self) -> &Arc<NvmeEvictorMetrics> {
        &self.metrics
    }

    /// Register an evictable cache tier. Tiers are always maintained in strict
    /// priority order (`UffdChunks -> ErofsLayers -> OciImages -> GoldenSnapshots`).
    pub fn register_tier(&self, tier: Arc<dyn NvmeCacheEvictionTier>) {
        let mut guard = self.tiers.lock().unwrap_or_else(PoisonError::into_inner);
        guard.push(tier);
        guard.sort_by_key(|t| t.tier());
    }

    /// Probe all monitored roots and return the most-pressured root's stats
    /// (highest used%, breaking ties by lowest available bytes).
    fn probe_most_pressured(&self) -> Option<(PathBuf, FsSpaceStats)> {
        let mut worst: Option<(PathBuf, FsSpaceStats)> = None;
        for root in &self.monitored_roots {
            let Ok(stats) = self.probe.probe(root) else {
                continue;
            };
            let is_worse = match &worst {
                None => true,
                Some((_, prev)) => {
                    let prev_reclaim = self.config.bytes_to_reclaim(*prev);
                    let cur_reclaim = self.config.bytes_to_reclaim(stats);
                    cur_reclaim > prev_reclaim
                        || (cur_reclaim == prev_reclaim
                            && stats.available_bytes < prev.available_bytes)
                }
            };
            if is_worse {
                worst = Some((root.clone(), stats));
            }
        }
        worst
    }

    /// Offload [`Self::check_and_evict_if_pressured`] onto a blocking worker
    /// thread so `eviction_lock` contention and recursive `remove_dir_all`
    /// disk I/O never stall Tokio async worker threads.
    pub async fn check_and_evict_if_pressured_async(
        self: &Arc<Self>,
        trigger: &'static str,
    ) -> PressureEvictionReport {
        let evictor = Arc::clone(self);
        tokio::task::spawn_blocking(move || evictor.check_and_evict_if_pressured(trigger))
            .await
            .unwrap_or_default()
    }

    /// Probe monitored roots and return a real-time [`DiskPressureSnapshot`]
    /// for `NodeCapacity` reporting. Fails closed (`pressured = true`) when
    /// monitored roots are configured but every `statvfs` probe fails.
    pub fn disk_pressure_snapshot(&self) -> DiskPressureSnapshot {
        if self.monitored_roots.is_empty() {
            return DiskPressureSnapshot::default();
        }
        let Some((_, stats)) = self.probe_most_pressured() else {
            self.metrics.set_disk_pressured(true);
            return DiskPressureSnapshot {
                pressured: true,
                probe_failed: true,
                stats: None,
            };
        };
        let pressured = self.config.is_admission_pressured(stats);
        self.metrics.record_space(stats);
        self.metrics.set_disk_pressured(pressured);
        DiskPressureSnapshot {
            pressured,
            probe_failed: false,
            stats: Some(stats),
        }
    }

    /// Evaluate NVMe free space across monitored roots; if above the high
    /// watermark (or below `min_free_bytes`), progressively evict unreferenced
    /// cache entries across tiers until free space recovers to the low
    /// watermark or all tiers are exhausted.
    pub fn check_and_evict_if_pressured(&self, trigger: &'static str) -> PressureEvictionReport {
        if self.monitored_roots.is_empty() {
            return PressureEvictionReport::default();
        }
        let Some((root, before)) = self.probe_most_pressured() else {
            self.metrics.set_disk_pressured(true);
            if is_admission_trigger(trigger) {
                self.metrics.record_admission_rejection();
            }
            tracing::warn!(
                trigger,
                "NVMe statvfs probe failed on all monitored roots; failing closed for admission"
            );
            return PressureEvictionReport {
                triggered: false,
                admission_denied: true,
                probe_failed: true,
                ..PressureEvictionReport::default()
            };
        };
        self.metrics.record_space(before);

        if !self.config.is_above_high_watermark(before) {
            let admission_denied = self.config.is_admission_pressured(before);
            self.metrics.set_disk_pressured(admission_denied);
            if admission_denied && is_admission_trigger(trigger) {
                self.metrics.record_admission_rejection();
            }
            return PressureEvictionReport {
                triggered: false,
                admission_denied,
                probe_failed: false,
                before,
                after: before,
                evicted_entries_total: 0,
                reclaimed_bytes_total: 0,
                per_tier: Vec::new(),
            };
        }

        // Serialize eviction passes so concurrent pre-admission checks do not
        // double-evict simultaneously.
        let _evict_guard = self
            .eviction_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        // Re-check after acquiring lock in case a concurrent pass already
        // recovered free space below the high watermark.
        let before = self.probe.probe(&root).unwrap_or(before);
        self.metrics.record_space(before);
        let target_reclaim = self.config.bytes_to_reclaim(before);
        if target_reclaim == 0 {
            let admission_denied = self.config.is_admission_pressured(before);
            self.metrics.set_disk_pressured(admission_denied);
            if admission_denied && is_admission_trigger(trigger) {
                self.metrics.record_admission_rejection();
            }
            return PressureEvictionReport {
                triggered: false,
                admission_denied,
                probe_failed: false,
                before,
                after: before,
                evicted_entries_total: 0,
                reclaimed_bytes_total: 0,
                per_tier: Vec::new(),
            };
        }

        let tiers: Vec<Arc<dyn NvmeCacheEvictionTier>> = self
            .tiers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();

        let root_dev = self.probe.dev_id(&root);
        let mut remaining_reclaim = target_reclaim;
        let mut evicted_entries_total = 0usize;
        let mut reclaimed_bytes_total = 0u64;
        let mut per_tier = Vec::new();

        for tier in tiers {
            if remaining_reclaim == 0 {
                break;
            }
            if let (Some(rdev), Some(tdev)) = (root_dev, tier.backing_dev())
                && tdev != rdev
            {
                continue;
            }
            let tier_kind = tier.tier();
            let outcome = tier.evict_for_pressure(remaining_reclaim);
            if outcome.evicted_entries > 0 || outcome.reclaimed_bytes > 0 {
                self.metrics.record_eviction(
                    tier_kind,
                    outcome.evicted_entries,
                    outcome.reclaimed_bytes,
                );
                evicted_entries_total =
                    evicted_entries_total.saturating_add(outcome.evicted_entries);
                reclaimed_bytes_total =
                    reclaimed_bytes_total.saturating_add(outcome.reclaimed_bytes);
                remaining_reclaim = remaining_reclaim.saturating_sub(outcome.reclaimed_bytes);
                per_tier.push((tier_kind, outcome));
            }

            if let Ok(current) = self.probe.probe(&root) {
                self.metrics.record_space(current);
                if self.config.is_recovered_to_low_watermark(current) {
                    break;
                }
                // Always refresh remaining target from actual `statvfs` whenever
                // the low watermark is not yet recovered, including zero-delta
                // cases (open FDs or deferred XFS reclaim) so the loop advances
                // to the next tier instead of stalling with `remaining_reclaim == 0`.
                remaining_reclaim = self
                    .config
                    .target_free_bytes(current)
                    .saturating_sub(current.available_bytes);
            }
        }

        let after = self.probe.probe(&root).unwrap_or(before);
        self.metrics.record_space(after);
        let admission_denied = self.config.is_admission_pressured(after);
        self.metrics.set_disk_pressured(admission_denied);
        if admission_denied && is_admission_trigger(trigger) {
            self.metrics.record_admission_rejection();
        }

        if evicted_entries_total > 0 {
            tracing::warn!(
                trigger,
                root = %root.display(),
                before_used_pct = before.used_percent(),
                before_free_bytes = before.available_bytes,
                after_used_pct = after.used_percent(),
                after_free_bytes = after.available_bytes,
                high_watermark_pct = self.config.high_watermark_pct,
                low_watermark_pct = self.config.low_watermark_pct,
                admission_reject_pct = self.config.admission_reject_pct,
                admission_denied,
                evicted_entries_total,
                reclaimed_bytes_total,
                "NVMe free-space watermark pressure eviction completed"
            );
        } else {
            tracing::warn!(
                trigger,
                root = %root.display(),
                used_pct = after.used_percent(),
                free_bytes = after.available_bytes,
                high_watermark_pct = self.config.high_watermark_pct,
                admission_reject_pct = self.config.admission_reject_pct,
                admission_denied,
                "NVMe free space above high watermark but no unreferenced cache entries available to evict"
            );
        }

        PressureEvictionReport {
            triggered: true,
            admission_denied,
            probe_failed: false,
            before,
            after,
            evicted_entries_total,
            reclaimed_bytes_total,
            per_tier,
        }
    }
}

impl crate::manager::MetalVmManager {
    /// Enforce the fail-closed NVMe `statvfs` admission gate before accepting
    /// new disk-consuming work (`vm_create`, `capture_hydrate`).
    pub(crate) async fn enforce_nvme_admission_gate(
        &self,
        trigger: &'static str,
        refusal_target: &str,
    ) -> Result<(), WorkerError> {
        let Some(evictor) = &self.nvme_evictor else {
            return Ok(());
        };
        let report = evictor.check_and_evict_if_pressured_async(trigger).await;
        if report.admission_denied {
            self.notify_capacity_changed();
            if report.probe_failed {
                return Err(WorkerError::CapacityExhausted(format!(
                    "node {} NVMe statvfs admission probe failed; refusing {refusal_target} fail-closed",
                    self.config.node_name,
                )));
            }
            return Err(WorkerError::CapacityExhausted(format!(
                "node {} NVMe storage pressured ({}% used, {} MiB free exceeds {}% admission gate after cache eviction); refusing {refusal_target}",
                self.config.node_name,
                report.after.used_percent(),
                report.after.available_bytes / (1024 * 1024),
                evictor.config().admission_reject_pct,
            )));
        }
        Ok(())
    }
}

fn deduplicate_roots_by_dev(roots: Vec<PathBuf>, probe: &dyn FsSpaceProbe) -> Vec<PathBuf> {
    let mut seen_devs = HashSet::new();
    let mut seen_paths = HashSet::new();
    let mut out = Vec::new();
    for root in roots {
        if !seen_paths.insert(root.clone()) {
            continue;
        }
        if let Some(dev) = probe.dev_id(&root)
            && !seen_devs.insert(dev)
        {
            continue;
        }
        out.push(root);
    }
    out
}

#[cfg(test)]
#[path = "nvme_evictor_tests.rs"]
mod tests;
