//! Periodic low-impact idle guest `fstrim` scheduler for long-running Metal V2
//! VMs (extending #9095, #9109).
//!
//! #9095 runs best-effort guest `syncfs` + `FITRIM` on suspend and snapshot
//! capture. Long-running VMs that compile code, install packages, or churn
//! container layers (`target/`, `node_modules/`, `/var/lib/docker`) can retain
//! tens of GiB of deleted XFS blocks until suspend. This scheduler periodically
//! triggers bounded, low-impact guest `FITRIM` passes on idle long-running
//! non-confidential VMs so XFS reclaims freed blocks steadily without stalling
//! active I/O or creating RAID-10 write storms.
//!
//! Safety invariants:
//! - AMD SEV-SNP confidential VMs are unconditionally excluded.
//! - Paused, migrating, stopping, replacing, and young VMs (`age < min_vm_age`)
//!   are skipped.
//! - Active-I/O VMs whose virtio-blk write throughput exceeds
//!   `max_busy_write_bytes_per_sec` are skipped as busy until they go idle.
//! - At most `max_vms_per_tick` VMs are trimmed per cycle with bounded
//!   concurrency (`PERIODIC_FSTRIM_CONCURRENCY = 2`) and a per-VM wall-clock
//!   budget (`budget`, default 2 s).

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use futures::stream::{self, StreamExt as _};
use prometheus::{Encoder as _, IntCounter, IntCounterVec, Opts, Registry, TextEncoder};
use time::OffsetDateTime;

use crate::error::WorkerError;
use crate::manager::{MetalVmManager, ShardSlot};
use crate::types::VmPhase;
use crate::vmm::VmmHandle;

/// Environment variables configuring periodic idle guest `fstrim`.
pub const CW_METAL_PERIODIC_FSTRIM_ENABLED_ENV: &str = "CW_METAL_PERIODIC_FSTRIM_ENABLED";
pub const CW_METAL_PERIODIC_FSTRIM_INTERVAL_SECS_ENV: &str =
    "CW_METAL_PERIODIC_FSTRIM_INTERVAL_SECS";
pub const CW_METAL_PERIODIC_FSTRIM_COOLDOWN_SECS_ENV: &str =
    "CW_METAL_PERIODIC_FSTRIM_COOLDOWN_SECS";
pub const CW_METAL_PERIODIC_FSTRIM_MIN_VM_AGE_SECS_ENV: &str =
    "CW_METAL_PERIODIC_FSTRIM_MIN_VM_AGE_SECS";
pub const CW_METAL_PERIODIC_FSTRIM_BUDGET_MS_ENV: &str = "CW_METAL_PERIODIC_FSTRIM_BUDGET_MS";
pub const CW_METAL_PERIODIC_FSTRIM_MAX_VMS_PER_TICK_ENV: &str =
    "CW_METAL_PERIODIC_FSTRIM_MAX_VMS_PER_TICK";

/// Safe defaults for low-impact periodic idle guest `fstrim` (#9109).
pub const DEFAULT_PERIODIC_FSTRIM_INTERVAL_SECS: u64 = 300; // 5 min
pub const DEFAULT_PERIODIC_FSTRIM_COOLDOWN_SECS: u64 = 1_800; // 30 min
pub const DEFAULT_PERIODIC_FSTRIM_MIN_VM_AGE_SECS: u64 = 600; // 10 min
pub const DEFAULT_PERIODIC_FSTRIM_BUDGET_MS: u64 = 2_000; // 2 s
pub const DEFAULT_PERIODIC_FSTRIM_MAX_VMS_PER_TICK: usize = 4;
/// Block-write throughput threshold (1 MiB/s) above which a VM counts as busy
/// and is deferred to a later idle cycle.
pub const DEFAULT_PERIODIC_FSTRIM_MAX_BUSY_WRITE_BYTES_PER_SEC: u64 = 1024 * 1024;

const PERIODIC_FSTRIM_CONCURRENCY: usize = 2;

/// Bounded-cardinality Prometheus metric names for periodic idle `fstrim`.
pub const PERIODIC_FSTRIM_RUNS_TOTAL_METRIC: &str = "metal_worker_periodic_fstrim_runs_total";
pub const PERIODIC_FSTRIM_RECLAIMED_BYTES_TOTAL_METRIC: &str =
    "metal_worker_periodic_fstrim_reclaimed_bytes_total";

/// Configuration for the periodic low-impact idle guest `fstrim` loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodicFstrimConfig {
    pub enabled: bool,
    pub poll_interval: Duration,
    pub per_vm_cooldown: Duration,
    pub min_vm_age: Duration,
    pub budget: Duration,
    pub max_vms_per_tick: usize,
    pub max_busy_write_bytes_per_sec: u64,
}

impl Default for PeriodicFstrimConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            poll_interval: Duration::from_secs(DEFAULT_PERIODIC_FSTRIM_INTERVAL_SECS),
            per_vm_cooldown: Duration::from_secs(DEFAULT_PERIODIC_FSTRIM_COOLDOWN_SECS),
            min_vm_age: Duration::from_secs(DEFAULT_PERIODIC_FSTRIM_MIN_VM_AGE_SECS),
            budget: Duration::from_millis(DEFAULT_PERIODIC_FSTRIM_BUDGET_MS),
            max_vms_per_tick: DEFAULT_PERIODIC_FSTRIM_MAX_VMS_PER_TICK,
            max_busy_write_bytes_per_sec: DEFAULT_PERIODIC_FSTRIM_MAX_BUSY_WRITE_BYTES_PER_SEC,
        }
    }
}

impl PeriodicFstrimConfig {
    /// Parse configuration from environment variables with safe clamping.
    pub fn from_env() -> Self {
        Self::from_raw(
            std::env::var(CW_METAL_PERIODIC_FSTRIM_ENABLED_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_FSTRIM_INTERVAL_SECS_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_FSTRIM_COOLDOWN_SECS_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_FSTRIM_MIN_VM_AGE_SECS_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_FSTRIM_BUDGET_MS_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_FSTRIM_MAX_VMS_PER_TICK_ENV)
                .ok()
                .as_deref(),
        )
    }

    pub fn from_raw(
        enabled_raw: Option<&str>,
        interval_secs_raw: Option<&str>,
        cooldown_secs_raw: Option<&str>,
        min_vm_age_secs_raw: Option<&str>,
        budget_ms_raw: Option<&str>,
        max_vms_raw: Option<&str>,
    ) -> Self {
        let enabled = enabled_raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                !matches!(
                    s.to_ascii_lowercase().as_str(),
                    "0" | "false" | "no" | "off"
                )
            })
            .unwrap_or(true);
        let interval_secs = interval_secs_raw
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_PERIODIC_FSTRIM_INTERVAL_SECS)
            .clamp(30, 3_600);
        let cooldown_secs = cooldown_secs_raw
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_PERIODIC_FSTRIM_COOLDOWN_SECS)
            .clamp(60, 86_400);
        let min_vm_age_secs = min_vm_age_secs_raw
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_PERIODIC_FSTRIM_MIN_VM_AGE_SECS)
            .clamp(0, 86_400);
        let budget_ms = budget_ms_raw
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_PERIODIC_FSTRIM_BUDGET_MS)
            .clamp(100, 10_000);
        let max_vms_per_tick = max_vms_raw
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_PERIODIC_FSTRIM_MAX_VMS_PER_TICK)
            .clamp(1, 16);
        Self {
            enabled,
            poll_interval: Duration::from_secs(interval_secs),
            per_vm_cooldown: Duration::from_secs(cooldown_secs),
            min_vm_age: Duration::from_secs(min_vm_age_secs),
            budget: Duration::from_millis(budget_ms),
            max_vms_per_tick,
            max_busy_write_bytes_per_sec: DEFAULT_PERIODIC_FSTRIM_MAX_BUSY_WRITE_BYTES_PER_SEC,
        }
    }
}

/// Bounded-cardinality Prometheus metrics for periodic idle guest `fstrim`.
pub struct PeriodicFstrimMetrics {
    registry: Registry,
    runs_total: IntCounterVec,
    reclaimed_bytes_total: IntCounter,
    runs_ok_atomic: AtomicU64,
    runs_skipped_busy_atomic: AtomicU64,
    runs_error_atomic: AtomicU64,
    reclaimed_bytes_atomic: AtomicU64,
}

impl PeriodicFstrimMetrics {
    pub fn new() -> Result<Self, WorkerError> {
        let registry = Registry::new();
        let runs_total = IntCounterVec::new(
            Opts::new(
                PERIODIC_FSTRIM_RUNS_TOTAL_METRIC,
                "Total periodic low-impact idle guest fstrim attempts by outcome (ok, skipped_busy, error)",
            ),
            &["result"],
        )
        .map_err(|err| WorkerError::Vmm(format!("register periodic fstrim metric: {err}")))?;
        let reclaimed_bytes_total = IntCounter::with_opts(Opts::new(
            PERIODIC_FSTRIM_RECLAIMED_BYTES_TOTAL_METRIC,
            "Total sparse disk bytes reclaimed by periodic low-impact idle guest fstrim",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register periodic fstrim metric: {err}")))?;

        for label in ["ok", "skipped_busy", "error"] {
            runs_total.with_label_values(&[label]);
        }

        registry
            .register(Box::new(runs_total.clone()))
            .map_err(|err| WorkerError::Vmm(format!("register periodic fstrim metric: {err}")))?;
        registry
            .register(Box::new(reclaimed_bytes_total.clone()))
            .map_err(|err| WorkerError::Vmm(format!("register periodic fstrim metric: {err}")))?;

        Ok(Self {
            registry,
            runs_total,
            reclaimed_bytes_total,
            runs_ok_atomic: AtomicU64::new(0),
            runs_skipped_busy_atomic: AtomicU64::new(0),
            runs_error_atomic: AtomicU64::new(0),
            reclaimed_bytes_atomic: AtomicU64::new(0),
        })
    }

    pub fn record_ok(&self, reclaimed_bytes: u64) {
        self.runs_total.with_label_values(&["ok"]).inc();
        self.runs_ok_atomic.fetch_add(1, Ordering::AcqRel);
        if reclaimed_bytes > 0 {
            self.reclaimed_bytes_total.inc_by(reclaimed_bytes);
            self.reclaimed_bytes_atomic
                .fetch_add(reclaimed_bytes, Ordering::AcqRel);
        }
    }

    pub fn record_skipped_busy(&self) {
        self.runs_total.with_label_values(&["skipped_busy"]).inc();
        self.runs_skipped_busy_atomic.fetch_add(1, Ordering::AcqRel);
    }

    pub fn record_error(&self) {
        self.runs_total.with_label_values(&["error"]).inc();
        self.runs_error_atomic.fetch_add(1, Ordering::AcqRel);
    }

    pub fn runs_ok(&self) -> u64 {
        self.runs_ok_atomic.load(Ordering::Acquire)
    }

    pub fn runs_skipped_busy(&self) -> u64 {
        self.runs_skipped_busy_atomic.load(Ordering::Acquire)
    }

    pub fn runs_error(&self) -> u64 {
        self.runs_error_atomic.load(Ordering::Acquire)
    }

    pub fn reclaimed_bytes(&self) -> u64 {
        self.reclaimed_bytes_atomic.load(Ordering::Acquire)
    }

    pub fn render_prometheus(&self) -> Result<String, WorkerError> {
        let families = self.registry.gather();
        let mut buf = Vec::new();
        TextEncoder::new()
            .encode(&families, &mut buf)
            .map_err(|err| WorkerError::Vmm(format!("encode periodic fstrim metrics: {err}")))?;
        String::from_utf8(buf)
            .map_err(|err| WorkerError::Vmm(format!("utf8 encode periodic fstrim metrics: {err}")))
    }
}

/// Summary of a single periodic idle `fstrim` pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeriodicFstrimReport {
    pub candidates_considered: usize,
    pub trimmed_vms: usize,
    pub skipped_busy_vms: usize,
    pub failed_vms: usize,
    pub reclaimed_bytes_total: u64,
}

struct RawFstrimCandidate {
    vm_id: String,
    handle: VmmHandle,
    last_fstrim_at: Option<Instant>,
    last_io_sample: Option<(Instant, u64)>,
}

struct FstrimCandidate {
    vm_id: String,
    handle: VmmHandle,
    last_fstrim_at: Option<Instant>,
    last_io_sample: Option<(Instant, u64)>,
    disk_path: Option<PathBuf>,
    allocated_disk_bytes: u64,
}

fn allocated_file_bytes(path: &Path) -> u64 {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(|m| m.file_type().is_file())
        .map(|m| m.blocks().saturating_mul(512))
        .unwrap_or(0)
}

/// Returns `true` when measured virtio-blk write throughput between two
/// counter samples exceeds `max_busy_write_bytes_per_sec`, or when no prior
/// baseline sample exists yet (fail-closed so a VM is never trimmed blindly on
/// its first observation pass).
pub(crate) fn is_disk_io_busy(
    prev_sample: Option<(Instant, u64)>,
    now: Instant,
    current_write_bytes: u64,
    max_busy_write_bytes_per_sec: u64,
) -> bool {
    let Some((prev_at, prev_bytes)) = prev_sample else {
        return true;
    };
    let elapsed = now.saturating_duration_since(prev_at);
    if elapsed.is_zero() {
        return true;
    }
    let delta_bytes = current_write_bytes.saturating_sub(prev_bytes);
    let elapsed_ms = elapsed.as_millis().max(1);
    let bytes_per_sec = u128::from(delta_bytes).saturating_mul(1_000) / elapsed_ms;
    bytes_per_sec > u128::from(max_busy_write_bytes_per_sec)
}

impl MetalVmManager {
    fn collect_fstrim_candidates(
        &self,
        cfg: &PeriodicFstrimConfig,
        now_mono: Instant,
        now_utc: OffsetDateTime,
        effective_cooldown: Duration,
    ) -> Vec<RawFstrimCandidate> {
        let min_age = time::Duration::try_from(cfg.min_vm_age).unwrap_or(time::Duration::MAX);
        let mut raw_candidates = Vec::new();
        for shard in &self.shards {
            let guard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            for slot in guard.values() {
                let ShardSlot::Ready(vm) = slot else {
                    continue;
                };
                if vm.record.phase != VmPhase::Running
                    || vm.record.confidential
                    || vm.stopping
                    || vm.replacing
                    || vm.pending_migration.is_some()
                {
                    continue;
                }
                let Some(handle) = vm.vmm.clone() else {
                    continue;
                };
                if now_utc - vm.record.created_at < min_age {
                    continue;
                }
                if let Some(last) = vm.last_fstrim_at
                    && now_mono.saturating_duration_since(last) < effective_cooldown
                {
                    continue;
                }
                raw_candidates.push(RawFstrimCandidate {
                    vm_id: vm.record.vm_id.clone(),
                    handle,
                    last_fstrim_at: vm.last_fstrim_at,
                    last_io_sample: vm.last_fstrim_io_sample,
                });
            }
        }
        raw_candidates
    }

    async fn resolve_fstrim_disk_footprints(
        &self,
        raw_candidates: Vec<RawFstrimCandidate>,
    ) -> Vec<FstrimCandidate> {
        if raw_candidates.is_empty() {
            return Vec::new();
        }
        // Keep synchronous `Path::exists()` and `symlink_metadata()` calls
        // outside the shard `std::sync::Mutex` and off Tokio worker threads.
        let vmm = Arc::clone(&self.vmm);
        tokio::task::spawn_blocking(move || {
            raw_candidates
                .into_iter()
                .map(|raw| {
                    let disk_path = vmm.writable_disk_path(&raw.vm_id);
                    let allocated_disk_bytes =
                        disk_path.as_deref().map(allocated_file_bytes).unwrap_or(0);
                    FstrimCandidate {
                        vm_id: raw.vm_id,
                        handle: raw.handle,
                        last_fstrim_at: raw.last_fstrim_at,
                        last_io_sample: raw.last_io_sample,
                        disk_path,
                        allocated_disk_bytes,
                    }
                })
                .collect()
        })
        .await
        .unwrap_or_default()
    }

    fn record_fstrim_io_sample(&self, vm_id: &str, sample: (Instant, u64)) {
        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(ShardSlot::Ready(vm)) = shard.get_mut(vm_id) {
            vm.last_fstrim_io_sample = Some(sample);
        }
    }

    /// Execute one bounded, low-impact periodic idle guest `fstrim` pass across
    /// eligible long-running non-confidential VMs (#9109).
    pub async fn run_periodic_fstrim_once(
        &self,
        cfg: &PeriodicFstrimConfig,
    ) -> PeriodicFstrimReport {
        if !cfg.enabled || cfg.max_vms_per_tick == 0 {
            return PeriodicFstrimReport::default();
        }
        let now_mono = Instant::now();
        let now_utc = OffsetDateTime::now_utc();

        // Under elevated NVMe usage (above low watermark or pressured), halve
        // the per-VM cooldown so freed XFS blocks are reclaimed faster.
        let nvme_elevated = self.nvme_evictor.as_ref().is_some_and(|evictor| {
            let snap = evictor.disk_pressure_snapshot();
            snap.pressured
                || snap
                    .stats
                    .is_some_and(|s| !evictor.config().is_recovered_to_low_watermark(s))
        });
        let effective_cooldown = if nvme_elevated {
            (cfg.per_vm_cooldown / 2).max(Duration::from_secs(60))
        } else {
            cfg.per_vm_cooldown
        };

        let raw_candidates =
            self.collect_fstrim_candidates(cfg, now_mono, now_utc, effective_cooldown);
        let mut candidates = self.resolve_fstrim_disk_footprints(raw_candidates).await;
        if candidates.is_empty() {
            return PeriodicFstrimReport::default();
        }

        // Prioritize largest sparse disks under NVMe pressure, and otherwise
        // prioritize VMs that have gone longest without a trim (never-trimmed
        // first), breaking ties by larger sparse disk footprint.
        candidates.sort_by(|a, b| {
            if nvme_elevated {
                b.allocated_disk_bytes
                    .cmp(&a.allocated_disk_bytes)
                    .then_with(|| a.last_fstrim_at.cmp(&b.last_fstrim_at))
            } else {
                a.last_fstrim_at
                    .cmp(&b.last_fstrim_at)
                    .then_with(|| b.allocated_disk_bytes.cmp(&a.allocated_disk_bytes))
            }
        });

        let mut report = PeriodicFstrimReport::default();
        let mut idle_to_trim: Vec<(FstrimCandidate, (Instant, u64))> =
            Vec::with_capacity(cfg.max_vms_per_tick);

        // Filter out busy and unbaselined VMs BEFORE capping to
        // `max_vms_per_tick` so busy VMs cannot starve idle VMs, and never trim
        // on the first pass when `prev_sample == None`.
        for cand in candidates {
            report.candidates_considered += 1;
            let sample_now = Instant::now();
            let Ok(counters) = self.vmm.counters(&cand.vm_id, &cand.handle).await else {
                continue;
            };
            let current_sample = (sample_now, counters.block_write_bytes);
            if cand.last_io_sample.is_none() {
                self.record_fstrim_io_sample(&cand.vm_id, current_sample);
                continue;
            }
            if is_disk_io_busy(
                cand.last_io_sample,
                current_sample.0,
                current_sample.1,
                cfg.max_busy_write_bytes_per_sec,
            ) {
                report.skipped_busy_vms += 1;
                self.periodic_fstrim_metrics.record_skipped_busy();
                self.record_fstrim_io_sample(&cand.vm_id, current_sample);
                continue;
            }
            idle_to_trim.push((cand, current_sample));
            if idle_to_trim.len() >= cfg.max_vms_per_tick {
                break;
            }
        }

        if idle_to_trim.is_empty() {
            return report;
        }

        enum TrimOutcome {
            Trimmed {
                vm_id: String,
                reclaimed_bytes: u64,
                io_sample: (Instant, u64),
            },
            Failed {
                vm_id: String,
                io_sample: (Instant, u64),
            },
        }

        let budget = cfg.budget;
        let results: Vec<TrimOutcome> = stream::iter(idle_to_trim)
            .map(|(cand, io_sample)| async move {
                let before_bytes = cand.allocated_disk_bytes;
                match self.vmm.trim_guest_filesystems(&cand.vm_id, budget).await {
                    Ok(()) => {
                        let after_bytes = match cand.disk_path {
                            Some(path) => {
                                tokio::task::spawn_blocking(move || allocated_file_bytes(&path))
                                    .await
                                    .unwrap_or(0)
                            }
                            None => 0,
                        };
                        let reclaimed_bytes = before_bytes.saturating_sub(after_bytes);
                        TrimOutcome::Trimmed {
                            vm_id: cand.vm_id,
                            reclaimed_bytes,
                            io_sample,
                        }
                    }
                    Err(err) => {
                        tracing::debug!(
                            vm_id = %cand.vm_id,
                            error = %err,
                            "periodic idle guest fstrim failed"
                        );
                        TrimOutcome::Failed {
                            vm_id: cand.vm_id,
                            io_sample,
                        }
                    }
                }
            })
            .buffer_unordered(PERIODIC_FSTRIM_CONCURRENCY)
            .collect()
            .await;

        let finished_at = Instant::now();
        for outcome in results {
            match outcome {
                TrimOutcome::Trimmed {
                    vm_id,
                    reclaimed_bytes,
                    io_sample,
                } => {
                    report.trimmed_vms += 1;
                    report.reclaimed_bytes_total =
                        report.reclaimed_bytes_total.saturating_add(reclaimed_bytes);
                    self.periodic_fstrim_metrics.record_ok(reclaimed_bytes);
                    let mut shard = self
                        .shard_for(&vm_id)
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if let Some(ShardSlot::Ready(vm)) = shard.get_mut(&vm_id) {
                        vm.last_fstrim_at = Some(finished_at);
                        vm.last_fstrim_io_sample = Some(io_sample);
                    }
                }
                TrimOutcome::Failed { vm_id, io_sample } => {
                    report.failed_vms += 1;
                    self.periodic_fstrim_metrics.record_error();
                    let mut shard = self
                        .shard_for(&vm_id)
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if let Some(ShardSlot::Ready(vm)) = shard.get_mut(&vm_id) {
                        // Still advance last_fstrim_at so a persistently
                        // failing VM does not starve other VMs every tick.
                        vm.last_fstrim_at = Some(finished_at);
                        vm.last_fstrim_io_sample = Some(io_sample);
                    }
                }
            }
        }

        if report.trimmed_vms > 0 || report.reclaimed_bytes_total > 0 {
            tracing::info!(
                trimmed_vms = report.trimmed_vms,
                skipped_busy_vms = report.skipped_busy_vms,
                failed_vms = report.failed_vms,
                reclaimed_bytes_total = report.reclaimed_bytes_total,
                nvme_elevated,
                "periodic idle guest fstrim cycle completed"
            );
        }

        report
    }
}

#[cfg(test)]
#[path = "periodic_fstrim_tests.rs"]
mod tests;
