//! Bounded-cardinality Prometheus telemetry and fail-closed readiness state for
//! the `cw-metal-worker` warm standby VM pool (#8109).
//!
//! Exposes warm-pool readiness on `GET /v1/readyz` (so Kubernetes readiness and
//! Flux reconciliation refuse to mark a broken worker Ready when standby VM
//! boots fail, e.g. under a SELinux `CLONE_NEWUSER EACCES` regression) and on
//! `:9461/metrics` for Prometheus scraping and Dev promotion gates.

use std::sync::atomic::{AtomicU64, Ordering};

use prometheus::{Encoder as _, IntCounter, IntGauge, Opts, Registry, TextEncoder};
use serde::{Deserialize, Serialize};

use crate::error::WorkerError;

/// Prometheus metric names exported by [`WarmPoolMetrics`].
pub const WARM_POOL_TARGET_TOTAL_METRIC: &str = "metal_worker_warm_pool_target_total";
pub const WARM_POOL_STANDBY_READY_METRIC: &str = "metal_worker_warm_pool_standby_ready";
pub const WARM_POOL_BOOT_SUCCESSES_METRIC: &str = "metal_worker_warm_pool_boot_successes_total";
pub const WARM_POOL_BOOT_FAILURES_METRIC: &str = "metal_worker_warm_pool_boot_failures_total";
pub const WARM_POOL_CONSECUTIVE_BOOT_FAILURES_METRIC: &str =
    "metal_worker_warm_pool_consecutive_boot_failures";
pub const WARM_POOL_MEMORY_MIB_METRIC: &str = "metal_worker_warm_pool_memory_mib";
pub const WARM_POOL_EVICTIONS_TOTAL_METRIC: &str = "metal_worker_warm_pool_evictions_total";

/// Number of consecutive warm-pool standby boot failures after initial startup
/// that flips `/v1/readyz` to `503 Service Unavailable` even while earlier
/// standbys remain in the pool.
pub const WARM_POOL_UNREADY_FAILURE_THRESHOLD: u64 = 3;

/// Closed set of readiness verdicts returned by `GET /v1/readyz`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarmPoolReadinessReason {
    Ok,
    WarmPoolDisabled,
    WarmPoolAwaitingFirstBoot,
    WarmPoolBootFailing,
}

/// JSON payload returned by `GET /v1/readyz`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmPoolReadiness {
    pub ready: bool,
    pub warm_pool_configured: bool,
    pub target_total: u64,
    pub standby_ready: u64,
    pub boot_successes_total: u64,
    pub boot_failures_total: u64,
    pub consecutive_boot_failures: u64,
    pub reason: WarmPoolReadinessReason,
}

/// Lock-free atomic state and Prometheus registry for warm-pool readiness.
pub struct WarmPoolMetrics {
    registry: Registry,
    target_total_gauge: IntGauge,
    standby_ready_gauge: IntGauge,
    boot_successes_counter: IntCounter,
    boot_failures_counter: IntCounter,
    consecutive_boot_failures_gauge: IntGauge,
    warm_pool_memory_mib_gauge: IntGauge,
    evictions_counter: IntCounter,
    target_total: AtomicU64,
    standby_ready: AtomicU64,
    boot_successes_total: AtomicU64,
    boot_failures_total: AtomicU64,
    consecutive_boot_failures: AtomicU64,
    warm_pool_memory_mib: AtomicU64,
    evictions_total: AtomicU64,
}

impl WarmPoolMetrics {
    pub fn new() -> Result<Self, WorkerError> {
        let registry = Registry::new();

        let target_total_gauge = IntGauge::with_opts(Opts::new(
            WARM_POOL_TARGET_TOTAL_METRIC,
            "Configured target count of default warm-pool standby VMs on this worker",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register warm-pool metric: {err}")))?;
        let standby_ready_gauge = IntGauge::with_opts(Opts::new(
            WARM_POOL_STANDBY_READY_METRIC,
            "Current number of pre-booted warm-pool standby VMs ready for immediate claim",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register warm-pool metric: {err}")))?;
        let boot_successes_counter = IntCounter::with_opts(Opts::new(
            WARM_POOL_BOOT_SUCCESSES_METRIC,
            "Total warm-pool standby VM boots that reached standby readiness",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register warm-pool metric: {err}")))?;
        let boot_failures_counter = IntCounter::with_opts(Opts::new(
            WARM_POOL_BOOT_FAILURES_METRIC,
            "Total warm-pool standby VM boot attempts that failed",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register warm-pool metric: {err}")))?;
        let consecutive_boot_failures_gauge = IntGauge::with_opts(Opts::new(
            WARM_POOL_CONSECUTIVE_BOOT_FAILURES_METRIC,
            "Consecutive warm-pool standby VM boot failures since the last successful boot",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register warm-pool metric: {err}")))?;
        let warm_pool_memory_mib_gauge = IntGauge::with_opts(Opts::new(
            WARM_POOL_MEMORY_MIB_METRIC,
            "Current CoW-accounted host memory footprint (MiB) of idle warm-pool standbys",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register warm-pool metric: {err}")))?;
        let evictions_counter = IntCounter::with_opts(Opts::new(
            WARM_POOL_EVICTIONS_TOTAL_METRIC,
            "Total idle warm-pool standbys evicted to preserve active-VM headroom or relieve memory pressure",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register warm-pool metric: {err}")))?;

        for collector in [
            Box::new(target_total_gauge.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(standby_ready_gauge.clone()),
            Box::new(boot_successes_counter.clone()),
            Box::new(boot_failures_counter.clone()),
            Box::new(consecutive_boot_failures_gauge.clone()),
            Box::new(warm_pool_memory_mib_gauge.clone()),
            Box::new(evictions_counter.clone()),
        ] {
            registry
                .register(collector)
                .map_err(|err| WorkerError::Vmm(format!("register warm-pool metric: {err}")))?;
        }

        Ok(Self {
            registry,
            target_total_gauge,
            standby_ready_gauge,
            boot_successes_counter,
            boot_failures_counter,
            consecutive_boot_failures_gauge,
            warm_pool_memory_mib_gauge,
            evictions_counter,
            target_total: AtomicU64::new(0),
            standby_ready: AtomicU64::new(0),
            boot_successes_total: AtomicU64::new(0),
            boot_failures_total: AtomicU64::new(0),
            consecutive_boot_failures: AtomicU64::new(0),
            warm_pool_memory_mib: AtomicU64::new(0),
            evictions_total: AtomicU64::new(0),
        })
    }

    pub fn set_target_total(&self, count: u64) {
        self.target_total.store(count, Ordering::Release);
        self.target_total_gauge.set(saturating_i64(count));
    }

    pub fn set_standby_ready(&self, count: u64) {
        self.standby_ready.store(count, Ordering::Release);
        self.standby_ready_gauge.set(saturating_i64(count));
    }

    pub fn set_warm_pool_memory_mib(&self, mib: u64) {
        self.warm_pool_memory_mib.store(mib, Ordering::Release);
        self.warm_pool_memory_mib_gauge.set(saturating_i64(mib));
    }

    pub fn record_evictions(&self, count: u64) {
        if count == 0 {
            return;
        }
        self.evictions_total.fetch_add(count, Ordering::AcqRel);
        self.evictions_counter.inc_by(count);
    }

    pub fn evictions_total(&self) -> u64 {
        self.evictions_total.load(Ordering::Acquire)
    }

    pub fn record_boot_success(&self) {
        self.boot_successes_total.fetch_add(1, Ordering::AcqRel);
        self.boot_successes_counter.inc();
        self.consecutive_boot_failures.store(0, Ordering::Release);
        self.consecutive_boot_failures_gauge.set(0);
    }

    pub fn record_boot_failure(&self) {
        self.boot_failures_total.fetch_add(1, Ordering::AcqRel);
        self.boot_failures_counter.inc();
        let consecutive = self
            .consecutive_boot_failures
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        self.consecutive_boot_failures_gauge
            .set(saturating_i64(consecutive));
    }

    /// Compute the fail-closed readiness verdict for `GET /v1/readyz`.
    ///
    /// - When no warm pool is configured (`target_total == 0`), the worker is
    ///   ready immediately.
    /// - When a warm pool is configured, the worker stays not-ready until at
    ///   least one standby VM has booted cleanly.
    /// - After initial boot, draining all standbys under tenant load stays
    ///   ready so long as boots are not failing (`consecutive_boot_failures == 0`).
    /// - Any boot failure when the pool is empty, or a sustained loop of
    ///   `WARM_POOL_UNREADY_FAILURE_THRESHOLD` consecutive boot failures, flips
    ///   readiness to not-ready.
    pub fn readiness(&self) -> WarmPoolReadiness {
        let target_total = self.target_total.load(Ordering::Acquire);
        let standby_ready = self.standby_ready.load(Ordering::Acquire);
        let boot_successes_total = self.boot_successes_total.load(Ordering::Acquire);
        let boot_failures_total = self.boot_failures_total.load(Ordering::Acquire);
        let consecutive_boot_failures = self.consecutive_boot_failures.load(Ordering::Acquire);

        if target_total == 0 {
            return WarmPoolReadiness {
                ready: true,
                warm_pool_configured: false,
                target_total,
                standby_ready,
                boot_successes_total,
                boot_failures_total,
                consecutive_boot_failures,
                reason: WarmPoolReadinessReason::WarmPoolDisabled,
            };
        }

        let (ready, reason) = if boot_successes_total == 0 {
            let reason = if consecutive_boot_failures > 0 {
                WarmPoolReadinessReason::WarmPoolBootFailing
            } else {
                WarmPoolReadinessReason::WarmPoolAwaitingFirstBoot
            };
            (false, reason)
        } else if consecutive_boot_failures >= WARM_POOL_UNREADY_FAILURE_THRESHOLD
            || (standby_ready == 0 && consecutive_boot_failures > 0)
        {
            (false, WarmPoolReadinessReason::WarmPoolBootFailing)
        } else {
            (true, WarmPoolReadinessReason::Ok)
        };

        WarmPoolReadiness {
            ready,
            warm_pool_configured: true,
            target_total,
            standby_ready,
            boot_successes_total,
            boot_failures_total,
            consecutive_boot_failures,
            reason,
        }
    }

    /// Encode all registered warm-pool metrics in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> Result<String, WorkerError> {
        let families = self.registry.gather();
        let mut buf = Vec::new();
        TextEncoder::new()
            .encode(&families, &mut buf)
            .map_err(|err| {
                WorkerError::Vmm(format!("encode warm-pool prometheus metrics: {err}"))
            })?;
        String::from_utf8(buf)
            .map_err(|err| WorkerError::Vmm(format!("utf8 encode warm-pool metrics: {err}")))
    }
}

fn saturating_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_warm_pool_is_ready_immediately() {
        let metrics = WarmPoolMetrics::new().unwrap();
        let state = metrics.readiness();
        assert!(state.ready);
        assert!(!state.warm_pool_configured);
        assert_eq!(state.reason, WarmPoolReadinessReason::WarmPoolDisabled);
    }

    #[test]
    fn configured_warm_pool_is_not_ready_until_first_boot_succeeds() {
        let metrics = WarmPoolMetrics::new().unwrap();
        metrics.set_target_total(8);

        let before = metrics.readiness();
        assert!(!before.ready);
        assert!(before.warm_pool_configured);
        assert_eq!(
            before.reason,
            WarmPoolReadinessReason::WarmPoolAwaitingFirstBoot
        );

        // Simulate v0.4.119 SELinux CLONE_NEWUSER EACCES boot failure loop.
        metrics.record_boot_failure();
        let failing = metrics.readiness();
        assert!(!failing.ready);
        assert_eq!(failing.consecutive_boot_failures, 1);
        assert_eq!(failing.reason, WarmPoolReadinessReason::WarmPoolBootFailing);

        // Once a standby VM boots cleanly, readiness turns true and consecutive
        // failure count resets.
        metrics.record_boot_success();
        metrics.set_standby_ready(1);
        let ready = metrics.readiness();
        assert!(ready.ready);
        assert_eq!(ready.consecutive_boot_failures, 0);
        assert_eq!(ready.boot_successes_total, 1);
        assert_eq!(ready.reason, WarmPoolReadinessReason::Ok);
    }

    #[test]
    fn saturated_pool_stays_ready_but_sustained_failures_flip_unready() {
        let metrics = WarmPoolMetrics::new().unwrap();
        metrics.set_target_total(8);
        metrics.record_boot_success();
        metrics.set_standby_ready(8);
        assert!(metrics.readiness().ready);

        // All standbys claimed under load with zero boot failures -> still ready.
        metrics.set_standby_ready(0);
        assert!(metrics.readiness().ready);

        // Empty pool + boot failure -> fails closed.
        metrics.record_boot_failure();
        assert!(!metrics.readiness().ready);

        // Recover with standbys present.
        metrics.record_boot_success();
        metrics.set_standby_ready(4);
        assert!(metrics.readiness().ready);

        // Single transient failure while standbys remain ready does not flap.
        metrics.record_boot_failure();
        assert!(metrics.readiness().ready);
        metrics.record_boot_failure();
        assert!(metrics.readiness().ready);

        // Reaching threshold flips unready even with standbys present.
        metrics.record_boot_failure();
        assert!(!metrics.readiness().ready);
        assert_eq!(
            metrics.readiness().reason,
            WarmPoolReadinessReason::WarmPoolBootFailing
        );
    }

    #[test]
    fn prometheus_exposition_includes_all_warm_pool_metrics() {
        let metrics = WarmPoolMetrics::new().unwrap();
        metrics.set_target_total(8);
        metrics.record_boot_success();
        metrics.set_standby_ready(3);
        metrics.set_warm_pool_memory_mib(672);
        metrics.record_evictions(2);

        let text = metrics.render_prometheus().unwrap();
        assert!(text.contains("metal_worker_warm_pool_target_total 8"));
        assert!(text.contains("metal_worker_warm_pool_standby_ready 3"));
        assert!(text.contains("metal_worker_warm_pool_boot_successes_total 1"));
        assert!(text.contains("metal_worker_warm_pool_boot_failures_total 0"));
        assert!(text.contains("metal_worker_warm_pool_consecutive_boot_failures 0"));
        assert!(text.contains("metal_worker_warm_pool_memory_mib 672"));
        assert!(text.contains("metal_worker_warm_pool_evictions_total 2"));
        assert_eq!(metrics.evictions_total(), 2);
    }
}
