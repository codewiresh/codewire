//! Bounded-cardinality Prometheus telemetry for `cw-metal-worker` dynamic
//! memory ceiling refresh, live cgroup RSS/PSI pressure, and fail-closed
//! memory overcommit gating (#8109, #9046).

use prometheus::{
    Encoder as _, Gauge, IntCounter, IntCounterVec, IntGauge, Opts, Registry, TextEncoder,
};

use crate::error::WorkerError;
use crate::memory_budget::{MemoryOvercommitRatio, OvercommitGateReason, WorkerMemoryPressure};

/// Prometheus metric names exported by [`MemoryBudgetMetrics`].
pub const MEMORY_EFFECTIVE_TOTAL_MIB_METRIC: &str = "metal_worker_memory_effective_total_mib";
pub const MEMORY_OVERCOMMIT_CONFIGURED_RATIO_METRIC: &str =
    "metal_worker_memory_overcommit_configured_ratio";
pub const MEMORY_OVERCOMMIT_EFFECTIVE_RATIO_METRIC: &str =
    "metal_worker_memory_overcommit_effective_ratio";
pub const MEMORY_CURRENT_MIB_METRIC: &str = "metal_worker_memory_current_mib";
pub const MEMORY_PSI_SOME_AVG10_BPS_METRIC: &str = "metal_worker_memory_psi_some_avg10_bps";
pub const MEMORY_OVERCOMMIT_CLAMPS_TOTAL_METRIC: &str =
    "metal_worker_memory_overcommit_clamps_total";
pub const MEMORY_LIMIT_REFRESHES_TOTAL_METRIC: &str = "metal_worker_memory_limit_refreshes_total";
pub const MEMORY_SPILLOVER_ACTIVE_METRIC: &str = "metal_worker_memory_spillover_active";
pub const MEMORY_SPILLOVER_REJECTIONS_TOTAL_METRIC: &str =
    "metal_worker_memory_spillover_rejections_total";
pub const BALLOON_RECLAIM_CYCLES_TOTAL_METRIC: &str = "metal_worker_balloon_reclaim_cycles_total";
pub const BALLOON_ADJUSTMENTS_TOTAL_METRIC: &str = "metal_worker_balloon_adjustments_total";
pub const BALLOON_RECLAIMED_MIB_METRIC: &str = "metal_worker_balloon_reclaimed_mib";

/// Bounded-cardinality Prometheus registry for `cw-metal-worker` memory budget
/// and overcommit admission telemetry.
pub struct MemoryBudgetMetrics {
    registry: Registry,
    effective_total_mib: IntGauge,
    configured_overcommit_ratio: Gauge,
    effective_overcommit_ratio: Gauge,
    memory_current_mib: IntGauge,
    memory_psi_some_avg10_bps: IntGauge,
    overcommit_clamps_total: IntCounterVec,
    limit_refreshes_total: IntCounter,
    spillover_active: IntGauge,
    spillover_rejections_total: IntCounter,
    balloon_reclaim_cycles_total: IntCounterVec,
    balloon_adjustments_total: IntCounterVec,
    balloon_reclaimed_mib: IntGauge,
}

impl MemoryBudgetMetrics {
    pub fn new() -> Result<Self, WorkerError> {
        let registry = Registry::new();

        let effective_total_mib = IntGauge::with_opts(Opts::new(
            MEMORY_EFFECTIVE_TOTAL_MIB_METRIC,
            "Current effective host/cgroup memory ceiling in MiB after dynamic memory.max refresh",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register memory budget metric: {err}")))?;
        let configured_overcommit_ratio = Gauge::with_opts(Opts::new(
            MEMORY_OVERCOMMIT_CONFIGURED_RATIO_METRIC,
            "Configured CW_METAL_MEMORY_OVERCOMMIT_RATIO for standard VMs (1.0..=5.0)",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register memory budget metric: {err}")))?;
        let effective_overcommit_ratio = Gauge::with_opts(Opts::new(
            MEMORY_OVERCOMMIT_EFFECTIVE_RATIO_METRIC,
            "Current effective memory overcommit ratio after live cgroup RSS and PSI gating",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register memory budget metric: {err}")))?;
        let memory_current_mib = IntGauge::with_opts(Opts::new(
            MEMORY_CURRENT_MIB_METRIC,
            "Last observed enclosing worker cgroup memory.current usage in MiB",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register memory budget metric: {err}")))?;
        let memory_psi_some_avg10_bps = IntGauge::with_opts(Opts::new(
            MEMORY_PSI_SOME_AVG10_BPS_METRIC,
            "Last observed enclosing worker cgroup memory PSI some avg10 in basis points (0..=10000)",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register memory budget metric: {err}")))?;
        let overcommit_clamps_total = IntCounterVec::new(
            Opts::new(
                MEMORY_OVERCOMMIT_CLAMPS_TOTAL_METRIC,
                "Total times configured memory overcommit was fail-closed clamped to 1.0x",
            ),
            &["reason"],
        )
        .map_err(|err| WorkerError::Vmm(format!("register memory budget metric: {err}")))?;
        let limit_refreshes_total = IntCounter::with_opts(Opts::new(
            MEMORY_LIMIT_REFRESHES_TOTAL_METRIC,
            "Total times dynamic memory.max / meminfo refresh updated effective_total_memory_mib",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register memory budget metric: {err}")))?;
        let spillover_active = IntGauge::with_opts(Opts::new(
            MEMORY_SPILLOVER_ACTIVE_METRIC,
            "1 when enclosing worker cgroup RSS reached the 82% spillover admission threshold, 0 otherwise",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register memory budget metric: {err}")))?;
        let spillover_rejections_total = IntCounter::with_opts(Opts::new(
            MEMORY_SPILLOVER_REJECTIONS_TOTAL_METRIC,
            "Total active VM placements or positive resizes rejected because host RSS reached the spillover threshold",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register memory budget metric: {err}")))?;
        let balloon_reclaim_cycles_total = IntCounterVec::new(
            Opts::new(
                BALLOON_RECLAIM_CYCLES_TOTAL_METRIC,
                "Total closed-loop virtio-balloon reclaimer cycles by host pressure zone",
            ),
            &["zone"],
        )
        .map_err(|err| WorkerError::Vmm(format!("register memory budget metric: {err}")))?;
        let balloon_adjustments_total = IntCounterVec::new(
            Opts::new(
                BALLOON_ADJUSTMENTS_TOTAL_METRIC,
                "Total virtio-balloon resize operations by direction and result",
            ),
            &["direction", "result"],
        )
        .map_err(|err| WorkerError::Vmm(format!("register memory budget metric: {err}")))?;
        let balloon_reclaimed_mib = IntGauge::with_opts(Opts::new(
            BALLOON_RECLAIMED_MIB_METRIC,
            "Total active virtio-balloon inflation target in MiB across supervised non-confidential VMs",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register memory budget metric: {err}")))?;

        for collector in [
            Box::new(effective_total_mib.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(configured_overcommit_ratio.clone()),
            Box::new(effective_overcommit_ratio.clone()),
            Box::new(memory_current_mib.clone()),
            Box::new(memory_psi_some_avg10_bps.clone()),
            Box::new(overcommit_clamps_total.clone()),
            Box::new(limit_refreshes_total.clone()),
            Box::new(spillover_active.clone()),
            Box::new(spillover_rejections_total.clone()),
            Box::new(balloon_reclaim_cycles_total.clone()),
            Box::new(balloon_adjustments_total.clone()),
            Box::new(balloon_reclaimed_mib.clone()),
        ] {
            registry
                .register(collector)
                .map_err(|err| WorkerError::Vmm(format!("register memory budget metric: {err}")))?;
        }

        // Pre-populate bounded label values so counters appear deterministically
        // from the first scrape.
        for reason in [
            OvercommitGateReason::ConfidentialClamped,
            OvercommitGateReason::TelemetryUnavailable,
            OvercommitGateReason::RealRssPressure,
            OvercommitGateReason::PsiPressure,
        ] {
            if let Some(label) = reason.clamp_metric_label() {
                let _ = overcommit_clamps_total.with_label_values(&[label]).get();
            }
        }
        for zone in ["reclaim", "hold", "release", "telemetry_unavailable"] {
            let _ = balloon_reclaim_cycles_total
                .with_label_values(&[zone])
                .get();
        }
        for direction in ["inflate", "deflate"] {
            for result in ["ok", "error"] {
                let _ = balloon_adjustments_total
                    .with_label_values(&[direction, result])
                    .get();
            }
        }

        configured_overcommit_ratio.set(MemoryOvercommitRatio::ONE.as_f64());
        effective_overcommit_ratio.set(MemoryOvercommitRatio::ONE.as_f64());

        Ok(Self {
            registry,
            effective_total_mib,
            configured_overcommit_ratio,
            effective_overcommit_ratio,
            memory_current_mib,
            memory_psi_some_avg10_bps,
            overcommit_clamps_total,
            limit_refreshes_total,
            spillover_active,
            spillover_rejections_total,
            balloon_reclaim_cycles_total,
            balloon_adjustments_total,
            balloon_reclaimed_mib,
        })
    }

    pub fn set_effective_total_memory_mib(&self, total_mib: u32) {
        self.effective_total_mib.set(i64::from(total_mib));
    }

    pub fn record_limit_refresh(&self, total_mib: u32) {
        self.effective_total_mib.set(i64::from(total_mib));
        self.limit_refreshes_total.inc();
    }

    pub fn set_configured_overcommit_ratio(&self, ratio: MemoryOvercommitRatio) {
        self.configured_overcommit_ratio.set(ratio.as_f64());
    }

    pub fn set_effective_overcommit_ratio(&self, ratio: MemoryOvercommitRatio) {
        self.effective_overcommit_ratio.set(ratio.as_f64());
    }

    pub fn record_pressure(&self, pressure: WorkerMemoryPressure) {
        self.memory_current_mib
            .set(i64::from(pressure.memory_current_mib.unwrap_or(0)));
        self.memory_psi_some_avg10_bps
            .set(i64::from(pressure.memory_psi_some_avg10_bps.unwrap_or(0)));
    }

    pub fn record_overcommit_decision(
        &self,
        is_confidential: bool,
        effective_ratio: MemoryOvercommitRatio,
        reason: OvercommitGateReason,
    ) {
        if !is_confidential {
            self.effective_overcommit_ratio
                .set(effective_ratio.as_f64());
        }
        if let Some(label) = reason.clamp_metric_label() {
            self.overcommit_clamps_total
                .with_label_values(&[label])
                .inc();
        }
    }

    pub fn clamp_count(&self, reason: OvercommitGateReason) -> u64 {
        reason.clamp_metric_label().map_or(0, |label| {
            self.overcommit_clamps_total
                .with_label_values(&[label])
                .get()
        })
    }

    pub fn limit_refreshes_total(&self) -> u64 {
        self.limit_refreshes_total.get()
    }

    pub fn set_spillover_active(&self, active: bool) {
        self.spillover_active.set(i64::from(active));
    }

    pub fn record_spillover_rejection(&self) {
        self.spillover_active.set(1);
        self.spillover_rejections_total.inc();
    }

    pub fn spillover_rejections_total(&self) -> u64 {
        self.spillover_rejections_total.get()
    }

    pub fn record_balloon_cycle(&self, zone_label: &'static str, total_reclaimed_mib: u32) {
        self.balloon_reclaim_cycles_total
            .with_label_values(&[zone_label])
            .inc();
        self.balloon_reclaimed_mib
            .set(i64::from(total_reclaimed_mib));
    }

    pub fn record_balloon_adjustment(&self, direction: &'static str, ok: bool) {
        let result = if ok { "ok" } else { "error" };
        self.balloon_adjustments_total
            .with_label_values(&[direction, result])
            .inc();
    }

    pub fn balloon_reclaimed_mib(&self) -> i64 {
        self.balloon_reclaimed_mib.get()
    }

    pub fn balloon_adjustments_count(&self, direction: &'static str, ok: bool) -> u64 {
        let result = if ok { "ok" } else { "error" };
        self.balloon_adjustments_total
            .with_label_values(&[direction, result])
            .get()
    }

    /// Encode all registered memory-budget metrics in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> Result<String, WorkerError> {
        let mut buf = Vec::new();
        TextEncoder::new()
            .encode(&self.registry.gather(), &mut buf)
            .map_err(|err| {
                WorkerError::Vmm(format!("encode memory budget prometheus metrics: {err}"))
            })?;
        String::from_utf8(buf)
            .map_err(|err| WorkerError::Vmm(format!("utf8 encode memory budget metrics: {err}")))
    }
}
