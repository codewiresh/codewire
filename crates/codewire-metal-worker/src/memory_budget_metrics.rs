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

        for collector in [
            Box::new(effective_total_mib.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(configured_overcommit_ratio.clone()),
            Box::new(effective_overcommit_ratio.clone()),
            Box::new(memory_current_mib.clone()),
            Box::new(memory_psi_some_avg10_bps.clone()),
            Box::new(overcommit_clamps_total.clone()),
            Box::new(limit_refreshes_total.clone()),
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
