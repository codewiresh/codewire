//! Per-VM network egress bandwidth shaping via Linux TC `tbf` + `fq_codel`
//! qdiscs on VM TAP interfaces (#8109).
//!
//! Complements per-VM Cloud Hypervisor disk `--rate-limit-group` and cgroup v2
//! `+io` QoS so no single noisy-neighbor VM can saturate a shared 10/25 GbE
//! host NIC.
//!
//! - Baseline rate and token-bucket burst scale linearly with vCPU tier
//!   (`<= 2 vCPU` keeps the configured baseline; larger shapes scale by
//!   `vcpus / 2`, clamped to `ceiling_mbps`), matching
//!   [`crate::vmm::DiskIoLimits::tier_scaled`].
//! - On Linux, [`LinuxTcBackend`] installs a root `tbf` qdisc (`1:0`) with an
//!   `fq_codel` child leaf qdisc (`10:0` on `1:1`) directly over
//!   `AF_NETLINK` (`NETLINK_ROUTE`), requiring no external `tc` binary.
//! - Supports both fail-closed enforcement (`fail_closed = true`) and
//!   metric/log-only degradation (`fail_closed = false`), and exposes
//!   Prometheus telemetry registered into `MetalVmManager::render_metrics`.

pub(crate) mod linux;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use prometheus::{Encoder as _, IntCounterVec, IntGauge, Opts, Registry, TextEncoder};
use serde::{Deserialize, Serialize};

use crate::error::WorkerError;
use crate::types::VmResources;

/// Env var overriding the baseline `<= 2 vCPU` per-VM egress rate in Mbps.
pub const CW_METAL_NET_EGRESS_RATE_MBPS_ENV: &str = "CW_METAL_NET_EGRESS_RATE_MBPS";
/// Env var overriding the maximum per-VM egress ceiling in Mbps after vCPU-tier scaling.
pub const CW_METAL_NET_EGRESS_CEILING_MBPS_ENV: &str = "CW_METAL_NET_EGRESS_CEILING_MBPS";
/// Env var overriding the baseline `<= 2 vCPU` token-bucket burst in bytes.
pub const CW_METAL_NET_EGRESS_BURST_BYTES_ENV: &str = "CW_METAL_NET_EGRESS_BURST_BYTES";
/// Env var overriding the TBF max queueing latency in milliseconds.
pub const CW_METAL_NET_EGRESS_LATENCY_MS_ENV: &str = "CW_METAL_NET_EGRESS_LATENCY_MS";
/// Env var toggling fail-closed kernel TC attachment (`true`/`1` vs `false`/`0`).
pub const CW_METAL_NET_EGRESS_FAIL_CLOSED_ENV: &str = "CW_METAL_NET_EGRESS_FAIL_CLOSED";
/// Env var enabling or disabling live kernel TC egress qdisc attachment (`true`/`1` vs `false`/`0`).
pub const CW_METAL_NET_EGRESS_ENABLED_ENV: &str = "CW_METAL_NET_EGRESS_ENABLED";

/// Default baseline sustained egress rate per `<= 2 vCPU` VM (500 Mbps).
pub const DEFAULT_NET_EGRESS_RATE_MBPS: u64 = 500;
/// Default maximum per-VM egress ceiling after vCPU-tier scaling (10 Gbps).
pub const DEFAULT_NET_EGRESS_CEILING_MBPS: u64 = 10_000;
/// Default baseline token-bucket burst per `<= 2 vCPU` VM (2 MiB, ~33 ms at 500 Mbps).
pub const DEFAULT_NET_EGRESS_BURST_BYTES: u32 = 2 * 1024 * 1024;
/// Default TBF queueing latency budget (50 ms).
pub const DEFAULT_NET_EGRESS_LATENCY_MS: u32 = 50;

/// Minimum allowed per-VM egress rate (10 Mbps).
pub const MIN_NET_EGRESS_RATE_MBPS: u64 = 10;
/// Maximum allowed per-VM egress rate/ceiling (20 Gbps, leaving headroom on 25 GbE NICs).
pub const MAX_NET_EGRESS_RATE_MBPS: u64 = 20_000;
/// Minimum allowed token-bucket burst (64 KiB, above max GSO segment size).
pub const MIN_NET_EGRESS_BURST_BYTES: u32 = 64 * 1024;
/// Maximum allowed token-bucket burst (64 MiB).
pub const MAX_NET_EGRESS_BURST_BYTES: u32 = 64 * 1024 * 1024;
/// Minimum allowed TBF queueing latency (5 ms).
pub const MIN_NET_EGRESS_LATENCY_MS: u32 = 5;
/// Maximum allowed TBF queueing latency (1,000 ms).
pub const MAX_NET_EGRESS_LATENCY_MS: u32 = 1_000;

/// Default `fq_codel` target queue delay (5 ms in microseconds).
pub const DEFAULT_FQ_CODEL_TARGET_US: u32 = 5_000;
/// Default `fq_codel` measurement interval (100 ms in microseconds).
pub const DEFAULT_FQ_CODEL_INTERVAL_US: u32 = 100_000;
/// Default `fq_codel` packet queue limit.
pub const DEFAULT_FQ_CODEL_LIMIT_PACKETS: u32 = 1_024;

/// Prometheus metric names for per-VM TC network egress shaping.
pub const NET_EGRESS_SHAPED_VMS_METRIC: &str = "metal_worker_net_egress_shaped_vms";
pub const NET_EGRESS_KERNEL_QDISCS_METRIC: &str = "metal_worker_net_egress_kernel_qdiscs";
pub const NET_EGRESS_ALLOCATED_MBPS_METRIC: &str = "metal_worker_net_egress_allocated_mbps";
pub const NET_EGRESS_OPERATIONS_METRIC: &str = "metal_worker_net_egress_operations_total";

/// Validated baseline per-VM network egress bandwidth shaping limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEgressLimits {
    /// Baseline sustained egress rate (Mbps) for `<= 2 vCPU` VMs.
    pub rate_mbps: u64,
    /// Upper ceiling (Mbps) applied after vCPU-tier scaling.
    pub ceiling_mbps: u64,
    /// Baseline token-bucket burst (bytes) for `<= 2 vCPU` VMs.
    pub burst_bytes: u32,
    /// Maximum queueing latency (ms) used to compute TBF `limit_bytes`.
    pub latency_ms: u32,
}

impl Default for NetworkEgressLimits {
    fn default() -> Self {
        Self {
            rate_mbps: DEFAULT_NET_EGRESS_RATE_MBPS,
            ceiling_mbps: DEFAULT_NET_EGRESS_CEILING_MBPS,
            burst_bytes: DEFAULT_NET_EGRESS_BURST_BYTES,
            latency_ms: DEFAULT_NET_EGRESS_LATENCY_MS,
        }
    }
}

impl NetworkEgressLimits {
    /// Validate that all shaping parameters lie within safe host NIC bounds.
    pub fn validate(self) -> Result<(), WorkerError> {
        if !(MIN_NET_EGRESS_RATE_MBPS..=MAX_NET_EGRESS_RATE_MBPS).contains(&self.rate_mbps) {
            return Err(WorkerError::InvalidRequest(format!(
                "network egress rate_mbps {} must be in {MIN_NET_EGRESS_RATE_MBPS}..={MAX_NET_EGRESS_RATE_MBPS}",
                self.rate_mbps
            )));
        }
        if !(MIN_NET_EGRESS_RATE_MBPS..=MAX_NET_EGRESS_RATE_MBPS).contains(&self.ceiling_mbps) {
            return Err(WorkerError::InvalidRequest(format!(
                "network egress ceiling_mbps {} must be in {MIN_NET_EGRESS_RATE_MBPS}..={MAX_NET_EGRESS_RATE_MBPS}",
                self.ceiling_mbps
            )));
        }
        if self.ceiling_mbps < self.rate_mbps {
            return Err(WorkerError::InvalidRequest(format!(
                "network egress ceiling_mbps {} must be >= rate_mbps {}",
                self.ceiling_mbps, self.rate_mbps
            )));
        }
        if !(MIN_NET_EGRESS_BURST_BYTES..=MAX_NET_EGRESS_BURST_BYTES).contains(&self.burst_bytes) {
            return Err(WorkerError::InvalidRequest(format!(
                "network egress burst_bytes {} must be in {MIN_NET_EGRESS_BURST_BYTES}..={MAX_NET_EGRESS_BURST_BYTES}",
                self.burst_bytes
            )));
        }
        if !(MIN_NET_EGRESS_LATENCY_MS..=MAX_NET_EGRESS_LATENCY_MS).contains(&self.latency_ms) {
            return Err(WorkerError::InvalidRequest(format!(
                "network egress latency_ms {} must be in {MIN_NET_EGRESS_LATENCY_MS}..={MAX_NET_EGRESS_LATENCY_MS}",
                self.latency_ms
            )));
        }
        Ok(())
    }

    /// Scale egress rate and burst proportionally with vCPU tier (`<= 2 vCPU`
    /// keeps the configured baseline; larger tiers scale linearly by
    /// `vcpus / 2`, clamped to `ceiling_mbps`), matching
    /// [`crate::vmm::DiskIoLimits::tier_scaled`].
    pub fn tier_scaled(self, resources: VmResources) -> EffectiveEgressShaping {
        let scale = u64::from(resources.vcpus.max(2)) / 2;
        let rate_mbps = self
            .rate_mbps
            .saturating_mul(scale)
            .clamp(MIN_NET_EGRESS_RATE_MBPS, self.ceiling_mbps);
        // 1 Mbps = 1_000_000 bits/s = 125_000 bytes/s.
        let rate_bytes_per_sec = rate_mbps.saturating_mul(125_000);
        // Guarantee at least 4 ms of line-rate burst (250 Hz tick) so kernel
        // TBF never stalls high-rate VMs on an undersized token bucket.
        let min_tick_burst = (rate_bytes_per_sec / 250).max(u64::from(MIN_NET_EGRESS_BURST_BYTES));
        let burst_u64 = u64::from(self.burst_bytes)
            .saturating_mul(scale)
            .max(min_tick_burst)
            .min(u64::from(MAX_NET_EGRESS_BURST_BYTES));
        let burst_bytes = u32::try_from(burst_u64).unwrap_or(MAX_NET_EGRESS_BURST_BYTES);
        let queue_bytes = rate_bytes_per_sec
            .saturating_mul(u64::from(self.latency_ms))
            .saturating_div(1_000);
        let limit_bytes =
            u32::try_from(queue_bytes.saturating_add(u64::from(burst_bytes))).unwrap_or(u32::MAX);

        EffectiveEgressShaping {
            rate_mbps,
            rate_bytes_per_sec,
            burst_bytes,
            limit_bytes,
            latency_ms: self.latency_ms,
            fq_codel_target_us: DEFAULT_FQ_CODEL_TARGET_US,
            fq_codel_interval_us: DEFAULT_FQ_CODEL_INTERVAL_US,
            fq_codel_limit_packets: DEFAULT_FQ_CODEL_LIMIT_PACKETS,
        }
    }
}

/// Concrete per-VM `tbf` + `fq_codel` qdisc parameters applied to a TAP device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveEgressShaping {
    pub rate_mbps: u64,
    pub rate_bytes_per_sec: u64,
    pub burst_bytes: u32,
    pub limit_bytes: u32,
    pub latency_ms: u32,
    pub fq_codel_target_us: u32,
    pub fq_codel_interval_us: u32,
    pub fq_codel_limit_packets: u32,
}

fn default_net_egress_enabled() -> bool {
    true
}

/// Worker-wide configuration for per-VM TC egress shaping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEgressConfig {
    pub limits: NetworkEgressLimits,
    /// When `true`, kernel TC qdisc installation failures abort TAP attach
    /// fail-closed. When `false`, errors are logged and counted in metrics
    /// without blocking VM startup.
    pub fail_closed: bool,
    /// When `true` (default), live VM launches with a kernel TAP interface
    /// install per-VM `tbf` + `fq_codel` qdiscs via `attach_vm_kernel_tap*`.
    #[serde(default = "default_net_egress_enabled")]
    pub enabled: bool,
}

impl Default for NetworkEgressConfig {
    fn default() -> Self {
        Self {
            limits: NetworkEgressLimits::default(),
            fail_closed: true,
            enabled: true,
        }
    }
}

impl NetworkEgressConfig {
    pub fn validate(self) -> Result<(), WorkerError> {
        self.limits.validate()
    }
}

/// Parse optional `CW_METAL_NET_EGRESS_*` environment variables into a
/// validated [`NetworkEgressConfig`].
pub fn parse_network_egress_config_from_env() -> Result<NetworkEgressConfig, WorkerError> {
    let rate_raw = std::env::var(CW_METAL_NET_EGRESS_RATE_MBPS_ENV).ok();
    let ceiling_raw = std::env::var(CW_METAL_NET_EGRESS_CEILING_MBPS_ENV).ok();
    let burst_raw = std::env::var(CW_METAL_NET_EGRESS_BURST_BYTES_ENV).ok();
    let latency_raw = std::env::var(CW_METAL_NET_EGRESS_LATENCY_MS_ENV).ok();
    let fail_closed_raw = std::env::var(CW_METAL_NET_EGRESS_FAIL_CLOSED_ENV).ok();
    let enabled_raw = std::env::var(CW_METAL_NET_EGRESS_ENABLED_ENV).ok();
    let mut cfg = parse_network_egress_config(
        rate_raw.as_deref(),
        ceiling_raw.as_deref(),
        burst_raw.as_deref(),
        latency_raw.as_deref(),
        fail_closed_raw.as_deref(),
    )?;
    if let Some(raw) = enabled_raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cfg.enabled = match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => true,
            "false" | "0" | "no" => false,
            _ => {
                return Err(WorkerError::InvalidRequest(format!(
                    "invalid {CW_METAL_NET_EGRESS_ENABLED_ENV} {raw:?}: expected true/false/1/0"
                )));
            }
        };
    }
    Ok(cfg)
}

/// Pure parser for per-VM network egress shaping configuration overrides.
pub fn parse_network_egress_config(
    rate_mbps: Option<&str>,
    ceiling_mbps: Option<&str>,
    burst_bytes: Option<&str>,
    latency_ms: Option<&str>,
    fail_closed: Option<&str>,
) -> Result<NetworkEgressConfig, WorkerError> {
    let mut cfg = NetworkEgressConfig::default();
    if let Some(raw) = rate_mbps.map(str::trim).filter(|s| !s.is_empty()) {
        cfg.limits.rate_mbps = raw.parse().map_err(|err| {
            WorkerError::InvalidRequest(format!(
                "invalid {CW_METAL_NET_EGRESS_RATE_MBPS_ENV} {raw:?}: {err}"
            ))
        })?;
    }
    if let Some(raw) = ceiling_mbps.map(str::trim).filter(|s| !s.is_empty()) {
        cfg.limits.ceiling_mbps = raw.parse().map_err(|err| {
            WorkerError::InvalidRequest(format!(
                "invalid {CW_METAL_NET_EGRESS_CEILING_MBPS_ENV} {raw:?}: {err}"
            ))
        })?;
    }
    if let Some(raw) = burst_bytes.map(str::trim).filter(|s| !s.is_empty()) {
        cfg.limits.burst_bytes = raw.parse().map_err(|err| {
            WorkerError::InvalidRequest(format!(
                "invalid {CW_METAL_NET_EGRESS_BURST_BYTES_ENV} {raw:?}: {err}"
            ))
        })?;
    }
    if let Some(raw) = latency_ms.map(str::trim).filter(|s| !s.is_empty()) {
        cfg.limits.latency_ms = raw.parse().map_err(|err| {
            WorkerError::InvalidRequest(format!(
                "invalid {CW_METAL_NET_EGRESS_LATENCY_MS_ENV} {raw:?}: {err}"
            ))
        })?;
    }
    if let Some(raw) = fail_closed.map(str::trim).filter(|s| !s.is_empty()) {
        cfg.fail_closed = match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => true,
            "false" | "0" | "no" => false,
            _ => {
                return Err(WorkerError::InvalidRequest(format!(
                    "invalid {CW_METAL_NET_EGRESS_FAIL_CLOSED_ENV} {raw:?}: expected true/false/1/0"
                )));
            }
        };
    }
    cfg.validate()?;
    Ok(cfg)
}

/// Low-level backend applying `tbf` + `fq_codel` qdiscs to a TAP `ifindex`.
pub trait TcQdiscBackend: Send + Sync {
    fn install_qdisc(
        &self,
        ifindex: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<(), WorkerError>;
    fn remove_qdisc(&self, ifindex: u32) -> Result<(), WorkerError>;
}

/// Real Linux `AF_NETLINK` (`NETLINK_ROUTE`) qdisc backend.
#[derive(Debug, Default)]
pub struct LinuxTcBackend;

impl TcQdiscBackend for LinuxTcBackend {
    fn install_qdisc(
        &self,
        ifindex: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<(), WorkerError> {
        linux::install_tbf_fq_codel(ifindex, shaping).map_err(|err| {
            WorkerError::Netns(format!(
                "install TC tbf+fq_codel on ifindex {ifindex} ({} Mbps, burst {} B): {err}",
                shaping.rate_mbps, shaping.burst_bytes
            ))
        })
    }

    fn remove_qdisc(&self, ifindex: u32) -> Result<(), WorkerError> {
        linux::remove_root_qdisc(ifindex).map_err(|err| {
            WorkerError::Netns(format!("remove TC root qdisc on ifindex {ifindex}: {err}"))
        })
    }
}

/// In-memory TC backend for unit tests and host-independent verification.
#[derive(Debug, Default)]
pub struct InMemoryTcBackend {
    installed: Mutex<HashMap<u32, EffectiveEgressShaping>>,
    fail_install: Mutex<Option<String>>,
}

impl InMemoryTcBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inject a deterministic failure on subsequent `install_qdisc` calls.
    pub fn set_fail_install(&self, reason: Option<String>) {
        *self
            .fail_install
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = reason;
    }

    pub fn installed_for(&self, ifindex: u32) -> Option<EffectiveEgressShaping> {
        self.installed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&ifindex)
            .copied()
    }

    pub fn installed_count(&self) -> usize {
        self.installed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl TcQdiscBackend for InMemoryTcBackend {
    fn install_qdisc(
        &self,
        ifindex: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<(), WorkerError> {
        if ifindex == 0 {
            return Err(WorkerError::Netns("ifindex must be non-zero".into()));
        }
        if let Some(reason) = self
            .fail_install
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            return Err(WorkerError::Netns(reason));
        }
        self.installed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(ifindex, shaping);
        Ok(())
    }

    fn remove_qdisc(&self, ifindex: u32) -> Result<(), WorkerError> {
        self.installed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&ifindex);
        Ok(())
    }
}

/// Prometheus metrics for per-VM TC network egress shaping.
#[derive(Debug)]
pub struct NetworkEgressMetrics {
    registry: Registry,
    shaped_vms: IntGauge,
    kernel_qdiscs: IntGauge,
    allocated_mbps: IntGauge,
    operations_total: IntCounterVec,
}

impl NetworkEgressMetrics {
    pub fn new() -> Result<Self, WorkerError> {
        let registry = Registry::new();
        let shaped_vms = IntGauge::new(
            NET_EGRESS_SHAPED_VMS_METRIC,
            "Active VMs with per-VM network egress shaping policies tracked on this worker.",
        )
        .map_err(|err| WorkerError::Netns(format!("create net egress shaped_vms metric: {err}")))?;
        let kernel_qdiscs = IntGauge::new(
            NET_EGRESS_KERNEL_QDISCS_METRIC,
            "Active VMs with live kernel TC tbf+fq_codel egress qdiscs installed on TAP interfaces.",
        )
        .map_err(|err| {
            WorkerError::Netns(format!("create net egress kernel_qdiscs metric: {err}"))
        })?;
        let allocated_mbps = IntGauge::new(
            NET_EGRESS_ALLOCATED_MBPS_METRIC,
            "Sum of active per-VM network egress rate caps (Mbps) on this worker.",
        )
        .map_err(|err| {
            WorkerError::Netns(format!("create net egress allocated_mbps metric: {err}"))
        })?;
        let operations_total = IntCounterVec::new(
            Opts::new(
                NET_EGRESS_OPERATIONS_METRIC,
                "Total per-VM network egress TC shaping operations by op and result.",
            ),
            &["op", "result"],
        )
        .map_err(|err| WorkerError::Netns(format!("create net egress operations metric: {err}")))?;

        registry
            .register(Box::new(shaped_vms.clone()))
            .map_err(|err| WorkerError::Netns(format!("register shaped_vms metric: {err}")))?;
        registry
            .register(Box::new(kernel_qdiscs.clone()))
            .map_err(|err| WorkerError::Netns(format!("register kernel_qdiscs metric: {err}")))?;
        registry
            .register(Box::new(allocated_mbps.clone()))
            .map_err(|err| WorkerError::Netns(format!("register allocated_mbps metric: {err}")))?;
        registry
            .register(Box::new(operations_total.clone()))
            .map_err(|err| {
                WorkerError::Netns(format!("register operations_total metric: {err}"))
            })?;

        Ok(Self {
            registry,
            shaped_vms,
            kernel_qdiscs,
            allocated_mbps,
            operations_total,
        })
    }

    pub fn record_op(&self, op: &'static str, ok: bool) {
        let result = if ok { "ok" } else { "error" };
        self.operations_total.with_label_values(&[op, result]).inc();
    }

    pub fn set_gauges(&self, shaped_vms: usize, kernel_qdiscs: usize, allocated_mbps: u64) {
        self.shaped_vms
            .set(i64::try_from(shaped_vms).unwrap_or(i64::MAX));
        self.kernel_qdiscs
            .set(i64::try_from(kernel_qdiscs).unwrap_or(i64::MAX));
        self.allocated_mbps
            .set(i64::try_from(allocated_mbps).unwrap_or(i64::MAX));
    }

    pub fn render_prometheus(&self) -> Result<String, WorkerError> {
        let encoder = TextEncoder::new();
        let metric_families = self.registry.gather();
        let mut buf = Vec::new();
        encoder
            .encode(&metric_families, &mut buf)
            .map_err(|err| WorkerError::Netns(format!("encode net egress metrics: {err}")))?;
        String::from_utf8(buf)
            .map_err(|err| WorkerError::Netns(format!("utf8 net egress metrics: {err}")))
    }
}

/// Active per-VM egress shaping state tracked by [`NetworkEgressShaper`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachedVmEgress {
    pub shaping: EffectiveEgressShaping,
    pub ifindex: Option<u32>,
    pub kernel_attached: bool,
}

/// Lock-protected per-VM shaping map with O(1) incremental metric totals.
#[derive(Default)]
struct AttachedState {
    vms: HashMap<String, AttachedVmEgress>,
    kernel_qdiscs: usize,
    allocated_mbps: u64,
}

/// Coordinates per-VM TC egress bandwidth shaping, live resize updates,
/// fail-closed/degraded error handling, and Prometheus telemetry.
pub struct NetworkEgressShaper {
    config: NetworkEgressConfig,
    backend: Arc<dyn TcQdiscBackend>,
    metrics: Arc<NetworkEgressMetrics>,
    attached: Mutex<AttachedState>,
}

impl std::fmt::Debug for NetworkEgressShaper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkEgressShaper")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl NetworkEgressShaper {
    pub fn new(
        config: NetworkEgressConfig,
        backend: Arc<dyn TcQdiscBackend>,
    ) -> Result<Self, WorkerError> {
        config.validate()?;
        let metrics = Arc::new(NetworkEgressMetrics::new()?);
        Ok(Self {
            config,
            backend,
            metrics,
            attached: Mutex::new(AttachedState::default()),
        })
    }

    pub fn new_in_memory(config: NetworkEgressConfig) -> Result<Self, WorkerError> {
        Self::new(config, Arc::new(InMemoryTcBackend::new()))
    }

    pub fn new_linux(config: NetworkEgressConfig) -> Result<Self, WorkerError> {
        Self::new(config, Arc::new(LinuxTcBackend))
    }

    pub fn config(&self) -> NetworkEgressConfig {
        self.config
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn metrics(&self) -> &Arc<NetworkEgressMetrics> {
        &self.metrics
    }

    /// Compute and register the tier-scaled egress shaping policy for `vm_id`.
    pub fn attach_vm(
        &self,
        vm_id: &str,
        resources: VmResources,
    ) -> Result<EffectiveEgressShaping, WorkerError> {
        resources.validate().map_err(WorkerError::InvalidRequest)?;
        let shaping = self.config.limits.tier_scaled(resources);
        let stale_ifindex = {
            let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
            let stale = if let Some(prev) = guard.vms.insert(
                vm_id.to_owned(),
                AttachedVmEgress {
                    shaping,
                    ifindex: None,
                    kernel_attached: false,
                },
            ) {
                guard.allocated_mbps = guard.allocated_mbps.saturating_sub(prev.shaping.rate_mbps);
                if prev.kernel_attached {
                    guard.kernel_qdiscs = guard.kernel_qdiscs.saturating_sub(1);
                    prev.ifindex
                } else {
                    None
                }
            } else {
                None
            };
            guard.allocated_mbps = guard.allocated_mbps.saturating_add(shaping.rate_mbps);
            self.metrics
                .set_gauges(guard.vms.len(), guard.kernel_qdiscs, guard.allocated_mbps);
            stale
        };
        if let Some(old_ifindex) = stale_ifindex
            && let Err(err) = self.backend.remove_qdisc(old_ifindex)
        {
            tracing::warn!(
                vm_id = %vm_id,
                ifindex = old_ifindex,
                error = %err,
                "best-effort cleanup of replaced VM TC egress qdisc failed"
            );
        }
        self.metrics.record_op("attach", true);
        tracing::debug!(
            vm_id = %vm_id,
            vcpus = resources.vcpus,
            rate_mbps = shaping.rate_mbps,
            burst_bytes = shaping.burst_bytes,
            limit_bytes = shaping.limit_bytes,
            "registered per-VM network egress shaping policy"
        );
        Ok(shaping)
    }

    /// Install the VM's `tbf` + `fq_codel` qdisc onto kernel TAP `ifindex`.
    ///
    /// Respects [`NetworkEgressConfig::fail_closed`]: when `true`, returns
    /// `Err(...)` on kernel failure; when `false`, records the error in metrics
    /// and logs a warning while leaving `kernel_attached = false`.
    pub fn attach_vm_kernel_tap(&self, vm_id: &str, ifindex: u32) -> Result<(), WorkerError> {
        let shaping = {
            let guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .vms
                .get(vm_id)
                .map(|entry| entry.shaping)
                .ok_or_else(|| {
                    WorkerError::NotFound(format!(
                        "no network egress policy attached for VM {vm_id}"
                    ))
                })?
        };

        match self.backend.install_qdisc(ifindex, shaping) {
            Ok(()) => {
                let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = guard.vms.get_mut(vm_id) {
                    let was_attached = entry.kernel_attached;
                    entry.ifindex = Some(ifindex);
                    entry.kernel_attached = true;
                    if !was_attached {
                        guard.kernel_qdiscs = guard.kernel_qdiscs.saturating_add(1);
                    }
                } else {
                    // VM was detached concurrently; clean up the qdisc we just installed.
                    drop(guard);
                    if let Err(err) = self.backend.remove_qdisc(ifindex) {
                        tracing::warn!(
                            vm_id = %vm_id,
                            ifindex,
                            error = %err,
                            "cleanup of TC qdisc after concurrent VM detach failed"
                        );
                    }
                    return Err(WorkerError::NotFound(format!(
                        "VM {vm_id} detached during kernel TAP egress attach"
                    )));
                }
                self.metrics
                    .set_gauges(guard.vms.len(), guard.kernel_qdiscs, guard.allocated_mbps);
                self.metrics.record_op("attach", true);
                tracing::info!(
                    vm_id = %vm_id,
                    ifindex,
                    rate_mbps = shaping.rate_mbps,
                    burst_bytes = shaping.burst_bytes,
                    "installed per-VM TC tbf+fq_codel egress qdisc"
                );
                Ok(())
            }
            Err(err) => {
                self.metrics.record_op("attach", false);
                if self.config.fail_closed {
                    tracing::error!(
                        vm_id = %vm_id,
                        ifindex,
                        rate_mbps = shaping.rate_mbps,
                        error = %err,
                        "fail-closed per-VM TC egress qdisc install failed"
                    );
                    Err(err)
                } else {
                    tracing::warn!(
                        vm_id = %vm_id,
                        ifindex,
                        rate_mbps = shaping.rate_mbps,
                        error = %err,
                        "per-VM TC egress qdisc install failed; continuing unshaped (fail_closed=false)"
                    );
                    Ok(())
                }
            }
        }
    }

    /// Resolve TAP interface name `ifname` to its kernel `ifindex` and attach
    /// per-VM `tbf` + `fq_codel` shaping.
    pub fn attach_vm_kernel_tap_by_name(
        &self,
        vm_id: &str,
        ifname: &str,
    ) -> Result<(), WorkerError> {
        let ifindex = match linux::resolve_ifindex(ifname) {
            Ok(idx) => idx,
            Err(err) => {
                self.metrics.record_op("attach", false);
                let wrapped = WorkerError::Netns(format!(
                    "resolve TAP interface {ifname:?} for VM {vm_id}: {err}"
                ));
                if self.config.fail_closed {
                    tracing::error!(
                        vm_id = %vm_id,
                        ifname = %ifname,
                        error = %wrapped,
                        "fail-closed TAP interface lookup failed"
                    );
                    return Err(wrapped);
                }
                tracing::warn!(
                    vm_id = %vm_id,
                    ifname = %ifname,
                    error = %wrapped,
                    "TAP interface lookup failed; continuing unshaped (fail_closed=false)"
                );
                return Ok(());
            }
        };
        self.attach_vm_kernel_tap(vm_id, ifindex)
    }

    /// Recompute tier-scaled egress shaping after a live VM vCPU resize and
    /// atomically replace the kernel `tbf` + `fq_codel` qdisc if attached.
    pub fn update_vm(
        &self,
        vm_id: &str,
        resources: VmResources,
    ) -> Result<EffectiveEgressShaping, WorkerError> {
        resources.validate().map_err(WorkerError::InvalidRequest)?;
        let next_shaping = self.config.limits.tier_scaled(resources);
        let kernel_target = {
            let guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = guard.vms.get(vm_id).ok_or_else(|| {
                WorkerError::NotFound(format!("no network egress policy attached for VM {vm_id}"))
            })?;
            if entry.shaping == next_shaping {
                return Ok(next_shaping);
            }
            entry.kernel_attached.then_some(entry.ifindex).flatten()
        };

        if let Some(ifindex) = kernel_target
            && let Err(err) = self.backend.install_qdisc(ifindex, next_shaping)
        {
            self.metrics.record_op("update", false);
            if self.config.fail_closed {
                tracing::error!(
                    vm_id = %vm_id,
                    ifindex,
                    rate_mbps = next_shaping.rate_mbps,
                    error = %err,
                    "fail-closed per-VM TC egress qdisc resize update failed"
                );
                return Err(err);
            }
            tracing::warn!(
                vm_id = %vm_id,
                ifindex,
                rate_mbps = next_shaping.rate_mbps,
                error = %err,
                "per-VM TC egress qdisc resize update failed; keeping policy updated (fail_closed=false)"
            );
        }

        let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = guard.vms.get_mut(vm_id) {
            let prev_rate = entry.shaping.rate_mbps;
            entry.shaping = next_shaping;
            guard.allocated_mbps = guard
                .allocated_mbps
                .saturating_sub(prev_rate)
                .saturating_add(next_shaping.rate_mbps);
        }
        self.metrics
            .set_gauges(guard.vms.len(), guard.kernel_qdiscs, guard.allocated_mbps);
        self.metrics.record_op("update", true);
        tracing::info!(
            vm_id = %vm_id,
            vcpus = resources.vcpus,
            rate_mbps = next_shaping.rate_mbps,
            burst_bytes = next_shaping.burst_bytes,
            "updated per-VM network egress shaping policy"
        );
        Ok(next_shaping)
    }

    /// Remove the kernel root qdisc for `vm_id` while retaining its registered
    /// shaping policy (used on `stop_vm` so a subsequent `start_vm` can
    /// re-attach a fresh TAP qdisc cleanly).
    pub fn detach_vm_kernel_tap(&self, vm_id: &str) {
        let ifindex = {
            let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
            let detached_ifindex = {
                let Some(entry) = guard.vms.get_mut(vm_id) else {
                    return;
                };
                if entry.kernel_attached {
                    entry.kernel_attached = false;
                    entry.ifindex.take()
                } else {
                    entry.ifindex = None;
                    None
                }
            };
            if detached_ifindex.is_some() {
                guard.kernel_qdiscs = guard.kernel_qdiscs.saturating_sub(1);
            }
            self.metrics
                .set_gauges(guard.vms.len(), guard.kernel_qdiscs, guard.allocated_mbps);
            detached_ifindex
        };
        if let Some(ifindex) = ifindex {
            match self.backend.remove_qdisc(ifindex) {
                Ok(()) => self.metrics.record_op("detach", true),
                Err(err) => {
                    self.metrics.record_op("detach", false);
                    tracing::warn!(
                        vm_id = %vm_id,
                        ifindex,
                        error = %err,
                        "best-effort removal of per-VM TC egress qdisc on VM stop failed"
                    );
                }
            }
        }
    }

    /// Detach `vm_id`, removing its kernel root qdisc (best-effort) if attached.
    pub fn detach_vm(&self, vm_id: &str) {
        let removed = {
            let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = guard.vms.remove(vm_id);
            if let Some(prev) = &entry {
                guard.allocated_mbps = guard.allocated_mbps.saturating_sub(prev.shaping.rate_mbps);
                if prev.kernel_attached {
                    guard.kernel_qdiscs = guard.kernel_qdiscs.saturating_sub(1);
                }
                self.metrics
                    .set_gauges(guard.vms.len(), guard.kernel_qdiscs, guard.allocated_mbps);
            }
            entry
        };
        let Some(entry) = removed else {
            return;
        };
        if entry.kernel_attached
            && let Some(ifindex) = entry.ifindex
        {
            match self.backend.remove_qdisc(ifindex) {
                Ok(()) => self.metrics.record_op("detach", true),
                Err(err) => {
                    self.metrics.record_op("detach", false);
                    tracing::warn!(
                        vm_id = %vm_id,
                        ifindex,
                        error = %err,
                        "best-effort removal of per-VM TC egress qdisc failed"
                    );
                }
            }
        } else {
            self.metrics.record_op("detach", true);
        }
    }

    /// Inspect the active egress shaping record for `vm_id`, if attached.
    pub fn attached_for(&self, vm_id: &str) -> Option<AttachedVmEgress> {
        self.attached
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .vms
            .get(vm_id)
            .cloned()
    }
}

#[cfg(test)]
mod tests;
