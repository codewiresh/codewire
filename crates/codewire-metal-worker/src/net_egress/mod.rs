//! Per-VM network egress bandwidth shaping via Linux TC `clsact` + `act_police`
//! filters (#8109).
//!
//! Complements per-VM Cloud Hypervisor disk `--rate-limit-group` and cgroup v2
//! `+io` QoS so no single noisy-neighbor VM can saturate a shared 10/25 GbE
//! host NIC.
//!
//! - Baseline rate and token-bucket burst scale linearly with vCPU tier
//!   (`<= 2 vCPU` keeps the configured baseline; larger shapes scale by
//!   `vcpus / 2`, clamped to `ceiling_mbps`), matching
//!   [`crate::vmm::DiskIoLimits::tier_scaled`].
//! - On Linux, [`LinuxTcBackend`] installs egress policing directly over
//!   `AF_NETLINK` (`NETLINK_ROUTE`) with zero external `tc` binary or extra
//!   kernel modules:
//!   - Dedicated TAP interfaces attach `clsact` + `matchall` + `act_police` on
//!     **TAP ingress** (`TC_H_CLSACT_INGRESS`) so `guest -> host` (VM egress)
//!     is shaped while `host -> guest` (VM ingress) remains unthrottled.
//!   - Shared host/Pod egress netdevs (used by `HostedGuestVmmBackend`) attach
//!     per-VM `cls_bpf` + `act_police` filters on **egress**
//!     (`TC_H_CLSACT_EGRESS`) scoped to each VM's unique `owner_uid`.
//! - Supports both fail-closed enforcement (`fail_closed = true`) and
//!   metric/log-only degradation (`fail_closed = false`), and exposes
//!   Prometheus telemetry registered into `MetalVmManager::render_metrics`.

pub(crate) mod linux;
mod metrics;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};

pub use metrics::NetworkEgressMetrics;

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
/// Env var overriding the host/Pod outbound netdev name (e.g. `eth0`) used by
/// `HostedGuestVmmBackend` for per-VM UID-scoped TC egress policing.
pub const CW_METAL_NET_EGRESS_IFACE_ENV: &str = "CW_METAL_NET_EGRESS_IFACE";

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

/// Low-level backend applying per-VM TC egress policing to a TAP or host
/// egress `ifindex`.
pub trait TcQdiscBackend: Send + Sync {
    /// Install or replace `clsact` + `matchall` + `act_police` on **TAP
    /// ingress** (`TC_H_CLSACT_INGRESS`) to shape `guest -> host` VM egress.
    fn install_qdisc(
        &self,
        ifindex: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<(), WorkerError>;
    /// Remove the TAP ingress `matchall` + `act_police` filter from `ifindex`.
    fn remove_qdisc(&self, ifindex: u32) -> Result<(), WorkerError>;
    /// Install or replace a per-VM `cls_bpf` + `act_police` filter on
    /// **host/Pod egress** (`TC_H_CLSACT_EGRESS`) scoped to `owner_uid`.
    fn install_host_egress_uid(
        &self,
        ifindex: u32,
        owner_uid: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<(), WorkerError>;
    /// Remove a single VM's `cls_bpf` + `act_police` filter for `owner_uid`
    /// from host/Pod egress (`TC_H_CLSACT_EGRESS`).
    fn remove_host_egress_uid(&self, ifindex: u32, owner_uid: u32) -> Result<(), WorkerError>;

    /// Resolve `ifname` (or the target Pod's default outbound netdev when
    /// `None`/empty) and install per-VM UID-scoped egress policing, returning
    /// the resolved kernel `ifindex`.
    fn install_host_egress_uid_by_name(
        &self,
        ifname: Option<&str>,
        owner_uid: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<u32, WorkerError> {
        let name = ifname
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkerError::Netns("host egress interface name must be non-empty".into())
            })?;
        let ifindex = linux::resolve_ifindex(name).map_err(|err| {
            WorkerError::Netns(format!("resolve network interface {name:?}: {err}"))
        })?;
        self.install_host_egress_uid(ifindex, owner_uid, shaping)?;
        Ok(ifindex)
    }
}

/// Real Linux `AF_NETLINK` (`NETLINK_ROUTE`) TC egress policing backend.
#[derive(Debug, Default)]
pub struct LinuxTcBackend;

/// Split-Pod TC egress policing backend that delegates `HostEgressUid`
/// `cls_bpf` + `act_police` install/detach to `cw-metal-holder` over
/// `holder.sock` so filters run in `cw-metal-vmm-holder`'s Pod network
/// namespace (where `__network-worker` sockets live), while keeping TAP
/// ingress policing local via [`LinuxTcBackend`].
#[derive(Debug)]
pub struct HolderTcBackend {
    holder: Arc<crate::holder_client::HolderBridge>,
    local: LinuxTcBackend,
    /// Resolved holder-side egress interface name recorded per `(ifindex, owner_uid)`
    /// on successful attach/update so subsequent resize and detach RPCs target
    /// the exact interface where the filter was installed.
    resolved_ifnames: Mutex<HashMap<(u32, u32), String>>,
}

impl HolderTcBackend {
    pub fn new(holder: Arc<crate::holder_client::HolderBridge>) -> Self {
        Self {
            holder,
            local: LinuxTcBackend,
            resolved_ifnames: Mutex::new(HashMap::new()),
        }
    }

    fn normalize_ifname(ifname: Option<&str>) -> Option<String> {
        ifname
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }

    fn record_resolved_ifname(
        &self,
        ifindex: u32,
        owner_uid: u32,
        resp_ifname: &str,
        fallback: Option<String>,
    ) {
        if let Some(name) = Self::normalize_ifname(Some(resp_ifname)).or(fallback) {
            self.resolved_ifnames
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert((ifindex, owner_uid), name);
        }
    }
}

impl TcQdiscBackend for HolderTcBackend {
    fn install_qdisc(
        &self,
        ifindex: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<(), WorkerError> {
        self.local.install_qdisc(ifindex, shaping)
    }

    fn remove_qdisc(&self, ifindex: u32) -> Result<(), WorkerError> {
        self.local.remove_qdisc(ifindex)
    }

    fn install_host_egress_uid(
        &self,
        ifindex: u32,
        owner_uid: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<(), WorkerError> {
        let req_ifname = self
            .resolved_ifnames
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(ifindex, owner_uid))
            .cloned();
        let resp = self.holder.set_vm_egress_shaping(
            owner_uid,
            shaping.rate_bytes_per_sec,
            shaping.burst_bytes,
            req_ifname.clone(),
        )?;
        self.record_resolved_ifname(ifindex, owner_uid, &resp.ifname, req_ifname);
        Ok(())
    }

    fn remove_host_egress_uid(&self, ifindex: u32, owner_uid: u32) -> Result<(), WorkerError> {
        let ifname = self
            .resolved_ifnames
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(ifindex, owner_uid))
            .cloned();
        self.holder.clear_vm_egress_shaping(owner_uid, ifname)?;
        self.resolved_ifnames
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(ifindex, owner_uid));
        Ok(())
    }

    fn install_host_egress_uid_by_name(
        &self,
        ifname: Option<&str>,
        owner_uid: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<u32, WorkerError> {
        let req_ifname = Self::normalize_ifname(ifname);
        let resp = self.holder.set_vm_egress_shaping(
            owner_uid,
            shaping.rate_bytes_per_sec,
            shaping.burst_bytes,
            req_ifname.clone(),
        )?;
        self.record_resolved_ifname(resp.ifindex, owner_uid, &resp.ifname, req_ifname);
        Ok(resp.ifindex)
    }
}

impl TcQdiscBackend for LinuxTcBackend {
    fn install_qdisc(
        &self,
        ifindex: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<(), WorkerError> {
        linux::install_tap_egress_police(ifindex, shaping).map_err(|err| {
            WorkerError::Netns(format!(
                "install TC clsact ingress police on TAP ifindex {ifindex} ({} Mbps, burst {} B): {err}",
                shaping.rate_mbps, shaping.burst_bytes
            ))
        })
    }

    fn remove_qdisc(&self, ifindex: u32) -> Result<(), WorkerError> {
        linux::remove_tap_egress_police(ifindex).map_err(|err| {
            WorkerError::Netns(format!(
                "remove TC clsact ingress police on TAP ifindex {ifindex}: {err}"
            ))
        })
    }

    fn install_host_egress_uid(
        &self,
        ifindex: u32,
        owner_uid: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<(), WorkerError> {
        linux::install_host_egress_uid_police(ifindex, owner_uid, shaping).map_err(|err| {
            WorkerError::Netns(format!(
                "install TC clsact egress UID police on ifindex {ifindex} uid {owner_uid} ({} Mbps, burst {} B): {err}",
                shaping.rate_mbps, shaping.burst_bytes
            ))
        })
    }

    fn remove_host_egress_uid(&self, ifindex: u32, owner_uid: u32) -> Result<(), WorkerError> {
        linux::remove_host_egress_uid_police(ifindex, owner_uid).map_err(|err| {
            WorkerError::Netns(format!(
                "remove TC clsact egress UID police on ifindex {ifindex} uid {owner_uid}: {err}"
            ))
        })
    }
}

/// In-memory TC backend for unit tests and host-independent verification.
#[derive(Debug, Default)]
pub struct InMemoryTcBackend {
    installed: Mutex<HashMap<u32, EffectiveEgressShaping>>,
    installed_host_uid: Mutex<HashMap<(u32, u32), EffectiveEgressShaping>>,
    fail_install: Mutex<Option<String>>,
}

impl InMemoryTcBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inject a deterministic failure on subsequent `install_*` calls.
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

    pub fn installed_for_host_uid(
        &self,
        ifindex: u32,
        owner_uid: u32,
    ) -> Option<EffectiveEgressShaping> {
        self.installed_host_uid
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(ifindex, owner_uid))
            .copied()
    }

    pub fn installed_count(&self) -> usize {
        let tap_count = self
            .installed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        let host_uid_count = self
            .installed_host_uid
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        tap_count + host_uid_count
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

    fn install_host_egress_uid(
        &self,
        ifindex: u32,
        owner_uid: u32,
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
        self.installed_host_uid
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((ifindex, owner_uid), shaping);
        Ok(())
    }

    fn remove_host_egress_uid(&self, ifindex: u32, owner_uid: u32) -> Result<(), WorkerError> {
        self.installed_host_uid
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(ifindex, owner_uid));
        Ok(())
    }

    fn install_host_egress_uid_by_name(
        &self,
        ifname: Option<&str>,
        owner_uid: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<u32, WorkerError> {
        // Assign a deterministic synthetic non-zero ifindex in memory so
        // host-independent tests (including split-Pod holder adoption where
        // the holder resolves the default egress netdev) never invoke OS ioctls.
        let ifindex = match ifname.map(str::trim).filter(|s| !s.is_empty()) {
            Some(name) => {
                let mut hash: u32 = 2_166_136_261;
                for byte in name.as_bytes() {
                    hash ^= u32::from(*byte);
                    hash = hash.wrapping_mul(16_777_619);
                }
                hash.max(1)
            }
            None => 1,
        };
        self.install_host_egress_uid(ifindex, owner_uid, shaping)?;
        Ok(ifindex)
    }
}

/// Active per-VM egress shaping state tracked by [`NetworkEgressShaper`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachedVmEgress {
    /// Monotonic attachment generation fencing async teardowns so a stale
    /// teardown can never detach a newly recreated same-`vm_id` VM's filter.
    pub generation: u64,
    pub shaping: EffectiveEgressShaping,
    pub ifindex: Option<u32>,
    /// When `Some(uid)`, shaping is installed as a per-VM `cls_bpf` + `police`
    /// filter on a shared host/Pod egress netdev (`TC_H_CLSACT_EGRESS`). When
    /// `None`, shaping is installed on a dedicated TAP interface's `clsact`
    /// ingress hook (`TC_H_CLSACT_INGRESS`).
    pub owner_uid: Option<u32>,
    pub kernel_attached: bool,
}

/// Kernel TC filter retained across async VMM teardown until VMM exit confirms.
struct PendingEgressTeardown {
    vm_id: String,
    ifindex: Option<u32>,
    owner_uid: Option<u32>,
    kernel_attached: bool,
}

/// Lock-protected per-VM shaping map with O(1) incremental metric totals.
#[derive(Default)]
struct AttachedState {
    next_generation: u64,
    vms: HashMap<String, AttachedVmEgress>,
    pending_teardowns: HashMap<u64, PendingEgressTeardown>,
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

    /// Construct a Linux TC shaper that delegates `HostEgressUid` shaping to
    /// `cw-metal-holder` so filters install in `cw-metal-vmm-holder`'s Pod
    /// network namespace.
    pub fn new_linux_with_holder(
        config: NetworkEgressConfig,
        holder: Arc<crate::holder_client::HolderBridge>,
    ) -> Result<Self, WorkerError> {
        Self::new(config, Arc::new(HolderTcBackend::new(holder)))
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
        self.attach_vm_with_generation(vm_id, resources)
            .map(|(shaping, _)| shaping)
    }

    /// Compute and register the tier-scaled egress shaping policy for `vm_id`,
    /// returning both the effective shaping parameters and a monotonic
    /// generation token that fences subsequent teardowns.
    pub fn attach_vm_with_generation(
        &self,
        vm_id: &str,
        resources: VmResources,
    ) -> Result<(EffectiveEgressShaping, u64), WorkerError> {
        resources.validate().map_err(WorkerError::InvalidRequest)?;
        let shaping = self.config.limits.tier_scaled(resources);
        let (generation, stale_target) = {
            let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
            let generation = guard.next_generation.wrapping_add(1).max(1);
            guard.next_generation = generation;
            let stale = if let Some(prev) = guard.vms.insert(
                vm_id.to_owned(),
                AttachedVmEgress {
                    generation,
                    shaping,
                    ifindex: None,
                    owner_uid: None,
                    kernel_attached: false,
                },
            ) {
                guard.allocated_mbps = guard.allocated_mbps.saturating_sub(prev.shaping.rate_mbps);
                if prev.kernel_attached {
                    guard.kernel_qdiscs = guard.kernel_qdiscs.saturating_sub(1);
                    prev.ifindex.map(|idx| (idx, prev.owner_uid))
                } else {
                    None
                }
            } else {
                None
            };
            guard.allocated_mbps = guard.allocated_mbps.saturating_add(shaping.rate_mbps);
            self.metrics
                .set_gauges(guard.vms.len(), guard.kernel_qdiscs, guard.allocated_mbps);
            (generation, stale)
        };
        if let Some((old_ifindex, old_owner_uid)) = stale_target {
            let remove_res = match old_owner_uid {
                Some(uid) => self.backend.remove_host_egress_uid(old_ifindex, uid),
                None => self.backend.remove_qdisc(old_ifindex),
            };
            if let Err(err) = remove_res {
                tracing::warn!(
                    vm_id = %vm_id,
                    ifindex = old_ifindex,
                    owner_uid = ?old_owner_uid,
                    error = %err,
                    "best-effort cleanup of replaced VM TC egress filter failed"
                );
            }
        }
        self.metrics.record_op("attach", true);
        tracing::debug!(
            vm_id = %vm_id,
            generation,
            vcpus = resources.vcpus,
            rate_mbps = shaping.rate_mbps,
            burst_bytes = shaping.burst_bytes,
            limit_bytes = shaping.limit_bytes,
            "registered per-VM network egress shaping policy"
        );
        Ok((shaping, generation))
    }

    /// Install the VM's `clsact` + `matchall` + `act_police` filter onto
    /// kernel TAP `ifindex` ingress (`guest -> host` VM egress).
    ///
    /// Respects [`NetworkEgressConfig::fail_closed`]: when `true`, returns
    /// `Err(...)` on kernel failure; when `false`, records the error in metrics
    /// and logs a warning while leaving `kernel_attached = false`.
    pub fn attach_vm_kernel_tap(&self, vm_id: &str, ifindex: u32) -> Result<(), WorkerError> {
        self.attach_vm_kernel_target(vm_id, ifindex, None)
    }

    /// Install a per-VM `cls_bpf` + `act_police` filter onto a shared host/Pod
    /// egress netdev `ifindex` (`TC_H_CLSACT_EGRESS`) scoped to `owner_uid`.
    pub fn attach_vm_host_egress_uid(
        &self,
        vm_id: &str,
        ifindex: u32,
        owner_uid: u32,
    ) -> Result<(), WorkerError> {
        self.attach_vm_kernel_target(vm_id, ifindex, Some(owner_uid))
    }

    fn attach_vm_kernel_target(
        &self,
        vm_id: &str,
        ifindex: u32,
        owner_uid: Option<u32>,
    ) -> Result<(), WorkerError> {
        let (shaping, expected_gen) = {
            let guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .vms
                .get(vm_id)
                .map(|entry| (entry.shaping, entry.generation))
                .ok_or_else(|| {
                    WorkerError::NotFound(format!(
                        "no network egress policy attached for VM {vm_id}"
                    ))
                })?
        };

        let install_res = match owner_uid {
            Some(uid) => self.backend.install_host_egress_uid(ifindex, uid, shaping),
            None => self.backend.install_qdisc(ifindex, shaping),
        };

        match install_res {
            Ok(()) => {
                let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = guard
                    .vms
                    .get_mut(vm_id)
                    .filter(|e| e.generation == expected_gen)
                {
                    let was_attached = entry.kernel_attached;
                    entry.ifindex = Some(ifindex);
                    entry.owner_uid = owner_uid;
                    entry.kernel_attached = true;
                    if !was_attached {
                        guard.kernel_qdiscs = guard.kernel_qdiscs.saturating_add(1);
                    }
                } else {
                    // VM was detached concurrently; clean up the filter we just installed.
                    drop(guard);
                    let remove_res = match owner_uid {
                        Some(uid) => self.backend.remove_host_egress_uid(ifindex, uid),
                        None => self.backend.remove_qdisc(ifindex),
                    };
                    if let Err(err) = remove_res {
                        tracing::warn!(
                            vm_id = %vm_id,
                            ifindex,
                            owner_uid = ?owner_uid,
                            error = %err,
                            "cleanup of TC egress filter after concurrent VM detach failed"
                        );
                    }
                    return Err(WorkerError::NotFound(format!(
                        "VM {vm_id} detached during kernel egress attach"
                    )));
                }
                self.metrics
                    .set_gauges(guard.vms.len(), guard.kernel_qdiscs, guard.allocated_mbps);
                self.metrics.record_op("attach", true);
                tracing::info!(
                    vm_id = %vm_id,
                    ifindex,
                    owner_uid = ?owner_uid,
                    rate_mbps = shaping.rate_mbps,
                    burst_bytes = shaping.burst_bytes,
                    "installed per-VM TC egress policing filter"
                );
                Ok(())
            }
            Err(err) => {
                self.metrics.record_op("attach", false);
                if self.config.fail_closed {
                    tracing::error!(
                        vm_id = %vm_id,
                        ifindex,
                        owner_uid = ?owner_uid,
                        rate_mbps = shaping.rate_mbps,
                        error = %err,
                        "fail-closed per-VM TC egress filter install failed"
                    );
                    Err(err)
                } else {
                    tracing::warn!(
                        vm_id = %vm_id,
                        ifindex,
                        owner_uid = ?owner_uid,
                        rate_mbps = shaping.rate_mbps,
                        error = %err,
                        "per-VM TC egress filter install failed; continuing unshaped (fail_closed=false)"
                    );
                    Ok(())
                }
            }
        }
    }

    /// Resolve TAP interface name `ifname` to its kernel `ifindex` and attach
    /// per-VM `clsact` ingress policing (`guest -> host` VM egress).
    pub fn attach_vm_kernel_tap_by_name(
        &self,
        vm_id: &str,
        ifname: &str,
    ) -> Result<(), WorkerError> {
        let Some(ifindex) = self.resolve_ifindex_with_policy(vm_id, ifname)? else {
            return Ok(());
        };
        self.attach_vm_kernel_tap(vm_id, ifindex)
    }

    /// Resolve host/Pod egress interface name `ifname` (or delegate resolution
    /// to `cw-metal-holder` in split-Pod mode) and attach per-VM UID-scoped
    /// egress policing (`TC_H_CLSACT_EGRESS`).
    pub fn attach_vm_host_egress_uid_by_name(
        &self,
        vm_id: &str,
        ifname: &str,
        owner_uid: u32,
    ) -> Result<(), WorkerError> {
        let (shaping, expected_gen) = {
            let guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .vms
                .get(vm_id)
                .map(|entry| (entry.shaping, entry.generation))
                .ok_or_else(|| {
                    WorkerError::NotFound(format!(
                        "no network egress policy attached for VM {vm_id}"
                    ))
                })?
        };

        let requested = (!ifname.trim().is_empty()).then_some(ifname);
        match self
            .backend
            .install_host_egress_uid_by_name(requested, owner_uid, shaping)
        {
            Ok(ifindex) => {
                let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = guard
                    .vms
                    .get_mut(vm_id)
                    .filter(|e| e.generation == expected_gen)
                {
                    let was_attached = entry.kernel_attached;
                    entry.ifindex = Some(ifindex);
                    entry.owner_uid = Some(owner_uid);
                    entry.kernel_attached = true;
                    if !was_attached {
                        guard.kernel_qdiscs = guard.kernel_qdiscs.saturating_add(1);
                    }
                } else {
                    drop(guard);
                    if let Err(err) = self.backend.remove_host_egress_uid(ifindex, owner_uid) {
                        tracing::warn!(
                            vm_id = %vm_id,
                            ifindex,
                            owner_uid,
                            error = %err,
                            "cleanup of TC egress filter after concurrent VM detach failed"
                        );
                    }
                    return Err(WorkerError::NotFound(format!(
                        "VM {vm_id} detached during kernel egress attach"
                    )));
                }
                self.metrics
                    .set_gauges(guard.vms.len(), guard.kernel_qdiscs, guard.allocated_mbps);
                self.metrics.record_op("attach", true);
                tracing::info!(
                    vm_id = %vm_id,
                    ifindex,
                    owner_uid,
                    rate_mbps = shaping.rate_mbps,
                    burst_bytes = shaping.burst_bytes,
                    "installed per-VM TC host egress UID policing filter"
                );
                Ok(())
            }
            Err(err) => {
                self.metrics.record_op("attach", false);
                if self.config.fail_closed {
                    tracing::error!(
                        vm_id = %vm_id,
                        ifname = %ifname,
                        owner_uid,
                        rate_mbps = shaping.rate_mbps,
                        error = %err,
                        "fail-closed per-VM TC host egress UID filter install failed"
                    );
                    Err(err)
                } else {
                    tracing::warn!(
                        vm_id = %vm_id,
                        ifname = %ifname,
                        owner_uid,
                        rate_mbps = shaping.rate_mbps,
                        error = %err,
                        "per-VM TC host egress UID filter install failed; continuing unshaped (fail_closed=false)"
                    );
                    Ok(())
                }
            }
        }
    }

    fn resolve_ifindex_with_policy(
        &self,
        vm_id: &str,
        ifname: &str,
    ) -> Result<Option<u32>, WorkerError> {
        match linux::resolve_ifindex(ifname) {
            Ok(idx) => Ok(Some(idx)),
            Err(err) => {
                self.metrics.record_op("attach", false);
                let wrapped = WorkerError::Netns(format!(
                    "resolve network interface {ifname:?} for VM {vm_id}: {err}"
                ));
                if self.config.fail_closed {
                    tracing::error!(
                        vm_id = %vm_id,
                        ifname = %ifname,
                        error = %wrapped,
                        "fail-closed network interface lookup failed"
                    );
                    return Err(wrapped);
                }
                tracing::warn!(
                    vm_id = %vm_id,
                    ifname = %ifname,
                    error = %wrapped,
                    "network interface lookup failed; continuing unshaped (fail_closed=false)"
                );
                Ok(None)
            }
        }
    }

    /// Recompute tier-scaled egress shaping after a live VM vCPU resize and
    /// atomically replace the kernel TC egress filter if attached.
    pub fn update_vm(
        &self,
        vm_id: &str,
        resources: VmResources,
    ) -> Result<EffectiveEgressShaping, WorkerError> {
        resources.validate().map_err(WorkerError::InvalidRequest)?;
        let next_shaping = self.config.limits.tier_scaled(resources);
        let (expected_gen, kernel_target) = {
            let guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = guard.vms.get(vm_id).ok_or_else(|| {
                WorkerError::NotFound(format!("no network egress policy attached for VM {vm_id}"))
            })?;
            if entry.shaping == next_shaping {
                return Ok(next_shaping);
            }
            (
                entry.generation,
                entry
                    .kernel_attached
                    .then_some(entry.ifindex.map(|idx| (idx, entry.owner_uid)))
                    .flatten(),
            )
        };

        let mut install_succeeded = false;
        if let Some((ifindex, owner_uid)) = kernel_target {
            let update_res = match owner_uid {
                Some(uid) => self
                    .backend
                    .install_host_egress_uid(ifindex, uid, next_shaping),
                None => self.backend.install_qdisc(ifindex, next_shaping),
            };
            match update_res {
                Ok(()) => install_succeeded = true,
                Err(err) => {
                    self.metrics.record_op("update", false);
                    if self.config.fail_closed {
                        tracing::error!(
                            vm_id = %vm_id,
                            ifindex,
                            owner_uid = ?owner_uid,
                            rate_mbps = next_shaping.rate_mbps,
                            error = %err,
                            "fail-closed per-VM TC egress filter resize update failed"
                        );
                        return Err(err);
                    }
                    tracing::warn!(
                        vm_id = %vm_id,
                        ifindex,
                        owner_uid = ?owner_uid,
                        rate_mbps = next_shaping.rate_mbps,
                        error = %err,
                        "per-VM TC egress filter resize update failed; keeping policy updated (fail_closed=false)"
                    );
                }
            }
        }

        let (not_found, stale_cleanup) = {
            let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = guard
                .vms
                .get_mut(vm_id)
                .filter(|e| e.generation == expected_gen)
            {
                let prev_rate = entry.shaping.rate_mbps;
                entry.shaping = next_shaping;
                let stale = if install_succeeded {
                    kernel_target.filter(|&(idx, uid)| {
                        !entry.kernel_attached
                            || entry.ifindex != Some(idx)
                            || entry.owner_uid != uid
                    })
                } else {
                    None
                };
                guard.allocated_mbps = guard
                    .allocated_mbps
                    .saturating_sub(prev_rate)
                    .saturating_add(next_shaping.rate_mbps);
                self.metrics
                    .set_gauges(guard.vms.len(), guard.kernel_qdiscs, guard.allocated_mbps);
                (false, stale)
            } else {
                let stale = if install_succeeded {
                    kernel_target
                } else {
                    None
                };
                (true, stale)
            }
        };

        if let Some((stale_ifindex, stale_owner_uid)) = stale_cleanup {
            let remove_res = match stale_owner_uid {
                Some(uid) => self.backend.remove_host_egress_uid(stale_ifindex, uid),
                None => self.backend.remove_qdisc(stale_ifindex),
            };
            if let Err(err) = remove_res {
                tracing::warn!(
                    vm_id = %vm_id,
                    ifindex = stale_ifindex,
                    owner_uid = ?stale_owner_uid,
                    error = %err,
                    "cleanup of TC egress filter after concurrent VM detach during resize failed"
                );
            }
        }

        if not_found {
            return Err(WorkerError::NotFound(format!(
                "VM {vm_id} detached during network egress resize update"
            )));
        }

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

    /// Remove the kernel TC egress filter for `vm_id` while retaining its
    /// registered shaping policy (used on `stop_vm` so a subsequent `start_vm`
    /// can re-attach a fresh filter cleanly).
    pub fn detach_vm_kernel_tap(&self, vm_id: &str) {
        let target = {
            let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
            let detached_target = {
                let Some(entry) = guard.vms.get_mut(vm_id) else {
                    return;
                };
                if entry.kernel_attached {
                    entry.kernel_attached = false;
                    let uid = entry.owner_uid.take();
                    entry.ifindex.take().map(|idx| (idx, uid))
                } else {
                    entry.ifindex = None;
                    entry.owner_uid = None;
                    None
                }
            };
            if detached_target.is_some() {
                guard.kernel_qdiscs = guard.kernel_qdiscs.saturating_sub(1);
            }
            self.metrics
                .set_gauges(guard.vms.len(), guard.kernel_qdiscs, guard.allocated_mbps);
            detached_target
        };
        if let Some((ifindex, owner_uid)) = target {
            let remove_res = match owner_uid {
                Some(uid) => self.backend.remove_host_egress_uid(ifindex, uid),
                None => self.backend.remove_qdisc(ifindex),
            };
            match remove_res {
                Ok(()) => self.metrics.record_op("detach", true),
                Err(err) => {
                    self.metrics.record_op("detach", false);
                    tracing::warn!(
                        vm_id = %vm_id,
                        ifindex,
                        owner_uid = ?owner_uid,
                        error = %err,
                        "best-effort removal of per-VM TC egress filter on VM stop failed"
                    );
                }
            }
        }
    }

    /// Move `vm_id`'s egress attachment for `generation` into pending teardown
    /// without removing its kernel TC filter yet, so a concurrent recreate of
    /// the same `vm_id` neither strips the dying VM's filter early nor collides
    /// with the dying VM's deferred [`Self::detach_vm_generation`].
    pub fn begin_vm_teardown(&self, vm_id: &str, generation: u64) -> bool {
        let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard
            .vms
            .get(vm_id)
            .is_some_and(|entry| entry.generation == generation)
        {
            return false;
        }
        let Some(entry) = guard.vms.remove(vm_id) else {
            return false;
        };
        guard.allocated_mbps = guard.allocated_mbps.saturating_sub(entry.shaping.rate_mbps);
        guard.pending_teardowns.insert(
            generation,
            PendingEgressTeardown {
                vm_id: vm_id.to_owned(),
                ifindex: entry.ifindex,
                owner_uid: entry.owner_uid,
                kernel_attached: entry.kernel_attached,
            },
        );
        self.metrics
            .set_gauges(guard.vms.len(), guard.kernel_qdiscs, guard.allocated_mbps);
        true
    }

    /// Detach `vm_id` only if its attachment (active or pending teardown)
    /// matches `generation`, removing its kernel TC egress filter best-effort.
    /// Returns `true` when the matching generation was detached, or `false` if
    /// `generation` is stale so a recreated same-`vm_id` VM stays untouched.
    pub fn detach_vm_generation(&self, vm_id: &str, generation: u64) -> bool {
        let target = {
            let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
            let pending = guard
                .pending_teardowns
                .get(&generation)
                .is_some_and(|p| p.vm_id == vm_id)
                .then(|| guard.pending_teardowns.remove(&generation))
                .flatten();
            if let Some(prev) = pending {
                if prev.kernel_attached {
                    guard.kernel_qdiscs = guard.kernel_qdiscs.saturating_sub(1);
                }
                self.metrics
                    .set_gauges(guard.vms.len(), guard.kernel_qdiscs, guard.allocated_mbps);
                Some((prev.kernel_attached, prev.ifindex, prev.owner_uid))
            } else if guard
                .vms
                .get(vm_id)
                .is_some_and(|entry| entry.generation == generation)
            {
                guard.vms.remove(vm_id).map(|prev| {
                    guard.allocated_mbps =
                        guard.allocated_mbps.saturating_sub(prev.shaping.rate_mbps);
                    if prev.kernel_attached {
                        guard.kernel_qdiscs = guard.kernel_qdiscs.saturating_sub(1);
                    }
                    self.metrics.set_gauges(
                        guard.vms.len(),
                        guard.kernel_qdiscs,
                        guard.allocated_mbps,
                    );
                    (prev.kernel_attached, prev.ifindex, prev.owner_uid)
                })
            } else {
                None
            }
        };
        let Some((kernel_attached, ifindex, owner_uid)) = target else {
            return false;
        };
        self.remove_kernel_target(vm_id, kernel_attached, ifindex, owner_uid);
        true
    }

    /// Detach `vm_id`, removing its kernel TC egress filter (best-effort) if
    /// attached.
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
        self.remove_kernel_target(vm_id, entry.kernel_attached, entry.ifindex, entry.owner_uid);
    }

    fn remove_kernel_target(
        &self,
        vm_id: &str,
        kernel_attached: bool,
        ifindex: Option<u32>,
        owner_uid: Option<u32>,
    ) {
        if kernel_attached && let Some(ifindex) = ifindex {
            let remove_res = match owner_uid {
                Some(uid) => self.backend.remove_host_egress_uid(ifindex, uid),
                None => self.backend.remove_qdisc(ifindex),
            };
            match remove_res {
                Ok(()) => self.metrics.record_op("detach", true),
                Err(err) => {
                    self.metrics.record_op("detach", false);
                    tracing::warn!(
                        vm_id = %vm_id,
                        ifindex,
                        owner_uid = ?owner_uid,
                        error = %err,
                        "best-effort removal of per-VM TC egress filter failed"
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

    /// Return the active egress attachment generation for `vm_id`, if attached.
    pub fn generation_for(&self, vm_id: &str) -> Option<u64> {
        self.attached_for(vm_id).map(|entry| entry.generation)
    }
}

#[cfg(test)]
mod tests;
