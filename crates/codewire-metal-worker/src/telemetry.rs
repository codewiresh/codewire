//! Host-side per-VM telemetry snapshots, bounded-cardinality Prometheus
//! metrics, and containment wire types for `cw-metal-worker` (#8552).
//!
//! All measurements come exclusively from host-side kernel interfaces (cgroup
//! v2 `cpu.stat`/`memory.current`/`pids.current`/`io.stat`/PSI, Cloud
//! Hypervisor `GET /api/v1/vm.counters`, and TAP eBPF drop counters) so a
//! compromised or SEV-SNP confidential guest cannot blind or spoof them.

use std::time::Duration;

use prometheus::{Encoder as _, Gauge, IntCounterVec, IntGauge, Opts, Registry, TextEncoder};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::cgroup::CgroupVmStats;
use crate::ch_api::VmCounters;
use crate::error::WorkerError;
use crate::types::{VmPhase, utc_rfc3339};

/// Default interval for the non-blocking background host telemetry poller.
pub const DEFAULT_TELEMETRY_POLL_INTERVAL: Duration = Duration::from_secs(15);

/// Prometheus metric names exported by [`HostTelemetryMetrics`].
/// Every series is node-aggregated (bounded cardinality, zero `vm_id` labels).
pub const TELEMETRY_POLLS_METRIC: &str = "metal_worker_telemetry_polls_total";
pub const VM_TRACKED_COUNT_METRIC: &str = "metal_worker_vm_tracked_count";
pub const VM_THROTTLED_COUNT_METRIC: &str = "metal_worker_vm_throttled_count";
pub const VM_QUARANTINED_COUNT_METRIC: &str = "metal_worker_vm_quarantined_count";
pub const VM_CPU_USAGE_USEC_METRIC: &str = "metal_worker_vm_cpu_usage_usec_total";
pub const VM_CPU_THROTTLED_USEC_METRIC: &str = "metal_worker_vm_cpu_throttled_usec_total";
pub const VM_MEMORY_CURRENT_BYTES_METRIC: &str = "metal_worker_vm_memory_current_bytes";
pub const VM_PIDS_CURRENT_METRIC: &str = "metal_worker_vm_pids_current";
pub const VM_PSI_CPU_SOME_MAX_METRIC: &str = "metal_worker_vm_psi_cpu_some_avg10_max";
pub const VM_PSI_MEMORY_SOME_MAX_METRIC: &str = "metal_worker_vm_psi_memory_some_avg10_max";
pub const VM_PSI_IO_SOME_MAX_METRIC: &str = "metal_worker_vm_psi_io_some_avg10_max";
pub const VM_NET_RX_BYTES_METRIC: &str = "metal_worker_vm_net_rx_bytes";
pub const VM_NET_TX_BYTES_METRIC: &str = "metal_worker_vm_net_tx_bytes";
pub const VM_BLOCK_READ_BYTES_METRIC: &str = "metal_worker_vm_block_read_bytes";
pub const VM_BLOCK_WRITE_BYTES_METRIC: &str = "metal_worker_vm_block_write_bytes";
pub const CONTAINMENT_ACTIONS_METRIC: &str = "metal_worker_containment_actions_total";

/// Point-in-time host-measured telemetry snapshot for one supervised VM.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VmTelemetrySnapshot {
    pub vm_id: String,
    pub environment_id: String,
    pub organization_id: String,
    pub node_name: String,
    pub phase: VmPhase,
    pub confidential: bool,
    #[serde(with = "utc_rfc3339")]
    pub collected_at: OffsetDateTime,
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub baseline_cpu_quota_us: u64,
    pub memory_max_bytes: u64,
    pub cgroup: CgroupVmStats,
    pub counters: VmCounters,
    pub tap_drops_total: u64,
    pub throttled: bool,
    pub throttled_cpu_percent: Option<u8>,
    pub quarantined: bool,
}

/// Request for `POST /v1/vms/{vm_id}/throttle`.
///
/// Setting `cpu_quota_percent` in `1..=99` tightens the VM's cgroup v2
/// `cpu.max` quota to that percentage of its baseline allocation. Setting
/// `100` restores the full baseline allocation and clears throttle state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThrottleVmRequest {
    pub cpu_quota_percent: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Response from `POST /v1/vms/{vm_id}/throttle`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThrottleVmResponse {
    pub vm_id: String,
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub baseline_cpu_quota_us: u64,
    pub cpu_quota_percent: u8,
    pub throttled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Request for `POST /v1/vms/{vm_id}/quarantine`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineVmRequest {
    #[serde(default = "default_true")]
    pub pause_vm: bool,
    #[serde(default = "default_true")]
    pub lock_tap: bool,
    #[serde(default)]
    pub capture_forensic_snapshot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Default for QuarantineVmRequest {
    fn default() -> Self {
        Self {
            pause_vm: true,
            lock_tap: true,
            capture_forensic_snapshot: false,
            snapshot_id: None,
            reason: None,
        }
    }
}

/// Request for `POST /v1/vms/{vm_id}/unquarantine`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnquarantineVmRequest {
    #[serde(default = "default_true")]
    pub resume_vm: bool,
    #[serde(default = "default_true")]
    pub unlock_tap: bool,
}

impl Default for UnquarantineVmRequest {
    fn default() -> Self {
        Self {
            resume_vm: true,
            unlock_tap: true,
        }
    }
}

/// Response from `POST /v1/vms/{vm_id}/quarantine` and `/unquarantine`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineVmResponse {
    pub vm_id: String,
    pub phase: VmPhase,
    pub paused: bool,
    pub tap_locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forensic_snapshot_id: Option<String>,
    pub quarantined: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

const fn default_true() -> bool {
    true
}

/// Bounded-cardinality Prometheus metrics for host-side VM telemetry and
/// containment actions.
pub struct HostTelemetryMetrics {
    registry: Registry,
    polls_total: IntCounterVec,
    vm_tracked_count: IntGauge,
    vm_throttled_count: IntGauge,
    vm_quarantined_count: IntGauge,
    vm_cpu_usage_usec: IntGauge,
    vm_cpu_throttled_usec: IntGauge,
    vm_memory_current_bytes: IntGauge,
    vm_pids_current: IntGauge,
    vm_psi_cpu_some_max: Gauge,
    vm_psi_memory_some_max: Gauge,
    vm_psi_io_some_max: Gauge,
    vm_net_rx_bytes: IntGauge,
    vm_net_tx_bytes: IntGauge,
    vm_block_read_bytes: IntGauge,
    vm_block_write_bytes: IntGauge,
    containment_actions_total: IntCounterVec,
}

impl HostTelemetryMetrics {
    pub fn new() -> Result<Self, WorkerError> {
        let registry = Registry::new();

        let polls_total = IntCounterVec::new(
            Opts::new(
                TELEMETRY_POLLS_METRIC,
                "Total host-side VM telemetry poll cycles by outcome",
            ),
            &["outcome"],
        )
        .map_err(|err| WorkerError::Vmm(format!("register {TELEMETRY_POLLS_METRIC}: {err}")))?;

        let vm_tracked_count = IntGauge::new(
            VM_TRACKED_COUNT_METRIC,
            "Number of active VMs observed by the host telemetry poller",
        )
        .map_err(|err| WorkerError::Vmm(format!("register {VM_TRACKED_COUNT_METRIC}: {err}")))?;

        let vm_throttled_count = IntGauge::new(
            VM_THROTTLED_COUNT_METRIC,
            "Number of VMs currently CPU-throttled via host cgroup v2 containment",
        )
        .map_err(|err| WorkerError::Vmm(format!("register {VM_THROTTLED_COUNT_METRIC}: {err}")))?;

        let vm_quarantined_count = IntGauge::new(
            VM_QUARANTINED_COUNT_METRIC,
            "Number of VMs currently quarantined via host pause/TAP lockdown",
        )
        .map_err(|err| {
            WorkerError::Vmm(format!("register {VM_QUARANTINED_COUNT_METRIC}: {err}"))
        })?;

        let vm_cpu_usage_usec = IntGauge::new(
            VM_CPU_USAGE_USEC_METRIC,
            "Aggregated cgroup v2 cpu.stat usage_usec across supervised VMs",
        )
        .map_err(|err| WorkerError::Vmm(format!("register {VM_CPU_USAGE_USEC_METRIC}: {err}")))?;

        let vm_cpu_throttled_usec = IntGauge::new(
            VM_CPU_THROTTLED_USEC_METRIC,
            "Aggregated cgroup v2 cpu.stat throttled_usec across supervised VMs",
        )
        .map_err(|err| {
            WorkerError::Vmm(format!("register {VM_CPU_THROTTLED_USEC_METRIC}: {err}"))
        })?;

        let vm_memory_current_bytes = IntGauge::new(
            VM_MEMORY_CURRENT_BYTES_METRIC,
            "Aggregated cgroup v2 memory.current bytes across supervised VMs",
        )
        .map_err(|err| {
            WorkerError::Vmm(format!("register {VM_MEMORY_CURRENT_BYTES_METRIC}: {err}"))
        })?;

        let vm_pids_current = IntGauge::new(
            VM_PIDS_CURRENT_METRIC,
            "Aggregated cgroup v2 pids.current across supervised VMs",
        )
        .map_err(|err| WorkerError::Vmm(format!("register {VM_PIDS_CURRENT_METRIC}: {err}")))?;

        let vm_psi_cpu_some_max = Gauge::new(
            VM_PSI_CPU_SOME_MAX_METRIC,
            "Maximum cgroup v2 cpu.pressure some avg10 across supervised VMs",
        )
        .map_err(|err| WorkerError::Vmm(format!("register {VM_PSI_CPU_SOME_MAX_METRIC}: {err}")))?;

        let vm_psi_memory_some_max = Gauge::new(
            VM_PSI_MEMORY_SOME_MAX_METRIC,
            "Maximum cgroup v2 memory.pressure some avg10 across supervised VMs",
        )
        .map_err(|err| {
            WorkerError::Vmm(format!("register {VM_PSI_MEMORY_SOME_MAX_METRIC}: {err}"))
        })?;

        let vm_psi_io_some_max = Gauge::new(
            VM_PSI_IO_SOME_MAX_METRIC,
            "Maximum cgroup v2 io.pressure some avg10 across supervised VMs",
        )
        .map_err(|err| WorkerError::Vmm(format!("register {VM_PSI_IO_SOME_MAX_METRIC}: {err}")))?;

        let vm_net_rx_bytes = IntGauge::new(
            VM_NET_RX_BYTES_METRIC,
            "Aggregated Cloud Hypervisor virtio-net RX bytes across supervised VMs",
        )
        .map_err(|err| WorkerError::Vmm(format!("register {VM_NET_RX_BYTES_METRIC}: {err}")))?;

        let vm_net_tx_bytes = IntGauge::new(
            VM_NET_TX_BYTES_METRIC,
            "Aggregated Cloud Hypervisor virtio-net TX bytes across supervised VMs",
        )
        .map_err(|err| WorkerError::Vmm(format!("register {VM_NET_TX_BYTES_METRIC}: {err}")))?;

        let vm_block_read_bytes = IntGauge::new(
            VM_BLOCK_READ_BYTES_METRIC,
            "Aggregated Cloud Hypervisor virtio-block read bytes across supervised VMs",
        )
        .map_err(|err| WorkerError::Vmm(format!("register {VM_BLOCK_READ_BYTES_METRIC}: {err}")))?;

        let vm_block_write_bytes = IntGauge::new(
            VM_BLOCK_WRITE_BYTES_METRIC,
            "Aggregated Cloud Hypervisor virtio-block write bytes across supervised VMs",
        )
        .map_err(|err| {
            WorkerError::Vmm(format!("register {VM_BLOCK_WRITE_BYTES_METRIC}: {err}"))
        })?;

        let containment_actions_total = IntCounterVec::new(
            Opts::new(
                CONTAINMENT_ACTIONS_METRIC,
                "Total host-enforced VM containment actions by action kind",
            ),
            &["action"],
        )
        .map_err(|err| WorkerError::Vmm(format!("register {CONTAINMENT_ACTIONS_METRIC}: {err}")))?;

        let collectors: Vec<Box<dyn prometheus::core::Collector>> = vec![
            Box::new(polls_total.clone()),
            Box::new(vm_tracked_count.clone()),
            Box::new(vm_throttled_count.clone()),
            Box::new(vm_quarantined_count.clone()),
            Box::new(vm_cpu_usage_usec.clone()),
            Box::new(vm_cpu_throttled_usec.clone()),
            Box::new(vm_memory_current_bytes.clone()),
            Box::new(vm_pids_current.clone()),
            Box::new(vm_psi_cpu_some_max.clone()),
            Box::new(vm_psi_memory_some_max.clone()),
            Box::new(vm_psi_io_some_max.clone()),
            Box::new(vm_net_rx_bytes.clone()),
            Box::new(vm_net_tx_bytes.clone()),
            Box::new(vm_block_read_bytes.clone()),
            Box::new(vm_block_write_bytes.clone()),
            Box::new(containment_actions_total.clone()),
        ];
        for collector in collectors {
            registry.register(collector).map_err(|err| {
                WorkerError::Vmm(format!("register host telemetry collector: {err}"))
            })?;
        }

        // Seed zeroed label series so Prometheus scrapes always expose the metric families.
        polls_total.with_label_values(&["ok"]).inc_by(0);
        polls_total.with_label_values(&["error"]).inc_by(0);
        for action in ["throttle", "unthrottle", "quarantine", "unquarantine"] {
            containment_actions_total
                .with_label_values(&[action])
                .inc_by(0);
        }

        Ok(Self {
            registry,
            polls_total,
            vm_tracked_count,
            vm_throttled_count,
            vm_quarantined_count,
            vm_cpu_usage_usec,
            vm_cpu_throttled_usec,
            vm_memory_current_bytes,
            vm_pids_current,
            vm_psi_cpu_some_max,
            vm_psi_memory_some_max,
            vm_psi_io_some_max,
            vm_net_rx_bytes,
            vm_net_tx_bytes,
            vm_block_read_bytes,
            vm_block_write_bytes,
            containment_actions_total,
        })
    }

    /// Update node-level aggregate Prometheus gauges from a completed poll pass.
    pub fn record_poll_snapshots(&self, snapshots: &[VmTelemetrySnapshot], had_errors: bool) {
        self.polls_total
            .with_label_values(&[if had_errors { "error" } else { "ok" }])
            .inc();

        let mut throttled_count: i64 = 0;
        let mut quarantined_count: i64 = 0;
        let mut cpu_usage_usec: u64 = 0;
        let mut cpu_throttled_usec: u64 = 0;
        let mut memory_bytes: u64 = 0;
        let mut pids: u64 = 0;
        let mut psi_cpu_max: f64 = 0.0;
        let mut psi_mem_max: f64 = 0.0;
        let mut psi_io_max: f64 = 0.0;
        let mut net_rx_bytes: u64 = 0;
        let mut net_tx_bytes: u64 = 0;
        let mut block_read_bytes: u64 = 0;
        let mut block_write_bytes: u64 = 0;

        for snap in snapshots {
            if snap.throttled {
                throttled_count = throttled_count.saturating_add(1);
            }
            if snap.quarantined {
                quarantined_count = quarantined_count.saturating_add(1);
            }
            cpu_usage_usec = cpu_usage_usec.saturating_add(snap.cgroup.cpu.usage_usec);
            cpu_throttled_usec = cpu_throttled_usec.saturating_add(snap.cgroup.cpu.throttled_usec);
            memory_bytes = memory_bytes.saturating_add(snap.cgroup.memory_current_bytes);
            pids = pids.saturating_add(u64::from(snap.cgroup.pids_current));
            psi_cpu_max = psi_cpu_max.max(snap.cgroup.cpu_pressure.some.avg10);
            psi_mem_max = psi_mem_max.max(snap.cgroup.memory_pressure.some.avg10);
            psi_io_max = psi_io_max.max(snap.cgroup.io_pressure.some.avg10);
            net_rx_bytes = net_rx_bytes.saturating_add(snap.counters.net_rx_bytes);
            net_tx_bytes = net_tx_bytes.saturating_add(snap.counters.net_tx_bytes);
            block_read_bytes = block_read_bytes.saturating_add(snap.counters.block_read_bytes);
            block_write_bytes = block_write_bytes.saturating_add(snap.counters.block_write_bytes);
        }

        self.vm_tracked_count
            .set(i64::try_from(snapshots.len()).unwrap_or(i64::MAX));
        self.vm_throttled_count.set(throttled_count);
        self.vm_quarantined_count.set(quarantined_count);
        self.vm_cpu_usage_usec.set(saturating_i64(cpu_usage_usec));
        self.vm_cpu_throttled_usec
            .set(saturating_i64(cpu_throttled_usec));
        self.vm_memory_current_bytes
            .set(saturating_i64(memory_bytes));
        self.vm_pids_current.set(saturating_i64(pids));
        self.vm_psi_cpu_some_max.set(psi_cpu_max);
        self.vm_psi_memory_some_max.set(psi_mem_max);
        self.vm_psi_io_some_max.set(psi_io_max);
        self.vm_net_rx_bytes.set(saturating_i64(net_rx_bytes));
        self.vm_net_tx_bytes.set(saturating_i64(net_tx_bytes));
        self.vm_block_read_bytes
            .set(saturating_i64(block_read_bytes));
        self.vm_block_write_bytes
            .set(saturating_i64(block_write_bytes));
    }

    /// Record one containment action (`throttle`, `unthrottle`, `quarantine`, `unquarantine`).
    pub fn record_containment_action(&self, action: &str) {
        self.containment_actions_total
            .with_label_values(&[action])
            .inc();
    }

    /// Render all registered host telemetry metrics in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> Result<String, WorkerError> {
        let mut buf = Vec::new();
        let encoder = TextEncoder::new();
        encoder
            .encode(&self.registry.gather(), &mut buf)
            .map_err(|err| WorkerError::Vmm(format!("encode host telemetry metrics: {err}")))?;
        String::from_utf8(buf)
            .map_err(|err| WorkerError::Vmm(format!("utf8 host telemetry metrics: {err}")))
    }
}

fn saturating_i64(val: u64) -> i64 {
    i64::try_from(val).unwrap_or(i64::MAX)
}
