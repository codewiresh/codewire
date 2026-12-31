//! Host-side per-VM telemetry snapshot and containment wire types (#8552).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::cgroup::CgroupVmStats;
use crate::ch_api::VmCounters;
use crate::types::{VmPhase, utc_rfc3339};

/// Default interval for the non-blocking background host telemetry poller.
pub const DEFAULT_TELEMETRY_POLL_INTERVAL: Duration = Duration::from_secs(15);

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
