use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::HolderError;

/// Lowest wire protocol version supported over `holder.sock`.
pub const MIN_SUPPORTED_PROTOCOL_VERSION: u32 = 1;

/// Current wire protocol version spoken over `holder.sock`.
///
/// Protocol v2 extends `Pong` (`HealthResponse`) with backward-compatible
/// `min_protocol_version`, `max_protocol_version`, `binary_sha256`, and
/// `capabilities` fields, and adds structured `ErrorCode::UnsupportedOperation`
/// replies for unrecognized RPC `op` names without closing `holder.sock`.
pub const PROTOCOL_VERSION: u32 = 2;

/// Optional environment variable advertising the running holder binary's
/// lowercase 64-hex SHA-256 digest in `Pong` (`HealthResponse.binary_sha256`).
pub const CW_METAL_HOLDER_BINARY_SHA256_ENV: &str = "CW_METAL_HOLDER_BINARY_SHA256";

/// Typed capability tokens advertised by `cw-metal-holder` in `Pong`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HolderCapability {
    MemoryTelemetry,
    VmStatus,
    BindVsockApi,
    UpdateCgroup,
    VmEgressShaping,
    RuntimeCacheExec,
    UnsupportedOpError,
    HotUpgrade,
    UpgradeVmm,
}

impl HolderCapability {
    /// Base capabilities implemented by every `cw-metal-holder` server instance
    /// (standalone or PID 2 under `cw-holder-init`). `HotUpgrade` is additionally
    /// advertised when running as PID 2 under `cw-holder-init`.
    pub const ALL: &'static [Self] = &[
        Self::MemoryTelemetry,
        Self::VmStatus,
        Self::BindVsockApi,
        Self::UpdateCgroup,
        Self::VmEgressShaping,
        Self::RuntimeCacheExec,
        Self::UnsupportedOpError,
        Self::UpgradeVmm,
    ];

    /// Canonical wire token for this capability.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MemoryTelemetry => "memory_telemetry",
            Self::VmStatus => "vm_status",
            Self::BindVsockApi => "bind_vsock_api",
            Self::UpdateCgroup => "update_cgroup",
            Self::VmEgressShaping => "vm_egress_shaping",
            Self::RuntimeCacheExec => "runtime_cache_exec",
            Self::UnsupportedOpError => "unsupported_op_error",
            Self::HotUpgrade => "hot_upgrade",
            Self::UpgradeVmm => "upgrade_vmm",
        }
    }
}

/// Canonical base capability set advertised by this `cw-metal-holder` build.
pub fn advertised_capabilities() -> BTreeSet<String> {
    HolderCapability::ALL
        .iter()
        .map(|cap| cap.as_str().to_owned())
        .collect()
}

/// Canonical capability set advertised by `cw-metal-holder`, adding
/// [`HolderCapability::HotUpgrade`] when supervised by `cw-holder-init`.
pub fn advertised_capabilities_for_hotswap(hotswap_enabled: bool) -> BTreeSet<String> {
    let mut caps = advertised_capabilities();
    if hotswap_enabled {
        caps.insert(HolderCapability::HotUpgrade.as_str().to_owned());
    }
    caps
}

/// Read and validate `CW_METAL_HOLDER_BINARY_SHA256` from the process
/// environment, returning `None` if unset or not a 64-hex lowercase digest.
pub fn binary_sha256_from_env() -> Option<String> {
    let raw = std::env::var(CW_METAL_HOLDER_BINARY_SHA256_ENV).ok()?;
    let trimmed = raw.trim();
    if trimmed.len() == 64
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

/// Known `HolderRequest` `"op"` tags handled by this build.
const KNOWN_HOLDER_OPS: &[&str] = &[
    "ping",
    "spawn_vm",
    "adopt_inventory",
    "reattach_fds",
    "signal_vm",
    "teardown_vm",
    "get_memory_telemetry",
    "vm_status",
    "bind_vsock_api",
    "update_cgroup",
    "set_vm_egress_shaping",
    "clear_vm_egress_shaping",
    "hot_upgrade",
    "upgrade_vmm",
];

/// Classify a `HolderRequest` JSON decode error into either
/// [`ErrorCode::UnsupportedOperation`] (when the payload is a valid JSON object
/// naming an unrecognized `"op"` string) or [`ErrorCode::InvalidRequest`].
pub fn classify_request_decode_error(
    payload: &[u8],
    err: &serde_json::Error,
) -> (ErrorCode, String) {
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(payload)
        && let Some(serde_json::Value::String(op)) = map.get("op")
        && !KNOWN_HOLDER_OPS.contains(&op.as_str())
    {
        return (
            ErrorCode::UnsupportedOperation,
            format!("unsupported holder operation {op:?}"),
        );
    }
    (
        ErrorCode::InvalidRequest,
        format!("invalid JSON request: {err}"),
    )
}

/// Effective negotiated protocol version and capability set between
/// `cw-metal-worker` and `cw-metal-holder`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NegotiatedHolderProtocol {
    pub protocol_version: u32,
    pub holder_protocol_version: u32,
    pub holder_binary_sha256: Option<String>,
    pub capabilities: BTreeSet<String>,
    pub legacy_v1_holder: bool,
    disabled_legacy_caps: BTreeSet<String>,
}

impl NegotiatedHolderProtocol {
    /// Negotiate protocol version and capabilities from a `Ping` [`HealthResponse`].
    ///
    /// Accepts legacy v1 holders (whose `Pong` omits `min_protocol_version`,
    /// `max_protocol_version`, and `capabilities`), v2 holders, and forward v3+
    /// holders whose `min_protocol_version <= PROTOCOL_VERSION`. Fails closed
    /// when protocol version ranges do not overlap.
    pub fn negotiate(health: &HealthResponse) -> Result<Self, HolderError> {
        if health.protocol_version < MIN_SUPPORTED_PROTOCOL_VERSION {
            return Err(HolderError::Protocol(format!(
                "unsupported cw-metal-holder protocol_version {}",
                health.protocol_version
            )));
        }
        let server_min = health
            .min_protocol_version
            .unwrap_or(health.protocol_version);
        let server_max = health
            .max_protocol_version
            .unwrap_or(health.protocol_version);
        if server_min == 0 || server_min > server_max {
            return Err(HolderError::Protocol(format!(
                "invalid cw-metal-holder protocol range [{server_min}, {server_max}]"
            )));
        }
        let overlap_min = MIN_SUPPORTED_PROTOCOL_VERSION.max(server_min);
        let overlap_max = PROTOCOL_VERSION.min(server_max);
        if overlap_min > overlap_max {
            return Err(HolderError::Protocol(format!(
                "incompatible cw-metal-holder protocol range [{server_min}, {server_max}] (worker supports [{MIN_SUPPORTED_PROTOCOL_VERSION}, {PROTOCOL_VERSION}])"
            )));
        }
        Ok(Self {
            protocol_version: overlap_max,
            holder_protocol_version: health.protocol_version,
            holder_binary_sha256: health.binary_sha256.clone(),
            legacy_v1_holder: health.capabilities.is_empty(),
            capabilities: health.capabilities.clone(),
            disabled_legacy_caps: BTreeSet::new(),
        })
    }

    /// Build a negotiated view matching the current local build (for unit tests).
    pub fn default_current() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            holder_protocol_version: PROTOCOL_VERSION,
            holder_binary_sha256: None,
            capabilities: advertised_capabilities(),
            legacy_v1_holder: false,
            disabled_legacy_caps: BTreeSet::new(),
        }
    }

    /// Returns `true` when the connected holder supports `cap`.
    ///
    /// For v2+ holders that explicitly advertise `capabilities`, this checks
    /// exact membership. For legacy v1 holders (empty `capabilities`), optional
    /// RPCs are optimistically permitted until the holder reports
    /// `UnsupportedOperation` / unknown-variant, at which point
    /// [`Self::mark_unsupported`] disables that capability deterministically.
    pub fn supports(&self, cap: HolderCapability) -> bool {
        if self.legacy_v1_holder {
            if matches!(
                cap,
                HolderCapability::UnsupportedOpError
                    | HolderCapability::HotUpgrade
                    | HolderCapability::UpgradeVmm
            ) {
                return false;
            }
            return !self.disabled_legacy_caps.contains(cap.as_str());
        }
        self.capabilities.contains(cap.as_str())
    }

    /// Returns `true` when the holder explicitly advertised `capability_name`.
    pub fn has_advertised_capability(&self, capability_name: &str) -> bool {
        self.capabilities.contains(capability_name)
    }

    /// Record that the connected holder rejected `cap` as unsupported so later
    /// calls degrade immediately without re-sending failing RPCs.
    pub fn mark_unsupported(&mut self, cap: HolderCapability) {
        self.capabilities.remove(cap.as_str());
        self.disabled_legacy_caps.insert(cap.as_str().to_owned());
    }
}

/// Maximum serialized JSON payload size for a single RPC frame (4 MiB, enough
/// for `AdoptInventory` across 500+ VMs).
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum file descriptors transferred in a single `SCM_RIGHTS` message.
pub const MAX_SCM_RIGHTS_FDS: usize = 8;

/// Default cgroup v2 CPU period (100 ms in microseconds).
pub const DEFAULT_CPU_PERIOD_US: u64 = 100_000;

/// Default graceful teardown timeout before escalating from `SIGTERM` to
/// `SIGKILL` + `cgroup.kill`.
pub const DEFAULT_TEARDOWN_GRACE_MS: u64 = 2_000;

/// Hard upper bound on `TeardownVmRequest.grace_timeout_ms` (360 s, matching
/// the hosted-guest hibernate stop timeout) so large-RAM hibernate captures
/// complete cleanly while an unbounded client value can never overflow
/// `Instant::now() + grace` or pin teardown state indefinitely.
pub const MAX_TEARDOWN_GRACE_MS: u64 = 360_000;

/// Default SELinux context required on `holder.sock` peers in production
/// (Talos `metal_worker_t` with dedicated MCS categories).
pub const DEFAULT_REQUIRED_SELINUX_CONTEXT: &str = "metal_worker_t:s0:c412,c819";

/// Default peer UID required on `holder.sock` in production.
pub const DEFAULT_REQUIRED_UID: u32 = 0;

/// Role of a holder-owned VM process group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmRole {
    Workload,
    Standby,
}

/// Closed set of POSIX signals the worker may ask the holder to deliver to a VM.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmSignal {
    Term,
    Kill,
    Int,
    Hup,
    Usr1,
    Usr2,
}

#[cfg(target_os = "linux")]
impl VmSignal {
    /// Convert to the corresponding Linux signal number.
    pub const fn as_raw(self) -> libc::c_int {
        match self {
            Self::Term => libc::SIGTERM,
            Self::Kill => libc::SIGKILL,
            Self::Int => libc::SIGINT,
            Self::Hup => libc::SIGHUP,
            Self::Usr1 => libc::SIGUSR1,
            Self::Usr2 => libc::SIGUSR2,
        }
    }
}

/// Default `memory.high` percentage of `memory.max` applied to per-VM cgroups
/// so runaway guests enter kernel memory throttling before hitting hard OOM.
pub const DEFAULT_VM_MEMORY_HIGH_PERCENT: u64 = 95;

/// Bounded per-VM cgroup v2 resource limits applied by the holder at spawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupLimits {
    pub cpu_quota_us: u64,
    #[serde(default = "default_cpu_period_us")]
    pub cpu_period_us: u64,
    pub memory_max_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_high_bytes: Option<u64>,
    pub pids_max: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_weight: Option<u16>,
}

const fn default_cpu_period_us() -> u64 {
    DEFAULT_CPU_PERIOD_US
}

impl CgroupLimits {
    /// Effective `memory.high` threshold in bytes (page-aligned to 4 KiB).
    ///
    /// Uses `memory_high_bytes` when explicitly provided, otherwise defaults to
    /// [`DEFAULT_VM_MEMORY_HIGH_PERCENT`] (95%) of `memory_max_bytes` rounded
    /// down to a 4 KiB page boundary so Linux cgroup v2 does not round it.
    pub const fn effective_memory_high_bytes(&self) -> u64 {
        let raw = match self.memory_high_bytes {
            Some(explicit) => explicit,
            None => {
                self.memory_max_bytes
                    .saturating_mul(DEFAULT_VM_MEMORY_HIGH_PERCENT)
                    / 100
            }
        };
        let aligned = raw & !4095_u64;
        if aligned == 0 || aligned > self.memory_max_bytes {
            self.memory_max_bytes
        } else {
            aligned
        }
    }

    /// Reject zero or out-of-range cgroup v2 limits before writing control files.
    pub fn validate(&self) -> Result<(), HolderError> {
        if self.cpu_quota_us == 0 {
            return Err(HolderError::InvalidRequest(
                "cgroup cpu_quota_us must be > 0".to_owned(),
            ));
        }
        if self.cpu_period_us == 0 {
            return Err(HolderError::InvalidRequest(
                "cgroup cpu_period_us must be > 0".to_owned(),
            ));
        }
        if self.memory_max_bytes == 0 {
            return Err(HolderError::InvalidRequest(
                "cgroup memory_max_bytes must be > 0".to_owned(),
            ));
        }
        if let Some(high) = self.memory_high_bytes
            && (high == 0 || high > self.memory_max_bytes)
        {
            return Err(HolderError::InvalidRequest(format!(
                "cgroup memory_high_bytes {high} must be in 1..={}",
                self.memory_max_bytes
            )));
        }
        if self.pids_max == 0 {
            return Err(HolderError::InvalidRequest(
                "cgroup pids_max must be > 0".to_owned(),
            ));
        }
        if let Some(weight) = self.io_weight
            && !(1..=10_000).contains(&weight)
        {
            return Err(HolderError::InvalidRequest(format!(
                "cgroup io_weight {weight} out of valid range 1..=10000"
            )));
        }
        Ok(())
    }
}

/// Process launch specification executed by `cw-metal-holder`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSpec {
    pub program: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    pub working_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
}

impl ProcessSpec {
    /// Validate that program and working directory paths are absolute.
    pub fn validate(&self, label: &str) -> Result<(), HolderError> {
        if !self.program.is_absolute() {
            return Err(HolderError::InvalidRequest(format!(
                "{label} program path must be absolute: {}",
                self.program.display()
            )));
        }
        if !self.working_dir.is_absolute() {
            return Err(HolderError::InvalidRequest(format!(
                "{label} working_dir must be absolute: {}",
                self.working_dir.display()
            )));
        }
        Ok(())
    }
}

/// Validate a VM identifier so it can safely name a per-VM cgroup directory.
pub fn validate_vm_id(vm_id: &str) -> Result<(), HolderError> {
    if vm_id.is_empty() || vm_id.len() > 128 {
        return Err(HolderError::InvalidRequest(format!(
            "vm_id length {} out of range 1..=128",
            vm_id.len()
        )));
    }
    if !vm_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(HolderError::InvalidRequest(format!(
            "vm_id contains invalid characters: {vm_id:?}"
        )));
    }
    Ok(())
}

/// Request to spawn a holder-owned VM process group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnVmRequest {
    pub vm_id: String,
    pub role: VmRole,
    pub supervisor: ProcessSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher: Option<ProcessSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_limits: Option<CgroupLimits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_udp_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vsock_api_socket_path: Option<PathBuf>,
    #[serde(default)]
    pub capture_stdio: bool,
    /// When true, create an OS pipe for supervisor stdin and retain the write
    /// end in the holder for `ReattachFds` (`FdDescriptor::SupervisorStdin`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pipe_stdin: bool,
    /// When set alongside `launcher`, create an `AF_UNIX` `SOCK_SEQPACKET`
    /// socketpair between supervisor and launcher, exposing the supervisor end
    /// in this env var and appending the launcher end fd number to `launcher.args`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_fd_env_var: Option<String>,
    /// When true, call `unshare(CLONE_NEWNET)` in `launcher`'s `pre_exec`
    /// before dropping privileges (when running as root).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub launcher_isolate_netns: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_artifact_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_disk_build_id: Option<String>,
}

impl SpawnVmRequest {
    /// Validate all fields at the RPC boundary before creating OS resources.
    pub fn validate(&self) -> Result<(), HolderError> {
        validate_vm_id(&self.vm_id)?;
        self.supervisor.validate("supervisor")?;
        if let Some(launcher) = &self.launcher {
            launcher.validate("launcher")?;
        }
        if let Some(limits) = &self.cgroup_limits {
            limits.validate()?;
        }
        if let Some(path) = &self.vsock_api_socket_path
            && !path.is_absolute()
        {
            return Err(HolderError::InvalidRequest(format!(
                "vsock_api_socket_path must be absolute: {}",
                path.display()
            )));
        }
        Ok(())
    }
}

/// Reply returned by `SpawnVm`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnVmResponse {
    pub vm_id: String,
    pub holder_vm_token: String,
    pub supervisor_pid: u32,
    pub supervisor_start_ticks: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_start_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_path: Option<PathBuf>,
}

/// Single live VM inventory record returned by `AdoptInventory`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptedVmEntry {
    pub vm_id: String,
    pub holder_vm_token: String,
    pub role: VmRole,
    pub supervisor_pid: u32,
    pub supervisor_start_ticks: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_start_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ch_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ch_start_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_udp_port: Option<u16>,
    pub has_vsock_api_fd: bool,
    pub has_log_fds: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_artifact_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_disk_build_id: Option<String>,
    /// True when the VM is currently tearing down (`pending_teardowns` or
    /// `finalizing_teardowns`) so the worker must NOT adopt it as live, while
    /// keeping its UID quarantined, its TC egress filter intact, and its
    /// `runtime_artifact_sha256` pinned until teardown completes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tearing_down: bool,
}

/// Reply returned by `AdoptInventory`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptInventoryResponse {
    pub vms: Vec<AdoptedVmEntry>,
}

/// Request to re-attach live holder-owned FDs for `vm_id` via `SCM_RIGHTS`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReattachFdsRequest {
    pub vm_id: String,
}

/// Semantic tag for each file descriptor passed in `SCM_RIGHTS` order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FdDescriptor {
    SupervisorStdin,
    SupervisorStdout,
    SupervisorStderr,
    VsockApiListener,
}

/// Reply returned by `ReattachFds` alongside the `SCM_RIGHTS` descriptor array.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReattachFdsResponse {
    pub vm_id: String,
    pub holder_vm_token: String,
    pub fds: Vec<FdDescriptor>,
}

/// Request to deliver a POSIX signal to a holder-owned VM process group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalVmRequest {
    pub vm_id: String,
    pub signal: VmSignal,
}

/// Reply returned by `SignalVm`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalVmResponse {
    pub vm_id: String,
    pub signaled_pids: Vec<u32>,
}

/// Request to tear down a holder-owned VM process group and its cgroup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeardownVmRequest {
    pub vm_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_timeout_ms: Option<u64>,
}

/// Reply returned by `TeardownVm`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeardownVmResponse {
    pub vm_id: String,
    pub exited_cleanly: bool,
    pub cgroup_killed: bool,
}

/// Reply returned by `Ping` (health check).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub protocol_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_protocol_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_protocol_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub capabilities: BTreeSet<String>,
    pub holder_pid: u32,
    pub uptime_secs: u64,
    pub live_vms: usize,
    pub ready: bool,
}

/// Per-VM cgroup v2 memory telemetry sampled from `<cgroup_root>/vm-<vm_id>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmCgroupMemoryStats {
    pub vm_id: String,
    pub memory_current_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_high_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_psi_some_avg10_bps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_psi_full_avg10_bps: Option<u32>,
}

/// Aggregate holder cgroup v2 memory ceiling, usage, PSI pressure, and per-VM
/// memory stats returned by `GetMemoryTelemetry`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryTelemetryResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_current_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_psi_some_avg10_bps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_psi_full_avg10_bps: Option<u32>,
    #[serde(default)]
    pub vms: Vec<VmCgroupMemoryStats>,
}

/// Validate an optional Linux network interface name (`1..=15` ASCII graphic
/// bytes, matching `IFNAMSIZ - 1`).
pub fn validate_ifname(ifname: &str) -> Result<(), HolderError> {
    if ifname.is_empty() || ifname.len() > 15 {
        return Err(HolderError::InvalidRequest(format!(
            "ifname length {} out of range 1..=15",
            ifname.len()
        )));
    }
    if !ifname.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(HolderError::InvalidRequest(format!(
            "ifname contains invalid characters: {ifname:?}"
        )));
    }
    Ok(())
}

/// Request to install or update per-VM UID-scoped TC egress policing inside
/// `cw-metal-holder`'s Pod network namespace (`TC_H_CLSACT_EGRESS`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetVmEgressShapingRequest {
    pub owner_uid: u32,
    pub rate_bytes_per_sec: u64,
    pub burst_bytes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifname: Option<String>,
}

impl SetVmEgressShapingRequest {
    /// Reject UID 0, zero rates/bursts, or malformed interface names before
    /// touching kernel TC state.
    pub fn validate(&self) -> Result<(), HolderError> {
        if self.owner_uid == 0 {
            return Err(HolderError::InvalidRequest(
                "owner_uid must be > 0 for per-VM TC egress shaping".to_owned(),
            ));
        }
        if self.rate_bytes_per_sec == 0 {
            return Err(HolderError::InvalidRequest(
                "rate_bytes_per_sec must be > 0".to_owned(),
            ));
        }
        if self.burst_bytes == 0 {
            return Err(HolderError::InvalidRequest(
                "burst_bytes must be > 0".to_owned(),
            ));
        }
        if let Some(name) = &self.ifname {
            validate_ifname(name)?;
        }
        Ok(())
    }
}

/// Reply returned by `SetVmEgressShaping`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetVmEgressShapingResponse {
    pub ifname: String,
    pub ifindex: u32,
    pub owner_uid: u32,
}

/// Request to remove a single VM's UID-scoped TC egress filter from
/// `cw-metal-holder`'s Pod network namespace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearVmEgressShapingRequest {
    pub owner_uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifname: Option<String>,
}

impl ClearVmEgressShapingRequest {
    /// Reject UID 0 or malformed interface names.
    pub fn validate(&self) -> Result<(), HolderError> {
        if self.owner_uid == 0 {
            return Err(HolderError::InvalidRequest(
                "owner_uid must be > 0 for per-VM TC egress shaping".to_owned(),
            ));
        }
        if let Some(name) = &self.ifname {
            validate_ifname(name)?;
        }
        Ok(())
    }
}

/// Reply returned by `ClearVmEgressShaping`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearVmEgressShapingResponse {
    pub owner_uid: u32,
    pub removed: bool,
}

/// Default maximum concurrent same-node in-place VMM upgrades permitted per
/// holder instance so node RAM headroom stays bounded to 1–2 VMs (#8109 Pillar 3).
pub const DEFAULT_MAX_CONCURRENT_VMM_UPGRADES: usize = 2;

/// Default holder-side VMM upgrade lease timeout (ms) before automatic cgroup
/// headroom rollback and slot release.
pub const DEFAULT_VMM_UPGRADE_LEASE_MS: u64 = 30_000;

/// Minimum allowed holder-side VMM upgrade lease timeout (ms).
pub const MIN_VMM_UPGRADE_LEASE_MS: u64 = 500;

/// Maximum allowed holder-side VMM upgrade lease timeout (ms), covering
/// `MAX_VMM_UPGRADE_TIMEOUT_MS` (120 s) plus worker outer timeout slack.
pub const MAX_VMM_UPGRADE_LEASE_MS: u64 = 180_000;

/// Maximum extra per-VM cgroup memory headroom (128 GiB) that `UpgradeVmm`
/// may temporarily add during a sparse CH v1 -> CH v2 migration.
pub const MAX_VMM_UPGRADE_EXTRA_MEMORY_BYTES: u64 = 128 * 1024 * 1024 * 1024;

/// Structured error codes returned over `holder.sock`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    UnsupportedOperation,
    AlreadyExists,
    NotFound,
    Busy,
    CgroupFailed,
    SpawnFailed,
    PeerAuthDenied,
    SignatureRejected,
    UpgradeRolledBack,
    UpgradeUnavailable,
    UpgradeBusy,
    Internal,
    /// Forward-compatibility catch-all for error codes added by newer holders.
    #[serde(other)]
    Unknown,
}

/// Request to query liveness and process identity for a single holder-owned VM
/// in the holder's PID namespace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmStatusRequest {
    pub vm_id: String,
}

/// Reply returned by `VmStatus`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmStatusResponse {
    pub vm_id: String,
    pub alive: bool,
    pub supervisor_alive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_alive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ch_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ch_start_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

/// Request to bind and retain a holder-owned `<vsock_socket>_7785` listener
/// for an already-spawned VM (used when the supervisor creates the per-UID
/// socket directory after `SpawnVm`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindVsockApiRequest {
    pub vm_id: String,
    pub vsock_api_socket_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
}

/// Reply returned by `BindVsockApi`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindVsockApiResponse {
    pub vm_id: String,
    pub bound: bool,
}

/// Request to update cgroup v2 limits (`cpu.max`, `memory.max`, `memory.high`,
/// `pids.max`, `io.weight`, `cpu.weight`) on an already-spawned holder-owned VM.
///
/// Used by `cw-metal-worker` during live resize, CPU containment throttling,
/// and burstable `cpu.weight` updates because `/var/lib/cw-metal-holder/cgroup`
/// lives inside `cw-metal-vmm-holder`'s Pod rather than the worker's Pod (#8109).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCgroupRequest {
    pub vm_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_limits: Option<CgroupLimits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_quota_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_period_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_weight: Option<u32>,
}

impl UpdateCgroupRequest {
    /// Validate all fields at the RPC boundary before mutating cgroup control files.
    pub fn validate(&self) -> Result<(), HolderError> {
        validate_vm_id(&self.vm_id)?;
        if let Some(limits) = &self.cgroup_limits {
            limits.validate()?;
        }
        match (self.cpu_quota_us, self.cpu_period_us) {
            (Some(quota), Some(period)) => {
                if quota == 0 || period == 0 {
                    return Err(HolderError::InvalidRequest(format!(
                        "cgroup cpu.max quota={quota} period={period} must both be > 0"
                    )));
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(HolderError::InvalidRequest(
                    "cpu_quota_us and cpu_period_us must be set together".to_owned(),
                ));
            }
            (None, None) => {}
        }
        if let Some(weight) = self.cpu_weight
            && !(1..=10_000).contains(&weight)
        {
            return Err(HolderError::InvalidRequest(format!(
                "cgroup cpu_weight {weight} out of valid range 1..=10000"
            )));
        }
        if self.cgroup_limits.is_none() && self.cpu_quota_us.is_none() && self.cpu_weight.is_none()
        {
            return Err(HolderError::InvalidRequest(
                "UpdateCgroupRequest must specify at least one cgroup limit to update".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Reply returned by `UpdateCgroup`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCgroupResponse {
    pub vm_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_path: Option<PathBuf>,
}

/// Request to hot-swap PID 2 `cw-metal-holder` to a cryptographically signed
/// candidate binary staged in `runtime-cache/<sha256>/` without killing any
/// live VMM children.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotUpgradeRequest {
    pub binary_sha256: String,
    pub candidate_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
}

/// Reply returned by `HotUpgrade` after new PID 2 completes its `READY`
/// handshake and takes over `holder.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotUpgradeResponse {
    pub upgraded: bool,
    pub old_pid: u32,
    pub new_pid: u32,
    pub binary_sha256: String,
    pub cutover_ms: u64,
}

const fn default_vmm_upgrade_lease_ms() -> u64 {
    DEFAULT_VMM_UPGRADE_LEASE_MS
}

/// Phase transition for bounded same-node in-place VMM upgrades on
/// `cw-metal-holder` (#8109 Pillar 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum UpgradeVmmPhase {
    /// Acquire a bounded concurrency slot and temporarily raise per-VM cgroup
    /// `memory.max` / `memory.high` by `extra_memory_bytes` until `Commit`,
    /// `Rollback`, or `timeout_ms` automatic lease expiration.
    Begin {
        #[serde(default)]
        extra_memory_bytes: u64,
        #[serde(default = "default_vmm_upgrade_lease_ms")]
        timeout_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_runtime_artifact_sha256: Option<String>,
    },
    /// Commit a completed CH v1 -> CH v2 upgrade, restore baseline cgroup
    /// memory limits, and release the concurrency slot without mutating the
    /// VM's pinned runtime-cache bundle digest (`HeldVm.runtime_artifact_sha256`).
    Commit {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_runtime_artifact_sha256: Option<String>,
    },
    /// Roll back a failed or timed-out CH v1 -> CH v2 upgrade, restore
    /// baseline cgroup memory limits, and release the concurrency slot.
    Rollback,
}

/// Request to coordinate a bounded same-node in-place VMM upgrade on a
/// holder-owned VM (#8109 Pillar 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeVmmRequest {
    pub vm_id: String,
    #[serde(flatten)]
    pub action: UpgradeVmmPhase,
}

impl UpgradeVmmRequest {
    /// Validate all fields at the RPC boundary before acquiring a lease or
    /// mutating cgroup limits.
    pub fn validate(&self) -> Result<(), HolderError> {
        validate_vm_id(&self.vm_id)?;
        if let UpgradeVmmPhase::Begin {
            extra_memory_bytes,
            timeout_ms,
            ..
        } = &self.action
        {
            if *extra_memory_bytes > MAX_VMM_UPGRADE_EXTRA_MEMORY_BYTES {
                return Err(HolderError::InvalidRequest(format!(
                    "extra_memory_bytes {extra_memory_bytes} exceeds maximum {MAX_VMM_UPGRADE_EXTRA_MEMORY_BYTES}"
                )));
            }
            if !(MIN_VMM_UPGRADE_LEASE_MS..=MAX_VMM_UPGRADE_LEASE_MS).contains(timeout_ms) {
                return Err(HolderError::InvalidRequest(format!(
                    "timeout_ms {timeout_ms} must be in {MIN_VMM_UPGRADE_LEASE_MS}..={MAX_VMM_UPGRADE_LEASE_MS}"
                )));
            }
        }
        Ok(())
    }
}

/// Reply returned by `UpgradeVmm`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeVmmResponse {
    pub vm_id: String,
    pub active_upgrades: usize,
    pub max_concurrent_upgrades: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ch_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ch_start_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_memory_max_bytes: Option<u64>,
    #[serde(default)]
    pub rolled_back: bool,
}

/// Request envelope spoken over `holder.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "payload", rename_all = "snake_case")]
pub enum HolderRequest {
    Ping,
    SpawnVm(Box<SpawnVmRequest>),
    AdoptInventory,
    ReattachFds(ReattachFdsRequest),
    SignalVm(SignalVmRequest),
    TeardownVm(TeardownVmRequest),
    GetMemoryTelemetry,
    VmStatus(VmStatusRequest),
    BindVsockApi(BindVsockApiRequest),
    UpdateCgroup(UpdateCgroupRequest),
    SetVmEgressShaping(SetVmEgressShapingRequest),
    ClearVmEgressShaping(ClearVmEgressShapingRequest),
    HotUpgrade(HotUpgradeRequest),
    UpgradeVmm(UpgradeVmmRequest),
}

/// Response envelope returned over `holder.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "payload", rename_all = "snake_case")]
pub enum HolderResponse {
    Pong(HealthResponse),
    SpawnVm(SpawnVmResponse),
    AdoptInventory(AdoptInventoryResponse),
    ReattachFds(ReattachFdsResponse),
    SignalVm(SignalVmResponse),
    TeardownVm(TeardownVmResponse),
    MemoryTelemetry(MemoryTelemetryResponse),
    VmStatus(VmStatusResponse),
    BindVsockApi(BindVsockApiResponse),
    UpdateCgroup(UpdateCgroupResponse),
    SetVmEgressShaping(SetVmEgressShapingResponse),
    ClearVmEgressShaping(ClearVmEgressShapingResponse),
    HotUpgrade(HotUpgradeResponse),
    UpgradeVmm(UpgradeVmmResponse),
    Error { code: ErrorCode, message: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_id_validation_rejects_traversal_and_empty() {
        assert!(validate_vm_id("vm-abc_123").is_ok());
        assert!(validate_vm_id("").is_err());
        assert!(validate_vm_id("../escape").is_err());
        assert!(validate_vm_id("vm/sub").is_err());
        assert!(validate_vm_id("vm id").is_err());
    }

    #[test]
    fn cgroup_limits_validation_rejects_zero_and_bad_io_weight() {
        let valid = CgroupLimits {
            cpu_quota_us: 200_000,
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            memory_max_bytes: 512 * 1024 * 1024,
            memory_high_bytes: None,
            pids_max: 256,
            io_weight: Some(100),
        };
        assert!(valid.validate().is_ok());

        let zero_cpu = CgroupLimits {
            cpu_quota_us: 0,
            ..valid
        };
        assert!(zero_cpu.validate().is_err());

        let zero_mem = CgroupLimits {
            memory_max_bytes: 0,
            ..valid
        };
        assert!(zero_mem.validate().is_err());

        let zero_pids = CgroupLimits {
            pids_max: 0,
            ..valid
        };
        assert!(zero_pids.validate().is_err());

        let bad_io = CgroupLimits {
            io_weight: Some(10_001),
            ..valid
        };
        assert!(bad_io.validate().is_err());
    }

    #[test]
    fn request_and_response_json_roundtrip() {
        let req = HolderRequest::SpawnVm(Box::new(SpawnVmRequest {
            vm_id: "vm-01".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/true"),
                args: vec!["--flag".to_owned()],
                env: vec![("K".to_owned(), "V".to_owned())],
                working_dir: PathBuf::from("/tmp"),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: Some(61001),
            vsock_api_socket_path: Some(PathBuf::from("/tmp/vsock.sock_7785")),
            capture_stdio: true,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some("abc123".to_owned()),
            image_disk_build_id: None,
        }));
        let encoded = serde_json::to_vec(&req).expect("encode request");
        let decoded: HolderRequest = serde_json::from_slice(&encoded).expect("decode request");
        assert_eq!(req, decoded);

        let resp = HolderResponse::Pong(HealthResponse {
            protocol_version: PROTOCOL_VERSION,
            min_protocol_version: Some(MIN_SUPPORTED_PROTOCOL_VERSION),
            max_protocol_version: Some(PROTOCOL_VERSION),
            binary_sha256: None,
            capabilities: advertised_capabilities(),
            holder_pid: 42,
            uptime_secs: 10,
            live_vms: 2,
            ready: true,
        });
        let encoded_resp = serde_json::to_vec(&resp).expect("encode response");
        let decoded_resp: HolderResponse =
            serde_json::from_slice(&encoded_resp).expect("decode response");
        assert_eq!(resp, decoded_resp);
    }

    #[test]
    fn update_cgroup_request_validation_rejects_empty_and_invalid() {
        let empty = UpdateCgroupRequest {
            vm_id: "standby-abc".to_owned(),
            cgroup_limits: None,
            cpu_quota_us: None,
            cpu_period_us: None,
            cpu_weight: None,
        };
        assert!(empty.validate().is_err());

        let half_cpu = UpdateCgroupRequest {
            vm_id: "standby-abc".to_owned(),
            cgroup_limits: None,
            cpu_quota_us: Some(100_000),
            cpu_period_us: None,
            cpu_weight: None,
        };
        assert!(half_cpu.validate().is_err());

        let bad_weight = UpdateCgroupRequest {
            vm_id: "standby-abc".to_owned(),
            cgroup_limits: None,
            cpu_quota_us: None,
            cpu_period_us: None,
            cpu_weight: Some(10_001),
        };
        assert!(bad_weight.validate().is_err());

        let valid = UpdateCgroupRequest {
            vm_id: "standby-abc".to_owned(),
            cgroup_limits: None,
            cpu_quota_us: Some(200_000),
            cpu_period_us: Some(100_000),
            cpu_weight: Some(200),
        };
        assert!(valid.validate().is_ok());
    }

    #[test]
    fn egress_shaping_rpc_validation_and_json_roundtrip() {
        let valid_set = SetVmEgressShapingRequest {
            owner_uid: 200_042,
            rate_bytes_per_sec: 62_500_000,
            burst_bytes: 2 * 1024 * 1024,
            ifname: Some("eth0".to_owned()),
        };
        assert!(valid_set.validate().is_ok());

        let zero_uid = SetVmEgressShapingRequest {
            owner_uid: 0,
            ..valid_set.clone()
        };
        assert!(zero_uid.validate().is_err());

        let zero_rate = SetVmEgressShapingRequest {
            rate_bytes_per_sec: 0,
            ..valid_set.clone()
        };
        assert!(zero_rate.validate().is_err());

        let zero_burst = SetVmEgressShapingRequest {
            burst_bytes: 0,
            ..valid_set.clone()
        };
        assert!(zero_burst.validate().is_err());

        let too_long_ifname = SetVmEgressShapingRequest {
            ifname: Some("abcdefghijklmnop".to_owned()),
            ..valid_set.clone()
        };
        assert!(too_long_ifname.validate().is_err());

        let req = HolderRequest::SetVmEgressShaping(valid_set);
        let decoded: HolderRequest =
            serde_json::from_slice(&serde_json::to_vec(&req).unwrap()).unwrap();
        assert_eq!(req, decoded);

        let clear = ClearVmEgressShapingRequest {
            owner_uid: 200_042,
            ifname: None,
        };
        assert!(clear.validate().is_ok());
        assert!(
            ClearVmEgressShapingRequest {
                owner_uid: 0,
                ifname: None,
            }
            .validate()
            .is_err()
        );
    }
}
