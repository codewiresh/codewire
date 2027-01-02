//! Client bridge and [`VmmBackend`] adapter for `cw-metal-holder` over
//! `holder.sock` (#8109).
//!
//! When `CW_METAL_HOLDER_SOCKET` is configured, `cw-metal-worker` delegates
//! VMM+supervisor process spawning and teardown to the thin unchanging
//! `cw-metal-vmm-holder` daemon so worker upgrades restart in `<2 s` with zero
//! VM restarts and zero dropped guest connections. When unset, existing direct
//! spawn paths remain 100% untouched.

use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use codewire_metal_holder::error::HolderError;
use codewire_metal_holder::protocol::{
    AdoptInventoryResponse, BindVsockApiRequest, BindVsockApiResponse, CgroupLimits,
    ClearVmEgressShapingRequest, ClearVmEgressShapingResponse, ErrorCode, HealthResponse,
    HolderCapability, MemoryTelemetryResponse, NegotiatedHolderProtocol, ProcessSpec,
    ReattachFdsResponse, SetVmEgressShapingRequest, SetVmEgressShapingResponse, SignalVmResponse,
    SpawnVmRequest, SpawnVmResponse, TeardownVmResponse, UpdateCgroupRequest, UpdateCgroupResponse,
    VmRole, VmSignal, VmStatusResponse,
};

use crate::api_proxy::host_api_proxy_socket_path;
use crate::cgroup::{DEFAULT_CPU_PERIOD_US, DEFAULT_VMM_PIDS_MAX, cgroup_memory_max_bytes};
use crate::ch_api::{
    self, DEFAULT_CH_API_TIMEOUT, DEFAULT_CH_MIGRATION_TIMEOUT, MigrationTransportUrl,
};
use crate::error::WorkerError;
use crate::vmm::{
    CloudHypervisorArgs, DiskIoLimits, MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec,
};

/// Environment variable pointing `cw-metal-worker` at `cw-metal-holder`'s
/// `holder.sock` Unix domain socket. Unset keeps direct-spawn mode active.
pub const CW_METAL_HOLDER_SOCKET_ENV: &str = "CW_METAL_HOLDER_SOCKET";

/// Shared per-UID socket base directory (`<holder_socket_dir>/s`) derived from
/// a `holder.sock` path so `cw-metal-worker` and `cw-metal-vmm-holder` place
/// and validate `cw-<uid>` socket roots on their shared `hostPath` volume
/// instead of pod-private `/tmp` `emptyDir`s.
pub fn holder_uid_socket_base_dir(holder_socket_path: &Path) -> Option<PathBuf> {
    holder_socket_path.parent().map(|dir| dir.join("s"))
}

/// Default graceful teardown timeout (ms) passed to `TeardownVm`.
const DEFAULT_HOLDER_TEARDOWN_GRACE_MS: u64 = 2_000;

/// Short TTL for cached `GetMemoryTelemetry` snapshots so a 500-VM telemetry
/// or balloon sweep performs 1 cgroupfs scan instead of 500 O(N^2) scans.
const DEFAULT_MEMORY_TELEMETRY_CACHE_TTL: Duration = Duration::from_millis(500);

struct CachedMemoryTelemetry {
    fetched_at: Instant,
    response: MemoryTelemetryResponse,
    by_vm: HashMap<String, usize>,
}

impl CachedMemoryTelemetry {
    fn from_response(response: MemoryTelemetryResponse) -> Self {
        let by_vm = response
            .vms
            .iter()
            .enumerate()
            .map(|(idx, vm)| (vm.vm_id.clone(), idx))
            .collect();
        Self {
            fetched_at: Instant::now(),
            response,
            by_vm,
        }
    }
}

/// Metadata captured when `cw-metal-holder` spawns a VM process group, stored
/// in `control/vms/<vm_id>.json` for anti-PID-reuse verification on re-adoption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderVmMetadata {
    /// Underlying `vm_id` registered inside `cw-metal-holder` when it differs
    /// from the workload `vm_id` (e.g. a claimed warm standby spawned under
    /// `standby-<uuid>`). `None` means the holder uses the workload `vm_id`.
    pub holder_vm_id: Option<String>,
    pub holder_vm_token: String,
    pub supervisor_pid: u32,
    pub supervisor_start_ticks: u64,
    pub launcher_pid: Option<u32>,
    pub launcher_start_ticks: Option<u64>,
    pub cgroup_path: Option<PathBuf>,
}

impl HolderVmMetadata {
    /// Effective `vm_id` to pass to `cw-metal-holder` RPCs (`BindVsockApi`,
    /// `ReattachFds`, `VmStatus`, `TeardownVm`).
    pub fn effective_holder_vm_id<'a>(&'a self, vm_id: &'a str) -> &'a str {
        self.holder_vm_id.as_deref().unwrap_or(vm_id)
    }
}

/// Live file descriptors re-attached from `cw-metal-holder` via `ReattachFds`
/// (`SCM_RIGHTS` FD passing).
#[derive(Debug)]
pub struct ReattachedVmFds {
    pub response: ReattachFdsResponse,
    #[cfg(target_os = "linux")]
    pub supervisor_stdin: Option<OwnedFd>,
    #[cfg(target_os = "linux")]
    pub supervisor_stdout: Option<OwnedFd>,
    #[cfg(target_os = "linux")]
    pub supervisor_stderr: Option<OwnedFd>,
    #[cfg(target_os = "linux")]
    pub vsock_api_listener: Option<OwnedFd>,
}

/// Thread-safe client bridge to `cw-metal-holder` over `holder.sock`.
pub struct HolderBridge {
    socket_path: PathBuf,
    #[cfg(target_os = "linux")]
    client: Mutex<Option<codewire_metal_holder::client::linux::HolderClient>>,
    negotiated: Mutex<NegotiatedHolderProtocol>,
    telemetry_cache: Mutex<Option<Arc<CachedMemoryTelemetry>>>,
    telemetry_cache_ttl: Duration,
    telemetry_rpc_count: AtomicU64,
}

impl std::fmt::Debug for HolderBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HolderBridge")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

impl HolderBridge {
    /// Construct an unconnected bridge stub for unit tests that only inspect
    /// holder-mode configuration without issuing RPCs over `holder.sock`.
    #[cfg(all(test, feature = "hosted-guest"))]
    pub(crate) fn for_test(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            #[cfg(target_os = "linux")]
            client: Mutex::new(None),
            negotiated: Mutex::new(NegotiatedHolderProtocol::default_current()),
            telemetry_cache: Mutex::new(None),
            telemetry_cache_ttl: DEFAULT_MEMORY_TELEMETRY_CACHE_TTL,
            telemetry_rpc_count: AtomicU64::new(0),
        }
    }

    /// Connect to `holder.sock`, verify readiness via `Ping`, and negotiate
    /// protocol version + capabilities with the connected holder.
    pub fn connect(socket_path: PathBuf) -> Result<Self, WorkerError> {
        #[cfg(target_os = "linux")]
        {
            let (client, negotiated) = connect_and_negotiate_client(&socket_path, "connect")?;
            tracing::info!(
                holder_socket = %socket_path.display(),
                negotiated_protocol_version = negotiated.protocol_version,
                holder_protocol_version = negotiated.holder_protocol_version,
                legacy_v1_holder = negotiated.legacy_v1_holder,
                holder_binary_sha256 = negotiated.holder_binary_sha256.as_deref().unwrap_or("none"),
                capabilities = ?negotiated.capabilities,
                "negotiated cw-metal-holder protocol and capabilities"
            );
            Ok(Self {
                socket_path,
                client: Mutex::new(Some(client)),
                negotiated: Mutex::new(negotiated),
                telemetry_cache: Mutex::new(None),
                telemetry_cache_ttl: DEFAULT_MEMORY_TELEMETRY_CACHE_TTL,
                telemetry_rpc_count: AtomicU64::new(0),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = socket_path;
            Err(WorkerError::Vmm(
                "cw-metal-holder is only supported on Linux".to_owned(),
            ))
        }
    }

    /// Connect to `CW_METAL_HOLDER_SOCKET` if set and non-empty.
    pub fn from_env() -> Result<Option<Self>, WorkerError> {
        let Ok(raw) = std::env::var(CW_METAL_HOLDER_SOCKET_ENV) else {
            return Ok(None);
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        Self::connect(PathBuf::from(trimmed)).map(Some)
    }

    /// Path of the connected `holder.sock`.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Snapshot of the negotiated protocol version and capability set.
    pub fn negotiated_protocol(&self) -> NegotiatedHolderProtocol {
        self.negotiated
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns `true` when the connected holder supports `cap`.
    pub fn supports_capability(&self, cap: HolderCapability) -> bool {
        self.negotiated
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .supports(cap)
    }

    /// SHA-256 digest of the running holder binary advertised in `Pong`, if any.
    pub fn holder_binary_sha256(&self) -> Option<String> {
        self.negotiated
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .holder_binary_sha256
            .clone()
    }

    fn mark_capability_unsupported(&self, cap: HolderCapability) {
        self.negotiated
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mark_unsupported(cap);
    }

    /// Shared per-UID socket base directory (`<holder_socket_dir>/s`) on the
    /// `hostPath` volume mounted by both `cw-metal-worker` and
    /// `cw-metal-vmm-holder`.
    pub fn shared_uid_socket_base_dir(&self) -> Option<PathBuf> {
        holder_uid_socket_base_dir(&self.socket_path)
    }

    /// Close the client connection to `holder.sock` cleanly WITHOUT signaling
    /// or tearing down any holder-owned VMs (used during graceful `SIGTERM`
    /// worker detach).
    pub fn close(&self) {
        #[cfg(target_os = "linux")]
        {
            let mut guard = self.client.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = guard.take();
        }
    }

    /// RPC 1: `Ping`.
    pub fn ping(&self) -> Result<HealthResponse, WorkerError> {
        self.with_client_retry(|client| client.ping())
    }

    /// RPC 2: `SpawnVm`.
    pub fn spawn_vm(&self, req: SpawnVmRequest) -> Result<SpawnVmResponse, WorkerError> {
        self.with_client_once(|client| client.spawn_vm(req))
    }

    /// RPC 3: `AdoptInventory`.
    pub fn adopt_inventory(&self) -> Result<AdoptInventoryResponse, WorkerError> {
        self.with_client_retry(|client| client.adopt_inventory())
    }

    /// RPC 4: `ReattachFds` (`SCM_RIGHTS`).
    pub fn reattach_fds(&self, vm_id: &str) -> Result<ReattachedVmFds, WorkerError> {
        #[cfg(target_os = "linux")]
        {
            use codewire_metal_holder::protocol::FdDescriptor;

            let (response, fds) = self.with_client_retry(|client| client.reattach_fds(vm_id))?;
            let mut supervisor_stdin = None;
            let mut supervisor_stdout = None;
            let mut supervisor_stderr = None;
            let mut vsock_api_listener = None;
            for (desc, fd) in response.fds.iter().zip(fds) {
                match desc {
                    FdDescriptor::SupervisorStdin => supervisor_stdin = Some(fd),
                    FdDescriptor::SupervisorStdout => supervisor_stdout = Some(fd),
                    FdDescriptor::SupervisorStderr => supervisor_stderr = Some(fd),
                    FdDescriptor::VsockApiListener => vsock_api_listener = Some(fd),
                }
            }
            Ok(ReattachedVmFds {
                response,
                supervisor_stdin,
                supervisor_stdout,
                supervisor_stderr,
                vsock_api_listener,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = vm_id;
            Err(WorkerError::Vmm(
                "cw-metal-holder ReattachFds is only supported on Linux".to_owned(),
            ))
        }
    }

    /// RPC 5: `SignalVm`.
    pub fn signal_vm(
        &self,
        vm_id: &str,
        signal: VmSignal,
    ) -> Result<SignalVmResponse, WorkerError> {
        self.with_client_once(|client| client.signal_vm(vm_id, signal))
    }

    /// RPC 6: `TeardownVm`. Returns `Ok(None)` when the holder reports
    /// `NotFound` (idempotent teardown).
    ///
    /// Opens a dedicated connection to `holder.sock` so a long graceful stop
    /// or hibernate capture never holds the shared client mutex and stalls
    /// concurrent `SpawnVm`, `VmStatus`, or telemetry RPCs.
    pub fn teardown_vm(
        &self,
        vm_id: &str,
        grace_timeout_ms: Option<u64>,
    ) -> Result<Option<TeardownVmResponse>, WorkerError> {
        #[cfg(target_os = "linux")]
        {
            let mut client =
                codewire_metal_holder::client::linux::HolderClient::connect(&self.socket_path)
                    .map_err(|err| map_holder_error("TeardownVm", err))?;
            match client.teardown_vm(vm_id, grace_timeout_ms) {
                Ok(resp) => Ok(Some(resp)),
                Err(HolderError::Remote {
                    code: ErrorCode::NotFound,
                    ..
                }) => Ok(None),
                Err(err) => Err(map_holder_error("TeardownVm", err)),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (vm_id, grace_timeout_ms);
            Err(WorkerError::Vmm(
                "cw-metal-holder TeardownVm is only supported on Linux".to_owned(),
            ))
        }
    }

    /// RPC 7: `GetMemoryTelemetry` — aggregate holder cgroup memory/PSI and
    /// per-VM memory usage from `cw-metal-holder`'s cgroup root.
    pub fn get_memory_telemetry(&self) -> Result<MemoryTelemetryResponse, WorkerError> {
        if !self.supports_capability(HolderCapability::MemoryTelemetry) {
            return Err(WorkerError::Vmm(
                "GetMemoryTelemetry: unsupported by connected cw-metal-holder".to_owned(),
            ));
        }
        self.telemetry_rpc_count.fetch_add(1, Ordering::Relaxed);
        self.with_capability_retry(HolderCapability::MemoryTelemetry, |client| {
            client.get_memory_telemetry()
        })
    }

    /// RPC 8: `VmStatus` — query liveness, UID, and Cloud Hypervisor child
    /// identity for `vm_id` inside `cw-metal-holder`'s PID namespace.
    pub fn vm_status(&self, vm_id: &str) -> Result<VmStatusResponse, WorkerError> {
        if !self.supports_capability(HolderCapability::VmStatus) {
            return Err(WorkerError::Vmm(
                "VmStatus: unsupported by connected cw-metal-holder".to_owned(),
            ));
        }
        self.with_capability_retry(HolderCapability::VmStatus, |client| client.vm_status(vm_id))
    }

    /// RPC 9: `BindVsockApi` — bind and retain `<vsock_socket>_7785` on an
    /// already-spawned holder VM so the listening FD survives worker restarts.
    pub fn bind_vsock_api(
        &self,
        req: BindVsockApiRequest,
    ) -> Result<BindVsockApiResponse, WorkerError> {
        if !self.supports_capability(HolderCapability::BindVsockApi) {
            return Err(WorkerError::Vmm(
                "BindVsockApi: unsupported by connected cw-metal-holder".to_owned(),
            ));
        }
        self.with_capability_retry(HolderCapability::BindVsockApi, |client| {
            client.bind_vsock_api(req.clone())
        })
    }

    /// RPC 10: `UpdateCgroup` — update bounded cgroup v2 limits on an
    /// already-spawned holder-owned VM inside `cw-metal-holder`'s Pod (#8109).
    pub fn update_cgroup(
        &self,
        req: UpdateCgroupRequest,
    ) -> Result<UpdateCgroupResponse, WorkerError> {
        if !self.supports_capability(HolderCapability::UpdateCgroup) {
            return Err(WorkerError::Cgroup(
                "UpdateCgroup: unsupported by connected cw-metal-holder".to_owned(),
            ));
        }
        self.with_capability_retry(HolderCapability::UpdateCgroup, |client| {
            client.update_cgroup(req.clone())
        })
    }

    /// Coordinate a bounded same-node in-place VMM upgrade lease (`begin` /
    /// `commit` / `rollback`) on `cw-metal-holder` (#8109 Pillar 3).
    ///
    /// Non-idempotent `Begin` and `Commit` transitions execute at most once
    /// without transport retry so a dropped reply never double-acquires a slot
    /// or misreports a committed lease as missing; idempotent `Rollback` retries
    /// once across a clean reconnect.
    pub fn upgrade_vmm(
        &self,
        req: codewire_metal_holder::protocol::UpgradeVmmRequest,
    ) -> Result<codewire_metal_holder::protocol::UpgradeVmmResponse, WorkerError> {
        if !self.supports_capability(HolderCapability::UpgradeVmm) {
            return Err(WorkerError::Vmm(
                "UpgradeVmm: unsupported by connected cw-metal-holder".to_owned(),
            ));
        }
        match &req.action {
            codewire_metal_holder::protocol::UpgradeVmmPhase::Begin { .. }
            | codewire_metal_holder::protocol::UpgradeVmmPhase::Commit { .. } => self
                .with_capability_once(HolderCapability::UpgradeVmm, |client| {
                    client.upgrade_vmm(req)
                }),
            codewire_metal_holder::protocol::UpgradeVmmPhase::Rollback => self
                .with_capability_retry(HolderCapability::UpgradeVmm, |client| {
                    client.upgrade_vmm(req.clone())
                }),
        }
    }

    /// Total `GetMemoryTelemetry` RPCs issued over `holder.sock` by this bridge.
    pub fn memory_telemetry_rpc_count(&self) -> u64 {
        self.telemetry_rpc_count.load(Ordering::Relaxed)
    }

    fn get_memory_telemetry_cached(&self) -> Result<Arc<CachedMemoryTelemetry>, WorkerError> {
        {
            let guard = self
                .telemetry_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = guard.as_ref()
                && cached.fetched_at.elapsed() < self.telemetry_cache_ttl
            {
                return Ok(Arc::clone(cached));
            }
        }
        match self.get_memory_telemetry() {
            Ok(resp) => {
                let entry = Arc::new(CachedMemoryTelemetry::from_response(resp));
                let mut guard = self
                    .telemetry_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                *guard = Some(Arc::clone(&entry));
                Ok(entry)
            }
            Err(err) => {
                let mut guard = self
                    .telemetry_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                *guard = None;
                Err(err)
            }
        }
    }

    /// RPC 11: `SetVmEgressShaping` — install or update per-VM UID-scoped
    /// `cls_bpf` + `act_police` egress policing in `cw-metal-holder`'s Pod netns.
    pub fn set_vm_egress_shaping(
        &self,
        owner_uid: u32,
        rate_bytes_per_sec: u64,
        burst_bytes: u32,
        ifname: Option<String>,
    ) -> Result<SetVmEgressShapingResponse, WorkerError> {
        if !self.supports_capability(HolderCapability::VmEgressShaping) {
            return Err(WorkerError::Vmm(
                "SetVmEgressShaping: unsupported by connected cw-metal-holder".to_owned(),
            ));
        }
        let req = SetVmEgressShapingRequest {
            owner_uid,
            rate_bytes_per_sec,
            burst_bytes,
            ifname,
        };
        self.with_capability_retry(HolderCapability::VmEgressShaping, |client| {
            client.set_vm_egress_shaping(req.clone())
        })
    }

    /// RPC 12: `ClearVmEgressShaping` — remove a single VM's UID-scoped
    /// `cls_bpf` + `act_police` egress filter from `cw-metal-holder`'s Pod netns.
    pub fn clear_vm_egress_shaping(
        &self,
        owner_uid: u32,
        ifname: Option<String>,
    ) -> Result<ClearVmEgressShapingResponse, WorkerError> {
        if !self.supports_capability(HolderCapability::VmEgressShaping) {
            return Err(WorkerError::Vmm(
                "ClearVmEgressShaping: unsupported by connected cw-metal-holder".to_owned(),
            ));
        }
        let req = ClearVmEgressShapingRequest { owner_uid, ifname };
        self.with_capability_retry(HolderCapability::VmEgressShaping, |client| {
            client.clear_vm_egress_shaping(req.clone())
        })
    }

    /// Query the holder's finite cgroup v2 `memory.max` ceiling in MiB,
    /// returning `None` when unbounded or when holder telemetry is unavailable.
    pub fn holder_memory_limit_mib(&self) -> Option<u32> {
        match self.get_memory_telemetry_cached() {
            Ok(cached) => cached
                .response
                .memory_max_bytes
                .map(|bytes| u32::try_from(bytes / (1024 * 1024)).unwrap_or(u32::MAX)),
            Err(err) => {
                tracing::warn!(
                    holder_socket = %self.socket_path.display(),
                    error = %err,
                    "failed to query cw-metal-holder memory.max telemetry"
                );
                None
            }
        }
    }

    /// Query the holder's aggregate cgroup v2 `memory.current` and
    /// `memory.pressure` (`some avg10`), failing closed to empty telemetry
    /// (`None`, `None`) when the holder is unreachable. Always fetches a fresh
    /// snapshot so fail-closed admission guardrails never observe stale data
    /// after holder loss, and refreshes the per-VM sweep cache on success.
    pub fn holder_memory_pressure(&self) -> crate::memory_budget::WorkerMemoryPressure {
        match self.get_memory_telemetry() {
            Ok(resp) => {
                let pressure = crate::memory_budget::WorkerMemoryPressure {
                    memory_current_mib: resp.memory_current_bytes.map(|bytes| {
                        let mib = bytes.div_ceil(1024 * 1024);
                        u32::try_from(mib).unwrap_or(u32::MAX)
                    }),
                    memory_psi_some_avg10_bps: resp.memory_psi_some_avg10_bps,
                };
                let mut guard = self
                    .telemetry_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                *guard = Some(Arc::new(CachedMemoryTelemetry::from_response(resp)));
                pressure
            }
            Err(err) => {
                let mut guard = self
                    .telemetry_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                *guard = None;
                tracing::warn!(
                    holder_socket = %self.socket_path.display(),
                    error = %err,
                    "failed to query cw-metal-holder memory pressure telemetry; failing closed"
                );
                crate::memory_budget::WorkerMemoryPressure::default()
            }
        }
    }

    /// Query per-VM cgroup memory and PSI stats for `cgroup_path` (`.../vm-<id>`)
    /// from `cw-metal-holder`, merging non-memory local stats when readable.
    pub fn read_cgroup_vm_stats(
        &self,
        cgroup_path: &Path,
    ) -> Result<crate::cgroup::CgroupVmStats, WorkerError> {
        let Some(vm_id) = cgroup_path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("vm-"))
        else {
            return crate::cgroup::read_cgroup_v2_stats(cgroup_path);
        };
        let holder_stats = self.holder_vm_memory_stats(vm_id)?;
        if let Ok(mut local) = crate::cgroup::read_cgroup_v2_stats(cgroup_path) {
            local.memory_current_bytes = holder_stats.memory_current_bytes;
            local.memory_pressure = holder_stats.memory_pressure;
            return Ok(local);
        }
        Ok(holder_stats)
    }

    /// Query per-VM cgroup memory and PSI stats for `vm_id` from
    /// `cw-metal-holder`, using the short-TTL cached snapshot so a multi-VM
    /// sweep performs one holder cgroupfs scan instead of `O(N^2)`.
    pub fn holder_vm_memory_stats(
        &self,
        vm_id: &str,
    ) -> Result<crate::cgroup::CgroupVmStats, WorkerError> {
        let cached = self.get_memory_telemetry_cached()?;
        let vm = cached
            .by_vm
            .get(vm_id)
            .and_then(|&idx| cached.response.vms.get(idx))
            .ok_or_else(|| {
                WorkerError::Cgroup(format!(
                    "holder memory telemetry has no vm-{vm_id} cgroup entry"
                ))
            })?;
        let mut stats = crate::cgroup::CgroupVmStats {
            memory_current_bytes: vm.memory_current_bytes,
            ..crate::cgroup::CgroupVmStats::default()
        };
        if let Some(some_bps) = vm.memory_psi_some_avg10_bps {
            stats.memory_pressure.some.avg10 = f64::from(some_bps) / 100.0;
        }
        if let Some(full_bps) = vm.memory_psi_full_avg10_bps {
            stats.memory_pressure.full.avg10 = f64::from(full_bps) / 100.0;
        }
        Ok(stats)
    }

    /// Async wrapper for [`Self::spawn_vm`] running off the Tokio reactor.
    pub async fn spawn_vm_async(
        self: &Arc<Self>,
        req: SpawnVmRequest,
    ) -> Result<SpawnVmResponse, WorkerError> {
        let bridge = Arc::clone(self);
        tokio::task::spawn_blocking(move || bridge.spawn_vm(req))
            .await
            .map_err(|err| WorkerError::Vmm(format!("holder SpawnVm task panicked: {err}")))?
    }

    /// Async wrapper for [`Self::adopt_inventory`] running off the Tokio reactor.
    pub async fn adopt_inventory_async(
        self: &Arc<Self>,
    ) -> Result<AdoptInventoryResponse, WorkerError> {
        let bridge = Arc::clone(self);
        tokio::task::spawn_blocking(move || bridge.adopt_inventory())
            .await
            .map_err(|err| {
                WorkerError::Vmm(format!("holder AdoptInventory task panicked: {err}"))
            })?
    }

    /// Async wrapper for [`Self::reattach_fds`] running off the Tokio reactor.
    pub async fn reattach_fds_async(
        self: &Arc<Self>,
        vm_id: String,
    ) -> Result<ReattachedVmFds, WorkerError> {
        let bridge = Arc::clone(self);
        tokio::task::spawn_blocking(move || bridge.reattach_fds(&vm_id))
            .await
            .map_err(|err| WorkerError::Vmm(format!("holder ReattachFds task panicked: {err}")))?
    }

    /// Async wrapper for [`Self::teardown_vm`] running off the Tokio reactor.
    pub async fn teardown_vm_async(
        self: &Arc<Self>,
        vm_id: String,
        grace_timeout_ms: Option<u64>,
    ) -> Result<Option<TeardownVmResponse>, WorkerError> {
        let bridge = Arc::clone(self);
        tokio::task::spawn_blocking(move || bridge.teardown_vm(&vm_id, grace_timeout_ms))
            .await
            .map_err(|err| WorkerError::Vmm(format!("holder TeardownVm task panicked: {err}")))?
    }

    /// Async wrapper for [`Self::vm_status`] running off the Tokio reactor.
    pub async fn vm_status_async(
        self: &Arc<Self>,
        vm_id: String,
    ) -> Result<VmStatusResponse, WorkerError> {
        let bridge = Arc::clone(self);
        tokio::task::spawn_blocking(move || bridge.vm_status(&vm_id))
            .await
            .map_err(|err| WorkerError::Vmm(format!("holder VmStatus task panicked: {err}")))?
    }

    /// Async wrapper for [`Self::bind_vsock_api`] running off the Tokio reactor.
    pub async fn bind_vsock_api_async(
        self: &Arc<Self>,
        req: BindVsockApiRequest,
    ) -> Result<BindVsockApiResponse, WorkerError> {
        let bridge = Arc::clone(self);
        tokio::task::spawn_blocking(move || bridge.bind_vsock_api(req))
            .await
            .map_err(|err| WorkerError::Vmm(format!("holder BindVsockApi task panicked: {err}")))?
    }

    /// Async wrapper for [`Self::clear_vm_egress_shaping`] running off the
    /// Tokio reactor.
    pub async fn clear_vm_egress_shaping_async(
        self: &Arc<Self>,
        owner_uid: u32,
        ifname: Option<String>,
    ) -> Result<ClearVmEgressShapingResponse, WorkerError> {
        let bridge = Arc::clone(self);
        tokio::task::spawn_blocking(move || bridge.clear_vm_egress_shaping(owner_uid, ifname))
            .await
            .map_err(|err| {
                WorkerError::Vmm(format!("holder ClearVmEgressShaping task panicked: {err}"))
            })?
    }

    /// Async wrapper for [`Self::upgrade_vmm`] running off the Tokio reactor.
    pub async fn upgrade_vmm_async(
        self: &Arc<Self>,
        req: codewire_metal_holder::protocol::UpgradeVmmRequest,
    ) -> Result<codewire_metal_holder::protocol::UpgradeVmmResponse, WorkerError> {
        let bridge = Arc::clone(self);
        tokio::task::spawn_blocking(move || bridge.upgrade_vmm(req))
            .await
            .map_err(|err| WorkerError::Vmm(format!("holder UpgradeVmm task panicked: {err}")))?
    }

    /// Offload a best-effort `TeardownVm` rollback off Tokio worker threads
    /// when invoked from synchronous `Drop` guards. Falls back to synchronous
    /// teardown only when no Tokio runtime is active.
    pub fn teardown_vm_in_background(
        self: &Arc<Self>,
        vm_id: String,
        grace_timeout_ms: Option<u64>,
    ) {
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let bridge = Arc::clone(self);
            rt.spawn_blocking(move || {
                if let Err(err) = bridge.teardown_vm(&vm_id, grace_timeout_ms) {
                    tracing::warn!(
                        vm_id = %vm_id,
                        error = %err,
                        "background holder TeardownVm failed"
                    );
                }
            });
        } else if let Err(err) = self.teardown_vm(&vm_id, grace_timeout_ms) {
            tracing::warn!(
                vm_id = %vm_id,
                error = %err,
                "synchronous holder TeardownVm failed"
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn ensure_connected_locked<'a>(
        &self,
        guard: &'a mut Option<codewire_metal_holder::client::linux::HolderClient>,
    ) -> Result<&'a mut codewire_metal_holder::client::linux::HolderClient, WorkerError> {
        if guard.is_none() {
            let (client, negotiated) =
                connect_and_negotiate_client(&self.socket_path, "reconnect")?;
            {
                let mut negotiated_guard = self
                    .negotiated
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                *negotiated_guard = negotiated.clone();
            }
            tracing::info!(
                holder_socket = %self.socket_path.display(),
                negotiated_protocol_version = negotiated.protocol_version,
                holder_protocol_version = negotiated.holder_protocol_version,
                legacy_v1_holder = negotiated.legacy_v1_holder,
                holder_binary_sha256 = negotiated.holder_binary_sha256.as_deref().unwrap_or("none"),
                capabilities = ?negotiated.capabilities,
                "re-negotiated cw-metal-holder protocol and capabilities on reconnect"
            );
            *guard = Some(client);
        }
        guard
            .as_mut()
            .ok_or_else(|| WorkerError::Vmm("holder client unexpectedly absent".to_owned()))
    }

    #[cfg(target_os = "linux")]
    fn with_client_once<T>(
        &self,
        f: impl FnOnce(
            &mut codewire_metal_holder::client::linux::HolderClient,
        ) -> Result<T, HolderError>,
    ) -> Result<T, WorkerError> {
        let mut guard = self.client.lock().unwrap_or_else(PoisonError::into_inner);
        let client = self.ensure_connected_locked(&mut guard)?;
        match f(client) {
            Ok(val) => Ok(val),
            Err(err) => {
                if is_transport_error(&err) {
                    *guard = None;
                }
                Err(map_holder_error("holder RPC", err))
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn with_client_retry<T>(
        &self,
        mut f: impl FnMut(
            &mut codewire_metal_holder::client::linux::HolderClient,
        ) -> Result<T, HolderError>,
    ) -> Result<T, WorkerError> {
        let mut guard = self.client.lock().unwrap_or_else(PoisonError::into_inner);
        for attempt in 0..2 {
            let client = self.ensure_connected_locked(&mut guard)?;
            match f(client) {
                Ok(val) => return Ok(val),
                Err(err) if attempt == 0 && is_transport_error(&err) => {
                    *guard = None;
                    continue;
                }
                Err(err) => {
                    if is_transport_error(&err) {
                        *guard = None;
                    }
                    return Err(map_holder_error("holder RPC", err));
                }
            }
        }
        Err(WorkerError::Vmm(
            "holder RPC retry loop exhausted".to_owned(),
        ))
    }

    #[cfg(target_os = "linux")]
    fn with_capability_once<T>(
        &self,
        cap: HolderCapability,
        f: impl FnOnce(
            &mut codewire_metal_holder::client::linux::HolderClient,
        ) -> Result<T, HolderError>,
    ) -> Result<T, WorkerError> {
        let mut guard = self.client.lock().unwrap_or_else(PoisonError::into_inner);
        let reconnected = guard.is_none();
        let client = self.ensure_connected_locked(&mut guard)?;
        if reconnected && !self.supports_capability(cap) {
            return Err(WorkerError::Vmm(format!(
                "{}: unsupported by reconnected cw-metal-holder",
                cap.as_str()
            )));
        }
        match f(client) {
            Ok(val) => Ok(val),
            Err(err) => {
                if err.is_unsupported_operation() {
                    tracing::warn!(
                        holder_socket = %self.socket_path.display(),
                        capability = cap.as_str(),
                        error = %err,
                        "connected cw-metal-holder does not support optional capability; disabling for future calls"
                    );
                    self.mark_capability_unsupported(cap);
                }
                if is_transport_error(&err) {
                    *guard = None;
                }
                Err(map_holder_error(cap.as_str(), err))
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn with_capability_retry<T>(
        &self,
        cap: HolderCapability,
        mut f: impl FnMut(
            &mut codewire_metal_holder::client::linux::HolderClient,
        ) -> Result<T, HolderError>,
    ) -> Result<T, WorkerError> {
        let mut guard = self.client.lock().unwrap_or_else(PoisonError::into_inner);
        for attempt in 0..2 {
            let reconnected = guard.is_none();
            let client = self.ensure_connected_locked(&mut guard)?;
            if reconnected && !self.supports_capability(cap) {
                return Err(WorkerError::Vmm(format!(
                    "{}: unsupported by reconnected cw-metal-holder",
                    cap.as_str()
                )));
            }
            match f(client) {
                Ok(val) => return Ok(val),
                Err(err) if attempt == 0 && is_transport_error(&err) => {
                    *guard = None;
                    continue;
                }
                Err(err) => {
                    if err.is_unsupported_operation() {
                        tracing::warn!(
                            holder_socket = %self.socket_path.display(),
                            capability = cap.as_str(),
                            error = %err,
                            "connected cw-metal-holder does not support optional capability; disabling for future calls"
                        );
                        self.mark_capability_unsupported(cap);
                    }
                    if is_transport_error(&err) {
                        *guard = None;
                    }
                    return Err(map_holder_error(cap.as_str(), err));
                }
            }
        }
        Err(WorkerError::Vmm(
            "holder RPC retry loop exhausted".to_owned(),
        ))
    }

    #[cfg(not(target_os = "linux"))]
    fn with_capability_once<T>(
        &self,
        _cap: HolderCapability,
        _f: impl FnOnce(&mut ()) -> Result<T, HolderError>,
    ) -> Result<T, WorkerError> {
        Err(WorkerError::Vmm(
            "cw-metal-holder is only supported on Linux".to_owned(),
        ))
    }

    #[cfg(not(target_os = "linux"))]
    fn with_capability_retry<T>(
        &self,
        _cap: HolderCapability,
        _f: impl FnMut(&mut ()) -> Result<T, HolderError>,
    ) -> Result<T, WorkerError> {
        Err(WorkerError::Vmm(
            "cw-metal-holder is only supported on Linux".to_owned(),
        ))
    }

    #[cfg(not(target_os = "linux"))]
    fn with_client_once<T>(
        &self,
        _f: impl FnOnce(&mut ()) -> Result<T, HolderError>,
    ) -> Result<T, WorkerError> {
        Err(WorkerError::Vmm(
            "cw-metal-holder is only supported on Linux".to_owned(),
        ))
    }

    #[cfg(not(target_os = "linux"))]
    fn with_client_retry<T>(
        &self,
        _f: impl FnMut(&mut ()) -> Result<T, HolderError>,
    ) -> Result<T, WorkerError> {
        Err(WorkerError::Vmm(
            "cw-metal-holder is only supported on Linux".to_owned(),
        ))
    }
}

#[cfg(target_os = "linux")]
fn connect_and_negotiate_client(
    socket_path: &Path,
    action: &str,
) -> Result<
    (
        codewire_metal_holder::client::linux::HolderClient,
        NegotiatedHolderProtocol,
    ),
    WorkerError,
> {
    let mut client = codewire_metal_holder::client::linux::HolderClient::connect(socket_path)
        .map_err(|err| {
            WorkerError::Vmm(format!(
                "{action} cw-metal-holder at {}: {err}",
                socket_path.display()
            ))
        })?;
    let (health, negotiated) = client.negotiate().map_err(|err| {
        WorkerError::Vmm(format!(
            "negotiate cw-metal-holder at {} ({action}): {err}",
            socket_path.display()
        ))
    })?;
    if !health.ready {
        return Err(WorkerError::Vmm(format!(
            "cw-metal-holder at {} reported ready=false ({action})",
            socket_path.display()
        )));
    }
    Ok((client, negotiated))
}

#[cfg(target_os = "linux")]
fn is_transport_error(err: &HolderError) -> bool {
    matches!(err, HolderError::Io(_) | HolderError::Protocol(_))
}

fn map_holder_error(op: &str, err: HolderError) -> WorkerError {
    match err {
        HolderError::Remote {
            code: ErrorCode::InvalidRequest,
            message,
        } => WorkerError::InvalidRequest(format!("{op}: {message}")),
        HolderError::Remote {
            code: ErrorCode::UnsupportedOperation,
            message,
        } => WorkerError::Vmm(format!("{op}: unsupported by holder: {message}")),
        HolderError::Remote {
            code: ErrorCode::AlreadyExists,
            message,
        } => WorkerError::AlreadyExists(message),
        HolderError::Remote {
            code: ErrorCode::NotFound,
            message,
        } => WorkerError::NotFound(message),
        HolderError::Remote {
            code: ErrorCode::Busy,
            message,
        } => WorkerError::CapacityExhausted(format!("{op}: {message}")),
        HolderError::Remote {
            code: ErrorCode::CgroupFailed,
            message,
        } => WorkerError::Cgroup(format!("{op}: {message}")),
        other => WorkerError::Vmm(format!("{op}: {other}")),
    }
}

/// [`VmmBackend`] implementation that delegates Cloud Hypervisor process
/// spawning and teardown to `cw-metal-holder` over `holder.sock` while
/// speaking directly to each VM's `ch.sock` for runtime control RPCs.
pub struct HolderVmmBackend {
    holder: Arc<HolderBridge>,
    cloud_hypervisor_binary: PathBuf,
    io_limits: DiskIoLimits,
    runtime_artifact_sha256: Option<String>,
    require_existing_artifacts: bool,
    spawned: Mutex<HashMap<String, HolderVmMetadata>>,
    adopted_vsock_sockets: Mutex<HashMap<String, (PathBuf, u32)>>,
    #[cfg(target_os = "linux")]
    log_drains: Mutex<HashMap<String, crate::vm_logs::AdoptedLogDrains>>,
}

impl HolderVmmBackend {
    pub fn new(holder: Arc<HolderBridge>, cloud_hypervisor_binary: PathBuf) -> Self {
        Self {
            holder,
            cloud_hypervisor_binary,
            io_limits: DiskIoLimits::default(),
            runtime_artifact_sha256: None,
            require_existing_artifacts: true,
            spawned: Mutex::new(HashMap::new()),
            adopted_vsock_sockets: Mutex::new(HashMap::new()),
            #[cfg(target_os = "linux")]
            log_drains: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_disk_io_limits(mut self, limits: DiskIoLimits) -> Self {
        self.io_limits = limits;
        self
    }

    pub fn with_runtime_artifact_sha256(mut self, sha256: Option<String>) -> Self {
        self.runtime_artifact_sha256 = sha256;
        self
    }

    pub fn with_require_existing_artifacts(mut self, require: bool) -> Self {
        self.require_existing_artifacts = require;
        self
    }

    /// Look up holder metadata recorded when `vm_id` was spawned via this backend.
    pub fn metadata_for(&self, vm_id: &str) -> Option<HolderVmMetadata> {
        self.spawned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .cloned()
    }

    /// Record holder metadata for an adopted VM so subsequent manifest flushes
    /// preserve `holder_vm_token` and process identity.
    pub fn record_adopted_metadata(&self, vm_id: String, metadata: HolderVmMetadata) {
        self.spawned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id, metadata);
    }
}

#[async_trait]
impl VmmBackend for HolderVmmBackend {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        let ch_args = CloudHypervisorArgs::build_with_io_limits(
            &self.cloud_hypervisor_binary,
            spec,
            self.io_limits.tier_scaled(spec.resources),
        )?;
        let cgroup_limits = CgroupLimits {
            cpu_quota_us: u64::from(spec.resources.vcpus).saturating_mul(DEFAULT_CPU_PERIOD_US),
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            memory_max_bytes: cgroup_memory_max_bytes(spec.resources.memory_mib),
            memory_high_bytes: Some(crate::cgroup::cgroup_memory_high_bytes(
                spec.resources.memory_mib,
            )),
            pids_max: DEFAULT_VMM_PIDS_MAX,
            io_weight: None,
        };
        let vsock_api_socket_path = if spec.confidential.is_some() {
            None
        } else {
            Some(host_api_proxy_socket_path(
                &spec.vm_state_dir.join("vsock.sock"),
            ))
        };
        let req = SpawnVmRequest {
            vm_id: spec.vm_id.clone(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: ch_args.binary,
                args: ch_args.args,
                env: Vec::new(),
                working_dir: spec.vm_state_dir.clone(),
                uid: Some(spec.uid_slot.uid),
                gid: Some(spec.uid_slot.gid),
            },
            launcher: None,
            cgroup_limits: Some(cgroup_limits),
            direct_udp_port: None,
            vsock_api_socket_path,
            capture_stdio: true,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: self.runtime_artifact_sha256.clone(),
            image_disk_build_id: None,
        };

        let resp = self.holder.spawn_vm_async(req).await?;
        struct HolderSpawnGuard {
            holder: Arc<HolderBridge>,
            vm_id: String,
            armed: bool,
        }
        impl Drop for HolderSpawnGuard {
            fn drop(&mut self) {
                if self.armed {
                    self.holder
                        .teardown_vm_in_background(self.vm_id.clone(), Some(0));
                }
            }
        }
        let mut spawn_guard = HolderSpawnGuard {
            holder: Arc::clone(&self.holder),
            vm_id: spec.vm_id.clone(),
            armed: true,
        };
        let metadata = HolderVmMetadata {
            holder_vm_id: None,
            holder_vm_token: resp.holder_vm_token,
            supervisor_pid: resp.supervisor_pid,
            supervisor_start_ticks: resp.supervisor_start_ticks,
            launcher_pid: resp.launcher_pid,
            launcher_start_ticks: resp.launcher_start_ticks,
            cgroup_path: resp.cgroup_path,
        };
        self.spawned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(spec.vm_id.clone(), metadata);

        // Immediately drain holder-captured stdout/stderr pipes asynchronously
        // so VMMs writing >64 KiB never block on full kernel pipe buffers.
        #[cfg(target_os = "linux")]
        if let Ok(reattached) = self.holder.reattach_fds_async(spec.vm_id.clone()).await
            && let Some(drains) = crate::vm_logs::AdoptedLogDrains::from_reattached(
                reattached.supervisor_stdout,
                reattached.supervisor_stderr,
                Arc::new(crate::vm_logs::VmLogBuffer::new()),
            )
        {
            self.log_drains
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(spec.vm_id.clone(), drains);
        }

        spawn_guard.armed = false;
        Ok(VmmHandle {
            pid: resp.supervisor_pid,
            api_socket: ch_args.api_socket,
        })
    }

    async fn pause(&self, _vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        ch_api::vm_pause(&handle.api_socket).await
    }

    async fn resume(&self, _vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        ch_api::vm_resume(&handle.api_socket).await
    }

    async fn snapshot(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        destination_dir: &Path,
    ) -> Result<(), WorkerError> {
        ch_api::vm_snapshot(&handle.api_socket, destination_dir, DEFAULT_CH_API_TIMEOUT).await
    }

    async fn receive_migration(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        receiver_url: &MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        ch_api::vm_receive_migration(
            &handle.api_socket,
            receiver_url,
            DEFAULT_CH_MIGRATION_TIMEOUT,
        )
        .await
    }

    async fn send_migration(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        destination_url: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        let start = std::time::Instant::now();
        ch_api::vm_send_migration(
            &handle.api_socket,
            destination_url,
            false,
            DEFAULT_CH_MIGRATION_TIMEOUT,
        )
        .await?;
        Ok(MigrationTransferStats {
            bytes_transferred: 0,
            transfer_duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            sparse_pagemap_enabled: true,
        })
    }

    async fn stop(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        if handle.api_socket.exists() {
            // Best-effort graceful Cloud Hypervisor shutdown before holder teardown.
            let _ = ch_api::vm_shutdown(&handle.api_socket).await;
            let _ = ch_api::vmm_shutdown(&handle.api_socket).await;
        }
        let holder_id = self
            .metadata_for(vm_id)
            .map(|m| m.effective_holder_vm_id(vm_id).to_owned())
            .unwrap_or_else(|| vm_id.to_owned());
        self.holder
            .teardown_vm_async(holder_id, Some(DEFAULT_HOLDER_TEARDOWN_GRACE_MS))
            .await?;
        self.spawned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        self.adopted_vsock_sockets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        #[cfg(target_os = "linux")]
        self.log_drains
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        Ok(())
    }

    async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.stop(vm_id, handle).await
    }

    async fn counters(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
    ) -> Result<ch_api::VmCounters, WorkerError> {
        ch_api::vm_counters(&handle.api_socket).await
    }

    fn is_vmm_exited(&self, vm_id: &str, _handle: &VmmHandle) -> bool {
        #[cfg(target_os = "linux")]
        {
            let holder_id = self
                .metadata_for(vm_id)
                .map(|m| m.effective_holder_vm_id(vm_id).to_owned())
                .unwrap_or_else(|| vm_id.to_owned());
            match self.holder.vm_status(&holder_id) {
                Ok(status) => !status.alive,
                Err(err) => {
                    tracing::warn!(
                        vm_id,
                        holder_vm_id = %holder_id,
                        error = %err,
                        "holder VmStatus failed during is_vmm_exited; assuming VM still live"
                    );
                    false
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = vm_id;
            false
        }
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        Ok(true)
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        self.require_existing_artifacts
    }

    fn holder_vm_metadata(&self, vm_id: &str) -> Option<HolderVmMetadata> {
        self.metadata_for(vm_id)
    }

    fn register_adopted_vm(&self, vm_id: &str, adopted: crate::vmm::AdoptedVmmRegistration) {
        self.record_adopted_metadata(vm_id.to_owned(), adopted.metadata);
        self.adopted_vsock_sockets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), (adopted.vsock_socket, adopted.owner_uid));
    }

    fn vsock_socket(&self, vm_id: &str) -> Option<(PathBuf, PathBuf, u32)> {
        self.adopted_vsock_sockets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map(|(sock, uid)| {
                let root = sock
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| sock.clone());
                (root, sock.clone(), *uid)
            })
    }
}
