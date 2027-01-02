//! Sharded high-concurrency VM lifecycle manager for `cw-metal-worker` (#8109).
//!
//! Designed for `>500 creates/sec` and `1,000+ VMs/node` with zero Kubernetes
//! control-plane calls on the create/fork hot path.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::hash::{Hash as _, Hasher as _};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use prometheus::{Encoder as _, IntCounterVec, Opts, Registry, TextEncoder};
use time::OffsetDateTime;

use crate::admission::{VmAdmissionGate, VmAdmissionPolicy, VmAdmissionRequest};
use crate::cgroup::{CgroupHandle, CgroupManager};
use crate::confidential::{
    ConfidentialLaunchSpec, ConfidentialVmmSpec, stage_init_data_disk, validate_sev_snp_resources,
};
use crate::cpu_budget::{CpuOvercommitRatio, CpuVcpuAccounting};
use crate::credentials::{ScopedVmCredentials, chown_if_root};
use crate::epoch_watermark::{
    DEFAULT_EPOCH_WATERMARK_TTL_SECS, DEFAULT_MAX_EPOCH_WATERMARKS, EpochWatermarkMap,
};
use crate::error::WorkerError;
use crate::memory_budget::{
    DEFAULT_WORKER_MEMORY_HEADROOM_MIB, MemoryOvercommitRatio, PER_VM_MEMORY_OVERHEAD_MIB,
    WorkerMemoryBudget, effective_total_memory_mib, proportional_vmm_overhead_mib,
    vm_proportional_memory_footprint_mib,
};
use crate::memory_budget_metrics::MemoryBudgetMetrics;
use crate::migration::{
    EpochVerifier, INITIAL_MIGRATION_EPOCH, OverlayRoutesResponse, RemoveOverlayRouteRequest,
    SyncOverlayRouteRequest,
};
use crate::migration_tunnel::TargetReceiveTask;
use crate::net_egress::{NetworkEgressConfig, NetworkEgressLimits, NetworkEgressShaper};
use crate::netns::{GUEST_DAEMON_PORT, GUEST_SSH_PORT, NetnsHandle, NetnsManager};
use crate::nvme_cache::NvmeChunkCache;
use crate::nvme_evictor::{NvmeEvictorMetrics, NvmePressureEvictor};
use crate::overlay::{
    InMemoryOverlayDataplane, OverlayDataplane, OverlayRouteEntry, derive_tenant_vni,
};
use crate::tap_ebpf::{TapIsolationConfig, TapIsolationEnforcer};
use crate::telemetry::{HostTelemetryMetrics, VmTelemetrySnapshot};
use crate::types::{
    AttestRequest, AttestResponse, AttestTokenKind, CreateVmRequest, LaunchMode, NodeCapacity,
    SnapshotVmRequest, SnapshotVmResponse, VmPhase, VmRecord, validate_vm_id,
};
use crate::uffd::InMemoryChunkStore;
use crate::uffd_bridge::UffdFallbackPolicy;
use crate::uffd_peer::ActiveUffdSession;
use crate::uffd_scheduler::DownloadScheduler;
use crate::uffd_snapshot::{
    MEMORY_RANGES_FILENAME, SparseSnapshotStore, index_sparse_memory_file_with_hot_chunks,
    write_sealed_manifest,
};
use crate::uid_pool::{UidPool, UidSlot};
use crate::vmm::{DiskIoLimits, VmmBackend, VmmHandle, VmmLaunchSpec};

/// Inputs for activating a VM's host-terminated direct-UDP tailnet.
pub(crate) struct DirectUdpActivation<'a> {
    pub vm_id: &'a str,
    pub pod_uid: &'a str,
    pub vm_state_dir: &'a Path,
    pub uid: u32,
    pub credentials: &'a ScopedVmCredentials,
    pub is_confidential: bool,
}

/// Confined host-side hybrid-vsock connection target for a running VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmVsockTarget {
    pub root_dir: PathBuf,
    pub socket_path: PathBuf,
    pub expected_uid: u32,
}

const NUM_SHARDS: usize = 64;

/// Bounded wall-clock budget for best-effort guest `syncfs` + `FITRIM` before
/// sparse snapshot capture or direct suspend (#9045).
pub(crate) const GUEST_PRE_CAPTURE_TRIM_BUDGET: std::time::Duration =
    std::time::Duration::from_millis(500);

/// Prometheus counter name tracking every VM create where inline workspace
/// binding fell back to the legacy `BindWorkspace` RPC.
pub const INLINE_BINDING_FALLBACKS_METRIC: &str = "metal_worker_inline_binding_fallbacks_total";

/// Closed set of bounded-cardinality fallback reasons for
/// [`INLINE_BINDING_FALLBACKS_METRIC`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InlineBindingFallbackReason {
    NoEpochVerifier,
    TokenIdentityMismatch,
    SignatureVerificationFailed,
    GuestCapabilityUnsupported,
    ColdBoot,
    GuestAckFalse,
}

impl InlineBindingFallbackReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoEpochVerifier => "no_epoch_verifier",
            Self::TokenIdentityMismatch => "token_identity_mismatch",
            Self::SignatureVerificationFailed => "signature_verification_failed",
            Self::GuestCapabilityUnsupported => "guest_capability_unsupported",
            Self::ColdBoot => "cold_boot",
            Self::GuestAckFalse => "guest_ack_false",
        }
    }
}

/// Prometheus metrics registry for `cw-metal-worker` inline workspace binding
/// fallback telemetry.
#[derive(Debug)]
pub struct InlineBindingMetrics {
    registry: Registry,
    fallbacks_total: IntCounterVec,
}

impl InlineBindingMetrics {
    pub fn new() -> Result<Self, WorkerError> {
        let registry = Registry::new();
        let fallbacks_total = IntCounterVec::new(
            Opts::new(
                INLINE_BINDING_FALLBACKS_METRIC,
                "Total VM creates where inline workspace binding fell back to BindWorkspace.",
            ),
            &["reason"],
        )
        .map_err(|err| WorkerError::Vmm(format!("create inline-binding metric: {err}")))?;
        registry
            .register(Box::new(fallbacks_total.clone()))
            .map_err(|err| WorkerError::Vmm(format!("register inline-binding metric: {err}")))?;
        Ok(Self {
            registry,
            fallbacks_total,
        })
    }

    pub fn record_fallback(&self, reason: InlineBindingFallbackReason) {
        self.fallbacks_total
            .with_label_values(&[reason.as_str()])
            .inc();
    }

    pub fn fallback_count(&self, reason: InlineBindingFallbackReason) -> u64 {
        self.fallbacks_total
            .with_label_values(&[reason.as_str()])
            .get()
    }

    pub fn render_prometheus(&self) -> Result<String, WorkerError> {
        let encoder = TextEncoder::new();
        let mut buf = Vec::new();
        encoder
            .encode(&self.registry.gather(), &mut buf)
            .map_err(|err| WorkerError::Vmm(format!("encode inline-binding metrics: {err}")))?;
        String::from_utf8(buf)
            .map_err(|err| WorkerError::Vmm(format!("utf8 encode inline-binding metrics: {err}")))
    }
}

/// Static configuration for a `cw-metal-worker` node.
#[derive(Clone, Debug)]
pub struct WorkerConfig {
    pub node_name: String,
    pub state_root: PathBuf,
    pub kernel_path: PathBuf,
    pub snapshot_root: PathBuf,
    pub total_vcpus: u32,
    pub total_memory_mib: u32,
    pub max_vms: u32,
    pub uid_base: u32,
}

pub(crate) struct StagedMigration {
    pub(crate) migration_id: String,
    pub(crate) source_node: String,
    pub(crate) source_epoch: u64,
    pub(crate) target_epoch: u64,
    pub(crate) tenant_vni: u32,
    pub(crate) virtual_ip: Ipv4Addr,
    pub(crate) receive_task: Option<TargetReceiveTask>,
    pub(crate) disk_receive_task: Option<crate::migration_disk::TargetDiskReceiveTask>,
}

enum StopVmAcquisition {
    AlreadyStopped(VmRecord),
    AlreadyStopping(VmRecord),
    Acquired {
        record: VmRecord,
        handle: Option<VmmHandle>,
    },
}

struct StartVmJob {
    record: VmRecord,
    launch_spec: VmmLaunchSpec,
    organization_id: String,
    reserved_resources: crate::types::VmResources,
    reserved_is_reserved_cpu: bool,
    previous_incarnation_uid: Option<String>,
    previous_pod_uid: String,
}

enum StartVmAcquisition {
    AlreadyRunning(VmRecord),
    AlreadyStarting(VmRecord),
    Acquired(Box<StartVmJob>),
}

pub(crate) struct ManagedVm {
    pub(crate) record: VmRecord,
    pub(crate) uid_slot: UidSlot,
    pub(crate) cgroup: CgroupHandle,
    pub(crate) baseline_cpu_quota_us: u64,
    pub(crate) throttled_cpu_percent: Option<u8>,
    pub(crate) quarantined: bool,
    pub(crate) netns: Option<NetnsHandle>,
    pub(crate) vmm: Option<VmmHandle>,
    pub(crate) credentials: ScopedVmCredentials,
    pub(crate) vm_state_dir: PathBuf,
    pub(crate) launch_mode: LaunchMode,
    pub(crate) pending_migration: Option<StagedMigration>,
    pub(crate) uffd_session: Option<Arc<ActiveUffdSession>>,
    pub(crate) restore_generation: Option<u64>,
    pub(crate) stopping: bool,
    pub(crate) replacing: bool,
    pub(crate) dedicated_cpu: bool,
    pub(crate) confidential: Option<ConfidentialVmmSpec>,
    pub(crate) direct_sleep: crate::manager_sleep::DirectSleepTracker,
    /// Active host-side `<vsock_socket>_7785` Sandbox API proxy task (#8587).
    pub(crate) api_proxy: Option<crate::api_proxy::MetalApiProxyHandle>,
    /// Active per-VM direct-UDP socket lease and optional host-terminated
    /// tailnet peer (#8109). Always `None` for confidential SEV-SNP VMs.
    pub(crate) direct_udp: Option<crate::direct_udp::MetalDirectUdpHandle>,
    /// Last applied `virtio-balloon` target size (MiB) from the closed-loop
    /// memory reclaimer (#9046). Always `0` for confidential SEV-SNP VMs.
    pub(crate) balloon_target_mib: u32,
    /// Monotonic timestamp of the most recent periodic idle guest `fstrim`
    /// attempt on this VM (#9109).
    pub(crate) last_fstrim_at: Option<std::time::Instant>,
    /// Previous `(timestamp, block_write_bytes)` virtio-blk counter sample
    /// used to skip active-I/O VMs during periodic idle `fstrim` (#9109).
    pub(crate) last_fstrim_io_sample: Option<(std::time::Instant, u64)>,
    /// Underlying `vm_id` registered in `cw-metal-holder` when it differs from
    /// `record.vm_id` (e.g. a claimed warm standby spawned under `standby-<uuid>`).
    pub(crate) holder_vm_id: Option<String>,
    /// Opaque token assigned by `cw-metal-holder` when this VM is holder-owned.
    pub(crate) holder_vm_token: Option<String>,
    /// Supervisor PID reported by `cw-metal-holder` or `VmmBackend`.
    pub(crate) supervisor_pid: Option<u32>,
    /// Supervisor `/proc/<pid>/stat` start ticks reported by `cw-metal-holder`.
    pub(crate) supervisor_start_ticks: Option<u64>,
    /// Launcher PID reported by `cw-metal-holder` when present.
    pub(crate) launcher_pid: Option<u32>,
    /// Launcher `/proc/<pid>/stat` start ticks reported by `cw-metal-holder`.
    pub(crate) launcher_start_ticks: Option<u64>,
    /// `/proc/<pid>/stat` field 22 start ticks for Cloud Hypervisor recorded at
    /// launch/adoption to defeat PID reuse across `cw-metal-worker` restarts.
    pub(crate) ch_start_ticks: Option<u64>,
    /// Per-VM runtime directory basename under `<state_root>/r/` (e.g.
    /// `w<12-hex>` or `<slot>-<8-hex>`), preserved across worker restarts so
    /// adoption re-registers `engine_root` for clean teardown and scrub
    /// exclusion.
    pub(crate) runtime_dir_name: Option<String>,
    /// Monotonic generation token from [`NetworkEgressShaper`] fencing
    /// deferred/async TC egress detaches for this VM instance.
    pub(crate) net_egress_generation: Option<u64>,
    /// Active background tasks draining live supervisor log pipe FDs
    /// re-attached via `ReattachFds` (`SCM_RIGHTS`) so >64 KiB output never
    /// blocks the VMM on a full kernel pipe buffer.
    #[cfg(target_os = "linux")]
    pub(crate) adopted_log_fds: Option<crate::vm_logs::AdoptedLogDrains>,
}

impl ManagedVm {
    pub(crate) fn effective_holder_vm_id(&self) -> &str {
        self.holder_vm_id.as_deref().unwrap_or(&self.record.vm_id)
    }
}

pub(crate) struct LaunchingVm {
    pub(crate) record: VmRecord,
    pub(crate) credentials: ScopedVmCredentials,
}

pub(crate) enum ShardSlot {
    /// Reserved before provisioning touches disk, cgroups, or netns so a
    /// racing duplicate create is rejected immediately without clobbering
    /// live VM resources.
    Provisioning,
    /// Admitted and booting inside `vmm.launch()`. Exposing the record and
    /// hashed credentials here allows the guest daemon's initial
    /// `BindWorkspace` and `EgressService::Admit` calls to attest on attempt #1
    /// instead of hitting `401 unauthenticated` retries while `vmm.launch()`
    /// awaits terminal stage readiness.
    Launching(Box<LaunchingVm>),
    Ready(Box<ManagedVm>),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct WarmStandbyCreditKey {
    pub(crate) vcpus: u32,
    pub(crate) memory_mib: u32,
    pub(crate) disk_gib: u32,
    pub(crate) image_ref: Option<String>,
    pub(crate) nested_kvm: bool,
}

/// RAII rollback guard for `MetalVmManager::create_vm` / `provision_vm`.
///
/// Guarantees that every resource reserved during provisioning (shard slot,
/// capacity counters, UID slot, state directory, credentials, cgroup, netns,
/// UFFD session, eBPF TAP attachment) is deterministically released on BOTH
/// explicit `Err(...)` returns AND async future cancellation (e.g., when an
/// HTTP client disconnects or times out mid-`vmm.launch().await`).
pub(crate) struct ProvisioningGuard<M: std::borrow::Borrow<MetalVmManager>> {
    pub(crate) manager: M,
    pub(crate) vm_id: String,
    pub(crate) slot_reserved: bool,
    pub(crate) capacity_reserved: Option<(crate::types::VmResources, bool)>,
    pub(crate) warm_standby_credit: Option<(WarmStandbyCreditKey, u32)>,
    pub(crate) uid_slot: Option<UidSlot>,
    pub(crate) vm_state_dir: Option<PathBuf>,
    pub(crate) credentials: Option<ScopedVmCredentials>,
    pub(crate) cgroup: Option<CgroupHandle>,
    pub(crate) netns: Option<NetnsHandle>,
    pub(crate) uffd_session: Option<Arc<ActiveUffdSession>>,
    pub(crate) tap_attached: bool,
    pub(crate) net_egress_generation: Option<u64>,
    pub(crate) dm_thin_vm_id: Option<String>,
    pub(crate) volumes_attached: bool,
    pub(crate) launched_vmm: Option<VmmHandle>,
    pub(crate) holder_vm_id: Option<String>,
    pub(crate) defused: bool,
    pub(crate) isolation_finalized: bool,
}

impl<M: std::borrow::Borrow<MetalVmManager>> ProvisioningGuard<M> {
    pub(crate) fn new(manager: M, vm_id: String) -> Self {
        Self {
            manager,
            vm_id,
            slot_reserved: true,
            capacity_reserved: None,
            warm_standby_credit: None,
            uid_slot: None,
            vm_state_dir: None,
            credentials: None,
            cgroup: None,
            netns: None,
            uffd_session: None,
            tap_attached: false,
            net_egress_generation: None,
            dm_thin_vm_id: None,
            volumes_attached: false,
            launched_vmm: None,
            holder_vm_id: None,
            defused: false,
            isolation_finalized: false,
        }
    }

    /// Synchronously tears down a launched VMM and its holder/cgroup state on
    /// an explicit post-launch `Err` return before dropping the guard, so
    /// callers immediately observe completed rollback (shard slot removed,
    /// `VolumeStore` lock and UID slot released or quarantined) when
    /// `create_vm` returns `Err`.
    ///
    /// Cancel-safe: fields on `self` are only cleared after every `.await`
    /// completes, so async cancellation mid-rollback still falls through to
    /// `ProvisioningGuard::drop`'s deferred fenced teardown.
    pub(crate) async fn rollback_launched_vmm(&mut self) {
        let Some(vmm_handle) = self.launched_vmm.clone() else {
            return;
        };
        let (holder, vmm, cgroups, holder_teardown_id) = {
            let manager = self.manager.borrow();
            let holder_teardown_id = self
                .holder_vm_id
                .clone()
                .or_else(|| {
                    manager
                        .vmm
                        .holder_vm_metadata(&self.vm_id)
                        .and_then(|m| m.holder_vm_id)
                })
                .unwrap_or_else(|| self.vm_id.clone());
            (
                manager.holder.as_ref().map(Arc::clone),
                Arc::clone(&manager.vmm),
                Arc::clone(&manager.cgroups),
                holder_teardown_id,
            )
        };
        let holder_teardown_ok = if let Some(holder) = holder {
            match holder
                .teardown_vm_async(holder_teardown_id.clone(), Some(0))
                .await
            {
                Ok(_) => true,
                Err(err) => {
                    tracing::error!(
                        vm_id = %self.vm_id,
                        holder_vm_id = %holder_teardown_id,
                        error = %err,
                        "holder TeardownVm failed during post-launch rollback; quarantining UID slot and retaining volume lock"
                    );
                    false
                }
            }
        } else {
            true
        };
        let vmm_destroy_ok = match vmm.destroy(&self.vm_id, &vmm_handle).await {
            Ok(()) => true,
            Err(err) => {
                tracing::error!(
                    vm_id = %self.vm_id,
                    error = %err,
                    "vmm.destroy failed during post-launch rollback; quarantining UID slot and retaining volume lock"
                );
                false
            }
        };
        let cgroup_destroyed = if let Some(cgroup) = self.cgroup.clone() {
            let cg_path = cgroup.path.clone();
            let vm_id_bg = self.vm_id.clone();
            tokio::task::spawn_blocking(move || match cgroups.destroy(&cgroup) {
                Ok(()) => true,
                Err(err) => {
                    tracing::error!(
                        vm_id = %vm_id_bg,
                        cgroup = %cg_path.display(),
                        error = %err,
                        "cgroup teardown failed during post-launch rollback; quarantining UID slot and retaining volume lock"
                    );
                    false
                }
            })
            .await
            .unwrap_or(false)
        } else {
            true
        };
        self.launched_vmm = None;
        self.holder_vm_id = None;
        self.cgroup = None;
        let vmm_confirmed = holder_teardown_ok && vmm_destroy_ok;
        let teardown_clean = vmm_confirmed && cgroup_destroyed;
        let manager = self.manager.borrow();
        if let Some(egress_gen) = self.net_egress_generation.take() {
            if vmm_confirmed {
                manager
                    .net_egress
                    .detach_vm_generation(&self.vm_id, egress_gen);
            } else {
                manager
                    .net_egress
                    .begin_vm_teardown(&self.vm_id, egress_gen);
            }
        }
        let volumes =
            std::mem::take(&mut self.volumes_attached).then_some(manager.volumes.as_ref());
        let uid_slot = self.uid_slot.take();
        finalize_rollback_isolation_resources(
            &self.vm_id,
            teardown_clean,
            volumes,
            manager.vmm.as_ref(),
            &manager.uid_pool,
            uid_slot,
        );
        self.isolation_finalized = true;
    }

    pub(crate) fn defuse(mut self) {
        self.defused = true;
        if let Some((key, credit_mib)) = self.warm_standby_credit.take() {
            self.manager
                .borrow()
                .release_warm_standby_credit(&key, credit_mib);
        }
        self.slot_reserved = false;
        self.capacity_reserved = None;
        self.uid_slot = None;
        self.vm_state_dir = None;
        self.credentials = None;
        self.cgroup = None;
        self.netns = None;
        self.uffd_session = None;
        self.tap_attached = false;
        self.net_egress_generation = None;
        self.dm_thin_vm_id = None;
        self.volumes_attached = false;
        self.launched_vmm = None;
        self.holder_vm_id = None;
    }
}

/// Upper bound for awaiting background aborted-launch VMM teardown confirmation
/// in `ProvisioningGuard::drop`. Exceeds `HolderClient`'s 10 s RPC timeout for
/// `grace_timeout_ms = Some(0)` while ensuring a wedged task fails closed
/// (quarantining the UID slot and retaining the volume lock).
const ABORTED_LAUNCH_TEARDOWN_WAIT_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(30);

async fn await_aborted_launch_teardowns(
    vm_id: &str,
    aborted_teardowns: Vec<tokio::sync::oneshot::Receiver<crate::vmm::AbortedLaunchTeardownResult>>,
    timeout: std::time::Duration,
) -> bool {
    let mut all_confirmed = true;
    for rx in aborted_teardowns {
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(err))) => {
                all_confirmed = false;
                tracing::error!(
                    vm_id,
                    error = %err,
                    "aborted launch VMM teardown failed; quarantining UID slot and retaining volume lock"
                );
            }
            Ok(Err(_)) => {
                all_confirmed = false;
                tracing::error!(
                    vm_id,
                    "aborted launch VMM teardown channel closed without confirmation; quarantining UID slot and retaining volume lock"
                );
            }
            Err(_) => {
                all_confirmed = false;
                tracing::error!(
                    vm_id,
                    timeout_secs = timeout.as_secs(),
                    "timed out waiting for aborted launch VMM teardown confirmation; quarantining UID slot and retaining volume lock"
                );
            }
        }
    }
    all_confirmed
}

fn drain_aborted_launch_teardowns_sync(
    vm_id: &str,
    aborted_teardowns: Vec<tokio::sync::oneshot::Receiver<crate::vmm::AbortedLaunchTeardownResult>>,
) -> bool {
    let mut all_confirmed = true;
    for mut rx in aborted_teardowns {
        match rx.try_recv() {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                all_confirmed = false;
                tracing::error!(
                    vm_id,
                    error = %err,
                    "synchronous aborted launch VMM teardown failed; quarantining UID slot and retaining volume lock"
                );
            }
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                all_confirmed = false;
                tracing::error!(
                    vm_id,
                    "aborted launch VMM teardown did not complete without a Tokio runtime; quarantining UID slot and retaining volume lock"
                );
            }
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                all_confirmed = false;
                tracing::error!(
                    vm_id,
                    "synchronous aborted launch VMM teardown channel closed without confirmation; quarantining UID slot and retaining volume lock"
                );
            }
        }
    }
    all_confirmed
}

fn finalize_rollback_isolation_resources(
    vm_id: &str,
    teardown_clean: bool,
    volumes: Option<&crate::volumes::VolumeStore>,
    vmm: &dyn VmmBackend,
    uid_pool: &UidPool,
    uid_slot: Option<UidSlot>,
) {
    if let Some(volumes) = volumes {
        if teardown_clean {
            volumes.detach_all_for_vm(vm_id);
        } else {
            tracing::error!(
                vm_id,
                "retaining VolumeStore lock after unconfirmed VMM teardown so another VM cannot attach a volume still held by a live VMM"
            );
        }
    }
    vmm.on_vm_cgroup_destroyed(vm_id, teardown_clean);
    if let Some(uid_slot) = uid_slot {
        if teardown_clean {
            uid_pool.release(uid_slot);
        } else {
            uid_pool.quarantine(uid_slot);
        }
    }
}

impl<M: std::borrow::Borrow<MetalVmManager>> Drop for ProvisioningGuard<M> {
    fn drop(&mut self) {
        // A defused guard committed the VM into `ManagedVm`; running rollback
        // hooks (especially `on_vm_cgroup_destroyed`) here would wipe the live
        // VM's `engine_roots` and release its standby UID slot.
        if self.defused {
            return;
        }
        let manager = self.manager.borrow();
        let mut deferred_teardown = false;
        let mut sync_vmm_teardown_confirmed = true;
        if let Some(vmm_handle) = self.launched_vmm.take() {
            let holder_teardown_id = self
                .holder_vm_id
                .take()
                .or_else(|| {
                    manager
                        .vmm
                        .holder_vm_metadata(&self.vm_id)
                        .and_then(|m| m.holder_vm_id)
                })
                .unwrap_or_else(|| self.vm_id.clone());
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                deferred_teardown = true;
                let holder = manager.holder.as_ref().map(Arc::clone);
                let vmm = Arc::clone(&manager.vmm);
                let volumes = std::mem::take(&mut self.volumes_attached)
                    .then(|| Arc::clone(&manager.volumes));
                let net_egress = Arc::clone(&manager.net_egress);
                let net_egress_gen = self.net_egress_generation.take();
                if let Some(egress_gen) = net_egress_gen {
                    net_egress.begin_vm_teardown(&self.vm_id, egress_gen);
                }
                let cgroups = Arc::clone(&manager.cgroups);
                let uid_pool = Arc::clone(&manager.uid_pool);
                let cgroup = self.cgroup.take();
                let uid_slot = self.uid_slot.take();
                let vm_id = self.vm_id.clone();
                let deferred_slot = std::mem::take(&mut self.slot_reserved).then(|| {
                    (
                        Arc::clone(manager.shard_for(&self.vm_id)),
                        Arc::clone(&manager.control_manifests),
                    )
                });
                rt.spawn(async move {
                    let holder_teardown_ok = if let Some(holder) = holder {
                        match holder
                            .teardown_vm_async(holder_teardown_id.clone(), Some(0))
                            .await
                        {
                            Ok(_) => true,
                            Err(err) => {
                                tracing::error!(
                                    vm_id = %vm_id,
                                    holder_vm_id = %holder_teardown_id,
                                    error = %err,
                                    "holder TeardownVm failed during provisioning rollback; quarantining UID slot and retaining volume lock"
                                );
                                false
                            }
                        }
                    } else {
                        true
                    };
                    let vmm_destroy_ok = match vmm.destroy(&vm_id, &vmm_handle).await {
                        Ok(()) => true,
                        Err(err) => {
                            tracing::error!(
                                vm_id = %vm_id,
                                error = %err,
                                "vmm.destroy failed during provisioning rollback; quarantining UID slot and retaining volume lock"
                            );
                            false
                        }
                    };
                    let cgroup_destroyed = if let Some(cgroup) = cgroup {
                        let cgroups_bg = Arc::clone(&cgroups);
                        let cg_path = cgroup.path.clone();
                        let vm_id_bg = vm_id.clone();
                        tokio::task::spawn_blocking(move || match cgroups_bg.destroy(&cgroup) {
                            Ok(()) => true,
                            Err(err) => {
                                tracing::error!(
                                    vm_id = %vm_id_bg,
                                    cgroup = %cg_path.display(),
                                    error = %err,
                                    "cgroup teardown failed during provisioning rollback; quarantining UID slot"
                                );
                                false
                            }
                        })
                        .await
                        .unwrap_or(false)
                    } else {
                        true
                    };
                    let vmm_confirmed = holder_teardown_ok && vmm_destroy_ok;
                    if vmm_confirmed && let Some(egress_gen) = net_egress_gen {
                        net_egress.detach_vm_generation(&vm_id, egress_gen);
                    }
                    let teardown_clean = vmm_confirmed && cgroup_destroyed;
                    finalize_rollback_isolation_resources(
                        &vm_id,
                        teardown_clean,
                        volumes.as_deref(),
                        vmm.as_ref(),
                        &uid_pool,
                        uid_slot,
                    );
                    if let Some((shard, manifests)) = deferred_slot {
                        let _ = manifests.remove(&vm_id);
                        let mut guard = shard.lock().unwrap_or_else(PoisonError::into_inner);
                        if matches!(
                            guard.get(&vm_id),
                            Some(ShardSlot::Provisioning | ShardSlot::Launching(_))
                        ) {
                            guard.remove(&vm_id);
                        }
                    }
                });
            } else if let Some(holder) = manager.holder.as_ref()
                && let Err(err) = holder.teardown_vm(&holder_teardown_id, Some(0))
            {
                sync_vmm_teardown_confirmed = false;
                tracing::error!(
                    vm_id = %self.vm_id,
                    holder_vm_id = %holder_teardown_id,
                    error = %err,
                    "holder TeardownVm failed during provisioning rollback; quarantining UID slot and retaining volume lock"
                );
            }
        } else {
            let aborted_teardowns = manager.vmm.take_aborted_launch_teardown(&self.vm_id);
            if !aborted_teardowns.is_empty() {
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    deferred_teardown = true;
                    let vmm = Arc::clone(&manager.vmm);
                    let volumes = std::mem::take(&mut self.volumes_attached)
                        .then(|| Arc::clone(&manager.volumes));
                    let net_egress = Arc::clone(&manager.net_egress);
                    let net_egress_gen = self.net_egress_generation.take();
                    if let Some(egress_gen) = net_egress_gen {
                        net_egress.begin_vm_teardown(&self.vm_id, egress_gen);
                    }
                    let cgroups = Arc::clone(&manager.cgroups);
                    let uid_pool = Arc::clone(&manager.uid_pool);
                    let cgroup = self.cgroup.take();
                    let uid_slot = self.uid_slot.take();
                    let vm_id = self.vm_id.clone();
                    let deferred_slot = std::mem::take(&mut self.slot_reserved).then(|| {
                        (
                            Arc::clone(manager.shard_for(&self.vm_id)),
                            Arc::clone(&manager.control_manifests),
                        )
                    });
                    rt.spawn(async move {
                        let teardowns_confirmed = await_aborted_launch_teardowns(
                            &vm_id,
                            aborted_teardowns,
                            ABORTED_LAUNCH_TEARDOWN_WAIT_TIMEOUT,
                        )
                        .await;
                        let cgroup_destroyed = if let Some(cgroup) = cgroup {
                            let cgroups_bg = Arc::clone(&cgroups);
                            let cg_path = cgroup.path.clone();
                            let vm_id_bg = vm_id.clone();
                            tokio::task::spawn_blocking(move || match cgroups_bg.destroy(&cgroup) {
                                Ok(()) => true,
                                Err(err) => {
                                    tracing::error!(
                                        vm_id = %vm_id_bg,
                                        cgroup = %cg_path.display(),
                                        error = %err,
                                        "cgroup teardown failed during aborted-launch provisioning rollback; quarantining UID slot"
                                    );
                                    false
                                }
                            })
                            .await
                            .unwrap_or(false)
                        } else {
                            true
                        };
                        if teardowns_confirmed && let Some(egress_gen) = net_egress_gen {
                            net_egress.detach_vm_generation(&vm_id, egress_gen);
                        }
                        let teardown_clean = teardowns_confirmed && cgroup_destroyed;
                        finalize_rollback_isolation_resources(
                            &vm_id,
                            teardown_clean,
                            volumes.as_deref(),
                            vmm.as_ref(),
                            &uid_pool,
                            uid_slot,
                        );
                        if let Some((shard, manifests)) = deferred_slot {
                            let _ = manifests.remove(&vm_id);
                            let mut guard = shard.lock().unwrap_or_else(PoisonError::into_inner);
                            if matches!(
                                guard.get(&vm_id),
                                Some(ShardSlot::Provisioning | ShardSlot::Launching(_))
                            ) {
                                guard.remove(&vm_id);
                            }
                        }
                    });
                } else {
                    sync_vmm_teardown_confirmed =
                        drain_aborted_launch_teardowns_sync(&self.vm_id, aborted_teardowns);
                }
            }
        }
        if let Some((key, credit_mib)) = self.warm_standby_credit.take() {
            manager.release_warm_standby_credit(&key, credit_mib);
        }
        if self.tap_attached {
            manager.tap_ebpf.detach_vm(&self.vm_id);
        }
        if let Some(egress_gen) = self.net_egress_generation.take() {
            if sync_vmm_teardown_confirmed {
                manager
                    .net_egress
                    .detach_vm_generation(&self.vm_id, egress_gen);
            } else {
                manager
                    .net_egress
                    .begin_vm_teardown(&self.vm_id, egress_gen);
            }
        }
        if let Some(dm_vm_id) = self.dm_thin_vm_id.take()
            && let Some(pool) = &manager.dm_thin
        {
            // Best-effort rollback of freshly provisioned dm-thin LV on create failure.
            let _ = pool.remove_vm_volume(&dm_vm_id);
        }
        if let Some(session) = self.uffd_session.take() {
            session.cancel_and_abort();
        }
        if let Some(netns) = self.netns.take() {
            let _ = manager.netns.destroy(&netns);
        }
        if let Some(credentials) = self.credentials.take() {
            credentials.wipe();
        }
        if let Some(vm_state_dir) = self.vm_state_dir.take() {
            let _ = fs::remove_dir_all(&vm_state_dir);
        }
        if self.slot_reserved {
            manager.remove_control_manifest(&self.vm_id);
            manager.release_provisioning_slot(&self.vm_id);
        }
        if !deferred_teardown && !self.isolation_finalized {
            let cgroup_destroyed = if let Some(cgroup) = self.cgroup.take() {
                match manager.cgroups.destroy(&cgroup) {
                    Ok(()) => true,
                    Err(err) => {
                        tracing::error!(
                            vm_id = %self.vm_id,
                            cgroup = %cgroup.path.display(),
                            error = %err,
                            "cgroup teardown failed during provisioning rollback; quarantining UID slot"
                        );
                        false
                    }
                }
            } else {
                true
            };
            let teardown_clean = sync_vmm_teardown_confirmed && cgroup_destroyed;
            finalize_rollback_isolation_resources(
                &self.vm_id,
                teardown_clean,
                self.volumes_attached.then_some(&manager.volumes),
                manager.vmm.as_ref(),
                &manager.uid_pool,
                self.uid_slot.take(),
            );
        }
        if let Some((resources, is_reserved_cpu)) = self.capacity_reserved.take() {
            manager.release_capacity(resources.vcpus, resources.memory_mib, is_reserved_cpu);
        }
    }
}

/// Provisioned VM state ready for `vmm.launch()` (either synchronously in
/// `create_vm` or asynchronously for live-checkpoint/fork restores that wait
/// for guest `BindWorkspace` + `rebind-ok`).
pub(crate) struct PreparedVmLaunch {
    pub(crate) record: VmRecord,
    pub(crate) launch_spec: VmmLaunchSpec,
    pub(crate) uid_slot: UidSlot,
    pub(crate) cgroup: CgroupHandle,
    pub(crate) netns: Option<NetnsHandle>,
    pub(crate) credentials: ScopedVmCredentials,
    pub(crate) vm_state_dir: PathBuf,
    pub(crate) launch_mode: LaunchMode,
    pub(crate) dedicated_cpu: bool,
    pub(crate) confidential: Option<ConfidentialVmmSpec>,
    pub(crate) direct_udp_lease: Option<crate::direct_udp::DirectUdpLease>,
    pub(crate) net_egress_generation: u64,
}

/// High-concurrency sharded VM manager for a single bare-metal Talos node.
pub struct MetalVmManager {
    pub(crate) config: WorkerConfig,
    pub(crate) uid_pool: Arc<UidPool>,
    pub(crate) cgroups: Arc<dyn CgroupManager>,
    pub(crate) netns: Arc<dyn NetnsManager>,
    pub(crate) vmm: Arc<dyn VmmBackend>,
    pub(crate) admission: Arc<VmAdmissionGate>,
    pub(crate) tap_ebpf: Arc<TapIsolationEnforcer>,
    pub(crate) net_egress: Arc<NetworkEgressShaper>,
    pub(crate) telemetry_metrics: Arc<HostTelemetryMetrics>,
    pub(crate) warm_pool_metrics: Arc<crate::warm_pool_metrics::WarmPoolMetrics>,
    pub(crate) memory_budget_metrics: Arc<MemoryBudgetMetrics>,
    pub(crate) nvme_evictor_metrics: Arc<NvmeEvictorMetrics>,
    pub(crate) periodic_fstrim_metrics: Arc<crate::periodic_fstrim::PeriodicFstrimMetrics>,
    pub(crate) periodic_r2_backup_metrics: Arc<crate::periodic_r2_backup::PeriodicR2BackupMetrics>,
    pub(crate) periodic_r2_backup_tracker: Arc<crate::periodic_r2_backup::PeriodicR2BackupTracker>,
    pub(crate) periodic_r2_backup_config: crate::periodic_r2_backup::PeriodicR2BackupConfig,
    pub(crate) periodic_r2_backup_hook: Arc<dyn crate::periodic_r2_backup::PeriodicR2BackupHook>,
    pub(crate) periodic_r2_backup_semaphore: Arc<tokio::sync::Semaphore>,
    pub(crate) vmm_upgrade_semaphore: Arc<tokio::sync::Semaphore>,
    pub(crate) vmm_upgrade_max_concurrent: usize,
    pub(crate) upgrading_vmm_ids: Mutex<std::collections::HashSet<String>>,
    pub(crate) nvme_evictor: Option<Arc<NvmePressureEvictor>>,
    pub(crate) inline_binding_metrics: Arc<InlineBindingMetrics>,
    pub(crate) latest_telemetry: Arc<Mutex<HashMap<String, VmTelemetrySnapshot>>>,
    pub(crate) shards: Vec<Arc<Mutex<HashMap<String, ShardSlot>>>>,
    /// Bounded, disk-persisted per-VM highest locally fenced epoch so a fenced
    /// source VM can never be resumed, attested, or replayed at a stale epoch
    /// on this node (even across worker restarts) without leaking memory.
    pub(crate) fenced_epochs: Mutex<EpochWatermarkMap>,
    /// Atomic persistence path (`<state_root>/control/fenced_epochs.json`) for
    /// [`Self::fenced_epochs`].
    pub(crate) fenced_epochs_path: PathBuf,
    /// Persisted/in-memory source fence receipts keyed by `vm_id` so
    /// `quiesce_and_fence_source` is idempotent and orchestration can query
    /// fence state after an ambiguous network/timeout error (#8109).
    pub(crate) fenced_receipts: Mutex<HashMap<String, crate::migration::SourceFenceReceipt>>,
    /// Public-key-only Ed25519 verifier for cryptographic epoch fencing
    /// (Guardrail #4). Required before any staged migration target can unpause.
    pub(crate) epoch_verifier: Option<EpochVerifier>,
    /// Public-key-only Ed25519 verifier for zero-RTT local data-plane
    /// capability token checks (#9266).
    pub(crate) capability_verifier: Option<codewire_metal_types::capability::CapabilityVerifier>,
    /// Bounded in-memory replay cache for single-use capability token `jti`s.
    pub(crate) capability_replay_cache: codewire_metal_types::capability::CapabilityReplayCache,
    /// Worker-local eBPF-ready overlay dataplane synced by `MetalDriver` via
    /// Ed25519-signed [`EpochCertificate`]s before target unpause.
    pub(crate) overlay: Option<Arc<dyn OverlayDataplane>>,
    /// Local bind IP, advertised peer IP, and deterministic port range for
    /// one-shot `cwmig://` migration stream tunnels (`(0, 0)` = ephemeral).
    pub(crate) migration_bind_ip: IpAddr,
    pub(crate) migration_advertise_ip: IpAddr,
    pub(crate) migration_port_range: (u16, u16),
    /// Optional persistent mTLS HTTP/2 migration mux listener (`cwmig-h2://`).
    /// Enabled when `CW_METAL_MIGRATION_MUX=true`.
    pub(crate) migration_mux_server: Option<Arc<crate::migration_mux::MigrationMuxServer>>,
    /// Optional per-peer pooled mTLS HTTP/2 migration client (`cwmig-h2://`).
    pub(crate) migration_mux_client: Option<Arc<crate::migration_mux::MigrationMuxClientPool>>,
    /// Worker-local in-memory sparse snapshot chunk store for peer UFFD lazy wakes.
    pub(crate) chunk_store: Arc<InMemoryChunkStore>,
    /// Disk-backed sparse snapshot chunk store serving `pread` chunks directly
    /// from sealed `snapshot_root/{snapshot_id}/memory-ranges`.
    pub(crate) disk_snapshots: Arc<SparseSnapshotStore>,
    /// Optional bounded local NVMe read-through cache for remote UFFD fetches.
    pub(crate) nvme_cache: Option<Arc<NvmeChunkCache>>,
    /// Host-wide shared UFFD download worker pool with demand priority,
    /// per-VM fair-share prefetch, and memory-headroom backpressure (#8540).
    pub(crate) download_scheduler: Arc<DownloadScheduler>,
    /// Policy governing UFFD bridge behavior when host kernel UFFD is unavailable.
    pub(crate) uffd_fallback_policy: UffdFallbackPolicy,
    /// Optional bearer token used when fetching UFFD chunks from peer workers.
    pub(crate) peer_auth_token: Option<Arc<String>>,
    /// Optional mTLS client configuration for worker-to-worker UFFD fetches.
    pub(crate) peer_tls: Option<crate::uffd_peer::PeerTlsConfig>,
    /// Server-side reader and bounded SHA-256 cache for peer EROFS fetches.
    pub(crate) erofs_peer_store: Arc<crate::erofs_peer::ErofsPeerStore>,
    /// Optional override for `(oci_images_root, erofs_layer_cache_dir)` used in tests.
    pub(crate) erofs_cache_roots_override: Option<(PathBuf, PathBuf)>,
    /// Optional bearer token used when accessing an internal R2 HTTP gateway.
    pub(crate) r2_auth_token: Option<Arc<String>>,
    /// Optional pod/host IPv4 address of this worker reported on [`VmRecord`].
    pub(crate) worker_ip: Option<Ipv4Addr>,
    /// Maximum bounded burst vCPUs granted to non-dedicated VMs (`0` = disabled).
    pub(crate) cpu_burst_max_vcpus: u32,
    /// Effective memory ceiling (MiB), dynamically refreshed from any enclosing
    /// cgroup v2 `memory.max` or host `/proc/meminfo`.
    pub(crate) effective_total_memory_mib: Arc<AtomicU32>,
    /// Base memory headroom (MiB) reserved for the worker daemon and kernel overhead.
    pub(crate) worker_memory_headroom_mib: u32,
    /// Legacy fallback per-VM overhead constant retained for compatibility.
    pub(crate) per_vm_memory_overhead_mib: u32,
    /// Fail-closed memory overcommit ratio for standard VMs (strictly clamped
    /// to `1.0` for AMD SEV-SNP confidential VMs and under RSS/PSI pressure).
    pub(crate) overcommit_ratio: MemoryOvercommitRatio,
    /// Fail-closed CPU overcommit ratio for shared-CPU VMs (strictly clamped
    /// to `1.0` for reserved-CPU and AMD SEV-SNP confidential VMs).
    pub(crate) cpu_overcommit_ratio: CpuOvercommitRatio,
    pub(crate) active_vms: Arc<AtomicU32>,
    pub(crate) vcpu_accounting: Arc<CpuVcpuAccounting>,
    pub(crate) used_memory_mib: Arc<AtomicU32>,
    /// In-flight warm-standby claim credits held between `reserve_compute` and
    /// `vmm.launch()` completion so claiming a ready standby transfers its
    /// already-accounted memory from `warm_pool` to `active` without double-
    /// counting or racing concurrent creates (#8109 L10).
    in_flight_warm_credits: Mutex<HashMap<WarmStandbyCreditKey, u32>>,
    in_flight_warm_credit_mib: AtomicU32,
    pagemap_verified: bool,
    uffd_available: bool,
    sev_snp_capable: bool,
    igvm_path: Option<PathBuf>,
    /// Optional local LVM2 `dm-thin` pool for direct block-backed VM disks (#8109 Lever L2).
    pub(crate) dm_thin: Option<Arc<crate::dm_thin::DmThinPool>>,
    /// Node-local persistent volume store (XFS FICLONE raw files or dm-thin LVs).
    pub(crate) volumes: Arc<crate::volumes::VolumeStore>,
    /// Per-VM Cloud Hypervisor disk bandwidth/IOPS rate limits (default 600 MiB/s).
    pub(crate) disk_io_limits: DiskIoLimits,
    pub(crate) clearing_tasks: Mutex<HashMap<String, tokio::task::JoinHandle<()>>>,
    pub(crate) capture_clearer: Option<Arc<crate::manager_captures::CaptureClearer>>,
    /// Optional host-side `<vsock_socket>_7785` Sandbox API proxy config (#8587).
    pub(crate) sandbox_api_proxy: Option<Arc<crate::api_proxy::MetalApiProxyConfig>>,
    /// Optional runtime transport zone for this worker node (e.g. `example-zone`).
    pub(crate) transport_zone: Option<String>,
    /// Optional per-VM direct-UDP port pool for non-confidential VMs (#8109).
    pub(crate) direct_udp_pool: Option<Arc<crate::direct_udp::DirectUdpPortPool>>,
    /// Optional host-terminated workspace tailnet config paired with `direct_udp_pool`.
    #[cfg(feature = "hosted-guest")]
    pub(crate) direct_udp_tailnet: Option<Arc<crate::direct_udp::MetalTailnetConfig>>,
    /// True when this node is cordoned for maintenance/drain (#8109 M2).
    pub(crate) cordoned: std::sync::atomic::AtomicBool,
    /// Bounded lock-free background teardown queue keeping netns/dir/LV and
    /// async VM teardown off the create/claim critical path (#8841).
    pub(crate) teardown_queue: Arc<crate::vmm_teardown::AsyncTeardownQueue>,
    /// Host-wide bounded UFFD RAM cache shared across all concurrent UFFD
    /// wakes and forks so N forks of a snapshot do not duplicate N×64 MiB.
    pub(crate) uffd_ram_cache: Arc<crate::uffd::SharedChunkCache>,
    /// Event-driven capacity-change notifier consumed by `/v1/capacity/watch`
    /// so watchers receive instant deltas without 200 ms polling (#9048).
    pub(crate) capacity_version_tx: Arc<tokio::sync::watch::Sender<u64>>,
    /// Graceful-shutdown generation notifier so long-lived
    /// `/v1/capacity/watch` streams terminate immediately on worker shutdown
    /// without a 3 s reconnect window.
    shutdown_tx: tokio::sync::watch::Sender<u64>,
    /// Worker-only atomic persisted VM control manifests under
    /// `<state_root>/control/vms/<vm_id>.json` (#8109).
    pub(crate) control_manifests: Arc<crate::control_manifest::ControlManifestStore>,
    /// Optional content-addressed `<sha256>` runtime artifact bundle staged
    /// under `<state_root>/runtime-cache/<sha256>/` for newly launched VMs.
    pub(crate) runtime_artifact_sha256: Option<String>,
    /// Optional active workspace image disk build ID
    /// (`CW_METAL_IMAGE_DISK_BUILD_ID`) used during holder adoption to drain
    /// warm standbys booted on a superseded workspace disk build while leaving
    /// live adopted workload VMs undisturbed.
    pub(crate) image_disk_build_id: Option<String>,
    /// Optional `cw-metal-holder` client bridge (`CW_METAL_HOLDER_SOCKET`) for
    /// zero-disruption worker upgrades (#8109).
    pub(crate) holder: Option<Arc<crate::holder_client::HolderBridge>>,
    /// Digest-matching warm standbys adopted from `cw-metal-holder` at startup.
    pub(crate) adopted_standbys: Mutex<Vec<crate::manager_adopt::AdoptedStandby>>,
    /// Set to `true` when `SIGTERM`/graceful shutdown begins so `/v1/readyz`
    /// immediately returns `503 Service Unavailable`.
    pub(crate) shutting_down: std::sync::atomic::AtomicBool,
}

impl MetalVmManager {
    pub fn new(
        config: WorkerConfig,
        cgroups: Arc<dyn CgroupManager>,
        netns: Arc<dyn NetnsManager>,
        vmm: Arc<dyn VmmBackend>,
    ) -> Result<Self, WorkerError> {
        Self::new_with_epoch_verifier(config, cgroups, netns, vmm, None)
    }

    pub fn new_with_epoch_verifier(
        config: WorkerConfig,
        cgroups: Arc<dyn CgroupManager>,
        netns: Arc<dyn NetnsManager>,
        vmm: Arc<dyn VmmBackend>,
        epoch_verifier: Option<EpochVerifier>,
    ) -> Result<Self, WorkerError> {
        fs::create_dir_all(config.state_root.join("vms"))?;
        let uid_pool = UidPool::new(config.uid_base, config.max_vms)?;
        let pagemap_verified = vmm.verify_pagemap()?;
        let uffd_available = vmm.verify_uffd().unwrap_or(false);
        let sev_snp_capable = vmm.verify_sev_snp();
        let mut shards = Vec::with_capacity(NUM_SHARDS);
        for _ in 0..NUM_SHARDS {
            shards.push(Arc::new(Mutex::new(HashMap::new())));
        }
        let overlay = epoch_verifier.as_ref().map(|v| {
            Arc::new(InMemoryOverlayDataplane::new(v.clone())) as Arc<dyn OverlayDataplane>
        });
        let admission = Arc::new(VmAdmissionGate::new(
            VmAdmissionPolicy::from_worker_config(&config, vmm.requires_existing_artifact_paths())
                .with_require_host_disk_artifact(vmm.uses_host_disk_artifact())
                .with_sev_snp_capable(sev_snp_capable),
        )?);
        let tap_ebpf = Arc::new(TapIsolationEnforcer::new(TapIsolationConfig::for_node(
            &config.node_name,
        ))?);
        let net_egress = Arc::new(NetworkEgressShaper::new_in_memory(
            NetworkEgressConfig::default(),
        )?);
        let telemetry_metrics = Arc::new(HostTelemetryMetrics::new()?);
        let warm_pool_metrics = Arc::new(crate::warm_pool_metrics::WarmPoolMetrics::new()?);
        let memory_budget_metrics = Arc::new(MemoryBudgetMetrics::new()?);
        let nvme_evictor_metrics = Arc::new(NvmeEvictorMetrics::new()?);
        let periodic_fstrim_metrics =
            Arc::new(crate::periodic_fstrim::PeriodicFstrimMetrics::new()?);
        let periodic_r2_backup_metrics =
            Arc::new(crate::periodic_r2_backup::PeriodicR2BackupMetrics::new()?);
        let periodic_r2_backup_tracker =
            Arc::new(crate::periodic_r2_backup::PeriodicR2BackupTracker::new());
        let periodic_r2_backup_config =
            crate::periodic_r2_backup::PeriodicR2BackupConfig::default();
        let periodic_r2_backup_semaphore =
            Self::new_periodic_r2_backup_semaphore(periodic_r2_backup_config.max_concurrent);
        let vmm_upgrade_max_concurrent = crate::types::DEFAULT_MAX_CONCURRENT_VMM_UPGRADES;
        let vmm_upgrade_semaphore =
            Arc::new(tokio::sync::Semaphore::new(vmm_upgrade_max_concurrent));
        let periodic_r2_backup_hook: Arc<dyn crate::periodic_r2_backup::PeriodicR2BackupHook> =
            Arc::new(crate::periodic_r2_backup::NoopPeriodicR2BackupHook);
        let inline_binding_metrics = Arc::new(InlineBindingMetrics::new()?);
        let disk_snapshots = Arc::new(SparseSnapshotStore::new(config.snapshot_root.clone()));
        let initial_effective_total =
            effective_total_memory_mib(config.total_memory_mib, cgroups.memory_limit_mib());
        memory_budget_metrics.set_effective_total_memory_mib(initial_effective_total);
        let effective_total_memory_mib = Arc::new(AtomicU32::new(initial_effective_total));
        let used_memory_mib = Arc::new(AtomicU32::new(0));
        let cgroups_for_pressure = Arc::clone(&cgroups);
        let cgroups_for_limit = Arc::clone(&cgroups);
        let download_scheduler = Arc::new(DownloadScheduler::with_memory_budget(
            WorkerMemoryBudget::new(
                initial_effective_total,
                DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
                PER_VM_MEMORY_OVERHEAD_MIB,
                Arc::clone(&used_memory_mib),
            )
            .with_shared_effective_total_memory_mib(
                Arc::clone(&effective_total_memory_mib),
                config.total_memory_mib,
            )
            .with_limit_reader(Arc::new(move || cgroups_for_limit.memory_limit_mib()))
            .with_cow_working_set_mib(vmm.warm_pool_cow_working_set_mib())
            .with_require_live_telemetry(cgroups.require_live_telemetry())
            .with_pressure_reader(Arc::new(move || {
                cgroups_for_pressure.worker_memory_pressure()
            })),
        ));
        let volumes = crate::volumes::VolumeStore::new(&config.state_root, None)?;
        let control_manifests =
            crate::control_manifest::ControlManifestStore::new(&config.state_root)?;
        let fenced_epochs_path = config.state_root.join("control").join("fenced_epochs.json");
        let fenced_epochs = EpochWatermarkMap::load_persisted(
            &fenced_epochs_path,
            DEFAULT_MAX_EPOCH_WATERMARKS,
            DEFAULT_EPOCH_WATERMARK_TTL_SECS,
            OffsetDateTime::now_utc().unix_timestamp(),
        );
        let capability_verifier = epoch_verifier
            .as_ref()
            .map(EpochVerifier::to_capability_verifier);
        Ok(Self {
            config,
            uid_pool: Arc::new(uid_pool),
            cgroups,
            netns,
            vmm,
            admission,
            tap_ebpf,
            net_egress,
            telemetry_metrics,
            warm_pool_metrics,
            memory_budget_metrics,
            nvme_evictor_metrics,
            periodic_fstrim_metrics,
            periodic_r2_backup_metrics,
            periodic_r2_backup_tracker,
            periodic_r2_backup_config,
            periodic_r2_backup_hook,
            periodic_r2_backup_semaphore,
            vmm_upgrade_semaphore,
            vmm_upgrade_max_concurrent,
            upgrading_vmm_ids: Mutex::new(std::collections::HashSet::new()),
            nvme_evictor: None,
            inline_binding_metrics,
            latest_telemetry: Arc::new(Mutex::new(HashMap::new())),
            shards,
            fenced_epochs: Mutex::new(fenced_epochs),
            fenced_epochs_path,
            fenced_receipts: Mutex::new(HashMap::new()),
            epoch_verifier,
            capability_verifier,
            capability_replay_cache:
                codewire_metal_types::capability::CapabilityReplayCache::default(),
            overlay,
            migration_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            migration_advertise_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            migration_port_range: (0, 0),
            migration_mux_server: None,
            migration_mux_client: None,
            chunk_store: Arc::new(InMemoryChunkStore::new()),
            disk_snapshots,
            nvme_cache: None,
            download_scheduler,
            uffd_fallback_policy: UffdFallbackPolicy::InMemoryFallback,
            peer_auth_token: None,
            peer_tls: None,
            erofs_peer_store: Arc::new(crate::erofs_peer::ErofsPeerStore::new()),
            erofs_cache_roots_override: None,
            r2_auth_token: None,
            worker_ip: None,
            cpu_burst_max_vcpus: 0,
            effective_total_memory_mib,
            worker_memory_headroom_mib: DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
            per_vm_memory_overhead_mib: PER_VM_MEMORY_OVERHEAD_MIB,
            overcommit_ratio: MemoryOvercommitRatio::ONE,
            cpu_overcommit_ratio: CpuOvercommitRatio::ONE,
            active_vms: Arc::new(AtomicU32::new(0)),
            vcpu_accounting: Arc::new(CpuVcpuAccounting::new()),
            used_memory_mib,
            in_flight_warm_credits: Mutex::new(HashMap::new()),
            in_flight_warm_credit_mib: AtomicU32::new(0),
            pagemap_verified,
            uffd_available,
            sev_snp_capable,
            igvm_path: None,
            dm_thin: None,
            volumes: Arc::new(volumes),
            disk_io_limits: DiskIoLimits::default(),
            clearing_tasks: Mutex::new(HashMap::new()),
            capture_clearer: None,
            sandbox_api_proxy: None,
            transport_zone: None,
            direct_udp_pool: None,
            #[cfg(feature = "hosted-guest")]
            direct_udp_tailnet: None,
            cordoned: std::sync::atomic::AtomicBool::new(false),
            teardown_queue: Arc::new(crate::vmm_teardown::AsyncTeardownQueue::new(
                crate::vmm_teardown::DEFAULT_ASYNC_TEARDOWN_CAPACITY,
            )),
            uffd_ram_cache: Arc::new(crate::uffd::SharedChunkCache::new(
                crate::uffd_peer::DEFAULT_HOST_UFFD_CACHE_BYTES,
            )),
            capacity_version_tx: Arc::new(tokio::sync::watch::channel(0_u64).0),
            shutdown_tx: tokio::sync::watch::channel(0_u64).0,
            control_manifests: Arc::new(control_manifests),
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
            holder: None,
            adopted_standbys: Mutex::new(Vec::new()),
            shutting_down: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Pin the content-addressed runtime artifact bundle SHA-256 recorded in
    /// persisted VM control manifests so runtime-cache GC retains active bundles.
    pub fn with_runtime_artifact_sha256(mut self, sha256: String) -> Self {
        self.runtime_artifact_sha256 = Some(sha256);
        self
    }

    /// Record the active published workspace image disk build ID so holder
    /// startup adoption drains stale warm standbys whose workspace disk was
    /// rebuilt without touching running adopted workload VMs.
    pub fn with_image_disk_build_id(mut self, build_id: String) -> Self {
        self.image_disk_build_id = Some(build_id);
        self
    }

    /// Attach a [`crate::holder_client::HolderBridge`] for zero-disruption
    /// `cw-metal-holder` delegation and startup re-adoption (#8109).
    pub fn with_holder(mut self, holder: Arc<crate::holder_client::HolderBridge>) -> Self {
        self.holder = Some(holder);
        self
    }

    /// Return the configured `cw-metal-holder` client bridge, if enabled.
    pub fn holder(&self) -> Option<&Arc<crate::holder_client::HolderBridge>> {
        self.holder.as_ref()
    }

    /// Return the worker-only persisted control manifest store.
    pub fn control_manifests(&self) -> &crate::control_manifest::ControlManifestStore {
        &self.control_manifests
    }

    pub(crate) fn effective_vmm_uid_gid(&self, vm_id: &str, uid_slot: &UidSlot) -> (u32, u32) {
        if let Some(owner_uid) = self.vmm.vmm_owner_uid(vm_id) {
            let owner_gid = if owner_uid == uid_slot.uid {
                uid_slot.gid
            } else {
                owner_uid
            };
            (owner_uid, owner_gid)
        } else {
            (uid_slot.uid, uid_slot.gid)
        }
    }

    pub(crate) fn snapshot_control_manifest(
        &self,
        vm: &ManagedVm,
    ) -> crate::control_manifest::VmControlManifest {
        let attached_volumes = self.volumes.attached_volume_ids_for_vm(&vm.record.vm_id);
        let dm_thin_lv = self
            .dm_thin
            .as_ref()
            .and_then(|_| crate::dm_thin::vm_lv_name(&vm.record.vm_id).ok());
        let vsock_socket = self
            .vmm
            .vsock_socket(&vm.record.vm_id)
            .map(|(_, sock, _)| sock);
        let vmm_uid = self
            .vmm
            .vmm_owner_uid(&vm.record.vm_id)
            .filter(|&owner_uid| owner_uid != vm.uid_slot.uid);
        let runtime_dir_name = self
            .vmm
            .vm_volume_root(&vm.record.vm_id)
            .and_then(|root| {
                root.file_name()
                    .and_then(|name| name.to_str())
                    .map(ToOwned::to_owned)
            })
            .or_else(|| vm.runtime_dir_name.clone());
        crate::control_manifest::VmControlManifest::from_managed_vm(
            vm,
            attached_volumes,
            dm_thin_lv,
            self.runtime_artifact_sha256.clone(),
            vsock_socket,
            vmm_uid,
            runtime_dir_name,
        )
    }

    pub(crate) fn persist_control_manifest(
        &self,
        manifest: &crate::control_manifest::VmControlManifest,
    ) {
        if let Err(err) = self.control_manifests.write_atomic(manifest) {
            tracing::warn!(
                vm_id = %manifest.vm_id,
                phase = manifest.phase.as_str(),
                error = %err,
                "failed to persist atomic VM control manifest"
            );
        }
    }

    pub(crate) fn remove_control_manifest(&self, vm_id: &str) {
        if let Err(err) = self.control_manifests.remove(vm_id) {
            tracing::warn!(
                vm_id,
                error = %err,
                "failed to remove VM control manifest"
            );
        }
    }

    /// Subscribe to event-driven capacity change notifications.
    pub fn subscribe_capacity_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.capacity_version_tx.subscribe()
    }

    /// Notify active `/v1/capacity/watch` streams that node capacity, cordon,
    /// or warm-pool state changed.
    pub fn notify_capacity_changed(&self) {
        self.capacity_version_tx
            .send_modify(|version| *version = version.wrapping_add(1));
    }

    /// Subscribe to worker graceful-shutdown generation notifications.
    pub fn subscribe_shutdown(&self) -> tokio::sync::watch::Receiver<u64> {
        self.shutdown_tx.subscribe()
    }

    /// Signal graceful shutdown to all currently open watch streams and flip
    /// `/v1/readyz` to `503 Service Unavailable`.
    pub fn signal_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.shutdown_tx
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// Returns `true` once graceful shutdown has been signaled.
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    /// Evict all entries from the host-wide shared UFFD RAM cache.
    pub fn clear_uffd_ram_cache(&self) {
        self.uffd_ram_cache.clear();
    }

    /// Enable the host-side `<vsock_socket>_7785` Sandbox API proxy for
    /// non-confidential VMs (#8587).
    pub fn with_sandbox_api_proxy(
        mut self,
        config: Arc<crate::api_proxy::MetalApiProxyConfig>,
    ) -> Self {
        self.sandbox_api_proxy = Some(config);
        self
    }

    /// Configure the runtime transport zone reported on `NodeCapacity` and
    /// `VmRecord` (e.g. `example-zone`, #8109).
    pub fn with_transport_zone(mut self, zone: Option<String>) -> Self {
        self.transport_zone = zone.map(|z| z.trim().to_owned()).filter(|z| !z.is_empty());
        self
    }

    /// Configure the per-VM exclusive direct-UDP socket pool for
    /// non-confidential VMs (#8109).
    pub fn with_direct_udp_pool(mut self, pool: Arc<crate::direct_udp::DirectUdpPortPool>) -> Self {
        self.direct_udp_pool = Some(pool);
        self
    }

    /// Configure the host-terminated workspace tailnet launched on each
    /// non-confidential VM's direct-UDP lease (#8109).
    #[cfg(feature = "hosted-guest")]
    pub fn with_direct_udp_tailnet(
        mut self,
        config: Arc<crate::direct_udp::MetalTailnetConfig>,
    ) -> Self {
        self.direct_udp_tailnet = Some(config);
        self
    }

    pub(crate) fn allocate_vm_direct_udp(
        &self,
        is_confidential: bool,
    ) -> Result<Option<crate::direct_udp::DirectUdpLease>, WorkerError> {
        if is_confidential {
            return Ok(None);
        }
        let Some(pool) = self.direct_udp_pool.as_ref() else {
            return Ok(None);
        };
        let alloc = if self.holder.is_some() {
            pool.allocate_port_only()
        } else {
            pool.allocate()
        };
        match alloc {
            Ok(lease) => Ok(Some(lease)),
            Err(WorkerError::CapacityExhausted(reason)) => {
                let fallbacks = pool.record_relay_fallback();
                tracing::warn!(
                    reason = %reason,
                    active_leases = pool.active_leases(),
                    relay_fallbacks_total = fallbacks,
                    "direct-UDP port pool exhausted; degrading VM to DERP/UDP-relay"
                );
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    pub(crate) async fn activate_vm_direct_udp_async(
        &self,
        activation: DirectUdpActivation<'_>,
        lease: Option<crate::direct_udp::DirectUdpLease>,
    ) -> Option<crate::direct_udp::MetalDirectUdpHandle> {
        if activation.is_confidential {
            return None;
        }
        let lease = lease?;
        #[cfg(feature = "hosted-guest")]
        if let Some(tailnet_cfg) = self.direct_udp_tailnet.as_ref()
            && self.holder.is_some()
            && let Ok(daemon_token) = activation.credentials.read_daemon_token()
        {
            let vsock_target = self.resolve_vm_vsock_target(
                activation.vm_id,
                activation.vm_state_dir,
                activation.uid,
            );
            let spec = crate::direct_udp::SupervisorDirectUdpSpec {
                vm_id: activation.vm_id.to_owned(),
                pod_uid: activation.pod_uid.to_owned(),
                bind_addr: lease.bind_addr(),
                vsock_root_dir: vsock_target.root_dir,
                expected_vsock_uid: vsock_target.expected_uid,
                daemon_token: (*daemon_token).clone(),
                tailnet: tailnet_cfg.to_supervisor_config(),
            };
            match self
                .vmm
                .start_supervisor_direct_udp(activation.vm_id, spec)
                .await
            {
                Ok(true) => {
                    return Some(crate::direct_udp::MetalDirectUdpHandle::from_lease(lease));
                }
                Ok(false) => {}
                Err(err) => {
                    tracing::warn!(
                        vm_id = %activation.vm_id,
                        error = %err,
                        "failed delegating direct-UDP tailnet to hosted supervisor; falling back to in-worker tailnet"
                    );
                }
            }
        }
        self.activate_vm_direct_udp(activation, Some(lease))
    }

    pub(crate) fn activate_vm_direct_udp(
        &self,
        activation: DirectUdpActivation<'_>,
        lease: Option<crate::direct_udp::DirectUdpLease>,
    ) -> Option<crate::direct_udp::MetalDirectUdpHandle> {
        let DirectUdpActivation {
            vm_id,
            pod_uid,
            vm_state_dir,
            uid,
            credentials,
            is_confidential,
        } = activation;
        if is_confidential {
            return None;
        }
        let lease = lease?;
        #[cfg(feature = "hosted-guest")]
        if let Some(tailnet_cfg) = self.direct_udp_tailnet.as_ref() {
            let daemon_token = match credentials.read_daemon_token() {
                Ok(token) => token,
                Err(err) => {
                    tracing::warn!(
                        vm_id = %vm_id,
                        error = %err,
                        "failed reading daemon.token for host direct-UDP tailnet; keeping socket bound without tailnet"
                    );
                    return Some(crate::direct_udp::MetalDirectUdpHandle::from_lease(lease));
                }
            };
            let vsock_target = self.resolve_vm_vsock_target(vm_id, vm_state_dir, uid);
            match crate::direct_udp::spawn_vm_direct_udp_tailnet(
                tailnet_cfg,
                vm_id,
                pod_uid,
                vsock_target,
                daemon_token,
                lease,
            ) {
                Ok(handle) => return Some(handle),
                Err(err) => {
                    tracing::warn!(
                        vm_id = %vm_id,
                        error = %format!("{err:#}"),
                        "failed starting host direct-UDP tailnet for VM"
                    );
                    return None;
                }
            }
        }
        #[cfg(not(feature = "hosted-guest"))]
        let _ = (vm_id, pod_uid, vm_state_dir, uid, credentials);
        Some(crate::direct_udp::MetalDirectUdpHandle::from_lease(lease))
    }

    /// Configure explicit `(oci_images_root, erofs_layer_cache_dir)` roots for
    /// peer EROFS layer and record serving (overrides `VmmBackend::erofs_cache_roots`).
    pub fn with_erofs_cache_roots(
        mut self,
        oci_images_root: PathBuf,
        erofs_layer_cache_dir: PathBuf,
    ) -> Self {
        self.erofs_cache_roots_override = Some((oci_images_root, erofs_layer_cache_dir));
        self
    }

    fn resolve_erofs_cache_roots(&self) -> Result<(PathBuf, PathBuf), WorkerError> {
        self.erofs_cache_roots_override
            .clone()
            .or_else(|| self.vmm.erofs_cache_roots())
            .ok_or_else(|| {
                WorkerError::NotFound("EROFS peer cache is not enabled on this node".into())
            })
    }

    /// Open a verified read-only `<digest>.erofs` layer for peer HTTP streaming.
    pub fn open_peer_erofs_layer(
        &self,
        digest: &str,
    ) -> Result<crate::erofs_peer::VerifiedErofsLayerFile, WorkerError> {
        if !codewire_vmm_guest_probe::erofs_layer::is_valid_layer_digest(digest) {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid EROFS layer digest {digest:?}"
            )));
        }
        let (_oci_root, erofs_dir) = self.resolve_erofs_cache_roots()?;
        self.erofs_peer_store.open_verified_layer(
            &erofs_dir,
            digest,
            crate::erofs_peer::MAX_PEER_EROFS_LAYER_BYTES,
        )
    }

    /// Load a verified `PeerErofsRecordResponse` (JSON bytes + SHA-256 hex) for `image_key`.
    pub fn load_peer_erofs_record(
        &self,
        image_key: &str,
    ) -> Result<(Vec<u8>, String), WorkerError> {
        if !codewire_vmm_guest_probe::erofs_layer::is_valid_layer_digest(image_key) {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid OCI image key {image_key:?}"
            )));
        }
        let (oci_root, erofs_dir) = self.resolve_erofs_cache_roots()?;
        self.erofs_peer_store.load_verified_record(
            &oci_root,
            &erofs_dir,
            image_key,
            crate::erofs_peer::MAX_PEER_EROFS_LAYER_BYTES,
        )
    }

    pub(crate) fn spawn_vm_api_proxy(
        &self,
        vm_id: &str,
        vm_state_dir: &Path,
        uid_slot: &UidSlot,
        credentials: &ScopedVmCredentials,
        is_confidential: bool,
    ) -> Option<crate::api_proxy::MetalApiProxyHandle> {
        if is_confidential {
            return None;
        }
        let config = self.sandbox_api_proxy.as_ref()?;
        let host_token = match credentials.read_sandbox_api_token() {
            Ok(Some(token)) => token,
            Ok(None) => return None,
            Err(err) => {
                tracing::warn!(
                    vm_id = %vm_id,
                    error = %err,
                    "failed reading host-only sandbox_api.token; skipping vsock:7785 proxy"
                );
                return None;
            }
        };
        let (vsock_socket, owner_uid) = self
            .vmm
            .vsock_socket(vm_id)
            .map(|(_, sock, uid)| (sock, uid))
            .unwrap_or_else(|| (vm_state_dir.join("vsock.sock"), uid_slot.uid));
        let owner_gid = if owner_uid == uid_slot.uid {
            uid_slot.gid
        } else {
            owner_uid
        };

        // When `cw-metal-holder` owns this VM, attach to its `SCM_RIGHTS`
        // listening FD for `<vsock_socket>_7785` (binding it on the holder
        // first for hosted-guest VMs whose per-UID socket dir is created by the
        // supervisor after `SpawnVm`) so worker restarts keep zero-drop
        // reattach without unlinking the live socket.
        #[cfg(target_os = "linux")]
        if let Some(holder) = self.holder.as_ref()
            && let Some(holder_meta) = self.vmm.holder_vm_metadata(vm_id)
        {
            let holder_id = holder_meta.effective_holder_vm_id(vm_id);
            let socket_path = crate::api_proxy::host_api_proxy_socket_path(&vsock_socket);
            let mut listener_fd = holder
                .reattach_fds(holder_id)
                .ok()
                .and_then(|r| r.vsock_api_listener);
            if listener_fd.is_none() {
                match holder.bind_vsock_api(codewire_metal_holder::protocol::BindVsockApiRequest {
                    vm_id: holder_id.to_owned(),
                    vsock_api_socket_path: socket_path.clone(),
                    uid: Some(owner_uid),
                    gid: Some(owner_gid),
                }) {
                    Ok(_) => {
                        listener_fd = holder
                            .reattach_fds(holder_id)
                            .ok()
                            .and_then(|r| r.vsock_api_listener);
                    }
                    Err(err) => {
                        tracing::warn!(
                            vm_id = %vm_id,
                            holder_vm_id = %holder_id,
                            vsock_api_socket = %socket_path.display(),
                            error = %err,
                            "holder BindVsockApi failed; falling back to worker-owned vsock:7785 listener"
                        );
                    }
                }
            }
            if let Some(listener_fd) = listener_fd {
                let std_listener = std::os::unix::net::UnixListener::from(listener_fd);
                if let Err(err) = std_listener.set_nonblocking(true) {
                    tracing::warn!(
                        vm_id = %vm_id,
                        error = %err,
                        "failed setting holder-owned vsock:7785 listener nonblocking"
                    );
                    return None;
                }
                let tokio_listener = match tokio::net::UnixListener::from_std(std_listener) {
                    Ok(l) => l,
                    Err(err) => {
                        tracing::warn!(
                            vm_id = %vm_id,
                            error = %err,
                            "failed converting holder-owned vsock:7785 listener to Tokio"
                        );
                        return None;
                    }
                };
                return match crate::api_proxy::spawn_vm_api_proxy_from_listener(
                    config,
                    vm_id,
                    tokio_listener,
                    socket_path,
                    host_token,
                    false,
                    Some(crate::api_proxy::ApiProxyPeerPolicy::OwnerOrRoot(
                        crate::api_proxy::effective_api_proxy_peer_uid(owner_uid),
                    )),
                ) {
                    Ok(handle) => Some(handle),
                    Err(err) => {
                        tracing::warn!(
                            vm_id = %vm_id,
                            vsock_socket = %vsock_socket.display(),
                            error = %format!("{err:#}"),
                            "failed attaching host-side vsock:7785 sandbox API proxy to holder listener"
                        );
                        None
                    }
                };
            }
        }

        match crate::api_proxy::spawn_vm_api_proxy(
            config,
            vm_id,
            &vsock_socket,
            owner_uid,
            owner_gid,
            host_token,
        ) {
            Ok(handle) => Some(handle),
            Err(err) => {
                tracing::warn!(
                    vm_id = %vm_id,
                    vsock_socket = %vsock_socket.display(),
                    error = %format!("{err:#}"),
                    "failed binding host-side vsock:7785 sandbox API proxy"
                );
                None
            }
        }
    }

    /// Override AMD SEV-SNP capability advertised by `GET /v1/capacity` and
    /// enforced by [`VmAdmissionGate`] (#8399).
    pub fn with_sev_snp_capable(mut self, capable: bool) -> Result<Self, WorkerError> {
        self.sev_snp_capable = capable;
        let policy = self
            .admission
            .policy()
            .clone()
            .with_sev_snp_capable(capable);
        self.admission = Arc::new(self.admission.with_updated_policy(policy));
        Ok(self)
    }

    /// Configure the node's admitted IGVM firmware path (`stage0.igvm`) used
    /// when confidential SEV-SNP launch requests omit an explicit override and
    /// pinned by [`VmAdmissionGate`] (#8399, #8576).
    pub fn with_igvm_path(mut self, path: PathBuf) -> Self {
        self.igvm_path = Some(path.clone());
        let policy = self.admission.policy().clone().with_pinned_igvm_path(path);
        self.admission = Arc::new(self.admission.with_updated_policy(policy));
        self
    }

    /// Pin the expected lowercase 64-hex SHA-256 digest of the admitted IGVM
    /// firmware image (typically loaded from `artifacts.lock`) in
    /// [`VmAdmissionGate`] (#8576).
    pub fn with_igvm_sha256(mut self, sha256: String) -> Self {
        let policy = self
            .admission
            .policy()
            .clone()
            .with_pinned_igvm_sha256(sha256);
        self.admission = Arc::new(self.admission.with_updated_policy(policy));
        self
    }

    /// Enable direct local LVM2 `dm-thin` block storage for VM workspace disks
    /// and admit its `/dev/<vg>` directory in [`VmAdmissionGate`] (#8109 Lever L2).
    pub fn with_dm_thin_pool(mut self, pool: Arc<crate::dm_thin::DmThinPool>) -> Self {
        let vg_dir = pool.vg_dev_dir();
        if let Ok(store) =
            crate::volumes::VolumeStore::new(&self.config.state_root, Some(Arc::clone(&pool)))
        {
            self.volumes = Arc::new(store);
        }
        self.dm_thin = Some(pool);
        let policy = self
            .admission
            .policy()
            .clone()
            .with_trusted_dm_thin_vg_dir(vg_dir);
        self.admission = Arc::new(self.admission.with_updated_policy(policy));
        self
    }

    /// Creates or forks a persistent volume on this worker (XFS FICLONE or dm-thin).
    pub fn ensure_volume(
        &self,
        req: &crate::volumes::EnsureVolumeRequest,
    ) -> Result<crate::volumes::WorkerVolumeInfo, WorkerError> {
        self.volumes.ensure_volume(req)
    }

    /// Inspects a persistent volume stored on this worker.
    pub fn get_volume(
        &self,
        volume_id: &str,
    ) -> Result<crate::volumes::WorkerVolumeInfo, WorkerError> {
        self.volumes.get_volume(volume_id)
    }

    /// Deletes an unattached persistent volume from this worker.
    pub fn delete_volume(&self, volume_id: &str) -> Result<(), WorkerError> {
        self.volumes.delete_volume(volume_id)
    }

    /// Configure the per-VM Cloud Hypervisor disk bandwidth and IOPS ceiling
    /// enforced by [`VmAdmissionGate`] and attached VMMs (default 600 MiB/s).
    pub fn with_disk_io_limits(mut self, limits: DiskIoLimits) -> Result<Self, WorkerError> {
        limits.validate()?;
        self.disk_io_limits = limits;
        Ok(self)
    }

    /// Override the worker base memory headroom (MiB) reserved inside the
    /// worker's effective memory ceiling.
    pub fn with_memory_headroom_mib(mut self, headroom_mib: u32) -> Self {
        self.worker_memory_headroom_mib = headroom_mib;
        self.download_scheduler =
            Arc::new(DownloadScheduler::with_memory_budget(self.memory_budget()));
        self
    }

    /// Configure fail-closed standard-VM memory overcommit ratio
    /// (`CW_METAL_MEMORY_OVERCOMMIT_RATIO`). AMD SEV-SNP confidential VMs are
    /// always clamped to `1.0x`.
    pub fn with_memory_overcommit_ratio(mut self, ratio: MemoryOvercommitRatio) -> Self {
        self.overcommit_ratio = ratio;
        self.memory_budget_metrics
            .set_configured_overcommit_ratio(ratio);
        self.download_scheduler =
            Arc::new(DownloadScheduler::with_memory_budget(self.memory_budget()));
        self
    }

    /// Configure fail-closed shared-CPU overcommit ratio
    /// (`CW_METAL_CPU_OVERCOMMIT_RATIO`). Reserved-CPU (`dedicated_cpu`) and
    /// AMD SEV-SNP confidential VMs are always clamped to `1.0x`.
    pub fn with_cpu_overcommit_ratio(mut self, ratio: CpuOvercommitRatio) -> Self {
        self.cpu_overcommit_ratio = ratio;
        self
    }

    /// Dynamically refresh `effective_total_memory_mib` from the enclosing
    /// cgroup v2 `memory.max` / `/proc/meminfo` ceiling.
    pub fn refresh_effective_total_memory_mib(&self) -> u32 {
        let next = effective_total_memory_mib(
            self.config.total_memory_mib,
            self.cgroups.memory_limit_mib(),
        );
        let prev = self.effective_total_memory_mib.swap(next, Ordering::AcqRel);
        if prev != next {
            self.memory_budget_metrics.record_limit_refresh(next);
            tracing::info!(
                node = %self.config.node_name,
                previous_mib = prev,
                refreshed_mib = next,
                "refreshed worker effective_total_memory_mib from cgroup/host ceiling"
            );
        } else {
            self.memory_budget_metrics
                .set_effective_total_memory_mib(next);
        }
        next
    }

    pub fn memory_budget_metrics(&self) -> Arc<MemoryBudgetMetrics> {
        Arc::clone(&self.memory_budget_metrics)
    }

    /// Return a shared read-only view of this worker's memory ceiling and
    /// active VM reservations for background warm-pool refill budgeting.
    pub fn memory_budget(&self) -> WorkerMemoryBudget {
        let cgroups_pressure = Arc::clone(&self.cgroups);
        let cgroups_limit = Arc::clone(&self.cgroups);
        WorkerMemoryBudget::new(
            self.effective_total_memory_mib.load(Ordering::Acquire),
            self.worker_memory_headroom_mib,
            self.per_vm_memory_overhead_mib,
            Arc::clone(&self.used_memory_mib),
        )
        .with_shared_effective_total_memory_mib(
            Arc::clone(&self.effective_total_memory_mib),
            self.config.total_memory_mib,
        )
        .with_limit_reader(Arc::new(move || cgroups_limit.memory_limit_mib()))
        .with_cow_working_set_mib(self.vmm.warm_pool_cow_working_set_mib())
        .with_overcommit_ratio(self.overcommit_ratio)
        .with_require_live_telemetry(self.cgroups.require_live_telemetry() || self.holder.is_some())
        .with_pressure_reader(Arc::new(move || cgroups_pressure.worker_memory_pressure()))
    }

    pub fn node_name(&self) -> &str {
        &self.config.node_name
    }

    /// Configure the per-VM UID/GID reuse cooldown (replaces the default
    /// zero-cooldown test pool before any VMs are created).
    ///
    /// When a non-zero cooldown is enabled, size the UID pool to at least
    /// `4_096` slots (capped at `10_000`, staying strictly disjoint from
    /// `WARM_POOL_UID_OFFSET = 10_000`) so rapid create/destroy bursts do not
    /// exhaust UIDs during the 60s security cooldown while `config.max_vms`
    /// still enforces the concurrent VM limit (#8109).
    pub fn with_uid_reuse_cooldown(
        mut self,
        cooldown: std::time::Duration,
    ) -> Result<Self, WorkerError> {
        let pool_capacity = if cooldown.is_zero() {
            self.config.max_vms
        } else {
            self.config.max_vms.clamp(4_096, 10_000)
        };
        self.uid_pool = Arc::new(UidPool::new_with_cooldown(
            self.config.uid_base,
            pool_capacity,
            cooldown,
        )?);
        let prev = self.admission.policy().clone();
        let mut updated = VmAdmissionPolicy::from_worker_config_with_uid_capacity(
            &self.config,
            pool_capacity,
            self.vmm.requires_existing_artifact_paths(),
        )
        .with_require_host_disk_artifact(self.vmm.uses_host_disk_artifact())
        .with_sev_snp_capable(prev.sev_snp_capable);
        updated.pinned_igvm_path = prev.pinned_igvm_path;
        updated.pinned_igvm_sha256 = prev.pinned_igvm_sha256;
        self.admission = Arc::new(self.admission.with_updated_policy(updated));
        Ok(self)
    }

    pub fn quarantined_uid_count(&self) -> u32 {
        self.uid_pool.quarantined_count()
    }

    /// Configure the local bind IP and peer-advertised IP used for one-shot
    /// encrypted `cwmig://` live-migration stream tunnels.
    pub fn with_migration_tunnel_addrs(mut self, bind_ip: IpAddr, advertise_ip: IpAddr) -> Self {
        self.migration_bind_ip = bind_ip;
        self.migration_advertise_ip = advertise_ip;
        self
    }

    /// Configure the deterministic inclusive TCP port range for `cwmig://`
    /// listeners (matching NetworkPolicy peer migration rules).
    pub fn with_migration_tunnel_port_range(mut self, port_start: u16, port_end: u16) -> Self {
        self.migration_port_range = (port_start, port_end);
        self
    }

    /// Attach a persistent mTLS HTTP/2 migration mux server (`cwmig-h2://`)
    /// so `prepare_migration_target` advertises multiplexed RAM and disk URLs.
    pub fn with_migration_mux_server(
        mut self,
        server: Arc<crate::migration_mux::MigrationMuxServer>,
    ) -> Self {
        self.migration_mux_server = Some(server);
        self
    }

    /// Attach a per-peer pooled mTLS HTTP/2 migration client (`cwmig-h2://`)
    /// used when `transfer_migration_source` dials a muxed target worker.
    pub fn with_migration_mux_client(
        mut self,
        client: Arc<crate::migration_mux::MigrationMuxClientPool>,
    ) -> Self {
        self.migration_mux_client = Some(client);
        self
    }

    /// Override the fail-closed VM admission gate (used in tests to inject
    /// custom policies or in-memory audit sinks).
    pub fn with_admission_gate(mut self, gate: Arc<VmAdmissionGate>) -> Self {
        self.admission = gate;
        self
    }

    pub fn admission_gate(&self) -> &Arc<VmAdmissionGate> {
        &self.admission
    }

    /// Override the TAP eBPF isolation enforcer (used in tests to inject
    /// custom policies or in-memory audit sinks).
    pub fn with_tap_isolation(mut self, tap_ebpf: Arc<TapIsolationEnforcer>) -> Self {
        self.tap_ebpf = tap_ebpf;
        self
    }

    pub fn tap_isolation(&self) -> &Arc<TapIsolationEnforcer> {
        &self.tap_ebpf
    }

    /// Override the per-VM TC network egress shaper.
    pub fn with_net_egress_shaper(mut self, net_egress: Arc<NetworkEgressShaper>) -> Self {
        self.net_egress = net_egress;
        self
    }

    /// Configure baseline per-VM network egress bandwidth shaping limits
    /// using an in-memory TC backend (matching [`Self::with_disk_io_limits`]).
    pub fn with_net_egress_limits(
        mut self,
        limits: NetworkEgressLimits,
    ) -> Result<Self, WorkerError> {
        let cfg = NetworkEgressConfig {
            limits,
            ..self.net_egress.config()
        };
        self.net_egress = Arc::new(NetworkEgressShaper::new_in_memory(cfg)?);
        Ok(self)
    }

    pub fn net_egress_shaper(&self) -> &Arc<NetworkEgressShaper> {
        &self.net_egress
    }

    /// Attach kernel TC egress policing to `vm_id`'s TAP or host-side egress
    /// interface on the live VM launch/restart/adoption path when TC shaping is
    /// enabled and the VMM backend exposes an egress interface target.
    pub(crate) fn attach_vm_net_egress_kernel_tap(&self, vm_id: &str) -> Result<(), WorkerError> {
        if !self.net_egress.is_enabled() {
            return Ok(());
        }
        let Some(tap) = self.vmm.tap_interface(vm_id) else {
            return Ok(());
        };
        match tap {
            crate::vmm::VmTapInterface::IfIndex(ifindex) => {
                self.net_egress.attach_vm_kernel_tap(vm_id, ifindex)
            }
            crate::vmm::VmTapInterface::IfName(ifname) => {
                self.net_egress.attach_vm_kernel_tap_by_name(vm_id, &ifname)
            }
            crate::vmm::VmTapInterface::HostEgressUid { ifname, owner_uid } => self
                .net_egress
                .attach_vm_host_egress_uid_by_name(vm_id, &ifname, owner_uid),
            crate::vmm::VmTapInterface::HostEgressUidIfIndex { ifindex, owner_uid } => self
                .net_egress
                .attach_vm_host_egress_uid(vm_id, ifindex, owner_uid),
        }
    }

    /// Encode Prometheus telemetry registered on this worker (admission gate,
    /// TAP eBPF isolation counters/conntrack gauges, host-side VM cgroup
    /// v2/PSI/vm.counters aggregates, and warm-pool standby readiness metrics).
    pub fn render_metrics(&self) -> Result<String, WorkerError> {
        let mut out = self.admission.metrics().render_prometheus()?;
        let tap_metrics = self.tap_ebpf.metrics().render_prometheus()?;
        out.push_str(&tap_metrics);
        let net_egress_metrics = self.net_egress.metrics().render_prometheus()?;
        out.push_str(&net_egress_metrics);
        let host_metrics = self.telemetry_metrics.render_prometheus()?;
        out.push_str(&host_metrics);
        let warm_pool_metrics = self.warm_pool_metrics.render_prometheus()?;
        out.push_str(&warm_pool_metrics);
        let _ = self.refresh_effective_total_memory_mib();
        let pressure = self.cgroups.worker_memory_pressure();
        self.memory_budget_metrics.record_pressure(pressure);
        let budget = self.memory_budget();
        self.memory_budget_metrics
            .set_spillover_active(budget.is_spillover_active(pressure));
        let (effective_ratio, _) = budget.effective_overcommit_ratio(false, pressure);
        self.memory_budget_metrics
            .set_effective_overcommit_ratio(effective_ratio);
        let memory_budget_metrics = self.memory_budget_metrics.render_prometheus()?;
        out.push_str(&memory_budget_metrics);
        let inline_binding_metrics = self.inline_binding_metrics.render_prometheus()?;
        out.push_str(&inline_binding_metrics);
        let nvme_evictor_metrics = self.nvme_evictor_metrics.render_prometheus()?;
        out.push_str(&nvme_evictor_metrics);
        let periodic_fstrim_metrics = self.periodic_fstrim_metrics.render_prometheus()?;
        out.push_str(&periodic_fstrim_metrics);
        let periodic_r2_backup_metrics = self.periodic_r2_backup_metrics.render_prometheus()?;
        out.push_str(&periodic_r2_backup_metrics);
        if let Some(pool) = self.direct_udp_pool.as_ref() {
            out.push_str(&pool.render_metrics());
        }
        Ok(out)
    }

    pub fn periodic_fstrim_metrics(&self) -> Arc<crate::periodic_fstrim::PeriodicFstrimMetrics> {
        Arc::clone(&self.periodic_fstrim_metrics)
    }

    pub fn with_periodic_r2_backup(
        mut self,
        config: crate::periodic_r2_backup::PeriodicR2BackupConfig,
        hook: Arc<dyn crate::periodic_r2_backup::PeriodicR2BackupHook>,
    ) -> Self {
        self.periodic_r2_backup_semaphore =
            Self::new_periodic_r2_backup_semaphore(config.max_concurrent);
        self.periodic_r2_backup_config = config;
        self.periodic_r2_backup_hook = hook;
        self
    }

    /// Override the node-wide concurrency ceiling for same-node in-place VMM
    /// upgrades (`POST /v1/vms/{vm_id}/upgrade-vmm`, default 2).
    pub fn with_max_concurrent_vmm_upgrades(mut self, max_concurrent: usize) -> Self {
        let bounded = max_concurrent.max(1);
        self.vmm_upgrade_max_concurrent = bounded;
        self.vmm_upgrade_semaphore = Arc::new(tokio::sync::Semaphore::new(bounded));
        self
    }

    pub fn periodic_r2_backup_metrics(
        &self,
    ) -> Arc<crate::periodic_r2_backup::PeriodicR2BackupMetrics> {
        Arc::clone(&self.periodic_r2_backup_metrics)
    }

    pub fn periodic_r2_backup_tracker(
        &self,
    ) -> Arc<crate::periodic_r2_backup::PeriodicR2BackupTracker> {
        Arc::clone(&self.periodic_r2_backup_tracker)
    }

    pub fn periodic_r2_backup_config(&self) -> &crate::periodic_r2_backup::PeriodicR2BackupConfig {
        &self.periodic_r2_backup_config
    }

    pub fn with_nvme_evictor(mut self, evictor: Arc<NvmePressureEvictor>) -> Self {
        self.nvme_evictor = Some(evictor);
        self
    }

    pub fn nvme_evictor(&self) -> Option<&Arc<NvmePressureEvictor>> {
        self.nvme_evictor.as_ref()
    }

    pub fn nvme_evictor_metrics(&self) -> Arc<NvmeEvictorMetrics> {
        Arc::clone(&self.nvme_evictor_metrics)
    }

    pub fn inline_binding_metrics(&self) -> &Arc<InlineBindingMetrics> {
        &self.inline_binding_metrics
    }

    pub fn warm_pool_metrics(&self) -> Arc<crate::warm_pool_metrics::WarmPoolMetrics> {
        Arc::clone(&self.warm_pool_metrics)
    }

    pub fn warm_pool_readiness(&self) -> crate::warm_pool_metrics::WarmPoolReadiness {
        let mut readiness = self.warm_pool_metrics.readiness();
        if self.is_shutting_down() {
            readiness.ready = false;
        }
        readiness
    }

    /// Record this worker's pod/host IPv4 address on created [`VmRecord`]s so
    /// control-plane peer checks can verify attested connections from this node.
    pub fn with_worker_ip(mut self, ip: Ipv4Addr) -> Self {
        self.worker_ip = Some(ip);
        self
    }

    /// Retained for builder compatibility. CPU burst overcommit is disabled so
    /// every Metal V2 VM strictly enforces its requested vCPU shape (`sm`/`md`/`lg`/`xl`).
    pub fn with_cpu_burst_max_vcpus(mut self, _max_vcpus: u32) -> Self {
        self.cpu_burst_max_vcpus = 0;
        self
    }

    /// Resolve the vCPU count for a VM's cgroup `cpu.max` and guest topology.
    /// Always enforces exact 1:1 requested vCPUs so smaller shapes (`sm`/`md`/`lg`)
    /// never expose unthrottled extra vCPUs inside the guest.
    pub fn effective_burst_vcpus(
        requested_vcpus: u32,
        _dedicated_cpu: bool,
        _cpu_burst_max_vcpus: u32,
        _total_vcpus: u32,
    ) -> u32 {
        requested_vcpus
    }

    /// Configure the bearer token presented when fetching snapshot manifests
    /// and chunks from peer `cw-metal-worker` nodes during UFFD lazy wakes.
    pub fn with_peer_auth_token(mut self, token: impl Into<String>) -> Self {
        let token = token.into();
        if !token.trim().is_empty() {
            self.peer_auth_token = Some(Arc::new(token));
        }
        self
    }

    pub fn fenced_epoch_for(&self, vm_id: &str) -> Option<u64> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        self.fenced_epochs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id, now)
    }

    /// Record a locally fenced epoch for `vm_id`, preserving monotonicity and
    /// persisting atomically to `<state_root>/control/fenced_epochs.json`.
    pub(crate) fn record_fenced_epoch(&self, vm_id: &str, epoch: u64) {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let mut guard = self
            .fenced_epochs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.record(vm_id.to_owned(), epoch, now);
        if let Err(err) = guard.persist_atomic(&self.fenced_epochs_path, now) {
            tracing::warn!(
                vm_id = %vm_id,
                epoch,
                path = %self.fenced_epochs_path.display(),
                error = %err,
                "failed persisting fenced epochs atomically"
            );
        }
    }

    /// Number of currently tracked locally fenced epoch watermarks.
    pub fn fenced_epoch_count(&self) -> usize {
        self.fenced_epochs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Override the bounded capacity and TTL for `fenced_epochs` (primarily
    /// for eviction tests).
    pub fn with_fenced_epoch_limits(self, max_entries: usize, ttl_secs: i64) -> Self {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let reloaded =
            EpochWatermarkMap::load_persisted(&self.fenced_epochs_path, max_entries, ttl_secs, now);
        *self
            .fenced_epochs
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = reloaded;
        self
    }

    /// Reference to this worker's local eBPF-ready overlay dataplane, when
    /// configured with an [`EpochVerifier`].
    pub fn overlay_dataplane(&self) -> Option<&Arc<dyn OverlayDataplane>> {
        self.overlay.as_ref()
    }

    /// Install or atomically cut over a VM's virtual-IP route in this worker's
    /// local overlay dataplane after verifying the Ed25519 [`EpochCertificate`].
    pub fn sync_overlay_route(
        &self,
        req: SyncOverlayRouteRequest,
    ) -> Result<OverlayRouteEntry, WorkerError> {
        let overlay = self.overlay.as_ref().ok_or_else(|| {
            WorkerError::EpochFencingViolation(
                "worker has no EpochVerifier configured; refusing overlay route sync".into(),
            )
        })?;
        let update = overlay.upsert_route(
            &req.certificate,
            req.owner_node_ip,
            req.geneve_port,
            OffsetDateTime::now_utc().unix_timestamp(),
        )?;
        Ok(update.entry)
    }

    /// Remove a VM's virtual-IP route from this worker's local overlay
    /// dataplane on permanent teardown after verifying the signed
    /// [`EpochCertificate`]. Preserves the monotonic epoch watermark.
    pub fn remove_overlay_route(&self, req: RemoveOverlayRouteRequest) -> Result<(), WorkerError> {
        let overlay = self.overlay.as_ref().ok_or_else(|| {
            WorkerError::EpochFencingViolation(
                "worker has no EpochVerifier configured; refusing overlay route removal".into(),
            )
        })?;
        overlay.remove_route(&req.certificate, OffsetDateTime::now_utc().unix_timestamp())
    }

    /// Verify an overlay [`EpochCertificate`] against this worker's configured
    /// [`EpochVerifier`] and tenant VNI derivation without mutating local
    /// route state.
    pub fn verify_overlay_certificate(
        &self,
        cert: &crate::migration::EpochCertificate,
    ) -> Result<(), WorkerError> {
        let overlay = self.overlay.as_ref().ok_or_else(|| {
            WorkerError::EpochFencingViolation(
                "worker has no EpochVerifier configured; refusing overlay certificate check".into(),
            )
        })?;
        overlay.verify_certificate(cert, OffsetDateTime::now_utc().unix_timestamp())
    }

    /// Prune local overlay routes whose `(key, vm_id)` pair is absent from
    /// `authoritative_owners` without writing or poisoning `epoch_watermarks`.
    pub fn prune_stale_overlay_routes(
        &self,
        authoritative_owners: &std::collections::HashMap<crate::overlay::OverlayRouteKey, String>,
    ) -> usize {
        match &self.overlay {
            Some(overlay) => overlay.prune_stale_routes(authoritative_owners),
            None => 0,
        }
    }

    /// Reconcile a full-state overlay route snapshot (Valkey `HGETALL` or
    /// orchestration fallback) in a single pass, verifying each Ed25519
    /// signature once without enforcing short-lived TTL expiry, pruning stale
    /// `(key, vm_id)` entries before upserting, and never poisoning
    /// `epoch_watermarks`.
    pub fn reconcile_overlay_snapshot(
        &self,
        routes: Vec<SyncOverlayRouteRequest>,
    ) -> crate::overlay::OverlayReconcileReport {
        match &self.overlay {
            Some(overlay) => {
                overlay.reconcile_snapshot(routes, OffsetDateTime::now_utc().unix_timestamp())
            }
            None => crate::overlay::OverlayReconcileReport::default(),
        }
    }

    /// Return all active routes in this worker's local overlay dataplane.
    pub fn list_overlay_routes(&self) -> OverlayRoutesResponse {
        match &self.overlay {
            Some(overlay) => {
                let routes = overlay.list_routes();
                let bpf_entry_count = overlay.export_bpf_map_entries().len();
                OverlayRoutesResponse {
                    routes,
                    bpf_entry_count,
                }
            }
            None => OverlayRoutesResponse {
                routes: Vec::new(),
                bpf_entry_count: 0,
            },
        }
    }

    pub(crate) fn shard_for(&self, vm_id: &str) -> &Arc<Mutex<HashMap<String, ShardSlot>>> {
        let mut hasher = DefaultHasher::new();
        vm_id.hash(&mut hasher);
        let idx = usize::try_from(hasher.finish() % (NUM_SHARDS as u64)).unwrap_or(0);
        &self.shards[idx]
    }

    fn reserve_compute(
        &self,
        vcpus: u32,
        memory_mib: u32,
        dedicated_cpu: bool,
        is_confidential: bool,
    ) -> Result<(), WorkerError> {
        self.reserve_compute_with_warm_credit(
            vcpus,
            memory_mib,
            dedicated_cpu,
            is_confidential,
            None,
        )
        .map(|_| ())
    }

    pub(crate) fn try_acquire_warm_standby_credit(
        &self,
        key: &WarmStandbyCreditKey,
    ) -> Option<u32> {
        let (hints, _) = self.vmm.scheduler_hints();
        let mut ready_count = 0_u32;
        let mut standby_memory_mib: Option<u32> = None;
        for h in hints.iter().filter(|h| {
            h.ready_count > 0
                && h.matches_shape(key.vcpus, key.memory_mib, key.disk_gib, key.nested_kvm)
                && h.image_ref == key.image_ref
        }) {
            ready_count = ready_count.saturating_add(h.ready_count);
            standby_memory_mib = Some(match standby_memory_mib {
                Some(cur) => cur.min(h.memory_mib),
                None => h.memory_mib,
            });
        }
        if ready_count == 0 {
            return None;
        }
        // Credit only the actual standby slot's idle CoW footprint (e.g.
        // canonical 1024 MiB for universal standbys), never the larger
        // requested shape's proportional overhead.
        let slot_mem_mib = standby_memory_mib.unwrap_or(key.memory_mib);
        let credit_mib = self
            .vmm
            .warm_pool_slot_memory_mib(slot_mem_mib, proportional_vmm_overhead_mib(slot_mem_mib));
        let mut credits = self
            .in_flight_warm_credits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let in_flight = credits.entry(key.clone()).or_insert(0);
        if *in_flight >= ready_count {
            return None;
        }
        *in_flight = in_flight.saturating_add(1);
        self.in_flight_warm_credit_mib
            .fetch_add(credit_mib, Ordering::AcqRel);
        Some(credit_mib)
    }

    pub(crate) fn release_warm_standby_credit(&self, key: &WarmStandbyCreditKey, credit_mib: u32) {
        let mut credits = self
            .in_flight_warm_credits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = credits.get_mut(key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                credits.remove(key);
            }
        }
        let _ =
            self.in_flight_warm_credit_mib
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    Some(cur.saturating_sub(credit_mib))
                });
    }

    fn reserve_compute_with_warm_credit(
        &self,
        vcpus: u32,
        memory_mib: u32,
        dedicated_cpu: bool,
        is_confidential: bool,
        warm_credit_key: Option<WarmStandbyCreditKey>,
    ) -> Result<Option<(WarmStandbyCreditKey, u32)>, WorkerError> {
        if vcpus > self.config.total_vcpus {
            return Err(WorkerError::CapacityExhausted(format!(
                "single VM vCPU request ({vcpus}) exceeds physical vCPU capacity ({}) on {}",
                self.config.total_vcpus, self.config.node_name
            )));
        }
        let is_reserved_cpu = dedicated_cpu || is_confidential;
        let effective_cpu_ratio = self
            .cpu_overcommit_ratio
            .effective_for_workload(dedicated_cpu, is_confidential);
        if let Err(usage) = self.vcpu_accounting.try_reserve(
            vcpus,
            self.config.total_vcpus,
            self.cpu_overcommit_ratio,
            is_reserved_cpu,
        ) {
            let vcpu_ceiling = if is_reserved_cpu {
                self.config.total_vcpus
            } else {
                CpuVcpuAccounting::shared_pool_ceiling_for(
                    self.config.total_vcpus,
                    usage.reserved,
                    self.cpu_overcommit_ratio,
                )
            };
            return Err(WorkerError::CapacityExhausted(format!(
                "vCPU capacity ({vcpu_ceiling}, physical {}, reserved {}, effective overcommit {:.2}x) exceeded on {}",
                self.config.total_vcpus,
                usage.reserved,
                effective_cpu_ratio.as_f64(),
                self.config.node_name
            )));
        }
        let effective_total_mib = self.refresh_effective_total_memory_mib();
        let overhead_mib = proportional_vmm_overhead_mib(memory_mib);
        let required_mib = vm_proportional_memory_footprint_mib(memory_mib);
        let acquired_credit = warm_credit_key.and_then(|key| {
            self.try_acquire_warm_standby_credit(&key)
                .map(|credit_mib| (key, credit_mib))
        });
        let pressure = self.cgroups.worker_memory_pressure();
        self.memory_budget_metrics.record_pressure(pressure);
        let budget = self.memory_budget();
        let spillover = budget.is_spillover_active(pressure);
        self.memory_budget_metrics.set_spillover_active(spillover);
        if !budget.real_rss_within_admission_bound(pressure) {
            if spillover {
                self.memory_budget_metrics.record_spillover_rejection();
            }
            if let Some((ref key, credit_mib)) = acquired_credit {
                self.release_warm_standby_credit(key, credit_mib);
            }
            self.vcpu_accounting.release(vcpus, is_reserved_cpu);
            if spillover {
                return Err(WorkerError::CapacityExhausted(format!(
                    "memory spillover active on {}: real cgroup RSS ({} MiB) reached {}% of ceiling ({} MiB)",
                    self.config.node_name,
                    pressure.memory_current_mib.unwrap_or(0),
                    crate::memory_budget::MEMORY_SPILLOVER_ADMISSION_RSS_PERCENT,
                    effective_total_mib,
                )));
            }
            if pressure.memory_current_mib.is_none() {
                return Err(WorkerError::CapacityExhausted(format!(
                    "holder memory telemetry unavailable on {} (failing closed)",
                    self.config.node_name,
                )));
            }
            return Err(WorkerError::CapacityExhausted(format!(
                "real cgroup RSS ({} MiB) within {} MiB headroom of memory ceiling ({} MiB) on {}",
                pressure.memory_current_mib.unwrap_or(0),
                self.worker_memory_headroom_mib,
                effective_total_mib,
                self.config.node_name,
            )));
        }
        let (effective_ratio, gate_reason) =
            budget.effective_overcommit_ratio(is_confidential, pressure);
        self.memory_budget_metrics.record_overcommit_decision(
            is_confidential,
            effective_ratio,
            gate_reason,
        );

        let physical_node_allocatable_mib =
            effective_total_mib.saturating_sub(self.worker_memory_headroom_mib);
        if required_mib > physical_node_allocatable_mib {
            if let Some((ref key, credit_mib)) = acquired_credit {
                self.release_warm_standby_credit(key, credit_mib);
            }
            self.vcpu_accounting.release(vcpus, is_reserved_cpu);
            return Err(WorkerError::CapacityExhausted(format!(
                "single VM footprint ({} MiB = {} MiB guest + {} MiB overhead) exceeds physical allocatable memory ({} MiB) on {}",
                required_mib,
                memory_mib,
                overhead_mib,
                physical_node_allocatable_mib,
                self.config.node_name,
            )));
        }

        let warm_pool_mib = self.vmm.warm_pool_memory_mib(overhead_mib);
        let in_flight_credit_mib = self.in_flight_warm_credit_mib.load(Ordering::Acquire);
        let effective_warm_pool_mib = warm_pool_mib.saturating_sub(in_flight_credit_mib);
        let reserved_base_mib = self
            .worker_memory_headroom_mib
            .saturating_add(effective_warm_pool_mib);
        let physical_allocatable_for_active_mib =
            effective_total_mib.saturating_sub(reserved_base_mib);
        let allocatable_for_active_mib =
            effective_ratio.scale_mib(physical_allocatable_for_active_mib);

        let update = self
            .used_memory_mib
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                let next = cur.checked_add(required_mib)?;
                (next <= allocatable_for_active_mib).then_some(next)
            });
        if update.is_err() {
            if let Some((ref key, credit_mib)) = acquired_credit {
                self.release_warm_standby_credit(key, credit_mib);
            }
            let active_mib = self.used_memory_mib.load(Ordering::Acquire);
            self.vcpu_accounting.release(vcpus, is_reserved_cpu);
            return Err(WorkerError::CapacityExhausted(format!(
                "memory capacity ({} MiB, effective overcommit {:.2}x, gate {:?}) exceeded on {}: requested {} MiB ({} MiB guest + {} MiB overhead), active {} MiB, warm_pool {} MiB, worker_headroom {} MiB",
                effective_total_mib,
                effective_ratio.as_f64(),
                gate_reason,
                self.config.node_name,
                required_mib,
                memory_mib,
                overhead_mib,
                active_mib,
                effective_warm_pool_mib,
                self.worker_memory_headroom_mib,
            )));
        }
        self.notify_capacity_changed();
        Ok(acquired_credit)
    }

    pub(crate) fn release_compute(&self, vcpus: u32, memory_mib: u32, is_reserved_cpu: bool) {
        let footprint_mib = vm_proportional_memory_footprint_mib(memory_mib);
        let _ = self
            .used_memory_mib
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(footprint_mib))
            });
        self.vcpu_accounting.release(vcpus, is_reserved_cpu);
        self.vmm.notify_capacity_available();
        self.notify_capacity_changed();
    }

    fn reserve_capacity_with_warm_credit(
        &self,
        vcpus: u32,
        memory_mib: u32,
        dedicated_cpu: bool,
        is_confidential: bool,
        warm_credit_key: Option<WarmStandbyCreditKey>,
    ) -> Result<Option<(WarmStandbyCreditKey, u32)>, WorkerError> {
        let prev_vms = self.active_vms.fetch_add(1, Ordering::AcqRel);
        if prev_vms >= self.config.max_vms {
            self.active_vms.fetch_sub(1, Ordering::AcqRel);
            return Err(WorkerError::CapacityExhausted(format!(
                "max_vms ({}) reached on {}",
                self.config.max_vms, self.config.node_name
            )));
        }
        match self.reserve_compute_with_warm_credit(
            vcpus,
            memory_mib,
            dedicated_cpu,
            is_confidential,
            warm_credit_key,
        ) {
            Ok(credit) => Ok(credit),
            Err(err) => {
                self.active_vms.fetch_sub(1, Ordering::AcqRel);
                Err(err)
            }
        }
    }

    pub(crate) fn release_capacity(&self, vcpus: u32, memory_mib: u32, is_reserved_cpu: bool) {
        self.release_compute(vcpus, memory_mib, is_reserved_cpu);
        self.active_vms.fetch_sub(1, Ordering::AcqRel);
        self.notify_capacity_changed();
    }

    fn warm_credit_key_for(&self, req: &CreateVmRequest) -> Option<WarmStandbyCreditKey> {
        (matches!(req.launch_mode, LaunchMode::ColdBoot)
            && req.confidential.is_none()
            && req.vmm_backend == crate::types::VmmBackend::CloudHypervisor)
            .then(|| {
                let effective_vcpus = Self::effective_burst_vcpus(
                    req.resources.vcpus,
                    req.dedicated_cpu,
                    self.cpu_burst_max_vcpus,
                    self.config.total_vcpus,
                );
                WarmStandbyCreditKey {
                    vcpus: effective_vcpus,
                    memory_mib: req.resources.memory_mib,
                    disk_gib: req.resources.disk_gib,
                    image_ref: req
                        .image_ref
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                    nested_kvm: req.nested_kvm,
                }
            })
    }

    /// Create or `MAP_PRIVATE` CoW-fork a confined VM on this metal node.
    #[tracing::instrument(
        name = "metal_worker.create_vm",
        level = "debug",
        skip_all,
        fields(
            vm_id = %req.vm_id,
            launch_mode = ?req.launch_mode,
            vcpus = req.resources.vcpus,
            memory_mib = req.resources.memory_mib,
        )
    )]
    pub async fn create_vm(&self, req: CreateVmRequest) -> Result<VmRecord, WorkerError> {
        if self.is_cordoned() {
            return Err(WorkerError::CapacityExhausted(format!(
                "node {} is cordoned for maintenance; refusing new VM placement",
                self.config.node_name
            )));
        }
        self.enforce_nvme_admission_gate("vm_create", "new VM placement")
            .await?;
        let warm_credit_key = self.warm_credit_key_for(&req);
        let (prepared, guard) = match self
            .prepare_create_vm(req.clone(), |vm_id| ProvisioningGuard::new(self, vm_id))
        {
            Ok(ok) => ok,
            Err(WorkerError::CapacityExhausted(first_msg)) => {
                // Evict idle warm-pool standbys before rejecting an active
                // tenant VM with 503 so CoW idle slots never starve real work.
                let mut last_msg = first_msg;
                let warm_mib = self
                    .vmm
                    .warm_pool_memory_mib(self.per_vm_memory_overhead_mib);
                let vcpu_fits = self.vcpu_accounting.can_fit(
                    req.resources.vcpus,
                    self.config.total_vcpus,
                    self.cpu_overcommit_ratio,
                    req.dedicated_cpu || req.confidential.is_some(),
                );
                let vm_slot_fits = self.active_vms.load(Ordering::Acquire) < self.config.max_vms;
                let mut admitted = None;
                if warm_mib > 0 && vcpu_fits && vm_slot_fits {
                    let required_mib =
                        vm_proportional_memory_footprint_mib(req.resources.memory_mib);
                    let avail_mib = self.memory_budget().available_memory_mib(warm_mib);
                    let deficit_mib = required_mib.saturating_sub(avail_mib).max(
                        self.vmm.warm_pool_slot_memory_mib(
                            req.resources.memory_mib,
                            proportional_vmm_overhead_mib(req.resources.memory_mib),
                        ),
                    );
                    let preserve =
                        warm_credit_key
                            .as_ref()
                            .map(|k| crate::vmm::WarmStandbyEvictionPreserve {
                                vcpus: k.vcpus,
                                memory_mib: k.memory_mib,
                                disk_gib: k.disk_gib,
                                image_ref: k.image_ref.clone(),
                                nested_kvm: k.nested_kvm,
                            });
                    let eviction = self
                        .vmm
                        .evict_idle_warm_standbys(
                            deficit_mib,
                            preserve.as_ref(),
                            self.per_vm_memory_overhead_mib,
                        )
                        .await;
                    if eviction.evicted_count > 0 {
                        tracing::info!(
                            vm_id = %req.vm_id,
                            evicted = eviction.evicted_count,
                            reclaimed_mib = eviction.reclaimed_mib,
                            "evicted idle warm-pool standbys to admit incoming VM"
                        );
                        match self.prepare_create_vm(req.clone(), |vm_id| {
                            ProvisioningGuard::new(self, vm_id)
                        }) {
                            Ok(ok) => admitted = Some(ok),
                            Err(WorkerError::CapacityExhausted(msg)) => last_msg = msg,
                            Err(err) => return Err(err),
                        }
                    }
                }
                if let Some(ok) = admitted {
                    ok
                } else if let Some(ref key) = warm_credit_key
                    && self
                        .vmm
                        .wait_for_in_flight_warm_standby(
                            key.vcpus,
                            key.memory_mib,
                            key.disk_gib,
                            key.image_ref.as_deref(),
                            key.nested_kvm,
                            std::time::Duration::from_secs(10),
                        )
                        .await
                {
                    tracing::info!(
                        vm_id = %req.vm_id,
                        vcpus = key.vcpus,
                        memory_mib = key.memory_mib,
                        disk_gib = key.disk_gib,
                        "in-flight matching warm-pool standby completed; retrying VM admission"
                    );
                    self.prepare_create_vm(req, |vm_id| ProvisioningGuard::new(self, vm_id))?
                } else {
                    return Err(WorkerError::CapacityExhausted(last_msg));
                }
            }
            Err(err) => return Err(err),
        };
        self.finish_prepared_vm_launch(prepared, guard).await
    }

    pub(crate) fn prepare_create_vm<M, F>(
        &self,
        req: CreateVmRequest,
        make_guard: F,
    ) -> Result<(PreparedVmLaunch, ProvisioningGuard<M>), WorkerError>
    where
        M: std::borrow::Borrow<MetalVmManager>,
        F: FnOnce(String) -> ProvisioningGuard<M>,
    {
        validate_vm_id(&req.vm_id).map_err(WorkerError::InvalidRequest)?;
        req.resources
            .validate()
            .map_err(WorkerError::InvalidRequest)?;
        if req.environment_id.is_empty() || req.organization_id.is_empty() {
            return Err(WorkerError::InvalidRequest(
                "environment_id and organization_id must be non-empty".into(),
            ));
        }
        if let Some(conf) = &req.confidential {
            if !req.volumes.is_empty() {
                return Err(WorkerError::InvalidRequest(
                    "persistent volumes are not supported on confidential SEV-SNP VMs".into(),
                ));
            }
            if !self.sev_snp_capable {
                return Err(WorkerError::AdmissionDenied {
                    reason: "confidential_unsupported_on_node",
                    detail: format!(
                        "node {} does not advertise verified AMD SEV-SNP capability",
                        self.config.node_name
                    ),
                });
            }
            conf.validate().map_err(WorkerError::InvalidRequest)?;
            validate_sev_snp_resources(req.resources).map_err(WorkerError::InvalidRequest)?;
            if !matches!(req.launch_mode, LaunchMode::ColdBoot) {
                return Err(WorkerError::InvalidRequest(
                    "confidential SEV-SNP VMs only support ColdBoot; snapshot fork, UFFD wake, and live migration are forbidden"
                        .into(),
                ));
            }
            if req.image_ref.is_some() {
                return Err(WorkerError::InvalidRequest(
                    "host-side OCI pull (image_ref) is forbidden for confidential SEV-SNP VMs"
                        .into(),
                ));
            }
            if req.inline_binding.is_some() {
                return Err(WorkerError::InvalidRequest(
                    "host-relayed inline workspace binding is forbidden for confidential SEV-SNP VMs"
                        .into(),
                ));
            }
            if conf.igvm_path.is_none() && self.igvm_path.is_none() {
                return Err(WorkerError::InvalidRequest(
                    "confidential SEV-SNP launch requires an admitted IGVM firmware path".into(),
                ));
            }
            if req.nested_kvm {
                return Err(WorkerError::InvalidRequest(
                    "nested KVM is forbidden for confidential SEV-SNP VMs".into(),
                ));
            }
        }
        if req.nested_kvm
            && !matches!(
                req.launch_mode,
                LaunchMode::ColdBoot | LaunchMode::CaptureRestore { .. }
            )
        {
            return Err(WorkerError::InvalidRequest(
                "nested KVM VMs only support ColdBoot or CaptureRestore; golden snapshot fork, UFFD wake, and live migration are forbidden"
                    .into(),
            ));
        }

        // Atomically reserve `vm_id` in its shard BEFORE touching disk,
        // credentials, cgroups, or netns so a racing duplicate create fails
        // immediately and can never clobber a live VM's resources.
        {
            let mut shard = self
                .shard_for(&req.vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if shard.contains_key(&req.vm_id) {
                return Err(WorkerError::AlreadyExists(req.vm_id));
            }
            shard.insert(req.vm_id.clone(), ShardSlot::Provisioning);
        }

        let mut guard = make_guard(req.vm_id.clone());

        if self.is_cordoned() {
            return Err(WorkerError::CapacityExhausted(format!(
                "node {} is cordoned for maintenance; refusing new VM placement",
                self.config.node_name
            )));
        }
        let warm_credit_key = self.warm_credit_key_for(&req);
        let is_reserved_cpu = req.dedicated_cpu || req.confidential.is_some();
        let warm_credit = self.reserve_capacity_with_warm_credit(
            req.resources.vcpus,
            req.resources.memory_mib,
            req.dedicated_cpu,
            req.confidential.is_some(),
            warm_credit_key,
        )?;
        guard.capacity_reserved = Some((req.resources, is_reserved_cpu));
        guard.warm_standby_credit = warm_credit;

        let uid_slot = self.uid_pool.allocate()?;
        guard.uid_slot = Some(uid_slot);

        self.provision_vm(req, uid_slot, guard)
    }

    fn release_provisioning_slot(&self, vm_id: &str) {
        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if matches!(
            shard.get(vm_id),
            Some(ShardSlot::Provisioning | ShardSlot::Launching(_))
        ) {
            shard.remove(vm_id);
        }
    }

    fn provision_vm<M: std::borrow::Borrow<MetalVmManager>>(
        &self,
        req: CreateVmRequest,
        uid_slot: UidSlot,
        mut guard: ProvisioningGuard<M>,
    ) -> Result<(PreparedVmLaunch, ProvisioningGuard<M>), WorkerError> {
        let resources = req.resources;
        let vm_state_dir = self.config.state_root.join("vms").join(&req.vm_id);
        fs::create_dir_all(&vm_state_dir)
            .and_then(|()| fs::set_permissions(&vm_state_dir, fs::Permissions::from_mode(0o700)))
            .map_err(WorkerError::Io)?;
        guard.vm_state_dir = Some(vm_state_dir.clone());
        chown_if_root(&vm_state_dir, uid_slot.uid, uid_slot.gid)?;

        let credentials = ScopedVmCredentials::materialize_with_sandbox_api_token(
            &vm_state_dir,
            &req.daemon_token,
            &req.egress_token,
            if req.confidential.is_some() {
                None
            } else {
                req.sandbox_api_token.as_deref()
            },
            uid_slot.uid,
            uid_slot.gid,
        )?;
        guard.credentials = Some(credentials.clone());
        let _ = fs::write(vm_state_dir.join("claim.uid"), req.claim_uid.as_bytes());

        let burst_vcpus = if req.confidential.is_some() {
            // SEV-SNP guest vCPU count is measured into the IGVM launch
            // measurement; never apply dynamic CPU burst overcommit.
            resources.vcpus
        } else {
            Self::effective_burst_vcpus(
                resources.vcpus,
                req.dedicated_cpu,
                self.cpu_burst_max_vcpus,
                self.config.total_vcpus,
            )
        };
        let effective_resources = crate::types::VmResources {
            vcpus: burst_vcpus,
            ..resources
        };
        let cgroup = self.cgroups.create(&req.vm_id, effective_resources)?;
        guard.cgroup = Some(cgroup.clone());
        if self.holder.is_none() && burst_vcpus > resources.vcpus {
            let weight = resources.vcpus.saturating_mul(100).clamp(1, 10_000);
            self.cgroups.set_cpu_weight(&cgroup, weight)?;
        }

        let (netns, netns_name, guest_ip, default_daemon_addr, default_ssh_addr) =
            if self.vmm.uses_host_netns() {
                let handle = self.netns.create(&req.vm_id, uid_slot.slot_index)?;
                guard.netns = Some(handle.clone());
                let name = handle.name.clone();
                let ip = handle.guest_ip.clone();
                let daemon = handle.daemon_addr.clone();
                let ssh = handle.ssh_addr.clone();
                (Some(handle), name, ip, daemon, ssh)
            } else {
                let ip = crate::netns::guest_ip_for_slot(uid_slot.slot_index)?;
                let daemon = format!("{ip}:{GUEST_DAEMON_PORT}");
                let ssh = format!("{ip}:{GUEST_SSH_PORT}");
                (None, format!("cw-vm-{}", req.vm_id), ip, daemon, ssh)
            };

        let mut disk_path = vm_state_dir.join("disk.raw");
        if let Some(pool) = &self.dm_thin
            && req.confidential.is_none()
        {
            let lv_disk_gib = crate::dm_thin::unified_vm_disk_gib(resources.disk_gib);
            match &req.launch_mode {
                LaunchMode::ColdBoot | LaunchMode::ReceiveMigration => {
                    let vol =
                        pool.ensure_vm_volume(&req.vm_id, lv_disk_gib, uid_slot.uid, uid_slot.gid)?;
                    guard.dm_thin_vm_id = Some(req.vm_id.clone());
                    disk_path = vol.device_path;
                }
                LaunchMode::GoldenSnapshotFork { snapshot_id } => {
                    if let Ok(snap_lv) = crate::dm_thin::snapshot_lv_name(snapshot_id)
                        && pool.lv_exists(&snap_lv)?
                    {
                        let vol = pool.clone_from_snapshot(
                            snapshot_id,
                            &req.vm_id,
                            lv_disk_gib,
                            uid_slot.uid,
                            uid_slot.gid,
                        )?;
                        guard.dm_thin_vm_id = Some(req.vm_id.clone());
                        disk_path = vol.device_path;
                    }
                }
                LaunchMode::CaptureRestore { capture_name, .. } => {
                    // Enforce strict tenant isolation and Kept stage before
                    // cloning any dm-thin snapshot LV.
                    let meta =
                        self.validate_capture_for_restore(&req.organization_id, capture_name)?;
                    if meta.dm_thin_snapshot
                        && let Ok(snap_lv) = crate::dm_thin::snapshot_lv_name(capture_name)
                        && pool.lv_exists(&snap_lv)?
                    {
                        let vol = pool.clone_from_snapshot(
                            capture_name,
                            &req.vm_id,
                            lv_disk_gib,
                            uid_slot.uid,
                            uid_slot.gid,
                        )?;
                        guard.dm_thin_vm_id = Some(req.vm_id.clone());
                        disk_path = vol.device_path;
                    }
                }
                LaunchMode::UffdLazyWake { .. } => {}
            }
        }
        let mut restore_generation = None;
        let snapshot_dir = match &req.launch_mode {
            LaunchMode::ColdBoot | LaunchMode::ReceiveMigration => None,
            LaunchMode::CaptureRestore {
                capture_name,
                restore_generation: requested_gen,
            } => {
                let dest_root = self
                    .vmm
                    .prepare_restored_volume_root(&req.vm_id, &uid_slot)?
                    .unwrap_or_else(|| vm_state_dir.clone());
                if let Err(err) = self.stage_capture_into_vm(
                    &req.organization_id,
                    capture_name,
                    &dest_root,
                    uid_slot.uid,
                    uid_slot.gid,
                    *requested_gen,
                    guard.dm_thin_vm_id.is_some(),
                    req.confidential.is_some(),
                ) {
                    self.vmm.cleanup_restored_volume_root(&req.vm_id);
                    return Err(err);
                }
                restore_generation = *requested_gen;
                None
            }
            LaunchMode::GoldenSnapshotFork { snapshot_id } => {
                if validate_vm_id(snapshot_id).is_err() {
                    return Err(WorkerError::InvalidRequest(format!(
                        "invalid snapshot_id {snapshot_id:?}"
                    )));
                }
                let golden_dir = self.config.snapshot_root.join(snapshot_id);
                if golden_dir.join("config.json").exists() {
                    Some(prepare_cow_restore_dir(
                        &golden_dir,
                        &vm_state_dir,
                        &disk_path,
                        uid_slot,
                        req.confidential.is_some(),
                    )?)
                } else {
                    Some(golden_dir)
                }
            }
            LaunchMode::UffdLazyWake { snapshot_id, .. } => {
                if validate_vm_id(snapshot_id).is_err() {
                    return Err(WorkerError::InvalidRequest(format!(
                        "invalid snapshot_id {snapshot_id:?}"
                    )));
                }
                Some(self.config.snapshot_root.join(snapshot_id))
            }
        };

        if self.vmm.uses_host_disk_artifact()
            && matches!(
                req.launch_mode,
                LaunchMode::ColdBoot | LaunchMode::ReceiveMigration
            )
            && guard.dm_thin_vm_id.is_none()
            && !disk_path.exists()
        {
            const DEFAULT_SPARSE_DISK_BYTES: u64 = 64 * 1024 * 1024;
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&disk_path)
                .and_then(|file| {
                    file.set_len(DEFAULT_SPARSE_DISK_BYTES)?;
                    fs::set_permissions(&disk_path, fs::Permissions::from_mode(0o600))
                })
                .map_err(WorkerError::Io)?;
            chown_if_root(&disk_path, uid_slot.uid, uid_slot.gid)?;
        }

        let verified_inline_binding = match req.inline_binding {
            Some(inline) => {
                let now = OffsetDateTime::now_utc().unix_timestamp();
                let token_ok = inline.binding_token_sha256
                    == codewire_vmm_guest_probe::hosted_control::binding_token_sha256_hex(
                        &req.daemon_token,
                    )
                    && inline.environment_id == req.environment_id
                    && inline.pod_uid == req.claim_uid
                    && inline.operation_generation == req.operation_generation;
                match (token_ok, &self.epoch_verifier) {
                    (true, Some(verifier)) => match verifier.verify_inline_binding(&inline, now) {
                        Ok(()) => Some(inline),
                        Err(err) => {
                            let reason = InlineBindingFallbackReason::SignatureVerificationFailed;
                            self.inline_binding_metrics.record_fallback(reason);
                            tracing::warn!(
                                vm_id = %req.vm_id,
                                environment_id = %req.environment_id,
                                reason = reason.as_str(),
                                error = %err,
                                "inline workspace binding failed Ed25519 signature verification; falling back to BindWorkspace"
                            );
                            None
                        }
                    },
                    (false, _) => {
                        let reason = InlineBindingFallbackReason::TokenIdentityMismatch;
                        self.inline_binding_metrics.record_fallback(reason);
                        tracing::warn!(
                            vm_id = %req.vm_id,
                            environment_id = %req.environment_id,
                            reason = reason.as_str(),
                            "inline workspace binding failed token/identity fencing; falling back to BindWorkspace"
                        );
                        None
                    }
                    (true, None) => {
                        let reason = InlineBindingFallbackReason::NoEpochVerifier;
                        self.inline_binding_metrics.record_fallback(reason);
                        tracing::warn!(
                            vm_id = %req.vm_id,
                            environment_id = %req.environment_id,
                            reason = reason.as_str(),
                            "no epoch verifier configured on metal worker (CW_METAL_EPOCH_VERIFIER_PUBKEY unset); falling back to BindWorkspace"
                        );
                        None
                    }
                }
            }
            None => None,
        };

        let confidential_vmm = match &req.confidential {
            Some(conf) => {
                let igvm_path = conf
                    .igvm_path
                    .as_deref()
                    .map(PathBuf::from)
                    .or_else(|| self.igvm_path.clone())
                    .ok_or_else(|| {
                        WorkerError::InvalidRequest(
                            "confidential SEV-SNP launch requires an admitted IGVM firmware path"
                                .into(),
                        )
                    })?;
                let init_data_disk_path =
                    stage_init_data_disk(&vm_state_dir, conf, uid_slot.uid, uid_slot.gid)?;
                Some(ConfidentialVmmSpec {
                    igvm_path,
                    host_data_hex: conf.host_data_hex.clone(),
                    init_data_disk_path,
                })
            }
            None => None,
        };

        if !req.volumes.is_empty() && confidential_vmm.is_some() {
            return Err(WorkerError::InvalidRequest(
                "persistent volumes are forbidden for confidential SEV-SNP VMs".into(),
            ));
        }
        let mut extra_volumes = Vec::with_capacity(req.volumes.len());
        if !req.volumes.is_empty() {
            let hosted_mounts: Vec<codewire_vmm_guest_probe::volumes::HostedVolumeMount> = req
                .volumes
                .iter()
                .map(|v| codewire_vmm_guest_probe::volumes::HostedVolumeMount {
                    serial: v.serial.clone(),
                    mount_path: v.mount_path.clone(),
                    read_only: v.read_only,
                })
                .collect();
            codewire_vmm_guest_probe::volumes::validate_volume_mounts(&hosted_mounts)
                .map_err(|err| WorkerError::InvalidRequest(err.to_string()))?;
            guard.volumes_attached = true;
            for (slot_idx, vol) in req.volumes.iter().enumerate() {
                let prepared = self.volumes.attach_for_vm(
                    &req.vm_id,
                    &vm_state_dir,
                    slot_idx,
                    &vol.volume_id,
                    &req.organization_id,
                    vol.size_gib,
                    &vol.serial,
                    &vol.mount_path,
                    vol.read_only,
                    uid_slot.uid,
                    uid_slot.gid,
                )?;
                extra_volumes.push(crate::vmm::VmmExtraVolume {
                    volume_id: prepared.volume_id,
                    host_path: prepared.host_path,
                    serial: prepared.serial,
                    mount_path: prepared.mount_path,
                    read_only: prepared.read_only,
                    direct_io: prepared.direct_io,
                });
            }
        }

        let launch_spec = VmmLaunchSpec {
            vm_id: req.vm_id.clone(),
            vm_state_dir: vm_state_dir.clone(),
            uid_slot,
            resources: effective_resources,
            launch_mode: req.launch_mode.clone(),
            kernel_path: self.config.kernel_path.clone(),
            disk_path,
            snapshot_dir,
            netns_path: netns.as_ref().map(|n| n.path.clone()),
            cgroup_path: Some(cgroup.path.clone()),
            image_ref: req.image_ref.clone(),
            restore_generation,
            inline_binding: verified_inline_binding,
            confidential: confidential_vmm.clone(),
            nested_kvm: req.nested_kvm,
            extra_volumes,
            vmm_backend: req.vmm_backend,
        };

        let io_limits = self.disk_io_limits;
        let confinement = self.vmm.confinement_posture(&launch_spec, io_limits);
        let admission_req = VmAdmissionRequest::for_launch(
            &self.config.node_name,
            &req.organization_id,
            &launch_spec,
            &cgroup,
            io_limits,
            confinement,
        );
        self.admission.admit(&admission_req)?;

        let tenant_vni = req
            .tenant_vni
            .unwrap_or_else(|| derive_tenant_vni(&req.organization_id));
        let guest_ip_v4: Ipv4Addr = guest_ip.parse().unwrap_or(Ipv4Addr::new(100, 64, 1, 1));
        let virtual_ip = req.virtual_ip.unwrap_or(guest_ip_v4);
        self.tap_ebpf.attach_vm(
            &req.vm_id,
            &req.organization_id,
            tenant_vni,
            guest_ip_v4,
            virtual_ip,
        )?;
        guard.tap_attached = true;
        let (_, net_egress_generation) = self
            .net_egress
            .attach_vm_with_generation(&req.vm_id, effective_resources)?;
        guard.net_egress_generation = Some(net_egress_generation);

        let migration_epoch = req.migration_epoch.unwrap_or(INITIAL_MIGRATION_EPOCH);
        if let Some(fenced_epoch) = self.fenced_epoch_for(&req.vm_id)
            && migration_epoch <= fenced_epoch
        {
            return Err(WorkerError::StaleEpoch {
                vm_id: req.vm_id,
                active_epoch: fenced_epoch.saturating_add(1),
                presented_epoch: migration_epoch,
            });
        }
        let daemon_addr = if req.virtual_ip.is_some() {
            format!("{virtual_ip}:{GUEST_DAEMON_PORT}")
        } else {
            default_daemon_addr
        };
        let ssh_addr = if req.virtual_ip.is_some() {
            format!("{virtual_ip}:{GUEST_SSH_PORT}")
        } else {
            default_ssh_addr
        };

        let direct_udp_lease = self.allocate_vm_direct_udp(confidential_vmm.is_some())?;
        let direct_udp_endpoint = direct_udp_lease
            .as_ref()
            .map(|lease| lease.advertise_endpoint().to_owned());

        let record = VmRecord {
            vm_id: req.vm_id.clone(),
            environment_id: req.environment_id,
            organization_id: req.organization_id,
            claim_uid: req.claim_uid,
            incarnation_uid: None,
            operation_generation: req.operation_generation,
            node_name: self.config.node_name.clone(),
            phase: VmPhase::Creating,
            resources,
            burst_vcpus: (burst_vcpus > resources.vcpus).then_some(burst_vcpus),
            uid: uid_slot.uid,
            gid: uid_slot.gid,
            cgroup_path: cgroup.path.display().to_string(),
            netns_name,
            guest_ip,
            virtual_ip,
            worker_ip: self.worker_ip,
            tenant_vni,
            migration_epoch,
            daemon_addr,
            ssh_addr,
            shared_memory_disabled: true,
            pagemap_verified: self.pagemap_verified,
            image_digest: req.image_digest,
            image_ref: req.image_ref,
            created_at: OffsetDateTime::now_utc(),
            stopped_at: None,
            inline_bound: false,
            inline_interception: None,
            host_public_key_openssh: None,
            defaults_generation: None,
            daemon_ready: false,
            restore_generation,
            confidential: confidential_vmm.is_some(),
            dedicated_cpu: req.dedicated_cpu,
            nested_kvm: req.nested_kvm,
            vmm_backend: req.vmm_backend,
            desired_resources: None,
            transport_zone: self.transport_zone.clone(),
            direct_udp_endpoint,
        };

        {
            let mut shard = self
                .shard_for(&req.vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            shard.insert(
                req.vm_id.clone(),
                ShardSlot::Launching(Box::new(LaunchingVm {
                    record: record.clone(),
                    credentials: credentials.clone(),
                })),
            );
        }

        Ok((
            PreparedVmLaunch {
                record,
                launch_spec,
                uid_slot,
                cgroup,
                netns,
                credentials,
                vm_state_dir,
                launch_mode: req.launch_mode,
                dedicated_cpu: req.dedicated_cpu,
                confidential: confidential_vmm,
                direct_udp_lease,
                net_egress_generation,
            },
            guard,
        ))
    }

    pub fn get_vm(&self, vm_id: &str) -> Result<VmRecord, WorkerError> {
        let shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match shard.get(vm_id) {
            Some(ShardSlot::Ready(vm)) => Ok(vm.record.clone()),
            Some(ShardSlot::Launching(vm)) => Ok(vm.record.clone()),
            _ => Err(WorkerError::NotFound(vm_id.to_owned())),
        }
    }

    pub fn list_vms(&self) -> Vec<VmRecord> {
        let mut records = Vec::new();
        for shard in &self.shards {
            let guard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            records.extend(guard.values().filter_map(|slot| match slot {
                ShardSlot::Ready(vm) => Some(vm.record.clone()),
                ShardSlot::Launching(vm) => Some(vm.record.clone()),
                ShardSlot::Provisioning => None,
            }));
        }
        records
    }

    fn begin_stop_vm(&self, vm_id: &str) -> Result<StopVmAcquisition, WorkerError> {
        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get_mut(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
        };
        if vm.record.phase == VmPhase::Stopped {
            return Ok(StopVmAcquisition::AlreadyStopped(vm.record.clone()));
        }
        if vm.stopping {
            return Ok(StopVmAcquisition::AlreadyStopping(vm.record.clone()));
        }
        if self.is_upgrading_vmm(vm_id) {
            return Err(WorkerError::InvalidStateTransition {
                from: "upgrading_vmm",
                action: "stop",
            });
        }
        vm.stopping = true;
        if let Some(proxy) = vm.api_proxy.take() {
            proxy.shutdown();
        }
        if let Some(direct_udp) = vm.direct_udp.take() {
            direct_udp.shutdown();
        }
        vm.record.direct_udp_endpoint = None;
        if let Some(session) = vm.uffd_session.take() {
            session.cancel_and_abort();
        }
        let handle = vm.vmm.take();
        vm.balloon_target_mib = 0;
        vm.last_fstrim_at = None;
        vm.last_fstrim_io_sample = None;
        Ok(StopVmAcquisition::Acquired {
            record: vm.record.clone(),
            handle,
        })
    }

    async fn finish_stop_vm(
        &self,
        vm_id: &str,
        handle: Option<VmmHandle>,
    ) -> Result<VmRecord, WorkerError> {
        if let Some(handle) = handle
            && let Err(err) = self.vmm.stop(vm_id, &handle).await
        {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(ShardSlot::Ready(vm)) = shard.get_mut(vm_id) {
                vm.stopping = false;
            }
            return Err(err);
        }
        self.net_egress.detach_vm_kernel_tap(vm_id);
        self.volumes.detach_all_for_vm(vm_id);
        let (record, manifest) = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            vm.stopping = false;
            let was_stopped = vm.record.phase == VmPhase::Stopped;
            vm.record.phase = VmPhase::Stopped;
            vm.record.stopped_at = Some(OffsetDateTime::now_utc());
            if !was_stopped {
                self.release_compute(
                    vm.record.resources.vcpus,
                    vm.record.resources.memory_mib,
                    vm.dedicated_cpu || vm.record.confidential,
                );
            }
            (vm.record.clone(), self.snapshot_control_manifest(vm))
        };
        self.persist_control_manifest(&manifest);
        // Best-effort incremental R2 backup on stop; errors are logged and
        // metered inside `trigger_lifecycle_r2_backup` so stop never fails.
        let _ = self
            .trigger_lifecycle_r2_backup(&record, crate::periodic_r2_backup::BackupTrigger::OnStop)
            .await;
        Ok(record)
    }

    #[tracing::instrument(
        name = "metal_worker.stop_vm",
        level = "debug",
        skip_all,
        fields(vm_id)
    )]
    pub async fn stop_vm(&self, vm_id: &str) -> Result<VmRecord, WorkerError> {
        match self.begin_stop_vm(vm_id)? {
            StopVmAcquisition::AlreadyStopped(record) => Ok(record),
            StopVmAcquisition::AlreadyStopping(_) => Err(WorkerError::InvalidStateTransition {
                from: "stopping",
                action: "stop",
            }),
            StopVmAcquisition::Acquired { handle, .. } => self.finish_stop_vm(vm_id, handle).await,
        }
    }

    /// Initiate `stop_vm` asynchronously and return the current `VmRecord`
    /// immediately so orchestration `scale_down` never trips its 30s
    /// external-mutation timeout during large-RAM hibernate captures (#8109).
    /// Callers poll `GET /v1/vms/{vm_id}` until `phase == VmPhase::Stopped`.
    pub fn start_stop_vm_async(self: &Arc<Self>, vm_id: &str) -> Result<VmRecord, WorkerError> {
        match self.begin_stop_vm(vm_id)? {
            StopVmAcquisition::AlreadyStopped(record)
            | StopVmAcquisition::AlreadyStopping(record) => Ok(record),
            StopVmAcquisition::Acquired { record, handle } => {
                let manager = Arc::clone(self);
                let vm_id = vm_id.to_owned();
                tokio::spawn(async move {
                    if let Err(err) = manager.finish_stop_vm(&vm_id, handle).await {
                        tracing::warn!(
                            vm_id = %vm_id,
                            error = %err,
                            "async stop_vm failed"
                        );
                    }
                });
                Ok(record)
            }
        }
    }

    fn begin_start_vm(
        &self,
        vm_id: &str,
        confidential_override: Option<ConfidentialLaunchSpec>,
    ) -> Result<StartVmAcquisition, WorkerError> {
        if let Some(conf) = &confidential_override {
            conf.validate().map_err(WorkerError::InvalidRequest)?;
        }
        let next_incarnation_uid = uuid::Uuid::new_v4().to_string();
        let (
            record,
            creating_manifest,
            launch_spec,
            organization_id,
            cgroup,
            reserved_resources,
            reserved_is_reserved_cpu,
            previous_incarnation_uid,
            previous_pod_uid,
        ) = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            if vm.pending_migration.is_some() {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "VM {vm_id} is staged for live migration and cannot unpause without a verified EpochCertificate"
                )));
            }
            if vm.stopping {
                return Err(WorkerError::InvalidStateTransition {
                    from: "stopping",
                    action: "start",
                });
            }
            if vm.record.phase == VmPhase::Running {
                return Ok(StartVmAcquisition::AlreadyRunning(vm.record.clone()));
            }
            if vm.record.phase == VmPhase::Creating {
                return Ok(StartVmAcquisition::AlreadyStarting(vm.record.clone()));
            }
            if vm.record.phase != VmPhase::Stopped {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "start",
                });
            }
            if let Some(conf_vmm) = crate::confidential::resolve_confidential_start_spec(
                vm.record.confidential,
                confidential_override,
                &vm.vm_state_dir,
                vm.uid_slot.uid,
                vm.uid_slot.gid,
                self.igvm_path.as_deref(),
                vm.confidential.as_ref().map(|c| c.igvm_path.as_path()),
            )? {
                vm.confidential = Some(conf_vmm);
            }
            self.apply_pending_desired_resources_locked(vm)?;
            let is_confidential = vm.record.confidential || vm.confidential.is_some();
            self.reserve_compute(
                vm.record.resources.vcpus,
                vm.record.resources.memory_mib,
                vm.dedicated_cpu,
                is_confidential,
            )?;
            let reserved_is_reserved_cpu = vm.dedicated_cpu || is_confidential;
            let snapshot_dir = match &vm.launch_mode {
                LaunchMode::ColdBoot
                | LaunchMode::ReceiveMigration
                | LaunchMode::CaptureRestore { .. } => None,
                LaunchMode::GoldenSnapshotFork { snapshot_id }
                | LaunchMode::UffdLazyWake { snapshot_id, .. } => {
                    Some(self.config.snapshot_root.join(snapshot_id))
                }
            };
            let effective_resources = crate::types::VmResources {
                vcpus: vm.record.burst_vcpus.unwrap_or(vm.record.resources.vcpus),
                ..vm.record.resources
            };
            // Rotate the per-boot `incarnation_uid` (`pod_uid`) and mark
            // `Creating` BEFORE launch so `/v1/attest` and `members()` expose
            // the new incarnation immediately while hibernate restore waits
            // for `BindWorkspace` + `EgressService/Admit` (#8109).
            let previous_incarnation_uid = vm.record.incarnation_uid.clone();
            let previous_pod_uid = vm.record.pod_uid().to_owned();
            vm.record.incarnation_uid = Some(next_incarnation_uid.clone());
            vm.record.phase = VmPhase::Creating;
            vm.record.restore_generation = vm.restore_generation;
            let manifest = self.snapshot_control_manifest(vm);
            (
                vm.record.clone(),
                manifest,
                VmmLaunchSpec {
                    vm_id: vm_id.to_owned(),
                    vm_state_dir: vm.vm_state_dir.clone(),
                    uid_slot: vm.uid_slot,
                    resources: effective_resources,
                    launch_mode: vm.launch_mode.clone(),
                    kernel_path: self.config.kernel_path.clone(),
                    disk_path: vm.vm_state_dir.join("disk.raw"),
                    snapshot_dir,
                    netns_path: vm.netns.as_ref().map(|n| n.path.clone()),
                    cgroup_path: Some(vm.cgroup.path.clone()),
                    image_ref: vm.record.image_ref.clone(),
                    restore_generation: vm.restore_generation,
                    inline_binding: None,
                    confidential: vm.confidential.clone(),
                    nested_kvm: vm.record.nested_kvm,
                    extra_volumes: Vec::new(),
                    vmm_backend: vm.record.vmm_backend,
                },
                vm.record.organization_id.clone(),
                vm.cgroup.clone(),
                vm.record.resources,
                reserved_is_reserved_cpu,
                previous_incarnation_uid,
                previous_pod_uid,
            )
        };

        let io_limits = self.disk_io_limits;
        let confinement = self.vmm.confinement_posture(&launch_spec, io_limits);
        let admission_req = VmAdmissionRequest::for_launch(
            &self.config.node_name,
            &organization_id,
            &launch_spec,
            &cgroup,
            io_limits,
            confinement,
        );
        if let Err(err) = self.admission.admit(&admission_req) {
            self.rollback_start_vm(
                vm_id,
                &launch_spec.vm_state_dir,
                reserved_resources,
                reserved_is_reserved_cpu,
                previous_incarnation_uid,
                &previous_pod_uid,
            );
            return Err(err);
        }

        let claim_uid_path = launch_spec.vm_state_dir.join("claim.uid");
        let _ = fs::write(&claim_uid_path, next_incarnation_uid.as_bytes());
        self.persist_control_manifest(&creating_manifest);

        Ok(StartVmAcquisition::Acquired(Box::new(StartVmJob {
            record,
            launch_spec,
            organization_id,
            reserved_resources,
            reserved_is_reserved_cpu,
            previous_incarnation_uid,
            previous_pod_uid,
        })))
    }

    fn rollback_start_vm(
        &self,
        vm_id: &str,
        vm_state_dir: &Path,
        reserved_resources: crate::types::VmResources,
        reserved_is_reserved_cpu: bool,
        previous_incarnation_uid: Option<String>,
        previous_pod_uid: &str,
    ) {
        let _ = fs::write(vm_state_dir.join("claim.uid"), previous_pod_uid.as_bytes());
        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (released_here, manifest) = if let Some(ShardSlot::Ready(vm)) = shard.get_mut(vm_id) {
            vm.record.incarnation_uid = previous_incarnation_uid;
            if vm.record.phase == VmPhase::Creating {
                vm.record.phase = VmPhase::Stopped;
                (true, Some(self.snapshot_control_manifest(vm)))
            } else {
                (false, None)
            }
        } else {
            (false, None)
        };
        drop(shard);
        if let Some(manifest) = manifest {
            self.persist_control_manifest(&manifest);
        }
        if released_here {
            self.release_compute(
                reserved_resources.vcpus,
                reserved_resources.memory_mib,
                reserved_is_reserved_cpu,
            );
        }
    }

    async fn finish_start_vm(&self, job: StartVmJob) -> Result<VmRecord, WorkerError> {
        let vm_id = job.launch_spec.vm_id.as_str();
        let (outcome, mut uffd_session) = match self
            .launch_vm_with_uffd_overlap(&job.organization_id, &job.launch_spec, None)
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                self.rollback_start_vm(
                    vm_id,
                    &job.launch_spec.vm_state_dir,
                    job.reserved_resources,
                    job.reserved_is_reserved_cpu,
                    job.previous_incarnation_uid,
                    &job.previous_pod_uid,
                );
                return Err(err);
            }
        };
        let handle = outcome.handle;
        if let Err(err) = self.attach_vm_net_egress_kernel_tap(vm_id) {
            if let Some(session) = &uffd_session {
                session.cancel_and_abort();
            }
            let _ = self.vmm.stop(vm_id, &handle).await;
            self.rollback_start_vm(
                vm_id,
                &job.launch_spec.vm_state_dir,
                job.reserved_resources,
                job.reserved_is_reserved_cpu,
                job.previous_incarnation_uid,
                &job.previous_pod_uid,
            );
            return Err(err);
        }
        struct PendingRestartDirectUdp {
            lease: crate::direct_udp::DirectUdpLease,
            pod_uid: String,
            vm_state_dir: PathBuf,
            uid: u32,
            credentials: ScopedVmCredentials,
            is_confidential: bool,
        }
        let holder_meta = self.vmm.holder_vm_metadata(vm_id);
        let is_holder_backed = holder_meta.is_some();
        let refreshed_supervisor_pid = holder_meta
            .as_ref()
            .map(|m| m.supervisor_pid)
            .or_else(|| self.vmm.supervisor_pid(vm_id));
        let refreshed_supervisor_start_ticks =
            holder_meta.as_ref().map(|m| m.supervisor_start_ticks);
        let refreshed_launcher_pid = holder_meta.as_ref().and_then(|m| m.launcher_pid);
        let refreshed_launcher_start_ticks =
            holder_meta.as_ref().and_then(|m| m.launcher_start_ticks);
        let refreshed_holder_vm_id = holder_meta
            .as_ref()
            .and_then(|m| m.holder_vm_id.clone())
            .filter(|id| id != vm_id);
        let refreshed_holder_cgroup_path = holder_meta.as_ref().and_then(|m| m.cgroup_path.clone());
        let refreshed_holder_vm_token = holder_meta.as_ref().map(|m| m.holder_vm_token.clone());
        let refreshed_ch_start_ticks = if let Some(meta) = holder_meta.as_ref() {
            if meta.launcher_pid.is_some() {
                if let Some(holder) = self.holder.as_ref() {
                    let holder_id = meta.effective_holder_vm_id(vm_id).to_owned();
                    match holder.vm_status_async(holder_id).await {
                        Ok(status) if status.ch_pid == Some(handle.pid) => status.ch_start_ticks,
                        _ => None,
                    }
                } else {
                    None
                }
            } else {
                Some(meta.supervisor_start_ticks)
            }
        } else {
            crate::control_manifest::read_proc_start_ticks(handle.pid)
        };

        struct StartVmCommit {
            record: VmRecord,
            manifest: crate::control_manifest::VmControlManifest,
            pending_direct_udp: Option<PendingRestartDirectUdp>,
            burst_cpu_weight_target: Option<(CgroupHandle, u32)>,
        }

        let commit_result: Result<StartVmCommit, (WorkerError, bool)> = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => {
                    #[cfg(target_os = "linux")]
                    let uid_check = if !is_holder_backed
                        && crate::fs_guard::is_effective_root()
                        && self.vmm.requires_existing_artifact_paths()
                    {
                        let expected_uid = self
                            .vmm
                            .vsock_socket(vm_id)
                            .map_or(vm.uid_slot.uid, |(_, _, uid)| uid);
                        crate::fs_guard::verify_pid_uid(handle.pid, expected_uid)
                    } else {
                        Ok(())
                    };
                    #[cfg(not(target_os = "linux"))]
                    let uid_check: Result<(), WorkerError> = Ok(());

                    if let Err(err) = uid_check {
                        Err((err, true))
                    } else if !is_holder_backed
                        && let Some(supervisor_pid) = self.vmm.supervisor_pid(vm_id)
                        && let Err(err) =
                            self.cgroups.attach_process_tree(&vm.cgroup, supervisor_pid)
                    {
                        Err((err, true))
                    } else if !is_holder_backed
                        && let Some(err) = self
                            .vmm
                            .auxiliary_supervisor_pids(vm_id)
                            .into_iter()
                            .find_map(|aux_pid| {
                                self.cgroups.attach_process_tree(&vm.cgroup, aux_pid).err()
                            })
                    {
                        Err((err, true))
                    } else if !is_holder_backed
                        && let Err(err) = self.cgroups.attach_pid(&vm.cgroup, handle.pid)
                    {
                        Err((err, true))
                    } else {
                        vm.uffd_session = uffd_session.take();
                        vm.vmm = Some(handle.clone());
                        vm.holder_vm_id = refreshed_holder_vm_id;
                        vm.holder_vm_token = refreshed_holder_vm_token;
                        if let Some(holder_cgroup_path) = refreshed_holder_cgroup_path {
                            vm.cgroup.path = holder_cgroup_path;
                            vm.record.cgroup_path = vm.cgroup.path.display().to_string();
                        }
                        vm.supervisor_pid = refreshed_supervisor_pid;
                        vm.supervisor_start_ticks = refreshed_supervisor_start_ticks;
                        vm.launcher_pid = refreshed_launcher_pid;
                        vm.launcher_start_ticks = refreshed_launcher_start_ticks;
                        vm.ch_start_ticks = refreshed_ch_start_ticks;
                        vm.balloon_target_mib = 0;
                        vm.api_proxy = self.spawn_vm_api_proxy(
                            vm_id,
                            &vm.vm_state_dir,
                            &vm.uid_slot,
                            &vm.credentials,
                            vm.confidential.is_some(),
                        );
                        let direct_udp_lease = self
                            .allocate_vm_direct_udp(vm.confidential.is_some())
                            .unwrap_or_else(|err| {
                                tracing::warn!(
                                    vm_id = %vm_id,
                                    error = %err,
                                    "failed allocating direct-UDP port on VM restart"
                                );
                                None
                            });
                        vm.record.direct_udp_endpoint = direct_udp_lease
                            .as_ref()
                            .map(|lease| lease.advertise_endpoint().to_owned());
                        let pending_direct_udp =
                            direct_udp_lease.map(|lease| PendingRestartDirectUdp {
                                lease,
                                pod_uid: vm.record.pod_uid().to_owned(),
                                vm_state_dir: vm.vm_state_dir.clone(),
                                uid: vm.uid_slot.uid,
                                credentials: vm.credentials.clone(),
                                is_confidential: vm.confidential.is_some(),
                            });
                        vm.record.phase = VmPhase::Running;
                        vm.record.stopped_at = None;
                        vm.record.restore_generation = None;
                        let burst_cpu_weight_target = if is_holder_backed
                            && let Some(burst_vcpus) = vm.record.burst_vcpus
                            && burst_vcpus > vm.record.resources.vcpus
                        {
                            let weight = vm
                                .record
                                .resources
                                .vcpus
                                .saturating_mul(100)
                                .clamp(1, 10_000);
                            Some((vm.cgroup.clone(), weight))
                        } else {
                            None
                        };
                        Ok(StartVmCommit {
                            record: vm.record.clone(),
                            manifest: self.snapshot_control_manifest(vm),
                            pending_direct_udp,
                            burst_cpu_weight_target,
                        })
                    }
                }
                _ => Err((WorkerError::NotFound(vm_id.to_owned()), false)),
            }
        };

        match commit_result {
            Ok(StartVmCommit {
                mut record,
                mut manifest,
                pending_direct_udp,
                burst_cpu_weight_target,
            }) => {
                if let Some((cgroup, weight)) = burst_cpu_weight_target {
                    let cgroups = Arc::clone(&self.cgroups);
                    match tokio::task::spawn_blocking(move || {
                        cgroups.set_cpu_weight(&cgroup, weight)
                    })
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            tracing::warn!(
                                vm_id = %vm_id,
                                weight,
                                error = %err,
                                "failed to re-apply burst cpu.weight after holder SpawnVm in start_vm"
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                vm_id = %vm_id,
                                weight,
                                error = %err,
                                "burst cpu.weight task failed after holder SpawnVm in start_vm"
                            );
                        }
                    }
                }
                if let Some(pending) = pending_direct_udp {
                    let direct_udp = self
                        .activate_vm_direct_udp_async(
                            DirectUdpActivation {
                                vm_id,
                                pod_uid: &pending.pod_uid,
                                vm_state_dir: &pending.vm_state_dir,
                                uid: pending.uid,
                                credentials: &pending.credentials,
                                is_confidential: pending.is_confidential,
                            },
                            Some(pending.lease),
                        )
                        .await;
                    let mut shard = self
                        .shard_for(vm_id)
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if let Some(ShardSlot::Ready(vm)) = shard.get_mut(vm_id) {
                        if direct_udp.is_none() {
                            vm.record.direct_udp_endpoint = None;
                            record.direct_udp_endpoint = None;
                        }
                        vm.direct_udp = direct_udp;
                        manifest = self.snapshot_control_manifest(vm);
                    } else if let Some(handle) = direct_udp {
                        handle.shutdown();
                    }
                }
                self.persist_control_manifest(&manifest);
                Ok(record)
            }
            Err((err, should_rollback_record)) => {
                if let Some(session) = &uffd_session {
                    session.cancel_and_abort();
                }
                let _ = self.vmm.stop(vm_id, &handle).await;
                if should_rollback_record {
                    self.rollback_start_vm(
                        vm_id,
                        &job.launch_spec.vm_state_dir,
                        job.reserved_resources,
                        job.reserved_is_reserved_cpu,
                        job.previous_incarnation_uid,
                        &job.previous_pod_uid,
                    );
                }
                // When `!should_rollback_record` (`NotFound`), `destroy_vm`
                // already removed the `Creating` VM and released its compute;
                // do not double-release.
                Err(err)
            }
        }
    }

    pub async fn start_vm(&self, vm_id: &str) -> Result<VmRecord, WorkerError> {
        self.start_vm_with_confidential(vm_id, None).await
    }

    /// Starts a stopped VM, optionally re-staging a freshly RVPS-authorized
    /// [`ConfidentialLaunchSpec`] (`CWINITD1` `init_data.raw` + `host_data_hex`)
    /// for confidential SEV-SNP VMs (#8399).
    #[tracing::instrument(
        name = "metal_worker.start_vm",
        level = "debug",
        skip_all,
        fields(vm_id, confidential = confidential_override.is_some())
    )]
    pub async fn start_vm_with_confidential(
        &self,
        vm_id: &str,
        confidential_override: Option<ConfidentialLaunchSpec>,
    ) -> Result<VmRecord, WorkerError> {
        match self.begin_start_vm(vm_id, confidential_override)? {
            StartVmAcquisition::AlreadyRunning(record)
            | StartVmAcquisition::AlreadyStarting(record) => Ok(record),
            StartVmAcquisition::Acquired(job) => self.finish_start_vm(*job).await,
        }
    }

    /// Starts a stopped VM asynchronously, rotating `incarnation_uid` and
    /// transitioning `phase` to `Creating` before spawning `finish_start_vm`.
    /// This breaks the hibernate-restore deadlock where `try_restore` waits
    /// for `BindWorkspace` + `EgressService/Admit` while orchestration waits
    /// for `scale_up` to return before writing `workspace_bindings` (#8109).
    pub fn start_vm_async(self: &Arc<Self>, vm_id: &str) -> Result<VmRecord, WorkerError> {
        self.start_vm_async_with_confidential(vm_id, None)
    }

    /// Asynchronous variant of [`Self::start_vm_with_confidential`] (#8399).
    pub fn start_vm_async_with_confidential(
        self: &Arc<Self>,
        vm_id: &str,
        confidential_override: Option<ConfidentialLaunchSpec>,
    ) -> Result<VmRecord, WorkerError> {
        match self.begin_start_vm(vm_id, confidential_override)? {
            StartVmAcquisition::AlreadyRunning(record)
            | StartVmAcquisition::AlreadyStarting(record) => Ok(record),
            StartVmAcquisition::Acquired(job) => {
                let record = job.record.clone();
                let manager = Arc::clone(self);
                let vm_id_owned = vm_id.to_owned();
                tokio::spawn(async move {
                    if let Err(err) = manager.finish_start_vm(*job).await {
                        tracing::warn!(
                            vm_id = %vm_id_owned,
                            error = %err,
                            "async start_vm failed"
                        );
                    }
                });
                Ok(record)
            }
        }
    }

    #[tracing::instrument(
        name = "metal_worker.suspend_vm",
        level = "debug",
        skip_all,
        fields(vm_id)
    )]
    pub async fn suspend_vm(&self, vm_id: &str) -> Result<VmRecord, WorkerError> {
        let handle = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            if vm.record.confidential {
                return Err(WorkerError::InvalidRequest(
                    "VM suspend is forbidden for confidential SEV-SNP VMs".into(),
                ));
            }
            if self.is_upgrading_vmm(vm_id) {
                return Err(WorkerError::InvalidStateTransition {
                    from: "upgrading_vmm",
                    action: "suspend",
                });
            }
            if vm.record.phase == VmPhase::Paused {
                return Ok(vm.record.clone());
            }
            if vm.record.phase != VmPhase::Running {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "suspend",
                });
            }
            vm.vmm.clone()
        };
        if let Some(handle) = handle {
            // Reclaim deleted workspace blocks in sparse disks before pausing
            // for idle suspend or hibernate snapshot capture (#9045).
            if let Err(err) = self
                .vmm
                .trim_guest_filesystems(vm_id, GUEST_PRE_CAPTURE_TRIM_BUDGET)
                .await
            {
                tracing::debug!(
                    vm_id,
                    error = %err,
                    "best-effort pre-suspend guest fstrim skipped or failed; continuing pause"
                );
            }
            self.vmm.pause(vm_id, &handle).await?;
        }
        let (record, manifest) = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            vm.record.phase = VmPhase::Paused;
            vm.direct_sleep.record_paused();
            (vm.record.clone(), self.snapshot_control_manifest(vm))
        };
        self.persist_control_manifest(&manifest);
        // Best-effort incremental R2 backup on hibernate/suspend; errors are
        // logged and metered inside `trigger_lifecycle_r2_backup`.
        let _ = self
            .trigger_lifecycle_r2_backup(
                &record,
                crate::periodic_r2_backup::BackupTrigger::OnHibernate,
            )
            .await;
        Ok(record)
    }

    #[tracing::instrument(
        name = "metal_worker.resume_vm",
        level = "debug",
        skip_all,
        fields(vm_id)
    )]
    pub async fn resume_vm(&self, vm_id: &str) -> Result<VmRecord, WorkerError> {
        let (handle, already_running) = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            if vm.record.confidential {
                return Err(WorkerError::InvalidRequest(
                    "VM resume is forbidden for confidential SEV-SNP VMs".into(),
                ));
            }
            if vm.pending_migration.is_some() {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "VM {vm_id} is staged for live migration and cannot unpause without a verified EpochCertificate"
                )));
            }
            if vm.stopping {
                return Err(WorkerError::InvalidStateTransition {
                    from: "stopping",
                    action: "resume",
                });
            }
            if vm.record.phase == VmPhase::Running {
                (None, Some(vm.record.clone()))
            } else if vm.record.phase != VmPhase::Paused {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "resume",
                });
            } else {
                (vm.vmm.clone(), None)
            }
        };
        if let Some(record) = already_running {
            // A VM paused via the legacy supervisor `Suspender` path stays
            // `VmPhase::Running` in `MetalVmManager`; wake it if needed.
            self.vmm.wake_if_paused(vm_id).await?;
            return Ok(record);
        }
        if let Some(handle) = handle {
            self.vmm.resume(vm_id, &handle).await?;
        }
        let (record, manifest) = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            vm.record.phase = VmPhase::Running;
            vm.direct_sleep.record_resumed();
            (vm.record.clone(), self.snapshot_control_manifest(vm))
        };
        self.persist_control_manifest(&manifest);
        Ok(record)
    }

    /// Capture a sparse `shared=off` Cloud Hypervisor snapshot of a paused VM
    /// into `snapshot_root/{snapshot_id}` and report nominal vs disk-allocated
    /// memory bytes.
    #[tracing::instrument(
        name = "metal_worker.snapshot_vm",
        level = "debug",
        skip_all,
        fields(vm_id, snapshot_id = %req.snapshot_id)
    )]
    pub async fn snapshot_vm(
        &self,
        vm_id: &str,
        req: SnapshotVmRequest,
    ) -> Result<SnapshotVmResponse, WorkerError> {
        validate_vm_id(&req.snapshot_id).map_err(WorkerError::InvalidRequest)?;
        if let Some(evictor) = &self.nvme_evictor {
            let _ = evictor
                .check_and_evict_if_pressured_async("snapshot_capture")
                .await;
        }
        let target_dir = self.config.snapshot_root.join(&req.snapshot_id);
        let target_exists = {
            let dir = target_dir.clone();
            tokio::task::spawn_blocking(move || dir.exists())
                .await
                .map_err(|err| WorkerError::Vmm(format!("snapshot target check failed: {err}")))?
        };
        if target_exists {
            return Err(WorkerError::AlreadyExists(format!(
                "snapshot {}",
                req.snapshot_id
            )));
        }

        // RAII guard restoring `VmPhase::Paused` if `snapshot_vm` returns
        // (success, error, or future cancellation) while in `Snapshotting`.
        struct SnapshotPhaseGuard {
            shard: Arc<Mutex<HashMap<String, ShardSlot>>>,
            vm_id: String,
        }
        impl Drop for SnapshotPhaseGuard {
            fn drop(&mut self) {
                let mut shard = self.shard.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(ShardSlot::Ready(vm)) = shard.get_mut(&self.vm_id)
                    && vm.record.phase == VmPhase::Snapshotting
                {
                    vm.record.phase = VmPhase::Paused;
                }
            }
        }

        let (handle, vm_state_dir, uid_slot, memory_mib, organization_id, prior_hot_chunks) = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            if vm.record.confidential {
                return Err(WorkerError::InvalidRequest(
                    "VM snapshot is forbidden for confidential SEV-SNP VMs".into(),
                ));
            }
            if vm.record.phase != VmPhase::Paused {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "snapshot",
                });
            }
            let handle = vm.vmm.clone().ok_or_else(|| {
                WorkerError::Vmm(format!("VM {vm_id} has no active VMM handle to snapshot"))
            })?;
            let prior_hot_chunks = vm
                .uffd_session
                .as_ref()
                .map(|s| s.recorded_hot_chunks())
                .unwrap_or_default();
            // Transition phase BEFORE dropping the shard lock so concurrent
            // `resume_vm` or `snapshot_vm` cannot corrupt an in-flight snapshot.
            vm.record.phase = VmPhase::Snapshotting;
            (
                handle,
                vm.vm_state_dir.clone(),
                vm.uid_slot,
                vm.record.resources.memory_mib,
                vm.record.organization_id.clone(),
                prior_hot_chunks,
            )
        };
        let _phase_guard = SnapshotPhaseGuard {
            shard: Arc::clone(self.shard_for(vm_id)),
            vm_id: vm_id.to_owned(),
        };

        // Stage inside the VM's Landlock-admitted state directory so the
        // confined VMM can write snapshot files without widening Landlock.
        let (vmm_uid, vmm_gid) = self.effective_vmm_uid_gid(vm_id, &uid_slot);
        let staging_dir = {
            let vm_state_dir = vm_state_dir.clone();
            let snapshot_id = req.snapshot_id.clone();
            tokio::task::spawn_blocking(move || -> Result<PathBuf, WorkerError> {
                let staging_parent = vm_state_dir.join("snapshots");
                fs::create_dir_all(&staging_parent).map_err(WorkerError::Io)?;
                // Reclaim ownership to root before `chmod` so repeated snapshots of
                // the same VM succeed without `CAP_FOWNER`.
                chown_if_root(&staging_parent, 0, 0)?;
                fs::set_permissions(&staging_parent, fs::Permissions::from_mode(0o700))
                    .map_err(WorkerError::Io)?;
                chown_if_root(&staging_parent, vmm_uid, vmm_gid)?;

                let staging_dir = staging_parent.join(&snapshot_id);
                if staging_dir.exists() {
                    fs::remove_dir_all(&staging_dir).map_err(WorkerError::Io)?;
                }
                fs::create_dir(&staging_dir).map_err(WorkerError::Io)?;
                fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700))
                    .map_err(WorkerError::Io)?;
                chown_if_root(&staging_dir, vmm_uid, vmm_gid)?;
                Ok(staging_dir)
            })
            .await
            .map_err(|err| WorkerError::Vmm(format!("snapshot staging task failed: {err}")))??
        };

        if let Err(err) = self.vmm.snapshot(vm_id, &handle, &staging_dir).await {
            let cleanup_dir = staging_dir.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = fs::remove_dir_all(&cleanup_dir);
            })
            .await;
            return Err(err);
        }

        let publish_result: Result<(u64, u64, Option<crate::uffd::ChunkManifest>), WorkerError> = {
            let staging_dir = staging_dir.clone();
            let target_dir = target_dir.clone();
            let vm_state_dir = vm_state_dir.clone();
            let snapshot_root = self.config.snapshot_root.clone();
            let snapshot_id = req.snapshot_id.clone();
            let chunk_size_bytes = self.disk_snapshots.chunk_size_bytes();
            tokio::task::spawn_blocking(move || {
                let res = (|| {
                    let (memory_nominal_bytes, memory_allocated_bytes) =
                        measure_snapshot_memory(&staging_dir, memory_mib)?;

                    // Index the sparse `memory-ranges` file via SEEK_DATA/SEEK_HOLE
                    // and persist a sealed `uffd-manifest.json` so peer workers and
                    // R2 uploads can serve chunks via `pread` without holding guest
                    // RAM in worker heap.
                    let mem_path = staging_dir.join(MEMORY_RANGES_FILENAME);
                    let indexed_manifest = if fs::symlink_metadata(&mem_path)
                        .is_ok_and(|meta| meta.file_type().is_file())
                    {
                        let manifest = index_sparse_memory_file_with_hot_chunks(
                            &mem_path,
                            &organization_id,
                            &snapshot_id,
                            chunk_size_bytes,
                            &prior_hot_chunks,
                            &[],
                        )?;
                        write_sealed_manifest(&staging_dir, &manifest)?;
                        Some(manifest)
                    } else {
                        None
                    };

                    // Copy the VM's disk image into the golden snapshot directory so
                    // subsequent CoW forks are self-contained even after the source VM
                    // is destroyed.
                    let source_disk = vm_state_dir.join("disk.raw");
                    let staged_disk = staging_dir.join("disk.raw");
                    if fs::symlink_metadata(&source_disk).is_ok() && !staged_disk.exists() {
                        #[cfg(target_os = "linux")]
                        crate::fs_guard::copy_regular_no_follow(&source_disk, &staged_disk, 0o600)
                            .map_err(WorkerError::Io)?;
                        #[cfg(not(target_os = "linux"))]
                        fs::copy(&source_disk, &staged_disk).map_err(WorkerError::Io)?;
                    }

                    // Seal snapshot files read-only (owned by root) so any unprivileged
                    // VM UID slot can CoW-restore from them without `CAP_FOWNER` and
                    // under `fs.protected_hardlinks=1`.
                    seal_snapshot_dir_readonly(&staging_dir)?;

                    ensure_snapshot_root_permissions(&snapshot_root)?;
                    fs::rename(&staging_dir, &target_dir).map_err(WorkerError::Io)?;
                    Ok((
                        memory_nominal_bytes,
                        memory_allocated_bytes,
                        indexed_manifest,
                    ))
                })();
                if res.is_err() {
                    let _ = fs::remove_dir_all(&staging_dir);
                }
                res
            })
            .await
            .map_err(|err| WorkerError::Vmm(format!("snapshot publish task failed: {err}")))?
        };

        let (memory_nominal_bytes, memory_allocated_bytes, indexed_manifest) = publish_result?;

        let uffd_present_chunks = if let Some(manifest) = indexed_manifest {
            let count = manifest.present_chunks.len();
            let final_mem_path = target_dir.join(MEMORY_RANGES_FILENAME);
            if let Some(cache) = self.nvme_cache.as_ref().map(Arc::clone) {
                let manifest_for_cache = manifest.clone();
                let mem_path_for_cache = final_mem_path.clone();
                let retain_res = tokio::task::spawn_blocking(move || {
                    cache.retain_snapshot_from_file(&manifest_for_cache, &mem_path_for_cache)
                })
                .await;
                match retain_res {
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        tracing::debug!(
                            vm_id,
                            snapshot_id = %req.snapshot_id,
                            error = %err,
                            "best-effort NVMe cache retention after snapshot failed"
                        );
                    }
                    Err(err) => {
                        tracing::debug!(
                            vm_id,
                            snapshot_id = %req.snapshot_id,
                            error = %err,
                            "best-effort NVMe cache retention task join failed"
                        );
                    }
                }
            }
            self.disk_snapshots
                .register_indexed(manifest, final_mem_path)?;
            Some(count)
        } else {
            None
        };

        Ok(SnapshotVmResponse {
            vm_id: vm_id.to_owned(),
            snapshot_id: req.snapshot_id,
            snapshot_dir: target_dir.display().to_string(),
            memory_nominal_bytes,
            memory_allocated_bytes,
            sparse: memory_allocated_bytes < memory_nominal_bytes,
            uffd_present_chunks,
        })
    }

    /// Delete a published golden snapshot directory from `snapshot_root`.
    pub fn delete_snapshot(&self, snapshot_id: &str) -> Result<(), WorkerError> {
        validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
        let target_dir = self.config.snapshot_root.join(snapshot_id);
        if !target_dir.exists() {
            return Err(WorkerError::NotFound(format!("snapshot {snapshot_id}")));
        }
        // Snapshot files are sealed read-only (`0o400`/`0o444`/`0o700`);
        // restore owner write permission on the directory before recursive removal.
        let _ = fs::set_permissions(&target_dir, fs::Permissions::from_mode(0o700));
        fs::remove_dir_all(&target_dir).map_err(WorkerError::Io)?;
        self.disk_snapshots.remove_snapshot(snapshot_id);
        self.chunk_store.remove_snapshot(snapshot_id);
        Ok(())
    }

    pub fn teardown_queue_stats(&self) -> (u64, u64) {
        self.teardown_queue.stats()
    }

    pub async fn drain_teardown_queue(&self) {
        self.teardown_queue.drain().await;
    }

    fn take_vm_for_destroy(&self, vm_id: &str) -> Result<Option<ManagedVm>, WorkerError> {
        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match shard.get(vm_id) {
            Some(ShardSlot::Provisioning | ShardSlot::Launching(_)) => {
                Err(WorkerError::InvalidStateTransition {
                    from: "creating",
                    action: "destroy",
                })
            }
            Some(ShardSlot::Ready(_)) => {
                if self.is_upgrading_vmm(vm_id) {
                    return Err(WorkerError::InvalidStateTransition {
                        from: "upgrading_vmm",
                        action: "destroy",
                    });
                }
                match shard.remove(vm_id) {
                    Some(ShardSlot::Ready(vm)) => Ok(Some(*vm)),
                    _ => Ok(None),
                }
            }
            None => Ok(None),
        }
    }

    fn disarm_vm_in_memory(&self, vm_id: &str, managed: &mut ManagedVm) {
        if let Some(proxy) = managed.api_proxy.take() {
            proxy.shutdown();
        }
        if let Some(direct_udp) = managed.direct_udp.take() {
            direct_udp.shutdown();
        }
        managed.record.direct_udp_endpoint = None;
        if let Some(session) = &managed.uffd_session {
            session.cancel_and_abort();
        }
        if let Some(staged) = &managed.pending_migration
            && let Some(task) = &staged.receive_task
        {
            task.abort();
        }
        self.tap_ebpf.detach_vm(vm_id);
        self.remove_control_manifest(vm_id);
        self.latest_telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        self.periodic_r2_backup_tracker.remove_vm(vm_id);
        self.periodic_r2_backup_hook.on_vm_destroyed(vm_id);
        self.teardown_queue
            .enqueue_dir_remove(crate::periodic_r2_backup::vm_backup_parent_dir(
                &self.config.snapshot_root,
                vm_id,
            ));
    }

    fn release_destroyed_vm_accounting(
        &self,
        vm_id: &str,
        uid_slot: UidSlot,
        phase: VmPhase,
        resources: crate::types::VmResources,
        is_reserved_cpu: bool,
        cgroup_destroyed: bool,
    ) {
        self.vmm.on_vm_cgroup_destroyed(vm_id, cgroup_destroyed);
        if cgroup_destroyed {
            self.uid_pool.release(uid_slot);
        } else {
            self.uid_pool.quarantine(uid_slot);
        }
        if phase == VmPhase::Stopped {
            self.active_vms.fetch_sub(1, Ordering::AcqRel);
        } else {
            self.release_capacity(resources.vcpus, resources.memory_mib, is_reserved_cpu);
        }
    }

    #[tracing::instrument(
        name = "metal_worker.destroy_vm",
        level = "debug",
        skip_all,
        fields(vm_id)
    )]
    pub async fn destroy_vm(&self, vm_id: &str) -> Result<(), WorkerError> {
        let Some(mut managed) = self.take_vm_for_destroy(vm_id)? else {
            return Ok(());
        };
        let is_confidential = managed.record.confidential || managed.confidential.is_some();
        let holder_owned = managed.holder_vm_token.is_some();
        let holder_teardown_id = managed.effective_holder_vm_id().to_owned();
        let net_egress_generation = managed.net_egress_generation;
        if let Some(egress_gen) = net_egress_generation {
            self.net_egress.begin_vm_teardown(vm_id, egress_gen);
        }
        self.disarm_vm_in_memory(vm_id, &mut managed);
        managed.credentials.wipe();
        let vmm_destroyed = if let Some(handle) = managed.vmm.take() {
            let backend_ok = match self.vmm.destroy(vm_id, &handle).await {
                Ok(()) => true,
                Err(err) => {
                    tracing::error!(
                        vm_id = %vm_id,
                        uid = managed.uid_slot.uid,
                        error = %err,
                        "VMM teardown failed during destroy_vm; quarantining UID slot"
                    );
                    false
                }
            };
            let holder_ok = if holder_owned && let Some(holder) = self.holder.as_ref() {
                match holder
                    .teardown_vm_async(holder_teardown_id.clone(), None)
                    .await
                {
                    Ok(_) => true,
                    Err(err) => {
                        tracing::error!(
                            vm_id = %vm_id,
                            holder_vm_id = %holder_teardown_id,
                            uid = managed.uid_slot.uid,
                            error = %err,
                            "holder TeardownVm failed during destroy_vm; quarantining UID slot"
                        );
                        false
                    }
                }
            } else {
                true
            };
            backend_ok && holder_ok
        } else if holder_owned && let Some(holder) = self.holder.as_ref() {
            holder
                .teardown_vm_async(holder_teardown_id, None)
                .await
                .is_ok()
        } else {
            true
        };
        // Detach TC egress policing and persistent volumes strictly AFTER
        // confirmed VMM/holder teardown so a still-running VM never gets an
        // unpoliced egress window and Cloud Hypervisor has released its
        // `lock_granularity=full` file lock (#8109).
        if vmm_destroyed {
            if let Some(egress_gen) = net_egress_generation {
                self.net_egress.detach_vm_generation(vm_id, egress_gen);
            }
            self.volumes.detach_all_for_vm(vm_id);
        } else {
            tracing::error!(
                vm_id = %vm_id,
                "retaining VolumeStore lock after failed VMM teardown during destroy_vm"
            );
        }
        let cgroups = Arc::clone(&self.cgroups);
        let netns = Arc::clone(&self.netns);
        let dm_thin = self.dm_thin.clone();
        let vm_id_owned = vm_id.to_owned();
        let uid = managed.uid_slot.uid;
        let cgroup = managed.cgroup.clone();
        let vm_netns = managed.netns;
        let cgroup_destroyed = tokio::task::spawn_blocking(move || {
            let ok = match cgroups.destroy(&cgroup) {
                Ok(()) => true,
                Err(err) => {
                    tracing::error!(
                        vm_id = %vm_id_owned,
                        uid,
                        cgroup = %cgroup.path.display(),
                        error = %err,
                        "cgroup teardown failed during destroy_vm; quarantining UID slot"
                    );
                    false
                }
            };
            if let Some(vm_netns) = vm_netns {
                let _ = netns.destroy(&vm_netns);
            }
            if let Some(pool) = dm_thin
                && let Err(err) = pool.remove_vm_volume(&vm_id_owned)
            {
                tracing::warn!(
                    vm_id = %vm_id_owned,
                    error = %err,
                    "failed to remove dm-thin LV during destroy_vm"
                );
            }
            ok
        })
        .await
        .unwrap_or(false);
        self.release_destroyed_vm_accounting(
            vm_id,
            managed.uid_slot,
            managed.record.phase,
            managed.record.resources,
            managed.dedicated_cpu || is_confidential,
            vmm_destroyed && cgroup_destroyed,
        );

        let vm_state_dir = managed.vm_state_dir;
        if is_confidential {
            // Confidential SEV-SNP VMs synchronously wipe all staged init_data
            // and per-VM directories before returning (#8399).
            let _ = tokio::task::spawn_blocking(move || {
                let _ = fs::remove_dir_all(&vm_state_dir);
            })
            .await;
        } else {
            // Offload recursive state-directory removal onto the bounded async
            // teardown queue so create/claim paths never stall (#8841).
            self.teardown_queue.enqueue_dir_remove(vm_state_dir);
        }
        Ok(())
    }

    /// Asynchronously destroy a standard VM off the caller's critical path
    /// (#8841): removes the VM from its shard and wipes credentials
    /// synchronously, then offloads VMM termination (`close(vm_fd)`), cgroup
    /// teardown, UID slot release/quarantine, capacity release, netns destroy,
    /// state directory removal, and dm-thin LV removal onto `teardown_queue`.
    /// Confidential SEV-SNP VMs always run synchronously for zero residue.
    #[tracing::instrument(
        name = "metal_worker.destroy_vm_async",
        level = "debug",
        skip_all,
        fields(vm_id)
    )]
    pub async fn destroy_vm_async(self: &Arc<Self>, vm_id: &str) -> Result<bool, WorkerError> {
        let Some(mut managed) = self.take_vm_for_destroy(vm_id)? else {
            return Ok(false);
        };
        let is_confidential = managed.record.confidential || managed.confidential.is_some();
        let has_attached_volumes = self.volumes.has_attached_volumes_for_vm(vm_id);
        let net_egress_generation = managed.net_egress_generation;
        if let Some(egress_gen) = net_egress_generation {
            self.net_egress.begin_vm_teardown(vm_id, egress_gen);
        }
        self.disarm_vm_in_memory(vm_id, &mut managed);
        managed.credentials.wipe();
        let uid_slot = managed.uid_slot;
        let phase = managed.record.phase;
        let resources = managed.record.resources;
        let is_reserved_cpu = managed.dedicated_cpu || is_confidential;
        let mut vmm_handle = managed.vmm.take();
        let cgroup = managed.cgroup;
        let vm_netns = managed.netns;
        let vm_state_dir = managed.vm_state_dir;
        if is_confidential {
            let vmm_destroyed = if let Some(handle) = vmm_handle.take() {
                match self.vmm.destroy(vm_id, &handle).await {
                    Ok(()) => true,
                    Err(err) => {
                        tracing::error!(
                            vm_id = %vm_id,
                            uid = uid_slot.uid,
                            error = %err,
                            "VMM teardown failed during confidential destroy_vm; quarantining UID slot"
                        );
                        false
                    }
                }
            } else {
                true
            };
            if vmm_destroyed {
                if let Some(egress_gen) = net_egress_generation {
                    self.net_egress.detach_vm_generation(vm_id, egress_gen);
                }
                self.volumes.detach_all_for_vm(vm_id);
            } else {
                tracing::error!(
                    vm_id = %vm_id,
                    "retaining VolumeStore lock after failed confidential VMM teardown during destroy_vm_async"
                );
            }
            let cgroups = Arc::clone(&self.cgroups);
            let netns = Arc::clone(&self.netns);
            let dm_thin = self.dm_thin.clone();
            let vm_id_owned = vm_id.to_owned();
            let uid = uid_slot.uid;
            let cgroup_destroyed = tokio::task::spawn_blocking(move || {
                let ok = match cgroups.destroy(&cgroup) {
                    Ok(()) => true,
                    Err(err) => {
                        tracing::error!(
                            vm_id = %vm_id_owned,
                            uid,
                            cgroup = %cgroup.path.display(),
                            error = %err,
                            "cgroup teardown failed during confidential destroy_vm; quarantining UID slot"
                        );
                        false
                    }
                };
                if let Some(vm_netns) = vm_netns {
                    let _ = netns.destroy(&vm_netns);
                }
                let _ = fs::remove_dir_all(&vm_state_dir);
                if let Some(pool) = dm_thin {
                    let _ = pool.remove_vm_volume(&vm_id_owned);
                }
                ok
            })
            .await
            .unwrap_or(false);
            self.release_destroyed_vm_accounting(
                vm_id,
                uid_slot,
                phase,
                resources,
                is_reserved_cpu,
                vmm_destroyed && cgroup_destroyed,
            );
            return Ok(true);
        }

        // Wait synchronously for VMM teardown + volume detach when volumes are
        // attached so immediate reattach never races with a live VMM (#8109);
        // fence volume/egress detach to run once so async cleanup never strips
        // a newly recreated same-vm_id VM's locks.
        let mut vmm_destroyed = true;
        if has_attached_volumes {
            if let Some(handle) = vmm_handle.take()
                && let Err(err) = self.vmm.destroy(vm_id, &handle).await
            {
                tracing::error!(
                    vm_id = %vm_id,
                    uid = uid_slot.uid,
                    error = %err,
                    "VMM teardown failed during destroy_vm_async; quarantining UID slot"
                );
                vmm_destroyed = false;
            }
            if vmm_destroyed {
                if let Some(egress_gen) = net_egress_generation {
                    self.net_egress.detach_vm_generation(vm_id, egress_gen);
                }
                self.volumes.detach_all_for_vm(vm_id);
            } else {
                tracing::error!(
                    vm_id = %vm_id,
                    "retaining VolumeStore lock after failed VMM teardown during destroy_vm_async"
                );
            }
        }

        let manager = Arc::clone(self);
        let vm_id_owned = vm_id.to_owned();
        self.teardown_queue.enqueue(async move {
            if !has_attached_volumes {
                if let Some(handle) = vmm_handle
                    && let Err(err) = manager.vmm.destroy(&vm_id_owned, &handle).await
                {
                    tracing::error!(
                        vm_id = %vm_id_owned,
                        uid = uid_slot.uid,
                        error = %err,
                        "VMM teardown failed during async destroy_vm; quarantining UID slot"
                    );
                    vmm_destroyed = false;
                }
                if vmm_destroyed && let Some(egress_gen) = net_egress_generation {
                    manager
                        .net_egress
                        .detach_vm_generation(&vm_id_owned, egress_gen);
                }
            }
            let cgroups = Arc::clone(&manager.cgroups);
            let netns = Arc::clone(&manager.netns);
            let dm_thin = manager.dm_thin.clone();
            let vm_id_bg = vm_id_owned.clone();
            let uid = uid_slot.uid;
            let cgroup_destroyed = tokio::task::spawn_blocking(move || {
                let ok = match cgroups.destroy(&cgroup) {
                    Ok(()) => true,
                    Err(err) => {
                        tracing::error!(
                            vm_id = %vm_id_bg,
                            uid,
                            cgroup = %cgroup.path.display(),
                            error = %err,
                            "cgroup teardown failed during async destroy_vm; quarantining UID slot"
                        );
                        false
                    }
                };
                if let Some(vm_netns) = vm_netns {
                    let _ = netns.destroy(&vm_netns);
                }
                let _ = fs::remove_dir_all(&vm_state_dir);
                if let Some(pool) = dm_thin
                    && let Err(err) = pool.remove_vm_volume(&vm_id_bg)
                {
                    tracing::warn!(
                        vm_id = %vm_id_bg,
                        error = %err,
                        "failed to remove dm-thin LV during async destroy_vm"
                    );
                }
                ok
            })
            .await
            .unwrap_or(false);
            // Release/quarantine UID slot and compute capacity ONLY after
            // VMM and cgroup teardown finish so no surviving process or
            // leftover engine_root can collide with a future tenant's UID.
            manager.release_destroyed_vm_accounting(
                &vm_id_owned,
                uid_slot,
                phase,
                resources,
                is_reserved_cpu,
                vmm_destroyed && cgroup_destroyed,
            );
        });
        Ok(true)
    }

    pub fn attest_vm(&self, req: &AttestRequest) -> Result<AttestResponse, WorkerError> {
        let shard = self
            .shard_for(&req.vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (record, credentials) = match shard.get(&req.vm_id) {
            Some(ShardSlot::Ready(vm)) => {
                if vm.pending_migration.is_some() {
                    return Err(WorkerError::EpochFencingViolation(format!(
                        "VM {} is staged for migration and not yet epoch-committed",
                        req.vm_id
                    )));
                }
                if matches!(vm.record.phase, VmPhase::Fenced | VmPhase::Terminated) {
                    return Err(WorkerError::Unauthorized);
                }
                (&vm.record, &vm.credentials)
            }
            Some(ShardSlot::Launching(vm)) => (&vm.record, &vm.credentials),
            _ => {
                if let Some(fenced_epoch) = self.fenced_epoch_for(&req.vm_id) {
                    return Err(WorkerError::StaleEpoch {
                        vm_id: req.vm_id.clone(),
                        active_epoch: fenced_epoch.saturating_add(1),
                        presented_epoch: fenced_epoch,
                    });
                }
                return Err(WorkerError::NotFound(req.vm_id.clone()));
            }
        };
        let valid = match req.token_kind {
            AttestTokenKind::Daemon => credentials.verify_daemon_token(&req.daemon_token),
            AttestTokenKind::Egress => credentials.verify_egress_token(&req.daemon_token),
            AttestTokenKind::SandboxApiProxy => {
                credentials.verify_sandbox_api_token(&req.daemon_token)
            }
        };
        if !valid {
            return Err(WorkerError::Unauthorized);
        }
        if let Some(fenced_epoch) = self.fenced_epoch_for(&req.vm_id)
            && record.migration_epoch <= fenced_epoch
        {
            return Err(WorkerError::StaleEpoch {
                vm_id: req.vm_id.clone(),
                active_epoch: fenced_epoch.saturating_add(1),
                presented_epoch: record.migration_epoch,
            });
        }
        if let Some(presented_epoch) = req.presented_epoch
            && presented_epoch < record.migration_epoch
        {
            return Err(WorkerError::StaleEpoch {
                vm_id: req.vm_id.clone(),
                active_epoch: record.migration_epoch,
                presented_epoch,
            });
        }
        if let Some(overlay) = &self.overlay
            && let Some(route) = overlay.lookup_by_vm(&req.vm_id)
            && (route.active_epoch > record.migration_epoch
                || route.owner_node != self.config.node_name)
        {
            return Err(WorkerError::StaleEpoch {
                vm_id: req.vm_id.clone(),
                active_epoch: route.active_epoch,
                presented_epoch: record.migration_epoch,
            });
        }
        Ok(AttestResponse {
            record: record.clone(),
        })
    }

    /// Resolve the confined host-side Cloud Hypervisor hybrid vsock Unix socket
    /// target (root dir, socket path, expected peer UID) for a running, unfenced VM.
    pub fn vm_vsock_target(&self, vm_id: &str) -> Result<VmVsockTarget, WorkerError> {
        let shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => {
                if let Some(fenced_epoch) = self.fenced_epoch_for(vm_id) {
                    return Err(WorkerError::StaleEpoch {
                        vm_id: vm_id.to_owned(),
                        active_epoch: fenced_epoch.saturating_add(1),
                        presented_epoch: fenced_epoch,
                    });
                }
                return Err(WorkerError::NotFound(vm_id.to_owned()));
            }
        };
        if vm.pending_migration.is_some() {
            return Err(WorkerError::EpochFencingViolation(format!(
                "VM {vm_id} is staged for migration and cannot accept tunnel connections"
            )));
        }
        if vm.record.phase != VmPhase::Running || vm.vmm.is_none() {
            return Err(WorkerError::InvalidStateTransition {
                from: if vm.vmm.is_none() && vm.record.phase == VmPhase::Running {
                    "stopping"
                } else {
                    vm.record.phase.as_str()
                },
                action: "connect",
            });
        }
        Ok(self.resolve_vm_vsock_target(vm_id, &vm.vm_state_dir, vm.uid_slot.uid))
    }

    fn resolve_vm_vsock_target(
        &self,
        vm_id: &str,
        vm_state_dir: &Path,
        fallback_uid: u32,
    ) -> VmVsockTarget {
        let (root_dir, socket_path, owner_uid) =
            self.vmm.vsock_socket(vm_id).unwrap_or_else(|| {
                (
                    vm_state_dir.to_path_buf(),
                    vm_state_dir.join("vsock.sock"),
                    fallback_uid,
                )
            });
        #[cfg(target_os = "linux")]
        let expected_uid = if crate::fs_guard::is_effective_root()
            && self.vmm.requires_existing_artifact_paths()
        {
            owner_uid
        } else {
            crate::fs_guard::current_euid()
        };
        #[cfg(not(target_os = "linux"))]
        let expected_uid = owner_uid;

        VmVsockTarget {
            root_dir,
            socket_path,
            expected_uid,
        }
    }

    /// Resolve the host-side Cloud Hypervisor hybrid vsock Unix socket path
    /// for a running, unfenced VM.
    pub fn vm_vsock_socket(&self, vm_id: &str) -> Result<PathBuf, WorkerError> {
        Ok(self.vm_vsock_target(vm_id)?.socket_path)
    }

    /// Return whether `vm_id` is a confidential AMD SEV-SNP VM.
    pub fn is_vm_confidential(&self, vm_id: &str) -> Result<bool, WorkerError> {
        let shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match shard.get(vm_id) {
            Some(ShardSlot::Ready(vm)) => Ok(vm.record.confidential),
            Some(ShardSlot::Launching(vm)) => Ok(vm.record.confidential),
            _ => Err(WorkerError::NotFound(vm_id.to_owned())),
        }
    }

    /// Whether this node is currently cordoned for maintenance/drain.
    pub fn is_cordoned(&self) -> bool {
        self.cordoned.load(Ordering::Acquire)
    }

    /// Cordon this worker so new VM creates and incoming migrations are
    /// rejected with `503 CapacityExceeded`, pause warm-pool replenishment,
    /// and evict idle warm standbys so the node drains cleanly before reboot.
    pub async fn cordon_node(&self) -> crate::types::NodeCordonResponse {
        self.cordoned.store(true, Ordering::Release);
        self.vmm.set_warm_pool_paused(true);
        let evicted = self
            .vmm
            .evict_idle_warm_standbys(u32::MAX, None, self.per_vm_memory_overhead_mib)
            .await;
        if evicted.evicted_count > 0 {
            tracing::info!(
                node = %self.config.node_name,
                evicted_standbys = evicted.evicted_count,
                reclaimed_mib = evicted.reclaimed_mib,
                "drained idle warm-pool standbys on node cordon"
            );
        }
        self.notify_capacity_changed();
        crate::types::NodeCordonResponse {
            node_name: self.config.node_name.clone(),
            cordoned: true,
            active_vms: self.active_vms.load(Ordering::Acquire),
        }
    }

    /// Uncordon this worker to resume normal VM placement and warm-pool refill.
    pub fn uncordon_node(&self) -> crate::types::NodeCordonResponse {
        self.cordoned.store(false, Ordering::Release);
        self.vmm.set_warm_pool_paused(false);
        self.notify_capacity_changed();
        crate::types::NodeCordonResponse {
            node_name: self.config.node_name.clone(),
            cordoned: false,
            active_vms: self.active_vms.load(Ordering::Acquire),
        }
    }

    pub fn capacity(&self) -> NodeCapacity {
        self.capacity_with_inline_async_access(self.vmm.cached_inline_async_access())
    }

    /// Snapshot node capacity after ensuring the backend's guest capability
    /// probe (`inline_async_access`) has completed.
    pub async fn capacity_async(&self) -> NodeCapacity {
        let inline_async_access = self.vmm.supports_inline_async_access().await;
        self.capacity_with_inline_async_access(inline_async_access)
    }

    fn capacity_with_inline_async_access(&self, inline_async_access: bool) -> NodeCapacity {
        let effective_total_mib = self.refresh_effective_total_memory_mib();
        let (warm_pool, cached_oci_images) = self.vmm.scheduler_hints();
        let active_memory_mib = self.used_memory_mib.load(Ordering::Acquire);
        let warm_pool_memory_mib = self
            .vmm
            .warm_pool_memory_mib(self.per_vm_memory_overhead_mib);
        let representative_slot_guest_mib = warm_pool
            .iter()
            .map(|slot| slot.memory_mib)
            .max()
            .unwrap_or(1_024);
        let used_memory_mib = self
            .worker_memory_headroom_mib
            .saturating_add(active_memory_mib)
            .saturating_add(warm_pool_memory_mib);
        let pressure = self.cgroups.worker_memory_pressure();
        let budget = self.memory_budget();
        let schedulable_memory_mib = if !budget.real_rss_within_admission_bound(pressure) {
            Some(0)
        } else {
            let (effective_ratio, _) = budget.effective_overcommit_ratio(false, pressure);
            if effective_ratio.is_overcommitted() {
                let reserved_base_mib = self
                    .worker_memory_headroom_mib
                    .saturating_add(warm_pool_memory_mib);
                let physical_allocatable_for_active_mib =
                    effective_total_mib.saturating_sub(reserved_base_mib);
                let allocatable_for_active_mib =
                    effective_ratio.scale_mib(physical_allocatable_for_active_mib);
                Some(reserved_base_mib.saturating_add(allocatable_for_active_mib))
            } else {
                None
            }
        };
        let mut active_vms_by_org = BTreeMap::new();
        for shard in &self.shards {
            let guard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            for slot in guard.values() {
                let record = match slot {
                    ShardSlot::Ready(vm) => &vm.record,
                    ShardSlot::Launching(vm) => &vm.record,
                    ShardSlot::Provisioning => continue,
                };
                if matches!(
                    record.phase,
                    VmPhase::Creating | VmPhase::Running | VmPhase::Paused | VmPhase::Migrating
                ) {
                    let count = active_vms_by_org
                        .entry(record.organization_id.clone())
                        .or_insert(0_u32);
                    *count = count.saturating_add(1);
                }
            }
        }
        let disk_pressure = self
            .nvme_evictor
            .as_ref()
            .map(|evictor| evictor.disk_pressure_snapshot());
        let disk_pressured = disk_pressure.is_some_and(|snap| snap.pressured);
        let nvme_used_percent = disk_pressure
            .and_then(|snap| snap.stats)
            .and_then(|stats| u8::try_from(stats.used_percent()).ok());
        let nvme_available_bytes = disk_pressure
            .and_then(|snap| snap.stats)
            .map(|stats| stats.available_bytes);
        let vcpu_usage = self.vcpu_accounting.snapshot();
        let shared_pool_vcpus = CpuVcpuAccounting::shared_pool_ceiling_for(
            self.config.total_vcpus,
            vcpu_usage.reserved,
            self.cpu_overcommit_ratio,
        );
        let schedulable_vcpus = self
            .cpu_overcommit_ratio
            .is_overcommitted()
            .then_some(vcpu_usage.reserved.saturating_add(shared_pool_vcpus));
        let cpu_overcommit_ratio_bps = self
            .cpu_overcommit_ratio
            .is_overcommitted()
            .then_some(self.cpu_overcommit_ratio.as_bps());
        NodeCapacity {
            node_name: self.config.node_name.clone(),
            total_vcpus: self.config.total_vcpus,
            used_vcpus: vcpu_usage.total(),
            reserved_vcpus: vcpu_usage.reserved,
            schedulable_vcpus,
            cpu_overcommit_ratio_bps,
            total_memory_mib: effective_total_mib,
            used_memory_mib,
            schedulable_memory_mib,
            max_vms: self.config.max_vms,
            active_vms: self.active_vms.load(Ordering::Acquire),
            pagemap_verified: self.pagemap_verified,
            uffd_available: self.uffd_available,
            sev_snp_capable: self.sev_snp_capable,
            inline_async_access,
            shared_memory_disabled: true,
            custom_kernel_modules: false,
            warm_pool,
            warm_pool_memory_mib: Some(warm_pool_memory_mib),
            warm_pool_slot_memory_mib: Some(self.vmm.warm_pool_slot_memory_mib(
                representative_slot_guest_mib,
                proportional_vmm_overhead_mib(representative_slot_guest_mib),
            )),
            cached_oci_images,
            active_vms_by_org,
            cordoned: self.is_cordoned(),
            disk_pressured,
            nvme_used_percent,
            nvme_available_bytes,
            transport_zone: self.transport_zone.clone(),
        }
    }
}

fn measure_snapshot_memory(
    snapshot_dir: &Path,
    memory_mib: u32,
) -> Result<(u64, u64), WorkerError> {
    let mem_path = snapshot_dir.join("memory-ranges");
    if let Ok(meta) = fs::symlink_metadata(&mem_path) {
        if !meta.file_type().is_file() {
            return Err(WorkerError::Vmm(format!(
                "refusing non-regular snapshot memory file {}",
                mem_path.display()
            )));
        }
        return Ok((meta.len(), meta.blocks().saturating_mul(512)));
    }
    let mut nominal = 0_u64;
    let mut allocated = 0_u64;
    for entry in fs::read_dir(snapshot_dir).map_err(WorkerError::Io)? {
        let entry = entry.map_err(WorkerError::Io)?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with("memory-range") {
            let meta = fs::symlink_metadata(entry.path()).map_err(WorkerError::Io)?;
            if !meta.file_type().is_file() {
                return Err(WorkerError::Vmm(format!(
                    "refusing non-regular snapshot memory file {}",
                    entry.path().display()
                )));
            }
            nominal = nominal.saturating_add(meta.len());
            allocated = allocated.saturating_add(meta.blocks().saturating_mul(512));
        }
    }
    if nominal > 0 {
        return Ok((nominal, allocated));
    }
    let fallback = u64::from(memory_mib).saturating_mul(1024 * 1024);
    Ok((fallback, fallback))
}

pub(crate) fn ensure_snapshot_root_permissions(snapshot_root: &Path) -> Result<(), WorkerError> {
    fs::create_dir_all(snapshot_root).map_err(WorkerError::Io)?;
    chown_if_root(snapshot_root, 0, 0)?;
    fs::set_permissions(snapshot_root, fs::Permissions::from_mode(0o711))
        .map_err(WorkerError::Io)?;
    Ok(())
}

pub(crate) fn seal_snapshot_dir_readonly(dir: &Path) -> Result<(), WorkerError> {
    #[cfg(target_os = "linux")]
    {
        crate::fs_guard::seal_dir_tree_fd_with_shared_ro_files(
            dir,
            Some((0, 0)),
            0o700,
            0o400,
            &[MEMORY_RANGES_FILENAME],
            false,
            None,
        )?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        for entry in fs::read_dir(dir).map_err(WorkerError::Io)? {
            let entry = entry.map_err(WorkerError::Io)?;
            let path = entry.path();
            if entry.file_type().map_err(WorkerError::Io)?.is_file() {
                let mode = if entry.file_name() == MEMORY_RANGES_FILENAME {
                    0o444
                } else {
                    0o400
                };
                chown_if_root(&path, 0, 0)?;
                fs::set_permissions(&path, fs::Permissions::from_mode(mode))
                    .map_err(WorkerError::Io)?;
            }
        }
        chown_if_root(dir, 0, 0)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(WorkerError::Io)?;
        Ok(())
    }
}

/// Prepare an isolated per-VM restore directory under `vm_state_dir/restore`
/// that hardlinks read-only golden memory/state files (preserving zero-copy
/// `MAP_PRIVATE` CoW page-cache sharing across forks) while giving the forked
/// VM its own private `disk.raw` and rewritten `config.json`.
fn prepare_cow_restore_dir(
    golden_dir: &Path,
    vm_state_dir: &Path,
    disk_path: &Path,
    uid_slot: UidSlot,
    is_confidential: bool,
) -> Result<PathBuf, WorkerError> {
    let restore_dir = vm_state_dir.join("restore");
    fs::create_dir_all(&restore_dir).map_err(WorkerError::Io)?;
    chown_if_root(&restore_dir, 0, 0)?;
    fs::set_permissions(&restore_dir, fs::Permissions::from_mode(0o700))
        .map_err(WorkerError::Io)?;
    chown_if_root(&restore_dir, uid_slot.uid, uid_slot.gid)?;

    let golden_disk = golden_dir.join("disk.raw");
    if golden_disk.exists() {
        crate::disk_io::copy_regular_reflink_or_sparse(&golden_disk, disk_path, 0o600, false)
            .map_err(WorkerError::Io)?;
        chown_if_root(disk_path, uid_slot.uid, uid_slot.gid)?;
    }

    for entry in fs::read_dir(golden_dir).map_err(WorkerError::Io)? {
        let entry = entry.map_err(WorkerError::Io)?;
        if !entry.file_type().map_err(WorkerError::Io)?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "disk.raw" {
            continue;
        }
        let src = entry.path();
        let dst = restore_dir.join(&name);
        if name_str == "config.json" {
            let raw = fs::read(&src).map_err(WorkerError::Io)?;
            let mut value: serde_json::Value = serde_json::from_slice(&raw)
                .map_err(|err| WorkerError::Vmm(format!("parse snapshot config.json: {err}")))?;
            if let Some(disks) = value
                .get_mut("disks")
                .and_then(serde_json::Value::as_array_mut)
            {
                let target_disk = disk_path.display().to_string();
                for disk in disks {
                    if let Some(obj) = disk.as_object_mut()
                        && obj.contains_key("path")
                    {
                        obj.insert(
                            "path".to_owned(),
                            serde_json::Value::String(target_disk.clone()),
                        );
                    }
                }
            }
            if let Some(rules) = value
                .get_mut("landlock_rules")
                .and_then(serde_json::Value::as_array_mut)
            {
                let target_state_dir = vm_state_dir.display().to_string();
                *rules = vec![serde_json::json!({
                    "path": target_state_dir,
                    "access": "rw"
                })];
            }
            let encoded = serde_json::to_vec(&value)
                .map_err(|err| WorkerError::Vmm(format!("encode restore config.json: {err}")))?;
            fs::write(&dst, encoded).map_err(WorkerError::Io)?;
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o400))
                .map_err(WorkerError::Io)?;
            chown_if_root(&dst, uid_slot.uid, uid_slot.gid)?;
        } else if !is_confidential
            && crate::fs_guard::is_sealed_shared_ro_file_no_follow(&src)
            && fs::hard_link(&src, &dst).is_ok()
        {
            // Share sealed root-owned `0o444` RO memory/state files directly
            // without cloning or transferring ownership to the tenant UID.
        } else {
            crate::disk_io::copy_regular_reflink_or_sparse(&src, &dst, 0o400, false)
                .map_err(WorkerError::Io)?;
            chown_if_root(&dst, uid_slot.uid, uid_slot.gid)?;
        }
    }

    Ok(restore_dir)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use tokio::sync::Notify;

    use super::*;
    use crate::cgroup::InMemoryCgroupManager;
    use crate::ch_api::MigrationTransportUrl;
    use crate::netns::InMemoryNetnsManager;
    use crate::types::{AttestRequest, AttestTokenKind, CreateVmRequest, LaunchMode, VmResources};
    use crate::uid_pool::DEFAULT_UID_BASE;
    use crate::vmm::{MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec};

    struct ControlledVmmBackend {
        started: Notify,
        release: Notify,
        fail_launch: AtomicBool,
    }

    #[async_trait]
    impl VmmBackend for ControlledVmmBackend {
        async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
            self.started.notify_one();
            self.release.notified().await;
            if self.fail_launch.load(Ordering::SeqCst) {
                return Err(WorkerError::Vmm("synthetic launch failure".into()));
            }
            Ok(VmmHandle {
                pid: 42_000,
                api_socket: spec.vm_state_dir.join("ch.sock"),
            })
        }

        async fn pause(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn resume(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn snapshot(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination_dir: &Path,
        ) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn receive_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _receiver_url: &MigrationTransportUrl,
        ) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn send_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination_url: &MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, WorkerError> {
            Ok(MigrationTransferStats {
                bytes_transferred: 0,
                transfer_duration_ms: 0,
                sparse_pagemap_enabled: true,
            })
        }

        async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }

        fn verify_pagemap(&self) -> Result<bool, WorkerError> {
            Ok(true)
        }

        fn requires_existing_artifact_paths(&self) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn failed_launch_releases_launching_slot_and_clears_attestation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let kernel_path = dir.path().join("vmlinux");
        std::fs::write(&kernel_path, b"synthetic-kernel").expect("write dummy kernel");
        let vmm = Arc::new(ControlledVmmBackend {
            started: Notify::new(),
            release: Notify::new(),
            fail_launch: AtomicBool::new(true),
        });
        let manager = Arc::new(
            MetalVmManager::new(
                WorkerConfig {
                    node_name: "metal-test-0".into(),
                    state_root: dir.path().to_path_buf(),
                    kernel_path,
                    snapshot_root: dir.path().join("snapshots"),
                    total_vcpus: 8,
                    total_memory_mib: 8192,
                    max_vms: 8,
                    uid_base: DEFAULT_UID_BASE,
                },
                Arc::new(InMemoryCgroupManager::default()),
                Arc::new(InMemoryNetnsManager::default()),
                Arc::clone(&vmm) as Arc<dyn VmmBackend>,
            )
            .expect("init manager"),
        );

        let make_req = || CreateVmRequest {
            vm_id: "sandbox-launch-cleanup".into(),
            environment_id: "env-launch-cleanup".into(),
            organization_id: "org-test".into(),
            claim_uid: "11111111-1111-4111-8111-111111111111".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 1024,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "daemon-tok-valid".into(),
            egress_token: "egress-tok-valid".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        };

        let mgr_task = Arc::clone(&manager);
        let create_handle = tokio::spawn(async move { mgr_task.create_vm(make_req()).await });

        // Wait until vmm.launch() is executing with ShardSlot::Launching installed.
        tokio::time::timeout(Duration::from_secs(5), vmm.started.notified())
            .await
            .expect("vmm.launch must start promptly");

        let launching = manager
            .get_vm("sandbox-launch-cleanup")
            .expect("get_vm during launch");
        assert_eq!(launching.phase, VmPhase::Creating);
        manager
            .attest_vm(&AttestRequest {
                vm_id: "sandbox-launch-cleanup".into(),
                daemon_token: "daemon-tok-valid".into(),
                token_kind: AttestTokenKind::Daemon,
                presented_epoch: None,
            })
            .expect("attest_vm succeeds during launch with valid token");
        assert!(matches!(
            manager.attest_vm(&AttestRequest {
                vm_id: "sandbox-launch-cleanup".into(),
                daemon_token: "wrong-token".into(),
                token_kind: AttestTokenKind::Daemon,
                presented_epoch: None,
            }),
            Err(WorkerError::Unauthorized)
        ));

        // Fail launch and ensure ShardSlot::Launching is completely removed.
        vmm.release.notify_one();
        let err = create_handle
            .await
            .expect("join create")
            .expect_err("launch must fail");
        assert!(matches!(err, WorkerError::Vmm(_)));

        assert!(matches!(
            manager.get_vm("sandbox-launch-cleanup"),
            Err(WorkerError::NotFound(_))
        ));
        assert!(matches!(
            manager.attest_vm(&AttestRequest {
                vm_id: "sandbox-launch-cleanup".into(),
                daemon_token: "daemon-tok-valid".into(),
                token_kind: AttestTokenKind::Daemon,
                presented_epoch: None,
            }),
            Err(WorkerError::NotFound(_))
        ));

        // A subsequent retry create_vm with the same vm_id must succeed cleanly.
        vmm.fail_launch.store(false, Ordering::SeqCst);
        let mgr_retry = Arc::clone(&manager);
        let retry_handle = tokio::spawn(async move { mgr_retry.create_vm(make_req()).await });
        tokio::time::timeout(Duration::from_secs(5), vmm.started.notified())
            .await
            .expect("retry vmm.launch must start promptly");
        vmm.release.notify_one();
        let record = retry_handle
            .await
            .expect("join retry")
            .expect("retry create_vm succeeds after failed launch cleanup");
        assert_eq!(record.phase, VmPhase::Running);
    }

    #[tokio::test]
    async fn cpu_shape_enforces_exact_requested_vcpus_even_when_burst_configured() {
        for requested in [1, 2, 4, 8, 12] {
            assert_eq!(
                MetalVmManager::effective_burst_vcpus(requested, false, 0, 128),
                requested
            );
            assert_eq!(
                MetalVmManager::effective_burst_vcpus(requested, false, 8, 128),
                requested
            );
            assert_eq!(
                MetalVmManager::effective_burst_vcpus(requested, false, 16, 128),
                requested
            );
            assert_eq!(
                MetalVmManager::effective_burst_vcpus(requested, true, 16, 128),
                requested
            );
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let vmm = Arc::new(crate::vmm::InProcessVmmBackend::default());
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-cpu-shape-test".into(),
                state_root: tmp.path().join("state"),
                kernel_path: tmp.path().join("vmlinux"),
                snapshot_root: tmp.path().join("snapshots"),
                total_vcpus: 16,
                total_memory_mib: 32_768,
                max_vms: 16,
                uid_base: 210_000,
            },
            Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
            Arc::new(crate::netns::InMemoryNetnsManager::default()),
            vmm,
        )
        .expect("manager")
        .with_cpu_burst_max_vcpus(8);

        let vm = manager
            .create_vm(CreateVmRequest {
                vm_id: "sandbox-sm-1".into(),
                environment_id: "env-sm-1".into(),
                organization_id: "org-1".into(),
                claim_uid: "claim-sm-1".into(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 1024,
                    disk_gib: 20,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: "daemon-tok-sm-1".into(),
                egress_token: "egress-tok-sm-1".into(),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: None,
                tenant_vni: None,
                migration_epoch: None,
                dedicated_cpu: false,
                inline_binding: None,
                confidential: None,
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await
            .expect("create sm VM");
        assert_eq!(vm.resources.vcpus, 1);
        assert_eq!(vm.burst_vcpus, None);
        assert_eq!(manager.capacity().used_vcpus, 1);

        manager.stop_vm("sandbox-sm-1").await.expect("stop");
        let resumed = manager.start_vm("sandbox-sm-1").await.expect("start");
        assert_eq!(resumed.burst_vcpus, None);
        assert_eq!(resumed.resources.vcpus, 1);
    }

    #[tokio::test]
    async fn cancelled_create_vm_releases_capacity_uid_and_launching_slot() {
        struct HangingLaunchVmm {
            started: Arc<tokio::sync::Notify>,
            allow_complete: Arc<std::sync::atomic::AtomicBool>,
        }

        #[async_trait::async_trait]
        impl VmmBackend for HangingLaunchVmm {
            async fn launch(&self, _spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
                self.started.notify_one();
                if self.allow_complete.load(Ordering::Acquire) {
                    return Ok(VmmHandle {
                        pid: 4242,
                        api_socket: PathBuf::from("/tmp/mock-vmm.sock"),
                    });
                }
                std::future::pending::<Result<VmmHandle, WorkerError>>().await
            }

            async fn pause(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }

            async fn resume(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }

            async fn snapshot(
                &self,
                _vm_id: &str,
                _handle: &VmmHandle,
                _destination_dir: &Path,
            ) -> Result<(), WorkerError> {
                Ok(())
            }

            async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }

            async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }

            async fn receive_migration(
                &self,
                _vm_id: &str,
                _handle: &VmmHandle,
                _receiver_url: &MigrationTransportUrl,
            ) -> Result<(), WorkerError> {
                Ok(())
            }

            async fn send_migration(
                &self,
                _vm_id: &str,
                _handle: &VmmHandle,
                _destination_url: &MigrationTransportUrl,
            ) -> Result<crate::vmm::MigrationTransferStats, WorkerError> {
                Ok(crate::vmm::MigrationTransferStats {
                    bytes_transferred: 0,
                    transfer_duration_ms: 0,
                    sparse_pagemap_enabled: false,
                })
            }

            fn verify_pagemap(&self) -> Result<bool, WorkerError> {
                Ok(true)
            }

            fn requires_existing_artifact_paths(&self) -> bool {
                false
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let started = Arc::new(tokio::sync::Notify::new());
        let allow_complete = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let vmm = Arc::new(HangingLaunchVmm {
            started: Arc::clone(&started),
            allow_complete: Arc::clone(&allow_complete),
        });
        let manager = Arc::new(
            MetalVmManager::new(
                WorkerConfig {
                    node_name: "metal-cancel-0".into(),
                    state_root: dir.path().join("state"),
                    kernel_path: dir.path().join("vmlinux"),
                    snapshot_root: dir.path().join("snapshots"),
                    total_vcpus: 4,
                    total_memory_mib: 8192
                        + DEFAULT_WORKER_MEMORY_HEADROOM_MIB
                        + PER_VM_MEMORY_OVERHEAD_MIB,
                    max_vms: 2,
                    uid_base: 210_000,
                },
                Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
                Arc::new(crate::netns::InMemoryNetnsManager::default()),
                vmm,
            )
            .expect("manager"),
        );

        let make_req = || CreateVmRequest {
            vm_id: "sandbox-cancel-1".into(),
            environment_id: "env-cancel-1".into(),
            organization_id: "org-cancel-1".into(),
            claim_uid: "claim-cancel-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 4,
                memory_mib: 8192,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "daemon-tok-cancel".into(),
            egress_token: "egress-tok-cancel".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: Some("ubuntu:24.04".into()),
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        };

        // Start create_vm, wait until vmm.launch() is active (so capacity, UID,
        // credentials, and ShardSlot::Launching are all reserved), then abort/drop
        // the future to simulate an HTTP client timeout or disconnect.
        let mgr_task = Arc::clone(&manager);
        let handle = tokio::spawn(async move { mgr_task.create_vm(make_req()).await });
        started.notified().await;
        assert_eq!(
            manager.capacity().used_memory_mib,
            DEFAULT_WORKER_MEMORY_HEADROOM_MIB + vm_proportional_memory_footprint_mib(8192)
        );
        assert!(manager.get_vm("sandbox-cancel-1").is_ok());

        handle.abort();
        let _ = handle.await;

        // Every reserved resource must be released immediately on drop.
        let cap = manager.capacity();
        assert_eq!(cap.used_memory_mib, DEFAULT_WORKER_MEMORY_HEADROOM_MIB);
        assert_eq!(cap.used_vcpus, 0);
        assert_eq!(cap.active_vms, 0);
        assert!(matches!(
            manager.get_vm("sandbox-cancel-1"),
            Err(WorkerError::NotFound(_))
        ));
        assert!(!dir.path().join("state/vms/sandbox-cancel-1").exists());

        // Re-creating the exact same VM with full node memory must now succeed.
        allow_complete.store(true, Ordering::Release);
        let recreated = manager
            .create_vm(make_req())
            .await
            .expect("recreate after cancelled launch must succeed");
        assert_eq!(recreated.phase, VmPhase::Running);
    }

    #[tokio::test]
    async fn create_vm_adopts_standby_claim_uid_override_atomically() {
        struct StandbyOverrideVmm {
            override_uid: String,
        }

        #[async_trait::async_trait]
        impl VmmBackend for StandbyOverrideVmm {
            async fn launch(&self, _spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
                unreachable!("create_vm must call launch_with_claim_uid")
            }

            async fn launch_with_claim_uid(
                &self,
                spec: &VmmLaunchSpec,
                on_claim_uid_selected: Option<crate::vmm::ClaimUidSelectedCallback>,
            ) -> Result<crate::vmm::VmmLaunchOutcome, WorkerError> {
                if let Some(cb) = on_claim_uid_selected {
                    cb(&self.override_uid);
                }
                Ok(crate::vmm::VmmLaunchOutcome {
                    handle: VmmHandle {
                        pid: 4242,
                        api_socket: spec.vm_state_dir.join("ch-api.sock"),
                    },
                    claim_uid_override: Some(self.override_uid.clone()),
                    tokens_ack: codewire_vmm_guest_probe::hosted_control::TokensAck::default(),
                    inline_binding_fallback: None,
                    adopted_cgroup: None,
                })
            }

            async fn pause(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn resume(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn snapshot(&self, _: &str, _: &VmmHandle, _: &Path) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn destroy(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn stop(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn receive_migration(
                &self,
                _: &str,
                _: &VmmHandle,
                _: &crate::ch_api::MigrationTransportUrl,
            ) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn send_migration(
                &self,
                _: &str,
                _: &VmmHandle,
                _: &crate::ch_api::MigrationTransportUrl,
            ) -> Result<crate::vmm::MigrationTransferStats, WorkerError> {
                Ok(crate::vmm::MigrationTransferStats {
                    bytes_transferred: 0,
                    transfer_duration_ms: 0,
                    sparse_pagemap_enabled: true,
                })
            }
            fn verify_pagemap(&self) -> Result<bool, WorkerError> {
                Ok(true)
            }
            fn requires_existing_artifact_paths(&self) -> bool {
                false
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let standby_uid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_owned();
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-standby-0".into(),
                state_root: dir.path().join("state"),
                kernel_path: dir.path().join("vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 8,
                total_memory_mib: 8192,
                max_vms: 4,
                uid_base: 210_000,
            },
            Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
            Arc::new(crate::netns::InMemoryNetnsManager::default()),
            Arc::new(StandbyOverrideVmm {
                override_uid: standby_uid.clone(),
            }),
        )
        .unwrap();

        let rec = manager
            .create_vm(CreateVmRequest {
                vm_id: "sandbox-standby-uid-1".into(),
                environment_id: "env-standby-uid-1".into(),
                organization_id: "org-standby-uid-1".into(),
                claim_uid: "11111111-2222-3333-4444-555555555555".into(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 1024,
                    disk_gib: 120,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: "daemon-tok-standby".into(),
                egress_token: "egress-tok-standby".into(),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: None,
                tenant_vni: None,
                migration_epoch: None,
                dedicated_cpu: false,
                inline_binding: None,
                confidential: None,
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await
            .expect("create_vm must succeed");

        assert_eq!(rec.claim_uid, standby_uid);
        let persisted =
            std::fs::read_to_string(dir.path().join("state/vms/sandbox-standby-uid-1/claim.uid"))
                .unwrap();
        assert_eq!(persisted, standby_uid);
        let attested = manager
            .attest_vm(&AttestRequest {
                vm_id: "sandbox-standby-uid-1".into(),
                daemon_token: "daemon-tok-standby".into(),
                token_kind: AttestTokenKind::Daemon,
                presented_epoch: None,
            })
            .expect("attest_vm must return adopted standby claim_uid");
        assert_eq!(attested.record.claim_uid, standby_uid);
    }

    #[tokio::test]
    async fn create_vm_verifies_inline_binding_and_propagates_tokens_ack_or_falls_back() {
        use codewire_vmm_guest_probe::hosted_control::{
            SignedInlineBinding, TokensAck, binding_token_sha256_hex,
        };

        struct AckRecordingVmm {
            seen_inline: std::sync::Mutex<Vec<bool>>,
            ack_key: String,
        }

        #[async_trait::async_trait]
        impl VmmBackend for AckRecordingVmm {
            async fn launch(&self, _spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
                unreachable!("create_vm must call launch_with_claim_uid")
            }

            async fn launch_with_claim_uid(
                &self,
                spec: &VmmLaunchSpec,
                _on_claim_uid_selected: Option<crate::vmm::ClaimUidSelectedCallback>,
            ) -> Result<crate::vmm::VmmLaunchOutcome, WorkerError> {
                let has_inline = spec.inline_binding.is_some();
                self.seen_inline.lock().unwrap().push(has_inline);
                Ok(crate::vmm::VmmLaunchOutcome {
                    handle: VmmHandle {
                        pid: 5151,
                        api_socket: spec.vm_state_dir.join("ch-api.sock"),
                    },
                    claim_uid_override: None,
                    tokens_ack: if has_inline {
                        TokensAck {
                            inline_bound: true,
                            host_public_key_openssh: Some(self.ack_key.clone()),
                            egress_self_check_passed: true,
                            daemon_bound: true,
                            defaults_generation: Some(1),
                            daemon_ready: true,
                            async_access_supported: true,
                            state_filesystem_resized: false,
                        }
                    } else {
                        TokensAck::default()
                    },
                    inline_binding_fallback: None,
                    adopted_cgroup: None,
                })
            }

            async fn pause(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn resume(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn snapshot(
                &self,
                _vm_id: &str,
                _handle: &VmmHandle,
                _destination_dir: &Path,
            ) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn receive_migration(
                &self,
                _vm_id: &str,
                _handle: &VmmHandle,
                _receiver_url: &MigrationTransportUrl,
            ) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn send_migration(
                &self,
                _vm_id: &str,
                _handle: &VmmHandle,
                _destination_url: &MigrationTransportUrl,
            ) -> Result<crate::vmm::MigrationTransferStats, WorkerError> {
                unreachable!("unused in inline binding test")
            }
            async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }
            fn verify_pagemap(&self) -> Result<bool, WorkerError> {
                Ok(true)
            }
            fn requires_existing_artifact_paths(&self) -> bool {
                false
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let kernel_path = dir.path().join("vmlinux");
        std::fs::write(&kernel_path, b"fake-kernel").unwrap();
        let authority = crate::migration::EpochAuthority::from_seed([42_u8; 32]);
        let wrong_authority = crate::migration::EpochAuthority::from_seed([99_u8; 32]);
        let host_key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestInlineAckHostKeyMaterial".to_owned();
        let vmm = Arc::new(AckRecordingVmm {
            seen_inline: std::sync::Mutex::new(Vec::new()),
            ack_key: host_key.clone(),
        });
        let manager = MetalVmManager::new_with_epoch_verifier(
            WorkerConfig {
                node_name: "metal-inline-test".into(),
                state_root: dir.path().join("state"),
                snapshot_root: dir.path().join("snapshots"),
                kernel_path: dir.path().join("vmlinux"),
                total_vcpus: 16,
                total_memory_mib: 32768,
                max_vms: 8,
                uid_base: 200_000,
            },
            Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
            Arc::new(crate::netns::InMemoryNetnsManager::default()),
            vmm.clone(),
            Some(authority.verifier()),
        )
        .unwrap();

        let now = OffsetDateTime::now_utc().unix_timestamp();
        let daemon_tok = "cwmv2.daemon.sandbox-inline-1.secret";
        let env_id = "5f0c6a1e-0000-4000-8000-000000000010";
        let claim_uid = "5f0c6a1e-0000-4000-8000-000000000020";
        let mut valid_inline = SignedInlineBinding {
            environment_id: env_id.to_owned(),
            pod_uid: claim_uid.to_owned(),
            operation_generation: 1,
            daemon_credential: "cwtok.payload.sig".to_owned(),
            projection_selection_sha256: String::new(),
            managed_credential_clients: String::new(),
            working_directory: "/workspace".to_owned(),
            server_url: "https://codewire.example".to_owned(),
            interception: false,
            has_defaults: false,
            defaults_environment: std::collections::BTreeMap::new(),
            git_email: None,
            git_name: None,
            migration_epoch: 1,
            binding_token_sha256: binding_token_sha256_hex(daemon_tok),
            issued_at_unix_secs: now,
            expires_at_unix_secs: now + 60,
            signature_hex: String::new(),
        };
        authority.sign_inline_binding(&mut valid_inline);

        // 1. Valid signed inline binding passes verification and propagates TokensAck.
        let rec = manager
            .create_vm(CreateVmRequest {
                vm_id: "sandbox-inline-1".into(),
                environment_id: env_id.into(),
                organization_id: "org-1".into(),
                claim_uid: claim_uid.into(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 1024,
                    disk_gib: 20,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: daemon_tok.into(),
                egress_token: "cwmv2.egress.sandbox-inline-1.secret".into(),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: None,
                tenant_vni: None,
                migration_epoch: None,
                dedicated_cpu: false,
                inline_binding: Some(valid_inline.clone()),
                confidential: None,
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await
            .unwrap();
        assert!(rec.inline_bound);
        assert_eq!(rec.inline_interception, Some(valid_inline.interception));
        assert_eq!(
            rec.host_public_key_openssh.as_deref(),
            Some(host_key.as_str())
        );
        assert_eq!(rec.defaults_generation, Some(1));
        assert!(rec.daemon_ready);

        // 2. Wrong-authority signature is stripped -> clean fallback (inline_bound = false).
        let mut bad_inline = valid_inline;
        let daemon_tok_2 = "cwmv2.daemon.sandbox-inline-2.secret";
        bad_inline.binding_token_sha256 = binding_token_sha256_hex(daemon_tok_2);
        wrong_authority.sign_inline_binding(&mut bad_inline);
        let rec_fallback = manager
            .create_vm(CreateVmRequest {
                vm_id: "sandbox-inline-2".into(),
                environment_id: env_id.into(),
                organization_id: "org-1".into(),
                claim_uid: claim_uid.into(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 1024,
                    disk_gib: 20,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: daemon_tok_2.into(),
                egress_token: "cwmv2.egress.sandbox-inline-2.secret".into(),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: None,
                tenant_vni: None,
                migration_epoch: None,
                dedicated_cpu: false,
                inline_binding: Some(bad_inline),
                confidential: None,
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await
            .unwrap();
        assert!(!rec_fallback.inline_bound);
        assert_eq!(rec_fallback.inline_interception, None);
        assert!(rec_fallback.host_public_key_openssh.is_none());
        assert_eq!(rec_fallback.defaults_generation, None);
        assert!(!rec_fallback.daemon_ready);
        assert_eq!(*vmm.seen_inline.lock().unwrap(), vec![true, false]);
        assert_eq!(
            manager
                .inline_binding_metrics()
                .fallback_count(InlineBindingFallbackReason::SignatureVerificationFailed),
            1
        );
        assert_eq!(
            manager
                .inline_binding_metrics()
                .fallback_count(InlineBindingFallbackReason::NoEpochVerifier),
            0
        );

        // 3. Token/identity mismatch increments token_identity_mismatch counter.
        let mut wrong_tok_inline = SignedInlineBinding {
            environment_id: env_id.into(),
            pod_uid: claim_uid.into(),
            operation_generation: 1,
            daemon_credential: "cred-inline-3".into(),
            projection_selection_sha256: "b".repeat(64),
            managed_credential_clients: String::new(),
            working_directory: "/workspace".into(),
            server_url: "https://dev.codewire.sh".into(),
            interception: false,
            has_defaults: false,
            defaults_environment: BTreeMap::new(),
            git_email: None,
            git_name: None,
            migration_epoch: 1,
            binding_token_sha256: binding_token_sha256_hex("cwmv2.daemon.wrong.secret"),
            issued_at_unix_secs: now,
            expires_at_unix_secs: now + 60,
            signature_hex: String::new(),
        };
        authority.sign_inline_binding(&mut wrong_tok_inline);
        let rec_mismatch = manager
            .create_vm(CreateVmRequest {
                vm_id: "sandbox-inline-3".into(),
                environment_id: env_id.into(),
                organization_id: "org-1".into(),
                claim_uid: claim_uid.into(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 1024,
                    disk_gib: 20,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: "cwmv2.daemon.sandbox-inline-3.secret".into(),
                egress_token: "cwmv2.egress.sandbox-inline-3.secret".into(),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: None,
                tenant_vni: None,
                migration_epoch: None,
                dedicated_cpu: false,
                inline_binding: Some(wrong_tok_inline),
                confidential: None,
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await
            .unwrap();
        assert!(!rec_mismatch.inline_bound);
        assert_eq!(
            manager
                .inline_binding_metrics()
                .fallback_count(InlineBindingFallbackReason::TokenIdentityMismatch),
            1
        );

        let rendered = manager.render_metrics().unwrap();
        assert!(rendered.contains(
            "metal_worker_inline_binding_fallbacks_total{reason=\"signature_verification_failed\"} 1"
        ));
        assert!(rendered.contains(
            "metal_worker_inline_binding_fallbacks_total{reason=\"token_identity_mismatch\"} 1"
        ));
        assert!(
            !rendered.contains("sandbox-inline-"),
            "inline-binding fallback metrics must stay bounded-cardinality without vm_id labels"
        );
    }

    #[tokio::test]
    async fn create_vm_records_no_epoch_verifier_and_guest_ack_false_fallbacks() {
        use crate::migration::EpochAuthority;
        use codewire_vmm_guest_probe::hosted_control::{
            SignedInlineBinding, binding_token_sha256_hex,
        };

        let dir = tempfile::tempdir().unwrap();
        let authority = EpochAuthority::generate();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let env_id = "5f0c6a1e-0000-4000-8000-000000000088";
        let claim_uid = "00000000-0000-4000-8000-000000000099";

        // 1. Worker with epoch_verifier = None -> no_epoch_verifier fallback counter increments.
        let manager_no_verifier = MetalVmManager::new_with_epoch_verifier(
            WorkerConfig {
                node_name: "metal-no-verifier".into(),
                state_root: dir.path().join("state-1"),
                snapshot_root: dir.path().join("snaps-1"),
                kernel_path: dir.path().join("vmlinux"),
                total_vcpus: 8,
                total_memory_mib: 8192,
                max_vms: 8,
                uid_base: 200_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(crate::vmm::InProcessVmmBackend::default()),
            None,
        )
        .unwrap();

        let daemon_tok_1 = "cwmv2.daemon.sandbox-no-verifier.secret";
        let mut inline_1 = SignedInlineBinding {
            environment_id: env_id.into(),
            pod_uid: claim_uid.into(),
            operation_generation: 1,
            daemon_credential: "cwtok.payload.sig".into(),
            projection_selection_sha256: String::new(),
            managed_credential_clients: String::new(),
            working_directory: "/workspace".into(),
            server_url: "https://dev.codewire.sh".into(),
            interception: false,
            has_defaults: false,
            defaults_environment: BTreeMap::new(),
            git_email: None,
            git_name: None,
            migration_epoch: 1,
            binding_token_sha256: binding_token_sha256_hex(daemon_tok_1),
            issued_at_unix_secs: now,
            expires_at_unix_secs: now + 60,
            signature_hex: String::new(),
        };
        authority.sign_inline_binding(&mut inline_1);

        let rec = manager_no_verifier
            .create_vm(CreateVmRequest {
                vm_id: "sandbox-no-verifier".into(),
                environment_id: env_id.into(),
                organization_id: "org-1".into(),
                claim_uid: claim_uid.into(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 1024,
                    disk_gib: 20,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: daemon_tok_1.into(),
                egress_token: "cwmv2.egress.sandbox-no-verifier.secret".into(),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: None,
                tenant_vni: None,
                migration_epoch: None,
                dedicated_cpu: false,
                inline_binding: Some(inline_1),
                confidential: None,
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await
            .unwrap();
        assert!(!rec.inline_bound);
        assert_eq!(
            manager_no_verifier
                .inline_binding_metrics()
                .fallback_count(InlineBindingFallbackReason::NoEpochVerifier),
            1
        );
        let rendered_1 = manager_no_verifier.render_metrics().unwrap();
        assert!(rendered_1.contains(
            "metal_worker_inline_binding_fallbacks_total{reason=\"no_epoch_verifier\"} 1"
        ));

        // 2. Worker verifies inline binding, but InProcessVmmBackend returns inline_bound=false -> guest_ack_false.
        let manager_guest_declines = MetalVmManager::new_with_epoch_verifier(
            WorkerConfig {
                node_name: "metal-guest-declines".into(),
                state_root: dir.path().join("state-2"),
                snapshot_root: dir.path().join("snaps-2"),
                kernel_path: dir.path().join("vmlinux"),
                total_vcpus: 8,
                total_memory_mib: 8192,
                max_vms: 8,
                uid_base: 200_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(crate::vmm::InProcessVmmBackend::default()),
            Some(authority.verifier()),
        )
        .unwrap();

        let daemon_tok_2 = "cwmv2.daemon.sandbox-guest-declines.secret";
        let mut inline_2 = SignedInlineBinding {
            environment_id: env_id.into(),
            pod_uid: claim_uid.into(),
            operation_generation: 1,
            daemon_credential: "cwtok.payload.sig".into(),
            projection_selection_sha256: String::new(),
            managed_credential_clients: String::new(),
            working_directory: "/workspace".into(),
            server_url: "https://dev.codewire.sh".into(),
            interception: false,
            has_defaults: false,
            defaults_environment: BTreeMap::new(),
            git_email: None,
            git_name: None,
            migration_epoch: 1,
            binding_token_sha256: binding_token_sha256_hex(daemon_tok_2),
            issued_at_unix_secs: now,
            expires_at_unix_secs: now + 60,
            signature_hex: String::new(),
        };
        authority.sign_inline_binding(&mut inline_2);

        let rec_2 = manager_guest_declines
            .create_vm(CreateVmRequest {
                vm_id: "sandbox-guest-declines".into(),
                environment_id: env_id.into(),
                organization_id: "org-1".into(),
                claim_uid: claim_uid.into(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 1024,
                    disk_gib: 20,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: daemon_tok_2.into(),
                egress_token: "cwmv2.egress.sandbox-guest-declines.secret".into(),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: None,
                tenant_vni: None,
                migration_epoch: None,
                dedicated_cpu: false,
                inline_binding: Some(inline_2),
                confidential: None,
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await
            .unwrap();
        assert!(!rec_2.inline_bound);
        assert_eq!(
            manager_guest_declines
                .inline_binding_metrics()
                .fallback_count(InlineBindingFallbackReason::GuestAckFalse),
            1
        );
        let rendered_2 = manager_guest_declines.render_metrics().unwrap();
        assert!(
            rendered_2.contains(
                "metal_worker_inline_binding_fallbacks_total{reason=\"guest_ack_false\"} 1"
            )
        );
    }

    #[tokio::test]
    async fn create_vm_records_backend_supplied_inline_binding_fallback_reason() {
        use codewire_vmm_guest_probe::hosted_control::{
            SignedInlineBinding, TokensAck, binding_token_sha256_hex,
        };

        struct FallbackReasonVmm {
            reason: InlineBindingFallbackReason,
        }

        #[async_trait::async_trait]
        impl VmmBackend for FallbackReasonVmm {
            async fn launch(&self, _spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
                unreachable!("create_vm must call launch_with_claim_uid")
            }

            async fn launch_with_claim_uid(
                &self,
                spec: &VmmLaunchSpec,
                _on_claim_uid_selected: Option<crate::vmm::ClaimUidSelectedCallback>,
            ) -> Result<crate::vmm::VmmLaunchOutcome, WorkerError> {
                Ok(crate::vmm::VmmLaunchOutcome {
                    handle: VmmHandle {
                        pid: 6262,
                        api_socket: spec.vm_state_dir.join("ch-api.sock"),
                    },
                    claim_uid_override: None,
                    tokens_ack: TokensAck::default(),
                    inline_binding_fallback: Some(self.reason),
                    adopted_cgroup: None,
                })
            }

            async fn pause(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn resume(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn snapshot(&self, _: &str, _: &VmmHandle, _: &Path) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn destroy(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn stop(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn receive_migration(
                &self,
                _: &str,
                _: &VmmHandle,
                _: &crate::ch_api::MigrationTransportUrl,
            ) -> Result<(), WorkerError> {
                Ok(())
            }
            async fn send_migration(
                &self,
                _: &str,
                _: &VmmHandle,
                _: &crate::ch_api::MigrationTransportUrl,
            ) -> Result<crate::vmm::MigrationTransferStats, WorkerError> {
                Ok(crate::vmm::MigrationTransferStats {
                    bytes_transferred: 0,
                    transfer_duration_ms: 0,
                    sparse_pagemap_enabled: true,
                })
            }
            fn verify_pagemap(&self) -> Result<bool, WorkerError> {
                Ok(true)
            }
            fn requires_existing_artifact_paths(&self) -> bool {
                false
            }
        }

        use crate::migration::EpochAuthority;
        let authority = EpochAuthority::generate();
        let now = OffsetDateTime::now_utc().unix_timestamp();

        for (idx, reason) in [
            InlineBindingFallbackReason::GuestCapabilityUnsupported,
            InlineBindingFallbackReason::ColdBoot,
        ]
        .into_iter()
        .enumerate()
        {
            let dir = tempfile::tempdir().unwrap();
            let manager = MetalVmManager::new_with_epoch_verifier(
                WorkerConfig {
                    node_name: format!("metal-fb-{idx}"),
                    state_root: dir.path().join("state"),
                    kernel_path: dir.path().join("vmlinux"),
                    snapshot_root: dir.path().join("snapshots"),
                    total_vcpus: 8,
                    total_memory_mib: 8192,
                    max_vms: 4,
                    uid_base: 210_000,
                },
                Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
                Arc::new(crate::netns::InMemoryNetnsManager::default()),
                Arc::new(FallbackReasonVmm { reason }),
                Some(authority.verifier()),
            )
            .unwrap();

            let daemon_tok = format!("cwmv2.daemon.sandbox-fb-{idx}.secret");
            let mut inline = SignedInlineBinding {
                environment_id: "5f0c6a1e-0000-4000-8000-000000000091".to_owned(),
                pod_uid: "5f0c6a1e-0000-4000-8000-000000000092".to_owned(),
                operation_generation: 1,
                daemon_credential: "cwtok.payload.sig".to_owned(),
                projection_selection_sha256: String::new(),
                managed_credential_clients: String::new(),
                working_directory: "/workspace".to_owned(),
                server_url: "https://codewire.example".to_owned(),
                interception: false,
                has_defaults: false,
                defaults_environment: std::collections::BTreeMap::new(),
                git_email: None,
                git_name: None,
                migration_epoch: 1,
                binding_token_sha256: binding_token_sha256_hex(&daemon_tok),
                issued_at_unix_secs: now - 5,
                expires_at_unix_secs: now + 60,
                signature_hex: String::new(),
            };
            authority.sign_inline_binding(&mut inline);

            let rec = manager
                .create_vm(CreateVmRequest {
                    vm_id: format!("sandbox-fb-{idx}"),
                    environment_id: inline.environment_id.clone(),
                    organization_id: "org-fb".into(),
                    claim_uid: inline.pod_uid.clone(),
                    operation_generation: 1,
                    resources: VmResources {
                        vcpus: 1,
                        memory_mib: 1024,
                        disk_gib: 120,
                    },
                    launch_mode: LaunchMode::ColdBoot,
                    daemon_token: daemon_tok,
                    egress_token: format!("cwmv2.egress.sandbox-fb-{idx}.secret"),
                    sandbox_api_token: None,
                    image_digest: None,
                    image_ref: None,
                    virtual_ip: None,
                    tenant_vni: None,
                    migration_epoch: None,
                    dedicated_cpu: false,
                    inline_binding: Some(inline),
                    confidential: None,
                    nested_kvm: false,
                    volumes: Vec::new(),
                    vmm_backend: Default::default(),
                })
                .await
                .unwrap();
            assert!(!rec.inline_bound);
            assert_eq!(manager.inline_binding_metrics().fallback_count(reason), 1);
            assert_eq!(
                manager
                    .inline_binding_metrics()
                    .fallback_count(InlineBindingFallbackReason::GuestAckFalse),
                0
            );
        }
    }

    #[tokio::test]
    async fn uid_cooldown_updates_admission_range_for_bursts_past_max_vms() {
        let dir = tempfile::tempdir().unwrap();
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-cooldown-test".into(),
                state_root: dir.path().join("state"),
                snapshot_root: dir.path().join("snaps"),
                kernel_path: dir.path().join("vmlinux"),
                total_vcpus: 16,
                total_memory_mib: 32768,
                max_vms: 2,
                uid_base: 200_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(crate::vmm::InProcessVmmBackend::default()),
        )
        .unwrap()
        .with_uid_reuse_cooldown(std::time::Duration::from_secs(60))
        .unwrap();

        // Create and destroy 5 VMs sequentially while max_vms = 2 and UID
        // cooldown = 60s. UIDs advance past uid_base + max_vms (200002..200004)
        // and must still pass VM admission.
        for i in 0..5u32 {
            let vm_id = format!("sandbox-cooldown-{i}");
            let rec = manager
                .create_vm(CreateVmRequest {
                    vm_id: vm_id.clone(),
                    environment_id: format!("env-cooldown-{i}"),
                    organization_id: "org-1".into(),
                    claim_uid: format!("00000000-0000-4000-8000-{i:012}"),
                    operation_generation: 1,
                    resources: VmResources {
                        vcpus: 1,
                        memory_mib: 1024,
                        disk_gib: 20,
                    },
                    launch_mode: LaunchMode::ColdBoot,
                    daemon_token: format!("cwmv2.daemon.{vm_id}.secret"),
                    egress_token: format!("cwmv2.egress.{vm_id}.secret"),
                    sandbox_api_token: None,
                    image_digest: None,
                    image_ref: None,
                    virtual_ip: None,
                    tenant_vni: None,
                    migration_epoch: None,
                    dedicated_cpu: false,
                    inline_binding: None,
                    confidential: None,
                    nested_kvm: false,
                    volumes: Vec::new(),
                    vmm_backend: Default::default(),
                })
                .await
                .expect("cooldown UID past max_vms must pass admission");
            assert_eq!(rec.uid, 200_000 + i);
            manager.destroy_vm(&vm_id).await.unwrap();
        }
    }

    #[tokio::test]
    async fn start_vm_rotates_claim_uid_and_updates_claim_uid_file() {
        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path().join("state");
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-start-uid-test".into(),
                state_root: state_root.clone(),
                snapshot_root: dir.path().join("snaps"),
                kernel_path: dir.path().join("vmlinux"),
                total_vcpus: 8,
                total_memory_mib: 16384,
                max_vms: 4,
                uid_base: 200_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(crate::vmm::InProcessVmmBackend::default()),
        )
        .unwrap();

        let initial_claim_uid = "11111111-1111-4111-8111-111111111111";
        let created = manager
            .create_vm(CreateVmRequest {
                vm_id: "sandbox-rotate-1".into(),
                environment_id: "env-rotate-1".into(),
                organization_id: "org-1".into(),
                claim_uid: initial_claim_uid.into(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 1024,
                    disk_gib: 20,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: "cwmv2.daemon.sandbox-rotate-1.secret".into(),
                egress_token: "cwmv2.egress.sandbox-rotate-1.secret".into(),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: None,
                tenant_vni: None,
                migration_epoch: None,
                dedicated_cpu: false,
                inline_binding: None,
                confidential: None,
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await
            .unwrap();
        assert_eq!(created.claim_uid, initial_claim_uid);

        manager.stop_vm("sandbox-rotate-1").await.unwrap();
        let cap_stopped = manager.capacity();
        assert_eq!(cap_stopped.used_vcpus, 0);
        assert_eq!(
            cap_stopped.used_memory_mib,
            DEFAULT_WORKER_MEMORY_HEADROOM_MIB
        );

        let started = manager.start_vm("sandbox-rotate-1").await.unwrap();
        assert_eq!(
            started.claim_uid, initial_claim_uid,
            "start_vm must preserve persistent claim_uid (sandbox_uid) across stop/start"
        );
        assert_ne!(
            started.pod_uid(),
            initial_claim_uid,
            "start_vm must mint a fresh incarnation_uid (pod_uid) so orchestration never hits released binding"
        );
        assert!(
            uuid::Uuid::parse_str(started.pod_uid()).is_ok(),
            "rotated pod_uid must be a valid UUID"
        );
        let on_disk = fs::read_to_string(state_root.join("vms/sandbox-rotate-1/claim.uid"))
            .expect("claim.uid on disk");
        assert_eq!(on_disk.trim(), started.pod_uid());

        let cap_restarted = manager.capacity();
        assert_eq!(cap_restarted.used_vcpus, 1);
        assert_eq!(
            cap_restarted.used_memory_mib,
            DEFAULT_WORKER_MEMORY_HEADROOM_MIB + vm_proportional_memory_footprint_mib(1024)
        );

        // Destroying a Stopped VM must not underflow used_vcpus / used_memory_mib.
        manager.stop_vm("sandbox-rotate-1").await.unwrap();
        manager.destroy_vm("sandbox-rotate-1").await.unwrap();
        let cap_destroyed = manager.capacity();
        assert_eq!(cap_destroyed.active_vms, 0);
        assert_eq!(cap_destroyed.used_vcpus, 0);
        assert_eq!(
            cap_destroyed.used_memory_mib,
            DEFAULT_WORKER_MEMORY_HEADROOM_MIB
        );
    }

    #[tokio::test]
    async fn vm_vsock_target_rejects_stopping_vm_without_vmm_handle() {
        let dir = tempfile::tempdir().unwrap();
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-vsock-stopping-test".into(),
                state_root: dir.path().join("state"),
                snapshot_root: dir.path().join("snaps"),
                kernel_path: dir.path().join("vmlinux"),
                total_vcpus: 8,
                total_memory_mib: 16384,
                max_vms: 4,
                uid_base: 200_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(crate::vmm::InProcessVmmBackend::default()),
        )
        .unwrap();

        manager
            .create_vm(CreateVmRequest {
                vm_id: "sandbox-stopping-1".into(),
                environment_id: "env-stopping-1".into(),
                organization_id: "org-1".into(),
                claim_uid: "22222222-2222-4222-8222-222222222222".into(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 1024,
                    disk_gib: 20,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: "cwmv2.daemon.sandbox-stopping-1.secret".into(),
                egress_token: "cwmv2.egress.sandbox-stopping-1.secret".into(),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: None,
                tenant_vni: None,
                migration_epoch: None,
                dedicated_cpu: false,
                inline_binding: None,
                confidential: None,
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await
            .unwrap();

        // Simulate stop_vm in flight: phase is still Running while vmm handle
        // has been taken.
        {
            let mut shard = manager
                .shard_for("sandbox-stopping-1")
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(ShardSlot::Ready(vm)) = shard.get_mut("sandbox-stopping-1") else {
                panic!("expected ready vm");
            };
            vm.vmm.take();
        }

        let err = manager
            .vm_vsock_target("sandbox-stopping-1")
            .expect_err("stopping VM must reject tunnel connects cleanly");
        assert!(
            matches!(
                err,
                WorkerError::InvalidStateTransition {
                    from: "stopping",
                    action: "connect"
                }
            ),
            "unexpected error: {err:?}"
        );
    }

    #[tokio::test]
    async fn start_stop_vm_async_transitions_to_stopped_and_releases_compute() {
        let dir = tempfile::tempdir().unwrap();
        let manager = Arc::new(
            MetalVmManager::new(
                WorkerConfig {
                    node_name: "metal-async-stop-test".into(),
                    state_root: dir.path().join("state"),
                    snapshot_root: dir.path().join("snaps"),
                    kernel_path: dir.path().join("vmlinux"),
                    total_vcpus: 8,
                    total_memory_mib: 16384,
                    max_vms: 4,
                    uid_base: 200_000,
                },
                Arc::new(InMemoryCgroupManager::default()),
                Arc::new(InMemoryNetnsManager::default()),
                Arc::new(crate::vmm::InProcessVmmBackend::default()),
            )
            .unwrap(),
        );
        manager
            .create_vm(CreateVmRequest {
                vm_id: "sandbox-async-stop-1".into(),
                environment_id: "env-async-stop-1".into(),
                organization_id: "org-1".into(),
                claim_uid: "33333333-3333-4333-8333-333333333333".into(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 2,
                    memory_mib: 2048,
                    disk_gib: 20,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: "cwmv2.daemon.sandbox-async-stop-1.secret".into(),
                egress_token: "cwmv2.egress.sandbox-async-stop-1.secret".into(),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: None,
                tenant_vni: None,
                migration_epoch: None,
                dedicated_cpu: false,
                inline_binding: None,
                confidential: None,
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await
            .unwrap();

        let _ = manager
            .start_stop_vm_async("sandbox-async-stop-1")
            .expect("first async stop succeeds");
        let _ = manager
            .start_stop_vm_async("sandbox-async-stop-1")
            .expect("idempotent repeat async stop succeeds");

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let rec = manager.get_vm("sandbox-async-stop-1").unwrap();
            if rec.phase == VmPhase::Stopped {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "async stop did not reach Stopped"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(manager.vcpu_accounting.total_used(), 0);
        assert_eq!(manager.used_memory_mib.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn metal_v2_vsock_7785_proxy_lifecycle_and_host_only_token_attestation() {
        use std::sync::atomic::AtomicUsize;

        use axum::Router;
        use axum::http::{HeaderMap, StatusCode, header::AUTHORIZATION};
        use axum::routing::post;

        use crate::api_proxy::{
            IssuedSandboxApiToken, MetalApiProxyConfig, SANDBOX_API_SELF_PATH, SandboxApiMintError,
            SandboxApiTokenSource,
        };

        struct StubSource {
            server_url: String,
            expected_host_token: String,
            presented_host_token: zeroize::Zeroizing<String>,
            calls: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl SandboxApiTokenSource for StubSource {
            async fn issue(&self) -> Result<IssuedSandboxApiToken, SandboxApiMintError> {
                assert_eq!(self.presented_host_token.as_str(), self.expected_host_token);
                let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64;
                Ok(IssuedSandboxApiToken {
                    token: zeroize::Zeroizing::new(format!("cwsb_metal_mgr_{n}")),
                    issued_at: now,
                    expires_at: now + 300,
                    environment_id: "env-vsock-7785".into(),
                    org_id: "org-vsock-7785".into(),
                    server_url: self.server_url.clone(),
                    capabilities: vec!["self-read".into()],
                })
            }
        }

        let seen_auth = Arc::new(Mutex::new(Vec::<String>::new()));
        let sa = Arc::clone(&seen_auth);
        let upstream_app = Router::new().route(
            "/codewire.v1.EnvironmentService/GetEnvironment",
            post(move |headers: HeaderMap| {
                let sa = Arc::clone(&sa);
                async move {
                    let auth = headers
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    sa.lock().unwrap().push(auth);
                    (StatusCode::OK, r#"{"ok":true}"#)
                }
            }),
        );
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = tcp.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            axum::serve(tcp, upstream_app).await.unwrap();
        });

        let tmp = tempfile::tempdir().unwrap();
        let host_token = "cwmv2.sandbox-api.sandbox-api-proxy-1.secret";
        let daemon_token = "cwmv2.daemon.sandbox-api-proxy-1.secret";
        let mint_calls = Arc::new(AtomicUsize::new(0));
        let server_url = format!("http://127.0.0.1:{}", upstream_addr.port());
        let calls_ref = Arc::clone(&mint_calls);
        let expected_tok = host_token.to_owned();
        let proxy_cfg = Arc::new(MetalApiProxyConfig::with_source_factory(
            None,
            None,
            Arc::new(move |_vm_id, tok| {
                Ok(Arc::new(StubSource {
                    server_url: server_url.clone(),
                    expected_host_token: expected_tok.clone(),
                    presented_host_token: tok,
                    calls: Arc::clone(&calls_ref),
                }))
            }),
        ));

        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-vsock-7785-test".into(),
                state_root: tmp.path().to_path_buf(),
                snapshot_root: tmp.path().join("snaps"),
                kernel_path: tmp.path().join("vmlinux"),
                total_vcpus: 8,
                total_memory_mib: 16384,
                max_vms: 4,
                uid_base: 200_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(crate::vmm::InProcessVmmBackend::default()),
        )
        .unwrap()
        .with_sandbox_api_proxy(proxy_cfg);

        manager
            .create_vm(CreateVmRequest {
                vm_id: "sandbox-api-proxy-1".into(),
                environment_id: "env-vsock-7785".into(),
                organization_id: "org-vsock-7785".into(),
                claim_uid: "44444444-4444-4444-8444-444444444444".into(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 1024,
                    disk_gib: 20,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: daemon_token.into(),
                egress_token: "cwmv2.egress.sandbox-api-proxy-1.secret".into(),
                sandbox_api_token: Some(host_token.into()),
                image_digest: None,
                image_ref: None,
                virtual_ip: None,
                tenant_vni: None,
                migration_epoch: None,
                dedicated_cpu: false,
                inline_binding: None,
                confidential: None,
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await
            .unwrap();

        // 1. Host-only sandbox_api_token attests ONLY for SandboxApiProxy;
        // guest daemon_token is rejected for SandboxApiProxy.
        assert!(
            manager
                .attest_vm(&AttestRequest {
                    vm_id: "sandbox-api-proxy-1".into(),
                    daemon_token: host_token.into(),
                    token_kind: AttestTokenKind::SandboxApiProxy,
                    presented_epoch: None,
                })
                .is_ok()
        );
        assert!(matches!(
            manager.attest_vm(&AttestRequest {
                vm_id: "sandbox-api-proxy-1".into(),
                daemon_token: daemon_token.into(),
                token_kind: AttestTokenKind::SandboxApiProxy,
                presented_epoch: None,
            }),
            Err(WorkerError::Unauthorized)
        ));
        assert!(matches!(
            manager.attest_vm(&AttestRequest {
                vm_id: "sandbox-api-proxy-1".into(),
                daemon_token: host_token.into(),
                token_kind: AttestTokenKind::Daemon,
                presented_epoch: None,
            }),
            Err(WorkerError::Unauthorized)
        ));

        // 2. `<vsock_socket>_7785` is bound and serves `/_codewire/sandbox/self`
        // and `/codewire.v1.*` with host-injected `cwsb_` token.
        let sock_7785 = tmp
            .path()
            .join("vms")
            .join("sandbox-api-proxy-1")
            .join("vsock.sock_7785");
        assert!(
            sock_7785.exists(),
            "vsock.sock_7785 must be bound on create"
        );

        let client = reqwest::Client::builder()
            .unix_socket(sock_7785.clone())
            .no_proxy()
            .build()
            .unwrap();
        let self_resp = client
            .get(format!("http://localhost{SANDBOX_API_SELF_PATH}"))
            .send()
            .await
            .unwrap();
        assert_eq!(self_resp.status(), StatusCode::OK);
        let self_json: serde_json::Value = self_resp.json().await.unwrap();
        assert_eq!(self_json["environment_id"], "env-vsock-7785");

        let rpc_resp = client
            .post("http://localhost/codewire.v1.EnvironmentService/GetEnvironment")
            .header("authorization", "Bearer guest-forged")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(rpc_resp.status(), StatusCode::OK);
        assert_eq!(*seen_auth.lock().unwrap(), vec!["Bearer cwsb_metal_mgr_1"]);

        // 3. `stop_vm` tears down `<vsock_socket>_7785`; `start_vm` re-binds it;
        // `destroy_vm` removes it and wipes `sandbox_api.token`.
        manager.stop_vm("sandbox-api-proxy-1").await.unwrap();
        assert!(
            !sock_7785.exists(),
            "vsock.sock_7785 must be removed on stop_vm"
        );

        manager.start_vm("sandbox-api-proxy-1").await.unwrap();
        assert!(
            sock_7785.exists(),
            "vsock.sock_7785 must be re-bound on start_vm"
        );
        let fresh_client = reqwest::Client::builder()
            .unix_socket(sock_7785.clone())
            .no_proxy()
            .build()
            .unwrap();
        let self_after_start = fresh_client
            .get(format!("http://localhost{SANDBOX_API_SELF_PATH}"))
            .send()
            .await
            .unwrap();
        assert_eq!(self_after_start.status(), StatusCode::OK);

        manager.destroy_vm("sandbox-api-proxy-1").await.unwrap();
        assert!(!sock_7785.exists());
        assert!(
            !tmp.path()
                .join("vms")
                .join("sandbox-api-proxy-1")
                .join("credentials")
                .join("sandbox_api.token")
                .exists()
        );
        upstream_task.abort();
    }

    #[tokio::test]
    async fn nested_kvm_is_off_by_default_bypasses_warm_credit_persists_across_restart_and_refuses_confidential_and_golden_fork()
     {
        let tmp = tempfile::tempdir().unwrap();
        let kernel_path = tmp.path().join("vmlinux");
        std::fs::write(&kernel_path, b"synthetic-kernel").unwrap();
        let cfg = WorkerConfig {
            node_name: "metal-nested-0".into(),
            state_root: tmp.path().to_path_buf(),
            kernel_path,
            snapshot_root: tmp.path().join("snapshots"),
            total_vcpus: 16,
            total_memory_mib: 16_384,
            max_vms: 8,
            uid_base: DEFAULT_UID_BASE,
        };
        let vmm = Arc::new(crate::vmm::InProcessVmmBackend::new());
        vmm.set_sev_snp_capable(true);
        let mgr = MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .unwrap()
        .with_igvm_path(PathBuf::from("/opt/codewire/runtime/artifacts/stage0.igvm"));

        let base_req = |vm_id: &str| CreateVmRequest {
            vm_id: vm_id.into(),
            environment_id: format!("env-{vm_id}"),
            organization_id: "org-nested".into(),
            claim_uid: format!("uid-{vm_id}"),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "d-tok".into(),
            egress_token: "e-tok".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        };

        // 1. Default off: warm credit key has nested_kvm = false and record.nested_kvm is false.
        let default_req = base_req("vm-nested-default");
        let default_credit_key = mgr.warm_credit_key_for(&default_req).unwrap();
        assert!(!default_credit_key.nested_kvm);
        let default_rec = mgr.create_vm(default_req).await.unwrap();
        assert!(!default_rec.nested_kvm);

        // 2. Opted-in nested KVM: warm credit key is keyed separately with
        //    nested_kvm = true (never matching default standbys), record.nested_kvm
        //    is true, and persists across stop_vm -> start_vm.
        let mut nested_req = base_req("vm-nested-opt-in");
        nested_req.nested_kvm = true;
        let nested_credit_key = mgr.warm_credit_key_for(&nested_req).unwrap();
        assert!(nested_credit_key.nested_kvm);
        assert_ne!(nested_credit_key, default_credit_key);
        let nested_rec = mgr.create_vm(nested_req).await.unwrap();
        assert!(nested_rec.nested_kvm);
        mgr.stop_vm("vm-nested-opt-in").await.unwrap();
        let restarted = mgr.start_vm("vm-nested-opt-in").await.unwrap();
        assert!(restarted.nested_kvm);

        // 3. Confidential SEV-SNP explicitly refuses nested_kvm = true.
        let mut conf_nested = base_req("vm-nested-conf");
        conf_nested.nested_kvm = true;
        conf_nested.confidential = Some(crate::confidential::ConfidentialLaunchSpec {
            host_data_hex: "a".repeat(64),
            init_data_toml: "version = \"0.1.0\"\n".into(),
            igvm_path: None,
        });
        let err = mgr
            .create_vm(conf_nested)
            .await
            .expect_err("confidential SEV-SNP must refuse nested KVM");
        assert!(matches!(err, WorkerError::InvalidRequest(_)));

        // 4. GoldenSnapshotFork refuses nested_kvm = true.
        let mut golden_nested = base_req("vm-nested-golden");
        golden_nested.nested_kvm = true;
        golden_nested.launch_mode = LaunchMode::GoldenSnapshotFork {
            snapshot_id: "golden-default".into(),
        };
        let err = mgr
            .create_vm(golden_nested)
            .await
            .expect_err("GoldenSnapshotFork must refuse nested KVM");
        assert!(matches!(err, WorkerError::InvalidRequest(_)));
    }

    #[test]
    fn prepare_cow_restore_dir_hardlinks_sealed_ro_and_bypasses_confidential_or_writable() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().unwrap();
        let golden = dir.path().join("golden");
        fs::create_dir_all(&golden).unwrap();
        fs::write(golden.join("disk.raw"), b"disk").unwrap();
        fs::write(
            golden.join("config.json"),
            b"{\"disks\":[{\"path\":\"/old\"}]}",
        )
        .unwrap();
        let mem_src = golden.join("memory-ranges");
        fs::write(&mem_src, vec![0x77_u8; 4096]).unwrap();
        fs::set_permissions(&mem_src, fs::Permissions::from_mode(0o444)).unwrap();

        let uid = crate::fs_guard::current_euid();
        let slot = UidSlot {
            uid,
            gid: uid,
            slot_index: 0,
        };

        // Standard restore hardlinks sealed 0o444 memory-ranges.
        let std_vm = dir.path().join("std-vm");
        fs::create_dir_all(&std_vm).unwrap();
        let std_restore =
            prepare_cow_restore_dir(&golden, &std_vm, &std_vm.join("disk.raw"), slot, false)
                .unwrap();
        assert_eq!(
            fs::metadata(&mem_src).unwrap().ino(),
            fs::metadata(std_restore.join("memory-ranges"))
                .unwrap()
                .ino()
        );
        assert_eq!(
            fs::metadata(std_restore.join("memory-ranges"))
                .unwrap()
                .mode()
                & 0o7777,
            0o444
        );

        // Confidential restore bypasses RO hardlinking.
        let conf_vm = dir.path().join("conf-vm");
        fs::create_dir_all(&conf_vm).unwrap();
        let conf_restore =
            prepare_cow_restore_dir(&golden, &conf_vm, &conf_vm.join("disk.raw"), slot, true)
                .unwrap();
        assert_ne!(
            fs::metadata(&mem_src).unwrap().ino(),
            fs::metadata(conf_restore.join("memory-ranges"))
                .unwrap()
                .ino()
        );
        assert_eq!(
            fs::metadata(conf_restore.join("memory-ranges"))
                .unwrap()
                .mode()
                & 0o7777,
            0o400
        );

        // Writable 0o644 memory-ranges is never hardlinked even for standard restore.
        fs::set_permissions(&mem_src, fs::Permissions::from_mode(0o644)).unwrap();
        let rw_vm = dir.path().join("rw-vm");
        fs::create_dir_all(&rw_vm).unwrap();
        let rw_restore =
            prepare_cow_restore_dir(&golden, &rw_vm, &rw_vm.join("disk.raw"), slot, false).unwrap();
        assert_ne!(
            fs::metadata(&mem_src).unwrap().ino(),
            fs::metadata(rw_restore.join("memory-ranges"))
                .unwrap()
                .ino()
        );
        assert_eq!(
            fs::metadata(rw_restore.join("memory-ranges"))
                .unwrap()
                .mode()
                & 0o7777,
            0o400
        );
    }

    struct FailingDestroyCgroupManager {
        inner: InMemoryCgroupManager,
        fail_destroy: AtomicBool,
    }

    impl CgroupManager for FailingDestroyCgroupManager {
        fn create(&self, vm_id: &str, resources: VmResources) -> Result<CgroupHandle, WorkerError> {
            self.inner.create(vm_id, resources)
        }

        fn update(
            &self,
            handle: &CgroupHandle,
            resources: VmResources,
        ) -> Result<CgroupHandle, WorkerError> {
            self.inner.update(handle, resources)
        }

        fn attach_pid(&self, handle: &CgroupHandle, pid: u32) -> Result<(), WorkerError> {
            self.inner.attach_pid(handle, pid)
        }

        fn destroy(&self, handle: &CgroupHandle) -> Result<(), WorkerError> {
            if self.fail_destroy.load(Ordering::SeqCst) {
                return Err(WorkerError::Cgroup(
                    "synthetic cgroup destroy failure (surviving process)".into(),
                ));
            }
            self.inner.destroy(handle)
        }
    }

    struct FailingDestroyVmmBackend;

    #[async_trait]
    impl VmmBackend for FailingDestroyVmmBackend {
        async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
            Ok(VmmHandle {
                pid: 42_001,
                api_socket: spec.vm_state_dir.join("ch.sock"),
            })
        }

        async fn pause(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn resume(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn snapshot(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination_dir: &Path,
        ) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn receive_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _receiver_url: &MigrationTransportUrl,
        ) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn send_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination_url: &MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, WorkerError> {
            Ok(MigrationTransferStats {
                bytes_transferred: 0,
                transfer_duration_ms: 0,
                sparse_pagemap_enabled: true,
            })
        }

        async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Err(WorkerError::Vmm(
                "synthetic engine_root trash rename failure".into(),
            ))
        }

        fn verify_pagemap(&self) -> Result<bool, WorkerError> {
            Ok(true)
        }

        fn requires_existing_artifact_paths(&self) -> bool {
            false
        }
    }

    #[test]
    fn provisioning_guard_drop_quarantines_uid_slot_when_cgroup_destroy_fails() {
        let dir = tempfile::tempdir().unwrap();
        let config = WorkerConfig {
            node_name: "node-guard-quarantine".into(),
            state_root: dir.path().join("state"),
            kernel_path: dir.path().join("vmlinux"),
            snapshot_root: dir.path().join("snapshots"),
            total_vcpus: 16,
            total_memory_mib: 32_768,
            max_vms: 4,
            uid_base: DEFAULT_UID_BASE,
        };
        let cgroups = Arc::new(FailingDestroyCgroupManager {
            inner: InMemoryCgroupManager::default(),
            fail_destroy: AtomicBool::new(true),
        });
        let mgr = MetalVmManager::new(
            config,
            cgroups.clone(),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(FailingDestroyVmmBackend),
        )
        .unwrap();

        let resources = VmResources {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 10,
        };
        let slot0 = mgr.uid_pool.allocate().unwrap();
        assert_eq!(slot0.slot_index, 0);
        let cgroup = cgroups.create("vm-aborted-0", resources).unwrap();
        {
            let mut guard = ProvisioningGuard::new(&mgr, "vm-aborted-0".to_owned());
            guard.slot_reserved = false;
            guard.uid_slot = Some(slot0);
            guard.cgroup = Some(cgroup);
        }

        assert_eq!(
            mgr.quarantined_uid_count(),
            1,
            "failed cgroup destroy in ProvisioningGuard::drop must quarantine uid_slot"
        );
        let next_slot = mgr.uid_pool.allocate().unwrap();
        assert_ne!(
            next_slot.slot_index, slot0.slot_index,
            "quarantined uid_slot must never be reallocated"
        );
        mgr.uid_pool.release(next_slot);

        // When cgroup destroy succeeds, ProvisioningGuard::drop releases uid_slot normally.
        cgroups.fail_destroy.store(false, Ordering::SeqCst);
        let slot_ok = mgr.uid_pool.allocate().unwrap();
        let cgroup_ok = cgroups.create("vm-aborted-ok", resources).unwrap();
        {
            let mut guard = ProvisioningGuard::new(&mgr, "vm-aborted-ok".to_owned());
            guard.slot_reserved = false;
            guard.uid_slot = Some(slot_ok);
            guard.cgroup = Some(cgroup_ok);
        }
        assert_eq!(mgr.quarantined_uid_count(), 1);
    }

    #[tokio::test]
    async fn destroy_vm_quarantines_uid_slot_when_vmm_destroy_fails() {
        let dir = tempfile::tempdir().unwrap();
        let kernel_path = dir.path().join("vmlinux");
        fs::write(&kernel_path, b"synthetic-kernel").unwrap();
        let config = WorkerConfig {
            node_name: "node-vmm-destroy-quarantine".into(),
            state_root: dir.path().join("state"),
            kernel_path,
            snapshot_root: dir.path().join("snapshots"),
            total_vcpus: 16,
            total_memory_mib: 32_768,
            max_vms: 4,
            uid_base: DEFAULT_UID_BASE,
        };
        let mgr = MetalVmManager::new(
            config,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(FailingDestroyVmmBackend),
        )
        .unwrap();

        let rec = mgr
            .create_vm(CreateVmRequest {
                vm_id: "vm-vmm-destroy-fail".into(),
                environment_id: "env-1".into(),
                organization_id: "org-1".into(),
                claim_uid: "uid-vmm-destroy-fail".into(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 1024,
                    disk_gib: 10,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: "d-tok".into(),
                egress_token: "e-tok".into(),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: None,
                tenant_vni: None,
                migration_epoch: None,
                dedicated_cpu: false,
                inline_binding: None,
                confidential: None,
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await
            .unwrap();
        assert_eq!(rec.uid, DEFAULT_UID_BASE);

        mgr.destroy_vm("vm-vmm-destroy-fail").await.unwrap();
        assert_eq!(
            mgr.quarantined_uid_count(),
            1,
            "failed VmmBackend::destroy must quarantine uid_slot"
        );
        let next = mgr.uid_pool.allocate().unwrap();
        assert_ne!(
            next.uid, DEFAULT_UID_BASE,
            "quarantined uid_slot from failed vmm.destroy must never be reused"
        );
    }

    #[test]
    fn seal_snapshot_dir_readonly_and_snapshot_root_enforce_private_modes() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().unwrap();
        let snap_root = dir.path().join("snapshots");
        ensure_snapshot_root_permissions(&snap_root).unwrap();
        assert_eq!(fs::metadata(&snap_root).unwrap().mode() & 0o7777, 0o711);

        let snap_dir = snap_root.join("snap-1");
        fs::create_dir_all(&snap_dir).unwrap();
        fs::write(snap_dir.join("disk.raw"), b"disk-bytes").unwrap();
        fs::write(snap_dir.join("config.json"), b"{\"disks\":[]}").unwrap();
        fs::write(snap_dir.join("state.json"), b"{\"ok\":true}").unwrap();
        fs::write(snap_dir.join(MEMORY_RANGES_FILENAME), vec![0xab_u8; 4096]).unwrap();

        seal_snapshot_dir_readonly(&snap_dir).unwrap();
        assert_eq!(fs::metadata(&snap_dir).unwrap().mode() & 0o7777, 0o700);
        assert_eq!(
            fs::metadata(snap_dir.join("disk.raw")).unwrap().mode() & 0o7777,
            0o400
        );
        assert_eq!(
            fs::metadata(snap_dir.join("config.json")).unwrap().mode() & 0o7777,
            0o400
        );
        assert_eq!(
            fs::metadata(snap_dir.join("state.json")).unwrap().mode() & 0o7777,
            0o400
        );
        assert_eq!(
            fs::metadata(snap_dir.join(MEMORY_RANGES_FILENAME))
                .unwrap()
                .mode()
                & 0o7777,
            0o444
        );

        let uid = crate::fs_guard::current_euid();
        let slot = UidSlot {
            uid,
            gid: uid,
            slot_index: 0,
        };
        let vm_dir = dir.path().join("vm-restore");
        fs::create_dir_all(&vm_dir).unwrap();
        let restore_dir =
            prepare_cow_restore_dir(&snap_dir, &vm_dir, &vm_dir.join("disk.raw"), slot, false)
                .unwrap();
        assert_eq!(
            fs::metadata(snap_dir.join(MEMORY_RANGES_FILENAME))
                .unwrap()
                .ino(),
            fs::metadata(restore_dir.join(MEMORY_RANGES_FILENAME))
                .unwrap()
                .ino(),
            "standard CoW restore must still hardlink sealed 0o444 memory-ranges"
        );
        assert_ne!(
            fs::metadata(snap_dir.join("state.json")).unwrap().ino(),
            fs::metadata(restore_dir.join("state.json")).unwrap().ino(),
            "sealed 0o400 state.json must be copied privately instead of hardlinked"
        );
    }

    #[tokio::test]
    async fn vsock_socket_override_resolves_socket_path_not_root_dir_for_tailnet_and_api_proxy() {
        struct OverrideVsockVmm {
            inner: crate::vmm::InProcessVmmBackend,
            root_dir: PathBuf,
            socket_path: PathBuf,
            owner_uid: u32,
        }

        #[async_trait::async_trait]
        impl VmmBackend for OverrideVsockVmm {
            async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
                self.inner.launch(spec).await
            }
            async fn pause(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
                self.inner.pause(vm_id, handle).await
            }
            async fn resume(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
                self.inner.resume(vm_id, handle).await
            }
            async fn resize(
                &self,
                vm_id: &str,
                handle: &VmmHandle,
                desired_vcpus: Option<u32>,
                desired_memory_mib: Option<u32>,
            ) -> Result<(), WorkerError> {
                self.inner
                    .resize(vm_id, handle, desired_vcpus, desired_memory_mib)
                    .await
            }
            async fn resize_balloon(
                &self,
                vm_id: &str,
                handle: &VmmHandle,
                desired_balloon_bytes: u64,
            ) -> Result<(), WorkerError> {
                self.inner
                    .resize_balloon(vm_id, handle, desired_balloon_bytes)
                    .await
            }
            async fn resize_disk(
                &self,
                vm_id: &str,
                handle: &VmmHandle,
                disk_gib: u32,
            ) -> Result<crate::vmm::DiskResizeOutcome, WorkerError> {
                self.inner.resize_disk(vm_id, handle, disk_gib).await
            }
            async fn snapshot(
                &self,
                vm_id: &str,
                handle: &VmmHandle,
                dest_dir: &Path,
            ) -> Result<(), WorkerError> {
                self.inner.snapshot(vm_id, handle, dest_dir).await
            }
            async fn receive_migration(
                &self,
                vm_id: &str,
                handle: &VmmHandle,
                receiver_url: &crate::ch_api::MigrationTransportUrl,
            ) -> Result<(), WorkerError> {
                self.inner
                    .receive_migration(vm_id, handle, receiver_url)
                    .await
            }
            async fn send_migration(
                &self,
                vm_id: &str,
                handle: &VmmHandle,
                destination_url: &crate::ch_api::MigrationTransportUrl,
            ) -> Result<crate::vmm::MigrationTransferStats, WorkerError> {
                self.inner
                    .send_migration(vm_id, handle, destination_url)
                    .await
            }
            async fn stop(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
                self.inner.stop(vm_id, handle).await
            }
            async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
                self.inner.destroy(vm_id, handle).await
            }
            async fn counters(
                &self,
                vm_id: &str,
                handle: &VmmHandle,
            ) -> Result<crate::ch_api::VmCounters, WorkerError> {
                self.inner.counters(vm_id, handle).await
            }
            fn verify_pagemap(&self) -> Result<bool, WorkerError> {
                self.inner.verify_pagemap()
            }
            fn vsock_socket(&self, _vm_id: &str) -> Option<(PathBuf, PathBuf, u32)> {
                Some((
                    self.root_dir.clone(),
                    self.socket_path.clone(),
                    self.owner_uid,
                ))
            }
        }

        struct NoopSource;

        #[async_trait::async_trait]
        impl crate::api_proxy::SandboxApiTokenSource for NoopSource {
            async fn issue(
                &self,
            ) -> Result<
                crate::api_proxy::IssuedSandboxApiToken,
                crate::api_proxy::SandboxApiMintError,
            > {
                Err(crate::api_proxy::SandboxApiMintError::Unavailable)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let vsock_root = tmp.path().join("cw-210042");
        fs::create_dir_all(&vsock_root).unwrap();
        let vsock_sock = vsock_root.join("vsock.sock");
        let uid = crate::fs_guard::current_euid();

        let vmm = Arc::new(OverrideVsockVmm {
            inner: crate::vmm::InProcessVmmBackend::default(),
            root_dir: vsock_root.clone(),
            socket_path: vsock_sock.clone(),
            owner_uid: uid,
        });
        let proxy_cfg = Arc::new(crate::api_proxy::MetalApiProxyConfig::with_source_factory(
            None,
            None,
            Arc::new(|_vm_id, _tok| Ok(Arc::new(NoopSource))),
        ));
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "node-override-vsock".into(),
                state_root: tmp.path().to_path_buf(),
                snapshot_root: tmp.path().join("snaps"),
                kernel_path: tmp.path().join("vmlinux"),
                total_vcpus: 4,
                total_memory_mib: 8192,
                max_vms: 4,
                uid_base: 200_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .unwrap()
        .with_sandbox_api_proxy(proxy_cfg);

        let vm_state_dir = tmp.path().join("vms").join("sandbox-override-1");
        fs::create_dir_all(&vm_state_dir).unwrap();
        let target = manager.resolve_vm_vsock_target("sandbox-override-1", &vm_state_dir, 200001);
        assert_eq!(target.root_dir, vsock_root);
        assert_eq!(
            target.socket_path, vsock_sock,
            "resolve_vm_vsock_target must use socket_path (tuple element 1), not root_dir (element 0)"
        );

        let slot = UidSlot {
            uid,
            gid: uid,
            slot_index: 0,
        };
        let creds = ScopedVmCredentials::materialize_with_sandbox_api_token(
            &vm_state_dir,
            "tok",
            "egress-tok",
            Some("cwsb_override"),
            uid,
            uid,
        )
        .unwrap();
        let proxy = manager
            .spawn_vm_api_proxy("sandbox-override-1", &vm_state_dir, &slot, &creds, false)
            .expect("api proxy must bind against vsock socket_path");
        assert!(
            vsock_root.join("vsock.sock_7785").exists(),
            "vsock:7785 listener must be bound at <socket_path>_7785 inside root_dir"
        );
        assert!(
            !tmp.path().join("cw-210042_7785").exists(),
            "vsock:7785 listener must not be bound at <root_dir>_7785"
        );
        drop(proxy);
    }

    #[tokio::test]
    async fn snapshot_vm_transitions_phase_before_dropping_lock_and_rejects_concurrent_resume() {
        use tokio::sync::Notify;

        struct BlockingSnapshotVmm {
            inner: crate::vmm::InProcessVmmBackend,
            snapshot_entered: Arc<Notify>,
            allow_finish: Arc<Notify>,
        }

        #[async_trait::async_trait]
        impl VmmBackend for BlockingSnapshotVmm {
            async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
                self.inner.launch(spec).await
            }
            async fn pause(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
                self.inner.pause(vm_id, handle).await
            }
            async fn resume(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
                self.inner.resume(vm_id, handle).await
            }
            async fn snapshot(
                &self,
                vm_id: &str,
                handle: &VmmHandle,
                snapshot_dir: &Path,
            ) -> Result<(), WorkerError> {
                self.snapshot_entered.notify_one();
                self.allow_finish.notified().await;
                self.inner.snapshot(vm_id, handle, snapshot_dir).await
            }
            async fn stop(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
                self.inner.stop(vm_id, handle).await
            }
            async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
                self.inner.destroy(vm_id, handle).await
            }
            async fn receive_migration(
                &self,
                vm_id: &str,
                handle: &VmmHandle,
                receiver_url: &crate::ch_api::MigrationTransportUrl,
            ) -> Result<(), WorkerError> {
                self.inner
                    .receive_migration(vm_id, handle, receiver_url)
                    .await
            }
            async fn send_migration(
                &self,
                vm_id: &str,
                handle: &VmmHandle,
                destination_url: &crate::ch_api::MigrationTransportUrl,
            ) -> Result<crate::vmm::MigrationTransferStats, WorkerError> {
                self.inner
                    .send_migration(vm_id, handle, destination_url)
                    .await
            }
            fn verify_pagemap(&self) -> Result<bool, WorkerError> {
                Ok(true)
            }
            fn requires_existing_artifact_paths(&self) -> bool {
                false
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let snapshot_entered = Arc::new(Notify::new());
        let allow_finish = Arc::new(Notify::new());
        let vmm = Arc::new(BlockingSnapshotVmm {
            inner: crate::vmm::InProcessVmmBackend::default(),
            snapshot_entered: Arc::clone(&snapshot_entered),
            allow_finish: Arc::clone(&allow_finish),
        });
        let manager = Arc::new(
            MetalVmManager::new(
                WorkerConfig {
                    node_name: "node-snap-guard".into(),
                    state_root: tmp.path().to_path_buf(),
                    snapshot_root: tmp.path().join("snaps"),
                    kernel_path: tmp.path().join("vmlinux"),
                    total_vcpus: 4,
                    total_memory_mib: 8192,
                    max_vms: 4,
                    uid_base: 200_000,
                },
                Arc::new(InMemoryCgroupManager::default()),
                Arc::new(InMemoryNetnsManager::default()),
                vmm,
            )
            .unwrap(),
        );

        let vm_id = "sandbox-snap-guard-1";
        manager
            .create_vm(CreateVmRequest {
                vm_id: vm_id.into(),
                environment_id: "env-snap-1".into(),
                organization_id: "org-1".into(),
                claim_uid: "claim-1".into(),
                operation_generation: 1,
                resources: crate::types::VmResources {
                    vcpus: 1,
                    memory_mib: 512,
                    disk_gib: 10,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: "daemon-tok".into(),
                egress_token: "egress-tok".into(),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: None,
                tenant_vni: None,
                migration_epoch: None,
                dedicated_cpu: false,
                inline_binding: None,
                confidential: None,
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await
            .unwrap();
        manager.suspend_vm(vm_id).await.unwrap();

        let mgr_for_snap = Arc::clone(&manager);
        let snap_task = tokio::spawn(async move {
            mgr_for_snap
                .snapshot_vm(
                    vm_id,
                    SnapshotVmRequest {
                        snapshot_id: "snap-concurrent-1".into(),
                    },
                )
                .await
        });

        snapshot_entered.notified().await;

        assert_eq!(
            manager.get_vm(vm_id).unwrap().phase,
            VmPhase::Snapshotting,
            "VM phase must transition to Snapshotting before releasing shard lock"
        );

        // Concurrent resume_vm MUST be rejected while snapshot is in flight.
        let resume_err = manager
            .resume_vm(vm_id)
            .await
            .expect_err("concurrent resume_vm must be rejected during snapshot_vm");
        assert!(matches!(
            resume_err,
            WorkerError::InvalidStateTransition {
                from: "snapshotting",
                action: "resume"
            }
        ));

        // Concurrent second snapshot_vm MUST also be rejected.
        let second_snap_err = manager
            .snapshot_vm(
                vm_id,
                SnapshotVmRequest {
                    snapshot_id: "snap-concurrent-2".into(),
                },
            )
            .await
            .expect_err("concurrent snapshot_vm must be rejected");
        assert!(matches!(
            second_snap_err,
            WorkerError::InvalidStateTransition {
                from: "snapshotting",
                action: "snapshot"
            }
        ));

        // Release snapshot and verify VM returns cleanly to Paused and can resume.
        allow_finish.notify_one();
        snap_task.await.unwrap().expect("snapshot_vm must succeed");
        assert_eq!(manager.get_vm(vm_id).unwrap().phase, VmPhase::Paused);
        let resumed = manager
            .resume_vm(vm_id)
            .await
            .expect("resume after snapshot");
        assert_eq!(resumed.phase, VmPhase::Running);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn provisioning_guard_drop_tears_down_standby_holder_vm_id() {
        use codewire_metal_holder::peer_auth::PeerAuthPolicy;
        use codewire_metal_holder::protocol::{ProcessSpec, SpawnVmRequest, VmRole};
        use codewire_metal_holder::server::linux::{HolderConfig, HolderServer};

        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("holder.sock");
        // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
        let uid = unsafe { libc::geteuid() };
        let mut server = HolderServer::bind(HolderConfig {
            socket_path: socket_path.clone(),
            cgroup_root: None,
            peer_auth: PeerAuthPolicy::for_uid(uid),
        })
        .expect("bind HolderServer");
        let shutdown = server.shutdown_handle().expect("shutdown handle");
        let server_thread = std::thread::spawn(move || {
            let _ = server.run();
        });

        let bridge =
            Arc::new(crate::holder_client::HolderBridge::connect(socket_path).expect("connect"));
        let standby_holder_vm_id = "standby-rollback-test-1234";
        let spawned = bridge
            .spawn_vm(SpawnVmRequest {
                vm_id: standby_holder_vm_id.to_owned(),
                role: VmRole::Standby,
                supervisor: ProcessSpec {
                    program: PathBuf::from("/bin/sleep"),
                    args: vec!["30".to_owned()],
                    env: Vec::new(),
                    working_dir: dir.path().to_path_buf(),
                    uid: None,
                    gid: None,
                },
                launcher: None,
                cgroup_limits: None,
                direct_udp_port: None,
                vsock_api_socket_path: None,
                capture_stdio: false,
                pipe_stdin: false,
                launcher_fd_env_var: None,
                launcher_isolate_netns: false,
                runtime_artifact_sha256: None,
                image_disk_build_id: None,
            })
            .expect("spawn standby");

        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-guard-drop-test".into(),
                state_root: dir.path().join("state"),
                kernel_path: dir.path().join("vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 16,
                total_memory_mib: 32_768,
                max_vms: 16,
                uid_base: 210_000,
            },
            Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
            Arc::new(crate::netns::InMemoryNetnsManager::default()),
            Arc::new(crate::vmm::InProcessVmmBackend::default()),
        )
        .expect("manager")
        .with_holder(Arc::clone(&bridge));
        {
            let mut guard = ProvisioningGuard::new(&manager, "sandbox-workload-99".to_owned());
            guard.slot_reserved = false;
            guard.launched_vmm = Some(VmmHandle {
                pid: spawned.supervisor_pid,
                api_socket: dir.path().join("ch.sock"),
            });
            guard.holder_vm_id = Some(standby_holder_vm_id.to_owned());
            // Drop guard without defusing: must tear down `standby_holder_vm_id`,
            // NOT `sandbox-workload-99`.
        }

        let status = bridge
            .vm_status(standby_holder_vm_id)
            .expect("vm_status after rollback");
        assert!(
            !status.alive,
            "ProvisioningGuard::drop must tear down the standby holder_vm_id"
        );
        let inventory = bridge.adopt_inventory().expect("adopt_inventory");
        assert!(
            inventory.vms.is_empty(),
            "holder must have no leaked standby VMs after ProvisioningGuard rollback"
        );

        let _ = shutdown.trigger();
        let _ = server_thread.join();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn provisioning_guard_drop_holds_uid_slot_until_async_holder_teardown_completes() {
        use codewire_metal_holder::peer_auth::PeerAuthPolicy;
        use codewire_metal_holder::protocol::{ProcessSpec, SpawnVmRequest, VmRole};
        use codewire_metal_holder::server::linux::{HolderConfig, HolderServer};

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("holder.sock");
        // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
        let uid = unsafe { libc::geteuid() };
        let mut server = HolderServer::bind(HolderConfig {
            socket_path: sock_path.clone(),
            cgroup_root: None,
            peer_auth: PeerAuthPolicy::for_uid(uid),
        })
        .expect("bind holder");
        let shutdown = server.shutdown_handle().expect("shutdown handle");
        let server_thread = std::thread::spawn(move || {
            let _ = server.run();
        });

        let bridge =
            Arc::new(crate::holder_client::HolderBridge::connect(sock_path).expect("connect"));

        let standby_holder_vm_id = "warm-standby-async-uid-1";
        let spawned = bridge
            .spawn_vm(SpawnVmRequest {
                vm_id: standby_holder_vm_id.to_owned(),
                role: VmRole::Standby,
                supervisor: ProcessSpec {
                    program: PathBuf::from("/bin/sleep"),
                    args: vec!["30".to_owned()],
                    env: Vec::new(),
                    working_dir: dir.path().to_path_buf(),
                    uid: None,
                    gid: None,
                },
                launcher: None,
                cgroup_limits: None,
                direct_udp_port: None,
                vsock_api_socket_path: None,
                capture_stdio: false,
                pipe_stdin: false,
                launcher_fd_env_var: None,
                launcher_isolate_netns: false,
                runtime_artifact_sha256: None,
                image_disk_build_id: None,
            })
            .expect("spawn standby");

        // Configure max_vms=1 so uid_pool has exactly 1 slot.
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-guard-async-uid-test".into(),
                state_root: dir.path().join("state"),
                kernel_path: dir.path().join("vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 16,
                total_memory_mib: 32_768,
                max_vms: 1,
                uid_base: 210_000,
            },
            Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
            Arc::new(crate::netns::InMemoryNetnsManager::default()),
            Arc::new(crate::vmm::InProcessVmmBackend::default()),
        )
        .expect("manager")
        .with_holder(Arc::clone(&bridge));

        let slot0 = manager.uid_pool.allocate().expect("allocate sole uid slot");
        {
            let mut guard = ProvisioningGuard::new(&manager, "sandbox-async-1".to_owned());
            guard.slot_reserved = false;
            guard.uid_slot = Some(slot0);
            guard.launched_vmm = Some(VmmHandle {
                pid: spawned.supervisor_pid,
                api_socket: dir.path().join("ch.sock"),
            });
            guard.holder_vm_id = Some(standby_holder_vm_id.to_owned());
        }

        // Synchronously after Drop (before the spawned teardown task executes),
        // uid_slot must NOT have been released back to uid_pool.
        assert!(
            manager.uid_pool.allocate().is_err(),
            "ProvisioningGuard::drop must hold uid_slot until async holder teardown completes"
        );

        // Once async holder teardown completes, the slot is released and reusable.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let reallocated = loop {
            if let Ok(slot) = manager.uid_pool.allocate() {
                break slot;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "uid_slot was not released after async holder teardown completed"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(reallocated.slot_index, slot0.slot_index);
        let status = bridge
            .vm_status_async(standby_holder_vm_id.to_owned())
            .await
            .expect("vm_status after async teardown");
        assert!(
            !status.alive,
            "holder VM must be dead before uid_slot is released"
        );
        assert_eq!(manager.quarantined_uid_count(), 0);

        // Now shut down the holder so TeardownVm fails; ProvisioningGuard::drop
        // must quarantine the uid_slot rather than releasing it.
        let _ = shutdown.trigger();
        let _ = server_thread.join();

        {
            let mut guard = ProvisioningGuard::new(&manager, "sandbox-async-fail".to_owned());
            guard.slot_reserved = false;
            guard.uid_slot = Some(reallocated);
            guard.launched_vmm = Some(VmmHandle {
                pid: spawned.supervisor_pid,
                api_socket: dir.path().join("ch.sock"),
            });
            guard.holder_vm_id = Some("warm-standby-teardown-fail".to_owned());
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if manager.quarantined_uid_count() == 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "failed async holder teardown must quarantine uid_slot"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            manager.uid_pool.allocate().is_err(),
            "quarantined uid_slot must never be reallocated"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn provisioning_guard_drop_failed_holder_teardown_signals_vmm_cgroup_destroyed_false() {
        use codewire_metal_holder::peer_auth::PeerAuthPolicy;
        use codewire_metal_holder::server::linux::{HolderConfig, HolderServer};

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("holder.sock");
        // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
        let uid = unsafe { libc::geteuid() };
        let mut server = HolderServer::bind(HolderConfig {
            socket_path: sock_path.clone(),
            cgroup_root: None,
            peer_auth: PeerAuthPolicy::for_uid(uid),
        })
        .expect("bind holder");
        let shutdown = server.shutdown_handle().expect("shutdown handle");
        let server_thread = std::thread::spawn(move || {
            let _ = server.run();
        });

        let bridge =
            Arc::new(crate::holder_client::HolderBridge::connect(sock_path).expect("connect"));
        // Shut down the holder so TeardownVm fails while worker-local cgroup
        // teardown succeeds (simulating split-Pod holder mode).
        let _ = shutdown.trigger();
        let _ = server_thread.join();
        let vmm = Arc::new(crate::vmm::InProcessVmmBackend::default());
        let manager = Arc::new(
            MetalVmManager::new(
                WorkerConfig {
                    node_name: "metal-guard-drop-uid-gate-test".into(),
                    state_root: dir.path().join("state"),
                    kernel_path: dir.path().join("vmlinux"),
                    snapshot_root: dir.path().join("snapshots"),
                    total_vcpus: 16,
                    total_memory_mib: 32_768,
                    max_vms: 2,
                    uid_base: 215_000,
                },
                Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
                Arc::new(crate::netns::InMemoryNetnsManager::default()),
                Arc::clone(&vmm) as Arc<dyn crate::vmm::VmmBackend>,
            )
            .expect("manager")
            .with_holder(Arc::clone(&bridge)),
        );

        // Async path (tokio runtime active): failed holder TeardownVm must pass
        // `false` to `on_vm_cgroup_destroyed` so standby UID slot is quarantined.
        let slot_async = manager.uid_pool.allocate().expect("allocate async slot");
        {
            let mut guard = ProvisioningGuard::new(
                Arc::clone(&manager),
                "sandbox-async-holder-fail".to_owned(),
            );
            guard.slot_reserved = false;
            guard.uid_slot = Some(slot_async);
            guard.launched_vmm = Some(VmmHandle {
                pid: 42_001,
                api_socket: dir.path().join("ch-async.sock"),
            });
            guard.holder_vm_id = Some("standby-async-fail".to_owned());
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if vmm
                .cgroup_destroyed_calls()
                .iter()
                .any(|(id, _)| id == "sandbox-async-holder-fail")
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for async on_vm_cgroup_destroyed callback"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            vmm.cgroup_destroyed_calls()
                .contains(&("sandbox-async-holder-fail".to_owned(), false)),
            "async ProvisioningGuard::drop must pass false to on_vm_cgroup_destroyed when holder teardown fails; got {:?}",
            vmm.cgroup_destroyed_calls()
        );
        assert_eq!(manager.quarantined_uid_count(), 1);

        // Sync path (no tokio runtime active): failed holder TeardownVm must
        // likewise pass `false` to `on_vm_cgroup_destroyed`.
        let slot_sync = manager.uid_pool.allocate().expect("allocate sync slot");
        let manager_sync = Arc::clone(&manager);
        let sock_sync = dir.path().join("ch-sync.sock");
        std::thread::spawn(move || {
            let mut guard =
                ProvisioningGuard::new(manager_sync, "sandbox-sync-holder-fail".to_owned());
            guard.slot_reserved = false;
            guard.uid_slot = Some(slot_sync);
            guard.launched_vmm = Some(VmmHandle {
                pid: 42_002,
                api_socket: sock_sync,
            });
            guard.holder_vm_id = Some("standby-sync-fail".to_owned());
        })
        .join()
        .expect("sync drop thread");

        assert!(
            vmm.cgroup_destroyed_calls()
                .contains(&("sandbox-sync-holder-fail".to_owned(), false)),
            "sync ProvisioningGuard::drop must pass false to on_vm_cgroup_destroyed when holder teardown fails; got {:?}",
            vmm.cgroup_destroyed_calls()
        );
        assert_eq!(manager.quarantined_uid_count(), 2);
    }

    #[tokio::test]
    async fn await_and_drain_aborted_launch_teardowns_require_explicit_ok_confirmation() {
        use crate::vmm::AbortedLaunchTeardownError;

        let (tx_ok, rx_ok) = tokio::sync::oneshot::channel();
        let _ = tx_ok.send(Ok(()));
        assert!(
            await_aborted_launch_teardowns("vm-ok", vec![rx_ok], Duration::from_millis(50)).await,
            "explicit Ok(()) must confirm teardown"
        );

        let (tx_err, rx_err) = tokio::sync::oneshot::channel();
        let _ = tx_err.send(Err(AbortedLaunchTeardownError::HolderTeardownFailed {
            holder_vm_id: "vm-err".to_owned(),
            reason: "connection refused".to_owned(),
        }));
        assert!(
            !await_aborted_launch_teardowns("vm-err", vec![rx_err], Duration::from_millis(50))
                .await,
            "explicit teardown error must fail closed"
        );

        let (tx_drop, rx_drop) = tokio::sync::oneshot::channel();
        drop(tx_drop);
        assert!(
            !await_aborted_launch_teardowns("vm-drop", vec![rx_drop], Duration::from_millis(50))
                .await,
            "dropped sender without confirmation must fail closed"
        );

        let (_tx_hang, rx_hang) = tokio::sync::oneshot::channel();
        assert!(
            !await_aborted_launch_teardowns("vm-timeout", vec![rx_hang], Duration::from_millis(20))
                .await,
            "timed-out teardown wait must fail closed"
        );

        let (tx_sync_ok, rx_sync_ok) = tokio::sync::oneshot::channel();
        let _ = tx_sync_ok.send(Ok(()));
        assert!(drain_aborted_launch_teardowns_sync(
            "vm-sync-ok",
            vec![rx_sync_ok]
        ));

        let (_tx_sync_pending, rx_sync_pending) = tokio::sync::oneshot::channel();
        assert!(
            !drain_aborted_launch_teardowns_sync("vm-sync-pending", vec![rx_sync_pending]),
            "pending receiver in sync drop must fail closed"
        );
    }
}
