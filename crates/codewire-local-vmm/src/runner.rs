use codewire_egress_policy::CompiledPolicy;
use codewire_egress_policy::intercept::InterceptSet;
use std::fmt;
use std::io::{self, Read as _};
use std::net::{Ipv4Addr, TcpListener as StdTcpListener};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

#[cfg(target_os = "macos")]
use codewire_confinement::spawn::inherit_descriptors;
#[cfg(target_os = "linux")]
use codewire_confinement::spawn::prepare_isolated_child;
use codewire_confinement::spawn::{duplicate_inherited_descriptor, raise_open_file_limit};
use codewire_daemon::client::SessionClient;
use codewire_egress_broker::ipc::{BROKER_IPC_KEY_LEN, BROKER_IPC_SESSIONS};
use codewire_egress_worker::parent::{self, StartError, fresh_egress_broker_key};
use codewire_vmm_guest_probe::{
    DirectSharePlan, GUEST_NETWORK_VSOCK_PORT, GUEST_PROGRESS_VSOCK_PORT, GuestBootStage,
    NetworkKey, PROGRESS_CHALLENGE_LEN, PROGRESS_FRAME_LEN, ProgressFrame, ProgressRequest, Seed,
    SetupBinding, Sha256Value,
};
use futures::FutureExt as _;
use rand::{RngCore, rngs::OsRng};
use rustix::process::Signal;
use sha2::{Digest, Sha256};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::task::{JoinHandle, JoinSet};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::artifact::{AdmittedArtifacts, ArtifactError, ArtifactLock};
#[cfg(target_os = "linux")]
use crate::ch_api::{ChApiClient, ChApiError};
#[cfg(target_os = "linux")]
use crate::cloud_hypervisor::{
    CloudHypervisorConfig, CloudHypervisorConfigError, CommandSpec, VirtioFsConfig,
};
use crate::cw_runtime::{AdmittedCwRuntimeDisk, CwRuntimeError};
use crate::direct_share::{AdmittedDirectShare, DirectShareRequest};
use crate::egress_broker::{
    EGRESS_BROKER_BOOTSTRAP_FD, EGRESS_BROKER_CONFINE_MESSAGE,
    EGRESS_BROKER_CONFINEMENT_ADMISSION_TIMEOUT, EGRESS_BROKER_FIRST_SESSION_FD,
    EGRESS_BROKER_HOST_ADDRESSES_FD, EGRESS_BROKER_INHERITED_SESSIONS,
    EGRESS_BROKER_PREPARED_MESSAGE, EGRESS_BROKER_READY_MESSAGE, EGRESS_BROKER_STATUS_MAX_BYTES,
    EgressBrokerStartupFailure, EgressBrokerStartupStatus, decode_egress_broker_startup_status,
    encode_egress_broker_bootstrap,
};
#[cfg(target_os = "linux")]
use crate::host::path::current_uid;
use crate::host::path::{FileIdentity, PathError, PrivateRoot, set_socket_private};
use crate::host::process::{LiveProcess, RecoveryError, signal_unreaped_child};
use crate::host_addresses::{HostAddressMonitor, SystemHostAddressSource, encode_frame};
use crate::host_port::{
    HostPortBinding, bind_loopback_listener, validate_canonical_host_port_bindings,
};
use crate::hybrid_vsock::{HybridVsockError, HybridVsockTarget};
use crate::image_disk::{AdmittedImageDisk, ImageDiskAttachment, ImageDiskError};
#[cfg(target_os = "linux")]
use crate::linux::confinement::{
    PreparedFilesystemDomain, install_identity_preserving_setgroups_filter,
    lock_exec_process_privileges, prepare_virtiofsd_filesystem_domain,
};
#[cfg(target_os = "linux")]
use crate::linux::preflight::{PreflightError, PreflightReport, preflight};
use crate::mesh_enrollment::{
    MESH_ENROLLMENT_BOOTSTRAP_FD, MESH_ENROLLMENT_CONFINE_MESSAGE,
    MESH_ENROLLMENT_PREPARED_MESSAGE, MESH_ENROLLMENT_READY_MESSAGE,
    MESH_ENROLLMENT_STATUS_MAX_BYTES, MESH_ENROLLMENT_TRANSFER_FD, MeshEnrollmentStartupFailure,
    MeshEnrollmentStartupStatus, decode_mesh_enrollment_startup_status,
    encode_mesh_enrollment_bootstrap,
};
use crate::mesh_ingress::{
    AcceptedMeshIngress, MESH_INGRESS_CONTROL_KEY_LEN, MeshAttachment, MeshIngressControlFrame,
    MeshIngressPublisher, mesh_ingress_channel,
};
use crate::mesh_process::{
    MESH_TRANSPORT_BOOTSTRAP_FD, MESH_TRANSPORT_CONFINE_MESSAGE, MESH_TRANSPORT_CONFINED_MESSAGE,
    MESH_TRANSPORT_ENROLLMENT_FD, MESH_TRANSPORT_PREPARED_MESSAGE, MESH_TRANSPORT_READY_MESSAGE,
    MESH_TRANSPORT_STATUS_MAX_BYTES, MeshTransportStartupFailure, MeshTransportStartupStatus,
    decode_mesh_transport_startup_status, encode_mesh_transport_bootstrap,
};
use crate::mesh_transport::{MeshTransportError, receive_mesh_ingress_submissions};
use crate::network_worker::{
    NETWORK_BOOTSTRAP_FD, NetworkWorkerStartupFailure, NetworkWorkerStartupStatus,
    WORKER_BROKER_READY_MESSAGE, WORKER_PREPARED_MESSAGE, WORKER_STATUS_MAX_BYTES,
    WORKER_UDP_BRIDGE_READY_MESSAGE, decode_worker_startup_status, encode_product_worker_bootstrap,
    encode_worker_bootstrap, send_mesh_ingress_descriptor, send_worker_broker_descriptor,
    send_worker_network_descriptor, send_worker_udp_bridge_descriptor,
};
use crate::state::{
    MINIMUM_ROOT_DISK_BYTES, MINIMUM_STATE_DISK_BYTES, PERSISTED_STATE_SCHEMA_VERSION,
    PersistedVmState, RootGenerationPaths, StateDiskIdentity, StateError, VmLock, VmPaths, VmPhase,
    publish_seed, valid_root_generation,
};

mod boot_seed;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod checkpoint;
#[cfg(target_os = "linux")]
pub(crate) mod confidential;
pub(crate) mod egress_control;
mod egress_status;
mod front_door;
#[cfg(target_os = "linux")]
pub use confidential::{ConfidentialRunningVm, ConfidentialSnpLaunchRequest};
#[cfg(target_os = "linux")]
mod hosted;
#[cfg(target_os = "linux")]
mod live_migration;
#[cfg(target_os = "linux")]
mod vmm_upgrade;
#[cfg(target_os = "linux")]
pub(crate) use hosted::HostedControlHandle;
#[cfg(target_os = "linux")]
pub use hosted::{FreezePauseTimings, HostedSendError, SnapshotCaptureOutcome, SuspendControl};
#[cfg(target_os = "linux")]
pub use live_migration::ReceivingVm;
#[cfg(target_os = "linux")]
pub use vmm_upgrade::{
    CloudHypervisorUnixUpgradeDriver, InPlaceVmmUpgradeDriver, UPGRADE_API_SOCKET_NAME,
    UPGRADE_RX_SOCKET_NAME, VSOCK_BACKUP_SUFFIX, VmmUpgradeBackendKind, VmmUpgradeError,
    VmmUpgradeOptions, VmmUpgradeReport, WirevmMemfdUpgradeDriver,
    attach_live_vmm_for_upgrade_contract_test, default_upgrade_driver, upgrade_api_socket_path,
    upgrade_rx_socket_path, vsock_backup_path,
};
#[cfg(target_os = "linux")]
mod oci_pull;
#[cfg(target_os = "linux")]
mod oci_pull_golden;
#[cfg(target_os = "linux")]
mod vmm_netns;
#[cfg(target_os = "linux")]
pub use vmm_netns::PreparedVmmNetnsIsolation;
mod vmm_netns_launcher;
#[cfg(target_os = "linux")]
pub use oci_pull::{OciPullError, OciPullRequest, WarmOciPullVm};
#[cfg(target_os = "linux")]
pub use oci_pull_golden::{
    GOLDEN_PULL_MANIFEST_FILE, GOLDEN_PULL_SNAPSHOT_SCHEMA_VERSION, GoldenPullVmManifest,
    SealedGoldenPullHandle, verify_sealed_golden_pull_handle,
};
use vmm_netns_launcher::{ChildProcess, VmmChild};
#[cfg(target_os = "linux")]
pub use vmm_netns_launcher::{
    VMM_NETNS_LAUNCHER_CONTROL_FD, VMM_NETNS_LAUNCHER_FD_ENV, VmmNetnsLauncherClient,
    create_vmm_netns_launcher_socketpair, install_inherited_vmm_netns_launcher,
    process_vmm_netns_launcher, run_vmm_netns_launcher_from_fd,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod image_builder;
pub(crate) mod intercept;
mod mesh_processes;
use mesh_processes::{spawn_mesh_enrollment_process, spawn_mesh_transport_process};

pub(crate) use intercept::{
    BOOT_SECRET_BYTES, BootSecrets, BoundSecretsRefusal, bound_hosts_with_credentials,
};
pub(crate) use intercept::{
    BootRecords, boot_interception_with_bound_credentials, records_from_proto, records_to_proto,
};
pub use intercept::{FrontDoorFailure, FrontDoorStop, InterceptRefusal};
mod cw_runtime_disk;
mod disk_admission;
mod disk_growth;
mod egress_spawn;
mod host_port_forward;
mod mesh_ingress_pass;
use disk_admission::{
    admit_docker_disk, admit_root_disk, admit_state_disk, clear_persisted_cw_runtime_moved_from,
    resolve_hosted_cw_runtime_moved_from, revalidate_persisted_cw_runtime_disk,
};
#[cfg(test)]
use disk_growth::{StoppedDiskGrowthPlan, plan_stopped_disk_growth};
use mesh_ingress_pass::take_mesh_ingress_receiver_exit;
mod network_worker_spawn;
#[cfg(target_os = "linux")]
pub(crate) use network_worker_spawn::PrestartedNetworkStack;
mod stage_times;
mod udp_bridge;
mod worker_descriptors;
mod worker_frames;
#[cfg(target_os = "linux")]
use cw_runtime_disk::validate_live_cw_runtime_disk;
use network_worker_spawn::{NetworkStackBootSpec, spawn_network_stack_processes};
mod progress;
mod readiness_failure;
pub(crate) use readiness_failure::guest_readiness_failure;
#[cfg(target_os = "macos")]
mod vz_launch;

#[cfg(target_os = "linux")]
pub(crate) struct HostedRestoreHandover {
    pub(crate) settings: Option<codewire_vmm_guest_probe::hosted_control::HostedSettings>,
    pub(crate) tokens: codewire_vmm_guest_probe::hosted_control::HostedTokens,
    /// True for pre-handover golden snapshots (guest is in `RestorePhase::Idle`
    /// and expects `Settings` rather than `RestoreSettings` on legacy fallback).
    pub(crate) pre_handover_settings: bool,
}
#[cfg(not(target_os = "linux"))]
type HostedRestoreHandover = ();

#[cfg(target_os = "linux")]
pub use checkpoint::Hibernation;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use checkpoint::{
    CaptureTimings, CheckpointCapture, CheckpointImageDisk, RestoreBoot, RestoreImageDiskError,
    RestoreReport,
};
use host_port_forward::HostPortForwarder;
pub(crate) use host_port_forward::WakeHook;
use mesh_ingress_pass::MeshIngressPass;
use progress::{
    NetworkProgressAttemptError, NetworkProgressGoal, wait_for_network_progress_attempt,
};
pub(crate) use stage_times::GuestStageTimes;
use worker_descriptors::pass_to_worker;
use worker_frames::WorkerFrames;

const START_TIMEOUT: Duration = Duration::from_secs(10);
/// Checkpoint restores using `memory_restore_mode=copy` (e.g. hotplugged
/// 8-16 GiB VMs) copy guest RAM before binding `vsock.sock`; allow extra
/// headroom so healthy restores never hit a premature cold-boot fallback.
#[cfg(target_os = "linux")]
const RESTORE_START_TIMEOUT: Duration = Duration::from_secs(30);
// Guest cleanup can drain daemon, workspace, Docker and network for five
// seconds each before sync/reboot. One overall bound includes RPC dispatch.
const GUEST_POWEROFF_TIMEOUT: Duration = Duration::from_secs(30);
const GUEST_POWEROFF_DISPATCH_TIMEOUT: Duration = Duration::from_secs(5);
const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNAL_STOP_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const NETWORK_WORKER_RETRY_DELAY: Duration = Duration::from_millis(10);
const NETWORK_WORKER_READY_TIMEOUT: Duration = Duration::from_secs(5);
const EGRESS_BROKER_READY_TIMEOUT: Duration =
    EGRESS_BROKER_CONFINEMENT_ADMISSION_TIMEOUT.saturating_add(Duration::from_secs(5));
const NETWORK_WORKER_ATTACH_TIMEOUT: Duration = Duration::from_secs(20);
const MESH_STACK_ATTACH_TIMEOUT: Duration = Duration::from_secs(45);
const NETWORK_WORKER_PROGRESS_FRAME_LIMIT: usize = 64;
const NETWORK_WORKER_HANDSHAKE_ATTEMPT_LIMIT: usize = 8;
const INGRESS_CONTROL_TIMEOUT: Duration = Duration::from_secs(2);
const HOST_PORT_ACCEPT_QUEUE: usize = 64;
// Guest poweroff stops the guest network agent before sync/unmount/reboot, so
// a cascading helper exit can lead the VMM's clean exit by ~0.5–1 s on backed
// disks.
const VMM_CASCADE_EXIT_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(target_os = "linux")]
const DIRECT_SHARE_SOURCE_FD: RawFd = 3;
#[cfg(target_os = "linux")]
const DIRECT_SHARE_READY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct RunnerConfig {
    pub state_root: PathBuf,
    pub artifact_root: PathBuf,
    pub artifact_lock: PathBuf,
}

/// Persistent volume disk attached to Cloud Hypervisor as an extra `virtio-blk`
/// device (`CWVOL0..CWVOL3`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExtraVolumeDisk {
    pub path: PathBuf,
    pub serial: String,
    pub mount_path: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub direct: bool,
}

#[derive(Debug, Clone)]
pub struct CreateVmRequest {
    pub vm_id: Uuid,
    pub generation: u64,
    pub vsock_cid: u32,
    pub daemon_vsock_port: u32,
    pub state_disk_bytes: u64,
    pub docker_disk_bytes: Option<u64>,
    pub root_generation: String,
    pub root_disk_bytes: u64,
    /// True when this hosted `standard` VM uses the unified single writable
    /// ext4 disk (`state.raw` only; no separate `root.raw` or `docker.raw`)
    /// (#7265). Must be `false` for all local VMs and legacy 3-disk Pods.
    pub unified_disk: bool,
    /// Optional raw Block PVC device path (e.g. `/dev/codewire-workspace`)
    /// attached directly as `CWSTATE1` with `direct=on,sparse=on` in unified
    /// single-disk layout (#8023) so guest `FITRIM` discard passes through.
    pub state_disk_block_device: Option<PathBuf>,
    /// Optional persistent volume disks attached as extra `virtio-blk` devices
    /// (`CWVOL0..CWVOL3`).
    pub extra_volumes: Vec<ExtraVolumeDisk>,
    /// Optional read-only per-layer `.erofs` disks (`CWLAYER0..CWLAYER7`)
    /// attached via host page cache (`readonly=on,direct=off`, `For #8109`).
    pub erofs_layer_disks: Vec<PathBuf>,
    pub vcpus: u8,
    pub memory_mib: u32,
    pub setup: Option<SetupBinding>,
    pub host_ports: Vec<HostPortBinding>,
    pub mesh: Option<MeshAttachment>,
    pub direct_shares: Vec<DirectShareRequest>,
    pub skill_snapshot_sha256: Option<Sha256Value>,
    pub environment_projection_sha256: Option<Sha256Value>,
    pub managed_credential_clients: codewire_access::ManagedCredentialClients,
    pub cw_runtime_catalog_generation: Option<String>,
    /// The catalog a move boots this environment away from (#4980).
    pub cw_runtime_moved_from_generation: Option<String>,
    /// The image disk this boot's overlay takes its lower from (#4646); None: a combined root.
    pub image_disk: Option<ImageDiskAttachment>,
    /// The network policy this boot's egress broker enforces (#2537).
    pub network_policy: CompiledPolicy,
    /// Optional literal `IPv4:port` tailnet UDP peers bridged on Pod `:31000` (#6637).
    pub udp_peers: Vec<std::net::SocketAddrV4>,
    /// The names this boot intercepts through its TLS front door (#3999);
    /// empty, the default, intercepts nothing.
    pub intercepts: InterceptSet,
    /// What the boot recorded of its bound secrets, local and platform (#4003).
    pub bound_secrets: BootRecords,
    /// With `intercepts`, the seed's placeholders beside the front door's CA (#3999).
    pub credential_placeholders: codewire_vmm_guest_probe::SeedPlaceholders,
    /// Host's saved public `https` server origin (#5103), passed into the guest
    /// seed so guest daemon sessions carry `CODEWIRE_SANDBOX_SERVER_URL`.
    pub sandbox_server_url: Option<String>,
    /// Restore this boot from the VM checkpoint placed in
    /// `checkpoints/in` instead of booting it (#3046 R4; macOS #4654).
    pub checkpoint: Option<RestoreBoot>,
    /// Opt-in nested KVM virtualization for local Linux VMs (default `false`).
    pub nested_kvm: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SetupDiskIdentity {
    path: PathBuf,
    file: FileIdentity,
}

#[derive(Debug)]
struct PreparedDirectShare {
    request: DirectShareRequest,
    admitted: AdmittedDirectShare,
    /// Linux serves each share through its own virtiofsd socket; Darwin's
    /// helper serves every share inside the VM process.
    #[cfg(target_os = "linux")]
    socket: PathBuf,
}

pub struct CloudHypervisorRunner {
    state_root: PrivateRoot,
    cw_runtime_root: Option<PrivateRoot>,
    pre_admitted_cw_runtime: Option<crate::cw_runtime::AdmittedCwRuntimeDisk>,
    artifacts: AdmittedArtifacts,
    #[cfg(target_os = "linux")]
    isolate_vmm_netns: bool,
    #[cfg(target_os = "linux")]
    vmm_netns_launcher: Option<Arc<VmmNetnsLauncherClient>>,
    #[cfg(target_os = "linux")]
    live_resize_headroom: bool,
    #[cfg(target_os = "linux")]
    state_disk_direct: bool,
    #[cfg(target_os = "linux")]
    state_disk_io_uring: bool,
    #[cfg(target_os = "linux")]
    disk_rate_limiter: Option<crate::cloud_hypervisor::DiskRateLimiter>,
    /// Optional host persistent-volumes directory (`<state_root>/volumes`,
    /// mode `0711`) pre-allowed via `--landlock-rules` for `vm.add-disk`
    /// warm-attach on `metal-v2` standbys and golden restores (#8109).
    #[cfg(target_os = "linux")]
    hotplug_volumes_dir: Option<PathBuf>,
    /// Optional pre-extracted PVH ELF64 `vmlinux` path supplied by a trusted
    /// parent daemon (e.g. `cw-metal-worker`) so non-confidential x86_64 Cloud
    /// Hypervisor boots bypass `bzImage` GZIP decompression without per-VM
    /// extraction.
    #[cfg(target_os = "linux")]
    pvh_kernel_path: Option<PathBuf>,
    /// The configuration schema the admitted VZ helper accepts, kept once
    /// its probe answers (#4654). One cache serves the runner's life because
    /// `artifacts` is admitted once, in `new`, and never replaced.
    #[cfg(target_os = "macos")]
    vz_protocol: crate::vz::ProtocolCache,
}

impl fmt::Debug for CloudHypervisorRunner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CloudHypervisorRunner")
            .field("state_root", &self.state_root.path())
            .field("artifacts", &self.artifacts)
            .finish()
    }
}

impl CloudHypervisorRunner {
    pub async fn new(config: RunnerConfig) -> Result<Self, RunnerError> {
        if config.artifact_lock.parent().is_none()
            || config.artifact_lock.parent() != config.artifact_root.parent()
        {
            return Err(RunnerError::InvalidArtifactStagingLayout);
        }
        let artifact_lock = ArtifactLock::read(&config.artifact_lock)?;
        let artifacts = artifact_lock.admit(&config.artifact_root).await?;
        Self::from_admitted(config.state_root, artifacts)
    }

    pub(crate) fn from_admitted(
        state_root: PathBuf,
        artifacts: AdmittedArtifacts,
    ) -> Result<Self, RunnerError> {
        let state_root = match PrivateRoot::open(&state_root) {
            Ok(root) => root,
            Err(PathError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                PrivateRoot::create(&state_root)?
            }
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            state_root,
            cw_runtime_root: None,
            pre_admitted_cw_runtime: None,
            artifacts,
            #[cfg(target_os = "linux")]
            isolate_vmm_netns: false,
            #[cfg(target_os = "linux")]
            vmm_netns_launcher: None,
            #[cfg(target_os = "linux")]
            live_resize_headroom: false,
            #[cfg(target_os = "linux")]
            state_disk_direct: false,
            #[cfg(target_os = "linux")]
            state_disk_io_uring: false,
            #[cfg(target_os = "linux")]
            disk_rate_limiter: None,
            #[cfg(target_os = "linux")]
            hotplug_volumes_dir: None,
            #[cfg(target_os = "linux")]
            pvh_kernel_path: None,
            #[cfg(target_os = "macos")]
            vz_protocol: crate::vz::ProtocolCache::default(),
        })
    }

    #[cfg(target_os = "linux")]
    pub fn preflight(&self) -> Result<PreflightReport, RunnerError> {
        preflight().map_err(RunnerError::from)
    }

    /// Reopen the admitted initramfs and verify its guest init matches this
    /// host's current seed ABI before pulling or staging an image build.
    pub fn require_current_guest_seed_abi(&self) -> Result<(), RunnerError> {
        self.artifacts
            .require_current_guest_seed_abi()
            .map_err(RunnerError::from)
    }

    /// Reopen the admitted product initramfs and return its exact static
    /// BusyBox payload for a credential-free OCI setup fixture.
    pub fn read_sealed_guest_busybox(&self) -> Result<Vec<u8>, RunnerError> {
        self.artifacts
            .read_guest_busybox()
            .map_err(RunnerError::from)
    }

    pub async fn prepare(&self, request: CreateVmRequest) -> Result<PreparedVm, RunnerError> {
        self.prepare_boot(request, None, None).await
    }

    /// A standard Pod's boot (#5602): the hosted daemon, in `egress` mode,
    /// with `workspace_init` choosing the container's first process.
    pub async fn prepare_hosted(
        &self,
        request: CreateVmRequest,
        egress: codewire_vmm_guest_probe::hosted_control::HostedEgressMode,
        workspace_init: codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit,
    ) -> Result<PreparedVm, RunnerError> {
        self.prepare_boot(request, Some(egress), Some(workspace_init))
            .await
    }

    async fn prepare_boot(
        &self,
        mut request: CreateVmRequest,
        hosted: Option<codewire_vmm_guest_probe::hosted_control::HostedEgressMode>,
        hosted_workspace_init: Option<
            codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit,
        >,
    ) -> Result<PreparedVm, RunnerError> {
        let t_preflight = std::time::Instant::now();
        #[cfg(target_os = "linux")]
        preflight()?;
        validate_request(&request)?;
        self.artifacts.require_current_guest_seed_abi()?;
        let preflight_and_abi = t_preflight.elapsed();

        let t_admit_restore = std::time::Instant::now();
        let restored_image_disk = match &request.checkpoint {
            Some(restore) => Some(self.admit_restore(&request, restore)?),
            None => None,
        };
        let admit_restore = t_admit_restore.elapsed();

        let t_runtime_disks = std::time::Instant::now();
        let cw_runtime_disk =
            self.open_cw_runtime_disk(request.cw_runtime_catalog_generation.as_deref())?;
        let image_disk = match restored_image_disk {
            Some(admitted) => admitted,
            None => request
                .image_disk
                .as_ref()
                .map(|disk| disk.admit(&self.state_root))
                .transpose()?,
        };
        let runtime_disks = t_runtime_disks.elapsed();

        let t_state_disks = std::time::Instant::now();
        let host_port_listeners = reserve_host_ports(&request.host_ports)?;
        let paths = VmPaths::create(&self.state_root, request.vm_id)?;
        let lock = paths.lock()?;
        let persisted = read_stopped_persisted_state(&paths, request.vm_id)?;
        let is_hosted = hosted.is_some();
        if request.unified_disk && !is_hosted {
            return Err(RunnerError::InvalidRequest);
        }
        let baked_cw_runtime_root = self.cw_runtime_root.is_some()
            && self.cw_runtime_root().path() != self.state_root.path();
        revalidate_persisted_cw_runtime_disk(
            self.cw_runtime_root(),
            baked_cw_runtime_root,
            persisted.as_ref(),
            &request,
            cw_runtime_disk.as_ref(),
            is_hosted,
        )?;
        request.cw_runtime_moved_from_generation = resolve_hosted_cw_runtime_moved_from(
            is_hosted,
            persisted.as_ref(),
            &request,
            cw_runtime_disk.as_ref(),
        );
        let state_disk = admit_state_disk(&paths, &request, persisted.as_ref(), is_hosted)?;
        let docker_disk = admit_docker_disk(&paths, &request, persisted.as_ref(), is_hosted)?;
        let admitted_root = admit_root_disk(&paths, &request, persisted.as_ref(), is_hosted)?;
        let (root_disk_path, root_disk) = match admitted_root {
            Some((path, identity)) => (Some(path), Some(identity)),
            None => (None, None),
        };
        // Darwin writes its VMM configuration at launch, from the same paths,
        // and does not boot hosted `standard` Pods.
        #[cfg(not(target_os = "linux"))]
        let _ = (root_disk_path, hosted_workspace_init);
        let setup_disk = admit_setup_disk(&paths, &request)?;
        paths.clear_stale_runtime_endpoints()?;
        if request.checkpoint.is_none() {
            checkpoint::remove_restored_input(&paths)?;
        }
        let state_disks = t_state_disks.elapsed();

        let t_seed_and_diag = std::time::Instant::now();
        let direct_shares = self.prepare_direct_shares(&request, &paths)?;
        let direct_share_plan = direct_share_plan(&request.direct_shares)?;
        let direct_shares_sha256 = direct_share_plan
            .as_ref()
            .map(DirectSharePlan::sha256)
            .transpose()
            .map_err(|_| RunnerError::InvalidRequest)?;

        let token = Zeroizing::new(boot_seed::generate_auth_token());
        let (front_door, egress_ca) = match intercept::boot_front_door(&request, &paths).await? {
            Some((front_door, certificate)) => (Some(front_door), Some(certificate)),
            None => (None, None),
        };
        let seed = boot_seed::boot_seed(
            &request,
            &token,
            direct_shares_sha256,
            request.docker_disk_bytes.is_some(),
            cw_runtime_disk.as_ref(),
            hosted.is_some(),
            // The front door's spawn supplies the placeholders beside its CA
            // (#3999, change 12), in the request; none until then.
            egress_ca,
        )?;
        publish_seed(&paths.seed_disk, &seed.encode())?;
        paths.prepare_diagnostics()?;
        let seed_and_diag = t_seed_and_diag.elapsed();

        #[cfg(target_os = "linux")]
        if request.nested_kvm {
            crate::linux::preflight::require_nested_kvm().map_err(RunnerError::from)?;
        }
        #[cfg(not(target_os = "linux"))]
        if request.nested_kvm {
            return Err(RunnerError::InvalidRequest);
        }
        #[cfg(target_os = "linux")]
        let config = if request.unified_disk {
            let state_disk_path = request
                .state_disk_block_device
                .clone()
                .unwrap_or_else(|| paths.state_disk.clone());
            CloudHypervisorConfig::new_unified(
                &self.artifacts,
                state_disk_path,
                request.root_generation.clone(),
                paths.seed_disk.clone(),
                setup_disk.as_ref().map(|setup| setup.path.clone()),
                paths.api_socket.clone(),
                paths.event_monitor.clone(),
                paths.vsock_socket.clone(),
                paths.serial_log.clone(),
                paths.vmm_log.clone(),
                request.vsock_cid,
                request.vcpus,
                request.memory_mib,
            )?
            .with_state_disk_is_block(request.state_disk_block_device.is_some())?
        } else {
            let root_disk_path = root_disk_path.ok_or(RunnerError::MissingPreformattedRootDisk)?;
            match &setup_disk {
                Some(setup) => CloudHypervisorConfig::new_with_setup(
                    &self.artifacts,
                    paths.state_disk.clone(),
                    root_disk_path,
                    paths.seed_disk.clone(),
                    setup.path.clone(),
                    paths.api_socket.clone(),
                    paths.event_monitor.clone(),
                    paths.vsock_socket.clone(),
                    paths.serial_log.clone(),
                    paths.vmm_log.clone(),
                    request.vsock_cid,
                    request.vcpus,
                    request.memory_mib,
                )?,
                None => CloudHypervisorConfig::new(
                    &self.artifacts,
                    paths.state_disk.clone(),
                    root_disk_path,
                    paths.seed_disk.clone(),
                    paths.api_socket.clone(),
                    paths.event_monitor.clone(),
                    paths.vsock_socket.clone(),
                    paths.serial_log.clone(),
                    paths.vmm_log.clone(),
                    request.vsock_cid,
                    request.vcpus,
                    request.memory_mib,
                )?,
            }
        }
        .with_docker_disk(docker_disk.as_ref().map(|_| paths.docker_disk.clone()))?
        .with_cw_runtime_disk(cw_runtime_disk.as_ref().map(|disk| disk.path.clone()))?
        .with_image_disk(image_disk.as_ref().map(|disk| disk.path.clone()))?
        .with_hosted_egress(hosted)
        .with_hosted_workspace_init(hosted_workspace_init)
        .with_verbose_kernel_boot(crate::cloud_hypervisor::verbose_kernel_boot_from_env())
        .with_nested_kvm(request.nested_kvm)
        .with_checkpoint_dir(Some(paths.checkpoints_dir.clone()))?
        .with_virtiofs(
            direct_shares
                .iter()
                .map(|share| VirtioFsConfig {
                    tag: share.request.mount.tag().to_owned(),
                    socket: share.socket.clone(),
                })
                .collect(),
        )?;
        #[cfg(target_os = "linux")]
        let config = if self.live_resize_headroom {
            let (max_vcpus, memory_hotplug_mib) =
                CloudHypervisorConfig::default_live_resize_headroom(
                    request.vcpus,
                    request.memory_mib,
                );
            config.with_live_resize_headroom(max_vcpus, memory_hotplug_mib)?
        } else {
            config
        };
        #[cfg(target_os = "linux")]
        let config = config
            .with_state_disk_direct(self.state_disk_direct)?
            .with_state_disk_io_uring(self.state_disk_io_uring)?
            .with_disk_rate_limiter(self.disk_rate_limiter)?
            .with_hotplug_volumes_dir(self.hotplug_volumes_dir.clone())?
            .with_erofs_layer_disks(request.erofs_layer_disks.clone())?
            .with_extra_volumes(request.extra_volumes.clone())?;
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        let t_pvh_kernel = std::time::Instant::now();
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        let config =
            if let Some(pvh_path) = self.resolve_direct_boot_pvh_kernel_for_request(&request) {
                config.with_kernel(pvh_path)?
            } else {
                config
            };
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        let pvh_kernel = t_pvh_kernel.elapsed();
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        let pvh_kernel = Duration::ZERO;
        #[cfg(target_os = "linux")]
        let admitting = std::time::Instant::now();
        #[cfg(target_os = "linux")]
        let command = match &request.checkpoint {
            Some(restore) => self.restore_command(&paths, &config, restore)?,
            None => config.command()?,
        };
        #[cfg(target_os = "linux")]
        let command_build = admitting.elapsed();
        #[cfg(not(target_os = "linux"))]
        let command_build = Duration::ZERO;
        // How long admitting and rewriting a VM checkpoint's configuration
        // took; logged with the restore (#3046).
        #[cfg(target_os = "linux")]
        let restore_admit = request.checkpoint.as_ref().map(|_| command_build);
        let prepare_timings = PrepareTimings {
            preflight_and_abi,
            admit_restore,
            runtime_disks,
            state_disks,
            seed_and_diag,
            pvh_kernel,
            command_build,
        };
        Ok(PreparedVm {
            request,
            paths,
            state_disk,
            docker_disk,
            root_disk,
            setup_disk,
            cw_runtime_disk,
            image_disk,
            direct_shares,
            token,
            #[cfg(target_os = "linux")]
            command,
            #[cfg(target_os = "linux")]
            restore_admit,
            prepare_timings,
            host_port_listeners,
            front_door,
            lock,
            hosted_egress: hosted,
        })
    }

    #[cfg(target_os = "linux")]
    fn prepare_direct_shares(
        &self,
        request: &CreateVmRequest,
        paths: &VmPaths,
    ) -> Result<Vec<PreparedDirectShare>, RunnerError> {
        if request.direct_shares.is_empty() {
            return Ok(Vec::new());
        }
        if self.artifacts.virtiofsd.is_none() {
            return Err(RunnerError::VirtiofsdUnavailable);
        }
        let mut forbidden_roots = vec![self.state_root.path().to_owned()];
        forbidden_roots.extend([
            self.artifacts.cloud_hypervisor.path().to_owned(),
            self.artifacts.kernel.path().to_owned(),
            self.artifacts.initramfs.path().to_owned(),
        ]);
        if let Some(virtiofsd) = &self.artifacts.virtiofsd {
            forbidden_roots.push(virtiofsd.path().to_owned());
        }
        if let Some(pvh_kernel) = &self.pvh_kernel_path {
            forbidden_roots.push(pvh_kernel.clone());
        }
        request
            .direct_shares
            .iter()
            .cloned()
            .enumerate()
            .map(|(index, share)| {
                let admitted = share
                    .reopen(&forbidden_roots)
                    .map_err(|_| RunnerError::DirectShareChanged)?;
                Ok(PreparedDirectShare {
                    request: share,
                    admitted,
                    socket: paths.direct_share_socket(index)?,
                })
            })
            .collect()
    }

    /// Reopen every admitted share. The helper and its boot artifacts, like
    /// the private state root, can never be shared.
    #[cfg(target_os = "macos")]
    fn prepare_direct_shares(
        &self,
        request: &CreateVmRequest,
        _paths: &VmPaths,
    ) -> Result<Vec<PreparedDirectShare>, RunnerError> {
        let forbidden_roots = [
            self.state_root.path().to_owned(),
            self.artifacts.vz_runner.path().to_owned(),
            self.artifacts.kernel.path().to_owned(),
            self.artifacts.initramfs.path().to_owned(),
        ];
        request
            .direct_shares
            .iter()
            .cloned()
            .map(|share| {
                let admitted = share
                    .reopen(&forbidden_roots)
                    .map_err(|_| RunnerError::DirectShareChanged)?;
                Ok(PreparedDirectShare {
                    request: share,
                    admitted,
                })
            })
            .collect()
    }

    pub async fn start(&self, prepared: PreparedVm) -> Result<RunningVm, RunnerError> {
        self.start_inner(prepared, None).await
    }

    /// Starts a restored hosted `standard` VM (`docs/dev/SANDBOX-SLEEP.md`,
    /// #6647): runs `CheckpointAction::Resume`, delivers the new Pod's
    /// `RestoreSettings` and `Tokens` while `/workload` is still frozen, and
    /// only then sends `CheckpointAction::Thaw`. Any failure terminates the
    /// VMM immediately.
    #[cfg(target_os = "linux")]
    pub async fn start_hosted_restored(
        &self,
        prepared: PreparedVm,
        restore_settings: codewire_vmm_guest_probe::hosted_control::HostedSettings,
        restore_tokens: codewire_vmm_guest_probe::hosted_control::HostedTokens,
    ) -> Result<RunningVm, RunnerError> {
        if prepared.request.checkpoint.is_none() {
            return Err(RunnerError::Checkpoint(
                "start_hosted_restored requires a checkpoint restore request",
            ));
        }
        self.start_inner(
            prepared,
            Some(HostedRestoreHandover {
                settings: Some(restore_settings),
                tokens: restore_tokens,
                pre_handover_settings: false,
            }),
        )
        .await
    }

    async fn start_inner(
        &self,
        prepared: PreparedVm,
        hosted_restore: Option<HostedRestoreHandover>,
    ) -> Result<RunningVm, RunnerError> {
        #[cfg(target_os = "linux")]
        preflight()?;
        self.artifacts.revalidate()?;
        #[cfg(target_os = "linux")]
        if let Some(device_path) = &prepared.request.state_disk_block_device {
            prepared.state_disk.revalidate_block_device(device_path)?;
        } else {
            prepared.state_disk.revalidate(&prepared.paths.state_disk)?;
        }
        #[cfg(not(target_os = "linux"))]
        prepared.state_disk.revalidate(&prepared.paths.state_disk)?;
        if let Some(docker_disk) = &prepared.docker_disk {
            docker_disk.revalidate(&prepared.paths.docker_disk)?;
        }
        if let Some(root_disk) = &prepared.root_disk {
            root_disk.revalidate(&root_disk_path(
                &prepared.paths,
                &prepared.request.root_generation,
            )?)?;
        }
        if let Some(setup) = &prepared.setup_disk {
            revalidate_setup_disk(setup, prepared.request.setup)?;
        }
        if let Some(disk) = &prepared.cw_runtime_disk {
            self.open_cw_runtime_store()?.revalidate_attachment(disk)?;
        }
        if let (Some(attachment), Some(disk)) = (&prepared.request.image_disk, &prepared.image_disk)
        {
            attachment.revalidate(&self.state_root, disk)?;
        }
        validate_seed_file(
            &prepared.paths.seed_disk,
            prepared.request.cw_runtime_catalog_generation.as_deref(),
        )?;
        #[cfg(target_os = "linux")]
        {
            self.launch(prepared, hosted_restore).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = hosted_restore;
            self.launch(prepared).await
        }
    }

    #[cfg(target_os = "linux")]
    async fn launch(
        &self,
        prepared: PreparedVm,
        hosted_restore: Option<HostedRestoreHandover>,
    ) -> Result<RunningVm, RunnerError> {
        let launching = std::time::Instant::now();
        let mut direct_share_startup = DirectShareStartup::start(
            self.artifacts
                .virtiofsd
                .as_ref()
                .map(|artifact| artifact.path()),
            &prepared.direct_shares,
            &prepared.paths.vm_dir,
        )
        .await?;
        let shares_started = launching.elapsed();
        let spawning = std::time::Instant::now();
        // Arm cancellation cleanup in the same synchronous span as spawn. An
        // aborted start future must never drop the VM lock while leaving a VMM
        // alive, including before a pidfd identity has been admitted.
        let vmm = match spawn_cloud_hypervisor(
            &prepared.command,
            &prepared.paths.vm_dir,
            self.isolate_vmm_netns,
            self.vmm_netns_launcher.as_deref(),
        ) {
            Ok(vmm) => vmm,
            Err(error) => {
                direct_share_startup.stop().await?;
                return Err(error);
            }
        };
        let mut startup = StartupOwnership::new(vmm);
        let pid = startup
            .child_mut()
            .id()
            .ok_or_else(|| RunnerError::Spawn(io::Error::other("spawned VMM has no PID")))?;
        let process = match LiveProcess::capture_child(pid, prepared.command.program()) {
            Ok(process) => process,
            Err(error) => {
                startup.terminate_unadmitted(pid).await?;
                direct_share_startup.stop().await?;
                return Err(error.into());
            }
        };
        startup.admit(process);

        // Persist the process identity before waiting on any guest-created
        // endpoint. If the supervisor itself crashes during startup, recovery
        // can still prove which process owns this VM and terminate the orphan.
        let starting_state = PersistedVmState {
            schema_version: PERSISTED_STATE_SCHEMA_VERSION,
            vm_id: prepared.request.vm_id,
            generation: prepared.request.generation,
            intercept: !prepared.request.intercepts.is_empty(),
            vsock_cid: prepared.request.vsock_cid,
            daemon_vsock_port: prepared.request.daemon_vsock_port,
            phase: VmPhase::Starting,
            process: startup.process().identity().clone(),
            state_disk: prepared.state_disk.clone(),
            docker_disk: prepared.docker_disk.clone(),
            root_generation: Some(prepared.request.root_generation.clone()),
            root_disk: prepared.root_disk.clone(),
            unified_disk: prepared.request.unified_disk,
            cw_runtime_disk: prepared.cw_runtime_disk.clone(),
            cw_runtime_moved_from_generation: prepared
                .request
                .cw_runtime_moved_from_generation
                .clone(),
            api_socket: None,
            vsock_socket: None,
        };
        if let Err(error) = starting_state.write_atomic(&prepared.paths.state_file) {
            startup.terminate_admitted().await?;
            direct_share_startup.stop().await?;
            return Err(error.into());
        }

        let finalized = async {
            let endpoint_timeout = if prepared.request.checkpoint.is_some() {
                RESTORE_START_TIMEOUT
            } else {
                START_TIMEOUT
            };
            let (api, hybrid) = wait_for_endpoints_with_timeout(
                &prepared.paths,
                startup.process(),
                prepared.request.daemon_vsock_port,
                endpoint_timeout,
            )
            .await?;
            api.ping().await?;
            let vmm_ready = spawning.elapsed();
            // A restored VM resumes frozen: it moves to this boot's identity,
            // receives any hosted restore settings & tokens while still frozen
            // (#6647), and thaws before anything else reaches it (#3046 R4).
            let restored = match &prepared.request.checkpoint {
                Some(_) => {
                    let abi = self.guest_checkpoint_request_abi()?;
                    let mut report = {
                        #[cfg(target_os = "linux")]
                        {
                            if let Some(handover) = hosted_restore {
                                let atomic_started = std::time::Instant::now();
                                let mut host_entropy =
                                    [0_u8; codewire_vmm_guest_probe::CHECKPOINT_HOST_ENTROPY_LEN];
                                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut host_entropy);
                                let host_time_ns = u64::try_from(
                                    std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map_err(|_| {
                                            RunnerError::Checkpoint(
                                                "host clock precedes the Unix epoch",
                                            )
                                        })?
                                        .as_nanos(),
                                )
                                .map_err(|_| {
                                    RunnerError::Checkpoint("host clock exceeds u64 nanoseconds")
                                })?;
                                let atomic_req = codewire_vmm_guest_probe::hosted_control::HostedResumeAndBind {
                                    abi,
                                    operation_id: Uuid::new_v4(),
                                    vm_id: prepared.request.vm_id,
                                    generation: prepared.request.generation,
                                    host_entropy_hex: codewire_vmm_guest_probe::hosted_control::HostedResumeAndBind::encode_host_entropy(&host_entropy),
                                    host_time_ns,
                                    settings: handover.settings.clone(),
                                    tokens: handover.tokens.clone(),
                                };
                                match hosted::send_resume_and_bind_target(
                                    &hybrid,
                                    &prepared.token,
                                    prepared.request.vm_id,
                                    prepared.request.generation,
                                    atomic_req,
                                )
                                .await
                                {
                                    Ok(reply) if reply.reseeded => checkpoint::RestoreReport {
                                        reseeded: reply.reseeded,
                                        vmgenid_driver: reply.vmgenid_driver,
                                        removed_logins: reply.removed_logins,
                                        clock_skew_ms: reply.clock_skew_ms,
                                        admit: Duration::ZERO,
                                        shares: Duration::ZERO,
                                        vmm: Duration::ZERO,
                                        resume: atomic_started.elapsed(),
                                        thaw: Duration::ZERO,
                                        tokens_ack: Some(reply.tokens_ack),
                                    },
                                    Ok(_) => {
                                        return Err(RunnerError::Checkpoint(
                                            "the restored guest refused to move to this boot's identity",
                                        ));
                                    }
                                    Err(
                                        hosted::HostedSendError::Io(_)
                                        | hosted::HostedSendError::Protocol(_),
                                    ) => {
                                        // Older guest initramfs without atomic `ResumeAndBind`
                                        // closes the connection on unknown message kind / old-key
                                        // MAC mismatch without mutating guest state; fall back to
                                        // the legacy 4-RPC handover sequence.
                                        let frozen = checkpoint::resume_restored_frozen(
                                            &prepared.paths.vsock_socket,
                                            &prepared.token,
                                            prepared.request.vm_id,
                                            prepared.request.generation,
                                            abi,
                                        )
                                        .await?;
                                        if let Some(restore_settings) = handover.settings {
                                            if handover.pre_handover_settings {
                                                hosted::send_hosted_target(
                                                    &hybrid,
                                                    &prepared.token,
                                                    prepared.request.vm_id,
                                                    prepared.request.generation,
                                                    &codewire_vmm_guest_probe::hosted_control::HostedMessage::Settings(
                                                        restore_settings,
                                                    ),
                                                )
                                                .await
                                                .map_err(|_| {
                                                    RunnerError::Checkpoint(
                                                        "could not deliver restored Pod settings before thaw",
                                                    )
                                                })?;
                                            } else {
                                                hosted::send_restore_settings_target(
                                                    &hybrid,
                                                    &prepared.token,
                                                    prepared.request.vm_id,
                                                    prepared.request.generation,
                                                    restore_settings,
                                                )
                                                .await
                                                .map_err(|_| {
                                                    RunnerError::Checkpoint(
                                                        "could not deliver restored Pod settings before thaw",
                                                    )
                                                })?;
                                            }
                                        }
                                        let ack = hosted::send_hosted_target_with_ack(
                                            &hybrid,
                                            &prepared.token,
                                            prepared.request.vm_id,
                                            prepared.request.generation,
                                            &codewire_vmm_guest_probe::hosted_control::HostedMessage::Tokens(
                                                handover.tokens,
                                            ),
                                        )
                                        .await
                                        .map_err(|_| {
                                            RunnerError::Checkpoint(
                                                "could not deliver restored Pod tokens before thaw",
                                            )
                                        })?;
                                        let mut fallback_report = checkpoint::thaw_restored(
                                            frozen,
                                            &prepared.paths.vsock_socket,
                                            &prepared.token,
                                            prepared.request.vm_id,
                                            prepared.request.generation,
                                            abi,
                                        )
                                        .await?;
                                        fallback_report.tokens_ack = Some(ack);
                                        fallback_report
                                    }
                                    Err(_) => {
                                        return Err(RunnerError::Checkpoint(
                                            "could not complete atomic resume-and-bind handover",
                                        ));
                                    }
                                }
                            } else {
                                checkpoint::resume_restored(
                                    &prepared.paths.vsock_socket,
                                    &prepared.token,
                                    prepared.request.vm_id,
                                    prepared.request.generation,
                                    abi,
                                )
                                .await?
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            let _ = hosted_restore;
                            checkpoint::resume_restored(
                                &prepared.paths.vsock_socket,
                                &prepared.token,
                                prepared.request.vm_id,
                                prepared.request.generation,
                                abi,
                            )
                            .await?
                        }
                    };
                    report.admit = prepared.restore_admit.unwrap_or_default();
                    report.shares = shares_started;
                    report.vmm = vmm_ready;
                    Some(report)
                }
                None => None,
            };
            if let Some(disk) = &prepared.cw_runtime_disk {
                validate_live_cw_runtime_disk(&api.info().await?, disk)?;
            }
            prepared.paths.validate_diagnostics()?;
            let persisted = PersistedVmState {
                schema_version: PERSISTED_STATE_SCHEMA_VERSION,
                vm_id: prepared.request.vm_id,
                generation: prepared.request.generation,
                intercept: !prepared.request.intercepts.is_empty(),
                vsock_cid: prepared.request.vsock_cid,
                daemon_vsock_port: prepared.request.daemon_vsock_port,
                phase: VmPhase::Running,
                process: startup.process().identity().clone(),
                state_disk: prepared.state_disk.clone(),
                docker_disk: prepared.docker_disk.clone(),
                root_generation: Some(prepared.request.root_generation.clone()),
                root_disk: prepared.root_disk.clone(),
                unified_disk: prepared.request.unified_disk,
                cw_runtime_disk: prepared.cw_runtime_disk.clone(),
                cw_runtime_moved_from_generation: prepared
                    .request
                    .cw_runtime_moved_from_generation
                    .clone(),
                api_socket: Some(set_socket_private(&prepared.paths.api_socket)?),
                vsock_socket: Some(set_socket_private(&prepared.paths.vsock_socket)?),
            };
            persisted.write_atomic(&prepared.paths.state_file)?;
            Ok::<_, RunnerError>((api, hybrid, restored))
        }
        .await;
        let (api, hybrid, restored) = match finalized {
            Ok(value) => value,
            Err(error) => {
                startup.terminate_admitted().await?;
                direct_share_startup.stop().await?;
                return Err(error);
            }
        };
        let (child, process) = startup.disarm();

        Ok(RunningVm {
            front_door: prepared.front_door,
            stage_times: GuestStageTimes::default(),
            // Evaluated before the request moves.
            host_ports: prepared.request.host_ports.clone(),
            request: prepared.request,
            paths: prepared.paths,
            state_disk: prepared.state_disk,
            docker_disk: prepared.docker_disk,
            root_disk: prepared.root_disk,
            setup_disk: prepared.setup_disk,
            cw_runtime_disk: prepared.cw_runtime_disk,
            direct_shares: direct_share_startup.disarm(),
            token: prepared.token,
            child,
            process,
            api,
            hybrid,
            network_worker: None,
            host_port_listeners: prepared.host_port_listeners,
            wake_hook: None,
            restored,
            hosted_egress: prepared.hosted_egress,
            #[cfg(target_os = "linux")]
            isolate_vmm_netns: self.isolate_vmm_netns,
            #[cfg(target_os = "linux")]
            vmm_netns_launcher: self.vmm_netns_launcher.clone(),
            #[cfg(target_os = "linux")]
            vmm_upgrade_backend: if self.artifacts.is_wirevm_selected() {
                VmmUpgradeBackendKind::Wirevm
            } else {
                VmmUpgradeBackendKind::CloudHypervisor
            },
            suppress_network_worker_exit: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            _lock: prepared.lock,
        })
    }

    pub fn recover(&self, vm_id: Uuid) -> Result<RecoveredVm, RunnerError> {
        let paths = VmPaths::create(&self.state_root, vm_id)?;
        let lock = paths.lock()?;
        let state = PersistedVmState::read(&paths.state_file)?;
        if state.vm_id != vm_id {
            return Err(RunnerError::PersistedIdentityMismatch);
        }
        #[cfg(target_os = "linux")]
        let cw_runtime_disk = state
            .cw_runtime_disk
            .as_ref()
            .map(|disk| self.open_cw_runtime_store()?.revalidate_attachment(disk))
            .transpose()?;
        state.state_disk.revalidate(&paths.state_disk)?;
        if let Some(docker_disk) = &state.docker_disk {
            docker_disk.revalidate(&paths.docker_disk)?;
        }
        if let (Some(generation), Some(root_disk)) = (&state.root_generation, &state.root_disk) {
            root_disk.revalidate(&root_disk_path(&paths, generation)?)?;
        }
        if let Some(identity) = &state.api_socket {
            identity.revalidate(&paths.api_socket)?;
        }
        if let Some(identity) = &state.vsock_socket {
            identity.revalidate(&paths.vsock_socket)?;
        }
        let process = LiveProcess::recover(&state.process)?;
        #[cfg(target_os = "linux")]
        let api = state
            .api_socket
            .as_ref()
            .map(|_| {
                ChApiClient::new(&paths.api_socket)
                    .map(|client| client.with_expected_peer(process.identity().clone()))
            })
            .transpose()?;
        Ok(RecoveredVm {
            paths,
            state,
            process,
            #[cfg(target_os = "linux")]
            api,
            #[cfg(target_os = "linux")]
            cw_runtime_disk,
            _lock: lock,
        })
    }

    /// Terminate the exact process recorded for a VM before best-effort test or
    /// supervisor cleanup. Unlike normal recovery, this path deliberately does
    /// not trust guest-mutable disk contents or require control sockets to
    /// remain present. The host-written state and exact process birth identity
    /// are still mandatory, and the per-VM lock prevents racing a live owner.
    pub async fn terminate_tracked_for_cleanup(
        &self,
        vm_id: Uuid,
    ) -> Result<Option<u64>, RunnerError> {
        let paths = VmPaths::create(&self.state_root, vm_id)?;
        #[cfg(target_os = "linux")]
        let _lock = paths.lock()?;
        // A helper whose runner died stops its VM on its own and releases the
        // inherited lock when it exits. Wait for that; never adopt it.
        #[cfg(target_os = "macos")]
        let _lock = lock_after_previous_helper(&paths).await?;
        let state = match PersistedVmState::read(&paths.state_file) {
            Ok(state) => state,
            Err(error) if error.is_not_found() => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if state.vm_id != vm_id {
            return Err(RunnerError::PersistedIdentityMismatch);
        }
        let generation = state.generation;
        let process = match LiveProcess::recover(&state.process) {
            Ok(process) => process,
            Err(RecoveryError::ReadProcess(error)) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Some(generation));
            }
            Err(RecoveryError::ProcessExited | RecoveryError::IdentityMismatch) => {
                return Ok(Some(generation));
            }
            #[cfg(target_os = "macos")]
            Err(RecoveryError::Unowned) => {
                if LiveProcess::wait_recorded_exit(&state.process, PREVIOUS_HELPER_EXIT_TIMEOUT)
                    .await?
                {
                    return Ok(Some(generation));
                }
                return Err(RunnerError::OrphanedVmm(state.process.pid));
            }
            Err(error) => return Err(error.into()),
        };
        #[cfg(target_os = "linux")]
        terminate_exact_process(&process, None).await?;
        #[cfg(target_os = "macos")]
        terminate_exact_process(&process).await?;
        Ok(Some(generation))
    }
}

/// Owns the just-spawned VMM until every fallible/cancellable startup step has
/// completed. `Drop` cannot wait, but it always sends an exact-child kill; the
/// Tokio process driver reaps a dropped child asynchronously. Synchronous error
/// paths additionally use the bounded cleanup helpers below before returning.
struct StartupOwnership {
    child: Option<VmmChild>,
    process: Option<LiveProcess>,
}

impl StartupOwnership {
    fn new(child: VmmChild) -> Self {
        Self {
            child: Some(child),
            process: None,
        }
    }

    fn child_mut(&mut self) -> &mut VmmChild {
        self.child
            .as_mut()
            .expect("armed startup ownership always contains its child")
    }

    fn admit(&mut self, process: LiveProcess) {
        debug_assert!(self.process.is_none());
        self.process = Some(process);
    }

    fn process(&self) -> &LiveProcess {
        self.process
            .as_ref()
            .expect("admitted startup ownership always contains its process")
    }

    async fn terminate_unadmitted(&mut self, pid: u32) -> Result<(), RunnerError> {
        terminate_unadmitted_child(pid, self.child_mut()).await
    }

    async fn terminate_admitted(&mut self) -> Result<(), RunnerError> {
        let Self { child, process } = self;
        terminate_failed_launch(
            process
                .as_ref()
                .expect("admitted startup ownership always contains its process"),
            child
                .as_mut()
                .expect("armed startup ownership always contains its child"),
        )
        .await
    }

    fn disarm(mut self) -> (VmmChild, LiveProcess) {
        let child = self
            .child
            .take()
            .expect("armed startup ownership always contains its child");
        let process = self
            .process
            .take()
            .expect("admitted startup ownership always contains its process");
        (child, process)
    }
}

impl Drop for StartupOwnership {
    fn drop(&mut self) {
        if let Some(process) = &self.process {
            let _ = process.signal(Signal::KILL);
        }
        if let Some(child) = self.child.as_mut() {
            // Before pidfd admission the unreaped Child pins this exact PID;
            // after admission this is a safe fallback for an exit/signal race.
            let _ = child.start_kill();
        }
    }
}

#[cfg(target_os = "linux")]
struct DirectShareProcess {
    child: tokio::process::Child,
    process: LiveProcess,
    socket: PathBuf,
}

#[cfg(target_os = "linux")]
struct DirectShareStartup {
    processes: Vec<DirectShareProcess>,
}

#[cfg(target_os = "linux")]
impl DirectShareStartup {
    async fn start(
        executable: Option<&Path>,
        shares: &[PreparedDirectShare],
        working_directory: &Path,
    ) -> Result<Self, RunnerError> {
        if shares.is_empty() {
            return Ok(Self {
                processes: Vec::new(),
            });
        }
        let executable = executable.ok_or(RunnerError::VirtiofsdUnavailable)?;
        let mut startup = Self {
            processes: Vec::with_capacity(shares.len()),
        };
        for share in shares {
            share
                .request
                .reopen(&[])
                .map_err(|_| RunnerError::DirectShareChanged)?;
            match start_direct_share(executable, share, working_directory).await {
                Ok(process) => startup.processes.push(process),
                Err(error) => {
                    startup.stop().await?;
                    return Err(error);
                }
            }
        }
        Ok(startup)
    }

    async fn stop(&mut self) -> Result<(), RunnerError> {
        let mut first_error = None;
        for process in &mut self.processes {
            if let Err(error) = stop_direct_share_process(process).await
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        self.processes.clear();
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn disarm(mut self) -> Vec<DirectShareProcess> {
        std::mem::take(&mut self.processes)
    }
}

#[cfg(target_os = "linux")]
impl Drop for DirectShareStartup {
    fn drop(&mut self) {
        for process in &mut self.processes {
            let _ = process.process.signal(Signal::KILL);
            let _ = process.child.start_kill();
        }
    }
}

struct ReservedHostPort {
    binding: HostPortBinding,
    listener: StdTcpListener,
}

fn reserve_host_ports(bindings: &[HostPortBinding]) -> Result<Vec<ReservedHostPort>, RunnerError> {
    validate_canonical_host_port_bindings(bindings).map_err(|_| RunnerError::InvalidRequest)?;
    let mut listeners = Vec::with_capacity(bindings.len());
    for binding in bindings {
        let listener = bind_loopback_listener(binding.host_port)
            .map_err(|_| RunnerError::HostPortUnavailable(binding.host_port))?;
        listener
            .set_nonblocking(true)
            .map_err(|_| RunnerError::HostPortUnavailable(binding.host_port))?;
        listeners.push(ReservedHostPort {
            binding: *binding,
            listener,
        });
    }
    Ok(listeners)
}

/// Sub-span durations inside `prepare_boot` for diagnosing cold-boot and
/// checkpoint-restore preparation latency (#8109).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrepareTimings {
    pub preflight_and_abi: Duration,
    pub admit_restore: Duration,
    pub runtime_disks: Duration,
    pub state_disks: Duration,
    pub seed_and_diag: Duration,
    pub pvh_kernel: Duration,
    pub command_build: Duration,
}

pub struct PreparedVm {
    request: CreateVmRequest,
    paths: VmPaths,
    state_disk: StateDiskIdentity,
    docker_disk: Option<StateDiskIdentity>,
    root_disk: Option<StateDiskIdentity>,
    setup_disk: Option<SetupDiskIdentity>,
    cw_runtime_disk: Option<AdmittedCwRuntimeDisk>,
    image_disk: Option<AdmittedImageDisk>,
    direct_shares: Vec<PreparedDirectShare>,
    token: Zeroizing<String>,
    #[cfg(target_os = "linux")]
    command: CommandSpec,
    #[cfg(target_os = "linux")]
    restore_admit: Option<Duration>,
    prepare_timings: PrepareTimings,
    host_port_listeners: Vec<ReservedHostPort>,
    /// The boot's front door, started before the seed (#3999).
    front_door: Option<front_door::RunningFrontDoor>,
    lock: VmLock,
    /// A standard Pod's hosted egress mode (#5602); `None` for a local VM.
    hosted_egress: Option<codewire_vmm_guest_probe::hosted_control::HostedEgressMode>,
}

impl fmt::Debug for PreparedVm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("PreparedVm");
        debug
            .field("request", &self.request)
            .field("paths", &self.paths)
            .field("state_disk", &self.state_disk)
            .field("docker_disk", &self.docker_disk)
            .field("root_disk", &self.root_disk)
            .field("setup_disk", &self.setup_disk);
        debug.field("cw_runtime_disk", &self.cw_runtime_disk);
        debug.field("image_disk", &self.image_disk);
        debug.field("direct_share_count", &self.direct_shares.len());
        debug.field("token", &"[REDACTED]");
        #[cfg(target_os = "linux")]
        debug.field("command", &self.command);
        debug.finish_non_exhaustive()
    }
}

impl PreparedVm {
    pub fn vm_id(&self) -> Uuid {
        self.request.vm_id
    }

    pub fn generation(&self) -> u64 {
        self.request.generation
    }

    pub fn paths(&self) -> &VmPaths {
        &self.paths
    }

    pub fn prepare_timings(&self) -> PrepareTimings {
        self.prepare_timings
    }

    pub fn state_disk_identity(&self) -> &StateDiskIdentity {
        &self.state_disk
    }

    pub fn docker_disk_identity(&self) -> Option<&StateDiskIdentity> {
        self.docker_disk.as_ref()
    }

    pub fn root_disk_identity(&self) -> Option<&StateDiskIdentity> {
        self.root_disk.as_ref()
    }

    pub fn cw_runtime_disk(&self) -> Option<&AdmittedCwRuntimeDisk> {
        self.cw_runtime_disk.as_ref()
    }

    pub fn cw_runtime_catalog_generation(&self) -> Option<&str> {
        self.cw_runtime_disk
            .as_ref()
            .map(|disk| disk.generation.as_str())
    }

    pub fn auth_token_fingerprint(&self) -> String {
        token_fingerprint(&self.token)
    }
}

pub struct RunningVm {
    request: CreateVmRequest,
    paths: VmPaths,
    state_disk: StateDiskIdentity,
    docker_disk: Option<StateDiskIdentity>,
    root_disk: Option<StateDiskIdentity>,
    setup_disk: Option<SetupDiskIdentity>,
    cw_runtime_disk: Option<AdmittedCwRuntimeDisk>,
    #[cfg(target_os = "linux")]
    direct_shares: Vec<DirectShareProcess>,
    token: Zeroizing<String>,
    child: VmmChild,
    process: LiveProcess,
    #[cfg(target_os = "linux")]
    api: ChApiClient,
    hybrid: HybridVsockTarget,
    network_worker: Option<NetworkWorkerProcess>,
    host_port_listeners: Vec<ReservedHostPort>,
    /// The bindings this generation publishes now: the boot set, then each
    /// applied `set_host_ports`.
    host_ports: Vec<HostPortBinding>,
    /// Optional runner wake hook invoked when a published host port receives
    /// traffic while the VM is suspended (#5529).
    wake_hook: Option<Arc<WakeHook>>,
    /// What the guest reported when this boot resumed from a VM checkpoint.
    restored: Option<RestoreReport>,
    /// A standard Pod's hosted egress mode (#5602), which picks the guest
    /// network's /30 for the worker; `None` for a local VM.
    hosted_egress: Option<codewire_vmm_guest_probe::hosted_control::HostedEgressMode>,
    /// The environment's front door and its pairing socket (#3999), when
    /// the boot binds interception.
    front_door: Option<front_door::RunningFrontDoor>,
    /// When the host first received each guest boot stage (#4242).
    stage_times: GuestStageTimes,
    /// The runner's end of a schema 3 helper's control channel, held for the
    /// VM's life: when it closes, the helper stops its VM (#4654). A VM
    /// checkpoint's capture sends its requests.
    #[cfg(target_os = "macos")]
    control: Option<crate::vz::VzControl>,
    #[cfg(target_os = "linux")]
    isolate_vmm_netns: bool,
    #[cfg(target_os = "linux")]
    vmm_netns_launcher: Option<Arc<vmm_netns_launcher::VmmNetnsLauncherClient>>,
    #[cfg(target_os = "linux")]
    vmm_upgrade_backend: VmmUpgradeBackendKind,
    /// Suppresses `ExitClass::NetworkWorkerFailure` across an in-place CH
    /// v1 -> v2 VMM upgrade cutover while `__native-network-worker` respawns
    /// and reattaches onto CH v2's `vsock.sock:7775` (#8109 Pillar 3).
    suppress_network_worker_exit: Arc<std::sync::atomic::AtomicBool>,
    _lock: VmLock,
}

impl fmt::Debug for RunningVm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("RunningVm");
        debug
            .field("request", &self.request)
            .field("paths", &self.paths)
            .field("state_disk", &self.state_disk)
            .field("docker_disk", &self.docker_disk)
            .field("root_disk", &self.root_disk)
            .field("setup_disk", &self.setup_disk);
        debug.field("cw_runtime_disk", &self.cw_runtime_disk);
        #[cfg(target_os = "linux")]
        debug.field("direct_share_count", &self.direct_shares.len());
        debug
            .field("process", &self.process)
            .field("token", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl RunningVm {
    /// Live VMM process ID, for host-side idle CPU sampling (#5529).
    pub(crate) fn vmm_pid(&self) -> Option<u32> {
        self.child.id()
    }

    /// When the host first received each guest boot stage (#4242).
    pub(crate) fn stage_times(&self) -> &GuestStageTimes {
        &self.stage_times
    }

    pub(crate) fn stage_times_mut(&mut self) -> &mut GuestStageTimes {
        &mut self.stage_times
    }

    pub fn vm_id(&self) -> Uuid {
        self.request.vm_id
    }

    pub(crate) fn set_wake_hook(&mut self, hook: Arc<WakeHook>) {
        self.wake_hook = Some(hook);
    }

    /// Converges this generation's published host ports to `bindings`. New
    /// ports bind all-or-nothing before anything changes; a host port keeps
    /// its guest port until it is withdrawn.
    pub async fn set_host_ports(
        &mut self,
        bindings: &[HostPortBinding],
    ) -> Result<(), RunnerError> {
        validate_canonical_host_port_bindings(bindings).map_err(|_| RunnerError::InvalidRequest)?;
        let published = |port: u16| {
            self.host_ports
                .iter()
                .find(|binding| binding.host_port == port)
        };
        if bindings.iter().any(|binding| {
            published(binding.host_port)
                .is_some_and(|current| current.guest_port != binding.guest_port)
        }) {
            return Err(RunnerError::InvalidRequest);
        }
        let add = bindings
            .iter()
            .filter(|binding| published(binding.host_port).is_none())
            .copied()
            .collect::<Vec<_>>();
        let remove = self
            .host_ports
            .iter()
            .filter(|current| {
                !bindings
                    .iter()
                    .any(|binding| binding.host_port == current.host_port)
            })
            .map(|current| current.host_port)
            .collect::<Vec<_>>();
        if add.is_empty() && remove.is_empty() {
            return Ok(());
        }
        let commands = self
            .network_worker
            .as_ref()
            .and_then(|worker| worker.host_port_commands.clone())
            .ok_or(RunnerError::IngressControl)?;
        let add = reserve_host_ports(&add)?;
        let (reply, outcome) = tokio::sync::oneshot::channel();
        commands
            .send(HostPortCommand { add, remove, reply })
            .await
            .map_err(|_| RunnerError::IngressControl)?;
        outcome.await.map_err(|_| RunnerError::IngressControl)??;
        self.host_ports = bindings.to_vec();
        Ok(())
    }

    pub fn generation(&self) -> u64 {
        self.request.generation
    }

    pub fn paths(&self) -> &VmPaths {
        &self.paths
    }

    pub fn process_identity(&self) -> &crate::host::process::ProcessIdentity {
        self.process.identity()
    }

    pub fn state_disk_identity(&self) -> &StateDiskIdentity {
        &self.state_disk
    }

    pub fn docker_disk_identity(&self) -> Option<&StateDiskIdentity> {
        self.docker_disk.as_ref()
    }

    pub fn root_disk_identity(&self) -> Option<&StateDiskIdentity> {
        self.root_disk.as_ref()
    }

    pub fn cw_runtime_disk(&self) -> Option<&AdmittedCwRuntimeDisk> {
        self.cw_runtime_disk.as_ref()
    }

    pub fn cw_runtime_catalog_generation(&self) -> Option<&str> {
        self.cw_runtime_disk
            .as_ref()
            .map(|disk| disk.generation.as_str())
    }

    #[cfg(target_os = "linux")]
    pub fn api(&self) -> &ChApiClient {
        &self.api
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn hybrid_target(&self) -> &HybridVsockTarget {
        &self.hybrid
    }

    pub fn auth_token_fingerprint(&self) -> String {
        token_fingerprint(&self.token)
    }

    pub async fn daemon_client(&self) -> Result<SessionClient, RunnerError> {
        self.hybrid
            .connect_daemon(self.token.as_str())
            .await
            .map_err(RunnerError::from)
    }

    pub async fn connect_daemon_with_token(
        &self,
        token: &str,
    ) -> Result<SessionClient, RunnerError> {
        self.hybrid
            .connect_daemon(token)
            .await
            .map_err(RunnerError::from)
    }

    /// The socket this generation's credential broker pairs with the front
    /// door through, when the environment has one.
    pub(crate) fn front_door_socket(&self) -> Option<&Path> {
        self.front_door
            .as_ref()
            .map(front_door::RunningFrontDoor::socket)
    }

    pub(crate) fn daemon_access_parts(&self) -> (&Path, u32, &str) {
        (
            &self.hybrid.socket,
            self.hybrid.guest_port,
            self.token.as_str(),
        )
    }

    /// A wait-only duplicate of this exact owned process birth, used by the
    /// private runner bootstrap access cell without taking lifecycle locks.
    pub(crate) fn duplicate_liveness_descriptor(&self) -> Result<OwnedFd, RunnerError> {
        self.process
            .duplicate_wait_descriptor()
            .map_err(RunnerError::from)
    }

    pub(crate) fn progress_access_parts(&self) -> (&HybridVsockTarget, &str) {
        (&self.hybrid, self.token.as_str())
    }

    /// Clear any pending hosted `cw-runtime` move record once the guest has
    /// booted and rebuilt `/state/codewire/cw-runtime` on the new catalog.
    pub fn confirm_cw_runtime_moved(&self) -> Result<(), RunnerError> {
        clear_persisted_cw_runtime_moved_from(
            &self.paths.state_file,
            self.request.vm_id,
            self.request.generation,
        )
    }

    /// Wait for an authenticated, allowlisted terminal guest boot stage. The
    /// generation token and progress transport remain private to the runner
    /// and are never exposed to diagnostics.
    pub async fn authenticated_guest_terminal_stage(
        &self,
        timeout: Duration,
    ) -> Result<GuestBootStage, RunnerError> {
        if timeout.is_zero() {
            return Err(RunnerError::NetworkWorkerStartTimeout);
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match wait_for_network_progress_attempt(
                &self.hybrid,
                self.token.as_str(),
                self.request.vm_id,
                self.request.generation,
                deadline,
                NetworkProgressGoal::Terminal,
                None,
            )
            .await
            {
                Ok(stage) => return Ok(stage),
                Err(NetworkProgressAttemptError::Retry)
                    if tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(NETWORK_WORKER_RETRY_DELAY).await;
                }
                Err(NetworkProgressAttemptError::Retry | NetworkProgressAttemptError::Timeout) => {
                    return Err(RunnerError::NetworkWorkerStartTimeout);
                }
                Err(NetworkProgressAttemptError::Rejected) => {
                    return Err(RunnerError::NetworkWorkerBootstrap);
                }
            }
        }
    }

    /// Attach the isolated host network worker and its separate policy broker
    /// for this boot. Neither process receives the guest daemon token.
    pub async fn start_network_worker(
        &mut self,
        executable: &Path,
        timeout: Duration,
    ) -> Result<(), RunnerError> {
        self.start_network_worker_with_mode(executable, timeout, NetworkWorkerMode::Product, None)
            .await
    }

    /// Attach the product network stack and, when configured, resolve Mesh
    /// owner credentials only inside the isolated enrollment child.
    pub async fn start_network_worker_with_mesh_credentials(
        &mut self,
        executable: &Path,
        timeout: Duration,
        mesh_data_dir: &Path,
        platform_config_dir: &Path,
    ) -> Result<(), RunnerError> {
        self.start_network_worker_with_mode(
            executable,
            timeout,
            NetworkWorkerMode::Product,
            Some((mesh_data_dir, platform_config_dir)),
        )
        .await
    }

    /// Preserve the socket-free injected broker used only by the checked-in
    /// qualified-host verification binary.
    #[doc(hidden)]
    pub async fn start_network_worker_with_injected_broker_for_verification(
        &mut self,
        executable: &Path,
        timeout: Duration,
    ) -> Result<(), RunnerError> {
        self.start_network_worker_with_mode(
            executable,
            timeout,
            NetworkWorkerMode::InjectedVerification,
            None,
        )
        .await
    }

    async fn start_network_worker_with_mode(
        &mut self,
        executable: &Path,
        timeout: Duration,
        mode: NetworkWorkerMode,
        mesh_credential_roots: Option<(&Path, &Path)>,
    ) -> Result<(), RunnerError> {
        if self.network_worker.is_some()
            || timeout.is_zero()
            || !executable.is_absolute()
            || std::fs::canonicalize(executable).ok().as_deref() != Some(executable)
            || !std::fs::metadata(executable).is_ok_and(|metadata| metadata.is_file())
            || (mode == NetworkWorkerMode::InjectedVerification && self.request.mesh.is_some())
            || (self.request.mesh.is_some()
                && !mesh_credential_roots
                    .is_some_and(|(mesh, platform)| mesh.is_absolute() && platform.is_absolute()))
        {
            return Err(RunnerError::InvalidNetworkWorker);
        }
        let readiness_deadline = tokio::time::Instant::now() + timeout;
        self.wait_for_network_guest_readiness(readiness_deadline)
            .await?;
        // Guest readiness and host-stack attachment are distinct bounded
        // phases. Product attachment budgets one capped phase for the broker
        // and one for the worker; the fixture has only the worker. A slow boot
        // must not consume either, while a long setup window cannot make host
        // attachment unbounded.
        let deadline = tokio::time::Instant::now() + network_stack_attach_timeout(timeout, mode);
        let mut handshake_attempts = 0_usize;
        let mut last_handshake_failure = None;
        loop {
            if let Some(status) = self.child.try_wait().map_err(|_| RunnerError::Wait)? {
                return Err(vmm_start_exit(
                    status,
                    last_handshake_failure.map_or(
                        RunnerError::ExitedDuringStart,
                        RunnerError::NetworkWorkerStartup,
                    ),
                ));
            }
            let key = NetworkKey::derive(
                self.token.as_str(),
                self.request.vm_id,
                self.request.generation,
            )
            .map_err(|_| RunnerError::InvalidNetworkWorker)?;
            let launch = NetworkStackLaunch {
                executable,
                working_directory: &self.paths.vm_dir,
                hybrid: &self.hybrid,
                vm_id: self.request.vm_id,
                generation: self.request.generation,
                deadline,
                mesh: self.request.mesh.as_ref(),
                mesh_credential_roots,
                policy: &self.request.network_policy,
                udp_peers: &self.request.udp_peers,
                // Empty, the default, binds nothing (#3999).
                intercepts: self.request.intercepts.clone(),
                hosted_broker_network: self.hosted_egress
                    == Some(codewire_vmm_guest_probe::hosted_control::HostedEgressMode::Broker),
            };
            match spawn_network_stack_processes(&launch, key, mode).await {
                Ok(worker) => {
                    self.finish_attached_network_worker(
                        worker,
                        executable,
                        deadline,
                        mesh_credential_roots,
                        mode,
                    )
                    .await?;
                    return Ok(());
                }
                Err(RunnerError::NetworkWorkerStartup(
                    failure @ (NetworkWorkerStartupFailure::HelloWriteIo
                    | NetworkWorkerStartupFailure::HelloWriteTimeout
                    | NetworkWorkerStartupFailure::AcknowledgementReadIo
                    | NetworkWorkerStartupFailure::AcknowledgementReadTimeout),
                )) => {
                    handshake_attempts += 1;
                    last_handshake_failure = Some(failure);
                    if handshake_attempts >= NETWORK_WORKER_HANDSHAKE_ATTEMPT_LIMIT {
                        return Err(RunnerError::NetworkWorkerStartup(failure));
                    }
                    if tokio::time::Instant::now() >= deadline {
                        return Err(RunnerError::NetworkWorkerStartTimeout);
                    }
                    tokio::time::sleep(NETWORK_WORKER_RETRY_DELAY).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn wait_for_network_guest_readiness(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<(), RunnerError> {
        loop {
            if let Some(status) = self.child.try_wait().map_err(|_| RunnerError::Wait)? {
                return Err(vmm_start_exit(status, RunnerError::ExitedDuringStart));
            }
            match wait_for_network_progress_attempt(
                &self.hybrid,
                self.token.as_str(),
                self.request.vm_id,
                self.request.generation,
                deadline,
                NetworkProgressGoal::NetworkReady,
                Some(&mut self.stage_times),
            )
            .await
            {
                Ok(stage) if !stage.is_failure() => {
                    self.stage_times.mark_guest_ready();
                    return Ok(());
                }
                Ok(stage) => return Err(guest_readiness_failure(stage)),
                Err(NetworkProgressAttemptError::Retry)
                    if tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(NETWORK_WORKER_RETRY_DELAY).await;
                }
                Err(NetworkProgressAttemptError::Retry | NetworkProgressAttemptError::Timeout) => {
                    return Err(RunnerError::NetworkWorkerStartTimeout);
                }
                Err(NetworkProgressAttemptError::Rejected) => {
                    return Err(RunnerError::NetworkWorkerBootstrap);
                }
            }
        }
    }

    pub fn network_worker_process_identity(
        &self,
    ) -> Option<&crate::host::process::ProcessIdentity> {
        self.network_worker
            .as_ref()
            .map(|worker| worker.process.identity())
    }

    pub fn egress_broker_process_identity(&self) -> Option<&crate::host::process::ProcessIdentity> {
        self.network_worker
            .as_ref()
            .and_then(|worker| worker.broker.as_ref())
            .map(|broker| broker.process.identity())
    }

    pub fn mesh_transport_process_identity(
        &self,
    ) -> Option<&crate::host::process::ProcessIdentity> {
        self.network_worker
            .as_ref()
            .and_then(|worker| worker.mesh_transport.as_ref())
            .map(|mesh| mesh.process.identity())
    }

    /// Signal the exact runner-owned broker birth for checked-in qualified-host
    /// verification. The confined broker is deliberately non-dumpable, so a
    /// verifier must not try to reacquire it through `/proc`.
    #[doc(hidden)]
    pub fn force_kill_egress_broker_for_verification(&self) -> Result<(), RunnerError> {
        let broker = self
            .network_worker
            .as_ref()
            .and_then(|worker| worker.broker.as_ref())
            .ok_or(RunnerError::InvalidNetworkWorker)?;
        broker.process.signal(Signal::KILL)?;
        Ok(())
    }

    /// Signal the exact runner-owned Mesh transport birth for checked-in
    /// qualified-host lifecycle verification.
    #[doc(hidden)]
    pub fn force_kill_mesh_transport_for_verification(&self) -> Result<(), RunnerError> {
        let mesh = self
            .network_worker
            .as_ref()
            .and_then(|worker| worker.mesh_transport.as_ref())
            .ok_or(RunnerError::InvalidNetworkWorker)?;
        mesh.process.signal(Signal::KILL)?;
        Ok(())
    }

    /// Unlink one-boot setup inputs after Cloud Hypervisor and the ready guest
    /// daemon both hold their admitted device handles. The token remains only
    /// in runner/guest memory and cannot be recovered from persistent state;
    /// a setup pack contains no credential material.
    pub fn discard_one_boot_inputs(&self) -> Result<(), RunnerError> {
        discard_one_boot_inputs(&self.paths, self.setup_disk.as_ref(), self.request.setup)
    }

    pub fn try_exit(&mut self) -> Result<ExitClass, RunnerError> {
        let vmm = match self.child.try_wait() {
            Ok(Some(status)) if status.success() => Ok(ExitClass::GuestShutdown),
            Ok(Some(status)) => Ok(ExitClass::VmmFailure(status.into())),
            Ok(None) => Ok(ExitClass::StillRunning),
            Err(_) => Err(RunnerError::Wait),
        }?;
        if vmm != ExitClass::StillRunning {
            return Ok(vmm);
        }
        #[cfg(target_os = "linux")]
        for share in &mut self.direct_shares {
            match share.child.try_wait() {
                Ok(Some(status)) => return Ok(ExitClass::DirectShareFailure(status.into())),
                Ok(None) => {}
                Err(_) => return Err(RunnerError::VirtiofsdWait),
            }
        }
        if self
            .suppress_network_worker_exit
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(ExitClass::StillRunning);
        }
        let Some(worker) = self.network_worker.as_mut() else {
            return Ok(ExitClass::StillRunning);
        };
        match worker.child.try_wait() {
            Ok(Some(status)) => return Ok(ExitClass::NetworkWorkerFailure(status.into())),
            Ok(None) => {}
            Err(_) => return Err(RunnerError::NetworkWorkerWait),
        }
        if let Some(broker) = worker.broker.as_mut() {
            match broker.child.try_wait() {
                Ok(Some(status)) => {
                    return Ok(ExitClass::EgressBrokerFailure(status.into()));
                }
                Ok(None) => {}
                Err(_) => return Err(RunnerError::EgressBrokerWait),
            }
        }
        if let Some(mesh) = worker.mesh_transport.as_mut() {
            match mesh.child.try_wait() {
                Ok(Some(status)) => {
                    return Ok(ExitClass::MeshTransportFailure(status.into()));
                }
                Ok(None) => {}
                Err(_) => return Err(RunnerError::MeshProcessWait),
            }
            if take_mesh_ingress_receiver_exit(&mut mesh.ingress_receiver) {
                return Ok(ExitClass::MeshIngressReceiverFailure);
            }
        }
        if take_ingress_forwarder_failure(&mut worker.ingress_forwarder) {
            return Ok(ExitClass::IngressForwarderFailure);
        }
        Ok(ExitClass::StillRunning)
    }

    /// Event-driven, cancel-safe wait until Cloud Hypervisor or any supervised
    /// helper process (`network_worker`, `egress-broker`, `mesh-transport`)
    /// exits, avoiding periodic polling loops across hundreds of idle VMs.
    pub async fn wait_exit(&mut self) -> Result<ExitClass, RunnerError> {
        let initial = self.try_exit()?;
        if initial != ExitClass::StillRunning {
            return Ok(initial);
        }
        let child = &mut self.child;
        let network_worker = &mut self.network_worker;
        let suppress_network_worker_exit = self
            .suppress_network_worker_exit
            .load(std::sync::atomic::Ordering::Acquire);
        tokio::select! {
            res = child.wait() => match res {
                Ok(status) if status.success() => Ok(ExitClass::GuestShutdown),
                Ok(status) => Ok(ExitClass::VmmFailure(status.into())),
                Err(_) => Err(RunnerError::Wait),
            },
            res = async {
                if suppress_network_worker_exit {
                    return std::future::pending::<Result<ExitClass, RunnerError>>().await;
                }
                let Some(worker) = network_worker.as_mut() else {
                    return std::future::pending::<Result<ExitClass, RunnerError>>().await;
                };
                let worker_child = &mut worker.child;
                let broker = &mut worker.broker;
                let mesh = &mut worker.mesh_transport;
                tokio::select! {
                    res = worker_child.wait() => match res {
                        Ok(status) => Ok(ExitClass::NetworkWorkerFailure(status.into())),
                        Err(_) => Err(RunnerError::NetworkWorkerWait),
                    },
                    res = async {
                        match broker.as_mut() {
                            Some(b) => b.child.wait().await,
                            None => std::future::pending().await,
                        }
                    } => match res {
                        Ok(status) => Ok(ExitClass::EgressBrokerFailure(status.into())),
                        Err(_) => Err(RunnerError::EgressBrokerWait),
                    },
                    res = async {
                        match mesh.as_mut() {
                            Some(m) => m.child.wait().await,
                            None => std::future::pending().await,
                        }
                    } => match res {
                        Ok(status) => Ok(ExitClass::MeshTransportFailure(status.into())),
                        Err(_) => Err(RunnerError::MeshProcessWait),
                    },
                }
            } => res,
        }
    }

    pub fn mesh_ingress_publisher(&self) -> Option<MeshIngressPublisher> {
        self.network_worker
            .as_ref()
            .and_then(|worker| worker.mesh_ingress_publisher.clone())
    }

    pub async fn observe_exit(&mut self) -> Result<ExitClass, RunnerError> {
        let preliminary = self.try_exit()?;
        let observed = prioritize_exited_vmm(&self.process, &mut self.child, preliminary).await?;
        if matches!(
            observed,
            ExitClass::GuestShutdown | ExitClass::VmmFailure(_)
        ) {
            self.stop_network_worker().await?;
            self.stop_direct_shares().await?;
        }
        Ok(observed)
    }

    pub async fn wait_for_exit(&mut self, timeout: Duration) -> Result<ExitClass, RunnerError> {
        let exit = match tokio::time::timeout(timeout, self.child.wait()).await {
            Ok(Ok(status)) if status.success() => Ok(ExitClass::GuestShutdown),
            Ok(Ok(status)) => Ok(ExitClass::VmmFailure(status.into())),
            Ok(Err(_)) => Err(RunnerError::Wait),
            Err(_) => self.try_exit(),
        }?;
        if exit != ExitClass::StillRunning {
            self.stop_network_worker().await?;
            self.stop_direct_shares().await?;
        }
        Ok(exit)
    }

    pub async fn stop(&mut self) -> Result<ExitClass, RunnerError> {
        self.stop_with(false).await
    }

    /// Stop for a VM checkpoint restore, which discards the guest's state:
    /// no graceful guest poweroff, straight to the VMM's own shutdown. The
    /// disks are released when the VMM exits, and the network worker and
    /// direct shares stop as in [`Self::stop`] (#3046).
    pub async fn stop_discarding_guest_state(&mut self) -> Result<ExitClass, RunnerError> {
        self.stop_with(true).await
    }

    async fn stop_with(&mut self, discard_guest_state: bool) -> Result<ExitClass, RunnerError> {
        let vmm = self.stop_vmm(discard_guest_state).await;
        let network_worker = self.network_worker.take();
        let front_door = self.front_door.take();
        #[cfg(target_os = "linux")]
        let direct_shares = std::mem::take(&mut self.direct_shares);
        let (worker, front_door, shares) = tokio::join!(
            stop_taken_network_worker(network_worker),
            Self::stop_front_door(front_door),
            async {
                #[cfg(target_os = "linux")]
                {
                    stop_taken_direct_shares(direct_shares).await
                }
                #[cfg(target_os = "macos")]
                {
                    Ok::<(), RunnerError>(())
                }
            }
        );
        vmm.and_then(|exit| worker.and(front_door).and(shares).map(|()| exit))
    }

    async fn stop_vmm(&mut self, discard_guest_state: bool) -> Result<ExitClass, RunnerError> {
        // Credential access is already revoked. The fixed private lifecycle
        // RPC must not need a workload projection to reach trusted guest init.
        // A successful poweroff can close gRPC before the ACK: always observe
        // the exact VMM exit before escalating, even after dispatch ambiguity.
        let process = &self.process;
        if !discard_guest_state
            && observe_guest_poweroff(
                self.request_guest_poweroff(),
                |remaining| async move { process.wait_exited(remaining).await.map_err(Into::into) },
                GUEST_POWEROFF_TIMEOUT,
                GUEST_POWEROFF_DISPATCH_TIMEOUT,
            )
            .await?
        {
            return self.wait_reaped().await;
        }
        // A restore's stop ends the VMM at once; the disks close as it exits.
        #[cfg(target_os = "linux")]
        let _ = if discard_guest_state {
            self.api.shutdown_vmm().await
        } else {
            self.api.shutdown().await
        };
        let wait = checkpoint::vmm_exit_wait(discard_guest_state);
        if self.process.wait_exited(wait).await? {
            return self.wait_reaped().await;
        }
        if signal_or_observe_exit(&self.process, Signal::TERM)?
            || self.process.wait_exited(SIGNAL_STOP_TIMEOUT).await?
        {
            return self.wait_reaped().await;
        }
        kill_and_reap(&self.process, &mut self.child).await
    }

    async fn stop_network_worker(&mut self) -> Result<(), RunnerError> {
        stop_taken_network_worker(self.network_worker.take()).await
    }

    /// Direct shares (virtiofsd) are Linux-only; Darwin never starts one.
    #[cfg(target_os = "macos")]
    async fn stop_direct_shares(&mut self) -> Result<(), RunnerError> {
        Ok(())
    }

    #[cfg(target_os = "linux")]
    async fn stop_direct_shares(&mut self) -> Result<(), RunnerError> {
        stop_taken_direct_shares(std::mem::take(&mut self.direct_shares)).await
    }

    async fn request_guest_poweroff(&self) -> Result<(), RunnerError> {
        self.daemon_client()
            .await?
            .poweroff_guest()
            .await
            .map_err(|_| RunnerError::GuestPoweroff)
    }

    pub async fn force_kill_for_test(&mut self) -> Result<ExitClass, RunnerError> {
        let exit = kill_and_reap(&self.process, &mut self.child).await;
        let worker = self.stop_network_worker().await;
        let shares = self.stop_direct_shares().await;
        match (exit, worker, shares) {
            (Ok(exit), Ok(()), Ok(())) => Ok(exit),
            (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => Err(error),
        }
    }

    async fn wait_reaped(&mut self) -> Result<ExitClass, RunnerError> {
        wait_reaped_child(&mut self.child).await
    }
}

fn network_stack_attach_timeout(requested: Duration, mode: NetworkWorkerMode) -> Duration {
    let phase = std::cmp::min(requested, NETWORK_WORKER_ATTACH_TIMEOUT);
    match mode {
        NetworkWorkerMode::Product => phase.saturating_mul(2),
        NetworkWorkerMode::InjectedVerification => phase,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NetworkWorkerMode {
    Product,
    InjectedVerification,
}

struct EgressBrokerProcess {
    child: tokio::process::Child,
    process: LiveProcess,
    /// The runner's host-address monitor and control channel for this broker
    /// (#2614, #2537).
    host_addresses: Option<HostAddressTask>,
    /// Policy replacements and refusal flushes for the control channel (#2537).
    policy_control: Option<tokio::sync::mpsc::Sender<crate::broker_control::RunnerControlRequest>>,
    /// The broker's refusals for this run (#5058).
    refusals: Option<Arc<crate::broker_control::RunnerRefusalLog>>,
    /// The front door's end of the hand-off socket (#3999), present only when
    /// the broker was started with interception bindings. Whatever starts the
    /// environment's front door takes it with [`Self::take_front_door_handoff`].
    front_door_handoff: Option<std::os::fd::OwnedFd>,
}

/// Ends the host-address monitor with its broker.
struct HostAddressTask(tokio::task::JoinHandle<()>);

impl Drop for HostAddressTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct EgressBrokerLaunch {
    process: EgressBrokerProcess,
    endpoints: Vec<StdUnixStream>,
}

struct MeshTransportProcess {
    child: tokio::process::Child,
    process: LiveProcess,
    ingress_receiver: Option<JoinHandle<Result<(), MeshTransportError>>>,
}

struct MeshProcessStartup {
    child: Option<tokio::process::Child>,
    process: Option<LiveProcess>,
}

impl MeshProcessStartup {
    fn new(child: tokio::process::Child) -> Self {
        Self {
            child: Some(child),
            process: None,
        }
    }

    fn child_mut(&mut self) -> &mut tokio::process::Child {
        self.child
            .as_mut()
            .expect("armed Mesh startup owns its child")
    }

    fn admit(&mut self, process: LiveProcess) {
        self.process = Some(process);
    }

    fn disarm(mut self) -> (tokio::process::Child, LiveProcess) {
        let child = self
            .child
            .take()
            .expect("admitted Mesh startup owns its child");
        let process = self
            .process
            .take()
            .expect("admitted Mesh startup owns its process identity");
        (child, process)
    }
}

impl Drop for MeshProcessStartup {
    fn drop(&mut self) {
        if let Some(process) = &self.process {
            let _ = process.signal(Signal::KILL);
        }
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
    }
}

struct PreparedMeshTransport {
    startup: MeshProcessStartup,
    control: tokio::net::UnixStream,
    submission_key: Zeroizing<[u8; MESH_INGRESS_CONTROL_KEY_LEN]>,
}

struct PreparedMeshEnrollment {
    startup: MeshProcessStartup,
    control: tokio::net::UnixStream,
}

struct NetworkStackLaunch<'a> {
    executable: &'a Path,
    working_directory: &'a Path,
    hybrid: &'a HybridVsockTarget,
    vm_id: Uuid,
    generation: u64,
    deadline: tokio::time::Instant,
    mesh: Option<&'a MeshAttachment>,
    mesh_credential_roots: Option<(&'a Path, &'a Path)>,
    /// The policy the egress broker enforces and the worker binds.
    policy: &'a CompiledPolicy,
    /// Optional literal `IPv4:port` tailnet UDP peers bridged on Pod `:31000` (#6637).
    udp_peers: &'a [std::net::SocketAddrV4],
    /// Interception bindings (#3999); empty means off. With any, the broker
    /// gets a hand-off socket to the front door and these bindings before it
    /// is ready.
    intercepts: codewire_egress_policy::intercept::InterceptSet,
    /// A broker-mode standard guest's network takes the next /30 (#5602).
    hosted_broker_network: bool,
}

struct NetworkWorkerProcess {
    child: tokio::process::Child,
    process: LiveProcess,
    broker: Option<EgressBrokerProcess>,
    ingress_control: Option<tokio::net::UnixStream>,
    mesh_ingress_key: Option<Zeroizing<[u8; MESH_INGRESS_CONTROL_KEY_LEN]>>,
    mesh_ingress_publisher: Option<MeshIngressPublisher>,
    ingress_forwarder: Option<JoinHandle<Result<(), RunnerError>>>,
    host_port_commands: Option<tokio::sync::mpsc::Sender<HostPortCommand>>,
    mesh_transport: Option<MeshTransportProcess>,
    udp_bridge: Option<udp_bridge::HostUdpBridge>,
    egress_status: egress_status::EgressStatusCell,
    executable: PathBuf,
    mode: NetworkWorkerMode,
    mesh_credential_roots: Option<(PathBuf, PathBuf)>,
}

/// Publishes `add` and withdraws `remove` (host ports) on the running
/// forwarder. The reply comes after withdrawn listeners are closed.
struct HostPortCommand {
    add: Vec<ReservedHostPort>,
    remove: Vec<u16>,
    reply: tokio::sync::oneshot::Sender<Result<(), RunnerError>>,
}

fn take_ingress_forwarder_failure(
    forwarder: &mut Option<JoinHandle<Result<(), RunnerError>>>,
) -> bool {
    let outcome = {
        let Some(forwarder) = forwarder.as_mut() else {
            return false;
        };
        if !forwarder.is_finished() {
            return false;
        }
        (&mut *forwarder).now_or_never()
    };
    let Some(outcome) = outcome else {
        return false;
    };
    let _ = forwarder.take();
    !matches!(outcome, Ok(Ok(())))
}

struct NetworkWorkerStartup {
    child: Option<tokio::process::Child>,
    process: Option<LiveProcess>,
}

impl NetworkWorkerStartup {
    fn new(child: tokio::process::Child) -> Self {
        Self {
            child: Some(child),
            process: None,
        }
    }

    fn child_mut(&mut self) -> &mut tokio::process::Child {
        self.child
            .as_mut()
            .expect("armed network worker startup owns its child")
    }

    fn admit(&mut self, process: LiveProcess) {
        self.process = Some(process);
    }

    fn disarm(
        mut self,
        ingress_control: Option<tokio::net::UnixStream>,
        mesh_ingress_key: Option<Zeroizing<[u8; MESH_INGRESS_CONTROL_KEY_LEN]>>,
        udp_bridge: Option<udp_bridge::HostUdpBridge>,
    ) -> NetworkWorkerProcess {
        NetworkWorkerProcess {
            child: self
                .child
                .take()
                .expect("admitted network worker owns its child"),
            process: self
                .process
                .take()
                .expect("admitted network worker owns its process identity"),
            broker: None,
            ingress_control,
            mesh_ingress_key,
            mesh_ingress_publisher: None,
            ingress_forwarder: None,
            egress_status: Default::default(),
            host_port_commands: None,
            mesh_transport: None,
            udp_bridge,
            executable: PathBuf::new(),
            mode: NetworkWorkerMode::Product,
            mesh_credential_roots: None,
        }
    }
}

impl Drop for NetworkWorkerStartup {
    fn drop(&mut self) {
        if let Some(process) = &self.process {
            let _ = process.signal(Signal::KILL);
        }
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
    }
}

struct EgressBrokerStartup {
    child: Option<tokio::process::Child>,
    process: Option<LiveProcess>,
}

impl EgressBrokerStartup {
    fn new(child: tokio::process::Child) -> Self {
        Self {
            child: Some(child),
            process: None,
        }
    }

    fn child_mut(&mut self) -> &mut tokio::process::Child {
        self.child
            .as_mut()
            .expect("armed egress broker startup owns its child")
    }

    fn admit(&mut self, process: LiveProcess) {
        self.process = Some(process);
    }

    fn disarm(mut self) -> EgressBrokerProcess {
        EgressBrokerProcess {
            child: self
                .child
                .take()
                .expect("admitted egress broker owns its child"),
            process: self
                .process
                .take()
                .expect("admitted egress broker owns its process identity"),
            host_addresses: None,
            front_door_handoff: None,
            policy_control: None,
            refusals: None,
        }
    }
}

impl Drop for EgressBrokerStartup {
    fn drop(&mut self) {
        if let Some(process) = &self.process {
            let _ = process.signal(Signal::KILL);
        }
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
    }
}

async fn reap_failed_network_worker_startup(
    startup: &mut NetworkWorkerStartup,
) -> Result<(), RunnerError> {
    if startup
        .child_mut()
        .try_wait()
        .map_err(|_| RunnerError::NetworkWorkerWait)?
        .is_some()
    {
        return Ok(());
    }
    let _ = startup.child_mut().start_kill();
    tokio::time::timeout(SIGNAL_STOP_TIMEOUT, startup.child_mut().wait())
        .await
        .map_err(|_| RunnerError::NetworkWorkerKillTimeout)?
        .map_err(|_| RunnerError::NetworkWorkerWait)?;
    Ok(())
}

async fn reap_failed_egress_broker_startup(
    startup: &mut EgressBrokerStartup,
) -> Result<(), RunnerError> {
    if startup
        .child_mut()
        .try_wait()
        .map_err(|_| RunnerError::EgressBrokerWait)?
        .is_some()
    {
        return Ok(());
    }
    let _ = startup.child_mut().start_kill();
    tokio::time::timeout(SIGNAL_STOP_TIMEOUT, startup.child_mut().wait())
        .await
        .map_err(|_| RunnerError::EgressBrokerKillTimeout)?
        .map_err(|_| RunnerError::EgressBrokerWait)?;
    Ok(())
}

async fn stop_taken_network_worker(
    worker: Option<NetworkWorkerProcess>,
) -> Result<(), RunnerError> {
    let Some(mut worker) = worker else {
        return Ok(());
    };
    let mut broker = worker.broker.take();
    let (worker_result, broker_result) =
        tokio::join!(stop_network_worker_process(&mut worker), async {
            match broker.as_mut() {
                Some(broker) => stop_egress_broker_process(broker).await,
                None => Ok(()),
            }
        });
    match (worker_result, broker_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

#[cfg(target_os = "linux")]
async fn stop_taken_direct_shares(mut shares: Vec<DirectShareProcess>) -> Result<(), RunnerError> {
    let mut first_error = None;
    for share in &mut shares {
        if let Err(error) = stop_direct_share_process(share).await
            && first_error.is_none()
        {
            first_error = Some(error);
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

async fn stop_network_worker_process(worker: &mut NetworkWorkerProcess) -> Result<(), RunnerError> {
    let mesh_result = match worker.mesh_transport.as_mut() {
        Some(mesh) => stop_mesh_transport_process(mesh).await,
        None => Ok(()),
    };
    worker.mesh_transport = None;
    let worker_result = stop_network_worker_process_inner(worker).await;
    match (mesh_result, worker_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

async fn stop_network_worker_process_inner(
    worker: &mut NetworkWorkerProcess,
) -> Result<(), RunnerError> {
    drop(worker.mesh_ingress_publisher.take());
    drop(worker.host_port_commands.take());
    if let Some(forwarder) = worker.ingress_forwarder.take() {
        forwarder.abort();
        let _ = forwarder.await;
    }
    drop(worker.ingress_control.take());
    drop(worker.mesh_ingress_key.take());
    drop(worker.udp_bridge.take());
    if worker
        .child
        .try_wait()
        .map_err(|_| RunnerError::NetworkWorkerWait)?
        .is_some()
    {
        return Ok(());
    }
    if !signal_or_observe_exit(&worker.process, Signal::TERM)?
        && !worker.process.wait_exited(SIGNAL_STOP_TIMEOUT).await?
        && !signal_or_observe_exit(&worker.process, Signal::KILL)?
        && !worker.process.wait_exited(SIGNAL_STOP_TIMEOUT).await?
    {
        return Err(RunnerError::NetworkWorkerKillTimeout);
    }
    worker
        .child
        .wait()
        .await
        .map_err(|_| RunnerError::NetworkWorkerWait)?;
    Ok(())
}

async fn stop_mesh_transport_process(mesh: &mut MeshTransportProcess) -> Result<(), RunnerError> {
    if let Some(receiver) = mesh.ingress_receiver.take() {
        receiver.abort();
        let _ = receiver.await;
    }
    if mesh
        .child
        .try_wait()
        .map_err(|_| RunnerError::MeshProcessWait)?
        .is_some()
    {
        return Ok(());
    }
    if !signal_or_observe_exit(&mesh.process, Signal::TERM)?
        && !mesh.process.wait_exited(SIGNAL_STOP_TIMEOUT).await?
        && !signal_or_observe_exit(&mesh.process, Signal::KILL)?
        && !mesh.process.wait_exited(SIGNAL_STOP_TIMEOUT).await?
    {
        return Err(RunnerError::MeshProcessKillTimeout);
    }
    mesh.child
        .wait()
        .await
        .map_err(|_| RunnerError::MeshProcessWait)?;
    Ok(())
}

async fn stop_egress_broker_process(broker: &mut EgressBrokerProcess) -> Result<(), RunnerError> {
    broker.host_addresses.take();
    if broker
        .child
        .try_wait()
        .map_err(|_| RunnerError::EgressBrokerWait)?
        .is_some()
    {
        return Ok(());
    }
    if !signal_or_observe_exit(&broker.process, Signal::TERM)?
        && !broker.process.wait_exited(SIGNAL_STOP_TIMEOUT).await?
        && !signal_or_observe_exit(&broker.process, Signal::KILL)?
        && !broker.process.wait_exited(SIGNAL_STOP_TIMEOUT).await?
    {
        return Err(RunnerError::EgressBrokerKillTimeout);
    }
    broker
        .child
        .wait()
        .await
        .map_err(|_| RunnerError::EgressBrokerWait)?;
    Ok(())
}

struct AcceptedHostPort {
    binding: HostPortBinding,
    stream: tokio::net::TcpStream,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostPortDependency {
    Vmm,
    NetworkWorker,
    EgressBroker,
}

fn start_ingress_forwarder(
    vmm: &LiveProcess,
    worker: &mut NetworkWorkerProcess,
    forwarder: Arc<HostPortForwarder>,
    listeners: Vec<ReservedHostPort>,
    mesh_ports: Option<&[u16]>,
    vm_id: Uuid,
    generation: u64,
) -> Result<(), RunnerError> {
    // Always started, even with nothing published yet, so host ports can be
    // added to the running generation.
    let control = worker
        .ingress_control
        .take()
        .ok_or(RunnerError::IngressControl)?;
    let mesh_ingress_key = worker
        .mesh_ingress_key
        .take()
        .ok_or(RunnerError::IngressControl)?;
    let async_listeners = listeners
        .into_iter()
        .map(async_host_port_listener)
        .collect::<Result<Vec<_>, _>>()?;
    let (mesh_ingress_publisher, mesh_ingress_receiver) =
        mesh_ingress_channel(mesh_ports.unwrap_or_default())
            .map_err(|_| RunnerError::IngressControl)?;
    let mut process_wait_descriptors = vec![
        (HostPortDependency::Vmm, vmm.duplicate_wait_descriptor()?),
        (
            HostPortDependency::NetworkWorker,
            worker.process.duplicate_wait_descriptor()?,
        ),
    ];
    if let Some(broker) = worker.broker.as_ref() {
        process_wait_descriptors.push((
            HostPortDependency::EgressBroker,
            broker.process.duplicate_wait_descriptor()?,
        ));
    }
    worker.mesh_ingress_publisher = mesh_ports.map(|_| mesh_ingress_publisher);
    let (host_port_commands, host_port_command_receiver) = tokio::sync::mpsc::channel(1);
    worker.host_port_commands = Some(host_port_commands);
    worker.ingress_forwarder = Some(tokio::spawn(run_ingress_forwarder(
        control,
        mesh_ingress_key,
        HostPortIngress {
            forwarder,
            listeners: async_listeners,
            commands: host_port_command_receiver,
        },
        mesh_ingress_receiver,
        process_wait_descriptors,
        MeshIngressPass::new(
            vm_id,
            generation,
            crate::mesh_ingress_ack::MESH_INGRESS_ACK_TIMEOUT,
        ),
        worker.egress_status.clone(),
    )));
    Ok(())
}

fn async_host_port_listener(
    reserved: ReservedHostPort,
) -> Result<(tokio::net::TcpListener, HostPortBinding), RunnerError> {
    let binding = reserved.binding;
    let listener = tokio::net::TcpListener::from_std(reserved.listener)
        .map_err(|_| RunnerError::IngressControl)?;
    let address = listener
        .local_addr()
        .map_err(|_| RunnerError::IngressControl)?;
    if address.ip() != Ipv4Addr::LOCALHOST || address.port() != binding.host_port {
        return Err(RunnerError::IngressControl);
    }
    Ok((listener, binding))
}

/// One acceptor per published host port. A failed acceptor reports its port;
/// one withdrawn by its command is aborted instead and never reports.
fn spawn_host_port_acceptor(
    listener: tokio::net::TcpListener,
    binding: HostPortBinding,
    accepted: &tokio::sync::mpsc::Sender<AcceptedHostPort>,
    failed: &tokio::sync::mpsc::UnboundedSender<u16>,
) -> JoinHandle<()> {
    let accepted = accepted.clone();
    let failed = failed.clone();
    tokio::spawn(async move {
        let _ = accept_host_port(listener, binding, accepted).await;
        let _ = failed.send(binding.host_port);
    })
}

/// The running acceptor task of each published host port. Each task owns its
/// port's listener, and a dropped `JoinHandle` only detaches its task, so
/// dropping this map aborts them: however the forwarder ends (a dependency
/// exited, a control error, or a stop aborting it), no listener outlives it
/// and a later start can publish the same ports again.
#[derive(Default)]
struct HostPortAcceptors(std::collections::BTreeMap<u16, (HostPortBinding, JoinHandle<()>)>);

impl std::ops::Deref for HostPortAcceptors {
    type Target = std::collections::BTreeMap<u16, (HostPortBinding, JoinHandle<()>)>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for HostPortAcceptors {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for HostPortAcceptors {
    fn drop(&mut self) {
        for (_, acceptor) in self.0.values() {
            acceptor.abort();
        }
    }
}

/// The host ports published at start, the channel that changes them, and
/// what carries each accepted connection into the guest.
struct HostPortIngress {
    forwarder: Arc<HostPortForwarder>,
    listeners: Vec<(tokio::net::TcpListener, HostPortBinding)>,
    commands: tokio::sync::mpsc::Receiver<HostPortCommand>,
}

#[allow(clippy::too_many_arguments)]
async fn run_ingress_forwarder(
    mut control: tokio::net::UnixStream,
    mesh_key: Zeroizing<[u8; MESH_INGRESS_CONTROL_KEY_LEN]>,
    host_ports: HostPortIngress,
    mut mesh_ingress: tokio::sync::mpsc::Receiver<AcceptedMeshIngress>,
    process_wait_descriptors: Vec<(HostPortDependency, OwnedFd)>,
    mut mesh_pass: MeshIngressPass,
    egress: egress_status::EgressStatusCell,
) -> Result<(), RunnerError> {
    let (accepted_tx, mut accepted_rx) = tokio::sync::mpsc::channel(HOST_PORT_ACCEPT_QUEUE);
    let (failed_tx, mut failed_rx) = tokio::sync::mpsc::unbounded_channel();
    let HostPortIngress {
        forwarder,
        listeners,
        commands: mut host_port_commands,
    } = host_ports;
    // Dropped with this task, which ends every forward still open.
    let mut forwards = JoinSet::new();
    let mut acceptors = HostPortAcceptors::default();
    for (listener, binding) in listeners {
        let acceptor = spawn_host_port_acceptor(listener, binding, &accepted_tx, &failed_tx);
        acceptors.insert(binding.host_port, (binding, acceptor));
    }
    let mut monitors = JoinSet::new();
    for (dependency, descriptor) in process_wait_descriptors {
        monitors.spawn(async move {
            // Process wait descriptors only become readable. Darwin's kqueue
            // descriptor also cannot be registered for writability.
            // RUSTSEC-2026-0386: an owned `OwnedFd` is outside `AsyncFd::new`'s unsound case; `register` migration is #3249.
            #[allow(deprecated)]
            let descriptor = AsyncFd::with_interest(descriptor, tokio::io::Interest::READABLE)
                .map_err(|_| RunnerError::IngressControl)?;
            let _ready = descriptor
                .readable()
                .await
                .map_err(|_| RunnerError::IngressControl)?;
            Ok::<HostPortDependency, RunnerError>(dependency)
        });
    }
    let mut worker_frames = WorkerFrames::default();
    let mut accepting_host_ports = true;
    let mut accepting_commands = true;
    let mut accepting_mesh = true;
    loop {
        tokio::select! {
            accepted = accepted_rx.recv(), if accepting_host_ports => {
                let accepted = accepted.ok_or(RunnerError::IngressControl)?;
                // A connection queued before its port was withdrawn is closed.
                if acceptors
                    .get(&accepted.binding.host_port)
                    .is_none_or(|(binding, _)| *binding != accepted.binding)
                {
                    continue;
                }
                forwarder.forward(accepted, &mut forwards);
            }
            // Ended forwards are reaped so the set holds only open ones.
            Some(_) = forwards.join_next(), if !forwards.is_empty() => {}
            // One Mesh connection at a time: the next is taken only once the
            // worker has acknowledged the last, or its limit has closed it.
            accepted = mesh_ingress.recv(), if accepting_mesh && mesh_pass.idle() => {
                let Some(accepted) = accepted else {
                    accepting_mesh = false;
                    continue;
                };
                mesh_pass.send(&mut control, &mesh_key, accepted).await?;
            }
            readable = control.readable() => {
                worker_frames.read(&control, readable, &egress, &mut mesh_pass)?;
            }
            () = mesh_pass.limit() => {
                worker_frames.at_mesh_limit(&control, &egress, &mut mesh_pass)?;
            }
            failed = failed_rx.recv() => {
                let port = failed.ok_or(RunnerError::IngressControl)?;
                if acceptors.contains_key(&port) {
                    return Err(RunnerError::IngressControl);
                }
            }
            command = host_port_commands.recv(), if accepting_commands => {
                let Some(command) = command else {
                    accepting_commands = false;
                    continue;
                };
                let outcome = if accepting_host_ports {
                    apply_host_port_command(
                        &mut acceptors.0,
                        command.add,
                        &command.remove,
                        &accepted_tx,
                        &failed_tx,
                    )
                    .await
                } else {
                    Err(RunnerError::IngressControl)
                };
                let _ = command.reply.send(outcome);
            }
            completed = monitors.join_next(), if !monitors.is_empty() => {
                let dependency = completed
                    .ok_or(RunnerError::IngressControl)?
                    .map_err(|_| RunnerError::IngressControl)??;
                match dependency {
                    HostPortDependency::Vmm | HostPortDependency::NetworkWorker => return Ok(()),
                    HostPortDependency::EgressBroker => {
                        // Egress and ingress have separate authorities. Broker
                        // loss must release every host listener, but closing the
                        // worker control stream here would turn the resulting
                        // fail-closed worker into a misleading worker failure.
                        accepting_host_ports = false;
                        for (_, (_, acceptor)) in std::mem::take(&mut acceptors.0) {
                            acceptor.abort();
                            let _ = acceptor.await;
                        }
                        accepted_rx.close();
                        while accepted_rx.try_recv().is_ok() {}
                    }
                }
            }
        }
    }
}

/// Withdrawn listeners are closed before the reply, so the next command can
/// publish the same host port again.
async fn apply_host_port_command(
    acceptors: &mut std::collections::BTreeMap<u16, (HostPortBinding, JoinHandle<()>)>,
    add: Vec<ReservedHostPort>,
    remove: &[u16],
    accepted: &tokio::sync::mpsc::Sender<AcceptedHostPort>,
    failed: &tokio::sync::mpsc::UnboundedSender<u16>,
) -> Result<(), RunnerError> {
    let add = add
        .into_iter()
        .map(async_host_port_listener)
        .collect::<Result<Vec<_>, _>>()?;
    if add
        .iter()
        .any(|(_, binding)| acceptors.contains_key(&binding.host_port))
    {
        return Err(RunnerError::InvalidRequest);
    }
    for port in remove {
        if let Some((_, acceptor)) = acceptors.remove(port) {
            acceptor.abort();
            let _ = acceptor.await;
        }
    }
    for (listener, binding) in add {
        let acceptor = spawn_host_port_acceptor(listener, binding, accepted, failed);
        acceptors.insert(binding.host_port, (binding, acceptor));
    }
    Ok(())
}

async fn accept_host_port(
    listener: tokio::net::TcpListener,
    binding: HostPortBinding,
    accepted: tokio::sync::mpsc::Sender<AcceptedHostPort>,
) -> Result<(), RunnerError> {
    loop {
        let (stream, peer) = listener
            .accept()
            .await
            .map_err(|_| RunnerError::IngressControl)?;
        if !peer.ip().is_loopback()
            || stream.local_addr().ok().is_none_or(|address| {
                address.ip() != Ipv4Addr::LOCALHOST || address.port() != binding.host_port
            })
        {
            continue;
        }
        accepted
            .send(AcceptedHostPort { binding, stream })
            .await
            .map_err(|_| RunnerError::IngressControl)?;
    }
}

async fn spawn_mesh_stack_processes(
    context: &NetworkStackLaunch<'_>,
    publisher: MeshIngressPublisher,
) -> Result<MeshTransportProcess, RunnerError> {
    let attachment = context.mesh.ok_or(RunnerError::MeshTransportBootstrap)?;
    let (mesh_data_dir, platform_config_dir) = context
        .mesh_credential_roots
        .ok_or(RunnerError::MeshEnrollmentBrokerBootstrap)?;
    let deadline = tokio::time::Instant::now() + MESH_STACK_ATTACH_TIMEOUT;
    let (enrollment_transfer, transport_enrollment) =
        StdUnixStream::pair().map_err(|_| RunnerError::MeshTransportSpawn)?;

    let mut transport =
        spawn_mesh_transport_process(context, attachment, transport_enrollment, deadline).await?;
    let mut enrollment = match spawn_mesh_enrollment_process(
        context,
        attachment,
        mesh_data_dir,
        platform_config_dir,
        enrollment_transfer,
        deadline,
    )
    .await
    {
        Ok(enrollment) => enrollment,
        Err(error) => {
            reap_failed_mesh_process_startup(&mut transport.startup).await?;
            return Err(error);
        }
    };

    if let Err(error) = write_mesh_control_frame(
        &mut transport.control,
        MESH_TRANSPORT_CONFINE_MESSAGE,
        deadline,
    )
    .await
    {
        return match error {
            MeshStatusReadError::Timeout => {
                reap_mesh_stack_startup(&mut transport.startup, &mut enrollment.startup).await?;
                Err(RunnerError::MeshTransportStartTimeout)
            }
            MeshStatusReadError::Protocol => {
                let failure = mesh_transport_exit_or(
                    &mut transport.startup,
                    RunnerError::MeshTransportBootstrap,
                )
                .await?;
                reap_failed_mesh_process_startup(&mut enrollment.startup).await?;
                Err(failure)
            }
        };
    }
    let confined_status = match read_mesh_status_frame(
        &mut transport.control,
        MESH_TRANSPORT_STATUS_MAX_BYTES,
        deadline,
    )
    .await
    {
        Ok(status) => status,
        Err(MeshStatusReadError::Timeout) => {
            reap_mesh_stack_startup(&mut transport.startup, &mut enrollment.startup).await?;
            return Err(RunnerError::MeshTransportStartTimeout);
        }
        Err(MeshStatusReadError::Protocol) => {
            let failure =
                mesh_transport_exit_or(&mut transport.startup, RunnerError::MeshTransportBootstrap)
                    .await?;
            reap_failed_mesh_process_startup(&mut enrollment.startup).await?;
            return Err(failure);
        }
    };
    match decode_mesh_transport_startup_status(&confined_status) {
        Some(MeshTransportStartupStatus::Confined)
            if confined_status.as_slice() == MESH_TRANSPORT_CONFINED_MESSAGE => {}
        Some(MeshTransportStartupStatus::Failed(failure)) => {
            reap_mesh_stack_startup(&mut transport.startup, &mut enrollment.startup).await?;
            return Err(RunnerError::MeshTransportStartup(failure));
        }
        Some(MeshTransportStartupStatus::Ready | MeshTransportStartupStatus::Confined) | None => {
            reap_mesh_stack_startup(&mut transport.startup, &mut enrollment.startup).await?;
            return Err(RunnerError::MeshTransportBootstrap);
        }
    }
    if let Err(error) = write_mesh_control_frame(
        &mut enrollment.control,
        MESH_ENROLLMENT_CONFINE_MESSAGE,
        deadline,
    )
    .await
    {
        return match error {
            MeshStatusReadError::Timeout => {
                reap_mesh_stack_startup(&mut transport.startup, &mut enrollment.startup).await?;
                Err(RunnerError::MeshEnrollmentBrokerStartTimeout)
            }
            MeshStatusReadError::Protocol => {
                let failure = mesh_enrollment_exit_or(
                    &mut enrollment.startup,
                    RunnerError::MeshEnrollmentBrokerBootstrap,
                )
                .await?;
                reap_failed_mesh_process_startup(&mut transport.startup).await?;
                Err(failure)
            }
        };
    }

    let enrollment_status = match read_mesh_status_frame(
        &mut enrollment.control,
        MESH_ENROLLMENT_STATUS_MAX_BYTES,
        deadline,
    )
    .await
    {
        Ok(status) => status,
        Err(MeshStatusReadError::Timeout) => {
            reap_mesh_stack_startup(&mut transport.startup, &mut enrollment.startup).await?;
            return Err(RunnerError::MeshEnrollmentBrokerStartTimeout);
        }
        Err(MeshStatusReadError::Protocol) => {
            let error = mesh_enrollment_exit_or(
                &mut enrollment.startup,
                RunnerError::MeshEnrollmentBrokerBootstrap,
            )
            .await?;
            reap_failed_mesh_process_startup(&mut transport.startup).await?;
            return Err(error);
        }
    };
    match decode_mesh_enrollment_startup_status(&enrollment_status) {
        Some(MeshEnrollmentStartupStatus::Ready)
            if enrollment_status.as_slice() == MESH_ENROLLMENT_READY_MESSAGE => {}
        Some(MeshEnrollmentStartupStatus::Failed(failure)) => {
            reap_mesh_stack_startup(&mut transport.startup, &mut enrollment.startup).await?;
            return Err(RunnerError::MeshEnrollmentBrokerStartup(failure));
        }
        _ => {
            reap_mesh_stack_startup(&mut transport.startup, &mut enrollment.startup).await?;
            return Err(RunnerError::MeshEnrollmentBrokerBootstrap);
        }
    }
    let enrollment_exit =
        match tokio::time::timeout_at(deadline, enrollment.startup.child_mut().wait()).await {
            Ok(Ok(status)) => status,
            Ok(Err(_)) => {
                reap_mesh_stack_startup(&mut transport.startup, &mut enrollment.startup).await?;
                return Err(RunnerError::MeshProcessWait);
            }
            Err(_) => {
                reap_mesh_stack_startup(&mut transport.startup, &mut enrollment.startup).await?;
                return Err(RunnerError::MeshEnrollmentBrokerStartTimeout);
            }
        };
    enrollment.startup.child.take();
    enrollment.startup.process.take();
    if !enrollment_exit.success() {
        reap_failed_mesh_process_startup(&mut transport.startup).await?;
        return Err(enrollment_exit
            .code()
            .and_then(MeshEnrollmentStartupFailure::from_exit_code)
            .map_or(
                RunnerError::MeshEnrollmentBrokerBootstrap,
                RunnerError::MeshEnrollmentBrokerStartup,
            ));
    }

    let transport_status = match read_mesh_status_frame(
        &mut transport.control,
        MESH_TRANSPORT_STATUS_MAX_BYTES,
        deadline,
    )
    .await
    {
        Ok(status) => status,
        Err(MeshStatusReadError::Timeout) => {
            reap_failed_mesh_process_startup(&mut transport.startup).await?;
            return Err(RunnerError::MeshTransportStartTimeout);
        }
        Err(MeshStatusReadError::Protocol) => {
            let error =
                mesh_transport_exit_or(&mut transport.startup, RunnerError::MeshTransportBootstrap)
                    .await?;
            return Err(error);
        }
    };
    match decode_mesh_transport_startup_status(&transport_status) {
        Some(MeshTransportStartupStatus::Ready)
            if transport_status.as_slice() == MESH_TRANSPORT_READY_MESSAGE => {}
        Some(MeshTransportStartupStatus::Failed(failure)) => {
            reap_failed_mesh_process_startup(&mut transport.startup).await?;
            return Err(RunnerError::MeshTransportStartup(failure));
        }
        Some(MeshTransportStartupStatus::Confined | MeshTransportStartupStatus::Ready) | None => {
            reap_failed_mesh_process_startup(&mut transport.startup).await?;
            return Err(RunnerError::MeshTransportBootstrap);
        }
    }

    let (child, process) = transport.startup.disarm();
    let ingress_receiver = tokio::spawn(receive_mesh_ingress_submissions(
        transport.control,
        publisher,
        context.vm_id,
        context.generation,
        attachment.guest_ports.clone(),
        transport.submission_key,
    ));
    Ok(MeshTransportProcess {
        child,
        process,
        ingress_receiver: Some(ingress_receiver),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MeshStatusReadError {
    Timeout,
    Protocol,
}

async fn write_mesh_control_frame(
    control: &mut tokio::net::UnixStream,
    frame: &[u8],
    deadline: tokio::time::Instant,
) -> Result<(), MeshStatusReadError> {
    tokio::time::timeout_at(deadline, async {
        control.write_all(frame).await?;
        control.flush().await
    })
    .await
    .map_err(|_| MeshStatusReadError::Timeout)?
    .map_err(|_| MeshStatusReadError::Protocol)
}

async fn read_mesh_status_frame(
    control: &mut tokio::net::UnixStream,
    maximum_bytes: usize,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, MeshStatusReadError> {
    let mut frame = Vec::with_capacity(maximum_bytes);
    loop {
        if frame.len() == maximum_bytes {
            return Err(MeshStatusReadError::Protocol);
        }
        let mut byte = [0_u8; 1];
        let read = tokio::time::timeout_at(deadline, control.read(&mut byte))
            .await
            .map_err(|_| MeshStatusReadError::Timeout)?
            .map_err(|_| MeshStatusReadError::Protocol)?;
        if read == 0 || byte[0] == b'\r' || !byte[0].is_ascii() {
            return Err(MeshStatusReadError::Protocol);
        }
        frame.push(byte[0]);
        if byte[0] == b'\n' {
            return Ok(frame);
        }
    }
}

async fn mesh_transport_exit_or(
    startup: &mut MeshProcessStartup,
    fallback: RunnerError,
) -> Result<RunnerError, RunnerError> {
    let exit_deadline = tokio::time::Instant::now() + Duration::from_millis(100);
    loop {
        match startup.child_mut().try_wait() {
            Ok(Some(status)) => {
                startup.child.take();
                startup.process.take();
                return Ok(status
                    .code()
                    .and_then(MeshTransportStartupFailure::from_exit_code)
                    .map_or(fallback, RunnerError::MeshTransportStartup));
            }
            Ok(None) => {}
            Err(_) => return Err(RunnerError::MeshProcessWait),
        }
        if tokio::time::Instant::now() >= exit_deadline {
            reap_failed_mesh_process_startup(startup).await?;
            return Ok(fallback);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn mesh_enrollment_exit_or(
    startup: &mut MeshProcessStartup,
    fallback: RunnerError,
) -> Result<RunnerError, RunnerError> {
    let exit_deadline = tokio::time::Instant::now() + Duration::from_millis(100);
    loop {
        match startup.child_mut().try_wait() {
            Ok(Some(status)) => {
                startup.child.take();
                startup.process.take();
                return Ok(status
                    .code()
                    .and_then(MeshEnrollmentStartupFailure::from_exit_code)
                    .map_or(fallback, RunnerError::MeshEnrollmentBrokerStartup));
            }
            Ok(None) => {}
            Err(_) => return Err(RunnerError::MeshProcessWait),
        }
        if tokio::time::Instant::now() >= exit_deadline {
            reap_failed_mesh_process_startup(startup).await?;
            return Ok(fallback);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn reap_mesh_stack_startup(
    transport: &mut MeshProcessStartup,
    enrollment: &mut MeshProcessStartup,
) -> Result<(), RunnerError> {
    let transport_result = reap_failed_mesh_process_startup(transport).await;
    let enrollment_result = reap_failed_mesh_process_startup(enrollment).await;
    match (transport_result, enrollment_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

async fn reap_failed_mesh_process_startup(
    startup: &mut MeshProcessStartup,
) -> Result<(), RunnerError> {
    if startup
        .child_mut()
        .try_wait()
        .map_err(|_| RunnerError::MeshProcessWait)?
        .is_some()
    {
        startup.child.take();
        startup.process.take();
        return Ok(());
    }
    if let Some(process) = startup.process.as_ref() {
        let _ = process.signal(Signal::KILL);
    } else {
        let _ = startup.child_mut().start_kill();
    }
    tokio::time::timeout(SIGNAL_STOP_TIMEOUT, startup.child_mut().wait())
        .await
        .map_err(|_| RunnerError::MeshProcessKillTimeout)?
        .map_err(|_| RunnerError::MeshProcessWait)?;
    startup.child.take();
    startup.process.take();
    Ok(())
}

async fn spawn_egress_broker_process_with_key(
    context: &NetworkStackBootSpec<'_>,
    key: Zeroizing<[u8; BROKER_IPC_KEY_LEN]>,
) -> Result<EgressBrokerLaunch, RunnerError> {
    PrivateRoot::open(context.working_directory)?;
    let egress_spawn::InheritedPair {
        parent: mut bootstrap,
        inherited: inherited_bootstrap,
    } = egress_spawn::inherited_pair()?;
    let bytes =
        encode_egress_broker_bootstrap(context.vm_id, context.generation, &key, context.policy)
            .map_err(|_| RunnerError::EgressBrokerBootstrap)?;
    let bootstrap_fd = inherited_bootstrap.as_raw_fd();
    // The host's own addresses, which the broker refuses (#2614): sent before
    // it can admit anything, then kept current by the monitor.
    let egress_spawn::InheritedPair {
        parent: mut control,
        inherited: inherited_control,
    } = egress_spawn::inherited_pair()?;
    let address_source = if context.hosted_broker_network {
        SystemHostAddressSource::interfaces_only()
    } else {
        SystemHostAddressSource::from_environment()
    };
    let (monitor, host_addresses) =
        HostAddressMonitor::start(address_source).map_err(|_| RunnerError::EgressBrokerSpawn)?;
    let control_fd = inherited_control.as_raw_fd();
    let handoff = egress_spawn::BrokerHandoff::prepare(&context.intercepts)?;
    let intercept_frame = egress_spawn::intercept_frame(&context.intercepts)?;
    // Every IPC session but the admission session, which is the bootstrap
    // stream (#2638): the broker inherits one end, the worker gets the other.
    let mut worker_endpoints = Vec::with_capacity(EGRESS_BROKER_INHERITED_SESSIONS);
    let mut inherited_sessions = Vec::with_capacity(EGRESS_BROKER_INHERITED_SESSIONS);
    for _ in 0..EGRESS_BROKER_INHERITED_SESSIONS {
        let (worker_end, broker_end) =
            StdUnixStream::pair().map_err(|_| RunnerError::EgressBrokerSpawn)?;
        inherited_sessions.push(
            duplicate_inherited_descriptor(broker_end.as_raw_fd())
                .map_err(|_| RunnerError::EgressBrokerSpawn)?,
        );
        worker_endpoints.push(worker_end);
    }
    let mut descriptors = vec![
        (bootstrap_fd, EGRESS_BROKER_BOOTSTRAP_FD),
        (control_fd, EGRESS_BROKER_HOST_ADDRESSES_FD),
    ];
    descriptors.extend(
        inherited_sessions
            .iter()
            .zip(EGRESS_BROKER_FIRST_SESSION_FD..)
            .map(|(session, target)| (session.as_raw_fd(), target)),
    );
    descriptors.extend(handoff.as_ref().map(egress_spawn::BrokerHandoff::inherited));
    let expected_parent = unsafe { libc::getpid() };
    let mut command = crate::swept_tokio_command(context.executable, &[]);
    command
        .arg("__native-egress-broker")
        .arg("--environment-id")
        .arg(context.vm_id.to_string())
        .arg("--generation")
        .arg(context.generation.to_string())
        .env_clear()
        .current_dir(context.working_directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if handoff.is_some() {
        command.arg("--intercept-handoff");
    }
    unsafe {
        command.pre_exec(move || {
            raise_open_file_limit()?;
            prepare_isolated_child(expected_parent, &descriptors)
        });
    }
    let child = command
        .spawn()
        .map_err(|_| RunnerError::EgressBrokerSpawn)?;
    drop(inherited_bootstrap);
    drop(inherited_control);
    // Dropping the duplicates closes the broker's ends here; the child holds
    // its own copies.
    drop(inherited_sessions);
    let front_door_handoff = handoff.map(egress_spawn::BrokerHandoff::into_front_door);
    let mut startup = EgressBrokerStartup::new(child);
    let Some(pid) = startup.child_mut().id() else {
        reap_failed_egress_broker_startup(&mut startup).await?;
        return Err(RunnerError::EgressBrokerSpawn);
    };

    let ready_deadline = std::cmp::min(
        context.deadline,
        tokio::time::Instant::now() + EGRESS_BROKER_READY_TIMEOUT,
    );
    let bootstrap_write = tokio::time::timeout_at(ready_deadline, async {
        bootstrap.write_all(bytes.as_ref()).await?;
        bootstrap.flush().await?;
        control.write_all(&encode_frame(&host_addresses)).await?;
        if let Some(frame) = intercept_frame.as_ref() {
            control.write_all(frame).await?;
        }
        control.flush().await
    })
    .await;
    match bootstrap_write {
        Ok(Ok(())) => {}
        Err(_) => {
            reap_failed_egress_broker_startup(&mut startup).await?;
            return Err(RunnerError::EgressBrokerStartTimeout);
        }
        Ok(Err(_)) => {
            reap_failed_egress_broker_startup(&mut startup).await?;
            return Err(RunnerError::EgressBrokerBootstrap);
        }
    }
    let prepared = match read_egress_broker_status_frame(&mut bootstrap, ready_deadline).await {
        Ok(prepared) => prepared,
        Err(error) => {
            let error = classify_egress_broker_startup_error(&mut startup, error).await?;
            return Err(error);
        }
    };
    if prepared.as_slice() != EGRESS_BROKER_PREPARED_MESSAGE {
        if let Some(EgressBrokerStartupStatus::Failed(failure)) =
            decode_egress_broker_startup_status(&prepared)
        {
            reap_failed_egress_broker_startup(&mut startup).await?;
            return Err(RunnerError::EgressBrokerStartup(failure));
        }
        reap_failed_egress_broker_startup(&mut startup).await?;
        return Err(RunnerError::EgressBrokerBootstrap);
    }
    // The child has validated its generation-bound bootstrap but deliberately
    // waits before locking dumpability. This lets the runner capture and hash
    // the exact executable without racing either the short initial bootstrap
    // deadline or the broker's final confinement boundary.
    let process = match LiveProcess::capture_child(pid, context.executable) {
        Ok(process) => process,
        Err(error) => {
            let fallback = RunnerError::Recovery(error);
            let error = classify_egress_broker_startup_error(&mut startup, fallback).await?;
            return Err(error);
        }
    };
    startup.admit(process);
    let confinement_admission = tokio::time::timeout_at(ready_deadline, async {
        bootstrap.write_all(EGRESS_BROKER_CONFINE_MESSAGE).await?;
        bootstrap.flush().await
    })
    .await;
    match confinement_admission {
        Ok(Ok(())) => {}
        Err(_) => {
            reap_failed_egress_broker_startup(&mut startup).await?;
            return Err(RunnerError::EgressBrokerStartTimeout);
        }
        Ok(Err(_)) => {
            reap_failed_egress_broker_startup(&mut startup).await?;
            return Err(RunnerError::EgressBrokerBootstrap);
        }
    }
    let status = match read_egress_broker_status_frame(&mut bootstrap, ready_deadline).await {
        Ok(status) => status,
        Err(error) => {
            let error = classify_egress_broker_startup_error(&mut startup, error).await?;
            return Err(error);
        }
    };
    match decode_egress_broker_startup_status(&status) {
        Some(EgressBrokerStartupStatus::Ready) => {}
        Some(EgressBrokerStartupStatus::Failed(failure)) => {
            reap_failed_egress_broker_startup(&mut startup).await?;
            return Err(RunnerError::EgressBrokerStartup(failure));
        }
        None => {
            reap_failed_egress_broker_startup(&mut startup).await?;
            return Err(RunnerError::EgressBrokerBootstrap);
        }
    }
    if status.as_slice() != EGRESS_BROKER_READY_MESSAGE {
        reap_failed_egress_broker_startup(&mut startup).await?;
        return Err(RunnerError::EgressBrokerBootstrap);
    }
    let endpoint = bootstrap
        .into_std()
        .map_err(|_| RunnerError::EgressBrokerBootstrap)?;
    let mut endpoints = Vec::with_capacity(BROKER_IPC_SESSIONS);
    endpoints.push(endpoint);
    endpoints.extend(worker_endpoints);
    let mut process = startup.disarm();
    process.serve_control(monitor, host_addresses, control);
    process.front_door_handoff = front_door_handoff;
    Ok(EgressBrokerLaunch { process, endpoints })
}

async fn transfer_worker_descriptor(
    bootstrap: &tokio::net::UnixStream,
    descriptor: RawFd,
    deadline: tokio::time::Instant,
    transfer: fn(RawFd, RawFd) -> io::Result<()>,
) -> Result<(), RunnerError> {
    parent::transfer_descriptor(bootstrap, deadline, |bootstrap| {
        transfer(bootstrap, descriptor)
    })
    .await
    .map_err(|error| match error {
        StartError::Timeout => RunnerError::NetworkWorkerStartTimeout,
        StartError::Bootstrap => RunnerError::NetworkWorkerBootstrap,
    })
}

async fn read_worker_status_frame(
    stream: &mut tokio::net::UnixStream,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, RunnerError> {
    parent::read_status_frame(stream, WORKER_STATUS_MAX_BYTES, deadline)
        .await
        .map_err(|error| match error {
            StartError::Timeout => RunnerError::NetworkWorkerStartTimeout,
            StartError::Bootstrap => RunnerError::NetworkWorkerBootstrap,
        })
}

async fn read_egress_broker_status_frame(
    stream: &mut tokio::net::UnixStream,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, RunnerError> {
    parent::read_status_frame(stream, EGRESS_BROKER_STATUS_MAX_BYTES, deadline)
        .await
        .map_err(|error| match error {
            StartError::Timeout => RunnerError::EgressBrokerStartTimeout,
            StartError::Bootstrap => RunnerError::EgressBrokerBootstrap,
        })
}

async fn classify_network_worker_startup_error(
    startup: &mut NetworkWorkerStartup,
    fallback: RunnerError,
) -> Result<RunnerError, RunnerError> {
    let exit_deadline = tokio::time::Instant::now() + Duration::from_millis(100);
    loop {
        match startup.child_mut().try_wait() {
            Ok(Some(status)) => return Ok(network_worker_exit_error(status)),
            Ok(None) => {}
            Err(_) => return Err(RunnerError::NetworkWorkerWait),
        }
        if tokio::time::Instant::now() >= exit_deadline {
            reap_failed_network_worker_startup(startup).await?;
            return Ok(fallback);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn network_worker_exit_error(status: std::process::ExitStatus) -> RunnerError {
    status
        .code()
        .and_then(NetworkWorkerStartupFailure::from_exit_code)
        .map_or(
            RunnerError::NetworkWorkerBootstrap,
            RunnerError::NetworkWorkerStartup,
        )
}

async fn classify_egress_broker_startup_error(
    startup: &mut EgressBrokerStartup,
    fallback: RunnerError,
) -> Result<RunnerError, RunnerError> {
    let exit_deadline = tokio::time::Instant::now() + Duration::from_millis(100);
    loop {
        match startup.child_mut().try_wait() {
            Ok(Some(status)) => return Ok(egress_broker_exit_error(status)),
            Ok(None) => {}
            Err(_) => return Err(RunnerError::EgressBrokerWait),
        }
        if tokio::time::Instant::now() >= exit_deadline {
            reap_failed_egress_broker_startup(startup).await?;
            return Ok(fallback);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn egress_broker_exit_error(status: std::process::ExitStatus) -> RunnerError {
    status
        .code()
        .and_then(EgressBrokerStartupFailure::from_exit_code)
        .map_or(
            RunnerError::EgressBrokerBootstrap,
            RunnerError::EgressBrokerStartup,
        )
}

/// Darwin has no parent-death signal or privilege lock: the child exits with
/// its parent on its own.
#[cfg(target_os = "macos")]
fn prepare_isolated_child(
    expected_parent: libc::pid_t,
    descriptors: &[(RawFd, RawFd)],
) -> io::Result<()> {
    if unsafe { libc::getppid() } != expected_parent {
        return Err(io::Error::from_raw_os_error(libc::ECHILD));
    }
    inherit_descriptors(descriptors)
}

#[cfg(target_os = "linux")]
fn prepare_isolated_child_pair(
    expected_parent: libc::pid_t,
    first_source: RawFd,
    first_target: RawFd,
    second_source: RawFd,
    second_target: RawFd,
) -> io::Result<()> {
    if first_source == second_source || first_target == second_target {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } == -1
        || unsafe { libc::getppid() } != expected_parent
    {
        return Err(io::Error::last_os_error());
    }
    if unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3_u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    for (source, target) in [(first_source, first_target), (second_source, second_target)] {
        if source != target && unsafe { libc::dup2(source, target) } == -1 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(target, libc::F_SETFD, 0) } == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    // Both children deliberately lock privileges only after sending PREPARED.
    // This lets the runner capture their exact executable before either child
    // can receive an owner credential or one-use enrollment capability.
    Ok(())
}

/// Darwin has no parent-death signal: each Mesh child ends when its control
/// stream reaches EOF.
#[cfg(target_os = "macos")]
fn prepare_isolated_child_pair(
    expected_parent: libc::pid_t,
    first_source: RawFd,
    first_target: RawFd,
    second_source: RawFd,
    second_target: RawFd,
) -> io::Result<()> {
    if first_source == second_source || first_target == second_target {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    if unsafe { libc::getppid() } != expected_parent {
        return Err(io::Error::from_raw_os_error(libc::ECHILD));
    }
    for (source, target) in [(first_source, first_target), (second_source, second_target)] {
        if source != target && unsafe { libc::dup2(source, target) } == -1 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(target, libc::F_SETFD, 0) } == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

async fn observe_guest_poweroff<D, W, F>(
    dispatch: D,
    wait: W,
    overall_timeout: Duration,
    dispatch_timeout: Duration,
) -> Result<bool, RunnerError>
where
    D: std::future::Future<Output = Result<(), RunnerError>>,
    W: FnOnce(Duration) -> F,
    F: std::future::Future<Output = Result<bool, RunnerError>>,
{
    let deadline = tokio::time::Instant::now() + overall_timeout;
    let _ = tokio::time::timeout_at(
        deadline.min(tokio::time::Instant::now() + dispatch_timeout),
        dispatch,
    )
    .await;
    wait(deadline.saturating_duration_since(tokio::time::Instant::now())).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitClass {
    StillRunning,
    GuestShutdown,
    VmmFailure(crate::process_end::ProcessEnd),
    DirectShareFailure(crate::process_end::ProcessEnd),
    NetworkWorkerFailure(crate::process_end::ProcessEnd),
    EgressBrokerFailure(crate::process_end::ProcessEnd),
    IngressForwarderFailure,
    MeshTransportFailure(crate::process_end::ProcessEnd),
    MeshIngressReceiverFailure,
}

async fn kill_and_reap(
    process: &LiveProcess,
    child: &mut impl ChildProcess,
) -> Result<ExitClass, RunnerError> {
    if !signal_or_observe_exit(process, Signal::KILL)?
        && !process.wait_exited(SIGNAL_STOP_TIMEOUT).await?
    {
        return Err(RunnerError::KillTimeout);
    }
    wait_reaped_child(child).await
}

async fn wait_reaped_child(child: &mut impl ChildProcess) -> Result<ExitClass, RunnerError> {
    let status = tokio::time::timeout(SIGNAL_STOP_TIMEOUT, child.wait_status())
        .await
        .map_err(|_| RunnerError::KillTimeout)?
        .map_err(|_| RunnerError::Wait)?;
    if status.success() {
        Ok(ExitClass::GuestShutdown)
    } else {
        Ok(ExitClass::VmmFailure(status.into()))
    }
}

async fn prioritize_exited_vmm(
    process: &LiveProcess,
    child: &mut impl ChildProcess,
    observed: ExitClass,
) -> Result<ExitClass, RunnerError> {
    if matches!(
        observed,
        ExitClass::GuestShutdown | ExitClass::VmmFailure(_)
    ) {
        return Ok(observed);
    }

    let exited = match observed {
        ExitClass::NetworkWorkerFailure(_)
        | ExitClass::DirectShareFailure(_)
        | ExitClass::EgressBrokerFailure(_)
        | ExitClass::IngressForwarderFailure
        | ExitClass::MeshTransportFailure(_)
        | ExitClass::MeshIngressReceiverFailure => {
            process.wait_exited(VMM_CASCADE_EXIT_TIMEOUT).await?
        }
        ExitClass::StillRunning => process.is_exited()?,
        ExitClass::GuestShutdown | ExitClass::VmmFailure(_) => unreachable!(),
    };
    if !exited {
        return Ok(observed);
    }

    wait_reaped_child(child).await
}

pub struct RecoveredVm {
    paths: VmPaths,
    state: PersistedVmState,
    process: LiveProcess,
    #[cfg(target_os = "linux")]
    api: Option<ChApiClient>,
    #[cfg(target_os = "linux")]
    cw_runtime_disk: Option<AdmittedCwRuntimeDisk>,
    _lock: VmLock,
}

impl fmt::Debug for RecoveredVm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveredVm")
            .field("paths", &self.paths)
            .field("state", &self.state)
            .field("process", &self.process)
            .finish_non_exhaustive()
    }
}

impl RecoveredVm {
    pub fn state(&self) -> &PersistedVmState {
        &self.state
    }

    pub fn paths(&self) -> &VmPaths {
        &self.paths
    }

    /// A supervisor restart cannot recover the per-boot daemon token. An
    /// orphan is therefore terminated and booted with a fresh generation.
    pub async fn terminate_orphan(&self) -> Result<(), RunnerError> {
        #[cfg(target_os = "linux")]
        {
            if let Some(disk) = &self.cw_runtime_disk {
                // Recovery never adopts an orphan's daemon authority. If a live
                // API is present, also fence the saved attachment against vm.info.
                if let Some(api) = &self.api {
                    validate_live_cw_runtime_disk(&api.info().await?, disk)?;
                }
            }
            terminate_exact_process(&self.process, self.api.as_ref()).await
        }
        #[cfg(target_os = "macos")]
        terminate_exact_process(&self.process).await
    }
}

async fn terminate_exact_process(
    process: &LiveProcess,
    #[cfg(target_os = "linux")] api: Option<&ChApiClient>,
) -> Result<(), RunnerError> {
    #[cfg(target_os = "linux")]
    let graceful_timeout = if api.is_some() {
        GRACEFUL_STOP_TIMEOUT
    } else {
        Duration::from_millis(250)
    };
    #[cfg(target_os = "linux")]
    if let Some(api) = api {
        let _ = api.shutdown().await;
    }
    #[cfg(target_os = "macos")]
    let graceful_timeout = Duration::from_millis(250);
    if process.wait_exited(graceful_timeout).await? {
        return Ok(());
    }
    if signal_or_observe_exit(process, Signal::TERM)?
        || process.wait_exited(SIGNAL_STOP_TIMEOUT).await?
    {
        return Ok(());
    }
    if signal_or_observe_exit(process, Signal::KILL)? {
        return Ok(());
    }
    if !process.wait_exited(SIGNAL_STOP_TIMEOUT).await? {
        return Err(RunnerError::KillTimeout);
    }
    Ok(())
}

fn signal_or_observe_exit(process: &LiveProcess, signal: Signal) -> Result<bool, RunnerError> {
    match process.signal(signal) {
        Ok(()) => Ok(false),
        #[cfg(target_os = "linux")]
        Err(RecoveryError::Pidfd(error)) if error == rustix::io::Errno::SRCH => Ok(true),
        #[cfg(target_os = "macos")]
        Err(RecoveryError::ProcessExited) => Ok(true),
        Err(error) => Err(error.into()),
    }
}

fn validate_request(request: &CreateVmRequest) -> Result<(), RunnerError> {
    let direct_share_plan = direct_share_plan(&request.direct_shares)?;
    if request.vm_id.is_nil()
        || request.generation == 0
        || request.vsock_cid < 3
        || request.vsock_cid == u32::MAX
        || request.daemon_vsock_port == 0
        || request.daemon_vsock_port == u32::MAX
        || request.state_disk_bytes < MINIMUM_STATE_DISK_BYTES
        || !request.state_disk_bytes.is_multiple_of(1024 * 1024)
        || request.docker_disk_bytes.is_some_and(|bytes| {
            bytes < crate::state::MINIMUM_DOCKER_DISK_BYTES || !bytes.is_multiple_of(1024 * 1024)
        })
        || !valid_root_generation(&request.root_generation)
        || request
            .cw_runtime_catalog_generation
            .as_deref()
            .is_some_and(|generation| !valid_root_generation(generation))
        || (!request.unified_disk
            && (request.root_disk_bytes < MINIMUM_ROOT_DISK_BYTES
                || !request.root_disk_bytes.is_multiple_of(1024 * 1024)))
        || (request.unified_disk && request.root_disk_bytes != 0)
        || request.vcpus == 0
        || request.vcpus > 32
        || !(128..=65_536).contains(&request.memory_mib)
        || validate_canonical_host_port_bindings(&request.host_ports).is_err()
        || request
            .mesh
            .as_ref()
            .is_some_and(|attachment| attachment.validate().is_err())
        || direct_share_plan
            .as_ref()
            .is_some_and(|plan| plan.sha256().is_err())
        || request
            .image_disk
            .as_ref()
            .is_some_and(|disk| !disk.is_valid())
    {
        return Err(RunnerError::InvalidRequest);
    }
    Ok(())
}

fn direct_share_plan(
    shares: &[DirectShareRequest],
) -> Result<Option<DirectSharePlan>, RunnerError> {
    if shares.is_empty() {
        return Ok(None);
    }
    DirectSharePlan::new(shares.iter().map(|share| share.mount.clone()).collect())
        .map(Some)
        .map_err(|_| RunnerError::InvalidRequest)
}

pub(super) fn read_stopped_persisted_state(
    paths: &VmPaths,
    expected_vm_id: Uuid,
) -> Result<Option<PersistedVmState>, RunnerError> {
    let state = match PersistedVmState::read(&paths.state_file) {
        Ok(state) => state,
        Err(error) if error.is_not_found() => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if state.vm_id != expected_vm_id {
        return Err(RunnerError::PersistedIdentityMismatch);
    }
    match LiveProcess::recover(&state.process) {
        Ok(_) => Err(RunnerError::VmStillRunning),
        Err(RecoveryError::ReadProcess(error)) if error.kind() == io::ErrorKind::NotFound => {
            Ok(Some(state))
        }
        Err(RecoveryError::ProcessExited | RecoveryError::IdentityMismatch) => Ok(Some(state)),
        Err(error) => Err(error.into()),
    }
}

fn admit_setup_disk(
    paths: &VmPaths,
    request: &CreateVmRequest,
) -> Result<Option<SetupDiskIdentity>, RunnerError> {
    let Some(binding) = request.setup else {
        return Ok(None);
    };
    let generation = RootGenerationPaths::create(paths, &request.root_generation)?;
    let root = PrivateRoot::open(&generation.generation_dir)?;
    let opened = root.open_regular(
        Path::new("setup.raw"),
        false,
        Some(binding.total_bytes()),
        false,
        Some(0o400),
    )?;
    Ok(Some(SetupDiskIdentity {
        path: generation.setup_disk,
        file: opened.identity().clone(),
    }))
}

fn revalidate_setup_disk(
    expected: &SetupDiskIdentity,
    binding: Option<SetupBinding>,
) -> Result<(), RunnerError> {
    let binding = binding.ok_or(RunnerError::InvalidRequest)?;
    let parent = expected.path.parent().ok_or(RunnerError::InvalidRequest)?;
    let root = PrivateRoot::open(parent)?;
    let opened = root.open_regular(
        Path::new("setup.raw"),
        false,
        Some(binding.total_bytes()),
        false,
        Some(0o400),
    )?;
    if opened.identity() != &expected.file {
        return Err(RunnerError::SetupDiskIdentityChanged);
    }
    Ok(())
}

fn discard_one_boot_inputs(
    paths: &VmPaths,
    setup_disk: Option<&SetupDiskIdentity>,
    binding: Option<SetupBinding>,
) -> Result<(), RunnerError> {
    let setup_result: Result<(), RunnerError> = (|| {
        if let Some(setup) = setup_disk {
            revalidate_setup_disk(setup, binding)?;
            let setup_root =
                PrivateRoot::open(setup.path.parent().ok_or(RunnerError::InvalidRequest)?)?;
            if !setup_root.remove_private_regular(Path::new("setup.raw"), 0o400)? {
                return Err(RunnerError::MissingSetupAfterReadiness);
            }
        }
        Ok(())
    })();
    let seed_result: Result<(), RunnerError> = (|| {
        let seed_root = PrivateRoot::open(&paths.seed_dir)?;
        if !seed_root.remove_private_regular(Path::new("seed.raw"), 0o400)? {
            return Err(RunnerError::MissingSeedAfterReadiness);
        }
        Ok(())
    })();
    setup_result?;
    seed_result
}

fn root_disk_path(paths: &VmPaths, generation: &str) -> Result<PathBuf, RunnerError> {
    if !valid_root_generation(generation) {
        return Err(RunnerError::InvalidRequest);
    }
    Ok(paths.generations_dir.join(generation).join("root.raw"))
}

fn fresh_mesh_ingress_control_key() -> Zeroizing<[u8; MESH_INGRESS_CONTROL_KEY_LEN]> {
    loop {
        let mut key = Zeroizing::new([0_u8; MESH_INGRESS_CONTROL_KEY_LEN]);
        OsRng.fill_bytes(key.as_mut());
        if key.iter().any(|byte| *byte != 0) {
            return key;
        }
    }
}

fn token_fingerprint(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}

fn validate_seed_file(path: &Path, catalog_generation: Option<&str>) -> Result<(), RunnerError> {
    let parent = PrivateRoot::open(path.parent().ok_or(RunnerError::InvalidRequest)?)?;
    let name = path
        .file_name()
        .map(Path::new)
        .ok_or(RunnerError::InvalidRequest)?;
    let opened = parent.open_regular(name, false, Some(4096), false, Some(0o400))?;
    let mut bytes = Vec::with_capacity(4096);
    opened
        .into_file()
        .take(4097)
        .read_to_end(&mut bytes)
        .map_err(|source| RunnerError::Io {
            path: path.to_owned(),
            source,
        })?;
    let seed = Seed::decode(&bytes)?;
    let expected = catalog_generation
        .map(Sha256Value::parse_hex)
        .transpose()
        .map_err(|_| RunnerError::InvalidRequest)?;
    if seed.cw_runtime_catalog_sha256() != expected {
        return Err(RunnerError::CwRuntimeDiskChanged);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn cloud_hypervisor_process(
    command: &CommandSpec,
    working_directory: &Path,
    isolate_netns: bool,
) -> Result<tokio::process::Command, RunnerError> {
    cloud_hypervisor_process_with_fd(command, working_directory, isolate_netns, None)
}

#[cfg(target_os = "linux")]
fn cloud_hypervisor_process_with_fd(
    command: &CommandSpec,
    working_directory: &Path,
    isolate_netns: bool,
    program_fd: Option<std::os::fd::BorrowedFd<'_>>,
) -> Result<tokio::process::Command, RunnerError> {
    use std::os::fd::AsRawFd as _;
    // Re-admit the cwd itself immediately before constructing the child. CH
    // must never inherit the supervisor's repository or arbitrary launch cwd,
    // which would also risk broadening its native Landlock file set.
    PrivateRoot::open(working_directory)?;
    // A real supervisor-process death must never strand an untracked VMM in
    // the spawn-to-state-write window. VM persistence is disk persistence for
    // this spike; a restarted supervisor reconciles and boots a new generation.
    // The child-side parent check closes the race where the parent dies before
    // PR_SET_PDEATHSIG is installed.
    // SAFETY: getpid has no preconditions and cannot fail on Linux.
    let expected_parent_pid = unsafe { libc::getpid() };
    let netns_isolation = isolate_netns.then(vmm_netns::PreparedVmmNetnsIsolation::prepare);
    let mut process = if let Some(fd) = program_fd {
        let mut cmd = tokio::process::Command::new(format!("/proc/self/fd/{}", fd.as_raw_fd()));
        cmd.arg0(command.program());
        cmd
    } else {
        tokio::process::Command::new(command.program())
    };
    process
        .args(command.arguments())
        .env_clear()
        .current_dir(working_directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: prctl, getppid, close_range through syscall, umask, and optional
    // netns unshare/procfs writes are direct libc operations with no
    // Rust-managed state in the fork-to-exec interval.
    unsafe {
        process.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != expected_parent_pid {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            if let Some(isolation) = netns_isolation {
                isolation.enter_in_pre_exec()?;
            }
            if libc::syscall(
                libc::SYS_close_range,
                3_u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            libc::umask(0o077);
            Ok(())
        });
    }
    Ok(process)
}

#[cfg(target_os = "linux")]
fn spawn_cloud_hypervisor(
    command: &CommandSpec,
    working_directory: &Path,
    isolate_netns: bool,
    launcher: Option<&VmmNetnsLauncherClient>,
) -> Result<VmmChild, RunnerError> {
    spawn_cloud_hypervisor_with_fd(command, working_directory, isolate_netns, launcher, None)
}

#[cfg(target_os = "linux")]
fn spawn_cloud_hypervisor_with_fd(
    command: &CommandSpec,
    working_directory: &Path,
    isolate_netns: bool,
    launcher: Option<&VmmNetnsLauncherClient>,
    program_fd: Option<std::os::fd::BorrowedFd<'_>>,
) -> Result<VmmChild, RunnerError> {
    if isolate_netns && let Some(launcher) = launcher {
        return launcher.spawn_with_program_fd(command, working_directory, false, program_fd);
    }
    cloud_hypervisor_process_with_fd(command, working_directory, isolate_netns, program_fd)?
        .spawn()
        .map(VmmChild::local)
        .map_err(RunnerError::Spawn)
}

#[cfg(target_os = "linux")]
fn spawn_cloud_hypervisor_piped(
    command: &CommandSpec,
    working_directory: &Path,
    isolate_netns: bool,
    launcher: Option<&VmmNetnsLauncherClient>,
) -> Result<VmmChild, RunnerError> {
    if isolate_netns && let Some(launcher) = launcher {
        return launcher.spawn(command, working_directory, true);
    }
    let mut process = cloud_hypervisor_process(command, working_directory, isolate_netns)?;
    process.stdout(Stdio::piped()).stderr(Stdio::piped());
    process
        .spawn()
        .map(VmmChild::local)
        .map_err(RunnerError::Spawn)
}

#[cfg(target_os = "linux")]
async fn start_direct_share(
    executable: &Path,
    share: &PreparedDirectShare,
    working_directory: &Path,
) -> Result<DirectShareProcess, RunnerError> {
    let pid_file = virtiofsd_pid_path(&share.socket);
    let mut child = direct_share_process(executable, share, working_directory)?
        .spawn()
        .map_err(|_| RunnerError::VirtiofsdSpawn)?;
    let Some(pid) = child.id() else {
        cleanup_direct_share_endpoints(&share.socket)?;
        return Err(RunnerError::VirtiofsdSpawn);
    };
    let process = match LiveProcess::capture_child(pid, executable) {
        Ok(process) => process,
        Err(error) => {
            terminate_unadmitted_child(pid, &mut child).await?;
            cleanup_direct_share_endpoints(&share.socket)?;
            return Err(error.into());
        }
    };
    let deadline = tokio::time::Instant::now() + DIRECT_SHARE_READY_TIMEOUT;
    loop {
        let exited = match child.try_wait() {
            Ok(status) => status.is_some(),
            Err(_) => {
                terminate_failed_launch(&process, &mut child).await?;
                cleanup_direct_share_endpoints(&share.socket)?;
                return Err(RunnerError::VirtiofsdWait);
            }
        };
        if exited {
            cleanup_direct_share_endpoints(&share.socket)?;
            return Err(RunnerError::VirtiofsdExitedDuringStart);
        }
        if share.socket.exists() && pid_file.exists() {
            if let Err(error) = set_socket_private(&share.socket) {
                terminate_failed_launch(&process, &mut child).await?;
                cleanup_direct_share_endpoints(&share.socket)?;
                return Err(error.into());
            }
            match virtiofsd_pid_file_matches(&pid_file, pid) {
                Ok(true) => {}
                Ok(false) => {
                    terminate_failed_launch(&process, &mut child).await?;
                    cleanup_direct_share_endpoints(&share.socket)?;
                    return Err(RunnerError::VirtiofsdPidFile);
                }
                Err(error) => {
                    terminate_failed_launch(&process, &mut child).await?;
                    cleanup_direct_share_endpoints(&share.socket)?;
                    return Err(error);
                }
            }
            return Ok(DirectShareProcess {
                child,
                process,
                socket: share.socket.clone(),
            });
        }
        if tokio::time::Instant::now() >= deadline {
            terminate_failed_launch(&process, &mut child).await?;
            cleanup_direct_share_endpoints(&share.socket)?;
            return Err(RunnerError::VirtiofsdStartTimeout);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[cfg(target_os = "linux")]
fn virtiofsd_pid_path(socket: &Path) -> PathBuf {
    let mut name = socket.as_os_str().to_os_string();
    name.push(".pid");
    PathBuf::from(name)
}

#[cfg(target_os = "linux")]
fn cleanup_direct_share_endpoints(socket: &Path) -> Result<(), RunnerError> {
    let parent = socket.parent().ok_or(RunnerError::InvalidRequest)?;
    let socket_name = socket
        .file_name()
        .map(Path::new)
        .ok_or(RunnerError::InvalidRequest)?;
    let pid_file = virtiofsd_pid_path(socket);
    let pid_name = pid_file
        .file_name()
        .map(Path::new)
        .ok_or(RunnerError::InvalidRequest)?;
    let root = PrivateRoot::open(parent)?;
    root.remove_private_socket_with_permissions(socket_name, &[0o600, 0o700])?;
    root.remove_private_regular(pid_name, 0o600)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn virtiofsd_pid_file_matches(path: &Path, expected_pid: u32) -> Result<bool, RunnerError> {
    let parent = path.parent().ok_or(RunnerError::InvalidRequest)?;
    let name = path
        .file_name()
        .map(Path::new)
        .ok_or(RunnerError::InvalidRequest)?;
    let opened = PrivateRoot::open(parent)?.open_regular(name, false, None, false, Some(0o600))?;
    let mut contents = String::new();
    opened
        .file()
        .take(32)
        .read_to_string(&mut contents)
        .map_err(|source| RunnerError::Io {
            path: path.to_owned(),
            source,
        })?;
    Ok(contents.trim().parse::<u32>().ok() == Some(expected_pid))
}

#[cfg(target_os = "linux")]
fn direct_share_process(
    executable: &Path,
    share: &PreparedDirectShare,
    working_directory: &Path,
) -> Result<tokio::process::Command, RunnerError> {
    let source_fd = share.admitted.descriptor().as_raw_fd();
    if source_fd < DIRECT_SHARE_SOURCE_FD {
        return Err(RunnerError::DirectShareChanged);
    }
    let socket_directory = share.socket.parent().ok_or(RunnerError::InvalidRequest)?;
    let filesystem_domain = prepare_virtiofsd_filesystem_domain(
        source_fd,
        socket_directory,
        executable,
        share.request.mount.read_only(),
    )
    .map_err(|_| RunnerError::VirtiofsdConfinement)?;
    direct_share_process_with_domain(executable, share, working_directory, filesystem_domain)
}

#[cfg(target_os = "linux")]
fn direct_share_process_with_domain(
    executable: &Path,
    share: &PreparedDirectShare,
    working_directory: &Path,
    filesystem_domain: PreparedFilesystemDomain,
) -> Result<tokio::process::Command, RunnerError> {
    let source_fd = share.admitted.descriptor().as_raw_fd();
    if source_fd < DIRECT_SHARE_SOURCE_FD {
        return Err(RunnerError::DirectShareChanged);
    }
    let expected_parent_pid = unsafe { libc::getpid() };
    let host_uid = current_uid();
    let host_gid = unsafe { libc::getegid() };
    let mut process = tokio::process::Command::new(executable);
    process
        .arg("--shared-dir")
        // virtiofsd deliberately opens this value with O_PATH|O_NOFOLLOW. The
        // trailing slash makes the kernel resolve the procfs descriptor link
        // and require its target to remain a directory.
        .arg(format!("/proc/self/fd/{DIRECT_SHARE_SOURCE_FD}/"))
        .arg("--socket-path")
        .arg(&share.socket)
        .arg("--tag")
        .arg(share.request.mount.tag())
        // No worker pool: each request is served on the queue thread, which
        // avoids a hand-off per request.
        .arg("--thread-pool-size")
        .arg("0")
        .arg("--sandbox")
        .arg("none")
        .arg("--seccomp")
        .arg("kill")
        .arg("--no-announce-submounts")
        .arg("--inode-file-handles=never")
        // The guest caches names, attributes and file data for virtiofsd's
        // default timeout (about one second) and revalidates on open, so an
        // edit made on the host appears in the guest within about a second.
        .arg("--cache=auto")
        // The daemon runs without capabilities, so it must never try to adopt
        // a guest credential. Collapse every guest identity to this process's
        // one admitted host identity while leaving numeric host ownership
        // visible to the guest. This grants no access beyond the selected
        // source descriptor.
        .arg("--translate-uid")
        .arg(format!("squash-guest:0:{host_uid}:{}", u32::MAX))
        .arg("--translate-gid")
        .arg(format!("squash-guest:0:{host_gid}:{}", u32::MAX))
        .arg("--log-level")
        .arg("off")
        // A VM restored from a VM checkpoint hands a fresh virtiofsd the
        // saved one's inode and handle table, found again by path (#3046
        // R4b). A path gone since fails only the guest's requests on it.
        .arg("--migration-on-error")
        .arg("guest-error")
        .arg("--preserve-noatime")
        .arg("--rlimit-nofile")
        .arg("65536")
        .env_clear()
        .current_dir(working_directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if share.request.mount.read_only() {
        process.arg("--readonly");
    }
    // SAFETY: only direct syscalls and async-signal-safe libc calls execute
    // between fork and exec.
    // The already-open source directory is duplicated to one fixed descriptor;
    // every other non-stdio descriptor remains close-on-exec.
    unsafe {
        process.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != expected_parent_pid {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            // The prepared ruleset can itself occupy FD 3. Apply it before
            // dup2 replaces that descriptor with the admitted source. The
            // kernel retains the restriction after its ruleset FD is closed.
            lock_exec_process_privileges()?;
            install_identity_preserving_setgroups_filter()?;
            filesystem_domain.restrict_self()?;
            if source_fd != DIRECT_SHARE_SOURCE_FD
                && libc::dup2(source_fd, DIRECT_SHARE_SOURCE_FD) == -1
            {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(DIRECT_SHARE_SOURCE_FD, libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::syscall(
                libc::SYS_close_range,
                u32::try_from(DIRECT_SHARE_SOURCE_FD + 1).expect("fixed descriptor fits u32"),
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(process)
}

#[cfg(target_os = "linux")]
async fn stop_direct_share_process(process: &mut DirectShareProcess) -> Result<(), RunnerError> {
    if process
        .child
        .try_wait()
        .map_err(|_| RunnerError::VirtiofsdWait)?
        .is_none()
        && !signal_or_observe_exit(&process.process, Signal::TERM)?
        && !process.process.wait_exited(SIGNAL_STOP_TIMEOUT).await?
        && !signal_or_observe_exit(&process.process, Signal::KILL)?
        && !process.process.wait_exited(SIGNAL_STOP_TIMEOUT).await?
    {
        return Err(RunnerError::VirtiofsdKillTimeout);
    }
    process
        .child
        .wait()
        .await
        .map_err(|_| RunnerError::VirtiofsdWait)?;
    cleanup_direct_share_endpoints(&process.socket)?;
    Ok(())
}

async fn terminate_failed_launch(
    process: &LiveProcess,
    child: &mut impl ChildProcess,
) -> Result<(), RunnerError> {
    if child
        .try_wait_status()
        .map_err(|_| RunnerError::Wait)?
        .is_some()
    {
        return Ok(());
    }
    if process.signal(Signal::KILL).is_err() {
        // The unreaped Child still pins this exact PID, so Tokio's child-handle
        // signal is a safe fallback if the pidfd operation itself fails.
        child.start_kill_process().map_err(|_| RunnerError::Wait)?;
    }
    tokio::time::timeout(SIGNAL_STOP_TIMEOUT, child.wait_status())
        .await
        .map_err(|_| RunnerError::KillTimeout)?
        .map_err(|_| RunnerError::Wait)?;
    if !process.is_exited()? {
        return Err(RunnerError::KillTimeout);
    }
    Ok(())
}

async fn terminate_unadmitted_child(
    pid: u32,
    child: &mut impl ChildProcess,
) -> Result<(), RunnerError> {
    if child
        .try_wait_status()
        .map_err(|_| RunnerError::Wait)?
        .is_some()
    {
        return Ok(());
    }
    if signal_unreaped_child(pid, Signal::KILL).is_err() {
        // A Child that has not been waited cannot relinquish its numeric PID,
        // so this fallback cannot target a replacement process.
        child.start_kill_process().map_err(|_| RunnerError::Wait)?;
    }
    tokio::time::timeout(SIGNAL_STOP_TIMEOUT, child.wait_status())
        .await
        .map_err(|_| RunnerError::KillTimeout)?
        .map_err(|_| RunnerError::Wait)?;
    Ok(())
}

/// The error for a VMM that exited while its VM started. The macOS helper
/// binds its vsock socket before it starts the VM, so a start the framework
/// refuses is seen here, and its exit status names it (#4478).
fn vmm_start_exit(status: std::process::ExitStatus, otherwise: RunnerError) -> RunnerError {
    #[cfg(target_os = "macos")]
    if let Some(code) = crate::vz::start_refused_code(status) {
        return RunnerError::VmStartRefused(code);
    }
    #[cfg(not(target_os = "macos"))]
    let _ = status;
    otherwise
}

/// Darwin readiness: the helper bound its hybrid-vsock socket and is alive.
#[cfg(target_os = "macos")]
async fn wait_for_vsock_endpoint(
    paths: &VmPaths,
    process: &LiveProcess,
    daemon_vsock_port: u32,
) -> Result<(HybridVsockTarget, crate::host::path::SocketIdentity), RunnerError> {
    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    loop {
        if process.is_exited()? {
            return Err(RunnerError::ExitedDuringStart);
        }
        if paths.vsock_socket.exists() {
            // As on Linux, make the socket private before the target pins its
            // identity, so later connections revalidate the same object.
            let identity = set_socket_private(&paths.vsock_socket)?;
            let hybrid = HybridVsockTarget::new(paths.vsock_socket.clone(), daemon_vsock_port)?
                .with_expected_peer(process.identity().clone());
            return Ok((hybrid, identity));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(RunnerError::StartTimeout);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[cfg(target_os = "linux")]
async fn wait_for_endpoints(
    paths: &VmPaths,
    process: &LiveProcess,
    daemon_vsock_port: u32,
) -> Result<(ChApiClient, HybridVsockTarget), RunnerError> {
    wait_for_endpoints_with_timeout(paths, process, daemon_vsock_port, START_TIMEOUT).await
}

#[cfg(target_os = "linux")]
async fn wait_for_endpoints_with_timeout(
    paths: &VmPaths,
    process: &LiveProcess,
    daemon_vsock_port: u32,
    timeout: Duration,
) -> Result<(ChApiClient, HybridVsockTarget), RunnerError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut delay = crate::ch_api::SOCKET_POLL_INITIAL;
    loop {
        if process.is_exited()? {
            return Err(RunnerError::ExitedDuringStart);
        }
        if paths.api_socket.exists() && paths.vsock_socket.exists() {
            set_socket_private(&paths.api_socket)?;
            set_socket_private(&paths.vsock_socket)?;
            let expected_peer = process.identity().clone();
            let api =
                ChApiClient::new(&paths.api_socket)?.with_expected_peer(expected_peer.clone());
            let hybrid = HybridVsockTarget::new(paths.vsock_socket.clone(), daemon_vsock_port)?
                .with_expected_peer(expected_peer);
            return Ok((api, hybrid));
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(RunnerError::StartTimeout);
        }
        tokio::time::sleep(delay.min(deadline - now)).await;
        delay = crate::ch_api::next_socket_poll_delay(delay);
    }
}

/// How long a new runner waits for a previous runner's helper to stop its VM
/// and exit. The helper stops the VM as soon as it sees its parent exit.
#[cfg(target_os = "macos")]
const PREVIOUS_HELPER_EXIT_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(target_os = "macos")]
async fn lock_after_previous_helper(paths: &VmPaths) -> Result<VmLock, RunnerError> {
    let deadline = tokio::time::Instant::now() + PREVIOUS_HELPER_EXIT_TIMEOUT;
    loop {
        match paths.lock() {
            Err(StateError::AlreadyLocked) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(StateError::AlreadyLocked) => {
                let pid = PersistedVmState::read(&paths.state_file)
                    .map(|state| state.process.pid)
                    .unwrap_or(0);
                return Err(RunnerError::OrphanedVmm(pid));
            }
            result => return result.map_err(Into::into),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RunnerError {
    #[error(
        "Docker is enabled but the workspace image has no Docker tooling (dockerd, xtables-nft-multi); create with --no-docker or choose an image that includes Docker"
    )]
    GuestDockerToolingMissing,
    #[error(
        "the VM could not install the workspace image (guest setup failed); try another image or a current release of it"
    )]
    GuestSetupFailed,
    #[error("the workspace could not start inside the VM (guest workspace startup failed)")]
    GuestWorkspaceFailed,
    #[error("the workspace could not start inside the VM (guest workspace startup failed: {0})")]
    GuestWorkspaceStageFailed(&'static str),
    #[cfg(target_os = "macos")]
    #[error(
        "a previous VM helper (pid {0}) is still running after its runner exited; it is never adopted, so stop that process and start again"
    )]
    OrphanedVmm(u32),
    #[cfg(target_os = "macos")]
    #[error("macOS refused to start the VM (Virtualization.framework error {0})")]
    VmStartRefused(u8),
    #[cfg(target_os = "macos")]
    #[error("the VM helper's control channel failed: {0}")]
    VzControl(&'static str),
    #[cfg(target_os = "macos")]
    #[error(
        "this VM's kept machine identifier ({}) is unreadable; its VM checkpoints can only restore with it",
        crate::vz::MACHINE_IDENTIFIER_NAME
    )]
    VzMachineIdentifier,
    #[error("cw runtime catalog attachment changed or its live disk is invalid")]
    CwRuntimeDiskChanged,
    #[error(transparent)]
    CwRuntime(#[from] CwRuntimeError),
    #[error(transparent)]
    ImageDisk(#[from] ImageDiskError),
    #[error("invalid VM create request")]
    InvalidRequest,
    #[error("VM checkpoint: {0}")]
    Checkpoint(&'static str),
    #[error("VM checkpoint: {0}")]
    RestoreImageDisk(#[from] checkpoint::RestoreImageDiskError),
    #[error(
        "artifact lock and artifact directory must be siblings beneath one canonical private parent"
    )]
    InvalidArtifactStagingLayout,
    #[error(transparent)]
    Artifact(#[from] ArtifactError),
    #[error(transparent)]
    Path(#[from] PathError),
    #[error(transparent)]
    State(#[from] StateError),
    #[cfg(target_os = "linux")]
    #[error(transparent)]
    Preflight(#[from] PreflightError),
    #[error(transparent)]
    Recovery(#[from] RecoveryError),
    #[cfg(target_os = "linux")]
    #[error(transparent)]
    Config(#[from] CloudHypervisorConfigError),
    #[cfg(target_os = "linux")]
    #[error(transparent)]
    Api(#[from] ChApiError),
    #[error(transparent)]
    HybridVsock(#[from] HybridVsockError),
    #[error("guest seed is invalid")]
    Seed(#[from] codewire_vmm_guest_probe::SeedError),
    #[error("one-boot guest seed is missing after daemon readiness")]
    MissingSeedAfterReadiness,
    #[error("one-boot guest setup pack is missing after daemon readiness")]
    MissingSetupAfterReadiness,
    #[error("one-boot guest setup pack identity changed before VMM admission")]
    SetupDiskIdentityChanged,
    #[error("the preformatted ext4 state disk is absent; production prepare never formats disks")]
    MissingPreformattedStateDisk,
    #[error("the preformatted ext4 Docker data disk is absent; runner prepare never formats it")]
    MissingPreformattedDockerDisk,
    #[error("a Docker data disk exists although this environment has Docker disabled")]
    UnexpectedDockerDisk,
    #[error(
        "the preformatted ext4 root generation disk is absent; runner prepare never formats it"
    )]
    MissingPreformattedRootDisk,
    #[error(
        "existing state disk size differs from the requested immutable boot size ({current} != {requested}); resize is a separate stopped operation"
    )]
    StateDiskSizeMismatch { current: u64, requested: u64 },
    #[error(
        "existing Docker data disk size differs from the requested immutable boot size ({current} != {requested})"
    )]
    DockerDiskSizeMismatch { current: u64, requested: u64 },
    #[error(
        "existing root generation disk size differs from the requested immutable boot size ({current} != {requested})"
    )]
    RootDiskSizeMismatch { current: u64, requested: u64 },
    #[error("persisted root generation identity is incomplete or inconsistent")]
    PersistedRootGenerationMismatch,
    #[error("invalid state disk growth target {0}")]
    InvalidDiskGrowth(u64),
    #[error("state disk shrink is unsupported ({current} -> {requested})")]
    DiskShrinkUnsupported { current: u64, requested: u64 },
    #[error("state disk identity changed during growth: {0}")]
    StateDiskGrowthIdentityMismatch(PathBuf),
    #[cfg_attr(
        target_os = "linux",
        error(
            "e2fsck is unavailable; install your distribution's e2fsprogs package (cw looks in /usr/sbin and /usr/bin)"
        )
    )]
    #[cfg_attr(
        target_os = "macos",
        error(
            "the local VM runtime's e2fsck is missing or changed; reinstall the local VM runtime: cw setup --local --replace"
        )
    )]
    E2fsckUnavailable,
    #[error("e2fsck failed with status {0:?}")]
    E2fsckFailed(Option<i32>),
    #[cfg_attr(
        target_os = "linux",
        error(
            "resize2fs is unavailable; install your distribution's e2fsprogs package (cw looks in /usr/sbin and /usr/bin)"
        )
    )]
    #[cfg_attr(
        target_os = "macos",
        error(
            "the local VM runtime's resize2fs is missing or changed; reinstall the local VM runtime: cw setup --local --replace"
        )
    )]
    Resize2fsUnavailable,
    #[error("resize2fs failed with status {0:?}")]
    Resize2fsFailed(Option<i32>),
    #[error("could not run {program} confined to the state disk: {source}")]
    DiskToolConfinement {
        program: &'static str,
        #[source]
        source: io::Error,
    },
    #[error(
        "VM generation must advance beyond persisted generation {previous} (requested {requested})"
    )]
    GenerationNotAdvanced { previous: u64, requested: u64 },
    #[error("Cloud Hypervisor process spawn failed: {0}")]
    Spawn(#[source] io::Error),
    #[error("Cloud Hypervisor exited during startup")]
    ExitedDuringStart,
    #[error("Cloud Hypervisor startup timed out")]
    StartTimeout,
    #[error("direct shares require the locked virtiofsd artifact")]
    VirtiofsdUnavailable,
    #[error("direct-share source changed before launch")]
    DirectShareChanged,
    #[error("virtiofsd process spawn failed")]
    VirtiofsdSpawn,
    #[error("virtiofsd filesystem confinement could not be prepared or installed")]
    VirtiofsdConfinement,
    #[error("virtiofsd exited during startup")]
    VirtiofsdExitedDuringStart,
    #[error("virtiofsd did not publish its private socket before the startup deadline")]
    VirtiofsdStartTimeout,
    #[error("virtiofsd published an invalid private pid file")]
    VirtiofsdPidFile,
    #[error("virtiofsd process wait failed")]
    VirtiofsdWait,
    #[error("virtiofsd process did not stop")]
    VirtiofsdKillTimeout,
    #[error("network worker executable or lifecycle state is invalid")]
    InvalidNetworkWorker,
    #[error("network worker process spawn failed")]
    NetworkWorkerSpawn,
    #[error("network worker did not attach before the guest startup deadline")]
    NetworkWorkerStartTimeout,
    #[error("network worker private bootstrap failed")]
    NetworkWorkerBootstrap,
    #[error("network worker startup failed: {0:?}")]
    NetworkWorkerStartup(NetworkWorkerStartupFailure),
    #[error("wait for network worker failed")]
    NetworkWorkerWait,
    #[error("network worker did not exit after pidfd SIGKILL")]
    NetworkWorkerKillTimeout,
    #[error("local loopback host port {0} is unavailable")]
    HostPortUnavailable(u16),
    #[error("ingress forwarding control failed")]
    IngressControl,
    /// The running egress broker did not acknowledge a policy replacement;
    /// its control channel is closed, so it fails closed (#2537).
    #[error("egress broker policy control failed")]
    EgressPolicyControl,
    #[error("egress broker process spawn failed")]
    EgressBrokerSpawn,
    /// The boot's front door failed at a fixed stage (#3999).
    #[error(transparent)]
    FrontDoor(#[from] FrontDoorFailure),
    #[error("egress broker did not become ready before the startup deadline")]
    EgressBrokerStartTimeout,
    #[error("egress broker private bootstrap failed")]
    EgressBrokerBootstrap,
    #[error(transparent)]
    Interception(#[from] InterceptRefusal),
    #[error("egress broker startup failed: {0:?}")]
    EgressBrokerStartup(EgressBrokerStartupFailure),
    #[error("wait for egress broker failed")]
    EgressBrokerWait,
    #[error("egress broker did not exit after pidfd SIGKILL")]
    EgressBrokerKillTimeout,
    #[error("Mesh transport process spawn failed")]
    MeshTransportSpawn,
    #[error("Mesh transport did not become ready before the startup deadline")]
    MeshTransportStartTimeout,
    #[error("Mesh transport private bootstrap failed")]
    MeshTransportBootstrap,
    #[error("Mesh transport startup failed: {0:?}")]
    MeshTransportStartup(MeshTransportStartupFailure),
    #[error("Mesh enrollment broker process spawn failed")]
    MeshEnrollmentBrokerSpawn,
    #[error("Mesh enrollment broker did not become ready before the startup deadline")]
    MeshEnrollmentBrokerStartTimeout,
    #[error("Mesh enrollment broker private bootstrap failed")]
    MeshEnrollmentBrokerBootstrap,
    #[error("Mesh enrollment broker startup failed: {0:?}")]
    MeshEnrollmentBrokerStartup(MeshEnrollmentStartupFailure),
    #[error("wait for isolated Mesh process failed")]
    MeshProcessWait,
    #[error("isolated Mesh process did not exit after pidfd SIGKILL")]
    MeshProcessKillTimeout,
    #[error("wait for Cloud Hypervisor failed")]
    Wait,
    #[error("Cloud Hypervisor did not exit after pidfd SIGKILL")]
    KillTimeout,
    #[error("authenticated guest poweroff request failed")]
    GuestPoweroff,
    #[error("VM is still running")]
    VmStillRunning,
    #[error("persisted VM identity does not match its directory")]
    PersistedIdentityMismatch,
    #[error("filesystem operation failed for {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
}

impl RunnerError {
    /// This error's variant as a fixed name for a diagnostic log line: never
    /// its message, a path or a value. A Cloud Hypervisor API failure names
    /// which one it was, because a request that timed out and a connection
    /// that was refused have different causes.
    pub(crate) fn variant_name(&self) -> &'static str {
        match self {
            Self::GuestDockerToolingMissing => "guest_docker_tooling_missing",
            Self::GuestSetupFailed => "guest_setup_failed",
            Self::GuestWorkspaceFailed | Self::GuestWorkspaceStageFailed(_) => {
                "guest_workspace_failed"
            }
            #[cfg(target_os = "macos")]
            Self::OrphanedVmm(_) => "orphaned_vmm",
            #[cfg(target_os = "macos")]
            Self::VmStartRefused(_) => "vm_start_refused",
            #[cfg(target_os = "macos")]
            Self::VzControl(_) => "vz_control",
            #[cfg(target_os = "macos")]
            Self::VzMachineIdentifier => "vz_machine_identifier",
            Self::CwRuntimeDiskChanged => "cw_runtime_disk_changed",
            Self::CwRuntime(_) => "cw_runtime",
            Self::ImageDisk(_) => "image_disk",
            Self::InvalidRequest => "invalid_request",
            Self::Checkpoint(_) => "checkpoint",
            Self::RestoreImageDisk(_) => "restore_image_disk",
            Self::InvalidArtifactStagingLayout => "invalid_artifact_staging_layout",
            Self::Artifact(_) => "artifact",
            Self::Path(_) => "path",
            Self::State(_) => "state",
            #[cfg(target_os = "linux")]
            Self::Preflight(_) => "preflight",
            Self::Recovery(_) => "recovery",
            #[cfg(target_os = "linux")]
            Self::Config(_) => "config",
            #[cfg(target_os = "linux")]
            Self::Api(error) => error.variant_name(),
            Self::HybridVsock(_) => "hybrid_vsock",
            Self::Seed(_) => "seed",
            Self::MissingSeedAfterReadiness => "missing_seed_after_readiness",
            Self::MissingSetupAfterReadiness => "missing_setup_after_readiness",
            Self::SetupDiskIdentityChanged => "setup_disk_identity_changed",
            Self::MissingPreformattedStateDisk => "missing_preformatted_state_disk",
            Self::MissingPreformattedDockerDisk => "missing_preformatted_docker_disk",
            Self::UnexpectedDockerDisk => "unexpected_docker_disk",
            Self::MissingPreformattedRootDisk => "missing_preformatted_root_disk",
            Self::StateDiskSizeMismatch { .. } => "state_disk_size_mismatch",
            Self::DockerDiskSizeMismatch { .. } => "docker_disk_size_mismatch",
            Self::RootDiskSizeMismatch { .. } => "root_disk_size_mismatch",
            Self::PersistedRootGenerationMismatch => "persisted_root_generation_mismatch",
            Self::InvalidDiskGrowth(_) => "invalid_disk_growth",
            Self::DiskShrinkUnsupported { .. } => "disk_shrink_unsupported",
            Self::StateDiskGrowthIdentityMismatch(_) => "state_disk_growth_identity_mismatch",
            Self::E2fsckUnavailable => "e2fsck_unavailable",
            Self::E2fsckFailed(_) => "e2fsck_failed",
            Self::Resize2fsUnavailable => "resize2fs_unavailable",
            Self::Resize2fsFailed(_) => "resize2fs_failed",
            Self::DiskToolConfinement { .. } => "disk_tool_confinement",
            Self::GenerationNotAdvanced { .. } => "generation_not_advanced",
            Self::Spawn(_) => "spawn",
            Self::ExitedDuringStart => "exited_during_start",
            Self::StartTimeout => "start_timeout",
            Self::VirtiofsdUnavailable => "virtiofsd_unavailable",
            Self::DirectShareChanged => "direct_share_changed",
            Self::VirtiofsdSpawn => "virtiofsd_spawn",
            Self::VirtiofsdConfinement => "virtiofsd_confinement",
            Self::VirtiofsdExitedDuringStart => "virtiofsd_exited_during_start",
            Self::VirtiofsdStartTimeout => "virtiofsd_start_timeout",
            Self::VirtiofsdPidFile => "virtiofsd_pid_file",
            Self::VirtiofsdWait => "virtiofsd_wait",
            Self::VirtiofsdKillTimeout => "virtiofsd_kill_timeout",
            Self::InvalidNetworkWorker => "invalid_network_worker",
            Self::NetworkWorkerSpawn => "network_worker_spawn",
            Self::NetworkWorkerStartTimeout => "network_worker_start_timeout",
            Self::NetworkWorkerBootstrap => "network_worker_bootstrap",
            Self::NetworkWorkerStartup(_) => "network_worker_startup",
            Self::NetworkWorkerWait => "network_worker_wait",
            Self::NetworkWorkerKillTimeout => "network_worker_kill_timeout",
            Self::HostPortUnavailable(_) => "host_port_unavailable",
            Self::IngressControl => "ingress_control",
            Self::EgressPolicyControl => "egress_policy_control",
            Self::EgressBrokerSpawn => "egress_broker_spawn",
            Self::EgressBrokerStartTimeout => "egress_broker_start_timeout",
            Self::EgressBrokerBootstrap => "egress_broker_bootstrap",
            Self::Interception(refusal) => refusal.code(),
            Self::EgressBrokerStartup(_) => "egress_broker_startup",
            Self::EgressBrokerWait => "egress_broker_wait",
            Self::EgressBrokerKillTimeout => "egress_broker_kill_timeout",
            Self::FrontDoor(failure) => failure.runner_error_code(),
            Self::MeshTransportSpawn => "mesh_transport_spawn",
            Self::MeshTransportStartTimeout => "mesh_transport_start_timeout",
            Self::MeshTransportBootstrap => "mesh_transport_bootstrap",
            Self::MeshTransportStartup(_) => "mesh_transport_startup",
            Self::MeshEnrollmentBrokerSpawn => "mesh_enrollment_broker_spawn",
            Self::MeshEnrollmentBrokerStartTimeout => "mesh_enrollment_broker_start_timeout",
            Self::MeshEnrollmentBrokerBootstrap => "mesh_enrollment_broker_bootstrap",
            Self::MeshEnrollmentBrokerStartup(_) => "mesh_enrollment_broker_startup",
            Self::MeshProcessWait => "mesh_process_wait",
            Self::MeshProcessKillTimeout => "mesh_process_kill_timeout",
            Self::Wait => "wait",
            Self::KillTimeout => "kill_timeout",
            Self::GuestPoweroff => "guest_poweroff",
            Self::VmStillRunning => "vm_still_running",
            Self::PersistedIdentityMismatch => "persisted_identity_mismatch",
            Self::Io { .. } => "io",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_loopback::tests::in_process_daemon;
    use crate::host_port::tests::{free_loopback_port, once_released};

    /// Bounds a wait that its own event ends: a fixture child's exit, a host
    /// listener's release, a forwarded frame or descriptor, or a task
    /// finishing. The bound only turns a hang into a failure. Bounds of 1 and
    /// 2 s failed on slow CI slots that stalled I/O (#3239, #3277).
    const HANG_GUARD: Duration = Duration::from_secs(120);

    use std::fs;
    use std::io::{Seek, SeekFrom, Write};
    use std::net::SocketAddrV4;
    #[cfg(target_os = "linux")]
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    use crate::artifact::AdmittedArtifact;
    #[cfg(target_os = "linux")]
    use crate::direct_share::admit_direct_share;
    use crate::host::path::{FileIdentity, current_uid, set_socket_private};
    use crate::host::process::ProcessIdentity;
    use crate::host_port::RESERVED_GUEST_DAEMON_PORT;
    use crate::mesh_ingress::{MESH_INGRESS_CONTROL_FRAME_LEN, MeshIngressControlReceiver};
    use crate::network_worker::receive_mesh_ingress_descriptor;
    use crate::state::{PERSISTED_STATE_SCHEMA_VERSION, RootGenerationPaths, VmPhase};
    #[cfg(target_os = "linux")]
    use codewire_vmm_guest_probe::DirectShareMount;

    fn test_runner() -> (tempfile::TempDir, CloudHypervisorRunner) {
        let parent = tempfile::tempdir().unwrap();
        let state_path = parent.path().join("state");
        fs::create_dir(&state_path).unwrap();
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o700)).unwrap();
        let artifact = AdmittedArtifact::for_test("/nonexistent/test-artifact");
        let runner = CloudHypervisorRunner {
            state_root: PrivateRoot::open(&state_path).unwrap(),
            cw_runtime_root: None,
            pre_admitted_cw_runtime: None,
            artifacts: AdmittedArtifacts::for_test(artifact.clone(), artifact.clone(), artifact),
            #[cfg(target_os = "linux")]
            isolate_vmm_netns: false,
            #[cfg(target_os = "linux")]
            vmm_netns_launcher: None,
            #[cfg(target_os = "linux")]
            live_resize_headroom: false,
            #[cfg(target_os = "linux")]
            state_disk_direct: false,
            #[cfg(target_os = "linux")]
            state_disk_io_uring: false,
            #[cfg(target_os = "linux")]
            disk_rate_limiter: None,
            #[cfg(target_os = "linux")]
            hotplug_volumes_dir: None,
            #[cfg(target_os = "linux")]
            pvh_kernel_path: None,
            #[cfg(target_os = "macos")]
            vz_protocol: crate::vz::ProtocolCache::default(),
        };
        (parent, runner)
    }

    fn persisted_starting_state(vm_id: Uuid, process: &LiveProcess) -> PersistedVmState {
        PersistedVmState {
            intercept: false,
            schema_version: PERSISTED_STATE_SCHEMA_VERSION,
            vm_id,
            generation: 1,
            vsock_cid: 7,
            daemon_vsock_port: 7_777,
            phase: VmPhase::Starting,
            process: process.identity().clone(),
            state_disk: StateDiskIdentity {
                file: FileIdentity {
                    device: 1,
                    inode: 2,
                    size: MINIMUM_STATE_DISK_BYTES,
                    uid: current_uid(),
                    mode: 0o100600,
                    links: 1,
                    pin: Default::default(),
                },
                filesystem_uuid: Uuid::new_v4(),
            },
            docker_disk: None,
            root_generation: None,
            root_disk: None,
            unified_disk: false,
            cw_runtime_disk: None,
            cw_runtime_moved_from_generation: None,
            api_socket: None,
            vsock_socket: None,
        }
    }

    fn write_test_ext4(path: &Path, filesystem_uuid: Uuid) {
        let mut disk = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        disk.set_len(MINIMUM_STATE_DISK_BYTES).unwrap();
        let mut superblock = [0_u8; 1024];
        superblock[0x38..0x3a].copy_from_slice(&[0x53, 0xef]);
        superblock[0x68..0x78].copy_from_slice(filesystem_uuid.as_bytes());
        disk.seek(SeekFrom::Start(1024)).unwrap();
        disk.write_all(&superblock).unwrap();
        disk.sync_all().unwrap();
    }

    pub(super) fn request(vcpus: u8, memory_mib: u32) -> CreateVmRequest {
        CreateVmRequest {
            cw_runtime_catalog_generation: None,
            cw_runtime_moved_from_generation: None,
            checkpoint: None,
            image_disk: None,
            network_policy: CompiledPolicy::open(),
            udp_peers: Vec::new(),
            intercepts: InterceptSet::default(),
            credential_placeholders: Default::default(),
            bound_secrets: BootRecords::default(),
            vm_id: Uuid::new_v4(),
            generation: 1,
            vsock_cid: 7,
            daemon_vsock_port: 7_777,
            state_disk_bytes: MINIMUM_STATE_DISK_BYTES,
            docker_disk_bytes: None,
            root_generation: "a".repeat(64),
            root_disk_bytes: MINIMUM_ROOT_DISK_BYTES,
            unified_disk: false,
            state_disk_block_device: None,
            extra_volumes: Vec::new(),
            erofs_layer_disks: Vec::new(),
            vcpus,
            memory_mib,
            setup: None,
            host_ports: Vec::new(),
            mesh: None,
            direct_shares: Vec::new(),
            skill_snapshot_sha256: None,
            environment_projection_sha256: None,
            managed_credential_clients: codewire_access::ManagedCredentialClients::default(),
            sandbox_server_url: None,
            nested_kvm: false,
        }
    }

    async fn wait_for_exec(pid: u32, executable: &Path) {
        tokio::time::timeout(HANG_GUARD, async {
            loop {
                #[cfg(target_os = "linux")]
                let current = fs::read_link(format!("/proc/{pid}/exe")).ok();
                #[cfg(target_os = "macos")]
                let current = ProcessIdentity::capture(pid)
                    .ok()
                    .map(|identity| identity.executable);
                if current.as_deref() == Some(executable) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("child did not reach its expected executable");
    }

    /// #4646: a request names an image disk by id and build id only, and
    /// the seed it boots with tells the guest to mount one.
    #[test]
    fn an_image_disk_request_is_exact_and_its_seed_asks_for_the_disk() {
        let mut valid = request(1, 512);
        let seed = |request: &CreateVmRequest| {
            boot_seed::boot_seed(request, &"s".repeat(64), None, false, None, false, None).unwrap()
        };
        assert!(!seed(&valid).image_disk());
        valid.image_disk = Some(ImageDiskAttachment::Stored {
            image_disk_id: "d".repeat(64),
            build_id: "e".repeat(32),
        });
        assert!(validate_request(&valid).is_ok());
        assert!(seed(&valid).image_disk());
        for (image_disk_id, build_id) in [
            ("D".repeat(64), "e".repeat(32)),
            ("../disk".to_owned(), "e".repeat(32)),
            ("d".repeat(64), "e".repeat(31)),
            ("d".repeat(64), String::new()),
        ] {
            valid.image_disk = Some(ImageDiskAttachment::Stored {
                image_disk_id,
                build_id,
            });
            assert!(matches!(
                validate_request(&valid),
                Err(RunnerError::InvalidRequest)
            ));
        }
    }

    #[test]
    fn cw_runtime_request_and_seed_bind_the_same_catalog() {
        let mut valid = request(1, 512);
        assert!(validate_request(&valid).is_ok());
        valid.cw_runtime_catalog_generation = Some("b".repeat(64));
        assert!(validate_request(&valid).is_ok());
        for invalid in [
            String::new(),
            "B".repeat(64),
            "b".repeat(63),
            "../runtime".to_owned(),
        ] {
            valid.cw_runtime_catalog_generation = Some(invalid);
            assert!(matches!(
                validate_request(&valid),
                Err(RunnerError::InvalidRequest)
            ));
        }
        let task = tempfile::tempdir().unwrap();
        std::fs::set_permissions(task.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = task.path().join("seed.raw");
        let hash = Sha256Value::parse_hex(&"b".repeat(64)).unwrap();
        let seed = Seed::new(Uuid::new_v4(), 1, 7777, "s".repeat(64))
            .unwrap()
            .with_cw_runtime_catalog_sha256(hash);
        publish_seed(&path, &seed.encode()).unwrap();
        validate_seed_file(&path, Some(&"b".repeat(64))).unwrap();
        assert!(matches!(
            validate_seed_file(&path, None),
            Err(RunnerError::CwRuntimeDiskChanged)
        ));
        assert!(matches!(
            validate_seed_file(&path, Some(&"c".repeat(64))),
            Err(RunnerError::CwRuntimeDiskChanged)
        ));
    }

    async fn spawn_admitted_sleep(duration: &str) -> (tokio::process::Child, LiveProcess) {
        #[cfg(target_os = "linux")]
        let executable = std::fs::canonicalize("/usr/bin/sleep").unwrap();
        #[cfg(target_os = "macos")]
        let executable = std::fs::canonicalize("/bin/sleep").unwrap();
        let mut command = crate::swept_tokio_command(&executable, &[]);
        let child = command
            .arg(duration)
            .env_clear()
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        wait_for_exec(pid, &executable).await;
        let process = LiveProcess::capture_child(pid, &executable).unwrap();
        (child, process)
    }

    async fn serve_progress_fixture(
        listener: tokio::net::UnixListener,
        token: &'static str,
        vm_id: Uuid,
        generation: u64,
        stages: Vec<GuestBootStage>,
    ) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut connect = Vec::new();
        loop {
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.unwrap();
            connect.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        assert_eq!(
            connect,
            format!("CONNECT {GUEST_PROGRESS_VSOCK_PORT}\n").as_bytes()
        );
        stream
            .write_all(format!("OK {GUEST_PROGRESS_VSOCK_PORT}\n").as_bytes())
            .await
            .unwrap();
        let mut request = [0_u8; codewire_vmm_guest_probe::PROGRESS_REQUEST_LEN];
        stream.read_exact(&mut request).await.unwrap();
        let request = ProgressRequest::decode(&request).unwrap();
        assert_eq!(request.vm_id, vm_id);
        assert_eq!(request.generation, generation);
        for (index, stage) in stages.into_iter().enumerate() {
            let frame = ProgressFrame {
                vm_id,
                generation,
                sequence: index as u64 + 1,
                stage,
            }
            .encode(&request.challenge, token)
            .unwrap();
            stream.write_all(&frame).await.unwrap();
        }
    }

    #[tokio::test]
    async fn network_worker_waits_for_authenticated_guest_network_readiness() {
        const TOKEN: &str = "network-progress-test-token-0123456789abcdef";
        let temporary = tempfile::tempdir().unwrap();
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let socket = temporary.path().join("hybrid.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        set_socket_private(&socket).unwrap();
        let target = HybridVsockTarget::new(socket, 7_777).unwrap();
        let vm_id = Uuid::new_v4();
        let server = tokio::spawn(serve_progress_fixture(
            listener,
            TOKEN,
            vm_id,
            9,
            vec![
                GuestBootStage::WorkspacePlanReady,
                GuestBootStage::RootGenerationReady,
            ],
        ));

        assert_eq!(
            wait_for_network_progress_attempt(
                &target,
                TOKEN,
                vm_id,
                9,
                tokio::time::Instant::now() + HANG_GUARD,
                NetworkProgressGoal::NetworkReady,
                None,
            )
            .await
            .unwrap(),
            GuestBootStage::RootGenerationReady
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn network_worker_reports_authenticated_guest_startup_failure() {
        const TOKEN: &str = "network-progress-test-token-0123456789abcdef";
        let temporary = tempfile::tempdir().unwrap();
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let socket = temporary.path().join("hybrid.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        set_socket_private(&socket).unwrap();
        let target = HybridVsockTarget::new(socket, 7_777).unwrap();
        let vm_id = Uuid::new_v4();
        let server = tokio::spawn(serve_progress_fixture(
            listener,
            TOKEN,
            vm_id,
            9,
            vec![GuestBootStage::WorkspaceFailed],
        ));

        assert_eq!(
            wait_for_network_progress_attempt(
                &target,
                TOKEN,
                vm_id,
                9,
                tokio::time::Instant::now() + HANG_GUARD,
                NetworkProgressGoal::Terminal,
                None,
            )
            .await,
            Ok(GuestBootStage::WorkspaceFailed)
        );
        server.await.unwrap();
    }

    /// A guest that fails before network readiness reports its own failure,
    /// never a network worker bootstrap fault: the worker has not started
    /// (#3322). An image the guest cannot install failed create with
    /// `network_worker_bootstrap`.
    #[tokio::test]
    async fn guest_failure_before_network_readiness_names_the_guest_failure() {
        const TOKEN: &str = "network-progress-test-token-0123456789abcdef";
        for (stage, expected) in [
            (GuestBootStage::SetupFailed, "guest_setup_failed"),
            (GuestBootStage::WorkspaceFailed, "guest_workspace_failed"),
            (
                GuestBootStage::DockerToolingMissing,
                "guest_docker_tooling_missing",
            ),
        ] {
            let temporary = tempfile::tempdir().unwrap();
            fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let socket = temporary.path().join("hybrid.sock");
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            set_socket_private(&socket).unwrap();
            let target = HybridVsockTarget::new(socket, 7_777).unwrap();
            let vm_id = Uuid::new_v4();
            let server = tokio::spawn(serve_progress_fixture(
                listener,
                TOKEN,
                vm_id,
                9,
                vec![GuestBootStage::RootMounted, stage],
            ));

            let reported = wait_for_network_progress_attempt(
                &target,
                TOKEN,
                vm_id,
                9,
                tokio::time::Instant::now() + HANG_GUARD,
                NetworkProgressGoal::NetworkReady,
                None,
            )
            .await
            .unwrap();
            assert_eq!(reported, stage);
            let error = guest_readiness_failure(reported);
            assert!(!matches!(error, RunnerError::NetworkWorkerBootstrap));
            assert_eq!(error.variant_name(), expected);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn network_worker_status_reader_preserves_the_staged_socket() {
        let (mut runner, mut worker) = tokio::net::UnixStream::pair().unwrap();
        worker.write_all(WORKER_PREPARED_MESSAGE).await.unwrap();
        worker.write_all(WORKER_BROKER_READY_MESSAGE).await.unwrap();
        worker
            .write_all(crate::network_worker::WORKER_READY_MESSAGE)
            .await
            .unwrap();

        let deadline = tokio::time::Instant::now() + HANG_GUARD;
        assert_eq!(
            read_worker_status_frame(&mut runner, deadline)
                .await
                .unwrap(),
            WORKER_PREPARED_MESSAGE
        );
        assert_eq!(
            read_worker_status_frame(&mut runner, deadline)
                .await
                .unwrap(),
            WORKER_BROKER_READY_MESSAGE
        );
        assert_eq!(
            read_worker_status_frame(&mut runner, deadline)
                .await
                .unwrap(),
            crate::network_worker::WORKER_READY_MESSAGE
        );
    }

    #[tokio::test]
    async fn egress_broker_status_reader_is_exact_and_bounded() {
        let (mut runner, mut broker) = tokio::net::UnixStream::pair().unwrap();
        broker
            .write_all(EGRESS_BROKER_PREPARED_MESSAGE)
            .await
            .unwrap();
        broker.write_all(EGRESS_BROKER_READY_MESSAGE).await.unwrap();
        let deadline = tokio::time::Instant::now() + HANG_GUARD;
        assert_eq!(
            read_egress_broker_status_frame(&mut runner, deadline)
                .await
                .unwrap(),
            EGRESS_BROKER_PREPARED_MESSAGE
        );
        assert_eq!(
            read_egress_broker_status_frame(&mut runner, deadline)
                .await
                .unwrap(),
            EGRESS_BROKER_READY_MESSAGE
        );

        broker
            .write_all(&[b'x'; EGRESS_BROKER_STATUS_MAX_BYTES + 1])
            .await
            .unwrap();
        assert!(matches!(
            read_egress_broker_status_frame(&mut runner, deadline).await,
            Err(RunnerError::EgressBrokerBootstrap)
        ));
    }

    #[tokio::test]
    async fn network_worker_status_reader_rejects_oversized_frames() {
        let (mut runner, mut worker) = tokio::net::UnixStream::pair().unwrap();
        worker
            .write_all(&[b'x'; WORKER_STATUS_MAX_BYTES + 1])
            .await
            .unwrap();
        assert!(matches!(
            read_worker_status_frame(&mut runner, tokio::time::Instant::now() + HANG_GUARD,).await,
            Err(RunnerError::NetworkWorkerBootstrap)
        ));
    }

    #[test]
    fn network_stack_attachment_budgets_each_isolated_process_phase() {
        assert!(
            EGRESS_BROKER_READY_TIMEOUT > EGRESS_BROKER_CONFINEMENT_ADMISSION_TIMEOUT,
            "the runner must retain a margin around the child's executable-admission window"
        );
        assert_eq!(
            network_stack_attach_timeout(Duration::from_secs(1), NetworkWorkerMode::Product),
            Duration::from_secs(2)
        );
        assert_eq!(
            network_stack_attach_timeout(Duration::from_secs(15), NetworkWorkerMode::Product),
            Duration::from_secs(30)
        );
        assert!(
            network_stack_attach_timeout(Duration::from_secs(15), NetworkWorkerMode::Product)
                > EGRESS_BROKER_READY_TIMEOUT
        );
        assert!(
            MESH_STACK_ATTACH_TIMEOUT
                > crate::mesh_process::MESH_TRANSPORT_CONFINEMENT_ADMISSION_TIMEOUT,
            "the Mesh stack must retain a margin around exact child admission"
        );
        assert!(
            crate::mesh_process::MESH_TRANSPORT_CONFINEMENT_ADMISSION_TIMEOUT
                >= crate::mesh_enrollment::MESH_ENROLLMENT_CONFINEMENT_ADMISSION_TIMEOUT
                    .saturating_mul(2),
            "transport admission must cover its own and the enrollment child's exact captures"
        );
        assert_eq!(
            network_stack_attach_timeout(Duration::from_secs(20 * 60), NetworkWorkerMode::Product),
            Duration::from_secs(40)
        );
        assert!(
            Duration::from_secs(codewire_vmm_guest_probe::NETWORK_HOST_READY_TIMEOUT_SECONDS)
                > network_stack_attach_timeout(
                    Duration::from_secs(20 * 60),
                    NetworkWorkerMode::Product,
                ),
            "the guest must outlive the complete bounded host attachment window"
        );
        assert_eq!(
            network_stack_attach_timeout(
                Duration::from_secs(1),
                NetworkWorkerMode::InjectedVerification
            ),
            Duration::from_secs(1)
        );
        assert_eq!(
            network_stack_attach_timeout(
                Duration::from_secs(20 * 60),
                NetworkWorkerMode::InjectedVerification
            ),
            NETWORK_WORKER_ATTACH_TIMEOUT
        );
    }

    #[tokio::test]
    async fn network_stack_stop_reaps_worker_broker_and_mesh_independently() {
        let (worker_child, worker_process) = spawn_admitted_sleep("30").await;
        let (broker_child, broker_process) = spawn_admitted_sleep("30").await;
        let (mesh_child, mesh_process) = spawn_admitted_sleep("30").await;
        let mesh_receiver =
            tokio::spawn(async { std::future::pending::<Result<(), MeshTransportError>>().await });
        let mut stack = NetworkWorkerProcess {
            child: worker_child,
            process: worker_process,
            broker: Some(EgressBrokerProcess {
                child: broker_child,
                process: broker_process,
                host_addresses: None,
                policy_control: None,
                refusals: None,
                front_door_handoff: None,
            }),
            ingress_control: None,
            mesh_ingress_key: None,
            mesh_ingress_publisher: None,
            ingress_forwarder: None,
            udp_bridge: None,
            egress_status: Default::default(),
            host_port_commands: None,
            mesh_transport: Some(MeshTransportProcess {
                child: mesh_child,
                process: mesh_process,
                ingress_receiver: Some(mesh_receiver),
            }),
            executable: PathBuf::new(),
            mode: NetworkWorkerMode::Product,
            mesh_credential_roots: None,
        };

        stop_network_worker_process(&mut stack).await.unwrap();
        assert!(stack.child.try_wait().unwrap().is_some());
        assert!(stack.mesh_transport.is_none());
        let broker = stack.broker.as_mut().unwrap();
        assert!(broker.child.try_wait().unwrap().is_none());

        stop_egress_broker_process(broker).await.unwrap();
        assert!(broker.child.try_wait().unwrap().is_some());
    }

    #[tokio::test]
    async fn cleanup_reports_the_last_persisted_launch_generation() {
        let (_parent, runner) = test_runner();
        let vm_id = Uuid::new_v4();
        assert_eq!(
            runner.terminate_tracked_for_cleanup(vm_id).await.unwrap(),
            None
        );

        let paths = VmPaths::create(&runner.state_root, vm_id).unwrap();
        let (mut child, process) = spawn_admitted_sleep("30").await;
        child.start_kill().unwrap();
        child.wait().await.unwrap();
        persisted_starting_state(vm_id, &process)
            .write_atomic(&paths.state_file)
            .unwrap();

        assert_eq!(
            runner.terminate_tracked_for_cleanup(vm_id).await.unwrap(),
            Some(1)
        );
    }

    #[test]
    fn create_request_enforces_resource_bounds() {
        assert!(validate_request(&request(2, 16_384)).is_ok());
        assert!(matches!(
            validate_request(&request(0, 16_384)),
            Err(RunnerError::InvalidRequest)
        ));
        assert!(matches!(
            validate_request(&request(33, 16_384)),
            Err(RunnerError::InvalidRequest)
        ));
        assert!(matches!(
            validate_request(&request(2, 127)),
            Err(RunnerError::InvalidRequest)
        ));
        assert!(matches!(
            validate_request(&request(2, 65_537)),
            Err(RunnerError::InvalidRequest)
        ));

        let mut valid_docker = request(2, 16_384);
        valid_docker.docker_disk_bytes = Some(crate::state::MINIMUM_DOCKER_DISK_BYTES);
        assert!(validate_request(&valid_docker).is_ok());
        valid_docker.docker_disk_bytes = Some(crate::state::MINIMUM_DOCKER_DISK_BYTES - 1);
        assert!(matches!(
            validate_request(&valid_docker),
            Err(RunnerError::InvalidRequest)
        ));

        let mut valid_host_port = request(2, 16_384);
        valid_host_port.host_ports = vec![HostPortBinding::new(18_080, 3_000).unwrap()];
        assert!(validate_request(&valid_host_port).is_ok());

        let mut duplicate_host_port = request(2, 16_384);
        duplicate_host_port.host_ports = vec![
            HostPortBinding::new(18_080, 3_000).unwrap(),
            HostPortBinding::new(18_080, 3_001).unwrap(),
        ];
        assert!(matches!(
            validate_request(&duplicate_host_port),
            Err(RunnerError::InvalidRequest)
        ));

        let mut daemon_port = request(2, 16_384);
        daemon_port.host_ports = vec![HostPortBinding {
            host_port: 18_080,
            guest_port: RESERVED_GUEST_DAEMON_PORT,
        }];
        assert!(matches!(
            validate_request(&daemon_port),
            Err(RunnerError::InvalidRequest)
        ));

        let mut valid_mesh = request(2, 16_384);
        valid_mesh.mesh = Some(
            MeshAttachment::new(
                "https://mesh.example.test",
                "org",
                "network",
                "environment",
                [3_000, 8_080],
            )
            .unwrap(),
        );
        assert!(validate_request(&valid_mesh).is_ok());

        let mut noncanonical_mesh = valid_mesh;
        noncanonical_mesh
            .mesh
            .as_mut()
            .unwrap()
            .guest_ports
            .reverse();
        assert!(matches!(
            validate_request(&noncanonical_mesh),
            Err(RunnerError::InvalidRequest)
        ));
    }

    #[test]
    fn host_port_reservation_is_loopback_collision_safe_and_atomic() {
        let (first_port, blocked_port, blocker) = (20_000_u16..60_000)
            .find_map(|first_port| {
                let blocked_port = first_port.checked_add(1)?;
                let blocker = StdTcpListener::bind((Ipv4Addr::LOCALHOST, blocked_port)).ok()?;
                let first = StdTcpListener::bind((Ipv4Addr::LOCALHOST, first_port)).ok()?;
                drop(first);
                Some((first_port, blocked_port, blocker))
            })
            .expect("two adjacent loopback ports must be available for the collision fixture");
        let bindings = vec![
            HostPortBinding::new(first_port, 3_000).unwrap(),
            HostPortBinding::new(blocked_port, 3_001).unwrap(),
        ];

        // Each port just released may stay busy while a concurrent test's
        // forked child holds an inherited copy until it execs (#2678). Only
        // `first_port` may be busy for that reason, and only briefly: the
        // reservation must still fail at `blocked_port`.
        let deadline = std::time::Instant::now() + HANG_GUARD;
        loop {
            match reserve_host_ports(&bindings) {
                Err(RunnerError::HostPortUnavailable(port)) if port == blocked_port => break,
                Err(RunnerError::HostPortUnavailable(port))
                    if port == first_port && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(_) => panic!("a reservation including a held port succeeded"),
                Err(error) => panic!("the reservation did not fail at the held port: {error:?}"),
            }
        }
        let rebound = once_released(|| StdTcpListener::bind((Ipv4Addr::LOCALHOST, first_port)));
        assert_eq!(
            rebound.local_addr().unwrap(),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, first_port).into()
        );
        assert!(StdTcpListener::bind((Ipv4Addr::LOCALHOST, blocked_port)).is_err());
        drop(rebound);
        drop(blocker);

        let listeners = once_released(|| reserve_host_ports(&bindings));
        assert_eq!(listeners.len(), bindings.len());
        for (listener, binding) in listeners.iter().zip(bindings) {
            assert_eq!(listener.binding, binding);
            assert_eq!(
                listener.listener.local_addr().unwrap(),
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, binding.host_port).into()
            );
        }
    }

    #[tokio::test]
    async fn expected_ingress_forwarder_completion_defers_to_process_exit() {
        let mut forwarder = Some(tokio::spawn(async { Ok::<(), RunnerError>(()) }));
        tokio::time::timeout(HANG_GUARD, async {
            while !forwarder.as_ref().unwrap().is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        assert!(!take_ingress_forwarder_failure(&mut forwarder));
        assert!(forwarder.is_none());
    }

    #[tokio::test]
    async fn failed_ingress_forwarder_is_reported() {
        let mut forwarder = Some(tokio::spawn(async {
            Err::<(), RunnerError>(RunnerError::IngressControl)
        }));
        tokio::time::timeout(HANG_GUARD, async {
            while !forwarder.as_ref().unwrap().is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        assert!(take_ingress_forwarder_failure(&mut forwarder));
        assert!(forwarder.is_none());
    }

    #[tokio::test]
    async fn broker_loss_releases_host_ports_without_closing_mesh_ingress() {
        let (mut vmm_child, vmm) = spawn_admitted_sleep("30").await;
        let (mut worker_child, worker) = spawn_admitted_sleep("30").await;
        let (mut broker_child, broker) = spawn_admitted_sleep("30").await;
        let listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let host_port = listener.local_addr().unwrap().port();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let (control, worker_control) = StdUnixStream::pair().unwrap();
        control.set_nonblocking(true).unwrap();
        worker_control.set_nonblocking(true).unwrap();
        let control = tokio::net::UnixStream::from_std(control).unwrap();
        let mut worker_control = tokio::net::UnixStream::from_std(worker_control).unwrap();
        let (mesh_publisher, mesh_receiver) = mesh_ingress_channel(&[4_000]).unwrap();
        let vm_id = Uuid::new_v4();
        let mesh_key = [8_u8; MESH_INGRESS_CONTROL_KEY_LEN];
        let temp = tempfile::tempdir().unwrap();
        let mut forwarder = tokio::spawn(run_ingress_forwarder(
            control,
            Zeroizing::new(mesh_key),
            HostPortIngress {
                forwarder: HostPortForwarder::connected(in_process_daemon(temp.path()).await),
                listeners: vec![(listener, HostPortBinding::new(host_port, 3_000).unwrap())],
                commands: tokio::sync::mpsc::channel(1).1,
            },
            mesh_receiver,
            vec![
                (
                    HostPortDependency::Vmm,
                    vmm.duplicate_wait_descriptor().unwrap(),
                ),
                (
                    HostPortDependency::NetworkWorker,
                    worker.duplicate_wait_descriptor().unwrap(),
                ),
                (
                    HostPortDependency::EgressBroker,
                    broker.duplicate_wait_descriptor().unwrap(),
                ),
            ],
            MeshIngressPass::new(vm_id, 1, HANG_GUARD),
            Default::default(),
        ));

        broker.signal(Signal::KILL).unwrap();
        broker_child.wait().await.unwrap();
        let rebound = tokio::time::timeout(HANG_GUARD, async {
            loop {
                match StdTcpListener::bind((Ipv4Addr::LOCALHOST, host_port)) {
                    Ok(listener) => break listener,
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        })
        .await
        .expect("broker loss did not release the host listener");
        drop(rebound);
        assert!(!forwarder.is_finished());

        let (published_stream, mut transport_stream) = StdUnixStream::pair().unwrap();
        mesh_publisher.publish(4_000, published_stream).unwrap();
        let mut frame = [0_u8; MESH_INGRESS_CONTROL_FRAME_LEN];
        tokio::time::timeout(HANG_GUARD, worker_control.read_exact(&mut frame))
            .await
            .expect("Mesh ingress control frame was not forwarded")
            .unwrap();
        let decoded = MeshIngressControlReceiver::new(vm_id, 1, &[4_000])
            .unwrap()
            .decode(&frame, &mesh_key)
            .unwrap();
        assert_eq!(decoded.binding.guest_port, 4_000);
        let descriptor =
            tokio::time::timeout(HANG_GUARD, receive_mesh_ingress_descriptor(&worker_control))
                .await
                .expect("Mesh ingress descriptor was not forwarded")
                .unwrap();
        worker_control
            .write_all(&crate::mesh_ingress_ack::mesh_ingress_ack(1))
            .await
            .unwrap();
        transport_stream.write_all(b"still connected").unwrap();
        let mut admitted_stream = StdUnixStream::from(descriptor);
        let mut transferred = [0_u8; 15];
        admitted_stream.read_exact(&mut transferred).unwrap();
        assert_eq!(&transferred, b"still connected");

        worker.signal(Signal::KILL).unwrap();
        worker_child.wait().await.unwrap();
        tokio::time::timeout(HANG_GUARD, &mut forwarder)
            .await
            .expect("worker loss did not end the ingress forwarder")
            .unwrap()
            .unwrap();

        vmm.signal(Signal::KILL).unwrap();
        vmm_child.wait().await.unwrap();
    }

    /// While a Mesh connection waits for the worker's acknowledgement, the
    /// forwarder goes on with everything else: a host-port command is
    /// answered. Only the next Mesh connection waits, and it is sent once the
    /// first is acknowledged, which the first survives.
    #[tokio::test]
    async fn the_ingress_forwarder_holds_only_the_next_mesh_connection_for_an_acknowledgement() {
        let (mut vmm_child, vmm) = spawn_admitted_sleep("30").await;
        let (mut worker_child, worker) = spawn_admitted_sleep("30").await;
        let (control, worker_control) = StdUnixStream::pair().unwrap();
        control.set_nonblocking(true).unwrap();
        worker_control.set_nonblocking(true).unwrap();
        let control = tokio::net::UnixStream::from_std(control).unwrap();
        let mut worker_control = tokio::net::UnixStream::from_std(worker_control).unwrap();
        let (mesh_publisher, mesh_receiver) = mesh_ingress_channel(&[4_000]).unwrap();
        let (commands, command_receiver) = tokio::sync::mpsc::channel(1);
        let vm_id = Uuid::new_v4();
        let mesh_key = [8_u8; MESH_INGRESS_CONTROL_KEY_LEN];
        let temp = tempfile::tempdir().unwrap();
        let mut forwarder = tokio::spawn(run_ingress_forwarder(
            control,
            Zeroizing::new(mesh_key),
            HostPortIngress {
                forwarder: HostPortForwarder::connected(in_process_daemon(temp.path()).await),
                listeners: Vec::new(),
                commands: command_receiver,
            },
            mesh_receiver,
            vec![
                (
                    HostPortDependency::Vmm,
                    vmm.duplicate_wait_descriptor().unwrap(),
                ),
                (
                    HostPortDependency::NetworkWorker,
                    worker.duplicate_wait_descriptor().unwrap(),
                ),
            ],
            MeshIngressPass::new(vm_id, 1, HANG_GUARD),
            Default::default(),
        ));
        let mut mesh_frames = MeshIngressControlReceiver::new(vm_id, 1, &[4_000]).unwrap();
        let mut sent = async |worker_control: &mut tokio::net::UnixStream| {
            let mut frame = [0_u8; MESH_INGRESS_CONTROL_FRAME_LEN];
            tokio::time::timeout(HANG_GUARD, worker_control.read_exact(&mut frame))
                .await
                .expect("Mesh ingress control frame was not forwarded")
                .unwrap();
            let sequence = mesh_frames.decode(&frame, &mesh_key).unwrap().sequence;
            let descriptor =
                tokio::time::timeout(HANG_GUARD, receive_mesh_ingress_descriptor(worker_control))
                    .await
                    .expect("Mesh ingress descriptor was not forwarded")
                    .unwrap();
            (sequence, StdUnixStream::from(descriptor))
        };

        let (first, mut first_transport) = StdUnixStream::pair().unwrap();
        let (second, _second_transport) = StdUnixStream::pair().unwrap();
        mesh_publisher.publish(4_000, first).unwrap();
        mesh_publisher.publish(4_000, second).unwrap();
        let (sequence, mut first_held) = sent(&mut worker_control).await;
        assert_eq!(sequence, 1);

        let (reply, answered) = tokio::sync::oneshot::channel();
        commands
            .send(HostPortCommand {
                add: Vec::new(),
                remove: Vec::new(),
                reply,
            })
            .await
            .unwrap();
        tokio::time::timeout(HANG_GUARD, answered)
            .await
            .expect("the forwarder waited for the worker's acknowledgement")
            .unwrap()
            .unwrap();
        assert!(!forwarder.is_finished());

        worker_control
            .write_all(&crate::mesh_ingress_ack::mesh_ingress_ack(1))
            .await
            .unwrap();
        let (sequence, _second_held) = sent(&mut worker_control).await;
        assert_eq!(sequence, 2);
        first_transport.write_all(b"still connected").unwrap();
        let mut transferred = [0_u8; 15];
        first_held.read_exact(&mut transferred).unwrap();
        assert_eq!(&transferred, b"still connected");

        worker.signal(Signal::KILL).unwrap();
        worker_child.wait().await.unwrap();
        tokio::time::timeout(HANG_GUARD, &mut forwarder)
            .await
            .expect("worker loss did not end the ingress forwarder")
            .unwrap()
            .unwrap();
        vmm.signal(Signal::KILL).unwrap();
        vmm_child.wait().await.unwrap();
    }

    /// Whether the published host port is free again after the forwarder
    /// ends on worker loss, or after a stop aborts it.
    async fn forwarder_listener_released(abort: bool) -> bool {
        let (mut vmm_child, vmm) = spawn_admitted_sleep("30").await;
        let (mut worker_child, worker) = spawn_admitted_sleep("30").await;
        let listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let host_port = listener.local_addr().unwrap().port();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let (control, _worker_control) = StdUnixStream::pair().unwrap();
        control.set_nonblocking(true).unwrap();
        let control = tokio::net::UnixStream::from_std(control).unwrap();
        let (_mesh_publisher, mesh_receiver) = mesh_ingress_channel(&[]).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let mut forwarder = tokio::spawn(run_ingress_forwarder(
            control,
            Zeroizing::new([8_u8; MESH_INGRESS_CONTROL_KEY_LEN]),
            HostPortIngress {
                forwarder: HostPortForwarder::connected(in_process_daemon(temp.path()).await),
                listeners: vec![(listener, HostPortBinding::new(host_port, 3_000).unwrap())],
                commands: tokio::sync::mpsc::channel(1).1,
            },
            mesh_receiver,
            vec![
                (
                    HostPortDependency::Vmm,
                    vmm.duplicate_wait_descriptor().unwrap(),
                ),
                (
                    HostPortDependency::NetworkWorker,
                    worker.duplicate_wait_descriptor().unwrap(),
                ),
            ],
            MeshIngressPass::new(Uuid::new_v4(), 1, HANG_GUARD),
            Default::default(),
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        if abort {
            forwarder.abort();
            let _ = (&mut forwarder).await;
        } else {
            worker.signal(Signal::KILL).unwrap();
            worker_child.wait().await.unwrap();
            let _ = tokio::time::timeout(HANG_GUARD, &mut forwarder).await;
        }
        let released = tokio::time::timeout(HANG_GUARD, async {
            loop {
                if StdTcpListener::bind((Ipv4Addr::LOCALHOST, host_port)).is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok();
        let _ = worker.signal(Signal::KILL);
        let _ = worker_child.wait().await;
        vmm.signal(Signal::KILL).unwrap();
        vmm_child.wait().await.unwrap();
        released
    }

    #[tokio::test]
    async fn worker_loss_releases_the_host_listener() {
        assert!(
            forwarder_listener_released(false).await,
            "worker loss kept the host listener"
        );
    }

    #[tokio::test]
    async fn a_stop_aborting_the_forwarder_releases_the_host_listener() {
        assert!(
            forwarder_listener_released(true).await,
            "forwarder abort kept the host listener"
        );
    }

    #[tokio::test]
    async fn host_ports_are_published_and_withdrawn_on_a_running_forwarder() {
        let (mut vmm_child, vmm) = spawn_admitted_sleep("30").await;
        let (mut worker_child, worker) = spawn_admitted_sleep("30").await;
        let (control, _worker_control) = StdUnixStream::pair().unwrap();
        control.set_nonblocking(true).unwrap();
        let control = tokio::net::UnixStream::from_std(control).unwrap();
        let (_mesh_publisher, mesh_receiver) = mesh_ingress_channel(&[]).unwrap();
        let (commands, command_receiver) = tokio::sync::mpsc::channel(1);
        let vm_id = Uuid::new_v4();
        let temp = tempfile::tempdir().unwrap();
        let mut forwarder = tokio::spawn(run_ingress_forwarder(
            control,
            Zeroizing::new([8_u8; MESH_INGRESS_CONTROL_KEY_LEN]),
            HostPortIngress {
                forwarder: HostPortForwarder::connected(in_process_daemon(temp.path()).await),
                listeners: Vec::new(),
                commands: command_receiver,
            },
            mesh_receiver,
            vec![
                (
                    HostPortDependency::Vmm,
                    vmm.duplicate_wait_descriptor().unwrap(),
                ),
                (
                    HostPortDependency::NetworkWorker,
                    worker.duplicate_wait_descriptor().unwrap(),
                ),
            ],
            MeshIngressPass::new(vm_id, 1, HANG_GUARD),
            Default::default(),
        ));
        let send = |add: Vec<ReservedHostPort>, remove: Vec<u16>| {
            let commands = commands.clone();
            async move {
                let (reply, outcome) = tokio::sync::oneshot::channel();
                commands
                    .send(HostPortCommand { add, remove, reply })
                    .await
                    .unwrap();
                outcome.await.unwrap()
            }
        };
        // The in-process daemon's workload loopback is this host's: a server
        // bound only to 127.0.0.1 there stands in for one in the guest.
        let guest = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let guest_port = guest.local_addr().unwrap().port();
        let host_port = free_loopback_port();
        let binding = HostPortBinding::new(host_port, guest_port).unwrap();

        // Nothing was published at start; publish a port on the running VM.
        send(once_released(|| reserve_host_ports(&[binding])), Vec::new())
            .await
            .unwrap();
        let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, host_port))
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        let (mut served, _) = tokio::time::timeout(HANG_GUARD, guest.accept())
            .await
            .expect("the host connection did not reach the guest's loopback")
            .unwrap();
        let mut received = [0_u8; 4];
        served.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"ping");
        served.write_all(b"pong").await.unwrap();
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"pong");

        // Withdrawing closes the listener before the reply, so nothing of ours
        // holds the port and it can be bound again; publishing it again works
        // too.
        send(Vec::new(), vec![host_port]).await.unwrap();
        drop(once_released(|| bind_loopback_listener(host_port)));
        send(once_released(|| reserve_host_ports(&[binding])), Vec::new())
            .await
            .unwrap();
        assert!(!forwarder.is_finished());

        worker.signal(Signal::KILL).unwrap();
        worker_child.wait().await.unwrap();
        tokio::time::timeout(HANG_GUARD, &mut forwarder)
            .await
            .expect("worker loss did not end the ingress forwarder")
            .unwrap()
            .unwrap();
        vmm.signal(Signal::KILL).unwrap();
        vmm_child.wait().await.unwrap();
    }

    #[test]
    fn generated_tokens_fit_the_guest_codec_and_debug_is_redacted() {
        let token = Zeroizing::new(boot_seed::generate_auth_token());
        let seed = Seed::new(Uuid::new_v4(), 1, 7777, token.to_string()).unwrap();
        assert_eq!(seed.auth_token(), token.as_str());
        assert_eq!(token_fingerprint(&token).len(), 64);
        assert!(!format!("{seed:?}").contains(token.as_str()));
    }

    #[test]
    fn generated_egress_broker_keys_are_nonzero_and_bootstrap_admissible() {
        let key = fresh_egress_broker_key();
        assert!(key.iter().any(|byte| *byte != 0));
        assert!(
            encode_egress_broker_bootstrap(Uuid::new_v4(), 1, &key, &CompiledPolicy::open())
                .is_ok()
        );
    }

    #[tokio::test]
    async fn guest_poweroff_observes_exact_exit_even_after_missing_or_failed_ack() {
        for dispatch_ok in [true, false] {
            for exited in [true, false] {
                let observed = std::cell::Cell::new(false);
                assert_eq!(
                    observe_guest_poweroff(
                        async {
                            if dispatch_ok {
                                Ok(())
                            } else {
                                Err(RunnerError::GuestPoweroff)
                            }
                        },
                        |remaining| {
                            observed.set(true);
                            assert!(remaining <= Duration::from_secs(1));
                            async move { Ok(exited) }
                        },
                        Duration::from_secs(1),
                        Duration::from_millis(10),
                    )
                    .await
                    .unwrap(),
                    exited
                );
                assert!(observed.get());
            }
        }
        let observed = std::cell::Cell::new(false);
        assert!(
            observe_guest_poweroff(
                std::future::pending(),
                |remaining| {
                    observed.set(true);
                    assert!(remaining <= Duration::from_millis(990));
                    async { Ok(true) }
                },
                Duration::from_secs(1),
                Duration::from_millis(10),
            )
            .await
            .unwrap()
        );
        assert!(observed.get());
    }

    #[test]
    fn later_generation_is_bound_to_the_persisted_state_disk_identity() {
        let (_parent, runner) = test_runner();
        let vm_id = Uuid::new_v4();
        let paths = VmPaths::create(&runner.state_root, vm_id).unwrap();
        write_test_ext4(&paths.state_disk, Uuid::new_v4());
        let admitted = StateDiskIdentity::capture(&paths.state_disk).unwrap();
        let persisted = PersistedVmState {
            intercept: false,
            schema_version: PERSISTED_STATE_SCHEMA_VERSION,
            vm_id,
            generation: 1,
            vsock_cid: 7,
            daemon_vsock_port: 7_777,
            phase: VmPhase::Starting,
            process: ProcessIdentity::capture(std::process::id()).unwrap(),
            state_disk: admitted.clone(),
            docker_disk: None,
            root_generation: None,
            root_disk: None,
            unified_disk: false,
            cw_runtime_disk: None,
            cw_runtime_moved_from_generation: None,
            api_socket: None,
            vsock_socket: None,
        };
        let mut next = request(2, 16_384);
        next.vm_id = vm_id;
        next.generation = 2;
        assert_eq!(
            admit_state_disk(&paths, &next, Some(&persisted), false).unwrap(),
            admitted
        );

        next.generation = 1;
        assert!(matches!(
            admit_state_disk(&paths, &next, Some(&persisted), false),
            Err(RunnerError::GenerationNotAdvanced {
                previous: 1,
                requested: 1
            })
        ));

        let mut disk = fs::OpenOptions::new()
            .write(true)
            .open(&paths.state_disk)
            .unwrap();
        disk.seek(SeekFrom::Start(1024 + 0x68)).unwrap();
        disk.write_all(Uuid::new_v4().as_bytes()).unwrap();
        disk.sync_all().unwrap();
        next.generation = 2;
        assert!(matches!(
            admit_state_disk(&paths, &next, Some(&persisted), false),
            Err(RunnerError::State(StateError::StateDiskIdentityChanged(path)))
                if path == paths.state_disk
        ));
    }

    #[test]
    fn docker_disk_admission_is_explicit_sized_and_replacement_safe() {
        let (_parent, runner) = test_runner();
        let vm_id = Uuid::new_v4();
        let paths = VmPaths::create(&runner.state_root, vm_id).unwrap();
        let mut request = request(2, 16_384);
        request.vm_id = vm_id;
        request.docker_disk_bytes = Some(crate::state::MINIMUM_DOCKER_DISK_BYTES);
        assert!(matches!(
            admit_docker_disk(&paths, &request, None, false),
            Err(RunnerError::MissingPreformattedDockerDisk)
        ));

        let filesystem_uuid = Uuid::new_v4();
        write_test_ext4(&paths.docker_disk, filesystem_uuid);
        fs::OpenOptions::new()
            .write(true)
            .open(&paths.docker_disk)
            .unwrap()
            .set_len(crate::state::MINIMUM_DOCKER_DISK_BYTES)
            .unwrap();
        let admitted = admit_docker_disk(&paths, &request, None, false)
            .unwrap()
            .unwrap();
        assert_eq!(admitted.file.size, crate::state::MINIMUM_DOCKER_DISK_BYTES);

        let mut wrong_size = request.clone();
        wrong_size.docker_disk_bytes = Some(crate::state::MINIMUM_DOCKER_DISK_BYTES + 1024 * 1024);
        assert!(matches!(
            admit_docker_disk(&paths, &wrong_size, None, false),
            Err(RunnerError::DockerDiskSizeMismatch { .. })
        ));
        let mut disabled = request.clone();
        disabled.docker_disk_bytes = None;
        assert!(matches!(
            admit_docker_disk(&paths, &disabled, None, false),
            Err(RunnerError::UnexpectedDockerDisk)
        ));

        let persisted = PersistedVmState {
            intercept: false,
            schema_version: PERSISTED_STATE_SCHEMA_VERSION,
            vm_id,
            generation: 1,
            vsock_cid: 7,
            daemon_vsock_port: 7_777,
            phase: VmPhase::Starting,
            process: ProcessIdentity::capture(std::process::id()).unwrap(),
            state_disk: admitted.clone(),
            docker_disk: Some(admitted),
            root_generation: None,
            root_disk: None,
            unified_disk: false,
            cw_runtime_disk: None,
            cw_runtime_moved_from_generation: None,
            api_socket: None,
            vsock_socket: None,
        };
        let replacement = paths.disks_dir.join("docker-replacement.raw");
        write_test_ext4(&replacement, filesystem_uuid);
        fs::OpenOptions::new()
            .write(true)
            .open(&replacement)
            .unwrap()
            .set_len(crate::state::MINIMUM_DOCKER_DISK_BYTES)
            .unwrap();
        fs::rename(&replacement, &paths.docker_disk).unwrap();
        assert!(matches!(
            admit_docker_disk(&paths, &request, Some(&persisted), false),
            Err(RunnerError::State(StateError::StateDiskIdentityChanged(path)))
                if path == paths.docker_disk
        ));
    }

    #[test]
    fn root_generation_replay_is_bound_to_the_persisted_disk_identity() {
        let (_parent, runner) = test_runner();
        let vm_id = Uuid::new_v4();
        let paths = VmPaths::create(&runner.state_root, vm_id).unwrap();
        let generation = "a".repeat(64);
        let root = RootGenerationPaths::create(&paths, &generation).unwrap();
        let filesystem_uuid = Uuid::new_v4();
        write_test_ext4(&root.root_disk, filesystem_uuid);
        let admitted = StateDiskIdentity::capture(&root.root_disk).unwrap();
        let persisted = PersistedVmState {
            intercept: false,
            schema_version: PERSISTED_STATE_SCHEMA_VERSION,
            vm_id,
            generation: 1,
            vsock_cid: 7,
            daemon_vsock_port: 7_777,
            phase: VmPhase::Starting,
            process: ProcessIdentity::capture(std::process::id()).unwrap(),
            state_disk: admitted.clone(),
            docker_disk: None,
            root_generation: Some(generation.clone()),
            root_disk: Some(admitted.clone()),
            unified_disk: false,
            cw_runtime_disk: None,
            cw_runtime_moved_from_generation: None,
            api_socket: None,
            vsock_socket: None,
        };
        let mut next = request(2, 16_384);
        next.vm_id = vm_id;
        next.generation = 2;
        assert_eq!(
            admit_root_disk(&paths, &next, Some(&persisted), false).unwrap(),
            Some((root.root_disk.clone(), admitted.clone()))
        );

        let replacement = root.generation_dir.join("replacement.raw");
        write_test_ext4(&replacement, filesystem_uuid);
        fs::rename(&replacement, &root.root_disk).unwrap();
        assert!(matches!(
            admit_root_disk(&paths, &next, Some(&persisted), false),
            Err(RunnerError::State(StateError::StateDiskIdentityChanged(path)))
                if path == root.root_disk
        ));
    }

    #[test]
    fn setup_pack_is_storage_generation_scoped_and_revalidated_by_file_identity() {
        let (_parent, runner) = test_runner();
        let mut request = request(2, 16_384);
        let paths = VmPaths::create(&runner.state_root, request.vm_id).unwrap();
        let generation = RootGenerationPaths::create(&paths, &request.root_generation).unwrap();
        let total_bytes = (codewire_vmm_guest_probe::SETUP_HEADER_LEN as u64)
            + codewire_vmm_guest_probe::SETUP_ALIGNMENT;
        let setup = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o400)
            .open(&generation.setup_disk)
            .unwrap();
        setup.set_len(total_bytes).unwrap();
        setup.sync_all().unwrap();
        drop(setup);
        let setup_root_generation =
            codewire_vmm_guest_probe::Sha256Value::calculate(b"oci-content-root");
        assert_ne!(setup_root_generation.to_string(), request.root_generation);
        let binding = SetupBinding::new(
            total_bytes,
            setup_root_generation,
            codewire_vmm_guest_probe::Sha256Value::calculate(b"header"),
        )
        .unwrap();
        request.setup = Some(binding);
        let admitted = admit_setup_disk(&paths, &request).unwrap().unwrap();
        assert_eq!(admitted.path, generation.setup_disk);
        revalidate_setup_disk(&admitted, request.setup).unwrap();

        fs::remove_file(&generation.setup_disk).unwrap();
        let replacement = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o400)
            .open(&generation.setup_disk)
            .unwrap();
        replacement.set_len(total_bytes).unwrap();
        replacement.sync_all().unwrap();
        drop(replacement);
        assert!(matches!(
            revalidate_setup_disk(&admitted, request.setup),
            Err(RunnerError::SetupDiskIdentityChanged)
        ));
    }

    #[test]
    fn setup_cleanup_failure_still_unlinks_the_secret_bearing_seed() {
        let (_parent, runner) = test_runner();
        let mut request = request(2, 16_384);
        let paths = VmPaths::create(&runner.state_root, request.vm_id).unwrap();
        let generation = RootGenerationPaths::create(&paths, &request.root_generation).unwrap();
        let total_bytes = (codewire_vmm_guest_probe::SETUP_HEADER_LEN as u64)
            + codewire_vmm_guest_probe::SETUP_ALIGNMENT;
        let setup = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o400)
            .open(&generation.setup_disk)
            .unwrap();
        setup.set_len(total_bytes).unwrap();
        setup.sync_all().unwrap();
        drop(setup);
        request.setup = Some(
            SetupBinding::new(
                total_bytes,
                codewire_vmm_guest_probe::Sha256Value::parse_hex(&request.root_generation).unwrap(),
                codewire_vmm_guest_probe::Sha256Value::calculate(b"header"),
            )
            .unwrap(),
        );
        let admitted = admit_setup_disk(&paths, &request).unwrap().unwrap();
        let mut seed = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o400)
            .open(&paths.seed_disk)
            .unwrap();
        seed.write_all(b"one-boot-seed").unwrap();
        seed.sync_all().unwrap();
        drop(seed);

        fs::remove_file(&generation.setup_disk).unwrap();
        assert!(discard_one_boot_inputs(&paths, Some(&admitted), request.setup).is_err());
        assert!(!paths.seed_disk.exists());
    }

    #[test]
    fn a_new_root_generation_is_admitted_with_an_exact_size() {
        let (_parent, runner) = test_runner();
        let vm_id = Uuid::new_v4();
        let paths = VmPaths::create(&runner.state_root, vm_id).unwrap();
        let previous_generation = "a".repeat(64);
        let previous = RootGenerationPaths::create(&paths, &previous_generation).unwrap();
        write_test_ext4(&previous.root_disk, Uuid::new_v4());
        let previous_identity = StateDiskIdentity::capture(&previous.root_disk).unwrap();
        let persisted = PersistedVmState {
            intercept: false,
            schema_version: PERSISTED_STATE_SCHEMA_VERSION,
            vm_id,
            generation: 1,
            vsock_cid: 7,
            daemon_vsock_port: 7_777,
            phase: VmPhase::Starting,
            process: ProcessIdentity::capture(std::process::id()).unwrap(),
            state_disk: previous_identity.clone(),
            docker_disk: None,
            root_generation: Some(previous_generation),
            root_disk: Some(previous_identity),
            unified_disk: false,
            cw_runtime_disk: None,
            cw_runtime_moved_from_generation: None,
            api_socket: None,
            vsock_socket: None,
        };

        let next_generation = "b".repeat(64);
        let next_root = RootGenerationPaths::create(&paths, &next_generation).unwrap();
        write_test_ext4(&next_root.root_disk, Uuid::new_v4());
        let next_identity = StateDiskIdentity::capture(&next_root.root_disk).unwrap();
        let mut next = request(2, 16_384);
        next.vm_id = vm_id;
        next.generation = 2;
        next.root_generation = next_generation;
        assert_eq!(
            admit_root_disk(&paths, &next, Some(&persisted), false).unwrap(),
            Some((next_root.root_disk, next_identity))
        );

        next.root_disk_bytes += 1024 * 1024;
        assert!(matches!(
            admit_root_disk(&paths, &next, Some(&persisted), false),
            Err(RunnerError::RootDiskSizeMismatch {
                current: MINIMUM_ROOT_DISK_BYTES,
                requested
            }) if requested == MINIMUM_ROOT_DISK_BYTES + 1024 * 1024
        ));
    }

    #[test]
    fn interrupted_growth_resumes_only_the_same_recorded_disk() {
        let (_parent, runner) = test_runner();
        let vm_id = Uuid::new_v4();
        let paths = VmPaths::create(&runner.state_root, vm_id).unwrap();
        write_test_ext4(&paths.state_disk, Uuid::new_v4());
        let recorded = StateDiskIdentity::capture(&paths.state_disk).unwrap();
        let target = recorded.file.size + 1024 * 1024;

        assert_eq!(
            plan_stopped_disk_growth(Some(&recorded), &recorded, target, &paths.state_disk,)
                .unwrap(),
            StoppedDiskGrowthPlan::ResizeFilesystem
        );

        // This is the interruption boundary after set_len/sync but before
        // e2fsck, resize2fs, and the persisted identity update. Replay must
        // repair the filesystem instead of rejecting or replacing the disk.
        let mut length_applied = recorded.clone();
        length_applied.file.size = target;
        assert_eq!(
            plan_stopped_disk_growth(Some(&recorded), &length_applied, target, &paths.state_disk,)
                .unwrap(),
            StoppedDiskGrowthPlan::ResizeFilesystem
        );
        assert_eq!(
            plan_stopped_disk_growth(
                Some(&length_applied),
                &length_applied,
                target,
                &paths.state_disk,
            )
            .unwrap(),
            StoppedDiskGrowthPlan::AlreadyComplete
        );

        let mut replacement = length_applied.clone();
        replacement.file.inode += 1;
        assert!(matches!(
            plan_stopped_disk_growth(
                Some(&recorded),
                &replacement,
                target,
                &paths.state_disk,
            ),
            Err(RunnerError::StateDiskGrowthIdentityMismatch(path))
                if path == paths.state_disk
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn failed_launch_cleanup_uses_pidfd_and_reaps_child() {
        let (mut child, process) = spawn_admitted_sleep("30").await;
        terminate_failed_launch(&process, &mut child).await.unwrap();
        assert!(child.try_wait().unwrap().is_some());
        assert!(process.is_exited().unwrap());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn aborting_start_after_durable_starting_state_kills_the_exact_child() {
        let (_parent, runner) = test_runner();
        let vm_id = Uuid::new_v4();
        let paths = VmPaths::create(&runner.state_root, vm_id).unwrap();
        let state_file = paths.state_file.clone();
        let executable = std::fs::canonicalize("/usr/bin/sleep").unwrap();
        let (persisted_tx, persisted_rx) = tokio::sync::oneshot::channel();

        let start_task = tokio::spawn(async move {
            let child = tokio::process::Command::new(&executable)
                .arg("30")
                .env_clear()
                .spawn()
                .unwrap();
            let mut startup = StartupOwnership::new(VmmChild::local(child));
            let pid = startup.child_mut().id().unwrap();
            // Avoid making the fixture depend on whether the scheduler lets
            // the child reach exec before Command::spawn returns.
            wait_for_exec(pid, &executable).await;
            let process = LiveProcess::capture_child(pid, &executable).unwrap();
            let identity = process.identity().clone();
            startup.admit(process);
            persisted_starting_state(vm_id, startup.process())
                .write_atomic(&state_file)
                .unwrap();
            persisted_tx.send(identity).unwrap();
            std::future::pending::<()>().await;
            startup.disarm()
        });

        let identity = persisted_rx.await.unwrap();
        let persisted = PersistedVmState::read(&paths.state_file).unwrap();
        assert_eq!(persisted.phase, VmPhase::Starting);
        assert_eq!(persisted.process, identity);
        start_task.abort();
        assert!(start_task.await.unwrap_err().is_cancelled());

        // The aborted startup's drop sent SIGKILL; its exit ends the wait.
        tokio::time::timeout(HANG_GUARD, async {
            loop {
                match LiveProcess::recover(&identity) {
                    Ok(process) if !process.is_exited().unwrap() => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Ok(_) => break,
                    Err(
                        RecoveryError::ReadProcess(_)
                        | RecoveryError::ProcessExited
                        | RecoveryError::IdentityMismatch,
                    ) => break,
                    Err(error) => panic!("unexpected cancellation cleanup error: {error}"),
                }
            }
        })
        .await
        .expect("aborted startup left its exact child alive");
    }

    #[tokio::test]
    async fn forced_running_kill_is_pidfd_bounded_and_reaped() {
        let (mut child, process) = spawn_admitted_sleep("30").await;
        assert!(matches!(
            kill_and_reap(&process, &mut child).await.unwrap(),
            ExitClass::VmmFailure(_)
        ));
        assert!(child.try_wait().unwrap().is_some());
        assert!(process.is_exited().unwrap());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cascading_vmm_exit_is_reaped_before_a_sidecar_failure_is_reported() {
        let (mut child, process) = spawn_admitted_sleep("30").await;
        let identity = process.identity().clone();
        let delayed_kill = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            LiveProcess::recover(&identity)
                .unwrap()
                .signal(Signal::KILL)
                .unwrap();
        });

        assert!(matches!(
            prioritize_exited_vmm(&process, &mut child, ExitClass::IngressForwarderFailure,)
                .await
                .unwrap(),
            ExitClass::VmmFailure(_)
        ));
        delayed_kill.await.unwrap();
        assert!(child.try_wait().unwrap().is_some());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cascading_vmm_exit_after_egress_broker_failure_reports_guest_shutdown() {
        let (mut child, process) = spawn_admitted_sleep("0.4").await;

        assert_eq!(
            prioritize_exited_vmm(
                &process,
                &mut child,
                ExitClass::EgressBrokerFailure(crate::process_end::ProcessEnd::Code(72)),
            )
            .await
            .unwrap(),
            ExitClass::GuestShutdown
        );
        assert!(child.try_wait().unwrap().is_some());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn endpoint_early_exit_is_reaped() {
        let (_parent, runner) = test_runner();
        let vm_id = Uuid::new_v4();
        let paths = VmPaths::create(&runner.state_root, vm_id).unwrap();
        let lock = paths.lock().unwrap();
        let (mut child, process) = spawn_admitted_sleep("0.25").await;
        persisted_starting_state(vm_id, &process)
            .write_atomic(&paths.state_file)
            .unwrap();

        let result = wait_for_endpoints_with_timeout(&paths, &process, 7_777, HANG_GUARD).await;
        assert!(matches!(result, Err(RunnerError::ExitedDuringStart)));
        terminate_failed_launch(&process, &mut child).await.unwrap();
        assert!(child.try_wait().unwrap().is_some());
        assert!(process.is_exited().unwrap());

        drop(lock);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn endpoint_readiness_wait_has_a_bounded_deadline() {
        let (_parent, runner) = test_runner();
        let paths = VmPaths::create(&runner.state_root, Uuid::new_v4()).unwrap();
        let identity = crate::host::process::ProcessIdentity::capture(std::process::id()).unwrap();
        let process = LiveProcess::recover(&identity).unwrap();

        let result = tokio::time::timeout(
            HANG_GUARD,
            wait_for_endpoints_with_timeout(&paths, &process, 7_777, Duration::from_millis(30)),
        )
        .await
        .expect("endpoint waiter exceeded its outer test bound");
        assert!(matches!(result, Err(RunnerError::StartTimeout)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn child_never_inherits_the_supervisor_working_directory() {
        let private = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            private.path(),
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let command = CommandSpec::for_test("/usr/bin/true".into());
        let process = cloud_hypervisor_process(&command, private.path(), false).unwrap();
        assert_eq!(process.as_std().get_current_dir(), Some(private.path()));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn direct_share_helper_uses_only_the_fixed_descriptor_and_enters_confinement() {
        let source = tempfile::tempdir().unwrap();
        let source_path = fs::canonicalize(source.path()).unwrap();
        let admitted = admit_direct_share(&source_path, &[]).unwrap();
        let request = DirectShareRequest::new(
            source_path.clone(),
            admitted.identity().clone(),
            DirectShareMount::for_index(0, "/workspace/source", true).unwrap(),
        )
        .unwrap();
        let private = tempfile::tempdir().unwrap();
        fs::set_permissions(private.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let share = PreparedDirectShare {
            request,
            admitted,
            socket: private.path().join("share-00.sock"),
        };
        let executable = fs::canonicalize("/usr/bin/true").unwrap();
        let mut command = direct_share_process(&executable, &share, private.path()).unwrap();
        let arguments = command
            .as_std()
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(
            arguments
                .iter()
                .any(|argument| argument == "/proc/self/fd/3/")
        );
        assert!(!arguments.iter().any(|argument| argument == &source_path));
        assert!(
            arguments
                .windows(2)
                .any(|pair| pair == ["--sandbox", "none"])
        );
        assert!(arguments.windows(2).any(|pair| {
            pair == [
                "--translate-uid",
                &format!("squash-guest:0:{}:{}", current_uid(), u32::MAX),
            ]
        }));
        assert!(arguments.windows(2).any(|pair| {
            pair == [
                "--translate-gid",
                &format!("squash-guest:0:{}:{}", unsafe { libc::getegid() }, u32::MAX),
            ]
        }));
        assert!(
            !arguments
                .iter()
                .any(|argument| argument.starts_with("host:"))
        );

        let mut child = command.spawn().unwrap();
        let status = tokio::time::timeout(HANG_GUARD, child.wait())
            .await
            .expect("confined fixture hung")
            .unwrap();
        assert!(status.success());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_share_ruleset_fd3_is_restricted_before_source_remap() {
        const CHILD_MODE: &str = "CW_SYNTHETIC_DIRECT_SHARE_FD3";
        const TEST_NAME: &str =
            "runner::tests::direct_share_ruleset_fd3_is_restricted_before_source_remap";
        if std::env::var_os(CHILD_MODE).is_some() {
            // Only this env-cleared, single-test subprocess changes descriptor
            // allocation. Never reserve/close FD 3 in the parallel test host.
            let reserved = fs::File::open("/dev/null").unwrap();
            assert_eq!(reserved.as_raw_fd(), DIRECT_SHARE_SOURCE_FD);
            let source = tempfile::tempdir().unwrap();
            let source_path = fs::canonicalize(source.path()).unwrap();
            let admitted = admit_direct_share(&source_path, &[]).unwrap();
            assert!(admitted.descriptor().as_raw_fd() > DIRECT_SHARE_SOURCE_FD);
            let request = DirectShareRequest::new(
                source_path.clone(),
                admitted.identity().clone(),
                DirectShareMount::for_index(0, "/workspace/source", true).unwrap(),
            )
            .unwrap();
            let private = tempfile::tempdir().unwrap();
            fs::set_permissions(private.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let share = PreparedDirectShare {
                request,
                admitted,
                socket: private.path().join("share-00.sock"),
            };
            let executable = fs::canonicalize("/usr/bin/true").unwrap();
            drop(reserved);
            let domain = prepare_virtiofsd_filesystem_domain(
                share.admitted.descriptor().as_raw_fd(),
                private.path(),
                &executable,
                true,
            )
            .unwrap();
            assert_eq!(domain.descriptor_for_test(), DIRECT_SHARE_SOURCE_FD);
            let mut command =
                direct_share_process_with_domain(&executable, &share, private.path(), domain)
                    .unwrap();
            let arguments = command.as_std().get_args().collect::<Vec<_>>();
            assert!(
                arguments
                    .iter()
                    .any(|argument| *argument == "/proc/self/fd/3/")
            );
            assert!(
                !arguments
                    .iter()
                    .any(|argument| *argument == source_path.as_os_str())
            );
            assert_eq!(command.as_std().get_envs().count(), 0);
            // Synchronous spawn is intentional: a Tokio reactor must not take
            // the deliberately free FD 3 before ruleset preparation.
            let status = command
                .as_std_mut()
                .status()
                .expect("FD3 ruleset must enter confinement before remapping the source");
            assert!(status.success());
            return;
        }

        use std::os::unix::process::CommandExt as _;
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", TEST_NAME, "--nocapture", "--test-threads=1"])
            .env_clear()
            .env(CHILD_MODE, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: the syscall changes only the fork child's descriptor flags;
        // stdio remains intact, and the exec-error pipe stays open until exec.
        unsafe {
            command.pre_exec(|| {
                if libc::syscall(
                    libc::SYS_close_range,
                    3_u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("isolated FD3 confinement fixture exceeded its deadline");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "isolated FD3 fixture failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_share_startup_cleanup_normalizes_daemon_socket_permissions() {
        let private = tempfile::tempdir().unwrap();
        fs::set_permissions(private.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let socket = private.path().join("share-00.sock");
        let pid_file = virtiofsd_pid_path(&socket);
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&pid_file, b"1234\n").unwrap();
        fs::set_permissions(&pid_file, fs::Permissions::from_mode(0o600)).unwrap();

        cleanup_direct_share_endpoints(&socket).unwrap();

        assert!(!socket.exists());
        assert!(!pid_file.exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn child_exec_closes_an_explicitly_inheritable_host_descriptor() {
        let private = tempfile::tempdir().unwrap();
        fs::set_permissions(private.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let sentinel_path = private.path().join("host-capability-sentinel");
        let sentinel = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&sentinel_path)
            .unwrap();
        let descriptor = sentinel.as_raw_fd();
        // SAFETY: descriptor is owned by sentinel for this test. Clearing
        // FD_CLOEXEC deliberately models an unsafe descriptor inherited by a
        // future long-lived supervisor.
        let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
        assert!(flags >= 0);
        // SAFETY: F_SETFD accepts the retrieved descriptor flags.
        assert_eq!(
            unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags & !libc::FD_CLOEXEC) },
            0
        );

        let command = CommandSpec::for_test_with_arguments(
            fs::canonicalize("/bin/sh").unwrap(),
            [
                "-c",
                r#"for descriptor in /proc/self/fd/*; do
  if [ "$(readlink "$descriptor" 2>/dev/null)" = "$1" ]; then
    exit 97
  fi
done
exit 0"#,
                "cw-inherited-fd-check",
                sentinel_path.to_str().unwrap(),
            ]
            .into_iter()
            .map(Into::into)
            .collect(),
        );
        let mut child = cloud_hypervisor_process(&command, private.path(), false)
            .unwrap()
            .spawn()
            .unwrap();
        let status = tokio::time::timeout(HANG_GUARD, child.wait())
            .await
            .expect("descriptor sentinel child hung")
            .unwrap();
        assert!(status.success());
    }
}
