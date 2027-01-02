//! Isolated Phase 1 arbitrary-OCI pull+unpack KVM VM driver for `standard`
//! Pods (`docs/dev/STANDARD-ARBITRARY-OCI-IMAGES.md`).
//!
//! Launches a zero-secret disposable Cloud Hypervisor VM with:
//! - `CWSEED1` (ro): `Seed::for_oci_pull`
//! - `CWRUNTIM1` (ro): sealed `cw-runtime` catalog
//! - `CWIMAGE1` (rw): 20 GiB sparse staging ext4 `image.raw`
//! - Host network worker locked to `cw-egress` alone (no other platform peers,
//!   no UDP peers, no interception).
//!
//! Layers stream directly inside the guest VM with zero scratch disk I/O
//! (no `pull-scratch.raw`). A zero-secret pull VM can also be pre-booted via
//! [`CloudHypervisorRunner::boot_warm_oci_pull_vm`] and consumed once via
//! [`CloudHypervisorRunner::execute_oci_pull_on_warm_vm`].
//!
//! Only after the guest reports `GuestBootStage::RootLayersReady` and Cloud
//! Hypervisor exits cleanly does the host seal `image.raw` to `0400`, write
//! host-owned `record.json`, and atomically promote the custom image disk
//! directory.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use codewire_egress_policy::CompiledPolicy;
use codewire_egress_policy::intercept::InterceptSet;
use codewire_network_session::NetworkKey;
use codewire_vmm_guest_probe::hosted_control::{HostedMessage, HostedOciPull};
use codewire_vmm_guest_probe::{GUEST_PROGRESS_VSOCK_PORT, GuestBootStage, Seed};
use rand::RngCore as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::hosted::{HostedSendError, send_hosted_to};
use super::network_worker_spawn::spawn_network_stack_processes_with_vmm;
use super::progress::{
    NetworkProgressAttemptError, NetworkProgressGoal, wait_for_network_progress_attempt,
};
use super::{
    CloudHypervisorRunner, NetworkStackLaunch, NetworkWorkerMode, NetworkWorkerProcess,
    RunnerError, VmmChild, spawn_cloud_hypervisor, stop_egress_broker_process,
    stop_network_worker_process,
};
use crate::cloud_hypervisor::{CloudHypervisorConfigError, OciPullVmConfig};
use crate::host::path::{PathError, PrivateRoot, set_socket_private};
use crate::hybrid_vsock::{HybridVsockError, HybridVsockTarget};
use crate::image_disk::{
    AdmittedCustomImageDisk, CUSTOM_IMAGE_DISK_BYTES, CustomImageDiskRecord,
    IMAGE_DISK_FORMAT_VERSION, ImageDiskError, admit_custom, format_ext4_disk, new_build_id,
};
use crate::state::{StateError, publish_seed};

/// Total pull + unpack wall-clock bound (matches guest's 10 min pull limit plus
/// boot and exit headroom).
const OCI_PULL_TIMEOUT: Duration = Duration::from_secs(10 * 60 + 45);
/// Maximum time a freshly spawned Phase 1 pull VM may take to reach
/// `GuestBootStage::RootMounted` (vsock socket + ext4 + cw-runtime ready).
pub(super) const WARM_BOOT_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the guest may take to listen on the hosted control channel after
/// network startup.
const CONTROL_HANDOVER_TIMEOUT: Duration = Duration::from_secs(60);
/// Clean VMM exit window after `RootLayersReady`.
const EXIT_AFTER_READY_TIMEOUT: Duration = Duration::from_secs(20);
pub(super) const INITIAL_RETRY_DELAY: Duration = Duration::from_millis(5);
const MAX_RETRY_DELAY: Duration = Duration::from_millis(50);
pub(super) const PULL_DAEMON_PORT: u32 = 7_777;
const WORK_PARENT: &str = "oci-pulls";
pub(super) const PULL_TEMPLATE_PARENT: &str = "oci-pull-templates";
const RECORD_NAME: &str = "record.json";
pub(super) const DISK_NAME: &str = "image.raw";

static PULL_TEMPLATE_LOCK: Mutex<()> = Mutex::new(());

pub(super) fn next_retry_delay(current: Duration) -> Duration {
    current.saturating_mul(2).min(MAX_RETRY_DELAY)
}

#[derive(Debug, thiserror::Error)]
pub enum OciPullError {
    #[error(transparent)]
    ImageDisk(#[from] ImageDiskError),
    #[error(transparent)]
    Path(#[from] PathError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error(transparent)]
    Config(#[from] CloudHypervisorConfigError),
    #[error(transparent)]
    Policy(#[from] codewire_egress_policy::PolicyError),
    #[error(transparent)]
    Vsock(#[from] HybridVsockError),
    #[error(transparent)]
    HostedSend(#[from] HostedSendError),
    #[error(transparent)]
    Runner(#[from] RunnerError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("the OCI pull VM could not start")]
    Spawn,
    #[error("the OCI pull VM failed at stage {0:?}")]
    GuestFailed(GuestBootStage),
    #[error("the OCI pull VM exited before completing image unpack")]
    Incomplete,
    #[error("the OCI pull VM did not complete within its timeout")]
    Timeout,
    #[error("the OCI pull VM's progress frame was not authentic")]
    ProgressRejected,
    #[error("the OCI pull VM was cancelled before completion")]
    Cancelled,
    #[error("golden OCI pull VM snapshot error: {0}")]
    Golden(&'static str),
}

impl OciPullError {
    /// Returns `true` when this error reflects a VMM/restore/handover failure
    /// of a golden-forked pull VM (rather than an image/registry failure
    /// reported at `GuestBootStage::SetupFailed` or explicit cancellation),
    /// indicating the caller should invalidate the cached golden pull snapshot
    /// and fall back to a fresh cold Phase-1 pull VM.
    pub fn should_fallback_from_golden(&self) -> bool {
        match self {
            Self::Golden(_)
            | Self::Spawn
            | Self::Incomplete
            | Self::Timeout
            | Self::ProgressRejected
            | Self::Vsock(_)
            | Self::HostedSend(_)
            | Self::Runner(_)
            | Self::Io(_) => true,
            Self::GuestFailed(stage) => *stage != GuestBootStage::SetupFailed,
            Self::Cancelled
            | Self::ImageDisk(_)
            | Self::Path(_)
            | Self::State(_)
            | Self::Config(_)
            | Self::Policy(_) => false,
        }
    }
}

/// Parameters for one Phase 1 isolated arbitrary-OCI pull+unpack VM run.
pub struct OciPullRequest {
    pub image_reference: String,
    pub pod_uid: Uuid,
    pub egress_stream_addr: SocketAddrV4,
    pub cluster_dns_ip: Option<Ipv4Addr>,
    pub oci_mirror_addr: Option<SocketAddrV4>,
    pub egress_token: Zeroizing<String>,
    pub cw_runtime_catalog_generation: String,
    pub vcpus: u8,
    pub memory_mib: u32,
    pub target_directory: PathBuf,
    /// Optional explicit `cw` binary path for spawning the host network worker
    /// and egress broker; defaults to `std::env::current_exe()`.
    pub network_worker_executable: Option<PathBuf>,
    /// When `true`, Phase-1 converts layers into opaque per-layer `.erofs`
    /// blobs inside KVM and uploads cache-miss blobs to the host over vsock
    /// (`For #8109`, Wave 1B 3b).
    pub erofs_enabled: bool,
    /// 64-hex EROFS layer keys already sealed in the host layer cache; Phase-1
    /// skips downloading and converting these layers.
    pub erofs_cached_layers: Vec<String>,
    /// Optional host-precomputed allowlist of 64-hex EROFS layer keys that
    /// Phase-1 is permitted to upload. When `Some`, `ErofsUploadReceiver`
    /// rejects any guest-declared digest outside this set.
    pub erofs_allowed_upload_keys: Option<Vec<String>>,
}

/// RAII temporary workspace under `state_root/oci-pulls/<uuid>`, removed on drop.
pub(super) struct PullWorkDir {
    pub(super) path: PathBuf,
    pub(super) seed: PathBuf,
    pub(super) image_disk: PathBuf,
    pub(super) api_socket: PathBuf,
    pub(super) vsock_socket: PathBuf,
}

impl PullWorkDir {
    pub(super) fn create(state_root: &PrivateRoot, pull_vm_id: Uuid) -> Result<Self, OciPullError> {
        let parent = state_root.path().join(WORK_PARENT);
        fs::create_dir_all(&parent)?;
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
        let path = parent.join(pull_vm_id.to_string());
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        let api_dir = path.join("api");
        let vsock_dir = path.join("vsock");
        fs::create_dir(&api_dir)?;
        fs::create_dir(&vsock_dir)?;
        fs::set_permissions(&api_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&vsock_dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self {
            seed: path.join("seed.raw"),
            image_disk: path.join(DISK_NAME),
            api_socket: api_dir.join("api.sock"),
            vsock_socket: vsock_dir.join("vsock.sock"),
            path,
        })
    }
}

impl Drop for PullWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// A pre-booted, zero-secret, single-use Phase 1 OCI pull VM parked with a
/// pre-assigned staging `image.raw` disk and its guest control listener ready.
///
/// Consumed by value in [`CloudHypervisorRunner::execute_oci_pull_on_warm_vm`]
/// so a pull VM can never be reused across two image pulls.
pub struct WarmOciPullVm {
    child: VmmChild,
    work: PullWorkDir,
    pull_vm_id: Uuid,
    auth_token: Zeroizing<String>,
}

impl WarmOciPullVm {
    pub(super) fn from_restored(
        child: VmmChild,
        work: PullWorkDir,
        pull_vm_id: Uuid,
        auth_token: Zeroizing<String>,
    ) -> Self {
        Self {
            child,
            work,
            pull_vm_id,
            auth_token,
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id().unwrap_or(0)
    }

    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Wait until the parked Cloud Hypervisor process exits unexpectedly.
    pub async fn wait_exited(&mut self) {
        let _ = self.child.wait().await;
    }

    /// Terminate the parked pull VM and release its temporary workspace.
    pub async fn stop(mut self) {
        let _ = self.child.start_kill();
        let _ = self.child.wait().await;
    }
}

impl CloudHypervisorRunner {
    /// Pre-boot a zero-secret Phase 1 pull VM with a pre-assigned sparse
    /// staging `image.raw` disk, waiting until the guest reaches
    /// `GuestBootStage::RootMounted` and its vsock socket is ready.
    pub async fn boot_warm_oci_pull_vm(
        &self,
        cw_runtime_catalog_generation: &str,
        vcpus: u8,
        memory_mib: u32,
        stop: impl std::future::Future<Output = ()>,
    ) -> Result<WarmOciPullVm, OciPullError> {
        let pull_vm_id = Uuid::new_v4();
        let auth_token = generate_pull_token();
        let cw_runtime = self
            .open_cw_runtime_disk(Some(cw_runtime_catalog_generation))?
            .ok_or(RunnerError::InvalidNetworkWorker)?;
        let work = PullWorkDir::create(&self.state_root, pull_vm_id)?;

        let template_dir = self.state_root.path().join(PULL_TEMPLATE_PARENT);
        seed_or_format_sparse_ext4(
            &template_dir,
            &work.image_disk,
            CUSTOM_IMAGE_DISK_BYTES,
            "CWIMAGE",
        )?;

        let catalog_sha = codewire_vmm_guest_probe::Sha256Value::parse_hex(&cw_runtime.generation)
            .map_err(|_| RunnerError::InvalidNetworkWorker)?;
        let seed = Seed::for_oci_pull(
            pull_vm_id,
            PULL_DAEMON_PORT,
            auth_token.as_str(),
            catalog_sha,
        )
        .map_err(|_| RunnerError::InvalidNetworkWorker)?;
        publish_seed(&work.seed, &seed.encode())?;

        let vcpus = vcpus.clamp(1, 8);
        let memory_mib = memory_mib.clamp(512, 4_096);
        let mut pull_config = OciPullVmConfig::new(
            &self.artifacts,
            work.seed.clone(),
            cw_runtime.path.clone(),
            work.image_disk.clone(),
            work.api_socket.clone(),
            work.vsock_socket.clone(),
            pull_cid(pull_vm_id),
            vcpus,
            memory_mib,
        );
        #[cfg(target_arch = "x86_64")]
        if let Some(pvh_kernel) = self.resolve_direct_boot_pvh_kernel() {
            pull_config = pull_config.with_kernel(pvh_kernel);
        }
        let command = pull_config.command()?;
        let mut child = spawn_cloud_hypervisor(
            &command,
            &work.path,
            self.isolate_vmm_netns,
            self.vmm_netns_launcher.as_deref(),
        )?;

        if let Err(err) =
            wait_for_warm_pull_vm_ready(&mut child, &work, pull_vm_id, &auth_token, stop).await
        {
            let _ = child.start_kill();
            let _ = child.wait().await;
            return Err(err);
        }

        Ok(WarmOciPullVm {
            child,
            work,
            pull_vm_id,
            auth_token,
        })
    }

    /// Execute one OCI pull+unpack on a pre-booted [`WarmOciPullVm`], consuming
    /// it so the VM is always single-use, then seal and atomically promote
    /// `image.raw` (`0400`) + host-owned `record.json` into
    /// `request.target_directory`.
    pub async fn execute_oci_pull_on_warm_vm(
        mut vm: WarmOciPullVm,
        request: OciPullRequest,
        stop: impl std::future::Future<Output = ()>,
    ) -> Result<AdmittedCustomImageDisk, OciPullError> {
        let build_id = new_build_id();
        let mut worker: Option<NetworkWorkerProcess> = None;
        let erofs_staging_dir = vm
            .work
            .path
            .join(crate::erofs_cache::STAGED_EROFS_LAYERS_DIR);
        let erofs_receiver = if request.erofs_enabled {
            let upload_key = codewire_vmm_guest_probe::erofs_layer::ErofsUploadKey::derive(
                vm.auth_token.as_str(),
                vm.pull_vm_id,
                1,
            )
            .map_err(|_| RunnerError::InvalidNetworkWorker)?;
            let mut upload_sock = vm.work.vsock_socket.as_os_str().to_os_string();
            upload_sock.push(format!(
                "_{}",
                codewire_vmm_guest_probe::erofs_layer::GUEST_EROFS_UPLOAD_VSOCK_PORT
            ));
            let pre_cached: std::collections::BTreeSet<String> =
                request.erofs_cached_layers.iter().cloned().collect();
            let allowed_uploads = request
                .erofs_allowed_upload_keys
                .as_ref()
                .map(|keys| keys.iter().cloned().collect());
            Some(crate::erofs_cache::ErofsUploadReceiver::bind(
                PathBuf::from(upload_sock),
                upload_key,
                erofs_staging_dir.clone(),
                pre_cached,
                allowed_uploads,
                CUSTOM_IMAGE_DISK_BYTES,
            )?)
        } else {
            None
        };
        let outcome = run_pull_session(
            &mut vm.child,
            &mut worker,
            &vm.work,
            vm.pull_vm_id,
            &vm.auth_token,
            &build_id,
            &request,
            stop,
        )
        .await;

        if let Some(mut running_worker) = worker {
            let _ = stop_network_worker_process(&mut running_worker).await;
            if let Some(broker) = running_worker.broker.as_mut() {
                let _ = stop_egress_broker_process(broker).await;
            }
        }
        if let Err(error) = outcome {
            drop(erofs_receiver);
            let _ = vm.child.start_kill();
            let _ = vm.child.wait().await;
            return Err(error);
        }

        let erofs_layers = match erofs_receiver {
            Some(receiver) => receiver.finish().await?.unwrap_or_default(),
            None => Vec::new(),
        };

        seal_and_promote_custom_disk(
            &vm.work.image_disk,
            &request.target_directory,
            &build_id,
            &request.image_reference,
            erofs_layers,
            erofs_staging_dir
                .exists()
                .then_some(erofs_staging_dir.as_path()),
        )
    }

    /// Runs the isolated Phase 1 pull+unpack VM for `request` and atomically
    /// seals the unpacked `image.raw` (`0400`) + host-owned `record.json` into
    /// `request.target_directory`.
    pub async fn run_oci_pull_vm(
        &self,
        request: OciPullRequest,
        stop: impl std::future::Future<Output = ()>,
    ) -> Result<AdmittedCustomImageDisk, OciPullError> {
        tokio::pin!(stop);
        let vm = self
            .boot_warm_oci_pull_vm(
                &request.cw_runtime_catalog_generation,
                request.vcpus,
                request.memory_mib,
                stop.as_mut(),
            )
            .await?;
        Self::execute_oci_pull_on_warm_vm(vm, request, stop).await
    }
}

pub(super) async fn wait_for_warm_pull_vm_ready(
    child: &mut VmmChild,
    work: &PullWorkDir,
    pull_vm_id: Uuid,
    auth_token: &str,
    stop: impl std::future::Future<Output = ()>,
) -> Result<(), OciPullError> {
    tokio::pin!(stop);
    let deadline = tokio::time::Instant::now() + WARM_BOOT_TIMEOUT;

    let mut vsock_delay = INITIAL_RETRY_DELAY;
    while !work.vsock_socket.exists() {
        if child.try_wait().map_err(|_| OciPullError::Spawn)?.is_some() {
            return Err(OciPullError::Incomplete);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(OciPullError::Timeout);
        }
        tokio::select! {
            () = &mut stop => return Err(OciPullError::Cancelled),
            () = tokio::time::sleep(vsock_delay) => {}
        }
        vsock_delay = next_retry_delay(vsock_delay);
    }
    set_socket_private(&work.vsock_socket)?;

    let progress_hybrid =
        HybridVsockTarget::new(work.vsock_socket.clone(), GUEST_PROGRESS_VSOCK_PORT)?;
    let mut progress_delay = INITIAL_RETRY_DELAY;
    loop {
        let attempt = tokio::select! {
            () = &mut stop => return Err(OciPullError::Cancelled),
            res = wait_for_network_progress_attempt(
                &progress_hybrid,
                auth_token,
                pull_vm_id,
                1,
                deadline,
                NetworkProgressGoal::RootMounted,
                None,
            ) => res,
        };
        match attempt {
            Ok(GuestBootStage::RootMounted) => return Ok(()),
            Ok(stage) => return Err(OciPullError::GuestFailed(stage)),
            Err(NetworkProgressAttemptError::Timeout) => return Err(OciPullError::Timeout),
            Err(NetworkProgressAttemptError::Rejected) => {
                return Err(OciPullError::ProgressRejected);
            }
            Err(NetworkProgressAttemptError::Retry) => {
                if child.try_wait().map_err(|_| OciPullError::Spawn)?.is_some() {
                    return Err(OciPullError::Incomplete);
                }
                tokio::select! {
                    () = &mut stop => return Err(OciPullError::Cancelled),
                    () = tokio::time::sleep(progress_delay) => {}
                }
                progress_delay = next_retry_delay(progress_delay);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_pull_session(
    child: &mut VmmChild,
    worker_slot: &mut Option<NetworkWorkerProcess>,
    work: &PullWorkDir,
    pull_vm_id: Uuid,
    auth_token: &str,
    build_id: &str,
    request: &OciPullRequest,
    stop: impl std::future::Future<Output = ()>,
) -> Result<(), OciPullError> {
    tokio::pin!(stop);
    let deadline = tokio::time::Instant::now() + OCI_PULL_TIMEOUT;

    if child.try_wait().map_err(|_| OciPullError::Spawn)?.is_some() {
        return Err(OciPullError::Incomplete);
    }

    let executable = match &request.network_worker_executable {
        Some(path) => fs::canonicalize(path)?,
        None => fs::canonicalize(std::env::current_exe()?)?,
    };
    // Phase 1 host worker allows ONLY `cw-egress`: not binding, DERP, or gateway.
    let policy = CompiledPolicy::locked_with_platform_peers(&[request.egress_stream_addr])?;
    let network_hybrid = HybridVsockTarget::new(
        work.vsock_socket.clone(),
        codewire_vmm_guest_probe::GUEST_NETWORK_VSOCK_PORT,
    )?;
    let net_key = NetworkKey::derive(auth_token, pull_vm_id, 1)
        .map_err(|_| RunnerError::InvalidNetworkWorker)?;
    let net_deadline = tokio::time::Instant::now() + CONTROL_HANDOVER_TIMEOUT;
    let launch = NetworkStackLaunch {
        executable: &executable,
        working_directory: &work.path,
        hybrid: &network_hybrid,
        vm_id: pull_vm_id,
        generation: 1,
        deadline: net_deadline,
        mesh: None,
        mesh_credential_roots: None,
        policy: &policy,
        udp_peers: &[],
        intercepts: InterceptSet::default(),
        hosted_broker_network: true,
    };
    let worker = tokio::select! {
        () = &mut stop => return Err(OciPullError::Cancelled),
        started = spawn_network_stack_processes_with_vmm(
            &launch,
            net_key,
            NetworkWorkerMode::Product,
            Some(child),
        ) => {
            match started {
                Ok(worker) => worker,
                Err(RunnerError::ExitedDuringStart) => return Err(OciPullError::Incomplete),
                Err(error) => {
                    if child.try_wait().map_err(|_| OciPullError::Spawn)?.is_some() {
                        return Err(OciPullError::Incomplete);
                    }
                    return Err(error.into());
                }
            }
        }
    };
    *worker_slot = Some(worker);

    let message = HostedMessage::OciPull(HostedOciPull {
        image_reference: request.image_reference.clone(),
        build_id: build_id.to_owned(),
        pod_uid: request.pod_uid,
        egress_stream_addr: request.egress_stream_addr.to_string(),
        cluster_dns_ip: request.cluster_dns_ip.map(|ip| ip.to_string()),
        egress_token: request.egress_token.as_str().to_owned(),
        oci_mirror_addr: request.oci_mirror_addr.map(|addr| addr.to_string()),
        erofs_enabled: request.erofs_enabled,
        cached_erofs_layers: request.erofs_cached_layers.clone(),
    });
    deliver_oci_pull_message(
        child,
        &work.vsock_socket,
        auth_token,
        pull_vm_id,
        &message,
        &mut stop,
    )
    .await?;

    let progress_hybrid =
        HybridVsockTarget::new(work.vsock_socket.clone(), GUEST_PROGRESS_VSOCK_PORT)?;
    let mut progress_delay = INITIAL_RETRY_DELAY;
    loop {
        let attempt = tokio::select! {
            () = &mut stop => return Err(OciPullError::Cancelled),
            res = wait_for_network_progress_attempt(
                &progress_hybrid,
                auth_token,
                pull_vm_id,
                1,
                deadline,
                NetworkProgressGoal::LayersReady,
                None,
            ) => res,
        };
        match attempt {
            Ok(GuestBootStage::RootLayersReady) => break,
            Ok(stage) => return Err(OciPullError::GuestFailed(stage)),
            Err(NetworkProgressAttemptError::Timeout) => return Err(OciPullError::Timeout),
            Err(NetworkProgressAttemptError::Rejected) => {
                return Err(OciPullError::ProgressRejected);
            }
            Err(NetworkProgressAttemptError::Retry) => {
                if child.try_wait().map_err(|_| OciPullError::Spawn)?.is_some() {
                    return Err(OciPullError::Incomplete);
                }
                tokio::select! {
                    () = &mut stop => return Err(OciPullError::Cancelled),
                    () = tokio::time::sleep(progress_delay) => {}
                }
                progress_delay = next_retry_delay(progress_delay);
            }
        }
    }

    match tokio::time::timeout(EXIT_AFTER_READY_TIMEOUT, child.wait()).await {
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(_) => Err(OciPullError::Incomplete),
        Err(_) => Err(OciPullError::Timeout),
    }
}

async fn deliver_oci_pull_message(
    child: &mut VmmChild,
    vsock_socket: &Path,
    auth_token: &str,
    pull_vm_id: Uuid,
    message: &HostedMessage,
    stop: &mut std::pin::Pin<&mut (impl std::future::Future<Output = ()> + ?Sized)>,
) -> Result<(), OciPullError> {
    let deadline = tokio::time::Instant::now() + CONTROL_HANDOVER_TIMEOUT;
    let mut delay = INITIAL_RETRY_DELAY;
    loop {
        let send = send_hosted_to(vsock_socket, auth_token, pull_vm_id, 1, message);
        let result = tokio::select! {
            () = stop.as_mut() => return Err(OciPullError::Cancelled),
            res = send => res,
        };
        match result {
            Ok(()) => return Ok(()),
            Err(HostedSendError::Io(_) | HostedSendError::Connect(_))
                if tokio::time::Instant::now() < deadline =>
            {
                if child.try_wait().map_err(|_| OciPullError::Spawn)?.is_some() {
                    return Err(OciPullError::Incomplete);
                }
                tokio::select! {
                    () = stop.as_mut() => return Err(OciPullError::Cancelled),
                    () = tokio::time::sleep(delay) => {}
                }
                delay = next_retry_delay(delay);
            }
            Err(error) => return Err(OciPullError::HostedSend(error)),
        }
    }
}

/// Clone a pre-formatted sparse ext4 template for `label` and `bytes` (O(1)
/// `FICLONE` reflink on XFS/btrfs or sparse copy on ext4) to avoid running
/// `mkfs.ext4` twice on every cold OCI pull. Falls back cleanly to direct
/// formatting if template creation fails.
pub(super) fn seed_or_format_sparse_ext4(
    template_dir: &Path,
    dst: &Path,
    bytes: u64,
    label: &str,
) -> Result<(), OciPullError> {
    if let Ok(template_path) = ensure_pull_ext4_template(template_dir, bytes, label)
        && let Ok(source) = File::open(&template_path)
        && crate::fs_clone::clone_or_copy(&source, dst, |_| Ok(())).is_ok()
    {
        fs::set_permissions(dst, fs::Permissions::from_mode(0o600))?;
        return Ok(());
    }
    let _ = fs::remove_file(dst);
    prepare_sparse_ext4(dst, bytes, label)
}

fn ensure_pull_ext4_template(
    template_dir: &Path,
    bytes: u64,
    label: &str,
) -> Result<PathBuf, OciPullError> {
    let _guard = PULL_TEMPLATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    fs::create_dir_all(template_dir)?;
    fs::set_permissions(template_dir, fs::Permissions::from_mode(0o700))?;
    let template_path = template_dir.join(format!("{label}-{bytes}.raw"));
    if let Ok(meta) = fs::symlink_metadata(&template_path)
        && meta.file_type().is_file()
        && meta.len() == bytes
    {
        return Ok(template_path);
    }
    let tmp = template_dir.join(format!(".tmp-{label}-{bytes}-{}", Uuid::new_v4()));
    if let Err(err) = prepare_sparse_ext4(&tmp, bytes, label) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o400))?;
    if let Err(err) = fs::rename(&tmp, &template_path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(template_path)
}

fn prepare_sparse_ext4(path: &Path, bytes: u64, label: &str) -> Result<(), OciPullError> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.set_len(bytes)?;
    drop(file);
    format_ext4_disk(path, label)?;
    Ok(())
}

fn seal_and_promote_custom_disk(
    staged_disk: &Path,
    target_directory: &Path,
    build_id: &str,
    image_reference: &str,
    erofs_layers: Vec<String>,
    staged_erofs_dir: Option<&Path>,
) -> Result<AdmittedCustomImageDisk, OciPullError> {
    let metadata = fs::symlink_metadata(staged_disk)?;
    let record = CustomImageDiskRecord {
        format_version: IMAGE_DISK_FORMAT_VERSION,
        build_id: build_id.to_owned(),
        image_reference: image_reference.to_owned(),
        disk_bytes: metadata.len(),
        erofs_layers,
    };
    record.validate()?;

    let parent = target_directory.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "custom disk dir has no parent")
    })?;
    fs::create_dir_all(parent)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;

    let staged_dir = parent.join(format!(".staging-custom-{build_id}"));
    let _ = fs::remove_dir_all(&staged_dir);
    fs::create_dir(&staged_dir)?;
    fs::set_permissions(&staged_dir, fs::Permissions::from_mode(0o700))?;

    let final_disk = staged_dir.join(DISK_NAME);
    fs::rename(staged_disk, &final_disk)?;
    fs::set_permissions(&final_disk, fs::Permissions::from_mode(0o400))?;

    if !record.erofs_layers.is_empty()
        && let Some(src_erofs_dir) = staged_erofs_dir
    {
        let dst_erofs_dir = staged_dir.join(crate::erofs_cache::STAGED_EROFS_LAYERS_DIR);
        fs::create_dir(&dst_erofs_dir)?;
        fs::set_permissions(&dst_erofs_dir, fs::Permissions::from_mode(0o700))?;
        let mut moved_digests = std::collections::BTreeSet::new();
        for digest in &record.erofs_layers {
            if !moved_digests.insert(digest.as_str()) {
                continue;
            }
            let filename = format!("{digest}.erofs");
            let src = src_erofs_dir.join(&filename);
            let dst = dst_erofs_dir.join(&filename);
            match fs::rename(&src, &dst) {
                Ok(()) => {
                    fs::set_permissions(&dst, fs::Permissions::from_mode(0o400))?;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    // Layer was already present in the host's pre-cached layer store.
                }
                Err(err) => return Err(err.into()),
            }
        }
    }

    let record_bytes = serde_json::to_vec(&record)
        .map_err(|_| ImageDiskError::InvalidRecord(build_id.to_owned()))?;
    let record_path = staged_dir.join(RECORD_NAME);
    let mut record_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&record_path)?;
    io::Write::write_all(&mut record_file, &record_bytes)?;
    record_file.sync_all()?;
    drop(record_file);

    // Atomic promotion into `target_directory` (remove any prior failed attempt).
    let _ = fs::remove_dir_all(target_directory);
    fs::rename(&staged_dir, target_directory)?;
    Ok(admit_custom(target_directory, Some(build_id))?)
}

pub(super) fn generate_pull_token() -> Zeroizing<String> {
    let mut bytes = [0_u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Zeroizing::new(hex)
}

pub(super) fn pull_cid(pull_vm_id: Uuid) -> u32 {
    let bytes = pull_vm_id.as_bytes();
    3 + u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) % (u32::MAX - 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_promote_moves_only_manifest_referenced_erofs_layers() {
        let dir = tempfile::tempdir().unwrap();
        let staged_disk = dir.path().join("image.raw");
        fs::write(&staged_disk, vec![0_u8; 4096]).unwrap();

        let src_erofs_dir = dir.path().join("staged-erofs");
        fs::create_dir(&src_erofs_dir).unwrap();
        let referenced = "a".repeat(64);
        let pre_cached = "b".repeat(64);
        let unreferenced = "c".repeat(64);
        fs::write(
            src_erofs_dir.join(format!("{referenced}.erofs")),
            vec![1_u8; 4096],
        )
        .unwrap();
        fs::write(
            src_erofs_dir.join(format!("{unreferenced}.erofs")),
            vec![2_u8; 4096],
        )
        .unwrap();

        let target_dir = dir.path().join("out");
        let build_id = "0123456789abcdef0123456789abcdef";
        let admitted = seal_and_promote_custom_disk(
            &staged_disk,
            &target_dir,
            build_id,
            "docker.io/library/alpine:3.21",
            vec![pre_cached, referenced.clone()],
            Some(&src_erofs_dir),
        )
        .unwrap();
        assert_eq!(admitted.record.erofs_layers.len(), 2);

        let dst_erofs_dir = target_dir.join(crate::erofs_cache::STAGED_EROFS_LAYERS_DIR);
        assert!(dst_erofs_dir.join(format!("{referenced}.erofs")).is_file());
        assert!(!dst_erofs_dir.join(format!("{unreferenced}.erofs")).exists());
        assert!(
            src_erofs_dir
                .join(format!("{unreferenced}.erofs"))
                .is_file()
        );
    }

    #[test]
    fn oci_pull_error_should_fallback_from_golden_distinguishes_vm_health_from_image_failures() {
        assert!(OciPullError::Incomplete.should_fallback_from_golden());
        assert!(OciPullError::Spawn.should_fallback_from_golden());
        assert!(OciPullError::Timeout.should_fallback_from_golden());
        assert!(OciPullError::ProgressRejected.should_fallback_from_golden());
        assert!(OciPullError::Golden("corrupt").should_fallback_from_golden());
        assert!(OciPullError::Runner(RunnerError::ExitedDuringStart).should_fallback_from_golden());
        assert!(
            OciPullError::GuestFailed(GuestBootStage::WorkspaceNetVsockFailed)
                .should_fallback_from_golden()
        );

        // Image/registry failures reported after cw __guest-oci-pull ran, and
        // explicit cancellation, must not invalidate a healthy golden snapshot.
        assert!(
            !OciPullError::GuestFailed(GuestBootStage::SetupFailed).should_fallback_from_golden()
        );
        assert!(!OciPullError::Cancelled.should_fallback_from_golden());
    }
}
