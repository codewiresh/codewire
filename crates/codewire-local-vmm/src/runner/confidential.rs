//! Live Cloud Hypervisor `v55.0` KVM AMD SEV-SNP launcher (`For #76`).
//!
//! Launches a confidential SEV-SNP sandbox VM via [`ConfidentialSnpVmConfig`]
//! with a dedicated [`ConfidentialRunningVm`] handle that exposes only network
//! attachment, hosted control handoff, authenticated progress polling, and
//! clean shutdown. Suspend, hibernate, and VM snapshot/checkpoint APIs are
//! intentionally absent at the type level.

use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};
use std::time::Duration;

use codewire_egress_policy::CompiledPolicy;
use codewire_egress_policy::intercept::InterceptSet;
use codewire_vmm_guest_probe::hosted_control::{HostedMessage, HostedWorkspaceInit};
use codewire_vmm_guest_probe::{GuestBootStage, NetworkKey, Seed};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    CloudHypervisorRunner, HostedSendError, NETWORK_WORKER_RETRY_DELAY,
    NetworkProgressAttemptError, NetworkProgressGoal, NetworkStackLaunch, NetworkWorkerMode,
    NetworkWorkerProcess, RunnerError, SIGNAL_STOP_TIMEOUT, Signal, StartupOwnership, boot_seed,
    hosted, kill_and_reap, network_stack_attach_timeout, preflight, signal_or_observe_exit,
    spawn_cloud_hypervisor, spawn_network_stack_processes, stop_egress_broker_process,
    stop_network_worker_process, vmm_start_exit, wait_for_endpoints,
    wait_for_network_progress_attempt,
};
use crate::ch_api::ChApiClient;
use crate::cloud_hypervisor::ConfidentialSnpVmConfig;
use crate::host::process::LiveProcess;
use crate::hybrid_vsock::HybridVsockTarget;
use crate::image_disk::ImageDiskAttachment;
use crate::pod_runtime::confidential::prepare_init_data_disk;
use crate::state::{VmLock, VmPaths, publish_seed};

/// Parameters required to boot one confidential AMD SEV-SNP sandbox VM.
#[derive(Clone, Debug)]
pub struct ConfidentialSnpLaunchRequest {
    pub vm_id: Uuid,
    pub generation: u64,
    pub vsock_cid: u32,
    pub daemon_vsock_port: u32,
    pub vcpus: u8,
    pub memory_mib: u32,
    pub workspace_block_device: PathBuf,
    pub init_data_path: PathBuf,
    pub cw_runtime_catalog_generation: String,
    pub image_disk: Option<ImageDiskAttachment>,
    pub hosted_workspace_init: Option<HostedWorkspaceInit>,
    pub docker_data_disk: bool,
    pub network_policy: CompiledPolicy,
    pub udp_peers: Vec<SocketAddrV4>,
}

/// Live handle to a confidential AMD SEV-SNP Cloud Hypervisor VM.
///
/// Unlike [`super::RunningVm`], this handle exposes no pause, suspend,
/// hibernate, or snapshot controls so confidential VMs never take host
/// memory checkpoints.
pub struct ConfidentialRunningVm {
    vm_id: Uuid,
    generation: u64,
    paths: VmPaths,
    token: Zeroizing<String>,
    api: ChApiClient,
    hybrid: HybridVsockTarget,
    child: tokio::process::Child,
    process: LiveProcess,
    network_policy: CompiledPolicy,
    udp_peers: Vec<SocketAddrV4>,
    network_worker: Option<NetworkWorkerProcess>,
    _lock: VmLock,
}

impl CloudHypervisorRunner {
    /// Stages `CWINITD1` and `CWSEED1`, validates the SEV-SNP command
    /// allowlist, spawns Cloud Hypervisor `v55.0` with `--platform
    /// vm_type=sev_snp`, and waits for the VMM API and vsock socket.
    pub async fn start_confidential_snp(
        &self,
        request: ConfidentialSnpLaunchRequest,
    ) -> Result<ConfidentialRunningVm, RunnerError> {
        preflight()?;
        self.artifacts.revalidate()?;
        self.artifacts.require_current_guest_seed_abi()?;
        let igvm = self
            .artifacts
            .igvm
            .as_ref()
            .ok_or(RunnerError::InvalidRequest)?
            .path()
            .to_owned();

        let paths = VmPaths::create(&self.state_root, request.vm_id)?;
        let lock = paths.lock()?;

        let init_data_disk_path = paths.vm_dir.join("init-data.raw");
        let prepared_init_data =
            prepare_init_data_disk(&request.init_data_path, &init_data_disk_path)
                .map_err(|_| RunnerError::InvalidRequest)?;

        let cw_runtime_disk =
            self.open_cw_runtime_disk(Some(&request.cw_runtime_catalog_generation))?;
        let image_disk = request
            .image_disk
            .as_ref()
            .map(|disk| disk.admit(&self.state_root))
            .transpose()?;

        // CWSEED1 carries only untrusted host-guest vsock framing keys; the
        // confidential guest verifies CWRUNTM1, CWIMAGE1, binding URL, and CA
        // roots strictly from measured init_data (never CWSEED1).
        let token = Zeroizing::new(boot_seed::generate_auth_token());
        let mut seed = Seed::new_with_all_bindings(
            request.vm_id,
            request.generation,
            request.daemon_vsock_port,
            token.as_str().to_owned(),
            None,
            None,
            None,
        )?
        .with_hosted();
        if request.docker_data_disk {
            seed = seed.with_docker_data_disk();
        }
        if image_disk.is_some() {
            seed = seed.with_image_disk();
        }
        publish_seed(&paths.seed_disk, &seed.encode())?;

        let vm_config = ConfidentialSnpVmConfig {
            executable: self.artifacts.cloud_hypervisor.path().to_owned(),
            igvm,
            kernel: self.artifacts.kernel.path().to_owned(),
            initramfs: self.artifacts.initramfs.path().to_owned(),
            host_data_hex: prepared_init_data.host_data_hex,
            workspace_block_device: request.workspace_block_device,
            init_data_disk: prepared_init_data.disk_path,
            seed_disk: Some(paths.seed_disk.clone()),
            cw_runtime_disk: cw_runtime_disk.as_ref().map(|disk| disk.path.clone()),
            image_disk: image_disk.as_ref().map(|disk| disk.path.clone()),
            hosted_workspace_init: request.hosted_workspace_init,
            api_socket: paths.api_socket.clone(),
            vsock_socket: paths.vsock_socket.clone(),
            vsock_cid: request.vsock_cid,
            vcpus: request.vcpus,
            memory_mib: request.memory_mib,
        };
        let command = vm_config.command()?;

        let vmm = spawn_cloud_hypervisor(&command, &paths.vm_dir)?;
        let mut startup = StartupOwnership::new(vmm);
        let pid = startup.child_mut().id().ok_or(RunnerError::Spawn)?;
        let process = match LiveProcess::capture_child(pid, command.program()) {
            Ok(process) => process,
            Err(error) => {
                startup.terminate_unadmitted(pid).await?;
                return Err(error.into());
            }
        };
        startup.admit(process);

        let (api, hybrid) =
            match wait_for_endpoints(&paths, startup.process(), request.daemon_vsock_port).await {
                Ok(pair) => pair,
                Err(error) => {
                    startup.terminate_admitted().await?;
                    return Err(error);
                }
            };
        if let Err(error) = api.ping().await {
            startup.terminate_admitted().await?;
            return Err(error.into());
        }

        let (child, process) = startup.disarm();
        Ok(ConfidentialRunningVm {
            vm_id: request.vm_id,
            generation: request.generation,
            paths,
            token,
            api,
            hybrid,
            child,
            process,
            network_policy: request.network_policy,
            udp_peers: request.udp_peers,
            network_worker: None,
            _lock: lock,
        })
    }
}

impl ConfidentialRunningVm {
    #[must_use]
    pub fn paths(&self) -> &VmPaths {
        &self.paths
    }

    /// Waits for the guest's early boot progress (`RootMounted`) and attaches
    /// `cw __native-network-worker` in broker mode so the confidential guest
    /// can reach Trustee KBS (`CODEWIRE_POD_PLATFORM_PEERS`) before unlocking
    /// its encrypted storage.
    pub async fn start_network_worker(
        &mut self,
        executable: &Path,
        timeout: Duration,
    ) -> Result<(), RunnerError> {
        if self.network_worker.is_some()
            || timeout.is_zero()
            || !executable.is_absolute()
            || std::fs::canonicalize(executable).ok().as_deref() != Some(executable)
            || !std::fs::metadata(executable).is_ok_and(|metadata| metadata.is_file())
        {
            return Err(RunnerError::InvalidNetworkWorker);
        }

        let readiness_deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().map_err(|_| RunnerError::Wait)? {
                return Err(vmm_start_exit(status, RunnerError::ExitedDuringStart));
            }
            match wait_for_network_progress_attempt(
                &self.hybrid,
                self.token.as_str(),
                self.vm_id,
                self.generation,
                readiness_deadline,
                NetworkProgressGoal::RootMounted,
                None,
            )
            .await
            {
                Ok(_) => break,
                Err(NetworkProgressAttemptError::Retry)
                    if tokio::time::Instant::now() < readiness_deadline =>
                {
                    tokio::time::sleep(NETWORK_WORKER_RETRY_DELAY).await;
                }
                Err(_) => return Err(RunnerError::NetworkWorkerStartTimeout),
            }
        }

        let deadline = tokio::time::Instant::now()
            + network_stack_attach_timeout(timeout, NetworkWorkerMode::Product);
        let mut last_failure = None;
        loop {
            if let Some(status) = self.child.try_wait().map_err(|_| RunnerError::Wait)? {
                return Err(vmm_start_exit(
                    status,
                    last_failure.map_or(
                        RunnerError::ExitedDuringStart,
                        RunnerError::NetworkWorkerStartup,
                    ),
                ));
            }
            let key = NetworkKey::derive(self.token.as_str(), self.vm_id, self.generation)
                .map_err(|_| RunnerError::InvalidNetworkWorker)?;
            let launch = NetworkStackLaunch {
                executable,
                working_directory: &self.paths.vm_dir,
                hybrid: &self.hybrid,
                vm_id: self.vm_id,
                generation: self.generation,
                deadline,
                mesh: None,
                mesh_credential_roots: None,
                policy: &self.network_policy,
                udp_peers: &self.udp_peers,
                intercepts: InterceptSet::default(),
                hosted_broker_network: true,
            };
            match spawn_network_stack_processes(&launch, key, NetworkWorkerMode::Product).await {
                Ok(worker) => {
                    self.network_worker = Some(worker);
                    return Ok(());
                }
                Err(RunnerError::NetworkWorkerStartup(failure))
                    if tokio::time::Instant::now() < deadline =>
                {
                    last_failure = Some(failure);
                    tokio::time::sleep(NETWORK_WORKER_RETRY_DELAY).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Sends one hosted control message, retrying connection establishment up
    /// to `timeout` while the confidential guest finishes Trustee KBS
    /// attestation, `dm-integrity`/`dm-crypt` unlock, and `dm-verity` setup.
    pub async fn send_hosted_with_timeout(
        &mut self,
        message: &HostedMessage,
        timeout: Duration,
    ) -> Result<(), HostedSendError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.child.try_wait().ok().flatten().is_some() {
                return Err(HostedSendError::Timeout);
            }
            match hosted::send_hosted_to(
                &self.paths.vsock_socket,
                &self.token,
                self.vm_id,
                self.generation,
                message,
            )
            .await
            {
                Ok(()) => return Ok(()),
                Err(HostedSendError::Connect(_) | HostedSendError::Io(_))
                    if tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Waits for the guest's authenticated terminal boot stage
    /// (`DaemonStarted` or failure).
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
                self.vm_id,
                self.generation,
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
                Err(_) => return Err(RunnerError::NetworkWorkerStartTimeout),
            }
        }
    }

    /// Returns `Ok(Some(status))` if the Cloud Hypervisor process has exited.
    pub fn try_wait_vmm(&mut self) -> Result<Option<std::process::ExitStatus>, RunnerError> {
        self.child.try_wait().map_err(|_| RunnerError::Wait)
    }

    /// Returns `true` if the host network worker or egress broker exited.
    pub fn network_worker_exited(&mut self) -> Result<bool, RunnerError> {
        let Some(worker) = self.network_worker.as_mut() else {
            return Ok(false);
        };
        if worker
            .child
            .try_wait()
            .map_err(|_| RunnerError::Wait)?
            .is_some()
        {
            return Ok(true);
        }
        if let Some(broker) = worker.broker.as_mut()
            && broker
                .child
                .try_wait()
                .map_err(|_| RunnerError::Wait)?
                .is_some()
        {
            return Ok(true);
        }
        Ok(false)
    }

    /// Requests graceful shutdown, then stops the VMM and host network worker
    /// cleanly.
    pub async fn stop(mut self, grace: Duration) -> Result<(), RunnerError> {
        let _ = self.api.shutdown().await;
        if !self.process.wait_exited(grace).await? {
            let _ = self.api.shutdown_vmm().await;
            if !self.process.wait_exited(SIGNAL_STOP_TIMEOUT).await?
                && !signal_or_observe_exit(&self.process, Signal::TERM)?
                && !self.process.wait_exited(SIGNAL_STOP_TIMEOUT).await?
            {
                let _ = kill_and_reap(&self.process, &mut self.child).await;
            }
        }
        let _ = self.child.wait().await;
        if let Some(mut worker) = self.network_worker.take() {
            let _ = stop_network_worker_process(&mut worker).await;
            if let Some(broker) = worker.broker.as_mut() {
                let _ = stop_egress_broker_process(broker).await;
            }
        }
        Ok(())
    }
}
