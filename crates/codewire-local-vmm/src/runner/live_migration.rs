//! Cloud Hypervisor live-migration launch, receive, and send helpers (#8023).
//!
//! Cloud Hypervisor speaks raw migration bytes over its Unix socket without
//! native TLS. This module only ever passes local Unix socket paths under the
//! VM's private `checkpoints/` directory to `vm.receive-migration` and
//! `vm.send-migration`; `pod_runtime::live_migration` bridges those local Unix
//! sockets through an in-process mTLS tunnel pinned to `operation_generation`.

use super::*;
use crate::cloud_hypervisor::CommandSpec;

const MIGRATION_SEND_SOCKET_NAME: &str = "migrate-send.sock";
const MIGRATION_RECV_SOCKET_NAME: &str = "migrate-recv.sock";

/// A target Cloud Hypervisor process launched in bare `--api-socket` mode,
/// ready to accept one incoming live-migration stream over a local Unix socket
/// and finalize hosted post-restore rebind.
pub struct ReceivingVm {
    prepared: PreparedVm,
    startup: StartupOwnership,
    api: ChApiClient,
    migration_socket: PathBuf,
    started_at: std::time::Instant,
    isolate_vmm_netns: bool,
    vmm_netns_launcher: Option<Arc<vmm_netns_launcher::VmmNetnsLauncherClient>>,
}

impl ReceivingVm {
    /// Private local Unix socket path passed to `PUT /api/v1/vm.receive-migration`.
    pub fn migration_socket_path(&self) -> &Path {
        &self.migration_socket
    }

    /// Instructs the receiving Cloud Hypervisor process to bind
    /// [`Self::migration_socket_path`] and receive the incoming VM stream.
    pub async fn receive_migration(&self, timeout: Duration) -> Result<(), RunnerError> {
        let _ = std::fs::remove_file(&self.migration_socket);
        self.api
            .receive_migration(&self.migration_socket, timeout)
            .await?;
        Ok(())
    }

    /// Completes the post-receive guest handoff (`CheckpointAction::Resume`,
    /// `HostedMessage::RestoreSettings`, `HostedMessage::Tokens`,
    /// `CheckpointAction::Thaw`) and promotes the receiver into a supervised
    /// [`RunningVm`].
    ///
    /// Any failure terminates the VMM process immediately and cleans up the
    /// local migration socket.
    pub async fn finalize_hosted_rebind(
        mut self,
        restore_settings: codewire_vmm_guest_probe::hosted_control::HostedSettings,
        restore_tokens: codewire_vmm_guest_probe::hosted_control::HostedTokens,
        guest_abi: u32,
    ) -> Result<RunningVm, RunnerError> {
        let _ = std::fs::remove_file(&self.migration_socket);
        let finalized = async {
            let info = self.api.info().await?;
            if info.state.as_deref() == Some("Paused") {
                self.api.resume().await?;
            }
            let hybrid = wait_for_vsock_socket(
                &self.prepared.paths,
                self.startup.process(),
                self.prepared.request.daemon_vsock_port,
                START_TIMEOUT,
            )
            .await?;
            let frozen = checkpoint::resume_restored_frozen(
                &self.prepared.paths.vsock_socket,
                &self.prepared.token,
                self.prepared.request.vm_id,
                self.prepared.request.generation,
                guest_abi,
            )
            .await?;
            hosted::send_restore_settings_target(
                &hybrid,
                &self.prepared.token,
                self.prepared.request.vm_id,
                self.prepared.request.generation,
                restore_settings,
            )
            .await
            .map_err(|_| {
                RunnerError::Checkpoint("could not deliver migrated Pod settings before thaw")
            })?;
            hosted::send_hosted_target(
                &hybrid,
                &self.prepared.token,
                self.prepared.request.vm_id,
                self.prepared.request.generation,
                &codewire_vmm_guest_probe::hosted_control::HostedMessage::Tokens(restore_tokens),
            )
            .await
            .map_err(|_| {
                RunnerError::Checkpoint("could not deliver migrated Pod tokens before thaw")
            })?;
            let mut report = checkpoint::thaw_restored(
                frozen,
                &self.prepared.paths.vsock_socket,
                &self.prepared.token,
                self.prepared.request.vm_id,
                self.prepared.request.generation,
                guest_abi,
            )
            .await?;
            report.vmm = self.started_at.elapsed();
            self.prepared.paths.validate_diagnostics()?;
            let persisted = PersistedVmState {
                schema_version: PERSISTED_STATE_SCHEMA_VERSION,
                vm_id: self.prepared.request.vm_id,
                generation: self.prepared.request.generation,
                intercept: !self.prepared.request.intercepts.is_empty(),
                vsock_cid: self.prepared.request.vsock_cid,
                daemon_vsock_port: self.prepared.request.daemon_vsock_port,
                phase: VmPhase::Running,
                process: self.startup.process().identity().clone(),
                state_disk: self.prepared.state_disk.clone(),
                docker_disk: self.prepared.docker_disk.clone(),
                root_generation: Some(self.prepared.request.root_generation.clone()),
                root_disk: self.prepared.root_disk.clone(),
                unified_disk: self.prepared.request.unified_disk,
                cw_runtime_disk: self.prepared.cw_runtime_disk.clone(),
                cw_runtime_moved_from_generation: self
                    .prepared
                    .request
                    .cw_runtime_moved_from_generation
                    .clone(),
                api_socket: Some(set_socket_private(&self.prepared.paths.api_socket)?),
                vsock_socket: Some(set_socket_private(&self.prepared.paths.vsock_socket)?),
            };
            persisted.write_atomic(&self.prepared.paths.state_file)?;
            Ok::<_, RunnerError>((hybrid, report))
        }
        .await;

        let (hybrid, report) = match finalized {
            Ok(value) => value,
            Err(error) => {
                // Best effort: terminate the receiver VMM on any handoff failure.
                let _ = self.startup.terminate_admitted().await;
                return Err(error);
            }
        };
        let (child, process) = self.startup.disarm();
        Ok(RunningVm {
            front_door: self.prepared.front_door,
            stage_times: GuestStageTimes::default(),
            host_ports: self.prepared.request.host_ports.clone(),
            request: self.prepared.request,
            paths: self.prepared.paths,
            state_disk: self.prepared.state_disk,
            docker_disk: self.prepared.docker_disk,
            root_disk: self.prepared.root_disk,
            setup_disk: self.prepared.setup_disk,
            cw_runtime_disk: self.prepared.cw_runtime_disk,
            direct_shares: Vec::new(),
            token: self.prepared.token,
            child,
            process,
            api: self.api,
            hybrid,
            network_worker: None,
            host_port_listeners: self.prepared.host_port_listeners,
            wake_hook: None,
            restored: Some(report),
            hosted_egress: self.prepared.hosted_egress,
            isolate_vmm_netns: self.isolate_vmm_netns,
            vmm_netns_launcher: self.vmm_netns_launcher,
            vmm_upgrade_backend: VmmUpgradeBackendKind::CloudHypervisor,
            suppress_network_worker_exit: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            _lock: self.prepared.lock,
        })
    }

    /// Terminates the receiving Cloud Hypervisor process and removes the local
    /// migration socket.
    pub async fn abort(mut self) {
        let _ = std::fs::remove_file(&self.migration_socket);
        // Best effort: we are already aborting a failed or cancelled receive.
        let _ = self.startup.terminate_admitted().await;
    }
}

impl CloudHypervisorRunner {
    /// Launches a bare Cloud Hypervisor process ready to accept one live
    /// migration over a local Unix socket (`PUT /api/v1/vm.receive-migration`).
    ///
    /// Requires a raw Block workspace disk (`state_disk_block_device.is_some()`),
    /// matching the Guardrail #2/#3 invariant that live migration never targets
    /// a host-mounted `Filesystem` PVC.
    pub async fn launch_receive_migration(
        &self,
        prepared: PreparedVm,
    ) -> Result<ReceivingVm, RunnerError> {
        if prepared.request.state_disk_block_device.is_none() {
            return Err(RunnerError::Checkpoint(
                "live migration requires a raw Block workspace device",
            ));
        }
        preflight()?;
        self.artifacts.revalidate()?;
        if let Some(device_path) = &prepared.request.state_disk_block_device {
            prepared.state_disk.revalidate_block_device(device_path)?;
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

        let command = CommandSpec::receive_migration(
            self.artifacts.cloud_hypervisor.path().to_owned(),
            &prepared.paths.api_socket,
        )?;
        let started_at = std::time::Instant::now();
        let vmm = spawn_cloud_hypervisor(
            &command,
            &prepared.paths.vm_dir,
            self.isolate_vmm_netns,
            self.vmm_netns_launcher.as_deref(),
        )?;
        let mut startup = StartupOwnership::new(vmm);
        let pid = startup
            .child_mut()
            .id()
            .ok_or_else(|| RunnerError::Spawn(std::io::Error::other("spawned VMM has no PID")))?;
        let process = match LiveProcess::capture_child(pid, command.program()) {
            Ok(process) => process,
            Err(error) => {
                startup.terminate_unadmitted(pid).await?;
                return Err(error.into());
            }
        };
        startup.admit(process);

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
            return Err(error.into());
        }

        let api = match wait_for_api_socket(&prepared.paths, startup.process(), START_TIMEOUT).await
        {
            Ok(api) => api,
            Err(error) => {
                startup.terminate_admitted().await?;
                return Err(error);
            }
        };
        if let Err(error) = api.ping().await {
            startup.terminate_admitted().await?;
            return Err(error.into());
        }
        let migration_socket = prepared
            .paths
            .checkpoints_dir
            .join(MIGRATION_RECV_SOCKET_NAME);
        Ok(ReceivingVm {
            prepared,
            startup,
            api,
            migration_socket,
            started_at,
            isolate_vmm_netns: self.isolate_vmm_netns,
            vmm_netns_launcher: self.vmm_netns_launcher.clone(),
        })
    }
}

impl RunningVm {
    /// Local Unix socket path under the VM's Landlock-admitted `checkpoints/`
    /// directory used to stream live-migration bytes out of Cloud Hypervisor.
    pub fn migration_send_socket_path(&self) -> PathBuf {
        self.paths.checkpoints_dir.join(MIGRATION_SEND_SOCKET_NAME)
    }

    /// Streams this running VM's memory and device state out of Cloud
    /// Hypervisor to `unix_socket` (`PUT /api/v1/vm.send-migration`).
    pub async fn send_migration_via_unix_socket(
        &mut self,
        unix_socket: &Path,
        timeout: Duration,
    ) -> Result<(), RunnerError> {
        if !matches!(self.try_exit()?, ExitClass::StillRunning) {
            return Err(RunnerError::Checkpoint("the VM is not running"));
        }
        self.api.send_migration(unix_socket, timeout).await?;
        Ok(())
    }
}

pub(super) async fn wait_for_api_socket_at(
    api_socket: &Path,
    process: &LiveProcess,
    timeout: Duration,
) -> Result<ChApiClient, RunnerError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut delay = crate::ch_api::SOCKET_POLL_INITIAL;
    loop {
        if process.is_exited()? {
            return Err(RunnerError::ExitedDuringStart);
        }
        if api_socket.exists() {
            set_socket_private(api_socket)?;
            let expected_peer = process.identity().clone();
            return Ok(ChApiClient::new(api_socket)?.with_expected_peer(expected_peer));
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(RunnerError::StartTimeout);
        }
        tokio::time::sleep(delay.min(deadline - now)).await;
        delay = crate::ch_api::next_socket_poll_delay(delay);
    }
}

async fn wait_for_api_socket(
    paths: &VmPaths,
    process: &LiveProcess,
    timeout: Duration,
) -> Result<ChApiClient, RunnerError> {
    wait_for_api_socket_at(&paths.api_socket, process, timeout).await
}

pub(super) async fn wait_for_vsock_socket(
    paths: &VmPaths,
    process: &LiveProcess,
    daemon_vsock_port: u32,
    timeout: Duration,
) -> Result<HybridVsockTarget, RunnerError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut delay = crate::ch_api::SOCKET_POLL_INITIAL;
    loop {
        if process.is_exited()? {
            return Err(RunnerError::ExitedDuringStart);
        }
        if paths.vsock_socket.exists() {
            set_socket_private(&paths.vsock_socket)?;
            let expected_peer = process.identity().clone();
            return Ok(
                HybridVsockTarget::new(paths.vsock_socket.clone(), daemon_vsock_port)?
                    .with_expected_peer(expected_peer),
            );
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(RunnerError::StartTimeout);
        }
        tokio::time::sleep(delay.min(deadline - now)).await;
        delay = crate::ch_api::next_socket_poll_delay(delay);
    }
}
