//! Starting a boot's isolated host network worker and egress broker processes:
//! their confined spawn, parallel bootstrap over control sockets, broker
//! descriptor handoff, guest network descriptor handoff, and readiness.
//!
//! Spawning the egress broker and network worker concurrently eliminates one
//! full child-process boot from every VM start, and [`PrestartedNetworkStack`]
//! allows golden-snapshot restores to overlap broker + worker boot and
//! confinement with Cloud Hypervisor's `--restore` without relaxing any
//! confinement, key-isolation, or guest-readiness invariant.

use super::*;

pub(super) struct NetworkStackBootSpec<'a> {
    pub(super) executable: &'a Path,
    pub(super) working_directory: &'a Path,
    pub(super) vm_id: Uuid,
    pub(super) generation: u64,
    pub(super) deadline: tokio::time::Instant,
    pub(super) mesh: Option<&'a MeshAttachment>,
    pub(super) policy: &'a CompiledPolicy,
    pub(super) udp_peers: &'a [std::net::SocketAddrV4],
    pub(super) intercepts: codewire_egress_policy::intercept::InterceptSet,
    pub(super) hosted_broker_network: bool,
}

impl<'a> NetworkStackLaunch<'a> {
    pub(super) fn boot_spec(&self) -> NetworkStackBootSpec<'a> {
        NetworkStackBootSpec {
            executable: self.executable,
            working_directory: self.working_directory,
            vm_id: self.vm_id,
            generation: self.generation,
            deadline: self.deadline,
            mesh: self.mesh,
            policy: self.policy,
            udp_peers: self.udp_peers,
            intercepts: self.intercepts.clone(),
            hosted_broker_network: self.hosted_broker_network,
        }
    }
}

struct PreparedNetworkWorker {
    startup: NetworkWorkerStartup,
    bootstrap: tokio::net::UnixStream,
    mesh_ingress_key: Option<Zeroizing<[u8; MESH_INGRESS_CONTROL_KEY_LEN]>>,
    product_worker: bool,
}

struct BrokerReadyNetworkWorker {
    startup: NetworkWorkerStartup,
    bootstrap: tokio::net::UnixStream,
    mesh_ingress_key: Option<Zeroizing<[u8; MESH_INGRESS_CONTROL_KEY_LEN]>>,
    product_worker: bool,
    host_udp_bridge: Option<udp_bridge::HostUdpBridge>,
}

/// Immutable inputs snapshotted from a [`PreparedVm`] so the egress broker and
/// network worker can boot and confine concurrently with Cloud Hypervisor
/// `--restore`.
#[cfg(target_os = "linux")]
pub(crate) struct PrestartNetworkStackParams {
    executable: PathBuf,
    working_directory: PathBuf,
    vm_id: Uuid,
    generation: u64,
    network_key: NetworkKey,
    deadline: tokio::time::Instant,
    mesh: Option<MeshAttachment>,
    policy: CompiledPolicy,
    udp_peers: Vec<std::net::SocketAddrV4>,
    intercepts: codewire_egress_policy::intercept::InterceptSet,
    hosted_broker_network: bool,
}

/// A confined egress broker and broker-attached network worker waiting only for
/// the restored guest's readiness and vsock network descriptor.
#[cfg(target_os = "linux")]
pub(crate) struct PrestartedNetworkStack {
    broker: EgressBrokerProcess,
    worker: BrokerReadyNetworkWorker,
}

#[cfg(target_os = "linux")]
impl PrestartedNetworkStack {
    pub(crate) async fn start(params: PrestartNetworkStackParams) -> Result<Self, RunnerError> {
        let spec = NetworkStackBootSpec {
            executable: &params.executable,
            working_directory: &params.working_directory,
            vm_id: params.vm_id,
            generation: params.generation,
            deadline: params.deadline,
            mesh: params.mesh.as_ref(),
            policy: &params.policy,
            udp_peers: &params.udp_peers,
            intercepts: params.intercepts,
            hosted_broker_network: params.hosted_broker_network,
        };
        let (broker, worker) =
            boot_product_stack_to_broker_ready(&spec, params.network_key).await?;
        Ok(Self { broker, worker })
    }

    pub(crate) async fn stop(mut self) {
        let _ = reap_failed_network_worker_startup(&mut self.worker.startup).await;
        let _ = stop_egress_broker_process(&mut self.broker).await;
    }
}

#[cfg(target_os = "linux")]
impl CloudHypervisorRunner {
    /// Start `prepared` while overlapping egress-broker + network-worker spawn
    /// and confinement with Cloud Hypervisor `--restore`, optionally folding
    /// `Resume + Settings + Tokens + Thaw` into a single atomic `ResumeAndBind`
    /// vsock RPC during restore (#8841), then attach the prestarted network
    /// worker once guest readiness is verified.
    ///
    /// Returns `(running, start_elapsed, network_attach_elapsed)`. On any
    /// error, both the VMM and any prestarted broker/worker are stopped before
    /// returning.
    pub(crate) async fn start_with_overlapped_network_worker_and_hosted_restore(
        &self,
        prepared: PreparedVm,
        executable: &Path,
        timeout: Duration,
        hosted_restore: Option<HostedRestoreHandover>,
    ) -> Result<(RunningVm, Duration, Duration), RunnerError> {
        let prestart_params = prepared.prestart_network_stack_params(executable, timeout)?;
        let t_start = std::time::Instant::now();
        let (start_res, prestart_res) = tokio::join!(
            self.start_inner(prepared, hosted_restore),
            PrestartedNetworkStack::start(prestart_params),
        );
        let mut running = match start_res {
            Ok(running) => running,
            Err(error) => {
                if let Ok(prestarted) = prestart_res {
                    prestarted.stop().await;
                }
                return Err(error);
            }
        };
        let start_elapsed = t_start.elapsed();
        let t_net = std::time::Instant::now();
        let prestarted = match prestart_res {
            Ok(prestarted) => prestarted,
            Err(error) => {
                let _ = running.stop().await;
                return Err(error);
            }
        };
        if let Err(error) = running
            .attach_prestarted_network_worker(prestarted, executable, timeout)
            .await
        {
            let _ = running.stop().await;
            return Err(error);
        }
        Ok((running, start_elapsed, t_net.elapsed()))
    }
}

#[cfg(target_os = "linux")]
fn validate_prestart_args(
    executable: &Path,
    timeout: Duration,
    has_mesh: bool,
) -> Result<(), RunnerError> {
    if timeout.is_zero()
        || !executable.is_absolute()
        || std::fs::canonicalize(executable).ok().as_deref() != Some(executable)
        || !std::fs::metadata(executable).is_ok_and(|metadata| metadata.is_file())
        || has_mesh
    {
        return Err(RunnerError::InvalidNetworkWorker);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
impl PreparedVm {
    /// Snapshot the VMM-independent network stack inputs after validating
    /// `executable` and `timeout`, so [`PrestartedNetworkStack::start`] can
    /// overlap with [`CloudHypervisorRunner::start`].
    pub(crate) fn prestart_network_stack_params(
        &self,
        executable: &Path,
        timeout: Duration,
    ) -> Result<PrestartNetworkStackParams, RunnerError> {
        validate_prestart_args(executable, timeout, self.request.mesh.is_some())?;
        let network_key = NetworkKey::derive(
            self.token.as_str(),
            self.request.vm_id,
            self.request.generation,
        )
        .map_err(|_| RunnerError::InvalidNetworkWorker)?;
        let deadline = tokio::time::Instant::now()
            + network_stack_attach_timeout(timeout, NetworkWorkerMode::Product);
        Ok(PrestartNetworkStackParams {
            executable: executable.to_path_buf(),
            working_directory: self.paths.vm_dir.clone(),
            vm_id: self.request.vm_id,
            generation: self.request.generation,
            network_key,
            deadline,
            mesh: self.request.mesh.clone(),
            policy: self.request.network_policy.clone(),
            udp_peers: self.request.udp_peers.clone(),
            intercepts: self.request.intercepts.clone(),
            hosted_broker_network: self.hosted_egress
                == Some(codewire_vmm_guest_probe::hosted_control::HostedEgressMode::Broker),
        })
    }
}

impl RunningVm {
    /// Complete attachment of a [`PrestartedNetworkStack`] after verifying
    /// guest readiness. Falls back to [`Self::start_network_worker`] on a
    /// retryable guest-network handshake error.
    #[cfg(target_os = "linux")]
    pub(crate) async fn attach_prestarted_network_worker(
        &mut self,
        mut prestarted: PrestartedNetworkStack,
        executable: &Path,
        timeout: Duration,
    ) -> Result<(), RunnerError> {
        if self.network_worker.is_some() {
            prestarted.stop().await;
            return Err(RunnerError::InvalidNetworkWorker);
        }
        let readiness_deadline = tokio::time::Instant::now() + timeout;
        if let Err(error) = self
            .wait_for_network_guest_readiness(readiness_deadline)
            .await
        {
            prestarted.stop().await;
            return Err(error);
        }
        let deadline = tokio::time::Instant::now()
            + network_stack_attach_timeout(timeout, NetworkWorkerMode::Product);
        match attach_guest_network(prestarted.worker, &self.hybrid, deadline, None).await {
            Ok(mut worker) => {
                worker.broker = Some(prestarted.broker);
                self.finish_attached_network_worker(
                    worker,
                    executable,
                    deadline,
                    None,
                    NetworkWorkerMode::Product,
                )
                .await
            }
            Err(RunnerError::NetworkWorkerStartup(
                NetworkWorkerStartupFailure::HelloWriteIo
                | NetworkWorkerStartupFailure::HelloWriteTimeout
                | NetworkWorkerStartupFailure::AcknowledgementReadIo
                | NetworkWorkerStartupFailure::AcknowledgementReadTimeout,
            )) => {
                let _ = stop_egress_broker_process(&mut prestarted.broker).await;
                self.start_network_worker(executable, timeout).await
            }
            Err(error) => {
                let _ = stop_egress_broker_process(&mut prestarted.broker).await;
                Err(error)
            }
        }
    }

    pub(super) async fn finish_attached_network_worker(
        &mut self,
        mut worker: NetworkWorkerProcess,
        executable: &Path,
        deadline: tokio::time::Instant,
        mesh_credential_roots: Option<(&Path, &Path)>,
        mode: NetworkWorkerMode,
    ) -> Result<(), RunnerError> {
        if mode == NetworkWorkerMode::Product {
            let listeners = std::mem::take(&mut self.host_port_listeners);
            let mesh_ports = self
                .request
                .mesh
                .as_ref()
                .map(|attachment| attachment.guest_ports.as_slice());
            let forwarder = HostPortForwarder::new(
                self.hybrid.clone(),
                self.token.clone(),
                self.wake_hook.clone(),
            );
            if let Err(error) = start_ingress_forwarder(
                &self.process,
                &mut worker,
                forwarder,
                listeners,
                mesh_ports,
                self.request.vm_id,
                self.request.generation,
            ) {
                let _ = stop_network_worker_process(&mut worker).await;
                if let Some(broker) = worker.broker.as_mut() {
                    let _ = stop_egress_broker_process(broker).await;
                }
                return Err(error);
            }
            if self.request.mesh.is_some() {
                let Some(publisher) = worker.mesh_ingress_publisher.clone() else {
                    let _ = stop_network_worker_process(&mut worker).await;
                    if let Some(broker) = worker.broker.as_mut() {
                        let _ = stop_egress_broker_process(broker).await;
                    }
                    return Err(RunnerError::MeshTransportBootstrap);
                };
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
                    intercepts: self.request.intercepts.clone(),
                    hosted_broker_network: self.hosted_egress
                        == Some(codewire_vmm_guest_probe::hosted_control::HostedEgressMode::Broker),
                };
                match spawn_mesh_stack_processes(&launch, publisher).await {
                    Ok(mesh) => worker.mesh_transport = Some(mesh),
                    Err(error) => {
                        let _ = stop_network_worker_process(&mut worker).await;
                        if let Some(broker) = worker.broker.as_mut() {
                            let _ = stop_egress_broker_process(broker).await;
                        }
                        return Err(error);
                    }
                }
            }
            if let Err(error) = self.pair_front_door(&mut worker) {
                let _ = stop_network_worker_process(&mut worker).await;
                if let Some(broker) = worker.broker.as_mut() {
                    let _ = stop_egress_broker_process(broker).await;
                }
                return Err(error);
            }
        } else if !self.host_port_listeners.is_empty() {
            return Err(RunnerError::InvalidNetworkWorker);
        }
        worker.executable = executable.to_path_buf();
        worker.mode = mode;
        worker.mesh_credential_roots = mesh_credential_roots
            .map(|(mesh, platform)| (mesh.to_path_buf(), platform.to_path_buf()));
        self.network_worker = Some(worker);
        Ok(())
    }
}

pub(super) async fn spawn_network_stack_processes(
    context: &NetworkStackLaunch<'_>,
    network_key: NetworkKey,
    mode: NetworkWorkerMode,
) -> Result<NetworkWorkerProcess, RunnerError> {
    spawn_network_stack_processes_with_vmm(context, network_key, mode, None).await
}

pub(super) async fn spawn_network_stack_processes_with_vmm(
    context: &NetworkStackLaunch<'_>,
    network_key: NetworkKey,
    mode: NetworkWorkerMode,
    vmm_child: Option<&mut VmmChild>,
) -> Result<NetworkWorkerProcess, RunnerError> {
    let spec = context.boot_spec();
    match mode {
        NetworkWorkerMode::Product => {
            let (mut broker, ready_worker) =
                boot_product_stack_to_broker_ready(&spec, network_key).await?;
            match attach_guest_network(ready_worker, context.hybrid, context.deadline, vmm_child)
                .await
            {
                Ok(mut worker) => {
                    worker.broker = Some(broker);
                    Ok(worker)
                }
                Err(error) => {
                    let _ = stop_egress_broker_process(&mut broker).await;
                    Err(error)
                }
            }
        }
        NetworkWorkerMode::InjectedVerification => {
            let prepared = boot_network_worker_to_prepared(&spec, network_key, None).await?;
            let ready_worker = attach_broker_and_udp_bridge(prepared, &spec, None).await?;
            attach_guest_network(ready_worker, context.hybrid, context.deadline, vmm_child).await
        }
    }
}

async fn boot_product_stack_to_broker_ready(
    spec: &NetworkStackBootSpec<'_>,
    network_key: NetworkKey,
) -> Result<(EgressBrokerProcess, BrokerReadyNetworkWorker), RunnerError> {
    let broker_key = fresh_egress_broker_key();
    let (broker_res, worker_res) = tokio::join!(
        spawn_egress_broker_process_with_key(spec, broker_key.clone()),
        boot_network_worker_to_prepared(spec, network_key, Some(&*broker_key)),
    );
    let (mut broker_launch, prepared_worker) = match (broker_res, worker_res) {
        (Ok(broker), Ok(worker)) => (broker, worker),
        (Ok(mut broker), Err(err)) => {
            let _ = stop_egress_broker_process(&mut broker.process).await;
            return Err(err);
        }
        (Err(err), Ok(mut worker)) => {
            let _ = reap_failed_network_worker_startup(&mut worker.startup).await;
            return Err(err);
        }
        (Err(broker_err), Err(_)) => return Err(broker_err),
    };
    let ready_worker =
        match attach_broker_and_udp_bridge(prepared_worker, spec, Some(broker_launch.endpoints))
            .await
        {
            Ok(worker) => worker,
            Err(error) => {
                let _ = stop_egress_broker_process(&mut broker_launch.process).await;
                return Err(error);
            }
        };
    Ok((broker_launch.process, ready_worker))
}

async fn boot_network_worker_to_prepared(
    context: &NetworkStackBootSpec<'_>,
    key: NetworkKey,
    broker_key: Option<&[u8; BROKER_IPC_KEY_LEN]>,
) -> Result<PreparedNetworkWorker, RunnerError> {
    PrivateRoot::open(context.working_directory)?;
    let (bootstrap_parent, bootstrap_child) =
        StdUnixStream::pair().map_err(|_| RunnerError::NetworkWorkerSpawn)?;
    bootstrap_parent
        .set_nonblocking(true)
        .map_err(|_| RunnerError::NetworkWorkerSpawn)?;
    let mut bootstrap = tokio::net::UnixStream::from_std(bootstrap_parent)
        .map_err(|_| RunnerError::NetworkWorkerSpawn)?;
    let product_worker = broker_key.is_some();
    let mesh_ingress_key = product_worker.then(fresh_mesh_ingress_control_key);
    let bytes = match broker_key {
        Some(broker_key) => encode_product_worker_bootstrap(
            context.vm_id,
            context.generation,
            &key,
            broker_key,
            mesh_ingress_key
                .as_deref()
                .expect("product worker has a Mesh ingress control key"),
            context
                .mesh
                .map(|attachment| attachment.guest_ports.as_slice())
                .unwrap_or_default(),
            context.udp_peers,
            context.policy.digest(),
        )
        .map(|bytes| Zeroizing::new(bytes.to_vec())),
        None => encode_worker_bootstrap(context.vm_id, context.generation, &key)
            .map(|bytes| Zeroizing::new(bytes.to_vec())),
    };
    let bytes = bytes.map_err(|_| RunnerError::NetworkWorkerBootstrap)?;
    let inherited_bootstrap = duplicate_inherited_descriptor(bootstrap_child.as_raw_fd())
        .map_err(|_| RunnerError::NetworkWorkerSpawn)?;
    let bootstrap_fd = inherited_bootstrap.as_raw_fd();
    let expected_parent = unsafe { libc::getpid() };
    let mut command = crate::swept_tokio_command(context.executable, &[]);
    command
        .args(worker_arguments(context, product_worker))
        .env_clear()
        .current_dir(context.working_directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            raise_open_file_limit()?;
            prepare_isolated_child(expected_parent, &[(bootstrap_fd, NETWORK_BOOTSTRAP_FD)])
        });
    }
    let child = command
        .spawn()
        .map_err(|_| RunnerError::NetworkWorkerSpawn)?;
    drop(inherited_bootstrap);
    drop(bootstrap_child);
    let mut startup = NetworkWorkerStartup::new(child);
    let Some(pid) = startup.child_mut().id() else {
        reap_failed_network_worker_startup(&mut startup).await?;
        return Err(RunnerError::NetworkWorkerSpawn);
    };

    let bootstrap_write = tokio::time::timeout_at(context.deadline, async {
        bootstrap.write_all(bytes.as_ref()).await?;
        bootstrap.flush().await
    })
    .await;
    match bootstrap_write {
        Ok(Ok(())) => {}
        Err(_) => {
            reap_failed_network_worker_startup(&mut startup).await?;
            return Err(RunnerError::NetworkWorkerStartTimeout);
        }
        Ok(Err(_)) => {
            reap_failed_network_worker_startup(&mut startup).await?;
            return Err(RunnerError::NetworkWorkerBootstrap);
        }
    }
    drop(bytes);

    let prepared_deadline = std::cmp::min(
        context.deadline,
        tokio::time::Instant::now() + NETWORK_WORKER_READY_TIMEOUT,
    );
    let prepared = match read_worker_status_frame(&mut bootstrap, prepared_deadline).await {
        Ok(prepared) => prepared,
        Err(error) => {
            let error = classify_network_worker_startup_error(&mut startup, error).await?;
            return Err(error);
        }
    };
    if prepared.as_slice() != WORKER_PREPARED_MESSAGE {
        if let Some(NetworkWorkerStartupStatus::Failed(failure)) =
            decode_worker_startup_status(&prepared)
        {
            reap_failed_network_worker_startup(&mut startup).await?;
            return Err(RunnerError::NetworkWorkerStartup(failure));
        }
        reap_failed_network_worker_startup(&mut startup).await?;
        return Err(RunnerError::NetworkWorkerBootstrap);
    }

    let process = match LiveProcess::capture_child(pid, context.executable) {
        Ok(process) => process,
        Err(error) => {
            let fallback = RunnerError::Recovery(error);
            let error = classify_network_worker_startup_error(&mut startup, fallback).await?;
            return Err(error);
        }
    };
    startup.admit(process);

    Ok(PreparedNetworkWorker {
        startup,
        bootstrap,
        mesh_ingress_key,
        product_worker,
    })
}

async fn attach_broker_and_udp_bridge(
    prepared: PreparedNetworkWorker,
    context: &NetworkStackBootSpec<'_>,
    broker_endpoints: Option<Vec<StdUnixStream>>,
) -> Result<BrokerReadyNetworkWorker, RunnerError> {
    let PreparedNetworkWorker {
        mut startup,
        mut bootstrap,
        mesh_ingress_key,
        product_worker,
    } = prepared;

    if let Some(endpoints) = broker_endpoints {
        // One message per session, in session order, answered together.
        let status = pass_to_worker(
            &mut startup,
            &mut bootstrap,
            endpoints,
            context.deadline,
            send_worker_broker_descriptor,
        )
        .await?;
        if status.as_slice() != WORKER_BROKER_READY_MESSAGE {
            if let Some(NetworkWorkerStartupStatus::Failed(failure)) =
                decode_worker_startup_status(&status)
            {
                reap_failed_network_worker_startup(&mut startup).await?;
                return Err(RunnerError::NetworkWorkerStartup(failure));
            }
            reap_failed_network_worker_startup(&mut startup).await?;
            return Err(RunnerError::NetworkWorkerBootstrap);
        }
    }

    let host_udp_bridge = if product_worker && !context.udp_peers.is_empty() {
        let (runner_end, worker_end) =
            StdUnixStream::pair().map_err(|_| RunnerError::NetworkWorkerBootstrap)?;
        runner_end
            .set_nonblocking(true)
            .map_err(|_| RunnerError::NetworkWorkerBootstrap)?;
        let runner_end = tokio::net::UnixStream::from_std(runner_end)
            .map_err(|_| RunnerError::NetworkWorkerBootstrap)?;
        let bridge =
            match udp_bridge::HostUdpBridge::bind_pod_port(runner_end, context.udp_peers.to_vec())
                .await
            {
                Ok(bridge) => bridge,
                Err(_) => {
                    reap_failed_network_worker_startup(&mut startup).await?;
                    return Err(RunnerError::NetworkWorkerBootstrap);
                }
            };
        let status = pass_to_worker(
            &mut startup,
            &mut bootstrap,
            vec![worker_end],
            context.deadline,
            send_worker_udp_bridge_descriptor,
        )
        .await?;
        if status.as_slice() != WORKER_UDP_BRIDGE_READY_MESSAGE {
            drop(bridge);
            if let Some(NetworkWorkerStartupStatus::Failed(failure)) =
                decode_worker_startup_status(&status)
            {
                reap_failed_network_worker_startup(&mut startup).await?;
                return Err(RunnerError::NetworkWorkerStartup(failure));
            }
            reap_failed_network_worker_startup(&mut startup).await?;
            return Err(RunnerError::NetworkWorkerBootstrap);
        }
        Some(bridge)
    } else {
        None
    };

    Ok(BrokerReadyNetworkWorker {
        startup,
        bootstrap,
        mesh_ingress_key,
        product_worker,
        host_udp_bridge,
    })
}

async fn attach_guest_network(
    ready: BrokerReadyNetworkWorker,
    hybrid: &HybridVsockTarget,
    deadline: tokio::time::Instant,
    mut vmm_child: Option<&mut VmmChild>,
) -> Result<NetworkWorkerProcess, RunnerError> {
    let BrokerReadyNetworkWorker {
        mut startup,
        mut bootstrap,
        mesh_ingress_key,
        product_worker,
        host_udp_bridge,
    } = ready;

    let network = loop {
        if let Some(vmm) = vmm_child.as_deref_mut()
            && !matches!(vmm.try_wait(), Ok(None))
        {
            reap_failed_network_worker_startup(&mut startup).await?;
            return Err(RunnerError::ExitedDuringStart);
        }
        match startup.child_mut().try_wait() {
            Ok(Some(status)) => return Err(network_worker_exit_error(status)),
            Ok(None) => {}
            Err(_) => {
                reap_failed_network_worker_startup(&mut startup).await?;
                return Err(RunnerError::NetworkWorkerWait);
            }
        }
        let connection = tokio::time::timeout_at(
            deadline,
            hybrid.connect_guest_port(GUEST_NETWORK_VSOCK_PORT),
        )
        .await;
        match connection {
            Ok(Ok(network)) => break network,
            Ok(Err(
                HybridVsockError::InvalidSocketPath
                | HybridVsockError::InvalidGuestPort
                | HybridVsockError::PeerIdentity
                | HybridVsockError::SocketIdentity(_),
            )) => {
                reap_failed_network_worker_startup(&mut startup).await?;
                return Err(RunnerError::NetworkWorkerBootstrap);
            }
            Ok(Err(_)) if tokio::time::Instant::now() < deadline => {
                if let Some(vmm) = vmm_child.as_deref_mut()
                    && !matches!(vmm.try_wait(), Ok(None))
                {
                    reap_failed_network_worker_startup(&mut startup).await?;
                    return Err(RunnerError::ExitedDuringStart);
                }
                tokio::time::sleep(NETWORK_WORKER_RETRY_DELAY).await;
            }
            Ok(Err(_)) | Err(_) => {
                reap_failed_network_worker_startup(&mut startup).await?;
                return Err(RunnerError::NetworkWorkerStartTimeout);
            }
        }
    };
    let network = match network.into_std() {
        Ok(network) => network,
        Err(_) => {
            reap_failed_network_worker_startup(&mut startup).await?;
            return Err(RunnerError::NetworkWorkerBootstrap);
        }
    };
    let status = pass_to_worker(
        &mut startup,
        &mut bootstrap,
        vec![network],
        deadline,
        send_worker_network_descriptor,
    )
    .await?;
    match decode_worker_startup_status(&status) {
        Some(NetworkWorkerStartupStatus::Ready) => {}
        Some(NetworkWorkerStartupStatus::Failed(failure)) => {
            reap_failed_network_worker_startup(&mut startup).await?;
            return Err(RunnerError::NetworkWorkerStartup(failure));
        }
        None => {
            reap_failed_network_worker_startup(&mut startup).await?;
            return Err(RunnerError::NetworkWorkerBootstrap);
        }
    }
    let ingress_control = product_worker.then_some(bootstrap);
    Ok(startup.disarm(ingress_control, mesh_ingress_key, host_udp_bridge))
}

/// The worker's command and identity, and in broker mode the flag that gives
/// its session the broker /30: the guest network's addresses are the
/// runner's to choose, never the guest's (#5602).
fn worker_arguments(context: &NetworkStackBootSpec<'_>, product_worker: bool) -> Vec<String> {
    let command = if product_worker {
        "__native-network-worker"
    } else {
        "__native-network-worker-fixture"
    };
    let mut arguments = vec![
        command.to_owned(),
        "--environment-id".to_owned(),
        context.vm_id.to_string(),
        "--generation".to_owned(),
        context.generation.to_string(),
    ];
    if context.hosted_broker_network {
        arguments.push("--hosted-broker-network".to_owned());
    }
    arguments
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn validate_prestart_executable_and_timeout_is_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("cw");
        std::fs::write(&file, b"fake").unwrap();
        let canonical = std::fs::canonicalize(&file).unwrap();

        assert!(validate_prestart_args(&canonical, Duration::from_secs(5), false).is_ok());
        assert!(matches!(
            validate_prestart_args(&canonical, Duration::ZERO, false),
            Err(RunnerError::InvalidNetworkWorker)
        ));
        assert!(matches!(
            validate_prestart_args(Path::new("relative/cw"), Duration::from_secs(5), false),
            Err(RunnerError::InvalidNetworkWorker)
        ));
        assert!(matches!(
            validate_prestart_args(dir.path(), Duration::from_secs(5), false),
            Err(RunnerError::InvalidNetworkWorker)
        ));
        assert!(matches!(
            validate_prestart_args(&canonical, Duration::from_secs(5), true),
            Err(RunnerError::InvalidNetworkWorker)
        ));
    }
}
