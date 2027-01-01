//! Live Cloud Hypervisor `v55.0` KVM AMD SEV-SNP launcher (`For #76`).
//!
//! Launches a confidential SEV-SNP sandbox VM via [`ConfidentialSnpVmConfig`]
//! with a dedicated [`ConfidentialRunningVm`] handle that exposes only network
//! attachment, hosted control handoff, authenticated progress polling, and
//! clean shutdown. Suspend, hibernate, and VM snapshot/checkpoint APIs are
//! intentionally absent at the type level.

use std::collections::VecDeque;
use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use codewire_egress_policy::CompiledPolicy;
use codewire_egress_policy::intercept::InterceptSet;
use codewire_vmm_guest_probe::hosted_control::{HostedMessage, HostedWorkspaceInit};
use codewire_vmm_guest_probe::{GuestBootStage, NetworkKey, Seed, Sha256Value};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::progress::wait_for_network_progress_attempt_observed;
use super::{
    ChildProcess, CloudHypervisorRunner, GRACEFUL_STOP_TIMEOUT, HostedSendError,
    NETWORK_WORKER_RETRY_DELAY, NetworkProgressAttemptError, NetworkProgressGoal,
    NetworkStackLaunch, NetworkWorkerMode, NetworkWorkerProcess, RunnerError, SIGNAL_STOP_TIMEOUT,
    Signal, StartupOwnership, VmmChild, boot_seed, hosted, kill_and_reap,
    network_stack_attach_timeout, preflight, signal_or_observe_exit, spawn_cloud_hypervisor_piped,
    spawn_network_stack_processes, stop_egress_broker_process, stop_network_worker_process,
    vmm_start_exit, wait_for_endpoints, wait_for_network_progress_attempt,
};
use crate::ch_api::ChApiClient;
use crate::cloud_hypervisor::ConfidentialSnpVmConfig;
use crate::host::path::{PathError, PrivateRoot};
use crate::host::process::LiveProcess;
use crate::hybrid_vsock::HybridVsockTarget;
use crate::image_disk::ImageDiskAttachment;
use crate::pod_runtime::confidential::prepare_init_data_disk;
use crate::state::{VSOCK_SOCKET_NAME, VmLock, VmPaths, publish_seed};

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

/// Maximum bytes retained in RAM per confidential boot diagnostic stream
/// (`stdout` serial + `stderr` VMM output). Hostile guest serial bytes never
/// touch the host filesystem and cannot grow host memory beyond this bound.
const MAX_DIAGNOSTIC_CAPTURE_BYTES: usize = 8 * 1024;
/// Maximum sanitized bytes emitted to `pod-runtime` stderr on boot failure per
/// stream.
const MAX_DIAGNOSTIC_EMIT_BYTES: usize = 4 * 1024;
/// Maximum sanitized characters per emitted diagnostic line.
const MAX_DIAGNOSTIC_LINE_CHARS: usize = 256;
/// Brief flush window after VMM termination so final stderr/serial bytes drain
/// from the OS pipe before failure diagnostics are logged.
const DIAGNOSTIC_FLUSH_WAIT: Duration = Duration::from_millis(100);

#[derive(Debug)]
struct BoundedDiagnosticRing {
    retaining: AtomicBool,
    bytes: Mutex<VecDeque<u8>>,
    cap: usize,
}

impl BoundedDiagnosticRing {
    fn new(cap: usize) -> Self {
        Self {
            retaining: AtomicBool::new(true),
            bytes: Mutex::new(VecDeque::with_capacity(cap.min(1024))),
            cap,
        }
    }

    fn push_slice(&self, chunk: &[u8]) {
        if !self.retaining.load(Ordering::Acquire) || self.cap == 0 || chunk.is_empty() {
            return;
        }
        let Ok(mut guard) = self.bytes.lock() else {
            return;
        };
        if !self.retaining.load(Ordering::Acquire) {
            return;
        }
        let slice = if chunk.len() >= self.cap {
            guard.clear();
            &chunk[chunk.len() - self.cap..]
        } else {
            let overflow = guard
                .len()
                .saturating_add(chunk.len())
                .saturating_sub(self.cap);
            for _ in 0..overflow {
                guard.pop_front();
            }
            chunk
        };
        guard.extend(slice.iter().copied());
    }

    fn snapshot(&self) -> Vec<u8> {
        let Ok(guard) = self.bytes.lock() else {
            return Vec::new();
        };
        guard.iter().copied().collect()
    }

    fn stop_and_clear(&self) {
        self.retaining.store(false, Ordering::Release);
        if let Ok(mut guard) = self.bytes.lock() {
            guard.clear();
            guard.shrink_to_fit();
        }
    }
}

/// Continuously drains Cloud Hypervisor `stdout` (serial) and `stderr` pipes
/// into fixed-size in-memory ring buffers during pre-ready confidential boot.
struct ConfidentialBootDiagnostics {
    serial: Arc<BoundedDiagnosticRing>,
    stderr: Arc<BoundedDiagnosticRing>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl ConfidentialBootDiagnostics {
    fn attach(child: &mut VmmChild) -> Self {
        let serial = Arc::new(BoundedDiagnosticRing::new(MAX_DIAGNOSTIC_CAPTURE_BYTES));
        let stderr = Arc::new(BoundedDiagnosticRing::new(MAX_DIAGNOSTIC_CAPTURE_BYTES));
        let mut tasks = Vec::new();
        if let Some(stdout) = child.take_stdout() {
            tasks.push(spawn_pipe_drainer(stdout, Arc::clone(&serial)));
        }
        if let Some(err) = child.take_stderr() {
            tasks.push(spawn_pipe_drainer(err, Arc::clone(&stderr)));
        }
        Self {
            serial,
            stderr,
            tasks,
        }
    }

    fn clear(&self) {
        self.serial.stop_and_clear();
        self.stderr.stop_and_clear();
    }

    fn log_on_failure(&self, stage: &str) {
        let stderr_bytes = self.stderr.snapshot();
        let serial_bytes = self.serial.snapshot();
        for line in sanitize_diagnostic_lines(
            &stderr_bytes,
            MAX_DIAGNOSTIC_EMIT_BYTES,
            MAX_DIAGNOSTIC_LINE_CHARS,
        ) {
            eprintln!("confidential-vmm-stderr[{stage}]: {line}");
        }
        for line in sanitize_diagnostic_lines(
            &serial_bytes,
            MAX_DIAGNOSTIC_EMIT_BYTES,
            MAX_DIAGNOSTIC_LINE_CHARS,
        ) {
            eprintln!("confidential-boot-serial[{stage}]: {line}");
        }
    }
}

impl Drop for ConfidentialBootDiagnostics {
    fn drop(&mut self) {
        self.clear();
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn spawn_pipe_drainer<R>(
    mut reader: R,
    ring: Arc<BoundedDiagnosticRing>,
) -> tokio::task::JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = [0_u8; 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(count) => ring.push_slice(&buf[..count]),
            }
        }
    })
}

fn sanitize_diagnostic_lines(
    raw: &[u8],
    max_total_bytes: usize,
    max_line_chars: usize,
) -> Vec<String> {
    let tail = if raw.len() > max_total_bytes {
        &raw[raw.len() - max_total_bytes..]
    } else {
        raw
    };
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut truncated = false;
    for &byte in tail {
        match byte {
            b'\r' => {}
            b'\n' => {
                if truncated {
                    current.push_str("...[truncated]");
                }
                if !current.is_empty() {
                    lines.push(std::mem::take(&mut current));
                }
                truncated = false;
            }
            b'\t' => {
                if current.len() < max_line_chars {
                    current.push(' ');
                } else {
                    truncated = true;
                }
            }
            0x20..=0x7e => {
                if current.len() < max_line_chars {
                    current.push(byte as char);
                } else {
                    truncated = true;
                }
            }
            other => {
                let escaped = format!("\\x{other:02x}");
                if current.len() + escaped.len() <= max_line_chars {
                    current.push_str(&escaped);
                } else {
                    truncated = true;
                }
            }
        }
    }
    if truncated {
        current.push_str("...[truncated]");
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

/// Emits one closed, host-authored structured stderr marker so the
/// orchestration worker can surface live confidential SEV-SNP boot stages in
/// the dashboard and CLI without adding Pod RBAC or extra TCP listeners.
pub fn emit_confidential_boot_stage_marker(stage: &str) {
    let at_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    eprintln!(
        "confidential runtime: vm-boot-stage {{\"stage\":\"{stage}\",\"at_unix_ms\":{at_unix_ms}}}"
    );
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
    child: VmmChild,
    process: LiveProcess,
    network_policy: CompiledPolicy,
    udp_peers: Vec<SocketAddrV4>,
    network_worker: Option<NetworkWorkerProcess>,
    diagnostics: ConfidentialBootDiagnostics,
    _lock: VmLock,
}

impl CloudHypervisorRunner {
    /// Stages `CWINITD1` and `CWSEED1`, validates the SEV-SNP command
    /// allowlist, spawns Cloud Hypervisor `v55.0` with `--platform sev_snp=on`,
    /// and waits for the VMM API and vsock socket.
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
        // Clear any stale runtime sockets left by an earlier VMM before
        // spawning Cloud Hypervisor so endpoint polling never binds to dead
        // sockets from a prior run.
        cleanup_confidential_runtime_sockets(&paths)?;

        let init_data_disk_path = paths.vm_dir.join("init-data.raw");
        let prepared_init_data =
            prepare_init_data_disk(&request.init_data_path, &init_data_disk_path)
                .map_err(|_| RunnerError::InvalidRequest)?;

        let cw_runtime_disk = self
            .open_cw_runtime_disk(Some(&request.cw_runtime_catalog_generation))?
            .ok_or(RunnerError::InvalidRequest)?;
        let image_disk = request
            .image_disk
            .as_ref()
            .map(|disk| disk.admit(&self.state_root))
            .transpose()?;

        // CWSEED1 carries only untrusted host-guest vsock framing keys plus the
        // hosted seed's schema-required cw-runtime catalog digest; the
        // confidential guest verifies CWRUNTM1, CWIMAGE1, binding URL, and CA
        // roots strictly from measured init_data (never CWSEED1).
        let token = Zeroizing::new(boot_seed::generate_auth_token());
        let seed = build_confidential_seed(
            request.vm_id,
            request.generation,
            request.daemon_vsock_port,
            token.as_str(),
            &cw_runtime_disk.generation,
            request.docker_data_disk,
            image_disk.is_some(),
        )?;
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
            cw_runtime_disk: Some(cw_runtime_disk.path),
            image_disk: image_disk.as_ref().map(|disk| disk.path.clone()),
            hosted_workspace_init: request.hosted_workspace_init,
            api_socket: paths.api_socket.clone(),
            vsock_socket: paths.vsock_socket.clone(),
            vsock_cid: request.vsock_cid,
            vcpus: request.vcpus,
            memory_mib: request.memory_mib,
        };
        let command = vm_config.command()?;

        let mut vmm = spawn_cloud_hypervisor_piped(
            &command,
            &paths.vm_dir,
            self.isolate_vmm_netns,
            self.vmm_netns_launcher.as_deref(),
        )?;
        let diagnostics = ConfidentialBootDiagnostics::attach(&mut vmm);
        let mut startup = StartupOwnership::new(vmm);
        let pid = startup
            .child_mut()
            .id()
            .ok_or_else(|| RunnerError::Spawn(std::io::Error::other("spawned VMM has no PID")))?;
        let process = match LiveProcess::capture_child(pid, command.program()) {
            Ok(process) => process,
            Err(error) => {
                startup.terminate_unadmitted(pid).await?;
                let _ = cleanup_confidential_runtime_sockets(&paths); // Best-effort cleanup; original launch error takes precedence.
                tokio::time::sleep(DIAGNOSTIC_FLUSH_WAIT).await;
                diagnostics.log_on_failure("capture-child");
                return Err(error.into());
            }
        };
        startup.admit(process);

        let (api, hybrid) =
            match wait_for_endpoints(&paths, startup.process(), request.daemon_vsock_port).await {
                Ok(pair) => pair,
                Err(error) => {
                    startup.terminate_admitted().await?;
                    let _ = cleanup_confidential_runtime_sockets(&paths); // Best-effort cleanup; original launch error takes precedence.
                    tokio::time::sleep(DIAGNOSTIC_FLUSH_WAIT).await;
                    diagnostics.log_on_failure("wait-endpoints");
                    return Err(error);
                }
            };
        if let Err(error) = api.ping().await {
            startup.terminate_admitted().await?;
            let _ = cleanup_confidential_runtime_sockets(&paths); // Best-effort cleanup; original launch error takes precedence.
            tokio::time::sleep(DIAGNOSTIC_FLUSH_WAIT).await;
            diagnostics.log_on_failure("api-ping");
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
            diagnostics,
            _lock: lock,
        })
    }
}

impl ConfidentialRunningVm {
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.process.identity().pid
    }

    #[must_use]
    pub fn paths(&self) -> &VmPaths {
        &self.paths
    }

    /// Emits the bounded, sanitized pre-ready serial and VMM stderr ring
    /// buffers to `pod-runtime` stderr when confidential boot fails.
    pub fn log_boot_diagnostics(&self, stage: &str) {
        self.diagnostics.log_on_failure(stage);
    }

    /// Stops retaining boot diagnostics and clears the in-memory ring buffers
    /// once the confidential guest is ready so no post-boot guest bytes are
    /// retained.
    pub fn clear_boot_diagnostics(&self) {
        self.diagnostics.clear();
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
            match hosted::send_hosted_target(
                &self.hybrid,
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

    /// Spawns a background observer over the authenticated guest progress
    /// vsock port (`7776`) that writes closed, host-authored structured stderr
    /// stage markers as the confidential SEV-SNP guest progresses through
    /// attestation, storage unlock/format, dm-verity verification, and daemon
    /// start (#76, #2321).
    pub fn spawn_boot_stage_observer(&self, timeout: Duration) -> tokio::task::JoinHandle<()> {
        let hybrid = self.hybrid.clone();
        let token = self.token.clone();
        let vm_id = self.vm_id;
        let generation = self.generation;
        tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + timeout;
            let mut last_token: Option<&'static str> = None;
            loop {
                match wait_for_network_progress_attempt_observed(
                    &hybrid,
                    token.as_str(),
                    vm_id,
                    generation,
                    deadline,
                    NetworkProgressGoal::Terminal,
                    None,
                    |stage| {
                        if let Some(tok) = stage.confidential_boot_stage_token()
                            && last_token != Some(tok)
                        {
                            last_token = Some(tok);
                            emit_confidential_boot_stage_marker(tok);
                        }
                    },
                )
                .await
                {
                    Ok(_) => return,
                    Err(NetworkProgressAttemptError::Retry)
                        if tokio::time::Instant::now() < deadline =>
                    {
                        tokio::time::sleep(NETWORK_WORKER_RETRY_DELAY).await;
                    }
                    Err(_) => return,
                }
            }
        })
    }

    /// Waits for the guest's authenticated terminal boot stage
    /// (`DaemonStarted` or failure), failing fast if Cloud Hypervisor exits.
    pub async fn authenticated_guest_terminal_stage(
        &mut self,
        timeout: Duration,
    ) -> Result<GuestBootStage, RunnerError> {
        if timeout.is_zero() {
            return Err(RunnerError::NetworkWorkerStartTimeout);
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().map_err(|_| RunnerError::Wait)? {
                tokio::time::sleep(DIAGNOSTIC_FLUSH_WAIT).await;
                return Err(vmm_start_exit(status, RunnerError::ExitedDuringStart));
            }
            let attempt = wait_for_network_progress_attempt(
                &self.hybrid,
                self.token.as_str(),
                self.vm_id,
                self.generation,
                deadline,
                NetworkProgressGoal::Terminal,
                None,
            );
            tokio::select! {
                exited = self.child.wait() => {
                    let status = exited.map_err(|_| RunnerError::Wait)?;
                    tokio::time::sleep(DIAGNOSTIC_FLUSH_WAIT).await;
                    return Err(vmm_start_exit(status, RunnerError::ExitedDuringStart));
                }
                result = attempt => match result {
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

    /// Event-driven, cancel-safe wait until Cloud Hypervisor, the network
    /// worker, or the egress broker exits (zero idle wakeups).
    pub async fn wait_exit(&mut self) -> Result<(), RunnerError> {
        if self.try_wait_vmm()?.is_some() || self.network_worker_exited()? {
            return Ok(());
        }
        let child = &mut self.child;
        let network_worker = &mut self.network_worker;
        tokio::select! {
            res = child.wait() => {
                let _ = res.map_err(|_| RunnerError::Wait)?;
                Ok(())
            }
            res = async {
                let Some(worker) = network_worker.as_mut() else {
                    return std::future::pending::<Result<(), RunnerError>>().await;
                };
                let worker_child = &mut worker.child;
                let broker = &mut worker.broker;
                tokio::select! {
                    res = worker_child.wait() => {
                        let _ = res.map_err(|_| RunnerError::Wait)?;
                        Ok(())
                    }
                    res = async {
                        match broker.as_mut() {
                            Some(b) => b.child.wait().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        let _ = res.map_err(|_| RunnerError::Wait)?;
                        Ok(())
                    }
                }
            } => res,
        }
    }

    /// Shuts down the confidential VM and exits the Cloud Hypervisor VMM
    /// process cleanly, then stops the host network worker and egress broker
    /// and unlinks stale runtime sockets.
    ///
    /// Cloud Hypervisor's `PUT /vm.shutdown` stops the vCPUs while keeping the
    /// VMM process alive waiting for API calls; `PUT /vmm.shutdown` both shuts
    /// down the VM (closing its disks) and exits the VMM process.
    pub async fn stop(mut self, grace: Duration) -> Result<(), RunnerError> {
        stop_confidential_vmm_process(&self.api, &self.process, &mut self.child, grace).await?;
        if let Some(mut worker) = self.network_worker.take() {
            let _ = stop_network_worker_process(&mut worker).await; // Best-effort teardown after VMM exit.
            if let Some(broker) = worker.broker.as_mut() {
                let _ = stop_egress_broker_process(broker).await; // Best-effort teardown after VMM exit.
            }
        }
        cleanup_confidential_runtime_sockets(&self.paths)?;
        Ok(())
    }
}

const CONFIDENTIAL_API_SOCKET_NAME: &str = "api.sock";
const CONFIDENTIAL_API_SOCKET_LOCK_NAME: &str = "api.sock.lock";
const CONFIDENTIAL_SOCKET_MODES: &[u32] = &[0o600, 0o700];

fn is_stale_vsock_socket_name(name: &str) -> bool {
    if name == VSOCK_SOCKET_NAME {
        return true;
    }
    if let Some(suffix) = name.strip_prefix(VSOCK_SOCKET_NAME)
        && suffix.starts_with('_')
        && suffix.len() > 1
    {
        return true;
    }
    matches!(name.strip_prefix("vsock_"), Some(suffix) if !suffix.is_empty())
}

fn open_optional_private_dir(path: &Path) -> Result<Option<PrivateRoot>, RunnerError> {
    match PrivateRoot::open(path) {
        Ok(root) => Ok(Some(root)),
        Err(PathError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

/// Unlinks stale `api_socket`, `vsock_socket`, and any `vsock_*` /
/// `vsock.sock_*` listener sockets inside `paths.api_dir` and `paths.vsock_dir`.
///
/// Uses [`PrivateRoot`] confinement so symlinks, non-sockets, and paths outside
/// the VM's `0700` socket directories fail closed, while missing sockets or
/// directories (`NotFound`) are ignored.
fn cleanup_confidential_runtime_sockets(paths: &VmPaths) -> Result<(), RunnerError> {
    if let Some(api) = open_optional_private_dir(&paths.api_dir)? {
        api.remove_private_socket_with_permissions(
            Path::new(CONFIDENTIAL_API_SOCKET_NAME),
            CONFIDENTIAL_SOCKET_MODES,
        )?;
        api.remove_private_regular(Path::new(CONFIDENTIAL_API_SOCKET_LOCK_NAME), 0o600)?;
    }

    if let Some(vsock) = open_optional_private_dir(&paths.vsock_dir)? {
        vsock.remove_private_socket_with_permissions(
            Path::new(VSOCK_SOCKET_NAME),
            CONFIDENTIAL_SOCKET_MODES,
        )?;
        let entries = match std::fs::read_dir(&paths.vsock_dir) {
            Ok(entries) => entries,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(source) => {
                return Err(RunnerError::Io {
                    path: paths.vsock_dir.clone(),
                    source,
                });
            }
        };
        for entry in entries {
            let entry = entry.map_err(|source| RunnerError::Io {
                path: paths.vsock_dir.clone(),
                source,
            })?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if is_stale_vsock_socket_name(name) {
                vsock.remove_private_socket_with_permissions(
                    Path::new(name),
                    CONFIDENTIAL_SOCKET_MODES,
                )?;
            }
        }
    }
    Ok(())
}

fn confidential_vmm_exit_wait(grace: Duration) -> Duration {
    grace.min(GRACEFUL_STOP_TIMEOUT)
}

async fn stop_confidential_vmm_process(
    api: &ChApiClient,
    process: &LiveProcess,
    child: &mut impl ChildProcess,
    grace: Duration,
) -> Result<(), RunnerError> {
    let vmm_wait = confidential_vmm_exit_wait(grace);
    let _ = api.shutdown_vmm().await;
    if !process.wait_exited(vmm_wait).await?
        && !signal_or_observe_exit(process, Signal::TERM)?
        && !process.wait_exited(SIGNAL_STOP_TIMEOUT).await?
    {
        let _ = kill_and_reap(process, child).await;
    }
    let _ = child.wait_status().await;
    Ok(())
}

fn build_confidential_seed(
    vm_id: Uuid,
    generation: u64,
    daemon_vsock_port: u32,
    token: &str,
    cw_runtime_catalog_generation: &str,
    docker_data_disk: bool,
    image_disk: bool,
) -> Result<Seed, RunnerError> {
    let cw_runtime_sha = Sha256Value::parse_hex(cw_runtime_catalog_generation)
        .map_err(|_| RunnerError::InvalidRequest)?;
    let mut seed = Seed::new_with_all_bindings(
        vm_id,
        generation,
        daemon_vsock_port,
        token.to_owned(),
        None,
        None,
        None,
    )?
    .with_cw_runtime_catalog_sha256(cw_runtime_sha)
    .with_hosted();
    if docker_data_disk {
        seed = seed.with_docker_data_disk();
    }
    if image_disk {
        seed = seed.with_image_disk();
    }
    Seed::decode(&seed.encode()).map_err(|_| RunnerError::InvalidRequest)?;
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidential_seed_round_trips_through_guest_decoder() {
        let vm_id = Uuid::from_u128(76);
        let token = "0".repeat(64);
        let catalog = "a".repeat(64);

        let probe_seed =
            build_confidential_seed(vm_id, 1, 5000, &token, &catalog, false, false).unwrap();
        let probe_decoded = Seed::decode(&probe_seed.encode()).unwrap();
        assert!(probe_decoded.hosted());
        assert!(!probe_decoded.docker_data_disk());
        assert!(!probe_decoded.image_disk());
        assert_eq!(
            probe_decoded.cw_runtime_catalog_sha256(),
            Some(Sha256Value::parse_hex(&catalog).unwrap())
        );

        let workspace_seed =
            build_confidential_seed(vm_id, 2, 5000, &token, &catalog, true, true).unwrap();
        let workspace_decoded = Seed::decode(&workspace_seed.encode()).unwrap();
        assert!(workspace_decoded.hosted());
        assert!(workspace_decoded.docker_data_disk());
        assert!(workspace_decoded.image_disk());

        assert!(build_confidential_seed(vm_id, 1, 5000, &token, "not-hex", false, false).is_err());
    }

    #[test]
    fn bounded_diagnostic_ring_retains_tail_and_clears_when_stopped() {
        let ring = BoundedDiagnosticRing::new(8);
        ring.push_slice(b"012345");
        assert_eq!(ring.snapshot(), b"012345");
        ring.push_slice(b"6789ab");
        assert_eq!(ring.snapshot(), b"456789ab");
        ring.push_slice(b"cdefghijkl");
        assert_eq!(ring.snapshot(), b"efghijkl");

        ring.stop_and_clear();
        assert!(ring.snapshot().is_empty());
        ring.push_slice(b"ignored-after-ready");
        assert!(ring.snapshot().is_empty());
    }

    #[test]
    fn sanitize_diagnostic_lines_escapes_control_bytes_and_enforces_bounds() {
        let raw = b"ok\x1b[31mred\n\r\tline2\n0123456789abcdef";
        let lines = sanitize_diagnostic_lines(raw, 64, 12);
        assert_eq!(
            lines,
            vec![
                "ok\\x1b[31mre...[truncated]".to_owned(),
                " line2".to_owned(),
                "0123456789ab...[truncated]".to_owned(),
            ]
        );
        let tail_only = sanitize_diagnostic_lines(b"old-line\nnew-line\n", 9, 64);
        assert_eq!(tail_only, vec!["new-line".to_owned()]);
    }

    #[test]
    fn confidential_vmm_exit_wait_caps_long_grace_to_graceful_stop_timeout() {
        assert_eq!(
            confidential_vmm_exit_wait(Duration::from_secs(45)),
            GRACEFUL_STOP_TIMEOUT
        );
        assert_eq!(
            confidential_vmm_exit_wait(Duration::from_secs(1)),
            Duration::from_secs(1)
        );
    }

    #[tokio::test]
    async fn confidential_stop_requests_vmm_shutdown_without_45s_vm_shutdown_stall() {
        use std::os::unix::fs::PermissionsExt as _;
        use tokio::io::AsyncWriteExt as _;
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket_path = dir.path().join("ch.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let sleep_bin = std::fs::canonicalize("/bin/sleep").unwrap();
        let mut child = tokio::process::Command::new(&sleep_bin)
            .arg("60")
            .spawn()
            .unwrap();
        let pid = child.id().expect("child pid");
        let process = LiveProcess::capture_child(pid, &sleep_bin).unwrap();
        let killer_process = LiveProcess::capture_child(pid, &sleep_bin).unwrap();
        let api = ChApiClient::new(&socket_path).unwrap();

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut seen_requests = Vec::new();
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 512];
            let n = stream.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            seen_requests.push(req.clone());
            let _ = stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
            if req.starts_with("PUT /api/v1/vmm.shutdown ") {
                let _ = shutdown_tx.send(());
            }
            seen_requests
        });

        let killer = tokio::spawn(async move {
            if shutdown_rx.await.is_ok() {
                let _ = signal_or_observe_exit(&killer_process, Signal::TERM);
            }
        });

        let started = tokio::time::Instant::now();
        stop_confidential_vmm_process(&api, &process, &mut child, Duration::from_secs(45))
            .await
            .unwrap();
        let elapsed = started.elapsed();

        killer.await.unwrap();
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 1);
        assert!(
            seen[0].starts_with("PUT /api/v1/vmm.shutdown "),
            "expected PUT /api/v1/vmm.shutdown, got: {:?}",
            seen[0]
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "confidential stop stalled for {elapsed:?}"
        );
    }

    fn bind_test_socket(path: &Path, mode: u32) -> std::os::unix::net::UnixListener {
        use std::os::unix::fs::PermissionsExt as _;

        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        listener
    }

    fn create_test_vm_paths() -> (tempfile::TempDir, VmPaths) {
        use std::os::unix::fs::PermissionsExt as _;

        let temp = tempfile::tempdir().unwrap();
        let root_path = temp.path().join("state");
        std::fs::create_dir(&root_path).unwrap();
        std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = PrivateRoot::open(&root_path).unwrap();
        let paths = VmPaths::create(&root, Uuid::new_v4()).unwrap();
        (temp, paths)
    }

    #[tokio::test]
    async fn confidential_stop_unlinks_stale_runtime_sockets_without_touching_unrelated_files() {
        use std::os::unix::fs::PermissionsExt as _;
        use tokio::io::AsyncWriteExt as _;
        use tokio::net::UnixListener;

        let (_temp, paths) = create_test_vm_paths();
        let lock = paths.lock().unwrap();

        let api_listener = UnixListener::bind(&paths.api_socket).unwrap();
        std::fs::set_permissions(&paths.api_socket, std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let api_lock = paths.api_dir.join(CONFIDENTIAL_API_SOCKET_LOCK_NAME);
        std::fs::write(&api_lock, b"").unwrap();
        std::fs::set_permissions(&api_lock, std::fs::Permissions::from_mode(0o600)).unwrap();

        let _vsock_listener = bind_test_socket(&paths.vsock_socket, 0o600);
        let vsock_proxy = paths.vsock_dir.join("vsock.sock_7785");
        let _vsock_proxy_listener = bind_test_socket(&vsock_proxy, 0o600);
        let vsock_extra = paths.vsock_dir.join("vsock_9000");
        let _vsock_extra_listener = bind_test_socket(&vsock_extra, 0o700);

        let unrelated_api = paths.api_dir.join("unrelated.txt");
        std::fs::write(&unrelated_api, b"keep-api").unwrap();
        let unrelated_vsock_file = paths.vsock_dir.join("keep.txt");
        std::fs::write(&unrelated_vsock_file, b"keep-vsock").unwrap();
        let unrelated_vsock_sock = paths.vsock_dir.join("other.sock");
        let _unrelated_sock_listener = bind_test_socket(&unrelated_vsock_sock, 0o600);

        let sleep_bin = std::fs::canonicalize("/bin/sleep").unwrap();
        let child = tokio::process::Command::new(&sleep_bin)
            .arg("60")
            .spawn()
            .unwrap();
        let pid = child.id().expect("child pid");
        let process = LiveProcess::capture_child(pid, &sleep_bin).unwrap();
        let killer_process = LiveProcess::capture_child(pid, &sleep_bin).unwrap();
        let api = ChApiClient::new(&paths.api_socket).unwrap();
        let hybrid = HybridVsockTarget::new(paths.vsock_socket.clone(), 7_777).unwrap();
        let mut vmm_child = VmmChild::local(child);
        let diagnostics = ConfidentialBootDiagnostics::attach(&mut vmm_child);

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = api_listener.accept().await.unwrap();
            let mut buf = [0_u8; 512];
            let _ = stream.read(&mut buf).await.unwrap();
            let _ = stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
            let _ = shutdown_tx.send(());
        });
        let killer = tokio::spawn(async move {
            if shutdown_rx.await.is_ok() {
                let _ = signal_or_observe_exit(&killer_process, Signal::TERM);
            }
        });

        let running = ConfidentialRunningVm {
            vm_id: Uuid::new_v4(),
            generation: 1,
            paths: paths.clone(),
            token: Zeroizing::new("0".repeat(64)),
            api,
            hybrid,
            child: vmm_child,
            process,
            network_policy: CompiledPolicy::locked_with_platform_peers(&[]).unwrap(),
            udp_peers: Vec::new(),
            network_worker: None,
            diagnostics,
            _lock: lock,
        };

        running.stop(Duration::from_secs(5)).await.unwrap();
        killer.await.unwrap();
        server.await.unwrap();

        assert!(!paths.api_socket.exists(), "api.sock must be unlinked");
        assert!(!api_lock.exists(), "api.sock.lock must be unlinked");
        assert!(!paths.vsock_socket.exists(), "vsock.sock must be unlinked");
        assert!(!vsock_proxy.exists(), "vsock.sock_7785 must be unlinked");
        assert!(!vsock_extra.exists(), "vsock_9000 must be unlinked");

        assert!(unrelated_api.exists(), "unrelated api file must remain");
        assert!(
            unrelated_vsock_file.exists(),
            "unrelated vsock file must remain"
        );
        assert!(
            unrelated_vsock_sock.exists(),
            "unrelated socket in vsock_dir must remain"
        );
    }

    #[test]
    fn cleanup_confidential_runtime_sockets_clears_stale_pre_spawn_sockets_and_ignores_not_found() {
        let (_temp, paths) = create_test_vm_paths();
        let _api = bind_test_socket(&paths.api_socket, 0o700);
        let _vsock = bind_test_socket(&paths.vsock_socket, 0o700);
        let vsock_log = paths.vsock_dir.join("vsock.sock_7783");
        let _vsock_log = bind_test_socket(&vsock_log, 0o600);
        let vsock_custom = paths.vsock_dir.join("vsock_7785");
        let _vsock_custom = bind_test_socket(&vsock_custom, 0o600);

        let unrelated_api = paths.api_dir.join("notes.txt");
        std::fs::write(&unrelated_api, b"keep").unwrap();
        let unrelated_vsock = paths.vsock_dir.join("other.sock");
        let _unrelated_vsock = bind_test_socket(&unrelated_vsock, 0o600);

        cleanup_confidential_runtime_sockets(&paths).unwrap();

        assert!(!paths.api_socket.exists());
        assert!(!paths.vsock_socket.exists());
        assert!(!vsock_log.exists());
        assert!(!vsock_custom.exists());
        assert!(unrelated_api.exists());
        assert!(unrelated_vsock.exists());

        // Second call with missing sockets must ignore NotFound cleanly.
        cleanup_confidential_runtime_sockets(&paths).unwrap();

        // Missing socket directories must also be ignored cleanly.
        std::fs::remove_dir_all(&paths.api_dir).unwrap();
        std::fs::remove_dir_all(&paths.vsock_dir).unwrap();
        cleanup_confidential_runtime_sockets(&paths).unwrap();
    }

    #[test]
    fn cleanup_confidential_runtime_sockets_rejects_symlinks_without_touching_targets() {
        use std::os::unix::fs::symlink;

        let (_temp, paths) = create_test_vm_paths();
        let outside = tempfile::tempdir().unwrap();
        let outside_socket = outside.path().join("outside.sock");
        let _outside_listener = bind_test_socket(&outside_socket, 0o600);

        symlink(&outside_socket, &paths.api_socket).unwrap();
        let api_err = cleanup_confidential_runtime_sockets(&paths).unwrap_err();
        assert!(
            matches!(api_err, RunnerError::Path(PathError::UnsafeSocket(_))),
            "expected UnsafeSocket for api.sock symlink, got {api_err:?}"
        );
        assert!(
            outside_socket.exists(),
            "outside target must not be touched"
        );
        std::fs::remove_file(&paths.api_socket).unwrap();

        let vsock_link = paths.vsock_dir.join("vsock.sock_7785");
        symlink(&outside_socket, &vsock_link).unwrap();
        let vsock_err = cleanup_confidential_runtime_sockets(&paths).unwrap_err();
        assert!(
            matches!(vsock_err, RunnerError::Path(PathError::UnsafeSocket(_))),
            "expected UnsafeSocket for vsock listener symlink, got {vsock_err:?}"
        );
        assert!(
            outside_socket.exists(),
            "outside target must not be touched"
        );
        std::fs::remove_file(&vsock_link).unwrap();

        std::fs::remove_dir_all(&paths.vsock_dir).unwrap();
        symlink(outside.path(), &paths.vsock_dir).unwrap();
        let dir_err = cleanup_confidential_runtime_sockets(&paths).unwrap_err();
        assert!(
            matches!(dir_err, RunnerError::Path(_)),
            "expected PathError for symlinked vsock_dir, got {dir_err:?}"
        );
        assert!(
            outside_socket.exists(),
            "outside target must not be touched"
        );
    }
}
