//! Synchronous, zero-Tokio `epoll` server for `cw-metal-holder`.

#[cfg(target_os = "linux")]
pub mod linux {
    use std::collections::HashMap;
    use std::fs;
    use std::io;
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::CommandExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use rustix::event::epoll::{self, CreateFlags, Event, EventData, EventFlags};
    use rustix::event::{EventfdFlags, eventfd};

    use crate::cgroup;
    use crate::error::HolderError;
    use crate::peer_auth::{PeerAuthPolicy, linux as peer_auth_linux};
    use crate::procfs;
    use crate::protocol::{
        AdoptInventoryResponse, AdoptedVmEntry, DEFAULT_TEARDOWN_GRACE_MS, ErrorCode, FdDescriptor,
        HealthResponse, HolderRequest, HolderResponse, PROTOCOL_VERSION, ProcessSpec,
        ReattachFdsResponse, SignalVmResponse, SpawnVmRequest, SpawnVmResponse, TeardownVmResponse,
        VmRole, VmSignal,
    };
    use crate::wire::linux as wire_linux;

    const TOKEN_LISTENER: u64 = 1;
    const TOKEN_SHUTDOWN: u64 = 2;
    const TOKEN_PIDFD_BASE: u64 = 1 << 20;
    const TOKEN_CLIENT_BASE: u64 = 1 << 40;
    const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(5);
    const TEARDOWN_POLL_INTERVAL: Duration = Duration::from_millis(20);

    /// Runtime configuration for [`HolderServer`].
    #[derive(Clone, Debug)]
    pub struct HolderConfig {
        pub socket_path: PathBuf,
        pub cgroup_root: Option<PathBuf>,
        pub peer_auth: PeerAuthPolicy,
    }

    /// Cloneable handle that triggers clean exit of [`HolderServer::run`].
    #[derive(Debug)]
    pub struct ShutdownHandle {
        event_fd: OwnedFd,
    }

    impl ShutdownHandle {
        /// Wake the server's `epoll` loop so `run()` exits cleanly.
        pub fn trigger(&self) -> io::Result<()> {
            let val: u64 = 1;
            let bytes = val.to_ne_bytes();
            // SAFETY: `bytes` is a valid 8-byte buffer for writing to an `eventfd`.
            let rc = unsafe {
                libc::write(
                    self.event_fd.as_raw_fd(),
                    bytes.as_ptr().cast::<libc::c_void>(),
                    bytes.len(),
                )
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    struct TrackedProcess {
        child: Child,
        pid: u32,
        start_ticks: u64,
        pidfd: OwnedFd,
        epoll_token: u64,
    }

    struct HeldVm {
        vm_id: String,
        holder_vm_token: String,
        role: VmRole,
        supervisor: TrackedProcess,
        launcher: Option<TrackedProcess>,
        cgroup_path: Option<PathBuf>,
        direct_udp_port: Option<u16>,
        vsock_api_socket_path: Option<PathBuf>,
        vsock_api_listener: Option<OwnedFd>,
        stdout_read: Option<OwnedFd>,
        stderr_read: Option<OwnedFd>,
        runtime_artifact_sha256: Option<String>,
        image_disk_build_id: Option<String>,
    }

    enum PidfdRole {
        Supervisor,
        Launcher,
    }

    /// Synchronous single-threaded `epoll` server that owns VM process groups
    /// across `cw-metal-worker` restarts.
    pub struct HolderServer {
        config: HolderConfig,
        listener: UnixListener,
        epoll_fd: OwnedFd,
        shutdown_fd: OwnedFd,
        started_at: Instant,
        next_client_token: u64,
        next_pidfd_token: u64,
        next_vm_seq: u64,
        clients: HashMap<u64, UnixStream>,
        vms: HashMap<String, HeldVm>,
        pidfd_index: HashMap<u64, (String, PidfdRole)>,
    }

    impl HolderServer {
        /// Bind `holder.sock` with mode `0600` and initialize the `epoll` loop.
        pub fn bind(config: HolderConfig) -> Result<Self, HolderError> {
            if let Some(parent) = config.socket_path.parent() {
                fs::create_dir_all(parent)?;
            }
            if config.socket_path.exists() {
                fs::remove_file(&config.socket_path)?;
            }

            let listener = UnixListener::bind(&config.socket_path)?;
            fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o600))?;
            listener.set_nonblocking(true)?;

            let epoll_fd = epoll::create(CreateFlags::CLOEXEC).map_err(io::Error::from)?;
            let shutdown_fd = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
                .map_err(io::Error::from)?;

            epoll::add(
                epoll_fd.as_fd(),
                listener.as_fd(),
                EventData::new_u64(TOKEN_LISTENER),
                EventFlags::IN,
            )
            .map_err(io::Error::from)?;

            epoll::add(
                epoll_fd.as_fd(),
                shutdown_fd.as_fd(),
                EventData::new_u64(TOKEN_SHUTDOWN),
                EventFlags::IN,
            )
            .map_err(io::Error::from)?;

            Ok(Self {
                config,
                listener,
                epoll_fd,
                shutdown_fd,
                started_at: Instant::now(),
                next_client_token: TOKEN_CLIENT_BASE,
                next_pidfd_token: TOKEN_PIDFD_BASE,
                next_vm_seq: 1,
                clients: HashMap::new(),
                vms: HashMap::new(),
                pidfd_index: HashMap::new(),
            })
        }

        /// Return a [`ShutdownHandle`] that stops [`Self::run`] cleanly.
        pub fn shutdown_handle(&self) -> Result<ShutdownHandle, HolderError> {
            let dup = dup_fd_cloexec(self.shutdown_fd.as_fd())?;
            Ok(ShutdownHandle { event_fd: dup })
        }

        /// Path of the bound `holder.sock` listener.
        pub fn socket_path(&self) -> &Path {
            &self.config.socket_path
        }

        /// Run the synchronous `epoll` event loop until shutdown is triggered.
        pub fn run(&mut self) -> Result<(), HolderError> {
            let mut events = vec![
                Event {
                    flags: EventFlags::empty(),
                    data: EventData::new_u64(0),
                };
                64
            ];
            loop {
                let ready = match epoll::wait(self.epoll_fd.as_fd(), &mut events, None) {
                    Ok(n) => n,
                    Err(err) if io::Error::from(err).kind() == io::ErrorKind::Interrupted => {
                        continue;
                    }
                    Err(err) => return Err(HolderError::Io(io::Error::from(err))),
                };

                let mut should_exit = false;
                for event in &events[..ready] {
                    let token = event.data.u64();
                    if token == TOKEN_SHUTDOWN {
                        should_exit = true;
                    } else if token == TOKEN_LISTENER {
                        self.accept_pending_clients();
                    } else if token >= TOKEN_CLIENT_BASE {
                        self.handle_client_event(token);
                    } else if token >= TOKEN_PIDFD_BASE {
                        self.handle_pidfd_event(token);
                    }
                }
                if should_exit {
                    break;
                }
            }
            Ok(())
        }

        fn accept_pending_clients(&mut self) {
            loop {
                match self.listener.accept() {
                    Ok((stream, _addr)) => {
                        if let Err(err) =
                            peer_auth_linux::verify_peer(stream.as_fd(), &self.config.peer_auth)
                        {
                            eprintln!("cw-metal-holder: rejected peer connection: {err}");
                            drop(stream);
                            continue;
                        }
                        if stream.set_nonblocking(false).is_err()
                            || stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT)).is_err()
                            || stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT)).is_err()
                        {
                            drop(stream);
                            continue;
                        }
                        let token = self.next_client_token;
                        self.next_client_token = self.next_client_token.saturating_add(1);
                        if epoll::add(
                            self.epoll_fd.as_fd(),
                            stream.as_fd(),
                            EventData::new_u64(token),
                            EventFlags::IN | EventFlags::RDHUP | EventFlags::HUP | EventFlags::ERR,
                        )
                        .is_ok()
                        {
                            self.clients.insert(token, stream);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        eprintln!("cw-metal-holder: accept error: {err}");
                        break;
                    }
                }
            }
        }

        fn handle_client_event(&mut self, token: u64) {
            let Some(stream) = self.clients.remove(&token) else {
                return;
            };
            match wire_linux::recv_frame_with_fds(stream.as_fd()) {
                Ok(Some((payload, _incoming_fds))) => {
                    let (response, outgoing_fds) = self.dispatch_payload(&payload);
                    let send_ok = serde_json::to_vec(&response)
                        .map_err(|err| HolderError::Protocol(err.to_string()))
                        .and_then(|bytes| {
                            let borrowed: Vec<BorrowedFd<'_>> =
                                outgoing_fds.iter().map(AsFd::as_fd).collect();
                            wire_linux::send_frame_with_fds(stream.as_fd(), &bytes, &borrowed)
                        })
                        .is_ok();
                    drop(outgoing_fds);
                    if send_ok {
                        self.clients.insert(token, stream);
                    } else {
                        // Best-effort epoll removal before dropping closed client.
                        let _ = epoll::delete(self.epoll_fd.as_fd(), stream.as_fd());
                    }
                }
                Ok(None) | Err(_) => {
                    // Client disconnected or errored: close only the client FD.
                    // Never signal or tear down holder-owned VMs on client disconnect.
                    let _ = epoll::delete(self.epoll_fd.as_fd(), stream.as_fd());
                }
            }
        }

        fn handle_pidfd_event(&mut self, token: u64) {
            let Some((vm_id, role)) = self.pidfd_index.remove(&token) else {
                return;
            };
            match role {
                PidfdRole::Supervisor => {
                    if let Some(mut vm) = self.vms.remove(&vm_id) {
                        // Best-effort epoll delete and child reap.
                        let _ = epoll::delete(self.epoll_fd.as_fd(), vm.supervisor.pidfd.as_fd());
                        let _ = vm.supervisor.child.try_wait();
                        if let Some(mut launcher) = vm.launcher.take() {
                            self.pidfd_index.remove(&launcher.epoll_token);
                            let _ = epoll::delete(self.epoll_fd.as_fd(), launcher.pidfd.as_fd());
                            send_pidfd_signal(&launcher.pidfd, launcher.pid, libc::SIGKILL);
                            let _ = launcher.child.wait();
                        }
                        if let Some(sock_path) = &vm.vsock_api_socket_path {
                            let _ = fs::remove_file(sock_path);
                        }
                        if let Some(cg_path) = &vm.cgroup_path {
                            let _ = cgroup::kill_and_remove_cgroup(cg_path);
                        }
                    }
                }
                PidfdRole::Launcher => {
                    if let Some(vm) = self.vms.get_mut(&vm_id)
                        && let Some(mut launcher) = vm.launcher.take()
                    {
                        let _ = epoll::delete(self.epoll_fd.as_fd(), launcher.pidfd.as_fd());
                        let _ = launcher.child.try_wait();
                    }
                }
            }
        }

        fn dispatch_payload(&mut self, payload: &[u8]) -> (HolderResponse, Vec<OwnedFd>) {
            let request: HolderRequest = match serde_json::from_slice(payload) {
                Ok(req) => req,
                Err(err) => {
                    return (
                        HolderResponse::Error {
                            code: ErrorCode::InvalidRequest,
                            message: format!("invalid JSON request: {err}"),
                        },
                        Vec::new(),
                    );
                }
            };
            match request {
                HolderRequest::Ping => (
                    HolderResponse::Pong(HealthResponse {
                        protocol_version: PROTOCOL_VERSION,
                        holder_pid: std::process::id(),
                        uptime_secs: self.started_at.elapsed().as_secs(),
                        live_vms: self.vms.len(),
                        ready: true,
                    }),
                    Vec::new(),
                ),
                HolderRequest::SpawnVm(req) => match self.handle_spawn_vm(*req) {
                    Ok(resp) => (HolderResponse::SpawnVm(resp), Vec::new()),
                    Err(err) => (error_to_response(err), Vec::new()),
                },
                HolderRequest::AdoptInventory => {
                    let resp = self.handle_adopt_inventory();
                    (HolderResponse::AdoptInventory(resp), Vec::new())
                }
                HolderRequest::ReattachFds(req) => match self.handle_reattach_fds(&req.vm_id) {
                    Ok((resp, fds)) => (HolderResponse::ReattachFds(resp), fds),
                    Err(err) => (error_to_response(err), Vec::new()),
                },
                HolderRequest::SignalVm(req) => match self.handle_signal_vm(&req.vm_id, req.signal)
                {
                    Ok(resp) => (HolderResponse::SignalVm(resp), Vec::new()),
                    Err(err) => (error_to_response(err), Vec::new()),
                },
                HolderRequest::TeardownVm(req) => {
                    match self.handle_teardown_vm(&req.vm_id, req.grace_timeout_ms) {
                        Ok(resp) => (HolderResponse::TeardownVm(resp), Vec::new()),
                        Err(err) => (error_to_response(err), Vec::new()),
                    }
                }
            }
        }

        fn handle_spawn_vm(&mut self, req: SpawnVmRequest) -> Result<SpawnVmResponse, HolderError> {
            req.validate()?;
            if self.vms.contains_key(&req.vm_id) {
                return Err(HolderError::VmAlreadyExists(req.vm_id));
            }

            let cgroup_path = match (&self.config.cgroup_root, &req.cgroup_limits) {
                (Some(root), Some(limits)) => {
                    Some(cgroup::create_vm_cgroup(root, &req.vm_id, limits)?)
                }
                _ => None,
            };

            let cgroup_procs_file = match &cgroup_path {
                Some(dir) if dir.join("cgroup.procs").exists() => {
                    Some(cgroup::open_cgroup_procs(dir)?)
                }
                _ => None,
            };
            let cgroup_procs_raw = cgroup_procs_file.as_ref().map(AsRawFd::as_raw_fd);

            let vsock_api_listener = match &req.vsock_api_socket_path {
                Some(path) => Some(bind_vsock_api_listener(path)?),
                None => None,
            };

            let (stdout_pair, stderr_pair) = if req.capture_stdio {
                (Some(os_pipe_cloexec()?), Some(os_pipe_cloexec()?))
            } else {
                (None, None)
            };
            let (stdout_read, stdout_write) = match stdout_pair {
                Some((r, w)) => (Some(r), Some(w)),
                None => (None, None),
            };
            let (stderr_read, stderr_write) = match stderr_pair {
                Some((r, w)) => (Some(r), Some(w)),
                None => (None, None),
            };

            let supervisor_child = match spawn_holder_child(
                &req.supervisor,
                cgroup_procs_raw,
                stdout_write,
                stderr_write,
            ) {
                Ok(child) => child,
                Err(err) => {
                    cleanup_spawn_artifacts(&cgroup_path, &req.vsock_api_socket_path);
                    return Err(err);
                }
            };

            let supervisor =
                match self.track_child(&req.vm_id, supervisor_child, PidfdRole::Supervisor) {
                    Ok(tracked) => tracked,
                    Err(err) => {
                        cleanup_spawn_artifacts(&cgroup_path, &req.vsock_api_socket_path);
                        return Err(err);
                    }
                };

            let launcher = match &req.launcher {
                Some(spec) => {
                    match spawn_holder_child(spec, cgroup_procs_raw, None, None)
                        .and_then(|child| self.track_child(&req.vm_id, child, PidfdRole::Launcher))
                    {
                        Ok(tracked) => Some(tracked),
                        Err(err) => {
                            self.abort_tracked_process(supervisor);
                            cleanup_spawn_artifacts(&cgroup_path, &req.vsock_api_socket_path);
                            return Err(err);
                        }
                    }
                }
                None => None,
            };

            let seq = self.next_vm_seq;
            self.next_vm_seq = self.next_vm_seq.saturating_add(1);
            let holder_vm_token = format!(
                "hvm-{}-{seq}-{:x}",
                std::process::id(),
                supervisor.start_ticks
            );

            let response = SpawnVmResponse {
                vm_id: req.vm_id.clone(),
                holder_vm_token: holder_vm_token.clone(),
                supervisor_pid: supervisor.pid,
                supervisor_start_ticks: supervisor.start_ticks,
                launcher_pid: launcher.as_ref().map(|p| p.pid),
                launcher_start_ticks: launcher.as_ref().map(|p| p.start_ticks),
                cgroup_path: cgroup_path.clone(),
            };

            let held = HeldVm {
                vm_id: req.vm_id.clone(),
                holder_vm_token,
                role: req.role,
                supervisor,
                launcher,
                cgroup_path,
                direct_udp_port: req.direct_udp_port,
                vsock_api_socket_path: req.vsock_api_socket_path,
                vsock_api_listener,
                stdout_read,
                stderr_read,
                runtime_artifact_sha256: req.runtime_artifact_sha256,
                image_disk_build_id: req.image_disk_build_id,
            };
            self.vms.insert(req.vm_id, held);
            Ok(response)
        }

        fn track_child(
            &mut self,
            vm_id: &str,
            mut child: Child,
            role: PidfdRole,
        ) -> Result<TrackedProcess, HolderError> {
            let pid = child.id();
            let start_ticks = procfs::read_proc_start_ticks(pid).unwrap_or(0);
            let pidfd = match open_pidfd(pid) {
                Ok(fd) => fd,
                Err(err) => {
                    // Best-effort kill and reap if pidfd_open failed.
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(HolderError::Io(err));
                }
            };
            let token = self.next_pidfd_token;
            self.next_pidfd_token = self.next_pidfd_token.saturating_add(1);
            if let Err(err) = epoll::add(
                self.epoll_fd.as_fd(),
                pidfd.as_fd(),
                EventData::new_u64(token),
                EventFlags::IN,
            ) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(HolderError::Io(io::Error::from(err)));
            }
            self.pidfd_index.insert(token, (vm_id.to_owned(), role));
            Ok(TrackedProcess {
                child,
                pid,
                start_ticks,
                pidfd,
                epoll_token: token,
            })
        }

        fn abort_tracked_process(&mut self, mut proc: TrackedProcess) {
            self.pidfd_index.remove(&proc.epoll_token);
            let _ = epoll::delete(self.epoll_fd.as_fd(), proc.pidfd.as_fd());
            send_pidfd_signal(&proc.pidfd, proc.pid, libc::SIGKILL);
            let _ = proc.child.wait();
        }

        fn handle_adopt_inventory(&self) -> AdoptInventoryResponse {
            let mut vms = Vec::with_capacity(self.vms.len());
            for vm in self.vms.values() {
                let (ch_pid, ch_start_ticks) = match vm
                    .launcher
                    .as_ref()
                    .and_then(|l| procfs::find_first_child(l.pid))
                {
                    Some((pid, ticks)) => (Some(pid), Some(ticks)),
                    None => (None, None),
                };
                vms.push(AdoptedVmEntry {
                    vm_id: vm.vm_id.clone(),
                    holder_vm_token: vm.holder_vm_token.clone(),
                    role: vm.role,
                    supervisor_pid: vm.supervisor.pid,
                    supervisor_start_ticks: vm.supervisor.start_ticks,
                    launcher_pid: vm.launcher.as_ref().map(|p| p.pid),
                    launcher_start_ticks: vm.launcher.as_ref().map(|p| p.start_ticks),
                    ch_pid,
                    ch_start_ticks,
                    cgroup_path: vm.cgroup_path.clone(),
                    direct_udp_port: vm.direct_udp_port,
                    has_vsock_api_fd: vm.vsock_api_listener.is_some(),
                    has_log_fds: vm.stdout_read.is_some() || vm.stderr_read.is_some(),
                    runtime_artifact_sha256: vm.runtime_artifact_sha256.clone(),
                    image_disk_build_id: vm.image_disk_build_id.clone(),
                });
            }
            vms.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));
            AdoptInventoryResponse { vms }
        }

        fn handle_reattach_fds(
            &self,
            vm_id: &str,
        ) -> Result<(ReattachFdsResponse, Vec<OwnedFd>), HolderError> {
            let vm = self
                .vms
                .get(vm_id)
                .ok_or_else(|| HolderError::VmNotFound(vm_id.to_owned()))?;
            let mut descriptors = Vec::new();
            let mut fds = Vec::new();

            if let Some(stdout_fd) = &vm.stdout_read {
                fds.push(dup_fd_cloexec(stdout_fd.as_fd())?);
                descriptors.push(FdDescriptor::SupervisorStdout);
            }
            if let Some(stderr_fd) = &vm.stderr_read {
                fds.push(dup_fd_cloexec(stderr_fd.as_fd())?);
                descriptors.push(FdDescriptor::SupervisorStderr);
            }
            if let Some(vsock_fd) = &vm.vsock_api_listener {
                fds.push(dup_fd_cloexec(vsock_fd.as_fd())?);
                descriptors.push(FdDescriptor::VsockApiListener);
            }

            Ok((
                ReattachFdsResponse {
                    vm_id: vm.vm_id.clone(),
                    holder_vm_token: vm.holder_vm_token.clone(),
                    fds: descriptors,
                },
                fds,
            ))
        }

        fn handle_signal_vm(
            &self,
            vm_id: &str,
            signal: VmSignal,
        ) -> Result<SignalVmResponse, HolderError> {
            let vm = self
                .vms
                .get(vm_id)
                .ok_or_else(|| HolderError::VmNotFound(vm_id.to_owned()))?;
            let raw_sig = signal.as_raw();
            let mut signaled_pids = Vec::new();

            if send_pidfd_signal(&vm.supervisor.pidfd, vm.supervisor.pid, raw_sig) {
                signaled_pids.push(vm.supervisor.pid);
            }
            if let Some(launcher) = &vm.launcher
                && send_pidfd_signal(&launcher.pidfd, launcher.pid, raw_sig)
            {
                signaled_pids.push(launcher.pid);
            }
            Ok(SignalVmResponse {
                vm_id: vm.vm_id.clone(),
                signaled_pids,
            })
        }

        fn handle_teardown_vm(
            &mut self,
            vm_id: &str,
            grace_timeout_ms: Option<u64>,
        ) -> Result<TeardownVmResponse, HolderError> {
            let mut vm = self
                .vms
                .remove(vm_id)
                .ok_or_else(|| HolderError::VmNotFound(vm_id.to_owned()))?;

            self.pidfd_index.remove(&vm.supervisor.epoll_token);
            let _ = epoll::delete(self.epoll_fd.as_fd(), vm.supervisor.pidfd.as_fd());
            if let Some(launcher) = &vm.launcher {
                self.pidfd_index.remove(&launcher.epoll_token);
                let _ = epoll::delete(self.epoll_fd.as_fd(), launcher.pidfd.as_fd());
            }

            // Phase 1: send SIGTERM and wait up to grace_timeout_ms.
            send_pidfd_signal(&vm.supervisor.pidfd, vm.supervisor.pid, libc::SIGTERM);
            if let Some(launcher) = &vm.launcher {
                send_pidfd_signal(&launcher.pidfd, launcher.pid, libc::SIGTERM);
            }

            let grace =
                Duration::from_millis(grace_timeout_ms.unwrap_or(DEFAULT_TEARDOWN_GRACE_MS));
            let deadline = Instant::now() + grace;
            let mut sup_exited = false;
            let mut launch_exited = vm.launcher.is_none();

            while Instant::now() < deadline && !(sup_exited && launch_exited) {
                if !sup_exited && matches!(vm.supervisor.child.try_wait(), Ok(Some(_))) {
                    sup_exited = true;
                }
                if !launch_exited
                    && let Some(launcher) = &mut vm.launcher
                    && matches!(launcher.child.try_wait(), Ok(Some(_)))
                {
                    launch_exited = true;
                }
                if !(sup_exited && launch_exited) {
                    thread::sleep(TEARDOWN_POLL_INTERVAL);
                }
            }

            let exited_cleanly = sup_exited && launch_exited;

            // Phase 2: escalate to SIGKILL + cgroup.kill if still alive.
            if !sup_exited {
                send_pidfd_signal(&vm.supervisor.pidfd, vm.supervisor.pid, libc::SIGKILL);
                let _ = vm.supervisor.child.wait();
            }
            if !launch_exited && let Some(launcher) = &mut vm.launcher {
                send_pidfd_signal(&launcher.pidfd, launcher.pid, libc::SIGKILL);
                let _ = launcher.child.wait();
            }

            let cgroup_killed = match &vm.cgroup_path {
                Some(cg_dir) => cgroup::kill_and_remove_cgroup(cg_dir).unwrap_or(false),
                None => false,
            };

            if let Some(sock_path) = &vm.vsock_api_socket_path {
                let _ = fs::remove_file(sock_path);
            }

            Ok(TeardownVmResponse {
                vm_id: vm.vm_id,
                exited_cleanly,
                cgroup_killed,
            })
        }
    }

    impl Drop for HolderServer {
        fn drop(&mut self) {
            // Best-effort removal of holder.sock when the holder itself shuts down.
            let _ = fs::remove_file(&self.config.socket_path);
        }
    }

    fn spawn_holder_child(
        spec: &ProcessSpec,
        cgroup_procs_raw_fd: Option<RawFd>,
        stdout_write: Option<OwnedFd>,
        stderr_write: Option<OwnedFd>,
    ) -> Result<Child, HolderError> {
        // SAFETY: `getpid` has no preconditions and cannot fail on Linux.
        let holder_pid = unsafe { libc::getpid() };
        let target_uid = spec.uid;
        let target_gid = spec.gid;

        let mut command = Command::new(&spec.program);
        command
            .args(&spec.args)
            .env_clear()
            .envs(spec.env.iter().map(|(k, v)| (k, v)))
            .current_dir(&spec.working_dir)
            .stdin(Stdio::null());

        match stdout_write {
            Some(fd) => {
                command.stdout(Stdio::from(fd));
            }
            None => {
                command.stdout(Stdio::null());
            }
        }
        match stderr_write {
            Some(fd) => {
                command.stderr(Stdio::from(fd));
            }
            None => {
                command.stderr(Stdio::null());
            }
        }

        // SAFETY: Every call inside `pre_exec` (`write`, `getegid`, `geteuid`,
        // `setgroups`, `setgid`, `setuid`, `prctl`, `getppid`, `syscall`,
        // `umask`) is async-signal-safe and touches no Rust allocator or shared
        // state. `PR_SET_PDEATHSIG(SIGKILL)` runs AFTER `setgid`/`setuid`
        // because Linux `commit_creds()` clears `pdeath_signal` to 0 on
        // credential transitions; it binds strictly to `holder_pid`, never to
        // `cw-metal-worker`.
        unsafe {
            command.pre_exec(move || {
                if let Some(cg_fd) = cgroup_procs_raw_fd {
                    let payload = b"0\n";
                    if libc::write(
                        cg_fd,
                        payload.as_ptr().cast::<libc::c_void>(),
                        payload.len(),
                    ) < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                }
                if let Some(gid) = target_gid
                    && libc::getegid() != gid
                {
                    if libc::setgroups(0, std::ptr::null()) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::setgid(gid) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                if let Some(uid) = target_uid
                    && libc::geteuid() != uid
                    && libc::setuid(uid) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != holder_pid {
                    return Err(io::Error::from_raw_os_error(libc::ECHILD));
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

        command
            .spawn()
            .map_err(|err| HolderError::Spawn(format!("spawn {}: {err}", spec.program.display())))
    }

    fn bind_vsock_api_listener(path: &Path) -> Result<OwnedFd, HolderError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if path.exists() {
            fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(OwnedFd::from(listener))
    }

    fn cleanup_spawn_artifacts(cgroup_path: &Option<PathBuf>, vsock_path: &Option<PathBuf>) {
        if let Some(path) = vsock_path {
            let _ = fs::remove_file(path);
        }
        if let Some(cg) = cgroup_path {
            let _ = cgroup::kill_and_remove_cgroup(cg);
        }
    }

    fn os_pipe_cloexec() -> Result<(OwnedFd, OwnedFd), HolderError> {
        let mut fds = [-1_i32; 2];
        // SAFETY: `fds` is a valid writable 2-element array for `pipe2(2)`.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(HolderError::Io(io::Error::last_os_error()));
        }
        // SAFETY: `pipe2` succeeded, so both descriptors are newly owned.
        unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
    }

    fn dup_fd_cloexec(fd: BorrowedFd<'_>) -> Result<OwnedFd, HolderError> {
        // SAFETY: `fcntl(F_DUPFD_CLOEXEC, 3)` duplicates a valid borrowed fd
        // into a fresh `O_CLOEXEC` descriptor.
        let new_fd = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if new_fd < 0 {
            return Err(HolderError::Io(io::Error::last_os_error()));
        }
        // SAFETY: `fcntl` returned a non-negative newly owned fd.
        Ok(unsafe { OwnedFd::from_raw_fd(new_fd) })
    }

    fn open_pidfd(pid: u32) -> io::Result<OwnedFd> {
        let raw_pid = libc::c_int::try_from(pid)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pid overflow"))?;
        // SAFETY: `pidfd_open` takes a scalar PID and flags=0, returning a fresh
        // `O_CLOEXEC` pidfd pinning the child.
        let rc = unsafe { libc::syscall(libc::SYS_pidfd_open, raw_pid, 0_u32) };
        let fd = RawFd::try_from(rc)
            .ok()
            .filter(|&v| v >= 0)
            .ok_or_else(io::Error::last_os_error)?;
        // SAFETY: `fd` is a valid newly opened descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn send_pidfd_signal(pidfd: &OwnedFd, pid: u32, sig: libc::c_int) -> bool {
        // SAFETY: `pidfd` pins our unreaped direct child; `siginfo` is null and
        // `flags` is 0 per `pidfd_send_signal(2)`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                sig,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            )
        };
        if rc == 0 {
            return true;
        }
        if let Ok(raw_pid) = libc::pid_t::try_from(pid) {
            // SAFETY: fallback `kill` on the tracked PID if `pidfd_send_signal` failed.
            return unsafe { libc::kill(raw_pid, sig) } == 0;
        }
        false
    }

    fn error_to_response(err: HolderError) -> HolderResponse {
        let code = match &err {
            HolderError::InvalidRequest(_) => ErrorCode::InvalidRequest,
            HolderError::VmAlreadyExists(_) => ErrorCode::AlreadyExists,
            HolderError::VmNotFound(_) => ErrorCode::NotFound,
            HolderError::Cgroup(_) => ErrorCode::CgroupFailed,
            HolderError::Spawn(_) => ErrorCode::SpawnFailed,
            HolderError::PeerAuthDenied(_) => ErrorCode::PeerAuthDenied,
            HolderError::Io(_)
            | HolderError::Protocol(_)
            | HolderError::MessageTooLarge { .. }
            | HolderError::Remote { .. }
            | HolderError::UnsupportedPlatform => ErrorCode::Internal,
        };
        HolderResponse::Error {
            code,
            message: err.to_string(),
        }
    }
}
