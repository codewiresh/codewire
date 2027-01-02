//! Synchronous, zero-Tokio `epoll` server for `cw-metal-holder`.

#[cfg(target_os = "linux")]
mod hotswap;

#[cfg(target_os = "linux")]
pub mod linux {
    use std::collections::{HashMap, VecDeque};
    use std::fs;
    use std::io;
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::CommandExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::{Arc, Condvar, Mutex, PoisonError};
    use std::thread;
    use std::time::{Duration, Instant};

    use rustix::event::epoll::{self, CreateFlags, Event, EventData, EventFlags};
    use rustix::event::{EventfdFlags, Timespec, eventfd};
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

    use crate::cgroup;
    use crate::error::HolderError;
    use crate::init_protocol::linux as ip_linux;
    use crate::peer_auth::{PeerAuthPolicy, linux as peer_auth_linux};
    use crate::procfs;
    use crate::protocol::{
        AdoptInventoryResponse, AdoptedVmEntry, ClearVmEgressShapingRequest,
        ClearVmEgressShapingResponse, DEFAULT_TEARDOWN_GRACE_MS, ErrorCode, FdDescriptor,
        HealthResponse, HolderRequest, HolderResponse, MAX_TEARDOWN_GRACE_MS,
        MIN_SUPPORTED_PROTOCOL_VERSION, MemoryTelemetryResponse, PROTOCOL_VERSION, ProcessSpec,
        ReattachFdsResponse, SetVmEgressShapingRequest, SetVmEgressShapingResponse,
        SignalVmResponse, SpawnVmRequest, SpawnVmResponse, TeardownVmResponse, VmRole, VmSignal,
        advertised_capabilities_for_hotswap, binary_sha256_from_env, classify_request_decode_error,
    };
    use crate::tc_egress;
    use crate::wire::linux as wire_linux;

    use super::hotswap::InitBridge;

    pub(super) const TOKEN_LISTENER: u64 = 1;
    pub(super) const TOKEN_SHUTDOWN: u64 = 2;
    pub(super) const TOKEN_TEARDOWN_DONE: u64 = 3;
    pub(super) const TOKEN_PIDFD_BASE: u64 = 1 << 20;
    pub(super) const TOKEN_CLIENT_BASE: u64 = 1 << 40;
    const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(5);
    const TEARDOWN_WORKER_THREADS: usize = 8;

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

    pub(super) struct TrackedProcess {
        pub(super) child: Option<Child>,
        pub(super) pid: u32,
        pub(super) start_ticks: u64,
        pub(super) pidfd: OwnedFd,
        pub(super) epoll_token: u64,
    }

    impl TrackedProcess {
        fn try_check_exited(&mut self) -> bool {
            if let Some(child) = &mut self.child {
                matches!(child.try_wait(), Ok(Some(_)))
            } else {
                !procfs::is_proc_alive_with_start_ticks(self.pid, self.start_ticks)
            }
        }

        fn take_reapable_child(&mut self) -> Option<Child> {
            let mut child = self.child.take()?;
            match child.try_wait() {
                Ok(Some(_)) => None,
                _ => Some(child),
            }
        }
    }

    pub(super) struct HeldVm {
        pub(super) vm_id: String,
        pub(super) holder_vm_token: String,
        pub(super) role: VmRole,
        pub(super) uid: Option<u32>,
        pub(super) gid: Option<u32>,
        pub(super) supervisor: TrackedProcess,
        pub(super) launcher: Option<TrackedProcess>,
        pub(super) cgroup_path: Option<PathBuf>,
        pub(super) direct_udp_port: Option<u16>,
        pub(super) vsock_api_socket_path: Option<PathBuf>,
        pub(super) vsock_api_listener: Option<OwnedFd>,
        pub(super) stdin_write: Option<OwnedFd>,
        pub(super) stdout_read: Option<OwnedFd>,
        pub(super) stderr_read: Option<OwnedFd>,
        pub(super) runtime_artifact_sha256: Option<String>,
        pub(super) image_disk_build_id: Option<String>,
    }

    pub(super) struct PendingTeardown {
        vm_id: String,
        client: Option<(u64, UnixStream)>,
        supervisor: TrackedProcess,
        launcher: Option<TrackedProcess>,
        sup_exited: bool,
        launch_exited: bool,
        cgroup_path: Option<PathBuf>,
        vsock_api_socket_path: Option<PathBuf>,
        deadline: Instant,
    }

    pub(super) enum PidfdRole {
        Supervisor,
        Launcher,
    }

    pub(super) struct TeardownFinalizeJob {
        pub(super) vm_id: String,
        pub(super) client: Option<(u64, UnixStream)>,
        pub(super) exited_cleanly: bool,
        pub(super) supervisor_to_reap: Option<Child>,
        pub(super) launcher_to_reap: Option<Child>,
        pub(super) cgroup_path: Option<PathBuf>,
        pub(super) vsock_api_socket_path: Option<PathBuf>,
    }

    struct TeardownCompleted {
        vm_id: String,
        client: (u64, UnixStream),
        exited_cleanly: bool,
        cgroup_killed: bool,
    }

    struct TeardownQueueState {
        jobs: VecDeque<TeardownFinalizeJob>,
        shutdown: bool,
    }

    /// Bounded background worker pool that executes blocking child `wait()`
    /// reaps and cgroup drain/removal off the single-threaded `epoll` loop,
    /// waking `epoll` via an `eventfd` when client replies are ready.
    pub(super) struct TeardownPool {
        queue: Arc<(Mutex<TeardownQueueState>, Condvar)>,
        completed: Arc<Mutex<VecDeque<TeardownCompleted>>>,
        workers: Vec<thread::JoinHandle<()>>,
    }

    impl TeardownPool {
        pub(super) fn new(done_eventfd: OwnedFd) -> Result<Self, HolderError> {
            let queue = Arc::new((
                Mutex::new(TeardownQueueState {
                    jobs: VecDeque::new(),
                    shutdown: false,
                }),
                Condvar::new(),
            ));
            let completed = Arc::new(Mutex::new(VecDeque::new()));
            let notify_fd = Arc::new(done_eventfd);
            let mut workers = Vec::with_capacity(TEARDOWN_WORKER_THREADS);

            for idx in 0..TEARDOWN_WORKER_THREADS {
                let queue_ref = Arc::clone(&queue);
                let completed_ref = Arc::clone(&completed);
                let notify_ref = Arc::clone(&notify_fd);
                let handle = thread::Builder::new()
                    .name(format!("holder-teardown-{idx}"))
                    .spawn(move || {
                        loop {
                            let job = {
                                let (lock, cvar) = &*queue_ref;
                                let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
                                loop {
                                    if let Some(job) = state.jobs.pop_front() {
                                        break Some(job);
                                    }
                                    if state.shutdown {
                                        break None;
                                    }
                                    state =
                                        cvar.wait(state).unwrap_or_else(PoisonError::into_inner);
                                }
                            };
                            let Some(job) = job else {
                                break;
                            };
                            run_teardown_finalize_job(job, &completed_ref, notify_ref.as_fd());
                        }
                    })
                    .map_err(HolderError::Io)?;
                workers.push(handle);
            }

            Ok(Self {
                queue,
                completed,
                workers,
            })
        }

        pub(super) fn submit(&self, job: TeardownFinalizeJob) {
            let (lock, cvar) = &*self.queue;
            let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
            state.jobs.push_back(job);
            cvar.notify_one();
        }

        fn drain_completed(&self) -> Vec<TeardownCompleted> {
            let mut guard = self
                .completed
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.drain(..).collect()
        }
    }

    impl Drop for TeardownPool {
        fn drop(&mut self) {
            {
                let (lock, cvar) = &*self.queue;
                let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
                state.shutdown = true;
                cvar.notify_all();
            }
            for worker in self.workers.drain(..) {
                // Best-effort join on server shutdown.
                let _ = worker.join();
            }
        }
    }

    fn run_teardown_finalize_job(
        mut job: TeardownFinalizeJob,
        completed: &Mutex<VecDeque<TeardownCompleted>>,
        notify_fd: BorrowedFd<'_>,
    ) {
        if let Some(mut sup) = job.supervisor_to_reap.take() {
            // Reap SIGKILLed direct child off the epoll thread.
            let _ = sup.wait();
        }
        if let Some(mut launcher) = job.launcher_to_reap.take() {
            // Reap SIGKILLed direct child off the epoll thread.
            let _ = launcher.wait();
        }
        let cgroup_killed = match &job.cgroup_path {
            Some(cg_dir) => cgroup::kill_and_remove_cgroup(cg_dir).unwrap_or(false),
            None => false,
        };
        if let Some(sock_path) = &job.vsock_api_socket_path {
            // Best-effort removal of holder-owned vsock_api socket on teardown.
            let _ = fs::remove_file(sock_path);
        }
        if let Some(client) = job.client.take() {
            completed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push_back(TeardownCompleted {
                    vm_id: job.vm_id,
                    client,
                    exited_cleanly: job.exited_cleanly,
                    cgroup_killed,
                });
            // Best-effort eventfd wakeup; non-blocking eventfd only fails if
            // saturated, in which case epoll is already readable.
            let _ = write_eventfd_one(notify_fd);
        }
    }

    fn write_eventfd_one(fd: BorrowedFd<'_>) -> io::Result<()> {
        let val: u64 = 1;
        let bytes = val.to_ne_bytes();
        // SAFETY: `bytes` is a valid 8-byte buffer for writing to an `eventfd`.
        let rc = unsafe {
            libc::write(
                fd.as_raw_fd(),
                bytes.as_ptr().cast::<libc::c_void>(),
                bytes.len(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn drain_eventfd(fd: BorrowedFd<'_>) {
        let mut buf = [0_u8; 8];
        // SAFETY: `buf` is a valid 8-byte buffer for reading from a non-blocking `eventfd`.
        let _ = unsafe {
            libc::read(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
    }

    /// Synchronous single-threaded `epoll` server that owns VM process groups
    /// across `cw-metal-worker` restarts.
    pub struct HolderServer {
        pub(super) config: HolderConfig,
        pub(super) binary_sha256: Option<String>,
        pub(super) effective_cgroup_root: Option<PathBuf>,
        pub(super) listener: UnixListener,
        pub(super) epoll_fd: OwnedFd,
        pub(super) shutdown_fd: OwnedFd,
        pub(super) teardown_done_fd: OwnedFd,
        pub(super) teardown_pool: TeardownPool,
        pub(super) started_at: Instant,
        pub(super) next_client_token: u64,
        pub(super) next_pidfd_token: u64,
        pub(super) next_vm_seq: u64,
        pub(super) clients: HashMap<u64, UnixStream>,
        pub(super) vms: HashMap<String, HeldVm>,
        pub(super) pending_teardowns: HashMap<String, PendingTeardown>,
        pub(super) pidfd_index: HashMap<u64, (String, PidfdRole)>,
        pub(super) init_bridge: Option<InitBridge>,
        pub(super) draining_for_hotswap: bool,
    }

    impl HolderServer {
        /// Bind `holder.sock` with mode `0600` and initialize the `epoll` loop.
        pub fn bind(config: HolderConfig) -> Result<Self, HolderError> {
            // Best-effort: protect the holder supervisor from host/pod OOM so
            // individual guest VMs (oom_score_adj=+500) are killed first.
            if let Err(err) = cgroup::set_self_oom_score_adj(cgroup::HOLDER_OOM_SCORE_ADJ)
                && err.kind() != io::ErrorKind::PermissionDenied
            {
                eprintln!("cw-metal-holder: best-effort oom_score_adj=-500 failed: {err}");
            }
            let listener = ip_linux::bind_holder_listener(&config.socket_path)?;
            let effective_cgroup_root = match config.cgroup_root.as_deref() {
                Some(root) => Some(cgroup::resolve_and_prepare_cgroup_root(
                    root,
                    config.socket_path.parent(),
                )?),
                None => None,
            };

            let epoll_fd = epoll::create(CreateFlags::CLOEXEC).map_err(io::Error::from)?;
            let shutdown_fd = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
                .map_err(io::Error::from)?;
            let teardown_done_fd = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
                .map_err(io::Error::from)?;
            let teardown_notify_fd = ip_linux::dup_fd_cloexec(teardown_done_fd.as_fd())?;
            let teardown_pool = TeardownPool::new(teardown_notify_fd)?;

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

            epoll::add(
                epoll_fd.as_fd(),
                teardown_done_fd.as_fd(),
                EventData::new_u64(TOKEN_TEARDOWN_DONE),
                EventFlags::IN,
            )
            .map_err(io::Error::from)?;

            Ok(Self {
                config,
                binary_sha256: binary_sha256_from_env(),
                effective_cgroup_root,
                listener,
                epoll_fd,
                shutdown_fd,
                teardown_done_fd,
                teardown_pool,
                started_at: Instant::now(),
                next_client_token: TOKEN_CLIENT_BASE,
                next_pidfd_token: TOKEN_PIDFD_BASE,
                next_vm_seq: 1,
                clients: HashMap::new(),
                vms: HashMap::new(),
                pending_teardowns: HashMap::new(),
                pidfd_index: HashMap::new(),
                init_bridge: None,
                draining_for_hotswap: false,
            })
        }

        /// Return a [`ShutdownHandle`] that stops [`Self::run`] cleanly.
        pub fn shutdown_handle(&self) -> Result<ShutdownHandle, HolderError> {
            let dup = ip_linux::dup_fd_cloexec(self.shutdown_fd.as_fd())?;
            Ok(ShutdownHandle { event_fd: dup })
        }

        /// Path of the bound `holder.sock` listener.
        pub fn socket_path(&self) -> &Path {
            &self.config.socket_path
        }

        /// Override the binary SHA-256 advertised in `Pong` (`HealthResponse`).
        pub fn with_binary_sha256(mut self, sha256: Option<String>) -> Self {
            self.binary_sha256 = sha256;
            self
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
                let timeout = self.next_teardown_timeout();
                let ready = match epoll::wait(self.epoll_fd.as_fd(), &mut events, timeout.as_ref())
                {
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
                    } else if token == TOKEN_TEARDOWN_DONE {
                        self.handle_teardown_completions();
                    } else if token >= TOKEN_CLIENT_BASE {
                        self.handle_client_event(token);
                    } else if token >= TOKEN_PIDFD_BASE {
                        self.handle_pidfd_event(token);
                    }
                }
                self.poll_expired_teardowns();
                if should_exit || self.draining_for_hotswap {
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
                        if self.register_client_epoll(token, stream.as_fd()) {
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
                    self.dispatch_payload(&payload, token, stream);
                }
                Ok(None) | Err(_) => {
                    // Client disconnected or errored: close only the client FD.
                    // Never signal or tear down holder-owned VMs on client disconnect.
                    let _ = epoll::delete(self.epoll_fd.as_fd(), stream.as_fd());
                }
            }
        }

        fn register_client_epoll(&self, token: u64, fd: BorrowedFd<'_>) -> bool {
            epoll::add(
                self.epoll_fd.as_fd(),
                fd,
                EventData::new_u64(token),
                EventFlags::IN | EventFlags::RDHUP | EventFlags::HUP | EventFlags::ERR,
            )
            .is_ok()
        }

        pub(super) fn send_client_reply(
            &mut self,
            token: u64,
            stream: UnixStream,
            response: &HolderResponse,
            outgoing_fds: Vec<OwnedFd>,
        ) {
            self.send_client_reply_inner(token, stream, response, outgoing_fds, false);
        }

        fn send_parked_client_reply(
            &mut self,
            token: u64,
            stream: UnixStream,
            response: &HolderResponse,
            outgoing_fds: Vec<OwnedFd>,
        ) {
            self.send_client_reply_inner(token, stream, response, outgoing_fds, true);
        }

        fn send_client_reply_inner(
            &mut self,
            token: u64,
            stream: UnixStream,
            response: &HolderResponse,
            outgoing_fds: Vec<OwnedFd>,
            reregister_epoll: bool,
        ) {
            let send_ok = serde_json::to_vec(response)
                .map_err(|err| HolderError::Protocol(err.to_string()))
                .and_then(|bytes| {
                    let borrowed: Vec<BorrowedFd<'_>> =
                        outgoing_fds.iter().map(AsFd::as_fd).collect();
                    wire_linux::send_frame_with_fds(stream.as_fd(), &bytes, &borrowed)
                })
                .is_ok();
            drop(outgoing_fds);
            if send_ok {
                if !reregister_epoll || self.register_client_epoll(token, stream.as_fd()) {
                    self.clients.insert(token, stream);
                }
            } else if !reregister_epoll {
                // Best-effort epoll removal before dropping closed client.
                let _ = epoll::delete(self.epoll_fd.as_fd(), stream.as_fd());
            }
        }

        fn handle_pidfd_event(&mut self, token: u64) {
            let Some((vm_id, role)) = self.pidfd_index.remove(&token) else {
                return;
            };
            if self.pending_teardowns.contains_key(&vm_id) {
                self.handle_pending_teardown_pidfd(&vm_id, role);
                return;
            }
            match role {
                PidfdRole::Supervisor => {
                    if let Some(mut vm) = self.vms.remove(&vm_id) {
                        self.sync_init_state();
                        self.remove_init_vm_fds(&vm_id);
                        // Best-effort epoll delete and non-blocking child reap.
                        let _ = epoll::delete(self.epoll_fd.as_fd(), vm.supervisor.pidfd.as_fd());
                        let supervisor_to_reap = vm.supervisor.take_reapable_child();
                        let launcher_to_reap = if let Some(mut launcher) = vm.launcher.take() {
                            self.pidfd_index.remove(&launcher.epoll_token);
                            let _ = epoll::delete(self.epoll_fd.as_fd(), launcher.pidfd.as_fd());
                            send_pidfd_signal(&launcher.pidfd, launcher.pid, libc::SIGKILL);
                            launcher.take_reapable_child()
                        } else {
                            None
                        };
                        if supervisor_to_reap.is_some()
                            || launcher_to_reap.is_some()
                            || vm.cgroup_path.is_some()
                        {
                            self.teardown_pool.submit(TeardownFinalizeJob {
                                vm_id: vm.vm_id,
                                client: None,
                                exited_cleanly: true,
                                supervisor_to_reap,
                                launcher_to_reap,
                                cgroup_path: vm.cgroup_path,
                                vsock_api_socket_path: vm.vsock_api_socket_path,
                            });
                        } else if let Some(sock_path) = &vm.vsock_api_socket_path {
                            let _ = fs::remove_file(sock_path);
                        }
                    }
                }
                PidfdRole::Launcher => {
                    if let Some(vm) = self.vms.get_mut(&vm_id)
                        && let Some(mut launcher) = vm.launcher.take()
                    {
                        let _ = epoll::delete(self.epoll_fd.as_fd(), launcher.pidfd.as_fd());
                        let _ = launcher.try_check_exited();
                    }
                    self.sync_init_state();
                }
            }
        }

        fn dispatch_payload(&mut self, payload: &[u8], token: u64, stream: UnixStream) {
            let request: HolderRequest = match serde_json::from_slice(payload) {
                Ok(req) => req,
                Err(err) => {
                    let (code, message) = classify_request_decode_error(payload, &err);
                    let resp = HolderResponse::Error { code, message };
                    self.send_client_reply(token, stream, &resp, Vec::new());
                    return;
                }
            };
            let (response, outgoing_fds) = match request {
                HolderRequest::Ping => (
                    HolderResponse::Pong(HealthResponse {
                        protocol_version: PROTOCOL_VERSION,
                        min_protocol_version: Some(MIN_SUPPORTED_PROTOCOL_VERSION),
                        max_protocol_version: Some(PROTOCOL_VERSION),
                        binary_sha256: self.binary_sha256.clone(),
                        capabilities: advertised_capabilities_for_hotswap(
                            self.init_bridge.is_some(),
                        ),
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
                    self.handle_teardown_vm(&req.vm_id, req.grace_timeout_ms, token, stream);
                    return;
                }
                HolderRequest::GetMemoryTelemetry => {
                    let resp = self.handle_get_memory_telemetry();
                    (HolderResponse::MemoryTelemetry(resp), Vec::new())
                }
                HolderRequest::VmStatus(req) => {
                    let resp = self.handle_vm_status(&req.vm_id);
                    (HolderResponse::VmStatus(resp), Vec::new())
                }
                HolderRequest::BindVsockApi(req) => match self.handle_bind_vsock_api(req) {
                    Ok(resp) => (HolderResponse::BindVsockApi(resp), Vec::new()),
                    Err(err) => (error_to_response(err), Vec::new()),
                },
                HolderRequest::UpdateCgroup(req) => match self.handle_update_cgroup(req) {
                    Ok(resp) => (HolderResponse::UpdateCgroup(resp), Vec::new()),
                    Err(err) => (error_to_response(err), Vec::new()),
                },
                HolderRequest::SetVmEgressShaping(req) => {
                    match self.handle_set_vm_egress_shaping(req) {
                        Ok(resp) => (HolderResponse::SetVmEgressShaping(resp), Vec::new()),
                        Err(err) => (error_to_response(err), Vec::new()),
                    }
                }
                HolderRequest::ClearVmEgressShaping(req) => {
                    match self.handle_clear_vm_egress_shaping(req) {
                        Ok(resp) => (HolderResponse::ClearVmEgressShaping(resp), Vec::new()),
                        Err(err) => (error_to_response(err), Vec::new()),
                    }
                }
                HolderRequest::HotUpgrade(req) => {
                    self.handle_hot_upgrade(req, token, stream);
                    return;
                }
            };
            self.send_client_reply(token, stream, &response, outgoing_fds);
        }

        fn handle_set_vm_egress_shaping(
            &self,
            req: SetVmEgressShapingRequest,
        ) -> Result<SetVmEgressShapingResponse, HolderError> {
            req.validate()?;
            let (ifname, ifindex) = tc_egress::install_host_egress_uid_for_iface(
                req.ifname.as_deref(),
                req.owner_uid,
                req.rate_bytes_per_sec,
                req.burst_bytes,
            )?;
            Ok(SetVmEgressShapingResponse {
                ifname,
                ifindex,
                owner_uid: req.owner_uid,
            })
        }

        fn handle_clear_vm_egress_shaping(
            &self,
            req: ClearVmEgressShapingRequest,
        ) -> Result<ClearVmEgressShapingResponse, HolderError> {
            req.validate()?;
            let removed =
                tc_egress::remove_host_egress_uid_for_iface(req.ifname.as_deref(), req.owner_uid)?;
            Ok(ClearVmEgressShapingResponse {
                owner_uid: req.owner_uid,
                removed,
            })
        }

        fn handle_spawn_vm(&mut self, req: SpawnVmRequest) -> Result<SpawnVmResponse, HolderError> {
            req.validate()?;
            if self.vms.contains_key(&req.vm_id) || self.pending_teardowns.contains_key(&req.vm_id)
            {
                return Err(HolderError::VmAlreadyExists(req.vm_id));
            }

            let cgroup_path = match (&self.effective_cgroup_root, &req.cgroup_limits) {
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
                Some(path) => Some(bind_vsock_api_listener(
                    path,
                    req.supervisor.uid,
                    req.supervisor.gid,
                )?),
                None => None,
            };

            let (stdin_read, stdin_write) = if req.pipe_stdin {
                let (r, w) = os_pipe_cloexec()?;
                (Some(r), Some(w))
            } else {
                (None, None)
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

            let (launcher_pair_sup, launcher_pair_launch) =
                if req.launcher.is_some() && req.launcher_fd_env_var.is_some() {
                    let (sup_fd, launch_fd) = socketpair(
                        AddressFamily::UNIX,
                        SocketType::SEQPACKET,
                        SocketFlags::CLOEXEC,
                        None,
                    )
                    .map_err(io::Error::from)?;
                    (Some(sup_fd), Some(launch_fd))
                } else {
                    (None, None)
                };

            let mut supervisor_spec = req.supervisor;
            if let (Some(env_var), Some(sup_fd)) =
                (&req.launcher_fd_env_var, launcher_pair_sup.as_ref())
            {
                supervisor_spec
                    .env
                    .push((env_var.clone(), sup_fd.as_raw_fd().to_string()));
            }

            let bind_pdeathsig = self.init_bridge.is_none();
            let launcher = match req.launcher {
                Some(mut spec) => {
                    if let Some(launch_fd) = launcher_pair_launch.as_ref() {
                        spec.args.push(launch_fd.as_raw_fd().to_string());
                    }
                    let launch_inherit_fd = launcher_pair_launch.as_ref().map(AsRawFd::as_raw_fd);
                    match spawn_holder_child(
                        &spec,
                        cgroup_procs_raw,
                        None,
                        None,
                        None,
                        launch_inherit_fd,
                        req.launcher_isolate_netns,
                        bind_pdeathsig,
                    )
                    .and_then(|child| self.track_child(&req.vm_id, child, PidfdRole::Launcher))
                    {
                        Ok(tracked) => Some(tracked),
                        Err(err) => {
                            self.cleanup_spawn_artifacts(cgroup_path, req.vsock_api_socket_path);
                            return Err(err);
                        }
                    }
                }
                None => None,
            };
            drop(launcher_pair_launch);

            let sup_inherit_fd = launcher_pair_sup.as_ref().map(AsRawFd::as_raw_fd);
            let supervisor_child = match spawn_holder_child(
                &supervisor_spec,
                cgroup_procs_raw,
                stdin_read,
                stdout_write,
                stderr_write,
                sup_inherit_fd,
                false,
                bind_pdeathsig,
            ) {
                Ok(child) => child,
                Err(err) => {
                    if let Some(tracked) = launcher {
                        self.abort_tracked_process(tracked);
                    }
                    self.cleanup_spawn_artifacts(cgroup_path, req.vsock_api_socket_path);
                    return Err(err);
                }
            };
            drop(launcher_pair_sup);

            let supervisor =
                match self.track_child(&req.vm_id, supervisor_child, PidfdRole::Supervisor) {
                    Ok(tracked) => tracked,
                    Err(err) => {
                        if let Some(tracked) = launcher {
                            self.abort_tracked_process(tracked);
                        }
                        self.cleanup_spawn_artifacts(cgroup_path, req.vsock_api_socket_path);
                        return Err(err);
                    }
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
                uid: supervisor_spec.uid,
                gid: supervisor_spec.gid,
                supervisor,
                launcher,
                cgroup_path,
                direct_udp_port: req.direct_udp_port,
                vsock_api_socket_path: req.vsock_api_socket_path,
                vsock_api_listener,
                stdin_write,
                stdout_read,
                stderr_read,
                runtime_artifact_sha256: req.runtime_artifact_sha256,
                image_disk_build_id: req.image_disk_build_id,
            };
            let vm_id_for_sync = req.vm_id.clone();
            self.vms.insert(req.vm_id, held);
            self.sync_init_state();
            self.sync_init_vm_fds(&vm_id_for_sync);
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
                child: Some(child),
                pid,
                start_ticks,
                pidfd,
                epoll_token: token,
            })
        }

        fn cleanup_spawn_artifacts(
            &self,
            cgroup_path: Option<PathBuf>,
            vsock_path: Option<PathBuf>,
        ) {
            if cgroup_path.is_some() {
                self.teardown_pool.submit(TeardownFinalizeJob {
                    vm_id: String::new(),
                    client: None,
                    exited_cleanly: false,
                    supervisor_to_reap: None,
                    launcher_to_reap: None,
                    cgroup_path,
                    vsock_api_socket_path: vsock_path,
                });
            } else if let Some(path) = vsock_path {
                let _ = fs::remove_file(path);
            }
        }

        fn abort_tracked_process(&mut self, mut proc: TrackedProcess) {
            self.pidfd_index.remove(&proc.epoll_token);
            let _ = epoll::delete(self.epoll_fd.as_fd(), proc.pidfd.as_fd());
            send_pidfd_signal(&proc.pidfd, proc.pid, libc::SIGKILL);
            if let Some(child) = proc.take_reapable_child() {
                self.teardown_pool.submit(TeardownFinalizeJob {
                    vm_id: String::new(),
                    client: None,
                    exited_cleanly: false,
                    supervisor_to_reap: Some(child),
                    launcher_to_reap: None,
                    cgroup_path: None,
                    vsock_api_socket_path: None,
                });
            }
        }

        fn handle_get_memory_telemetry(&self) -> MemoryTelemetryResponse {
            if let Some(root) = &self.effective_cgroup_root {
                return cgroup::read_holder_memory_telemetry(root);
            }
            let default_root = Path::new(cgroup::DEFAULT_CONTAINER_NS_CGROUP_ROOT);
            if default_root.join("memory.current").exists() {
                return cgroup::read_holder_memory_telemetry(default_root);
            }
            MemoryTelemetryResponse::default()
        }

        fn handle_adopt_inventory(&self) -> AdoptInventoryResponse {
            let mut vms = Vec::with_capacity(self.vms.len());
            for vm in self.vms.values() {
                // Verify supervisor liveness and anti-PID-reuse starttime in
                // the holder's PID namespace before advertising the VM for
                // adoption (cw-metal-worker runs in a separate PID namespace
                // and cannot inspect holder-namespace /proc entries).
                if !procfs::is_proc_alive_with_start_ticks(
                    vm.supervisor.pid,
                    vm.supervisor.start_ticks,
                ) {
                    continue;
                }
                let live_launcher = vm
                    .launcher
                    .as_ref()
                    .filter(|l| procfs::is_proc_alive_with_start_ticks(l.pid, l.start_ticks));
                let (ch_pid, ch_start_ticks) =
                    match live_launcher.and_then(|l| procfs::find_first_child(l.pid)) {
                        Some((pid, ticks)) => (Some(pid), Some(ticks)),
                        None => (None, None),
                    };
                vms.push(AdoptedVmEntry {
                    vm_id: vm.vm_id.clone(),
                    holder_vm_token: vm.holder_vm_token.clone(),
                    role: vm.role,
                    supervisor_pid: vm.supervisor.pid,
                    supervisor_start_ticks: vm.supervisor.start_ticks,
                    launcher_pid: live_launcher.map(|p| p.pid),
                    launcher_start_ticks: live_launcher.map(|p| p.start_ticks),
                    ch_pid,
                    ch_start_ticks,
                    uid: vm.uid.or_else(|| procfs::read_proc_uid(vm.supervisor.pid)),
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

        fn handle_vm_status(&self, vm_id: &str) -> crate::protocol::VmStatusResponse {
            let Some(vm) = self.vms.get(vm_id) else {
                return crate::protocol::VmStatusResponse {
                    vm_id: vm_id.to_owned(),
                    alive: false,
                    supervisor_alive: false,
                    launcher_alive: None,
                    ch_pid: None,
                    ch_start_ticks: None,
                    uid: None,
                };
            };
            let supervisor_alive = procfs::is_proc_alive_with_start_ticks(
                vm.supervisor.pid,
                vm.supervisor.start_ticks,
            );
            let live_launcher = vm
                .launcher
                .as_ref()
                .filter(|l| procfs::is_proc_alive_with_start_ticks(l.pid, l.start_ticks));
            let launcher_alive = vm.launcher.as_ref().map(|_| live_launcher.is_some());
            let (ch_pid, ch_start_ticks) =
                match live_launcher.and_then(|l| procfs::find_first_child(l.pid)) {
                    Some((pid, ticks)) => (Some(pid), Some(ticks)),
                    None => (None, None),
                };
            let alive = supervisor_alive && launcher_alive.unwrap_or(true);
            crate::protocol::VmStatusResponse {
                vm_id: vm.vm_id.clone(),
                alive,
                supervisor_alive,
                launcher_alive,
                ch_pid,
                ch_start_ticks,
                uid: vm.uid.or_else(|| procfs::read_proc_uid(vm.supervisor.pid)),
            }
        }

        fn handle_bind_vsock_api(
            &mut self,
            req: crate::protocol::BindVsockApiRequest,
        ) -> Result<crate::protocol::BindVsockApiResponse, HolderError> {
            if !req.vsock_api_socket_path.is_absolute() {
                return Err(HolderError::InvalidRequest(format!(
                    "vsock_api_socket_path must be absolute: {}",
                    req.vsock_api_socket_path.display()
                )));
            }
            let vm = self
                .vms
                .get_mut(&req.vm_id)
                .ok_or_else(|| HolderError::VmNotFound(req.vm_id.clone()))?;
            if vm.vsock_api_listener.is_some()
                && vm.vsock_api_socket_path.as_ref() == Some(&req.vsock_api_socket_path)
            {
                return Ok(crate::protocol::BindVsockApiResponse {
                    vm_id: req.vm_id,
                    bound: true,
                });
            }
            let listener = bind_vsock_api_listener(
                &req.vsock_api_socket_path,
                req.uid.or(vm.uid),
                req.gid.or(vm.gid),
            )?;
            vm.vsock_api_listener = Some(listener);
            vm.vsock_api_socket_path = Some(req.vsock_api_socket_path);
            let vm_id_for_sync = req.vm_id.clone();
            self.sync_init_state();
            self.sync_init_vm_fds(&vm_id_for_sync);
            Ok(crate::protocol::BindVsockApiResponse {
                vm_id: req.vm_id,
                bound: true,
            })
        }

        fn handle_update_cgroup(
            &self,
            req: crate::protocol::UpdateCgroupRequest,
        ) -> Result<crate::protocol::UpdateCgroupResponse, HolderError> {
            req.validate()?;
            let vm = self
                .vms
                .get(&req.vm_id)
                .ok_or_else(|| HolderError::VmNotFound(req.vm_id.clone()))?;
            let cpu_max = req.cpu_quota_us.zip(req.cpu_period_us);
            let dir = vm.cgroup_path.as_ref().ok_or_else(|| {
                HolderError::Cgroup(format!(
                    "VM {} has no cgroup_path configured; refusing fail-open cgroup update",
                    req.vm_id
                ))
            })?;
            cgroup::update_vm_cgroup(dir, req.cgroup_limits.as_ref(), cpu_max, req.cpu_weight)?;
            Ok(crate::protocol::UpdateCgroupResponse {
                vm_id: req.vm_id,
                cgroup_path: Some(dir.clone()),
            })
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

            if let Some(stdin_fd) = &vm.stdin_write {
                fds.push(ip_linux::dup_fd_cloexec(stdin_fd.as_fd())?);
                descriptors.push(FdDescriptor::SupervisorStdin);
            }
            if let Some(stdout_fd) = &vm.stdout_read {
                fds.push(ip_linux::dup_fd_cloexec(stdout_fd.as_fd())?);
                descriptors.push(FdDescriptor::SupervisorStdout);
            }
            if let Some(stderr_fd) = &vm.stderr_read {
                fds.push(ip_linux::dup_fd_cloexec(stderr_fd.as_fd())?);
                descriptors.push(FdDescriptor::SupervisorStderr);
            }
            if let Some(vsock_fd) = &vm.vsock_api_listener {
                fds.push(ip_linux::dup_fd_cloexec(vsock_fd.as_fd())?);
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
            client_token: u64,
            stream: UnixStream,
        ) {
            let Some(mut vm) = self.vms.remove(vm_id) else {
                let resp = error_to_response(HolderError::VmNotFound(vm_id.to_owned()));
                self.send_client_reply(client_token, stream, &resp, Vec::new());
                return;
            };
            self.sync_init_state();
            self.remove_init_vm_fds(vm_id);

            // Deregister the client UDS fd while parked in PendingTeardown or
            // TeardownFinalizeJob so a peer disconnect or timeout cannot busy-spin
            // level-triggered epoll while waiting for teardown completion.
            let _ = epoll::delete(self.epoll_fd.as_fd(), stream.as_fd());

            // Phase 1: send SIGTERM ONLY to the supervisor without blocking
            // the single-threaded epoll loop. Never signal the companion VMM
            // netns launcher while the supervisor is still alive: killing the
            // launcher delivers PR_SET_PDEATHSIG(SIGKILL) to Cloud Hypervisor
            // mid-hibernate or mid-ACPI shutdown, aborting checkpoint capture
            // and losing unflushed guest disk state.
            send_pidfd_signal(&vm.supervisor.pidfd, vm.supervisor.pid, libc::SIGTERM);

            let sup_exited = vm.supervisor.try_check_exited();
            if sup_exited && let Some(launcher) = &vm.launcher {
                send_pidfd_signal(&launcher.pidfd, launcher.pid, libc::SIGTERM);
            }
            let launch_exited = match &mut vm.launcher {
                Some(launcher) => launcher.try_check_exited(),
                None => true,
            };
            if sup_exited {
                self.pidfd_index.remove(&vm.supervisor.epoll_token);
                // Best-effort epoll delete for already-exited supervisor pidfd.
                let _ = epoll::delete(self.epoll_fd.as_fd(), vm.supervisor.pidfd.as_fd());
            }
            if launch_exited && let Some(launcher) = &vm.launcher {
                self.pidfd_index.remove(&launcher.epoll_token);
                // Best-effort epoll delete for already-exited launcher pidfd.
                let _ = epoll::delete(self.epoll_fd.as_fd(), launcher.pidfd.as_fd());
            }

            let clamped_ms = grace_timeout_ms
                .unwrap_or(DEFAULT_TEARDOWN_GRACE_MS)
                .min(MAX_TEARDOWN_GRACE_MS);
            // If the supervisor has already exited, bound the remaining wait
            // for the companion launcher to the short reap grace window.
            let effective_ms = if sup_exited && !launch_exited {
                clamped_ms.min(DEFAULT_TEARDOWN_GRACE_MS)
            } else {
                clamped_ms
            };
            let grace = Duration::from_millis(effective_ms);
            let now = Instant::now();
            let deadline = now.checked_add(grace).unwrap_or(now);
            let pending = PendingTeardown {
                vm_id: vm.vm_id,
                client: Some((client_token, stream)),
                supervisor: vm.supervisor,
                launcher: vm.launcher,
                sup_exited,
                launch_exited,
                cgroup_path: vm.cgroup_path,
                vsock_api_socket_path: vm.vsock_api_socket_path,
                deadline,
            };

            if (sup_exited && launch_exited) || grace.is_zero() {
                self.finalize_pending_teardown(pending);
            } else {
                self.pending_teardowns
                    .insert(pending.vm_id.clone(), pending);
            }
        }

        fn next_teardown_timeout(&self) -> Option<Timespec> {
            let earliest = self.pending_teardowns.values().map(|p| p.deadline).min()?;
            let remaining = earliest.saturating_duration_since(Instant::now());
            Some(Timespec {
                tv_sec: i64::try_from(remaining.as_secs()).unwrap_or(i64::MAX),
                tv_nsec: i64::from(remaining.subsec_nanos()),
            })
        }

        fn handle_pending_teardown_pidfd(&mut self, vm_id: &str, role: PidfdRole) {
            let done = if let Some(pending) = self.pending_teardowns.get_mut(vm_id) {
                match role {
                    PidfdRole::Supervisor => {
                        // Best-effort epoll delete and child reap on pidfd readability.
                        let _ =
                            epoll::delete(self.epoll_fd.as_fd(), pending.supervisor.pidfd.as_fd());
                        let _ = pending.supervisor.try_check_exited();
                        pending.sup_exited = true;
                        // Now that the supervisor has exited (after completing
                        // hibernate checkpoint or clean shutdown), signal the
                        // companion launcher if still running and tighten the
                        // remaining deadline to the short launcher reap window.
                        if !pending.launch_exited
                            && let Some(launcher) = &mut pending.launcher
                        {
                            send_pidfd_signal(&launcher.pidfd, launcher.pid, libc::SIGTERM);
                            if launcher.try_check_exited() {
                                self.pidfd_index.remove(&launcher.epoll_token);
                                let _ =
                                    epoll::delete(self.epoll_fd.as_fd(), launcher.pidfd.as_fd());
                                pending.launch_exited = true;
                            } else {
                                let launcher_deadline = Instant::now()
                                    + Duration::from_millis(DEFAULT_TEARDOWN_GRACE_MS);
                                pending.deadline = pending.deadline.min(launcher_deadline);
                            }
                        }
                    }
                    PidfdRole::Launcher => {
                        if let Some(launcher) = &mut pending.launcher {
                            // Best-effort epoll delete and child reap on pidfd readability.
                            let _ = epoll::delete(self.epoll_fd.as_fd(), launcher.pidfd.as_fd());
                            let _ = launcher.try_check_exited();
                        }
                        pending.launch_exited = true;
                    }
                }
                pending.sup_exited && pending.launch_exited
            } else {
                false
            };
            if done && let Some(pending) = self.pending_teardowns.remove(vm_id) {
                self.finalize_pending_teardown(pending);
            }
        }

        fn poll_expired_teardowns(&mut self) {
            if self.pending_teardowns.is_empty() {
                return;
            }
            let now = Instant::now();
            let expired_ids: Vec<String> = self
                .pending_teardowns
                .iter()
                .filter(|(_, p)| now >= p.deadline)
                .map(|(id, _)| id.clone())
                .collect();
            for vm_id in expired_ids {
                if let Some(pending) = self.pending_teardowns.remove(&vm_id) {
                    self.finalize_pending_teardown(pending);
                }
            }
        }

        fn handle_teardown_completions(&mut self) {
            drain_eventfd(self.teardown_done_fd.as_fd());
            for done in self.teardown_pool.drain_completed() {
                let (token, stream) = done.client;
                let response = HolderResponse::TeardownVm(TeardownVmResponse {
                    vm_id: done.vm_id,
                    exited_cleanly: done.exited_cleanly,
                    cgroup_killed: done.cgroup_killed,
                });
                self.send_parked_client_reply(token, stream, &response, Vec::new());
            }
        }

        fn finalize_pending_teardown(&mut self, mut pending: PendingTeardown) {
            if !pending.sup_exited && pending.supervisor.try_check_exited() {
                pending.sup_exited = true;
            }
            if !pending.launch_exited
                && let Some(launcher) = &mut pending.launcher
                && launcher.try_check_exited()
            {
                pending.launch_exited = true;
            }

            let exited_cleanly = pending.sup_exited && pending.launch_exited;

            self.pidfd_index.remove(&pending.supervisor.epoll_token);
            // Best-effort epoll delete before escalating or dropping pidfd.
            let _ = epoll::delete(self.epoll_fd.as_fd(), pending.supervisor.pidfd.as_fd());
            let supervisor_to_reap = if !pending.sup_exited {
                send_pidfd_signal(
                    &pending.supervisor.pidfd,
                    pending.supervisor.pid,
                    libc::SIGKILL,
                );
                pending.supervisor.child.take()
            } else {
                None
            };

            let launcher_to_reap = if let Some(mut launcher) = pending.launcher.take() {
                self.pidfd_index.remove(&launcher.epoll_token);
                // Best-effort epoll delete before escalating or dropping pidfd.
                let _ = epoll::delete(self.epoll_fd.as_fd(), launcher.pidfd.as_fd());
                if !pending.launch_exited {
                    send_pidfd_signal(&launcher.pidfd, launcher.pid, libc::SIGKILL);
                    launcher.child.take()
                } else {
                    None
                }
            } else {
                None
            };

            if supervisor_to_reap.is_none()
                && launcher_to_reap.is_none()
                && pending.cgroup_path.is_none()
            {
                if let Some(sock_path) = &pending.vsock_api_socket_path {
                    // Best-effort removal of holder-owned vsock_api socket on teardown.
                    let _ = fs::remove_file(sock_path);
                }
                if let Some((token, stream)) = pending.client {
                    let response = HolderResponse::TeardownVm(TeardownVmResponse {
                        vm_id: pending.vm_id,
                        exited_cleanly,
                        cgroup_killed: false,
                    });
                    self.send_parked_client_reply(token, stream, &response, Vec::new());
                }
                return;
            }

            // Offload blocking child.wait() and cgroup drain/removal to the
            // background teardown pool so a teardown storm never stalls epoll.
            self.teardown_pool.submit(TeardownFinalizeJob {
                vm_id: pending.vm_id,
                client: pending.client,
                exited_cleanly,
                supervisor_to_reap,
                launcher_to_reap,
                cgroup_path: pending.cgroup_path,
                vsock_api_socket_path: pending.vsock_api_socket_path,
            });
        }
    }

    impl Drop for HolderServer {
        fn drop(&mut self) {
            // Only unlink holder.sock when running standalone. Under
            // `cw-holder-init`, PID 1 owns the socket path across PID 2 swaps.
            if self.init_bridge.is_none() {
                let _ = fs::remove_file(&self.config.socket_path);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_holder_child(
        spec: &ProcessSpec,
        cgroup_procs_raw_fd: Option<RawFd>,
        stdin_read: Option<OwnedFd>,
        stdout_write: Option<OwnedFd>,
        stderr_write: Option<OwnedFd>,
        inherit_raw_fd: Option<RawFd>,
        isolate_netns: bool,
        bind_pdeathsig: bool,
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
            .current_dir(&spec.working_dir);

        match stdin_read {
            Some(fd) => {
                command.stdin(Stdio::from(fd));
            }
            None => {
                command.stdin(Stdio::null());
            }
        }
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

        // SAFETY: Every call inside `pre_exec` (`write`, `unshare`, `getegid`,
        // `geteuid`, `setgroups`, `setresgid`, `setresuid`, `prctl`, `getppid`,
        // `syscall`, `fcntl`, `umask`) is async-signal-safe and touches no Rust
        // allocator or shared state. `PR_SET_PDEATHSIG(SIGKILL)` runs AFTER
        // `setresgid`/`setresuid` because Linux `commit_creds()` clears
        // `pdeath_signal` to 0 on credential transitions; it binds strictly to
        // `holder_pid`, never to `cw-metal-worker`.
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
                // Best-effort: mark per-VM child processes with oom_score_adj=+500
                // before dropping privileges so host/pod OOM kills individual VMs
                // instead of the holder supervisor (oom_score_adj=-500).
                let oom_fd = libc::open(
                    c"/proc/self/oom_score_adj".as_ptr(),
                    libc::O_WRONLY | libc::O_CLOEXEC,
                );
                if oom_fd >= 0 {
                    let score = b"500\n";
                    // Best-effort write: restricted sandboxes may disallow oom_score_adj.
                    let _ = libc::write(oom_fd, score.as_ptr().cast::<libc::c_void>(), score.len());
                    let _ = libc::close(oom_fd);
                }
                if isolate_netns && libc::geteuid() == 0 && libc::unshare(libc::CLONE_NEWNET) != 0 {
                    return Err(io::Error::last_os_error());
                }
                let dropping_from_root =
                    libc::geteuid() == 0 && (target_gid.is_some() || target_uid.is_some());
                if dropping_from_root {
                    // Drop the capability bounding set while `CAP_SETPCAP` is
                    // still held (before `setresuid` clears effective/permitted
                    // capabilities), and clear ambient capabilities.
                    for capability in 0..=63_u64 {
                        match libc::prctl(libc::PR_CAPBSET_READ, capability, 0, 0, 0) {
                            0 => {}
                            1 => {
                                if libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) == -1 {
                                    let err = io::Error::last_os_error();
                                    if err.raw_os_error() == Some(libc::EPERM) {
                                        break;
                                    }
                                    return Err(err);
                                }
                            }
                            _ => break,
                        }
                    }
                    if libc::prctl(
                        libc::PR_CAP_AMBIENT,
                        libc::PR_CAP_AMBIENT_CLEAR_ALL,
                        0,
                        0,
                        0,
                    ) == -1
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::setgroups(0, std::ptr::null()) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                if let Some(gid) = target_gid
                    && libc::getegid() != gid
                    && libc::setresgid(gid, gid, gid) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if let Some(uid) = target_uid
                    && libc::geteuid() != uid
                    && libc::setresuid(uid, uid, uid) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if dropping_from_root {
                    // Dropping from root resets `dumpable` to
                    // `/proc/sys/fs/suid_dumpable` (0 on hardened kernels),
                    // which would block Cloud Hypervisor from reading its own
                    // `/proc/self/pagemap` for `shared=off` sparse migration.
                    if libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) == -1 {
                        return Err(io::Error::last_os_error());
                    }
                }
                if (target_uid.is_some() || target_gid.is_some())
                    && libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if bind_pdeathsig && libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if bind_pdeathsig && libc::getppid() != holder_pid {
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
                if let Some(keep_fd) = inherit_raw_fd
                    && libc::fcntl(keep_fd, libc::F_SETFD, 0) == -1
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

    fn bind_vsock_api_listener(
        path: &Path,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<OwnedFd, HolderError> {
        use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, chownat, openat, statat, unlinkat};
        use rustix::process::{Gid, Uid};

        let parent = path.parent().ok_or_else(|| {
            HolderError::InvalidRequest(format!(
                "vsock_api_socket_path has no parent directory: {}",
                path.display()
            ))
        })?;
        let file_name = path.file_name().ok_or_else(|| {
            HolderError::InvalidRequest(format!(
                "vsock_api_socket_path has no file name: {}",
                path.display()
            ))
        })?;
        fs::create_dir_all(parent)?;

        let parent_fd = openat(
            CWD,
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| HolderError::Io(io::Error::from(err)))?;

        match statat(parent_fd.as_fd(), file_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => {
                let ft = FileType::from_raw_mode(stat.st_mode);
                if ft == FileType::Symlink || ft != FileType::Socket {
                    return Err(HolderError::InvalidRequest(format!(
                        "refusing to unlink non-socket or symlink at {}",
                        path.display()
                    )));
                }
                unlinkat(parent_fd.as_fd(), file_name, AtFlags::empty())
                    .map_err(|err| HolderError::Io(io::Error::from(err)))?;
            }
            Err(err) if io::Error::from(err).kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(HolderError::Io(io::Error::from(err))),
        }

        let listener = UnixListener::bind(path)?;
        // Verify the newly bound entry via parent dirfd without following symlinks
        // before setting permissions/ownership.
        let bound_stat = statat(parent_fd.as_fd(), file_name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|err| HolderError::Io(io::Error::from(err)))?;
        if FileType::from_raw_mode(bound_stat.st_mode) != FileType::Socket {
            return Err(HolderError::InvalidRequest(format!(
                "bound vsock_api_socket_path is not a socket: {}",
                path.display()
            )));
        }
        rustix::fs::chmodat(
            parent_fd.as_fd(),
            file_name,
            Mode::from_raw_mode(0o600),
            AtFlags::empty(),
        )
        .map_err(|err| HolderError::Io(io::Error::from(err)))?;
        // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
        let is_root = unsafe { libc::geteuid() == 0 };
        if is_root && (uid.is_some() || gid.is_some()) {
            chownat(
                parent_fd.as_fd(),
                file_name,
                uid.map(Uid::from_raw),
                gid.map(Gid::from_raw),
                AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|err| HolderError::Io(io::Error::from(err)))?;
        }
        Ok(OwnedFd::from(listener))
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

    pub(super) fn open_pidfd(pid: u32) -> io::Result<OwnedFd> {
        let raw_pid = libc::c_int::try_from(pid)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pid overflow"))?;
        // SAFETY: `pidfd_open` takes a scalar PID and flags=0, returning a fresh
        // `O_CLOEXEC` pidfd pinning the process.
        let rc = unsafe { libc::syscall(libc::SYS_pidfd_open, raw_pid, 0_u32) };
        let fd = RawFd::try_from(rc)
            .ok()
            .filter(|&v| v >= 0)
            .ok_or_else(io::Error::last_os_error)?;
        // SAFETY: `fd` is a valid newly opened descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub(super) fn send_pidfd_signal(pidfd: &OwnedFd, _pid: u32, sig: libc::c_int) -> bool {
        // SAFETY: `pidfd` pins our tracked process; `siginfo` is null and
        // `flags` is 0 per `pidfd_send_signal(2)`. Never fall back to raw
        // `libc::kill(pid, sig)` on error (e.g. `ESRCH`), which would defeat
        // anti-PID-reuse guarantees as root.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                sig,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            )
        };
        rc == 0
    }

    pub(super) fn error_to_response(err: HolderError) -> HolderResponse {
        let code = match &err {
            HolderError::InvalidRequest(_) => ErrorCode::InvalidRequest,
            HolderError::VmAlreadyExists(_) => ErrorCode::AlreadyExists,
            HolderError::VmNotFound(_) => ErrorCode::NotFound,
            HolderError::Cgroup(_) => ErrorCode::CgroupFailed,
            HolderError::Spawn(_) => ErrorCode::SpawnFailed,
            HolderError::PeerAuthDenied(_) => ErrorCode::PeerAuthDenied,
            HolderError::SignatureRejected(_) => ErrorCode::SignatureRejected,
            HolderError::UpgradeRolledBack(_) => ErrorCode::UpgradeRolledBack,
            HolderError::UpgradeUnavailable(_) => ErrorCode::UpgradeUnavailable,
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

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt as _;

        #[test]
        fn send_pidfd_signal_does_not_fallback_to_raw_kill_on_exited_pidfd() {
            let mut child = Command::new("/bin/true").spawn().expect("spawn /bin/true");
            let child_pid = child.id();
            let pidfd = open_pidfd(child_pid).expect("open_pidfd");
            let _ = child.wait();
            // Pass our own PID as `_pid` and SIGKILL: if `send_pidfd_signal`
            // fell back to `libc::kill(_pid, SIGKILL)` on ESRCH, this test
            // process would be killed immediately.
            let delivered = send_pidfd_signal(&pidfd, std::process::id(), libc::SIGKILL);
            assert!(
                !delivered,
                "exited pidfd must return false without falling back to libc::kill"
            );
        }

        #[test]
        fn bind_prepares_shared_socket_base_dir_and_rejects_symlink() {
            let dir = tempfile::tempdir().expect("tempdir");
            let sock_path = dir.path().join("holder.sock");
            let server = HolderServer::bind(HolderConfig {
                socket_path: sock_path.clone(),
                cgroup_root: None,
                peer_auth: PeerAuthPolicy {
                    required_uid: None,
                    required_selinux_context: None,
                },
            })
            .expect("bind holder server");

            let shared_base = dir.path().join("s");
            let meta = fs::symlink_metadata(&shared_base).expect("stat shared socket base");
            assert!(meta.file_type().is_dir());
            assert!(!meta.file_type().is_symlink());
            let expected_mode = if rustix::process::geteuid().is_root() {
                0o1777
            } else {
                0o700
            };
            assert_eq!(meta.permissions().mode() & 0o7777, expected_mode);
            drop(server);

            // Replace `s` with a symlink: bind must fail closed.
            fs::remove_dir(&shared_base).expect("remove s");
            let outside = dir.path().join("outside");
            fs::create_dir(&outside).expect("create outside");
            std::os::unix::fs::symlink(&outside, &shared_base).expect("symlink s");
            assert!(
                HolderServer::bind(HolderConfig {
                    socket_path: sock_path,
                    cgroup_root: None,
                    peer_auth: PeerAuthPolicy {
                        required_uid: None,
                        required_selinux_context: None,
                    },
                })
                .is_err(),
                "symlink at shared socket base dir must fail closed"
            );
        }

        #[test]
        fn handle_update_cgroup_fails_closed_when_cgroup_path_is_none() {
            let dir = tempfile::tempdir().expect("tempdir");
            let sock_path = dir.path().join("holder.sock");
            let mut server = HolderServer::bind(HolderConfig {
                socket_path: sock_path,
                cgroup_root: None,
                peer_auth: PeerAuthPolicy {
                    required_uid: None,
                    required_selinux_context: None,
                },
            })
            .expect("bind holder server");

            let child = Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .expect("spawn /bin/sleep");
            let pid = child.id();
            let pidfd = open_pidfd(pid).expect("open_pidfd");
            server.vms.insert(
                "vm-no-cgroup".to_owned(),
                HeldVm {
                    vm_id: "vm-no-cgroup".to_owned(),
                    holder_vm_token: "tok-no-cgroup".to_owned(),
                    role: VmRole::Workload,
                    uid: None,
                    gid: None,
                    supervisor: TrackedProcess {
                        child: Some(child),
                        pid,
                        start_ticks: 1,
                        pidfd,
                        epoll_token: 100,
                    },
                    launcher: None,
                    cgroup_path: None,
                    direct_udp_port: None,
                    vsock_api_socket_path: None,
                    vsock_api_listener: None,
                    stdin_write: None,
                    stdout_read: None,
                    stderr_read: None,
                    runtime_artifact_sha256: None,
                    image_disk_build_id: None,
                },
            );

            let err = server
                .handle_update_cgroup(crate::protocol::UpdateCgroupRequest {
                    vm_id: "vm-no-cgroup".to_owned(),
                    cgroup_limits: None,
                    cpu_quota_us: Some(200_000),
                    cpu_period_us: Some(100_000),
                    cpu_weight: None,
                })
                .expect_err("UpdateCgroup must fail closed when vm.cgroup_path is None");
            assert!(
                matches!(err, HolderError::Cgroup(_)),
                "expected HolderError::Cgroup, got: {err:?}"
            );

            if let Some(mut held) = server.vms.remove("vm-no-cgroup")
                && let Some(mut child) = held.supervisor.child.take()
            {
                let _ = child.kill();
                let _ = child.wait();
            }
        }

        #[test]
        fn spawn_holder_child_locks_no_new_privs_and_clears_capabilities_when_identity_requested() {
            let dir = tempfile::tempdir().expect("tempdir");
            let uid = rustix::process::geteuid().as_raw();
            let gid = rustix::process::getegid().as_raw();
            let spec = ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["30".to_owned()],
                env: Vec::new(),
                working_dir: dir.path().to_path_buf(),
                uid: Some(uid),
                gid: Some(gid),
            };
            let mut child = spawn_holder_child(&spec, None, None, None, None, None, false, true)
                .expect("spawn");
            let status =
                fs::read_to_string(format!("/proc/{}/status", child.id())).expect("read status");
            let _ = child.kill();
            let _ = child.wait();

            let field = |name: &str| -> String {
                status
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix(name)
                            .map(|rest| rest.trim_start_matches(':').trim().to_owned())
                    })
                    .unwrap_or_else(|| panic!("missing {name} in /proc/status"))
            };
            assert_eq!(
                field("NoNewPrivs"),
                "1",
                "holder child with explicit uid/gid must lock NoNewPrivs=1"
            );
            assert_eq!(
                field("CapAmb"),
                "0000000000000000",
                "holder child must have empty CapAmb"
            );
            if uid != 0 {
                assert_eq!(
                    field("CapEff"),
                    "0000000000000000",
                    "unprivileged holder child must have empty CapEff"
                );
            }
        }
    }
}
