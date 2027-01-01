//! Minimal static zero-Tokio PID 1 supervisor (`cw-holder-init`) for Metal V2
//! zero-downtime `cw-metal-holder` upgrades (#8109).

#[cfg(target_os = "linux")]
mod linux_init {
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::io;
    use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use ed25519_dalek::VerifyingKey;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

    use codewire_metal_holder::hotswap::{self, DEFAULT_RELEASE_PUBKEY_PATH, linux as hs_linux};
    use codewire_metal_holder::init_protocol::{
        DEFAULT_READY_TIMEOUT_MS, DEFAULT_ROLLBACK_WINDOW_MS, ENV_BINARY_SHA256,
        ENV_INHERITED_LISTENER_FD, ENV_INHERITED_STATE_FD, ENV_INIT_CONTROL_FD, ENV_INIT_PID,
        ENV_RELEASE_PUBKEY_FILE, ENV_RUNTIME_CACHE_DIR, HolderToInit, InitToHolder,
        linux as ip_linux,
    };
    use codewire_metal_holder::protocol::FdDescriptor;
    use codewire_metal_holder::rlimit::{MIN_NOFILE_SOFT_LIMIT, raise_nofile_rlimit};

    const DEFAULT_HOLDER_BIN: &str = "/cw-metal-holder";
    const DEFAULT_SOCKET_PATH: &str = "/var/lib/cw-metal-worker/holder.sock";
    const CRASH_RESPAWN_BACKOFF: Duration = Duration::from_millis(50);

    struct InitConfig {
        holder_bin: PathBuf,
        socket_path: PathBuf,
        release_pubkey_file: Option<PathBuf>,
        runtime_cache_dir: Option<PathBuf>,
        ready_timeout: Duration,
        rollback_window: Duration,
        forwarded_args: Vec<String>,
    }

    struct BinarySlot {
        memfd: OwnedFd,
        sha256_hex: String,
    }

    struct RunningHolder {
        pid: u32,
        control_fd: OwnedFd,
    }

    struct Supervisor {
        config: InitConfig,
        verifying_key: VerifyingKey,
        listener_fd: OwnedFd,
        state_fd: OwnedFd,
        signal_fd: OwnedFd,
        vm_fds: HashMap<String, Vec<(FdDescriptor, OwnedFd)>>,
        active_binary: BinarySlot,
        previous_binary: Option<BinarySlot>,
        upgraded_at: Option<Instant>,
        tainted_digests: HashSet<String>,
        active_holder: Option<RunningHolder>,
        shutting_down: bool,
    }

    pub(crate) fn run() -> Result<(), String> {
        let config = parse_args(std::env::args().skip(1))?;
        setup_process()?;
        let signal_fd = ip_linux::create_supervisor_signalfd().map_err(|e| e.to_string())?;
        let effective_pubkey = config.release_pubkey_file.clone().or_else(|| {
            let p = PathBuf::from(DEFAULT_RELEASE_PUBKEY_PATH);
            p.exists().then_some(p)
        });
        let verifying_key = hotswap::load_verifying_key(effective_pubkey.as_deref())
            .map_err(|e| format!("load release pubkey: {e}"))?;
        let listener_fd = OwnedFd::from(
            ip_linux::bind_holder_listener(&config.socket_path)
                .map_err(|e| format!("bind holder.sock: {e}"))?,
        );
        let state_fd = ip_linux::create_state_memfd().map_err(|e| format!("state memfd: {e}"))?;
        let (memfd, _, sha256_hex) =
            hs_linux::seal_binary_file_into_memfd(&config.holder_bin, c"cw-metal-holder-initial")
                .map_err(|e| format!("seal initial {}: {e}", config.holder_bin.display()))?;

        let mut sup = Supervisor {
            config,
            verifying_key,
            listener_fd,
            state_fd,
            signal_fd,
            vm_fds: HashMap::new(),
            active_binary: BinarySlot { memfd, sha256_hex },
            previous_binary: None,
            upgraded_at: None,
            tainted_digests: HashSet::new(),
            active_holder: None,
            shutting_down: false,
        };
        let res = sup.run_loop();
        // Unlink holder.sock only when PID 1 itself terminates.
        let _ = fs::remove_file(&sup.config.socket_path);
        res
    }

    impl Supervisor {
        fn run_loop(&mut self) -> Result<(), String> {
            let first = self
                .spawn_active_and_await_ready()
                .map_err(|e| format!("initial PID 2 startup failed: {e}"))?;
            self.active_holder = Some(first);

            while !self.shutting_down {
                let mut fds = [
                    libc::pollfd {
                        fd: self.signal_fd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: self
                            .active_holder
                            .as_ref()
                            .map_or(-1, |h| h.control_fd.as_raw_fd()),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let nfds: libc::nfds_t = if self.active_holder.is_some() { 2 } else { 1 };
                // SAFETY: `fds` is a valid stack array of length >= `nfds`.
                let rc = unsafe { libc::poll(fds.as_mut_ptr(), nfds, 100) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(format!("poll failed: {err}"));
                }
                if (fds[0].revents & libc::POLLIN) != 0
                    && ip_linux::drain_signalfd_shutdown(self.signal_fd.as_fd())
                        .map_err(|e| e.to_string())?
                {
                    self.shutting_down = true;
                }
                if nfds == 2
                    && (fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
                {
                    self.handle_control_event();
                }
                self.reap_and_supervise()?;
            }
            self.shutdown_active_holder();
            Ok(())
        }

        fn handle_control_event(&mut self) {
            let msg = match self.active_holder.as_ref() {
                Some(h) => ip_linux::recv_from_holder(h.control_fd.as_fd()),
                None => return,
            };
            match msg {
                Ok(Some((HolderToInit::StoreVmFds { vm_id, fds }, mut received))) => {
                    if fds.len() == received.len() {
                        self.vm_fds
                            .insert(vm_id, fds.into_iter().zip(received.drain(..)).collect());
                    }
                }
                Ok(Some((HolderToInit::RemoveVmFds { vm_id }, _))) => {
                    self.vm_fds.remove(&vm_id);
                }
                Ok(Some((
                    HolderToInit::BeginHotSwap {
                        binary_sha256,
                        signature_hex,
                    },
                    mut received,
                ))) => self.handle_hot_swap(binary_sha256, signature_hex, &mut received),
                Ok(Some((HolderToInit::Ready { .. }, _))) | Ok(None) | Err(_) => {}
            }
        }

        fn handle_hot_swap(
            &mut self,
            binary_sha256: String,
            signature_hex: String,
            received: &mut Vec<OwnedFd>,
        ) {
            let reply = |holder: &Option<RunningHolder>, msg: &InitToHolder| {
                if let Some(h) = holder.as_ref() {
                    // Best-effort control reply to active PID 2.
                    let _ = ip_linux::send_to_holder(h.control_fd.as_fd(), msg, &[]);
                }
            };
            if received.len() != 1 {
                reply(
                    &self.active_holder,
                    &InitToHolder::SwapRejected {
                        reason: format!("expected 1 sealed memfd, got {}", received.len()),
                    },
                );
                return;
            }
            let candidate_fd = received.remove(0);
            let sig = match hotswap::decode_hex_fixed::<64>(&signature_hex, "signature_hex") {
                Ok(s) => s,
                Err(e) => {
                    reply(
                        &self.active_holder,
                        &InitToHolder::SwapRejected {
                            reason: e.to_string(),
                        },
                    );
                    return;
                }
            };
            if let Err(e) = hs_linux::verify_sealed_memfd(
                candidate_fd.as_fd(),
                &binary_sha256,
                &sig,
                &self.verifying_key,
            ) {
                reply(
                    &self.active_holder,
                    &InitToHolder::SwapRejected {
                        reason: e.to_string(),
                    },
                );
                return;
            }

            let candidate = BinarySlot {
                memfd: candidate_fd,
                sha256_hex: binary_sha256.clone(),
            };
            let started = Instant::now();
            match self.spawn_slot_and_await_ready(candidate.memfd.as_fd(), &candidate.sha256_hex) {
                Ok(new_holder) => {
                    let cutover_ms =
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let new_pid = new_holder.pid;
                    let old_holder = self.active_holder.replace(new_holder);
                    self.previous_binary =
                        Some(std::mem::replace(&mut self.active_binary, candidate));
                    self.upgraded_at = Some(Instant::now());
                    reply(
                        &old_holder,
                        &InitToHolder::SwapCommitted {
                            new_pid,
                            binary_sha256,
                            cutover_ms,
                        },
                    );
                }
                Err(reason) => {
                    self.tainted_digests.insert(binary_sha256);
                    reply(
                        &self.active_holder,
                        &InitToHolder::SwapRolledBack { reason },
                    );
                }
            }
        }

        fn spawn_active_and_await_ready(&mut self) -> Result<RunningHolder, String> {
            let dup = ip_linux::dup_fd_cloexec(self.active_binary.memfd.as_fd())
                .map_err(|e| format!("dup active memfd: {e}"))?;
            let sha = self.active_binary.sha256_hex.clone();
            self.spawn_slot_and_await_ready(dup.as_fd(), &sha)
        }

        fn spawn_slot_and_await_ready(
            &mut self,
            binary_fd: BorrowedFd<'_>,
            sha256_hex: &str,
        ) -> Result<RunningHolder, String> {
            let (parent_ctrl, child_ctrl) = socketpair(
                AddressFamily::UNIX,
                SocketType::STREAM,
                SocketFlags::CLOEXEC,
                None,
            )
            .map_err(|e| format!("socketpair: {}", io::Error::from(e)))?;
            ip_linux::set_socket_timeouts(parent_ctrl.as_fd(), self.config.ready_timeout);

            let mut argv = vec![
                "cw-metal-holder".to_owned(),
                "--socket".to_owned(),
                self.config.socket_path.to_string_lossy().into_owned(),
            ];
            argv.extend(self.config.forwarded_args.iter().cloned());

            let mut env = vec![
                (
                    ENV_INHERITED_LISTENER_FD.to_owned(),
                    self.listener_fd.as_raw_fd().to_string(),
                ),
                (
                    ENV_INHERITED_STATE_FD.to_owned(),
                    self.state_fd.as_raw_fd().to_string(),
                ),
                (
                    ENV_INIT_CONTROL_FD.to_owned(),
                    child_ctrl.as_raw_fd().to_string(),
                ),
                (ENV_INIT_PID.to_owned(), std::process::id().to_string()),
                (ENV_BINARY_SHA256.to_owned(), sha256_hex.to_owned()),
            ];
            if let Some(pk) = &self.config.release_pubkey_file {
                env.push((
                    ENV_RELEASE_PUBKEY_FILE.to_owned(),
                    pk.to_string_lossy().into_owned(),
                ));
            }
            if let Some(cache) = &self.config.runtime_cache_dir {
                env.push((
                    ENV_RUNTIME_CACHE_DIR.to_owned(),
                    cache.to_string_lossy().into_owned(),
                ));
            }

            let inherit = [
                self.listener_fd.as_raw_fd(),
                self.state_fd.as_raw_fd(),
                child_ctrl.as_raw_fd(),
            ];
            let pid = ip_linux::spawn_via_execveat(binary_fd, &argv, &env, &inherit)
                .map_err(|e| format!("execveat: {e}"))?;
            drop(child_ctrl);

            if let Err(e) = self.replay_fdstore(&parent_ctrl) {
                ip_linux::kill_and_reap_pid(pid);
                return Err(format!("FDSTORE replay to pid {pid} failed: {e}"));
            }
            self.wait_for_ready(pid, parent_ctrl)
        }

        fn replay_fdstore(&self, control_fd: &OwnedFd) -> Result<(), String> {
            for (vm_id, entries) in &self.vm_fds {
                let fds: Vec<FdDescriptor> = entries.iter().map(|(d, _)| *d).collect();
                let borrowed: Vec<_> = entries.iter().map(|(_, fd)| fd.as_fd()).collect();
                ip_linux::send_to_holder(
                    control_fd.as_fd(),
                    &InitToHolder::RestoreVmFds {
                        vm_id: vm_id.clone(),
                        fds,
                    },
                    &borrowed,
                )
                .map_err(|e| e.to_string())?;
            }
            ip_linux::send_to_holder(control_fd.as_fd(), &InitToHolder::RestoreComplete, &[])
                .map_err(|e| e.to_string())
        }

        fn wait_for_ready(
            &mut self,
            pid: u32,
            control_fd: OwnedFd,
        ) -> Result<RunningHolder, String> {
            let deadline = Instant::now() + self.config.ready_timeout;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    ip_linux::kill_and_reap_pid(pid);
                    return Err(format!(
                        "PID 2 ({pid}) timed out waiting for READY after {}ms",
                        self.config.ready_timeout.as_millis()
                    ));
                }
                let timeout_ms = libc::c_int::try_from(remaining.as_millis().min(50)).unwrap_or(50);
                let mut fds = [
                    libc::pollfd {
                        fd: control_fd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: self.signal_fd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                // SAFETY: `fds` is a valid 2-element stack array.
                let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) };
                if rc < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    ip_linux::kill_and_reap_pid(pid);
                    return Err(format!(
                        "poll waiting for READY: {}",
                        io::Error::last_os_error()
                    ));
                }
                if (fds[1].revents & libc::POLLIN) != 0 {
                    // Best-effort signalfd drain while awaiting candidate READY.
                    if let Ok(true) = ip_linux::drain_signalfd_shutdown(self.signal_fd.as_fd()) {
                        self.shutting_down = true;
                    }
                }
                if let Some(st) = ip_linux::reap_matching_or_orphans(pid) {
                    return Err(format!(
                        "PID 2 ({pid}) exited before READY (status=0x{st:x})"
                    ));
                }
                if (fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                    match ip_linux::recv_from_holder(control_fd.as_fd()) {
                        Ok(Some((HolderToInit::Ready { .. }, _))) => {
                            return Ok(RunningHolder { pid, control_fd });
                        }
                        Ok(Some((HolderToInit::RemoveVmFds { vm_id }, _))) => {
                            self.vm_fds.remove(&vm_id);
                        }
                        Ok(Some(_)) => {}
                        Ok(None) => {
                            let st = ip_linux::reap_or_kill_pid(pid);
                            return Err(format!(
                                "PID 2 ({pid}) closed control channel before READY (status=0x{st:x})"
                            ));
                        }
                        Err(err) => {
                            let st = ip_linux::reap_or_kill_pid(pid);
                            return Err(format!(
                                "PID 2 ({pid}) control error before READY (status=0x{st:x}): {err}"
                            ));
                        }
                    }
                }
            }
        }

        fn reap_and_supervise(&mut self) -> Result<(), String> {
            let active_pid = self.active_holder.as_ref().map(|h| h.pid).unwrap_or(0);
            let active_exited = ip_linux::reap_matching_or_orphans(active_pid);
            let Some(status) = active_exited.filter(|_| active_pid > 0) else {
                return Ok(());
            };
            self.active_holder = None;
            if self.shutting_down {
                return Ok(());
            }
            let in_window = self
                .upgraded_at
                .is_some_and(|t| t.elapsed() <= self.config.rollback_window);
            if in_window && let Some(prev) = self.previous_binary.take() {
                eprintln!(
                    "cw-holder-init: upgraded PID 2 crashed (status=0x{status:x}) within rollback window; rolling back to {}",
                    prev.sha256_hex
                );
                self.tainted_digests
                    .insert(self.active_binary.sha256_hex.clone());
                self.active_binary = prev;
                self.upgraded_at = None;
            } else {
                eprintln!(
                    "cw-holder-init: PID 2 exited (status=0x{status:x}); respawning {}",
                    self.active_binary.sha256_hex
                );
                std::thread::sleep(CRASH_RESPAWN_BACKOFF);
            }
            let respawned = self
                .spawn_active_and_await_ready()
                .map_err(|e| format!("respawn PID 2 failed: {e}"))?;
            self.active_holder = Some(respawned);
            Ok(())
        }

        fn shutdown_active_holder(&mut self) {
            let Some(holder) = self.active_holder.take() else {
                return;
            };
            if let Ok(raw_pid) = libc::pid_t::try_from(holder.pid) {
                // SAFETY: forward SIGTERM to supervised PID 2 on Pod shutdown.
                unsafe {
                    libc::kill(raw_pid, libc::SIGTERM);
                }
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if ip_linux::reap_matching_or_orphans(holder.pid).is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            ip_linux::kill_and_reap_pid(holder.pid);
        }
    }

    fn setup_process() -> Result<(), String> {
        // SAFETY: ignoring SIGPIPE ensures peer disconnects surface as EPIPE.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }
        if let Err(err) = raise_nofile_rlimit(MIN_NOFILE_SOFT_LIMIT) {
            eprintln!("cw-holder-init: failed raising RLIMIT_NOFILE: {err}");
        }
        if std::process::id() != 1 {
            // SAFETY: reparent orphaned VM descendants when running outside PID 1.
            if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
                return Err(format!(
                    "PR_SET_CHILD_SUBREAPER: {}",
                    io::Error::last_os_error()
                ));
            }
        }
        Ok(())
    }

    fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<InitConfig, String> {
        let mut holder_bin = PathBuf::from(DEFAULT_HOLDER_BIN);
        let mut socket_path = PathBuf::from(DEFAULT_SOCKET_PATH);
        let mut release_pubkey_file = None;
        let mut runtime_cache_dir = None;
        let mut ready_timeout = Duration::from_millis(DEFAULT_READY_TIMEOUT_MS);
        let mut rollback_window = Duration::from_millis(DEFAULT_ROLLBACK_WINDOW_MS);
        let mut forwarded_args = Vec::new();
        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--holder-bin" => {
                    holder_bin = PathBuf::from(iter.next().ok_or("--holder-bin requires PATH")?)
                }
                "--socket" => {
                    socket_path = PathBuf::from(iter.next().ok_or("--socket requires PATH")?)
                }
                "--release-pubkey-file" => {
                    release_pubkey_file = Some(PathBuf::from(
                        iter.next().ok_or("--release-pubkey-file requires PATH")?,
                    ));
                }
                "--runtime-cache-dir" => {
                    runtime_cache_dir = Some(PathBuf::from(
                        iter.next().ok_or("--runtime-cache-dir requires PATH")?,
                    ));
                }
                "--ready-timeout-ms" => {
                    let ms: u64 = iter
                        .next()
                        .ok_or("--ready-timeout-ms requires MS")?
                        .parse()
                        .map_err(|e| format!("{e}"))?;
                    ready_timeout = Duration::from_millis(ms.max(10));
                }
                "--rollback-window-ms" => {
                    let ms: u64 = iter
                        .next()
                        .ok_or("--rollback-window-ms requires MS")?
                        .parse()
                        .map_err(|e| format!("{e}"))?;
                    rollback_window = Duration::from_millis(ms);
                }
                "--" => {
                    forwarded_args.extend(iter);
                    break;
                }
                "--help" | "-h" => {
                    println!(
                        "Usage: cw-holder-init [--holder-bin PATH] [--socket PATH] [--release-pubkey-file PATH] [--runtime-cache-dir PATH] [--ready-timeout-ms MS] [--rollback-window-ms MS] [-- <holder args>]"
                    );
                    std::process::exit(0);
                }
                other => forwarded_args.push(other.to_owned()),
            }
        }
        let runtime_cache_dir = runtime_cache_dir.or_else(|| {
            socket_path
                .parent()
                .map(|p| Path::new(p).join("runtime-cache"))
        });
        Ok(InitConfig {
            holder_bin,
            socket_path,
            release_pubkey_file,
            runtime_cache_dir,
            ready_timeout,
            rollback_window,
            forwarded_args,
        })
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    if let Err(err) = linux_init::run() {
        eprintln!("cw-holder-init: {err}");
        std::process::exit(1);
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("cw-holder-init is only supported on Linux");
        std::process::exit(1);
    }
}
