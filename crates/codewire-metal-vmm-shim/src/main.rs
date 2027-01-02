//! Standalone lean (<1 MB), zero-Tokio, single-threaded `epoll` per-VM VMM
//! netns launcher shim for `cw-metal-worker` (#8841, #8109).
//!
//! `cw-metal-worker` (or `cw-metal-holder`) spawns this small binary inside a
//! fresh empty per-VM network namespace (`unshare(CLONE_NEWNET)`) and per-VM
//! cgroup v2 slice before dropping privileges to the VM's unique `(uid, gid)`.
//! The shim installs the inherited `pod-runtime` seccomp syscall floor while
//! single-threaded, then runs a single-threaded `epoll` loop speaking the exact
//! `AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS` protocol expected by
//! `codewire_local_vmm::VmmNetnsLauncherClient` — spawning and reaping Cloud
//! Hypervisor via `pidfd_open` / `pidfd_send_signal` with zero extra threads
//! and zero Tokio runtime overhead.

#[cfg(target_os = "linux")]
mod linux_shim {
    use std::collections::HashMap;
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, OpenOptions};
    use std::io::{self, IoSliceMut, Read as _};
    use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStringExt as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use rustix::event::epoll::{self, CreateFlags, Event, EventData, EventFlags};
    use rustix::net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendFlags, recvmsg, send,
    };

    const MAX_SPAWN_REQUEST_BYTES: usize = 64 * 1024;
    const KILL_COMMAND_BYTE: u8 = b'K';
    const LAUNCHER_ARG_SENTINEL: &str = "__metal-vmm-launcher";

    const TOKEN_CONTROL: u64 = 1;
    const TOKEN_CHILD_SERVER_BASE: u64 = 1 << 20;
    const TOKEN_CHILD_PIDFD_BASE: u64 = 1 << 40;
    const EPOLL_BATCH_SIZE: usize = 16;

    #[derive(serde::Serialize, serde::Deserialize)]
    struct SpawnRequest {
        program: Vec<u8>,
        args: Vec<Vec<u8>>,
        working_dir: Vec<u8>,
        piped_stdio: bool,
        #[serde(default)]
        exec_fd: bool,
    }

    #[derive(serde::Serialize, serde::Deserialize)]
    enum SpawnReply {
        Ok {
            pid: u32,
        },
        Err {
            raw_os_error: Option<i32>,
            message: String,
        },
    }

    struct TrackedChild {
        child: std::process::Child,
        child_server: StdUnixStream,
        pidfd: OwnedFd,
    }

    enum ControlAction {
        Continue,
        Shutdown,
        Error(io::Error),
    }

    /// Cap glibc to a single heap arena before entering the event loop so
    /// per-VM shims never retain multi-arena virtual/dirty overhead at 500+
    /// VMs/node.
    #[cfg(target_env = "gnu")]
    fn configure_lean_allocator() {
        // SAFETY: `mallopt(M_ARENA_MAX, 1)` takes scalar integer parameters
        // and is safe at single-threaded process startup before allocations.
        let _ = unsafe { libc::mallopt(libc::M_ARENA_MAX, 1) };
    }

    #[cfg(not(target_env = "gnu"))]
    fn configure_lean_allocator() {}

    /// Return freed transient spawn-request buffers back to the kernel so idle
    /// per-VM shims keep minimal private dirty RSS across hundreds of VMs.
    #[cfg(target_env = "gnu")]
    fn trim_allocator_heap() {
        // SAFETY: `malloc_trim(0)` is safe to invoke on glibc Linux at any
        // point outside signal handlers and returns free top-of-heap pages.
        let _ = unsafe { libc::malloc_trim(0) };
    }

    #[cfg(not(target_env = "gnu"))]
    fn trim_allocator_heap() {}

    pub(crate) fn run() -> io::Result<()> {
        configure_lean_allocator();

        let mut args = std::env::args().skip(1);
        let first = args.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing VMM netns shim control fd argument",
            )
        })?;
        let raw_fd = if first == LAUNCHER_ARG_SENTINEL {
            args.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing VMM netns shim control fd argument",
                )
            })?
        } else {
            first
        };
        let control_fd: RawFd = raw_fd.trim().parse().map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid VMM netns shim control fd {raw_fd:?}: {err}"),
            )
        })?;

        // Lock `umask(0o077)`, `PR_SET_NO_NEW_PRIVS=1`, and the inherited
        // `pod-runtime` seccomp deny list while strictly single-threaded before
        // accepting any launch requests.
        codewire_confinement::linux::install_pod_runtime_syscall_floor()?;

        run_from_fd(control_fd)
    }

    pub(crate) fn run_from_fd(control_fd: RawFd) -> io::Result<()> {
        if control_fd < 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VMM netns shim control descriptor must be >= 3",
            ));
        }
        // SAFETY: `fcntl(F_SETFD, FD_CLOEXEC)` acts only on the scalar fd
        // inherited exclusively by this shim process.
        if unsafe { libc::fcntl(control_fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the parent duplicated the launcher end of the socketpair onto
        // `control_fd` exclusively for this process.
        let control = unsafe { OwnedFd::from_raw_fd(control_fd) };

        let epoll_fd = epoll::create(CreateFlags::CLOEXEC).map_err(io::Error::from)?;
        epoll::add(
            epoll_fd.as_fd(),
            control.as_fd(),
            EventData::new_u64(TOKEN_CONTROL),
            EventFlags::IN | EventFlags::RDHUP | EventFlags::HUP | EventFlags::ERR,
        )
        .map_err(io::Error::from)?;

        let mut children: HashMap<u64, TrackedChild> = HashMap::new();
        let mut next_child_id: u64 = 1;
        let mut events = [Event {
            flags: EventFlags::empty(),
            data: EventData::new_u64(0),
        }; EPOLL_BATCH_SIZE];

        let exit_result = loop {
            let ready = match epoll::wait(epoll_fd.as_fd(), &mut events, None) {
                Ok(n) => n,
                Err(err) => {
                    let io_err = io::Error::from(err);
                    if io_err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break Err(io_err);
                }
            };

            let mut control_ready = false;
            let mut server_ids = [0_u64; EPOLL_BATCH_SIZE];
            let mut server_count = 0_usize;

            // Process child pidfd exits first so an exited child's status is
            // reported before any concurrent peer-close HUP in the same batch.
            for event in &events[..ready] {
                let token = event.data.u64();
                if token >= TOKEN_CHILD_PIDFD_BASE {
                    reap_exited_child(
                        epoll_fd.as_fd(),
                        &mut children,
                        token - TOKEN_CHILD_PIDFD_BASE,
                    );
                } else if token >= TOKEN_CHILD_SERVER_BASE {
                    server_ids[server_count] = token - TOKEN_CHILD_SERVER_BASE;
                    server_count += 1;
                } else if token == TOKEN_CONTROL {
                    control_ready = true;
                }
            }

            for &child_id in &server_ids[..server_count] {
                handle_child_server_event(epoll_fd.as_fd(), &mut children, child_id);
            }

            if control_ready {
                match handle_control_event(
                    epoll_fd.as_fd(),
                    control.as_fd(),
                    &mut children,
                    &mut next_child_id,
                ) {
                    ControlAction::Continue => {}
                    ControlAction::Shutdown => break Ok(()),
                    ControlAction::Error(err) => break Err(err),
                }
            }
        };

        kill_and_reap_all(epoll_fd.as_fd(), &mut children);
        exit_result
    }

    fn handle_control_event(
        epoll_fd: BorrowedFd<'_>,
        control: BorrowedFd<'_>,
        children: &mut HashMap<u64, TrackedChild>,
        next_child_id: &mut u64,
    ) -> ControlAction {
        let mut recv_buf = vec![0_u8; MAX_SPAWN_REQUEST_BYTES + 1];
        let (bytes, mut fds, flags) = match recv_seqpacket_with_fds(control, &mut recv_buf) {
            Ok(result) => result,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return ControlAction::Continue;
            }
            Err(err) => return ControlAction::Error(err),
        };
        if bytes == 0 {
            return ControlAction::Shutdown;
        }
        if fds.is_empty() {
            return ControlAction::Continue;
        }
        let child_server = StdUnixStream::from(fds.remove(0));

        if flags.contains(ReturnFlags::TRUNC) || flags.contains(ReturnFlags::CTRUNC) {
            // Best-effort error reply; client may have closed already.
            let _ = write_spawn_reply(
                &child_server,
                &SpawnReply::Err {
                    raw_os_error: Some(libc::EMSGSIZE),
                    message: "truncated VMM launch request or ancillary descriptors".to_owned(),
                },
            );
            drop(recv_buf);
            trim_allocator_heap();
            return ControlAction::Continue;
        }

        let request: SpawnRequest = match serde_json::from_slice(&recv_buf[..bytes]) {
            Ok(req) => req,
            Err(err) => {
                // Best-effort error reply; client may have closed already.
                let _ = write_spawn_reply(
                    &child_server,
                    &SpawnReply::Err {
                        raw_os_error: Some(libc::EINVAL),
                        message: format!("invalid VMM launch request: {err}"),
                    },
                );
                drop(recv_buf);
                trim_allocator_heap();
                return ControlAction::Continue;
            }
        };
        drop(recv_buf);

        let stdio_fds = if request.piped_stdio {
            if fds.len() < 2 {
                // Best-effort error reply; client may have closed already.
                let _ = write_spawn_reply(
                    &child_server,
                    &SpawnReply::Err {
                        raw_os_error: Some(libc::EINVAL),
                        message: "piped VMM launch request missing stdout/stderr descriptors"
                            .to_owned(),
                    },
                );
                trim_allocator_heap();
                return ControlAction::Continue;
            }
            let stdout_w = fds.remove(0);
            let stderr_w = fds.remove(0);
            Some((stdout_w, stderr_w))
        } else {
            None
        };
        let program_fd = if request.exec_fd {
            if fds.is_empty() {
                // Best-effort error reply; client may have closed already.
                let _ = write_spawn_reply(
                    &child_server,
                    &SpawnReply::Err {
                        raw_os_error: Some(libc::EINVAL),
                        message: "exec_fd VMM launch request missing executable descriptor"
                            .to_owned(),
                    },
                );
                trim_allocator_heap();
                return ControlAction::Continue;
            }
            Some(fds.remove(0))
        } else {
            None
        };
        drop(fds);

        register_spawned_child(
            epoll_fd,
            children,
            next_child_id,
            &request,
            stdio_fds,
            program_fd,
            child_server,
        );
        trim_allocator_heap();
        ControlAction::Continue
    }

    fn register_spawned_child(
        epoll_fd: BorrowedFd<'_>,
        children: &mut HashMap<u64, TrackedChild>,
        next_child_id: &mut u64,
        request: &SpawnRequest,
        stdio_fds: Option<(OwnedFd, OwnedFd)>,
        program_fd: Option<OwnedFd>,
        child_server: StdUnixStream,
    ) {
        let mut child = match spawn_vmm_in_current_netns(request, stdio_fds, program_fd) {
            Ok(child) => child,
            Err(err) => {
                // Best-effort error reply; client may have closed already.
                let _ = write_spawn_reply(
                    &child_server,
                    &SpawnReply::Err {
                        raw_os_error: err.raw_os_error(),
                        message: err.to_string(),
                    },
                );
                return;
            }
        };

        let pid = child.id();
        let pidfd = match open_pidfd(pid) {
            Ok(fd) => fd,
            Err(err) => {
                // Direct child has not been reaped yet; kill and reap immediately.
                let _ = child.kill();
                let _ = child.wait();
                // Best-effort error reply; client may have closed already.
                let _ = write_spawn_reply(
                    &child_server,
                    &SpawnReply::Err {
                        raw_os_error: err.raw_os_error(),
                        message: format!("pidfd_open failed for child {pid}: {err}"),
                    },
                );
                return;
            }
        };

        if write_spawn_reply(&child_server, &SpawnReply::Ok { pid }).is_err() {
            kill_and_reap_child(&mut child, &pidfd);
            return;
        }
        if child_server.set_nonblocking(true).is_err() {
            kill_and_reap_child(&mut child, &pidfd);
            return;
        }

        let child_id = *next_child_id;
        *next_child_id = next_child_id.saturating_add(1);

        if epoll::add(
            epoll_fd,
            child_server.as_fd(),
            EventData::new_u64(TOKEN_CHILD_SERVER_BASE + child_id),
            EventFlags::IN | EventFlags::RDHUP | EventFlags::HUP | EventFlags::ERR,
        )
        .is_err()
        {
            kill_and_reap_child(&mut child, &pidfd);
            return;
        }

        if epoll::add(
            epoll_fd,
            pidfd.as_fd(),
            EventData::new_u64(TOKEN_CHILD_PIDFD_BASE + child_id),
            EventFlags::IN | EventFlags::HUP | EventFlags::ERR,
        )
        .is_err()
        {
            // Best-effort cleanup of the just-registered child_server fd.
            let _ = epoll::delete(epoll_fd, child_server.as_fd());
            kill_and_reap_child(&mut child, &pidfd);
            return;
        }

        children.insert(
            child_id,
            TrackedChild {
                child,
                child_server,
                pidfd,
            },
        );
    }

    fn reap_exited_child(
        epoll_fd: BorrowedFd<'_>,
        children: &mut HashMap<u64, TrackedChild>,
        child_id: u64,
    ) {
        let Some(mut tracked) = children.remove(&child_id) else {
            return;
        };
        // Best-effort epoll cleanup before closing the descriptors.
        let _ = epoll::delete(epoll_fd, tracked.pidfd.as_fd());
        let _ = epoll::delete(epoll_fd, tracked.child_server.as_fd());
        if let Ok(status) = tracked.child.wait() {
            let bytes = status.into_raw().to_le_bytes();
            // Best-effort non-blocking exit status delivery; supervisor may have closed.
            let _ = send(
                tracked.child_server.as_fd(),
                &bytes,
                SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
            );
        }
        drop(tracked);
        trim_allocator_heap();
    }

    fn handle_child_server_event(
        epoll_fd: BorrowedFd<'_>,
        children: &mut HashMap<u64, TrackedChild>,
        child_id: u64,
    ) {
        let mut peer_closed = false;
        if let Some(tracked) = children.get_mut(&child_id) {
            let mut cmd_buf = [0_u8; 16];
            loop {
                match tracked.child_server.read(&mut cmd_buf) {
                    Ok(0) => {
                        peer_closed = true;
                        break;
                    }
                    Ok(n) => {
                        if cmd_buf[..n].contains(&KILL_COMMAND_BYTE) {
                            send_sigkill(&tracked.pidfd);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        peer_closed = true;
                        break;
                    }
                }
            }
        }
        if peer_closed && let Some(mut tracked) = children.remove(&child_id) {
            // Best-effort epoll cleanup before terminating and reaping child.
            let _ = epoll::delete(epoll_fd, tracked.pidfd.as_fd());
            let _ = epoll::delete(epoll_fd, tracked.child_server.as_fd());
            kill_and_reap_child(&mut tracked.child, &tracked.pidfd);
            drop(tracked);
            trim_allocator_heap();
        }
    }

    fn kill_and_reap_all(epoll_fd: BorrowedFd<'_>, children: &mut HashMap<u64, TrackedChild>) {
        for (_, mut tracked) in children.drain() {
            // Best-effort epoll cleanup while shutting down the shim.
            let _ = epoll::delete(epoll_fd, tracked.pidfd.as_fd());
            let _ = epoll::delete(epoll_fd, tracked.child_server.as_fd());
            kill_and_reap_child(&mut tracked.child, &tracked.pidfd);
        }
    }

    /// Mirrors `codewire_local_vmm::host::path::PrivateRoot::open` without
    /// pulling Tokio or `codewire-local-vmm` into the <1 MB shim.
    pub(crate) fn validate_private_working_dir(path: &Path) -> io::Result<()> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("working directory is not absolute: {}", path.display()),
            ));
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let metadata = directory.metadata()?;
        validate_private_dir_metadata(path, &metadata)?;
        let canonical = fs::canonicalize(path)?;
        if canonical != path {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("working directory is not canonical: {}", path.display()),
            ));
        }
        let named_metadata = fs::symlink_metadata(path)?;
        validate_private_dir_metadata(path, &named_metadata)?;
        if metadata.dev() != named_metadata.dev() || metadata.ino() != named_metadata.ino() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("working directory identity changed: {}", path.display()),
            ));
        }
        Ok(())
    }

    fn validate_private_dir_metadata(path: &Path, metadata: &fs::Metadata) -> io::Result<()> {
        if !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("working directory is not a directory: {}", path.display()),
            ));
        }
        // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
        let euid = unsafe { libc::geteuid() };
        if metadata.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("working directory owner mismatch: {}", path.display()),
            ));
        }
        let mode = metadata.mode() & 0o7777;
        if (mode & 0o077) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "working directory has unsafe mode {mode:o}: {}",
                    path.display()
                ),
            ));
        }
        Ok(())
    }

    fn spawn_vmm_in_current_netns(
        request: &SpawnRequest,
        stdio_fds: Option<(OwnedFd, OwnedFd)>,
        program_fd: Option<OwnedFd>,
    ) -> io::Result<std::process::Child> {
        let working_dir = PathBuf::from(OsString::from_vec(request.working_dir.clone()));
        validate_private_working_dir(&working_dir)?;

        let program = OsString::from_vec(request.program.clone());
        let args: Vec<OsString> = request
            .args
            .iter()
            .map(|raw| OsString::from_vec(raw.clone()))
            .collect();

        // SAFETY: `getpid` has no preconditions and cannot fail on Linux.
        let expected_parent_pid = unsafe { libc::getpid() };

        let exec_target = if let Some(ref exec_fd) = program_fd {
            let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: `st` is valid writable memory and `exec_fd` is an open owned descriptor.
            if unsafe { libc::fstat(exec_fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fstat` succeeded and initialized `st`.
            let st = unsafe { st.assume_init() };
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || (st.st_mode & 0o111) == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing non-regular or non-executable program_fd",
                ));
            }
            OsString::from(format!("/proc/self/fd/{}", exec_fd.as_raw_fd()))
        } else {
            program.clone()
        };

        let mut command = Command::new(OsStr::new(&exec_target));
        if program_fd.is_some() {
            command.arg0(&program);
        }
        command
            .args(&args)
            .env_clear()
            .current_dir(&working_dir)
            .stdin(Stdio::null());
        match stdio_fds {
            Some((stdout_w, stderr_w)) => {
                command
                    .stdout(Stdio::from(stdout_w))
                    .stderr(Stdio::from(stderr_w));
            }
            None => {
                command.stdout(Stdio::null()).stderr(Stdio::null());
            }
        }

        // SAFETY: `prctl`, `getppid`, `close_range`, and `umask` are direct
        // async-signal-safe libc operations with no Rust-managed state in the
        // fork-to-exec interval. The shim is already inside the isolated empty
        // network namespace, so no `unshare` call is needed.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != expected_parent_pid {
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
        let child = command.spawn();
        // Keep `program_fd` open until `spawn()` finishes execing `/proc/self/fd/<fd>`.
        drop(program_fd);
        child
    }

    fn open_pidfd(pid: u32) -> io::Result<OwnedFd> {
        let raw_pid = libc::c_int::try_from(pid)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "child pid overflow"))?;
        // SAFETY: `pidfd_open` takes a scalar PID and flags=0, returning a
        // fresh `O_CLOEXEC` descriptor pinning our unreaped direct child.
        let raw_pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, raw_pid, 0_u32) };
        let fd = RawFd::try_from(raw_pidfd)
            .ok()
            .filter(|&v| v >= 0)
            .ok_or_else(io::Error::last_os_error)?;
        // SAFETY: `fd` is a valid newly opened descriptor owned exclusively here.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn send_sigkill(pidfd: &OwnedFd) {
        // SAFETY: `pidfd` pins our unreaped direct child; `siginfo` is null and
        // `flags` is 0 per `pidfd_send_signal(2)`. Never fall back to raw
        // `libc::kill(pid, SIGKILL)` on `ESRCH` to preserve anti-PID-reuse.
        let _ = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            )
        };
    }

    fn kill_and_reap_child(child: &mut std::process::Child, pidfd: &OwnedFd) {
        send_sigkill(pidfd);
        // Best-effort reap after SIGKILL.
        let _ = child.wait();
    }

    fn recv_seqpacket_with_fds(
        socket: BorrowedFd<'_>,
        buf: &mut [u8],
    ) -> io::Result<(usize, Vec<OwnedFd>, ReturnFlags)> {
        let mut iov = [IoSliceMut::new(buf)];
        let mut cmsg_space =
            [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut ancillary = RecvAncillaryBuffer::new(&mut cmsg_space);
        let result = recvmsg(
            socket,
            &mut iov,
            &mut ancillary,
            RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT,
        )
        .map_err(io::Error::from)?;
        let mut received_fds = Vec::new();
        for msg in ancillary.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = msg {
                received_fds.extend(fds);
            }
        }
        Ok((result.bytes, received_fds, result.flags))
    }

    fn send_all_nosignal(fd: BorrowedFd<'_>, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            match send(fd, buf, SendFlags::NOSIGNAL) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short write sending spawn reply",
                    ));
                }
                Ok(n) => buf = &buf[n..],
                Err(err) => {
                    let io_err = io::Error::from(err);
                    if io_err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(io_err);
                }
            }
        }
        Ok(())
    }

    fn write_spawn_reply(stream: &StdUnixStream, reply: &SpawnReply) -> io::Result<()> {
        let body = serde_json::to_vec(reply)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let len = u32::try_from(body.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "spawn reply too large"))?;
        send_all_nosignal(stream.as_fd(), &len.to_be_bytes())?;
        send_all_nosignal(stream.as_fd(), &body)
    }

    #[cfg(test)]
    mod tests;
}

fn main() {
    #[cfg(target_os = "linux")]
    {
        use std::io::Write as _;

        match linux_shim::run() {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                eprintln!("cw-metal-vmm-shim failed: {err}");
                // Best-effort stderr flush before exiting.
                let _ = std::io::stderr().flush();
                std::process::exit(1);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("cw-metal-vmm-shim is only supported on Linux");
        std::process::exit(1);
    }
}
