//! Standalone lean (<1 MB), zero-Tokio per-VM VMM netns launcher shim for
//! `cw-metal-worker` (#8841, #8109).
//!
//! `cw-metal-worker` spawns this small binary inside a fresh empty per-VM
//! network namespace (`unshare(CLONE_NEWNET)`) and per-VM cgroup v2 slice
//! before dropping privileges to the VM's unique `(uid, gid)`. The shim speaks
//! the exact `AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS` protocol expected by
//! `codewire_local_vmm::VmmNetnsLauncherClient`, spawning Cloud Hypervisor
//! inside the isolated netns without re-execing the ~100 MB `cw-metal-worker`
//! binary or initializing Tokio.

#[cfg(target_os = "linux")]
mod linux_shim {
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, OpenOptions};
    use std::io::{self, IoSliceMut, Read as _, Write as _};
    use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStringExt as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Arc;

    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, recvmsg};

    const MAX_SPAWN_REQUEST_BYTES: usize = 64 * 1024;
    const KILL_COMMAND_BYTE: u8 = b'K';
    const LAUNCHER_ARG_SENTINEL: &str = "__metal-vmm-launcher";

    #[derive(serde::Serialize, serde::Deserialize)]
    struct SpawnRequest {
        program: Vec<u8>,
        args: Vec<Vec<u8>>,
        working_dir: Vec<u8>,
        piped_stdio: bool,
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

    pub(crate) fn run() -> io::Result<()> {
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

        let (shutdown_read, shutdown_write) = os_pipe_cloexec()?;
        let shutdown_read = Arc::new(shutdown_read);
        let mut monitors: Vec<std::thread::JoinHandle<()>> = Vec::new();
        let mut recv_buf = vec![0_u8; MAX_SPAWN_REQUEST_BYTES + 1];

        loop {
            monitors.retain(|handle| !handle.is_finished());

            let (bytes, mut fds, flags) =
                match recv_seqpacket_with_fds(control.as_fd(), &mut recv_buf) {
                    Ok(result) => result,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        drop(shutdown_write);
                        for handle in monitors {
                            // Best-effort join while exiting on control error.
                            let _ = handle.join();
                        }
                        return Err(err);
                    }
                };
            if bytes == 0 {
                break;
            }

            if fds.is_empty() {
                continue;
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
                continue;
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
                    continue;
                }
            };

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
                    continue;
                }
                let stdout_w = fds.remove(0);
                let stderr_w = fds.remove(0);
                Some((stdout_w, stderr_w))
            } else {
                None
            };
            drop(fds);

            match spawn_vmm_in_current_netns(&request, stdio_fds) {
                Ok(child) => {
                    let pid = child.id();
                    if write_spawn_reply(&child_server, &SpawnReply::Ok { pid }).is_err() {
                        let mut child = child;
                        // Kill and reap immediately if reply delivery failed.
                        let _ = child.kill();
                        let _ = child.wait();
                        continue;
                    }
                    let shutdown_fd = Arc::clone(&shutdown_read);
                    if let Ok(handle) = std::thread::Builder::new()
                        .name("cw-vmm-monitor".to_owned())
                        .spawn(move || monitor_spawned_child(child, child_server, shutdown_fd))
                    {
                        monitors.push(handle);
                    } else if let Ok(raw_pid) = libc::pid_t::try_from(pid) {
                        // SAFETY: `raw_pid` is our unreaped direct child process.
                        unsafe {
                            libc::kill(raw_pid, libc::SIGKILL);
                            let mut status = 0;
                            libc::waitpid(raw_pid, &mut status, 0);
                        }
                    }
                }
                Err(err) => {
                    // Best-effort error reply; client may have closed already.
                    let _ = write_spawn_reply(
                        &child_server,
                        &SpawnReply::Err {
                            raw_os_error: err.raw_os_error(),
                            message: err.to_string(),
                        },
                    );
                }
            }
        }

        drop(shutdown_write);
        for handle in monitors {
            // Wait for every monitor thread to kill and reap its child before exit.
            let _ = handle.join();
        }
        Ok(())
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

        let mut command = Command::new(OsStr::new(&program));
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
        command.spawn()
    }

    fn monitor_spawned_child(
        mut child: std::process::Child,
        mut child_server: StdUnixStream,
        shutdown_read: Arc<OwnedFd>,
    ) {
        let pid = child.id();
        let pidfd = libc::c_int::try_from(pid).ok().and_then(|raw_pid| {
            // SAFETY: `pidfd_open` takes a scalar PID and flag 0, returning a
            // fresh `O_CLOEXEC` file descriptor pinning this unreaped direct child.
            let raw_pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, raw_pid, 0_u32) };
            RawFd::try_from(raw_pidfd)
                .ok()
                .filter(|&fd| fd >= 0)
                // SAFETY: `fd` is a valid newly opened descriptor.
                .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
        });

        let Some(pidfd) = pidfd else {
            if let Ok(status) = child.wait() {
                // Best-effort exit code delivery; supervisor may have closed.
                let _ = child_server.write_all(&status.into_raw().to_le_bytes());
            }
            return;
        };

        let mut poll_fds = [
            libc::pollfd {
                fd: child_server.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: shutdown_read.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        loop {
            for entry in &mut poll_fds {
                entry.revents = 0;
            }
            // SAFETY: `poll_fds` is a valid stack array of 3 `pollfd` entries.
            let ready = unsafe { libc::poll(poll_fds.as_mut_ptr(), 3, -1) };
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                kill_and_reap_child(&mut child, pidfd.as_raw_fd());
                return;
            }

            if (poll_fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                if let Ok(status) = child.wait() {
                    // Best-effort exit code delivery; supervisor may have closed.
                    let _ = child_server.write_all(&status.into_raw().to_le_bytes());
                }
                return;
            }

            if (poll_fds[2].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                kill_and_reap_child(&mut child, pidfd.as_raw_fd());
                return;
            }

            if (poll_fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                let mut cmd_buf = [0_u8; 16];
                match child_server.read(&mut cmd_buf) {
                    Ok(0) | Err(_) => {
                        kill_and_reap_child(&mut child, pidfd.as_raw_fd());
                        return;
                    }
                    Ok(n) => {
                        if cmd_buf[..n].contains(&KILL_COMMAND_BYTE) {
                            send_sigkill(&mut child, pidfd.as_raw_fd());
                        }
                    }
                }
            }
        }
    }

    fn send_sigkill(child: &mut std::process::Child, pidfd: RawFd) {
        // SAFETY: `pidfd` pins our unreaped direct child; `siginfo` is null and
        // `flags` is 0 per `pidfd_send_signal(2)`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd,
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            )
        };
        if rc != 0 {
            // Fallback to std Child::kill if pidfd_send_signal fails.
            let _ = child.kill();
        }
    }

    fn kill_and_reap_child(child: &mut std::process::Child, pidfd: RawFd) {
        send_sigkill(child, pidfd);
        // Best-effort reap after SIGKILL.
        let _ = child.wait();
    }

    fn os_pipe_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [-1_i32; 2];
        // SAFETY: `fds` is a valid writable 2-element array for `pipe2`.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `pipe2` returned 0, so both entries are fresh owned FDs.
        unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
    }

    fn recv_seqpacket_with_fds(
        socket: BorrowedFd<'_>,
        buf: &mut [u8],
    ) -> io::Result<(usize, Vec<OwnedFd>, ReturnFlags)> {
        let mut iov = [IoSliceMut::new(buf)];
        let mut cmsg_space =
            [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut ancillary = RecvAncillaryBuffer::new(&mut cmsg_space);
        let result = recvmsg(socket, &mut iov, &mut ancillary, RecvFlags::CMSG_CLOEXEC)
            .map_err(io::Error::from)?;
        let mut received_fds = Vec::new();
        for msg in ancillary.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = msg {
                received_fds.extend(fds);
            }
        }
        Ok((result.bytes, received_fds, result.flags))
    }

    fn write_spawn_reply(mut stream: &StdUnixStream, reply: &SpawnReply) -> io::Result<()> {
        let body = serde_json::to_vec(reply)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let len = u32::try_from(body.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "spawn reply too large"))?;
        stream.write_all(&len.to_be_bytes())?;
        stream.write_all(&body)?;
        stream.flush()
    }

    #[cfg(test)]
    mod tests {
        use std::io::IoSlice;
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::PermissionsExt as _;

        use rustix::net::{
            AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags,
            SocketType, sendmsg, socketpair,
        };

        use super::*;

        #[test]
        fn validate_private_working_dir_enforces_mode_and_no_symlinks() {
            let dir = tempfile::tempdir().expect("tempdir");
            let private = dir.path().join("private");
            fs::create_dir(&private).expect("mkdir");
            fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).expect("chmod 700");
            validate_private_working_dir(&private).expect("0700 owned dir must be admitted");

            // Relative path is refused.
            assert!(validate_private_working_dir(Path::new("relative/dir")).is_err());

            // Group/world-accessible mode is refused.
            fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).expect("chmod 755");
            assert!(validate_private_working_dir(&private).is_err());
            fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).expect("chmod 700");

            // Symlink is refused.
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&private, &link).expect("symlink");
            assert!(validate_private_working_dir(&link).is_err());
        }

        #[test]
        fn shim_spawns_and_reaps_child_over_seqpacket_control_channel() {
            let dir = tempfile::tempdir().expect("tempdir");
            let workdir = dir.path().join("vm");
            fs::create_dir(&workdir).expect("mkdir");
            fs::set_permissions(&workdir, fs::Permissions::from_mode(0o700)).expect("chmod");

            let (client_fd, server_fd) = socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socketpair");

            let raw_server_fd = std::os::fd::IntoRawFd::into_raw_fd(server_fd);
            let server_thread = std::thread::spawn(move || run_from_fd(raw_server_fd));

            let (mut child_client, child_server) = StdUnixStream::pair().expect("child pair");
            let req = SpawnRequest {
                program: b"/bin/sh".to_vec(),
                args: vec![b"-c".to_vec(), b"exit 0".to_vec()],
                working_dir: workdir.as_os_str().as_bytes().to_vec(),
                piped_stdio: false,
            };
            let payload = serde_json::to_vec(&req).expect("encode req");
            let iov = [IoSlice::new(&payload)];
            let mut cmsg_space =
                [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut ancillary = SendAncillaryBuffer::new(&mut cmsg_space);
            let fds = [child_server.as_fd()];
            assert!(ancillary.push(SendAncillaryMessage::ScmRights(&fds)));
            sendmsg(client_fd.as_fd(), &iov, &mut ancillary, SendFlags::NOSIGNAL)
                .expect("send spawn request");
            drop(child_server);

            let mut len_buf = [0_u8; 4];
            child_client.read_exact(&mut len_buf).expect("read len");
            let len = usize::try_from(u32::from_be_bytes(len_buf)).expect("len");
            let mut body = vec![0_u8; len];
            child_client.read_exact(&mut body).expect("read body");
            let reply: SpawnReply = serde_json::from_slice(&body).expect("decode reply");
            assert!(matches!(reply, SpawnReply::Ok { pid } if pid > 0));

            let mut exit_buf = [0_u8; 4];
            child_client
                .read_exact(&mut exit_buf)
                .expect("read exit status");
            assert_eq!(i32::from_le_bytes(exit_buf), 0);

            drop(child_client);
            drop(client_fd);
            server_thread
                .join()
                .expect("join shim thread")
                .expect("shim clean exit");
        }
    }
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
