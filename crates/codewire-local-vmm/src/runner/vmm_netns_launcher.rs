//! Pre-isolated VMM network namespace launcher and [`VmmChild`] handle
//! (#8109, #8574).
//!
//! On hardened Linux hosts such as Talos (`pod_t` SELinux enforcing),
//! unprivileged user-namespace creation (`unshare(CLONE_NEWUSER)`) is denied
//! with `EACCES` even when the Pod container itself holds `CAP_SYS_ADMIN` and
//! can run `unshare(CLONE_NEWNET)` directly. Because `__metal-hosted-supervisor`
//! drops all capabilities before executing and must remain in the Pod network
//! namespace so `__native-network-worker` can dial allowlisted platform peers,
//! `cw-metal-worker` spawns a companion unprivileged launcher process that
//! enters its fresh empty network namespace (`unshare(CLONE_NEWNET)`) *before*
//! dropping privileges to the VM's unique `(uid, gid)`.
//!
//! The supervisor then delegates Cloud Hypervisor spawns to that pre-isolated
//! launcher over an inherited `AF_UNIX` `SOCK_SEQPACKET` channel. Every
//! spawned Cloud Hypervisor process inherits the empty network namespace
//! without calling `unshare`, shares the supervisor's `(uid, gid)` and user
//! namespace so `LiveProcess::capture_child` succeeds, and is reaped and
//! `SIGKILL`ed automatically if either the supervisor or the launcher exits.

use std::io;
use std::process::ExitStatus;

/// Common child-process lifecycle operations shared by direct
/// `tokio::process::Child` handles and delegated [`VmmChild`] handles.
pub(crate) trait ChildProcess {
    fn try_wait_status(&mut self) -> io::Result<Option<ExitStatus>>;
    async fn wait_status(&mut self) -> io::Result<ExitStatus>;
    fn start_kill_process(&mut self) -> io::Result<()>;
}

impl ChildProcess for tokio::process::Child {
    fn try_wait_status(&mut self) -> io::Result<Option<ExitStatus>> {
        self.try_wait()
    }

    async fn wait_status(&mut self) -> io::Result<ExitStatus> {
        self.wait().await
    }

    fn start_kill_process(&mut self) -> io::Result<()> {
        self.start_kill()
    }
}

impl ChildProcess for VmmChild {
    fn try_wait_status(&mut self) -> io::Result<Option<ExitStatus>> {
        self.try_wait()
    }

    async fn wait_status(&mut self) -> io::Result<ExitStatus> {
        self.wait().await
    }

    fn start_kill_process(&mut self) -> io::Result<()> {
        self.start_kill()
    }
}

/// Handle to a spawned VMM process — either a direct `tokio::process::Child`
/// or a child spawned through a pre-isolated Linux netns launcher.
#[derive(Debug)]
pub(crate) enum VmmChild {
    Local(tokio::process::Child),
    #[cfg(target_os = "linux")]
    Delegated(DelegatedVmmChild),
}

impl VmmChild {
    pub(crate) fn local(child: tokio::process::Child) -> Self {
        Self::Local(child)
    }

    pub(crate) fn id(&self) -> Option<u32> {
        match self {
            Self::Local(child) => child.id(),
            #[cfg(target_os = "linux")]
            Self::Delegated(child) => child.id(),
        }
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match self {
            Self::Local(child) => child.try_wait(),
            #[cfg(target_os = "linux")]
            Self::Delegated(child) => child.try_wait(),
        }
    }

    pub(crate) async fn wait(&mut self) -> io::Result<ExitStatus> {
        match self {
            Self::Local(child) => child.wait().await,
            #[cfg(target_os = "linux")]
            Self::Delegated(child) => child.wait().await,
        }
    }

    pub(crate) fn start_kill(&mut self) -> io::Result<()> {
        match self {
            Self::Local(child) => child.start_kill(),
            #[cfg(target_os = "linux")]
            Self::Delegated(child) => child.start_kill(),
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn take_stdout(&mut self) -> Option<tokio::process::ChildStdout> {
        match self {
            Self::Local(child) => child.stdout.take(),
            Self::Delegated(child) => child.take_stdout(),
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn take_stderr(&mut self) -> Option<tokio::process::ChildStderr> {
        match self {
            Self::Local(child) => child.stderr.take(),
            Self::Delegated(child) => child.take_stderr(),
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_launcher {
    use std::ffi::{OsStr, OsString};
    use std::io::{self, IoSlice, IoSliceMut, Read as _, Write as _};
    use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
    use std::path::{Path, PathBuf};
    use std::process::{ExitStatus, Stdio};
    use std::sync::{Arc, Mutex, OnceLock, PoisonError};
    use std::time::Duration;

    use rustix::net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType, recvmsg,
        sendmsg, socketpair,
    };
    use tokio::io::AsyncReadExt as _;

    use super::VmmChild;
    use crate::cloud_hypervisor::CommandSpec;
    use crate::host::path::PrivateRoot;
    use crate::runner::{CloudHypervisorRunner, RunnerError};

    /// Fixed descriptor number inherited by both the pre-isolated VMM netns
    /// launcher and its paired `__metal-hosted-supervisor` child.
    pub const VMM_NETNS_LAUNCHER_CONTROL_FD: RawFd = 3;

    /// Environment variable passed to `__metal-hosted-supervisor` naming the
    /// inherited `SOCK_SEQPACKET` descriptor connected to its pre-isolated VMM
    /// netns launcher.
    pub const VMM_NETNS_LAUNCHER_FD_ENV: &str = "CW_METAL_VMM_LAUNCHER_FD";

    /// Maximum serialized `SpawnRequest` payload accepted by the launcher.
    const MAX_SPAWN_REQUEST_BYTES: usize = 64 * 1024;
    /// Maximum serialized `SpawnReply` payload accepted by the client.
    const MAX_SPAWN_REPLY_BYTES: usize = 16 * 1024;
    /// Upper bound on how long the client waits for the launcher's synchronous
    /// fork+exec acknowledgement.
    const SPAWN_REPLY_TIMEOUT: Duration = Duration::from_secs(30);
    /// Single-byte kill command sent from `DelegatedVmmChild::start_kill` to
    /// the launcher monitor thread.
    const KILL_COMMAND_BYTE: u8 = b'K';

    static PROCESS_LAUNCHER: OnceLock<Arc<VmmNetnsLauncherClient>> = OnceLock::new();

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

    /// Create the connected `(supervisor_end, launcher_end)` `SOCK_SEQPACKET`
    /// pair used to delegate Cloud Hypervisor launches into a pre-isolated
    /// network namespace.
    pub fn create_vmm_netns_launcher_socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
        socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(io::Error::from)
    }

    /// Claim an inherited VMM netns launcher descriptor from
    /// [`VMM_NETNS_LAUNCHER_FD_ENV`], immediately mark it `FD_CLOEXEC` so no
    /// sibling helper (`__native-network-worker`, `__egress-broker`) can
    /// inherit it, and register it for [`process_vmm_netns_launcher`].
    pub fn install_inherited_vmm_netns_launcher() -> io::Result<bool> {
        let Some(raw) = std::env::var_os(VMM_NETNS_LAUNCHER_FD_ENV) else {
            return Ok(false);
        };
        let fd: RawFd = raw
            .to_str()
            .and_then(|value| value.trim().parse::<RawFd>().ok())
            .filter(|&fd| fd >= 3)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid {VMM_NETNS_LAUNCHER_FD_ENV} descriptor"),
                )
            })?;
        // SAFETY: `fcntl(F_SETFD, FD_CLOEXEC)` operates only on the scalar fd
        // number inherited from our parent `cw-metal-worker`.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `cw-metal-worker` duplicated the client end of the launcher
        // socketpair onto `fd` exclusively for this supervisor process, and we
        // claim it exactly once at process startup.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let client = Arc::new(VmmNetnsLauncherClient::from_owned_fd(owned));
        let _ = PROCESS_LAUNCHER.set(client);
        Ok(true)
    }

    /// Return the process-wide pre-isolated VMM netns launcher registered at
    /// supervisor startup, if any.
    pub fn process_vmm_netns_launcher() -> Option<Arc<VmmNetnsLauncherClient>> {
        PROCESS_LAUNCHER.get().cloned()
    }

    impl CloudHypervisorRunner {
        /// Delegate Cloud Hypervisor process spawning to a pre-isolated VMM
        /// netns launcher rather than calling `unshare` in `pre_exec`.
        pub fn with_vmm_netns_launcher(
            mut self,
            launcher: Option<Arc<VmmNetnsLauncherClient>>,
        ) -> Self {
            self.vmm_netns_launcher = launcher;
            self
        }
    }

    /// Client handle held by `CloudHypervisorRunner` to spawn Cloud Hypervisor
    /// inside a companion launcher process that is already confined to an
    /// isolated empty Linux network namespace.
    #[derive(Debug)]
    pub struct VmmNetnsLauncherClient {
        control: Mutex<OwnedFd>,
    }

    impl VmmNetnsLauncherClient {
        pub fn from_owned_fd(control: OwnedFd) -> Self {
            Self {
                control: Mutex::new(control),
            }
        }

        pub(crate) fn spawn(
            &self,
            command: &CommandSpec,
            working_directory: &Path,
            piped_stdio: bool,
        ) -> Result<VmmChild, RunnerError> {
            self.spawn_with_program_fd(command, working_directory, piped_stdio, None)
        }

        pub(crate) fn spawn_with_program_fd(
            &self,
            command: &CommandSpec,
            working_directory: &Path,
            piped_stdio: bool,
            program_fd: Option<BorrowedFd<'_>>,
        ) -> Result<VmmChild, RunnerError> {
            PrivateRoot::open(working_directory)?;

            let (child_client, child_server) = StdUnixStream::pair().map_err(RunnerError::Spawn)?;
            child_client
                .set_read_timeout(Some(SPAWN_REPLY_TIMEOUT))
                .map_err(RunnerError::Spawn)?;

            let (stdout_read, stdout_write, stderr_read, stderr_write) = if piped_stdio {
                let (out_r, out_w) = os_pipe_cloexec().map_err(RunnerError::Spawn)?;
                let (err_r, err_w) = os_pipe_cloexec().map_err(RunnerError::Spawn)?;
                (Some(out_r), Some(out_w), Some(err_r), Some(err_w))
            } else {
                (None, None, None, None)
            };

            let request = SpawnRequest {
                program: command.program().as_os_str().as_bytes().to_vec(),
                args: command
                    .arguments()
                    .iter()
                    .map(|arg| arg.as_bytes().to_vec())
                    .collect(),
                working_dir: working_directory.as_os_str().as_bytes().to_vec(),
                piped_stdio,
                exec_fd: program_fd.is_some(),
            };
            let payload = serde_json::to_vec(&request).map_err(|err| {
                RunnerError::Spawn(io::Error::new(io::ErrorKind::InvalidData, err))
            })?;
            if payload.len() > MAX_SPAWN_REQUEST_BYTES {
                return Err(RunnerError::Spawn(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Cloud Hypervisor launch request exceeds launcher message limit",
                )));
            }

            {
                let control = self.control.lock().unwrap_or_else(PoisonError::into_inner);
                let mut fds: Vec<BorrowedFd<'_>> = Vec::with_capacity(4);
                fds.push(child_server.as_fd());
                if let (Some(out_w), Some(err_w)) = (stdout_write.as_ref(), stderr_write.as_ref()) {
                    fds.push(out_w.as_fd());
                    fds.push(err_w.as_fd());
                }
                if let Some(exec_fd) = program_fd {
                    fds.push(exec_fd);
                }
                send_seqpacket_with_fds(control.as_fd(), &payload, &fds)
                    .map_err(RunnerError::Spawn)?;
            }

            // Close the supervisor's copies of server-side descriptors so EOF
            // on the child channel and stdio pipes reflects the child alone.
            drop(child_server);
            drop(stdout_write);
            drop(stderr_write);

            let reply = read_spawn_reply(&child_client).map_err(RunnerError::Spawn)?;
            let pid = match reply {
                SpawnReply::Ok { pid } => pid,
                SpawnReply::Err {
                    raw_os_error,
                    message,
                } => {
                    let err = match raw_os_error {
                        Some(code) => io::Error::new(
                            io::Error::from_raw_os_error(code).kind(),
                            format!("{message} (os error {code})"),
                        ),
                        None => io::Error::other(message),
                    };
                    return Err(RunnerError::Spawn(err));
                }
            };

            child_client
                .set_read_timeout(None)
                .map_err(RunnerError::Spawn)?;
            child_client
                .set_nonblocking(true)
                .map_err(RunnerError::Spawn)?;
            let channel =
                tokio::net::UnixStream::from_std(child_client).map_err(RunnerError::Spawn)?;

            let stdout = match stdout_read {
                Some(fd) => Some(
                    tokio::process::ChildStdout::from_std(std::process::ChildStdout::from(fd))
                        .map_err(RunnerError::Spawn)?,
                ),
                None => None,
            };
            let stderr = match stderr_read {
                Some(fd) => Some(
                    tokio::process::ChildStderr::from_std(std::process::ChildStderr::from(fd))
                        .map_err(RunnerError::Spawn)?,
                ),
                None => None,
            };

            Ok(VmmChild::Delegated(DelegatedVmmChild {
                pid: Some(pid),
                channel,
                exit_buf: [0_u8; 4],
                exit_buf_len: 0,
                reaped_status: None,
                stdout,
                stderr,
            }))
        }
    }

    /// Child handle returned by [`VmmNetnsLauncherClient::spawn`].
    #[derive(Debug)]
    pub(crate) struct DelegatedVmmChild {
        pid: Option<u32>,
        channel: tokio::net::UnixStream,
        exit_buf: [u8; 4],
        exit_buf_len: usize,
        reaped_status: Option<ExitStatus>,
        stdout: Option<tokio::process::ChildStdout>,
        stderr: Option<tokio::process::ChildStderr>,
    }

    impl DelegatedVmmChild {
        pub(crate) fn id(&self) -> Option<u32> {
            self.pid
        }

        pub(crate) fn take_stdout(&mut self) -> Option<tokio::process::ChildStdout> {
            self.stdout.take()
        }

        pub(crate) fn take_stderr(&mut self) -> Option<tokio::process::ChildStderr> {
            self.stderr.take()
        }

        pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            if let Some(status) = self.reaped_status {
                return Ok(Some(status));
            }
            while self.exit_buf_len < self.exit_buf.len() {
                match self
                    .channel
                    .try_read(&mut self.exit_buf[self.exit_buf_len..])
                {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "VMM netns launcher closed before reporting child exit",
                        ));
                    }
                    Ok(n) => {
                        self.exit_buf_len += n;
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        return Ok(None);
                    }
                    Err(err) => return Err(err),
                }
            }
            let status = ExitStatus::from_raw(i32::from_le_bytes(self.exit_buf));
            self.pid = None;
            self.reaped_status = Some(status);
            Ok(Some(status))
        }

        pub(crate) async fn wait(&mut self) -> io::Result<ExitStatus> {
            if let Some(status) = self.reaped_status {
                return Ok(status);
            }
            while self.exit_buf_len < self.exit_buf.len() {
                let n = self
                    .channel
                    .read(&mut self.exit_buf[self.exit_buf_len..])
                    .await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "VMM netns launcher closed before reporting child exit",
                    ));
                }
                self.exit_buf_len += n;
            }
            let status = ExitStatus::from_raw(i32::from_le_bytes(self.exit_buf));
            self.pid = None;
            self.reaped_status = Some(status);
            Ok(status)
        }

        pub(crate) fn start_kill(&mut self) -> io::Result<()> {
            if self.reaped_status.is_some() {
                return Ok(());
            }
            // Write directly to the OS socket rather than `tokio::net::UnixStream::try_write`,
            // which can report `WouldBlock` before Tokio has registered writable readiness.
            match rustix::net::send(
                self.channel.as_fd(),
                &[KILL_COMMAND_BYTE],
                SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
            ) {
                Ok(_) => Ok(()),
                Err(
                    rustix::io::Errno::AGAIN
                    | rustix::io::Errno::PIPE
                    | rustix::io::Errno::CONNRESET,
                ) => Ok(()),
                Err(err) => Err(io::Error::from(err)),
            }
        }
    }

    /// Run the synchronous, zero-Tokio VMM netns launcher server loop on
    /// `control_fd` until the paired supervisor closes the channel or exits.
    pub fn run_vmm_netns_launcher_from_fd(control_fd: RawFd) -> io::Result<()> {
        if control_fd < 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VMM netns launcher control descriptor must be >= 3",
            ));
        }
        // SAFETY: `fcntl(F_SETFD, FD_CLOEXEC)` acts only on the scalar fd.
        if unsafe { libc::fcntl(control_fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the launcher owns `control_fd` exclusively for its lifetime.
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
                            let _ = handle.join();
                        }
                        return Err(err);
                    }
                };
            if bytes == 0 {
                // Paired supervisor closed or exited; shut down cleanly and
                // ensure any running VMM child is killed and reaped.
                break;
            }

            if fds.is_empty() {
                continue;
            }
            let child_server = StdUnixStream::from(fds.remove(0));

            if flags.contains(ReturnFlags::TRUNC) || flags.contains(ReturnFlags::CTRUNC) {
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
            let program_fd = if request.exec_fd {
                if fds.is_empty() {
                    let _ = write_spawn_reply(
                        &child_server,
                        &SpawnReply::Err {
                            raw_os_error: Some(libc::EINVAL),
                            message: "exec_fd VMM launch request missing executable descriptor"
                                .to_owned(),
                        },
                    );
                    continue;
                }
                Some(fds.remove(0))
            } else {
                None
            };
            drop(fds);

            match spawn_vmm_in_current_netns(&request, stdio_fds, program_fd) {
                Ok(child) => {
                    let pid = child.id();
                    if write_spawn_reply(&child_server, &SpawnReply::Ok { pid }).is_err() {
                        let mut child = child;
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
                    } else {
                        // Thread creation failed under extreme resource pressure;
                        // kill and reap our unreaped direct child by PID.
                        // SAFETY: `pid` is our direct unreaped child process.
                        unsafe {
                            libc::kill(pid as libc::pid_t, libc::SIGKILL);
                            let mut status = 0;
                            libc::waitpid(pid as libc::pid_t, &mut status, 0);
                        }
                    }
                }
                Err(err) => {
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
            let _ = handle.join();
        }
        Ok(())
    }

    fn spawn_vmm_in_current_netns(
        request: &SpawnRequest,
        stdio_fds: Option<(OwnedFd, OwnedFd)>,
        program_fd: Option<OwnedFd>,
    ) -> io::Result<std::process::Child> {
        let working_dir = PathBuf::from(OsString::from_vec(request.working_dir.clone()));
        PrivateRoot::open(&working_dir)
            .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;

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

        let mut command = crate::swept_command(OsStr::new(&exec_target), &[]);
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
        // fork-to-exec interval. The launcher process is already inside the
        // isolated empty network namespace, so no `unshare` call is needed.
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

    fn monitor_spawned_child(
        mut child: std::process::Child,
        mut child_server: StdUnixStream,
        shutdown_read: Arc<OwnedFd>,
    ) {
        let pid = child.id();
        // SAFETY: `pidfd_open` takes a scalar PID and flag 0, and returns a
        // fresh `O_CLOEXEC` file descriptor pinning this unreaped direct child.
        let raw_pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_int, 0_u32) };
        let pidfd = if raw_pidfd >= 0 {
            // SAFETY: `raw_pidfd` is a valid newly opened descriptor.
            Some(unsafe { OwnedFd::from_raw_fd(raw_pidfd as RawFd) })
        } else {
            None
        };

        let Some(pidfd) = pidfd else {
            // Fallback if `pidfd_open` is unavailable: wait directly and report.
            if let Ok(status) = child.wait() {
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
                        // Supervisor dropped its child handle or exited.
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
            let _ = child.kill();
        }
    }

    fn kill_and_reap_child(child: &mut std::process::Child, pidfd: RawFd) {
        send_sigkill(child, pidfd);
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

    fn send_seqpacket_with_fds(
        socket: BorrowedFd<'_>,
        payload: &[u8],
        fds: &[BorrowedFd<'_>],
    ) -> io::Result<()> {
        let iov = [IoSlice::new(payload)];
        let mut cmsg_space =
            [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut ancillary = SendAncillaryBuffer::new(&mut cmsg_space);
        if !fds.is_empty() && !ancillary.push(SendAncillaryMessage::ScmRights(fds)) {
            return Err(io::Error::other("ancillary buffer too small for VMM FDs"));
        }
        let sent =
            sendmsg(socket, &iov, &mut ancillary, SendFlags::NOSIGNAL).map_err(io::Error::from)?;
        if sent != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!(
                    "short seqpacket send to VMM launcher ({sent}/{} bytes)",
                    payload.len()
                ),
            ));
        }
        Ok(())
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

    fn read_spawn_reply(mut stream: &StdUnixStream) -> io::Result<SpawnReply> {
        let mut len_buf = [0_u8; 4];
        stream.read_exact(&mut len_buf)?;
        let len = usize::try_from(u32::from_be_bytes(len_buf)).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid spawn reply length")
        })?;
        if len == 0 || len > MAX_SPAWN_REPLY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid VMM launcher reply length {len}"),
            ));
        }
        let mut body = vec![0_u8; len];
        stream.read_exact(&mut body)?;
        serde_json::from_slice(&body).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux_launcher::DelegatedVmmChild;
#[cfg(target_os = "linux")]
pub use linux_launcher::{
    VMM_NETNS_LAUNCHER_CONTROL_FD, VMM_NETNS_LAUNCHER_FD_ENV, VmmNetnsLauncherClient,
    create_vmm_netns_launcher_socketpair, install_inherited_vmm_netns_launcher,
    process_vmm_netns_launcher, run_vmm_netns_launcher_from_fd,
};

#[cfg(all(test, target_os = "linux"))]
mod tests;
