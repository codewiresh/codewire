//! Client and wire framing for opt-in `user="root"` execution over the
//! guest-init Unix-socket relay on hosted `standard` microVMs (#7875).
//!
//! Guest PID 1 binds the relay socket owned by the workspace user (`0600`) and
//! passes a per-boot secret token to `cw __hosted-daemon` alone via an
//! inherited descriptor (`HOSTED_ROOT_EXEC_TOKEN_FD`, closed before runtime
//! start). For each `user="root"` exec, the daemon opens three kernel pipes,
//! transfers the child ends (`stdin`, `stdout`, `stderr`) via `SCM_RIGHTS`
//! alongside a JSON request frame, and exchanges status/termination control
//! lines on the Unix stream.

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize as _;

/// Maximum encoded size of a single root-exec request header (matches
/// `MAX_PROCESS_SPEC_BYTES` in `execution.rs`).
pub const MAX_ROOT_EXEC_REQUEST_BYTES: usize = 1024 * 1024;
/// Control line requesting graceful process-group termination (`SIGTERM`).
pub const CONTROL_TERM: &[u8] = b"term\n";
/// Control line requesting immediate process-group termination (`SIGKILL`).
pub const CONTROL_KILL: &[u8] = b"kill\n";

/// Configuration for routing `user="root"` (and, on non-confidential hosted
/// `standard` microVMs where `default_root` is enabled, default `ExecSession`)
/// commands to guest PID 1's root-exec relay.
#[derive(Clone, PartialEq, Eq)]
pub struct HostedRootExec {
    pub socket_path: PathBuf,
    pub token: String,
    /// When `true`, default `ExecSession` requests (`user=""`) without
    /// projected application secrets execute through the bounded root-exec
    /// relay (`uid=0`, `WORKLOAD_ROOT_CAPABILITIES`). Always `false` on
    /// confidential SEV-SNP VMs and `allow_root = false` containers.
    pub default_root: bool,
}

impl HostedRootExec {
    /// Returns whether an `ExecSession` should route through the guest-init
    /// root-exec relay. Explicit `user="root"` always requests the relay
    /// (caller rejects `has_launch_projection`); default `user=""` routes to
    /// the relay only when `default_root` is enabled and no launch projection
    /// is active.
    pub fn should_use_root_exec(&self, user: super::ExecUser, has_launch_projection: bool) -> bool {
        match user {
            super::ExecUser::Root => !has_launch_projection,
            super::ExecUser::Default => self.default_root && !has_launch_projection,
        }
    }
}

impl fmt::Debug for HostedRootExec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostedRootExec")
            .field("socket_path", &self.socket_path)
            .field("token", &"[REDACTED]")
            .field("default_root", &self.default_root)
            .finish()
    }
}

impl Drop for HostedRootExec {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// Request sent from `cw __hosted-daemon` to guest PID 1 with 3 inherited
/// child stdio descriptors `[stdin_read, stdout_write, stderr_write]`.
#[derive(Clone, Serialize, Deserialize)]
pub struct RootExecRequest {
    pub token: String,
    pub command: Vec<String>,
    pub working_dir: String,
    pub env: Vec<String>,
}

impl fmt::Debug for RootExecRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RootExecRequest")
            .field("token", &"[REDACTED]")
            .field("command", &self.command)
            .field("working_dir", &self.working_dir)
            .field("env_len", &self.env.len())
            .finish()
    }
}

impl Drop for RootExecRequest {
    fn drop(&mut self) {
        self.token.zeroize();
        for entry in &mut self.env {
            entry.zeroize();
        }
    }
}

/// Line-delimited JSON response frames from guest PID 1 back to the daemon.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RootExecReply {
    Started,
    Error { message: String },
    Exit { code: i32 },
}

#[cfg(unix)]
mod unix_io {
    use std::io::{self, Read as _, Write as _};
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
    use std::os::unix::net::UnixStream as StdUnixStream;

    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::UnixStream;
    use tokio::net::unix::pipe;

    use super::{
        CONTROL_KILL, CONTROL_TERM, HostedRootExec, MAX_ROOT_EXEC_REQUEST_BYTES, RootExecReply,
        RootExecRequest,
    };

    /// Sends a length-prefixed JSON [`RootExecRequest`] alongside 3 file
    /// descriptors (`[stdin, stdout, stderr]`) using `SCM_RIGHTS`.
    pub fn send_request_with_fds(
        stream: &StdUnixStream,
        request: &RootExecRequest,
        fds: [RawFd; 3],
    ) -> io::Result<()> {
        let payload = serde_json::to_vec(request)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if payload.is_empty() || payload.len() > MAX_ROOT_EXEC_REQUEST_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "root-exec request exceeds size limit",
            ));
        }
        let len_prefix = u32::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "request too large"))?
            .to_be_bytes();
        send_with_fds(stream.as_raw_fd(), &len_prefix, fds)?;
        let mut writer = stream;
        writer.write_all(&payload)?;
        Ok(())
    }

    /// Receives a length-prefixed JSON [`RootExecRequest`] and its 3 attached
    /// file descriptors (`[stdin, stdout, stderr]`), setting `FD_CLOEXEC` on
    /// every received descriptor.
    pub fn recv_request_with_fds(
        stream: &StdUnixStream,
    ) -> io::Result<(RootExecRequest, [OwnedFd; 3])> {
        let mut len_buf = [0u8; 4];
        let fds = recv_with_fds(stream.as_raw_fd(), &mut len_buf)?;
        let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
        if len == 0 || len > MAX_ROOT_EXEC_REQUEST_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid root-exec request length",
            ));
        }
        let mut payload = vec![0u8; len];
        let mut reader = stream;
        reader.read_exact(&mut payload)?;
        let request: RootExecRequest = serde_json::from_slice(&payload)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok((request, fds))
    }

    fn send_with_fds(sock: RawFd, data: &[u8], fds: [RawFd; 3]) -> io::Result<()> {
        let mut iov = libc::iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        };
        let fd_bytes = std::mem::size_of::<[RawFd; 3]>();
        // SAFETY: `CMSG_SPACE` is a pure size calculation for 3 `RawFd` values.
        let cmsg_space = unsafe { libc::CMSG_SPACE(fd_bytes as libc::c_uint) } as usize;
        let mut cmsg_buf = vec![0u8; cmsg_space];

        // SAFETY: zero-initialized `msghdr` populated with valid stack/heap
        // buffers for the duration of `sendmsg`.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr().cast();
            msg.msg_controllen = cmsg_space as _;

            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null() {
                return Err(io::Error::other("failed to construct SCM_RIGHTS header"));
            }
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fd_bytes as libc::c_uint) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                fd_bytes,
            );

            let sent = libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL);
            if sent < 0 {
                return Err(io::Error::last_os_error());
            }
            if sent as usize != data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short sendmsg on root-exec request header",
                ));
            }
        }
        Ok(())
    }

    fn recv_with_fds(sock: RawFd, data: &mut [u8]) -> io::Result<[OwnedFd; 3]> {
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: data.len(),
        };
        let fd_bytes = std::mem::size_of::<[RawFd; 3]>();
        // SAFETY: `CMSG_SPACE` is a pure size calculation for 3 `RawFd` values.
        let cmsg_space = unsafe { libc::CMSG_SPACE(fd_bytes as libc::c_uint) } as usize;
        let mut cmsg_buf = vec![0u8; cmsg_space];

        // SAFETY: zero-initialized `msghdr` with valid buffers for `recvmsg`.
        let received_fds = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr().cast();
            msg.msg_controllen = cmsg_space as _;

            #[cfg(target_os = "linux")]
            let flags = libc::MSG_CMSG_CLOEXEC;
            #[cfg(not(target_os = "linux"))]
            let flags = 0;

            let n = libc::recvmsg(sock, &mut msg, flags);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            if n as usize != data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short recvmsg on root-exec request header",
                ));
            }
            if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated SCM_RIGHTS control message",
                ));
            }

            let mut fds = Vec::new();
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let header_len = libc::CMSG_LEN(0) as usize;
                    let total_len = (*cmsg).cmsg_len as usize;
                    if total_len >= header_len {
                        let data_len = total_len - header_len;
                        let count = data_len / std::mem::size_of::<RawFd>();
                        let ptr = libc::CMSG_DATA(cmsg);
                        for index in 0..count {
                            let mut fd: RawFd = -1;
                            std::ptr::copy_nonoverlapping(
                                ptr.add(index * std::mem::size_of::<RawFd>()),
                                std::ptr::from_mut(&mut fd).cast::<u8>(),
                                std::mem::size_of::<RawFd>(),
                            );
                            if fd >= 0 {
                                #[cfg(not(target_os = "linux"))]
                                {
                                    let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                                }
                                fds.push(OwnedFd::from_raw_fd(fd));
                            }
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
            fds
        };

        let [stdin_fd, stdout_fd, stderr_fd]: [OwnedFd; 3] =
            received_fds.try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "expected exactly 3 stdio fds")
            })?;
        Ok([stdin_fd, stdout_fd, stderr_fd])
    }

    fn make_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [-1i32; 2];
        #[cfg(target_os = "linux")]
        // SAFETY: `fds` is a valid 2-element array for `pipe2`.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        #[cfg(not(target_os = "linux"))]
        // SAFETY: `fds` is a valid 2-element array for `pipe`.
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `pipe`/`pipe2` succeeded and returned two newly owned FDs.
        let read_end = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_end = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        #[cfg(not(target_os = "linux"))]
        unsafe {
            let _ = libc::fcntl(read_end.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
            let _ = libc::fcntl(write_end.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        }
        Ok((read_end, write_end))
    }

    /// Running root-exec process owned by guest PID 1's relay.
    pub(crate) struct HostedRootExecChild {
        pub(crate) stdin: Option<pipe::Sender>,
        pub(crate) stdout: Option<pipe::Receiver>,
        pub(crate) stderr: Option<pipe::Receiver>,
        reader: BufReader<tokio::net::unix::OwnedReadHalf>,
        writer: tokio::net::unix::OwnedWriteHalf,
    }

    impl HostedRootExecChild {
        /// Connects to the guest-init root-exec relay, transfers child stdio
        /// pipes via `SCM_RIGHTS`, and waits for the `Started` acknowledgement.
        pub(crate) async fn spawn(
            config: &HostedRootExec,
            command: &[String],
            working_dir: &str,
            environment: &[String],
        ) -> io::Result<Self> {
            let (stdin_read, stdin_write) = make_cloexec_pipe()?;
            let (stdout_read, stdout_write) = make_cloexec_pipe()?;
            let (stderr_read, stderr_write) = make_cloexec_pipe()?;

            let socket_path = config.socket_path.clone();
            let request = RootExecRequest {
                token: config.token.clone(),
                command: command.to_vec(),
                working_dir: working_dir.to_owned(),
                env: environment.to_vec(),
            };

            let stream = tokio::task::spawn_blocking(move || -> io::Result<StdUnixStream> {
                let stream = StdUnixStream::connect(&socket_path)?;
                send_request_with_fds(
                    &stream,
                    &request,
                    [
                        stdin_read.as_raw_fd(),
                        stdout_write.as_raw_fd(),
                        stderr_write.as_raw_fd(),
                    ],
                )?;
                // Child ends are dropped here so EOF propagates once the child exits.
                drop(stdin_read);
                drop(stdout_write);
                drop(stderr_write);
                stream.set_nonblocking(true)?;
                Ok(stream)
            })
            .await
            .map_err(|error| {
                io::Error::other(format!("root-exec connect task failed: {error}"))
            })??;

            let stream = UnixStream::from_std(stream)?;
            let (read_half, write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "root-exec relay closed before acknowledging launch",
                ));
            }
            match serde_json::from_str::<RootExecReply>(&line)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
            {
                RootExecReply::Started => {}
                RootExecReply::Error { message } => {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, message));
                }
                RootExecReply::Exit { .. } => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected exit frame before start acknowledgement",
                    ));
                }
            }

            let stdin = pipe::Sender::from_owned_fd(stdin_write)?;
            let stdout = pipe::Receiver::from_owned_fd(stdout_read)?;
            let stderr = pipe::Receiver::from_owned_fd(stderr_read)?;
            Ok(Self {
                stdin: Some(stdin),
                stdout: Some(stdout),
                stderr: Some(stderr),
                reader,
                writer: write_half,
            })
        }

        pub(crate) async fn wait(&mut self) -> io::Result<i32> {
            let mut line = String::new();
            let n = self.reader.read_line(&mut line).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "root-exec relay closed before reporting exit status",
                ));
            }
            match serde_json::from_str::<RootExecReply>(&line)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
            {
                RootExecReply::Exit { code } => Ok(code),
                RootExecReply::Error { message } => Err(io::Error::other(message)),
                RootExecReply::Started => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate start frame from root-exec relay",
                )),
            }
        }

        pub(crate) async fn send_term(&mut self) {
            let _ = self.writer.write_all(CONTROL_TERM).await;
            let _ = self.writer.flush().await;
        }

        pub(crate) async fn send_kill(&mut self) {
            let _ = self.writer.write_all(CONTROL_KILL).await;
            let _ = self.writer.flush().await;
        }
    }
}

#[cfg(unix)]
pub(crate) use unix_io::HostedRootExecChild;
#[cfg(unix)]
pub use unix_io::{recv_request_with_fds, send_request_with_fds};
