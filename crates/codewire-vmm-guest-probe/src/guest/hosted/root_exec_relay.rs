//! Guest-init Unix-socket relay for opt-in `user="root"` execution on hosted
//! `standard` microVMs (#7875).
//!
//! Guest PID 1 runs outside the `runc` workspace container as guest root. It
//! binds a private `0600` Unix socket owned by the workspace user, bind-mounted
//! read-only at [`codewire_daemon_proto::HOSTED_ROOT_EXEC_MOUNT_PATH`], and
//! hands a per-boot 32-byte random token to `cw __hosted-daemon` alone via an
//! inherited pipe descriptor (`HOSTED_ROOT_EXEC_TOKEN_FD`, closed before
//! runtime start).
//!
//! Each accepted connection verifies `SO_PEERCRED` (`uid == workspace uid`) and
//! constant-time token equality, receives `[stdin, stdout, stderr]` via
//! `SCM_RIGHTS`, writes an owner-private `runc` process specification for
//! `uid=0, gid=0` bounded to [`WORKLOAD_ROOT_CAPABILITIES`], and spawns
//! `/init runc-exec workspace <spec>` in its own process group.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead as _, BufReader, Write as _};
use std::os::fd::{AsRawFd, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context as _, Result};
use codewire_daemon::execution::WORKLOAD_ROOT_CAPABILITIES;
use codewire_daemon::execution::hosted_root_exec::{
    RootExecReply, RootExecRequest, recv_request_with_fds,
};
use serde::Serialize;
use uuid::Uuid;

use super::create_owned_dir;
use crate::guest::{
    CONTAINER_INIT_PATH, INIT_PATH, RUNC_PROCESS_PATH, WORKSPACE_CONTAINER_ID, create_dir, lchown,
};

/// Guest-side directory holding the root-exec relay socket, owned by the
/// workspace user (`0700`) and bind-mounted read-only into the container.
pub(super) const HOSTED_ROOT_EXEC_DIR: &str = "/run/codewire/hosted/root-exec";
/// Guest-side socket path inside [`HOSTED_ROOT_EXEC_DIR`].
pub(super) const HOSTED_ROOT_EXEC_SOCKET: &str = "/run/codewire/hosted/root-exec/exec.sock";
/// Maximum concurrent root-exec sessions per VM.
const MAX_CONCURRENT_ROOT_EXECS: usize = 64;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PROCESS_SPEC_BYTES: usize = 1024 * 1024;

/// Read end of the anonymous pipe carrying the per-boot token into the
/// container via `runc --preserve-fds`.
static TOKEN_PIPE: OnceLock<OwnedFd> = OnceLock::new();

/// Starts the hosted root-exec relay for the workspace user and prepares the
/// inherited token pipe before the container starts.
pub(super) fn start(uid: u32, gid: u32) -> Result<()> {
    create_dir(Path::new(RUNC_PROCESS_PATH), 0o700)?;
    create_owned_dir(Path::new(HOSTED_ROOT_EXEC_DIR), uid, gid)?;
    match fs::remove_file(HOSTED_ROOT_EXEC_SOCKET) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(error).context("remove stale hosted root-exec socket");
        }
        _ => {}
    }

    let token = generate_token()?;
    let token_pipe = make_token_pipe(&token)?;
    let _ = TOKEN_PIPE.set(token_pipe);

    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
    std::thread::Builder::new()
        .name("codewire-hosted-root-exec".to_owned())
        .spawn(move || {
            let listener = match bind_owned_socket(Path::new(HOSTED_ROOT_EXEC_SOCKET), uid, gid) {
                Ok(listener) => listener,
                Err(error) => {
                    let _ = ready_tx.send(Err(error));
                    return;
                }
            };
            let _ = ready_tx.send(Ok(()));
            serve(listener, uid, Arc::new(token));
        })
        .context("spawn hosted root-exec relay")?;
    ready_rx
        .recv_timeout(Duration::from_secs(2))
        .context("wait for hosted root-exec relay")??;
    Ok(())
}

/// Descriptor for `runc --preserve-fds`, when the relay was started.
pub(crate) fn token_pipe_fd() -> Option<RawFd> {
    TOKEN_PIPE.get().map(AsRawFd::as_raw_fd)
}

fn generate_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    let mut file =
        fs::File::open("/dev/urandom").context("open /dev/urandom for root-exec token")?;
    io::Read::read_exact(&mut file, &mut bytes).context("read random bytes for root-exec token")?;
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

fn make_token_pipe(token: &str) -> Result<OwnedFd> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-element array for `pipe2`.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error()).context("create root-exec token pipe");
    }
    // SAFETY: `pipe2` returned two newly owned descriptors.
    let read_end = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_end = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let mut writer = fs::File::from(write_end);
    writer
        .write_all(token.as_bytes())
        .context("write root-exec token to pipe")?;
    drop(writer);
    Ok(read_end)
}

fn bind_owned_socket(path: &Path, uid: u32, gid: u32) -> Result<UnixListener> {
    let listener = UnixListener::bind(path).context("bind hosted root-exec socket")?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .context("restrict hosted root-exec socket mode")?;
    lchown(path, uid, gid)?;
    Ok(listener)
}

fn serve(listener: UnixListener, expected_uid: u32, expected_token: Arc<String>) {
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        if active.fetch_add(1, std::sync::atomic::Ordering::AcqRel) >= MAX_CONCURRENT_ROOT_EXECS {
            active.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            let _ = send_reply(
                &stream,
                &RootExecReply::Error {
                    message: "too many concurrent root-exec sessions".into(),
                },
            );
            continue;
        }
        let active = Arc::clone(&active);
        let expected_token = Arc::clone(&expected_token);
        let _ = std::thread::Builder::new()
            .name("codewire-root-exec-session".to_owned())
            .spawn(move || {
                handle_connection(stream, expected_uid, &expected_token);
                active.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            });
    }
}

fn handle_connection(stream: UnixStream, expected_uid: u32, expected_token: &str) {
    let Ok(peer_uid) = peer_uid(&stream) else {
        return;
    };
    if peer_uid != expected_uid {
        let _ = send_reply(
            &stream,
            &RootExecReply::Error {
                message: "unauthorized root-exec peer".into(),
            },
        );
        return;
    }
    let _ = stream.set_read_timeout(Some(HEADER_READ_TIMEOUT));
    let (request, [stdin_fd, stdout_fd, stderr_fd]) = match recv_request_with_fds(&stream) {
        Ok(parts) => parts,
        Err(error) => {
            let _ = send_reply(
                &stream,
                &RootExecReply::Error {
                    message: format!("invalid root-exec request: {error}"),
                },
            );
            return;
        }
    };
    let _ = stream.set_read_timeout(None);

    if !constant_time_eq(request.token.as_bytes(), expected_token.as_bytes()) {
        let _ = send_reply(
            &stream,
            &RootExecReply::Error {
                message: "invalid root-exec token".into(),
            },
        );
        return;
    }
    if request.command.is_empty() || request.command[0].is_empty() {
        let _ = send_reply(
            &stream,
            &RootExecReply::Error {
                message: "root-exec command is empty".into(),
            },
        );
        return;
    }
    if !request.working_dir.starts_with('/') {
        let _ = send_reply(
            &stream,
            &RootExecReply::Error {
                message: "root-exec working directory is not absolute".into(),
            },
        );
        return;
    }

    let spec_path = match write_root_process_spec(&request) {
        Ok(path) => path,
        Err(error) => {
            let _ = send_reply(
                &stream,
                &RootExecReply::Error {
                    message: format!("prepare root-exec spec: {error}"),
                },
            );
            return;
        }
    };

    let mut command = Command::new(INIT_PATH);
    command
        .args(["runc-exec", WORKSPACE_CONTAINER_ID])
        .arg(&spec_path)
        .current_dir("/")
        .env_clear()
        .stdin(Stdio::from(stdin_fd))
        .stdout(Stdio::from(stdout_fd))
        .stderr(Stdio::from(stderr_fd))
        .process_group(0);

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            let _ = fs::remove_file(&spec_path);
            let _ = send_reply(
                &stream,
                &RootExecReply::Error {
                    message: format!("spawn root-exec helper: {error}"),
                },
            );
            return;
        }
    };

    if send_reply(&stream, &RootExecReply::Started).is_err() {
        let pid = child.id() as libc::pid_t;
        // SAFETY: negative pid signals only the spawned process group.
        unsafe { libc::kill(-pid, libc::SIGKILL) };
        let _ = child.wait();
        let _ = fs::remove_file(&spec_path);
        return;
    }

    let child_pid = child.id() as libc::pid_t;
    let control_stream = stream.try_clone().ok();
    let control_thread = control_stream.map(|control| {
        std::thread::spawn(move || {
            let mut reader = BufReader::new(control);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => {
                        // Client disconnected: kill the child's process group.
                        // SAFETY: negative pid signals only this child's group.
                        unsafe { libc::kill(-child_pid, libc::SIGKILL) };
                        return;
                    }
                    Ok(_) => match line.trim() {
                        "term" => {
                            // SAFETY: negative pid signals only this child's group.
                            unsafe { libc::kill(-child_pid, libc::SIGTERM) };
                        }
                        "kill" => {
                            // SAFETY: negative pid signals only this child's group.
                            unsafe { libc::kill(-child_pid, libc::SIGKILL) };
                            return;
                        }
                        _ => {}
                    },
                }
            }
        })
    });

    let exit_code = match child.wait() {
        Ok(status) => status
            .code()
            .unwrap_or_else(|| status.signal().map_or(1, |sig| 128 + sig)),
        Err(_) => 1,
    };
    let _ = fs::remove_file(&spec_path);
    let _ = send_reply(&stream, &RootExecReply::Exit { code: exit_code });
    let _ = stream.shutdown(std::net::Shutdown::Both);
    if let Some(handle) = control_thread {
        let _ = handle.join();
    }
}

fn build_root_process_spec(request: &RootExecRequest) -> RootRuncProcessSpec {
    let mut args = vec![CONTAINER_INIT_PATH.to_owned(), "workspace-exec".to_owned()];
    args.extend(request.command.iter().cloned());
    let caps: Vec<String> = WORKLOAD_ROOT_CAPABILITIES
        .iter()
        .map(|cap| (*cap).to_owned())
        .collect();
    RootRuncProcessSpec {
        terminal: false,
        user: RootProcessUser { uid: 0, gid: 0 },
        args,
        env: request.env.clone(),
        cwd: request.working_dir.clone(),
        capabilities: RootProcessCapabilities {
            bounding: caps.clone(),
            effective: caps.clone(),
            inheritable: Vec::new(),
            permitted: caps,
            ambient: Vec::new(),
        },
        no_new_privileges: false,
    }
}

fn write_root_process_spec(request: &RootExecRequest) -> Result<std::path::PathBuf> {
    let spec = build_root_process_spec(request);
    let bytes = serde_json::to_vec(&spec).context("serialize root-exec runc spec")?;
    anyhow::ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_PROCESS_SPEC_BYTES,
        "root-exec process spec exceeds size limit"
    );
    let path = Path::new(RUNC_PROCESS_PATH).join(format!("{}.json", Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .context("create root-exec process spec")?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(path)
}

fn send_reply(stream: &UnixStream, reply: &RootExecReply) -> io::Result<()> {
    let mut line = serde_json::to_string(reply)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    line.push('\n');
    let mut writer = stream;
    writer.write_all(line.as_bytes())
}

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid writable buffers for `SO_PEERCRED`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut cred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RootRuncProcessSpec {
    terminal: bool,
    user: RootProcessUser,
    args: Vec<String>,
    env: Vec<String>,
    cwd: String,
    capabilities: RootProcessCapabilities,
    no_new_privileges: bool,
}

#[derive(Serialize)]
struct RootProcessUser {
    uid: u32,
    gid: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RootProcessCapabilities {
    bounding: Vec<String>,
    effective: Vec<String>,
    inheritable: Vec<String>,
    permitted: Vec<String>,
    ambient: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

    #[test]
    fn constant_time_eq_matches_exact_bytes_only() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(!constant_time_eq(b"", b"a"));
    }

    #[test]
    fn token_pipe_delivers_exact_64_hex_token_and_eof() {
        let token = generate_token().unwrap();
        assert_eq!(token.len(), 64);
        assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
        let pipe_fd = make_token_pipe(&token).unwrap();
        let mut reader = fs::File::from(pipe_fd);
        let mut read_back = String::new();
        reader.read_to_string(&mut read_back).unwrap();
        assert_eq!(read_back, token);
    }

    #[test]
    fn handle_connection_rejects_bad_token() {
        let (server, client) = UnixStream::pair().unwrap();
        let expected_uid = unsafe { libc::geteuid() };
        let good_token = "a".repeat(64);
        let bad_token = "b".repeat(64);

        let worker = std::thread::spawn(move || {
            handle_connection(server, expected_uid, &good_token);
        });

        let (stdin_r, _stdin_w) = UnixStream::pair().unwrap();
        let (stdout_r, _stdout_w) = UnixStream::pair().unwrap();
        let (stderr_r, _stderr_w) = UnixStream::pair().unwrap();
        let req = RootExecRequest {
            token: bad_token,
            command: vec!["id".into()],
            working_dir: "/".into(),
            env: Vec::new(),
        };
        codewire_daemon::execution::hosted_root_exec::send_request_with_fds(
            &client,
            &req,
            [
                stdin_r.as_raw_fd(),
                stdout_r.as_raw_fd(),
                stderr_r.as_raw_fd(),
            ],
        )
        .unwrap();

        let mut reader = BufReader::new(client);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let reply: RootExecReply = serde_json::from_str(&line).unwrap();
        assert!(matches!(
            reply,
            RootExecReply::Error { message } if message.contains("invalid root-exec token")
        ));
        worker.join().unwrap();
    }

    #[test]
    fn root_process_spec_grants_uid_zero_and_standard_os_caps_without_forbidden_caps() {
        let req = RootExecRequest {
            token: "a".repeat(64),
            command: vec!["id".into()],
            working_dir: "/workspace".into(),
            env: vec!["HOME=/root".into(), "USER=root".into()],
        };
        let spec: serde_json::Value = serde_json::to_value(build_root_process_spec(&req)).unwrap();
        assert_eq!(spec["user"]["uid"], 0);
        assert_eq!(spec["user"]["gid"], 0);
        assert_eq!(spec["noNewPrivileges"], false);
        assert_eq!(spec["capabilities"]["inheritable"], serde_json::json!([]));
        assert_eq!(spec["capabilities"]["ambient"], serde_json::json!([]));

        for set in ["bounding", "effective", "permitted"] {
            let caps = spec["capabilities"][set].as_array().unwrap();
            for required in [
                "CAP_SYS_ADMIN",
                "CAP_NET_ADMIN",
                "CAP_MKNOD",
                "CAP_NET_BIND_SERVICE",
            ] {
                assert!(
                    caps.contains(&serde_json::json!(required)),
                    "root-exec spec must grant {required} in {set}"
                );
            }
            for forbidden in [
                "CAP_SYS_MODULE",
                "CAP_SYS_RAWIO",
                "CAP_SYS_BOOT",
                "CAP_SYS_TIME",
                "CAP_SYSLOG",
                "CAP_PERFMON",
                "CAP_BPF",
            ] {
                assert!(
                    !caps.contains(&serde_json::json!(forbidden)),
                    "root-exec spec must never grant {forbidden} in {set}"
                );
            }
        }
    }
}
