//! Same-UID peer verification and safe termination for unresponsive or
//! incompatible local credential authority daemons.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::net::UnixStream;

#[cfg(target_os = "linux")]
use crate::authority_lock_is_held;
use crate::transport::{
    AuthorityRuntimeConfig, AuthorityRuntimeError, SocketIdentity, check_socket_path, current_uid,
};

const PEER_INSPECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(target_os = "linux")]
const AUTHORITY_SUBCOMMAND: &str = "__local-credential-authority";
#[cfg(target_os = "linux")]
const ROOT_FLAG: &str = "--root";

/// A live same-UID process verified as a `cw __local-credential-authority`
/// serving `config.root`. On Linux its identity is pinned by a `pidfd` so
/// PID recycling cannot redirect signals to an unrelated process.
#[derive(Debug)]
pub struct VerifiedAuthorityPeer {
    pid: u32,
    executable_deleted: bool,
    #[cfg(target_os = "linux")]
    pidfd: rustix::fd::OwnedFd,
}

impl VerifiedAuthorityPeer {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn executable_deleted(&self) -> bool {
        self.executable_deleted
    }

    /// Terminate this verified authority daemon (`SIGTERM`, then `SIGKILL` if
    /// it does not stop and release its singleton lock in time).
    pub async fn terminate(
        &self,
        config: &AuthorityRuntimeConfig,
        graceful_timeout: Duration,
        force_timeout: Duration,
    ) -> Result<(), AuthorityRuntimeError> {
        #[cfg(target_os = "linux")]
        {
            use rustix::process::{Signal, pidfd_send_signal};

            match pidfd_send_signal(&self.pidfd, Signal::TERM) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                Err(_) => return Err(AuthorityRuntimeError::Connect),
            }
            if wait_until_authority_stopped(config, graceful_timeout).await {
                return Ok(());
            }
            match pidfd_send_signal(&self.pidfd, Signal::KILL) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                Err(_) => return Err(AuthorityRuntimeError::Connect),
            }
            if wait_until_authority_stopped(config, force_timeout).await {
                return Ok(());
            }
            Err(AuthorityRuntimeError::StartTimeout)
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (config, graceful_timeout, force_timeout);
            Err(AuthorityRuntimeError::UnsupportedPlatform)
        }
    }
}

/// Result of inspecting the live listener on an authority socket.
#[derive(Debug)]
pub enum AuthorityPeerInspection {
    /// No live listener is accepting on either the primary or legacy socket.
    Absent,
    /// A same-UID process verified as `__local-credential-authority --root <root>`.
    Verified(VerifiedAuthorityPeer),
    /// A live same-UID listener that could not be verified as this root's
    /// authority daemon; callers must never signal or kill it.
    Unverified { pid: Option<u32>, socket: PathBuf },
}

/// Inspect the live listener on `config.socket()` (or `config.legacy_socket()`
/// when the primary socket is absent), verifying same-UID ownership and
/// whether the peer is a `cw` authority for `config.root`.
pub async fn inspect_authority_socket_peer(
    config: &AuthorityRuntimeConfig,
) -> Result<AuthorityPeerInspection, AuthorityRuntimeError> {
    config.validate()?;
    match inspect_one_socket(&config.socket(), &config.root).await? {
        AuthorityPeerInspection::Absent => {
            let legacy = config.legacy_socket();
            if legacy == config.socket() || check_socket_path(&legacy).is_err() {
                return Ok(AuthorityPeerInspection::Absent);
            }
            inspect_one_socket(&legacy, &config.root).await
        }
        other => Ok(other),
    }
}

/// Whether the live authority listener on `config` is a verified `cw`
/// authority whose on-disk executable has been deleted (for example, a stale
/// binary from an upgraded release or removed build directory).
pub async fn authority_peer_has_deleted_executable(config: &AuthorityRuntimeConfig) -> bool {
    matches!(
        inspect_authority_socket_peer(config).await,
        Ok(AuthorityPeerInspection::Verified(peer)) if peer.executable_deleted()
    )
}

async fn inspect_one_socket(
    socket: &Path,
    root: &Path,
) -> Result<AuthorityPeerInspection, AuthorityRuntimeError> {
    let Some(identity) = SocketIdentity::capture_if_present(socket)? else {
        return Ok(AuthorityPeerInspection::Absent);
    };
    let stream =
        match tokio::time::timeout(PEER_INSPECT_CONNECT_TIMEOUT, UnixStream::connect(socket)).await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) =>
            {
                return Ok(AuthorityPeerInspection::Absent);
            }
            Ok(Err(_)) => return Err(AuthorityRuntimeError::Connect),
            Err(_) => return Err(AuthorityRuntimeError::TimedOut),
        };
    if SocketIdentity::capture_if_present(socket)?.as_ref() != Some(&identity) {
        return Err(AuthorityRuntimeError::InvalidPrivateSocket);
    }
    let cred = stream
        .peer_cred()
        .map_err(|_| AuthorityRuntimeError::Connect)?;
    if cred.uid() != current_uid() {
        return Err(AuthorityRuntimeError::InvalidPrivateSocket);
    }
    let pid = cred.pid().and_then(|raw| u32::try_from(raw).ok());
    drop(stream);

    #[cfg(target_os = "linux")]
    if let Some(pid) = pid
        && let Some(verified) = verify_linux_authority_peer(pid, root)
    {
        return Ok(AuthorityPeerInspection::Verified(verified));
    }

    #[cfg(not(target_os = "linux"))]
    let _ = root;

    Ok(AuthorityPeerInspection::Unverified {
        pid,
        socket: socket.to_owned(),
    })
}

#[cfg(target_os = "linux")]
fn verify_linux_authority_peer(pid: u32, root: &Path) -> Option<VerifiedAuthorityPeer> {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::ffi::OsStrExt as _;

    use rustix::process::{Pid, PidfdFlags, pidfd_open};

    let raw_pid = i32::try_from(pid).ok()?;
    let rustix_pid = Pid::from_raw(raw_pid)?;
    // Open pidfd first so the process birth is pinned while we inspect /proc.
    let pidfd = pidfd_open(rustix_pid, PidfdFlags::empty()).ok()?;

    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    if !proc_status_matches_uid(&status, current_uid()) {
        return None;
    }

    let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let args: Vec<&OsStr> = cmdline
        .split(|byte| *byte == 0)
        .filter(|slice| !slice.is_empty())
        .map(OsStr::from_bytes)
        .collect();
    if !cmdline_matches_authority(&args, root) {
        return None;
    }

    let executable_deleted = fs::read_link(format!("/proc/{pid}/exe"))
        .map(|target| {
            target
                .as_os_str()
                .as_encoded_bytes()
                .ends_with(b" (deleted)")
                || !target.exists()
        })
        .unwrap_or(false);

    Some(VerifiedAuthorityPeer {
        pid,
        executable_deleted,
        pidfd,
    })
}

#[cfg(target_os = "linux")]
fn proc_status_matches_uid(status: &str, expected_uid: u32) -> bool {
    let Some(line) = status.lines().find(|line| line.starts_with("Uid:")) else {
        return false;
    };
    let mut fields = line.split_whitespace().skip(1);
    let (Some(real), Some(effective)) = (fields.next(), fields.next()) else {
        return false;
    };
    real.parse::<u32>().ok() == Some(expected_uid)
        && effective.parse::<u32>().ok() == Some(expected_uid)
}

#[cfg(target_os = "linux")]
fn cmdline_matches_authority(args: &[&std::ffi::OsStr], root: &Path) -> bool {
    let subcommand = std::ffi::OsStr::new(AUTHORITY_SUBCOMMAND);
    let root_flag = std::ffi::OsStr::new(ROOT_FLAG);
    let root_os = root.as_os_str();
    args.windows(3)
        .any(|window| window[0] == subcommand && window[1] == root_flag && window[2] == root_os)
}

#[cfg(target_os = "linux")]
async fn wait_until_authority_stopped(config: &AuthorityRuntimeConfig, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    let accepting = |path: PathBuf| std::os::unix::net::UnixStream::connect(path).is_ok();
    loop {
        if !accepting(config.socket())
            && !accepting(config.legacy_socket())
            && !authority_lock_is_held(&config.root)
        {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::ffi::OsStr;
    use std::path::Path;

    use super::{cmdline_matches_authority, proc_status_matches_uid};

    #[test]
    fn cmdline_verification_matches_only_exact_authority_root() {
        let root = Path::new("/home/tester/.codewire/credentials-v1");
        let valid = [
            OsStr::new("/usr/local/bin/cw"),
            OsStr::new("__local-credential-authority"),
            OsStr::new("--root"),
            OsStr::new("/home/tester/.codewire/credentials-v1"),
        ];
        assert!(cmdline_matches_authority(&valid, root));

        let other_root = [
            OsStr::new("/usr/local/bin/cw"),
            OsStr::new("__local-credential-authority"),
            OsStr::new("--root"),
            OsStr::new("/home/tester/.codewire/other-root"),
        ];
        assert!(!cmdline_matches_authority(&other_root, root));

        let unrelated = [OsStr::new("/usr/bin/python3"), OsStr::new("server.py")];
        assert!(!cmdline_matches_authority(&unrelated, root));
    }

    #[test]
    fn proc_status_uid_check_requires_matching_real_and_effective_uid() {
        assert!(proc_status_matches_uid(
            "Name:\tcw\nUid:\t1000\t1000\t1000\t1000\n",
            1000
        ));
        assert!(!proc_status_matches_uid(
            "Name:\tcw\nUid:\t1000\t0\t0\t0\n",
            1000
        ));
        assert!(!proc_status_matches_uid(
            "Name:\tcw\nUid:\t1001\t1001\t1001\t1001\n",
            1000
        ));
    }
}
