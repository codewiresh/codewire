use crate::error::HolderError;
use crate::protocol::{DEFAULT_REQUIRED_SELINUX_CONTEXT, DEFAULT_REQUIRED_UID};

/// Peer authentication policy enforced on every `holder.sock` connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerAuthPolicy {
    /// Required peer UID (`SO_PEERCRED`), `Some(0)` in production.
    pub required_uid: Option<u32>,
    /// Required SELinux type + MLS/MCS context (`SO_PEERSEC`), e.g.
    /// `metal_worker_t:s0:c412,c819`. Fails closed when set and the kernel
    /// reports no LSM context.
    pub required_selinux_context: Option<String>,
}

impl PeerAuthPolicy {
    /// Strict production policy: root UID (`0`) and `metal_worker_t:s0:c412,c819`.
    pub fn production() -> Self {
        Self {
            required_uid: Some(DEFAULT_REQUIRED_UID),
            required_selinux_context: Some(DEFAULT_REQUIRED_SELINUX_CONTEXT.to_owned()),
        }
    }

    /// Policy requiring a specific UID without SELinux `SO_PEERSEC` enforcement
    /// (for non-SELinux development hosts and unprivileged tests).
    pub fn for_uid(uid: u32) -> Self {
        Self {
            required_uid: Some(uid),
            required_selinux_context: None,
        }
    }
}

/// Verified credentials of a connected Unix domain socket peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub selinux_context: Option<String>,
}

/// Match an actual `SO_PEERSEC` SELinux context string against an expected
/// context.
///
/// Accepts either:
/// - exact equality (e.g. `system_u:system_r:metal_worker_t:s0:c412,c819` ==
///   `system_u:system_r:metal_worker_t:s0:c412,c819`), or
/// - matching the `type:mls_level` suffix of a 4-component SELinux context
///   (`user:role:<type:level>`) when `expected` omits `user:role:` (e.g.
///   `metal_worker_t:s0:c412,c819`).
pub fn selinux_context_matches(actual: &str, expected: &str) -> bool {
    let actual = actual.trim_end_matches('\0').trim();
    let expected = expected.trim_end_matches('\0').trim();
    if actual.is_empty() || expected.is_empty() {
        return false;
    }
    if actual == expected {
        return true;
    }
    // Strip `user:role:` prefix from full SELinux context `user:role:type:mls`.
    if let Some((_, rest_after_user)) = actual.split_once(':')
        && let Some((_, type_and_level)) = rest_after_user.split_once(':')
    {
        return type_and_level == expected;
    }
    false
}

/// Verify parsed peer credentials against `policy`.
pub fn evaluate_peer_policy(
    creds: &PeerCredentials,
    policy: &PeerAuthPolicy,
) -> Result<(), HolderError> {
    if let Some(expected_uid) = policy.required_uid
        && creds.uid != expected_uid
    {
        return Err(HolderError::PeerAuthDenied(format!(
            "peer uid {} does not match required uid {expected_uid} (pid={})",
            creds.uid, creds.pid
        )));
    }
    if let Some(expected_ctx) = &policy.required_selinux_context {
        match &creds.selinux_context {
            Some(actual_ctx) if selinux_context_matches(actual_ctx, expected_ctx) => {}
            Some(actual_ctx) => {
                return Err(HolderError::PeerAuthDenied(format!(
                    "peer SELinux context {actual_ctx:?} does not match required {expected_ctx:?} (pid={})",
                    creds.pid
                )));
            }
            None => {
                return Err(HolderError::PeerAuthDenied(format!(
                    "peer SELinux context unavailable via SO_PEERSEC, required {expected_ctx:?} (pid={})",
                    creds.pid
                )));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub mod linux {
    use std::io;
    use std::os::fd::{AsRawFd as _, BorrowedFd};

    use super::{PeerAuthPolicy, PeerCredentials, evaluate_peer_policy};
    use crate::error::HolderError;

    const MAX_PEERSEC_LEN: usize = 512;

    /// Query `SO_PEERCRED` on a connected `AF_UNIX` socket.
    pub fn query_peer_cred(fd: BorrowedFd<'_>) -> io::Result<(i32, u32, u32)> {
        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ucred size overflow"))?;
        // SAFETY: `cred` is a valid writable `libc::ucred` struct and `len` is
        // initialized to its exact byte size as required by `getsockopt(2)`.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                std::ptr::from_mut(&mut cred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((cred.pid, cred.uid, cred.gid))
    }

    /// Query `SO_PEERSEC` on a connected `AF_UNIX` socket.
    ///
    /// Returns `Ok(None)` when the running kernel has no LSM supporting
    /// `SO_PEERSEC` (`ENOPROTOOPT` / `EOPNOTSUPP`) or returns an empty context.
    pub fn query_peer_sec(fd: BorrowedFd<'_>) -> io::Result<Option<String>> {
        let mut buf = vec![0_u8; MAX_PEERSEC_LEN];
        let mut len = libc::socklen_t::try_from(buf.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "peersec buf overflow"))?;
        // SAFETY: `buf` is writable for `len` bytes as required by `getsockopt(2)`.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERSEC,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::ENODATA)
            ) {
                return Ok(None);
            }
            return Err(err);
        }
        let actual_len = usize::try_from(len).unwrap_or(0).min(buf.len());
        let raw = &buf[..actual_len];
        let trimmed = match raw.iter().position(|&b| b == 0) {
            Some(nul) => &raw[..nul],
            None => raw,
        };
        if trimmed.is_empty() {
            return Ok(None);
        }
        let text = String::from_utf8_lossy(trimmed).into_owned();
        Ok(Some(text))
    }

    /// Query `SO_PEERCRED` and `SO_PEERSEC` and enforce `policy` on `fd`.
    pub fn verify_peer(
        fd: BorrowedFd<'_>,
        policy: &PeerAuthPolicy,
    ) -> Result<PeerCredentials, HolderError> {
        let (pid, uid, gid) = query_peer_cred(fd)?;
        let selinux_context = query_peer_sec(fd)?;
        let creds = PeerCredentials {
            pid,
            uid,
            gid,
            selinux_context,
        };
        evaluate_peer_policy(&creds, policy)?;
        Ok(creds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selinux_context_matching_handles_full_and_type_level_forms() {
        assert!(selinux_context_matches(
            "system_u:system_r:metal_worker_t:s0:c412,c819",
            "metal_worker_t:s0:c412,c819"
        ));
        assert!(selinux_context_matches(
            "system_u:system_r:metal_worker_t:s0:c412,c819\0",
            "metal_worker_t:s0:c412,c819"
        ));
        assert!(selinux_context_matches(
            "system_u:system_r:metal_worker_t:s0:c412,c819",
            "system_u:system_r:metal_worker_t:s0:c412,c819"
        ));
        // Wrong MCS categories must fail.
        assert!(!selinux_context_matches(
            "system_u:system_r:metal_worker_t:s0:c412,c820",
            "metal_worker_t:s0:c412,c819"
        ));
        // Wrong domain type must fail.
        assert!(!selinux_context_matches(
            "system_u:system_r:container_t:s0:c412,c819",
            "metal_worker_t:s0:c412,c819"
        ));
        // Empty context must fail.
        assert!(!selinux_context_matches("", "metal_worker_t:s0:c412,c819"));
    }

    #[test]
    fn production_policy_rejects_wrong_uid_and_missing_or_wrong_selinux() {
        let policy = PeerAuthPolicy::production();

        let valid = PeerCredentials {
            pid: 100,
            uid: 0,
            gid: 0,
            selinux_context: Some("system_u:system_r:metal_worker_t:s0:c412,c819".to_owned()),
        };
        assert!(evaluate_peer_policy(&valid, &policy).is_ok());

        let wrong_uid = PeerCredentials {
            uid: 1000,
            ..valid.clone()
        };
        assert!(matches!(
            evaluate_peer_policy(&wrong_uid, &policy),
            Err(HolderError::PeerAuthDenied(_))
        ));

        let missing_selinux = PeerCredentials {
            selinux_context: None,
            ..valid.clone()
        };
        assert!(matches!(
            evaluate_peer_policy(&missing_selinux, &policy),
            Err(HolderError::PeerAuthDenied(_))
        ));

        let wrong_selinux = PeerCredentials {
            selinux_context: Some("system_u:system_r:unconfined_t:s0".to_owned()),
            ..valid
        };
        assert!(matches!(
            evaluate_peer_policy(&wrong_selinux, &policy),
            Err(HolderError::PeerAuthDenied(_))
        ));
    }
}
