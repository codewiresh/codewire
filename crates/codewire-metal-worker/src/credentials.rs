//! Per-VM scoped daemon and egress credentials (#8109).
//!
//! Each VM receives its own `0600` credential files inside its private state
//! directory, owned by its unprivileged UID/GID. Tokens are hashed with
//! SHA-256 in memory and verified in constant time (`subtle::ConstantTimeEq`)
//! so raw secrets are never retained in manager state or logs.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::error::WorkerError;

/// Scoped per-VM credential material materialized on disk plus its SHA-256
/// digest for constant-time attestation checks.
#[derive(Clone, Debug)]
pub struct ScopedVmCredentials {
    dir: PathBuf,
    daemon_token_sha256: [u8; 32],
    egress_token_sha256: [u8; 32],
}

impl ScopedVmCredentials {
    /// Materialize per-VM `daemon.token` and `egress.token` under
    /// `<vm_state_dir>/credentials` with strict `0700`/`0600` permissions,
    /// kept root-owned (`0:0`) so the unprivileged VMM UID cannot read,
    /// unlink, or symlink-replace credential files on disk.
    pub fn materialize(
        vm_state_dir: &Path,
        daemon_token: &str,
        egress_token: &str,
        _owner_uid: u32,
        _owner_gid: u32,
    ) -> Result<Self, WorkerError> {
        if daemon_token.is_empty() || egress_token.is_empty() {
            return Err(WorkerError::InvalidRequest(
                "per-VM daemon_token and egress_token must be non-empty".into(),
            ));
        }
        let dir = vm_state_dir.join("credentials");
        fs::create_dir_all(&dir)
            .map_err(|err| WorkerError::Credentials(format!("create {}: {err}", dir.display())))?;
        chown_if_root(&dir, 0, 0)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .map_err(|err| WorkerError::Credentials(format!("chmod {}: {err}", dir.display())))?;

        let daemon_path = dir.join("daemon.token");
        let egress_path = dir.join("egress.token");
        write_secret_file(&daemon_path, daemon_token.as_bytes())?;
        write_secret_file(&egress_path, egress_token.as_bytes())?;

        Ok(Self {
            dir,
            daemon_token_sha256: sha256_bytes(daemon_token.as_bytes()),
            egress_token_sha256: sha256_bytes(egress_token.as_bytes()),
        })
    }

    /// Verify a presented daemon token in constant time against this VM's
    /// scoped token digest.
    pub fn verify_daemon_token(&self, candidate: &str) -> bool {
        let candidate_hash = sha256_bytes(candidate.as_bytes());
        bool::from(self.daemon_token_sha256.ct_eq(&candidate_hash))
    }

    /// Verify a presented egress token in constant time against this VM's
    /// scoped egress token digest.
    pub fn verify_egress_token(&self, candidate: &str) -> bool {
        let candidate_hash = sha256_bytes(candidate.as_bytes());
        bool::from(self.egress_token_sha256.ct_eq(&candidate_hash))
    }

    /// Overwrite and remove the VM's credential files on teardown without
    /// following symlinks.
    pub fn wipe(self) {
        for name in ["daemon.token", "egress.token"] {
            #[cfg(target_os = "linux")]
            {
                // Best-effort O_NOFOLLOW fd-based overwrite and unlink; refuses
                // symlinks and hardlinks so teardown can never clobber outside files.
                let _ = crate::fs_guard::wipe_regular_no_follow(&self.dir, name);
            }
            #[cfg(not(target_os = "linux"))]
            {
                let path = self.dir.join(name);
                if let Ok(meta) = fs::symlink_metadata(&path)
                    && meta.file_type().is_file()
                {
                    let zeros = vec![0_u8; usize::try_from(meta.len()).unwrap_or(64).min(4096)];
                    let _ = fs::write(&path, zeros);
                }
                let _ = fs::remove_file(&path);
            }
        }
        // Best-effort remove empty credentials directory.
        let _ = fs::remove_dir(&self.dir);
    }
}

/// Constant-time bearer token check for the worker control API.
pub fn constant_time_token_eq(expected: &str, presented: &str) -> bool {
    let a = sha256_bytes(expected.as_bytes());
    let b = sha256_bytes(presented.as_bytes());
    bool::from(a.ct_eq(&b))
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.finalize().into()
}

/// Change ownership of `path` to `(uid, gid)` when the worker process runs as
/// root (`euid == 0`) using an `O_NOFOLLOW` pinned descriptor (`fchown`) rather
/// than path-based `chown(2)`. Refuses symlinks and hardlinks even when running
/// unprivileged in tests.
pub(crate) fn chown_if_root(path: &Path, uid: u32, gid: u32) -> Result<(), WorkerError> {
    #[cfg(target_os = "linux")]
    {
        crate::fs_guard::chown_no_follow_if_root(path, uid, gid).map_err(|err| {
            WorkerError::Credentials(format!("fchown {} to {uid}:{gid}: {err}", path.display()))
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, uid, gid);
    }
    Ok(())
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), WorkerError> {
    #[cfg(target_os = "linux")]
    let mut file = crate::fs_guard::open_create_regular_no_follow(path, 0o600, true)
        .map_err(|err| WorkerError::Credentials(format!("open {}: {err}", path.display())))?;
    #[cfg(not(target_os = "linux"))]
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| WorkerError::Credentials(format!("open {}: {err}", path.display())))?;
    file.write_all(bytes)
        .map_err(|err| WorkerError::Credentials(format!("write {}: {err}", path.display())))?;
    Ok(())
}
