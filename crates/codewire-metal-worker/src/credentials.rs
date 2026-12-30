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

use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::error::WorkerError;

const CREDENTIAL_SALT_LEN: usize = 16;

/// Salted SHA-256 digest of a single scoped VM bearer token.
///
/// Persisted in `<state_root>/control/vms/<vm_id>.json` so attestation after a
/// `cw-metal-worker` restart verifies tokens in constant time without ever
/// storing plaintext tokens on disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaltedTokenHash {
    pub salt_hex: String,
    pub hash_hex: String,
}

impl SaltedTokenHash {
    /// Hash `token` with a fresh 128-bit cryptographic random salt.
    pub fn from_plaintext(token: &str) -> Self {
        let mut salt = [0_u8; CREDENTIAL_SALT_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let digest = salted_sha256(&salt, token.as_bytes());
        Self {
            salt_hex: hex_encode(&salt),
            hash_hex: hex_encode(&digest),
        }
    }

    /// Verify `candidate` in constant time against this salted SHA-256 digest.
    pub fn verify(&self, candidate: &str) -> bool {
        let Some(salt) = hex_decode_exact::<CREDENTIAL_SALT_LEN>(&self.salt_hex) else {
            return false;
        };
        let Some(expected) = hex_decode_exact::<32>(&self.hash_hex) else {
            return false;
        };
        let actual = salted_sha256(&salt, candidate.as_bytes());
        bool::from(expected.ct_eq(&actual))
    }
}

/// Salted credential digests exported from [`ScopedVmCredentials`] for
/// worker-only control manifest persistence. Contains zero plaintext secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedCredentialHashes {
    pub daemon_token: SaltedTokenHash,
    pub egress_token: SaltedTokenHash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_api_token: Option<SaltedTokenHash>,
}

/// Scoped per-VM credential material materialized on disk plus its salted
/// SHA-256 digests for constant-time attestation checks.
#[derive(Clone, Debug)]
pub struct ScopedVmCredentials {
    dir: PathBuf,
    daemon_token: SaltedTokenHash,
    egress_token: SaltedTokenHash,
    sandbox_api_token: Option<SaltedTokenHash>,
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
        owner_uid: u32,
        owner_gid: u32,
    ) -> Result<Self, WorkerError> {
        Self::materialize_with_sandbox_api_token(
            vm_state_dir,
            daemon_token,
            egress_token,
            None,
            owner_uid,
            owner_gid,
        )
    }

    /// Materialize per-VM `daemon.token`, `egress.token`, and optional
    /// host-only `sandbox_api.token` (#8587) under `<vm_state_dir>/credentials`
    /// with strict `0700`/`0600` root-owned permissions.
    pub fn materialize_with_sandbox_api_token(
        vm_state_dir: &Path,
        daemon_token: &str,
        egress_token: &str,
        sandbox_api_token: Option<&str>,
        _owner_uid: u32,
        _owner_gid: u32,
    ) -> Result<Self, WorkerError> {
        if daemon_token.is_empty() || egress_token.is_empty() {
            return Err(WorkerError::InvalidRequest(
                "per-VM daemon_token and egress_token must be non-empty".into(),
            ));
        }
        let sandbox_api_token = sandbox_api_token.map(str::trim).filter(|s| !s.is_empty());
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
        let sandbox_api_token = if let Some(tok) = sandbox_api_token {
            write_secret_file(&dir.join("sandbox_api.token"), tok.as_bytes())?;
            Some(SaltedTokenHash::from_plaintext(tok))
        } else {
            None
        };

        Ok(Self {
            dir,
            daemon_token: SaltedTokenHash::from_plaintext(daemon_token),
            egress_token: SaltedTokenHash::from_plaintext(egress_token),
            sandbox_api_token,
        })
    }

    /// Reconstruct [`ScopedVmCredentials`] for an adopted live VM strictly from
    /// the salted SHA-256 digests persisted in its worker-only control manifest.
    pub fn from_persisted_hashes(vm_state_dir: &Path, hashes: PersistedCredentialHashes) -> Self {
        Self {
            dir: vm_state_dir.join("credentials"),
            daemon_token: hashes.daemon_token,
            egress_token: hashes.egress_token,
            sandbox_api_token: hashes.sandbox_api_token,
        }
    }

    /// Export ONLY the salted SHA-256 digests for persistence in
    /// `<state_root>/control/vms/<vm_id>.json` (zero plaintext secrets).
    pub fn persisted_hashes(&self) -> PersistedCredentialHashes {
        PersistedCredentialHashes {
            daemon_token: self.daemon_token.clone(),
            egress_token: self.egress_token.clone(),
            sandbox_api_token: self.sandbox_api_token.clone(),
        }
    }

    /// Verify a presented daemon token in constant time against this VM's
    /// scoped token digest.
    pub fn verify_daemon_token(&self, candidate: &str) -> bool {
        self.daemon_token.verify(candidate)
    }

    /// Verify a presented egress token in constant time against this VM's
    /// scoped egress token digest.
    pub fn verify_egress_token(&self, candidate: &str) -> bool {
        self.egress_token.verify(candidate)
    }

    /// Verify a presented host-only Sandbox API proxy token in constant time
    /// against this VM's scoped token digest (#8587).
    pub fn verify_sandbox_api_token(&self, candidate: &str) -> bool {
        self.sandbox_api_token
            .as_ref()
            .is_some_and(|expected| expected.verify(candidate))
    }

    /// Reads the root-owned host-only `sandbox_api.token` for `cw-metal-worker`'s
    /// `<vsock_socket>_7785` proxy (#8587). Never passed into the guest VM.
    pub fn read_sandbox_api_token(&self) -> Result<Option<Zeroizing<String>>, WorkerError> {
        if self.sandbox_api_token.is_none() {
            return Ok(None);
        }
        let path = self.dir.join("sandbox_api.token");
        let raw = fs::read_to_string(&path)
            .map_err(|err| WorkerError::Credentials(format!("read {}: {err}", path.display())))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        Ok(Some(Zeroizing::new(trimmed.to_owned())))
    }

    /// Reads the VM's scoped `daemon.token` so `cw-metal-worker`'s host-side
    /// direct-UDP tailnet can fetch and refresh `WorkspaceAccess` (#8109).
    pub fn read_daemon_token(&self) -> Result<Zeroizing<String>, WorkerError> {
        let path = self.dir.join("daemon.token");
        let raw = fs::read_to_string(&path)
            .map_err(|err| WorkerError::Credentials(format!("read {}: {err}", path.display())))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(WorkerError::Credentials(format!(
                "{} is empty",
                path.display()
            )));
        }
        Ok(Zeroizing::new(trimmed.to_owned()))
    }

    /// Overwrite and remove the VM's credential files on teardown without
    /// following symlinks.
    pub fn wipe(self) {
        for name in ["daemon.token", "egress.token", "sandbox_api.token"] {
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

fn salted_sha256(salt: &[u8; CREDENTIAL_SALT_LEN], input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(input);
    hasher.finalize().into()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_exact<const N: usize>(hex: &str) -> Option<[u8; N]> {
    if hex.len() != N * 2 {
        return None;
    }
    let mut out = [0_u8; N];
    let bytes = hex.as_bytes();
    for i in 0..N {
        let hi = decode_nibble(bytes[i * 2])?;
        let lo = decode_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn decode_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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
