//! Host-only one-shot staging files for Cloud Hypervisor live migration
//! (#8023): delivers ephemeral per-operation mTLS credentials and send
//! requests into the memory-backed `/codewire/run` emptyDir over Kubernetes
//! `pods/exec` stdin (`0600`, `O_NOFOLLOW`, atomic rename, consumed and
//! unlinked immediately on read), avoiding Kubernetes Secrets and keeping the
//! `codewire-orchestration-direct-warm-pool` VAP volume allowlist unchanged.

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::LiveMigrationError;
use super::mtls::MigrationTlsBundle;

/// File name under `/codewire/run` where `cw __pod-runtime-stage-live-migration-receive`
/// stages the target's one-shot mTLS bundle.
pub const LIVE_MIGRATION_RECEIVE_FILE_NAME: &str = "live-migration-receive.json";
/// Optional path override for tests.
pub const LIVE_MIGRATION_RECEIVE_FILE_ENV: &str = "CODEWIRE_LIVE_MIGRATION_RECEIVE_FILE";

/// File name under `/codewire/run` where `cw __pod-runtime-stage-live-migration-send`
/// stages the source's one-shot live-migration send request.
pub const LIVE_MIGRATION_SEND_FILE_NAME: &str = "live-migration-send.json";
/// Optional path override for tests.
pub const LIVE_MIGRATION_SEND_FILE_ENV: &str = "CODEWIRE_LIVE_MIGRATION_SEND_FILE";

/// Upper bound on a staged live-migration JSON file (ephemeral CA + leaf cert +
/// leaf key + metadata).
pub const MAX_STAGED_MIGRATION_FILE_BYTES: usize = 128 * 1024;

/// Maximum time a `receive-migration` target Pod waits for orchestration to
/// stage its ephemeral mTLS bundle into `/codewire/run`.
pub const RECEIVE_TLS_WAIT_TIMEOUT: Duration = Duration::from_secs(60);

/// Poll interval while waiting for `/codewire/run/live-migration-receive.json`.
pub const RECEIVE_TLS_POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StagedReceiveWire {
    operation_generation: u64,
    ca_cert_pem: String,
    leaf_cert_pem: String,
    leaf_key_pem: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StagedSendWire {
    operation_generation: u64,
    target_addr: String,
    ca_cert_pem: String,
    leaf_cert_pem: String,
    leaf_key_pem: String,
    #[serde(default)]
    expected_target_cert_sha256: Option<String>,
}

/// Validated one-shot target mTLS bundle staged into `/codewire/run`.
#[derive(Clone)]
pub struct StagedLiveMigrationReceive {
    pub operation_generation: u64,
    pub tls_bundle: MigrationTlsBundle,
}

impl std::fmt::Debug for StagedLiveMigrationReceive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedLiveMigrationReceive")
            .field("operation_generation", &self.operation_generation)
            .field("tls_bundle", &self.tls_bundle)
            .finish()
    }
}

impl StagedLiveMigrationReceive {
    pub fn from_json_str(raw: &str) -> Result<Self, LiveMigrationError> {
        let wire: StagedReceiveWire = serde_json::from_str(raw)
            .map_err(|_| LiveMigrationError::InvalidTlsMaterial("invalid receive staging JSON"))?;
        if wire.operation_generation == 0 {
            return Err(LiveMigrationError::InvalidGeneration);
        }
        let tls_bundle = MigrationTlsBundle {
            ca_cert_pem: wire.ca_cert_pem,
            leaf_cert_pem: wire.leaf_cert_pem,
            leaf_key_pem: Zeroizing::new(wire.leaf_key_pem),
        };
        // Validate leaf certificate PEM structure before admitting.
        let _ = tls_bundle.leaf_cert_sha256()?;
        if tls_bundle.ca_cert_pem.trim().is_empty() || tls_bundle.leaf_key_pem.trim().is_empty() {
            return Err(LiveMigrationError::InvalidTlsMaterial(
                "empty CA or leaf key PEM",
            ));
        }
        Ok(Self {
            operation_generation: wire.operation_generation,
            tls_bundle,
        })
    }

    /// Consumes and unlinks a staged receive file if present. Returns
    /// `Ok(None)` when the file does not exist yet.
    pub fn try_consume_from_file(path: &Path) -> Result<Option<Self>, LiveMigrationError> {
        let raw = match std::fs::read_to_string(path) {
            Ok(raw) => Zeroizing::new(raw),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        // Always unlink immediately so ephemeral key material is single-use.
        let _ = std::fs::remove_file(path);
        Self::from_json_str(&raw).map(Some)
    }
}

/// Validated one-shot source live-migration send request staged into
/// `/codewire/run`.
#[derive(Clone)]
pub struct StagedLiveMigrationSend {
    pub operation_generation: u64,
    pub target_addr: SocketAddr,
    pub tls_bundle: MigrationTlsBundle,
    pub expected_target_cert_sha256: Option<String>,
}

impl std::fmt::Debug for StagedLiveMigrationSend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedLiveMigrationSend")
            .field("operation_generation", &self.operation_generation)
            .field("target_addr", &self.target_addr)
            .field("tls_bundle", &self.tls_bundle)
            .field(
                "expected_target_cert_sha256",
                &self.expected_target_cert_sha256,
            )
            .finish()
    }
}

impl StagedLiveMigrationSend {
    pub fn from_json_str(raw: &str) -> Result<Self, LiveMigrationError> {
        let wire: StagedSendWire = serde_json::from_str(raw)
            .map_err(|_| LiveMigrationError::InvalidTlsMaterial("invalid send staging JSON"))?;
        if wire.operation_generation == 0 {
            return Err(LiveMigrationError::InvalidGeneration);
        }
        let target_addr: SocketAddr = wire
            .target_addr
            .parse()
            .map_err(|_| LiveMigrationError::InvalidTlsMaterial("invalid target_addr"))?;
        if target_addr.port() == 0 {
            return Err(LiveMigrationError::InvalidTlsMaterial(
                "target_addr port must be non-zero",
            ));
        }
        if let Some(pin) = wire.expected_target_cert_sha256.as_deref()
            && !is_valid_sha256_hex(pin)
        {
            return Err(LiveMigrationError::InvalidTlsMaterial(
                "expected_target_cert_sha256 must be 64 lowercase hex characters",
            ));
        }
        let tls_bundle = MigrationTlsBundle {
            ca_cert_pem: wire.ca_cert_pem,
            leaf_cert_pem: wire.leaf_cert_pem,
            leaf_key_pem: Zeroizing::new(wire.leaf_key_pem),
        };
        let _ = tls_bundle.leaf_cert_sha256()?;
        if tls_bundle.ca_cert_pem.trim().is_empty() || tls_bundle.leaf_key_pem.trim().is_empty() {
            return Err(LiveMigrationError::InvalidTlsMaterial(
                "empty CA or leaf key PEM",
            ));
        }
        Ok(Self {
            operation_generation: wire.operation_generation,
            target_addr,
            tls_bundle,
            expected_target_cert_sha256: wire.expected_target_cert_sha256,
        })
    }

    /// Consumes and unlinks a staged send file if present. Returns `Ok(None)`
    /// when no migration has been triggered.
    pub fn try_consume_from_file(path: &Path) -> Result<Option<Self>, LiveMigrationError> {
        let raw = match std::fs::read_to_string(path) {
            Ok(raw) => Zeroizing::new(raw),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        // Always unlink immediately so ephemeral key material is single-use.
        let _ = std::fs::remove_file(path);
        Self::from_json_str(&raw).map(Some)
    }
}

/// Validates a target receive-migration JSON payload from `reader` and stages
/// it atomically at `target_path` (`0600`, `O_NOFOLLOW`, refusing symlinked
/// parent directories or targets).
pub fn stage_receive_from_reader<R: Read>(
    reader: R,
    target_path: &Path,
) -> Result<(), LiveMigrationError> {
    let raw = read_bounded_stdin_utf8(reader)?;
    let _validated = StagedLiveMigrationReceive::from_json_str(&raw)?;
    atomic_write_staged_file(&raw, target_path)
}

/// Validates a source send-migration JSON payload from `reader` and stages it
/// atomically at `target_path` (`0600`, `O_NOFOLLOW`, refusing symlinked
/// parent directories or targets).
pub fn stage_send_from_reader<R: Read>(
    reader: R,
    target_path: &Path,
) -> Result<(), LiveMigrationError> {
    let raw = read_bounded_stdin_utf8(reader)?;
    let _validated = StagedLiveMigrationSend::from_json_str(&raw)?;
    atomic_write_staged_file(&raw, target_path)
}

fn read_bounded_stdin_utf8<R: Read>(reader: R) -> Result<Zeroizing<String>, LiveMigrationError> {
    let mut raw_bytes = Zeroizing::new(Vec::new());
    reader
        .take((MAX_STAGED_MIGRATION_FILE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut raw_bytes)?;
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_STAGED_MIGRATION_FILE_BYTES {
        return Err(LiveMigrationError::InvalidTlsMaterial(
            "staged live migration payload size out of bounds",
        ));
    }
    let raw_str = String::from_utf8(raw_bytes.to_vec()).map_err(|_| {
        LiveMigrationError::InvalidTlsMaterial("staged live migration payload is not UTF-8")
    })?;
    Ok(Zeroizing::new(raw_str))
}

fn atomic_write_staged_file(raw_str: &str, target_path: &Path) -> Result<(), LiveMigrationError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let parent = target_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "staged path has no parent"))?;
    let parent_meta = std::fs::symlink_metadata(parent)?;
    if !parent_meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staged parent is not a directory",
        )
        .into());
    }
    if let Ok(target_meta) = std::fs::symlink_metadata(target_path)
        && target_meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to overwrite symlinked staged path",
        )
        .into());
    }
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid staged filename"))?;
    let staged_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&staged_path);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&staged_path)?;
    if let Err(error) = file
        .write_all(raw_str.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(&staged_path);
        return Err(error.into());
    }
    drop(file);
    if let Err(error) = std::fs::rename(&staged_path, target_path) {
        let _ = std::fs::remove_file(&staged_path);
        return Err(error.into());
    }
    Ok(())
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
