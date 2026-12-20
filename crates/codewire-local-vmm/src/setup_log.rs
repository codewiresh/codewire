//! Owner-only `0600` local-VM setup logs (`install_command` / `startup_script`)
//! kept under `<engine_root>/setup-logs/` (#5475).
//!
//! Separate from `logs/supervisor.log` and `logs/runner-*.log`, which remain
//! strictly closed codes and identifiers only.

use std::io::{self, Read as _};
use std::path::Path;
use std::time::Duration;

use codewire_vmm_guest_probe::setup_log::{
    MAX_SETUP_LOG_FILE_BYTES, SETUP_LOG_HEADER_LEN, SetupLogError, SetupLogFrame, SetupLogRequest,
};
pub use codewire_vmm_guest_probe::setup_log::{
    SetupExitStatus, SetupLogRecord, SetupPhase, last_lines, sanitize_terminal_output,
};
use codewire_vmm_guest_probe::{GUEST_PROGRESS_VSOCK_PORT, PROGRESS_CHALLENGE_LEN};
use rand::RngCore as _;
use rand::rngs::OsRng;
use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use uuid::Uuid;

use crate::host::path::{PathError, PrivateRoot};
use crate::hybrid_vsock::HybridVsockTarget;
use crate::supervisor_config::NativeRuntimeConfig;

/// Directory under the engine state root that holds `0600` setup logs.
pub const SETUP_LOG_DIRECTORY: &str = "setup-logs";

/// File name for an existing environment's setup log.
pub fn environment_setup_log_name(environment_id: Uuid) -> String {
    format!("env-{environment_id}.log")
}

/// File name for a failed create's retained setup log, when `name` is a safe
/// single path segment.
pub fn failed_create_setup_log_name(name: &str) -> Option<String> {
    if name.is_empty()
        || name.len() > 128
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return None;
    }
    Some(format!("failed-create-{name}.log"))
}

/// Persists `record` into `<engine_root>/setup-logs/env-<environment_id>.log`
/// with mode `0600` inside a mode `0700` directory.
pub fn write_environment_setup_log(
    engine_root: &PrivateRoot,
    environment_id: Uuid,
    record: &SetupLogRecord,
) -> Result<(), SetupLogStoreError> {
    let directory = Path::new(SETUP_LOG_DIRECTORY);
    engine_root.ensure_dir(directory, 0o700)?;
    let dir = engine_root.open_private_directory(directory, 0o700)?;
    let encoded = record.encode_file()?;
    dir.atomic_replace(
        Path::new(&environment_setup_log_name(environment_id)),
        &encoded,
        0o600,
    )?;
    Ok(())
}

/// Moves a failed create's setup log to `failed-create-<name>.log` before the
/// environment is rolled back. Removes any stale failed-create log if this
/// attempt left none. Best effort: never blocks rollback.
pub(crate) fn keep_failed_create_setup_log(
    engine_root: &PrivateRoot,
    environment_id: Uuid,
    name: &str,
) {
    let Some(kept) = failed_create_setup_log_name(name) else {
        return;
    };
    let Ok(dir) = engine_root.open_private_directory(Path::new(SETUP_LOG_DIRECTORY), 0o700) else {
        return;
    };
    let source = environment_setup_log_name(environment_id);
    let moved = dir.rename_private_regular(Path::new(&source), Path::new(&kept), 0o600);
    if !matches!(moved, Ok(true)) {
        // Stale log from an earlier failed create must not be attributed to
        // this attempt; ignore NotFound.
        let _ = dir.remove_private_regular(Path::new(&kept), 0o600);
    }
}

/// Removes a failed-create setup log (for example once a later create of
/// `name` succeeds). Best effort.
pub(crate) fn remove_failed_create_setup_log(engine_root: &PrivateRoot, name: &str) {
    let Some(kept) = failed_create_setup_log_name(name) else {
        return;
    };
    let Ok(dir) = engine_root.open_private_directory(Path::new(SETUP_LOG_DIRECTORY), 0o700) else {
        return;
    };
    // Best-effort cleanup; absence is expected when no prior create failed.
    let _ = dir.remove_private_regular(Path::new(&kept), 0o600);
}

/// Removes an environment's setup log on delete. Best effort.
pub(crate) fn remove_environment_setup_log(engine_root: &PrivateRoot, environment_id: Uuid) {
    let Ok(dir) = engine_root.open_private_directory(Path::new(SETUP_LOG_DIRECTORY), 0o700) else {
        return;
    };
    let name = environment_setup_log_name(environment_id);
    // Best-effort cleanup; absence is expected when no setup command ran.
    let _ = dir.remove_private_regular(Path::new(&name), 0o600);
}

/// Reads an existing environment's `0600` setup log, if present.
pub fn read_environment_setup_log(
    engine_root: &PrivateRoot,
    environment_id: Uuid,
) -> Result<Option<SetupLogRecord>, SetupLogStoreError> {
    read_named_setup_log(engine_root, &environment_setup_log_name(environment_id))
}

/// Reads a failed create's retained `0600` setup log, if present.
pub fn read_failed_create_setup_log(
    engine_root: &PrivateRoot,
    name: &str,
) -> Result<Option<SetupLogRecord>, SetupLogStoreError> {
    let Some(file_name) = failed_create_setup_log_name(name) else {
        return Ok(None);
    };
    read_named_setup_log(engine_root, &file_name)
}

/// Reads an environment's setup log using the runtime config without starting
/// the supervisor.
pub fn read_setup_log_for_environment(
    config: &NativeRuntimeConfig,
    environment_id: Uuid,
) -> Result<Option<SetupLogRecord>, SetupLogStoreError> {
    let Some(engine) = open_engine_root_if_exists(config)? else {
        return Ok(None);
    };
    read_environment_setup_log(&engine, environment_id)
}

/// Reads a failed create's setup log using the runtime config without starting
/// the supervisor.
pub fn read_setup_log_for_failed_create(
    config: &NativeRuntimeConfig,
    name: &str,
) -> Result<Option<SetupLogRecord>, SetupLogStoreError> {
    let Some(engine) = open_engine_root_if_exists(config)? else {
        return Ok(None);
    };
    read_failed_create_setup_log(&engine, name)
}

/// Whether a failed-create setup log exists for `name` in the local runtime
/// state root, without starting the supervisor.
pub fn has_failed_create_setup_log(config: &NativeRuntimeConfig, name: &str) -> bool {
    matches!(read_setup_log_for_failed_create(config, name), Ok(Some(_)))
}

fn open_engine_root_if_exists(
    config: &NativeRuntimeConfig,
) -> Result<Option<PrivateRoot>, SetupLogStoreError> {
    let path = config.root.join(crate::engine_root::ENGINE_DIRECTORY);
    match PrivateRoot::open(&path) {
        Ok(root) => Ok(Some(root)),
        Err(error) if crate::state::path_error_is_not_found(&error) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn read_named_setup_log(
    engine_root: &PrivateRoot,
    file_name: &str,
) -> Result<Option<SetupLogRecord>, SetupLogStoreError> {
    let dir = match engine_root.open_private_directory(Path::new(SETUP_LOG_DIRECTORY), 0o700) {
        Ok(dir) => dir,
        Err(error) if crate::state::path_error_is_not_found(&error) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let file = match dir.open_regular(Path::new(file_name), false, None, false, Some(0o600)) {
        Ok(file) => file,
        Err(error) if crate::state::path_error_is_not_found(&error) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    let max_read = u64::try_from(MAX_SETUP_LOG_FILE_BYTES + 1).unwrap_or(u64::MAX);
    file.into_file().take(max_read).read_to_end(&mut bytes)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    Ok(Some(SetupLogRecord::decode_file(&bytes)?))
}

/// Fetches the bounded setup log from the guest over `GUEST_PROGRESS_VSOCK_PORT`
/// using the per-boot HMAC token. Returns `None` if the guest has no setup log,
/// is an older guest image, or does not answer within `timeout`.
pub(crate) async fn fetch_guest_setup_log(
    hybrid: &HybridVsockTarget,
    vm_id: Uuid,
    generation: u64,
    token: &str,
    timeout: Duration,
) -> Option<SetupLogRecord> {
    tokio::time::timeout(timeout, async {
        let mut stream = hybrid
            .connect_guest_port(GUEST_PROGRESS_VSOCK_PORT)
            .await
            .ok()?;
        let mut challenge = [0_u8; PROGRESS_CHALLENGE_LEN];
        while challenge.iter().all(|byte| *byte == 0) {
            OsRng.fill_bytes(&mut challenge);
        }
        let request = SetupLogRequest {
            vm_id,
            generation,
            challenge,
        };
        stream.write_all(&request.encode()).await.ok()?;
        stream.flush().await.ok()?;

        let mut header = [0_u8; SETUP_LOG_HEADER_LEN];
        stream.read_exact(&mut header).await.ok()?;
        let payload_len = SetupLogFrame::declared_payload_len(&header).ok()?;
        let mut payload = vec![0_u8; payload_len];
        if payload_len > 0 {
            stream.read_exact(&mut payload).await.ok()?;
        }
        let frame =
            SetupLogFrame::decode(&header, &payload, &challenge, token, vm_id, generation).ok()?;
        frame.record
    })
    .await
    .ok()
    .flatten()
}

#[derive(Debug, Error)]
pub enum SetupLogStoreError {
    #[error("setup log path validation failed")]
    Path(#[from] PathError),
    #[error("setup log codec failed")]
    Codec(#[from] SetupLogError),
    #[error("setup log I/O failed")]
    Io(#[from] io::Error),
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn test_root() -> (tempfile::TempDir, PrivateRoot) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join(crate::engine_root::ENGINE_DIRECTORY);
        let root = PrivateRoot::create(&path).unwrap();
        (dir, root)
    }

    #[test]
    fn write_read_keep_failed_create_and_remove_enforce_0600_and_0700() {
        let (_dir, root) = test_root();
        let env_id = Uuid::new_v4();
        let record = SetupLogRecord {
            phase: SetupPhase::Install,
            status: SetupExitStatus::Exited(127),
            truncated: false,
            output: b"sh: 1: missing-pkg: not found\n".to_vec(),
        };

        write_environment_setup_log(&root, env_id, &record).unwrap();
        let dir_path = root.path().join(SETUP_LOG_DIRECTORY);
        assert_eq!(
            std::fs::metadata(&dir_path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let file_path = dir_path.join(environment_setup_log_name(env_id));
        assert_eq!(
            std::fs::metadata(&file_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            read_environment_setup_log(&root, env_id).unwrap(),
            Some(record.clone())
        );

        keep_failed_create_setup_log(&root, env_id, "app");
        assert_eq!(read_environment_setup_log(&root, env_id).unwrap(), None);
        assert_eq!(
            read_failed_create_setup_log(&root, "app").unwrap(),
            Some(record)
        );

        // A later failed create with no setup log removes the stale one.
        keep_failed_create_setup_log(&root, Uuid::new_v4(), "app");
        assert_eq!(read_failed_create_setup_log(&root, "app").unwrap(), None);
    }

    #[test]
    fn failed_create_name_rejects_traversal() {
        assert_eq!(failed_create_setup_log_name("../escape"), None);
        assert_eq!(failed_create_setup_log_name("a/b"), None);
        assert_eq!(failed_create_setup_log_name(".."), None);
        assert_eq!(failed_create_setup_log_name(""), None);
        assert_eq!(
            failed_create_setup_log_name("my-app_1"),
            Some("failed-create-my-app_1.log".to_owned())
        );
    }

    #[tokio::test]
    async fn fetch_guest_setup_log_roundtrips_over_hybrid_vsock_and_rejects_tampering() {
        use tokio::io::{AsyncBufReadExt as _, BufReader};

        use crate::host::path::set_socket_private;

        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("vsock.sock");
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let _identity = set_socket_private(&socket_path).unwrap();
        let hybrid = HybridVsockTarget::new(socket_path, GUEST_PROGRESS_VSOCK_PORT).unwrap();

        let vm_id = Uuid::new_v4();
        let generation = 3;
        let token = "setup-log-hybrid-vsock-token-0123456789abcdef0123456789abcdef";
        let expected = SetupLogRecord {
            phase: SetupPhase::Install,
            status: SetupExitStatus::Exited(127),
            truncated: true,
            output: b"sh: 1: nonexistent-cmd: not found\n".to_vec(),
        };
        let server_record = expected.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut connect_line = String::new();
            reader.read_line(&mut connect_line).await.unwrap();
            assert_eq!(
                connect_line,
                format!("CONNECT {GUEST_PROGRESS_VSOCK_PORT}\n")
            );
            let mut stream = reader.into_inner();
            stream
                .write_all(format!("OK {GUEST_PROGRESS_VSOCK_PORT}\n").as_bytes())
                .await
                .unwrap();
            let mut raw_req = [0_u8; codewire_vmm_guest_probe::setup_log::SETUP_LOG_REQUEST_LEN];
            stream.read_exact(&mut raw_req).await.unwrap();
            let req = SetupLogRequest::decode(&raw_req).unwrap();
            assert_eq!(req.vm_id, vm_id);
            assert_eq!(req.generation, generation);
            let frame = SetupLogFrame {
                vm_id,
                generation,
                record: Some(server_record),
            }
            .encode(&req.challenge, token)
            .unwrap();
            stream.write_all(&frame).await.unwrap();
            stream.flush().await.unwrap();
        });

        let fetched =
            fetch_guest_setup_log(&hybrid, vm_id, generation, token, Duration::from_secs(2)).await;
        server.await.unwrap();
        assert_eq!(fetched, Some(expected));
    }
}
