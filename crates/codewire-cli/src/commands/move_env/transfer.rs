//! Resumable chunked archive transfer, `EnvironmentImportService` client
//! orchestration, and readiness polling for `cw move --to cloud`
//! (`docs/journeys/local-vm-export.md`).

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use codewire_client::{
    AbortImportRequest, CompleteImportRequest, EnvironmentImportState, EnvironmentImportStatus,
    GetImportStatusRequest, UploadImportPartRequest,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::environment_client::EnvironmentClient;
use crate::presentation::{CreateEnvironmentRequest, Environment};

/// Default part size for `UploadImportPart` (8 MiB, well below the server's
/// 32 MiB cap and Cloudflare's 100 MiB body limit).
pub(crate) const DEFAULT_UPLOAD_CHUNK_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
const DEFAULT_READY_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Typed import lifecycle state decoded at the wire boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImportState {
    Provisioning,
    Uploading,
    Hydrating,
    Completed,
    Failed,
    Aborted,
    Unspecified,
}

impl From<EnvironmentImportState> for ImportState {
    fn from(value: EnvironmentImportState) -> Self {
        match value {
            EnvironmentImportState::Provisioning => Self::Provisioning,
            EnvironmentImportState::Uploading => Self::Uploading,
            EnvironmentImportState::Hydrating => Self::Hydrating,
            EnvironmentImportState::Completed => Self::Completed,
            EnvironmentImportState::Failed => Self::Failed,
            EnvironmentImportState::Aborted => Self::Aborted,
            EnvironmentImportState::Unspecified => Self::Unspecified,
        }
    }
}

/// Typed status returned by `EnvironmentImportService`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImportStatus {
    pub(crate) environment_id: String,
    pub(crate) state: ImportState,
    pub(crate) archive_sha256: String,
    pub(crate) compressed_bytes: u64,
    pub(crate) received_bytes: u64,
    pub(crate) failure_code: Option<String>,
}

impl ImportStatus {
    fn from_proto(value: EnvironmentImportStatus) -> Self {
        let state = value
            .state
            .as_known()
            .map(ImportState::from)
            .unwrap_or(ImportState::Unspecified);
        Self {
            environment_id: value.environment_id,
            state,
            archive_sha256: value.archive_sha256,
            compressed_bytes: value.compressed_bytes,
            received_bytes: value.received_bytes,
            failure_code: value.failure_code,
        }
    }
}

/// Durable local pointer to an in-progress cloud import so an interrupted
/// upload resumes at the exact `received_bytes` offset without creating a
/// second cloud Sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResumeRecord {
    pub(crate) operation_id: Uuid,
    pub(crate) source_environment_id: String,
    pub(crate) org_id: String,
    pub(crate) environment_id: String,
    pub(crate) destination_name: String,
    pub(crate) request_id: String,
    pub(crate) archive_sha256: String,
    pub(crate) compressed_bytes: u64,
    pub(crate) uncompressed_bytes: u64,
    pub(crate) entry_count: u32,
    pub(crate) include_home: bool,
    pub(crate) exclude_ssh_private_keys: bool,
    pub(crate) source_arch: String,
}

/// Deterministic filename for a resume pointer keyed by
/// `(source_environment_id, org_id, destination_name)`.
pub(crate) fn resume_record_path(
    exports_dir: &Path,
    source_environment_id: &str,
    org_id: &str,
    destination_name: &str,
) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(source_environment_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(org_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(destination_name.as_bytes());
    let digest = format!("{:x}", hasher.finalize());
    exports_dir.join(format!("resume-{}.json", &digest[..16]))
}

pub(crate) fn load_resume_record(path: &Path) -> anyhow::Result<Option<ResumeRecord>> {
    match fs::read(path) {
        Ok(bytes) => {
            let record: ResumeRecord =
                serde_json::from_slice(&bytes).context("parse move resume record")?;
            Ok(Some(record))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("read move resume record"),
    }
}

pub(crate) fn save_resume_record(path: &Path, record: &ResumeRecord) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let staging = path.with_extension("json.staging");
    let _ = fs::remove_file(&staging);
    let payload = serde_json::to_vec_pretty(record)?;
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = opts
        .open(&staging)
        .context("create staging resume record")?;
    file.write_all(&payload)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&staging, path).context("commit move resume record")?;
    Ok(())
}

pub(crate) fn remove_resume_record(path: &Path) {
    let _ = fs::remove_file(path);
}

fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "export staging path is not a directory",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder.create(dir)
        }
        Err(error) => Err(error),
    }
}

/// Transport boundary for cloud environment creation, chunked import upload,
/// completion, abort, and readiness polling. Mocked in unit tests.
pub(crate) trait ImportTransport {
    fn create_environment<'a>(
        &'a self,
        org_id: &'a str,
        request: &'a CreateEnvironmentRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Environment>> + 'a>>;

    fn get_environment<'a>(
        &'a self,
        org_id: &'a str,
        environment_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Environment>> + 'a>>;

    fn get_import_status<'a>(
        &'a self,
        org_id: &'a str,
        environment_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<ImportStatus>> + 'a>>;

    fn upload_import_part<'a>(
        &'a self,
        org_id: &'a str,
        environment_id: &'a str,
        offset: u64,
        part_sha256: &'a str,
        data: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<ImportStatus>> + 'a>>;

    fn complete_import<'a>(
        &'a self,
        org_id: &'a str,
        environment_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<ImportStatus>> + 'a>>;

    fn abort_import<'a>(
        &'a self,
        org_id: &'a str,
        environment_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<ImportStatus>> + 'a>>;
}

/// Live Connect-RPC implementation backed by `EnvironmentClient`.
pub(crate) struct ClientImportTransport<'a> {
    client: &'a EnvironmentClient,
}

impl<'a> ClientImportTransport<'a> {
    pub(crate) fn new(client: &'a EnvironmentClient) -> Self {
        Self { client }
    }
}

impl ImportTransport for ClientImportTransport<'_> {
    fn create_environment<'a>(
        &'a self,
        org_id: &'a str,
        request: &'a CreateEnvironmentRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Environment>> + 'a>>
    {
        Box::pin(async move { self.client.create_environment(org_id, request).await })
    }

    fn get_environment<'a>(
        &'a self,
        org_id: &'a str,
        environment_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Environment>> + 'a>>
    {
        Box::pin(async move { self.client.get_environment(org_id, environment_id).await })
    }

    fn get_import_status<'a>(
        &'a self,
        org_id: &'a str,
        environment_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<ImportStatus>> + 'a>>
    {
        Box::pin(async move {
            let response = self
                .client
                .codewire()
                .get_import_status(GetImportStatusRequest {
                    org_id: org_id.to_owned(),
                    environment_id: environment_id.to_owned(),
                    ..Default::default()
                })
                .await
                .context("get environment import status")?;
            let status = response
                .status
                .into_option()
                .ok_or_else(|| anyhow::anyhow!("GetImportStatus returned no status"))?;
            Ok(ImportStatus::from_proto(status))
        })
    }

    fn upload_import_part<'a>(
        &'a self,
        org_id: &'a str,
        environment_id: &'a str,
        offset: u64,
        part_sha256: &'a str,
        data: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<ImportStatus>> + 'a>>
    {
        Box::pin(async move {
            let response = self
                .client
                .codewire()
                .upload_import_part(UploadImportPartRequest {
                    org_id: org_id.to_owned(),
                    environment_id: environment_id.to_owned(),
                    offset,
                    part_sha256: part_sha256.to_owned(),
                    data,
                    ..Default::default()
                })
                .await
                .context("upload archive part")?;
            let status = response
                .status
                .into_option()
                .ok_or_else(|| anyhow::anyhow!("UploadImportPart returned no status"))?;
            Ok(ImportStatus::from_proto(status))
        })
    }

    fn complete_import<'a>(
        &'a self,
        org_id: &'a str,
        environment_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<ImportStatus>> + 'a>>
    {
        Box::pin(async move {
            let response = self
                .client
                .codewire()
                .complete_import(CompleteImportRequest {
                    org_id: org_id.to_owned(),
                    environment_id: environment_id.to_owned(),
                    ..Default::default()
                })
                .await
                .context("complete environment import")?;
            let status = response
                .status
                .into_option()
                .ok_or_else(|| anyhow::anyhow!("CompleteImport returned no status"))?;
            Ok(ImportStatus::from_proto(status))
        })
    }

    fn abort_import<'a>(
        &'a self,
        org_id: &'a str,
        environment_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<ImportStatus>> + 'a>>
    {
        Box::pin(async move {
            let response = self
                .client
                .codewire()
                .abort_import(AbortImportRequest {
                    org_id: org_id.to_owned(),
                    environment_id: environment_id.to_owned(),
                    ..Default::default()
                })
                .await
                .context("abort environment import")?;
            let status = response
                .status
                .into_option()
                .ok_or_else(|| anyhow::anyhow!("AbortImport returned no status"))?;
            Ok(ImportStatus::from_proto(status))
        })
    }
}

/// Progress events emitted during a live move transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TransferProgress {
    Resuming {
        environment_id: String,
        received_bytes: u64,
        total_bytes: u64,
    },
    Created {
        environment_id: String,
    },
    UploadedPart {
        received_bytes: u64,
        total_bytes: u64,
    },
    Completing,
    Hydrating,
    WaitingReady,
}

/// Tuning parameters for chunked upload and readiness polling.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TransferConfig {
    pub(crate) chunk_bytes: usize,
    pub(crate) poll_interval: Duration,
    pub(crate) ready_timeout: Duration,
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            chunk_bytes: DEFAULT_UPLOAD_CHUNK_BYTES,
            poll_interval: DEFAULT_POLL_INTERVAL,
            ready_timeout: DEFAULT_READY_TIMEOUT,
        }
    }
}

/// Outcome of inspecting an existing local resume record against the server.
#[derive(Debug, Clone)]
pub(crate) struct ResumableImport {
    pub(crate) record: ResumeRecord,
    pub(crate) status: ImportStatus,
}

/// Check whether a prior interrupted move for `(source_environment_id, org_id,
/// destination_name)` can be resumed without re-capturing or creating a second
/// cloud Sandbox.
pub(crate) async fn check_resumable_import<T: ImportTransport>(
    transport: &T,
    exports_dir: &Path,
    source_environment_id: &str,
    org_id: &str,
    destination_name: &str,
    include_home: bool,
    exclude_ssh_private_keys: bool,
) -> anyhow::Result<Option<ResumableImport>> {
    let path = resume_record_path(exports_dir, source_environment_id, org_id, destination_name);
    let Some(record) = load_resume_record(&path)? else {
        return Ok(None);
    };
    let staged_archive = exports_dir.join(format!("{}.tar.zst", record.operation_id));
    if record.include_home != include_home
        || record.exclude_ssh_private_keys != exclude_ssh_private_keys
        || !staged_archive.is_file()
    {
        remove_resume_record(&path);
        return Ok(None);
    }

    match transport
        .get_import_status(org_id, &record.environment_id)
        .await
    {
        Ok(status) => match status.state {
            ImportState::Provisioning
            | ImportState::Uploading
            | ImportState::Hydrating
            | ImportState::Completed
                if status.archive_sha256 == record.archive_sha256 =>
            {
                Ok(Some(ResumableImport { record, status }))
            }
            _ => {
                remove_resume_record(&path);
                Ok(None)
            }
        },
        Err(_) => {
            remove_resume_record(&path);
            Ok(None)
        }
    }
}

/// Inputs for running the cloud transfer phase after local capture (or resume).
pub(crate) struct TransferRequest<'a> {
    pub(crate) org_id: &'a str,
    pub(crate) archive_path: &'a Path,
    pub(crate) resume_path: &'a Path,
    pub(crate) record: ResumeRecord,
    pub(crate) create_request: Option<&'a CreateEnvironmentRequest>,
    pub(crate) initial_status: Option<ImportStatus>,
    pub(crate) config: TransferConfig,
}

/// Execute `CreateEnvironment` (when not resuming), stream remaining archive
/// parts with per-part SHA-256 verification, call `CompleteImport`, and wait
/// for the destination Sandbox to reach `running`.
///
/// Calls `AbortImport` best-effort when a fatal client/server error occurs
/// after environment creation so the held Sandbox and PVC are cleaned up.
pub(crate) async fn execute_import_transfer<T, F>(
    transport: &T,
    request: TransferRequest<'_>,
    mut on_progress: F,
) -> anyhow::Result<Environment>
where
    T: ImportTransport,
    F: FnMut(TransferProgress),
{
    let mut record = request.record;
    let mut status = if let Some(existing) = request.initial_status {
        on_progress(TransferProgress::Resuming {
            environment_id: existing.environment_id.clone(),
            received_bytes: existing.received_bytes,
            total_bytes: existing.compressed_bytes,
        });
        existing
    } else {
        let create_req = request
            .create_request
            .ok_or_else(|| anyhow::anyhow!("missing create request for new import"))?;
        let created = transport
            .create_environment(request.org_id, create_req)
            .await?;
        record.environment_id = created.id.clone();
        save_resume_record(request.resume_path, &record)?;
        on_progress(TransferProgress::Created {
            environment_id: created.id.clone(),
        });
        ImportStatus {
            environment_id: created.id,
            state: ImportState::Provisioning,
            archive_sha256: record.archive_sha256.clone(),
            compressed_bytes: record.compressed_bytes,
            received_bytes: 0,
            failure_code: None,
        }
    };

    let environment_id = record.environment_id.clone();

    if matches!(
        status.state,
        ImportState::Provisioning | ImportState::Uploading
    ) {
        match stream_archive_parts(
            transport,
            request.org_id,
            &environment_id,
            request.archive_path,
            status.received_bytes,
            record.compressed_bytes,
            request.config.chunk_bytes,
            &mut on_progress,
        )
        .await
        {
            Ok(updated) => status = updated,
            Err(UploadPartError::Fatal(error)) => {
                let _ = transport
                    .abort_import(request.org_id, &environment_id)
                    .await;
                remove_resume_record(request.resume_path);
                return Err(error);
            }
            Err(UploadPartError::Resumable(error)) => {
                // Keep staged archive and resume record intact so re-running
                // `cw move` resumes from the exact server-side byte offset.
                return Err(error);
            }
        }
    }

    if matches!(
        status.state,
        ImportState::Provisioning | ImportState::Uploading
    ) {
        on_progress(TransferProgress::Completing);
        match transport
            .complete_import(request.org_id, &environment_id)
            .await
        {
            Ok(updated) => status = updated,
            Err(error) => {
                let _ = transport
                    .abort_import(request.org_id, &environment_id)
                    .await;
                remove_resume_record(request.resume_path);
                return Err(error);
            }
        }
    }

    let ready = wait_for_import_ready(
        transport,
        request.org_id,
        &environment_id,
        status,
        request.config,
        &mut on_progress,
    )
    .await;

    match ready {
        Ok(environment) => {
            remove_resume_record(request.resume_path);
            Ok(environment)
        }
        Err(error) => {
            remove_resume_record(request.resume_path);
            Err(error)
        }
    }
}

enum UploadPartError {
    /// Local archive corruption, size mismatch, or server validation refusal
    /// that cannot succeed on retry; triggers `AbortImport` cleanup.
    Fatal(anyhow::Error),
    /// Transient transport/network failure; preserves resume state.
    Resumable(anyhow::Error),
}

#[allow(clippy::too_many_arguments)]
async fn stream_archive_parts<T, F>(
    transport: &T,
    org_id: &str,
    environment_id: &str,
    archive_path: &Path,
    initial_offset: u64,
    total_bytes: u64,
    chunk_bytes: usize,
    on_progress: &mut F,
) -> Result<ImportStatus, UploadPartError>
where
    T: ImportTransport,
    F: FnMut(TransferProgress),
{
    let chunk_size = chunk_bytes.max(1);
    let mut file = File::open(archive_path)
        .context("open staged export archive")
        .map_err(UploadPartError::Fatal)?;
    let actual_len = file
        .metadata()
        .context("stat staged export archive")
        .map_err(UploadPartError::Fatal)?
        .len();
    if actual_len != total_bytes {
        return Err(UploadPartError::Fatal(anyhow::anyhow!(
            "staged archive size changed on disk (expected {total_bytes} bytes, found {actual_len})"
        )));
    }
    if initial_offset > total_bytes {
        return Err(UploadPartError::Fatal(anyhow::anyhow!(
            "server reported received_bytes ({initial_offset}) past archive size ({total_bytes})"
        )));
    }
    file.seek(SeekFrom::Start(initial_offset))
        .context("seek staged export archive")
        .map_err(UploadPartError::Fatal)?;

    let mut offset = initial_offset;
    let mut last_status = ImportStatus {
        environment_id: environment_id.to_owned(),
        state: ImportState::Uploading,
        archive_sha256: String::new(),
        compressed_bytes: total_bytes,
        received_bytes: initial_offset,
        failure_code: None,
    };
    let mut buf = vec![0_u8; chunk_size];

    while offset < total_bytes {
        let remaining = usize::try_from(total_bytes - offset).unwrap_or(chunk_size);
        let to_read = remaining.min(chunk_size);
        let read = read_full(&mut file, &mut buf[..to_read])
            .context("read staged export archive chunk")
            .map_err(UploadPartError::Fatal)?;
        if read == 0 {
            return Err(UploadPartError::Fatal(anyhow::anyhow!(
                "staged export archive ended unexpectedly at offset {offset}"
            )));
        }
        let payload = buf[..read].to_vec();
        let part_sha256 = format!("{:x}", Sha256::digest(&payload));

        let status = transport
            .upload_import_part(org_id, environment_id, offset, &part_sha256, payload)
            .await
            .map_err(classify_upload_error)?;

        let expected_next = offset.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        if status.received_bytes != expected_next {
            return Err(UploadPartError::Fatal(anyhow::anyhow!(
                "server reported unexpected byte offset {} (expected {expected_next})",
                status.received_bytes
            )));
        }
        offset = status.received_bytes;
        last_status = status;
        on_progress(TransferProgress::UploadedPart {
            received_bytes: offset,
            total_bytes,
        });
    }

    Ok(last_status)
}

fn classify_upload_error(error: anyhow::Error) -> UploadPartError {
    let text = format!("{error:#}").to_ascii_lowercase();
    let is_fatal = text.contains("part_sha256_mismatch")
        || text.contains("invalid_part_size")
        || text.contains("import_size_exceeded")
        || text.contains("import_not_uploading")
        || text.contains("import_not_found")
        || text.contains("permission_denied");
    if is_fatal {
        UploadPartError::Fatal(error)
    } else {
        UploadPartError::Resumable(error)
    }
}

fn read_full(file: &mut File, mut buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while !buf.is_empty() {
        match file.read(buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                buf = &mut buf[n..];
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(total)
}

async fn wait_for_import_ready<T, F>(
    transport: &T,
    org_id: &str,
    environment_id: &str,
    mut status: ImportStatus,
    config: TransferConfig,
    on_progress: &mut F,
) -> anyhow::Result<Environment>
where
    T: ImportTransport,
    F: FnMut(TransferProgress),
{
    let deadline = Instant::now() + config.ready_timeout;
    let mut notified_hydrating = false;

    while status.state != ImportState::Completed {
        match status.state {
            ImportState::Hydrating => {
                if !notified_hydrating {
                    on_progress(TransferProgress::Hydrating);
                    notified_hydrating = true;
                }
            }
            ImportState::Failed => {
                let reason = status
                    .failure_code
                    .as_deref()
                    .unwrap_or("archive hydration failed");
                anyhow::bail!("cloud import failed ({reason})");
            }
            ImportState::Aborted => {
                anyhow::bail!("cloud import was aborted");
            }
            ImportState::Completed => break,
            _ => {}
        }
        if Instant::now() >= deadline {
            anyhow::bail!("timed out waiting for cloud import hydration to finish");
        }
        tokio::time::sleep(config.poll_interval).await;
        status = transport.get_import_status(org_id, environment_id).await?;
    }

    on_progress(TransferProgress::WaitingReady);
    loop {
        let env = transport.get_environment(org_id, environment_id).await?;
        match env.state.as_str() {
            "running" => return Ok(env),
            "error" => anyhow::bail!(
                "destination cloud Sandbox {} entered error state after import",
                env.name.as_deref().unwrap_or(&env.id)
            ),
            "destroyed" => anyhow::bail!(
                "destination cloud Sandbox {} was destroyed during import",
                env.name.as_deref().unwrap_or(&env.id)
            ),
            _ => {}
        }
        if Instant::now() >= deadline {
            anyhow::bail!("timed out waiting for destination cloud Sandbox to become ready");
        }
        tokio::time::sleep(config.poll_interval).await;
    }
}

/// Format a byte count into a short human-readable string (`1.2 MiB`, `420 KiB`).
pub(crate) fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let val = bytes as f64;
    if val >= GIB {
        format!("{:.1} GiB", val / GIB)
    } else if val >= MIB {
        format!("{:.1} MiB", val / MIB)
    } else if val >= KIB {
        format!("{:.1} KiB", val / KIB)
    } else {
        format!("{bytes} B")
    }
}
