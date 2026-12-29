//! Direct sandbox-to-sandbox file copy with live progress and dual-end SHA-256
//! verification (`FileService.CopyFile`, #9013).
//!
//! Bytes stream directly from the source guest daemon to a private staging file
//! on the destination guest daemon without transiting the caller. Once all
//! bytes are flushed to disk on the destination, the staging file is read back
//! from the destination daemon to verify its SHA-256 matches the source digest
//! before atomic rename. Any failure or cancellation removes the staging file
//! and leaves any existing destination file untouched.

use std::borrow::Cow;
use std::path::Path;
use std::time::{Duration, Instant};

use codewire_daemon_proto::DAEMON_CAPABILITY_FILES;
use codewire_proto::codewire::v1 as proto;
use connectrpc::{RequestContext, ServiceRequest, ServiceResult, ServiceStream};
use sha2::{Digest as _, Sha256};
use tokio::sync::mpsc;

use super::download::{DOWNLOAD_FIRST_READ_BYTES, DOWNLOAD_READ_BYTES};
use super::staged::StagedWrites;
use super::window::StreamWindowBudget;
use super::{
    FileBackend, FileBridge, GO_MODE_DIR, GO_MODE_NON_REGULAR, STREAM_BUFFER, UploadStaging,
    coordinate_violations, open_staging_file, owned_request_id, receiver_stream, staging_path,
    upload_mutation,
};
use crate::client::{DaemonClient, DaemonClientError, v1};
use crate::drain::Restart;
use crate::session::FieldViolation;

const COPY_RESTARTED: &str =
    "Codewire restarted the server copying this file before it finished; copy it again";
const PROGRESS_INTERVAL: Duration = Duration::from_millis(200);
const PROGRESS_BYTE_STEP: i64 = 4 * 1024 * 1024;
const STREAM_BUDGET_RESERVATION: usize = 2 * 1024 * 1024;

pub(super) async fn copy_file<B: FileBackend>(
    bridge: &FileBridge<B>,
    ctx: RequestContext,
    request: ServiceRequest<'_, proto::CopyFileRequest>,
) -> ServiceResult<ServiceStream<proto::CopyFileResponse>> {
    bridge.backend.authorize(&ctx)?;
    let request_id = owned_request_id(&ctx);
    let request = request.to_owned_message();

    let (source_path, dest_path, staging) =
        validate_copy_request(&request).map_err(|violations| {
            bridge
                .backend
                .validation_error(violations, request_id.as_deref())
        })?;

    let (src_revoked, dst_revoked, src_daemon, dst_daemon) = tokio::join!(
        bridge
            .backend
            .admit_stream(&ctx, &request.org_id, &request.source_environment_id),
        bridge
            .backend
            .admit_stream(&ctx, &request.org_id, &request.dest_environment_id),
        bridge
            .backend
            .daemon(&ctx, &request.org_id, &request.source_environment_id),
        bridge
            .backend
            .daemon(&ctx, &request.org_id, &request.dest_environment_id),
    );
    let src_revoked = src_revoked?;
    let dst_revoked = dst_revoked?;
    let src_daemon = src_daemon?;
    let dst_daemon = dst_daemon?;

    let (src_ready, dst_ready) = tokio::join!(
        src_daemon.require_ready(&[DAEMON_CAPABILITY_FILES]),
        dst_daemon.require_ready(&[DAEMON_CAPABILITY_FILES]),
    );
    src_ready.map_err(|error| bridge.backend.daemon_error(error, request_id.as_deref()))?;
    dst_ready.map_err(|error| bridge.backend.daemon_error(error, request_id.as_deref()))?;

    let metadata = src_daemon
        .stat_file(source_path.clone(), true)
        .await
        .map_err(|error| bridge.backend.daemon_error(error, request_id.as_deref()))?;
    if metadata.mode & GO_MODE_DIR != 0 {
        return Err(bridge.backend.is_directory(request_id.as_deref()));
    }
    if metadata.mode & GO_MODE_NON_REGULAR != 0 {
        return Err(bridge.backend.invalid_file_type(request_id.as_deref()));
    }
    let total_bytes = metadata.size.max(0);

    let (tx, rx) = mpsc::channel(STREAM_BUFFER);
    let params = CopyParams {
        src_daemon,
        dst_daemon,
        source_path,
        dest_path,
        staging_path: staging,
        total_bytes,
        backend: bridge.backend.clone(),
        budget: bridge.stream_budget.clone(),
        request_id,
    };
    tokio::spawn(relay_copy(params, tx));

    let ends = crate::drain::restart_end(
        bridge.backend.server_restart(Restart::Deadline),
        COPY_RESTARTED,
    )
    .into_iter()
    .chain(src_revoked)
    .chain(dst_revoked);

    Ok(
        connectrpc::Response::stream(crate::drain::end_on(receiver_stream(rx), ends))
            .compress(false),
    )
}

fn validate_copy_request(
    request: &proto::CopyFileRequest,
) -> Result<(String, String, String), Vec<FieldViolation>> {
    let mut violations = coordinate_violations(
        &request.org_id,
        &request.source_environment_id,
        Some(&request.source_path),
        "/org_id",
        "/source_environment_id",
        "/source_path",
    );
    let dst_violations = coordinate_violations(
        &request.org_id,
        &request.dest_environment_id,
        Some(&request.dest_path),
        "/org_id",
        "/dest_environment_id",
        "/dest_path",
    );
    for violation in dst_violations {
        if violation.path != "/org_id" {
            violations.push(violation);
        }
    }
    if !violations.is_empty() {
        return Err(violations);
    }

    let source_path = request.source_path.trim().to_owned();
    let dest_path = request.dest_path.trim().to_owned();
    let staging = staging_path(&dest_path).map_err(|mut violation| {
        violation.path = Cow::Borrowed("/dest_path");
        vec![violation]
    })?;

    if request.source_environment_id.trim() == request.dest_environment_id.trim()
        && normalize_path(&source_path) == normalize_path(&dest_path)
    {
        return Err(vec![FieldViolation {
            path: Cow::Borrowed("/dest_path"),
            message: "source and destination name the same file",
        }]);
    }

    Ok((source_path, dest_path, staging))
}

fn normalize_path(path: &str) -> std::path::PathBuf {
    Path::new(path).components().collect()
}

struct CopyParams<B: FileBackend> {
    src_daemon: DaemonClient,
    dst_daemon: DaemonClient,
    source_path: String,
    dest_path: String,
    staging_path: String,
    total_bytes: i64,
    backend: B,
    budget: StreamWindowBudget,
    request_id: Option<String>,
}

async fn relay_copy<B: FileBackend>(
    params: CopyParams<B>,
    tx: mpsc::Sender<Result<proto::CopyFileResponse, connectrpc::ConnectError>>,
) {
    let request_id = params.request_id.as_deref();

    if let Ok(existing) = params
        .dst_daemon
        .stat_file(params.dest_path.clone(), false)
        .await
        && existing.mode & GO_MODE_DIR != 0
    {
        let _ = tx
            .send(Err(connectrpc::ConnectError::invalid_argument(
                "destination path is a directory",
            )))
            .await;
        return;
    }

    if let Err(error) = open_staging_file(
        &params.dst_daemon,
        &params.staging_path,
        &params.backend,
        request_id,
    )
    .await
    {
        let _ = tx.send(Err(error)).await;
        return;
    }
    let mut staging = UploadStaging::new(params.dst_daemon.clone(), params.staging_path.clone());

    if !send_progress(
        &tx,
        0,
        params.total_bytes,
        proto::CopyFilePhase::COPY_FILE_PHASE_TRANSFERRING,
    )
    .await
    {
        staging.abort().await;
        return;
    }

    let source_sha256 = match stream_copy_bytes(&params, staging.path(), &tx).await {
        Ok(Some(digest)) => digest,
        Ok(None) => {
            staging.abort().await;
            return;
        }
        Err(error) => {
            staging.abort().await;
            let _ = tx.send(Err(error)).await;
            return;
        }
    };

    if !send_progress(
        &tx,
        params.total_bytes,
        params.total_bytes,
        proto::CopyFilePhase::COPY_FILE_PHASE_VERIFYING,
    )
    .await
    {
        staging.abort().await;
        return;
    }

    let dest_sha256 = match hash_daemon_file(
        &params.dst_daemon,
        staging.path(),
        params.total_bytes,
        &params.backend,
        &params.budget,
        request_id,
        &tx,
    )
    .await
    {
        Ok(Some(digest)) => digest,
        Ok(None) => {
            staging.abort().await;
            return;
        }
        Err(error) => {
            staging.abort().await;
            let _ = tx.send(Err(error)).await;
            return;
        }
    };

    if source_sha256 != dest_sha256 {
        staging.abort().await;
        let _ = tx
            .send(Err(connectrpc::ConnectError::new(
                connectrpc::ErrorCode::DataLoss,
                format!(
                    "destination SHA-256 mismatch (source {source_sha256}, dest {dest_sha256}); staging file removed"
                ),
            )))
            .await;
        return;
    }

    if let Err(error) = upload_mutation(params.dst_daemon.rename(v1::RenameRequest {
        old_path: staging.path().to_owned(),
        new_path: params.dest_path.clone(),
    }))
    .await
    {
        staging.abort().await;
        let _ = tx
            .send(Err(params.backend.daemon_error(error, request_id)))
            .await;
        return;
    }
    staging.commit();

    let _ = tx
        .send(Ok(proto::CopyFileResponse {
            payload: Some(proto::copy_file_response::Payload::Completed(Box::new(
                proto::CopyFileCompleted {
                    source_path: params.source_path,
                    dest_path: params.dest_path,
                    bytes_transferred: params.total_bytes,
                    source_sha256,
                    dest_sha256,
                    ..Default::default()
                },
            ))),
            ..Default::default()
        }))
        .await;
}

/// Streams all bytes from `params.src_daemon` into `staging_path` on
/// `params.dst_daemon`, computing the source SHA-256 incrementally. Returns
/// `Ok(None)` if the client disconnected before completion.
async fn stream_copy_bytes<B: FileBackend>(
    params: &CopyParams<B>,
    staging_path: &str,
    tx: &mpsc::Sender<Result<proto::CopyFileResponse, connectrpc::ConnectError>>,
) -> Result<Option<String>, connectrpc::ConnectError> {
    if params.total_bytes == 0 {
        return Ok(Some(hex_sha256(&Sha256::new().finalize())));
    }

    let request_id = params.request_id.as_deref();
    let mut staged = StagedWrites::pipelined(staging_path.to_owned(), 0, params.budget.clone());
    let mut hasher = Sha256::new();
    let mut transferred = 0_i64;
    let mut last_progress_at = Instant::now();
    let mut last_progress_bytes = 0_i64;

    let read_result = stream_read_daemon_file(
        &params.src_daemon,
        &params.source_path,
        params.total_bytes,
        &params.budget,
        tx,
        |chunk| {
            hasher.update(&chunk);
            let chunk_len = i64::try_from(chunk.len())
                .map_err(|_| DaemonClientError::InvalidFrame("file read length"))?;
            transferred = transferred
                .checked_add(chunk_len)
                .ok_or(DaemonClientError::InvalidFrame("file read offset"))?;
            Ok((chunk, transferred))
        },
        &mut staged,
        &params.dst_daemon,
        params.total_bytes,
        &mut last_progress_at,
        &mut last_progress_bytes,
    )
    .await;

    match read_result {
        Ok(true) => {}
        Ok(false) => {
            staged.abort().await;
            return Ok(None);
        }
        Err(error) => {
            staged.abort().await;
            return Err(params.backend.daemon_error(error, request_id));
        }
    }

    if let Err(error) = staged.flush(&params.dst_daemon).await {
        staged.abort().await;
        return Err(params.backend.daemon_error(error, request_id));
    }

    if transferred != params.total_bytes || staged.written() != params.total_bytes {
        return Err(params.backend.daemon_error(
            DaemonClientError::InvalidFrame("file transfer ended before the advertised size"),
            request_id,
        ));
    }

    Ok(Some(hex_sha256(&hasher.finalize())))
}

#[allow(clippy::too_many_arguments)]
async fn stream_read_daemon_file<F>(
    src_daemon: &DaemonClient,
    path: &str,
    size: i64,
    budget: &StreamWindowBudget,
    tx: &mpsc::Sender<Result<proto::CopyFileResponse, connectrpc::ConnectError>>,
    mut on_chunk: F,
    staged: &mut StagedWrites,
    dst_daemon: &DaemonClient,
    total_bytes: i64,
    last_progress_at: &mut Instant,
    last_progress_bytes: &mut i64,
) -> Result<bool, DaemonClientError>
where
    F: FnMut(Vec<u8>) -> Result<(Vec<u8>, i64), DaemonClientError>,
{
    let permit_bytes = usize::try_from(size)
        .unwrap_or(usize::MAX)
        .min(STREAM_BUDGET_RESERVATION);
    let _permit = budget.try_acquire(permit_bytes);

    match src_daemon
        .read_file_stream(v1::ReadRequest {
            path: path.to_owned(),
            offset: 0,
            length: size,
        })
        .await
    {
        Ok(mut stream) => {
            let mut delivered = 0_i64;
            loop {
                let next = tokio::select! {
                    biased;
                    _ = tx.closed() => return Ok(false),
                    msg = stream.message() => msg,
                };
                match next {
                    Ok(Some(response)) => {
                        let data = response.data;
                        if data.is_empty() {
                            return Err(DaemonClientError::InvalidFrame(
                                "file read ended before the advertised size",
                            ));
                        }
                        let read_len = i64::try_from(data.len())
                            .map_err(|_| DaemonClientError::InvalidFrame("file read length"))?;
                        let next_delivered = delivered
                            .checked_add(read_len)
                            .ok_or(DaemonClientError::InvalidFrame("file read offset"))?;
                        if next_delivered > size {
                            return Err(DaemonClientError::InvalidFrame("file read length"));
                        }
                        delivered = next_delivered;
                        let (chunk, transferred) = on_chunk(data)?;
                        staged.push_owned(dst_daemon, chunk).await?;
                        if should_emit_progress(
                            transferred,
                            *last_progress_bytes,
                            *last_progress_at,
                        ) {
                            *last_progress_at = Instant::now();
                            *last_progress_bytes = transferred;
                            if !send_progress(
                                tx,
                                transferred,
                                total_bytes,
                                proto::CopyFilePhase::COPY_FILE_PHASE_TRANSFERRING,
                            )
                            .await
                            {
                                return Ok(false);
                            }
                        }
                    }
                    Ok(None) => {
                        if delivered < size {
                            return Err(DaemonClientError::InvalidFrame(
                                "file read ended before the advertised size",
                            ));
                        }
                        return Ok(true);
                    }
                    Err(status)
                        if delivered == 0 && status.code() == tonic::Code::Unimplemented =>
                    {
                        break;
                    }
                    Err(status) => return Err(DaemonClientError::Status(status)),
                }
            }
        }
        Err(DaemonClientError::Status(status)) if status.code() == tonic::Code::Unimplemented => {}
        Err(error) => return Err(error),
    }

    // Fallback for daemons predating `ReadStream`: sequential bounded reads.
    let mut offset = 0_i64;
    while offset < size {
        if tx.is_closed() {
            return Ok(false);
        }
        let batch = if offset == 0 {
            DOWNLOAD_FIRST_READ_BYTES
        } else {
            DOWNLOAD_READ_BYTES
        };
        let length = batch.min(size - offset);
        let data = src_daemon
            .read_file(v1::ReadRequest {
                path: path.to_owned(),
                offset,
                length,
            })
            .await?;
        if data.is_empty() {
            return Err(DaemonClientError::InvalidFrame(
                "file read ended before the advertised size",
            ));
        }
        let read_len = i64::try_from(data.len())
            .map_err(|_| DaemonClientError::InvalidFrame("file read length"))?;
        if read_len > length {
            return Err(DaemonClientError::InvalidFrame("file read length"));
        }
        offset = offset
            .checked_add(read_len)
            .ok_or(DaemonClientError::InvalidFrame("file read offset"))?;
        let (chunk, transferred) = on_chunk(data)?;
        staged.push_owned(dst_daemon, chunk).await?;
        if should_emit_progress(transferred, *last_progress_bytes, *last_progress_at) {
            *last_progress_at = Instant::now();
            *last_progress_bytes = transferred;
            if !send_progress(
                tx,
                transferred,
                total_bytes,
                proto::CopyFilePhase::COPY_FILE_PHASE_TRANSFERRING,
            )
            .await
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Reads back the persisted staging file from `dst_daemon` and returns its
/// SHA-256 hex digest. Returns `Ok(None)` if the client disconnected.
async fn hash_daemon_file<B: FileBackend>(
    daemon: &DaemonClient,
    path: &str,
    expected_size: i64,
    backend: &B,
    budget: &StreamWindowBudget,
    request_id: Option<&str>,
    tx: &mpsc::Sender<Result<proto::CopyFileResponse, connectrpc::ConnectError>>,
) -> Result<Option<String>, connectrpc::ConnectError> {
    if expected_size == 0 {
        return Ok(Some(hex_sha256(&Sha256::new().finalize())));
    }

    let permit_bytes = usize::try_from(expected_size)
        .unwrap_or(usize::MAX)
        .min(STREAM_BUDGET_RESERVATION);
    let _permit = budget.try_acquire(permit_bytes);
    let mut hasher = Sha256::new();

    match daemon
        .read_file_stream(v1::ReadRequest {
            path: path.to_owned(),
            offset: 0,
            length: expected_size,
        })
        .await
    {
        Ok(mut stream) => {
            let mut read_total = 0_i64;
            loop {
                let next = tokio::select! {
                    biased;
                    _ = tx.closed() => return Ok(None),
                    msg = stream.message() => msg,
                };
                match next {
                    Ok(Some(response)) => {
                        if response.data.is_empty() {
                            return Err(backend.daemon_error(
                                DaemonClientError::InvalidFrame(
                                    "destination verification read ended early",
                                ),
                                request_id,
                            ));
                        }
                        let len = i64::try_from(response.data.len()).map_err(|_| {
                            backend.daemon_error(
                                DaemonClientError::InvalidFrame("file read length"),
                                request_id,
                            )
                        })?;
                        read_total = read_total.checked_add(len).ok_or_else(|| {
                            backend.daemon_error(
                                DaemonClientError::InvalidFrame("file read offset"),
                                request_id,
                            )
                        })?;
                        if read_total > expected_size {
                            return Err(backend.daemon_error(
                                DaemonClientError::InvalidFrame("file read length"),
                                request_id,
                            ));
                        }
                        hasher.update(&response.data);
                    }
                    Ok(None) => {
                        if read_total != expected_size {
                            return Err(connectrpc::ConnectError::new(
                                connectrpc::ErrorCode::DataLoss,
                                format!(
                                    "destination file truncated ({read_total} of {expected_size} bytes); staging file removed"
                                ),
                            ));
                        }
                        return Ok(Some(hex_sha256(&hasher.finalize())));
                    }
                    Err(status)
                        if read_total == 0 && status.code() == tonic::Code::Unimplemented =>
                    {
                        break;
                    }
                    Err(status) => {
                        return Err(
                            backend.daemon_error(DaemonClientError::Status(status), request_id)
                        );
                    }
                }
            }
        }
        Err(DaemonClientError::Status(status)) if status.code() == tonic::Code::Unimplemented => {}
        Err(error) => return Err(backend.daemon_error(error, request_id)),
    }

    let mut offset = 0_i64;
    while offset < expected_size {
        if tx.is_closed() {
            return Ok(None);
        }
        let length = DOWNLOAD_READ_BYTES.min(expected_size - offset);
        let data = daemon
            .read_file(v1::ReadRequest {
                path: path.to_owned(),
                offset,
                length,
            })
            .await
            .map_err(|error| backend.daemon_error(error, request_id))?;
        if data.is_empty() {
            return Err(connectrpc::ConnectError::new(
                connectrpc::ErrorCode::DataLoss,
                format!(
                    "destination file truncated ({offset} of {expected_size} bytes); staging file removed"
                ),
            ));
        }
        let read_len = i64::try_from(data.len()).map_err(|_| {
            backend.daemon_error(
                DaemonClientError::InvalidFrame("file read length"),
                request_id,
            )
        })?;
        offset = offset.checked_add(read_len).ok_or_else(|| {
            backend.daemon_error(
                DaemonClientError::InvalidFrame("file read offset"),
                request_id,
            )
        })?;
        hasher.update(&data);
    }

    Ok(Some(hex_sha256(&hasher.finalize())))
}

fn should_emit_progress(transferred: i64, last_bytes: i64, last_at: Instant) -> bool {
    transferred.saturating_sub(last_bytes) >= PROGRESS_BYTE_STEP
        || last_at.elapsed() >= PROGRESS_INTERVAL
}

async fn send_progress(
    tx: &mpsc::Sender<Result<proto::CopyFileResponse, connectrpc::ConnectError>>,
    bytes_transferred: i64,
    total_bytes: i64,
    phase: proto::CopyFilePhase,
) -> bool {
    tx.send(Ok(proto::CopyFileResponse {
        payload: Some(proto::copy_file_response::Payload::Progress(Box::new(
            proto::CopyFileProgress {
                bytes_transferred,
                total_bytes,
                phase: phase.into(),
                ..Default::default()
            },
        ))),
        ..Default::default()
    }))
    .await
    .is_ok()
}

fn hex_sha256(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
