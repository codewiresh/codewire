//! Shared public `FileService` adapter for the private guest daemon.
//!
//! Uploads are staged beside their destination and renamed only after the
//! complete stream arrives. An owned upload worker removes canceled staging objects;
//! no public response or log contains its private name. Cleanup is best effort
//! after transport loss or a mutation deadline; an unknown outcome is never
//! retried and cancellation never removes an already published destination.
//! Process/runtime shutdown does not guarantee that cleanup has drained.

use std::borrow::Cow;
use std::future::Future;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use buffa_types::Timestamp;
use codewire_daemon_proto::DAEMON_CAPABILITY_FILES;
use codewire_proto::codewire::v1 as proto;
use connectrpc::{InboundStream, RequestContext, ServiceRequest, ServiceResult, ServiceStream};
use futures::StreamExt as _;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::client::{DaemonClient, DaemonClientError, v1};
use crate::drain::{Restart, RestartSignal};
use crate::session::FieldViolation;

mod admission;
pub use admission::{
    WRITE_FILES_BODY_BUDGET, WRITE_FILES_ORGANIZATION_SHARE, WRITE_FILES_PRINCIPAL_SHARE,
    WriteFilesPrincipal, write_files_admission,
};
mod copy;
mod download;
use download::relay_download;
#[cfg(test)]
use download::{DOWNLOAD_CHUNK_BYTES, DOWNLOAD_READ_AHEAD, DOWNLOAD_READ_BYTES};
mod staged;
use staged::StagedWrites;
mod window;
use window::StreamWindowBudget;
mod write_many;
pub use write_many::{
    WRITE_FILES_MAX_CONTENT_BYTES, WRITE_FILES_MAX_FILES, WRITE_FILES_MAX_MESSAGE_BYTES,
    WRITE_FILES_QUEUE_TIMEOUT, WRITE_FILES_WORKER_TIMEOUT, written_files_message,
};

// 16 * 1 MiB = 16 MiB, matching `DOWNLOAD_READ_AHEAD * DOWNLOAD_READ_BYTES`
// so `relay_download` never stalls refilling read-ahead while HTTP/2 drains.
const STREAM_BUFFER: usize = 16;
const DOWNLOAD_RESTARTED: &str =
    "Codewire restarted the server sending this file before it finished; download it again";
#[cfg(test)]
const UPLOAD_CHUNK_BYTES: usize = 64 * 1024;
const UPLOAD_RESTARTED: &str =
    "Codewire restarted the server receiving this file before it finished; copy it again";
const PART_RESTARTED: &str =
    "Codewire restarted the server receiving this upload; it resumes from what was received";
const UPLOAD_MODE: u32 = 0o644;
// Bound individual private unary operations, not the whole file transfer.
const UPLOAD_MUTATION_TIMEOUT: Duration = Duration::from_secs(30);
const UPLOAD_DIRECTORY_MODE: u32 = 0o755;
const MAX_UPLOAD_PATH_BYTES: usize = 4096;
const MAX_UPLOAD_PATH_COMPONENTS: usize = 256;
const UPLOAD_STAGING_PREFIX: &str = ".codewire-upload-";
// A resumable upload's staging file, kept between its parts (#4373). It
// shares the reserved prefix above.
const UPLOAD_PART_STAGING_PREFIX: &str = ".codewire-upload-part-";
// A resumable upload untouched this long is abandoned; the next part upload
// into the same folder removes it.
const UPLOAD_PART_EXPIRY: Duration = Duration::from_secs(24 * 60 * 60);
const UPLOAD_PART_EXPIRY_SWEEP_LIMIT: usize = 64;
const MIN_UPLOAD_ID_BYTES: usize = 16;
const MAX_UPLOAD_ID_BYTES: usize = 64;
const ERROR_INFO_DOMAIN: &str = "codewire.sh";
pub const IS_DIRECTORY_REASON: &str = "IS_DIRECTORY";
pub const UPLOAD_PART_OFFSET_MISMATCH_REASON: &str = "UPLOAD_PART_OFFSET_MISMATCH";
pub const UPLOAD_PART_HELD_BYTES_KEY: &str = "held_bytes";
const GO_MODE_DIR: u32 = 1 << 31;
const GO_MODE_SYMLINK: u32 = 1 << 27;
const GO_MODE_DEVICE: u32 = 1 << 26;
const GO_MODE_NAMED_PIPE: u32 = 1 << 25;
const GO_MODE_SOCKET: u32 = 1 << 24;
const GO_MODE_CHAR_DEVICE: u32 = 1 << 21;
const GO_MODE_IRREGULAR: u32 = 1 << 19;
const GO_MODE_NON_REGULAR: u32 = GO_MODE_DIR
    | GO_MODE_SYMLINK
    | GO_MODE_DEVICE
    | GO_MODE_NAMED_PIPE
    | GO_MODE_SOCKET
    | GO_MODE_IRREGULAR;

#[async_trait]
pub trait FileBackend: Clone + Send + Sync + 'static {
    /// Completes when this server reaches `restart` (#4426). `None`, the
    /// default, for a server that never drains, as the local supervisor.
    fn server_restart(
        &self,
        _restart: crate::drain::Restart,
    ) -> Option<crate::drain::RestartSignal> {
        None
    }

    fn authorize(&self, ctx: &RequestContext) -> Result<(), connectrpc::ConnectError>;

    /// Admits a stream to this server's revocation fence (#3586): the end it
    /// takes when the authority that admitted it is lost. `None`, the
    /// default, for a server without one, as the local supervisor.
    async fn admit_stream(
        &self,
        _ctx: &RequestContext,
        _org_id: &str,
        _environment_id: &str,
    ) -> Result<Option<crate::drain::EndSignal>, connectrpc::ConnectError> {
        Ok(None)
    }

    fn validation_error(
        &self,
        violations: Vec<FieldViolation>,
        request_id: Option<&str>,
    ) -> connectrpc::ConnectError;

    fn daemon_error(
        &self,
        error: DaemonClientError,
        request_id: Option<&str>,
    ) -> connectrpc::ConnectError;

    fn invalid_file_type(&self, request_id: Option<&str>) -> connectrpc::ConnectError;

    /// Returned by `DownloadFile` when the target path is a directory, with a
    /// structured `IS_DIRECTORY` `ErrorInfo` detail so `cw cp` can show its
    /// `-r` hint without an upfront `StatFile` RPC.
    fn is_directory(&self, _request_id: Option<&str>) -> connectrpc::ConnectError {
        connectrpc::ConnectError::invalid_argument("path is a directory").with_detail(
            connectrpc::ErrorDetail::from_message(
                "google.rpc.ErrorInfo",
                &codewire_proto::google::rpc::ErrorInfo {
                    reason: IS_DIRECTORY_REASON.to_owned(),
                    domain: ERROR_INFO_DOMAIN.to_owned(),
                    ..Default::default()
                },
            ),
        )
    }

    /// A `WriteFiles` failure after the files in `written` were put in place
    /// (SPEC.md, "File transfer"). The default names them in the message of
    /// [`Self::daemon_error`]'s reply; a backend whose errors carry a
    /// `google.rpc.ErrorInfo` also lists them in its `written` metadata entry.
    fn written_files_error(
        &self,
        error: DaemonClientError,
        written: &[String],
        request_id: Option<&str>,
    ) -> connectrpc::ConnectError {
        let mut reply = self.daemon_error(error, request_id);
        reply.message = Some(written_files_message(reply.message.as_deref(), written));
        reply
    }

    async fn daemon(
        &self,
        ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
    ) -> Result<DaemonClient, connectrpc::ConnectError>;
}

#[derive(Clone)]
pub struct FileBridge<B> {
    backend: B,
    writes: write_many::WriteLimiter,
    stream_budget: StreamWindowBudget,
    /// [`WRITE_FILES_WORKER_TIMEOUT`], shorter in tests.
    write_timeout: Duration,
    /// [`WRITE_FILES_QUEUE_TIMEOUT`], shorter in tests.
    write_queue_timeout: Duration,
    /// Observes confirmed contiguous bytes written by `upload_file_part`.
    #[cfg(test)]
    part_written: Option<tokio::sync::watch::Sender<i64>>,
}

impl<B> FileBridge<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            writes: write_many::WriteLimiter::default(),
            stream_budget: StreamWindowBudget::default(),
            write_timeout: WRITE_FILES_WORKER_TIMEOUT,
            write_queue_timeout: WRITE_FILES_QUEUE_TIMEOUT,
            #[cfg(test)]
            part_written: None,
        }
    }

    #[cfg(test)]
    fn with_stream_budget(mut self, bytes: usize) -> Self {
        self.stream_budget = StreamWindowBudget::new(bytes);
        self
    }

    #[cfg(test)]
    fn with_write_timeout(mut self, timeout: Duration) -> Self {
        self.write_timeout = timeout;
        self
    }

    #[cfg(test)]
    fn with_write_queue_timeout(mut self, timeout: Duration) -> Self {
        self.write_queue_timeout = timeout;
        self
    }

    #[cfg(test)]
    fn with_part_written_observer(mut self, observer: tokio::sync::watch::Sender<i64>) -> Self {
        self.part_written = Some(observer);
        self
    }
}

pub fn router<B>(backend: B) -> connectrpc::Router
where
    B: FileBackend,
{
    write_many::with_write_files_limit(
        connectrpc::Router::new().add_service(Arc::new(FileBridge::new(backend))),
    )
}

#[allow(refining_impl_trait)]
impl<B> proto::FileService for FileBridge<B>
where
    B: FileBackend,
{
    async fn list_files(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ListFilesRequest>,
    ) -> ServiceResult<proto::ListFilesResponse> {
        self.backend.authorize(&ctx)?;
        let request_id = request_id(&ctx);
        let request = request.to_owned_message();
        let mut violations = coordinate_violations(
            &request.org_id,
            &request.environment_id,
            None,
            "/org_id",
            "/environment_id",
            "/path",
        );
        if !request.page_token.is_empty() {
            violations.push(FieldViolation {
                path: Cow::Borrowed("/page_token"),
                message: "is not recognized",
            });
        }
        if !violations.is_empty() {
            return Err(self.backend.validation_error(violations, request_id));
        }
        let daemon = self
            .backend
            .daemon(&ctx, &request.org_id, &request.environment_id)
            .await?;
        daemon
            .require_ready(&[DAEMON_CAPABILITY_FILES])
            .await
            .map_err(|error| self.backend.daemon_error(error, request_id))?;
        let entries = daemon
            .list_files(request.path)
            .await
            .map_err(|error| self.backend.daemon_error(error, request_id))?;
        connectrpc::Response::ok(proto::ListFilesResponse {
            entries: entries
                .into_iter()
                .filter(|entry| !entry.name.starts_with(UPLOAD_STAGING_PREFIX))
                .map(public_file_entry)
                .collect(),
            next_page_token: String::new(),
            ..Default::default()
        })
    }

    async fn stat_file(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::StatFileRequest>,
    ) -> ServiceResult<proto::StatFileResponse> {
        self.backend.authorize(&ctx)?;
        let request_id = request_id(&ctx);
        let request = request.to_owned_message();
        // A staging name is answered as missing rather than invalid, since
        // ListFiles never shows one (SPEC.md, "File transfer").
        let hidden = reserved_upload_path(&request.path);
        let violations = coordinate_violations(
            &request.org_id,
            &request.environment_id,
            (!hidden).then_some(request.path.as_str()),
            "/org_id",
            "/environment_id",
            "/path",
        );
        if !violations.is_empty() {
            return Err(self.backend.validation_error(violations, request_id));
        }
        let daemon = self
            .backend
            .daemon(&ctx, &request.org_id, &request.environment_id)
            .await?;
        daemon
            .require_ready(&[DAEMON_CAPABILITY_FILES])
            .await
            .map_err(|error| self.backend.daemon_error(error, request_id))?;
        if hidden {
            return Err(self.backend.daemon_error(
                DaemonClientError::Status(tonic::Status::not_found("file not found")),
                request_id,
            ));
        }
        let entry = daemon
            .stat_file(request.path, false)
            .await
            .map_err(|error| self.backend.daemon_error(error, request_id))?;
        connectrpc::Response::ok(proto::StatFileResponse {
            entry: buffa::MessageField::some(public_file_entry(entry)),
            ..Default::default()
        })
    }

    async fn download_file(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::DownloadFileRequest>,
    ) -> ServiceResult<ServiceStream<proto::DownloadFileResponse>> {
        self.backend.authorize(&ctx)?;
        let request_id = owned_request_id(&ctx);
        let request = request.to_owned_message();
        let violations = coordinate_violations(
            &request.org_id,
            &request.environment_id,
            Some(&request.path),
            "/org_id",
            "/environment_id",
            "/path",
        );
        if !violations.is_empty() {
            return Err(self
                .backend
                .validation_error(violations, request_id.as_deref()));
        }
        let (revoked, daemon) = tokio::join!(
            self.backend
                .admit_stream(&ctx, &request.org_id, &request.environment_id),
            self.backend
                .daemon(&ctx, &request.org_id, &request.environment_id),
        );
        let revoked = revoked?;
        let daemon = daemon?;
        daemon
            .require_ready(&[DAEMON_CAPABILITY_FILES])
            .await
            .map_err(|error| self.backend.daemon_error(error, request_id.as_deref()))?;
        let metadata = daemon
            .stat_file(request.path.clone(), true)
            .await
            .map_err(|error| self.backend.daemon_error(error, request_id.as_deref()))?;
        if metadata.mode & GO_MODE_DIR != 0 {
            return Err(self.backend.is_directory(request_id.as_deref()));
        }
        if metadata.mode & GO_MODE_NON_REGULAR != 0 {
            return Err(self.backend.invalid_file_type(request_id.as_deref()));
        }
        let info = public_file_entry(metadata.clone());
        let (tx, rx) = mpsc::channel(STREAM_BUFFER);
        tokio::spawn(relay_download(
            daemon,
            request.path,
            metadata.size.max(0),
            info,
            self.backend.clone(),
            self.stream_budget.clone(),
            request_id,
            tx,
        ));
        // File bytes are often incompressible. Gzip made each chunk larger and
        // cost the server and the client a pass over it, so send them as is.
        Ok(connectrpc::Response::stream(crate::drain::end_on(
            receiver_stream(rx),
            crate::drain::restart_end(
                self.backend.server_restart(Restart::Deadline),
                DOWNLOAD_RESTARTED,
            )
            .into_iter()
            .chain(revoked),
        ))
        .compress(false))
    }

    async fn upload_file(
        &self,
        ctx: RequestContext,
        mut requests: InboundStream<proto::UploadFileRequest>,
    ) -> ServiceResult<proto::UploadFileResponse> {
        self.backend.authorize(&ctx)?;
        let request_id = owned_request_id(&ctx);
        let first = match requests.next().await {
            Some(Ok(message)) => message.to_owned_message(),
            Some(Err(error)) => return Err(error),
            None => {
                return Err(self.backend.validation_error(
                    vec![FieldViolation {
                        path: Cow::Borrowed("/payload"),
                        message: "header must be the first message",
                    }],
                    request_id.as_deref(),
                ));
            }
        };
        let header = match first.payload {
            Some(proto::upload_file_request::Payload::Header(header)) => *header,
            _ => {
                return Err(self.backend.validation_error(
                    vec![FieldViolation {
                        path: Cow::Borrowed("/payload"),
                        message: "header must be the first message",
                    }],
                    request_id.as_deref(),
                ));
            }
        };
        let violations = coordinate_violations(
            &header.org_id,
            &header.environment_id,
            Some(&header.path),
            "/header/org_id",
            "/header/environment_id",
            "/header/path",
        );
        if !violations.is_empty() {
            return Err(self
                .backend
                .validation_error(violations, request_id.as_deref()));
        }
        let destination = header.path.trim().to_owned();
        let staging_path = staging_path(&destination).map_err(|violation| {
            self.backend
                .validation_error(vec![violation], request_id.as_deref())
        })?;
        let (revoked, daemon) = tokio::join!(
            self.backend
                .admit_stream(&ctx, &header.org_id, &header.environment_id),
            self.backend
                .daemon(&ctx, &header.org_id, &header.environment_id),
        );
        let revoked = revoked?;
        let daemon = daemon?;
        daemon
            .require_ready(&[DAEMON_CAPABILITY_FILES])
            .await
            .map_err(|error| self.backend.daemon_error(error, request_id.as_deref()))?;
        // The worker owns every issued mutation until its reply or deadline. Dropping
        // the public request closes response_rx, but cannot race cleanup against
        // a pending create/write or strand the staging file before its guard exists.
        let backend = self.backend.clone();
        let stream_budget = self.stream_budget.clone();
        let (mut response_tx, response_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let result = upload_to_daemon(
                daemon,
                staging_path,
                destination,
                requests,
                backend,
                stream_budget,
                request_id,
                &mut response_tx,
            )
            .await;
            let _ = response_tx.send(result);
        });
        worker_reply(response_rx, revoked).await
    }

    async fn upload_file_part(
        &self,
        ctx: RequestContext,
        mut requests: InboundStream<proto::UploadFilePartRequest>,
    ) -> ServiceResult<proto::UploadFilePartResponse> {
        self.backend.authorize(&ctx)?;
        let request_id = owned_request_id(&ctx);
        let header_first = || {
            self.backend.validation_error(
                vec![FieldViolation {
                    path: Cow::Borrowed("/payload"),
                    message: "header must be the first message",
                }],
                request_id.as_deref(),
            )
        };
        let header = match requests.next().await {
            Some(Ok(message)) => match message.to_owned_message().payload {
                Some(proto::upload_file_part_request::Payload::Header(header)) => *header,
                _ => return Err(header_first()),
            },
            Some(Err(error)) => return Err(error),
            None => return Err(header_first()),
        };
        let mut violations = coordinate_violations(
            &header.org_id,
            &header.environment_id,
            Some(&header.path),
            "/header/org_id",
            "/header/environment_id",
            "/header/path",
        );
        if !valid_upload_id(&header.upload_id) {
            violations.push(FieldViolation {
                path: Cow::Borrowed("/header/upload_id"),
                message: "must be 16 to 64 letters, digits, '-' or '_'",
            });
        }
        if header.offset < 0 {
            violations.push(FieldViolation {
                path: Cow::Borrowed("/header/offset"),
                message: "must not be negative",
            });
        }
        if !violations.is_empty() {
            return Err(self
                .backend
                .validation_error(violations, request_id.as_deref()));
        }
        let destination = header.path.trim().to_owned();
        let staging_path = part_staging_path(
            &destination,
            &header.org_id,
            &header.environment_id,
            &header.upload_id,
        )
        .map_err(|violation| {
            self.backend
                .validation_error(vec![violation], request_id.as_deref())
        })?;
        let (revoked, daemon) = tokio::join!(
            self.backend
                .admit_stream(&ctx, &header.org_id, &header.environment_id),
            self.backend
                .daemon(&ctx, &header.org_id, &header.environment_id),
        );
        let revoked = revoked?;
        let daemon = daemon?;
        daemon
            .require_ready(&[DAEMON_CAPABILITY_FILES])
            .await
            .map_err(|error| self.backend.daemon_error(error, request_id.as_deref()))?;
        ensure_upload_parent(&daemon, &staging_path, &self.backend, request_id.as_deref()).await?;
        // As for UploadFile, the worker owns every issued mutation until its
        // reply or deadline.
        let backend = self.backend.clone();
        let stream_budget = self.stream_budget.clone();
        let part = UploadPart {
            staging_path,
            destination,
            upload_id: header.upload_id,
            offset: header.offset,
            finish: header.finish,
        };
        let (mut response_tx, response_rx) = tokio::sync::oneshot::channel();
        #[cfg(test)]
        let part_written = self.part_written.clone();
        tokio::spawn(async move {
            let result = upload_part_to_daemon(
                daemon,
                part,
                requests,
                backend,
                stream_budget,
                request_id,
                &mut response_tx,
                #[cfg(test)]
                part_written,
            )
            .await;
            let _ = response_tx.send(result);
        });
        worker_reply(response_rx, revoked).await
    }

    async fn write_files(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::WriteFilesRequest>,
    ) -> ServiceResult<proto::WriteFilesResponse> {
        write_many::write_files(self, ctx, request).await
    }

    async fn mkdir(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::MkdirRequest>,
    ) -> ServiceResult<proto::MkdirResponse> {
        self.backend.authorize(&ctx)?;
        let request_id = request_id(&ctx);
        let request = request.to_owned_message();
        let mut violations = coordinate_violations(
            &request.org_id,
            &request.environment_id,
            Some(&request.path),
            "/org_id",
            "/environment_id",
            "/path",
        );
        let path = request.path.trim().to_owned();
        if !path.is_empty() && invalid_path_bounds(&path) {
            violations.push(FieldViolation {
                path: Cow::Borrowed("/path"),
                message: "is too long or contains an invalid character",
            });
        }
        if request.mode > 0o7777 {
            violations.push(FieldViolation {
                path: Cow::Borrowed("/mode"),
                message: "must be a valid POSIX permission mode (0 to 07777)",
            });
        }
        if !violations.is_empty() {
            return Err(self.backend.validation_error(violations, request_id));
        }
        let daemon = self
            .backend
            .daemon(&ctx, &request.org_id, &request.environment_id)
            .await?;
        daemon
            .require_ready(&[DAEMON_CAPABILITY_FILES])
            .await
            .map_err(|error| self.backend.daemon_error(error, request_id))?;
        let mode = if request.mode == 0 {
            UPLOAD_DIRECTORY_MODE
        } else {
            request.mode
        };
        if request.parents {
            ensure_directory_with_parents(&daemon, &path, mode, &self.backend, request_id).await?;
        } else {
            daemon
                .mkdir(v1::MkdirRequest {
                    path: path.clone(),
                    perm: mode,
                })
                .await
                .map_err(|error| self.backend.daemon_error(error, request_id))?;
        }
        connectrpc::Response::ok(proto::MkdirResponse {
            path,
            ..Default::default()
        })
    }

    async fn remove(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::RemoveRequest>,
    ) -> ServiceResult<proto::RemoveResponse> {
        self.backend.authorize(&ctx)?;
        let request_id = request_id(&ctx);
        let request = request.to_owned_message();
        let mut violations = coordinate_violations(
            &request.org_id,
            &request.environment_id,
            Some(&request.path),
            "/org_id",
            "/environment_id",
            "/path",
        );
        let path = request.path.trim().to_owned();
        if !path.is_empty() && invalid_path_bounds(&path) {
            violations.push(FieldViolation {
                path: Cow::Borrowed("/path"),
                message: "is too long or contains an invalid character",
            });
        }
        if !violations.is_empty() {
            return Err(self.backend.validation_error(violations, request_id));
        }
        let daemon = self
            .backend
            .daemon(&ctx, &request.org_id, &request.environment_id)
            .await?;
        daemon
            .require_ready(&[DAEMON_CAPABILITY_FILES])
            .await
            .map_err(|error| self.backend.daemon_error(error, request_id))?;
        let removed = daemon
            .remove(v1::RemoveRequest {
                path: path.clone(),
                dir: request.recursive,
                recursive: request.recursive,
            })
            .await;
        match removed {
            Ok(()) => connectrpc::Response::ok(proto::RemoveResponse::default()),
            Err(DaemonClientError::Status(status))
                if status.code() == tonic::Code::NotFound && request.force =>
            {
                connectrpc::Response::ok(proto::RemoveResponse::default())
            }
            Err(DaemonClientError::Status(status))
                if request.recursive && is_legacy_directory_not_empty(&status) =>
            {
                // Fallback only for older daemons that ignore `RemoveRequest.recursive`
                // and surface ENOTEMPTY as `Internal("Directory not empty ...")`.
                // Never fall back on `InvalidArgument` (refused roots, platform dirs,
                // or out-of-workspace paths) so recursive removal cannot wipe a root.
                match daemon.stat_file(path.clone(), false).await {
                    Ok(meta)
                        if meta.mode & GO_MODE_DIR != 0 && meta.mode & GO_MODE_SYMLINK == 0 =>
                    {
                        remove_tree_via_daemon(&daemon, &path, 0)
                            .await
                            .map_err(|error| self.backend.daemon_error(error, request_id))?;
                        connectrpc::Response::ok(proto::RemoveResponse::default())
                    }
                    Err(DaemonClientError::Status(stat_status))
                        if stat_status.code() == tonic::Code::NotFound && request.force =>
                    {
                        connectrpc::Response::ok(proto::RemoveResponse::default())
                    }
                    _ => Err(self
                        .backend
                        .daemon_error(DaemonClientError::Status(status), request_id)),
                }
            }
            Err(error) => Err(self.backend.daemon_error(error, request_id)),
        }
    }

    async fn copy_file(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::CopyFileRequest>,
    ) -> ServiceResult<ServiceStream<proto::CopyFileResponse>> {
        copy::copy_file(self, ctx, request).await
    }
}

// Public-request cancellation is observed between mutations, not by dropping
// an issued RPC. A mutation deadline separately bounds unknown remote outcomes.
// Once Rename is issued it may publish successfully; cancellation cleanup only
// removes the staging name, never a destination that may already be committed.
#[allow(clippy::too_many_arguments)]
async fn upload_to_daemon<B: FileBackend>(
    daemon: DaemonClient,
    staging_path: String,
    destination: String,
    mut requests: InboundStream<proto::UploadFileRequest>,
    backend: B,
    stream_budget: StreamWindowBudget,
    request_id: Option<String>,
    response: &mut tokio::sync::oneshot::Sender<ServiceResult<proto::UploadFileResponse>>,
) -> ServiceResult<proto::UploadFileResponse> {
    if response.is_closed() {
        return Err(upload_canceled());
    }
    open_staging_file(&daemon, &staging_path, &backend, request_id.as_deref()).await?;
    let mut staging = UploadStaging::new(daemon, staging_path);
    let mut staged = StagedWrites::pipelined(staging.path().to_string(), 0, stream_budget);
    let mut restart = restart_deadline(&backend);

    while let Some(message) = tokio::select! {
        biased;
        _ = response.closed() => {
            staged.abort().await;
            staging.abort().await;
            return Err(upload_canceled());
        }
        // A whole-file upload cannot resume, so it leaves nothing behind.
        () = &mut restart => {
            staged.abort().await;
            staging.abort().await;
            return Err(connectrpc::ConnectError::unavailable(UPLOAD_RESTARTED));
        }
        message = requests.next() => message,
    } {
        let message = match message {
            Ok(message) => message.to_owned_message(),
            Err(error) => {
                staged.abort().await;
                staging.abort().await;
                return Err(error);
            }
        };
        let chunk = match message.payload {
            Some(proto::upload_file_request::Payload::Chunk(chunk)) => chunk,
            Some(proto::upload_file_request::Payload::Header(_)) => {
                staged.abort().await;
                staging.abort().await;
                return Err(backend.validation_error(
                    vec![FieldViolation {
                        path: Cow::Borrowed("/payload/header"),
                        message: "must appear only once",
                    }],
                    request_id.as_deref(),
                ));
            }
            None => {
                staged.abort().await;
                staging.abort().await;
                return Err(backend.validation_error(
                    vec![FieldViolation {
                        path: Cow::Borrowed("/payload"),
                        message: "is required",
                    }],
                    request_id.as_deref(),
                ));
            }
        };
        if response.is_closed() {
            staged.abort().await;
            staging.abort().await;
            return Err(upload_canceled());
        }
        if let Err(error) = staged.push_owned(&staging.client, chunk).await {
            staged.abort().await;
            staging.abort().await;
            return Err(backend.daemon_error(error, request_id.as_deref()));
        }
    }

    if let Err(error) = staged.flush(&staging.client).await {
        staged.abort().await;
        staging.abort().await;
        return Err(backend.daemon_error(error, request_id.as_deref()));
    }
    if response.is_closed() {
        staging.abort().await;
        return Err(upload_canceled());
    }
    if let Err(error) = upload_mutation(staging.client.rename(v1::RenameRequest {
        old_path: staging.path().to_string(),
        new_path: destination.clone(),
    }))
    .await
    {
        staging.abort().await;
        return Err(backend.daemon_error(error, request_id.as_deref()));
    }
    staging.commit();
    connectrpc::Response::ok(proto::UploadFileResponse {
        path: destination,
        size: staged.written(),
        ..Default::default()
    })
}

struct UploadPart {
    staging_path: String,
    destination: String,
    upload_id: String,
    offset: i64,
    finish: bool,
}

// One part of a resumable upload (#4373). Its staging file outlives the
// request: a canceled or failed part keeps what it wrote, and the next part
// resumes from the size held. A part must start where the held bytes end. The
// same upload id always carries the same file's bytes, so a late write from an
// abandoned part rewrites identical bytes.
#[allow(clippy::too_many_arguments)]
async fn upload_part_to_daemon<B: FileBackend>(
    daemon: DaemonClient,
    part: UploadPart,
    mut requests: InboundStream<proto::UploadFilePartRequest>,
    backend: B,
    stream_budget: StreamWindowBudget,
    request_id: Option<String>,
    response: &mut tokio::sync::oneshot::Sender<ServiceResult<proto::UploadFilePartResponse>>,
    #[cfg(test)] part_written: Option<tokio::sync::watch::Sender<i64>>,
) -> ServiceResult<proto::UploadFilePartResponse> {
    let daemon_error = |error| backend.daemon_error(error, request_id.as_deref());
    if response.is_closed() {
        return Err(upload_canceled());
    }
    let (mut held, needs_mode_fixup) =
        match upload_mutation(daemon.stat_file(part.staging_path.clone(), false)).await {
            Ok(metadata) if metadata.mode & GO_MODE_NON_REGULAR == 0 => {
                (Some(metadata.size), (metadata.mode & 0o777) != UPLOAD_MODE)
            }
            Ok(_) => return Err(backend.invalid_file_type(request_id.as_deref())),
            Err(DaemonClientError::Status(status)) if status.code() == tonic::Code::NotFound => {
                (None, false)
            }
            Err(error) => return Err(daemon_error(error)),
        };
    if part.offset == 0 {
        remove_expired_parts(&daemon, &part.staging_path).await;
    }
    let mut staged =
        StagedWrites::pipelined(part.staging_path.clone(), held.unwrap_or(0), stream_budget);
    let mut started = false;
    let mut restart = restart_deadline(&backend);

    while let Some(message) = loop {
        tokio::select! {
            biased;
            _ = response.closed() => {
                truncate_staged_to_written(&daemon, &mut staged).await;
                return Err(upload_canceled());
            }
            // The part keeps what it wrote, and the client's next part resumes
            // from it on the next replica.
            () = &mut restart => {
                truncate_staged_to_written(&daemon, &mut staged).await;
                return Err(connectrpc::ConnectError::unavailable(PART_RESTARTED));
            }
            result = staged.await_oldest(), if staged.has_in_flight() => {
                if let Err(error) = result {
                    truncate_staged_to_written(&daemon, &mut staged).await;
                    return Err(daemon_error(error));
                }
                #[cfg(test)]
                if let Some(observer) = &part_written {
                    observer.send_replace(staged.written());
                }
            }
            message = requests.next() => break message,
        }
    } {
        let message = match message {
            Ok(message) => message,
            Err(error) => {
                truncate_staged_to_written(&daemon, &mut staged).await;
                return Err(error);
            }
        };
        let chunk = match message.to_owned_message().payload {
            Some(proto::upload_file_part_request::Payload::Chunk(chunk)) => chunk,
            Some(proto::upload_file_part_request::Payload::Header(_)) => {
                truncate_staged_to_written(&daemon, &mut staged).await;
                return Err(backend.validation_error(
                    vec![FieldViolation {
                        path: Cow::Borrowed("/payload/header"),
                        message: "must appear only once",
                    }],
                    request_id.as_deref(),
                ));
            }
            None => {
                truncate_staged_to_written(&daemon, &mut staged).await;
                return Err(backend.validation_error(
                    vec![FieldViolation {
                        path: Cow::Borrowed("/payload"),
                        message: "is required",
                    }],
                    request_id.as_deref(),
                ));
            }
        };
        if !started {
            if part.offset != staged.written() {
                return Err(part_offset_mismatch(staged.written()));
            }
            if held.is_none() {
                create_part_staging(&daemon, &part.staging_path)
                    .await
                    .map_err(daemon_error)?;
                held = Some(0);
            }
            started = true;
        }
        if response.is_closed() {
            truncate_staged_to_written(&daemon, &mut staged).await;
            return Err(upload_canceled());
        }
        if let Err(error) = staged.push_owned(&daemon, chunk).await {
            truncate_staged_to_written(&daemon, &mut staged).await;
            return Err(daemon_error(error));
        }
    }

    // Everything received is on disk before the part reports its size or
    // the upload is published.
    if let Err(error) = staged.flush(&daemon).await {
        truncate_staged_to_written(&daemon, &mut staged).await;
        return Err(daemon_error(error));
    }
    let offset = staged.written();
    if !part.finish {
        return connectrpc::Response::ok(proto::UploadFilePartResponse {
            path: part.destination,
            upload_id: part.upload_id,
            size: offset,
            finished: false,
            ..Default::default()
        });
    }
    if !started && part.offset != offset {
        return Err(part_offset_mismatch(offset));
    }
    if held.is_none() {
        // An empty file: nothing was staged before the finishing part.
        create_part_staging(&daemon, &part.staging_path)
            .await
            .map_err(daemon_error)?;
    }
    if response.is_closed() {
        return Err(upload_canceled());
    }
    if needs_mode_fixup {
        upload_mutation(daemon.set_stat(v1::SetStatRequest {
            path: part.staging_path.clone(),
            mode: Some(UPLOAD_MODE),
            ..Default::default()
        }))
        .await
        .map_err(daemon_error)?;
        if response.is_closed() {
            return Err(upload_canceled());
        }
    }
    upload_mutation(daemon.rename(v1::RenameRequest {
        old_path: part.staging_path,
        new_path: part.destination.clone(),
    }))
    .await
    .map_err(daemon_error)?;
    connectrpc::Response::ok(proto::UploadFilePartResponse {
        path: part.destination,
        upload_id: part.upload_id,
        size: offset,
        finished: true,
        ..Default::default()
    })
}

async fn create_part_staging(daemon: &DaemonClient, path: &str) -> Result<(), DaemonClientError> {
    upload_mutation(daemon.open_file(v1::OpenFileRequest {
        path: path.to_owned(),
        options: Some(v1::FileOpenOptions {
            write: true,
            create: true,
            exclusive: true,
            ..Default::default()
        }),
        perm: UPLOAD_MODE,
    }))
    .await
}

async fn truncate_staged_to_written(daemon: &DaemonClient, staged: &mut StagedWrites) {
    staged.abort().await;
    if !staged.has_unconfirmed_writes() {
        return;
    }
    // Best-effort truncation back to the confirmed contiguous offset so a
    // subsequent resume never observes sparse bytes from out-of-order writes.
    if upload_mutation(daemon.set_stat(v1::SetStatRequest {
        path: staged.path().to_owned(),
        size: Some(staged.written()),
        ..Default::default()
    }))
    .await
    .is_ok()
    {
        staged.mark_truncated();
    }
}

fn part_offset_mismatch(held: i64) -> connectrpc::ConnectError {
    connectrpc::ConnectError::new(
        connectrpc::ErrorCode::FailedPrecondition,
        format!("the upload holds {held} bytes; send the part that starts there"),
    )
    .with_detail(connectrpc::ErrorDetail::from_message(
        "google.rpc.ErrorInfo",
        &codewire_proto::google::rpc::ErrorInfo {
            reason: UPLOAD_PART_OFFSET_MISMATCH_REASON.to_owned(),
            domain: ERROR_INFO_DOMAIN.to_owned(),
            metadata: [(UPLOAD_PART_HELD_BYTES_KEY.to_owned(), held.to_string())]
                .into_iter()
                .collect(),
            ..Default::default()
        },
    ))
}

/// Best effort: removes resumable uploads beside `staging_path` that nobody
/// touched within [`UPLOAD_PART_EXPIRY`].
async fn remove_expired_parts(daemon: &DaemonClient, staging_path: &str) {
    let parent = Path::new(staging_path)
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .to_string_lossy()
        .into_owned();
    let Ok(entries) = upload_mutation(daemon.list_files(parent.clone())).await else {
        return;
    };
    let cutoff = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .saturating_sub(UPLOAD_PART_EXPIRY)
        .as_secs();
    let expired = entries
        .into_iter()
        .filter(|entry| entry.name.starts_with(UPLOAD_PART_STAGING_PREFIX))
        .filter(|entry| entry.mode & GO_MODE_NON_REGULAR == 0)
        .filter(|entry| {
            entry.mod_time.as_ref().is_some_and(|time| {
                u64::try_from(time.seconds).is_ok_and(|seconds| seconds < cutoff)
            })
        })
        .take(UPLOAD_PART_EXPIRY_SWEEP_LIMIT);
    for entry in expired {
        let path = Path::new(&parent)
            .join(&entry.name)
            .to_string_lossy()
            .into_owned();
        if path == staging_path {
            continue;
        }
        let _ = upload_mutation(daemon.remove(v1::RemoveRequest {
            path,
            dir: false,
            recursive: false,
        }))
        .await;
    }
}

async fn upload_mutation<T>(
    operation: impl Future<Output = Result<T, DaemonClientError>>,
) -> Result<T, DaemonClientError> {
    upload_mutation_until(
        tokio::time::Instant::now() + UPLOAD_MUTATION_TIMEOUT,
        operation,
    )
    .await
}

async fn upload_mutation_until<T>(
    deadline: tokio::time::Instant,
    operation: impl Future<Output = Result<T, DaemonClientError>>,
) -> Result<T, DaemonClientError> {
    // A deadline bounds retention, not the remote effect. Never retry the
    // mutation or treat this error as proof that it did not happen.
    tokio::time::timeout_at(deadline, operation)
        .await
        .map_err(|_| {
            DaemonClientError::Status(tonic::Status::deadline_exceeded(
                "upload operation deadline exceeded",
            ))
        })?
}

/// The drain's deadline (#4426), or a moment that never comes on a server
/// that does not drain.
fn restart_deadline<B: FileBackend>(backend: &B) -> RestartSignal {
    backend
        .server_restart(Restart::Deadline)
        .unwrap_or_else(|| Box::pin(std::future::pending()))
}

/// The upload worker's reply, or the revocation's error if it comes first.
/// Returning first drops the reply channel, which the worker treats as the
/// request canceled: a whole file removes its staging file, and a part keeps
/// what it wrote.
async fn worker_reply<T>(
    reply: tokio::sync::oneshot::Receiver<ServiceResult<T>>,
    revoked: Option<crate::drain::EndSignal>,
) -> ServiceResult<T> {
    let revoked = revoked.unwrap_or_else(|| Box::pin(std::future::pending()));
    tokio::select! {
        result = reply => result.unwrap_or_else(|_| {
            Err(connectrpc::ConnectError::new(
                connectrpc::ErrorCode::Internal,
                "upload worker stopped",
            ))
        }),
        error = revoked => Err(error),
    }
}

fn upload_canceled() -> connectrpc::ConnectError {
    connectrpc::ConnectError::new(connectrpc::ErrorCode::Canceled, "upload canceled")
}

/// Creates a private staging file directly, folding the upfront `StatFile`
/// parent check into `OpenFile` when the parent directory already exists
/// (#8109). Falls back to [`ensure_upload_parent`] only when `OpenFile` fails
/// because a parent is missing or not a directory.
async fn open_staging_file<B: FileBackend>(
    daemon: &DaemonClient,
    staging_path: &str,
    backend: &B,
    request_id: Option<&str>,
) -> Result<(), connectrpc::ConnectError> {
    let open_req = v1::OpenFileRequest {
        path: staging_path.to_owned(),
        options: Some(v1::FileOpenOptions {
            write: true,
            create: true,
            truncate: true,
            exclusive: true,
            ..Default::default()
        }),
        perm: UPLOAD_MODE,
    };
    match upload_mutation(daemon.open_file(open_req.clone())).await {
        Ok(()) => Ok(()),
        Err(DaemonClientError::Status(status))
            if matches!(
                status.code(),
                tonic::Code::NotFound
                    | tonic::Code::InvalidArgument
                    | tonic::Code::FailedPrecondition
            ) =>
        {
            ensure_upload_parent(daemon, staging_path, backend, request_id).await?;
            upload_mutation(daemon.open_file(open_req))
                .await
                .map_err(|error| backend.daemon_error(error, request_id))
        }
        Err(error) => Err(backend.daemon_error(error, request_id)),
    }
}

async fn ensure_upload_parent<B: FileBackend>(
    daemon: &DaemonClient,
    staging_path: &str,
    backend: &B,
    request_id: Option<&str>,
) -> Result<(), connectrpc::ConnectError> {
    let parent = Path::new(staging_path)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let parent_str = parent.to_string_lossy();
    ensure_directory_with_parents(
        daemon,
        &parent_str,
        UPLOAD_DIRECTORY_MODE,
        backend,
        request_id,
    )
    .await
}

async fn ensure_directory_with_parents<B: FileBackend>(
    daemon: &DaemonClient,
    directory: &str,
    mode: u32,
    backend: &B,
    request_id: Option<&str>,
) -> Result<(), connectrpc::ConnectError> {
    let mut missing = Vec::new();
    let mut current = Path::new(directory);

    loop {
        let path = current.to_string_lossy().into_owned();
        match daemon.stat_file(path.clone(), true).await {
            Ok(metadata) if metadata.mode & GO_MODE_DIR != 0 => break,
            Ok(_) => return Err(backend.invalid_file_type(request_id)),
            Err(DaemonClientError::Status(status)) if status.code() == tonic::Code::NotFound => {
                missing.push(path);
                current = current.parent().ok_or_else(|| {
                    backend.daemon_error(DaemonClientError::Status(status), request_id)
                })?;
            }
            Err(error) => return Err(backend.daemon_error(error, request_id)),
        }
    }

    for path in missing.into_iter().rev() {
        match daemon
            .mkdir(v1::MkdirRequest {
                path: path.clone(),
                perm: mode,
            })
            .await
        {
            Ok(()) => {}
            Err(DaemonClientError::Status(status))
                if status.code() == tonic::Code::AlreadyExists =>
            {
                let metadata = daemon
                    .stat_file(path, true)
                    .await
                    .map_err(|error| backend.daemon_error(error, request_id))?;
                if metadata.mode & GO_MODE_DIR == 0 {
                    return Err(backend.invalid_file_type(request_id));
                }
            }
            Err(error) => return Err(backend.daemon_error(error, request_id)),
        }
    }
    Ok(())
}

const MAX_FALLBACK_REMOVE_DEPTH: usize = 256;

fn is_legacy_directory_not_empty(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::Internal
        && status
            .message()
            .to_ascii_lowercase()
            .contains("directory not empty")
}

fn remove_tree_via_daemon<'a>(
    daemon: &'a DaemonClient,
    path: &'a str,
    depth: usize,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), DaemonClientError>> + Send + 'a>> {
    Box::pin(async move {
        if depth > MAX_FALLBACK_REMOVE_DEPTH {
            return Err(DaemonClientError::Status(tonic::Status::permission_denied(
                "directory tree exceeds maximum removal depth",
            )));
        }
        let entries = daemon.list_files(path.to_owned()).await?;
        for entry in entries {
            let child = Path::new(path)
                .join(&entry.name)
                .to_string_lossy()
                .into_owned();
            // Never follow symlinks: remove symlink entries directly.
            let is_dir = entry.mode & GO_MODE_DIR != 0 && entry.mode & GO_MODE_SYMLINK == 0;
            if is_dir {
                remove_tree_via_daemon(daemon, &child, depth + 1).await?;
            } else {
                match daemon
                    .remove(v1::RemoveRequest {
                        path: child,
                        dir: false,
                        recursive: false,
                    })
                    .await
                {
                    Ok(()) => {}
                    Err(DaemonClientError::Status(status))
                        if status.code() == tonic::Code::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
        match daemon
            .remove(v1::RemoveRequest {
                path: path.to_owned(),
                dir: true,
                recursive: false,
            })
            .await
        {
            Ok(()) => Ok(()),
            Err(DaemonClientError::Status(status)) if status.code() == tonic::Code::NotFound => {
                Ok(())
            }
            Err(error) => Err(error),
        }
    })
}

fn invalid_path_bounds(path: &str) -> bool {
    path.len() > MAX_UPLOAD_PATH_BYTES
        || Path::new(path).components().count() > MAX_UPLOAD_PATH_COMPONENTS
        || path.as_bytes().contains(&0)
}

struct UploadStaging {
    client: DaemonClient,
    path: Option<String>,
}

impl UploadStaging {
    fn new(client: DaemonClient, path: String) -> Self {
        Self {
            client,
            path: Some(path),
        }
    }

    fn path(&self) -> &str {
        self.path.as_deref().expect("active upload staging path")
    }

    async fn abort(&mut self) {
        let Some(path) = self.path.as_ref() else {
            return;
        };
        // Keep Drop cleanup armed while Remove is pending as well.
        let _ = upload_mutation(self.client.remove(v1::RemoveRequest {
            path: path.clone(),
            dir: false,
            recursive: false,
        }))
        .await;
        self.path = None;
    }

    fn commit(&mut self) {
        self.path = None;
    }
}

impl Drop for UploadStaging {
    fn drop(&mut self) {
        let Some(path) = self.path.take() else {
            return;
        };
        let client = self.client.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = upload_mutation(client.remove(v1::RemoveRequest {
                    path,
                    dir: false,
                    recursive: false,
                }))
                .await;
            });
        }
    }
}

fn coordinate_violations(
    org_id: &str,
    environment_id: &str,
    path: Option<&str>,
    org_path: &'static str,
    environment_path: &'static str,
    file_path: &'static str,
) -> Vec<FieldViolation> {
    let mut violations = Vec::new();
    if org_id.trim().is_empty() {
        violations.push(FieldViolation {
            path: Cow::Borrowed(org_path),
            message: "must not be empty",
        });
    }
    if environment_id.trim().is_empty() {
        violations.push(FieldViolation {
            path: Cow::Borrowed(environment_path),
            message: "must not be empty",
        });
    }
    if path.is_some_and(|path| path.trim().is_empty()) {
        violations.push(FieldViolation {
            path: Cow::Borrowed(file_path),
            message: "must not be empty",
        });
    } else if path.is_some_and(reserved_upload_path) {
        violations.push(FieldViolation {
            path: Cow::Borrowed(file_path),
            message: "uses a reserved internal name",
        });
    }
    violations
}

fn staging_path(destination: &str) -> Result<String, FieldViolation> {
    if destination.len() > MAX_UPLOAD_PATH_BYTES
        || Path::new(destination).components().count() > MAX_UPLOAD_PATH_COMPONENTS
        || destination.as_bytes().contains(&0)
    {
        return Err(FieldViolation {
            path: Cow::Borrowed("/header/path"),
            message: "is too long or contains an invalid character",
        });
    }
    if destination.ends_with('/') {
        return Err(FieldViolation {
            path: Cow::Borrowed("/header/path"),
            message: "must name a file",
        });
    }
    let destination = Path::new(destination);
    if destination
        .file_name()
        .filter(|name| !name.is_empty())
        .is_none()
    {
        return Err(FieldViolation {
            path: Cow::Borrowed("/header/path"),
            message: "must name a file",
        });
    }
    let temporary = format!("{UPLOAD_STAGING_PREFIX}{}", Uuid::new_v4().simple());
    let parent = destination.parent().unwrap_or_else(|| Path::new(""));
    let staging = if parent.as_os_str().is_empty() {
        temporary
    } else {
        parent.join(temporary).to_string_lossy().into_owned()
    };
    if staging.len() > MAX_UPLOAD_PATH_BYTES {
        return Err(FieldViolation {
            path: Cow::Borrowed("/header/path"),
            message: "is too long or contains an invalid character",
        });
    }
    Ok(staging)
}

fn valid_upload_id(upload_id: &str) -> bool {
    (MIN_UPLOAD_ID_BYTES..=MAX_UPLOAD_ID_BYTES).contains(&upload_id.len())
        && upload_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// The staging file for one resumable upload: the same organization,
/// environment, destination and upload id always name the same file, and no
/// other combination does.
fn part_staging_path(
    destination: &str,
    org_id: &str,
    environment_id: &str,
    upload_id: &str,
) -> Result<String, FieldViolation> {
    use sha2::Digest as _;
    staging_path(destination)?;
    let mut digest = sha2::Sha256::new();
    for field in [org_id, environment_id, destination, upload_id] {
        digest.update(field.as_bytes());
        digest.update([0]);
    }
    let digest = digest.finalize();
    let name = format!(
        "{UPLOAD_PART_STAGING_PREFIX}{}",
        digest[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let parent = Path::new(destination)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    Ok(if parent.as_os_str().is_empty() {
        name
    } else {
        parent.join(name).to_string_lossy().into_owned()
    })
}

fn reserved_upload_path(path: &str) -> bool {
    Path::new(path).components().any(|component| {
        let std::path::Component::Normal(component) = component else {
            return false;
        };
        component
            .to_str()
            .is_some_and(|component| component.starts_with(UPLOAD_STAGING_PREFIX))
    })
}

fn public_file_entry(entry: v1::FileMetadata) -> proto::FileEntry {
    proto::FileEntry {
        name: entry.name,
        size: entry.size,
        is_dir: entry.mode & GO_MODE_DIR != 0,
        mode: posix_mode(entry.mode),
        mod_time: entry
            .mod_time
            .map(|timestamp| Timestamp::from_unix(timestamp.seconds, timestamp.nanos))
            .into(),
        ..Default::default()
    }
}

fn posix_mode(mode: u32) -> u32 {
    let kind = if mode & GO_MODE_DIR != 0 {
        0o040000
    } else if mode & GO_MODE_SYMLINK != 0 {
        0o120000
    } else if mode & GO_MODE_SOCKET != 0 {
        0o140000
    } else if mode & GO_MODE_NAMED_PIPE != 0 {
        0o010000
    } else if mode & GO_MODE_DEVICE != 0 && mode & GO_MODE_CHAR_DEVICE != 0 {
        0o020000
    } else if mode & GO_MODE_DEVICE != 0 {
        0o060000
    } else {
        0o100000
    };
    kind | (mode & 0o7777)
}

fn request_id(ctx: &RequestContext) -> Option<&str> {
    ctx.headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
}

fn owned_request_id(ctx: &RequestContext) -> Option<String> {
    request_id(ctx).map(str::to_owned)
}

fn receiver_stream<T: Send + 'static>(
    rx: mpsc::Receiver<Result<T, connectrpc::ConnectError>>,
) -> impl futures::Stream<Item = Result<T, connectrpc::ConnectError>> + Send + 'static {
    futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
}

#[cfg(test)]
mod tests {
    mod cancellation;
    mod copy;
    mod download;
    mod drain;
    mod mkdir_remove;
    mod parts;
    mod stat;
    mod upload;
    mod write_many;

    use std::time::{Duration, Instant};

    use tokio_stream::wrappers::ReceiverStream;

    use super::*;
    use crate::test_support::DaemonHarness;

    #[derive(Clone)]
    struct TestBackend {
        daemon: DaemonClient,
        deny_authorization: bool,
        /// Becomes true at the drain's deadline; `None` never drains.
        restart_deadline: Option<tokio::sync::watch::Receiver<bool>>,
    }

    #[async_trait::async_trait]
    impl FileBackend for TestBackend {
        fn server_restart(
            &self,
            restart: crate::drain::Restart,
        ) -> Option<crate::drain::RestartSignal> {
            let mut deadline = self.restart_deadline.clone()?;
            (restart == crate::drain::Restart::Deadline).then(|| {
                Box::pin(async move {
                    // A dropped sender never restarts the fixture's server.
                    if deadline.wait_for(|reached| *reached).await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }) as crate::drain::RestartSignal
            })
        }

        fn authorize(&self, _ctx: &RequestContext) -> Result<(), connectrpc::ConnectError> {
            if self.deny_authorization {
                Err(connectrpc::ConnectError::unauthenticated(
                    "test authorization required",
                ))
            } else {
                Ok(())
            }
        }

        fn validation_error(
            &self,
            violations: Vec<FieldViolation>,
            _request_id: Option<&str>,
        ) -> connectrpc::ConnectError {
            let fields = violations
                .iter()
                .map(|violation| violation.path.as_ref())
                .collect::<Vec<_>>()
                .join(", ");
            connectrpc::ConnectError::invalid_argument(format!("invalid test request: {fields}"))
        }

        /// Keeps the codes both real backends give a missing or refused path.
        fn daemon_error(
            &self,
            error: DaemonClientError,
            _request_id: Option<&str>,
        ) -> connectrpc::ConnectError {
            match error {
                DaemonClientError::Status(status) if status.code() == tonic::Code::NotFound => {
                    connectrpc::ConnectError::not_found("test file not found")
                }
                DaemonClientError::Status(status)
                    if matches!(
                        status.code(),
                        tonic::Code::InvalidArgument | tonic::Code::PermissionDenied
                    ) =>
                {
                    connectrpc::ConnectError::invalid_argument(
                        "test file path is invalid or denied",
                    )
                }
                _ => connectrpc::ConnectError::internal("test daemon request failed"),
            }
        }

        fn invalid_file_type(&self, _request_id: Option<&str>) -> connectrpc::ConnectError {
            connectrpc::ConnectError::invalid_argument("invalid test file type")
        }

        async fn daemon(
            &self,
            _ctx: &RequestContext,
            _org_id: &str,
            _environment_id: &str,
        ) -> Result<DaemonClient, connectrpc::ConnectError> {
            Ok(self.daemon.clone())
        }
    }

    #[test]
    fn private_go_modes_preserve_public_posix_contract() {
        assert_eq!(posix_mode(0o755), 0o100755);
        assert_eq!(posix_mode(GO_MODE_DIR | 0o750), 0o040750);
        assert_eq!(posix_mode(GO_MODE_SYMLINK | 0o777), 0o120777);
    }

    #[test]
    fn every_generated_file_route_is_owned_by_the_bridge() {
        let expected = [
            proto::FILE_SERVICE_LIST_FILES_SPEC,
            proto::FILE_SERVICE_STAT_FILE_SPEC,
            proto::FILE_SERVICE_DOWNLOAD_FILE_SPEC,
            proto::FILE_SERVICE_UPLOAD_FILE_SPEC,
            proto::FILE_SERVICE_UPLOAD_FILE_PART_SPEC,
            proto::FILE_SERVICE_WRITE_FILES_SPEC,
            proto::FILE_SERVICE_MKDIR_SPEC,
            proto::FILE_SERVICE_REMOVE_SPEC,
            proto::FILE_SERVICE_COPY_FILE_SPEC,
        ]
        .into_iter()
        .map(|spec| spec.method().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            crate::test_support::public_service_methods("FileService"),
            expected
        );
        assert_eq!(expected.len(), 9);
    }

    #[test]
    fn staging_name_stays_beside_destination_and_is_private() {
        let absolute = staging_path("/workspace/src/main.rs").expect("absolute staging");
        let absolute = PathBuf::from(absolute);
        assert_eq!(absolute.parent(), Some(Path::new("/workspace/src")));
        assert!(
            absolute
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".codewire-upload-")
        );

        let relative = PathBuf::from(staging_path("main.rs").expect("relative staging"));
        assert_eq!(relative.parent(), Some(Path::new("")));
        assert!(relative.to_string_lossy().starts_with(".codewire-upload-"));
    }

    #[test]
    fn upload_path_must_name_a_file() {
        assert_eq!(staging_path("/").unwrap_err().path, "/header/path");
        assert_eq!(
            staging_path("/workspace/directory/").unwrap_err().path,
            "/header/path"
        );
        assert_eq!(
            staging_path(&format!("/workspace/{}", "x".repeat(MAX_UPLOAD_PATH_BYTES)))
                .unwrap_err()
                .path,
            "/header/path"
        );
        assert_eq!(
            staging_path("/workspace/invalid\0name").unwrap_err().path,
            "/header/path"
        );
        assert!(reserved_upload_path("/workspace/.codewire-upload-reserved"));
        assert_eq!(
            coordinate_violations(
                "org",
                "environment",
                Some("/workspace/.codewire-upload-reserved"),
                "/org_id",
                "/environment_id",
                "/path",
            )[0]
            .path,
            "/path"
        );
    }

    #[tokio::test]
    async fn authorization_precedes_upload_stream_validation() {
        let harness = DaemonHarness::spawn().await;
        let bridge = FileBridge::new(TestBackend {
            daemon: harness.client().await,
            deny_authorization: true,
            restart_deadline: None,
        });
        let error = proto::FileService::upload_file(
            &bridge,
            RequestContext::default(),
            Box::pin(futures::stream::empty()),
        )
        .await
        .expect_err("unauthorized empty upload must fail at authorization");
        assert_eq!(error.code, connectrpc::ErrorCode::Unauthenticated);
        harness.shutdown().await;
    }

    #[tokio::test]
    async fn upload_creates_only_confined_parent_directories() {
        use std::os::unix::fs::symlink;

        let harness = DaemonHarness::spawn().await;
        let bridge = FileBridge::new(TestBackend {
            daemon: harness.client().await,
            deny_authorization: false,
            restart_deadline: None,
        });
        let destination = harness
            .workspace_root()
            .join("nested/parent/upload.bin")
            .to_string_lossy()
            .into_owned();
        let payload = (0..(2 * UPLOAD_CHUNK_BYTES + 17))
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        let uploaded = proto::FileService::upload_file(
            &bridge,
            RequestContext::default(),
            upload_stream(&destination, &payload),
        )
        .await
        .expect("upload beneath missing parents")
        .body;
        assert_eq!(uploaded.path, destination);
        assert_eq!(uploaded.size, i64::try_from(payload.len()).unwrap());
        assert_eq!(
            std::fs::read(harness.workspace_root().join("nested/parent/upload.bin"))
                .expect("read nested upload"),
            payload
        );

        let outside = harness
            .workspace_root()
            .parent()
            .expect("workspace parent")
            .join("outside");
        std::fs::create_dir(&outside).expect("outside directory");
        symlink(&outside, harness.workspace_root().join("escape"))
            .expect("outside directory symlink");
        let escaped = harness
            .workspace_root()
            .join("escape/created/upload.bin")
            .to_string_lossy()
            .into_owned();
        proto::FileService::upload_file(
            &bridge,
            RequestContext::default(),
            upload_stream(&escaped, b"must stay confined"),
        )
        .await
        .expect_err("upload parent symlink escape must fail");
        assert!(!outside.join("created").exists());

        harness.shutdown().await;
    }

    #[tokio::test]
    async fn upload_mutation_deadline_bounds_a_stalled_operation_without_replay() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let attempts = AtomicUsize::new(0);
        let operation = async {
            attempts.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<Result<(), DaemonClientError>>().await
        };
        let result = upload_mutation_until(
            tokio::time::Instant::now() + Duration::from_millis(10),
            operation,
        )
        .await;
        assert!(
            matches!(result, Err(DaemonClientError::Status(status)) if status.code() == tonic::Code::DeadlineExceeded)
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(UPLOAD_MUTATION_TIMEOUT, Duration::from_secs(30));
    }

    #[tokio::test]
    async fn canceled_upload_removes_private_staging_file() {
        let harness = DaemonHarness::spawn().await;
        let bridge = FileBridge::new(TestBackend {
            daemon: harness.client().await,
            deny_authorization: false,
            restart_deadline: None,
        });
        let destination = harness.workspace_root().join("canceled.bin");
        let destination = destination.to_string_lossy().into_owned();
        let (tx, rx) = tokio::sync::mpsc::channel::<
            Result<connectrpc::StreamMessage<proto::UploadFileRequest>, connectrpc::ConnectError>,
        >(2);
        let upload = tokio::spawn(async move {
            proto::FileService::upload_file(
                &bridge,
                RequestContext::default(),
                Box::pin(ReceiverStream::new(rx)),
            )
            .await
        });
        tx.send(Ok(connectrpc::StreamMessage::from_message(
            &proto::UploadFileRequest {
                payload: Some(proto::upload_file_request::Payload::Header(Box::new(
                    proto::UploadFileHeader {
                        org_id: "local".into(),
                        environment_id: "environment".into(),
                        path: destination,
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )))
        .await
        .expect("send upload header");

        let deadline = Instant::now() + Duration::from_secs(2);
        while !has_staging_file(harness.workspace_root()) {
            assert!(
                Instant::now() < deadline,
                "upload staging file was not created"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        upload.abort();
        assert!(
            upload
                .await
                .expect_err("upload task must be canceled")
                .is_cancelled()
        );
        drop(tx);

        let deadline = Instant::now() + Duration::from_secs(2);
        while has_staging_file(harness.workspace_root()) {
            assert!(
                Instant::now() < deadline,
                "canceled upload staging file remained"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!harness.workspace_root().join("canceled.bin").exists());
        harness.shutdown().await;
    }

    fn has_staging_file(workspace: &Path) -> bool {
        std::fs::read_dir(workspace)
            .expect("read test workspace")
            .flatten()
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .contains(".codewire-upload-")
            })
    }

    fn upload_stream(destination: &str, data: &[u8]) -> InboundStream<proto::UploadFileRequest> {
        let requests = [
            proto::UploadFileRequest {
                payload: Some(proto::upload_file_request::Payload::Header(Box::new(
                    proto::UploadFileHeader {
                        org_id: "local".into(),
                        environment_id: "environment".into(),
                        path: destination.to_owned(),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
            proto::UploadFileRequest {
                payload: Some(proto::upload_file_request::Payload::Chunk(data.to_vec())),
                ..Default::default()
            },
        ]
        .map(|request| Ok(connectrpc::StreamMessage::from_message(&request)));
        Box::pin(futures::stream::iter(requests))
    }
}
