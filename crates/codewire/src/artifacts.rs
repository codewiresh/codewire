//! Native Artifacts API (`codewire.v1.ArtifactService`) on [`CodewireClient`]
//! and ergonomic [`Artifacts`] handle on [`Codewire`].

use std::fmt::Write as _;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use connectrpc::ErrorCode;
use futures_util::{Stream, TryStreamExt as _};
use sha2::{Digest, Sha256};

use crate::{
    AbortArtifactUploadRequest, AbortArtifactUploadResponse, ArtifactSummary, ArtifactVersionInfo,
    ArtifactVisibility, BeginArtifactUploadRequest, BeginArtifactUploadResponse, ClientError,
    Codewire, CodewireClient, CompleteArtifactUploadRequest, CompleteArtifactUploadResponse,
    DeleteArtifactRequest, DeleteArtifactResponse, DownloadArtifactVersionRequest,
    DownloadArtifactVersionResponse, GetArtifactVersionRequest, GetArtifactVersionResponse,
    ListArtifactsRequest, ListArtifactsResponse, SendArtifactToSandboxRequest,
    SendArtifactToSandboxResponse, UpdateArtifactVisibilityRequest,
    UpdateArtifactVisibilityResponse, UploadArtifactChunkRequest, UploadArtifactChunkResponse,
    download_artifact_version_response,
};

const DEFAULT_UPLOAD_CHUNK_BYTES: usize = 4 * 1024 * 1024;

fn hex_sha256(bytes: &[u8]) -> String {
    format_digest(&Sha256::digest(bytes))
}

fn format_digest(digest: &[u8]) -> String {
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

impl CodewireClient {
    /// Reserves a new artifact (or next version of an existing artifact) in
    /// uploading state.
    pub async fn begin_artifact_upload(
        &self,
        request: BeginArtifactUploadRequest,
    ) -> Result<BeginArtifactUploadResponse, ClientError> {
        self.inner
            .artifacts
            .begin_artifact_upload_with_options(request, self.session_unary_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Uploads one ordered byte chunk for an active upload session.
    pub async fn upload_artifact_chunk(
        &self,
        request: UploadArtifactChunkRequest,
    ) -> Result<UploadArtifactChunkResponse, ClientError> {
        self.inner
            .artifacts
            .upload_artifact_chunk_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Verifies SHA-256 and commits the immutable artifact version atomically.
    pub async fn complete_artifact_upload(
        &self,
        request: CompleteArtifactUploadRequest,
    ) -> Result<CompleteArtifactUploadResponse, ClientError> {
        self.inner
            .artifacts
            .complete_artifact_upload_with_options(request, self.session_unary_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Aborts an in-progress upload and removes staged bytes.
    pub async fn abort_artifact_upload(
        &self,
        request: AbortArtifactUploadRequest,
    ) -> Result<AbortArtifactUploadResponse, ClientError> {
        self.inner
            .artifacts
            .abort_artifact_upload_with_options(request, self.session_unary_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Returns metadata, provenance, and committed version list for one
    /// artifact version (`version_number = 0` selects the latest version).
    pub async fn get_artifact_version(
        &self,
        request: GetArtifactVersionRequest,
    ) -> Result<GetArtifactVersionResponse, ClientError> {
        self.inner
            .artifacts
            .get_artifact_version_with_options(request, self.session_unary_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Streams metadata and committed bytes for one artifact version.
    pub async fn download_artifact_version(
        &self,
        request: DownloadArtifactVersionRequest,
    ) -> Result<
        impl Stream<Item = Result<DownloadArtifactVersionResponse, ClientError>> + Send + use<>,
        ClientError,
    > {
        let stream = self
            .inner
            .artifacts
            .download_artifact_version_with_options(request, self.auth_options().await?)
            .await
            .map_err(ClientError::from)?;
        Ok(futures_util::stream::try_unfold(
            stream,
            |mut stream| async move {
                let message = stream
                    .message::<DownloadArtifactVersionResponse>()
                    .await
                    .map_err(ClientError::from)?
                    .map(|message| message.to_owned_message());
                Ok(message.map(|message| (message, stream)))
            },
        ))
    }

    /// Lists artifacts visible to the caller in an enabled organization.
    pub async fn list_artifacts(
        &self,
        request: ListArtifactsRequest,
    ) -> Result<ListArtifactsResponse, ClientError> {
        self.inner
            .artifacts
            .list_artifacts_with_options(request, self.session_unary_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Changes an artifact's visibility between private and organization members.
    pub async fn update_artifact_visibility(
        &self,
        request: UpdateArtifactVisibilityRequest,
    ) -> Result<UpdateArtifactVisibilityResponse, ClientError> {
        self.inner
            .artifacts
            .update_artifact_visibility_with_options(request, self.session_unary_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Streams one committed artifact version into a running Sandbox.
    pub async fn send_artifact_to_sandbox(
        &self,
        request: SendArtifactToSandboxRequest,
    ) -> Result<SendArtifactToSandboxResponse, ClientError> {
        self.inner
            .artifacts
            .send_artifact_to_sandbox_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Permanently deletes an artifact and all of its versions.
    pub async fn delete_artifact(
        &self,
        request: DeleteArtifactRequest,
    ) -> Result<DeleteArtifactResponse, ClientError> {
        self.inner
            .artifacts
            .delete_artifact_with_options(request, self.session_unary_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }
}

/// Optional filters for [`Artifacts::list`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListArtifactsOptions {
    /// Override the client's default organization ID.
    pub org_id: Option<String>,
    /// Filter to artifacts with at least one version published from this environment.
    pub source_environment_id: Option<String>,
    /// Maximum number of artifacts to return (server default when omitted or `<= 0`).
    pub limit: Option<i32>,
}

/// Optional parameters for [`Artifacts::upload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UploadArtifactOptions {
    /// Override the client's default organization ID.
    pub org_id: Option<String>,
    /// Publish a new immutable version of an existing artifact owned by the caller.
    pub artifact_id: Option<String>,
    /// Display title (defaults to the filename on the server).
    pub title: Option<String>,
    /// Optional MIME type hint; server-side sniffing determines final classification.
    pub content_type_hint: Option<String>,
    /// Optional publisher label (e.g. `"Claude Code"`, `"ci"`).
    pub publisher_label: Option<String>,
    /// Optional originating session ID.
    pub session_id: Option<String>,
}

/// Optional parameters for [`Artifacts::send_to_sandbox`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendArtifactToSandboxOptions {
    /// Specific version number (`None` or `0` selects the latest committed version).
    pub version_number: Option<i32>,
    /// Destination path inside the target Sandbox (defaults to `/workspace/<filename>`).
    pub destination_path: Option<String>,
}

/// Downloaded artifact version metadata and SHA-256-verified bytes.
#[derive(Clone, Debug, PartialEq)]
pub struct DownloadedArtifact {
    pub version: ArtifactVersionInfo,
    pub data: Bytes,
}

type ArtifactChunkStream = Pin<Box<dyn Stream<Item = Result<Bytes, ClientError>> + Send>>;

/// Streaming artifact download with upfront metadata and end-of-stream SHA-256
/// verification.
pub struct ArtifactDownloadStream {
    version: ArtifactVersionInfo,
    chunks: ArtifactChunkStream,
    hasher: Sha256,
    finished: bool,
}

impl ArtifactDownloadStream {
    /// Metadata for the artifact version being streamed.
    pub fn version(&self) -> &ArtifactVersionInfo {
        &self.version
    }

    /// Consumes the stream and returns the full verified payload.
    pub async fn collect_bytes(mut self) -> Result<DownloadedArtifact, ClientError> {
        let mut buf = Vec::with_capacity(self.version.size_bytes.max(0) as usize);
        while let Some(chunk) = self.try_next().await? {
            buf.extend_from_slice(&chunk);
        }
        Ok(DownloadedArtifact {
            version: self.version,
            data: Bytes::from(buf),
        })
    }
}

impl Stream for ArtifactDownloadStream {
    type Item = Result<Bytes, ClientError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.finished {
            return Poll::Ready(None);
        }
        match self.chunks.as_mut().poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(chunk))) => {
                self.hasher.update(&chunk);
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(err))) => {
                self.finished = true;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                self.finished = true;
                if !self.version.sha256.is_empty() {
                    let digest = self.hasher.clone().finalize();
                    let actual = format_digest(&digest);
                    if actual != self.version.sha256 {
                        return Poll::Ready(Some(Err(ClientError::new(
                            ErrorCode::DataLoss,
                            format!(
                                "downloaded artifact SHA-256 mismatch: expected {}, got {actual}",
                                self.version.sha256
                            ),
                        ))));
                    }
                }
                Poll::Ready(None)
            }
        }
    }
}

/// High-level Artifacts handle bound to a [`Codewire`] client.
#[derive(Clone, Debug)]
pub struct Artifacts {
    codewire: Codewire,
}

impl Artifacts {
    pub(crate) fn new(codewire: Codewire) -> Self {
        Self { codewire }
    }

    fn resolve_org(&self, override_org: Option<String>) -> String {
        override_org.unwrap_or_else(|| self.codewire.org_id().to_owned())
    }

    /// Lists artifacts visible to the caller in an enabled organization.
    pub async fn list(
        &self,
        opts: ListArtifactsOptions,
    ) -> Result<Vec<ArtifactSummary>, ClientError> {
        let response = self
            .codewire
            .client()
            .list_artifacts(ListArtifactsRequest {
                org_id: self.resolve_org(opts.org_id),
                source_environment_id: opts.source_environment_id.unwrap_or_default(),
                limit: opts.limit.unwrap_or(0),
                ..Default::default()
            })
            .await?;
        Ok(response.artifacts)
    }

    /// Gets metadata, provenance, and committed version list for one artifact
    /// version (`None` or `Some(0)` selects the latest committed version).
    pub async fn get(
        &self,
        artifact_id: impl Into<String>,
        version_number: Option<i32>,
    ) -> Result<GetArtifactVersionResponse, ClientError> {
        self.codewire
            .client()
            .get_artifact_version(GetArtifactVersionRequest {
                artifact_id: artifact_id.into(),
                version_number: version_number.unwrap_or(0),
                ..Default::default()
            })
            .await
    }

    /// Uploads an artifact atomically using chunked upload, SHA-256
    /// verification, and automatic abort-on-failure cleanup.
    pub async fn upload(
        &self,
        filename: impl Into<String>,
        data: impl AsRef<[u8]>,
        opts: UploadArtifactOptions,
    ) -> Result<CompleteArtifactUploadResponse, ClientError> {
        let bytes = data.as_ref();
        let sha256 = hex_sha256(bytes);
        let client = self.codewire.client();

        let begin = client
            .begin_artifact_upload(BeginArtifactUploadRequest {
                org_id: self.resolve_org(opts.org_id),
                artifact_id: opts.artifact_id.unwrap_or_default(),
                filename: filename.into(),
                title: opts.title.unwrap_or_default(),
                expected_size_bytes: bytes.len() as i64,
                content_type_hint: opts.content_type_hint.unwrap_or_default(),
                publisher_label: opts.publisher_label.unwrap_or_default(),
                session_id: opts.session_id.unwrap_or_default(),
                ..Default::default()
            })
            .await?;

        let chunk_size = if begin.max_chunk_bytes > 0 {
            begin.max_chunk_bytes as usize
        } else {
            DEFAULT_UPLOAD_CHUNK_BYTES
        };

        let mut offset: i64 = 0;
        for chunk in bytes.chunks(chunk_size) {
            if let Err(err) = client
                .upload_artifact_chunk(UploadArtifactChunkRequest {
                    upload_id: begin.upload_id.clone(),
                    offset,
                    data: chunk.to_vec(),
                    ..Default::default()
                })
                .await
            {
                let _ = client
                    .abort_artifact_upload(AbortArtifactUploadRequest {
                        upload_id: begin.upload_id,
                        ..Default::default()
                    })
                    .await;
                return Err(err);
            }
            offset += chunk.len() as i64;
        }

        match client
            .complete_artifact_upload(CompleteArtifactUploadRequest {
                upload_id: begin.upload_id.clone(),
                expected_sha256: sha256,
                ..Default::default()
            })
            .await
        {
            Ok(completed) => Ok(completed),
            Err(err) => {
                let _ = client
                    .abort_artifact_upload(AbortArtifactUploadRequest {
                        upload_id: begin.upload_id,
                        ..Default::default()
                    })
                    .await;
                Err(err)
            }
        }
    }

    /// Streams one committed artifact version with upfront metadata and
    /// end-of-stream SHA-256 verification.
    pub async fn download_stream(
        &self,
        artifact_id: impl Into<String>,
        version_number: Option<i32>,
    ) -> Result<ArtifactDownloadStream, ClientError> {
        let mut raw = Box::pin(
            self.codewire
                .client()
                .download_artifact_version(DownloadArtifactVersionRequest {
                    artifact_id: artifact_id.into(),
                    version_number: version_number.unwrap_or(0),
                    ..Default::default()
                })
                .await?,
        );

        let mut version = None;
        let mut first_chunk: Option<Bytes> = None;
        while let Some(frame) = raw.try_next().await? {
            match frame.payload {
                Some(download_artifact_version_response::Payload::Info(info)) => {
                    version = Some(*info);
                    break;
                }
                Some(download_artifact_version_response::Payload::Chunk(chunk)) => {
                    first_chunk = Some(Bytes::from(chunk));
                    break;
                }
                None => {}
            }
        }

        let version = version.ok_or_else(|| {
            ClientError::new(
                ErrorCode::Internal,
                "artifact download stream omitted metadata header",
            )
        })?;

        let chunks: ArtifactChunkStream = Box::pin(futures_util::stream::try_unfold(
            (first_chunk, raw),
            |(mut pending, mut raw)| async move {
                if let Some(chunk) = pending.take() {
                    return Ok(Some((chunk, (None, raw))));
                }
                while let Some(frame) = raw.try_next().await? {
                    if let Some(download_artifact_version_response::Payload::Chunk(chunk)) =
                        frame.payload
                    {
                        return Ok(Some((Bytes::from(chunk), (None, raw))));
                    }
                }
                Ok(None)
            },
        ));

        Ok(ArtifactDownloadStream {
            version,
            chunks,
            hasher: Sha256::new(),
            finished: false,
        })
    }

    /// Downloads one committed artifact version into memory and verifies its
    /// SHA-256 digest.
    pub async fn download(
        &self,
        artifact_id: impl Into<String>,
        version_number: Option<i32>,
    ) -> Result<DownloadedArtifact, ClientError> {
        self.download_stream(artifact_id, version_number)
            .await?
            .collect_bytes()
            .await
    }

    /// Changes an artifact's visibility between private and organization members.
    pub async fn update_visibility(
        &self,
        artifact_id: impl Into<String>,
        visibility: ArtifactVisibility,
    ) -> Result<ArtifactSummary, ClientError> {
        let response = self
            .codewire
            .client()
            .update_artifact_visibility(UpdateArtifactVisibilityRequest {
                artifact_id: artifact_id.into(),
                visibility: visibility.into(),
                ..Default::default()
            })
            .await?;
        response.artifact.into_option().ok_or_else(|| {
            ClientError::new(
                ErrorCode::Internal,
                "update_artifact_visibility response omitted artifact",
            )
        })
    }

    /// Streams one committed artifact version into a running Sandbox.
    pub async fn send_to_sandbox(
        &self,
        artifact_id: impl Into<String>,
        target_environment_id: impl Into<String>,
        opts: SendArtifactToSandboxOptions,
    ) -> Result<SendArtifactToSandboxResponse, ClientError> {
        self.codewire
            .client()
            .send_artifact_to_sandbox(SendArtifactToSandboxRequest {
                artifact_id: artifact_id.into(),
                version_number: opts.version_number.unwrap_or(0),
                target_environment_id: target_environment_id.into(),
                destination_path: opts.destination_path.unwrap_or_default(),
                ..Default::default()
            })
            .await
    }

    /// Permanently deletes an artifact and all of its versions.
    pub async fn delete(&self, artifact_id: impl Into<String>) -> Result<(), ClientError> {
        self.codewire
            .client()
            .delete_artifact(DeleteArtifactRequest {
                artifact_id: artifact_id.into(),
                ..Default::default()
            })
            .await?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "artifacts_tests.rs"]
mod tests;
