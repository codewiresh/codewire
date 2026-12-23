//! Connect-RPC `codewire.v1.ArtifactService` handler (#8074).

use std::sync::Arc;

use buffa_types::google::protobuf::Timestamp;
use codewire_proto::codewire::v1::{
    AbortArtifactUploadRequest, AbortArtifactUploadResponse, ArtifactRenderKind as ProtoRenderKind,
    ArtifactService, ArtifactServiceExt, ArtifactSummary, ArtifactVersionInfo,
    ArtifactVisibility as ProtoVisibility, BeginArtifactUploadRequest, BeginArtifactUploadResponse,
    CompleteArtifactUploadRequest, CompleteArtifactUploadResponse, DeleteArtifactRequest,
    DeleteArtifactResponse, DownloadArtifactVersionRequest, DownloadArtifactVersionResponse,
    GetArtifactVersionRequest, GetArtifactVersionResponse, ListArtifactsRequest,
    ListArtifactsResponse, SendArtifactToSandboxRequest, SendArtifactToSandboxResponse,
    UpdateArtifactVisibilityRequest, UpdateArtifactVisibilityResponse, UploadArtifactChunkRequest,
    UploadArtifactChunkResponse, download_artifact_version_response,
};
use codewire_server_core::AppError;
use codewire_server_core::connect::{AuthenticatedCaller, auth_caller, auth_user, wire_error};
use codewire_server_core::connect_error::ConnectError as RenderedConnectError;
use connectrpc::{
    ConnectError, RequestContext, Router, ServiceRequest, ServiceResult, ServiceStream,
};

use crate::api::ApiState;
use crate::api::artifacts::classify::{ArtifactRenderKind, ArtifactVisibility};
use crate::api::artifacts::{
    ArtifactSummaryRecord, ArtifactVersionRecord, BeginUploadInput, PublishCaller,
    abort_upload_core, begin_upload_core, complete_upload_core, delete_artifact_core,
    download_version_core, get_version_core, list_artifacts_core, send_to_sandbox_core,
    update_visibility_core, upload_chunk_core,
};

const DOWNLOAD_STREAM_CHUNK_BYTES: usize = 256 * 1024;

pub fn router(state: ApiState) -> Router {
    Arc::new(ArtifactConnectService { state }).register(Router::new())
}

struct ArtifactConnectService {
    state: ApiState,
}

fn rpc_error(error: &AppError, ctx: &RequestContext) -> ConnectError {
    let request_id = ctx
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok());
    wire_error(&RenderedConnectError::from_app_error(error, request_id))
}

fn publish_caller(ctx: &RequestContext) -> Result<PublishCaller, ConnectError> {
    match auth_caller(ctx)? {
        AuthenticatedCaller::User(user) => Ok(PublishCaller::User(user.clone())),
        AuthenticatedCaller::Sandbox(sandbox) => Ok(PublishCaller::Sandbox(sandbox.clone())),
    }
}

fn proto_timestamp(dt: time::OffsetDateTime) -> Timestamp {
    Timestamp::from_unix(dt.unix_timestamp(), dt.nanosecond() as i32)
}

fn proto_visibility(value: ArtifactVisibility) -> ProtoVisibility {
    match value {
        ArtifactVisibility::Private => ProtoVisibility::ARTIFACT_VISIBILITY_PRIVATE,
        ArtifactVisibility::OrgMembers => ProtoVisibility::ARTIFACT_VISIBILITY_ORG_MEMBERS,
    }
}

fn proto_render_kind(value: ArtifactRenderKind) -> ProtoRenderKind {
    match value {
        ArtifactRenderKind::Markdown => ProtoRenderKind::ARTIFACT_RENDER_KIND_MARKDOWN,
        ArtifactRenderKind::Image => ProtoRenderKind::ARTIFACT_RENDER_KIND_IMAGE,
        ArtifactRenderKind::Download => ProtoRenderKind::ARTIFACT_RENDER_KIND_DOWNLOAD,
    }
}

fn proto_summary(value: ArtifactSummaryRecord) -> ArtifactSummary {
    ArtifactSummary {
        id: value.id,
        org_id: value.org_id,
        creator_user_id: value.creator_user_id,
        creator_display_name: value.creator_display_name,
        title: value.title,
        visibility: proto_visibility(value.visibility).into(),
        latest_version: value.latest_version,
        latest_filename: value.latest_filename,
        latest_content_type: value.latest_content_type,
        latest_render_kind: proto_render_kind(value.latest_render_kind).into(),
        latest_size_bytes: value.latest_size_bytes,
        latest_publisher_label: value.latest_publisher_label,
        source_environment_id: value.source_environment_id,
        source_environment_name: value.source_environment_name,
        created_at: Some(proto_timestamp(value.created_at)).into(),
        updated_at: Some(proto_timestamp(value.updated_at)).into(),
        ..Default::default()
    }
}

fn proto_version(value: ArtifactVersionRecord) -> ArtifactVersionInfo {
    let viewer_path = value.viewer_path();
    ArtifactVersionInfo {
        id: value.id,
        artifact_id: value.artifact_id,
        version_number: value.version_number,
        filename: value.filename,
        content_type: value.content_type,
        render_kind: proto_render_kind(value.render_kind).into(),
        size_bytes: value.size_bytes,
        sha256: value.sha256,
        source_environment_id: value.source_environment_id,
        source_environment_name: value.source_environment_name,
        source_session_id: value.source_session_id,
        publisher_label: value.publisher_label,
        created_by_user_id: value.created_by_user_id,
        created_by_display_name: value.created_by_display_name,
        created_at: Some(proto_timestamp(value.created_at)).into(),
        committed_at: Some(proto_timestamp(value.committed_at)).into(),
        viewer_path,
        ..Default::default()
    }
}

#[allow(refining_impl_trait)]
impl ArtifactService for ArtifactConnectService {
    async fn begin_artifact_upload(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, BeginArtifactUploadRequest>,
    ) -> ServiceResult<BeginArtifactUploadResponse> {
        let caller = publish_caller(&ctx)?;
        let req = request.view();
        let output = begin_upload_core(
            &self.state.pool,
            self.state.artifact_store.as_ref(),
            &caller,
            BeginUploadInput {
                org_id: req.org_id.to_owned(),
                artifact_id: req.artifact_id.to_owned(),
                filename: req.filename.to_owned(),
                title: req.title.to_owned(),
                expected_size_bytes: req.expected_size_bytes,
                publisher_label: req.publisher_label.to_owned(),
                session_id: req.session_id.to_owned(),
            },
        )
        .await
        .map_err(|e| rpc_error(&e, &ctx))?;

        connectrpc::Response::ok(BeginArtifactUploadResponse {
            upload_id: output.upload_id,
            artifact_id: output.artifact_id,
            version_number: output.version_number,
            max_chunk_bytes: output.max_chunk_bytes,
            ..Default::default()
        })
    }

    async fn upload_artifact_chunk(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UploadArtifactChunkRequest>,
    ) -> ServiceResult<UploadArtifactChunkResponse> {
        let caller = publish_caller(&ctx)?;
        let req = request.view();
        let upload_id = req.upload_id.to_owned();
        let bytes_received = upload_chunk_core(
            &self.state.pool,
            self.state.artifact_store.as_ref(),
            &caller,
            &upload_id,
            req.offset,
            req.data.to_vec(),
        )
        .await
        .map_err(|e| rpc_error(&e, &ctx))?;

        connectrpc::Response::ok(UploadArtifactChunkResponse {
            upload_id,
            bytes_received,
            ..Default::default()
        })
    }

    async fn complete_artifact_upload(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CompleteArtifactUploadRequest>,
    ) -> ServiceResult<CompleteArtifactUploadResponse> {
        let caller = publish_caller(&ctx)?;
        let req = request.view();
        let output = complete_upload_core(
            &self.state.pool,
            self.state.artifact_store.as_ref(),
            &self.state.artifact_completion_limiter,
            &self.state.frontend_url,
            &caller,
            req.upload_id,
            req.expected_sha256,
        )
        .await
        .map_err(|e| rpc_error(&e, &ctx))?;

        connectrpc::Response::ok(CompleteArtifactUploadResponse {
            artifact: Some(proto_summary(output.artifact)).into(),
            version: Some(proto_version(output.version)).into(),
            viewer_path: output.viewer_path,
            viewer_url: output.viewer_url,
            ..Default::default()
        })
    }

    async fn abort_artifact_upload(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, AbortArtifactUploadRequest>,
    ) -> ServiceResult<AbortArtifactUploadResponse> {
        let caller = publish_caller(&ctx)?;
        let req = request.view();
        abort_upload_core(
            &self.state.pool,
            self.state.artifact_store.as_ref(),
            &caller,
            req.upload_id,
        )
        .await
        .map_err(|e| rpc_error(&e, &ctx))?;
        connectrpc::Response::ok(AbortArtifactUploadResponse::default())
    }

    async fn get_artifact_version(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetArtifactVersionRequest>,
    ) -> ServiceResult<GetArtifactVersionResponse> {
        let user = auth_user(&ctx)?.clone();
        let req = request.view();
        let output = get_version_core(&self.state.pool, &user, req.artifact_id, req.version_number)
            .await
            .map_err(|e| rpc_error(&e, &ctx))?;

        connectrpc::Response::ok(GetArtifactVersionResponse {
            artifact: Some(proto_summary(output.artifact)).into(),
            version: Some(proto_version(output.version)).into(),
            versions: output.versions.into_iter().map(proto_version).collect(),
            can_share: output.can_share,
            org_name: output.org_name,
            org_slug: output.org_slug,
            ..Default::default()
        })
    }

    async fn download_artifact_version(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DownloadArtifactVersionRequest>,
    ) -> ServiceResult<ServiceStream<DownloadArtifactVersionResponse>> {
        let user = auth_user(&ctx)?.clone();
        let req = request.view();
        let output = download_version_core(
            &self.state.pool,
            self.state.artifact_store.as_ref(),
            &user,
            req.artifact_id,
            req.version_number,
        )
        .await
        .map_err(|e| rpc_error(&e, &ctx))?;

        let mut frames =
            Vec::with_capacity(1 + output.bytes.len().div_ceil(DOWNLOAD_STREAM_CHUNK_BYTES));
        frames.push(Ok(DownloadArtifactVersionResponse {
            payload: Some(download_artifact_version_response::Payload::Info(Box::new(
                proto_version(output.version),
            ))),
            ..Default::default()
        }));
        for chunk in output.bytes.chunks(DOWNLOAD_STREAM_CHUNK_BYTES) {
            frames.push(Ok(DownloadArtifactVersionResponse {
                payload: Some(download_artifact_version_response::Payload::Chunk(
                    chunk.to_vec(),
                )),
                ..Default::default()
            }));
        }

        connectrpc::Response::ok(Box::pin(futures::stream::iter(frames)))
    }

    async fn list_artifacts(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListArtifactsRequest>,
    ) -> ServiceResult<ListArtifactsResponse> {
        let user = auth_user(&ctx)?.clone();
        let req = request.view();
        let artifacts = list_artifacts_core(
            &self.state.pool,
            &user,
            req.org_id,
            req.source_environment_id,
            req.limit,
        )
        .await
        .map_err(|e| rpc_error(&e, &ctx))?;

        connectrpc::Response::ok(ListArtifactsResponse {
            artifacts: artifacts.into_iter().map(proto_summary).collect(),
            ..Default::default()
        })
    }

    async fn update_artifact_visibility(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UpdateArtifactVisibilityRequest>,
    ) -> ServiceResult<UpdateArtifactVisibilityResponse> {
        let user = auth_user(&ctx)?.clone();
        let req = request.view();
        let visibility = match req.visibility.as_known() {
            Some(ProtoVisibility::ARTIFACT_VISIBILITY_PRIVATE) => ArtifactVisibility::Private,
            Some(ProtoVisibility::ARTIFACT_VISIBILITY_ORG_MEMBERS) => {
                ArtifactVisibility::OrgMembers
            }
            _ => {
                return Err(rpc_error(
                    &AppError::BadRequest("visibility must be private or org_members".into()),
                    &ctx,
                ));
            }
        };
        let summary = update_visibility_core(&self.state.pool, &user, req.artifact_id, visibility)
            .await
            .map_err(|e| rpc_error(&e, &ctx))?;

        connectrpc::Response::ok(UpdateArtifactVisibilityResponse {
            artifact: Some(proto_summary(summary)).into(),
            ..Default::default()
        })
    }

    async fn send_artifact_to_sandbox(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SendArtifactToSandboxRequest>,
    ) -> ServiceResult<SendArtifactToSandboxResponse> {
        let user = auth_user(&ctx)?.clone();
        let req = request.view();
        let output = send_to_sandbox_core(
            &self.state,
            &user,
            req.artifact_id,
            req.version_number,
            req.target_environment_id,
            req.destination_path,
        )
        .await
        .map_err(|e| rpc_error(&e, &ctx))?;

        connectrpc::Response::ok(SendArtifactToSandboxResponse {
            target_environment_id: output.target_environment_id,
            destination_path: output.destination_path,
            bytes_written: output.bytes_written,
            sha256: output.sha256,
            ..Default::default()
        })
    }

    async fn delete_artifact(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DeleteArtifactRequest>,
    ) -> ServiceResult<DeleteArtifactResponse> {
        let user = auth_user(&ctx)?.clone();
        let req = request.view();
        delete_artifact_core(&self.state, &user, req.artifact_id)
            .await
            .map_err(|e| rpc_error(&e, &ctx))?;
        connectrpc::Response::ok(DeleteArtifactResponse::default())
    }
}
