//! Connect-RPC client helpers for Codewire Artifacts (`docs/dev/ARTIFACTS.md`,
//! #8074). Always forwards the caller's dashboard session cookie so
//! `codewire-orchestration` enforces org gate, membership, and visibility live.

use std::time::Duration;

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    ArtifactServiceClient, ArtifactSummary, ArtifactVersionInfo, ArtifactVisibility,
    DeleteArtifactRequest, DownloadArtifactVersionRequest, DownloadArtifactVersionResponse,
    GetArtifactVersionRequest, GetArtifactVersionResponse, ListArtifactsRequest,
    SendArtifactToSandboxRequest, SendArtifactToSandboxResponse, UpdateArtifactVisibilityRequest,
    download_artifact_version_response,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::state::AppState;
use crate::transport::BrowserTransport;

const ARTIFACT_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const ARTIFACT_STREAM_TIMEOUT: Duration = Duration::from_secs(120);

fn client(
    state: &AppState,
    cookie: HeaderValue,
    timeout: Duration,
) -> ArtifactServiceClient<BrowserTransport> {
    ArtifactServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone()).with_default_timeout(timeout),
    )
}

pub(crate) async fn get_artifact_version(
    state: &AppState,
    cookie: HeaderValue,
    artifact_id: &str,
    version_number: i32,
) -> Result<GetArtifactVersionResponse, ConnectError> {
    let response = client(state, cookie, ARTIFACT_RPC_TIMEOUT)
        .get_artifact_version(GetArtifactVersionRequest {
            artifact_id: artifact_id.to_owned(),
            version_number,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response)
}

pub(crate) async fn download_artifact_version(
    state: &AppState,
    cookie: HeaderValue,
    artifact_id: &str,
    version_number: i32,
) -> Result<(ArtifactVersionInfo, Vec<u8>), ConnectError> {
    let mut stream = client(state, cookie, ARTIFACT_STREAM_TIMEOUT)
        .download_artifact_version(DownloadArtifactVersionRequest {
            artifact_id: artifact_id.to_owned(),
            version_number,
            ..Default::default()
        })
        .await?;

    let mut info = None;
    let mut bytes = Vec::new();
    while let Some(frame) = stream.message::<DownloadArtifactVersionResponse>().await? {
        let msg = frame.to_owned_message();
        match msg.payload {
            Some(download_artifact_version_response::Payload::Info(meta)) => {
                info = Some(*meta);
            }
            Some(download_artifact_version_response::Payload::Chunk(chunk)) => {
                bytes.extend_from_slice(&chunk);
            }
            None => {}
        }
    }
    let info = info.ok_or_else(|| ConnectError::internal("artifact stream omitted metadata"))?;
    Ok((info, bytes))
}

pub(crate) async fn list_artifacts(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    source_environment_id: &str,
    limit: i32,
) -> Result<Vec<ArtifactSummary>, ConnectError> {
    let response = client(state, cookie, ARTIFACT_RPC_TIMEOUT)
        .list_artifacts(ListArtifactsRequest {
            org_id: org_id.to_owned(),
            source_environment_id: source_environment_id.to_owned(),
            limit,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.artifacts)
}

pub(crate) async fn update_artifact_visibility(
    state: &AppState,
    cookie: HeaderValue,
    artifact_id: &str,
    visibility: ArtifactVisibility,
) -> Result<ArtifactSummary, ConnectError> {
    let response = client(state, cookie, ARTIFACT_RPC_TIMEOUT)
        .update_artifact_visibility(UpdateArtifactVisibilityRequest {
            artifact_id: artifact_id.to_owned(),
            visibility: visibility.into(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.artifact.into_option().unwrap_or_default())
}

pub(crate) async fn send_artifact_to_sandbox(
    state: &AppState,
    cookie: HeaderValue,
    artifact_id: &str,
    version_number: i32,
    target_environment_id: &str,
    destination_path: &str,
) -> Result<SendArtifactToSandboxResponse, ConnectError> {
    let response = client(state, cookie, ARTIFACT_STREAM_TIMEOUT)
        .send_artifact_to_sandbox(SendArtifactToSandboxRequest {
            artifact_id: artifact_id.to_owned(),
            version_number,
            target_environment_id: target_environment_id.to_owned(),
            destination_path: destination_path.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response)
}

pub(crate) async fn delete_artifact(
    state: &AppState,
    cookie: HeaderValue,
    artifact_id: &str,
) -> Result<(), ConnectError> {
    client(state, cookie, ARTIFACT_RPC_TIMEOUT)
        .delete_artifact(DeleteArtifactRequest {
            artifact_id: artifact_id.to_owned(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) fn is_org_shared(visibility: Option<ArtifactVisibility>) -> bool {
    matches!(
        visibility,
        Some(ArtifactVisibility::ARTIFACT_VISIBILITY_ORG_MEMBERS)
    )
}
