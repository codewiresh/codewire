//! Client-facing Connect-RPC services served by orchestration.

use std::time::Duration;

use axum::http::StatusCode;
use codewire_server_core::AppError;
use codewire_server_core::connect::wire_error;
use codewire_server_core::connect_error::ConnectError as RenderedConnectError;
use connectrpc::RequestContext;

pub mod access_profiles;
pub mod account;
pub mod admin;
mod admin_rate_limits;
pub mod api_keys;
pub mod artifacts;
pub mod assistant_channels;
pub mod audit;
pub mod automations;
pub mod browser_session;
pub mod cache;
pub mod checkpoints;
pub mod credentials;
pub mod environment;
pub mod environment_agent;
pub mod environment_browser;
pub mod environment_cw_runtime;
pub mod environment_desktop;
pub mod environment_import;
pub mod environment_session;
pub mod environment_setup;
pub mod exec;
pub mod feedback;
pub mod file;
pub mod host_agent;
pub mod hosts;
pub mod live;
pub mod mesh_authorization;
pub mod mesh_peer;
pub mod mesh_revocation;
pub mod mesh_rex;
pub mod network_policies;
pub mod operations;
pub mod org_otel;
pub mod organizations;
pub mod ports;
pub mod presets;
pub mod sandbox_identity;
pub(crate) mod sandbox_self;
pub mod secrets;
pub mod snapshots;
pub mod tailscale_connections;
pub mod volumes;

/// Shared D12 renderer for sandbox-gated RPCs. ExecService and FileService
/// both call the same target gate, so state/access/upstream failures must keep
/// one canonical Connect meaning.
/// Admits a stream on `surface` into an environment of `org_id` to this
/// process's revocation fence (#3586), with the end it takes when the
/// authority that admitted it, or its membership of `org_id`, is lost.
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
pub(crate) async fn fenced_stream(
    state: &crate::api::ApiState,
    ctx: &RequestContext,
    surface: &'static str,
    org_id: &str,
    environment_id: &str,
) -> Result<codewire_daemon_bridge::drain::EndSignal, connectrpc::ConnectError> {
    let (admitted, watch) = codewire_server_core::connect::admit_environment_stream(
        ctx,
        &state.revocation,
        org_id,
        environment_id,
    )
    .await?;
    Ok(watch.into_connect_end(
        state.pool.clone(),
        admitted,
        codewire_server_core::revocation::StreamSite {
            surface,
            environment_id: Some(environment_id.to_owned()),
        },
    ))
}

pub(crate) fn rendered_workspace_error(
    error: &AppError,
    request_id: Option<&str>,
) -> RenderedConnectError {
    rendered_workspace_error_with_reason(error, request_id).0
}

pub(crate) fn rendered_workspace_error_with_reason(
    error: &AppError,
    request_id: Option<&str>,
) -> (RenderedConnectError, &'static str) {
    if let AppError::BadRequest(detail) = error
        && detail.as_ref() == "environment must be running"
    {
        return (
            RenderedConnectError::from_app_error(
                &AppError::Coded {
                    status: StatusCode::BAD_REQUEST,
                    code: "invalid_state",
                    detail: detail.clone(),
                },
                request_id,
            ),
            "invalid_state",
        );
    }

    if let AppError::Coded {
        status,
        code,
        detail,
    } = error
        && *status == StatusCode::FORBIDDEN
        && code.is_empty()
        && detail.as_ref() == "access denied"
    {
        return (
            RenderedConnectError::from_app_error(
                &AppError::Coded {
                    status: *status,
                    code: "access_denied",
                    detail: detail.clone(),
                },
                request_id,
            ),
            "access_denied",
        );
    }

    let reason = match error {
        AppError::ServiceUnavailable(detail) if detail.as_ref() == "environment is starting" => {
            "environment_starting"
        }
        AppError::ServiceUnavailable(detail)
            if matches!(
                detail.as_ref(),
                "environment is not running on its host"
                    | "the environment's host is unavailable; try again"
                    | "host report is unavailable"
            ) =>
        {
            "host_unavailable"
        }
        AppError::Precondition(detail)
            if detail.as_ref() == crate::api::environment_daemon::SETUP_NOT_READY =>
        {
            "setup_not_ready"
        }
        AppError::Precondition(detail)
            if detail.as_ref() == crate::api::environment_daemon::SESSION_OUTCOME_UNCERTAIN =>
        {
            "session_outcome_uncertain"
        }
        _ => crate::create_failure_metrics::app_error_reason(error),
    };
    let rendered = RenderedConnectError::from_app_error(error, request_id);
    if matches!(error, AppError::Upstream(_)) {
        (rendered.with_retry_delay(Duration::from_secs(1)), reason)
    } else {
        (rendered, reason)
    }
}

pub(crate) fn workspace_rpc_error(
    error: &AppError,
    ctx: &RequestContext,
) -> connectrpc::ConnectError {
    let request_id = ctx
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok());
    wire_error(&rendered_workspace_error(error, request_id))
}
