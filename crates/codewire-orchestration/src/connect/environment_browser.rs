//! Connect-RPC adapter for `EnvironmentBrowserService`
//! (`docs/dev/SANDBOX-BROWSER.md`, #7566).
//!
//! Starts, reads, mints short-lived `cwb_` CDP connect URLs for, and stops
//! the managed Chromium browser inside one running Sandbox. Every daemon
//! answer is vetted through `codewire_daemon_proto::vetted_browser` so an
//! untrusted guest daemon cannot smuggle arbitrary text or fields to callers.

use std::sync::Arc;
use std::time::Duration;

use buffa_types::Timestamp;
use codewire_daemon_bridge::client::{DaemonClient, DaemonClientError};
use codewire_daemon_proto::daemon::v1 as daemon;
use codewire_daemon_proto::{
    DAEMON_CAPABILITY_BROWSER_CDP, validate_browser_proxy_server, validate_browser_viewport,
    vetted_browser,
};
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::connect::{auth_context, auth_user, oauth_bearer_authority, wire_error};
use codewire_server_core::{AppError, AppResult};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};

use crate::api::ApiState;
use crate::api::browser::mint_browser_connect_url_for_environment;
use crate::api::environment_daemon::{BrowserDaemonCall, environment_browser_daemon_core};
use crate::connect::rendered_workspace_error;

pub(crate) const NO_BROWSER_IN_IMAGE: &str = "this environment's image has no Chromium browser; create the environment again on a browser-capable image";
const DAEMON_UPGRADE_REQUIRED: &str =
    "environment daemon upgrade is required; run `cw daemon repair`";
const READINESS_TIMEOUT: Duration = Duration::from_secs(5);

pub fn router(state: ApiState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(EnvironmentBrowserConnectService { state }))
}

struct EnvironmentBrowserConnectService {
    state: ApiState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BrowserRefusal {
    NoBrowserInImage,
    DidNotStart,
    LaunchDenied,
    NotReadyInTime,
    DaemonTooOld,
    TransportLost,
    InvalidAnswer,
    Failed,
}

impl BrowserRefusal {
    pub(crate) fn sentence(self) -> &'static str {
        match self {
            Self::NoBrowserInImage => NO_BROWSER_IN_IMAGE,
            Self::DidNotStart => {
                "the browser did not start: another process in the environment may hold port 9222, \
                 or a session named codewire-browser is in the way; check the codewire-browser \
                 session output"
            }
            Self::LaunchDenied => {
                "the environment did not let the browser launch just now; start it again"
            }
            Self::NotReadyInTime => {
                "the browser was not ready in time; start it again, and read the codewire-browser \
                 session output if it repeats"
            }
            Self::DaemonTooOld => "the environment's daemon is too old for the managed browser",
            Self::TransportLost => "environment browser transport was lost",
            Self::InvalidAnswer => "environment daemon returned an invalid browser state",
            Self::Failed => "environment browser request failed",
        }
    }
}

pub(crate) fn parse_browser_launch_options(
    headless: Option<bool>,
    viewport_width: i32,
    viewport_height: i32,
    proxy_server: &str,
) -> AppResult<daemon::StartBrowserRequest> {
    let width = u32::try_from(viewport_width)
        .map_err(|_| AppError::BadRequest("viewport_width must be non-negative".into()))?;
    let height = u32::try_from(viewport_height)
        .map_err(|_| AppError::BadRequest("viewport_height must be non-negative".into()))?;
    let (width, height) = validate_browser_viewport(width, height)
        .map_err(|error| AppError::BadRequest(error.to_string().into()))?;
    let proxy = validate_browser_proxy_server(proxy_server)
        .map_err(|error| AppError::BadRequest(error.to_string().into()))?;
    Ok(daemon::StartBrowserRequest {
        headless: Some(headless.unwrap_or(true)),
        viewport_width: width,
        viewport_height: height,
        proxy_server: proxy.unwrap_or_default(),
    })
}

pub(crate) async fn ready_browser_daemon(
    state: &ApiState,
    user: &codewire_server_core::auth::AuthUser,
    org_id: &str,
    environment_id: &str,
    call: BrowserDaemonCall,
) -> AppResult<DaemonClient> {
    let daemon = environment_browser_daemon_core(state, user, org_id, environment_id, call).await?;
    let ready = daemon.require_ready(&[DAEMON_CAPABILITY_BROWSER_CDP]);
    match tokio::time::timeout(READINESS_TIMEOUT, ready).await {
        Ok(Ok(_)) => Ok(daemon),
        Ok(Err(error)) => Err(daemon_error(error)),
        Err(_) => Err(refusal_error(BrowserRefusal::TransportLost)),
    }
}

pub(crate) async fn start_browser_on_daemon(
    daemon: &DaemonClient,
    request: daemon::StartBrowserRequest,
) -> AppResult<daemon::Browser> {
    match daemon.start_browser(request).await {
        Ok(answer) => vet_browser_answer(answer),
        Err(status) if status.code() == tonic::Code::FailedPrecondition => {
            let refusal = start_refusal(daemon.get_browser().await);
            tracing::warn!(?refusal, "environment browser start refused");
            Err(refusal_error(refusal))
        }
        Err(status) => {
            let refusal = status_refusal(&status);
            tracing::warn!(?refusal, "environment browser start failed");
            Err(refusal_error(refusal))
        }
    }
}

pub(crate) async fn get_browser_on_daemon(daemon: &DaemonClient) -> AppResult<daemon::Browser> {
    let answer = daemon.get_browser().await.map_err(|status| {
        let refusal = status_refusal(&status);
        tracing::warn!(?refusal, "environment browser read failed");
        refusal_error(refusal)
    })?;
    vet_browser_answer(answer)
}

pub(crate) fn vet_browser_answer(answer: Option<daemon::Browser>) -> AppResult<daemon::Browser> {
    vetted_browser(answer, NO_BROWSER_IN_IMAGE)
        .ok_or_else(|| refusal_error(BrowserRefusal::InvalidAnswer))
}

#[allow(refining_impl_trait)]
impl proto::EnvironmentBrowserService for EnvironmentBrowserConnectService {
    async fn start_browser(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::StartBrowserRequest>,
    ) -> ServiceResult<proto::StartBrowserResponse> {
        let user = auth_user(&ctx)?.clone();
        let credential = auth_context(&ctx)?.clone();
        let oauth_authority = oauth_bearer_authority(&ctx).ok().cloned();
        let request = request.to_owned_message();
        let result = async {
            let launch = parse_browser_launch_options(
                request.headless,
                request.viewport_width,
                request.viewport_height,
                &request.proxy_server,
            )?;
            let daemon = ready_browser_daemon(
                &self.state,
                &user,
                &request.org_id,
                &request.environment_id,
                BrowserDaemonCall::Start,
            )
            .await?;
            let browser = start_browser_on_daemon(&daemon, launch).await?;
            if browser.state != daemon::BrowserState::Running as i32 {
                return Err(refusal_error(BrowserRefusal::DidNotStart));
            }
            let connect = mint_browser_connect_url_for_environment(
                &self.state,
                &user,
                &credential,
                oauth_authority.as_ref(),
                &request.org_id,
                &request.environment_id,
            )
            .await?;
            Ok::<_, AppError>((proto_browser(browser), connect))
        }
        .await
        .map_err(|error| render(&error, request_id(&ctx)))?;

        let (browser, connect) = result;
        connectrpc::Response::ok(proto::StartBrowserResponse {
            browser: Some(browser).into(),
            connect_url: connect.url,
            connect_url_expires_at: Some(datetime_to_timestamp(connect.expires_at)).into(),
            ..Default::default()
        })
    }

    async fn get_browser(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::GetBrowserRequest>,
    ) -> ServiceResult<proto::GetBrowserResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let browser = async {
            let daemon = ready_browser_daemon(
                &self.state,
                &user,
                request.org_id,
                request.environment_id,
                BrowserDaemonCall::Read,
            )
            .await?;
            let browser = get_browser_on_daemon(&daemon).await?;
            Ok::<_, AppError>(proto_browser(browser))
        }
        .await
        .map_err(|error| render(&error, request_id(&ctx)))?;

        connectrpc::Response::ok(proto::GetBrowserResponse {
            browser: Some(browser).into(),
            ..Default::default()
        })
    }

    async fn mint_browser_connect_url(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::MintBrowserConnectUrlRequest>,
    ) -> ServiceResult<proto::MintBrowserConnectUrlResponse> {
        let user = auth_user(&ctx)?.clone();
        let credential = auth_context(&ctx)?.clone();
        let oauth_authority = oauth_bearer_authority(&ctx).ok().cloned();
        let request = request.view();
        let connect = async {
            let daemon = ready_browser_daemon(
                &self.state,
                &user,
                request.org_id,
                request.environment_id,
                BrowserDaemonCall::ControlOperator,
            )
            .await?;
            let browser = get_browser_on_daemon(&daemon).await?;
            if browser.state != daemon::BrowserState::Running as i32 {
                return Err(AppError::Precondition(
                    "browser is not running in this environment".into(),
                ));
            }
            mint_browser_connect_url_for_environment(
                &self.state,
                &user,
                &credential,
                oauth_authority.as_ref(),
                request.org_id,
                request.environment_id,
            )
            .await
        }
        .await
        .map_err(|error| render(&error, request_id(&ctx)))?;

        connectrpc::Response::ok(proto::MintBrowserConnectUrlResponse {
            connect_url: connect.url,
            expires_at: Some(datetime_to_timestamp(connect.expires_at)).into(),
            ..Default::default()
        })
    }

    async fn stop_browser(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::StopBrowserRequest>,
    ) -> ServiceResult<proto::StopBrowserResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let browser = async {
            let daemon = ready_browser_daemon(
                &self.state,
                &user,
                request.org_id,
                request.environment_id,
                BrowserDaemonCall::Stop,
            )
            .await?;
            let answer = daemon.stop_browser().await.map_err(|status| {
                let refusal = status_refusal(&status);
                tracing::warn!(?refusal, "environment browser stop failed");
                refusal_error(refusal)
            })?;
            Ok::<_, AppError>(proto_browser(vet_browser_answer(answer)?))
        }
        .await
        .map_err(|error| render(&error, request_id(&ctx)))?;

        connectrpc::Response::ok(proto::StopBrowserResponse {
            browser: Some(browser).into(),
            ..Default::default()
        })
    }
}

pub(crate) fn daemon_error(error: DaemonClientError) -> AppError {
    use codewire_daemon_proto::daemon::v1::DaemonState;

    match error {
        DaemonClientError::NotReady {
            state: DaemonState::Starting,
            ..
        } => AppError::ServiceUnavailable("environment daemon is still starting".into()),
        DaemonClientError::NotReady {
            state: DaemonState::Unsupported | DaemonState::UpgradeRequired,
            ..
        }
        | DaemonClientError::MissingCapability { .. }
        | DaemonClientError::IncompatibleProtocol { .. } => {
            AppError::Precondition(DAEMON_UPGRADE_REQUIRED.into())
        }
        DaemonClientError::NotReady { .. } => {
            AppError::Precondition("environment daemon is not ready; run `cw daemon status`".into())
        }
        DaemonClientError::InvalidEndpoint | DaemonClientError::InvalidCredential => {
            AppError::InternalMsg("failed to authorize environment daemon".into())
        }
        _ => AppError::Upstream(BrowserRefusal::TransportLost.sentence().into()),
    }
}

pub(crate) fn status_refusal(refusal: &tonic::Status) -> BrowserRefusal {
    match refusal.code() {
        tonic::Code::FailedPrecondition => BrowserRefusal::DidNotStart,
        tonic::Code::Aborted => BrowserRefusal::LaunchDenied,
        tonic::Code::Unimplemented => BrowserRefusal::DaemonTooOld,
        tonic::Code::DeadlineExceeded => BrowserRefusal::NotReadyInTime,
        tonic::Code::Unavailable | tonic::Code::Cancelled => BrowserRefusal::TransportLost,
        _ => BrowserRefusal::Failed,
    }
}

fn start_refusal(read: Result<Option<daemon::Browser>, tonic::Status>) -> BrowserRefusal {
    let state = read
        .ok()
        .and_then(|answer| vetted_browser(answer, NO_BROWSER_IN_IMAGE))
        .map(|browser| browser.state);
    if state == Some(daemon::BrowserState::Unavailable as i32) {
        BrowserRefusal::NoBrowserInImage
    } else {
        BrowserRefusal::DidNotStart
    }
}

pub(crate) fn refusal_error(refusal: BrowserRefusal) -> AppError {
    match refusal {
        BrowserRefusal::NoBrowserInImage | BrowserRefusal::DidNotStart => {
            AppError::Precondition(refusal.sentence().into())
        }
        BrowserRefusal::DaemonTooOld => AppError::Precondition(DAEMON_UPGRADE_REQUIRED.into()),
        BrowserRefusal::LaunchDenied
        | BrowserRefusal::NotReadyInTime
        | BrowserRefusal::TransportLost
        | BrowserRefusal::InvalidAnswer => AppError::Upstream(refusal.sentence().into()),
        BrowserRefusal::Failed => AppError::InternalMsg(refusal.sentence().into()),
    }
}

fn proto_browser(browser: daemon::Browser) -> proto::EnvironmentBrowser {
    let state = match daemon::BrowserState::try_from(browser.state) {
        Ok(daemon::BrowserState::Unavailable) => proto::EnvironmentBrowserState::Unavailable,
        Ok(daemon::BrowserState::Stopped) => proto::EnvironmentBrowserState::Stopped,
        Ok(daemon::BrowserState::Starting) => proto::EnvironmentBrowserState::Starting,
        Ok(daemon::BrowserState::Running) => proto::EnvironmentBrowserState::Running,
        Ok(daemon::BrowserState::Unspecified) | Err(_) => {
            proto::EnvironmentBrowserState::Unspecified
        }
    };
    proto::EnvironmentBrowser {
        state: state.into(),
        unavailable_reason: browser.unavailable_reason,
        running: browser
            .running
            .map(|running| proto::EnvironmentBrowserRunning {
                port: i32::try_from(running.port).unwrap_or_default(),
                headless: running.headless,
                viewport_width: i32::try_from(running.viewport_width).unwrap_or_default(),
                viewport_height: i32::try_from(running.viewport_height).unwrap_or_default(),
                started_at: running
                    .started_at
                    .map(|at| Timestamp::from_unix(at.seconds, at.nanos))
                    .into(),
                ..Default::default()
            })
            .into(),
        ..Default::default()
    }
}

pub(crate) fn datetime_to_timestamp(at: chrono::DateTime<chrono::Utc>) -> Timestamp {
    Timestamp::from_unix(
        at.timestamp(),
        i32::try_from(at.timestamp_subsec_nanos()).unwrap_or(0),
    )
}

fn render(error: &AppError, request_id: Option<&str>) -> connectrpc::ConnectError {
    wire_error(&rendered_workspace_error(error, request_id))
}

fn request_id(ctx: &RequestContext) -> Option<&str> {
    ctx.headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use codewire_daemon_proto::daemon::v1::DaemonState;

    const WORKLOAD_TEXT: &str = "workload-chosen-text-not-for-callers";

    #[test]
    fn launch_options_validate_bounds_and_defaults() {
        let default = parse_browser_launch_options(None, 0, 0, "").unwrap();
        assert_eq!(default.headless, Some(true));
        assert_eq!(default.viewport_width, 1280);
        assert_eq!(default.viewport_height, 720);
        assert!(default.proxy_server.is_empty());

        assert!(parse_browser_launch_options(Some(false), -1, 720, "").is_err());
        assert!(parse_browser_launch_options(Some(true), 100, 720, "").is_err());
        assert!(
            parse_browser_launch_options(Some(true), 1280, 720, "http://user:pass@proxy:8080")
                .is_err()
        );
    }

    #[test]
    fn daemon_errors_never_leak_workload_text() {
        let not_ready = |state| DaemonClientError::NotReady {
            state,
            message: WORKLOAD_TEXT.into(),
        };
        for (error, expected) in [
            (not_ready(DaemonState::Starting), "still starting"),
            (not_ready(DaemonState::UpgradeRequired), "cw daemon repair"),
            (
                DaemonClientError::MissingCapability {
                    capability: WORKLOAD_TEXT.into(),
                },
                "cw daemon repair",
            ),
            (
                DaemonClientError::Status(tonic::Status::unavailable(WORKLOAD_TEXT)),
                "transport was lost",
            ),
        ] {
            let rendered = daemon_error(error);
            let text = format!("{rendered:?} {rendered}");
            assert!(text.contains(expected), "{text}");
            assert!(!text.contains("workload-chosen"), "{text}");
        }
    }
}
