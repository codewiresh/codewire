//! Connect-RPC adapter for `BrowserSessionService`
//! (`docs/dev/SANDBOX-BROWSER.md`, #7566).
//!
//! Provides a 1-call ephemeral browser session lifecycle backed by dedicated
//! Codewire Sandboxes and the `browser_sessions` table. Never reads
//! `environments.labels` to identify or govern browser sessions.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::http::StatusCode;
use codewire_daemon_bridge::desktop::DesktopCall;
use codewire_daemon_proto::DAEMON_CAPABILITY_DESKTOP_VNC;
use codewire_daemon_proto::daemon::v1 as daemon;
use codewire_orchestration_worker::worker::create::direct_warm::{
    DirectWarmPoolTarget, configured_browser_prewarm_pool, has_ready_direct_slot,
};
use codewire_orchestration_worker::worker::warm_pool::notify_direct_pool_refill;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::{ApiKeyPermission, AuthUser, CredentialContext};
use codewire_server_core::connect::{auth_context, auth_user, oauth_bearer_authority, wire_error};
use codewire_server_core::org::user_org_role;
use codewire_server_core::{AppError, AppResult};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
use prometheus::{IntCounterVec, Opts, register_int_counter_vec};
use sqlx::PgPool;
use time::{OffsetDateTime, PrimitiveDateTime};
use tokio::time::{Instant, sleep, timeout};

use crate::api::ApiState;
use crate::api::browser::mint_browser_connect_url_for_environment;
use crate::api::create::{CreateEnvironmentBody, create_environment_core};
use crate::api::environment_daemon::{BrowserDaemonCall, environment_desktop_daemon_core};
use crate::api::environment_labels::{Labels, label_refusal, validate_labels};
use crate::api::environment_sources::confirmed_with;
use crate::api::environments::{
    EnvironmentVisibility, delete_environment_core, require_environment_access, require_org_member,
};
use crate::connect::environment_browser::{
    BrowserRefusal, datetime_to_timestamp, get_browser_on_daemon, parse_browser_launch_options,
    ready_browser_daemon, refusal_error, start_browser_on_daemon,
};
use crate::connect::rendered_workspace_error;

const BROWSER_SESSION_DEFAULT_TIMEOUT_SECONDS: i32 = 900;
const BROWSER_SESSION_MIN_TIMEOUT_SECONDS: i32 = 60;
const BROWSER_SESSION_MAX_TIMEOUT_SECONDS: i32 = 86_400;
const BROWSER_POOL_EXHAUSTED_CODE: &str = "browser_pool_exhausted";
const BROWSER_POOL_EXHAUSTED_RETRY_AFTER: Duration = Duration::from_secs(5);

fn browser_session_claims_counter() -> &'static IntCounterVec {
    static COUNTER: OnceLock<IntCounterVec> = OnceLock::new();
    COUNTER.get_or_init(|| {
        register_int_counter_vec!(
            Opts::new(
                "codewire_browser_session_claims_total",
                "Browser session provisioning outcomes by claim path (prewarmed_browser_hit, shared_warm_fallback, cold_create, pool_exhausted_shed)."
            ),
            &["claim_path"]
        )
        .expect("register codewire_browser_session_claims_total")
    })
}

fn resolve_browser_prewarm_shape(
    configured: Option<crate::sandbox::warm_pool::WorkspaceShape>,
    headless: bool,
    proxy_server: &str,
) -> Option<crate::sandbox::warm_pool::WorkspaceShape> {
    if !headless || !proxy_server.is_empty() {
        return None;
    }
    configured
}

/// Select the configured `preload: "browser"` pool shape and direct warm-pool
/// target when eligible (`headless && proxy_server.is_empty()`).
///
/// Keeping the browser pool's shape isolates regular Sandbox warm pools from
/// browser-session burst traffic (#7979). When the dedicated browser warm pool
/// has no ready slots, callers fast-fail with `429 ResourceExhausted` and
/// `RetryInfo` instead of launching cold Pod+PVC creates that block 50s to 503.
/// When no browser pool is configured (or for headed / custom-proxy sessions),
/// callers fall back to the default Sandbox shape (`shared_warm_fallback`).
fn select_browser_prewarm_pool(
    state: &ApiState,
    headless: bool,
    proxy_server: &str,
) -> Option<(
    crate::sandbox::warm_pool::WorkspaceShape,
    DirectWarmPoolTarget,
)> {
    let wctx = state.inline_worker.as_ref()?;
    let (shape, target) = configured_browser_prewarm_pool(&wctx.sandbox_cfg)?;
    resolve_browser_prewarm_shape(Some(shape), headless, proxy_server).map(|s| (s, target))
}

fn should_shed_browser_cold_create(
    has_prewarm_pool: bool,
    is_idempotent_replay: bool,
    has_ready_slot: bool,
) -> bool {
    has_prewarm_pool && !is_idempotent_replay && !has_ready_slot
}

fn browser_pool_exhausted_error() -> AppError {
    AppError::Coded {
        status: StatusCode::TOO_MANY_REQUESTS,
        code: BROWSER_POOL_EXHAUSTED_CODE,
        detail: "browser session warm pool is temporarily exhausted; retry shortly".into(),
    }
}

fn shed_exhausted_browser_pool(target: &DirectWarmPoolTarget, stage: &'static str) -> AppError {
    browser_session_claims_counter()
        .with_label_values(&["pool_exhausted_shed"])
        .inc();
    notify_direct_pool_refill();
    tracing::warn!(
        shape = %target.shape,
        pool = %target.pool_name,
        stage,
        retry_after_s = BROWSER_POOL_EXHAUSTED_RETRY_AFTER.as_secs(),
        "browser warm pool exhausted; shedding CreateBrowserSession"
    );
    browser_pool_exhausted_error()
}

/// Bound browser readiness below the 60s Connect/gateway deadline so
/// orchestration can finish rollback and return a clean timeout error before
/// the transport drops the request (#7979).
const CREATE_READY_TIMEOUT: Duration = Duration::from_secs(50);
const POLL_INTERVAL: Duration = Duration::from_millis(250);
const DESKTOP_READY_TIMEOUT: Duration = Duration::from_secs(5);

/// Cancellation-safe rollback guard for newly provisioned browser sessions.
///
/// If the caller disconnects or hits a shorter transport deadline while
/// awaiting cold creation, browser boot, or ticket minting, `Drop` schedules
/// `rollback_failed_browser_session` so orphaned cold-creating sandboxes are
/// torn down immediately instead of saturating storage provisioning (#7979).
struct BrowserSessionRollbackGuard {
    armed: Option<(ApiState, AuthUser, String, String)>,
}

impl BrowserSessionRollbackGuard {
    fn new(state: &ApiState, user: &AuthUser, org_id: &str, env_id: &str) -> Self {
        Self {
            armed: Some((
                state.clone(),
                user.clone(),
                org_id.to_owned(),
                env_id.to_owned(),
            )),
        }
    }

    fn disarmed() -> Self {
        Self { armed: None }
    }

    fn disarm(&mut self) {
        self.armed = None;
    }

    #[cfg(test)]
    fn is_armed(&self) -> bool {
        self.armed.is_some()
    }
}

impl Drop for BrowserSessionRollbackGuard {
    fn drop(&mut self) {
        let Some((state, user, org_id, env_id)) = self.armed.take() else {
            return;
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                tracing::warn!(
                    environment_id = %env_id,
                    "rolling back cancelled browser session create"
                );
                rollback_failed_browser_session(&state, &user, &org_id, &env_id).await;
            });
        }
    }
}

pub fn router(state: ApiState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(BrowserSessionConnectService { state }))
}

struct BrowserSessionConnectService {
    state: ApiState,
}

#[derive(sqlx::FromRow)]
struct BrowserSessionRow {
    environment_id: String,
    org_id: String,
    env_state: String,
    headless: bool,
    viewport_width: i32,
    viewport_height: i32,
    created_at: Option<PrimitiveDateTime>,
    shutdown_at: Option<PrimitiveDateTime>,
    ended_at: Option<OffsetDateTime>,
    end_reason: Option<String>,
    labels: sqlx::types::Json<Labels>,
}

#[derive(sqlx::FromRow)]
struct ExistingRequestEnvRow {
    is_browser_session: bool,
}

#[allow(refining_impl_trait)]
impl proto::BrowserSessionService for BrowserSessionConnectService {
    async fn create_browser_session(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::CreateBrowserSessionRequest>,
    ) -> ServiceResult<proto::CreateBrowserSessionResponse> {
        let user = auth_user(&ctx)?.clone();
        let credential = auth_context(&ctx)?.clone();
        let oauth_authority = oauth_bearer_authority(&ctx).ok().cloned();
        let request = request.to_owned_message();

        let result = create_browser_session_core(
            &self.state,
            &user,
            &credential,
            oauth_authority.as_ref(),
            request,
        )
        .await
        .map_err(|error| render(&error, request_id(&ctx)))?;

        connectrpc::Response::ok(result)
    }

    async fn get_browser_session(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::GetBrowserSessionRequest>,
    ) -> ServiceResult<proto::GetBrowserSessionResponse> {
        let user = auth_user(&ctx)?.clone();
        let credential = auth_context(&ctx)?.clone();
        let oauth_authority = oauth_bearer_authority(&ctx).ok().cloned();
        let request = request.view();

        let result = async {
            require_org_member(&self.state.pool, &user, request.org_id).await?;
            let row =
                fetch_browser_session_row(&self.state.pool, request.org_id, request.session_id)
                    .await?
                    .ok_or_else(|| AppError::NotFound("browser session not found".into()))?;
            require_environment_access(
                &self.state.pool,
                &user,
                request.session_id,
                request.org_id,
                "viewer",
                "access denied",
            )
            .await?;

            let (connect_url, connect_url_expires_at) = if request.include_connect_url {
                require_write_environments_for_api_key(&credential)?;
                let daemon = ready_browser_daemon(
                    &self.state,
                    &user,
                    request.org_id,
                    request.session_id,
                    BrowserDaemonCall::ControlOperator,
                )
                .await?;
                let browser = get_browser_on_daemon(&daemon).await?;
                if browser.state != daemon::BrowserState::Running as i32 {
                    return Err(AppError::Precondition(
                        "browser is not running in this session".into(),
                    ));
                }
                let connect = mint_browser_connect_url_for_environment(
                    &self.state,
                    &user,
                    &credential,
                    oauth_authority.as_ref(),
                    request.org_id,
                    request.session_id,
                )
                .await?;
                (connect.url, Some(datetime_to_timestamp(connect.expires_at)))
            } else {
                (String::new(), None)
            };

            Ok::<_, AppError>(proto::GetBrowserSessionResponse {
                session: Some(proto_browser_session(row)).into(),
                connect_url,
                connect_url_expires_at: connect_url_expires_at.into(),
                ..Default::default()
            })
        }
        .await
        .map_err(|error| render(&error, request_id(&ctx)))?;

        connectrpc::Response::ok(result)
    }

    async fn list_browser_sessions(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ListBrowserSessionsRequest>,
    ) -> ServiceResult<proto::ListBrowserSessionsResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();

        let sessions = async {
            let Some(role) = user_org_role(&self.state.pool, &user, request.org_id).await? else {
                return Err(AppError::NotFound("organization not found".into()));
            };
            let visible_to_user =
                (!matches!(role.as_str(), "owner" | "admin")).then_some(user.user_id.as_str());
            let rows = list_browser_session_rows(
                &self.state.pool,
                request.org_id,
                visible_to_user,
                request.include_ended,
            )
            .await?;
            Ok::<_, AppError>(rows.into_iter().map(proto_browser_session).collect())
        }
        .await
        .map_err(|error| render(&error, request_id(&ctx)))?;

        connectrpc::Response::ok(proto::ListBrowserSessionsResponse {
            sessions,
            ..Default::default()
        })
    }

    async fn destroy_browser_session(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::DestroyBrowserSessionRequest>,
    ) -> ServiceResult<proto::DestroyBrowserSessionResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();

        let session = async {
            require_org_member(&self.state.pool, &user, request.org_id).await?;
            let mut existing =
                fetch_browser_session_row(&self.state.pool, request.org_id, request.session_id)
                    .await?
                    .ok_or_else(|| AppError::NotFound("browser session not found".into()))?;

            match delete_environment_core(&self.state, &user, request.org_id, request.session_id)
                .await
            {
                Ok(()) => {
                    existing.env_state = "destroying".into();
                }
                Err(AppError::Coded {
                    code: "invalid_state",
                    ..
                }) => {
                    if existing.ended_at.is_none() {
                        mark_browser_session_ended(
                            &self.state.pool,
                            request.session_id,
                            "destroyed",
                        )
                        .await?;
                    }
                }
                Err(error) => return Err(error),
            }

            if existing.ended_at.is_none() {
                existing.ended_at = Some(OffsetDateTime::now_utc());
            }
            if existing.end_reason.is_none() {
                existing.end_reason = Some("destroyed".into());
            }
            Ok::<_, AppError>(proto_browser_session(existing))
        }
        .await
        .map_err(|error| render(&error, request_id(&ctx)))?;

        connectrpc::Response::ok(proto::DestroyBrowserSessionResponse {
            session: Some(session).into(),
            ..Default::default()
        })
    }

    async fn get_browser_session_connect_url(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::GetBrowserSessionConnectUrlRequest>,
    ) -> ServiceResult<proto::GetBrowserSessionConnectUrlResponse> {
        let user = auth_user(&ctx)?.clone();
        let credential = auth_context(&ctx)?.clone();
        let oauth_authority = oauth_bearer_authority(&ctx).ok().cloned();
        let request = request.view();

        let connect = async {
            require_org_member(&self.state.pool, &user, request.org_id).await?;
            let existing =
                fetch_browser_session_row(&self.state.pool, request.org_id, request.session_id)
                    .await?;
            if existing.is_none() {
                return Err(AppError::NotFound("browser session not found".into()));
            }
            let daemon = ready_browser_daemon(
                &self.state,
                &user,
                request.org_id,
                request.session_id,
                BrowserDaemonCall::ControlOperator,
            )
            .await?;
            let browser = get_browser_on_daemon(&daemon).await?;
            if browser.state != daemon::BrowserState::Running as i32 {
                return Err(AppError::Precondition(
                    "browser is not running in this session".into(),
                ));
            }
            mint_browser_connect_url_for_environment(
                &self.state,
                &user,
                &credential,
                oauth_authority.as_ref(),
                request.org_id,
                request.session_id,
            )
            .await
        }
        .await
        .map_err(|error| render(&error, request_id(&ctx)))?;

        connectrpc::Response::ok(proto::GetBrowserSessionConnectUrlResponse {
            connect_url: connect.url,
            expires_at: Some(datetime_to_timestamp(connect.expires_at)).into(),
            ..Default::default()
        })
    }
}

async fn create_browser_session_core(
    state: &ApiState,
    user: &AuthUser,
    credential: &CredentialContext,
    oauth_authority: Option<&codewire_server_core::auth::OAuthBearerAuthority>,
    request: proto::CreateBrowserSessionRequest,
) -> AppResult<proto::CreateBrowserSessionResponse> {
    if request.org_id.is_empty() {
        return Err(AppError::BadRequest("org_id is required".into()));
    }
    require_org_member(&state.pool, user, &request.org_id).await?;

    let launch = parse_browser_launch_options(
        request.headless,
        request.viewport_width,
        request.viewport_height,
        &request.proxy_server,
    )?;
    let timeout_seconds = parse_timeout_seconds(request.timeout_seconds)?;
    let labels: Labels = request.labels.into_iter().collect::<BTreeMap<_, _>>();
    validate_labels(&labels).map_err(label_refusal)?;

    let idempotency_key = (!request.idempotency_key.is_empty()).then_some(request.idempotency_key);
    let mut is_idempotent_replay = false;
    if let Some(key) = idempotency_key.as_deref()
        && let Some(existing) =
            find_existing_request_environment(&state.pool, &request.org_id, key).await?
    {
        if !existing.is_browser_session {
            return Err(AppError::BadRequest(
                "idempotency_key is already used by a non-browser environment".into(),
            ));
        }
        is_idempotent_replay = true;
    }

    let headless = launch.headless.unwrap_or(true);
    let prewarm_pool = if is_idempotent_replay {
        None
    } else {
        select_browser_prewarm_pool(state, headless, &launch.proxy_server)
    };
    if let Some((_, ref target)) = prewarm_pool
        && let Some(wctx) = state.inline_worker.as_ref()
    {
        let has_ready = has_ready_direct_slot(&wctx.pool, target).await;
        if should_shed_browser_cold_create(true, is_idempotent_replay, has_ready) {
            return Err(shed_exhausted_browser_pool(target, "precheck"));
        }
    }
    let prewarm_shape = prewarm_pool.as_ref().map(|(shape, _)| *shape);
    let (pending_audit, audit_done) = super::audit::pending_created_audit(Some(credential)).unzip();
    let mut body = build_browser_session_environment_body(
        timeout_seconds,
        idempotency_key,
        labels,
        prewarm_shape,
    );
    body.confirmed_with = confirmed_with(credential);
    body.inline_created_audit = pending_audit;

    let environment = Box::pin(create_environment_core(state, user, &request.org_id, body)).await?;
    let mut rollback_guard = if is_idempotent_replay {
        BrowserSessionRollbackGuard::disarmed()
    } else {
        BrowserSessionRollbackGuard::new(state, user, &request.org_id, &environment.id)
    };
    if let Some((_, ref target)) = prewarm_pool
        && should_shed_browser_cold_create(
            true,
            is_idempotent_replay,
            environment.state == "running",
        )
    {
        rollback_guard.disarm();
        rollback_failed_browser_session(state, user, &request.org_id, &environment.id).await;
        return Err(shed_exhausted_browser_pool(target, "post_claim_race"));
    }
    if !is_idempotent_replay {
        let claim_path = match (prewarm_shape.is_some(), environment.state == "running") {
            (true, true) => "prewarmed_browser_hit",
            (false, true) => "shared_warm_fallback",
            (_, false) => "cold_create",
        };
        browser_session_claims_counter()
            .with_label_values(&[claim_path])
            .inc();
        tracing::info!(
            environment_id = %environment.id,
            claim_path,
            prewarm_requested = prewarm_shape.is_some(),
            "browser session sandbox provisioned"
        );
    }
    super::audit::spawn_created_if_needed(
        state.pool.clone(),
        Some(credential.clone()),
        user.clone(),
        request.org_id.clone(),
        environment.id.clone(),
        environment.preset_id.clone(),
        audit_done.as_deref(),
    );

    insert_browser_session_row(
        &state.pool,
        &environment.id,
        &request.org_id,
        headless,
        i32::try_from(launch.viewport_width).unwrap_or(1280),
        i32::try_from(launch.viewport_height).unwrap_or(720),
    )
    .await?;

    let deadline = Instant::now() + CREATE_READY_TIMEOUT;
    let boot = boot_browser_in_environment(
        state,
        user,
        &request.org_id,
        &environment.id,
        &environment.state,
        launch,
        deadline,
    )
    .await;
    if let Err(error) = boot {
        rollback_guard.disarm();
        if !is_idempotent_replay {
            rollback_failed_browser_session(state, user, &request.org_id, &environment.id).await;
        }
        return Err(error);
    }

    let connect = match mint_browser_connect_url_for_environment(
        state,
        user,
        credential,
        oauth_authority,
        &request.org_id,
        &environment.id,
    )
    .await
    {
        Ok(connect) => connect,
        Err(error) => {
            rollback_guard.disarm();
            if !is_idempotent_replay {
                rollback_failed_browser_session(state, user, &request.org_id, &environment.id)
                    .await;
            }
            return Err(error);
        }
    };

    let row = fetch_browser_session_row(&state.pool, &request.org_id, &environment.id)
        .await?
        .ok_or_else(|| AppError::NotFound("browser session not found".into()))?;
    rollback_guard.disarm();

    Ok(proto::CreateBrowserSessionResponse {
        session: Some(proto_browser_session(row)).into(),
        connect_url: connect.url,
        connect_url_expires_at: Some(datetime_to_timestamp(connect.expires_at)).into(),
        ..Default::default()
    })
}

async fn boot_browser_in_environment(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    initial_state: &str,
    launch: daemon::StartBrowserRequest,
    deadline: Instant,
) -> AppResult<()> {
    if initial_state != "running" {
        wait_for_environment_running(&state.pool, org_id, env_id, deadline).await?;
    }
    if !launch.headless.unwrap_or(true) {
        start_desktop_with_retry(state, user, org_id, env_id, deadline).await?;
    }
    start_browser_with_retry(state, user, org_id, env_id, launch, deadline).await
}

async fn wait_for_environment_running(
    pool: &PgPool,
    org_id: &str,
    env_id: &str,
    deadline: Instant,
) -> AppResult<()> {
    loop {
        let state: Option<String> =
            sqlx::query_scalar("SELECT state FROM environments WHERE id = $1 AND org_id = $2")
                .bind(env_id)
                .bind(org_id)
                .fetch_optional(pool)
                .await?;
        match state.as_deref() {
            Some("running") => return Ok(()),
            Some("pending" | "creating" | "starting") => {
                if Instant::now() >= deadline {
                    return Err(AppError::Upstream(
                        "browser session sandbox did not become ready in time".into(),
                    ));
                }
                sleep(POLL_INTERVAL).await;
            }
            _ => {
                return Err(AppError::Upstream(
                    "browser session sandbox failed before becoming ready".into(),
                ));
            }
        }
    }
}

async fn start_desktop_with_retry(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    deadline: Instant,
) -> AppResult<()> {
    loop {
        let attempt = async {
            let daemon =
                environment_desktop_daemon_core(state, user, org_id, env_id, DesktopCall::Start)
                    .await?;
            timeout(
                DESKTOP_READY_TIMEOUT,
                daemon.require_ready(&[DAEMON_CAPABILITY_DESKTOP_VNC]),
            )
            .await
            .map_err(|_| {
                AppError::ServiceUnavailable("environment daemon is still starting".into())
            })?
            .map_err(crate::connect::environment_browser::daemon_error)?;
            daemon
                .start_desktop("anime")
                .await
                .map_err(|_| AppError::Upstream("failed to start headed browser desktop".into()))?;
            Ok::<_, AppError>(())
        }
        .await;

        match attempt {
            Ok(()) => return Ok(()),
            Err(error) if is_transient_boot_error(&error) && Instant::now() < deadline => {
                sleep(POLL_INTERVAL).await;
            }
            Err(error) => return Err(error),
        }
    }
}

async fn start_browser_with_retry(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    launch: daemon::StartBrowserRequest,
    deadline: Instant,
) -> AppResult<()> {
    loop {
        let attempt = async {
            let daemon =
                ready_browser_daemon(state, user, org_id, env_id, BrowserDaemonCall::Start).await?;
            let browser = start_browser_on_daemon(&daemon, launch.clone()).await?;
            if browser.state != daemon::BrowserState::Running as i32 {
                return Err(refusal_error(BrowserRefusal::DidNotStart));
            }
            Ok::<_, AppError>(())
        }
        .await;

        match attempt {
            Ok(()) => return Ok(()),
            Err(error) if is_transient_boot_error(&error) && Instant::now() < deadline => {
                sleep(POLL_INTERVAL).await;
            }
            Err(error) => return Err(error),
        }
    }
}

fn is_transient_boot_error(error: &AppError) -> bool {
    matches!(
        error,
        AppError::ServiceUnavailable(_) | AppError::Upstream(_)
    )
}

async fn rollback_failed_browser_session(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) {
    if let Err(error) = mark_browser_session_ended(&state.pool, env_id, "failed").await {
        tracing::warn!(environment_id = %env_id, %error, "failed to mark browser session failed");
    }
    if let Err(error) =
        sqlx::query("UPDATE environments SET create_request_id = NULL WHERE id = $1")
            .bind(env_id)
            .execute(&state.pool)
            .await
    {
        tracing::warn!(environment_id = %env_id, %error, "failed to clear create_request_id during rollback");
    }
    if let Err(error) = delete_environment_core(state, user, org_id, env_id).await {
        tracing::warn!(environment_id = %env_id, %error, "failed to destroy sandbox during browser session rollback");
    }
}

pub(crate) fn parse_timeout_seconds(value: i32) -> AppResult<i32> {
    let resolved = if value == 0 {
        BROWSER_SESSION_DEFAULT_TIMEOUT_SECONDS
    } else {
        value
    };
    if !(BROWSER_SESSION_MIN_TIMEOUT_SECONDS..=BROWSER_SESSION_MAX_TIMEOUT_SECONDS)
        .contains(&resolved)
    {
        return Err(AppError::BadRequest(
            format!(
                "timeout_seconds must be between {BROWSER_SESSION_MIN_TIMEOUT_SECONDS} and {BROWSER_SESSION_MAX_TIMEOUT_SECONDS}"
            )
            .into(),
        ));
    }
    Ok(resolved)
}

pub(crate) fn require_write_environments_for_api_key(
    credential: &CredentialContext,
) -> AppResult<()> {
    if let CredentialContext::ApiKey { permissions, .. } = credential
        && !permissions.allows(ApiKeyPermission::WriteEnvironments)
    {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

pub(crate) fn derive_browser_session_status(
    env_state: &str,
    end_reason: Option<&str>,
) -> proto::BrowserSessionStatus {
    match end_reason {
        Some("timed_out") => return proto::BrowserSessionStatus::TimedOut,
        Some("failed") => return proto::BrowserSessionStatus::Failed,
        Some("destroyed") => return proto::BrowserSessionStatus::Completed,
        _ => {}
    }
    match env_state {
        "pending" | "creating" | "starting" => proto::BrowserSessionStatus::Created,
        "running" => proto::BrowserSessionStatus::Running,
        "error" => proto::BrowserSessionStatus::Failed,
        "stopped" | "destroying" | "destroyed" => proto::BrowserSessionStatus::Completed,
        _ => proto::BrowserSessionStatus::Unspecified,
    }
}

fn proto_browser_session(row: BrowserSessionRow) -> proto::BrowserSession {
    let status = derive_browser_session_status(&row.env_state, row.end_reason.as_deref());
    proto::BrowserSession {
        session_id: row.environment_id,
        org_id: row.org_id,
        status: status.into(),
        headless: row.headless,
        viewport_width: row.viewport_width,
        viewport_height: row.viewport_height,
        created_at: row
            .created_at
            .map(|ts| datetime_to_timestamp(ts.assume_utc()))
            .into(),
        expires_at: row
            .shutdown_at
            .map(|ts| datetime_to_timestamp(ts.assume_utc()))
            .into(),
        ended_at: row.ended_at.map(datetime_to_timestamp).into(),
        labels: row.labels.0.into_iter().collect(),
        ..Default::default()
    }
}

async fn find_existing_request_environment(
    pool: &PgPool,
    org_id: &str,
    request_id: &str,
) -> AppResult<Option<ExistingRequestEnvRow>> {
    let row: Option<ExistingRequestEnvRow> = sqlx::query_as(
        r#"
        SELECT EXISTS (SELECT 1 FROM browser_sessions bs WHERE bs.environment_id = e.id)
                 AS is_browser_session
          FROM environments e
         WHERE e.org_id = $1 AND e.create_request_id = $2
        "#,
    )
    .bind(org_id)
    .bind(request_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

async fn insert_browser_session_row(
    pool: &PgPool,
    environment_id: &str,
    org_id: &str,
    headless: bool,
    viewport_width: i32,
    viewport_height: i32,
) -> AppResult<()> {
    sqlx::query(
        r#"
        INSERT INTO browser_sessions (environment_id, org_id, headless, viewport_width, viewport_height)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (environment_id) DO NOTHING
        "#,
    )
    .bind(environment_id)
    .bind(org_id)
    .bind(headless)
    .bind(viewport_width)
    .bind(viewport_height)
    .execute(pool)
    .await?;
    Ok(())
}

async fn mark_browser_session_ended(
    pool: &PgPool,
    environment_id: &str,
    reason: &str,
) -> AppResult<()> {
    sqlx::query(
        r#"
        UPDATE browser_sessions
           SET ended_at = COALESCE(ended_at, NOW()),
               end_reason = COALESCE(end_reason, $2)
         WHERE environment_id = $1
        "#,
    )
    .bind(environment_id)
    .bind(reason)
    .execute(pool)
    .await?;
    Ok(())
}

async fn fetch_browser_session_row(
    pool: &PgPool,
    org_id: &str,
    session_id: &str,
) -> AppResult<Option<BrowserSessionRow>> {
    let row: Option<BrowserSessionRow> = sqlx::query_as(
        r#"
        SELECT bs.environment_id,
               e.org_id,
               e.state AS env_state,
               bs.headless,
               bs.viewport_width,
               bs.viewport_height,
               e.created_at,
               e.shutdown_at,
               bs.ended_at,
               bs.end_reason,
               e.labels
          FROM browser_sessions bs
          JOIN environments e ON e.id = bs.environment_id
         WHERE bs.environment_id = $1 AND e.org_id = $2
        "#,
    )
    .bind(session_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

async fn list_browser_session_rows(
    pool: &PgPool,
    org_id: &str,
    visible_to_user: Option<&str>,
    include_ended: bool,
) -> AppResult<Vec<BrowserSessionRow>> {
    let mut sql = String::from(
        "SELECT bs.environment_id, \
                e.org_id, \
                e.state AS env_state, \
                bs.headless, \
                bs.viewport_width, \
                bs.viewport_height, \
                e.created_at, \
                e.shutdown_at, \
                bs.ended_at, \
                bs.end_reason, \
                e.labels \
           FROM browser_sessions bs \
           JOIN environments e ON e.id = bs.environment_id \
          WHERE e.org_id = $1",
    );
    if visible_to_user.is_some() {
        sql.push_str(
            " AND (e.visibility = 'organization' OR e.created_by = $2 \
               OR EXISTS (SELECT 1 FROM environment_access a \
                          WHERE a.environment_id = e.id AND a.user_id = $2))",
        );
    }
    if !include_ended {
        sql.push_str(
            " AND e.state IN ('pending', 'creating', 'starting', 'running') \
              AND bs.end_reason IS NULL",
        );
    }
    sql.push_str(" ORDER BY e.created_at DESC");

    let mut query =
        sqlx::query_as::<_, BrowserSessionRow>(sqlx::AssertSqlSafe(sql.as_str())).bind(org_id);
    if let Some(user_id) = visible_to_user {
        query = query.bind(user_id);
    }
    Ok(query.fetch_all(pool).await?)
}

fn build_browser_session_environment_body(
    timeout_seconds: i32,
    idempotency_key: Option<String>,
    labels: Labels,
    prewarm_shape: Option<crate::sandbox::warm_pool::WorkspaceShape>,
) -> CreateEnvironmentBody {
    let (resources, prewarm_browser) = match prewarm_shape {
        Some(shape) => (
            codewire_project::ResourceSpec {
                cpu_millicores: u32::try_from(shape.cpu_millicores).ok(),
                memory_mib: u64::try_from(shape.memory_mib).ok(),
                disk_gib: u64::try_from(shape.disk_gib).ok(),
            },
            true,
        ),
        None => (codewire_project::ResourceSpec::default(), false),
    };
    CreateEnvironmentBody {
        isolation_tier: "standard".to_owned(),
        project_spec: codewire_project::ProjectSpec {
            image: crate::sandbox::canonical_workspace_runtime_image().to_owned(),
            resources,
            ..Default::default()
        },
        ttl_seconds: Some(timeout_seconds),
        idle_stop_seconds: Some(0),
        omit_application_previews: true,
        request_id: idempotency_key,
        labels,
        visibility: EnvironmentVisibility::default(),
        prewarm_browser,
        ..Default::default()
    }
}

fn render_browser_session_error(
    error: &AppError,
    request_id: Option<&str>,
) -> codewire_server_core::connect_error::ConnectError {
    let rendered = rendered_workspace_error(error, request_id);
    if matches!(
        error,
        AppError::Coded {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: BROWSER_POOL_EXHAUSTED_CODE,
            ..
        }
    ) {
        rendered.with_retry_delay(BROWSER_POOL_EXHAUSTED_RETRY_AFTER)
    } else {
        rendered
    }
}

fn render(error: &AppError, request_id: Option<&str>) -> connectrpc::ConnectError {
    wire_error(&render_browser_session_error(error, request_id))
}

fn request_id(ctx: &RequestContext) -> Option<&str> {
    ctx.headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use codewire_server_core::auth::ApiKeyPermissions;

    #[test]
    fn browser_session_environment_body_selects_canonical_workspace_image() {
        let mut labels = BTreeMap::new();
        labels.insert("run".to_owned(), "bench-1".to_owned());
        let body = build_browser_session_environment_body(
            300,
            Some("idem-1".to_owned()),
            labels.clone(),
            None,
        );
        assert_eq!(body.isolation_tier, "standard");
        assert!(crate::sandbox::is_canonical_workspace_runtime_image(
            &body.project_spec.image
        ));
        assert!(body.project_spec.validate().is_ok());
        assert_eq!(body.ttl_seconds, Some(300));
        assert_eq!(body.idle_stop_seconds, Some(0));
        assert!(body.omit_application_previews);
        assert_eq!(body.request_id.as_deref(), Some("idem-1"));
        assert!(!body.prewarm_browser);

        let prewarm = build_browser_session_environment_body(
            300,
            None,
            labels,
            Some(crate::sandbox::warm_pool::WorkspaceShape {
                cpu_millicores: 4000,
                memory_mib: 4096,
                disk_gib: 120,
            }),
        );
        assert!(prewarm.prewarm_browser);
        assert!(prewarm.project_spec.validate().is_ok());
        assert_eq!(prewarm.project_spec.resources.cpu_millicores, Some(4000));
        assert_eq!(prewarm.project_spec.resources.memory_mib, Some(4096));
        assert_eq!(prewarm.project_spec.resources.disk_gib, Some(120));
    }

    #[test]
    fn browser_prewarm_shape_stays_isolated_from_default_sandbox_pool() {
        let browser_shape = crate::sandbox::warm_pool::WorkspaceShape {
            cpu_millicores: 4000,
            memory_mib: 4096,
            disk_gib: 120,
        };
        // Headless direct-egress sessions always keep the dedicated browser pool
        // shape when one is configured so burst overflow cold-creates on the
        // browser shape instead of draining the default Sandbox warm pool.
        assert_eq!(
            resolve_browser_prewarm_shape(Some(browser_shape), true, ""),
            Some(browser_shape)
        );
        // Headed, proxied, or clusters without a browser pool fall back to default.
        assert_eq!(
            resolve_browser_prewarm_shape(Some(browser_shape), false, ""),
            None
        );
        assert_eq!(
            resolve_browser_prewarm_shape(Some(browser_shape), true, "http://proxy.example:8080"),
            None
        );
        assert_eq!(resolve_browser_prewarm_shape(None, true, ""), None);
    }

    #[test]
    fn browser_create_ready_timeout_leaves_rollback_headroom_under_gateway_deadline() {
        assert!(CREATE_READY_TIMEOUT < Duration::from_secs(60));
        assert!(CREATE_READY_TIMEOUT >= Duration::from_secs(30));
        let guard = BrowserSessionRollbackGuard::disarmed();
        assert!(!guard.is_armed());
    }

    #[test]
    fn timeout_validation_defaults_and_bounds() {
        assert_eq!(parse_timeout_seconds(0).unwrap(), 900);
        assert_eq!(parse_timeout_seconds(60).unwrap(), 60);
        assert_eq!(parse_timeout_seconds(86_400).unwrap(), 86_400);
        assert!(parse_timeout_seconds(-1).is_err());
        assert!(parse_timeout_seconds(59).is_err());
        assert!(parse_timeout_seconds(86_401).is_err());
    }

    #[test]
    fn status_derivation_prefers_explicit_end_reason() {
        assert_eq!(
            derive_browser_session_status("destroyed", Some("timed_out")),
            proto::BrowserSessionStatus::TimedOut
        );
        assert_eq!(
            derive_browser_session_status("destroyed", Some("failed")),
            proto::BrowserSessionStatus::Failed
        );
        assert_eq!(
            derive_browser_session_status("destroying", Some("destroyed")),
            proto::BrowserSessionStatus::Completed
        );
        assert_eq!(
            derive_browser_session_status("pending", None),
            proto::BrowserSessionStatus::Created
        );
        assert_eq!(
            derive_browser_session_status("running", None),
            proto::BrowserSessionStatus::Running
        );
        assert_eq!(
            derive_browser_session_status("error", None),
            proto::BrowserSessionStatus::Failed
        );
        assert_eq!(
            derive_browser_session_status("stopped", None),
            proto::BrowserSessionStatus::Completed
        );
    }

    #[test]
    fn include_connect_url_refuses_read_only_api_key() {
        for perms in [vec![], vec!["write:snapshots".into()]] {
            let restricted = CredentialContext::ApiKey {
                key_id: "key-ro".into(),
                key_name: Some("ro".into()),
                scopes: vec![],
                permissions: ApiKeyPermissions::from_stored(Some(perms)).unwrap(),
            };
            assert!(matches!(
                require_write_environments_for_api_key(&restricted),
                Err(AppError::Forbidden)
            ));
        }

        let write_env = CredentialContext::ApiKey {
            key_id: "key-rw".into(),
            key_name: Some("rw".into()),
            scopes: vec![],
            permissions: ApiKeyPermissions::from_stored(Some(vec!["write:environments".into()]))
                .unwrap(),
        };
        assert!(require_write_environments_for_api_key(&write_env).is_ok());

        let full = CredentialContext::ApiKey {
            key_id: "key-full".into(),
            key_name: Some("full".into()),
            scopes: vec![],
            permissions: ApiKeyPermissions::from_stored(None).unwrap(),
        };
        assert!(require_write_environments_for_api_key(&full).is_ok());

        let session = CredentialContext::SessionCookie {
            session_id: "sess-1".into(),
        };
        assert!(require_write_environments_for_api_key(&session).is_ok());
    }

    #[test]
    fn exhausted_browser_pool_sheds_only_non_replay_prewarm_requests_with_429_retry_info() {
        assert!(should_shed_browser_cold_create(true, false, false));
        assert!(!should_shed_browser_cold_create(true, false, true));
        assert!(!should_shed_browser_cold_create(true, true, false));
        assert!(!should_shed_browser_cold_create(false, false, false));

        let err = browser_pool_exhausted_error();
        let rendered = render_browser_session_error(&err, Some("req-browser-1"));
        assert_eq!(
            rendered.code,
            codewire_server_core::connect_error::ConnectCode::ResourceExhausted
        );
        let has_retry_info = rendered.details.iter().any(|detail| {
            matches!(
                detail,
                codewire_server_core::connect_error::ConnectErrorDetail::RetryInfo(info)
                    if info.retry_delay == BROWSER_POOL_EXHAUSTED_RETRY_AFTER
            )
        });
        assert!(
            has_retry_info,
            "expected RetryInfo({BROWSER_POOL_EXHAUSTED_RETRY_AFTER:?}), got {:?}",
            rendered.details
        );

        let wire = render(&err, Some("req-browser-1"));
        assert_eq!(wire.code, connectrpc::ErrorCode::ResourceExhausted);
    }
}
