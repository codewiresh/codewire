//! Browser BFF and push-based SSE stream for managed Sandbox agent sessions.
//!
//! Security boundary:
//! - Every route requires an authenticated session with two-factor enforced,
//!   organization membership, and `organization.agent_chat == true` (returns
//!   403 `agent-chat-disabled` when off).
//! - Mutations require exact same-origin `Origin`, valid CSRF token, matching
//!   `account_id`, `#[serde(deny_unknown_fields)]`, closed enums, and bounded
//!   payloads; provider credentials never cross this boundary.
//! - Live streaming attaches to the managed driver's durable session via
//!   `EnvironmentSessionService::AttachSession` (zero polling) and forwards
//!   only validated `\x1eCW_AGENT_V1 {...}` events as SSE frames.

use std::{convert::Infallible, time::Duration};

use axum::{
    Json,
    body::{Body, Bytes},
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use codewire_proto::codewire::v1::{
    AttachSessionOpen, AttachSessionRequest, AttachSessionResponse, EnvironmentAgentAction,
    EnvironmentAgentControl, EnvironmentAgentKind, EnvironmentAgentLaunch, EnvironmentAgentPhase,
    EnvironmentAgentRecordKind, EnvironmentAgentScope, EnvironmentAgentServiceClient,
    EnvironmentAgentSupport, EnvironmentSession, EnvironmentSessionOutputStream,
    EnvironmentSessionServiceClient, EnvironmentSessionState, GetEnvironmentAgentInfoRequest,
    ListEnvironmentAgentsRequest, MutateEnvironmentAgentRequest, ReadEnvironmentAgentRequest,
    attach_session_request, attach_session_response, mutate_environment_agent_request,
};
use connectrpc::{ConnectError, ErrorCode, client::ClientConfig};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_stream::{StreamExt as _, wrappers::ReceiverStream};

use crate::{
    auth::{authenticated_identity, enforce_two_factor},
    error::{WebError, codewire_reason},
    routes::{
        agent_attachments::{AttachmentInput, validate_and_convert_attachments},
        terminal::canonical_environment_id,
        terminal_sessions::{failure, json as json_response, valid_action},
    },
    security::canonical_cookie,
    state::AppState,
    transport::BrowserTransport,
};

const STREAM_EVENT_PREFIX: &str = "\x1eCW_AGENT_V1 ";
const LEGACY_DRIVER_MESSAGE_PREFIX: &str = "cw agent driver: message ";
const HEARTBEAT_FRAME: &str = ": heartbeat\n\n";
const STREAM_LIFETIME: Duration = Duration::from_secs(30 * 60);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
const MAX_LINE_BUFFER_BYTES: usize = 64 * 1024;
const MAX_EVENT_JSON_BYTES: usize = 32 * 1024;
const MAX_PROMPT_BYTES: usize = 32 * 1024;
const MAX_WORKING_DIR_BYTES: usize = 512;
const MAX_MODEL_BYTES: usize = 128;
const MAX_READ_MESSAGES: usize = 20;
const MAX_HISTORY_INDEX: usize = 100;

pub(super) struct AgentContext {
    pub(super) account_id: String,
    pub(super) org_id: String,
    pub(super) cookie: HeaderValue,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SupportedAgentView {
    agent: &'static str,
    version: String,
    steer: bool,
    interrupt: bool,
    attachments: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AgentSessionSummary {
    session_id: String,
    driver_id: String,
    launch_generation: u64,
    name: String,
    state: &'static str,
    working_dir: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AgentInventoryResponse {
    account_id: String,
    supported_agents: Vec<SupportedAgentView>,
    sessions: Vec<AgentSessionSummary>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AgentOperationView {
    pub(super) request_id: String,
    pub(super) session_id: String,
    pub(super) driver_id: String,
    pub(super) launch_generation: u64,
    pub(super) message_id: String,
    pub(super) phase: &'static str,
    pub(super) state: &'static str,
    pub(super) reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AgentThreadResponse {
    session_id: String,
    driver_id: String,
    launch_generation: u64,
    current: Value,
    messages: Vec<Value>,
    has_more: bool,
    remaining_count: usize,
    total_messages: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    oldest_message_id: Option<String>,
}

// No Debug: CSRF and user prompts are private authority/content.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LaunchAgentBody {
    #[serde(rename = "_csrf")]
    csrf: String,
    account_id: String,
    request_id: String,
    agent: String,
    model: String,
    #[serde(default)]
    effort: Option<String>,
    #[serde(default)]
    working_dir: String,
    #[serde(default)]
    prompt: String,
    #[serde(default)]
    attachments: Vec<AttachmentInput>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ControlAgentBody {
    #[serde(rename = "_csrf")]
    pub(super) csrf: String,
    pub(super) account_id: String,
    pub(super) request_id: String,
    pub(super) action: String,
    pub(super) session_id: String,
    pub(super) driver_id: String,
    pub(super) launch_generation: u64,
    #[serde(default)]
    pub(super) text: String,
    #[serde(default)]
    pub(super) attachments: Vec<AttachmentInput>,
}

#[derive(Deserialize)]
pub(super) struct ReadAgentQuery {
    driver_id: String,
    launch_generation: u64,
    #[serde(default)]
    before: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Default, Deserialize)]
pub(super) struct EventsQuery {
    #[serde(default)]
    offset: Option<u64>,
}

fn web_failure(error: WebError) -> Response {
    match error {
        WebError::Unauthorized => failure(StatusCode::UNAUTHORIZED, "sign-in-required"),
        WebError::TwoFactorRequired => failure(StatusCode::FORBIDDEN, "two-factor-required"),
        WebError::NotFound => failure(StatusCode::NOT_FOUND, "not-found"),
        WebError::Connect(error) => connect_failure(error, false),
        _ => failure(StatusCode::SERVICE_UNAVAILABLE, "agents-unavailable"),
    }
}

pub(super) fn connect_failure(error: ConnectError, mutation: bool) -> Response {
    match error.code {
        ErrorCode::Unauthenticated => failure(StatusCode::UNAUTHORIZED, "sign-in-required"),
        ErrorCode::PermissionDenied => failure(StatusCode::FORBIDDEN, "not-authorized"),
        ErrorCode::NotFound => failure(StatusCode::NOT_FOUND, "not-found"),
        ErrorCode::InvalidArgument => failure(StatusCode::BAD_REQUEST, "invalid-request"),
        ErrorCode::FailedPrecondition
            if codewire_reason(&error).ok().flatten().as_deref()
                == Some("ORGANIZATION_DELETING") =>
        {
            failure(StatusCode::CONFLICT, "organization-deleting")
        }
        ErrorCode::FailedPrecondition
            if codewire_reason(&error).ok().flatten().as_deref()
                == Some("PLATFORM_AGENT_ATTACHMENTS_UNSUPPORTED") =>
        {
            failure(StatusCode::CONFLICT, "agent-attachments-unsupported")
        }
        ErrorCode::FailedPrecondition => failure(StatusCode::CONFLICT, "agent-unavailable"),
        ErrorCode::ResourceExhausted if mutation => failure(StatusCode::CONFLICT, "session-limit"),
        _ if mutation => failure(StatusCode::CONFLICT, "agent-outcome-unknown"),
        _ => failure(StatusCode::SERVICE_UNAVAILABLE, "agents-unavailable"),
    }
}

fn valid_account_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_session_id(value: &str) -> bool {
    value
        .strip_prefix("session-")
        .is_some_and(canonical_environment_id)
}

pub(super) fn valid_working_dir(value: &str) -> bool {
    value.is_empty()
        || (value.len() <= MAX_WORKING_DIR_BYTES
            && value.starts_with('/')
            && !value.chars().any(char::is_control))
}

pub(super) fn valid_model_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_MODEL_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
}

pub(super) fn normalize_effort(effort: Option<&str>) -> Result<Option<String>, ()> {
    let Some(raw) = effort.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let lower = raw.to_ascii_lowercase();
    match lower.as_str() {
        "default" => Ok(None),
        "low" | "medium" | "high" | "xhigh" | "max" => Ok(Some(lower)),
        _ => Err(()),
    }
}

fn parse_agent_kind(value: &str) -> Option<EnvironmentAgentKind> {
    match value {
        "codex" => Some(EnvironmentAgentKind::Codex),
        "claude" => Some(EnvironmentAgentKind::Claude),
        "agy" => Some(EnvironmentAgentKind::Agy),
        "pi" => Some(EnvironmentAgentKind::Pi),
        _ => None,
    }
}

fn agent_kind_name(kind: i32) -> Option<&'static str> {
    match kind {
        v if v == EnvironmentAgentKind::Codex as i32 => Some("codex"),
        v if v == EnvironmentAgentKind::Claude as i32 => Some("claude"),
        v if v == EnvironmentAgentKind::Agy as i32 => Some("agy"),
        v if v == EnvironmentAgentKind::Pi as i32 => Some("pi"),
        _ => None,
    }
}

fn parse_agent_action(value: &str) -> Option<EnvironmentAgentAction> {
    match value {
        "message" => Some(EnvironmentAgentAction::Message),
        "steer" => Some(EnvironmentAgentAction::Steer),
        "interrupt" => Some(EnvironmentAgentAction::Interrupt),
        "stop" => Some(EnvironmentAgentAction::Stop),
        "resume" => Some(EnvironmentAgentAction::Resume),
        "continue" => Some(EnvironmentAgentAction::Continue),
        "cancel_queued" => Some(EnvironmentAgentAction::CancelQueued),
        "fork" => Some(EnvironmentAgentAction::Fork),
        _ => None,
    }
}

pub(super) fn phase_name(phase: i32) -> &'static str {
    match phase {
        v if v == EnvironmentAgentPhase::Admitted as i32 => "admitted",
        v if v == EnvironmentAgentPhase::Issued as i32 => "issued",
        v if v == EnvironmentAgentPhase::Completed as i32 => "completed",
        v if v == EnvironmentAgentPhase::Rejected as i32 => "rejected",
        v if v == EnvironmentAgentPhase::Unknown as i32 => "unknown",
        _ => "unknown",
    }
}

pub(super) fn session_state_name(state: i32) -> &'static str {
    match state {
        v if v == EnvironmentSessionState::Starting as i32 => "starting",
        v if v == EnvironmentSessionState::Running as i32 => "running",
        v if v == EnvironmentSessionState::Stopping as i32 => "stopping",
        v if v == EnvironmentSessionState::Stopped as i32 => "stopped",
        v if v == EnvironmentSessionState::Exited as i32 => "exited",
        v if v == EnvironmentSessionState::Failed as i32 => "failed",
        v if v == EnvironmentSessionState::Interrupted as i32 => "interrupted",
        _ => "unknown",
    }
}

#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
pub(super) async fn context(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
    environment_id: &str,
) -> Result<AgentContext, Response> {
    if !codewire_server_core::organization_slug::valid_organization_slug(slug)
        || !canonical_environment_id(environment_id)
    {
        return Err(failure(StatusCode::NOT_FOUND, "not-found"));
    }
    let identity = authenticated_identity(state, headers)
        .await
        .map_err(web_failure)?;
    enforce_two_factor(&identity).map_err(web_failure)?;
    if !valid_account_id(&identity.id) {
        return Err(failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "agents-unavailable",
        ));
    }
    let cookie = canonical_cookie(headers)
        .map_err(|()| failure(StatusCode::UNAUTHORIZED, "sign-in-required"))?;
    let dashboard = super::dashboard::dashboard_shell_view_from_identity(
        state,
        headers,
        &identity,
        cookie.clone(),
    )
    .await
    .map_err(web_failure)?;
    let organization = dashboard
        .organizations
        .iter()
        .find(|organization| organization.slug == slug)
        .ok_or_else(|| failure(StatusCode::NOT_FOUND, "not-found"))?;
    if !organization.agent_chat {
        return Err(failure(StatusCode::FORBIDDEN, "agent-chat-disabled"));
    }
    Ok(AgentContext {
        account_id: identity.id,
        org_id: organization.id.clone(),
        cookie,
    })
}

fn agent_client(
    state: &AppState,
    cookie: HeaderValue,
) -> EnvironmentAgentServiceClient<BrowserTransport> {
    EnvironmentAgentServiceClient::new(
        BrowserTransport {
            http: state.session_http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone())
            .with_default_timeout(Duration::from_secs(80))
            .with_default_max_message_size(6 * 1024 * 1024),
    )
}

fn bidi_session_client(
    state: &AppState,
    cookie: HeaderValue,
) -> EnvironmentSessionServiceClient<BrowserTransport> {
    EnvironmentSessionServiceClient::new(
        BrowserTransport {
            http: state.bidi_http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone()).with_default_max_message_size(1024 * 1024),
    )
}

fn session_summary(session: EnvironmentSession) -> Option<AgentSessionSummary> {
    let driver_id = session.session_id.strip_prefix("session-")?.to_owned();
    if !canonical_environment_id(&driver_id) {
        return None;
    }
    Some(AgentSessionSummary {
        session_id: session.session_id,
        driver_id,
        launch_generation: session.launch_generation,
        name: session.name,
        state: session_state_name(session.state.to_i32()),
        working_dir: session.working_dir,
    })
}

fn supported_view(support: &EnvironmentAgentSupport) -> Option<SupportedAgentView> {
    if !support.proxy_only_qualified {
        return None;
    }
    Some(SupportedAgentView {
        agent: agent_kind_name(support.agent.to_i32())?,
        version: support.provider_version.clone(),
        steer: support.steer,
        interrupt: support.interrupt,
        attachments: support.attachments,
    })
}

pub(super) async fn list(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let ctx = match context(&state, &headers, &slug, &environment_id).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let rpc = agent_client(&state, ctx.cookie);
    let info = match rpc
        .get_environment_agent_info(GetEnvironmentAgentInfoRequest {
            org_id: ctx.org_id.clone(),
            environment_id: environment_id.clone(),
            ..Default::default()
        })
        .await
    {
        Ok(response) => response.into_owned(),
        Err(error) => return connect_failure(error, false),
    };
    let Some(scope) = info.scope.into_option() else {
        return failure(StatusCode::BAD_GATEWAY, "agents-unavailable");
    };
    let supported_agents = info.agents.iter().filter_map(supported_view).collect();
    let listed = match rpc
        .list_environment_agents(ListEnvironmentAgentsRequest {
            org_id: ctx.org_id,
            environment_id,
            expected_scope: Some(scope).into(),
            ..Default::default()
        })
        .await
    {
        Ok(response) => response.into_owned(),
        Err(error) => return connect_failure(error, false),
    };
    let sessions = listed
        .sessions
        .into_iter()
        .filter_map(session_summary)
        .collect();
    json_response(
        StatusCode::OK,
        AgentInventoryResponse {
            account_id: ctx.account_id,
            supported_agents,
            sessions,
        },
    )
}

pub(super) async fn launch(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<LaunchAgentBody>,
) -> Response {
    if !valid_action(&state.public_origin, &headers, &body.csrf) {
        return failure(StatusCode::FORBIDDEN, "request-rejected");
    }
    let Some(agent) = parse_agent_kind(&body.agent) else {
        return failure(StatusCode::BAD_REQUEST, "unsupported-agent");
    };
    let Ok(attachments) = validate_and_convert_attachments(&body.attachments) else {
        return failure(StatusCode::BAD_REQUEST, "invalid-request");
    };
    if !canonical_environment_id(&body.request_id)
        || !valid_model_token(&body.model)
        || !valid_working_dir(&body.working_dir)
        || (attachments.is_empty() && body.prompt.trim().is_empty())
        || body.prompt.len() > MAX_PROMPT_BYTES
        || body.prompt.contains('\0')
    {
        return failure(StatusCode::BAD_REQUEST, "invalid-request");
    }
    let Ok(effort) = normalize_effort(body.effort.as_deref()) else {
        return failure(StatusCode::BAD_REQUEST, "invalid-request");
    };
    let ctx = match context(&state, &headers, &slug, &environment_id).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    if ctx.account_id != body.account_id {
        return failure(StatusCode::CONFLICT, "account-changed");
    }
    let rpc = agent_client(&state, ctx.cookie);
    let info = match rpc
        .get_environment_agent_info(GetEnvironmentAgentInfoRequest {
            org_id: ctx.org_id.clone(),
            environment_id: environment_id.clone(),
            ..Default::default()
        })
        .await
    {
        Ok(response) => response.into_owned(),
        Err(error) => return connect_failure(error, false),
    };
    let Some(scope) = info.scope.into_option() else {
        return failure(StatusCode::BAD_GATEWAY, "agents-unavailable");
    };
    let Some(support) = info
        .agents
        .iter()
        .find(|item| item.agent.to_i32() == agent as i32 && item.proxy_only_qualified)
    else {
        return failure(StatusCode::CONFLICT, "agent-not-configured");
    };
    if !attachments.is_empty() && !support.attachments {
        return failure(StatusCode::CONFLICT, "agent-attachments-unsupported");
    }
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64 && !s.chars().any(char::is_control))
        .unwrap_or_default()
        .to_owned();
    let request = MutateEnvironmentAgentRequest {
        org_id: ctx.org_id,
        environment_id,
        request_id: body.request_id,
        expected_scope: Some(scope).into(),
        operation: Some(mutate_environment_agent_request::Operation::Launch(
            Box::new(EnvironmentAgentLaunch {
                agent: agent.into(),
                model: body.model,
                effort,
                working_dir: body.working_dir,
                name,
                prompt: Some(body.prompt),
                attachments,
                expected_provider_sha256: support.provider_sha256.clone(),
                expected_provider_size: support.provider_size,
                expected_provider_version: support.provider_version.clone(),
                ..Default::default()
            }),
        )),
        ..Default::default()
    };
    match rpc.mutate_environment_agent(request).await {
        Ok(response) => {
            let Some(op) = response.into_owned().operation.into_option() else {
                return failure(StatusCode::CONFLICT, "agent-outcome-unknown");
            };
            json_response(
                StatusCode::OK,
                AgentOperationView {
                    request_id: op.request_id,
                    session_id: op.session_id,
                    driver_id: op.driver_id,
                    launch_generation: op.launch_generation,
                    message_id: op.message_id,
                    phase: phase_name(op.phase.to_i32()),
                    state: session_state_name(op.lifecycle.to_i32()),
                    reason: op.reason_code,
                    name: None,
                },
            )
        }
        Err(error) => connect_failure(error, true),
    }
}

pub(super) async fn control(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<ControlAgentBody>,
) -> Response {
    if !valid_action(&state.public_origin, &headers, &body.csrf) {
        return failure(StatusCode::FORBIDDEN, "request-rejected");
    }
    let Some(action) = parse_agent_action(&body.action) else {
        return failure(StatusCode::BAD_REQUEST, "invalid-request");
    };
    let Ok(attachments) = validate_and_convert_attachments(&body.attachments) else {
        return failure(StatusCode::BAD_REQUEST, "invalid-request");
    };
    let allows_attachments = matches!(
        action,
        EnvironmentAgentAction::Message | EnvironmentAgentAction::Steer
    );
    let needs_text = matches!(
        action,
        EnvironmentAgentAction::Message
            | EnvironmentAgentAction::Steer
            | EnvironmentAgentAction::CancelQueued
            | EnvironmentAgentAction::Fork
    );
    if !canonical_environment_id(&body.request_id)
        || !valid_session_id(&body.session_id)
        || !canonical_environment_id(&body.driver_id)
        || body.launch_generation == 0
        || body.text.len() > MAX_PROMPT_BYTES
        || body.text.contains('\0')
        || (!allows_attachments && !attachments.is_empty())
        || (needs_text
            && body.text.trim().is_empty()
            && (!allows_attachments || attachments.is_empty()))
    {
        return failure(StatusCode::BAD_REQUEST, "invalid-request");
    }
    let ctx = match context(&state, &headers, &slug, &environment_id).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    if ctx.account_id != body.account_id {
        return failure(StatusCode::CONFLICT, "account-changed");
    }
    let rpc = agent_client(&state, ctx.cookie);
    let info = match rpc
        .get_environment_agent_info(GetEnvironmentAgentInfoRequest {
            org_id: ctx.org_id.clone(),
            environment_id: environment_id.clone(),
            ..Default::default()
        })
        .await
    {
        Ok(response) => response.into_owned(),
        Err(error) => return connect_failure(error, false),
    };
    let Some(scope) = info.scope.into_option() else {
        return failure(StatusCode::BAD_GATEWAY, "agents-unavailable");
    };
    if !attachments.is_empty()
        && !info
            .agents
            .iter()
            .any(|item| item.proxy_only_qualified && item.attachments)
    {
        return failure(StatusCode::CONFLICT, "agent-attachments-unsupported");
    }
    if action == EnvironmentAgentAction::Fork {
        return super::agent_sessions_pi::execute_fork(
            &rpc,
            ctx.org_id,
            environment_id,
            scope,
            &info.agents,
            body,
        )
        .await;
    }
    let (expected_active_message_id, expected_turn_id) = if matches!(
        action,
        EnvironmentAgentAction::Interrupt | EnvironmentAgentAction::Steer
    ) {
        let current = match super::agent_sessions_pi::read_current_json(
            &rpc,
            &ctx.org_id,
            &environment_id,
            &scope,
            &body.session_id,
            &body.driver_id,
            body.launch_generation,
        )
        .await
        {
            Ok(value) => value,
            Err(response) => return *response,
        };
        let (active_msg, turn_id) = super::agent_sessions_pi::extract_active_turn(&current);
        if active_msg.is_none() || (action == EnvironmentAgentAction::Steer && turn_id.is_none()) {
            return failure(StatusCode::CONFLICT, "no-active-turn");
        }
        (active_msg, turn_id)
    } else {
        (None, None)
    };
    let request = MutateEnvironmentAgentRequest {
        org_id: ctx.org_id,
        environment_id,
        request_id: body.request_id,
        expected_scope: Some(scope).into(),
        operation: Some(mutate_environment_agent_request::Operation::Control(
            Box::new(EnvironmentAgentControl {
                action: action.into(),
                session_id: body.session_id,
                driver_id: body.driver_id,
                expected_launch_generation: body.launch_generation,
                text: body.text,
                expected_turn_id,
                expected_active_message_id,
                attachments,
                ..Default::default()
            }),
        )),
        ..Default::default()
    };
    match rpc.mutate_environment_agent(request).await {
        Ok(response) => {
            let Some(op) = response.into_owned().operation.into_option() else {
                return failure(StatusCode::CONFLICT, "agent-outcome-unknown");
            };
            json_response(
                StatusCode::OK,
                AgentOperationView {
                    request_id: op.request_id,
                    session_id: op.session_id,
                    driver_id: op.driver_id,
                    launch_generation: op.launch_generation,
                    message_id: op.message_id,
                    phase: phase_name(op.phase.to_i32()),
                    state: session_state_name(op.lifecycle.to_i32()),
                    reason: op.reason_code,
                    name: None,
                },
            )
        }
        Err(error) => connect_failure(error, true),
    }
}

pub(super) async fn read(
    State(state): State<AppState>,
    Path((slug, environment_id, session_id)): Path<(String, String, String)>,
    Query(query): Query<ReadAgentQuery>,
    headers: HeaderMap,
) -> Response {
    if !valid_session_id(&session_id)
        || !canonical_environment_id(&query.driver_id)
        || query.launch_generation == 0
        || query
            .before
            .as_deref()
            .is_some_and(|id| !canonical_environment_id(id))
    {
        return failure(StatusCode::BAD_REQUEST, "invalid-request");
    }
    let page_limit = query
        .limit
        .unwrap_or(MAX_READ_MESSAGES)
        .clamp(1, MAX_READ_MESSAGES);
    let ctx = match context(&state, &headers, &slug, &environment_id).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let rpc = agent_client(&state, ctx.cookie);
    let info = match rpc
        .get_environment_agent_info(GetEnvironmentAgentInfoRequest {
            org_id: ctx.org_id.clone(),
            environment_id: environment_id.clone(),
            ..Default::default()
        })
        .await
    {
        Ok(response) => response.into_owned(),
        Err(error) => return connect_failure(error, false),
    };
    let Some(scope) = info.scope.into_option() else {
        return failure(StatusCode::BAD_GATEWAY, "agents-unavailable");
    };
    let current_response = match rpc
        .read_environment_agent(ReadEnvironmentAgentRequest {
            org_id: ctx.org_id.clone(),
            environment_id: environment_id.clone(),
            expected_scope: Some(scope.clone()).into(),
            session_id: session_id.clone(),
            driver_id: query.driver_id.clone(),
            expected_launch_generation: query.launch_generation,
            kind: EnvironmentAgentRecordKind::Current.into(),
            limit: MAX_HISTORY_INDEX as u32,
            ..Default::default()
        })
        .await
    {
        Ok(response) => response.into_owned(),
        Err(error) => return connect_failure(error, false),
    };
    let current: Value = match serde_json::from_slice(&current_response.record_json) {
        Ok(value) => value,
        Err(_) => return failure(StatusCode::BAD_GATEWAY, "agents-unavailable"),
    };
    let empty_items = Vec::new();
    let items = current
        .get("messages")
        .and_then(Value::as_array)
        .unwrap_or(&empty_items);
    let unwrapped_items: Vec<Value> = items
        .iter()
        .filter_map(|item| unwrap_message_record(item.clone()))
        .collect();
    let total_messages = unwrapped_items.len();
    let (selected_ids, has_more, remaining_count, oldest_message_id) =
        slice_message_page(&unwrapped_items, query.before.as_deref(), page_limit);
    let mut ordered = Vec::new();
    let mut reads = tokio::task::JoinSet::new();
    for (idx, message_id) in selected_ids.into_iter().enumerate() {
        if let Some(candidate) = unwrapped_items
            .iter()
            .find(|item| item.get("id").and_then(Value::as_str) == Some(message_id))
            .filter(|item| is_complete_message_record(item))
        {
            ordered.push((idx, candidate.clone()));
            continue;
        }
        let rpc = rpc.clone();
        let org_id = ctx.org_id.clone();
        let environment_id = environment_id.clone();
        let scope = scope.clone();
        let session_id = session_id.clone();
        let driver_id = query.driver_id.clone();
        let launch_generation = query.launch_generation;
        let message_id = message_id.to_owned();
        reads.spawn(async move {
            read_one_message(
                &rpc,
                &org_id,
                &environment_id,
                &scope,
                &session_id,
                &driver_id,
                launch_generation,
                &message_id,
            )
            .await
            .ok()
            .map(|record| (idx, record))
        });
    }
    while let Some(joined) = reads.join_next().await {
        if let Ok(Some(item)) = joined {
            ordered.push(item);
        }
    }
    ordered.sort_by_key(|(idx, _)| *idx);
    let messages: Vec<Value> = ordered.into_iter().map(|(_, record)| record).collect();
    json_response(
        StatusCode::OK,
        AgentThreadResponse {
            session_id,
            driver_id: query.driver_id,
            launch_generation: query.launch_generation,
            current,
            messages,
            has_more,
            remaining_count,
            total_messages,
            oldest_message_id,
        },
    )
}

/// Unwraps a daemon `get_message` envelope (`{"record": <MessageRecord>, "session": ...}`)
/// into the inner `MessageRecord` object, or keeps an already-flat message object.
fn unwrap_message_record(mut value: Value) -> Option<Value> {
    if let Some(record) = value
        .as_object_mut()
        .and_then(|map| map.remove("record"))
        .filter(Value::is_object)
    {
        return Some(record);
    }
    value
        .as_object()
        .and_then(|map| map.get("id"))
        .and_then(Value::as_str)
        .is_some()
        .then_some(value)
}

/// Returns true when an entry in `current["messages"]` already holds the
/// persisted `MessageRecord` fields needed by the browser thread renderer.
fn is_complete_message_record(value: &Value) -> bool {
    value.as_object().is_some_and(|map| {
        map.get("id").and_then(Value::as_str).is_some()
            && map.get("state").and_then(Value::as_str).is_some()
            && map.get("text").and_then(Value::as_str).is_some()
    })
}

/// Slices a chronological message summary list (`oldest..newest`) into one page
/// of canonical message IDs, ending immediately before `before` (or at the tail
/// when `before` is `None`). Returns `(ids, has_more, remaining_count, oldest_id)`.
fn slice_message_page<'a>(
    items: &'a [Value],
    before: Option<&str>,
    limit: usize,
) -> (Vec<&'a str>, bool, usize, Option<String>) {
    let valid_ids: Vec<&'a str> = items
        .iter()
        .filter_map(|summary| summary.get("id").and_then(Value::as_str))
        .filter(|id| canonical_environment_id(id))
        .collect();
    let end = match before {
        Some(cursor) => valid_ids.iter().position(|id| *id == cursor).unwrap_or(0),
        None => valid_ids.len(),
    };
    let start = end.saturating_sub(limit);
    let page = valid_ids[start..end].to_vec();
    let has_more = start > 0;
    let remaining_count = start;
    let oldest_id = page.first().map(|id| (*id).to_owned());
    (page, has_more, remaining_count, oldest_id)
}

#[expect(clippy::too_many_arguments, reason = "explicit RPC coordinates")]
async fn read_one_message(
    rpc: &EnvironmentAgentServiceClient<BrowserTransport>,
    org_id: &str,
    environment_id: &str,
    scope: &EnvironmentAgentScope,
    session_id: &str,
    driver_id: &str,
    launch_generation: u64,
    message_id: &str,
) -> Result<Value, ()> {
    let response = rpc
        .read_environment_agent(ReadEnvironmentAgentRequest {
            org_id: org_id.to_owned(),
            environment_id: environment_id.to_owned(),
            expected_scope: Some(scope.clone()).into(),
            session_id: session_id.to_owned(),
            driver_id: driver_id.to_owned(),
            expected_launch_generation: launch_generation,
            kind: EnvironmentAgentRecordKind::Message.into(),
            message_id: message_id.to_owned(),
            ..Default::default()
        })
        .await
        .map_err(|_| ())?;
    let raw: Value = serde_json::from_slice(&response.into_owned().record_json).map_err(|_| ())?;
    let record = unwrap_message_record(raw).ok_or(())?;
    if record.get("id").and_then(Value::as_str) != Some(message_id) {
        return Err(());
    }
    Ok(record)
}

/// Line-oriented extractor for raw session byte chunks. Keeps an independent
/// bounded line buffer per stream so interleaved stdout and stderr chunks
/// never corrupt partial lines.
struct LineBuffer {
    buffer: Vec<u8>,
    dropping_oversized_line: bool,
}

impl LineBuffer {
    fn new() -> Self {
        Self {
            buffer: Vec::new(),
            dropping_oversized_line: false,
        }
    }

    fn push<F>(
        &mut self,
        chunk_start: u64,
        bytes: &[u8],
        mut parse: F,
    ) -> Vec<(&'static str, String, u64)>
    where
        F: FnMut(&[u8]) -> Option<(&'static str, String)>,
    {
        let mut events = Vec::new();
        for (index, &byte) in bytes.iter().enumerate() {
            if byte == b'\n' {
                if !self.dropping_oversized_line
                    && let Some((event_type, canonical)) = parse(&self.buffer)
                {
                    let end_offset = chunk_start.saturating_add(index as u64).saturating_add(1);
                    events.push((event_type, canonical, end_offset));
                }
                self.buffer.clear();
                self.dropping_oversized_line = false;
                continue;
            }
            if self.dropping_oversized_line {
                continue;
            }
            if self.buffer.len() >= MAX_LINE_BUFFER_BYTES {
                self.buffer.clear();
                self.dropping_oversized_line = true;
                continue;
            }
            self.buffer.push(byte);
        }
        events
    }
}

/// Extracts live structured v1 events from stdout (`\x1eCW_AGENT_V1 {...}\n`)
/// and, for older sandboxes whose `cw` driver predates v1 stdout events,
/// falls back to the driver's deterministic stderr lifecycle lines
/// (`cw agent driver: message <uuid> running|completed|error|failed|interrupted|unknown`)
/// until any v1 stdout event is observed.
struct AgentStreamParser {
    stdout: LineBuffer,
    stderr: LineBuffer,
    seen_v1_events: bool,
}

impl AgentStreamParser {
    fn new() -> Self {
        Self {
            stdout: LineBuffer::new(),
            stderr: LineBuffer::new(),
            seen_v1_events: false,
        }
    }

    fn push_stdout(&mut self, chunk_start: u64, bytes: &[u8]) -> Vec<(&'static str, String, u64)> {
        let events = self.stdout.push(chunk_start, bytes, parse_event_line);
        if !events.is_empty() {
            self.seen_v1_events = true;
        }
        events
    }

    fn push_stderr(&mut self, chunk_start: u64, bytes: &[u8]) -> Vec<(&'static str, String, u64)> {
        if self.seen_v1_events {
            // Drain/reset line state without emitting duplicate events once v1
            // structured stdout events are active.
            let _ = self.stderr.push(chunk_start, bytes, |_| None);
            return Vec::new();
        }
        self.stderr
            .push(chunk_start, bytes, parse_legacy_driver_line)
    }
}

fn parse_event_line(raw: &[u8]) -> Option<(&'static str, String)> {
    let line = std::str::from_utf8(raw).ok()?.trim_end_matches('\r');
    let payload = line.strip_prefix(STREAM_EVENT_PREFIX)?;
    if payload.len() > MAX_EVENT_JSON_BYTES {
        return None;
    }
    let parsed: Value = serde_json::from_str(payload).ok()?;
    if parsed.get("v").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let event_type = match parsed.get("t").and_then(Value::as_str)? {
        "turn_start" => "turn_start",
        "delta" => "delta",
        "tool_start" => "tool_start",
        "tool_end" => "tool_end",
        "turn_end" => "turn_end",
        "inbox" => "inbox",
        "user_message" => "user_message",
        "usage" => "usage",
        _ => return None,
    };
    let canonical = serde_json::to_string(&parsed).ok()?;
    Some((event_type, canonical))
}

fn parse_legacy_driver_line(raw: &[u8]) -> Option<(&'static str, String)> {
    let line = std::str::from_utf8(raw).ok()?.trim_end_matches('\r');
    let rest = line.strip_prefix(LEGACY_DRIVER_MESSAGE_PREFIX)?;
    let (message_id, tail) = rest.split_once(' ')?;
    if !canonical_environment_id(message_id) {
        return None;
    }
    if tail == "running" || tail.starts_with("running:") {
        let payload = json!({
            "v": 1,
            "t": "turn_start",
            "msg": message_id,
            "legacy": true,
        });
        return Some(("turn_start", payload.to_string()));
    }
    let state = match tail {
        "completed" => "completed",
        "error" => "error",
        "failed" => "failed",
        "interrupted" => "interrupted",
        "unknown" => "unknown",
        _ => return None,
    };
    let payload = json!({
        "v": 1,
        "t": "turn_end",
        "msg": message_id,
        "state": state,
        "legacy": true,
    });
    Some(("turn_end", payload.to_string()))
}

fn sse_frame(id: Option<u64>, event: &str, data: &str) -> Bytes {
    match id {
        Some(offset) => Bytes::from(format!("id: {offset}\nevent: {event}\ndata: {data}\n\n")),
        None => Bytes::from(format!("event: {event}\ndata: {data}\n\n")),
    }
}

fn sse_response(body: Body) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::VARY, "Cookie")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("x-accel-buffering", "no")
        .body(body)
        .expect("static agent SSE headers")
}

fn resume_offset(headers: &HeaderMap, query: &EventsQuery) -> u64 {
    headers
        .get("last-event-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .or(query.offset)
        .unwrap_or(0)
}

pub(super) async fn events(
    State(state): State<AppState>,
    Path((slug, environment_id, session_id)): Path<(String, String, String)>,
    Query(query): Query<EventsQuery>,
    headers: HeaderMap,
) -> Response {
    if !valid_session_id(&session_id) {
        return failure(StatusCode::BAD_REQUEST, "invalid-request");
    }
    let ctx = match context(&state, &headers, &slug, &environment_id).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let offset = resume_offset(&headers, &query);
    let rpc = bidi_session_client(&state, ctx.cookie);
    let mut stream = match rpc.attach_session().await {
        Ok(stream) => stream,
        Err(error) => return connect_failure(error, false),
    };
    let open = AttachSessionOpen {
        org_id: ctx.org_id,
        environment_id,
        session_id,
        output_offset: offset,
        ..Default::default()
    };
    if let Err(error) = stream
        .send(AttachSessionRequest {
            input: Some(attach_session_request::Input::Open(Box::new(open))),
            ..Default::default()
        })
        .await
    {
        return connect_failure(error, false);
    }
    let first = match stream.message::<AttachSessionResponse>().await {
        Ok(Some(message)) => message.to_owned_message(),
        Ok(None) => return failure(StatusCode::SERVICE_UNAVAILABLE, "agents-unavailable"),
        Err(error) => return connect_failure(error, false),
    };
    let (frames, receiver) = mpsc::channel::<Bytes>(64);
    tokio::spawn(async move {
        let _ = tokio::time::timeout(STREAM_LIFETIME, async move {
            let mut parser = AgentStreamParser::new();
            if !forward_attach_response(&first, &mut parser, &frames).await {
                return;
            }
            let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
            heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            heartbeat.tick().await;
            loop {
                tokio::select! {
                    () = frames.closed() => return,
                    _ = heartbeat.tick() => {
                        if frames.send(Bytes::from_static(HEARTBEAT_FRAME.as_bytes())).await.is_err() {
                            return;
                        }
                    }
                    next = stream.message::<AttachSessionResponse>() => {
                        match next {
                            Ok(Some(msg)) => {
                                let owned = msg.to_owned_message();
                                if !forward_attach_response(&owned, &mut parser, &frames).await {
                                    return;
                                }
                            }
                            Ok(None) | Err(_) => return,
                        }
                    }
                }
            }
        })
        .await;
    });
    sse_response(Body::from_stream(
        ReceiverStream::new(receiver).map(Ok::<Bytes, Infallible>),
    ))
}

async fn forward_attach_response(
    response: &AttachSessionResponse,
    parser: &mut AgentStreamParser,
    frames: &mpsc::Sender<Bytes>,
) -> bool {
    match response.event.as_ref() {
        Some(attach_session_response::Event::Output(chunk)) => {
            let chunk_start = chunk.next_offset.saturating_sub(chunk.data.len() as u64);
            let events = match chunk.stream.to_i32() {
                v if v == EnvironmentSessionOutputStream::Stdout as i32 => {
                    parser.push_stdout(chunk_start, &chunk.data)
                }
                v if v == EnvironmentSessionOutputStream::Stderr as i32 => {
                    parser.push_stderr(chunk_start, &chunk.data)
                }
                _ => return true,
            };
            for (event_type, data, end_offset) in events {
                let frame = sse_frame(Some(end_offset), event_type, &data);
                if frames.send(frame).await.is_err() {
                    return false;
                }
            }
            true
        }
        Some(attach_session_response::Event::Status(status)) => {
            let state = session_state_name(status.session.state.to_i32());
            let data = json!({ "state": state }).to_string();
            frames.send(sse_frame(None, "status", &data)).await.is_ok()
        }
        Some(attach_session_response::Event::HistoryGap(gap)) => {
            let data = json!({ "nextOffset": gap.retained_start_offset }).to_string();
            frames
                .send(sse_frame(Some(gap.retained_start_offset), "resync", &data))
                .await
                .is_ok()
        }
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_line_parser_extracts_split_v1_events_and_ignores_other_lines() {
        let mut parser = AgentStreamParser::new();
        let log_line = b"plain log line\n";
        assert!(parser.push_stdout(0, log_line).is_empty());
        let part1 = format!("{STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"delta\",");
        let part2 = "\"msg\":\"m1\",\"text\":\"hi\"}\n";
        let offset1 = log_line.len() as u64;
        assert!(parser.push_stdout(offset1, part1.as_bytes()).is_empty());
        let offset2 = offset1 + part1.len() as u64;
        let events = parser.push_stdout(offset2, part2.as_bytes());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, "delta");
        assert_eq!(events[0].2, offset2 + part2.len() as u64);
        let value: Value = serde_json::from_str(&events[0].1).unwrap();
        assert_eq!(value["text"], "hi");
    }

    #[test]
    fn event_line_parser_stamps_exact_post_newline_offset_before_trailing_partial_line() {
        let event_a = format!(
            "{STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"delta\",\"msg\":\"m1\",\"text\":\"A\"}}\n"
        );
        let event_b = format!(
            "{STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"delta\",\"msg\":\"m1\",\"text\":\"B\"}}\n"
        );
        let split_at = event_b.len() / 2;
        let mut full_stream = Vec::new();
        full_stream.extend_from_slice(event_a.as_bytes());
        full_stream.extend_from_slice(event_b.as_bytes());

        // Chunk 1 carries all of event A plus the first half of event B.
        let chunk1_end = event_a.len() + split_at;
        let mut parser = AgentStreamParser::new();
        let first_events = parser.push_stdout(0, &full_stream[..chunk1_end]);
        assert_eq!(first_events.len(), 1);
        assert_eq!(first_events[0].0, "delta");
        let resume_id = first_events[0].2;
        assert_eq!(
            resume_id,
            event_a.len() as u64,
            "SSE id must point right after event A's newline, not chunk.next_offset"
        );
        assert!(resume_id < chunk1_end as u64);

        // Reconnecting with Last-Event-ID = resume_id replays from byte event_a.len()
        // and recovers event B completely without dropping its prefix.
        let mut reconnected = AgentStreamParser::new();
        let resumed_events = reconnected.push_stdout(resume_id, &full_stream[resume_id as usize..]);
        assert_eq!(resumed_events.len(), 1);
        let value: Value = serde_json::from_str(&resumed_events[0].1).unwrap();
        assert_eq!(value["text"], "B");
        assert_eq!(resumed_events[0].2, full_stream.len() as u64);
    }

    #[test]
    fn event_line_parser_rejects_unknown_versions_and_event_types() {
        let mut parser = AgentStreamParser::new();
        let bad_version = format!("{STREAM_EVENT_PREFIX}{{\"v\":2,\"t\":\"delta\"}}\n");
        let bad_type = format!("{STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"exec\"}}\n");
        let malformed = format!("{STREAM_EVENT_PREFIX}not-json\n");
        assert!(parser.push_stdout(0, bad_version.as_bytes()).is_empty());
        assert!(parser.push_stdout(100, bad_type.as_bytes()).is_empty());
        assert!(parser.push_stdout(200, malformed.as_bytes()).is_empty());
    }

    #[test]
    fn legacy_stderr_driver_lines_emit_turn_lifecycle_until_v1_stdout_is_seen() {
        let msg_id = "2b339dae-e527-8e52-82a9-0d81d6a49f8c";
        let mut parser = AgentStreamParser::new();
        let stderr = format!(
            "cw agent driver: claude conversation ready (native thread e277ceb9-ee53-4520-adf7-05b007f8446b)\n\
             cw agent driver: message {msg_id} running: test are u there?\n\
             cw agent driver: turn running\n\
             cw agent driver: says: Yes, I'm here.\n\
             cw agent driver: message {msg_id} completed\n\
             Yes, I'm here.\n"
        );
        let events = parser.push_stderr(0, stderr.as_bytes());
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].0, "turn_start");
        let start: Value = serde_json::from_str(&events[0].1).unwrap();
        assert_eq!(start["msg"], msg_id);
        assert_eq!(start["legacy"], true);

        assert_eq!(events[1].0, "turn_end");
        let end: Value = serde_json::from_str(&events[1].1).unwrap();
        assert_eq!(end["msg"], msg_id);
        assert_eq!(end["state"], "completed");
        assert_eq!(end["legacy"], true);

        // Non-canonical UUIDs and non-terminal stderr lines are ignored.
        assert!(
            parser
                .push_stderr(
                    500,
                    b"cw agent driver: message not-a-uuid completed\n\
                      cw agent driver: message 2b339dae-e527-8e52-82a9-0d81d6a49f8c stays paused\n"
                )
                .is_empty()
        );

        // Once a v1 stdout event arrives, legacy stderr lines are suppressed.
        let v1_start =
            format!("{STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"turn_start\",\"msg\":\"{msg_id}\"}}\n");
        assert_eq!(parser.push_stdout(700, v1_start.as_bytes()).len(), 1);
        let dup_stderr = format!("cw agent driver: message {msg_id} completed\n");
        assert!(parser.push_stderr(800, dup_stderr.as_bytes()).is_empty());
    }

    #[test]
    fn input_validators_enforce_closed_enums_and_bounds() {
        assert_eq!(
            parse_agent_kind("claude"),
            Some(EnvironmentAgentKind::Claude)
        );
        assert_eq!(parse_agent_kind("codex"), Some(EnvironmentAgentKind::Codex));
        assert_eq!(parse_agent_kind("agy"), Some(EnvironmentAgentKind::Agy));
        assert_eq!(parse_agent_kind("pi"), Some(EnvironmentAgentKind::Pi));
        assert_eq!(agent_kind_name(EnvironmentAgentKind::Pi as i32), Some("pi"));
        assert_eq!(
            parse_agent_action("continue"),
            Some(EnvironmentAgentAction::Continue)
        );
        assert_eq!(
            parse_agent_action("cancel_queued"),
            Some(EnvironmentAgentAction::CancelQueued)
        );
        assert_eq!(
            parse_agent_action("fork"),
            Some(EnvironmentAgentAction::Fork)
        );
        let inbox_line =
            b"\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"inbox\",\"items\":[{\"id\":\"q1\",\"text\":\"next\"}]}";
        assert_eq!(parse_event_line(inbox_line).map(|(t, _)| t), Some("inbox"));
        assert_eq!(parse_agent_kind("bash"), None);
        assert_eq!(normalize_effort(Some("Default")), Ok(None));
        assert_eq!(normalize_effort(Some("High")), Ok(Some("high".into())));
        assert_eq!(normalize_effort(Some("xhigh")), Ok(Some("xhigh".into())));
        assert!(normalize_effort(Some("turbo")).is_err());
        assert!(valid_working_dir(""));
        assert!(valid_working_dir("/workspace"));
        assert!(!valid_working_dir("relative/path"));
        assert!(!valid_working_dir("/workspace\nrm -rf /"));
        assert!(valid_model_token("claude-sonnet-4-6"));
        assert!(!valid_model_token("bad model; rm -rf /"));
    }

    #[test]
    fn resume_offset_prefers_last_event_id_over_query() {
        let mut headers = HeaderMap::new();
        headers.insert("last-event-id", HeaderValue::from_static("4096"));
        assert_eq!(
            resume_offset(&headers, &EventsQuery { offset: Some(128) }),
            4096
        );
        assert_eq!(
            resume_offset(&HeaderMap::new(), &EventsQuery { offset: Some(128) }),
            128
        );
        assert_eq!(
            resume_offset(&HeaderMap::new(), &EventsQuery { offset: None }),
            0
        );
    }

    #[test]
    fn supported_view_propagates_attachments_capability() {
        let legacy = EnvironmentAgentSupport {
            agent: EnvironmentAgentKind::Claude.into(),
            provider_version: "2.1.332".into(),
            proxy_only_qualified: true,
            steer: false,
            interrupt: true,
            attachments: false,
            ..Default::default()
        };
        let legacy_view = supported_view(&legacy).expect("qualified agent view");
        assert_eq!(legacy_view.agent, "claude");
        assert!(!legacy_view.attachments);

        let modern = EnvironmentAgentSupport {
            attachments: true,
            ..legacy
        };
        let modern_view = supported_view(&modern).expect("qualified agent view");
        assert!(modern_view.attachments);
    }

    #[test]
    fn slice_message_page_paginates_newest_first_and_tracks_remaining_count() {
        let ids: Vec<String> = (1..=5)
            .map(|n| format!("00000000-0000-4000-8000-00000000000{n}"))
            .collect();
        let items: Vec<Value> = ids.iter().map(|id| json!({ "id": id })).collect();

        // First page (tail): items 4, 5
        let (page1, has_more1, rem1, oldest1) = slice_message_page(&items, None, 2);
        assert_eq!(page1, vec![ids[3].as_str(), ids[4].as_str()]);
        assert!(has_more1);
        assert_eq!(rem1, 3);
        assert_eq!(oldest1.as_deref(), Some(ids[3].as_str()));

        // Second page (before item 4): items 2, 3
        let (page2, has_more2, rem2, oldest2) = slice_message_page(&items, oldest1.as_deref(), 2);
        assert_eq!(page2, vec![ids[1].as_str(), ids[2].as_str()]);
        assert!(has_more2);
        assert_eq!(rem2, 1);
        assert_eq!(oldest2.as_deref(), Some(ids[1].as_str()));

        // Final page (before item 2): item 1
        let (page3, has_more3, rem3, oldest3) = slice_message_page(&items, oldest2.as_deref(), 2);
        assert_eq!(page3, vec![ids[0].as_str()]);
        assert!(!has_more3);
        assert_eq!(rem3, 0);
        assert_eq!(oldest3.as_deref(), Some(ids[0].as_str()));

        // Usage SSE event is allowed
        let usage_line =
            b"\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"usage\",\"used\":42000,\"size\":200000}";
        assert_eq!(parse_event_line(usage_line).map(|(t, _)| t), Some("usage"));
    }
}

#[cfg(test)]
#[path = "agent_sessions_tests.rs"]
mod agent_sessions_tests;
