//! Authorized sidebar session inventory for a single running Sandbox (#7039).
//!
//! Combines Managed Agent sessions, live durable PTY terminals (with OSC 7501
//! `program_status`), and Desktop status into one minimal, credential-free JSON
//! response for the console sidebar and mobile switcher.
//!
//! Security & lifecycle invariants:
//! - Checks the Sandbox state via `EnvironmentService::GetEnvironment` first;
//!   never contacts the daemon, agent service, or desktop service for a
//!   suspended, hibernated, or non-running Sandbox (never wakes a suspended VM).
//! - Never returns commands, environment variables, output, or desktop viewer
//!   passwords.
//! - Re-authorizes with the caller's session cookie and two-factor state on
//!   every request.

use std::{collections::BTreeSet, time::Duration};

use axum::{
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
};
use codewire_proto::codewire::v1::{
    Environment, EnvironmentAgentServiceClient, EnvironmentDesktopServiceClient,
    EnvironmentDesktopState, EnvironmentSession, EnvironmentSessionServiceClient,
    EnvironmentSessionState, EnvironmentState, GetDesktopRequest, GetEnvironmentAgentInfoRequest,
    GetEnvironmentRequest, ListEnvironmentAgentsRequest, ListSessionsRequest,
};
use connectrpc::client::ClientConfig;
use serde::Serialize;

use super::{
    terminal::canonical_environment_id,
    terminal_sessions::{failure, json, program_status_view, sanitize_display_text},
};
use crate::{
    auth::{authenticated_identity, enforce_two_factor},
    environment_connect::environment_client,
    error::WebError,
    security::canonical_cookie,
    state::AppState,
    transport::BrowserTransport,
};

const SIDEBAR_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SIDEBAR_SESSIONS: usize = 64;
const DESKTOP_SESSION_NAME: &str = "codewire-desktop";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SidebarSessionItem {
    pub(super) id: String,
    pub(super) kind: &'static str,
    pub(super) app: String,
    pub(super) title: String,
    pub(super) state: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(super) activity: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(super) kind_detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) driver_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) launch_generation: Option<u64>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct SidebarSessionsResponse {
    account_id: String,
    environment_id: String,
    active: bool,
    sessions: Vec<SidebarSessionItem>,
}

fn web_failure(error: WebError) -> Response {
    match error {
        WebError::Unauthorized => failure(StatusCode::UNAUTHORIZED, "sign-in-required"),
        WebError::TwoFactorRequired => failure(StatusCode::FORBIDDEN, "two-factor-required"),
        WebError::NotFound => failure(StatusCode::NOT_FOUND, "not-found"),
        _ => failure(StatusCode::SERVICE_UNAVAILABLE, "sessions-unavailable"),
    }
}

fn is_active_running_sandbox(env: &Environment) -> bool {
    env.state.to_i32() == EnvironmentState::Running as i32
        && env.suspended_at.as_option().is_none()
        && env.hibernated_at.as_option().is_none()
}

fn is_live_session_state(state: i32) -> bool {
    state == EnvironmentSessionState::Starting as i32
        || state == EnvironmentSessionState::Running as i32
}

fn valid_session_id(value: &str) -> bool {
    value
        .strip_prefix("session-")
        .is_some_and(canonical_environment_id)
}

fn infer_agent_app(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.contains("claude") {
        "claude".into()
    } else if lower.contains("codex") {
        "codex".into()
    } else if lower.contains("gemini") {
        "gemini".into()
    } else if lower.contains("pi") {
        "pi".into()
    } else {
        "agy".into()
    }
}

fn normalize_app(raw: &str, fallback: &str) -> String {
    let cleaned = sanitize_display_text(raw, 32).to_ascii_lowercase();
    if cleaned.is_empty() {
        fallback.to_owned()
    } else {
        cleaned
    }
}

fn build_sidebar_items(
    agents: Vec<EnvironmentSession>,
    terminals: Vec<EnvironmentSession>,
    desktop_state: Option<i32>,
) -> Vec<SidebarSessionItem> {
    let mut items = Vec::new();
    let mut agent_ids = BTreeSet::new();
    let mut agent_index = 0usize;

    for session in agents {
        if !is_live_session_state(session.state.to_i32()) || !valid_session_id(&session.session_id)
        {
            continue;
        }
        if !agent_ids.insert(session.session_id.clone()) {
            continue;
        }
        agent_index += 1;
        let driver_id = session
            .session_id
            .strip_prefix("session-")
            .map(str::to_owned);
        let raw_name = sanitize_display_text(&session.name, 64);
        let ps = session
            .program_status
            .into_option()
            .and_then(program_status_view);
        let title = ps
            .as_ref()
            .filter(|s| !s.title.is_empty())
            .map(|s| s.title.clone())
            .filter(|t| !t.is_empty())
            .or_else(|| (!raw_name.is_empty()).then_some(raw_name.clone()))
            .unwrap_or_else(|| format!("Agent {agent_index}"));
        let app = ps
            .as_ref()
            .filter(|s| !s.app.is_empty())
            .map(|s| normalize_app(&s.app, "agy"))
            .unwrap_or_else(|| infer_agent_app(&raw_name));
        let state = ps.as_ref().map(|s| s.state).unwrap_or("idle");
        let activity = ps
            .as_ref()
            .filter(|s| s.state == "working")
            .map(|s| s.message.clone())
            .unwrap_or_default();
        let kind_detail = ps.as_ref().map(|s| s.kind.clone()).unwrap_or_default();

        items.push(SidebarSessionItem {
            id: session.session_id,
            kind: "agent",
            app,
            title,
            state,
            activity,
            kind_detail,
            driver_id,
            launch_generation: Some(session.launch_generation),
        });
        if items.len() >= MAX_SIDEBAR_SESSIONS {
            return items;
        }
    }

    let mut seen_terminals = BTreeSet::new();
    let mut terminal_index = 0usize;
    for session in terminals {
        if !session.pty
            || !is_live_session_state(session.state.to_i32())
            || !valid_session_id(&session.session_id)
        {
            continue;
        }
        if session.name == DESKTOP_SESSION_NAME || agent_ids.contains(&session.session_id) {
            continue;
        }
        if !seen_terminals.insert(session.session_id.clone()) {
            continue;
        }
        terminal_index += 1;
        let raw_name = sanitize_display_text(&session.name, 64);
        let ps = session
            .program_status
            .into_option()
            .and_then(program_status_view);
        let title = ps
            .as_ref()
            .filter(|s| !s.title.is_empty())
            .map(|s| s.title.clone())
            .or_else(|| (!raw_name.is_empty()).then_some(raw_name))
            .unwrap_or_else(|| format!("Terminal {terminal_index}"));
        let app = ps
            .as_ref()
            .filter(|s| !s.app.is_empty())
            .map(|s| normalize_app(&s.app, "terminal"))
            .unwrap_or_else(|| "terminal".into());
        let state = ps.as_ref().map(|s| s.state).unwrap_or("idle");
        let activity = ps
            .as_ref()
            .filter(|s| s.state == "working")
            .map(|s| s.message.clone())
            .unwrap_or_default();
        let kind_detail = ps.as_ref().map(|s| s.kind.clone()).unwrap_or_default();

        items.push(SidebarSessionItem {
            id: session.session_id,
            kind: "terminal",
            app,
            title,
            state,
            activity,
            kind_detail,
            driver_id: None,
            launch_generation: None,
        });
        if items.len() >= MAX_SIDEBAR_SESSIONS {
            return items;
        }
    }

    if let Some(desktop) = desktop_state
        && (desktop == EnvironmentDesktopState::Running as i32
            || desktop == EnvironmentDesktopState::Starting as i32)
    {
        let state = if desktop == EnvironmentDesktopState::Running as i32 {
            "connected"
        } else {
            "working"
        };
        let activity = if state == "working" {
            "Starting desktop…".into()
        } else {
            String::new()
        };
        items.push(SidebarSessionItem {
            id: "desktop".into(),
            kind: "desktop",
            app: "desktop".into(),
            title: "Desktop".into(),
            state,
            activity,
            kind_detail: String::new(),
            driver_id: None,
            launch_generation: None,
        });
    }

    items
}

fn session_client(
    state: &AppState,
    cookie: HeaderValue,
) -> EnvironmentSessionServiceClient<BrowserTransport> {
    EnvironmentSessionServiceClient::new(
        BrowserTransport {
            http: state.session_http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone())
            .with_default_timeout(SIDEBAR_TIMEOUT)
            .with_default_max_message_size(512 * 1024),
    )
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
            .with_default_timeout(SIDEBAR_TIMEOUT)
            .with_default_max_message_size(512 * 1024),
    )
}

fn desktop_client(
    state: &AppState,
    cookie: HeaderValue,
) -> EnvironmentDesktopServiceClient<BrowserTransport> {
    EnvironmentDesktopServiceClient::new(
        BrowserTransport {
            http: state.session_http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone())
            .with_default_timeout(SIDEBAR_TIMEOUT)
            .with_default_max_message_size(64 * 1024),
    )
}

pub(super) async fn list(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug)
        || !canonical_environment_id(&environment_id)
    {
        return failure(StatusCode::NOT_FOUND, "not-found");
    }
    let identity = match authenticated_identity(&state, &headers).await {
        Ok(value) => value,
        Err(error) => return web_failure(error),
    };
    if let Err(error) = enforce_two_factor(&identity) {
        return web_failure(error);
    }
    let cookie = match canonical_cookie(&headers) {
        Ok(value) => value,
        Err(()) => return failure(StatusCode::UNAUTHORIZED, "sign-in-required"),
    };
    let dashboard = match super::dashboard::dashboard_shell_view_from_identity(
        &state,
        &headers,
        &identity,
        cookie.clone(),
    )
    .await
    {
        Ok(value) => value,
        Err(error) => return web_failure(error),
    };
    let Some(organization) = dashboard
        .organizations
        .iter()
        .find(|organization| organization.slug == slug)
    else {
        return failure(StatusCode::NOT_FOUND, "not-found");
    };
    let org_id = organization.id.clone();
    let agent_chat = organization.agent_chat;

    // Gate daemon/agent/desktop probes on authoritative Sandbox state so a
    // suspended, hibernated, or stopped Sandbox is NEVER woken by the sidebar.
    let env_response = match environment_client(&state, cookie.clone())
        .get_environment(GetEnvironmentRequest {
            org_id: org_id.clone(),
            environment_id: environment_id.clone(),
            ..Default::default()
        })
        .await
    {
        Ok(response) => response.into_owned(),
        Err(error) => {
            return match error.code {
                connectrpc::ErrorCode::Unauthenticated => {
                    failure(StatusCode::UNAUTHORIZED, "sign-in-required")
                }
                connectrpc::ErrorCode::PermissionDenied => {
                    failure(StatusCode::FORBIDDEN, "not-authorized")
                }
                connectrpc::ErrorCode::NotFound => failure(StatusCode::NOT_FOUND, "not-found"),
                _ => failure(StatusCode::SERVICE_UNAVAILABLE, "sessions-unavailable"),
            };
        }
    };
    let Some(environment) = env_response.environment.into_option() else {
        return failure(StatusCode::NOT_FOUND, "not-found");
    };
    if !is_active_running_sandbox(&environment) {
        return json(
            StatusCode::OK,
            SidebarSessionsResponse {
                account_id: identity.id,
                environment_id,
                active: false,
                sessions: Vec::new(),
            },
        );
    }

    let term_fut = async {
        session_client(&state, cookie.clone())
            .list_sessions(ListSessionsRequest {
                org_id: org_id.clone(),
                environment_id: environment_id.clone(),
                ..Default::default()
            })
            .await
            .ok()
            .map(|r| r.into_owned().sessions)
            .unwrap_or_default()
    };

    let agent_fut = async {
        if !agent_chat {
            return Vec::new();
        }
        let rpc = agent_client(&state, cookie.clone());
        let Ok(info) = rpc
            .get_environment_agent_info(GetEnvironmentAgentInfoRequest {
                org_id: org_id.clone(),
                environment_id: environment_id.clone(),
                ..Default::default()
            })
            .await
        else {
            return Vec::new();
        };
        let Some(scope) = info.into_owned().scope.into_option() else {
            return Vec::new();
        };
        rpc.list_environment_agents(ListEnvironmentAgentsRequest {
            org_id: org_id.clone(),
            environment_id: environment_id.clone(),
            expected_scope: Some(scope).into(),
            ..Default::default()
        })
        .await
        .ok()
        .map(|r| r.into_owned().sessions)
        .unwrap_or_default()
    };

    let desktop_fut = async {
        desktop_client(&state, cookie.clone())
            .get_desktop(GetDesktopRequest {
                org_id: org_id.clone(),
                environment_id: environment_id.clone(),
                ..Default::default()
            })
            .await
            .ok()
            .and_then(|r| r.into_owned().desktop.into_option())
            .map(|d| d.state.to_i32())
    };

    let (terminals, agents, desktop_state) = tokio::join!(term_fut, agent_fut, desktop_fut);
    let sessions = build_sidebar_items(agents, terminals, desktop_state);

    json(
        StatusCode::OK,
        SidebarSessionsResponse {
            account_id: identity.id,
            environment_id,
            active: true,
            sessions,
        },
    )
}

#[cfg(test)]
mod tests {
    use buffa_types::Timestamp;
    use codewire_proto::codewire::v1::{
        EnvironmentSessionProgramStatus, EnvironmentSessionProgramStatusState,
    };

    use super::*;

    const SID_1: &str = "session-00000000-0000-0000-0000-000000000001";
    const SID_2: &str = "session-00000000-0000-0000-0000-000000000002";
    const SID_3: &str = "session-00000000-0000-0000-0000-000000000003";

    #[test]
    fn suspended_and_hibernated_sandboxes_are_never_probed() {
        let mut running = Environment {
            state: EnvironmentState::Running.into(),
            ..Default::default()
        };
        assert!(is_active_running_sandbox(&running));

        running.suspended_at = Some(Timestamp::from_unix(1_700_000_000, 0)).into();
        assert!(!is_active_running_sandbox(&running));

        let hibernated = Environment {
            state: EnvironmentState::Running.into(),
            hibernated_at: Some(Timestamp::from_unix(1_700_000_000, 0)).into(),
            ..Default::default()
        };
        assert!(!is_active_running_sandbox(&hibernated));

        let stopped = Environment {
            state: EnvironmentState::Stopped.into(),
            ..Default::default()
        };
        assert!(!is_active_running_sandbox(&stopped));
    }

    #[test]
    fn sidebar_items_merge_agents_osc7501_terminals_and_desktop_without_duplication() {
        let agent = EnvironmentSession {
            session_id: SID_1.into(),
            state: EnvironmentSessionState::Running.into(),
            pty: true,
            name: "Claude · Refactor sidebar".into(),
            launch_generation: 2,
            program_status: Some(EnvironmentSessionProgramStatus {
                state: EnvironmentSessionProgramStatusState::Working.into(),
                app: "claude".into(),
                title: "Refactor sidebar".into(),
                message: "Editing dashboard.css".into(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };
        let duplicate_driver_pty = EnvironmentSession {
            session_id: SID_1.into(),
            state: EnvironmentSessionState::Running.into(),
            pty: true,
            name: "driver".into(),
            ..Default::default()
        };
        let desktop_pty = EnvironmentSession {
            session_id: SID_2.into(),
            state: EnvironmentSessionState::Running.into(),
            pty: true,
            name: DESKTOP_SESSION_NAME.into(),
            ..Default::default()
        };
        let blocked_pty = EnvironmentSession {
            session_id: SID_3.into(),
            state: EnvironmentSessionState::Running.into(),
            pty: true,
            name: "shell".into(),
            program_status: Some(EnvironmentSessionProgramStatus {
                state: EnvironmentSessionProgramStatusState::Blocked.into(),
                app: "codex".into(),
                kind: "permission".into(),
                title: "Run migration".into(),
                message: "Approve?".into(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };

        let items = build_sidebar_items(
            vec![agent],
            vec![duplicate_driver_pty, desktop_pty, blocked_pty],
            Some(EnvironmentDesktopState::Running as i32),
        );
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].kind, "agent");
        assert_eq!(items[0].app, "claude");
        assert_eq!(items[0].title, "Refactor sidebar");
        assert_eq!(items[0].state, "working");
        assert_eq!(items[0].activity, "Editing dashboard.css");

        assert_eq!(items[1].kind, "terminal");
        assert_eq!(items[1].app, "codex");
        assert_eq!(items[1].title, "Run migration");
        assert_eq!(items[1].state, "blocked");
        assert_eq!(items[1].activity, "");
        assert_eq!(items[1].kind_detail, "permission");

        assert_eq!(items[2].kind, "desktop");
        assert_eq!(items[2].state, "connected");
    }
}
