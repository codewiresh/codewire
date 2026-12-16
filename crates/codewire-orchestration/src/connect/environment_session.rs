//! Platform authorization and daemon-discovery backend for the shared public
//! durable-session bridge.
//!
//! The public wire behavior lives in `codewire-daemon-bridge`. This module
//! retains platform identity, organization authorization, Kubernetes target
//! resolution, and environment-scoped daemon credential issuance.

use std::borrow::Cow;
use std::time::Instant;

use async_trait::async_trait;
use codewire_daemon_bridge::session::{
    EnvironmentSessionAttachment as BridgeAttachment, EnvironmentSessionBackend, FieldViolation,
};
use codewire_daemon_proto::daemon::v1;
use codewire_server_core::connect::{auth_caller, auth_user, is_synthetic, wire_error};
use codewire_server_core::{AppError, ValidationIssue};
use connectrpc::RequestContext;

use crate::api::ApiState;
use crate::api::environment_daemon::{
    EnvironmentDaemonSessionAttachment, attach_environment_daemon_session_core,
    get_environment_daemon_session_core, launch_environment_daemon_session_core,
    list_environment_daemon_sessions_core, read_environment_daemon_session_output_core,
    restart_environment_daemon_session_core, send_environment_daemon_session_input_core,
    stop_environment_daemon_session_core,
};
use crate::connect::sandbox_self::resolve_self_read_caller;
use crate::connect::{
    rendered_workspace_error, rendered_workspace_error_with_reason, workspace_rpc_error,
};

/// Registers the public durable-session service. This has no REST sibling:
/// sessions use one generated RPC contract. The direct h2c leg speaks Connect;
/// the secure first-party public edge speaks native gRPC so request streaming
/// remains full duplex through Cloudflare and ingress-nginx.
pub fn router(state: ApiState) -> connectrpc::Router {
    codewire_daemon_bridge::session::router(PlatformSessionBackend { state })
}

#[derive(Clone)]
struct PlatformSessionBackend {
    state: ApiState,
}

impl PlatformSessionBackend {
    #[tracing::instrument(
        level = "debug",
        name = "launch_session_rpc",
        skip_all,
        fields(
            otel.status_code = tracing::field::Empty,
            rpc.connect.error_code = tracing::field::Empty,
            codewire.error.reason = tracing::field::Empty,
            codewire.synthetic = tracing::field::Empty,
        )
    )]
    async fn launch_session_rpc(
        &self,
        ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
        request: v1::LaunchSessionRequest,
    ) -> Result<v1::SessionRecord, connectrpc::ConnectError> {
        let synthetic = is_synthetic(ctx);
        tracing::Span::current().record("codewire.synthetic", synthetic);
        let started = Instant::now();
        let (user, org_id, environment_id) = resolve_self_read_caller(ctx, org_id, environment_id)
            .map_err(|error| workspace_rpc_error(&error, ctx))?;
        match launch_environment_daemon_session_core(
            &self.state,
            &user,
            &org_id,
            &environment_id,
            request,
        )
        .await
        {
            Ok(record) => {
                crate::api::live::notify_session_changed(
                    &self.state.pool,
                    &org_id,
                    &environment_id,
                )
                .await;
                crate::terminal_session_metrics::record_launch_success(
                    started.elapsed(),
                    synthetic,
                );
                Ok(record)
            }
            Err(error) => {
                let (rendered, reason) =
                    rendered_workspace_error_with_reason(&error, request_id(ctx));
                crate::terminal_session_metrics::record_launch_failure(
                    started.elapsed(),
                    rendered.code,
                    reason,
                    synthetic,
                );
                Err(wire_error(&rendered))
            }
        }
    }

    #[tracing::instrument(
        level = "debug",
        name = "list_sessions_rpc",
        skip_all,
        fields(
            otel.status_code = tracing::field::Empty,
            rpc.connect.error_code = tracing::field::Empty,
            codewire.error.reason = tracing::field::Empty,
            codewire.synthetic = tracing::field::Empty,
        )
    )]
    async fn list_sessions_rpc(
        &self,
        ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
    ) -> Result<Vec<v1::SessionRecord>, connectrpc::ConnectError> {
        let synthetic = is_synthetic(ctx);
        tracing::Span::current().record("codewire.synthetic", synthetic);
        let started = Instant::now();
        let (user, org_id, environment_id) = resolve_self_read_caller(ctx, org_id, environment_id)
            .map_err(|error| workspace_rpc_error(&error, ctx))?;
        match list_environment_daemon_sessions_core(&self.state, &user, &org_id, &environment_id)
            .await
        {
            Ok(records) => {
                crate::terminal_session_metrics::record_list_success(started.elapsed(), synthetic);
                Ok(records)
            }
            Err(error) => {
                let (rendered, reason) =
                    rendered_workspace_error_with_reason(&error, request_id(ctx));
                crate::terminal_session_metrics::record_list_failure(
                    started.elapsed(),
                    rendered.code,
                    reason,
                    synthetic,
                );
                Err(wire_error(&rendered))
            }
        }
    }
}

const AGENT_STREAM_EVENT_PREFIX: &str = "\x1eCW_AGENT_V1 ";
const LEGACY_AGENT_MESSAGE_PREFIX: &str = "cw agent driver: message ";
const MAX_AGENT_LINE_BYTES: usize = 64 * 1024;
const MAX_AGENT_EVENT_JSON_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObservedAgentTurnState {
    Working,
    Idle,
}

#[derive(Default)]
struct BoundedLineBuffer {
    buffer: Vec<u8>,
    dropping_oversized_line: bool,
}

impl BoundedLineBuffer {
    fn push<F>(&mut self, bytes: &[u8], mut on_line: F)
    where
        F: FnMut(&[u8]),
    {
        for &byte in bytes {
            if byte == b'\n' {
                if !self.dropping_oversized_line {
                    on_line(&self.buffer);
                }
                self.buffer.clear();
                self.dropping_oversized_line = false;
                continue;
            }
            if self.dropping_oversized_line {
                continue;
            }
            if self.buffer.len() >= MAX_AGENT_LINE_BYTES {
                self.buffer.clear();
                self.dropping_oversized_line = true;
                continue;
            }
            self.buffer.push(byte);
        }
    }
}

/// Watches managed agent session stdout/stderr chunks for turn start/end
/// transitions so `LiveService` emits `SessionChanged` without polling.
#[derive(Default)]
struct AgentTurnObserver {
    stdout: BoundedLineBuffer,
    stderr: BoundedLineBuffer,
    seen_v1_events: bool,
    state: Option<ObservedAgentTurnState>,
}

impl AgentTurnObserver {
    fn observe(&mut self, stream: i32, bytes: &[u8]) -> bool {
        let mut changed = false;
        let state = &mut self.state;
        let seen_v1 = &mut self.seen_v1_events;
        if stream == v1::SessionOutputStream::Stdout as i32 {
            self.stdout.push(bytes, |line| {
                if let Some(transition) = parse_v1_agent_turn_line(line) {
                    *seen_v1 = true;
                    if let Some(next) = transition
                        && *state != Some(next)
                    {
                        *state = Some(next);
                        changed = true;
                    }
                }
            });
        } else if stream == v1::SessionOutputStream::Stderr as i32 {
            if *seen_v1 {
                self.stderr.push(bytes, |_| {});
                return false;
            }
            self.stderr.push(bytes, |line| {
                if let Some(next) = parse_legacy_agent_turn_line(line)
                    && *state != Some(next)
                {
                    *state = Some(next);
                    changed = true;
                }
            });
        }
        changed
    }
}

/// Returns `Some(Some(state))` for a v1 turn lifecycle transition, `Some(None)`
/// for other valid v1 events (marking v1 active without notifying), or `None`
/// for non-v1 output.
fn parse_v1_agent_turn_line(raw: &[u8]) -> Option<Option<ObservedAgentTurnState>> {
    let line = std::str::from_utf8(raw).ok()?.trim_end_matches('\r');
    let payload = line.strip_prefix(AGENT_STREAM_EVENT_PREFIX)?;
    if payload.len() > MAX_AGENT_EVENT_JSON_BYTES {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(payload).ok()?;
    if parsed.get("v").and_then(serde_json::Value::as_u64) != Some(1) {
        return None;
    }
    match parsed.get("t").and_then(serde_json::Value::as_str)? {
        "turn_start" => Some(Some(ObservedAgentTurnState::Working)),
        "turn_end" => Some(Some(ObservedAgentTurnState::Idle)),
        "delta" | "tool_start" | "tool_end" | "inbox" => Some(None),
        _ => None,
    }
}

fn parse_legacy_agent_turn_line(raw: &[u8]) -> Option<ObservedAgentTurnState> {
    let line = std::str::from_utf8(raw).ok()?.trim_end_matches('\r');
    let rest = line.strip_prefix(LEGACY_AGENT_MESSAGE_PREFIX)?;
    let (message_id, tail) = rest.split_once(' ')?;
    if uuid::Uuid::parse_str(message_id).is_err() {
        return None;
    }
    if tail == "running" || tail.starts_with("running:") {
        Some(ObservedAgentTurnState::Working)
    } else if matches!(
        tail,
        "completed" | "error" | "failed" | "interrupted" | "unknown"
    ) {
        Some(ObservedAgentTurnState::Idle)
    } else {
        None
    }
}

struct PlatformSessionAttachment {
    inner: EnvironmentDaemonSessionAttachment,
    request_id: Option<String>,
    pool: sqlx::PgPool,
    org_id: String,
    environment_id: String,
    status_observer: crate::api::live::SessionStatusObserver,
    agent_turns: AgentTurnObserver,
    /// The terminal session in the audit log, closed when the attachment
    /// ends.
    _audit: super::audit::AccessGuard,
}

#[async_trait]
impl EnvironmentSessionBackend for PlatformSessionBackend {
    type Attachment = PlatformSessionAttachment;

    fn server_restart(
        &self,
        restart: codewire_daemon_bridge::drain::Restart,
    ) -> Option<codewire_daemon_bridge::drain::RestartSignal> {
        Some(self.state.drain.signal(restart))
    }

    fn authorize(&self, ctx: &RequestContext) -> Result<(), connectrpc::ConnectError> {
        auth_caller(ctx).map(|_| ())
    }

    async fn admit_stream(
        &self,
        ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
    ) -> Result<Option<codewire_daemon_bridge::drain::EndSignal>, connectrpc::ConnectError> {
        crate::connect::fenced_stream(&self.state, ctx, "attach", org_id, environment_id)
            .await
            .map(Some)
    }

    fn validation_error(
        &self,
        violations: Vec<FieldViolation>,
        request_id: Option<&str>,
    ) -> connectrpc::ConnectError {
        render_session_error(
            &AppError::Validation {
                errors: violations
                    .into_iter()
                    .map(|violation| ValidationIssue {
                        path: violation.path,
                        message: Cow::Borrowed(violation.message),
                    })
                    .collect(),
            },
            request_id,
        )
    }

    fn invalid_daemon_frame(&self, request_id: Option<&str>) -> connectrpc::ConnectError {
        render_session_error(
            &AppError::InternalMsg("environment daemon emitted an invalid session frame".into()),
            request_id,
        )
    }

    async fn launch(
        &self,
        ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
        request: v1::LaunchSessionRequest,
    ) -> Result<v1::SessionRecord, connectrpc::ConnectError> {
        self.launch_session_rpc(ctx, org_id, environment_id, request)
            .await
    }

    async fn list(
        &self,
        ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
    ) -> Result<Vec<v1::SessionRecord>, connectrpc::ConnectError> {
        self.list_sessions_rpc(ctx, org_id, environment_id).await
    }

    async fn get(
        &self,
        ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
        session_id: &str,
    ) -> Result<v1::SessionRecord, connectrpc::ConnectError> {
        let (user, org_id, environment_id) = resolve_self_read_caller(ctx, org_id, environment_id)
            .map_err(|error| workspace_rpc_error(&error, ctx))?;
        get_environment_daemon_session_core(
            &self.state,
            &user,
            &org_id,
            &environment_id,
            session_id,
        )
        .await
        .map_err(|error| workspace_rpc_error(&error, ctx))
    }

    async fn stop(
        &self,
        ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
        session_id: &str,
    ) -> Result<v1::SessionRecord, connectrpc::ConnectError> {
        let (user, org_id, environment_id) = resolve_self_read_caller(ctx, org_id, environment_id)
            .map_err(|error| workspace_rpc_error(&error, ctx))?;
        let record = stop_environment_daemon_session_core(
            &self.state,
            &user,
            &org_id,
            &environment_id,
            session_id,
        )
        .await
        .map_err(|error| workspace_rpc_error(&error, ctx))?;
        crate::api::live::notify_session_changed(&self.state.pool, &org_id, &environment_id).await;
        Ok(record)
    }

    async fn restart(
        &self,
        ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
        session_id: &str,
        expected_launch_generation: Option<u64>,
    ) -> Result<v1::SessionRecord, connectrpc::ConnectError> {
        let (user, org_id, environment_id) = resolve_self_read_caller(ctx, org_id, environment_id)
            .map_err(|error| workspace_rpc_error(&error, ctx))?;
        let record = restart_environment_daemon_session_core(
            &self.state,
            &user,
            &org_id,
            &environment_id,
            session_id,
            expected_launch_generation,
        )
        .await
        .map_err(|error| workspace_rpc_error(&error, ctx))?;
        crate::api::live::notify_session_changed(&self.state.pool, &org_id, &environment_id).await;
        Ok(record)
    }

    async fn send_input(
        &self,
        ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
        request: v1::SendSessionInputRequest,
    ) -> Result<(), connectrpc::ConnectError> {
        let (user, org_id, environment_id) = resolve_self_read_caller(ctx, org_id, environment_id)
            .map_err(|error| workspace_rpc_error(&error, ctx))?;
        send_environment_daemon_session_input_core(
            &self.state,
            &user,
            &org_id,
            &environment_id,
            request,
        )
        .await
        .map_err(|error| workspace_rpc_error(&error, ctx))
    }

    async fn read_output(
        &self,
        ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
        request: v1::ReadSessionOutputRequest,
    ) -> Result<v1::ReadSessionOutputResponse, connectrpc::ConnectError> {
        let (user, org_id, environment_id) = resolve_self_read_caller(ctx, org_id, environment_id)
            .map_err(|error| workspace_rpc_error(&error, ctx))?;
        read_environment_daemon_session_output_core(
            &self.state,
            &user,
            &org_id,
            &environment_id,
            request,
        )
        .await
        .map_err(|error| workspace_rpc_error(&error, ctx))
    }

    async fn attach(
        &self,
        ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
        start: v1::AttachSessionRequest,
    ) -> Result<Self::Attachment, connectrpc::ConnectError> {
        let user = auth_user(ctx)?.clone();
        let inner = attach_environment_daemon_session_core(
            &self.state,
            &user,
            org_id,
            environment_id,
            start,
        )
        .await
        .map_err(|error| workspace_rpc_error(&error, ctx))?;
        let audit = super::audit::open_access(
            &self.state,
            codewire_server_core::connect::auth_context(ctx).ok(),
            &user,
            ctx.headers(),
            environment_id,
            crate::audit::Surface::Terminal,
        )
        .await;
        Ok(PlatformSessionAttachment {
            inner,
            request_id: request_id(ctx).map(str::to_owned),
            pool: self.state.pool.clone(),
            org_id: org_id.to_owned(),
            environment_id: environment_id.to_owned(),
            status_observer: crate::api::live::SessionStatusObserver::default(),
            agent_turns: AgentTurnObserver::default(),
            _audit: audit,
        })
    }
}

#[async_trait]
impl BridgeAttachment for PlatformSessionAttachment {
    async fn send_input(
        &self,
        message: v1::SessionAttachMessage,
    ) -> Result<(), connectrpc::ConnectError> {
        self.inner
            .send_input(message)
            .await
            .map_err(|error| render_session_error(&error, self.request_id.as_deref()))
    }

    async fn next_output(
        &mut self,
    ) -> Result<Option<v1::SessionAttachMessage>, connectrpc::ConnectError> {
        let next = self
            .inner
            .next_output()
            .await
            .map_err(|error| render_session_error(&error, self.request_id.as_deref()))?;
        match &next {
            Some(v1::SessionAttachMessage {
                payload: Some(v1::session_attach_message::Payload::Status(status)),
            }) => {
                if self.status_observer.observe(status) {
                    crate::api::live::notify_session_changed(
                        &self.pool,
                        &self.org_id,
                        &self.environment_id,
                    )
                    .await;
                }
            }
            Some(v1::SessionAttachMessage {
                payload: Some(v1::session_attach_message::Payload::Output(chunk)),
            }) => {
                let turn_changed = self.agent_turns.observe(chunk.stream, &chunk.data);
                // Suppress notifications during initial history replay before the
                // daemon delivers its first Status frame.
                if turn_changed && self.status_observer.has_observed() {
                    crate::api::live::notify_session_changed(
                        &self.pool,
                        &self.org_id,
                        &self.environment_id,
                    )
                    .await;
                }
            }
            _ => {}
        }
        Ok(next)
    }

    async fn session(
        &mut self,
        session_id: &str,
    ) -> Result<v1::SessionRecord, connectrpc::ConnectError> {
        self.inner
            .session(session_id)
            .await
            .map_err(|error| render_session_error(&error, self.request_id.as_deref()))
    }
}

fn request_id(ctx: &RequestContext) -> Option<&str> {
    ctx.headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
}

fn render_session_error(error: &AppError, request_id: Option<&str>) -> connectrpc::ConnectError {
    wire_error(&rendered_workspace_error(error, request_id))
}

#[cfg(test)]
mod tests;
