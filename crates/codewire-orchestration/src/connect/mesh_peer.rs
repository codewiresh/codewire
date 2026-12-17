//! Connect-RPC adapter for `codewire.v1.MeshPeerService` (#7478).
//!
//! When `codewire-orchestration` runs with multiple replicas (`POD_IP` set and
//! an active leader published in `orchestration_leader`), `LocalMeshPeerHub`
//! state (ephemeral local VM and trusted host heartbeats, long-polls, and
//! in-flight tasks) is owned in memory on the leader Pod so message bodies and
//! command outputs never touch PostgreSQL. Standby Pods authenticate every
//! caller locally first and then transparently forward `local_mesh_peers`-aware
//! unary RPCs once to the leader Pod's Connect listener (`:8084`).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE};
use buffa::Message;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::connect::{AuthenticatedCaller, auth_caller, auth_user};
use connectrpc::{ConnectError, ErrorCode, RequestContext, ServiceRequest, ServiceResult};
use sqlx::PgPool;

use crate::api::{ApiState, mesh_peer};
use crate::connect::workspace_rpc_error;

/// Hop-guard header preventing any forwarded `MeshPeerService` call from ever
/// being forwarded a second time during a split-second leader rollover.
pub const LEADER_FORWARDED_HEADER: &str = "x-codewire-mesh-peer-leader-forwarded";

const DEFAULT_PUBLIC_PORT: u16 = 8084;
const SHORT_FORWARD_TIMEOUT: Duration = Duration::from_secs(20);
const MESSAGE_FORWARD_TIMEOUT: Duration = Duration::from_secs(35);
const POLL_FORWARD_TIMEOUT: Duration = Duration::from_secs(35);
const EXEC_FORWARD_TIMEOUT: Duration = Duration::from_secs(315);

#[derive(Clone, Copy, Debug)]
enum PortSource {
    FixedPublic(u16),
    LeaderRowPort,
}

#[derive(Clone, Debug)]
pub struct MeshPeerLeaderForwarder {
    pool: PgPool,
    self_ip: IpAddr,
    self_port: u16,
    port_source: PortSource,
    allow_loopback: bool,
    http: reqwest::Client,
}

impl MeshPeerLeaderForwarder {
    /// Construct from process environment (`POD_IP` and `ORCHESTRATION_PORT` /
    /// `PORT`, defaulting to `8084`). Returns `None` outside a cluster so
    /// single-replica and local runs remain completely unchanged.
    pub fn from_env(pool: PgPool) -> Option<Self> {
        let pod_ip_raw = std::env::var("POD_IP").ok()?;
        let self_ip: IpAddr = pod_ip_raw.trim().parse().ok()?;
        if self_ip.is_unspecified() || self_ip.is_loopback() {
            return None;
        }
        let public_port = std::env::var("ORCHESTRATION_PORT")
            .ok()
            .or_else(|| std::env::var("PORT").ok())
            .and_then(|raw| raw.trim().parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(DEFAULT_PUBLIC_PORT);
        let http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok()?;
        Some(Self {
            pool,
            self_ip,
            self_port: public_port,
            port_source: PortSource::FixedPublic(public_port),
            allow_loopback: false,
            http,
        })
    }

    /// Construct a forwarder for multi-replica integration tests running two
    /// loopback listeners against one shared PostgreSQL database, where
    /// `orchestration_leader.internal_port` stores the leader's bound test port.
    pub fn for_testing(pool: PgPool, self_addr: SocketAddr) -> Option<Self> {
        if self_addr.port() == 0 {
            return None;
        }
        let http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok()?;
        Some(Self {
            pool,
            self_ip: self_addr.ip(),
            self_port: self_addr.port(),
            port_source: PortSource::LeaderRowPort,
            allow_loopback: true,
            http,
        })
    }

    async fn resolve_remote_leader(&self, ctx: &RequestContext) -> Option<SocketAddr> {
        if ctx.headers().contains_key(LEADER_FORWARDED_HEADER) {
            return None;
        }
        #[derive(sqlx::FromRow)]
        struct OrchestrationLeaderRow {
            pod_ip: String,
            internal_port: i32,
        }
        let row: Option<OrchestrationLeaderRow> = sqlx::query_as(
            "SELECT pod_ip, internal_port FROM orchestration_leader WHERE singleton = TRUE",
        )
        .fetch_optional(&self.pool)
        .await
        .ok()
        .flatten();
        let row = row?;
        let leader_ip: IpAddr = row.pod_ip.trim().parse().ok()?;
        if leader_ip.is_unspecified() || (!self.allow_loopback && leader_ip.is_loopback()) {
            return None;
        }
        let leader_port = match self.port_source {
            PortSource::FixedPublic(port) => port,
            PortSource::LeaderRowPort => {
                u16::try_from(row.internal_port).ok().filter(|&p| p > 0)?
            }
        };
        if leader_ip == self.self_ip && leader_port == self.self_port {
            return None;
        }
        Some(SocketAddr::new(leader_ip, leader_port))
    }

    async fn try_forward<Req, Resp>(
        &self,
        ctx: &RequestContext,
        method: &'static str,
        req: &Req,
        timeout: Duration,
    ) -> Option<ServiceResult<Resp>>
    where
        Req: Message,
        Resp: Message + Default,
    {
        let leader_addr = self.resolve_remote_leader(ctx).await?;
        let url = format!("http://{leader_addr}/codewire.v1.MeshPeerService/{method}");
        let mut builder = self
            .http
            .post(url)
            .timeout(timeout)
            .header(CONTENT_TYPE, "application/proto")
            .header("connect-protocol-version", "1")
            .header(LEADER_FORWARDED_HEADER, "1");
        if let Some(auth) = ctx.headers().get(AUTHORIZATION) {
            builder = builder.header(AUTHORIZATION, auth.as_bytes());
        }
        if let Some(cookie) = ctx.headers().get(COOKIE) {
            builder = builder.header(COOKIE, cookie.as_bytes());
        }
        let resp = match builder.body(req.encode_to_vec()).send().await {
            Ok(resp) => resp,
            Err(err) if err.is_connect() => return None,
            Err(err) if err.is_timeout() => {
                return Some(Err(ConnectError::new(
                    ErrorCode::DeadlineExceeded,
                    "forwarded Mesh peer request timed out",
                )));
            }
            Err(_) => {
                return Some(Err(ConnectError::new(
                    ErrorCode::Unavailable,
                    "forwarded Mesh peer leader connection closed",
                )));
            }
        };
        let status = resp.status();
        let Ok(bytes) = resp.bytes().await else {
            return Some(Err(ConnectError::new(
                ErrorCode::Unavailable,
                "forwarded Mesh peer response truncated",
            )));
        };
        if !status.is_success() {
            return Some(Err(decode_forwarded_connect_error(status, &bytes)));
        }
        match Resp::decode_from_slice(&bytes) {
            Ok(decoded) => Some(connectrpc::Response::ok(decoded)),
            Err(_) => Some(Err(ConnectError::internal(
                "invalid forwarded Mesh peer response",
            ))),
        }
    }
}

fn decode_forwarded_connect_error(status: StatusCode, body: &[u8]) -> ConnectError {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
        let code = val
            .get("code")
            .and_then(serde_json::Value::as_str)
            .and_then(parse_connect_error_code)
            .unwrap_or_else(|| status_to_connect_code(status));
        let message = val
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("forwarded Mesh peer request failed");
        return ConnectError::new(code, message.to_owned());
    }
    ConnectError::new(
        status_to_connect_code(status),
        format!("forwarded Mesh peer request failed ({status})"),
    )
}

fn parse_connect_error_code(code: &str) -> Option<ErrorCode> {
    Some(match code {
        "canceled" => ErrorCode::Canceled,
        "unknown" => ErrorCode::Unknown,
        "invalid_argument" => ErrorCode::InvalidArgument,
        "deadline_exceeded" => ErrorCode::DeadlineExceeded,
        "not_found" => ErrorCode::NotFound,
        "already_exists" => ErrorCode::AlreadyExists,
        "permission_denied" => ErrorCode::PermissionDenied,
        "resource_exhausted" => ErrorCode::ResourceExhausted,
        "failed_precondition" => ErrorCode::FailedPrecondition,
        "aborted" => ErrorCode::Aborted,
        "out_of_range" => ErrorCode::OutOfRange,
        "unimplemented" => ErrorCode::Unimplemented,
        "internal" => ErrorCode::Internal,
        "unavailable" => ErrorCode::Unavailable,
        "data_loss" => ErrorCode::DataLoss,
        "unauthenticated" => ErrorCode::Unauthenticated,
        _ => return None,
    })
}

fn status_to_connect_code(status: StatusCode) -> ErrorCode {
    match status {
        StatusCode::BAD_REQUEST => ErrorCode::InvalidArgument,
        StatusCode::UNAUTHORIZED => ErrorCode::Unauthenticated,
        StatusCode::FORBIDDEN => ErrorCode::PermissionDenied,
        StatusCode::NOT_FOUND => ErrorCode::NotFound,
        StatusCode::CONFLICT => ErrorCode::AlreadyExists,
        StatusCode::TOO_MANY_REQUESTS => ErrorCode::ResourceExhausted,
        StatusCode::GATEWAY_TIMEOUT | StatusCode::REQUEST_TIMEOUT => ErrorCode::DeadlineExceeded,
        StatusCode::SERVICE_UNAVAILABLE | StatusCode::BAD_GATEWAY => ErrorCode::Unavailable,
        _ => ErrorCode::Internal,
    }
}

#[derive(Clone)]
struct MeshPeerServiceImpl {
    state: ApiState,
    leader_forwarder: Option<MeshPeerLeaderForwarder>,
}

impl MeshPeerServiceImpl {
    /// True when `target_peer` resolves to a live BYOM host-placed environment
    /// whose host's `AttachHost` tunnel session is registered on this replica.
    /// Skipping leader forwarding keeps the RPC on the replica that can open
    /// `HostTunnels` to the target VM instead of forwarding away to a leader
    /// without that host's session.
    async fn target_host_attached_locally(
        &self,
        caller: &AuthenticatedCaller<'_>,
        org_hint: &str,
        target_peer: &str,
    ) -> bool {
        let target = target_peer.trim();
        if target.is_empty() {
            return false;
        }
        let org_id = match caller {
            AuthenticatedCaller::Sandbox(sb) => sb.org_id.as_str(),
            AuthenticatedCaller::User(_) => org_hint.trim(),
        };
        if org_id.is_empty() {
            return false;
        }
        let host_id: Option<String> = sqlx::query_scalar(
            r#"SELECT e.host_id
                 FROM environment_mesh_attachments ma
                 JOIN environments e ON e.id = ma.environment_id
                WHERE ma.org_id = $1
                  AND e.org_id = $1
                  AND e.runtime_backend = 'host'
                  AND e.destroyed_at IS NULL
                  AND e.host_id IS NOT NULL
                  AND (e.id = $2 OR ma.node_name = $2)
                LIMIT 1"#,
        )
        .bind(org_id)
        .bind(target)
        .fetch_optional(&self.state.pool)
        .await
        .ok()
        .flatten();
        host_id.is_some_and(|id| self.state.host_tunnels.has_host(&id))
    }

    async fn message_target_host_attached_locally(
        &self,
        caller: &AuthenticatedCaller<'_>,
        message_id: &str,
    ) -> bool {
        let msg_id = message_id.trim();
        if msg_id.is_empty() {
            return false;
        }
        let org_id = match caller {
            AuthenticatedCaller::Sandbox(sb) => Some(sb.org_id.as_str()),
            AuthenticatedCaller::User(_) => None,
        };
        let host_id: Option<String> = sqlx::query_scalar(
            r#"SELECT e.host_id
                 FROM mesh_agent_messages m
                 JOIN environments e ON e.id = m.target_environment_id
                WHERE m.id = $1
                  AND ($2::text IS NULL OR m.org_id = $2)
                  AND e.runtime_backend = 'host'
                  AND e.destroyed_at IS NULL
                  AND e.host_id IS NOT NULL
                LIMIT 1"#,
        )
        .bind(msg_id)
        .bind(org_id)
        .fetch_optional(&self.state.pool)
        .await
        .ok()
        .flatten();
        host_id.is_some_and(|id| self.state.host_tunnels.has_host(&id))
    }
}

pub fn router(state: ApiState) -> connectrpc::Router {
    let forwarder = MeshPeerLeaderForwarder::from_env(state.pool.clone());
    router_with_leader_forwarder(state, forwarder)
}

pub fn router_with_leader_forwarder(
    state: ApiState,
    leader_forwarder: Option<MeshPeerLeaderForwarder>,
) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(MeshPeerServiceImpl {
        state,
        leader_forwarder,
    }))
}

#[allow(refining_impl_trait)]
impl proto::MeshPeerService for MeshPeerServiceImpl {
    async fn list_mesh_peers(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ListMeshPeersRequest>,
    ) -> ServiceResult<proto::ListMeshPeersResponse> {
        let caller = auth_caller(&ctx)?;
        let req = request.to_owned_message();
        if let Some(forwarder) = &self.leader_forwarder
            && let Some(forwarded) = forwarder
                .try_forward(&ctx, "ListMeshPeers", &req, SHORT_FORWARD_TIMEOUT)
                .await
        {
            return forwarded;
        }
        let resp = mesh_peer::list_mesh_peers(&self.state, caller, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }

    async fn send_mesh_message(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::SendMeshMessageRequest>,
    ) -> ServiceResult<proto::SendMeshMessageResponse> {
        let caller = auth_caller(&ctx)?;
        let req = request.to_owned_message();
        let handle_locally = req.from_local_peer_id.trim().is_empty()
            && self
                .target_host_attached_locally(&caller, &req.org_id, &req.target_peer)
                .await;
        if !handle_locally
            && let Some(forwarder) = &self.leader_forwarder
            && let Some(forwarded) = forwarder
                .try_forward(&ctx, "SendMeshMessage", &req, MESSAGE_FORWARD_TIMEOUT)
                .await
        {
            return forwarded;
        }
        let resp = mesh_peer::send_mesh_message(&self.state, caller, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }

    async fn get_mesh_message(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::GetMeshMessageRequest>,
    ) -> ServiceResult<proto::GetMeshMessageResponse> {
        let caller = auth_caller(&ctx)?;
        let req = request.to_owned_message();
        let handle_locally = req.from_local_peer_id.trim().is_empty()
            && self
                .message_target_host_attached_locally(&caller, &req.message_id)
                .await;
        if !handle_locally
            && let Some(forwarder) = &self.leader_forwarder
            && let Some(forwarded) = forwarder
                .try_forward(&ctx, "GetMeshMessage", &req, SHORT_FORWARD_TIMEOUT)
                .await
        {
            return forwarded;
        }
        let resp = mesh_peer::get_mesh_message(&self.state, caller, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }

    async fn list_self_sessions(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ListSelfSessionsRequest>,
    ) -> ServiceResult<proto::ListSelfSessionsResponse> {
        let caller = auth_caller(&ctx)?;
        let req = request.to_owned_message();
        let resp = mesh_peer::list_self_sessions(&self.state, caller, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }

    async fn read_self_inbox(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ReadSelfInboxRequest>,
    ) -> ServiceResult<proto::ReadSelfInboxResponse> {
        let caller = auth_caller(&ctx)?;
        let req = request.to_owned_message();
        if !req.from_local_peer_id.trim().is_empty()
            && let Some(forwarder) = &self.leader_forwarder
            && let Some(forwarded) = forwarder
                .try_forward(&ctx, "ReadSelfInbox", &req, SHORT_FORWARD_TIMEOUT)
                .await
        {
            return forwarded;
        }
        let resp = mesh_peer::read_self_inbox(&self.state, caller, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }

    async fn wait_mesh_events(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::WaitMeshEventsRequest>,
    ) -> ServiceResult<proto::WaitMeshEventsResponse> {
        let caller = auth_caller(&ctx)?;
        let req = request.to_owned_message();
        if let Some(forwarder) = &self.leader_forwarder
            && let Some(forwarded) = forwarder
                .try_forward(&ctx, "WaitMeshEvents", &req, POLL_FORWARD_TIMEOUT)
                .await
        {
            return forwarded;
        }
        let resp = mesh_peer::wait_mesh_events(&self.state, caller, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }

    async fn ack_self_inbox(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::AckSelfInboxRequest>,
    ) -> ServiceResult<proto::AckSelfInboxResponse> {
        let caller = auth_caller(&ctx)?;
        let req = request.to_owned_message();
        if !req.from_local_peer_id.trim().is_empty()
            && let Some(forwarder) = &self.leader_forwarder
            && let Some(forwarded) = forwarder
                .try_forward(&ctx, "AckSelfInbox", &req, SHORT_FORWARD_TIMEOUT)
                .await
        {
            return forwarded;
        }
        let resp = mesh_peer::ack_self_inbox(&self.state, caller, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }

    async fn exec_mesh_peer_command(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ExecMeshPeerCommandRequest>,
    ) -> ServiceResult<proto::ExecMeshPeerCommandResponse> {
        let caller = auth_caller(&ctx)?;
        let req = request.to_owned_message();
        let handle_locally = req.from_local_peer_id.trim().is_empty()
            && self
                .target_host_attached_locally(&caller, &req.org_id, &req.target_peer)
                .await;
        if !handle_locally
            && let Some(forwarder) = &self.leader_forwarder
            && let Some(forwarded) = forwarder
                .try_forward(&ctx, "ExecMeshPeerCommand", &req, EXEC_FORWARD_TIMEOUT)
                .await
        {
            return forwarded;
        }
        let resp = mesh_peer::exec_mesh_peer_command(&self.state, caller, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }

    async fn launch_mesh_peer_session(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::LaunchMeshPeerSessionRequest>,
    ) -> ServiceResult<proto::LaunchMeshPeerSessionResponse> {
        let caller = auth_caller(&ctx)?;
        let req = request.to_owned_message();
        let handle_locally = req.from_local_peer_id.trim().is_empty()
            && self
                .target_host_attached_locally(&caller, &req.org_id, &req.target_peer)
                .await;
        if !handle_locally
            && let Some(forwarder) = &self.leader_forwarder
            && let Some(forwarded) = forwarder
                .try_forward(&ctx, "LaunchMeshPeerSession", &req, MESSAGE_FORWARD_TIMEOUT)
                .await
        {
            return forwarded;
        }
        let resp = mesh_peer::launch_mesh_peer_session(&self.state, caller, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }

    async fn get_mesh_network_policy(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::GetMeshNetworkPolicyRequest>,
    ) -> ServiceResult<proto::GetMeshNetworkPolicyResponse> {
        let user = auth_user(&ctx)?;
        let req = request.to_owned_message();
        let resp = mesh_peer::get_mesh_network_policy(&self.state, user, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }

    async fn update_mesh_network_policy(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::UpdateMeshNetworkPolicyRequest>,
    ) -> ServiceResult<proto::UpdateMeshNetworkPolicyResponse> {
        let user = auth_user(&ctx)?;
        let req = request.to_owned_message();
        let resp = mesh_peer::update_mesh_network_policy(&self.state, user, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }

    async fn list_mesh_network_summaries(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ListMeshNetworkSummariesRequest>,
    ) -> ServiceResult<proto::ListMeshNetworkSummariesResponse> {
        let user = auth_user(&ctx)?;
        let req = request.to_owned_message();
        if let Some(forwarder) = &self.leader_forwarder
            && let Some(forwarded) = forwarder
                .try_forward(
                    &ctx,
                    "ListMeshNetworkSummaries",
                    &req,
                    SHORT_FORWARD_TIMEOUT,
                )
                .await
        {
            return forwarded;
        }
        let resp = mesh_peer::list_mesh_network_summaries(&self.state, user, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }

    async fn heartbeat_local_mesh_peer(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::HeartbeatLocalMeshPeerRequest>,
    ) -> ServiceResult<proto::HeartbeatLocalMeshPeerResponse> {
        let user = auth_user(&ctx)?;
        let req = request.to_owned_message();
        if let Some(forwarder) = &self.leader_forwarder
            && let Some(forwarded) = forwarder
                .try_forward(&ctx, "HeartbeatLocalMeshPeer", &req, SHORT_FORWARD_TIMEOUT)
                .await
        {
            return forwarded;
        }
        let resp = mesh_peer::heartbeat_local_mesh_peer(&self.state, user, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }

    async fn poll_local_mesh_peer_task(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::PollLocalMeshPeerTaskRequest>,
    ) -> ServiceResult<proto::PollLocalMeshPeerTaskResponse> {
        let user = auth_user(&ctx)?;
        let req = request.to_owned_message();
        if let Some(forwarder) = &self.leader_forwarder
            && let Some(forwarded) = forwarder
                .try_forward(&ctx, "PollLocalMeshPeerTask", &req, POLL_FORWARD_TIMEOUT)
                .await
        {
            return forwarded;
        }
        let resp = mesh_peer::poll_local_mesh_peer_task(&self.state, user, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }

    async fn complete_local_mesh_peer_task(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::CompleteLocalMeshPeerTaskRequest>,
    ) -> ServiceResult<proto::CompleteLocalMeshPeerTaskResponse> {
        let user = auth_user(&ctx)?;
        let req = request.to_owned_message();
        if let Some(forwarder) = &self.leader_forwarder
            && let Some(forwarded) = forwarder
                .try_forward(
                    &ctx,
                    "CompleteLocalMeshPeerTask",
                    &req,
                    SHORT_FORWARD_TIMEOUT,
                )
                .await
        {
            return forwarded;
        }
        let resp = mesh_peer::complete_local_mesh_peer_task(&self.state, user, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }
}
