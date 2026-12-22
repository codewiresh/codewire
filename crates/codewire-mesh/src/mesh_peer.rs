//! Standalone offline Local Mesh (`cw mesh up`) implementation of
//! `codewire.v1.MeshPeerService` (#7478).
//!
//! Mounted only when `codewire-mesh` runs with `local_authorization` (no hosted
//! orchestration control plane). Authenticates callers through
//! [`MeshProductService`] against `MeshStore` networks and routes peer
//! discovery, managed agent messaging, inbox replies, and peer commands in
//! memory with zero persisted message bodies or command outputs.

mod events;
pub(crate) mod hub;
#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::{Duration, Instant};

use codewire_proto::codewire::v1::{self as proto, *};
use codewire_server_core::connect::rpc_app_error;
use codewire_server_core::sandbox_api_token::{SandboxCapabilities, SandboxCapability};
use codewire_server_core::{AppError, AppResult};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
use time::OffsetDateTime;
use tokio::sync::Notify;
use uuid::Uuid;

use self::hub::{
    MAX_IN_FLIGHT_PER_PAIR, PeerSnapshot, StandaloneMeshPeerHub, StandaloneMessageRecord,
};
use crate::mesh_authorization::{ForwardedMeshCredential, forwarded_mesh_credential};
use crate::product::RequiredRole;
use crate::server::AppState;

const MAX_MESSAGE_TEXT_BYTES: usize = 64 * 1024;
const MAX_HOP_COUNT: i32 = 16;
const MAX_WAIT_UP_TO_SECONDS: u32 = 10;
const DEFAULT_EXEC_TIMEOUT_SECONDS: u32 = 60;
const MAX_EXEC_TIMEOUT_SECONDS: u32 = 300;
const LOCAL_MESSAGE_TASK_TIMEOUT: Duration = Duration::from_secs(15);
const MANAGED_WATCH_FAST_POLL: Duration = Duration::from_millis(250);
const MANAGED_WATCH_STEADY_POLL: Duration = Duration::from_secs(2);
const MANAGED_WATCH_FAST_TICKS: u32 = 24;
const MANAGED_WATCH_MAX_DURATION: Duration = Duration::from_secs(30 * 60);

pub(crate) fn mount(router: connectrpc::Router, state: AppState) -> connectrpc::Router {
    router.add_service(Arc::new(StandaloneMeshPeerService { state }))
}

struct StandaloneMeshPeerService {
    state: AppState,
}

#[expect(refining_impl_trait, reason = "connectrpc generated trait uses RPITIT")]
impl MeshPeerService for StandaloneMeshPeerService {
    async fn list_mesh_peers(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListMeshPeersRequest>,
    ) -> ServiceResult<ListMeshPeersResponse> {
        list_mesh_peers(self.state.clone(), ctx, request.to_owned_message()).await
    }

    async fn send_mesh_message(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SendMeshMessageRequest>,
    ) -> ServiceResult<SendMeshMessageResponse> {
        send_mesh_message(self.state.clone(), ctx, request.to_owned_message()).await
    }

    async fn get_mesh_message(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetMeshMessageRequest>,
    ) -> ServiceResult<GetMeshMessageResponse> {
        get_mesh_message(self.state.clone(), ctx, request.to_owned_message()).await
    }

    async fn list_self_sessions(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListSelfSessionsRequest>,
    ) -> ServiceResult<ListSelfSessionsResponse> {
        list_self_sessions(self.state.clone(), ctx, request.to_owned_message()).await
    }

    async fn read_self_inbox(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ReadSelfInboxRequest>,
    ) -> ServiceResult<ReadSelfInboxResponse> {
        read_self_inbox(self.state.clone(), ctx, request.to_owned_message()).await
    }

    async fn wait_mesh_events(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, WaitMeshEventsRequest>,
    ) -> ServiceResult<WaitMeshEventsResponse> {
        events::wait_mesh_events(self.state.clone(), ctx, request.to_owned_message()).await
    }

    async fn ack_self_inbox(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, AckSelfInboxRequest>,
    ) -> ServiceResult<AckSelfInboxResponse> {
        events::ack_self_inbox(self.state.clone(), ctx, request.to_owned_message()).await
    }

    async fn exec_mesh_peer_command(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ExecMeshPeerCommandRequest>,
    ) -> ServiceResult<ExecMeshPeerCommandResponse> {
        exec_mesh_peer_command(self.state.clone(), ctx, request.to_owned_message()).await
    }

    async fn launch_mesh_peer_session(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, LaunchMeshPeerSessionRequest>,
    ) -> ServiceResult<LaunchMeshPeerSessionResponse> {
        launch_mesh_peer_session(self.state.clone(), ctx, request.to_owned_message()).await
    }

    async fn get_mesh_network_policy(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetMeshNetworkPolicyRequest>,
    ) -> ServiceResult<GetMeshNetworkPolicyResponse> {
        get_mesh_network_policy(self.state.clone(), ctx, request.to_owned_message()).await
    }

    async fn update_mesh_network_policy(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UpdateMeshNetworkPolicyRequest>,
    ) -> ServiceResult<UpdateMeshNetworkPolicyResponse> {
        update_mesh_network_policy(self.state.clone(), ctx, request.to_owned_message()).await
    }

    async fn list_mesh_network_summaries(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListMeshNetworkSummariesRequest>,
    ) -> ServiceResult<ListMeshNetworkSummariesResponse> {
        list_mesh_network_summaries(self.state.clone(), ctx, request.to_owned_message()).await
    }

    async fn heartbeat_local_mesh_peer(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, HeartbeatLocalMeshPeerRequest>,
    ) -> ServiceResult<HeartbeatLocalMeshPeerResponse> {
        heartbeat_local_mesh_peer(self.state.clone(), ctx, request.to_owned_message()).await
    }

    async fn poll_local_mesh_peer_task(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, PollLocalMeshPeerTaskRequest>,
    ) -> ServiceResult<PollLocalMeshPeerTaskResponse> {
        poll_local_mesh_peer_task(self.state.clone(), ctx, request.to_owned_message()).await
    }

    async fn complete_local_mesh_peer_task(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CompleteLocalMeshPeerTaskRequest>,
    ) -> ServiceResult<CompleteLocalMeshPeerTaskResponse> {
        complete_local_mesh_peer_task(self.state.clone(), ctx, request.to_owned_message()).await
    }
}

fn credential(ctx: &RequestContext) -> AppResult<ForwardedMeshCredential> {
    let presented = forwarded_mesh_credential(ctx.headers()).map_err(|_| AppError::Unauthorized)?;
    Ok(ForwardedMeshCredential::for_method(
        presented,
        ctx.spec().map(|spec| spec.procedure),
    ))
}

fn access_rank(access: &str) -> u8 {
    match access {
        "ports" => 0,
        "managed" => 1,
        "commands" => 2,
        _ => 0,
    }
}

fn effective_access<'a>(network_access: &'a str, target_access: Option<&'a str>) -> &'a str {
    match target_access {
        Some(t) if access_rank(t) < access_rank(network_access) => t,
        _ => network_access,
    }
}

fn to_access_proto(access: &str) -> MeshNetworkAccess {
    match access {
        "ports" => MeshNetworkAccess::Ports,
        "managed" => MeshNetworkAccess::Managed,
        "commands" => MeshNetworkAccess::Commands,
        _ => MeshNetworkAccess::Unspecified,
    }
}

fn required_access_from_proto(value: Option<MeshNetworkAccess>) -> AppResult<String> {
    match value {
        Some(MeshNetworkAccess::Ports) => Ok("ports".to_owned()),
        Some(MeshNetworkAccess::Managed) => Ok("managed".to_owned()),
        Some(MeshNetworkAccess::Commands) => Ok("commands".to_owned()),
        _ => Err(AppError::BadRequest(
            "peer_access must be ports, managed, or commands".into(),
        )),
    }
}

fn optional_access_from_proto(value: Option<MeshNetworkAccess>) -> AppResult<Option<String>> {
    match value {
        Some(MeshNetworkAccess::Unspecified) => Ok(None),
        Some(MeshNetworkAccess::Ports) => Ok(Some("ports".to_owned())),
        Some(MeshNetworkAccess::Managed) => Ok(Some("managed".to_owned())),
        Some(MeshNetworkAccess::Commands) => Ok(Some("commands".to_owned())),
        None => Err(AppError::BadRequest("invalid network_access".into())),
    }
}

pub(crate) fn to_message_state_proto(state: &str) -> MeshMessageState {
    match state {
        "accepted" => MeshMessageState::Accepted,
        "running" => MeshMessageState::Running,
        "completed" => MeshMessageState::Completed,
        "error" => MeshMessageState::Error,
        "interrupted" => MeshMessageState::Interrupted,
        "unknown" => MeshMessageState::Unknown,
        _ => MeshMessageState::Unspecified,
    }
}

fn from_message_state_proto(value: Option<MeshMessageState>) -> &'static str {
    match value {
        Some(MeshMessageState::Accepted) => "accepted",
        Some(MeshMessageState::Running) => "running",
        Some(MeshMessageState::Completed) => "completed",
        Some(MeshMessageState::Error) => "error",
        Some(MeshMessageState::Interrupted) => "interrupted",
        Some(MeshMessageState::Unknown) => "unknown",
        _ => "accepted",
    }
}

pub(crate) fn is_terminal_state(state: &str) -> bool {
    matches!(state, "completed" | "error" | "interrupted" | "unknown")
}

fn valid_node_name(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn canonical_uuid(raw: &str, field: &str) -> AppResult<String> {
    Uuid::parse_str(raw.trim())
        .map(|id| id.hyphenated().to_string())
        .map_err(|_| AppError::BadRequest(format!("{field} must be a canonical UUID").into()))
}

fn format_mesh_framed_text(
    message_id: &str,
    from_peer_name: &str,
    from_session_id: Option<&str>,
    text: &str,
) -> String {
    match from_session_id.filter(|s| !s.is_empty()) {
        Some(session) => {
            format!("[Mesh message {message_id} from {from_peer_name}/{session}]\n{text}")
        }
        None => format!("[Mesh message {message_id} from {from_peer_name}]\n{text}"),
    }
}

fn format_mesh_reply_notification(
    message_id: &str,
    to_peer_name: &str,
    to_session: &str,
    state: &str,
    reply_text: &str,
    error_reason: &str,
) -> String {
    let body = if !reply_text.is_empty() {
        reply_text
    } else if !error_reason.is_empty() {
        error_reason
    } else {
        "(no output)"
    };
    let origin = if to_session.is_empty() {
        to_peer_name.to_owned()
    } else {
        format!("{to_peer_name}/{to_session}")
    };
    format!("[Mesh reply to {message_id} from {origin} ({state})]\n{body}")
}

struct ResolvedStandaloneCaller {
    peer_id: String,
    is_local_peer: bool,
    org_id: String,
    network_id: String,
    node_name: String,
    network_policy: String,
    principal_id: String,
    capabilities: SandboxCapabilities,
}

async fn resolve_caller_for_network(
    state: &AppState,
    ctx: &RequestContext,
    org_id: &str,
    explicit_network_id: Option<&str>,
    from_local_peer_id: &str,
    required_cap: SandboxCapability,
) -> AppResult<ResolvedStandaloneCaller> {
    let cred = credential(ctx)?;
    let local_id = from_local_peer_id.trim();
    if !local_id.is_empty() {
        let peer_id = canonical_uuid(local_id, "from_local_peer_id")?;
        let auth_ctx = state.product.authorize_org(org_id, cred.clone()).await?;
        let snap = state
            .mesh_peers
            .find_peer_by_id_for_owner(&auth_ctx.org_id, &auth_ctx.principal_id, &peer_id)
            .ok_or_else(|| {
                AppError::Precondition("local Mesh peer is not registered on this Mesh".into())
            })?;
        if !snap.online {
            return Err(AppError::Precondition(
                "local Mesh peer bridge is offline".into(),
            ));
        }
        state
            .product
            .authorize_network(
                &auth_ctx.org_id,
                &snap.network_id,
                cred,
                RequiredRole::Member,
            )
            .await?;
        let policy = state
            .mesh_peers
            .network_policy(&auth_ctx.org_id, &snap.network_id);
        let eff = effective_access(&policy, snap.network_access.as_deref());
        let caps = SandboxCapabilities::for_mesh_network_policy(true, Some(eff));
        if !caps.allows(required_cap) {
            return Err(AppError::Forbidden);
        }
        return Ok(ResolvedStandaloneCaller {
            peer_id: snap.peer_id,
            is_local_peer: true,
            org_id: auth_ctx.org_id,
            network_id: snap.network_id,
            node_name: snap.node_name,
            network_policy: policy,
            principal_id: auth_ctx.principal_id,
            capabilities: caps,
        });
    }

    let network_id = explicit_network_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::BadRequest("network_id is required".into()))?;
    let auth_ctx = state
        .product
        .authorize_network(org_id, network_id, cred, RequiredRole::Member)
        .await?;
    let policy = state
        .mesh_peers
        .network_policy(&auth_ctx.org_id, network_id);
    let caps = SandboxCapabilities::for_mesh_network_policy(true, Some(&policy));
    if !caps.allows(required_cap) {
        return Err(AppError::Forbidden);
    }
    Ok(ResolvedStandaloneCaller {
        peer_id: String::new(),
        is_local_peer: false,
        org_id: auth_ctx.org_id,
        network_id: network_id.to_owned(),
        node_name: "local-owner".to_owned(),
        network_policy: policy,
        principal_id: auth_ctx.principal_id,
        capabilities: caps,
    })
}

async fn get_mesh_network_policy(
    state: AppState,
    ctx: RequestContext,
    req: GetMeshNetworkPolicyRequest,
) -> ServiceResult<GetMeshNetworkPolicyResponse> {
    let cred = credential(&ctx).map_err(|e| rpc_app_error(&e, &ctx))?;
    let auth_ctx = state
        .product
        .authorize_network(&req.org_id, &req.network_id, cred, RequiredRole::Member)
        .await
        .map_err(|e| rpc_app_error(&e, &ctx))?;
    let network_id = req.network_id.trim().to_owned();
    let access = state
        .mesh_peers
        .network_policy(&auth_ctx.org_id, &network_id);
    connectrpc::Response::ok(GetMeshNetworkPolicyResponse {
        org_id: auth_ctx.org_id,
        network_id,
        peer_access: to_access_proto(&access).into(),
        ..Default::default()
    })
}

async fn update_mesh_network_policy(
    state: AppState,
    ctx: RequestContext,
    req: UpdateMeshNetworkPolicyRequest,
) -> ServiceResult<UpdateMeshNetworkPolicyResponse> {
    let access = required_access_from_proto(req.peer_access.as_known())
        .map_err(|e| rpc_app_error(&e, &ctx))?;
    let cred = credential(&ctx).map_err(|e| rpc_app_error(&e, &ctx))?;
    let auth_ctx = state
        .product
        .authorize_network(&req.org_id, &req.network_id, cred, RequiredRole::Owner)
        .await
        .map_err(|e| rpc_app_error(&e, &ctx))?;
    let network_id = req.network_id.trim().to_owned();
    state
        .mesh_peers
        .set_network_policy(&auth_ctx.org_id, &network_id, access.clone());
    connectrpc::Response::ok(UpdateMeshNetworkPolicyResponse {
        org_id: auth_ctx.org_id,
        network_id,
        peer_access: to_access_proto(&access).into(),
        ..Default::default()
    })
}

async fn list_mesh_network_summaries(
    state: AppState,
    ctx: RequestContext,
    req: ListMeshNetworkSummariesRequest,
) -> ServiceResult<ListMeshNetworkSummariesResponse> {
    let cred = credential(&ctx).map_err(|e| rpc_app_error(&e, &ctx))?;
    let networks = state
        .product
        .list_networks(&req.org_id, cred)
        .await
        .map_err(|e| rpc_app_error(&e, &ctx))?;
    let org_id = req.org_id.trim().to_owned();
    let summaries = networks
        .into_iter()
        .map(|net| {
            let access = state
                .mesh_peers
                .network_policy(&net.organization_id, &net.id);
            let (attached_count, online_count) = state
                .mesh_peers
                .network_counts(&net.organization_id, &net.id);
            MeshNetworkSummary {
                network_id: net.id,
                peer_access: to_access_proto(&access).into(),
                attached_count,
                online_count,
                ..Default::default()
            }
        })
        .collect();
    connectrpc::Response::ok(ListMeshNetworkSummariesResponse {
        org_id,
        networks: summaries,
        ..Default::default()
    })
}

async fn heartbeat_local_mesh_peer(
    state: AppState,
    ctx: RequestContext,
    req: HeartbeatLocalMeshPeerRequest,
) -> ServiceResult<HeartbeatLocalMeshPeerResponse> {
    let res = heartbeat_local_mesh_peer_inner(&state, &ctx, &req)
        .await
        .map_err(|e| rpc_app_error(&e, &ctx))?;
    connectrpc::Response::ok(res)
}

async fn heartbeat_local_mesh_peer_inner(
    state: &AppState,
    ctx: &RequestContext,
    req: &HeartbeatLocalMeshPeerRequest,
) -> AppResult<HeartbeatLocalMeshPeerResponse> {
    let cred = credential(ctx)?;
    let peer_id = canonical_uuid(&req.peer_id, "peer_id")?;
    let session_id = canonical_uuid(&req.session_id, "session_id")?;
    let node_name = req.node_name.trim();
    if !valid_node_name(node_name) {
        return Err(AppError::BadRequest("invalid node_name".into()));
    }
    let placement = match req.placement.as_known() {
        Some(p @ (MeshPeerPlacement::LocalVm | MeshPeerPlacement::Host)) => p,
        _ => {
            return Err(AppError::BadRequest(
                "placement must be LOCAL_VM or HOST".into(),
            ));
        }
    };
    if req.generation == 0 {
        return Err(AppError::BadRequest("generation must be >= 1".into()));
    }
    let network_access = optional_access_from_proto(req.network_access.as_known())?;
    if placement == MeshPeerPlacement::Host && network_access.is_none() && !req.disconnect {
        return Err(AppError::BadRequest(
            "trusted host peers must declare an explicit network_access".into(),
        ));
    }

    let auth_ctx = state
        .product
        .authorize_network(&req.org_id, &req.network_id, cred, RequiredRole::Member)
        .await?;
    let network_id = req.network_id.trim().to_owned();
    let policy = state
        .mesh_peers
        .network_policy(&auth_ctx.org_id, &network_id);
    let eff = effective_access(&policy, network_access.as_deref()).to_owned();
    let caps = SandboxCapabilities::for_mesh_network_policy(true, Some(&eff));

    state.mesh_peers.upsert_heartbeat(
        PeerSnapshot {
            peer_id,
            org_id: auth_ctx.org_id,
            network_id,
            node_name: node_name.to_owned(),
            placement,
            owner_principal_id: auth_ctx.principal_id,
            network_access,
            session_id,
            generation: req.generation,
            sessions: req.sessions.clone(),
            online: !req.disconnect,
        },
        req.disconnect,
    )?;

    Ok(HeartbeatLocalMeshPeerResponse {
        network_access: to_access_proto(&policy).into(),
        effective_access: to_access_proto(&eff).into(),
        capabilities: caps.names().into_iter().map(str::to_owned).collect(),
        ..Default::default()
    })
}

async fn poll_local_mesh_peer_task(
    state: AppState,
    ctx: RequestContext,
    req: PollLocalMeshPeerTaskRequest,
) -> ServiceResult<PollLocalMeshPeerTaskResponse> {
    let res = (async {
        let cred = credential(&ctx)?;
        let peer_id = canonical_uuid(&req.peer_id, "peer_id")?;
        let session_id = canonical_uuid(&req.session_id, "session_id")?;
        let auth_ctx = state.product.authorize_org(&req.org_id, cred).await?;
        let wait_secs = req.wait_up_to_seconds.min(MAX_WAIT_UP_TO_SECONDS);
        let task = state
            .mesh_peers
            .poll_task(
                &auth_ctx.org_id,
                &auth_ctx.principal_id,
                &peer_id,
                &session_id,
                Duration::from_secs(u64::from(wait_secs)),
            )
            .await?;
        Ok::<_, AppError>(PollLocalMeshPeerTaskResponse {
            task: task.into(),
            ..Default::default()
        })
    })
    .await
    .map_err(|e| rpc_app_error(&e, &ctx))?;
    connectrpc::Response::ok(res)
}

async fn complete_local_mesh_peer_task(
    state: AppState,
    ctx: RequestContext,
    req: CompleteLocalMeshPeerTaskRequest,
) -> ServiceResult<CompleteLocalMeshPeerTaskResponse> {
    (async {
        let cred = credential(&ctx)?;
        if req.task_id.trim().is_empty() {
            return Err(AppError::BadRequest("task_id is required".into()));
        }
        let peer_id = canonical_uuid(&req.peer_id, "peer_id")?;
        let session_id = canonical_uuid(&req.session_id, "session_id")?;
        let auth_ctx = state.product.authorize_org(&req.org_id, cred).await?;
        let outcome = if req.error.trim().is_empty() {
            Ok(req.output)
        } else {
            Err(req.error)
        };
        state.mesh_peers.complete_task(
            &auth_ctx.org_id,
            &auth_ctx.principal_id,
            &peer_id,
            &session_id,
            req.task_id.trim(),
            outcome,
        )
    })
    .await
    .map_err(|e| rpc_app_error(&e, &ctx))?;
    connectrpc::Response::ok(CompleteLocalMeshPeerTaskResponse::default())
}

async fn list_mesh_peers(
    state: AppState,
    ctx: RequestContext,
    req: ListMeshPeersRequest,
) -> ServiceResult<ListMeshPeersResponse> {
    let res = (async {
        let caller = resolve_caller_for_network(
            &state,
            &ctx,
            &req.org_id,
            Some(&req.network_id),
            &req.from_local_peer_id,
            SandboxCapability::MeshMessage,
        )
        .await?;
        let snapshots = state.mesh_peers.list_peers_for_owner(
            &caller.org_id,
            &caller.network_id,
            &caller.principal_id,
        );
        let peers = snapshots
            .into_iter()
            .map(|snap| {
                let eff = effective_access(&caller.network_policy, snap.network_access.as_deref());
                MeshPeer {
                    peer_id: snap.peer_id.clone(),
                    node_name: snap.node_name,
                    placement: snap.placement.into(),
                    online: snap.online,
                    is_self: caller.is_local_peer && snap.peer_id == caller.peer_id,
                    effective_access: to_access_proto(eff).into(),
                    sessions: snap.sessions,
                    ..Default::default()
                }
            })
            .collect();
        Ok::<_, AppError>(ListMeshPeersResponse {
            network_id: caller.network_id,
            network_access: to_access_proto(&caller.network_policy).into(),
            peers,
            ..Default::default()
        })
    })
    .await
    .map_err(|e| rpc_app_error(&e, &ctx))?;
    connectrpc::Response::ok(res)
}

async fn send_mesh_message(
    state: AppState,
    ctx: RequestContext,
    req: SendMeshMessageRequest,
) -> ServiceResult<SendMeshMessageResponse> {
    let msg = send_mesh_message_inner(&state, &ctx, &req)
        .await
        .map_err(|e| rpc_app_error(&e, &ctx))?;
    connectrpc::Response::ok(SendMeshMessageResponse {
        message: Some(msg).into(),
        ..Default::default()
    })
}

async fn send_mesh_message_inner(
    state: &AppState,
    ctx: &RequestContext,
    req: &SendMeshMessageRequest,
) -> AppResult<MeshPeerMessage> {
    let request_id = canonical_uuid(&req.request_id, "request_id")?;
    let target_name = req.target_peer.trim();
    if target_name.is_empty() {
        return Err(AppError::BadRequest("target_peer is required".into()));
    }
    if req.text.trim().is_empty() || req.text.len() > MAX_MESSAGE_TEXT_BYTES {
        return Err(AppError::BadRequest(
            "message text must be non-empty and at most 64 KiB".into(),
        ));
    }

    let report_status = events::validate_report_and_metadata(req)?;
    let required_cap = if req.allow_terminal {
        SandboxCapability::MeshCommand
    } else {
        SandboxCapability::MeshMessage
    };
    let (caller, target) = resolve_target_bound_caller(
        state,
        ctx,
        &req.org_id,
        target_name,
        &req.from_local_peer_id,
        required_cap,
    )
    .await?;
    if !caller.capabilities.allows(required_cap) {
        return Err(AppError::Forbidden);
    }

    let target_eff = effective_access(&caller.network_policy, target.network_access.as_deref());
    let needed_rank = if req.allow_terminal { 2 } else { 1 };
    if access_rank(target_eff) < needed_rank {
        return Err(AppError::Forbidden);
    }

    let fingerprint = events::fingerprint_send(&target.peer_id, req, report_status);

    let sender_key = if caller.is_local_peer {
        caller.peer_id.clone()
    } else {
        caller.principal_id.clone()
    };

    if let Some(existing) =
        state
            .mesh_peers
            .lookup_idempotent_message(&caller.org_id, &sender_key, &request_id)
    {
        if existing.fingerprint_sha256 != fingerprint {
            return Err(AppError::Conflict(
                "request_id already used with different target or message payload".into(),
            ));
        }
        return Ok(existing.to_proto(String::new(), String::new()));
    }

    let hop_count = match req
        .reply_to
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(parent_raw) => {
            let parent_id = canonical_uuid(parent_raw, "reply_to")?;
            let parent = state
                .mesh_peers
                .get_message(&caller.org_id, &parent_id)
                .ok_or_else(|| AppError::NotFound("reply_to message not found".into()))?;
            let next = parent.hop_count.saturating_add(1);
            if next > MAX_HOP_COUNT {
                return Err(AppError::Precondition(
                    format!("Mesh message reply chain exceeds maximum hop count ({MAX_HOP_COUNT})")
                        .into(),
                ));
            }
            next
        }
        None => 0,
    };

    state.mesh_peers.check_and_record_send_rate(&sender_key)?;
    if state
        .mesh_peers
        .count_in_flight_pair(&caller.org_id, &sender_key, &target.peer_id)
        >= MAX_IN_FLIGHT_PER_PAIR
    {
        return Err(AppError::Precondition(
            "too many in-flight Mesh messages to this peer".into(),
        ));
    }

    let message_id = Uuid::new_v4().hyphenated().to_string();
    let notify_session = req
        .notify_sender_session
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_owned();
    let framed = format_mesh_framed_text(
        &message_id,
        &caller.node_name,
        (!notify_session.is_empty()).then_some(notify_session.as_str()),
        &req.text,
    );

    let seq = state.mesh_peers.alloc_seq();
    let (delivery, initial_state, to_session_id, to_session_name, to_driver_id) = if req.report {
        if !target.online {
            return Err(events::target_offline_error(format!(
                "target peer '{}' is offline",
                target.node_name
            )));
        }
        let out = state
            .mesh_peers
            .dispatch_task(
                &caller.org_id,
                &target.peer_id,
                proto::local_mesh_peer_task::Kind::DeliverMailbox(Box::new(
                    LocalMeshDeliverMailboxTask {
                        message_id: message_id.clone(),
                        seq,
                        from_peer_name: caller.node_name.clone(),
                        from_session_id: notify_session.clone(),
                        status: events::report_status_to_proto(report_status).into(),
                        text: req.text.clone(),
                        metadata: req.metadata.clone(),
                        ..Default::default()
                    },
                )),
                LOCAL_MESSAGE_TASK_TIMEOUT,
            )
            .await
            .map_err(|err| match err {
                AppError::Precondition(msg) | AppError::ServiceUnavailable(msg) => {
                    events::target_offline_error(msg)
                }
                other => other,
            })?;
        let Some(proto::complete_local_mesh_peer_task_request::Output::DeliverMailbox(res)) = out
        else {
            return Err(AppError::ServiceUnavailable(
                "invalid mailbox task response from peer".into(),
            ));
        };
        if !res.delivered {
            return Err(AppError::ServiceUnavailable(
                "target peer refused passive mailbox delivery".into(),
            ));
        }
        (
            "mailbox",
            "completed",
            String::new(),
            String::new(),
            String::new(),
        )
    } else if req.allow_terminal {
        let out = state
            .mesh_peers
            .dispatch_task(
                &caller.org_id,
                &target.peer_id,
                proto::local_mesh_peer_task::Kind::SendTerminal(Box::new(
                    LocalMeshSendTerminalTask {
                        target_session: req.target_session.trim().to_owned(),
                        framed_text: framed,
                        ..Default::default()
                    },
                )),
                LOCAL_MESSAGE_TASK_TIMEOUT,
            )
            .await?;
        let Some(proto::complete_local_mesh_peer_task_request::Output::SendTerminal(res)) = out
        else {
            return Err(AppError::ServiceUnavailable(
                "invalid terminal task response from peer".into(),
            ));
        };
        (
            "terminal",
            "completed",
            res.session_id,
            res.session_name,
            String::new(),
        )
    } else {
        let out = state
            .mesh_peers
            .dispatch_task(
                &caller.org_id,
                &target.peer_id,
                proto::local_mesh_peer_task::Kind::DeliverManaged(Box::new(
                    LocalMeshDeliverManagedTask {
                        message_id: message_id.clone(),
                        target_session: req.target_session.trim().to_owned(),
                        framed_text: framed,
                        ..Default::default()
                    },
                )),
                LOCAL_MESSAGE_TASK_TIMEOUT,
            )
            .await?;
        let Some(proto::complete_local_mesh_peer_task_request::Output::DeliverManaged(res)) = out
        else {
            return Err(AppError::ServiceUnavailable(
                "invalid managed task response from peer".into(),
            ));
        };
        (
            "managed",
            "accepted",
            res.session_id,
            res.session_name,
            res.driver_id,
        )
    };

    let now = OffsetDateTime::now_utc();
    let record = StandaloneMessageRecord {
        message_id: message_id.clone(),
        request_id,
        org_id: caller.org_id.clone(),
        from_peer_id: caller.peer_id,
        from_peer_name: caller.node_name,
        from_principal_id: caller.principal_id,
        from_session_id: notify_session.clone(),
        from_is_local: caller.is_local_peer,
        to_peer_id: target.peer_id,
        to_peer_name: target.node_name,
        to_session_id,
        to_session_name,
        to_driver_id,
        notify_sender_session: notify_session,
        delivery: delivery.to_owned(),
        state: initial_state.to_owned(),
        report_status: report_status.to_owned(),
        seq,
        fingerprint_sha256: fingerprint,
        hop_count,
        reply_delivered: delivery == "mailbox",
        created_at: now,
        settled_at: (initial_state == "completed").then_some(now),
        wake: Arc::new(Notify::new()),
    };
    let mut proto_msg = record.to_proto(String::new(), String::new());
    if req.report {
        proto_msg.metadata = req.metadata.clone();
    }
    let notify_target = record.to_peer_id.clone();
    state.mesh_peers.insert_message(&sender_key, record);

    if delivery == "managed" {
        spawn_managed_watcher(state.mesh_peers.clone(), caller.org_id, message_id);
    } else if delivery == "mailbox" {
        state.mesh_peers.notify_inbox(&notify_target);
    }

    Ok(proto_msg)
}

async fn reconcile_once(
    hub: &StandaloneMeshPeerHub,
    msg: &StandaloneMessageRecord,
) -> Option<(StandaloneMessageRecord, String, String)> {
    if msg.delivery != "managed" || msg.to_session_id.is_empty() {
        return None;
    }
    let out = hub
        .dispatch_task(
            &msg.org_id,
            &msg.to_peer_id,
            proto::local_mesh_peer_task::Kind::ReadManagedRecord(Box::new(
                LocalMeshReadManagedRecordTask {
                    message_id: msg.message_id.clone(),
                    session_id: msg.to_session_id.clone(),
                    driver_id: msg.to_driver_id.clone(),
                    ..Default::default()
                },
            )),
            LOCAL_MESSAGE_TASK_TIMEOUT,
        )
        .await
        .ok()?;
    let Some(proto::complete_local_mesh_peer_task_request::Output::ReadManagedRecord(rec)) = out
    else {
        return None;
    };
    if !rec.found {
        return None;
    }
    let observed_state = from_message_state_proto(rec.state.as_known());
    let (updated, should_deliver) = hub.reconcile_message(&msg.message_id, observed_state)?;
    if should_deliver {
        let notification = format_mesh_reply_notification(
            &updated.message_id,
            &updated.to_peer_name,
            &updated.to_session_name,
            &updated.state,
            &rec.reply_text,
            &rec.error_reason,
        );
        let _ = hub
            .dispatch_task(
                &updated.org_id,
                &updated.from_peer_id,
                proto::local_mesh_peer_task::Kind::DeliverReply(Box::new(
                    LocalMeshDeliverReplyTask {
                        session_id: updated.notify_sender_session.clone(),
                        framed_notification: notification,
                        ..Default::default()
                    },
                )),
                LOCAL_MESSAGE_TASK_TIMEOUT,
            )
            .await; // Best-effort push notification; sender can still poll GetMeshMessage.
    }
    Some((updated, rec.reply_text, rec.error_reason))
}

fn spawn_managed_watcher(hub: StandaloneMeshPeerHub, org_id: String, message_id: String) {
    tokio::spawn(async move {
        let deadline = Instant::now() + MANAGED_WATCH_MAX_DURATION;
        let mut ticks: u32 = 0;
        while Instant::now() < deadline {
            let delay = if ticks < MANAGED_WATCH_FAST_TICKS {
                MANAGED_WATCH_FAST_POLL
            } else {
                MANAGED_WATCH_STEADY_POLL
            };
            ticks = ticks.saturating_add(1);
            tokio::time::sleep(delay).await;
            let Some(current) = hub.get_message(&org_id, &message_id) else {
                return;
            };
            if is_terminal_state(&current.state) {
                return;
            }
            if let Some((updated, _, _)) = reconcile_once(&hub, &current).await
                && is_terminal_state(&updated.state)
            {
                return;
            }
        }
    });
}

async fn get_mesh_message(
    state: AppState,
    ctx: RequestContext,
    req: GetMeshMessageRequest,
) -> ServiceResult<GetMeshMessageResponse> {
    let msg = get_mesh_message_inner(&state, &ctx, &req)
        .await
        .map_err(|e| rpc_app_error(&e, &ctx))?;
    connectrpc::Response::ok(GetMeshMessageResponse {
        message: Some(msg).into(),
        ..Default::default()
    })
}

async fn get_mesh_message_inner(
    state: &AppState,
    ctx: &RequestContext,
    req: &GetMeshMessageRequest,
) -> AppResult<MeshPeerMessage> {
    let cred = credential(ctx)?;
    let message_id = canonical_uuid(&req.message_id, "message_id")?;
    let auth_ctx = state.product.authorize_org(&req.org_id, cred).await?;
    let initial = state
        .mesh_peers
        .get_message(&auth_ctx.org_id, &message_id)
        .ok_or_else(|| AppError::NotFound("Mesh message not found".into()))?;
    if initial.from_principal_id != auth_ctx.principal_id {
        return Err(AppError::Forbidden);
    }
    if !req.from_local_peer_id.trim().is_empty() {
        let caller_peer = canonical_uuid(&req.from_local_peer_id, "from_local_peer_id")?;
        if initial.from_peer_id != caller_peer {
            return Err(AppError::Forbidden);
        }
    }

    let wait_secs = req.wait_up_to_seconds.min(MAX_WAIT_UP_TO_SECONDS);
    let deadline = Instant::now() + Duration::from_secs(u64::from(wait_secs));
    let mut latest = initial;
    let mut reply_text = String::new();
    let mut error_reason = String::new();

    loop {
        if let Some((updated, r_text, e_reason)) = reconcile_once(&state.mesh_peers, &latest).await
        {
            latest = updated;
            reply_text = r_text;
            error_reason = e_reason;
        }
        if is_terminal_state(&latest.state) || Instant::now() >= deadline {
            return Ok(latest.to_proto(reply_text, error_reason));
        }
        let step = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(500));
        let _ = tokio::time::timeout(step, latest.wake.notified()).await;
        if let Some(refreshed) = state.mesh_peers.get_message(&auth_ctx.org_id, &message_id) {
            latest = refreshed;
        }
    }
}

async fn exec_mesh_peer_command(
    state: AppState,
    ctx: RequestContext,
    req: ExecMeshPeerCommandRequest,
) -> ServiceResult<ExecMeshPeerCommandResponse> {
    let res = (async {
        if req.command.is_empty() || req.command[0].trim().is_empty() {
            return Err(AppError::BadRequest("command must not be empty".into()));
        }
        let caller = resolve_target_bound_caller(
            &state,
            &ctx,
            &req.org_id,
            &req.target_peer,
            &req.from_local_peer_id,
            SandboxCapability::MeshCommand,
        )
        .await?;
        let (caller, target) = caller;
        let target_eff = effective_access(&caller.network_policy, target.network_access.as_deref());
        if access_rank(target_eff) < 2 {
            return Err(AppError::Forbidden);
        }
        let timeout_secs = if req.timeout_seconds == 0 {
            DEFAULT_EXEC_TIMEOUT_SECONDS
        } else {
            req.timeout_seconds.min(MAX_EXEC_TIMEOUT_SECONDS)
        };
        let out = state
            .mesh_peers
            .dispatch_task(
                &caller.org_id,
                &target.peer_id,
                proto::local_mesh_peer_task::Kind::ExecCommand(Box::new(
                    LocalMeshExecCommandTask {
                        command: req.command.clone(),
                        working_dir: req.working_dir.clone(),
                        timeout_seconds: timeout_secs,
                        ..Default::default()
                    },
                )),
                Duration::from_secs(u64::from(timeout_secs).saturating_add(5)),
            )
            .await?;
        match out {
            Some(proto::complete_local_mesh_peer_task_request::Output::ExecCommand(resp)) => {
                Ok(*resp)
            }
            _ => Err(AppError::ServiceUnavailable(
                "invalid command task response from peer".into(),
            )),
        }
    })
    .await
    .map_err(|e| rpc_app_error(&e, &ctx))?;
    connectrpc::Response::ok(res)
}

async fn launch_mesh_peer_session(
    state: AppState,
    ctx: RequestContext,
    req: LaunchMeshPeerSessionRequest,
) -> ServiceResult<LaunchMeshPeerSessionResponse> {
    let res = (async {
        if req.command.is_empty() || req.command[0].trim().is_empty() {
            return Err(AppError::BadRequest("command must not be empty".into()));
        }
        let (caller, target) = resolve_target_bound_caller(
            &state,
            &ctx,
            &req.org_id,
            &req.target_peer,
            &req.from_local_peer_id,
            SandboxCapability::MeshCommand,
        )
        .await?;
        let target_eff = effective_access(&caller.network_policy, target.network_access.as_deref());
        if access_rank(target_eff) < 2 {
            return Err(AppError::Forbidden);
        }
        let out = state
            .mesh_peers
            .dispatch_task(
                &caller.org_id,
                &target.peer_id,
                proto::local_mesh_peer_task::Kind::LaunchSession(Box::new(
                    LocalMeshLaunchSessionTask {
                        name: req.name.clone(),
                        command: req.command.clone(),
                        working_dir: req.working_dir.clone(),
                        pty: req.pty,
                        ..Default::default()
                    },
                )),
                LOCAL_MESSAGE_TASK_TIMEOUT,
            )
            .await?;
        match out {
            Some(proto::complete_local_mesh_peer_task_request::Output::LaunchSession(resp)) => {
                Ok(*resp)
            }
            _ => Err(AppError::ServiceUnavailable(
                "invalid session launch response from peer".into(),
            )),
        }
    })
    .await
    .map_err(|e| rpc_app_error(&e, &ctx))?;
    connectrpc::Response::ok(res)
}

async fn resolve_target_bound_caller(
    state: &AppState,
    ctx: &RequestContext,
    org_id: &str,
    target_peer: &str,
    from_local_peer_id: &str,
    required_cap: SandboxCapability,
) -> AppResult<(ResolvedStandaloneCaller, PeerSnapshot)> {
    let target_name = target_peer.trim();
    if target_name.is_empty() {
        return Err(AppError::BadRequest("target_peer is required".into()));
    }
    if !from_local_peer_id.trim().is_empty() {
        let caller =
            resolve_caller_for_network(state, ctx, org_id, None, from_local_peer_id, required_cap)
                .await?;
        let target = state
            .mesh_peers
            .resolve_target_peer(
                &caller.org_id,
                Some(&caller.network_id),
                &caller.principal_id,
                target_name,
            )
            .ok_or_else(|| {
                AppError::NotFound(format!("Mesh peer '{target_name}' not found").into())
            })?;
        return Ok((caller, target));
    }
    let cred = credential(ctx)?;
    let auth_ctx = state.product.authorize_org(org_id, cred).await?;
    let target = state
        .mesh_peers
        .resolve_target_peer(&auth_ctx.org_id, None, &auth_ctx.principal_id, target_name)
        .ok_or_else(|| AppError::NotFound(format!("Mesh peer '{target_name}' not found").into()))?;
    let caller = resolve_caller_for_network(
        state,
        ctx,
        &auth_ctx.org_id,
        Some(&target.network_id),
        "",
        required_cap,
    )
    .await?;
    Ok((caller, target))
}

async fn list_self_sessions(
    state: AppState,
    ctx: RequestContext,
    req: ListSelfSessionsRequest,
) -> ServiceResult<ListSelfSessionsResponse> {
    let cred = credential(&ctx).map_err(|e| rpc_app_error(&e, &ctx))?;
    state
        .product
        .authorize_org(&req.org_id, cred)
        .await
        .map_err(|e| rpc_app_error(&e, &ctx))?;
    Err(rpc_app_error(
        &AppError::Precondition(
            "self session inspection must be called over the local environment's cw-api.sock"
                .into(),
        ),
        &ctx,
    ))
}

async fn read_self_inbox(
    state: AppState,
    ctx: RequestContext,
    req: ReadSelfInboxRequest,
) -> ServiceResult<ReadSelfInboxResponse> {
    if !req.from_local_peer_id.trim().is_empty() {
        let resp = events::read_self_inbox_inner(&state, &ctx, &req)
            .await
            .map_err(|e| rpc_app_error(&e, &ctx))?;
        return connectrpc::Response::ok(resp);
    }
    let cred = credential(&ctx).map_err(|e| rpc_app_error(&e, &ctx))?;
    state
        .product
        .authorize_org(&req.org_id, cred)
        .await
        .map_err(|e| rpc_app_error(&e, &ctx))?;
    Err(rpc_app_error(
        &AppError::Precondition(
            "self inbox inspection must be called over the local environment's cw-api.sock".into(),
        ),
        &ctx,
    ))
}
