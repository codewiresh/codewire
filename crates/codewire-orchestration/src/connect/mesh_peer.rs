//! Connect-RPC adapter for `codewire.v1.MeshPeerService` (#7478).

use std::sync::Arc;

use codewire_proto::codewire::v1 as proto;
use codewire_server_core::connect::{auth_caller, auth_user};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};

use crate::api::{ApiState, mesh_peer};
use crate::connect::workspace_rpc_error;

#[derive(Clone)]
struct MeshPeerServiceImpl {
    state: ApiState,
}

pub fn router(state: ApiState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(MeshPeerServiceImpl { state }))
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
        let resp = mesh_peer::read_self_inbox(&self.state, caller, &req)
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
        let resp = mesh_peer::complete_local_mesh_peer_task(&self.state, user, &req)
            .await
            .map_err(|err| workspace_rpc_error(&err, &ctx))?;
        connectrpc::Response::ok(resp)
    }
}
