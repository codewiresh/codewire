//! Connect-RPC adapter for `MeshRexService`.

use std::sync::Arc;

use buffa_types::Timestamp;
use chrono::{DateTime, Utc};
use codewire_proto::codewire::v1::{
    GetMeshRexConfigRequest, GetMeshRexConfigResponse, ListMeshRexConfigsRequest,
    ListMeshRexConfigsResponse, MeshRexConfig as ProtoMeshRexConfig, MeshRexService,
    UpdateMeshRexConfigRequest, UpdateMeshRexConfigResponse,
};
use codewire_server_core::connect::{auth_user, rpc_app_error};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};

use crate::api::ApiState;
use crate::api::mesh_rex::{
    MeshRexConfigView, UpdateMeshRexConfigInput, get_mesh_rex_config, list_mesh_rex_configs,
    update_mesh_rex_config,
};

pub fn router(state: ApiState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(MeshRexConnectService { state }))
}

struct MeshRexConnectService {
    state: ApiState,
}

#[allow(refining_impl_trait)]
impl MeshRexService for MeshRexConnectService {
    async fn get_mesh_rex_config(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetMeshRexConfigRequest>,
    ) -> ServiceResult<GetMeshRexConfigResponse> {
        let user = auth_user(&ctx)?.clone();
        let req = request.view();
        let config = get_mesh_rex_config(&self.state.pool, &user, req.org_id, req.network_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetMeshRexConfigResponse {
            config: Some(proto_config(config)).into(),
            ..Default::default()
        })
    }

    async fn list_mesh_rex_configs(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListMeshRexConfigsRequest>,
    ) -> ServiceResult<ListMeshRexConfigsResponse> {
        let user = auth_user(&ctx)?.clone();
        let req = request.view();
        let configs = list_mesh_rex_configs(&self.state.pool, &user, req.org_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListMeshRexConfigsResponse {
            configs: configs.into_iter().map(proto_config).collect(),
            ..Default::default()
        })
    }

    async fn update_mesh_rex_config(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UpdateMeshRexConfigRequest>,
    ) -> ServiceResult<UpdateMeshRexConfigResponse> {
        let user = auth_user(&ctx)?.clone();
        let req = request.to_owned_message();
        let config = update_mesh_rex_config(
            &self.state.pool,
            &user,
            &req.org_id,
            &req.network_id,
            UpdateMeshRexConfigInput {
                enabled: req.enabled,
                tailscale_connection_id: non_empty(req.tailscale_connection_id),
                tailnet_hostname: non_empty(req.tailnet_hostname),
                allow_tailnet_members: req.allow_tailnet_members,
                default_preset_id: non_empty(req.default_preset_id),
                default_credential_profile_id: non_empty(req.default_credential_profile_id),
                default_visibility: non_empty(req.default_visibility),
            },
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(UpdateMeshRexConfigResponse {
            config: Some(proto_config(config)).into(),
            ..Default::default()
        })
    }
}

fn non_empty(value: String) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn to_timestamp(dt: DateTime<Utc>) -> Timestamp {
    Timestamp {
        seconds: dt.timestamp(),
        nanos: dt.timestamp_subsec_nanos() as i32,
        ..Default::default()
    }
}

fn proto_config(c: MeshRexConfigView) -> ProtoMeshRexConfig {
    ProtoMeshRexConfig {
        org_id: c.org_id,
        network_id: c.network_id,
        enabled: c.enabled,
        tailscale_connection_id: c.tailscale_connection_id.unwrap_or_default(),
        tailnet_hostname: c.tailnet_hostname,
        allow_tailnet_members: c.allow_tailnet_members,
        default_preset_id: c.default_preset_id.unwrap_or_default(),
        default_credential_profile_id: c.default_credential_profile_id.unwrap_or_default(),
        default_visibility: c.default_visibility,
        updated_by_user_id: c.updated_by_user_id.unwrap_or_default(),
        created_at: Some(to_timestamp(c.created_at)).into(),
        updated_at: Some(to_timestamp(c.updated_at)).into(),
        ..Default::default()
    }
}
