//! Connect-RPC adapter for independent persistent volumes (`VolumeService`).

use std::sync::Arc;

use buffa_types::Timestamp;
use codewire_proto::codewire::v1::{
    CreateVolumeRequest, CreateVolumeResponse, DeleteVolumeRequest, DeleteVolumeResponse,
    GetVolumeRequest, GetVolumeResponse, ListVolumesRequest, ListVolumesResponse, Volume,
    VolumeService, VolumeState,
};
use codewire_server_core::connect::{auth_user, rpc_app_error};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
use time::OffsetDateTime;

use crate::api::ApiState;
use crate::api::volumes::{
    CreateVolumeInput, VolumeRow, create_volume_core, delete_volume_core, get_volume_core,
    list_volumes_core,
};

pub fn router(state: ApiState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(VolumeConnectService { state }))
}

struct VolumeConnectService {
    state: ApiState,
}

#[allow(refining_impl_trait)]
impl VolumeService for VolumeConnectService {
    async fn create_volume(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CreateVolumeRequest>,
    ) -> ServiceResult<CreateVolumeResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let row = create_volume_core(
            &self.state,
            &user,
            request.org_id,
            CreateVolumeInput {
                name: request.name.to_owned(),
                size_gib: request.size_gib,
                region: request.region.map(str::to_owned),
                source_volume_id: request.source_volume_id.map(str::to_owned),
            },
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(CreateVolumeResponse {
            volume: Some(proto_volume(row)).into(),
            ..Default::default()
        })
    }

    async fn get_volume(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetVolumeRequest>,
    ) -> ServiceResult<GetVolumeResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let row = get_volume_core(&self.state, &user, request.org_id, request.volume_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetVolumeResponse {
            volume: Some(proto_volume(row)).into(),
            ..Default::default()
        })
    }

    async fn list_volumes(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListVolumesRequest>,
    ) -> ServiceResult<ListVolumesResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let rows = list_volumes_core(
            &self.state,
            &user,
            request.org_id,
            request.region,
            request.limit,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListVolumesResponse {
            volumes: rows.into_iter().map(proto_volume).collect(),
            ..Default::default()
        })
    }

    async fn delete_volume(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DeleteVolumeRequest>,
    ) -> ServiceResult<DeleteVolumeResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        delete_volume_core(&self.state, &user, request.org_id, request.volume_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(DeleteVolumeResponse::default())
    }
}

fn proto_state(state: &str) -> VolumeState {
    match state {
        "available" => VolumeState::Available,
        "attached" => VolumeState::Attached,
        "detaching" => VolumeState::Detaching,
        "deleting" => VolumeState::Deleting,
        "error" => VolumeState::Error,
        _ => VolumeState::Unspecified,
    }
}

fn proto_timestamp(value: OffsetDateTime) -> Timestamp {
    Timestamp::from_unix(value.unix_timestamp(), value.nanosecond() as i32)
}

fn proto_volume(row: VolumeRow) -> Volume {
    let size_bytes = row.size_bytes();
    Volume {
        id: row.id,
        org_id: row.org_id,
        name: row.name,
        size_gib: u32::try_from(row.size_gib.max(0)).unwrap_or(0),
        size_bytes,
        region: row.region,
        isolation_tier: row.isolation_tier,
        state: proto_state(&row.state).into(),
        attached_environment_id: row.attached_environment_id,
        source_volume_id: row.source_volume_id,
        created_at: Some(proto_timestamp(row.created_at)).into(),
        last_attached_at: row.last_attached_at.map(proto_timestamp).into(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proto_volume_maps_state_and_size_bytes() {
        let now = OffsetDateTime::now_utc();
        let vol = proto_volume(VolumeRow {
            id: "vol-1".into(),
            org_id: "org-1".into(),
            name: "bench-vol".into(),
            size_gib: 10,
            region: "eu".into(),
            isolation_tier: "standard".into(),
            state: "attached".into(),
            home_node: Some("cw-eu-1".into()),
            source_volume_id: None,
            attached_environment_id: Some("env-1".into()),
            created_at: now,
            last_attached_at: Some(now),
        });
        assert_eq!(vol.id, "vol-1");
        assert_eq!(vol.size_gib, 10);
        assert_eq!(vol.size_bytes, 10 * 1_073_741_824);
        assert_eq!(vol.state, VolumeState::Attached);
        assert_eq!(vol.attached_environment_id.as_deref(), Some("env-1"));
    }
}
