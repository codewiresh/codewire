//! Connect-RPC adapter for `EnvironmentImportService`
//! (`docs/journeys/local-vm-export.md`).

use std::sync::Arc;

use buffa_types::Timestamp;
use chrono::{DateTime, Utc};
use codewire_proto::codewire::v1::{
    AbortImportRequest, AbortImportResponse, CompleteImportRequest, CompleteImportResponse,
    EnvironmentImportService, EnvironmentImportState, EnvironmentImportStatus,
    GetImportStatusRequest, GetImportStatusResponse, UploadImportPartRequest,
    UploadImportPartResponse,
};
use codewire_server_core::connect::{auth_user, rpc_app_error};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};

use crate::api::ApiState;
use crate::api::environment_import::{
    EnvironmentImportRow, abort_import_core, complete_import_core, get_import_status_core,
    upload_import_part_core,
};

pub fn router(state: ApiState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(EnvironmentImportConnectService { state }))
}

struct EnvironmentImportConnectService {
    state: ApiState,
}

#[allow(refining_impl_trait)]
impl EnvironmentImportService for EnvironmentImportConnectService {
    async fn get_import_status(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetImportStatusRequest>,
    ) -> ServiceResult<GetImportStatusResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let row =
            get_import_status_core(&self.state, &user, request.org_id, request.environment_id)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetImportStatusResponse {
            status: Some(proto_status(row)).into(),
            ..Default::default()
        })
    }

    async fn upload_import_part(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UploadImportPartRequest>,
    ) -> ServiceResult<UploadImportPartResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let row = upload_import_part_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.offset,
            request.part_sha256,
            request.data,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(UploadImportPartResponse {
            status: Some(proto_status(row)).into(),
            ..Default::default()
        })
    }

    async fn complete_import(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CompleteImportRequest>,
    ) -> ServiceResult<CompleteImportResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let row = complete_import_core(&self.state, &user, request.org_id, request.environment_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(CompleteImportResponse {
            status: Some(proto_status(row)).into(),
            ..Default::default()
        })
    }

    async fn abort_import(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, AbortImportRequest>,
    ) -> ServiceResult<AbortImportResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let row = abort_import_core(&self.state, &user, request.org_id, request.environment_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(AbortImportResponse {
            status: Some(proto_status(row)).into(),
            ..Default::default()
        })
    }
}

fn proto_state(state: &str) -> EnvironmentImportState {
    match state {
        "provisioning" => EnvironmentImportState::Provisioning,
        "uploading" => EnvironmentImportState::Uploading,
        "hydrating" => EnvironmentImportState::Hydrating,
        "completed" => EnvironmentImportState::Completed,
        "failed" => EnvironmentImportState::Failed,
        "aborted" => EnvironmentImportState::Aborted,
        _ => EnvironmentImportState::Unspecified,
    }
}

fn proto_timestamp(ts: DateTime<Utc>) -> Timestamp {
    Timestamp {
        seconds: ts.timestamp(),
        nanos: ts.timestamp_subsec_nanos() as i32,
        ..Default::default()
    }
}

fn proto_status(row: EnvironmentImportRow) -> EnvironmentImportStatus {
    EnvironmentImportStatus {
        environment_id: row.environment_id,
        org_id: row.org_id,
        state: proto_state(&row.state).into(),
        archive_sha256: row.archive_sha256,
        compressed_bytes: u64::try_from(row.compressed_bytes).unwrap_or(0),
        uncompressed_bytes: u64::try_from(row.uncompressed_bytes).unwrap_or(0),
        received_bytes: u64::try_from(row.received_bytes).unwrap_or(0),
        entry_count: u32::try_from(row.entry_count).unwrap_or(0),
        include_home: row.include_home,
        source_arch: row.source_arch,
        failure_code: row.failure_code,
        created_at: Some(proto_timestamp(row.created_at)).into(),
        updated_at: Some(proto_timestamp(row.updated_at)).into(),
        expires_at: Some(proto_timestamp(row.expires_at)).into(),
        ..Default::default()
    }
}
