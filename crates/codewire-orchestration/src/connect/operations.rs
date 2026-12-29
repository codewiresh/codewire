//! Connect-RPC adapter for durable orchestration operations (#9012).

use std::sync::Arc;

use buffa_types::Timestamp;
use codewire_proto::codewire::v1::{
    CancelOperationRequest, CancelOperationResponse, GetOperationRequest, GetOperationResponse,
    ListOperationsRequest, ListOperationsResponse, Operation, OperationDiskState, OperationService,
    OperationState, ResumeOperationRequest, ResumeOperationResponse,
};
use codewire_server_core::connect::{auth_user, rpc_app_error};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
use time::OffsetDateTime;

use crate::api::ApiState;
use crate::api::operations::{
    cancel_operation_core, get_operation_core, list_operations_core, resume_operation_core,
};
use crate::worker::jobs::JobState;
use crate::worker::jobs::operations::{OperationDiskState as DomainDiskState, OperationView};

pub fn router(state: ApiState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(OperationConnectService { state }))
}

struct OperationConnectService {
    state: ApiState,
}

#[allow(refining_impl_trait)]
impl OperationService for OperationConnectService {
    async fn get_operation(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetOperationRequest>,
    ) -> ServiceResult<GetOperationResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let op = get_operation_core(&self.state, &user, request.org_id, request.operation_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetOperationResponse {
            operation: Some(proto_operation(op)).into(),
            ..Default::default()
        })
    }

    async fn list_operations(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListOperationsRequest>,
    ) -> ServiceResult<ListOperationsResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let limit = if request.limit > 0 {
            i64::from(request.limit)
        } else {
            50
        };
        let env_filter =
            (!request.environment_id.trim().is_empty()).then_some(request.environment_id);
        let ops = list_operations_core(&self.state, &user, request.org_id, env_filter, limit)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListOperationsResponse {
            operations: ops.into_iter().map(proto_operation).collect(),
            ..Default::default()
        })
    }

    async fn resume_operation(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ResumeOperationRequest>,
    ) -> ServiceResult<ResumeOperationResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result =
            resume_operation_core(&self.state, &user, request.org_id, request.operation_id)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ResumeOperationResponse {
            operation: Some(proto_operation(result.operation)).into(),
            already_active: result.already_active,
            ..Default::default()
        })
    }

    async fn cancel_operation(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CancelOperationRequest>,
    ) -> ServiceResult<CancelOperationResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result =
            cancel_operation_core(&self.state, &user, request.org_id, request.operation_id)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(CancelOperationResponse {
            operation: Some(proto_operation(result.operation)).into(),
            already_cancelled: result.already_cancelled,
            ..Default::default()
        })
    }
}

fn proto_operation(op: OperationView) -> Operation {
    let state = match op.state {
        JobState::Pending => OperationState::OPERATION_STATE_PENDING,
        JobState::Running => OperationState::OPERATION_STATE_RUNNING,
        JobState::Completed => OperationState::OPERATION_STATE_COMPLETED,
        JobState::Failed => OperationState::OPERATION_STATE_FAILED,
        JobState::Cancelled => OperationState::OPERATION_STATE_CANCELLED,
    };
    let disk_state = match op.disk_state {
        DomainDiskState::Intact => OperationDiskState::OPERATION_DISK_STATE_INTACT,
        DomainDiskState::Unchanged => OperationDiskState::OPERATION_DISK_STATE_UNCHANGED,
        DomainDiskState::PartiallyWritten => {
            OperationDiskState::OPERATION_DISK_STATE_PARTIALLY_WRITTEN
        }
        DomainDiskState::Unknown => OperationDiskState::OPERATION_DISK_STATE_UNKNOWN,
    };
    Operation {
        id: op.id,
        kind: op.kind,
        subject_id: op.subject_id,
        environment_id: op.environment_id.unwrap_or_default(),
        environment_name: op.environment_name.unwrap_or_default(),
        state: state.into(),
        last_completed_step: op.last_completed_step.unwrap_or_default(),
        current_step: op.current_step,
        last_progress_at: Some(timestamp(op.last_progress_at)).into(),
        disk_state: disk_state.into(),
        safe_next_actions: op
            .safe_next_actions
            .into_iter()
            .map(|a| a.as_str().to_owned())
            .collect(),
        failure_code: op.failure_code.unwrap_or_default(),
        last_error: op.last_error.unwrap_or_default(),
        attempts: op.attempts,
        max_attempts: op.max_attempts,
        created_at: Some(timestamp(op.created_at)).into(),
        updated_at: Some(timestamp(op.updated_at)).into(),
        completed_at: op.completed_at.map(timestamp).into(),
        ..Default::default()
    }
}

fn timestamp(at: OffsetDateTime) -> Timestamp {
    Timestamp {
        seconds: at.unix_timestamp(),
        nanos: i32::try_from(at.nanosecond()).unwrap_or(0),
        ..Default::default()
    }
}
