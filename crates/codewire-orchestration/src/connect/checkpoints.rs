//! Connect-RPC adapter for hosted per-Sandbox VM checkpoints (#6819).

use std::sync::Arc;

use buffa_types::Timestamp;
use codewire_orchestration_core::sandbox::template::RUNTIME_PROFILE_METAL_V2;
use codewire_orchestration_core::snapshot_records::LiveCheckpointMetadata;
use codewire_proto::codewire::v1::{
    Checkpoint, CheckpointRestoreOperation, CheckpointRestoreState, CheckpointService,
    CheckpointState, CreateCheckpointRequest, CreateCheckpointResponse, DeleteCheckpointRequest,
    DeleteCheckpointResponse, GetCheckpointRequest, GetCheckpointResponse,
    GetCheckpointRestoreOperationRequest, GetCheckpointRestoreOperationResponse,
    ListCheckpointsRequest, ListCheckpointsResponse, RestoreCheckpointRequest,
    RestoreCheckpointResponse, SnapshotLiveCheckpoint,
};
use codewire_server_core::connect::{auth_context, auth_user, rpc_app_error};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
use time::OffsetDateTime;

use crate::api::ApiState;
use crate::api::checkpoints::{
    CheckpointRestoreOperationRow, CheckpointRow, create_checkpoint_core, delete_checkpoint_core,
    get_checkpoint_core, get_checkpoint_restore_operation_core, list_checkpoints_core,
    restore_checkpoint_core,
};

pub fn router(state: ApiState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(CheckpointConnectService { state }))
}

struct CheckpointConnectService {
    state: ApiState,
}

#[allow(refining_impl_trait)]
impl CheckpointService for CheckpointConnectService {
    async fn create_checkpoint(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CreateCheckpointRequest>,
    ) -> ServiceResult<CreateCheckpointResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let row = Box::pin(create_checkpoint_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.name,
        ))
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let taken = crate::audit::What::Lifecycle(crate::audit::Lifecycle::CheckpointTaken {
            checkpoint: row.name.clone(),
        });
        super::audit::record_action(
            &self.state.pool,
            auth_context(&ctx).ok(),
            &user,
            request.org_id,
            request.environment_id,
            taken,
        )
        .await;
        let runtime_profile = self
            .environment_runtime_profile(request.org_id, request.environment_id)
            .await;
        connectrpc::Response::ok(CreateCheckpointResponse {
            checkpoint: Some(self.proto_checkpoint(row, runtime_profile.as_deref())).into(),
            ..Default::default()
        })
    }

    async fn list_checkpoints(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListCheckpointsRequest>,
    ) -> ServiceResult<ListCheckpointsResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let rows =
            list_checkpoints_core(&self.state, &user, request.org_id, request.environment_id)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        let runtime_profile = self
            .environment_runtime_profile(request.org_id, request.environment_id)
            .await;
        connectrpc::Response::ok(ListCheckpointsResponse {
            checkpoints: rows
                .into_iter()
                .map(|row| self.proto_checkpoint(row, runtime_profile.as_deref()))
                .collect(),
            ..Default::default()
        })
    }

    async fn get_checkpoint(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetCheckpointRequest>,
    ) -> ServiceResult<GetCheckpointResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let row = get_checkpoint_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.checkpoint_id,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let runtime_profile = self
            .environment_runtime_profile(request.org_id, request.environment_id)
            .await;
        connectrpc::Response::ok(GetCheckpointResponse {
            checkpoint: Some(self.proto_checkpoint(row, runtime_profile.as_deref())).into(),
            ..Default::default()
        })
    }

    async fn restore_checkpoint(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RestoreCheckpointRequest>,
    ) -> ServiceResult<RestoreCheckpointResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let op = Box::pin(restore_checkpoint_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.checkpoint_id,
            request.confirm_discard_state,
            request.allow_cold_fallback,
        ))
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(RestoreCheckpointResponse {
            operation: Some(proto_restore_operation(op)).into(),
            ..Default::default()
        })
    }

    async fn get_checkpoint_restore_operation(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetCheckpointRestoreOperationRequest>,
    ) -> ServiceResult<GetCheckpointRestoreOperationResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let op = get_checkpoint_restore_operation_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.operation_id,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetCheckpointRestoreOperationResponse {
            operation: Some(proto_restore_operation(op)).into(),
            ..Default::default()
        })
    }

    async fn delete_checkpoint(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DeleteCheckpointRequest>,
    ) -> ServiceResult<DeleteCheckpointResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let row = delete_checkpoint_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.checkpoint_id,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let runtime_profile = self
            .environment_runtime_profile(request.org_id, request.environment_id)
            .await;
        connectrpc::Response::ok(DeleteCheckpointResponse {
            checkpoint: Some(self.proto_checkpoint(row, runtime_profile.as_deref())).into(),
            ..Default::default()
        })
    }
}

impl CheckpointConnectService {
    async fn environment_runtime_profile(
        &self,
        org_id: &str,
        environment_id: &str,
    ) -> Option<String> {
        sqlx::query_scalar("SELECT runtime_profile FROM environments WHERE id = $1 AND org_id = $2")
            .bind(environment_id)
            .bind(org_id)
            .fetch_optional(&self.state.pool)
            .await
            .ok()
            .flatten()
    }

    fn proto_checkpoint(&self, row: CheckpointRow, runtime_profile: Option<&str>) -> Checkpoint {
        let current_runtime_digest = self
            .state
            .sandbox_cfg
            .standard_runtime
            .as_ref()
            .and_then(|runtime| runtime.runtime_image_digest());
        proto_checkpoint(row, runtime_profile, current_runtime_digest)
    }
}

fn proto_state(state: &str) -> CheckpointState {
    match state {
        "capturing" => CheckpointState::Capturing,
        "ready" => CheckpointState::Ready,
        "failed" => CheckpointState::Failed,
        "deleting" => CheckpointState::Deleting,
        _ => CheckpointState::Unspecified,
    }
}

fn proto_timestamp(value: OffsetDateTime) -> Timestamp {
    Timestamp::from_unix(
        value.unix_timestamp(),
        i32::try_from(value.nanosecond()).unwrap_or(0),
    )
}

fn proto_checkpoint(
    row: CheckpointRow,
    runtime_profile: Option<&str>,
    current_runtime_digest: Option<&str>,
) -> Checkpoint {
    let live_checkpoint = row
        .live_checkpoint_record
        .as_ref()
        .and_then(LiveCheckpointMetadata::from_metadata_json)
        .map(|meta| {
            // Metal V2 checkpoints record the worker's local runtime digest
            // rather than the K8s `standard` pod-runtime OCI digest; match
            // `plan_checkpoint_live_restore` so live checkpoints are not
            // misclassified as cold-only.
            let (restorable_live, unavailable_reason) =
                if runtime_profile == Some(RUNTIME_PROFILE_METAL_V2) {
                    (true, String::new())
                } else {
                    match meta.runtime_live_restore_status(current_runtime_digest) {
                        Ok(()) => (true, String::new()),
                        Err(reason) => (false, reason.to_owned()),
                    }
                };
            SnapshotLiveCheckpoint {
                memory_bytes: meta.memory_bytes,
                vcpu_count: u32::from(meta.vcpu_count),
                memory_mib: meta.memory_mib,
                disk_gib: meta.disk_gib,
                restorable_live,
                live_restore_unavailable_reason: unavailable_reason,
                ..Default::default()
            }
        });
    Checkpoint {
        id: row.id,
        org_id: row.org_id,
        environment_id: row.environment_id,
        name: row.name,
        state: proto_state(&row.state).into(),
        failure_code: row.failure_code,
        size_bytes: row.size_bytes,
        live_checkpoint: live_checkpoint.into(),
        created_at: Some(proto_timestamp(row.created_at)).into(),
        updated_at: Some(proto_timestamp(row.updated_at)).into(),
        ..Default::default()
    }
}

fn proto_restore_state(state: &str) -> CheckpointRestoreState {
    match state {
        "pending" => CheckpointRestoreState::Pending,
        "stopping" => CheckpointRestoreState::Stopping,
        "staging" => CheckpointRestoreState::Staging,
        "restoring" => CheckpointRestoreState::Restoring,
        "succeeded" => CheckpointRestoreState::Succeeded,
        "failed" => CheckpointRestoreState::Failed,
        _ => CheckpointRestoreState::Unspecified,
    }
}

fn proto_restore_operation(row: CheckpointRestoreOperationRow) -> CheckpointRestoreOperation {
    CheckpointRestoreOperation {
        id: row.id,
        org_id: row.org_id,
        environment_id: row.environment_id,
        checkpoint_id: row.checkpoint_id,
        state: proto_restore_state(&row.state).into(),
        previous_state: row.previous_state,
        allow_cold_fallback: row.allow_cold_fallback,
        restored_live: row.restored_live,
        fallback_reason: row.fallback_reason,
        error_code: row.error_code,
        error_message: row.error_message,
        created_at: Some(proto_timestamp(row.created_at)).into(),
        updated_at: Some(proto_timestamp(row.updated_at)).into(),
        completed_at: row.completed_at.map(proto_timestamp).into(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_row(live_checkpoint_record: Option<serde_json::Value>) -> CheckpointRow {
        let now = OffsetDateTime::now_utc();
        CheckpointRow {
            id: "ckpt-1".to_owned(),
            org_id: "org-1".to_owned(),
            environment_id: "env-1".to_owned(),
            name: "before-refactor".to_owned(),
            state: "ready".to_owned(),
            failure_code: None,
            size_bytes: Some(60 << 30),
            live_checkpoint_record,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn proto_checkpoint_maps_metadata_and_runtime_digest_compatibility() {
        let pending = proto_checkpoint(sample_row(None), Some("standard"), None);
        assert!(pending.live_checkpoint.as_option().is_none());
        assert_eq!(pending.environment_id, "env-1");

        let digest_a = format!("sha256:{}", "a".repeat(64));
        let digest_b = format!("sha256:{}", "b".repeat(64));
        let meta = LiveCheckpointMetadata {
            restore_generation: 2,
            vmm_sha256: "1".repeat(64),
            runtime_image_digest: digest_a.clone(),
            image_disk_id: "2".repeat(64),
            build_id: "3".repeat(32),
            config_sha256: "4".repeat(64),
            state_sha256: "5".repeat(64),
            memory_bytes: 4_294_967_296,
            vcpu_count: 4,
            memory_mib: 8192,
            disk_gib: 60,
            at_unix_ms: 1_764_249_000_000,
            ca_cert_sha256: None,
        }
        .to_metadata_json();

        let compatible = proto_checkpoint(
            sample_row(Some(meta.clone())),
            Some("standard"),
            Some(&digest_a),
        );
        let ckpt = compatible
            .live_checkpoint
            .as_option()
            .expect("live_checkpoint populated");
        assert_eq!(ckpt.memory_bytes, 4_294_967_296);
        assert_eq!(ckpt.vcpu_count, 4);
        assert_eq!(ckpt.memory_mib, 8192);
        assert_eq!(ckpt.disk_gib, 60);
        assert!(ckpt.restorable_live);
        assert!(ckpt.live_restore_unavailable_reason.is_empty());

        let mismatch = proto_checkpoint(
            sample_row(Some(meta.clone())),
            Some("standard"),
            Some(&digest_b),
        );
        let ckpt = mismatch
            .live_checkpoint
            .as_option()
            .expect("live_checkpoint populated");
        assert!(!ckpt.restorable_live);
        assert_eq!(
            ckpt.live_restore_unavailable_reason,
            "runtime_image_digest_mismatch"
        );

        let no_runtime = proto_checkpoint(sample_row(Some(meta.clone())), Some("standard"), None);
        let ckpt = no_runtime
            .live_checkpoint
            .as_option()
            .expect("live_checkpoint populated");
        assert!(!ckpt.restorable_live);
        assert_eq!(
            ckpt.live_restore_unavailable_reason,
            "standard_runtime_unavailable"
        );

        // Metal V2 checkpoints remain live-restorable even when the K8s
        // standard runtime digest differs or is absent.
        for current in [Some(digest_b.as_str()), None] {
            let metal = proto_checkpoint(
                sample_row(Some(meta.clone())),
                Some(RUNTIME_PROFILE_METAL_V2),
                current,
            );
            let ckpt = metal
                .live_checkpoint
                .as_option()
                .expect("metal-v2 live_checkpoint populated");
            assert!(ckpt.restorable_live);
            assert!(ckpt.live_restore_unavailable_reason.is_empty());
        }
    }

    #[test]
    fn proto_restore_operation_maps_states_and_optional_outcomes() {
        let now = OffsetDateTime::now_utc();
        let op = proto_restore_operation(CheckpointRestoreOperationRow {
            id: "op-1".to_owned(),
            org_id: "org-1".to_owned(),
            environment_id: "env-1".to_owned(),
            checkpoint_id: "ckpt-1".to_owned(),
            state: "succeeded".to_owned(),
            previous_state: "running".to_owned(),
            allow_cold_fallback: false,
            restored_live: Some(true),
            fallback_reason: None,
            error_code: None,
            error_message: None,
            created_at: now,
            updated_at: now,
            completed_at: Some(now),
        });
        assert_eq!(op.state, CheckpointRestoreState::Succeeded);
        assert_eq!(op.restored_live, Some(true));
        assert!(op.completed_at.as_option().is_some());
    }
}
