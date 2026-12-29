//! Connect-RPC adapter for hosted disk snapshots.

use std::sync::Arc;

use buffa_types::Timestamp;
use codewire_orchestration_core::snapshot_records::LiveCheckpointMetadata;
use codewire_proto::codewire::v1::{
    CreateSnapshotRequest, CreateSnapshotResponse, DeleteSnapshotRequest, DeleteSnapshotResponse,
    GetSnapshotRequest, GetSnapshotResponse, ListSnapshotsRequest, ListSnapshotsResponse,
    RenameSnapshotRequest, RenameSnapshotResponse, Snapshot, SnapshotLiveCheckpoint,
    SnapshotService, SnapshotState,
};
use codewire_server_core::connect::{auth_context, auth_user, rpc_app_error};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
use time::OffsetDateTime;

use crate::api::ApiState;
use crate::api::snapshots::{
    SnapshotRow, create_snapshot_core, delete_snapshot_core, get_snapshot_core,
    list_snapshots_core, rename_snapshot_core,
};

pub fn router(state: ApiState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(SnapshotConnectService { state }))
}

struct SnapshotConnectService {
    state: ApiState,
}

#[allow(refining_impl_trait)]
impl SnapshotService for SnapshotConnectService {
    async fn create_snapshot(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CreateSnapshotRequest>,
    ) -> ServiceResult<CreateSnapshotResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let outcome = Box::pin(create_snapshot_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.name,
        ))
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let taken = crate::audit::What::Lifecycle(crate::audit::Lifecycle::SnapshotTaken {
            snapshot: outcome.snapshot.name.clone(),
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
        connectrpc::Response::ok(CreateSnapshotResponse {
            snapshot: Some(self.proto_snapshot(outcome.snapshot)).into(),
            operation_id: outcome.operation_id.unwrap_or_default(),
            ..Default::default()
        })
    }

    async fn list_snapshots(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListSnapshotsRequest>,
    ) -> ServiceResult<ListSnapshotsResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let rows = list_snapshots_core(&self.state, &user, request.org_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListSnapshotsResponse {
            snapshots: rows
                .into_iter()
                .map(|row| self.proto_snapshot(row))
                .collect(),
            ..Default::default()
        })
    }

    async fn get_snapshot(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetSnapshotRequest>,
    ) -> ServiceResult<GetSnapshotResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let row = get_snapshot_core(&self.state, &user, request.org_id, request.snapshot_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetSnapshotResponse {
            snapshot: Some(self.proto_snapshot(row)).into(),
            ..Default::default()
        })
    }

    async fn rename_snapshot(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RenameSnapshotRequest>,
    ) -> ServiceResult<RenameSnapshotResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let row = rename_snapshot_core(
            &self.state,
            &user,
            request.org_id,
            request.snapshot_id,
            request.name,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(RenameSnapshotResponse {
            snapshot: Some(self.proto_snapshot(row)).into(),
            ..Default::default()
        })
    }

    async fn delete_snapshot(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DeleteSnapshotRequest>,
    ) -> ServiceResult<DeleteSnapshotResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let row = delete_snapshot_core(&self.state, &user, request.org_id, request.snapshot_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(DeleteSnapshotResponse {
            snapshot: Some(self.proto_snapshot(row)).into(),
            ..Default::default()
        })
    }
}

impl SnapshotConnectService {
    fn proto_snapshot(&self, row: SnapshotRow) -> Snapshot {
        let current_runtime_digest = self
            .state
            .sandbox_cfg
            .standard_runtime
            .as_ref()
            .and_then(|runtime| runtime.runtime_image_digest());
        proto_snapshot(row, current_runtime_digest)
    }
}

fn proto_state(state: &str) -> SnapshotState {
    match state {
        "capturing" => SnapshotState::Capturing,
        "ready" => SnapshotState::Ready,
        "failed" => SnapshotState::Failed,
        "deleting" => SnapshotState::Deleting,
        _ => SnapshotState::Unspecified,
    }
}

fn proto_timestamp(value: OffsetDateTime) -> Timestamp {
    Timestamp::from_unix(value.unix_timestamp(), value.nanosecond() as i32)
}

fn proto_snapshot(row: SnapshotRow, current_runtime_digest: Option<&str>) -> Snapshot {
    let live_checkpoint = row
        .live_checkpoint_record
        .as_ref()
        .and_then(LiveCheckpointMetadata::from_metadata_json)
        .map(|meta| {
            let (restorable_live, unavailable_reason) =
                match meta.runtime_live_restore_status(current_runtime_digest) {
                    Ok(()) => (true, String::new()),
                    Err(reason) => (false, reason.to_owned()),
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
    Snapshot {
        id: row.id,
        org_id: row.org_id,
        name: row.name,
        source_environment_id: row.source_environment_id,
        state: proto_state(&row.state).into(),
        failure_code: row.failure_code,
        size_bytes: row.size_bytes,
        created_at: Some(proto_timestamp(row.created_at)).into(),
        last_used_at: Some(proto_timestamp(row.last_used_at)).into(),
        has_live_checkpoint: live_checkpoint.is_some(),
        live_checkpoint: live_checkpoint.into(),
        region: row.region,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_row(live_checkpoint_record: Option<serde_json::Value>) -> SnapshotRow {
        let now = OffsetDateTime::now_utc();
        SnapshotRow {
            id: "snap-1".to_owned(),
            org_id: "org-1".to_owned(),
            source_environment_id: "env-1".to_owned(),
            name: "before".to_owned(),
            state: "ready".to_owned(),
            failure_code: None,
            size_bytes: Some(60 << 30),
            live_checkpoint_record,
            region: "eu".to_owned(),
            cell_id: "eu-1".to_owned(),
            created_at: now,
            last_used_at: now,
        }
    }

    #[test]
    fn proto_snapshot_maps_disk_only_and_live_checkpoint_compatibility() {
        let disk_only = proto_snapshot(sample_row(None), None);
        assert!(!disk_only.has_live_checkpoint);
        assert!(disk_only.live_checkpoint.as_option().is_none());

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

        let compatible = proto_snapshot(sample_row(Some(meta.clone())), Some(&digest_a));
        assert!(compatible.has_live_checkpoint);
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

        let mismatch = proto_snapshot(sample_row(Some(meta.clone())), Some(&digest_b));
        assert!(mismatch.has_live_checkpoint);
        let ckpt = mismatch
            .live_checkpoint
            .as_option()
            .expect("live_checkpoint populated");
        assert!(!ckpt.restorable_live);
        assert_eq!(
            ckpt.live_restore_unavailable_reason,
            "runtime_image_digest_mismatch"
        );

        let no_runtime = proto_snapshot(sample_row(Some(meta)), None);
        assert!(no_runtime.has_live_checkpoint);
        let ckpt = no_runtime
            .live_checkpoint
            .as_option()
            .expect("live_checkpoint populated");
        assert!(!ckpt.restorable_live);
        assert_eq!(
            ckpt.live_restore_unavailable_reason,
            "standard_runtime_unavailable"
        );
    }
}
