//! Connect/gRPC server implementation of `codewire.internal.v1.CellControlService`.
//!
//! Mount [`cell_control_app`] strictly on a dedicated [`codewire_tls::PeerTlsListener`]
//! served with `into_make_service_with_connect_info::<TlsPeer>()`. Every RPC
//! reads `ConnectInfo<TlsPeer>` from the request extensions, resolves
//! `caller_cell_id` from the verified client certificate via
//! [`CellIdentityAuthorizer`], and passes that `CellId` to [`CellControlStore`].
//! If `ConnectInfo<TlsPeer>` is absent (for example due to misconfiguration),
//! every RPC fails closed with `UNAUTHENTICATED`.

use std::sync::Arc;

use axum::extract::ConnectInfo;
use buffa_types::google::protobuf::Timestamp;
use codewire_proto::codewire::internal::v1::{
    CellControlService, CellEnvironmentExistenceResult, CellEnvironmentState as ProtoEnvState,
    LookupEnvironmentExistenceRequest, LookupEnvironmentExistenceResponse,
    ReportCheckpointMetadataRequest, ReportCheckpointMetadataResponse,
    ReportEnvironmentStateRequest, ReportEnvironmentStateResponse, ReportSnapshotMetadataRequest,
    ReportSnapshotMetadataResponse, ReportUsageLedgerRequest, ReportUsageLedgerResponse,
};
use codewire_tls::TlsPeer;
use connectrpc::{ConnectError, RequestContext, ServiceRequest, ServiceResult};
use time::OffsetDateTime;

use super::identity::CellIdentityAuthorizer;
use super::store::{CellControlStore, validate_artifact_metadata};
use super::{
    CellArtifactState, CellControlError, CellEnvironmentState, CellId, CheckpointMetadataReport,
    EnvironmentStateReport, MAX_EXISTENCE_LOOKUP_IDS, MAX_USAGE_SAMPLES, SnapshotMetadataReport,
    UsageLedgerSample,
};

/// Builds a Connect router serving `codewire.internal.v1.CellControlService`.
///
/// Must be mounted behind [`codewire_tls::PeerTlsListener`] with
/// `into_make_service_with_connect_info::<TlsPeer>()`.
pub fn cell_control_router<S>(
    store: Arc<S>,
    authorizer: Arc<CellIdentityAuthorizer>,
) -> connectrpc::Router
where
    S: CellControlStore + 'static,
{
    connectrpc::Router::new().add_service(Arc::new(CellControlConnectService { store, authorizer }))
}

/// Builds an Axum application serving only `CellControlService`.
///
/// Serve this app on [`codewire_tls::PeerTlsListener`] using
/// `app.into_make_service_with_connect_info::<TlsPeer>()`.
pub fn cell_control_app<S>(store: Arc<S>, authorizer: Arc<CellIdentityAuthorizer>) -> axum::Router
where
    S: CellControlStore + 'static,
{
    cell_control_router(store, authorizer).into_axum_router()
}

struct CellControlConnectService<S> {
    store: Arc<S>,
    authorizer: Arc<CellIdentityAuthorizer>,
}

impl<S: CellControlStore> CellControlConnectService<S> {
    fn authenticate_caller(&self, ctx: &RequestContext) -> Result<CellId, ConnectError> {
        let ConnectInfo(peer) = ctx
            .extensions()
            .get::<ConnectInfo<TlsPeer>>()
            .ok_or_else(|| ConnectError::unauthenticated("mTLS client identity is required"))?;
        self.authorizer.resolve_peer(peer).map_err(to_connect_error)
    }
}

fn to_connect_error(error: CellControlError) -> ConnectError {
    match error {
        CellControlError::Unauthenticated => {
            ConnectError::unauthenticated("caller cell is not authenticated")
        }
        CellControlError::PermissionDenied => {
            ConnectError::permission_denied("caller cell is not authorized for this resource")
        }
        CellControlError::NotFound => ConnectError::not_found("resource not found"),
        CellControlError::InvalidArgument(msg) => ConnectError::invalid_argument(msg),
        CellControlError::Unavailable(msg) | CellControlError::Transport(msg) => {
            ConnectError::unavailable(msg)
        }
        CellControlError::Internal(msg) => {
            tracing::error!(error = %msg, "cell-control internal error");
            ConnectError::internal("internal cell-control error")
        }
    }
}

fn timestamp_to_utc(ts: Option<&Timestamp>) -> Result<OffsetDateTime, ConnectError> {
    match ts {
        None => Ok(OffsetDateTime::now_utc()),
        Some(ts) => {
            let nanos = u32::try_from(ts.nanos)
                .map_err(|_| ConnectError::invalid_argument("observed_at nanos out of range"))?;
            crate::time_util::from_unix_timestamp_parts(ts.seconds, nanos)
                .ok_or_else(|| ConnectError::invalid_argument("observed_at timestamp is invalid"))
        }
    }
}

fn require_non_empty_id(value: &str, field: &str) -> Result<String, ConnectError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ConnectError::invalid_argument(format!(
            "{field} must not be empty"
        )));
    }
    Ok(trimmed.to_owned())
}

#[allow(refining_impl_trait)]
impl<S> CellControlService for CellControlConnectService<S>
where
    S: CellControlStore + 'static,
{
    async fn report_environment_state(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ReportEnvironmentStateRequest>,
    ) -> ServiceResult<ReportEnvironmentStateResponse> {
        let caller_cell = self.authenticate_caller(&ctx)?;
        let req = request.to_owned_message();
        let environment_id = require_non_empty_id(&req.environment_id, "environment_id")?;
        if req.operation_generation < 0 {
            return Err(ConnectError::invalid_argument(
                "operation_generation must be non-negative",
            ));
        }
        let proto_state = req.state.as_known().ok_or_else(|| {
            ConnectError::invalid_argument("unrecognized environment state value")
        })?;
        let state = CellEnvironmentState::from_proto(proto_state).map_err(to_connect_error)?;
        let observed_at = timestamp_to_utc(req.observed_at.as_option())?;
        let error_reason = {
            let trimmed = req.error_reason.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        };

        let report = EnvironmentStateReport {
            environment_id,
            operation_generation: req.operation_generation,
            state,
            error_reason,
            recoverable: req.recoverable,
            observed_at,
        };
        let outcome = self
            .store
            .report_environment_state(&caller_cell, &report)
            .await
            .map_err(to_connect_error)?;

        connectrpc::Response::ok(ReportEnvironmentStateResponse {
            current_state: outcome.current_state.to_proto().into(),
            operation_generation: outcome.operation_generation,
            applied: outcome.applied,
            ..Default::default()
        })
    }

    async fn lookup_environment_existence(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, LookupEnvironmentExistenceRequest>,
    ) -> ServiceResult<LookupEnvironmentExistenceResponse> {
        let caller_cell = self.authenticate_caller(&ctx)?;
        let req = request.to_owned_message();
        if req.environment_ids.len() > MAX_EXISTENCE_LOOKUP_IDS {
            return Err(ConnectError::invalid_argument(format!(
                "at most {MAX_EXISTENCE_LOOKUP_IDS} environment_ids may be queried at once"
            )));
        }
        let mut environment_ids = Vec::with_capacity(req.environment_ids.len());
        for raw_id in &req.environment_ids {
            environment_ids.push(require_non_empty_id(raw_id, "environment_id")?);
        }

        let records = self
            .store
            .lookup_environment_existence(&caller_cell, &environment_ids)
            .await
            .map_err(to_connect_error)?;

        let results = records
            .into_iter()
            .map(|rec| CellEnvironmentExistenceResult {
                environment_id: rec.environment_id,
                existence: rec.existence.to_proto().into(),
                state: rec
                    .state
                    .map_or(ProtoEnvState::Unspecified, CellEnvironmentState::to_proto)
                    .into(),
                operation_generation: rec.operation_generation,
                ..Default::default()
            })
            .collect();

        connectrpc::Response::ok(LookupEnvironmentExistenceResponse {
            results,
            ..Default::default()
        })
    }

    async fn report_snapshot_metadata(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ReportSnapshotMetadataRequest>,
    ) -> ServiceResult<ReportSnapshotMetadataResponse> {
        let caller_cell = self.authenticate_caller(&ctx)?;
        let req = request.to_owned_message();
        let snapshot_id = require_non_empty_id(&req.snapshot_id, "snapshot_id")?;
        let proto_state = req
            .state
            .as_known()
            .ok_or_else(|| ConnectError::invalid_argument("unrecognized artifact state value"))?;
        let state = CellArtifactState::from_proto(proto_state).map_err(to_connect_error)?;
        let failure_code = {
            let trimmed = req.failure_code.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        };
        validate_artifact_metadata(state, req.size_bytes, failure_code.as_deref())
            .map_err(to_connect_error)?;
        let observed_at = timestamp_to_utc(req.observed_at.as_option())?;

        let report = SnapshotMetadataReport {
            snapshot_id,
            state,
            size_bytes: req.size_bytes,
            failure_code,
            observed_at,
        };
        let applied = self
            .store
            .report_snapshot_metadata(&caller_cell, &report)
            .await
            .map_err(to_connect_error)?;

        connectrpc::Response::ok(ReportSnapshotMetadataResponse {
            applied,
            ..Default::default()
        })
    }

    async fn report_checkpoint_metadata(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ReportCheckpointMetadataRequest>,
    ) -> ServiceResult<ReportCheckpointMetadataResponse> {
        let caller_cell = self.authenticate_caller(&ctx)?;
        let req = request.to_owned_message();
        let checkpoint_id = require_non_empty_id(&req.checkpoint_id, "checkpoint_id")?;
        let proto_state = req
            .state
            .as_known()
            .ok_or_else(|| ConnectError::invalid_argument("unrecognized artifact state value"))?;
        let state = CellArtifactState::from_proto(proto_state).map_err(to_connect_error)?;
        let failure_code = {
            let trimmed = req.failure_code.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        };
        validate_artifact_metadata(state, req.size_bytes, failure_code.as_deref())
            .map_err(to_connect_error)?;
        let live_checkpoint_record_json = {
            let trimmed = req.live_checkpoint_record_json.trim();
            if trimmed.is_empty() {
                None
            } else {
                let parsed: serde_json::Value = serde_json::from_str(trimmed).map_err(|_| {
                    ConnectError::invalid_argument("live_checkpoint_record_json must be valid JSON")
                })?;
                if !parsed.is_object() {
                    return Err(ConnectError::invalid_argument(
                        "live_checkpoint_record_json must be a JSON object",
                    ));
                }
                Some(trimmed.to_owned())
            }
        };
        let observed_at = timestamp_to_utc(req.observed_at.as_option())?;

        let report = CheckpointMetadataReport {
            checkpoint_id,
            state,
            size_bytes: req.size_bytes,
            failure_code,
            live_checkpoint_record_json,
            observed_at,
        };
        let applied = self
            .store
            .report_checkpoint_metadata(&caller_cell, &report)
            .await
            .map_err(to_connect_error)?;

        connectrpc::Response::ok(ReportCheckpointMetadataResponse {
            applied,
            ..Default::default()
        })
    }

    async fn report_usage_ledger(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ReportUsageLedgerRequest>,
    ) -> ServiceResult<ReportUsageLedgerResponse> {
        let caller_cell = self.authenticate_caller(&ctx)?;
        let req = request.to_owned_message();
        if req.samples.len() > MAX_USAGE_SAMPLES {
            return Err(ConnectError::invalid_argument(format!(
                "at most {MAX_USAGE_SAMPLES} usage samples may be reported at once"
            )));
        }
        let mut samples = Vec::with_capacity(req.samples.len());
        for sample in &req.samples {
            let environment_id = require_non_empty_id(&sample.environment_id, "environment_id")?;
            let idempotency_key = require_non_empty_id(&sample.idempotency_key, "idempotency_key")?;
            if sample.running_seconds_delta < 0 {
                return Err(ConnectError::invalid_argument(
                    "running_seconds_delta must be non-negative",
                ));
            }
            let observed_at = timestamp_to_utc(sample.observed_at.as_option())?;
            samples.push(UsageLedgerSample {
                environment_id,
                running_seconds_delta: sample.running_seconds_delta,
                observed_at,
                idempotency_key,
            });
        }

        let accepted_count = self
            .store
            .report_usage_ledger(&caller_cell, &samples)
            .await
            .map_err(to_connect_error)?;

        connectrpc::Response::ok(ReportUsageLedgerResponse {
            accepted_count,
            ..Default::default()
        })
    }
}
