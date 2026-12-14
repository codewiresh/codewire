//! Client trait and mTLS Connect client for `codewire.internal.v1.CellControlService`.
//!
//! Remote execution cells use [`CellControlClient`] (backed in production by
//! [`ConnectCellControlClient`] over `ConnectOriginTransport` with a mounted
//! client certificate) to report environment state transitions, snapshot and
//! checkpoint metadata, usage ledger heartbeats, and to query authoritative
//! environment existence for the partition-safe orphan sweeper.

use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use buffa_types::google::protobuf::Timestamp;
use chrono::{DateTime, Utc};
use codewire_proto::codewire::internal::v1::{
    CellControlServiceClient, CellUsageSample, LookupEnvironmentExistenceRequest,
    ReportCheckpointMetadataRequest, ReportEnvironmentStateRequest, ReportSnapshotMetadataRequest,
    ReportUsageLedgerRequest,
};
use codewire_tls::ConnectOriginTransport;
use connectrpc::client::ClientConfig;
use connectrpc::{ConnectError, ErrorCode};

use super::{
    CellControlError, CellEnvironmentExistence, CellEnvironmentState, CheckpointMetadataReport,
    EnvironmentExistenceRecord, EnvironmentStateOutcome, EnvironmentStateReport,
    SnapshotMetadataReport, UsageLedgerSample,
};

/// Default per-RPC timeout for cross-region Cell-Control calls.
pub const DEFAULT_CELL_CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

/// Client abstraction consumed by execution-cell loops and workers.
#[async_trait]
pub trait CellControlClient: Send + Sync {
    async fn report_environment_state(
        &self,
        report: EnvironmentStateReport,
    ) -> Result<EnvironmentStateOutcome, CellControlError>;

    async fn lookup_environment_existence(
        &self,
        environment_ids: &[String],
    ) -> Result<Vec<EnvironmentExistenceRecord>, CellControlError>;

    async fn report_snapshot_metadata(
        &self,
        report: SnapshotMetadataReport,
    ) -> Result<bool, CellControlError>;

    async fn report_checkpoint_metadata(
        &self,
        report: CheckpointMetadataReport,
    ) -> Result<bool, CellControlError>;

    async fn report_usage_ledger(
        &self,
        samples: &[UsageLedgerSample],
    ) -> Result<u32, CellControlError>;
}

/// Concrete mTLS Connect-RPC client for EU `CellControlService`.
#[derive(Clone)]
pub struct ConnectCellControlClient {
    client: CellControlServiceClient<ConnectOriginTransport>,
}

impl std::fmt::Debug for ConnectCellControlClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConnectCellControlClient([redacted])")
    }
}

impl ConnectCellControlClient {
    /// Constructs a client from mounted CA roots and client mTLS certificate +
    /// key files, reread on every connection for zero-downtime cert rotation.
    pub fn from_mtls_files(
        origin: &str,
        ca_roots: &Path,
        client_cert: &Path,
        client_key: &Path,
        timeout: Duration,
    ) -> Result<Self, CellControlError> {
        let transport = ConnectOriginTransport::for_origin(origin, ca_roots)
            .and_then(|transport| transport.with_client_identity(client_cert, client_key))
            .map_err(|error| {
                CellControlError::InvalidArgument(format!(
                    "invalid cell-control mTLS config: {error}"
                ))
            })?;
        Self::from_transport(origin, transport, timeout)
    }

    /// Constructs a client from a pre-configured [`ConnectOriginTransport`].
    pub fn from_transport(
        origin: &str,
        transport: ConnectOriginTransport,
        timeout: Duration,
    ) -> Result<Self, CellControlError> {
        let uri: axum::http::Uri = origin.parse().map_err(|_| {
            CellControlError::InvalidArgument("invalid cell-control origin URI".to_owned())
        })?;
        let config = ClientConfig::new(uri).with_default_timeout(timeout);
        Ok(Self {
            client: CellControlServiceClient::new(transport, config),
        })
    }
}

fn utc_to_timestamp(ts: DateTime<Utc>) -> Timestamp {
    Timestamp {
        seconds: ts.timestamp(),
        nanos: i32::try_from(ts.timestamp_subsec_nanos()).unwrap_or(0),
        ..Default::default()
    }
}

fn from_connect_error(error: ConnectError) -> CellControlError {
    let message = error
        .message
        .as_deref()
        .unwrap_or("cell-control call failed")
        .to_owned();
    match error.code {
        ErrorCode::Unauthenticated => CellControlError::Unauthenticated,
        ErrorCode::PermissionDenied => CellControlError::PermissionDenied,
        ErrorCode::NotFound => CellControlError::NotFound,
        ErrorCode::InvalidArgument => CellControlError::InvalidArgument(message),
        ErrorCode::Unavailable | ErrorCode::DeadlineExceeded | ErrorCode::Canceled => {
            CellControlError::Unavailable(message)
        }
        ErrorCode::Internal => CellControlError::Internal(message),
        _ => CellControlError::Transport(message),
    }
}

#[async_trait]
impl CellControlClient for ConnectCellControlClient {
    async fn report_environment_state(
        &self,
        report: EnvironmentStateReport,
    ) -> Result<EnvironmentStateOutcome, CellControlError> {
        let request = ReportEnvironmentStateRequest {
            environment_id: report.environment_id,
            operation_generation: report.operation_generation,
            state: report.state.to_proto().into(),
            error_reason: report.error_reason.unwrap_or_default(),
            recoverable: report.recoverable,
            observed_at: Some(utc_to_timestamp(report.observed_at)).into(),
            ..Default::default()
        };
        let response = self
            .client
            .report_environment_state(request)
            .await
            .map_err(from_connect_error)?
            .into_owned();

        let proto_state = response.current_state.as_known().ok_or_else(|| {
            CellControlError::Internal("server returned unknown environment state".to_owned())
        })?;
        let current_state = CellEnvironmentState::from_proto(proto_state)?;

        Ok(EnvironmentStateOutcome {
            current_state,
            operation_generation: response.operation_generation,
            applied: response.applied,
        })
    }

    async fn lookup_environment_existence(
        &self,
        environment_ids: &[String],
    ) -> Result<Vec<EnvironmentExistenceRecord>, CellControlError> {
        let request = LookupEnvironmentExistenceRequest {
            environment_ids: environment_ids.to_vec(),
            ..Default::default()
        };
        let response = self
            .client
            .lookup_environment_existence(request)
            .await
            .map_err(from_connect_error)?
            .into_owned();

        let mut records = Vec::with_capacity(response.results.len());
        for item in response.results {
            let proto_existence = item.existence.as_known().ok_or_else(|| {
                CellControlError::Internal("server returned unknown existence enum".to_owned())
            })?;
            let existence = CellEnvironmentExistence::from_proto(proto_existence)?;
            let state = match item.state.as_known() {
                Some(codewire_proto::codewire::internal::v1::CellEnvironmentState::Unspecified)
                | None => None,
                Some(known) => Some(CellEnvironmentState::from_proto(known)?),
            };
            records.push(EnvironmentExistenceRecord {
                environment_id: item.environment_id,
                existence,
                state,
                operation_generation: item.operation_generation,
            });
        }
        Ok(records)
    }

    async fn report_snapshot_metadata(
        &self,
        report: SnapshotMetadataReport,
    ) -> Result<bool, CellControlError> {
        let request = ReportSnapshotMetadataRequest {
            snapshot_id: report.snapshot_id,
            state: report.state.to_proto().into(),
            size_bytes: report.size_bytes,
            failure_code: report.failure_code.unwrap_or_default(),
            observed_at: Some(utc_to_timestamp(report.observed_at)).into(),
            ..Default::default()
        };
        let response = self
            .client
            .report_snapshot_metadata(request)
            .await
            .map_err(from_connect_error)?
            .into_owned();
        Ok(response.applied)
    }

    async fn report_checkpoint_metadata(
        &self,
        report: CheckpointMetadataReport,
    ) -> Result<bool, CellControlError> {
        let request = ReportCheckpointMetadataRequest {
            checkpoint_id: report.checkpoint_id,
            state: report.state.to_proto().into(),
            size_bytes: report.size_bytes,
            failure_code: report.failure_code.unwrap_or_default(),
            live_checkpoint_record_json: report.live_checkpoint_record_json.unwrap_or_default(),
            observed_at: Some(utc_to_timestamp(report.observed_at)).into(),
            ..Default::default()
        };
        let response = self
            .client
            .report_checkpoint_metadata(request)
            .await
            .map_err(from_connect_error)?
            .into_owned();
        Ok(response.applied)
    }

    async fn report_usage_ledger(
        &self,
        samples: &[UsageLedgerSample],
    ) -> Result<u32, CellControlError> {
        let proto_samples = samples
            .iter()
            .map(|sample| CellUsageSample {
                environment_id: sample.environment_id.clone(),
                running_seconds_delta: sample.running_seconds_delta,
                observed_at: Some(utc_to_timestamp(sample.observed_at)).into(),
                idempotency_key: sample.idempotency_key.clone(),
                ..Default::default()
            })
            .collect();
        let request = ReportUsageLedgerRequest {
            samples: proto_samples,
            ..Default::default()
        };
        let response = self
            .client
            .report_usage_ledger(request)
            .await
            .map_err(from_connect_error)?
            .into_owned();
        Ok(response.accepted_count)
    }
}
