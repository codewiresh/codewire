//! EU canonical state store for [`super::service`].
//!
//! Every operation takes `caller_cell: &CellId` (derived exclusively from the
//! verified mTLS client certificate) and enforces `cell_id == caller_cell`
//! before reading or mutating any row.

use async_trait::async_trait;
use sqlx::{FromRow, PgPool};

use super::{
    CellArtifactState, CellControlError, CellEnvironmentExistence, CellEnvironmentState, CellId,
    CheckpointMetadataReport, EnvironmentExistenceRecord, EnvironmentStateOutcome,
    EnvironmentStateReport, SnapshotMetadataReport, UsageLedgerSample,
};

/// Canonical EU state operations invoked by `CellControlService`.
#[async_trait]
pub trait CellControlStore: Send + Sync {
    async fn report_environment_state(
        &self,
        caller_cell: &CellId,
        report: &EnvironmentStateReport,
    ) -> Result<EnvironmentStateOutcome, CellControlError>;

    async fn lookup_environment_existence(
        &self,
        caller_cell: &CellId,
        environment_ids: &[String],
    ) -> Result<Vec<EnvironmentExistenceRecord>, CellControlError>;

    async fn report_snapshot_metadata(
        &self,
        caller_cell: &CellId,
        report: &SnapshotMetadataReport,
    ) -> Result<bool, CellControlError>;

    async fn report_checkpoint_metadata(
        &self,
        caller_cell: &CellId,
        report: &CheckpointMetadataReport,
    ) -> Result<bool, CellControlError>;

    async fn report_usage_ledger(
        &self,
        caller_cell: &CellId,
        samples: &[UsageLedgerSample],
    ) -> Result<u32, CellControlError>;
}

/// Postgres-backed [`CellControlStore`] operating directly on EU `codewire-db`.
///
/// Only EU `codewire-orchestration` constructs this store; remote execution
/// cells never hold EU database credentials.
#[derive(Clone, Debug)]
pub struct PgCellControlStore {
    pool: PgPool,
}

impl PgCellControlStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(Debug, FromRow)]
struct EnvironmentOwnershipRow {
    cell_id: String,
    state: String,
    environment_operation_generation: i64,
}

#[derive(Debug, FromRow)]
struct EnvironmentLookupRow {
    id: String,
    cell_id: String,
    state: String,
    recoverable: bool,
    environment_operation_generation: i64,
}

#[derive(Debug, FromRow)]
struct CellOwnershipRow {
    cell_id: String,
}

fn db_unavailable(error: sqlx::Error) -> CellControlError {
    tracing::warn!(%error, "cell-control database operation failed");
    CellControlError::Unavailable("primary database is unavailable".to_owned())
}

#[async_trait]
impl CellControlStore for PgCellControlStore {
    async fn report_environment_state(
        &self,
        caller_cell: &CellId,
        report: &EnvironmentStateReport,
    ) -> Result<EnvironmentStateOutcome, CellControlError> {
        let mut tx = self.pool.begin().await.map_err(db_unavailable)?;

        let row: Option<EnvironmentOwnershipRow> = sqlx::query_as(
            r#"
            SELECT cell_id, state, environment_operation_generation
            FROM public.environments
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(&report.environment_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_unavailable)?;

        let Some(row) = row else {
            return Err(CellControlError::NotFound);
        };
        if row.cell_id != caller_cell.as_str() {
            return Err(CellControlError::PermissionDenied);
        }

        if report.operation_generation < row.environment_operation_generation {
            let current_state = CellEnvironmentState::from_db_str(&row.state)?;
            tx.commit().await.map_err(db_unavailable)?;
            return Ok(EnvironmentStateOutcome {
                current_state,
                operation_generation: row.environment_operation_generation,
                applied: false,
            });
        }

        let observed_naive = crate::time_util::to_primitive_utc(report.observed_at);
        let state_str = report.state.as_db_str();
        sqlx::query(
            r#"
            UPDATE public.environments
            SET state = $1,
                error_reason = $2,
                recoverable = $3,
                environment_operation_generation = $4,
                state_changed_at = $5,
                started_at = CASE
                    WHEN $1 = 'running' AND started_at IS NULL THEN $5
                    ELSE started_at
                END,
                stopped_at = CASE
                    WHEN $1 = 'stopped' THEN $5
                    ELSE stopped_at
                END,
                destroyed_at = CASE
                    WHEN $1 = 'destroyed' THEN $5
                    ELSE destroyed_at
                END
            WHERE id = $6 AND cell_id = $7
            "#,
        )
        .bind(state_str)
        .bind(report.error_reason.as_deref())
        .bind(report.recoverable)
        .bind(report.operation_generation)
        .bind(observed_naive)
        .bind(&report.environment_id)
        .bind(caller_cell.as_str())
        .execute(&mut *tx)
        .await
        .map_err(db_unavailable)?;

        tx.commit().await.map_err(db_unavailable)?;
        Ok(EnvironmentStateOutcome {
            current_state: report.state,
            operation_generation: report.operation_generation,
            applied: true,
        })
    }

    async fn lookup_environment_existence(
        &self,
        caller_cell: &CellId,
        environment_ids: &[String],
    ) -> Result<Vec<EnvironmentExistenceRecord>, CellControlError> {
        if environment_ids.is_empty() {
            return Ok(Vec::new());
        }

        let rows: Vec<EnvironmentLookupRow> = sqlx::query_as(
            r#"
            SELECT id, cell_id, state, recoverable, environment_operation_generation
            FROM public.environments
            WHERE id = ANY($1)
            "#,
        )
        .bind(environment_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(db_unavailable)?;

        let mut by_id = std::collections::HashMap::with_capacity(rows.len());
        for row in rows {
            if row.cell_id != caller_cell.as_str() {
                return Err(CellControlError::PermissionDenied);
            }
            by_id.insert(row.id.clone(), row);
        }

        let mut results = Vec::with_capacity(environment_ids.len());
        for env_id in environment_ids {
            match by_id.get(env_id) {
                Some(row) => {
                    let state = CellEnvironmentState::from_db_str(&row.state)?;
                    results.push(EnvironmentExistenceRecord {
                        environment_id: env_id.clone(),
                        existence: state.to_existence(row.recoverable),
                        state: Some(state),
                        operation_generation: row.environment_operation_generation,
                    });
                }
                None => {
                    results.push(EnvironmentExistenceRecord {
                        environment_id: env_id.clone(),
                        existence: CellEnvironmentExistence::NotFound,
                        state: None,
                        operation_generation: 0,
                    });
                }
            }
        }
        Ok(results)
    }

    async fn report_snapshot_metadata(
        &self,
        caller_cell: &CellId,
        report: &SnapshotMetadataReport,
    ) -> Result<bool, CellControlError> {
        let mut tx = self.pool.begin().await.map_err(db_unavailable)?;

        let row: Option<CellOwnershipRow> = sqlx::query_as(
            r#"
            SELECT cell_id
            FROM public.hosted_snapshots
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(&report.snapshot_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_unavailable)?;

        let Some(row) = row else {
            return Err(CellControlError::NotFound);
        };
        if row.cell_id != caller_cell.as_str() {
            return Err(CellControlError::PermissionDenied);
        }

        let result = sqlx::query(
            r#"
            UPDATE public.hosted_snapshots
            SET state = $1,
                size_bytes = COALESCE($2, size_bytes),
                failure_code = $3,
                updated_at = $4
            WHERE id = $5 AND cell_id = $6
            "#,
        )
        .bind(report.state.as_db_str())
        .bind(report.size_bytes)
        .bind(report.failure_code.as_deref())
        .bind(report.observed_at)
        .bind(&report.snapshot_id)
        .bind(caller_cell.as_str())
        .execute(&mut *tx)
        .await
        .map_err(db_unavailable)?;

        tx.commit().await.map_err(db_unavailable)?;
        Ok(result.rows_affected() > 0)
    }

    async fn report_checkpoint_metadata(
        &self,
        caller_cell: &CellId,
        report: &CheckpointMetadataReport,
    ) -> Result<bool, CellControlError> {
        let mut tx = self.pool.begin().await.map_err(db_unavailable)?;

        let row: Option<CellOwnershipRow> = sqlx::query_as(
            r#"
            SELECT cell_id
            FROM public.environment_checkpoints
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(&report.checkpoint_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_unavailable)?;

        let Some(row) = row else {
            return Err(CellControlError::NotFound);
        };
        if row.cell_id != caller_cell.as_str() {
            return Err(CellControlError::PermissionDenied);
        }

        let live_record: Option<serde_json::Value> = match &report.live_checkpoint_record_json {
            Some(raw) => Some(serde_json::from_str(raw).map_err(|_| {
                CellControlError::InvalidArgument(
                    "live_checkpoint_record_json must be a JSON object".to_owned(),
                )
            })?),
            None => None,
        };

        let result = sqlx::query(
            r#"
            UPDATE public.environment_checkpoints
            SET state = $1,
                size_bytes = COALESCE($2, size_bytes),
                failure_code = $3,
                live_checkpoint_record = COALESCE($4, live_checkpoint_record),
                updated_at = $5
            WHERE id = $6 AND cell_id = $7
            "#,
        )
        .bind(report.state.as_db_str())
        .bind(report.size_bytes)
        .bind(report.failure_code.as_deref())
        .bind(live_record)
        .bind(report.observed_at)
        .bind(&report.checkpoint_id)
        .bind(caller_cell.as_str())
        .execute(&mut *tx)
        .await
        .map_err(db_unavailable)?;

        tx.commit().await.map_err(db_unavailable)?;
        Ok(result.rows_affected() > 0)
    }

    async fn report_usage_ledger(
        &self,
        caller_cell: &CellId,
        samples: &[UsageLedgerSample],
    ) -> Result<u32, CellControlError> {
        if samples.is_empty() {
            return Ok(0);
        }

        let mut tx = self.pool.begin().await.map_err(db_unavailable)?;
        let mut accepted: u32 = 0;

        for sample in samples {
            let row: Option<CellOwnershipRow> = sqlx::query_as(
                r#"
                SELECT cell_id
                FROM public.environments
                WHERE id = $1
                FOR UPDATE
                "#,
            )
            .bind(&sample.environment_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_unavailable)?;

            let Some(row) = row else {
                return Err(CellControlError::NotFound);
            };
            if row.cell_id != caller_cell.as_str() {
                return Err(CellControlError::PermissionDenied);
            }

            let delta = i32::try_from(sample.running_seconds_delta).map_err(|_| {
                CellControlError::InvalidArgument(
                    "running_seconds_delta exceeds i32 range".to_owned(),
                )
            })?;
            sqlx::query(
                r#"
                UPDATE public.environments
                SET total_running_seconds = total_running_seconds + $1,
                    last_billing_event_at = GREATEST(
                        COALESCE(last_billing_event_at, $2),
                        $2
                    )
                WHERE id = $3 AND cell_id = $4
                "#,
            )
            .bind(delta)
            .bind(crate::time_util::to_primitive_utc(sample.observed_at))
            .bind(&sample.environment_id)
            .bind(caller_cell.as_str())
            .execute(&mut *tx)
            .await
            .map_err(db_unavailable)?;

            accepted = accepted.saturating_add(1);
        }

        tx.commit().await.map_err(db_unavailable)?;
        Ok(accepted)
    }
}

/// Validates artifact state/failure_code/size_bytes invariants shared by
/// snapshots and checkpoints (`0009_hosted_snapshots.sql` and
/// `0099_hosted_checkpoints_and_restores.sql`).
pub(crate) fn validate_artifact_metadata(
    state: CellArtifactState,
    size_bytes: Option<i64>,
    failure_code: Option<&str>,
) -> Result<(), CellControlError> {
    if let Some(size) = size_bytes
        && size < 0
    {
        return Err(CellControlError::InvalidArgument(
            "size_bytes must be non-negative".to_owned(),
        ));
    }
    match state {
        CellArtifactState::Failed => {
            if failure_code.is_none_or(|code| code.trim().is_empty()) {
                return Err(CellControlError::InvalidArgument(
                    "failure_code is required when artifact state is FAILED".to_owned(),
                ));
            }
        }
        CellArtifactState::Capturing | CellArtifactState::Ready => {
            if failure_code.is_some_and(|code| !code.trim().is_empty()) {
                return Err(CellControlError::InvalidArgument(
                    "failure_code is only permitted when artifact state is FAILED or DELETING"
                        .to_owned(),
                ));
            }
        }
        CellArtifactState::Deleting => {}
    }
    Ok(())
}
