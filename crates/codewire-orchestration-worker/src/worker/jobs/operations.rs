//! Customer-facing operation inspection, disk-safety classification, and
//! idempotent resume/cancel over `public.orchestration_jobs` (#9012).
//!
//! Builds on #8840's persisted step state machines without adding a parallel
//! operation table: every durable job carries an `op_<uuid>` handle, records
//! `last_completed_step` and `last_progress_at` inside `checkpoint_json` (so
//! lease heartbeats never mask stalled progress), classifies surviving
//! workspace `disk_state`, and derives deterministic `safe_next_actions`.

use axum::http::StatusCode;
use codewire_server_core::credit_enforcement::CreditEnforcement;
use codewire_server_core::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{JobKind, JobState, JobStep, ORCHESTRATION_JOBS_CHANNEL, OrchestrationJobRow};
use crate::worker::{forks, snapshots};

const MAX_CAPTURING_PER_ORG: i64 = 4;
const MAX_SNAPSHOTS_PER_ORG: i64 = 32;
const MAX_CHECKPOINTS_PER_ENVIRONMENT: i64 = 10;

/// Admission inputs required when resuming an operation on behalf of a
/// customer (`OperationService.ResumeOperation`).
#[derive(Debug, Clone, Copy)]
pub struct ResumeOperationAdmission {
    pub credit_enforcement: CreditEnforcement,
    pub quota: crate::quota::OrgQuota,
}

fn coded(status: StatusCode, code: &'static str, detail: &'static str) -> AppError {
    AppError::Coded {
        status,
        code,
        detail: detail.into(),
    }
}

async fn count_org_capturing_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT
             (SELECT count(*) FROM public.hosted_snapshots
               WHERE org_id = $1 AND state = 'capturing')
           + (SELECT count(*) FROM public.environment_checkpoints
               WHERE org_id = $1 AND state = 'capturing')
           + (SELECT count(*) FROM public.environment_fork_captures
               WHERE org_id = $1 AND state = 'capturing')",
    )
    .bind(org_id)
    .fetch_one(&mut **tx)
    .await
}

/// Generate a stable `op_`-prefixed operation identifier for `orchestration_jobs.id`.
pub fn new_operation_id() -> String {
    format!("op_{}", uuid::Uuid::new_v4().simple())
}

/// Format an `OffsetDateTime` as RFC 3339 UTC for `checkpoint_json` progress metadata.
pub(crate) fn format_progress_timestamp(ts: OffsetDateTime) -> String {
    ts.format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// Workspace disk safety classification for an operation (#9012).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationDiskState {
    /// Workspace disk is present and consistent with the environment's state.
    Intact,
    /// Source workspace disk was not modified by this operation.
    Unchanged,
    /// Operation was interrupted mid-mutation; workspace disk may hold partial
    /// writes from the interrupted step and should be resumed or inspected.
    PartiallyWritten,
    /// Disk state cannot be verified (e.g. environment removed or unknown kind).
    Unknown,
}

impl OperationDiskState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Intact => "intact",
            Self::Unchanged => "unchanged",
            Self::PartiallyWritten => "partially_written",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "intact" => Some(Self::Intact),
            "unchanged" => Some(Self::Unchanged),
            "partially_written" => Some(Self::PartiallyWritten),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Safe user-facing next actions for an operation (#9012).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafeNextAction {
    Wait,
    Retry,
    Cancel,
    Start,
    Inspect,
}

impl SafeNextAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wait => "wait",
            Self::Retry => "retry",
            Self::Cancel => "cancel",
            Self::Start => "start",
            Self::Inspect => "inspect",
        }
    }
}

/// Map a `(JobKind, JobStep)` failure to a typed step-level failure code,
/// replacing catch-all `capture_failed` strings (#9012).
pub const fn typed_failure_code_for_step(kind: JobKind, step: JobStep) -> &'static str {
    match (kind, step) {
        (JobKind::SnapshotCapture | JobKind::CheckpointCapture, JobStep::CaptureRaw) => {
            snapshots::FAILURE_CAPTURE_RAW
        }
        (
            JobKind::SnapshotCapture | JobKind::CheckpointCapture | JobKind::ForkCapture,
            JobStep::Clear,
        ) => snapshots::FAILURE_CLEARING,
        (JobKind::SnapshotCapture | JobKind::CheckpointCapture, JobStep::Keep) => {
            snapshots::FAILURE_SNAPSHOT_KEEP
        }
        (JobKind::SnapshotCapture | JobKind::CheckpointCapture, JobStep::Abandon) => {
            snapshots::FAILURE_CAPTURE_RAW
        }
        (JobKind::ForkCapture, JobStep::CaptureRaw | JobStep::Abandon) => {
            forks::FAILURE_FORK_CAPTURE_RAW
        }
        (JobKind::ForkCapture, JobStep::Keep) => forks::FAILURE_FORK_KEEP,
        (JobKind::ForkCapture, JobStep::TriggerTargetCreate) => forks::FAILURE_FORK_TARGET_CREATE,
        (JobKind::ColdOciPull | JobKind::SevSnpBoot, JobStep::Execute) => "boot_execute_failed",
        (JobKind::ColdOciPull | JobKind::SevSnpBoot, JobStep::Verify) => "boot_verify_failed",
        (JobKind::R2UffdWake, JobStep::Execute) => "start_execute_failed",
        (JobKind::R2UffdWake, JobStep::Verify) => "start_verify_failed",
        (JobKind::R2Hibernate, JobStep::Execute) => "stop_execute_failed",
        (JobKind::R2Hibernate, JobStep::Verify) => "stop_verify_failed",
        (JobKind::EnvironmentResize, JobStep::Execute) => "resize_execute_failed",
        (JobKind::EnvironmentResize, JobStep::Verify) => "resize_verify_failed",
        (JobKind::CheckpointRestore, JobStep::ExecuteRestore) => "restore_execute_failed",
        (JobKind::CheckpointRestore, JobStep::RollbackRestore) => "restore_rollback_failed",
        (JobKind::RetrySetup, _) => "setup_retry_failed",
        (JobKind::RestartSources, _) => "restart_sources_failed",
        (JobKind::DestroyGc, _) => "destroy_gc_failed",
        (JobKind::LiveMigration | JobKind::NodeDrain, _) => "migration_failed",
        _ => "step_failed",
    }
}

/// Classify workspace disk safety for an orchestration job given its kind,
/// state, step progress, and environment state.
pub fn classify_disk_state(
    kind: Option<JobKind>,
    state: JobState,
    current_step: Option<JobStep>,
    last_completed_step: Option<JobStep>,
    env_state: Option<&str>,
) -> OperationDiskState {
    if matches!(env_state, Some("destroyed") | None) {
        return OperationDiskState::Unknown;
    }
    let Some(kind) = kind else {
        return OperationDiskState::Unknown;
    };
    match kind {
        JobKind::SnapshotCapture | JobKind::CheckpointCapture | JobKind::ForkCapture => match state
        {
            JobState::Completed => OperationDiskState::Intact,
            JobState::Pending | JobState::Running | JobState::Failed | JobState::Cancelled => {
                OperationDiskState::Unchanged
            }
        },
        JobKind::R2UffdWake | JobKind::R2Hibernate => match state {
            JobState::Completed => OperationDiskState::Intact,
            JobState::Pending if last_completed_step.is_none() => OperationDiskState::Unchanged,
            JobState::Pending | JobState::Running | JobState::Failed | JobState::Cancelled => {
                OperationDiskState::Intact
            }
        },
        JobKind::ColdOciPull | JobKind::SevSnpBoot => match state {
            JobState::Completed => OperationDiskState::Intact,
            JobState::Pending if last_completed_step.is_none() => OperationDiskState::Unchanged,
            JobState::Running | JobState::Failed | JobState::Cancelled | JobState::Pending => {
                if env_state == Some("running") {
                    OperationDiskState::Intact
                } else {
                    OperationDiskState::PartiallyWritten
                }
            }
        },
        JobKind::EnvironmentResize => match state {
            JobState::Completed => OperationDiskState::Intact,
            JobState::Pending if last_completed_step.is_none() => OperationDiskState::Unchanged,
            JobState::Running | JobState::Failed | JobState::Cancelled | JobState::Pending => {
                if current_step == Some(JobStep::Verify) {
                    OperationDiskState::Intact
                } else {
                    OperationDiskState::PartiallyWritten
                }
            }
        },
        JobKind::CheckpointRestore => match state {
            JobState::Completed if current_step == Some(JobStep::RollbackRestore) => {
                OperationDiskState::Unchanged
            }
            JobState::Completed => OperationDiskState::Intact,
            JobState::Pending if last_completed_step.is_none() => OperationDiskState::Unchanged,
            JobState::Running | JobState::Failed | JobState::Cancelled | JobState::Pending => {
                OperationDiskState::PartiallyWritten
            }
        },
        JobKind::RetrySetup | JobKind::RestartSources | JobKind::LiveMigration => {
            OperationDiskState::Intact
        }
        JobKind::SnapshotDelete | JobKind::CheckpointDelete | JobKind::ForkDelete => {
            OperationDiskState::Unchanged
        }
        JobKind::DestroyGc
        | JobKind::NodeDrain
        | JobKind::OrganizationDeletion
        | JobKind::AccountDeletion
        | JobKind::OrgBillingTeardown
        | JobKind::AccountStripeCleanup
        | JobKind::AccountDeletedMail => OperationDiskState::Unknown,
    }
}

/// Derive deterministic safe next actions for an operation.
pub fn classify_safe_next_actions(
    kind: Option<JobKind>,
    state: JobState,
    disk_state: OperationDiskState,
    env_state: Option<&str>,
) -> Vec<SafeNextAction> {
    let resumable_kind = kind.is_some_and(is_user_resumable_kind);
    match state {
        JobState::Pending | JobState::Running => vec![SafeNextAction::Wait, SafeNextAction::Cancel],
        JobState::Failed | JobState::Cancelled => {
            let mut actions = Vec::new();
            if resumable_kind && env_state != Some("destroyed") {
                actions.push(SafeNextAction::Retry);
            }
            if matches!(env_state, Some("stopped" | "error"))
                && matches!(
                    disk_state,
                    OperationDiskState::Intact | OperationDiskState::Unchanged
                )
            {
                actions.push(SafeNextAction::Start);
            }
            if actions.is_empty() {
                actions.push(SafeNextAction::Inspect);
            }
            actions
        }
        JobState::Completed => {
            if env_state == Some("stopped") {
                vec![SafeNextAction::Start]
            } else {
                vec![SafeNextAction::Inspect]
            }
        }
    }
}

/// Whether a job kind can be safely resumed by a customer via `cw ops resume`.
pub const fn is_user_resumable_kind(kind: JobKind) -> bool {
    matches!(
        kind,
        JobKind::ColdOciPull
            | JobKind::SevSnpBoot
            | JobKind::R2UffdWake
            | JobKind::R2Hibernate
            | JobKind::SnapshotCapture
            | JobKind::CheckpointCapture
            | JobKind::ForkCapture
            | JobKind::EnvironmentResize
            | JobKind::RetrySetup
            | JobKind::RestartSources
    )
}

/// Joined DB row pairing an `orchestration_jobs` record with its environment's
/// org, name, and live state.
#[derive(Debug, Clone, FromRow)]
pub struct OrgOperationRow {
    pub id: String,
    pub kind: String,
    pub subject_id: String,
    pub environment_id: Option<String>,
    pub generation: i64,
    pub state: String,
    pub step: String,
    pub payload_json: serde_json::Value,
    pub checkpoint_json: serde_json::Value,
    pub run_after: OffsetDateTime,
    pub lease_owner: Option<String>,
    pub lease_expires_at: Option<OffsetDateTime>,
    pub attempts: i32,
    pub max_attempts: i32,
    pub last_error: Option<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub completed_at: Option<OffsetDateTime>,
    pub environment_name: String,
    pub environment_state: String,
}

/// User-facing projection of an orchestration job with step progress,
/// disk safety, and safe next actions (#9012).
#[derive(Debug, Clone, Serialize)]
pub struct OperationView {
    pub id: String,
    pub kind: String,
    pub subject_id: String,
    pub environment_id: Option<String>,
    pub environment_name: Option<String>,
    pub state: JobState,
    pub last_completed_step: Option<String>,
    pub current_step: String,
    pub last_progress_at: OffsetDateTime,
    pub disk_state: OperationDiskState,
    pub safe_next_actions: Vec<SafeNextAction>,
    pub failure_code: Option<String>,
    pub last_error: Option<String>,
    pub attempts: i32,
    pub max_attempts: i32,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub completed_at: Option<OffsetDateTime>,
}

impl OperationView {
    /// Build an [`OperationView`] from a raw job row and optional environment metadata.
    pub fn from_job_row(
        row: &OrchestrationJobRow,
        environment_name: Option<String>,
        env_state: Option<&str>,
    ) -> Self {
        let parsed_kind = row.parsed_kind();
        let parsed_state = row.parsed_state().unwrap_or(JobState::Pending);
        let parsed_step = row.parsed_step();
        let last_completed_step = row
            .checkpoint_json
            .get("last_completed_step")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let parsed_last_completed = last_completed_step.as_deref().and_then(JobStep::parse);
        let last_progress_at = row
            .checkpoint_json
            .get("last_progress_at")
            .and_then(|v| v.as_str())
            .and_then(|raw| OffsetDateTime::parse(raw, &Rfc3339).ok())
            .unwrap_or(row.updated_at);
        let failure_code = row
            .checkpoint_json
            .get("failure_code")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                if parsed_state == JobState::Failed {
                    parsed_kind
                        .zip(parsed_step)
                        .map(|(k, s)| typed_failure_code_for_step(k, s).to_owned())
                } else {
                    None
                }
            });
        let disk_state = classify_disk_state(
            parsed_kind,
            parsed_state,
            parsed_step,
            parsed_last_completed,
            env_state,
        );
        let safe_next_actions =
            classify_safe_next_actions(parsed_kind, parsed_state, disk_state, env_state);

        Self {
            id: row.id.clone(),
            kind: row.kind.clone(),
            subject_id: row.subject_id.clone(),
            environment_id: row.environment_id.clone(),
            environment_name,
            state: parsed_state,
            last_completed_step,
            current_step: row.step.clone(),
            last_progress_at,
            disk_state,
            safe_next_actions,
            failure_code,
            last_error: row.last_error.clone(),
            attempts: row.attempts,
            max_attempts: row.max_attempts,
            created_at: row.created_at,
            updated_at: row.updated_at,
            completed_at: row.completed_at,
        }
    }

    pub fn from_org_row(row: OrgOperationRow) -> Self {
        let env_name = row.environment_name.clone();
        let env_state = row.environment_state.clone();
        let job = OrchestrationJobRow {
            id: row.id,
            kind: row.kind,
            subject_id: row.subject_id,
            environment_id: row.environment_id,
            generation: row.generation,
            state: row.state,
            step: row.step,
            payload_json: row.payload_json,
            checkpoint_json: row.checkpoint_json,
            run_after: row.run_after,
            lease_owner: row.lease_owner,
            lease_expires_at: row.lease_expires_at,
            attempts: row.attempts,
            max_attempts: row.max_attempts,
            last_error: row.last_error,
            created_at: row.created_at,
            updated_at: row.updated_at,
            completed_at: row.completed_at,
        };
        Self::from_job_row(&job, Some(env_name), Some(env_state.as_str()))
    }
}

const ORG_OP_COLUMNS: &str = "j.id, j.kind, j.subject_id, j.environment_id, j.generation, \
                              j.state, j.step, j.payload_json, j.checkpoint_json, j.run_after, \
                              j.lease_owner, j.lease_expires_at, j.attempts, j.max_attempts, \
                              j.last_error, j.created_at, j.updated_at, j.completed_at, \
                              e.name AS environment_name, e.state AS environment_state";

/// Fetch one organization-scoped operation by ID.
pub async fn get_org_operation(
    pool: &PgPool,
    org_id: &str,
    op_id: &str,
) -> Result<Option<OrgOperationRow>, sqlx::Error> {
    sqlx::query_as::<_, OrgOperationRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {ORG_OP_COLUMNS}
           FROM public.orchestration_jobs j
           JOIN public.environments e ON e.id = j.environment_id
          WHERE j.id = $1
            AND e.org_id = $2"
    )))
    .bind(op_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await
}

/// List recent operations for an organization, optionally filtered to one
/// environment ID.
pub async fn list_org_operations(
    pool: &PgPool,
    org_id: &str,
    environment_id: Option<&str>,
    limit: i64,
) -> Result<Vec<OrgOperationRow>, sqlx::Error> {
    let limit = limit.clamp(1, 200);
    sqlx::query_as::<_, OrgOperationRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {ORG_OP_COLUMNS}
           FROM public.orchestration_jobs j
           JOIN public.environments e ON e.id = j.environment_id
          WHERE e.org_id = $1
            AND ($2::text IS NULL OR j.environment_id = $2)
          ORDER BY j.created_at DESC
          LIMIT $3"
    )))
    .bind(org_id)
    .bind(environment_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Outcome of an idempotent [`resume_operation`] request.
#[derive(Debug, Clone)]
pub enum ResumeOperationOutcome {
    /// Failed or cancelled operation was reset in place to `pending` and
    /// `pg_notify` emitted. Zero duplicate jobs or sandboxes created.
    Resumed(OrgOperationRow),
    /// Operation (or another single-flight job for the same `(kind, subject_id)`)
    /// is already `pending` or `running`; returned as an idempotent no-op.
    AlreadyActive(OrgOperationRow),
    /// Operation already settled in `completed` state.
    AlreadyCompleted(OrgOperationRow),
    /// Operation kind is not customer-resumable.
    NotResumable(String),
    /// No operation with this ID exists in the organization.
    NotFound,
}

/// Idempotently resume a failed or cancelled operation in place, enforcing
/// organization suspension, credit, spend ceilings, quotas, and capture caps
/// under the appropriate admission locks before repairing domain row state
/// (`environments`, `hosted_snapshots`, `environment_fork_captures`,
/// `environment_checkpoints`) inside the same transaction so resuming never
/// bypasses admission or creates a duplicate billable sandbox (#9012).
pub async fn resume_operation(
    pool: &PgPool,
    org_id: &str,
    op_id: &str,
    admission: ResumeOperationAdmission,
) -> AppResult<ResumeOperationOutcome> {
    // Peek the immutable job kind before opening the write transaction so we
    // can acquire locks in the canonical order:
    //   'hosted_snapshots:' || org_id  ->  organizations (quota lock)  ->  orchestration_jobs
    let peek_kind_str: Option<String> = sqlx::query_scalar(
        "SELECT j.kind
           FROM public.orchestration_jobs j
           JOIN public.environments e ON e.id = j.environment_id
          WHERE j.id = $1
            AND e.org_id = $2",
    )
    .bind(op_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?;
    let Some(peek_kind_str) = peek_kind_str else {
        return Ok(ResumeOperationOutcome::NotFound);
    };
    let peek_kind = JobKind::parse(&peek_kind_str);

    let mut tx = pool.begin().await?;
    if matches!(
        peek_kind,
        Some(JobKind::SnapshotCapture | JobKind::CheckpointCapture | JobKind::ForkCapture)
    ) {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('hosted_snapshots:' || $1, 0))")
            .bind(org_id)
            .execute(&mut *tx)
            .await?;
    }
    if matches!(
        peek_kind,
        Some(
            JobKind::ColdOciPull | JobKind::SevSnpBoot | JobKind::R2UffdWake | JobKind::ForkCapture
        )
    ) && !crate::quota::lock_org_quota_admission_in(&mut tx, org_id).await?
    {
        tx.commit().await?;
        return Ok(ResumeOperationOutcome::NotFound);
    }

    let current = sqlx::query_as::<_, OrgOperationRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {ORG_OP_COLUMNS}
           FROM public.orchestration_jobs j
           JOIN public.environments e ON e.id = j.environment_id
          WHERE j.id = $1
            AND e.org_id = $2
            FOR UPDATE OF j"
    )))
    .bind(op_id)
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = current else {
        tx.commit().await?;
        return Ok(ResumeOperationOutcome::NotFound);
    };

    let state = JobState::parse(&row.state).unwrap_or(JobState::Pending);
    match state {
        JobState::Pending | JobState::Running => {
            tx.commit().await?;
            return Ok(ResumeOperationOutcome::AlreadyActive(row));
        }
        JobState::Completed => {
            tx.commit().await?;
            return Ok(ResumeOperationOutcome::AlreadyCompleted(row));
        }
        JobState::Failed | JobState::Cancelled => {}
    }

    let Some(kind) = JobKind::parse(&row.kind) else {
        tx.commit().await?;
        return Ok(ResumeOperationOutcome::NotResumable(row.kind));
    };
    if !is_user_resumable_kind(kind) {
        tx.commit().await?;
        return Ok(ResumeOperationOutcome::NotResumable(row.kind));
    }

    // If another single-flight active job for `(kind, subject_id)` already
    // exists, return it idempotently instead of violating the unique index.
    let existing_active = sqlx::query_as::<_, OrgOperationRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {ORG_OP_COLUMNS}
           FROM public.orchestration_jobs j
           JOIN public.environments e ON e.id = j.environment_id
          WHERE j.kind = $1
            AND j.subject_id = $2
            AND j.state IN ('pending', 'running')
            AND e.org_id = $3
          LIMIT 1"
    )))
    .bind(&row.kind)
    .bind(&row.subject_id)
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(active) = existing_active {
        tx.commit().await?;
        return Ok(ResumeOperationOutcome::AlreadyActive(active));
    }

    // Fail-closed admission under lock: never resume any operation for a
    // suspended organization, and re-verify quotas, credits, spend ceilings,
    // and capture caps before reviving failed compute or capture rows.
    crate::quota::check_not_suspended_in(&mut tx, org_id).await?;
    match kind {
        JobKind::ColdOciPull | JobKind::SevSnpBoot | JobKind::R2UffdWake => {
            if let Some(env_id) = row.environment_id.as_deref() {
                type EnvAdmissionRow = (
                    String,
                    String,
                    String,
                    i32,
                    i32,
                    i32,
                    Option<OffsetDateTime>,
                    Option<i64>,
                    i64,
                );
                let (
                    env_state,
                    env_type,
                    backend,
                    cpu_millicores,
                    memory_mb,
                    disk_gb,
                    budget_exceeded_at,
                    max_cost_nano_usd,
                    cumulative_cost_nano_usd,
                ): EnvAdmissionRow = sqlx::query_as(
                    "SELECT state, type, runtime_backend, cpu_millicores, memory_mb, disk_gb,
                            budget_exceeded_at, max_cost_nano_usd, cumulative_cost_nano_usd
                       FROM public.environments
                      WHERE id = $1 AND org_id = $2",
                )
                .bind(env_id)
                .bind(org_id)
                .fetch_one(&mut *tx)
                .await?;
                crate::lifecycle::check_spend_ceiling_not_exceeded(
                    budget_exceeded_at,
                    max_cost_nano_usd,
                    cumulative_cost_nano_usd,
                )?;
                let parsed_backend =
                    crate::runtime::RuntimeBackend::parse(&backend).map_err(AppError::Internal)?;
                if matches!(env_state.as_str(), "error" | "stopped") {
                    crate::quota::check_quota_in(
                        &mut tx,
                        org_id,
                        crate::quota::QuotaRequest {
                            credit_enforcement: admission.credit_enforcement,
                            quota: admission.quota,
                            env_type: &env_type,
                            backend: parsed_backend,
                            cpu_millicores,
                            memory_mb,
                            disk_gb,
                            user_id: None,
                        },
                    )
                    .await?;
                } else if parsed_backend.platform_compute() && admission.credit_enforcement.is_on()
                {
                    crate::quota::check_credit_in(&mut tx, org_id).await?;
                }
            }
        }
        JobKind::SnapshotCapture => {
            if admission.credit_enforcement.is_on() {
                crate::quota::check_credit_in(&mut tx, org_id).await?;
            }
            let rate_card: Option<String> =
                sqlx::query_scalar("SELECT rate_card FROM public.organizations WHERE id = $1")
                    .bind(org_id)
                    .fetch_optional(&mut *tx)
                    .await?;
            let unlimited = rate_card
                .as_deref()
                .is_some_and(|rc| rc.eq_ignore_ascii_case("unlimited"));
            let capturing = count_org_capturing_in(&mut tx, org_id).await?;
            if capturing >= MAX_CAPTURING_PER_ORG {
                return Err(coded(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too_many_captures",
                    "this organization has too many snapshots being captured; try again shortly",
                ));
            }
            let held: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM public.hosted_snapshots
                  WHERE org_id = $1 AND state NOT IN ('deleting', 'failed')",
            )
            .bind(org_id)
            .fetch_one(&mut *tx)
            .await?;
            if !unlimited && held >= MAX_SNAPSHOTS_PER_ORG {
                return Err(coded(
                    StatusCode::CONFLICT,
                    "snapshot_limit_reached",
                    "this organization holds the most snapshots it can; remove one first",
                ));
            }
        }
        JobKind::CheckpointCapture => {
            if admission.credit_enforcement.is_on() {
                crate::quota::check_credit_in(&mut tx, org_id).await?;
            }
            if let Some(env_id) = row.environment_id.as_deref() {
                let restoring: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                         SELECT 1 FROM public.environment_restore_operations
                          WHERE environment_id = $1
                            AND state IN ('pending', 'stopping', 'staging', 'restoring')
                     )",
                )
                .bind(env_id)
                .fetch_one(&mut *tx)
                .await?;
                if restoring {
                    return Err(coded(
                        StatusCode::CONFLICT,
                        "restore_in_progress",
                        "a checkpoint restore is already in progress for this environment",
                    ));
                }
                let held: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM public.environment_checkpoints
                      WHERE environment_id = $1 AND state NOT IN ('deleting', 'failed')",
                )
                .bind(env_id)
                .fetch_one(&mut *tx)
                .await?;
                if held >= MAX_CHECKPOINTS_PER_ENVIRONMENT {
                    return Err(coded(
                        StatusCode::CONFLICT,
                        "checkpoint_limit_reached",
                        "this environment holds the most checkpoints it can; remove one first",
                    ));
                }
            }
            let capturing = count_org_capturing_in(&mut tx, org_id).await?;
            if capturing >= MAX_CAPTURING_PER_ORG {
                return Err(coded(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too_many_captures",
                    "this organization has too many captures in progress; try again shortly",
                ));
            }
        }
        JobKind::ForkCapture => {
            if admission.credit_enforcement.is_on() {
                crate::quota::check_credit_in(&mut tx, org_id).await?;
            }
            let capturing = count_org_capturing_in(&mut tx, org_id).await?;
            if capturing >= MAX_CAPTURING_PER_ORG {
                return Err(coded(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too_many_captures",
                    "this organization has too many captures in progress; try again shortly",
                ));
            }
            if let Some(env_id) = row.environment_id.as_deref() {
                type ForkEnvRow = (String, String, String, i32, i32, i32);
                let (env_state, env_type, backend, cpu_millicores, memory_mb, disk_gb): ForkEnvRow =
                    sqlx::query_as(
                        "SELECT state, type, runtime_backend, cpu_millicores, memory_mb, disk_gb
                           FROM public.environments
                          WHERE id = $1 AND org_id = $2",
                    )
                    .bind(env_id)
                    .bind(org_id)
                    .fetch_one(&mut *tx)
                    .await?;
                if env_state == "error" {
                    let parsed_backend = crate::runtime::RuntimeBackend::parse(&backend)
                        .map_err(AppError::Internal)?;
                    crate::quota::check_quota_in(
                        &mut tx,
                        org_id,
                        crate::quota::QuotaRequest {
                            credit_enforcement: admission.credit_enforcement,
                            quota: admission.quota,
                            env_type: &env_type,
                            backend: parsed_backend,
                            cpu_millicores,
                            memory_mb,
                            disk_gb,
                            user_id: None,
                        },
                    )
                    .await?;
                }
            }
        }
        JobKind::EnvironmentResize | JobKind::RetrySetup | JobKind::RestartSources => {
            if admission.credit_enforcement.is_on() {
                crate::quota::check_credit_in(&mut tx, org_id).await?;
            }
        }
        JobKind::R2Hibernate => {}
        _ => {}
    }

    let current_step = JobStep::parse(&row.step).unwrap_or_else(|| kind.initial_step());
    let resume_step = match (kind, current_step) {
        (
            JobKind::SnapshotCapture | JobKind::CheckpointCapture | JobKind::ForkCapture,
            JobStep::Abandon,
        ) => JobStep::CaptureRaw,
        _ => current_step,
    };

    // Repair domain row state so the worker executes the resumed step cleanly
    // against the SAME subject/environment without creating a duplicate.
    match kind {
        JobKind::ColdOciPull | JobKind::SevSnpBoot | JobKind::R2UffdWake => {
            if let Some(env_id) = row.environment_id.as_deref() {
                sqlx::query(
                    "UPDATE public.environments
                        SET state = CASE WHEN state = 'error' THEN 'pending' ELSE state END,
                            desired_state = 'started',
                            error_code = NULL,
                            error_reason = NULL,
                            state_changed_at = now()
                      WHERE id = $1
                        AND org_id = $2
                        AND state IN ('error', 'stopped', 'pending', 'creating', 'starting')",
                )
                .bind(env_id)
                .bind(org_id)
                .execute(&mut *tx)
                .await?;
            }
        }
        JobKind::SnapshotCapture => {
            sqlx::query(
                "UPDATE public.hosted_snapshots
                    SET state = 'capturing',
                        failure_code = NULL,
                        updated_at = now()
                  WHERE id = $1
                    AND state = 'failed'",
            )
            .bind(&row.subject_id)
            .execute(&mut *tx)
            .await?;
        }
        JobKind::CheckpointCapture => {
            sqlx::query(
                "UPDATE public.environment_checkpoints
                    SET state = 'capturing',
                        failure_code = NULL,
                        updated_at = now()
                  WHERE id = $1
                    AND state = 'failed'",
            )
            .bind(&row.subject_id)
            .execute(&mut *tx)
            .await?;
        }
        JobKind::ForkCapture => {
            sqlx::query(
                "UPDATE public.environment_fork_captures
                    SET state = 'capturing',
                        failure_code = NULL,
                        updated_at = now()
                  WHERE id = $1
                    AND state = 'failed'",
            )
            .bind(&row.subject_id)
            .execute(&mut *tx)
            .await?;
            if let Some(env_id) = row.environment_id.as_deref() {
                sqlx::query(
                    "UPDATE public.environments
                        SET state = 'creating',
                            desired_state = 'started',
                            error_code = NULL,
                            error_reason = NULL,
                            state_changed_at = now()
                      WHERE id = $1
                        AND org_id = $2
                        AND state = 'error'",
                )
                .bind(env_id)
                .bind(org_id)
                .execute(&mut *tx)
                .await?;
            }
        }
        _ => {}
    }

    let now_rfc3339 = format_progress_timestamp(OffsetDateTime::now_utc());
    let progress_patch = serde_json::json!({
        "last_progress_at": now_rfc3339,
        "resumed_at": now_rfc3339,
    });
    sqlx::query(
        "UPDATE public.orchestration_jobs
            SET state = 'pending',
                step = $2,
                attempts = 0,
                run_after = now(),
                lease_owner = NULL,
                lease_expires_at = NULL,
                last_error = NULL,
                completed_at = NULL,
                checkpoint_json = (checkpoint_json - 'failure_code' - 'abandoned') || $3::jsonb,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(op_id)
    .bind(resume_step.as_str())
    .bind(&progress_patch)
    .execute(&mut *tx)
    .await?;

    sqlx::query("SELECT pg_catalog.pg_notify($1, $2)")
        .bind(ORCHESTRATION_JOBS_CHANNEL)
        .bind(&row.kind)
        .execute(&mut *tx)
        .await?;

    let updated = sqlx::query_as::<_, OrgOperationRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {ORG_OP_COLUMNS}
           FROM public.orchestration_jobs j
           JOIN public.environments e ON e.id = j.environment_id
          WHERE j.id = $1
            AND e.org_id = $2"
    )))
    .bind(op_id)
    .bind(org_id)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(ResumeOperationOutcome::Resumed(updated))
}

/// Outcome of an idempotent [`cancel_operation`] request.
#[derive(Debug, Clone)]
pub enum CancelOperationOutcome {
    Cancelled(OrgOperationRow),
    AlreadyCancelled(OrgOperationRow),
    AlreadyCompleted(OrgOperationRow),
    NotFound,
}

/// Cancel an in-flight or failed operation without mutating or deleting the
/// source environment's workspace disk (#9012).
pub async fn cancel_operation(
    pool: &PgPool,
    org_id: &str,
    op_id: &str,
) -> Result<CancelOperationOutcome, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let current = sqlx::query_as::<_, OrgOperationRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {ORG_OP_COLUMNS}
           FROM public.orchestration_jobs j
           JOIN public.environments e ON e.id = j.environment_id
          WHERE j.id = $1
            AND e.org_id = $2
            FOR UPDATE OF j"
    )))
    .bind(op_id)
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = current else {
        tx.commit().await?;
        return Ok(CancelOperationOutcome::NotFound);
    };

    let state = JobState::parse(&row.state).unwrap_or(JobState::Pending);
    match state {
        JobState::Cancelled => {
            tx.commit().await?;
            return Ok(CancelOperationOutcome::AlreadyCancelled(row));
        }
        JobState::Completed => {
            tx.commit().await?;
            return Ok(CancelOperationOutcome::AlreadyCompleted(row));
        }
        JobState::Pending | JobState::Running | JobState::Failed => {}
    }

    let kind = JobKind::parse(&row.kind);
    let cancel_code = match kind {
        Some(JobKind::SnapshotCapture | JobKind::CheckpointCapture) => {
            snapshots::FAILURE_CAPTURE_CANCELLED
        }
        Some(JobKind::ForkCapture) => forks::FAILURE_FORK_CANCELLED,
        _ => "operation_cancelled",
    };

    if let Some(kind) = kind {
        match kind {
            JobKind::SnapshotCapture => {
                sqlx::query(
                    "UPDATE public.hosted_snapshots
                        SET state = 'failed',
                            failure_code = $2,
                            updated_at = now()
                      WHERE id = $1
                        AND state = 'capturing'",
                )
                .bind(&row.subject_id)
                .bind(cancel_code)
                .execute(&mut *tx)
                .await?;
            }
            JobKind::CheckpointCapture => {
                sqlx::query(
                    "UPDATE public.environment_checkpoints
                        SET state = 'failed',
                            failure_code = $2,
                            updated_at = now()
                      WHERE id = $1
                        AND state = 'capturing'",
                )
                .bind(&row.subject_id)
                .bind(cancel_code)
                .execute(&mut *tx)
                .await?;
            }
            JobKind::ForkCapture => {
                sqlx::query(
                    "UPDATE public.environment_fork_captures
                        SET state = 'failed',
                            failure_code = $2,
                            updated_at = now()
                      WHERE id = $1
                        AND state = 'capturing'",
                )
                .bind(&row.subject_id)
                .bind(cancel_code)
                .execute(&mut *tx)
                .await?;
                if let Some(env_id) = row.environment_id.as_deref() {
                    sqlx::query(
                        "UPDATE public.environments
                            SET state = 'error',
                                error_code = $3,
                                error_reason = 'live fork was cancelled',
                                state_changed_at = now()
                          WHERE id = $1
                            AND org_id = $2
                            AND state IN ('pending', 'creating')",
                    )
                    .bind(env_id)
                    .bind(org_id)
                    .bind(cancel_code)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            _ => {}
        }
    }

    let now_rfc3339 = format_progress_timestamp(OffsetDateTime::now_utc());
    let cancel_patch = serde_json::json!({
        "last_progress_at": now_rfc3339,
        "cancelled_at": now_rfc3339,
        "failure_code": cancel_code,
    });
    sqlx::query(
        "UPDATE public.orchestration_jobs
            SET state = 'cancelled',
                lease_owner = NULL,
                lease_expires_at = NULL,
                completed_at = COALESCE(completed_at, now()),
                checkpoint_json = checkpoint_json || $2::jsonb,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(op_id)
    .bind(&cancel_patch)
    .execute(&mut *tx)
    .await?;

    let updated = sqlx::query_as::<_, OrgOperationRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {ORG_OP_COLUMNS}
           FROM public.orchestration_jobs j
           JOIN public.environments e ON e.id = j.environment_id
          WHERE j.id = $1
            AND e.org_id = $2"
    )))
    .bind(op_id)
    .bind(org_id)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(CancelOperationOutcome::Cancelled(updated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_id_uses_op_prefix() {
        let id = new_operation_id();
        assert!(id.starts_with("op_"), "expected op_ prefix, got {id}");
        assert_eq!(id.len(), 3 + 32);
    }

    #[test]
    fn snapshot_capture_keeps_source_disk_unchanged_on_failure_and_cancel() {
        for state in [
            JobState::Pending,
            JobState::Running,
            JobState::Failed,
            JobState::Cancelled,
        ] {
            let disk = classify_disk_state(
                Some(JobKind::SnapshotCapture),
                state,
                Some(JobStep::CaptureRaw),
                None,
                Some("running"),
            );
            assert_eq!(disk, OperationDiskState::Unchanged);
        }
        assert_eq!(
            classify_disk_state(
                Some(JobKind::SnapshotCapture),
                JobState::Completed,
                Some(JobStep::Keep),
                Some(JobStep::Keep),
                Some("running"),
            ),
            OperationDiskState::Intact
        );
    }

    #[test]
    fn failed_boot_reports_partially_written_and_offers_retry() {
        let disk = classify_disk_state(
            Some(JobKind::ColdOciPull),
            JobState::Failed,
            Some(JobStep::Execute),
            None,
            Some("error"),
        );
        assert_eq!(disk, OperationDiskState::PartiallyWritten);
        let actions = classify_safe_next_actions(
            Some(JobKind::ColdOciPull),
            JobState::Failed,
            disk,
            Some("error"),
        );
        assert_eq!(actions, vec![SafeNextAction::Retry]);
    }

    #[test]
    fn failed_start_keeps_disk_intact_and_offers_retry_and_start() {
        let disk = classify_disk_state(
            Some(JobKind::R2UffdWake),
            JobState::Failed,
            Some(JobStep::Execute),
            None,
            Some("stopped"),
        );
        assert_eq!(disk, OperationDiskState::Intact);
        let actions = classify_safe_next_actions(
            Some(JobKind::R2UffdWake),
            JobState::Failed,
            disk,
            Some("stopped"),
        );
        assert_eq!(actions, vec![SafeNextAction::Retry, SafeNextAction::Start]);
    }

    #[test]
    fn typed_failure_codes_never_emit_catch_all_capture_failed() {
        for (kind, step) in [
            (JobKind::SnapshotCapture, JobStep::CaptureRaw),
            (JobKind::SnapshotCapture, JobStep::Clear),
            (JobKind::SnapshotCapture, JobStep::Keep),
            (JobKind::ForkCapture, JobStep::CaptureRaw),
            (JobKind::ForkCapture, JobStep::Clear),
            (JobKind::ForkCapture, JobStep::Keep),
            (JobKind::ForkCapture, JobStep::TriggerTargetCreate),
        ] {
            let code = typed_failure_code_for_step(kind, step);
            assert_ne!(code, "capture_failed", "{kind:?}/{step:?} used catch-all");
        }
    }
}
