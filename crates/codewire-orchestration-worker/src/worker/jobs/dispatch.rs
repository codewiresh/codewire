//! Native `orchestration_jobs` lifecycle action dispatch (D3B Phase 3–4, #8840).
//!
//! Routes environment lifecycle commands (`create`, `start`, `stop`, `destroy`,
//! `restore`, `resize`, `retry_setup`, `restart_sources`, `reconcile`) directly
//! into `public.orchestration_jobs` when Temporal is disabled
//! (`CODEWIRE_TEMPORAL_DISABLED=1`).

use async_trait::async_trait;
use codewire_orchestration_core::cell_control::{CellCommandExecutor, CellControlError};
use sqlx::{FromRow, PgPool};

use super::{EnqueueJobRequest, EnqueueOutcome, JobKind, store};

#[derive(Debug, FromRow)]
struct EnvironmentDispatchRow {
    state: String,
    desired_state: String,
    isolation_tier: String,
}

/// Resolve the native [`JobKind`] for a lifecycle `action` given the
/// environment's committed state and isolation tier. Returns `Ok(None)` when a
/// `reconcile` action observes an already-settled environment.
pub(crate) fn resolve_native_job_kind(
    action: &str,
    state: &str,
    desired_state: &str,
    isolation_tier: &str,
) -> anyhow::Result<Option<JobKind>> {
    let boot_kind = if isolation_tier == "confidential" {
        JobKind::SevSnpBoot
    } else {
        JobKind::ColdOciPull
    };
    match action {
        "destroy" => Ok(Some(JobKind::DestroyGc)),
        "stop" => Ok(Some(JobKind::R2Hibernate)),
        "start" => Ok(Some(JobKind::R2UffdWake)),
        "restore" => Ok(Some(JobKind::CheckpointRestore)),
        "resize" => Ok(Some(JobKind::EnvironmentResize)),
        "retry_setup" => Ok(Some(JobKind::RetrySetup)),
        "restart_sources" => Ok(Some(JobKind::RestartSources)),
        "create" => Ok(Some(boot_kind)),
        "reconcile" => match desired_state {
            "destroyed" => Ok(Some(JobKind::DestroyGc)),
            "resized" => Ok(Some(JobKind::EnvironmentResize)),
            "stopped" if state != "stopped" => Ok(Some(JobKind::R2Hibernate)),
            "started" if matches!(state, "pending" | "creating") => Ok(Some(boot_kind)),
            "started" if state == "stopping" => Ok(Some(JobKind::RestartSources)),
            "started" if state == "restoring" => Ok(Some(JobKind::CheckpointRestore)),
            "started" if matches!(state, "stopped" | "starting") => Ok(Some(JobKind::R2UffdWake)),
            _ => Ok(None),
        },
        other => anyhow::bail!("unknown lifecycle action '{other}' for orchestration_jobs"),
    }
}

/// Translate an environment lifecycle `action` into a durable
/// `public.orchestration_jobs` row + `pg_notify` wakeup.
///
/// Returns `Ok(None)` when `action == "reconcile"` finds the environment
/// already settled (or missing).
pub async fn enqueue_environment_action_job(
    pool: &PgPool,
    env_id: &str,
    action: &str,
) -> anyhow::Result<Option<EnqueueOutcome>> {
    let kind = match action {
        "destroy" => Some(JobKind::DestroyGc),
        "stop" => Some(JobKind::R2Hibernate),
        "start" => Some(JobKind::R2UffdWake),
        "restore" => Some(JobKind::CheckpointRestore),
        "resize" => Some(JobKind::EnvironmentResize),
        "retry_setup" => Some(JobKind::RetrySetup),
        "restart_sources" => Some(JobKind::RestartSources),
        "create" | "reconcile" => {
            let row = sqlx::query_as::<_, EnvironmentDispatchRow>(
                "SELECT state, desired_state, isolation_tier
                   FROM public.environments
                  WHERE id = $1",
            )
            .bind(env_id)
            .fetch_optional(pool)
            .await?;
            let Some(row) = row else {
                if action == "reconcile" {
                    return Ok(None);
                }
                anyhow::bail!("cannot dispatch '{action}' for unknown environment '{env_id}'");
            };
            resolve_native_job_kind(action, &row.state, &row.desired_state, &row.isolation_tier)?
        }
        other => {
            resolve_native_job_kind(other, "", "", "")?;
            None
        }
    };

    let Some(kind) = kind else {
        return Ok(None);
    };

    let req = EnqueueJobRequest::new(kind, env_id).with_environment_id(env_id);
    let outcome = store::enqueue_job(pool, &req).await?;
    Ok(Some(outcome))
}

/// Like [`enqueue_environment_action_job`], returning the stable `op_...`
/// identifier for the newly enqueued or already-active single-flight job.
pub async fn enqueue_environment_action_job_returning_id(
    pool: &PgPool,
    env_id: &str,
    action: &str,
) -> anyhow::Result<Option<String>> {
    let kind = match action {
        "destroy" => Some(JobKind::DestroyGc),
        "stop" => Some(JobKind::R2Hibernate),
        "start" => Some(JobKind::R2UffdWake),
        "restore" => Some(JobKind::CheckpointRestore),
        "resize" => Some(JobKind::EnvironmentResize),
        "retry_setup" => Some(JobKind::RetrySetup),
        "restart_sources" => Some(JobKind::RestartSources),
        "create" | "reconcile" => {
            let row = sqlx::query_as::<_, EnvironmentDispatchRow>(
                "SELECT state, desired_state, isolation_tier
                   FROM public.environments
                  WHERE id = $1",
            )
            .bind(env_id)
            .fetch_optional(pool)
            .await?;
            let Some(row) = row else {
                if action == "reconcile" {
                    return Ok(None);
                }
                anyhow::bail!("cannot dispatch '{action}' for unknown environment '{env_id}'");
            };
            resolve_native_job_kind(action, &row.state, &row.desired_state, &row.isolation_tier)?
        }
        other => {
            resolve_native_job_kind(other, "", "", "")?;
            None
        }
    };
    let Some(kind) = kind else {
        return Ok(None);
    };
    let req = EnqueueJobRequest::new(kind, env_id).with_environment_id(env_id);
    let op_id = store::enqueue_job_returning_id(pool, &req).await?;
    Ok(Some(op_id))
}

/// Execution-cell [`CellCommandExecutor`] backed purely by
/// `public.orchestration_jobs` when Temporal is disabled.
pub struct NativeJobCommandExecutor {
    pool: PgPool,
}

impl NativeJobCommandExecutor {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl CellCommandExecutor for NativeJobCommandExecutor {
    async fn trigger_environment(
        &self,
        environment_id: &str,
        action: &str,
    ) -> Result<(), CellControlError> {
        enqueue_environment_action_job(&self.pool, environment_id, action)
            .await
            .map(|_| ())
            .map_err(|error| CellControlError::Unavailable(error.to_string()))
    }
}
