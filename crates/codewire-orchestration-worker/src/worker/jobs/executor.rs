//! Explicit persisted step state machines for `public.orchestration_jobs`.
//!
//! Each job advances step-by-step inside Postgres while a background heartbeat
//! renews its short lease. Every step delegates to the existing idempotent
//! worker core so crash-recovery or lease handoff is always safe.

use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

use super::store;
use super::{JobKind, JobStep, OrchestrationJobRow};
use crate::worker::activity_authority::{ActivityAuthority, is_authority_lost};
use crate::worker::{WorkerContext, checkpoints, forks, restore, snapshots};

/// Lease duration held by a worker while executing a single job step.
pub const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(30);
/// Lease renewal cadence while a step is actively running.
const LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(10);
/// Maximum exponential retry backoff between failed attempts.
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(60);
/// Hard cap on inline `StepOutcome::Advance` transitions within a single lease
/// invocation so no step state machine can ever hot-spin without backoff.
pub(super) const MAX_STEP_TRANSITIONS_PER_RUN: usize = 16;

/// Deterministic bounded exponential backoff for retryable step failures.
pub fn retry_backoff(attempts: i32) -> Duration {
    let shift = u32::try_from(attempts.saturating_sub(1))
        .unwrap_or(0)
        .min(6);
    let secs = 1u64
        .checked_shl(shift)
        .unwrap_or(60)
        .min(MAX_RETRY_BACKOFF.as_secs());
    Duration::from_secs(secs)
}

/// Outcome of running one persisted step of a job.
#[derive(Debug)]
pub(super) enum StepOutcome {
    /// Advance to `next_step` with updated checkpoint state and continue.
    Advance {
        next_step: JobStep,
        checkpoint: serde_json::Value,
    },
    /// Job completed cleanly.
    Complete { checkpoint: serde_json::Value },
    /// Retryable error — release lease and reschedule with backoff at the
    /// current step.
    Retry(String),
    /// Retryable error — release lease and reschedule with backoff at
    /// `next_step` (breaking out of the inline loop so `attempts` and
    /// `run_after` bound retries).
    RetryAt { next_step: JobStep, error: String },
    /// Wait for an asynchronous cross-service job or subordinate operation
    /// without consuming a retry attempt.
    Defer { delay: Duration, reason: String },
    /// Non-retryable terminal error.
    FailTerminal(String),
}

/// Execute a claimed [`OrchestrationJobRow`] to completion or until a step
/// fails/retries or `drain` cancels.
pub async fn execute_job(
    ctx: Arc<WorkerContext>,
    mut job: OrchestrationJobRow,
    lease_owner: &str,
    drain: CancellationToken,
) {
    let Some(kind) = job.parsed_kind() else {
        tracing::error!(job_id = %job.id, kind = %job.kind, "orchestration_jobs: unknown job kind");
        let lease = store::JobLeaseRef {
            job_id: &job.id,
            lease_owner,
            kind: &job.kind,
            environment_id: job.environment_id.as_deref(),
        };
        let _ = store::fail_job(
            &ctx.pool,
            lease,
            JobStep::Execute,
            "unknown orchestration job kind",
        )
        .await;
        return;
    };

    let trace_ctx = job.trace_context();
    let span = tracing::info_span!(
        "orchestration_job.execute",
        otel.kind = "consumer",
        job_id = %job.id,
        job_kind = %kind.as_str(),
        subject_id = %job.subject_id,
        attempt = job.attempts,
    );
    trace_ctx.attach_to(&span);

    async move {
        // Renew the lease periodically while this worker owns the job.
        let heartbeat_cancel = CancellationToken::new();
        let heartbeat_handle = spawn_lease_heartbeat(
            ctx.pool.clone(),
            job.id.clone(),
            lease_owner.to_owned(),
            heartbeat_cancel.clone(),
        );

        let mut step_transitions = 0usize;
        loop {
            let lease = store::JobLeaseRef {
                job_id: &job.id,
                lease_owner,
                kind: kind.as_str(),
                environment_id: job.environment_id.as_deref(),
            };
            if drain.is_cancelled() {
                tracing::info!(
                    job_id = %job.id,
                    kind = %kind.as_str(),
                    step = %job.step,
                    "orchestration_jobs: draining, releasing lease cleanly without burning attempt"
                );
                let _ = store::release_lease_for_drain(&ctx.pool, lease).await;
                break;
            }

            let step = job.parsed_step().unwrap_or_else(|| kind.initial_step());
            let step_span = tracing::debug_span!(
                "orchestration_job.step",
                job_id = %job.id,
                job_kind = %kind.as_str(),
                step = %step.as_str(),
            );
            let outcome = Box::pin(run_step(&ctx, kind, step, &job))
                .instrument(step_span)
                .await;

            match outcome {
                StepOutcome::Advance {
                    next_step,
                    checkpoint,
                } => {
                    if step_transitions >= MAX_STEP_TRANSITIONS_PER_RUN {
                        let backoff = retry_backoff(job.attempts);
                        tracing::warn!(
                            job_id = %job.id,
                            kind = %kind.as_str(),
                            step = %step.as_str(),
                            next_step = %next_step.as_str(),
                            step_transitions,
                            backoff_secs = backoff.as_secs(),
                            "orchestration_jobs: step transition cap reached; rescheduling with backoff"
                        );
                        let _ = store::retry_or_fail_job_at_step(
                            &ctx.pool,
                            lease,
                            step,
                            next_step,
                            "exceeded max step transitions in a single lease",
                            backoff,
                        )
                        .await;
                        break;
                    }
                    step_transitions += 1;
                    match store::advance_step(&ctx.pool, lease, step, next_step, &checkpoint).await
                    {
                        Ok(true) => {
                            job.step = next_step.as_str().to_owned();
                            job.checkpoint_json = checkpoint;
                        }
                        Ok(false) => {
                            tracing::warn!(
                                job_id = %job.id,
                                "orchestration_jobs: lease lost during advance_step"
                            );
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(
                                job_id = %job.id,
                                error = %err,
                                "orchestration_jobs: advance_step database error"
                            );
                            break;
                        }
                    }
                }
                StepOutcome::Complete { checkpoint } => {
                    if let Err(err) = store::complete_job(&ctx.pool, lease, step, &checkpoint).await
                    {
                        tracing::warn!(
                            job_id = %job.id,
                            error = %err,
                            "orchestration_jobs: complete_job database error"
                        );
                    }
                    break;
                }
                StepOutcome::Retry(err_msg) => {
                    let backoff = retry_backoff(job.attempts);
                    tracing::warn!(
                        job_id = %job.id,
                        kind = %kind.as_str(),
                        step = %step.as_str(),
                        attempt = job.attempts,
                        backoff_secs = backoff.as_secs(),
                        error = %err_msg,
                        "orchestration_jobs: step failed; scheduling retry"
                    );
                    let _ =
                        store::retry_or_fail_job(&ctx.pool, lease, step, &err_msg, backoff).await;
                    break;
                }
                StepOutcome::RetryAt {
                    next_step,
                    error: err_msg,
                } => {
                    let backoff = retry_backoff(job.attempts);
                    tracing::warn!(
                        job_id = %job.id,
                        kind = %kind.as_str(),
                        step = %step.as_str(),
                        next_step = %next_step.as_str(),
                        attempt = job.attempts,
                        backoff_secs = backoff.as_secs(),
                        error = %err_msg,
                        "orchestration_jobs: step did not settle; rescheduling at next step with backoff"
                    );
                    let _ = store::retry_or_fail_job_at_step(
                        &ctx.pool, lease, step, next_step, &err_msg, backoff,
                    )
                    .await;
                    break;
                }
                StepOutcome::Defer { delay, reason } => {
                    tracing::debug!(
                        job_id = %job.id,
                        kind = %kind.as_str(),
                        step = %step.as_str(),
                        delay_secs = delay.as_secs(),
                        reason = %reason,
                        "orchestration_jobs: deferring step without consuming attempt"
                    );
                    let _ = store::defer_job(&ctx.pool, lease, delay).await;
                    break;
                }
                StepOutcome::FailTerminal(err_msg) => {
                    tracing::warn!(
                        job_id = %job.id,
                        kind = %kind.as_str(),
                        step = %step.as_str(),
                        error = %err_msg,
                        "orchestration_jobs: terminal failure"
                    );
                    let _ = store::fail_job(&ctx.pool, lease, step, &err_msg).await;
                    break;
                }
            }
        }

        heartbeat_cancel.cancel();
        let _ = heartbeat_handle.await;
    }
    .instrument(span)
    .await;
}

fn spawn_lease_heartbeat(
    pool: sqlx::PgPool,
    job_id: String,
    lease_owner: String,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(LEASE_RENEW_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick so renewal happens after one interval.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = interval.tick() => {
                    match store::renew_lease(&pool, &job_id, &lease_owner, DEFAULT_LEASE_TTL).await {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::debug!(job_id = %job_id, "orchestration_jobs: lease heartbeat lost ownership");
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(job_id = %job_id, error = %err, "orchestration_jobs: lease heartbeat failed");
                        }
                    }
                }
            }
        }
    })
}

async fn run_step(
    ctx: &WorkerContext,
    kind: JobKind,
    step: JobStep,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    // Heap-allocate each step state machine so `run_step` never folds all 16
    // job variants' async frames onto `tokio-rt-worker` stacks.
    match kind {
        JobKind::SnapshotCapture => Box::pin(run_snapshot_capture_step(ctx, step, job)).await,
        JobKind::SnapshotDelete => run_snapshot_delete_step(ctx, &job.subject_id).await,
        JobKind::CheckpointCapture => Box::pin(run_checkpoint_capture_step(ctx, step, job)).await,
        JobKind::CheckpointDelete => run_checkpoint_delete_step(ctx, &job.subject_id).await,
        JobKind::ForkCapture => Box::pin(run_fork_capture_step(ctx, step, job)).await,
        JobKind::ForkDelete => run_fork_delete_step(ctx, &job.subject_id).await,
        JobKind::CheckpointRestore => Box::pin(run_checkpoint_restore_step(ctx, step, job)).await,
        JobKind::DestroyGc => Box::pin(run_destroy_gc_step(ctx, step, job)).await,
        JobKind::LiveMigration | JobKind::NodeDrain => {
            Box::pin(run_migration_step(ctx, kind, job)).await
        }
        JobKind::R2Hibernate => {
            Box::pin(super::lifecycle_steps::run_r2_hibernate_step(
                ctx, step, job,
            ))
            .await
        }
        JobKind::R2UffdWake => {
            Box::pin(super::lifecycle_steps::run_r2_uffd_wake_step(
                ctx, step, job,
            ))
            .await
        }
        JobKind::ColdOciPull | JobKind::SevSnpBoot => {
            Box::pin(super::lifecycle_steps::run_boot_step(ctx, kind, step, job)).await
        }
        JobKind::EnvironmentResize => {
            Box::pin(super::lifecycle_steps::run_resize_step(ctx, step, job)).await
        }
        JobKind::RetrySetup => {
            Box::pin(super::lifecycle_steps::run_retry_setup_step(ctx, step, job)).await
        }
        JobKind::RestartSources => {
            Box::pin(super::lifecycle_steps::run_restart_sources_step(
                ctx, step, job,
            ))
            .await
        }
        JobKind::OrganizationDeletion => {
            Box::pin(super::deletion_steps::run_organization_deletion_step(
                ctx, step, job,
            ))
            .await
        }
        JobKind::AccountDeletion => {
            Box::pin(super::deletion_steps::run_account_deletion_step(
                ctx, step, job,
            ))
            .await
        }
        JobKind::OrgBillingTeardown
        | JobKind::AccountStripeCleanup
        | JobKind::AccountDeletedMail => StepOutcome::FailTerminal(format!(
            "billing job kind '{}' must be executed by codewire-billing",
            kind.as_str()
        )),
    }
}

async fn run_snapshot_capture_step(
    ctx: &WorkerContext,
    step: JobStep,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    let snapshot_id = job.subject_id.as_str();
    match step {
        JobStep::CaptureRaw => match Box::pin(snapshots::capture_raw(ctx, snapshot_id)).await {
            Ok(Some(failure_code)) => StepOutcome::Advance {
                next_step: JobStep::Abandon,
                checkpoint: serde_json::json!({ "failure_code": failure_code }),
            },
            Ok(None) => {
                // Direct-kept live Metal V2 CoW snapshots settle straight to `ready`.
                let state: Option<String> =
                    sqlx::query_scalar("SELECT state FROM hosted_snapshots WHERE id = $1")
                        .bind(snapshot_id)
                        .fetch_optional(&ctx.pool)
                        .await
                        .ok()
                        .flatten();
                if matches!(state.as_deref(), Some("ready" | "failed")) {
                    StepOutcome::Complete {
                        checkpoint: serde_json::json!({ "direct_kept": true }),
                    }
                } else {
                    StepOutcome::Advance {
                        next_step: JobStep::Clear,
                        checkpoint: serde_json::json!({ "raw_captured": true }),
                    }
                }
            }
            Err(err) => StepOutcome::Retry(format!("{err:#}")),
        },
        JobStep::Clear => match snapshots::run_clearing(ctx, snapshot_id).await {
            Ok(Some(failure_code)) => StepOutcome::Advance {
                next_step: JobStep::Abandon,
                checkpoint: serde_json::json!({ "failure_code": failure_code }),
            },
            Ok(None) => StepOutcome::Advance {
                next_step: JobStep::Keep,
                checkpoint: serde_json::json!({ "cleared": true }),
            },
            Err(err) => StepOutcome::Retry(format!("{err:#}")),
        },
        JobStep::Keep => match snapshots::keep_and_finish(ctx, snapshot_id).await {
            Ok(()) => StepOutcome::Complete {
                checkpoint: serde_json::json!({ "kept": true }),
            },
            Err(err) => StepOutcome::Retry(format!("{err:#}")),
        },
        JobStep::Abandon => {
            let code = job
                .checkpoint_json
                .get("failure_code")
                .and_then(|v| v.as_str())
                .unwrap_or(snapshots::FAILURE_CAPTURE_RAW);
            match snapshots::abandon_capture(ctx, snapshot_id, code).await {
                Ok(()) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "abandoned": true, "failure_code": code }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            }
        }
        other => StepOutcome::FailTerminal(format!(
            "unexpected step '{}' for snapshot_capture",
            other.as_str()
        )),
    }
}

async fn run_snapshot_delete_step(ctx: &WorkerContext, snapshot_id: &str) -> StepOutcome {
    match snapshots::delete_snapshot(ctx, snapshot_id).await {
        Ok(()) => StepOutcome::Complete {
            checkpoint: serde_json::json!({ "deleted": true }),
        },
        Err(err) => StepOutcome::Retry(format!("{err:#}")),
    }
}

async fn run_checkpoint_capture_step(
    ctx: &WorkerContext,
    step: JobStep,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    let checkpoint_id = job.subject_id.as_str();
    match step {
        JobStep::CaptureRaw => match checkpoints::capture_raw(ctx, checkpoint_id).await {
            Ok(Some(failure_code)) => StepOutcome::Advance {
                next_step: JobStep::Abandon,
                checkpoint: serde_json::json!({ "failure_code": failure_code }),
            },
            Ok(None) => {
                let state: Option<String> =
                    sqlx::query_scalar("SELECT state FROM environment_checkpoints WHERE id = $1")
                        .bind(checkpoint_id)
                        .fetch_optional(&ctx.pool)
                        .await
                        .ok()
                        .flatten();
                if matches!(state.as_deref(), Some("ready" | "failed")) {
                    StepOutcome::Complete {
                        checkpoint: serde_json::json!({ "direct_kept": true }),
                    }
                } else {
                    StepOutcome::Advance {
                        next_step: JobStep::Clear,
                        checkpoint: serde_json::json!({ "raw_captured": true }),
                    }
                }
            }
            Err(err) => StepOutcome::Retry(format!("{err:#}")),
        },
        JobStep::Clear => match checkpoints::run_clearing(ctx, checkpoint_id).await {
            Ok(Some(failure_code)) => StepOutcome::Advance {
                next_step: JobStep::Abandon,
                checkpoint: serde_json::json!({ "failure_code": failure_code }),
            },
            Ok(None) => StepOutcome::Advance {
                next_step: JobStep::Keep,
                checkpoint: serde_json::json!({ "cleared": true }),
            },
            Err(err) => StepOutcome::Retry(format!("{err:#}")),
        },
        JobStep::Keep => match checkpoints::keep_and_finish(ctx, checkpoint_id).await {
            Ok(()) => StepOutcome::Complete {
                checkpoint: serde_json::json!({ "kept": true }),
            },
            Err(err) => StepOutcome::Retry(format!("{err:#}")),
        },
        JobStep::Abandon => {
            let code = job
                .checkpoint_json
                .get("failure_code")
                .and_then(|v| v.as_str())
                .unwrap_or(snapshots::FAILURE_CAPTURE_RAW);
            match checkpoints::abandon_capture(ctx, checkpoint_id, code).await {
                Ok(()) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "abandoned": true, "failure_code": code }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            }
        }
        other => StepOutcome::FailTerminal(format!(
            "unexpected step '{}' for checkpoint_capture",
            other.as_str()
        )),
    }
}

async fn run_checkpoint_delete_step(ctx: &WorkerContext, checkpoint_id: &str) -> StepOutcome {
    match checkpoints::delete_checkpoint(ctx, checkpoint_id).await {
        Ok(()) => StepOutcome::Complete {
            checkpoint: serde_json::json!({ "deleted": true }),
        },
        Err(err) => StepOutcome::Retry(format!("{err:#}")),
    }
}

async fn run_fork_capture_step(
    ctx: &WorkerContext,
    step: JobStep,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    let fork_id = job.subject_id.as_str();
    match step {
        JobStep::CaptureRaw => match forks::capture_raw(ctx, fork_id).await {
            Ok(Some(failure_code)) => StepOutcome::Advance {
                next_step: JobStep::Abandon,
                checkpoint: serde_json::json!({ "failure_code": failure_code }),
            },
            Ok(None) => {
                let row: Option<(String, String)> = sqlx::query_as(
                    "SELECT state, target_environment_id FROM environment_fork_captures WHERE id = $1",
                )
                .bind(fork_id)
                .fetch_optional(&ctx.pool)
                .await
                .ok()
                .flatten();
                match row {
                    Some((state, target_env_id)) if state == "ready" => StepOutcome::Advance {
                        next_step: JobStep::TriggerTargetCreate,
                        checkpoint: serde_json::json!({
                            "direct_kept": true,
                            "target_environment_id": target_env_id,
                        }),
                    },
                    Some((state, _)) if state == "failed" => StepOutcome::Complete {
                        checkpoint: serde_json::json!({ "failed": true }),
                    },
                    _ => StepOutcome::Advance {
                        next_step: JobStep::Clear,
                        checkpoint: serde_json::json!({ "raw_captured": true }),
                    },
                }
            }
            Err(err) => StepOutcome::Retry(format!("{err:#}")),
        },
        JobStep::Clear => match forks::run_clearing(ctx, fork_id).await {
            Ok(Some(failure_code)) => StepOutcome::Advance {
                next_step: JobStep::Abandon,
                checkpoint: serde_json::json!({ "failure_code": failure_code }),
            },
            Ok(None) => StepOutcome::Advance {
                next_step: JobStep::Keep,
                checkpoint: serde_json::json!({ "cleared": true }),
            },
            Err(err) => StepOutcome::Retry(format!("{err:#}")),
        },
        JobStep::Keep => match forks::keep_and_finish(ctx, fork_id).await {
            Ok(Some(target_environment_id)) => StepOutcome::Advance {
                next_step: JobStep::TriggerTargetCreate,
                checkpoint: serde_json::json!({
                    "kept": true,
                    "target_environment_id": target_environment_id,
                }),
            },
            Ok(None) => StepOutcome::Complete {
                checkpoint: serde_json::json!({ "kept": true, "target_already_settled": true }),
            },
            Err(err) => StepOutcome::Retry(format!("{err:#}")),
        },
        JobStep::TriggerTargetCreate => {
            let target_env_id = job
                .checkpoint_json
                .get("target_environment_id")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            let target_env_id = match target_env_id {
                Some(id) if !id.is_empty() => id,
                _ => match sqlx::query_scalar::<_, String>(
                    "SELECT target_environment_id FROM environment_fork_captures WHERE id = $1",
                )
                .bind(fork_id)
                .fetch_optional(&ctx.pool)
                .await
                {
                    Ok(Some(id)) => id,
                    Ok(None) => {
                        return StepOutcome::Complete {
                            checkpoint: serde_json::json!({ "fork_missing": true }),
                        };
                    }
                    Err(err) => return StepOutcome::Retry(format!("{err:#}")),
                },
            };
            match forks::trigger_target_create(ctx, &target_env_id).await {
                Ok(()) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({
                        "target_triggered": true,
                        "target_environment_id": target_env_id,
                    }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            }
        }
        JobStep::Abandon => {
            let code = job
                .checkpoint_json
                .get("failure_code")
                .and_then(|v| v.as_str())
                .unwrap_or(forks::FAILURE_FORK_CAPTURE_RAW);
            match forks::abandon_capture(ctx, fork_id, code).await {
                Ok(()) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "abandoned": true, "failure_code": code }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            }
        }
        other => StepOutcome::FailTerminal(format!(
            "unexpected step '{}' for fork_capture",
            other.as_str()
        )),
    }
}

async fn run_fork_delete_step(ctx: &WorkerContext, fork_id: &str) -> StepOutcome {
    match forks::delete_fork_capture(ctx, fork_id).await {
        Ok(()) => StepOutcome::Complete {
            checkpoint: serde_json::json!({ "deleted": true }),
        },
        Err(err) => StepOutcome::Retry(format!("{err:#}")),
    }
}

async fn run_checkpoint_restore_step(
    ctx: &WorkerContext,
    step: JobStep,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    let environment_id = job.subject_id.as_str();
    let authority = match ActivityAuthority::claim_inline_restoring(&ctx.pool, environment_id).await
    {
        Ok(Some(authority)) => authority,
        Ok(None) => {
            // Another owner currently holds the generation claim or no active
            // restore operation remains.
            let active: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                     SELECT 1 FROM environment_restore_operations
                      WHERE environment_id = $1
                        AND state IN ('pending', 'stopping', 'staging', 'restoring')
                 )",
            )
            .bind(environment_id)
            .fetch_one(&ctx.pool)
            .await
            .unwrap_or(false);
            if !active {
                return StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "already_settled": true }),
                };
            }
            return StepOutcome::Retry(
                "environment generation claim busy; retrying checkpoint restore".to_owned(),
            );
        }
        Err(err) => return StepOutcome::Retry(format!("{err:#}")),
    };

    let outcome = match step {
        JobStep::ExecuteRestore => {
            match Box::pin(restore::execute_environment_restore(
                ctx,
                environment_id,
                &authority,
                true,
            ))
            .await
            {
                Ok(()) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "restored": true }),
                },
                Err(err) if is_authority_lost(&err) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "authority_lost": true }),
                },
                Err(err) => {
                    if let Some((code, message)) = restore::terminal_restore_failure_parts(&err) {
                        StepOutcome::Advance {
                            next_step: JobStep::RollbackRestore,
                            checkpoint: serde_json::json!({
                                "error_code": code,
                                "error_message": message,
                            }),
                        }
                    } else {
                        StepOutcome::Retry(format!("{err:#}"))
                    }
                }
            }
        }
        JobStep::RollbackRestore => {
            let code = job
                .checkpoint_json
                .get("error_code")
                .and_then(|v| v.as_str())
                .unwrap_or("restore_failed");
            let message = job
                .checkpoint_json
                .get("error_message")
                .and_then(|v| v.as_str())
                .unwrap_or("checkpoint restore failed");
            match restore::rollback_environment_restore(
                ctx,
                environment_id,
                &authority,
                code,
                message,
            )
            .await
            {
                Ok(()) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({
                        "rolled_back": true,
                        "error_code": code,
                    }),
                },
                Err(err) if is_authority_lost(&err) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "authority_lost": true }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            }
        }
        other => StepOutcome::FailTerminal(format!(
            "unexpected step '{}' for checkpoint_restore",
            other.as_str()
        )),
    };

    if let Err(err) = authority.mark_inline_op_done("restore").await {
        tracing::warn!(
            environment_id,
            error = %format!("{err:#}"),
            "orchestration_jobs: failed to release restore generation claim"
        );
    }
    outcome
}

/// Native persisted step machine for `JobKind::DestroyGc`.
///
/// Acquires an inline `ActivityAuthority` generation fence and runs the full
/// idempotent `handle_environment_destroy` teardown (runtime teardown, DNS,
/// volumes, bindings, confidential key/RVPS revocation, checkpoints, forks,
/// RAM blobs, and external-cleanup marker) with zero Temporal dependency.
/// When a live Temporal workflow currently owns the environment's generation,
/// hands off cleanly to `trigger_environment(env_id, "destroy")` instead of
/// racing it.
async fn run_destroy_gc_step(
    ctx: &WorkerContext,
    step: JobStep,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    if step != JobStep::Execute {
        return StepOutcome::FailTerminal(format!(
            "unexpected step '{}' for destroy_gc",
            step.as_str()
        ));
    }

    let environment_id = job.subject_id.as_str();
    let needs_cleanup: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1
               FROM public.environments
              WHERE id = $1
                AND desired_state = 'destroyed'
                AND external_cleanup_completed_at IS NULL
         )",
    )
    .bind(environment_id)
    .fetch_one(&ctx.pool)
    .await
    .unwrap_or(true);
    if !needs_cleanup {
        return StepOutcome::Complete {
            checkpoint: serde_json::json!({ "already_settled": true }),
        };
    }

    let authority =
        match ActivityAuthority::claim_inline_destroying(&ctx.pool, environment_id).await {
            Ok(Some(authority)) => authority,
            Ok(None) => {
                // Re-check whether cleanup is still pending; if so, a live Temporal
                // workflow holds the generation fence, so hand off without racing.
                let still_pending: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                     SELECT 1
                       FROM public.environments
                      WHERE id = $1
                        AND desired_state = 'destroyed'
                        AND external_cleanup_completed_at IS NULL
                 )",
                )
                .bind(environment_id)
                .fetch_one(&ctx.pool)
                .await
                .unwrap_or(false);
                if !still_pending {
                    return StepOutcome::Complete {
                        checkpoint: serde_json::json!({ "already_settled": true }),
                    };
                }
                if ctx.temporal_trigger.is_none() {
                    return StepOutcome::Retry(
                        "generation currently claimed by another operation; retrying destroy_gc"
                            .to_owned(),
                    );
                }
                return match ctx.trigger_environment(environment_id, "destroy").await {
                    Ok(()) => StepOutcome::Complete {
                        checkpoint: serde_json::json!({ "dispatched_temporal_fallback": true }),
                    },
                    Err(err) => StepOutcome::Retry(format!("{err:#}")),
                };
            }
            Err(err) => return StepOutcome::Retry(format!("{err:#}")),
        };

    let payload = crate::worker::JobPayload {
        environment_id: environment_id.to_owned(),
        action: "destroy".to_owned(),
        ..Default::default()
    };
    let outcome =
        match crate::worker::lifecycle::handle_environment_destroy(ctx, &payload, &authority).await
        {
            Ok(()) => StepOutcome::Complete {
                checkpoint: serde_json::json!({ "destroyed_native": true }),
            },
            Err(err) if is_authority_lost(&err) => StepOutcome::Complete {
                checkpoint: serde_json::json!({ "authority_lost": true }),
            },
            Err(err) => StepOutcome::Retry(format!("{err:#}")),
        };

    if let Err(err) = authority.mark_inline_op_done("destroy").await {
        tracing::warn!(
            environment_id,
            error = %format!("{err:#}"),
            "orchestration_jobs: failed to release destroy generation claim"
        );
    }
    outcome
}

/// Native execution for `JobKind::LiveMigration` and `JobKind::NodeDrain`.
///
/// Supports both `mode = "live"` (Metal V2 / raw-block live migration) and
/// `mode = "phase1"` (default hibernate-move cross-node migration).
async fn run_migration_step(
    ctx: &WorkerContext,
    kind: JobKind,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    let subject_id = job.subject_id.as_str();
    let target_node = job
        .payload_json
        .get("target_node")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if target_node.is_empty() {
        return StepOutcome::FailTerminal(format!(
            "{} job missing payload_json.target_node",
            kind.as_str()
        ));
    }
    let actor_user_id = job
        .payload_json
        .get("actor_user_id")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    let sync_timeout = crate::worker::migrate::clamp_sync_timeout(
        job.payload_json
            .get("sync_timeout_secs")
            .and_then(|v| v.as_u64()),
    );
    let mode = job
        .payload_json
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("phase1");

    if mode == "live" {
        let params = crate::worker::migrate::LiveMigrationParams {
            environment_id: subject_id.to_owned(),
            target_node: target_node.to_owned(),
            actor_user_id,
            sync_timeout,
            sync_poll_interval: crate::worker::migrate::DEFAULT_REPLICA_SYNC_POLL_INTERVAL,
            dual_primary_ttl: job
                .payload_json
                .get("dual_primary_ttl_secs")
                .and_then(|v| v.as_u64())
                .map(Duration::from_secs),
        };
        match crate::worker::migrate::execute_live_migration(ctx, &params).await {
            Ok(_) => StepOutcome::Complete {
                checkpoint: serde_json::json!({
                    "migrated": true,
                    "mode": "live",
                    "target_node": target_node,
                }),
            },
            Err(err) => StepOutcome::FailTerminal(format!("{err:#}")),
        }
    } else {
        let params = crate::worker::migrate::Phase1MigrationParams {
            environment_id: subject_id.to_owned(),
            target_node: target_node.to_owned(),
            actor_user_id,
            sync_timeout,
            sync_poll_interval: crate::worker::migrate::DEFAULT_REPLICA_SYNC_POLL_INTERVAL,
        };
        match crate::worker::migrate::execute_phase1_migration(ctx, &params).await {
            Ok(_) => StepOutcome::Complete {
                checkpoint: serde_json::json!({
                    "migrated": true,
                    "mode": "phase1",
                    "target_node": target_node,
                }),
            },
            Err(err) => StepOutcome::FailTerminal(format!("{err:#}")),
        }
    }
}
