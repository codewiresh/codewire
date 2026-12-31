//! Native persisted step state machines for slow/multi-node lifecycle jobs
//! (`r2_hibernate`, `r2_uffd_wake`, `cold_oci_pull`, `sev_snp_boot`) under
//! `public.orchestration_jobs` (D3B Phase 2, #8840).
//!
//! Every step acquires an inline [`ActivityAuthority`] generation fence before
//! mutating runtime or database state, releases the claim on exit, and hands
//! off cleanly to Temporal (`trigger_environment`) without racing when a live
//! Temporal workflow already owns the environment's generation.

use sqlx::FromRow;

use super::executor::StepOutcome;
use super::{JobKind, JobStep, OrchestrationJobRow};
use crate::worker::activity_authority::{ActivityAuthority, is_authority_lost};
use crate::worker::setup::SetupAfterCreate;
use crate::worker::setup_lease::SetupActivityIdentity;
use crate::worker::{JobPayload, WorkerContext, create, host_lifecycle, lifecycle, resize, setup};

#[derive(Debug, Clone, FromRow)]
pub(super) struct EnvStateRow {
    pub(super) state: String,
    pub(super) desired_state: String,
    pub(super) hibernated: bool,
    pub(super) setup_complete: bool,
    pub(super) setup_failed: bool,
}

async fn load_env_state(pool: &sqlx::PgPool, environment_id: &str) -> Option<EnvStateRow> {
    sqlx::query_as::<_, EnvStateRow>(
        "SELECT e.state,
                e.desired_state,
                (e.hibernated_at IS NOT NULL) AS hibernated,
                COALESCE(b.setup_complete, e.runtime_backend = 'host') AS setup_complete,
                (NULLIF(BTRIM(COALESCE(b.setup_error, '')), '') IS NOT NULL) AS setup_failed
           FROM public.environments e
           LEFT JOIN public.sandbox_environment_backend b
             ON b.environment_id = e.id
          WHERE e.id = $1",
    )
    .bind(environment_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
}

/// Native persisted step state machine for `JobKind::R2Hibernate`.
///
/// Steps:
/// - `Execute`: acquire inline `hibernate` authority fence and run idempotent
///   `handle_environment_stop` (which persists the VM hibernate record / RAM
///   blob and stops the runtime), advancing to `Verify`.
/// - `Verify`: confirm the environment settled to `stopped` (or that a newer
///   intent superseded `desired_state = 'stopped'`); loop back to `Execute`
///   if the stop did not finish.
pub(super) async fn run_r2_hibernate_step(
    ctx: &WorkerContext,
    step: JobStep,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    let environment_id = job.subject_id.as_str();
    match step {
        JobStep::Execute => run_r2_hibernate_execute(ctx, environment_id).await,
        JobStep::Verify => run_r2_hibernate_verify(ctx, environment_id).await,
        other => StepOutcome::FailTerminal(format!(
            "unexpected step '{}' for r2_hibernate",
            other.as_str()
        )),
    }
}

async fn run_r2_hibernate_execute(ctx: &WorkerContext, environment_id: &str) -> StepOutcome {
    let needs_stop = load_env_state(&ctx.pool, environment_id)
        .await
        .is_some_and(|row| {
            row.desired_state == "stopped"
                && !matches!(row.state.as_str(), "stopped" | "destroying" | "destroyed")
        });
    if !needs_stop {
        return StepOutcome::Complete {
            checkpoint: serde_json::json!({ "already_settled": true }),
        };
    }

    let authority = match ActivityAuthority::claim_inline_stopping(&ctx.pool, environment_id).await
    {
        Ok(Some(authority)) => authority,
        Ok(None) => {
            let still_pending =
                load_env_state(&ctx.pool, environment_id)
                    .await
                    .is_some_and(|row| {
                        row.desired_state == "stopped"
                            && !matches!(row.state.as_str(), "stopped" | "destroying" | "destroyed")
                    });
            if !still_pending {
                return StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "already_settled": true }),
                };
            }
            if ctx.temporal_trigger.is_none() {
                return StepOutcome::Retry(
                    "generation currently claimed by another operation; retrying r2_hibernate"
                        .to_owned(),
                );
            }
            return match ctx.trigger_environment(environment_id, "stop").await {
                Ok(()) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "dispatched_temporal_fallback": true }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            };
        }
        Err(err) => return StepOutcome::Retry(format!("{err:#}")),
    };

    let payload = JobPayload {
        environment_id: environment_id.to_owned(),
        action: "stop".to_owned(),
        ..Default::default()
    };
    let outcome = match Box::pin(lifecycle::handle_environment_stop(
        ctx, &payload, &authority,
    ))
    .await
    {
        Ok(()) => StepOutcome::Advance {
            next_step: JobStep::Verify,
            checkpoint: serde_json::json!({ "stopped_native": true }),
        },
        Err(err) if is_authority_lost(&err) => StepOutcome::Complete {
            checkpoint: serde_json::json!({ "authority_lost": true }),
        },
        Err(err) => StepOutcome::Retry(format!("{err:#}")),
    };

    if let Err(err) = authority.mark_inline_op_done("hibernate").await {
        tracing::warn!(
            environment_id,
            error = %format!("{err:#}"),
            "orchestration_jobs: failed to release hibernate generation claim"
        );
    }
    outcome
}

pub(super) fn classify_r2_hibernate_verify(
    environment_id: &str,
    row: Option<&EnvStateRow>,
) -> StepOutcome {
    match row {
        None => StepOutcome::Complete {
            checkpoint: serde_json::json!({ "verified": true, "environment_missing": true }),
        },
        Some(row) if row.desired_state != "stopped" || row.state == "stopped" => {
            StepOutcome::Complete {
                checkpoint: serde_json::json!({
                    "verified": true,
                    "state": row.state,
                    "desired_state": row.desired_state,
                    "hibernated": row.hibernated,
                }),
            }
        }
        Some(row) => StepOutcome::RetryAt {
            next_step: JobStep::Execute,
            error: format!(
                "environment '{environment_id}' remained in state '{}' after hibernate stop; retrying with backoff",
                row.state
            ),
        },
    }
}

async fn run_r2_hibernate_verify(ctx: &WorkerContext, environment_id: &str) -> StepOutcome {
    let row = load_env_state(&ctx.pool, environment_id).await;
    classify_r2_hibernate_verify(environment_id, row.as_ref())
}

/// Native persisted step state machine for `JobKind::R2UffdWake`.
///
/// Steps:
/// - `Execute`: acquire inline `wake` authority fence and run idempotent
///   `handle_environment_start_native` (which restores from the hibernate
///   RAM blob / UFFD snapshot or cold-starts if invalid), advancing to `Verify`.
/// - `Verify`: confirm the environment reached `running` (or was superseded).
pub(super) async fn run_r2_uffd_wake_step(
    ctx: &WorkerContext,
    step: JobStep,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    let environment_id = job.subject_id.as_str();
    match step {
        JobStep::Execute => run_r2_uffd_wake_execute(ctx, job, environment_id).await,
        JobStep::Verify => run_r2_uffd_wake_verify(ctx, environment_id).await,
        other => StepOutcome::FailTerminal(format!(
            "unexpected step '{}' for r2_uffd_wake",
            other.as_str()
        )),
    }
}

async fn run_r2_uffd_wake_execute(
    ctx: &WorkerContext,
    job: &OrchestrationJobRow,
    environment_id: &str,
) -> StepOutcome {
    let needs_wake = load_env_state(&ctx.pool, environment_id)
        .await
        .is_some_and(|row| {
            row.desired_state == "started"
                && matches!(row.state.as_str(), "stopped" | "starting" | "error")
        });
    if !needs_wake {
        return StepOutcome::Complete {
            checkpoint: serde_json::json!({ "already_settled": true }),
        };
    }

    let authority = match ActivityAuthority::claim_inline_starting(&ctx.pool, environment_id).await
    {
        Ok(Some(authority)) => authority,
        Ok(None) => {
            let still_pending =
                load_env_state(&ctx.pool, environment_id)
                    .await
                    .is_some_and(|row| {
                        row.desired_state == "started"
                            && matches!(row.state.as_str(), "stopped" | "starting" | "error")
                    });
            if !still_pending {
                return StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "already_settled": true }),
                };
            }
            if ctx.temporal_trigger.is_none() {
                return StepOutcome::Retry(
                    "generation currently claimed by another operation; retrying r2_uffd_wake"
                        .to_owned(),
                );
            }
            return match ctx.trigger_environment(environment_id, "start").await {
                Ok(()) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "dispatched_temporal_fallback": true }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            };
        }
        Err(err) => return StepOutcome::Retry(format!("{err:#}")),
    };

    let setup_identity = match SetupActivityIdentity::new(
        authority.operation_generation(),
        format!("job:{}:wake", job.id),
        u32::try_from(job.attempts.max(1)).unwrap_or(1),
    ) {
        Ok(id) => id,
        Err(err) => {
            let _ = authority.mark_inline_op_done("wake").await;
            return StepOutcome::FailTerminal(format!("build wake setup identity: {err:#}"));
        }
    };
    let payload = JobPayload {
        environment_id: environment_id.to_owned(),
        action: "start".to_owned(),
        ..Default::default()
    };
    let outcome = match Box::pin(lifecycle::handle_environment_start_native(
        ctx,
        &payload,
        &authority,
        setup_identity,
    ))
    .await
    {
        Ok(()) => StepOutcome::Advance {
            next_step: JobStep::Verify,
            checkpoint: serde_json::json!({ "woken_native": true }),
        },
        Err(err) if is_authority_lost(&err) => StepOutcome::Complete {
            checkpoint: serde_json::json!({ "authority_lost": true }),
        },
        Err(err) => StepOutcome::Retry(format!("{err:#}")),
    };

    if let Err(err) = authority.mark_inline_op_done("wake").await {
        tracing::warn!(
            environment_id,
            error = %format!("{err:#}"),
            "orchestration_jobs: failed to release wake generation claim"
        );
    }
    outcome
}

pub(super) fn classify_r2_uffd_wake_verify(
    environment_id: &str,
    row: Option<&EnvStateRow>,
) -> StepOutcome {
    match row {
        None => StepOutcome::Complete {
            checkpoint: serde_json::json!({ "verified": true, "environment_missing": true }),
        },
        Some(row) if row.desired_state != "started" || row.state == "running" => {
            StepOutcome::Complete {
                checkpoint: serde_json::json!({
                    "verified": true,
                    "state": row.state,
                    "desired_state": row.desired_state,
                }),
            }
        }
        Some(row) if row.state == "error" => StepOutcome::FailTerminal(format!(
            "environment '{environment_id}' entered error state during wake"
        )),
        Some(row) => StepOutcome::RetryAt {
            next_step: JobStep::Execute,
            error: format!(
                "environment '{environment_id}' remained in state '{}' after wake start; retrying with backoff",
                row.state
            ),
        },
    }
}

async fn run_r2_uffd_wake_verify(ctx: &WorkerContext, environment_id: &str) -> StepOutcome {
    let row = load_env_state(&ctx.pool, environment_id).await;
    classify_r2_uffd_wake_verify(environment_id, row.as_ref())
}

/// Native persisted step state machine for `JobKind::ColdOciPull` and
/// `JobKind::SevSnpBoot`.
///
/// Steps:
/// - `Execute`: acquire inline boot authority fence, run idempotent
///   `handle_environment_create_before_setup` (including full confidential
///   SEV-SNP KBS attestation + LUKS2/dm-integrity boot or cold OCI pull), and
///   either finish inline when no setup work exists or advance to `Finalize`.
/// - `Finalize`: acquire inline boot authority fence and run
///   `handle_environment_setup_native` so crash/lease-expiry during slow setup
///   resumes directly in setup without repeating VM/Pod boot.
pub(super) async fn run_boot_step(
    ctx: &WorkerContext,
    kind: JobKind,
    step: JobStep,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    let environment_id = job.subject_id.as_str();
    let op_kind = kind.as_str();
    match step {
        JobStep::Execute => run_boot_execute(ctx, op_kind, environment_id).await,
        JobStep::Finalize => run_boot_finalize(ctx, job, op_kind, environment_id).await,
        other => StepOutcome::FailTerminal(format!(
            "unexpected step '{}' for {op_kind}",
            other.as_str()
        )),
    }
}

pub(super) fn classify_boot_execute_precheck(row: Option<&EnvStateRow>) -> Option<StepOutcome> {
    match row {
        Some(row)
            if row.desired_state == "started"
                && matches!(row.state.as_str(), "pending" | "creating") =>
        {
            None
        }
        Some(row)
            if row.desired_state == "started"
                && row.state == "running"
                && !row.setup_complete
                && !row.setup_failed =>
        {
            // Inline create (e.g. Metal V2 TX3) already transitioned
            // `creating -> running` while deferring durable setup. Advance
            // directly to `Finalize` so `environment.setup` runs instead of
            // settling with `setup_complete = false`.
            Some(StepOutcome::Advance {
                next_step: JobStep::Finalize,
                checkpoint: serde_json::json!({
                    "already_running": true,
                    "advancing_to_setup": true,
                }),
            })
        }
        _ => Some(StepOutcome::Complete {
            checkpoint: serde_json::json!({ "already_settled": true }),
        }),
    }
}

async fn run_boot_execute(ctx: &WorkerContext, op_kind: &str, environment_id: &str) -> StepOutcome {
    let initial = load_env_state(&ctx.pool, environment_id).await;
    if let Some(outcome) = classify_boot_execute_precheck(initial.as_ref()) {
        return outcome;
    }

    let authority =
        match ActivityAuthority::claim_inline_booting(&ctx.pool, environment_id, op_kind).await {
            Ok(Some(authority)) => authority,
            Ok(None) => {
                let current = load_env_state(&ctx.pool, environment_id).await;
                if let Some(outcome) = classify_boot_execute_precheck(current.as_ref()) {
                    return outcome;
                }
                if ctx.temporal_trigger.is_none() {
                    return StepOutcome::Retry(format!(
                        "generation currently claimed by another operation; retrying {op_kind}"
                    ));
                }
                return match ctx.trigger_environment(environment_id, "create").await {
                    Ok(()) => StepOutcome::Complete {
                        checkpoint: serde_json::json!({ "dispatched_temporal_fallback": true }),
                    },
                    Err(err) => StepOutcome::Retry(format!("{err:#}")),
                };
            }
            Err(err) => return StepOutcome::Retry(format!("{err:#}")),
        };

    let create_payload = JobPayload {
        environment_id: environment_id.to_owned(),
        action: "environment.create".to_owned(),
        ..Default::default()
    };
    let outcome = match Box::pin(create::handle_environment_create_before_setup(
        ctx,
        &create_payload,
        &authority,
    ))
    .await
    {
        Ok(Some(handover)) => {
            if handover.setup_completed() {
                handover.record_pod_start_marks(ctx, &authority).await;
                StepOutcome::Complete {
                    checkpoint: serde_json::json!({
                        "booted_native": true,
                        "setup_completed": true,
                    }),
                }
            } else {
                let setup_payload = JobPayload {
                    environment_id: environment_id.to_owned(),
                    action: "environment.setup".to_owned(),
                    ..Default::default()
                };
                match Box::pin(setup::handle_environment_setup_after_create_inline(
                    ctx,
                    &setup_payload,
                    &authority,
                    &handover,
                ))
                .await
                {
                    Ok(SetupAfterCreate::Ran) => StepOutcome::Complete {
                        checkpoint: serde_json::json!({
                            "booted_native": true,
                            "setup_completed_inline": true,
                        }),
                    },
                    Ok(SetupAfterCreate::Deferred) => StepOutcome::Advance {
                        next_step: JobStep::Finalize,
                        checkpoint: serde_json::json!({
                            "booted_native": true,
                            "setup_deferred": true,
                        }),
                    },
                    Err(err) if is_authority_lost(&err) => StepOutcome::Complete {
                        checkpoint: serde_json::json!({ "authority_lost": true }),
                    },
                    Err(err) => StepOutcome::Retry(format!("{err:#}")),
                }
            }
        }
        Ok(None) => StepOutcome::Complete {
            checkpoint: serde_json::json!({ "booted_native": true, "handover_none": true }),
        },
        Err(err) if is_authority_lost(&err) => StepOutcome::Complete {
            checkpoint: serde_json::json!({ "authority_lost": true }),
        },
        Err(err) => StepOutcome::Retry(format!("{err:#}")),
    };

    if let Err(err) = authority.mark_inline_op_done(op_kind).await {
        tracing::warn!(
            environment_id,
            op_kind,
            error = %format!("{err:#}"),
            "orchestration_jobs: failed to release boot generation claim"
        );
    }
    outcome
}

async fn run_boot_finalize(
    ctx: &WorkerContext,
    job: &OrchestrationJobRow,
    op_kind: &str,
    environment_id: &str,
) -> StepOutcome {
    let needs_setup = load_env_state(&ctx.pool, environment_id)
        .await
        .is_some_and(|row| {
            row.desired_state == "started"
                && row.state == "running"
                && !row.setup_complete
                && !row.setup_failed
        });
    if !needs_setup {
        return StepOutcome::Complete {
            checkpoint: serde_json::json!({ "already_settled": true }),
        };
    }

    let authority = match ActivityAuthority::claim_inline_booting(
        &ctx.pool,
        environment_id,
        op_kind,
    )
    .await
    {
        Ok(Some(authority)) => authority,
        Ok(None) => {
            if ctx.temporal_trigger.is_none() {
                return StepOutcome::Retry(format!(
                    "generation currently claimed by another operation; retrying {op_kind} finalize"
                ));
            }
            return match ctx.trigger_environment(environment_id, "reconcile").await {
                Ok(()) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "dispatched_temporal_fallback": true }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            };
        }
        Err(err) => return StepOutcome::Retry(format!("{err:#}")),
    };

    let setup_identity = match SetupActivityIdentity::new(
        authority.operation_generation(),
        format!("job:{}:{op_kind}", job.id),
        u32::try_from(job.attempts.max(1)).unwrap_or(1),
    ) {
        Ok(id) => id,
        Err(err) => {
            let _ = authority.mark_inline_op_done(op_kind).await;
            return StepOutcome::FailTerminal(format!("build setup identity: {err:#}"));
        }
    };
    let setup_payload = JobPayload {
        environment_id: environment_id.to_owned(),
        action: "environment.setup".to_owned(),
        ..Default::default()
    };
    let outcome = match Box::pin(setup::handle_environment_setup_native(
        ctx,
        &setup_payload,
        &authority,
        setup_identity,
    ))
    .await
    {
        Ok(()) => StepOutcome::Complete {
            checkpoint: serde_json::json!({
                "booted_native": true,
                "setup_finalized_native": true,
            }),
        },
        Err(err) if is_authority_lost(&err) => StepOutcome::Complete {
            checkpoint: serde_json::json!({ "authority_lost": true }),
        },
        Err(err) => StepOutcome::Retry(format!("{err:#}")),
    };

    if let Err(err) = authority.mark_inline_op_done(op_kind).await {
        tracing::warn!(
            environment_id,
            op_kind,
            error = %format!("{err:#}"),
            "orchestration_jobs: failed to release boot finalize generation claim"
        );
    }
    outcome
}

/// Native persisted step state machine for `JobKind::EnvironmentResize`.
pub(super) async fn run_resize_step(
    ctx: &WorkerContext,
    step: JobStep,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    let environment_id = job.subject_id.as_str();
    match step {
        JobStep::Execute => run_resize_execute(ctx, job, environment_id).await,
        other => StepOutcome::FailTerminal(format!(
            "unexpected step '{}' for environment_resize",
            other.as_str()
        )),
    }
}

async fn run_resize_execute(
    ctx: &WorkerContext,
    job: &OrchestrationJobRow,
    environment_id: &str,
) -> StepOutcome {
    let needs_resize = load_env_state(&ctx.pool, environment_id)
        .await
        .is_some_and(|row| row.desired_state == "resized" && row.state == "resizing");
    if !needs_resize {
        return StepOutcome::Complete {
            checkpoint: serde_json::json!({ "already_settled": true }),
        };
    }

    let authority = match ActivityAuthority::claim_inline_resizing(&ctx.pool, environment_id).await
    {
        Ok(Some(authority)) => authority,
        Ok(None) => {
            let still_pending = load_env_state(&ctx.pool, environment_id)
                .await
                .is_some_and(|row| row.desired_state == "resized" && row.state == "resizing");
            if !still_pending {
                return StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "already_settled": true }),
                };
            }
            if ctx.temporal_trigger.is_none() {
                return StepOutcome::Retry(
                    "generation currently claimed by another operation; retrying environment_resize"
                        .to_owned(),
                );
            }
            return match ctx.trigger_environment(environment_id, "resize").await {
                Ok(()) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "dispatched_temporal_fallback": true }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            };
        }
        Err(err) => return StepOutcome::Retry(format!("{err:#}")),
    };

    let outcome = match host_lifecycle::is_host(&ctx.pool, environment_id).await {
        Ok(true) => match host_lifecycle::unsupported(&ctx.pool, &authority, "Resize").await {
            Ok(()) => StepOutcome::Complete {
                checkpoint: serde_json::json!({ "host_unsupported": true }),
            },
            Err(err) if is_authority_lost(&err) => StepOutcome::Complete {
                checkpoint: serde_json::json!({ "authority_lost": true }),
            },
            Err(err) => StepOutcome::Retry(format!("{err:#}")),
        },
        Ok(false) => {
            let final_attempt = job.attempts >= job.max_attempts;
            match Box::pin(resize::run_environment_resize(
                ctx,
                environment_id,
                &authority,
                final_attempt,
            ))
            .await
            {
                Ok(()) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "resized_native": true }),
                },
                Err(err) if is_authority_lost(&err) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "authority_lost": true }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            }
        }
        Err(err) => StepOutcome::Retry(format!("{err:#}")),
    };

    if let Err(err) = authority.mark_inline_op_done("resize").await {
        tracing::warn!(
            environment_id,
            error = %format!("{err:#}"),
            "orchestration_jobs: failed to release resize generation claim"
        );
    }
    outcome
}

/// Native persisted step state machine for `JobKind::RetrySetup`.
pub(super) async fn run_retry_setup_step(
    ctx: &WorkerContext,
    step: JobStep,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    let environment_id = job.subject_id.as_str();
    match step {
        JobStep::Execute => run_retry_setup_execute(ctx, job, environment_id).await,
        other => StepOutcome::FailTerminal(format!(
            "unexpected step '{}' for retry_setup",
            other.as_str()
        )),
    }
}

async fn run_retry_setup_execute(
    ctx: &WorkerContext,
    job: &OrchestrationJobRow,
    environment_id: &str,
) -> StepOutcome {
    let needs_setup = load_env_state(&ctx.pool, environment_id)
        .await
        .is_some_and(|row| {
            row.desired_state == "started"
                && matches!(row.state.as_str(), "running" | "creating")
                && !row.setup_complete
        });
    if !needs_setup {
        return StepOutcome::Complete {
            checkpoint: serde_json::json!({ "already_settled": true }),
        };
    }

    let authority = match ActivityAuthority::claim_inline_setup(&ctx.pool, environment_id).await {
        Ok(Some(authority)) => authority,
        Ok(None) => {
            let still_pending =
                load_env_state(&ctx.pool, environment_id)
                    .await
                    .is_some_and(|row| {
                        row.desired_state == "started"
                            && matches!(row.state.as_str(), "running" | "creating")
                            && !row.setup_complete
                    });
            if !still_pending {
                return StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "already_settled": true }),
                };
            }
            if ctx.temporal_trigger.is_none() {
                return StepOutcome::Retry(
                    "generation currently claimed by another operation; retrying retry_setup"
                        .to_owned(),
                );
            }
            return match ctx.trigger_environment(environment_id, "retry_setup").await {
                Ok(()) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "dispatched_temporal_fallback": true }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            };
        }
        Err(err) => return StepOutcome::Retry(format!("{err:#}")),
    };

    let outcome = match host_lifecycle::is_host(&ctx.pool, environment_id).await {
        Ok(true) => match host_lifecycle::setup(&ctx.pool, &authority).await {
            Ok(()) => StepOutcome::Complete {
                checkpoint: serde_json::json!({ "host_setup_native": true }),
            },
            Err(err) if is_authority_lost(&err) => StepOutcome::Complete {
                checkpoint: serde_json::json!({ "authority_lost": true }),
            },
            Err(err) => StepOutcome::Retry(format!("{err:#}")),
        },
        Ok(false) => {
            let setup_identity = match SetupActivityIdentity::new(
                authority.operation_generation(),
                format!("job:{}:retry_setup", job.id),
                u32::try_from(job.attempts.max(1)).unwrap_or(1),
            ) {
                Ok(id) => id,
                Err(err) => {
                    let _ = authority.mark_inline_op_done("retry_setup").await;
                    return StepOutcome::FailTerminal(format!(
                        "build retry_setup identity: {err:#}"
                    ));
                }
            };
            let setup_payload = JobPayload {
                environment_id: environment_id.to_owned(),
                action: "environment.setup".to_owned(),
                ..Default::default()
            };
            match Box::pin(setup::handle_environment_setup_native(
                ctx,
                &setup_payload,
                &authority,
                setup_identity,
            ))
            .await
            {
                Ok(()) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "setup_retried_native": true }),
                },
                Err(err) if is_authority_lost(&err) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "authority_lost": true }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            }
        }
        Err(err) => StepOutcome::Retry(format!("{err:#}")),
    };

    if let Err(err) = authority.mark_inline_op_done("retry_setup").await {
        tracing::warn!(
            environment_id,
            error = %format!("{err:#}"),
            "orchestration_jobs: failed to release retry_setup generation claim"
        );
    }
    outcome
}

/// Native persisted step state machine for `JobKind::RestartSources`.
pub(super) async fn run_restart_sources_step(
    ctx: &WorkerContext,
    step: JobStep,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    let environment_id = job.subject_id.as_str();
    match step {
        JobStep::Execute => run_restart_sources_execute(ctx, job, environment_id).await,
        JobStep::Verify => run_r2_uffd_wake_verify(ctx, environment_id).await,
        other => StepOutcome::FailTerminal(format!(
            "unexpected step '{}' for restart_sources",
            other.as_str()
        )),
    }
}

async fn run_restart_sources_execute(
    ctx: &WorkerContext,
    job: &OrchestrationJobRow,
    environment_id: &str,
) -> StepOutcome {
    let Some(env_row) = load_env_state(&ctx.pool, environment_id).await else {
        return StepOutcome::Complete {
            checkpoint: serde_json::json!({ "already_settled": true, "environment_missing": true }),
        };
    };
    let needs_restart = env_row.desired_state == "started"
        && matches!(env_row.state.as_str(), "stopping" | "stopped" | "starting");
    if !needs_restart {
        return StepOutcome::Complete {
            checkpoint: serde_json::json!({ "already_settled": true }),
        };
    }

    let claimed = ActivityAuthority::claim_inline_restart_sources(&ctx.pool, environment_id).await;
    let authority = match claimed {
        Ok(Some(authority)) => authority,
        Ok(None) => {
            let still_pending =
                load_env_state(&ctx.pool, environment_id)
                    .await
                    .is_some_and(|row| {
                        row.desired_state == "started"
                            && matches!(row.state.as_str(), "stopping" | "stopped" | "starting")
                    });
            if !still_pending {
                return StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "already_settled": true }),
                };
            }
            if ctx.temporal_trigger.is_none() {
                return StepOutcome::Retry(
                    "generation currently claimed by another operation; retrying restart_sources"
                        .to_owned(),
                );
            }
            return match ctx
                .trigger_environment(environment_id, "restart_sources")
                .await
            {
                Ok(()) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "dispatched_temporal_fallback": true }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            };
        }
        Err(err) => return StepOutcome::Retry(format!("{err:#}")),
    };

    let outcome = match host_lifecycle::is_host(&ctx.pool, environment_id).await {
        Ok(true) => {
            let scope = host_lifecycle::OperationScope {
                workflow_run_id: format!("job:{}:restart_sources", job.id),
                scheduled_at_unix_nanos: i64::try_from(
                    job.created_at.unix_timestamp_nanos().max(0),
                )
                .unwrap_or(i64::MAX),
            };
            match host_lifecycle::restart_sources(&ctx.pool, &authority, &scope).await {
                Ok(()) => StepOutcome::Advance {
                    next_step: JobStep::Verify,
                    checkpoint: serde_json::json!({ "host_sources_restarted": true }),
                },
                Err(err) if is_authority_lost(&err) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "authority_lost": true }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            }
        }
        Ok(false) => {
            let setup_identity = match SetupActivityIdentity::new(
                authority.operation_generation(),
                format!("job:{}:restart_sources", job.id),
                u32::try_from(job.attempts.max(1)).unwrap_or(1),
            ) {
                Ok(id) => id,
                Err(err) => {
                    let _ = authority.mark_inline_op_done("restart_sources").await;
                    return StepOutcome::FailTerminal(format!(
                        "build restart_sources identity: {err:#}"
                    ));
                }
            };
            let payload = JobPayload {
                environment_id: environment_id.to_owned(),
                action: "environment.restart_sources".to_owned(),
                ..Default::default()
            };
            let run_result = if env_row.state == "stopping" {
                Box::pin(lifecycle::handle_environment_restart_sources_native(
                    ctx,
                    &payload,
                    &authority,
                    setup_identity,
                ))
                .await
            } else {
                Box::pin(lifecycle::handle_environment_start_native(
                    ctx,
                    &payload,
                    &authority,
                    setup_identity,
                ))
                .await
            };
            match run_result {
                Ok(()) => StepOutcome::Advance {
                    next_step: JobStep::Verify,
                    checkpoint: serde_json::json!({ "sources_restarted_native": true }),
                },
                Err(err) if is_authority_lost(&err) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "authority_lost": true }),
                },
                Err(err) => StepOutcome::Retry(format!("{err:#}")),
            }
        }
        Err(err) => StepOutcome::Retry(format!("{err:#}")),
    };

    if let Err(err) = authority.mark_inline_op_done("restart_sources").await {
        tracing::warn!(
            environment_id,
            error = %format!("{err:#}"),
            "orchestration_jobs: failed to release restart_sources generation claim"
        );
    }
    outcome
}
