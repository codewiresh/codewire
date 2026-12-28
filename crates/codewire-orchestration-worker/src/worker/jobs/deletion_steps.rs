//! Native persisted step state machines for organization and account deletion
//! under `public.orchestration_jobs` (D3B Phase 4, #8840).
//!
//! Coordinates cross-service billing teardown phases with `codewire-billing`
//! through durable `org_billing_teardown`, `account_stripe_cleanup`, and
//! `account_deleted_mail` jobs on the same NVMe Postgres queue with zero
//! Temporal dependency.

use std::time::Duration;

use codewire_server_core::account_deletion::{self, AccountDeletionPhase};
use codewire_server_core::org_deletion::organization_deletion_operation;

use super::executor::StepOutcome;
use super::{EnqueueJobRequest, JobKind, JobState, JobStep, OrchestrationJobRow, store};
use crate::worker::WorkerContext;
use crate::worker::organization_deletion::{
    self, OrganizationDeletionFailureInput, OrganizationDeletionWorkflowInput,
};

const BILLING_POLL_DELAY: Duration = Duration::from_secs(2);
const ORG_BILLING_MAX_ATTEMPTS: i32 = 5;

fn parse_org_deletion_input(
    job: &OrchestrationJobRow,
) -> Result<OrganizationDeletionWorkflowInput, String> {
    if let Ok(input) =
        serde_json::from_value::<OrganizationDeletionWorkflowInput>(job.payload_json.clone())
    {
        return Ok(input);
    }
    let organization_id = job
        .payload_json
        .get("organization_id")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing organization_id in organization_deletion payload".to_owned())?;
    let operation_id = job
        .payload_json
        .get("operation_id")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(job.subject_id.as_str());
    let generation = job
        .payload_json
        .get("generation")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(job.generation);
    Ok(OrganizationDeletionWorkflowInput {
        operation_id: operation_id.to_owned(),
        organization_id: organization_id.to_owned(),
        generation,
    })
}

async fn retry_or_record_org_failure(
    ctx: &WorkerContext,
    job: &OrchestrationJobRow,
    input: &OrganizationDeletionWorkflowInput,
    failure_code: &str,
    error: impl std::fmt::Display,
) -> StepOutcome {
    if job.attempts >= job.max_attempts {
        let failure_input = OrganizationDeletionFailureInput {
            operation: input.clone(),
            failure_code: failure_code.to_owned(),
        };
        if let Err(record_err) =
            organization_deletion::record_failure(&ctx.pool, &failure_input).await
        {
            tracing::warn!(
                operation_id = %input.operation_id,
                organization_id = %input.organization_id,
                failure_code,
                error = %record_err,
                "orchestration_jobs: failed to record terminal organization deletion failure"
            );
        }
        return StepOutcome::FailTerminal(format!("{failure_code}: {error}"));
    }
    StepOutcome::Retry(format!("{failure_code}: {error}"))
}

async fn enqueue_org_billing_teardown(
    ctx: &WorkerContext,
    input: &OrganizationDeletionWorkflowInput,
) -> Result<(), sqlx::Error> {
    let req = EnqueueJobRequest::new(JobKind::OrgBillingTeardown, &input.operation_id)
        .with_generation(input.generation)
        .with_max_attempts(ORG_BILLING_MAX_ATTEMPTS)
        .with_payload_field("operation_id", serde_json::json!(input.operation_id))
        .with_payload_field("organization_id", serde_json::json!(input.organization_id))
        .with_payload_field("generation", serde_json::json!(input.generation));
    let _ = store::enqueue_job(&ctx.pool, &req).await?;
    Ok(())
}

/// Native persisted step state machine for `JobKind::OrganizationDeletion`.
///
/// Mirrors `OrganizationDeletionWorkflow`:
/// `DestroyEnvironments` -> `AwaitBillingFinalized` (via `OrgBillingTeardown`)
/// -> `TeardownTenantSecrets` -> `ReconcileControlPlane` -> `Finalize`.
pub(super) async fn run_organization_deletion_step(
    ctx: &WorkerContext,
    step: JobStep,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    let input = match parse_org_deletion_input(job) {
        Ok(input) => input,
        Err(err) => return StepOutcome::FailTerminal(err),
    };

    match step {
        JobStep::DestroyEnvironments => {
            match organization_deletion::destroy_organization_environments(ctx, &input).await {
                Ok(result) => {
                    if let Err(err) = enqueue_org_billing_teardown(ctx, &input).await {
                        return StepOutcome::Retry(format!(
                            "enqueue org_billing_teardown failed: {err}"
                        ));
                    }
                    StepOutcome::Advance {
                        next_step: JobStep::AwaitBillingFinalized,
                        checkpoint: serde_json::json!({
                            "environments_destroyed": true,
                            "resource_count": result.resource_count,
                        }),
                    }
                }
                Err(err) => {
                    retry_or_record_org_failure(ctx, job, &input, "environment_cleanup_failed", err)
                        .await
                }
            }
        }
        JobStep::AwaitBillingFinalized => {
            // Fast-path: if the operation already advanced past billing in a prior run.
            if let Ok(op) = organization_deletion_operation(&ctx.pool, &input.operation_id).await
                && matches!(
                    op.phase.as_str(),
                    "billing_finalized"
                        | "tenant_secrets_removed"
                        | "control_plane_reconciled"
                        | "completed"
                )
            {
                return StepOutcome::Advance {
                    next_step: JobStep::TeardownTenantSecrets,
                    checkpoint: serde_json::json!({ "billing_already_finalized": true }),
                };
            }

            let billing_state = match store::latest_job_state(
                &ctx.pool,
                JobKind::OrgBillingTeardown,
                &input.operation_id,
            )
            .await
            {
                Ok(state) => state,
                Err(err) => {
                    return StepOutcome::Retry(format!("query org_billing_teardown: {err}"));
                }
            };

            match billing_state {
                Some((JobState::Completed, _)) => {
                    match organization_deletion::record_billing_finalized(&ctx.pool, &input).await {
                        Ok(_) => StepOutcome::Advance {
                            next_step: JobStep::TeardownTenantSecrets,
                            checkpoint: serde_json::json!({ "billing_finalized": true }),
                        },
                        Err(err) => {
                            retry_or_record_org_failure(
                                ctx,
                                job,
                                &input,
                                "billing_reconciliation_failed",
                                err,
                            )
                            .await
                        }
                    }
                }
                Some((JobState::Failed | JobState::Cancelled, last_error)) => {
                    let failure_input = OrganizationDeletionFailureInput {
                        operation: input.clone(),
                        failure_code: "billing_cleanup_failed".to_owned(),
                    };
                    let _ = organization_deletion::record_failure(&ctx.pool, &failure_input).await;
                    StepOutcome::FailTerminal(format!(
                        "billing_cleanup_failed: {}",
                        last_error.unwrap_or_else(|| "org_billing_teardown failed".to_owned())
                    ))
                }
                Some((JobState::Pending | JobState::Running, _)) => StepOutcome::Defer {
                    delay: BILLING_POLL_DELAY,
                    reason: "awaiting codewire-billing org_billing_teardown".to_owned(),
                },
                None => {
                    if let Err(err) = enqueue_org_billing_teardown(ctx, &input).await {
                        return StepOutcome::Retry(format!(
                            "enqueue org_billing_teardown failed: {err}"
                        ));
                    }
                    StepOutcome::Defer {
                        delay: BILLING_POLL_DELAY,
                        reason: "enqueued org_billing_teardown; awaiting codewire-billing"
                            .to_owned(),
                    }
                }
            }
        }
        JobStep::TeardownTenantSecrets => {
            match organization_deletion::teardown_tenant_secrets(ctx, &input).await {
                Ok(_) => StepOutcome::Advance {
                    next_step: JobStep::ReconcileControlPlane,
                    checkpoint: serde_json::json!({ "tenant_secrets_torn_down": true }),
                },
                Err(err) => {
                    retry_or_record_org_failure(
                        ctx,
                        job,
                        &input,
                        "tenant_secret_cleanup_failed",
                        err,
                    )
                    .await
                }
            }
        }
        JobStep::ReconcileControlPlane => {
            match organization_deletion::reconcile_control_plane_mutations(&ctx.pool, &input).await
            {
                Ok(_) => StepOutcome::Advance {
                    next_step: JobStep::Finalize,
                    checkpoint: serde_json::json!({ "control_plane_reconciled": true }),
                },
                Err(err) => {
                    retry_or_record_org_failure(
                        ctx,
                        job,
                        &input,
                        "control_plane_reconciliation_failed",
                        err,
                    )
                    .await
                }
            }
        }
        JobStep::Finalize => {
            match organization_deletion::finalize_database(&ctx.pool, &input).await {
                Ok(_) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "organization_deleted": true }),
                },
                Err(err) => {
                    retry_or_record_org_failure(
                        ctx,
                        job,
                        &input,
                        "database_finalization_failed",
                        err,
                    )
                    .await
                }
            }
        }
        other => StepOutcome::FailTerminal(format!(
            "unexpected step '{}' for organization_deletion",
            other.as_str()
        )),
    }
}

async fn enqueue_account_billing_job(
    ctx: &WorkerContext,
    kind: JobKind,
    operation_id: &str,
) -> Result<(), sqlx::Error> {
    let req = EnqueueJobRequest::new(kind, operation_id)
        .with_payload_field("operation_id", serde_json::json!(operation_id));
    let _ = store::enqueue_job(&ctx.pool, &req).await?;
    Ok(())
}

/// Native persisted step state machine for `JobKind::AccountDeletion`.
///
/// Mirrors `AccountDeletionWorkflow`:
/// `AwaitOrganizations` -> `AwaitStripeCleanup` (via `AccountStripeCleanup`)
/// -> `Finalize` -> `AwaitDeletedMail` (via `AccountDeletedMail`).
pub(super) async fn run_account_deletion_step(
    ctx: &WorkerContext,
    step: JobStep,
    job: &OrchestrationJobRow,
) -> StepOutcome {
    let operation_id = job
        .payload_json
        .get("operation_id")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(job.subject_id.as_str());

    match step {
        JobStep::AwaitOrganizations => {
            if let Err(err) =
                account_deletion::mark_account_deletion_started(&ctx.pool, operation_id).await
            {
                return StepOutcome::Retry(format!("mark_account_deletion_started: {err}"));
            }
            match account_deletion::advance_personal_organizations(&ctx.pool, operation_id).await {
                Ok(false) => StepOutcome::Defer {
                    delay: BILLING_POLL_DELAY,
                    reason: "personal organizations are still being deleted".to_owned(),
                },
                Ok(true) => {
                    if let Err(err) = enqueue_account_billing_job(
                        ctx,
                        JobKind::AccountStripeCleanup,
                        operation_id,
                    )
                    .await
                    {
                        return StepOutcome::Retry(format!(
                            "enqueue account_stripe_cleanup: {err}"
                        ));
                    }
                    StepOutcome::Advance {
                        next_step: JobStep::AwaitStripeCleanup,
                        checkpoint: serde_json::json!({ "organizations_deleted": true }),
                    }
                }
                Err(err) => StepOutcome::Retry(format!("advance_personal_organizations: {err}")),
            }
        }
        JobStep::AwaitStripeCleanup => {
            if let Ok(op) =
                account_deletion::account_deletion_operation(&ctx.pool, operation_id).await
                && matches!(
                    op.phase().ok(),
                    Some(
                        AccountDeletionPhase::StripeCustomersDeleted
                            | AccountDeletionPhase::UserDeleted
                            | AccountDeletionPhase::Completed
                    )
                )
            {
                return StepOutcome::Advance {
                    next_step: JobStep::Finalize,
                    checkpoint: serde_json::json!({ "stripe_customers_deleted": true }),
                };
            }

            let billing_state = match store::latest_job_state(
                &ctx.pool,
                JobKind::AccountStripeCleanup,
                operation_id,
            )
            .await
            {
                Ok(state) => state,
                Err(err) => {
                    return StepOutcome::Retry(format!("query account_stripe_cleanup: {err}"));
                }
            };

            match billing_state {
                Some((JobState::Completed, _)) => StepOutcome::Advance {
                    next_step: JobStep::Finalize,
                    checkpoint: serde_json::json!({ "stripe_customers_deleted": true }),
                },
                Some((JobState::Failed | JobState::Cancelled, last_error)) => {
                    StepOutcome::FailTerminal(format!(
                        "account_stripe_cleanup failed: {}",
                        last_error.unwrap_or_else(|| "unknown error".to_owned())
                    ))
                }
                Some((JobState::Pending | JobState::Running, _)) => StepOutcome::Defer {
                    delay: BILLING_POLL_DELAY,
                    reason: "awaiting codewire-billing account_stripe_cleanup".to_owned(),
                },
                None => {
                    if let Err(err) = enqueue_account_billing_job(
                        ctx,
                        JobKind::AccountStripeCleanup,
                        operation_id,
                    )
                    .await
                    {
                        return StepOutcome::Retry(format!(
                            "enqueue account_stripe_cleanup: {err}"
                        ));
                    }
                    StepOutcome::Defer {
                        delay: BILLING_POLL_DELAY,
                        reason: "enqueued account_stripe_cleanup; awaiting codewire-billing"
                            .to_owned(),
                    }
                }
            }
        }
        JobStep::Finalize => {
            if let Err(err) =
                account_deletion::finalize_account_deletion_database(&ctx.pool, operation_id).await
            {
                return StepOutcome::Retry(format!("finalize_account_deletion_database: {err}"));
            }
            if let Err(err) =
                enqueue_account_billing_job(ctx, JobKind::AccountDeletedMail, operation_id).await
            {
                return StepOutcome::Retry(format!("enqueue account_deleted_mail: {err}"));
            }
            StepOutcome::Advance {
                next_step: JobStep::AwaitDeletedMail,
                checkpoint: serde_json::json!({ "user_deleted": true }),
            }
        }
        JobStep::AwaitDeletedMail => {
            if let Ok(op) =
                account_deletion::account_deletion_operation(&ctx.pool, operation_id).await
                && matches!(op.phase().ok(), Some(AccountDeletionPhase::Completed))
            {
                return StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "account_deleted": true }),
                };
            }

            let mail_state =
                match store::latest_job_state(&ctx.pool, JobKind::AccountDeletedMail, operation_id)
                    .await
                {
                    Ok(state) => state,
                    Err(err) => {
                        return StepOutcome::Retry(format!("query account_deleted_mail: {err}"));
                    }
                };

            match mail_state {
                Some((JobState::Completed, _)) => StepOutcome::Complete {
                    checkpoint: serde_json::json!({ "account_deleted": true }),
                },
                Some((JobState::Failed | JobState::Cancelled, last_error)) => {
                    StepOutcome::FailTerminal(format!(
                        "account_deleted_mail failed: {}",
                        last_error.unwrap_or_else(|| "unknown error".to_owned())
                    ))
                }
                Some((JobState::Pending | JobState::Running, _)) => StepOutcome::Defer {
                    delay: BILLING_POLL_DELAY,
                    reason: "awaiting codewire-billing account_deleted_mail".to_owned(),
                },
                None => {
                    if let Err(err) =
                        enqueue_account_billing_job(ctx, JobKind::AccountDeletedMail, operation_id)
                            .await
                    {
                        return StepOutcome::Retry(format!("enqueue account_deleted_mail: {err}"));
                    }
                    StepOutcome::Defer {
                        delay: BILLING_POLL_DELAY,
                        reason: "enqueued account_deleted_mail; awaiting codewire-billing"
                            .to_owned(),
                    }
                }
            }
        }
        other => StepOutcome::FailTerminal(format!(
            "unexpected step '{}' for account_deletion",
            other.as_str()
        )),
    }
}
