//! How a create's or a start's readiness wait ended, when it failed: the
//! marks and reads of its error, and the line its user reads (#3635, #4431).

use super::*;

/// A create's readiness wait expired or failed before its Sandbox bound
/// (review M3). It reads exactly as the wait's own error.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub(crate) struct ReadinessWaitFailed(pub(super) anyhow::Error);

/// Mark a readiness wait's failure, so a never-bound pool-born Claim that
/// never became Ready can be re-claimed cold. Authority loss is checked
/// outside this wait and is never marked.
pub(super) async fn readiness_wait<T>(
    wait: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    wait.await.map_err(|error| {
        if crate::worker::activity_authority::is_authority_lost(&error) {
            error
        } else {
            ReadinessWaitFailed(error).into()
        }
    })
}

/// The scheduler's refusal, when the readiness wait ended for lack of room.
pub(in crate::worker) fn no_capacity_refusal(error: &anyhow::Error) -> Option<&NoCapacity> {
    error.downcast_ref::<NoCapacity>().or_else(|| {
        error
            .downcast_ref::<ReadinessWaitFailed>()
            .and_then(|failed| failed.0.downcast_ref::<NoCapacity>())
    })
}

/// The container that could not start, when a readiness wait ended for that.
pub(in crate::worker) fn container_start_failure(
    error: &anyhow::Error,
) -> Option<&ContainerStartFailed> {
    error.downcast_ref::<ContainerStartFailed>().or_else(|| {
        error
            .downcast_ref::<ReadinessWaitFailed>()
            .and_then(|failed| failed.0.downcast_ref::<ContainerStartFailed>())
    })
}

/// Returns `true` when `error` (directly, via `.context(...)`, or wrapped in
/// [`ReadinessWaitFailed`]) carries a confirmed
/// [`crate::sandbox::sidecar::HostKeyMismatchError`].
pub(in crate::worker) fn is_host_key_mismatch(error: &anyhow::Error) -> bool {
    if crate::sandbox::sidecar::is_host_key_mismatch(error) {
        return true;
    }
    error.chain().any(|cause| {
        cause
            .downcast_ref::<ReadinessWaitFailed>()
            .is_some_and(|failed| is_host_key_mismatch(&failed.0))
    })
}

/// End a create whose workspace container cannot start, in place of an error
/// that would retry into the same failed Pod: this activity finishes, and the
/// reconcile it queues does the normal destroy, which releases the claim and
/// the slot (#4431).
pub(in crate::worker) async fn fail_create_for_container_start(
    ctx: &WorkerContext,
    svc: &Service<PgLifecycleStore>,
    authority: &ActivityAuthority,
    env_id: &str,
    failure: &ContainerStartFailed,
) -> anyhow::Result<()> {
    authority.ensure().await?;
    let message = start_failure_text::summary(failure);
    start_failure_text::log(env_id, failure);
    if !svc
        .fail_create_for_container_start(env_id, &message, CREATE_MUTATION_STATES)
        .await?
    {
        return Ok(());
    }
    let synthetic = ctx.is_synthetic_environment(env_id).await;
    crate::start_metrics::record_startup_failure(
        crate::start_metrics::StartupFailureCode::ContainerStartFailed,
        crate::start_metrics::StartupFailureReason::from_container_reason(&failure.reason),
        synthetic,
    );
    tracing::warn!(
        environment_id = env_id,
        container = %failure.container,
        reason = %failure.reason,
        "create ended: a workspace container could not start"
    );
    ctx.trigger_environment(env_id, "reconcile").await
}

/// End a create that never ran, when its readiness wait ended for a cause
/// that retrying can't fix: a container that can't start, a front door that
/// can't serve its selection, or bound secrets its first bind refused.
/// `Ok(true)` when it ended it.
pub(in crate::worker) async fn end_failed_create(
    ctx: &WorkerContext,
    svc: &Service<PgLifecycleStore>,
    authority: &ActivityAuthority,
    env_id: &str,
    error: &anyhow::Error,
) -> anyhow::Result<bool> {
    if let Some(failure) = container_start_failure(error) {
        fail_create_for_container_start(ctx, svc, authority, env_id, failure).await?;
    } else if let Some(refusal) = front_door_hosts::front_door_hosts_unserved(error) {
        front_door_hosts::fail_create_for_front_door_hosts(ctx, svc, authority, env_id, refusal)
            .await?;
    } else if let Some(refusal) = front_door_hosts::bound_secrets_refused(error) {
        front_door_hosts::fail_create_for_bound_secrets(ctx, svc, authority, env_id, refusal)
            .await?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// Selects the lifecycle outcome for a scheduling refusal (`no_capacity` or
/// `node_maintenance`).
pub(in crate::worker) fn scheduling_refusal_outcome(
    never_ran: bool,
    refusal: &NoCapacity,
) -> crate::lifecycle::NoCapacityRefusal {
    crate::lifecycle::NoCapacityRefusal::for_create_kind(never_ran, refusal.kind)
}

/// A failed wait's line in the environment's log, which its user reads. The
/// scheduler's words describe the cluster's nodes, so a refusal says what the
/// user can do; [`refuse_for_no_capacity`] keeps them in the worker's log.
pub(in crate::worker) fn wait_failure_log(error: &anyhow::Error, never_ran: bool) -> String {
    if let Some(refusal) = no_capacity_refusal(error) {
        return scheduling_refusal_outcome(never_ran, refusal)
            .message
            .to_owned();
    }
    match container_start_failure(error) {
        Some(failure) => start_failure_text::summary(failure),
        None => format!("{error:#}"),
    }
}
