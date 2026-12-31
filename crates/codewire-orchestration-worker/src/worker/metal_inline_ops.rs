//! D3A shared idempotent inline-first Metal V2 cores + generation-claim fencing
//! (#8839, `private-docs/designs/metal-v2-sub15ms-followup-plan.md`).
//!
//! Eliminates Temporal Server from the hot path for:
//! - Pause / Resume (`suspend_metal_core`, `resume_metal_core`)
//! - Local CoW Snapshot capture (`capture_local_snapshot_core`)
//! - Local CoW Checkpoint capture (`capture_local_checkpoint_core`)
//! - Same-node Ephemeral Live Fork (`fork_local_metal_core`)
//! - Same-node In-Place Checkpoint Restore (`restore_local_metal_checkpoint_core`)
//!
//! Every core is idempotent, bounded by a non-blocking concurrency semaphore and
//! tight timeout, fenced against `environment_operation_generation_claims`, and
//! preserves confidential SEV-SNP + tenant-isolation fail-closed invariants.
//! Failures, timeouts, saturation, and non-Metal-V2 / cross-node work hand off
//! cleanly to Temporal for D3B recovery.

use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use super::WorkerContext;
use super::activity_authority::{
    ActivityAuthority, inline_create_active_run_id, is_authority_lost,
};
use super::create::metal_inline_snapshot::{
    MetalInlineSnapshotRestoreContext, try_metal_v2_inline_snapshot_restore,
};
use super::{checkpoints, forks, restore, snapshots};
use crate::runtime::{DirectVmSleepOutcome, Placement, RuntimeDriver};
use crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;
use crate::worker::JobPayload;

/// Default bounded concurrency for inline Metal V2 Pause/Resume ops.
pub const DEFAULT_MAX_INLINE_SLEEP_OPS: usize = 32;
/// Default bounded concurrency for inline Metal V2 Capture/Fork/Restore ops.
pub const DEFAULT_MAX_INLINE_CAPTURE_OPS: usize = 16;

/// Tight inline budget for local CoW snapshot/checkpoint capture before handing
/// off to Temporal.
pub const INLINE_CAPTURE_TIMEOUT: Duration = Duration::from_secs(8);
/// Tight inline budget for same-node live fork (capture + restore) before
/// handing off to Temporal.
pub const INLINE_FORK_TIMEOUT: Duration = Duration::from_secs(15);
/// Minimum remaining budget required before starting the synchronous inline
/// target live-restore after `capture_raw` completes. If less than this remains,
/// hand target create directly to Temporal instead of launching a live-restore
/// VM that will be cancelled mid-boot.
const MIN_INLINE_FORK_RESTORE_BUDGET: Duration = Duration::from_secs(3);
/// Tight inline budget for in-place checkpoint restore before handing off to
/// Temporal.
pub const INLINE_CHECKPOINT_RESTORE_TIMEOUT: Duration = Duration::from_secs(10);

/// Fast bounded retry backoff for authenticated daemon `GetHealth` probes
/// immediately after a direct host-side Metal V2 `/resume`.
const DIRECT_RESUME_PROBE_BACKOFF: [Duration; 4] = [
    Duration::from_millis(5),
    Duration::from_millis(15),
    Duration::from_millis(40),
    Duration::from_millis(100),
];

/// Non-blocking bounded concurrency guard for D3A inline Metal V2 operations.
/// Under saturation, callers fall back cleanly to Temporal or the daemon path
/// rather than queuing API handlers.
#[derive(Clone, Debug)]
pub struct InlineMetalOpsLimiter {
    sleep_permits: Arc<Semaphore>,
    capture_permits: Arc<Semaphore>,
}

impl InlineMetalOpsLimiter {
    pub fn new(max_sleep_ops: usize, max_capture_ops: usize) -> Self {
        Self {
            sleep_permits: Arc::new(Semaphore::new(max_sleep_ops)),
            capture_permits: Arc::new(Semaphore::new(max_capture_ops)),
        }
    }

    pub fn try_acquire_sleep(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.sleep_permits).try_acquire_owned().ok()
    }

    pub fn try_acquire_capture(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.capture_permits).try_acquire_owned().ok()
    }
}

/// Process-wide default [`InlineMetalOpsLimiter`] shared across API handlers.
pub fn default_inline_metal_limiter() -> &'static InlineMetalOpsLimiter {
    static LIMITER: OnceLock<InlineMetalOpsLimiter> = OnceLock::new();
    LIMITER.get_or_init(|| {
        InlineMetalOpsLimiter::new(DEFAULT_MAX_INLINE_SLEEP_OPS, DEFAULT_MAX_INLINE_CAPTURE_OPS)
    })
}

/// Outcome of [`suspend_metal_core`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetalSuspendOutcome {
    /// VM paused synchronously and `suspended_at` committed under generation fencing.
    Suspended,
    /// Not eligible for inline Metal V2 direct suspend; fall back to daemon RPC.
    FallbackToDaemon,
    /// Confidential or otherwise forbidden by the worker.
    Forbidden(String),
    /// Worker refused suspend due to an active conflicting transition.
    Conflict,
    /// A concurrent lifecycle command bumped generation or changed state/intent.
    AuthorityLost,
    /// Worker unreachable or returned an unexpected error.
    Unreachable(String),
}

/// Outcome of [`resume_metal_core`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetalResumeOutcome<E> {
    /// VM resumed, daemon authenticated readiness proven, and `suspended_at` cleared.
    Resumed,
    /// Not eligible for inline Metal V2 direct resume; fall back to daemon RPC.
    FallbackToDaemon,
    /// Confidential or otherwise forbidden by the worker.
    Forbidden(String),
    /// Worker refused resume due to an active conflicting transition.
    Conflict,
    /// A concurrent lifecycle command bumped generation or changed state/intent.
    AuthorityLost,
    /// Worker unreachable or returned an unexpected error.
    WorkerUnreachable(String),
    /// Daemon readiness probe failed after host resume.
    DaemonProbeFailed(E),
    /// Daemon readiness probe timed out after host resume.
    DaemonProbeTimedOut,
}

/// Outcome of [`capture_local_snapshot_core`] and [`capture_local_checkpoint_core`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InlineCaptureOutcome {
    /// Capture settled inline (`ready` or terminal `failed`); no Temporal workflow needed.
    Completed,
    /// Not eligible, saturated, timed out, or transient error; trigger Temporal.
    FallbackToTemporal,
}

/// Outcome of [`fork_local_metal_core`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InlineForkOutcome {
    /// Both capture and target Sandbox start completed inline (or failed terminally).
    Completed,
    /// Capture succeeded (`ready`), but target start fell back; trigger ONLY
    /// `EnvironmentWorkflow("create")` on the target environment.
    TriggerTargetCreate,
    /// Capture did not settle inline; trigger `ForkCaptureWorkflow` in Temporal.
    FallbackToTemporal,
}

/// Outcome of [`restore_local_metal_checkpoint_core`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InlineRestoreOutcome {
    /// Restore operation settled inline (`succeeded` or rolled back to `failed`).
    Completed,
    /// Not eligible, live Temporal workflow owns generation, saturated, timed
    /// out, or transient error; trigger `EnvironmentWorkflow("restore")` in Temporal.
    FallbackToTemporal,
}

/// Environment identity and runtime/isolation metadata passed into
/// [`suspend_metal_core`] and [`resume_metal_core`].
#[derive(Debug, Clone, Copy)]
pub struct MetalSleepTarget<'a> {
    pub runtime_profile: &'a str,
    pub isolation_tier: &'a str,
    pub environment_id: &'a str,
}

/// Shared idempotent Metal V2 pause core fenced by `environment_operation_generation_claims`.
///
/// Caller MUST hold `sleep_lock` for `target.environment_id`. Refuses confidential
/// environments fail-closed and verifies generation-claim stability before
/// committing `suspended_at = NOW()`.
pub async fn suspend_metal_core(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    target: MetalSleepTarget<'_>,
) -> anyhow::Result<MetalSuspendOutcome> {
    let environment_id = target.environment_id;
    if target.runtime_profile != RUNTIME_PROFILE_METAL_V2 {
        return Ok(MetalSuspendOutcome::FallbackToDaemon);
    }
    if target.isolation_tier == "confidential" {
        return Ok(MetalSuspendOutcome::Forbidden(
            "confidential sandboxes do not support suspend".to_owned(),
        ));
    }
    let Some(runtime) = runtime else {
        return Ok(MetalSuspendOutcome::FallbackToDaemon);
    };
    let Some(_permit) = default_inline_metal_limiter().try_acquire_sleep() else {
        return Ok(MetalSuspendOutcome::FallbackToDaemon);
    };
    let Some(authority) = ActivityAuthority::capture_current_for_states(
        pool,
        environment_id,
        "started",
        &["running"],
    )
    .await?
    else {
        return Ok(MetalSuspendOutcome::AuthorityLost);
    };

    match runtime
        .direct_suspend_vm(&Placement::new(RUNTIME_PROFILE_METAL_V2), environment_id)
        .await
    {
        Ok(DirectVmSleepOutcome::Applied) => {}
        Ok(DirectVmSleepOutcome::Unsupported) => {
            return Ok(MetalSuspendOutcome::FallbackToDaemon);
        }
        Ok(DirectVmSleepOutcome::Forbidden { reason }) => {
            return Ok(MetalSuspendOutcome::Forbidden(reason));
        }
        Ok(DirectVmSleepOutcome::Conflict { .. }) => {
            return Ok(MetalSuspendOutcome::Conflict);
        }
        Ok(DirectVmSleepOutcome::NotFound) => {
            tracing::warn!(
                environment_id,
                "direct metal-v2 suspend could not find VM on any worker"
            );
            return Ok(MetalSuspendOutcome::Unreachable(
                "VM not found on any worker".to_owned(),
            ));
        }
        Err(error) => {
            tracing::warn!(environment_id, error = %error, "direct metal-v2 suspend failed");
            return Ok(MetalSuspendOutcome::Unreachable(error.to_string()));
        }
    }

    crate::daemon_rpc::invalidate_daemon_channels_for_environment(environment_id);

    let mut tx = pool.begin().await?;
    if let Err(err) = authority
        .lock_transaction_for_states(&mut tx, &["running"])
        .await
    {
        if is_authority_lost(&err) {
            return Ok(MetalSuspendOutcome::AuthorityLost);
        }
        return Err(err);
    }
    sqlx::query(
        "WITH updated AS (
             UPDATE environments SET suspended_at = NOW()
              WHERE id = $1 AND state = 'running' AND suspended_at IS NULL
          RETURNING org_id, id
         )
         SELECT pg_catalog.pg_notify('environment_changes', org_id || ':' || id),
                pg_catalog.pg_notify('credential_relay_bindings', id)
           FROM updated",
    )
    .bind(environment_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(MetalSuspendOutcome::Suspended)
}

/// Shared idempotent Metal V2 resume core fenced by `environment_operation_generation_claims`.
///
/// Caller MUST hold `sleep_lock` for `target.environment_id`. Refuses confidential
/// environments fail-closed, resumes the host VMM synchronously, verifies
/// authenticated daemon readiness, and clears `suspended_at` only if the
/// generation claim is still intact.
pub async fn resume_metal_core<F, Fut, E>(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    target: MetalSleepTarget<'_>,
    marked_at: OffsetDateTime,
    probe_budget: Duration,
    mut probe_daemon: F,
) -> anyhow::Result<MetalResumeOutcome<E>>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), E>>,
{
    let environment_id = target.environment_id;
    if target.runtime_profile != RUNTIME_PROFILE_METAL_V2 {
        return Ok(MetalResumeOutcome::FallbackToDaemon);
    }
    if target.isolation_tier == "confidential" {
        return Ok(MetalResumeOutcome::Forbidden(
            "confidential sandboxes do not support resume".to_owned(),
        ));
    }
    let Some(runtime) = runtime else {
        return Ok(MetalResumeOutcome::FallbackToDaemon);
    };
    let Some(_permit) = default_inline_metal_limiter().try_acquire_sleep() else {
        return Ok(MetalResumeOutcome::FallbackToDaemon);
    };
    let Some(authority) = ActivityAuthority::capture_current_for_states(
        pool,
        environment_id,
        "started",
        &["running"],
    )
    .await?
    else {
        return Ok(MetalResumeOutcome::AuthorityLost);
    };

    match runtime
        .direct_resume_vm(&Placement::new(RUNTIME_PROFILE_METAL_V2), environment_id)
        .await
    {
        Ok(DirectVmSleepOutcome::Applied) => {}
        Ok(DirectVmSleepOutcome::Unsupported) => {
            return Ok(MetalResumeOutcome::FallbackToDaemon);
        }
        Ok(DirectVmSleepOutcome::Forbidden { reason }) => {
            return Ok(MetalResumeOutcome::Forbidden(reason));
        }
        Ok(DirectVmSleepOutcome::Conflict { .. }) => {
            return Ok(MetalResumeOutcome::Conflict);
        }
        Ok(DirectVmSleepOutcome::NotFound) => {
            tracing::warn!(
                environment_id,
                "direct metal-v2 resume could not find VM on any worker"
            );
            return Ok(MetalResumeOutcome::WorkerUnreachable(
                "VM not found on any worker".to_owned(),
            ));
        }
        Err(error) => {
            tracing::warn!(environment_id, error = %error, "direct metal-v2 resume failed");
            return Ok(MetalResumeOutcome::WorkerUnreachable(error.to_string()));
        }
    }

    let deadline = Instant::now() + probe_budget;
    let mut attempt = 0usize;
    let mut last_error: Option<E> = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(match last_error {
                Some(err) => MetalResumeOutcome::DaemonProbeFailed(err),
                None => MetalResumeOutcome::DaemonProbeTimedOut,
            });
        }
        match tokio::time::timeout(remaining, probe_daemon()).await {
            Ok(Ok(())) => break,
            Ok(Err(err)) => {
                last_error = Some(err);
                let after = deadline.saturating_duration_since(Instant::now());
                if after.is_zero() {
                    return Ok(MetalResumeOutcome::DaemonProbeFailed(
                        last_error.expect("just stored"),
                    ));
                }
                let backoff = DIRECT_RESUME_PROBE_BACKOFF
                    .get(attempt)
                    .copied()
                    .unwrap_or(Duration::from_millis(100));
                tokio::time::sleep(backoff.min(after)).await;
                attempt = attempt.saturating_add(1);
            }
            Err(_) => return Ok(MetalResumeOutcome::DaemonProbeTimedOut),
        }
    }

    let mut tx = pool.begin().await?;
    if let Err(err) = authority
        .lock_transaction_for_states(&mut tx, &["running"])
        .await
    {
        if is_authority_lost(&err) {
            return Ok(MetalResumeOutcome::AuthorityLost);
        }
        return Err(err);
    }
    sqlx::query(
        "WITH updated AS (
             UPDATE environments SET suspended_at = NULL
              WHERE id = $1 AND suspended_at = $2
          RETURNING org_id, id
         )
         SELECT pg_catalog.pg_notify('environment_changes', org_id || ':' || id)
           FROM updated",
    )
    .bind(environment_id)
    .bind(marked_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(MetalResumeOutcome::Resumed)
}

fn metal_v2_inline_eligible(
    wctx: &WorkerContext,
    org_id: &str,
    runtime_profile: &str,
    isolation_tier: &str,
) -> bool {
    if runtime_profile != RUNTIME_PROFILE_METAL_V2 || isolation_tier == "confidential" {
        return false;
    }
    wctx.runtime
        .as_deref()
        .is_some_and(|rt| rt.has_metal_driver() && rt.metal_v2_allowed_for_org(org_id))
}

/// Shared idempotent inline-first local CoW snapshot capture core (#8839).
///
/// Runs `snapshots::capture_raw` (and `run_clearing` + `keep_cleared` if not
/// direct-kept) inline inside a bounded concurrency permit and timeout,
/// returning [`InlineCaptureOutcome::Completed`] when `hosted_snapshots` has
/// settled (`ready` or terminal `failed`) with zero Temporal round-trips.
pub async fn capture_local_snapshot_core(
    wctx: &WorkerContext,
    org_id: &str,
    runtime_profile: &str,
    isolation_tier: &str,
    snapshot_id: &str,
    timeout: Duration,
) -> InlineCaptureOutcome {
    if !metal_v2_inline_eligible(wctx, org_id, runtime_profile, isolation_tier) {
        return InlineCaptureOutcome::FallbackToTemporal;
    }
    let Some(_permit) = default_inline_metal_limiter().try_acquire_capture() else {
        tracing::debug!(
            snapshot_id,
            "inline metal-v2 snapshot saturated; deferring to Temporal"
        );
        return InlineCaptureOutcome::FallbackToTemporal;
    };
    let started = Instant::now();
    let deadline = started + timeout;

    let t_raw = Instant::now();
    let raw_outcome = tokio::time::timeout_at(
        deadline,
        Box::pin(snapshots::capture_raw(wctx, snapshot_id)),
    )
    .await;
    let capture_raw_ms = u64::try_from(t_raw.elapsed().as_millis()).unwrap_or(u64::MAX);
    match raw_outcome {
        Ok(Ok(Some(failure_code))) => {
            if snapshots::abandon_capture(wctx, snapshot_id, &failure_code)
                .await
                .is_ok()
            {
                return InlineCaptureOutcome::Completed;
            }
            return InlineCaptureOutcome::FallbackToTemporal;
        }
        Ok(Ok(None)) => {}
        Ok(Err(err)) => {
            tracing::warn!(
                snapshot_id,
                capture_raw_ms,
                error = %format!("{err:#}"),
                "inline metal-v2 snapshot capture_raw failed; falling back to Temporal"
            );
            return InlineCaptureOutcome::FallbackToTemporal;
        }
        Err(_) => {
            tracing::warn!(
                snapshot_id,
                capture_raw_ms,
                "inline metal-v2 snapshot capture_raw timed out; falling back to Temporal"
            );
            return InlineCaptureOutcome::FallbackToTemporal;
        }
    }

    // Fast path: direct-kept host-verified live CoW snapshot already committed `state = 'ready'`.
    let t_state = Instant::now();
    let settled_state = snapshot_state(&wctx.pool, snapshot_id).await;
    let state_check_ms = u64::try_from(t_state.elapsed().as_millis()).unwrap_or(u64::MAX);
    if matches!(settled_state.as_deref(), Some("ready" | "failed")) {
        tracing::info!(
            snapshot_id,
            capture_raw_ms,
            state_check_ms,
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "inline metal-v2 local CoW snapshot completed without Temporal"
        );
        return InlineCaptureOutcome::Completed;
    }

    // Non-direct-kept path (e.g. stopped VM): finish clearing + keep inline
    // within the remaining budget so callers never pay Temporal scheduling lag.
    let t_clearing = Instant::now();
    match tokio::time::timeout_at(
        deadline,
        Box::pin(snapshots::run_clearing(wctx, snapshot_id)),
    )
    .await
    {
        Ok(Ok(Some(failure_code))) => {
            if snapshots::abandon_capture(wctx, snapshot_id, &failure_code)
                .await
                .is_ok()
            {
                return InlineCaptureOutcome::Completed;
            }
            return InlineCaptureOutcome::FallbackToTemporal;
        }
        Ok(Ok(None)) => {}
        Ok(Err(err)) => {
            tracing::warn!(
                snapshot_id,
                error = %format!("{err:#}"),
                "inline metal-v2 snapshot clearing failed; falling back to Temporal"
            );
            return InlineCaptureOutcome::FallbackToTemporal;
        }
        Err(_) => return InlineCaptureOutcome::FallbackToTemporal,
    }
    let clearing_ms = u64::try_from(t_clearing.elapsed().as_millis()).unwrap_or(u64::MAX);

    let t_keep = Instant::now();
    match tokio::time::timeout_at(deadline, snapshots::keep_and_finish(wctx, snapshot_id)).await {
        Ok(Ok(())) => {
            let keep_ms = u64::try_from(t_keep.elapsed().as_millis()).unwrap_or(u64::MAX);
            tracing::info!(
                snapshot_id,
                capture_raw_ms,
                state_check_ms,
                clearing_ms,
                keep_ms,
                elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "inline metal-v2 cleared snapshot completed without Temporal"
            );
            InlineCaptureOutcome::Completed
        }
        Ok(Err(err)) => {
            tracing::warn!(
                snapshot_id,
                error = %format!("{err:#}"),
                "inline metal-v2 snapshot keep_cleared failed; falling back to Temporal"
            );
            InlineCaptureOutcome::FallbackToTemporal
        }
        Err(_) => InlineCaptureOutcome::FallbackToTemporal,
    }
}

/// Shared idempotent inline-first local CoW checkpoint capture core (#8839).
pub async fn capture_local_checkpoint_core(
    wctx: &WorkerContext,
    org_id: &str,
    runtime_profile: &str,
    isolation_tier: &str,
    checkpoint_id: &str,
    timeout: Duration,
) -> InlineCaptureOutcome {
    if !metal_v2_inline_eligible(wctx, org_id, runtime_profile, isolation_tier) {
        return InlineCaptureOutcome::FallbackToTemporal;
    }
    let Some(_permit) = default_inline_metal_limiter().try_acquire_capture() else {
        tracing::debug!(
            checkpoint_id,
            "inline metal-v2 checkpoint saturated; deferring to Temporal"
        );
        return InlineCaptureOutcome::FallbackToTemporal;
    };
    let started = Instant::now();
    let deadline = started + timeout;

    match tokio::time::timeout_at(
        deadline,
        Box::pin(checkpoints::capture_raw(wctx, checkpoint_id)),
    )
    .await
    {
        Ok(Ok(Some(failure_code))) => {
            if checkpoints::abandon_capture(wctx, checkpoint_id, &failure_code)
                .await
                .is_ok()
            {
                return InlineCaptureOutcome::Completed;
            }
            return InlineCaptureOutcome::FallbackToTemporal;
        }
        Ok(Ok(None)) => {}
        Ok(Err(err)) => {
            tracing::warn!(
                checkpoint_id,
                error = %format!("{err:#}"),
                "inline metal-v2 checkpoint capture_raw failed; falling back to Temporal"
            );
            return InlineCaptureOutcome::FallbackToTemporal;
        }
        Err(_) => return InlineCaptureOutcome::FallbackToTemporal,
    }

    if matches!(
        checkpoint_state(&wctx.pool, checkpoint_id).await.as_deref(),
        Some("ready" | "failed")
    ) {
        tracing::info!(
            checkpoint_id,
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "inline metal-v2 local CoW checkpoint completed without Temporal"
        );
        return InlineCaptureOutcome::Completed;
    }

    match tokio::time::timeout_at(
        deadline,
        Box::pin(checkpoints::run_clearing(wctx, checkpoint_id)),
    )
    .await
    {
        Ok(Ok(Some(failure_code))) => {
            if checkpoints::abandon_capture(wctx, checkpoint_id, &failure_code)
                .await
                .is_ok()
            {
                return InlineCaptureOutcome::Completed;
            }
            return InlineCaptureOutcome::FallbackToTemporal;
        }
        Ok(Ok(None)) => {}
        Ok(Err(_)) | Err(_) => return InlineCaptureOutcome::FallbackToTemporal,
    }

    match tokio::time::timeout_at(deadline, checkpoints::keep_and_finish(wctx, checkpoint_id)).await
    {
        Ok(Ok(())) => InlineCaptureOutcome::Completed,
        Ok(Err(_)) | Err(_) => InlineCaptureOutcome::FallbackToTemporal,
    }
}

/// Shared idempotent inline-first same-node live fork core (#8839):
/// captures the ephemeral CoW fork checkpoint (`forks::capture_raw`) and
/// immediately starts the target Sandbox inline via
/// [`try_metal_v2_inline_snapshot_restore`] under generation-1 claim fencing.
pub async fn fork_local_metal_core(
    wctx: &WorkerContext,
    org_id: &str,
    runtime_profile: &str,
    isolation_tier: &str,
    fork_capture_id: &str,
    target_environment_id: &str,
    timeout: Duration,
) -> InlineForkOutcome {
    if !metal_v2_inline_eligible(wctx, org_id, runtime_profile, isolation_tier) {
        return InlineForkOutcome::FallbackToTemporal;
    }
    let Some(_permit) = default_inline_metal_limiter().try_acquire_capture() else {
        tracing::debug!(
            fork_capture_id,
            target_environment_id,
            "inline metal-v2 fork saturated; deferring to Temporal"
        );
        return InlineForkOutcome::FallbackToTemporal;
    };
    let accepted_at = std::time::Instant::now();
    let deadline = Instant::now() + timeout;

    match tokio::time::timeout_at(
        deadline,
        Box::pin(forks::capture_raw(wctx, fork_capture_id)),
    )
    .await
    {
        Ok(Ok(Some(failure_code))) => {
            if forks::abandon_capture(wctx, fork_capture_id, &failure_code)
                .await
                .is_ok()
            {
                return InlineForkOutcome::Completed;
            }
            return InlineForkOutcome::FallbackToTemporal;
        }
        Ok(Ok(None)) => {}
        Ok(Err(err)) => {
            tracing::warn!(
                fork_capture_id,
                error = %format!("{err:#}"),
                "inline metal-v2 fork capture_raw failed; falling back to Temporal"
            );
            return InlineForkOutcome::FallbackToTemporal;
        }
        Err(_) => return InlineForkOutcome::FallbackToTemporal,
    }

    if fork_capture_state(&wctx.pool, fork_capture_id)
        .await
        .as_deref()
        != Some("ready")
    {
        return InlineForkOutcome::FallbackToTemporal;
    }

    // Capture is already durable & `ready`. Start the target Sandbox inline
    // under generation-1 fencing only when enough budget remains to finish
    // synchronous live-restore without cancelling mid-launch; any fallback here
    // triggers ONLY target create.
    if deadline.saturating_duration_since(Instant::now()) < MIN_INLINE_FORK_RESTORE_BUDGET {
        tracing::warn!(
            fork_capture_id,
            target_environment_id,
            "inline metal-v2 live fork capture consumed remaining budget; handing target create to Temporal"
        );
        return InlineForkOutcome::TriggerTargetCreate;
    }
    let run_id = inline_create_active_run_id(target_environment_id);
    let Ok(authority) = ActivityAuthority::claim_inline_creating(
        &wctx.pool,
        target_environment_id,
        &run_id,
        1,
        RUNTIME_PROFILE_METAL_V2,
    )
    .await
    else {
        return InlineForkOutcome::TriggerTargetCreate;
    };

    let payload = JobPayload {
        tenant_id: org_id.to_owned(),
        resource_id: target_environment_id.to_owned(),
        environment_id: target_environment_id.to_owned(),
        resource_type: "sandbox".to_owned(),
        action: "environment.create".to_owned(),
        ..Default::default()
    };
    let inline_ctx = MetalInlineSnapshotRestoreContext {
        prefetched_row: None,
        prefetched_template_config: None,
        org_mutation_lease: None,
        created_audit: None,
        accepted_at,
    };

    let restored = tokio::time::timeout_at(
        deadline,
        Box::pin(try_metal_v2_inline_snapshot_restore(
            wctx, &payload, &authority, inline_ctx,
        )),
    )
    .await;

    match restored {
        Ok(Ok(Some(handover))) if handover.setup_completed() => {
            if !handover.inline_claim_marked_done() {
                let _ = authority.mark_inline_create_done().await;
            }
            tracing::info!(
                fork_capture_id,
                target_environment_id,
                elapsed_ms = u64::try_from(accepted_at.elapsed().as_millis()).unwrap_or(u64::MAX),
                "inline metal-v2 live fork completed without Temporal"
            );
            InlineForkOutcome::Completed
        }
        Ok(Ok(Some(_))) => {
            let _ = authority.mark_inline_create_done().await;
            InlineForkOutcome::TriggerTargetCreate
        }
        Ok(Ok(None)) => {
            let _ = authority.mark_inline_create_done().await;
            InlineForkOutcome::TriggerTargetCreate
        }
        Ok(Err(err)) if is_authority_lost(&err) => InlineForkOutcome::Completed,
        Ok(Err(err)) => {
            tracing::warn!(
                fork_capture_id,
                target_environment_id,
                error = %format!("{err:#}"),
                "inline metal-v2 live fork target restore failed; handing target create to Temporal"
            );
            let _ = authority.mark_inline_create_done().await;
            InlineForkOutcome::TriggerTargetCreate
        }
        Err(_) => {
            tracing::warn!(
                fork_capture_id,
                target_environment_id,
                "inline metal-v2 live fork target restore timed out; handing target create to Temporal"
            );
            let _ = authority.mark_inline_create_done().await;
            InlineForkOutcome::TriggerTargetCreate
        }
    }
}

/// Shared idempotent inline-first in-place checkpoint restore core (#8839).
///
/// Claims an inline generation fence (`ActivityAuthority::claim_inline_restoring`)
/// only when no live Temporal workflow owns the environment's generation, runs
/// `restore::execute_environment_restore`, and always releases the inline claim
/// (`mark_inline_op_done`) so Temporal can take over seamlessly on fallback.
pub async fn restore_local_metal_checkpoint_core(
    wctx: &WorkerContext,
    org_id: &str,
    runtime_profile: &str,
    isolation_tier: &str,
    environment_id: &str,
    timeout: Duration,
) -> InlineRestoreOutcome {
    if !metal_v2_inline_eligible(wctx, org_id, runtime_profile, isolation_tier) {
        return InlineRestoreOutcome::FallbackToTemporal;
    }
    let Some(_permit) = default_inline_metal_limiter().try_acquire_capture() else {
        tracing::debug!(
            environment_id,
            "inline metal-v2 checkpoint restore saturated; deferring to Temporal"
        );
        return InlineRestoreOutcome::FallbackToTemporal;
    };
    let authority =
        match ActivityAuthority::claim_inline_restoring(&wctx.pool, environment_id).await {
            Ok(Some(authority)) => authority,
            Ok(None) => return InlineRestoreOutcome::FallbackToTemporal,
            Err(err) => {
                tracing::warn!(
                    environment_id,
                    error = %format!("{err:#}"),
                    "inline metal-v2 checkpoint restore claim failed; deferring to Temporal"
                );
                return InlineRestoreOutcome::FallbackToTemporal;
            }
        };

    let started = Instant::now();
    let result = tokio::time::timeout(
        timeout,
        Box::pin(restore::execute_environment_restore(
            wctx,
            environment_id,
            &authority,
            true,
        )),
    )
    .await;

    let outcome = match result {
        Ok(Ok(())) => {
            tracing::info!(
                environment_id,
                elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "inline metal-v2 checkpoint restore completed without Temporal"
            );
            InlineRestoreOutcome::Completed
        }
        Ok(Err(err)) if is_authority_lost(&err) => InlineRestoreOutcome::Completed,
        Ok(Err(err)) => {
            if let Some((code, message)) = restore::terminal_restore_failure_parts(&err) {
                match restore::rollback_environment_restore(
                    wctx,
                    environment_id,
                    &authority,
                    code,
                    message,
                )
                .await
                {
                    Ok(()) => InlineRestoreOutcome::Completed,
                    Err(_) => InlineRestoreOutcome::FallbackToTemporal,
                }
            } else {
                tracing::warn!(
                    environment_id,
                    error = %format!("{err:#}"),
                    "inline metal-v2 checkpoint restore failed; falling back to Temporal"
                );
                InlineRestoreOutcome::FallbackToTemporal
            }
        }
        Err(_) => {
            tracing::warn!(
                environment_id,
                "inline metal-v2 checkpoint restore timed out; falling back to Temporal"
            );
            InlineRestoreOutcome::FallbackToTemporal
        }
    };

    if let Err(err) = authority.mark_inline_op_done("restore").await {
        tracing::warn!(
            environment_id,
            error = %format!("{err:#}"),
            "failed to mark inline checkpoint restore claim done"
        );
    }
    outcome
}

async fn snapshot_state(pool: &PgPool, snapshot_id: &str) -> Option<String> {
    sqlx::query_scalar("SELECT state FROM hosted_snapshots WHERE id = $1")
        .bind(snapshot_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

async fn checkpoint_state(pool: &PgPool, checkpoint_id: &str) -> Option<String> {
    sqlx::query_scalar("SELECT state FROM environment_checkpoints WHERE id = $1")
        .bind(checkpoint_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

async fn fork_capture_state(pool: &PgPool, fork_capture_id: &str) -> Option<String> {
    sqlx::query_scalar("SELECT state FROM environment_fork_captures WHERE id = $1")
        .bind(fork_capture_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

#[cfg(test)]
mod tests;
