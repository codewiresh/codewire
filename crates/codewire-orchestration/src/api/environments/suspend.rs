//! Manual suspend and resume of a `standard` Sandbox (#5529,
//! `docs/dev/IDLE-STOP.md`, "Manual suspend and resume").

use std::time::Duration;

use tokio::time::Instant;

use super::*;
use crate::api::environment_daemon::{
    DaemonSuspend, environment_daemon_suspend_for_worker, environment_daemon_wake_for_worker,
};
#[cfg(test)]
use crate::runtime::{DirectVmSleepOutcome, Placement, RuntimeDriver};
#[cfg(test)]
use crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;
use crate::sandbox::template::supports_vm_sleep;
#[cfg(test)]
use crate::sleep_lock::EnvironmentSleepLocks;
use crate::sleep_lock::lock_environment_sleep;

const WAKE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WAKE_CONFIRM_TIMEOUT: Duration = Duration::from_secs(5);
const WAKE_POLL_INTERVAL: Duration = Duration::from_millis(15);
// Re-probe the daemon if `suspended_at` is still set, covering both a late
// pause racing `initial_wake` (past `ANSWER_LEAD`) and an older guest daemon
// that has not yet called `ask_pause`.
const WAKE_REDIAL_INTERVAL: Duration = Duration::from_millis(250);
// Bounds an older pre-#7075 daemon's `ANSWER_LEAD` (1 s) + `pod-runtime`'s
// `ANSWER_INTERVAL` (1 s) + slack. A `GetHealth` probe succeeding at or after
// `suspended_at + OLD_DAEMON_PAUSE_SETTLE` proves an older daemon's pause
// window has passed and the workload is thawed.
const OLD_DAEMON_PAUSE_SETTLE: Duration = Duration::from_millis(2_500);
// Grace after a post-settle `GetHealth` succeeds for an older daemon's natural
// `ReportWake` (1 s `SUSPEND_TICK`) before clearing `suspended_at` directly.
const OLD_DAEMON_WAKE_GRACE: Duration = Duration::from_millis(1_200);
// Brief retry window when rapid `Resume -> Suspend` hits the daemon before its
// prior suspend task finishes clearing its active flag after `report_wake`.
const SUSPEND_BUSY_RETRY_TIMEOUT: Duration = Duration::from_secs(2);
const SUSPEND_BUSY_RETRY_INTERVAL: Duration = Duration::from_millis(50);
// Fast bounded backoff for authenticated daemon `GetHealth` probes immediately
// after a direct host-side Metal V2 `/resume` (#8109 L4).
#[cfg(test)]
const DIRECT_RESUME_PROBE_BACKOFF: [Duration; 3] = [
    Duration::from_millis(25),
    Duration::from_millis(50),
    Duration::from_millis(100),
];

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectSuspendAttempt {
    Suspended,
    FallbackToDaemon,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectResumeAttempt {
    Resumed,
    FallbackToDaemon,
}

#[cfg(test)]
#[derive(Debug)]
enum DirectResumeProbeError {
    Failed(AppError),
    TimedOut,
}

#[cfg(test)]
async fn try_direct_metal_v2_suspend(
    runtime: Option<&dyn RuntimeDriver>,
    runtime_profile: &str,
    env_id: &str,
) -> AppResult<DirectSuspendAttempt> {
    if runtime_profile != RUNTIME_PROFILE_METAL_V2 {
        return Ok(DirectSuspendAttempt::FallbackToDaemon);
    }
    let Some(runtime) = runtime else {
        return Ok(DirectSuspendAttempt::FallbackToDaemon);
    };
    match runtime
        .direct_suspend_vm(&Placement::new(RUNTIME_PROFILE_METAL_V2), env_id)
        .await
    {
        Ok(DirectVmSleepOutcome::Applied) => Ok(DirectSuspendAttempt::Suspended),
        Ok(DirectVmSleepOutcome::Unsupported) => Ok(DirectSuspendAttempt::FallbackToDaemon),
        Ok(DirectVmSleepOutcome::Forbidden { reason }) => Err(coded_owned(
            StatusCode::PRECONDITION_FAILED,
            "suspend_unsupported",
            reason,
        )),
        Ok(DirectVmSleepOutcome::Conflict { .. }) => Err(coded(
            StatusCode::CONFLICT,
            "suspend_refused",
            "the sandbox could not suspend right now; try again in a moment",
        )),
        Ok(DirectVmSleepOutcome::NotFound) => {
            tracing::warn!(
                environment_id = env_id,
                "direct metal-v2 suspend could not find VM on any worker"
            );
            Err(coded(
                StatusCode::BAD_GATEWAY,
                "daemon_unreachable",
                "could not reach the sandbox runtime to suspend it",
            ))
        }
        Err(error) => {
            tracing::warn!(
                environment_id = env_id,
                error = %error,
                "direct metal-v2 suspend failed"
            );
            Err(coded(
                StatusCode::BAD_GATEWAY,
                "daemon_unreachable",
                "could not reach the sandbox runtime to suspend it",
            ))
        }
    }
}

#[cfg(test)]
async fn await_direct_resume_daemon_ready<F, Fut>(
    budget: Duration,
    mut probe_daemon: F,
) -> Result<(), DirectResumeProbeError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = AppResult<()>>,
{
    let deadline = Instant::now() + budget;
    let mut attempt = 0usize;
    let mut last_error: Option<AppError> = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(match last_error {
                Some(err) => DirectResumeProbeError::Failed(err),
                None => DirectResumeProbeError::TimedOut,
            });
        }
        match tokio::time::timeout(remaining, probe_daemon()).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(error)) => {
                last_error = Some(error);
                let after = deadline.saturating_duration_since(Instant::now());
                if after.is_zero() {
                    return Err(DirectResumeProbeError::Failed(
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
            Err(_) => return Err(DirectResumeProbeError::TimedOut),
        }
    }
}

#[cfg(test)]
async fn try_direct_metal_v2_resume<F, Fut>(
    runtime: Option<&dyn RuntimeDriver>,
    runtime_profile: &str,
    env_id: &str,
    probe_budget: Duration,
    probe_daemon: F,
) -> AppResult<DirectResumeAttempt>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = AppResult<()>>,
{
    if runtime_profile != RUNTIME_PROFILE_METAL_V2 {
        return Ok(DirectResumeAttempt::FallbackToDaemon);
    }
    let Some(runtime) = runtime else {
        return Ok(DirectResumeAttempt::FallbackToDaemon);
    };
    match runtime
        .direct_resume_vm(&Placement::new(RUNTIME_PROFILE_METAL_V2), env_id)
        .await
    {
        Ok(DirectVmSleepOutcome::Applied) => {}
        Ok(DirectVmSleepOutcome::Unsupported) => {
            return Ok(DirectResumeAttempt::FallbackToDaemon);
        }
        Ok(DirectVmSleepOutcome::Forbidden { reason }) => {
            return Err(coded_owned(
                StatusCode::PRECONDITION_FAILED,
                "suspend_unsupported",
                reason,
            ));
        }
        Ok(DirectVmSleepOutcome::Conflict { .. }) => {
            return Err(coded(
                StatusCode::CONFLICT,
                "resume_refused",
                "the sandbox could not resume right now; try again in a moment",
            ));
        }
        Ok(DirectVmSleepOutcome::NotFound) => {
            tracing::warn!(
                environment_id = env_id,
                "direct metal-v2 resume could not find VM on any worker"
            );
            return Err(coded(
                StatusCode::BAD_GATEWAY,
                "daemon_unreachable",
                "could not reach the sandbox runtime to resume it",
            ));
        }
        Err(error) => {
            tracing::warn!(
                environment_id = env_id,
                error = %error,
                "direct metal-v2 resume failed"
            );
            return Err(coded(
                StatusCode::BAD_GATEWAY,
                "daemon_unreachable",
                "could not reach the sandbox runtime to resume it",
            ));
        }
    }

    // Host VMM has resumed synchronously; verify authenticated daemon readiness
    // before clearing `suspended_at`, skipping the legacy 2.5s K8s Pod settle wait.
    match await_direct_resume_daemon_ready(probe_budget, probe_daemon).await {
        Ok(()) => Ok(DirectResumeAttempt::Resumed),
        Err(DirectResumeProbeError::Failed(error)) => {
            tracing::warn!(
                environment_id = env_id,
                error = %error,
                "direct metal-v2 resume daemon readiness probe failed"
            );
            Err(coded(
                StatusCode::BAD_GATEWAY,
                "daemon_unreachable",
                "could not reach the sandbox daemon to resume it",
            ))
        }
        Err(DirectResumeProbeError::TimedOut) => {
            tracing::warn!(
                environment_id = env_id,
                "direct metal-v2 resume daemon readiness probe timed out"
            );
            Err(coded(
                StatusCode::GATEWAY_TIMEOUT,
                "daemon_unreachable",
                "timed out waiting for the sandbox daemon to resume",
            ))
        }
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct SuspendTarget {
    state: String,
    runtime_profile: String,
    isolation_tier: String,
    suspended_at: Option<time::OffsetDateTime>,
    budget_exceeded_at: Option<time::OffsetDateTime>,
    max_cost_nano_usd: Option<i64>,
    cumulative_cost_nano_usd: i64,
    namespace: Option<String>,
    pod_name: Option<String>,
    node_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuspendCheck {
    AlreadySuspended,
    Ready,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResumeCheck {
    AlreadyRunning,
    Ready,
}

fn require_standard_runtime(
    runtime_profile: &str,
    isolation_tier: &str,
    action: &str,
) -> AppResult<()> {
    if supports_vm_sleep(runtime_profile, isolation_tier) {
        return Ok(());
    }
    if isolation_tier == crate::sandbox::template::RUNTIME_PROFILE_CONFIDENTIAL {
        return Err(coded_owned(
            StatusCode::PRECONDITION_FAILED,
            "suspend_unsupported",
            format!("confidential sandboxes do not support {action}"),
        ));
    }
    let profile = if runtime_profile.is_empty() {
        "none"
    } else {
        runtime_profile
    };
    Err(coded_owned(
        StatusCode::PRECONDITION_FAILED,
        "suspend_unsupported",
        format!(
            "only a sandbox on the standard or metal-v2 runtime can {action}; this one runs on {profile}"
        ),
    ))
}

fn check_suspend_target(target: &SuspendTarget) -> AppResult<SuspendCheck> {
    require_standard_runtime(&target.runtime_profile, &target.isolation_tier, "suspend")?;
    if target.state != "running" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_state",
            "environment must be running to suspend",
        ));
    }
    if target.suspended_at.is_some() {
        return Ok(SuspendCheck::AlreadySuspended);
    }
    Ok(SuspendCheck::Ready)
}

fn check_resume_target(target: &SuspendTarget) -> AppResult<ResumeCheck> {
    if target.state == "stopped" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_state",
            "environment is stopped; use cw start to start it",
        ));
    }
    if target.state != "running" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_state",
            "environment must be running to resume",
        ));
    }
    require_standard_runtime(&target.runtime_profile, &target.isolation_tier, "resume")?;
    if target.suspended_at.is_none() {
        return Ok(ResumeCheck::AlreadyRunning);
    }
    crate::lifecycle::check_spend_ceiling_not_exceeded(
        target.budget_exceeded_at,
        target.max_cost_nano_usd,
        target.cumulative_cost_nano_usd,
    )?;
    Ok(ResumeCheck::Ready)
}

async fn fetch_suspend_target(
    pool: &PgPool,
    org_id: &str,
    env_id: &str,
) -> AppResult<SuspendTarget> {
    let target: Option<SuspendTarget> = sqlx::query_as(
        "SELECT e.state, e.runtime_profile, e.isolation_tier, e.suspended_at, \
                e.budget_exceeded_at, e.max_cost_nano_usd, e.cumulative_cost_nano_usd, \
                b.namespace, b.pod_name, b.node_name \
         FROM environments e \
         LEFT JOIN sandbox_environment_backend b ON b.environment_id = e.id \
         WHERE e.id = $1 AND e.org_id = $2",
    )
    .bind(env_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?;
    target.ok_or_else(|| {
        coded(
            StatusCode::NOT_FOUND,
            "env_not_found",
            "environment not found",
        )
    })
}

async fn clear_suspended_mark(
    pool: &PgPool,
    env_id: &str,
    suspended_at: time::OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH updated AS ( \
             UPDATE environments SET suspended_at = NULL \
             WHERE id = $1 AND suspended_at = $2 \
             RETURNING org_id, id \
         ) \
         SELECT pg_catalog.pg_notify('environment_changes', org_id || ':' || id) \
         FROM updated",
    )
    .bind(env_id)
    .bind(suspended_at)
    .execute(pool)
    .await
    .map(drop)
}

async fn suspend_daemon_with_retry<F, Fut>(
    retry_timeout: Duration,
    retry_interval: Duration,
    mut ask_daemon: F,
) -> AppResult<DaemonSuspend>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = AppResult<DaemonSuspend>>,
{
    let deadline = Instant::now() + retry_timeout;
    loop {
        match ask_daemon().await? {
            DaemonSuspend::NotAccepted => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(DaemonSuspend::NotAccepted);
                }
                tokio::time::sleep(retry_interval.min(remaining)).await;
            }
            other => return Ok(other),
        }
    }
}

/// Pauses a running `standard` Sandbox's VM inside its Pod on demand.
pub(crate) async fn suspend_environment_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<StatusResponse> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(
        &state.pool,
        user,
        env_id,
        org_id,
        "owner",
        "only environment owners can suspend environments",
    )
    .await?;
    let sleep_lock = lock_environment_sleep(&state.pool, env_id).await?;
    let outcome = async {
        let target = fetch_suspend_target(&state.pool, org_id, env_id).await?;
        if check_suspend_target(&target)? == SuspendCheck::AlreadySuspended {
            return Ok(StatusResponse {
                status: "already suspended",
            });
        }
        if let (Some(runtime), Some(namespace), Some(node_name)) = (
            state.runtime.as_deref(),
            target.namespace.as_deref(),
            target.node_name.as_deref().filter(|s| !s.trim().is_empty()),
        ) {
            runtime.hint_environment_node(
                &crate::runtime::Placement::new(namespace),
                env_id,
                target.pod_name.as_deref().unwrap_or_default(),
                node_name,
            );
        }
        match crate::worker::metal_inline_ops::suspend_metal_core(
            &state.pool,
            state.runtime.as_deref(),
            crate::worker::metal_inline_ops::MetalSleepTarget {
                runtime_profile: &target.runtime_profile,
                isolation_tier: &target.isolation_tier,
                environment_id: env_id,
            },
        )
        .await
        .map_err(AppError::Internal)?
        {
            crate::worker::metal_inline_ops::MetalSuspendOutcome::Suspended => {
                return Ok(StatusResponse {
                    status: "suspended",
                });
            }
            crate::worker::metal_inline_ops::MetalSuspendOutcome::FallbackToDaemon => {}
            crate::worker::metal_inline_ops::MetalSuspendOutcome::Forbidden(reason) => {
                return Err(coded_owned(
                    StatusCode::PRECONDITION_FAILED,
                    "suspend_unsupported",
                    reason,
                ));
            }
            crate::worker::metal_inline_ops::MetalSuspendOutcome::Conflict
            | crate::worker::metal_inline_ops::MetalSuspendOutcome::AuthorityLost => {
                return Err(coded(
                    StatusCode::CONFLICT,
                    "suspend_refused",
                    "the sandbox could not suspend right now; try again in a moment",
                ));
            }
            crate::worker::metal_inline_ops::MetalSuspendOutcome::Unreachable(_) => {
                return Err(coded(
                    StatusCode::BAD_GATEWAY,
                    "daemon_unreachable",
                    "could not reach the sandbox runtime to suspend it",
                ));
            }
        }
        let namespace = target.namespace.as_deref().ok_or_else(|| {
            coded(
                StatusCode::BAD_REQUEST,
                "invalid_state",
                "environment has no active runtime to suspend",
            )
        })?;
        let answer = suspend_daemon_with_retry(
            SUSPEND_BUSY_RETRY_TIMEOUT,
            SUSPEND_BUSY_RETRY_INTERVAL,
            || {
                environment_daemon_suspend_for_worker(
                    &state.pool,
                    state.runtime.as_deref(),
                    &state.sandbox_cfg.session_secret,
                    namespace,
                    env_id,
                )
            },
        )
        .await;
        match answer {
            Ok(DaemonSuspend::Accepted) => {
                sqlx::query(
                    "WITH updated AS ( \
                         UPDATE environments SET suspended_at = NOW() \
                         WHERE id = $1 AND state = 'running' AND suspended_at IS NULL \
                         RETURNING org_id, id \
                     ) \
                     SELECT pg_catalog.pg_notify('environment_changes', org_id || ':' || id), \
                            pg_catalog.pg_notify('credential_relay_bindings', id) \
                     FROM updated",
                )
                .bind(env_id)
                .execute(&state.pool)
                .await?;
                Ok(StatusResponse {
                    status: "suspended",
                })
            }
            Ok(DaemonSuspend::NotAccepted) => Err(coded(
                StatusCode::CONFLICT,
                "suspend_refused",
                "the sandbox could not suspend right now; try again in a moment",
            )),
            Ok(DaemonSuspend::CantSuspend) => Err(coded(
                StatusCode::PRECONDITION_FAILED,
                "suspend_unsupported",
                "this sandbox's runtime can't suspend",
            )),
            Err(error) => {
                tracing::warn!(environment_id = env_id, error = %error, "manual suspend could not reach daemon");
                Err(coded(
                    StatusCode::BAD_GATEWAY,
                    "daemon_unreachable",
                    "could not reach the sandbox daemon to suspend it",
                ))
            }
        }
    }
    .await;
    sleep_lock.release().await;
    outcome
}

fn remaining_to_settle(marked_at: time::OffsetDateTime) -> Duration {
    let elapsed_ms = (time::OffsetDateTime::now_utc() - marked_at).whole_milliseconds();
    // Clamp negative clock skew to 0 elapsed so we still wait the full settle
    // window rather than trusting a pre-`ANSWER_LEAD` probe.
    let elapsed = Duration::from_millis(u64::try_from(elapsed_ms.max(0)).unwrap_or(u64::MAX));
    OLD_DAEMON_PAUSE_SETTLE.saturating_sub(elapsed)
}

/// Wakes a suspended `standard` Sandbox's VM inside its Pod on demand.
pub(crate) async fn resume_environment_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<StatusResponse> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(
        &state.pool,
        user,
        env_id,
        org_id,
        "operator",
        "access denied",
    )
    .await?;
    // Fail-closed: refuse waking a paused sandbox in a suspended organization.
    {
        let mut tx = state.pool.begin().await.map_err(AppError::from)?;
        check_not_suspended_in(&mut tx, org_id).await?;
    }
    let sleep_lock = lock_environment_sleep(&state.pool, env_id).await?;
    let outcome = async {
        let target = fetch_suspend_target(&state.pool, org_id, env_id).await?;
        if check_resume_target(&target)? == ResumeCheck::AlreadyRunning {
            return Ok(StatusResponse {
                status: "already running",
            });
        }
        let Some(marked_at) = target.suspended_at else {
            return Ok(StatusResponse {
                status: "already running",
            });
        };
        let namespace = target.namespace.as_deref().ok_or_else(|| {
            coded(
                StatusCode::BAD_REQUEST,
                "invalid_state",
                "environment has no active runtime to resume",
            )
        })?;
        if let (Some(runtime), Some(node_name)) = (
            state.runtime.as_deref(),
            target.node_name.as_deref().filter(|s| !s.trim().is_empty()),
        ) {
            runtime.hint_environment_node(
                &crate::runtime::Placement::new(namespace),
                env_id,
                target.pod_name.as_deref().unwrap_or_default(),
                node_name,
            );
        }
        match crate::worker::metal_inline_ops::resume_metal_core(
            &state.pool,
            state.runtime.as_deref(),
            crate::worker::metal_inline_ops::MetalSleepTarget {
                runtime_profile: &target.runtime_profile,
                isolation_tier: &target.isolation_tier,
                environment_id: env_id,
            },
            marked_at,
            WAKE_CONNECT_TIMEOUT,
            || {
                environment_daemon_wake_for_worker(
                    &state.pool,
                    state.runtime.as_deref(),
                    &state.sandbox_cfg.session_secret,
                    namespace,
                    env_id,
                )
            },
        )
        .await
        .map_err(AppError::Internal)?
        {
            crate::worker::metal_inline_ops::MetalResumeOutcome::Resumed => {
                return Ok(StatusResponse { status: "resumed" });
            }
            crate::worker::metal_inline_ops::MetalResumeOutcome::FallbackToDaemon => {}
            crate::worker::metal_inline_ops::MetalResumeOutcome::Forbidden(reason) => {
                return Err(coded_owned(
                    StatusCode::PRECONDITION_FAILED,
                    "suspend_unsupported",
                    reason,
                ));
            }
            crate::worker::metal_inline_ops::MetalResumeOutcome::Conflict
            | crate::worker::metal_inline_ops::MetalResumeOutcome::AuthorityLost => {
                return Err(coded(
                    StatusCode::CONFLICT,
                    "resume_refused",
                    "the sandbox could not resume right now; try again in a moment",
                ));
            }
            crate::worker::metal_inline_ops::MetalResumeOutcome::WorkerUnreachable(_) => {
                return Err(coded(
                    StatusCode::BAD_GATEWAY,
                    "daemon_unreachable",
                    "could not reach the sandbox runtime to resume it",
                ));
            }
            crate::worker::metal_inline_ops::MetalResumeOutcome::DaemonProbeFailed(error) => {
                tracing::warn!(
                    environment_id = env_id,
                    error = %error,
                    "direct metal-v2 resume daemon readiness probe failed"
                );
                return Err(coded(
                    StatusCode::BAD_GATEWAY,
                    "daemon_unreachable",
                    "could not reach the sandbox daemon to resume it",
                ));
            }
            crate::worker::metal_inline_ops::MetalResumeOutcome::DaemonProbeTimedOut => {
                tracing::warn!(
                    environment_id = env_id,
                    "direct metal-v2 resume daemon readiness probe timed out"
                );
                return Err(coded(
                    StatusCode::GATEWAY_TIMEOUT,
                    "daemon_unreachable",
                    "timed out waiting for the sandbox daemon to resume",
                ));
            }
        }
        // Waking via authenticated `GetHealth` on port 7777 both wakes the Pod's
        // Suspender and triggers `note_awake()` on updated daemons so an
        // in-flight `ANSWER_LEAD` or short-pause `wait_for_wake` exits at once.
        let mut initial_wake = tokio::time::timeout(
            WAKE_CONNECT_TIMEOUT,
            environment_daemon_wake_for_worker(
                &state.pool,
                state.runtime.as_deref(),
                &state.sandbox_cfg.session_secret,
                namespace,
                env_id,
            ),
        )
        .await;
        if matches!(initial_wake, Ok(Err(_))) {
            tokio::time::sleep(Duration::from_millis(100)).await;
            initial_wake = tokio::time::timeout(
                WAKE_CONNECT_TIMEOUT,
                environment_daemon_wake_for_worker(
                    &state.pool,
                    state.runtime.as_deref(),
                    &state.sandbox_cfg.session_secret,
                    namespace,
                    env_id,
                ),
            )
            .await;
        }
        match initial_wake {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!(environment_id = env_id, error = %error, "manual resume daemon wake failed");
                return Err(coded(
                    StatusCode::BAD_GATEWAY,
                    "daemon_unreachable",
                    "could not reach the sandbox daemon to resume it",
                ));
            }
            Err(_) => {
                tracing::warn!(environment_id = env_id, "manual resume daemon wake timed out");
                return Err(coded(
                    StatusCode::GATEWAY_TIMEOUT,
                    "daemon_unreachable",
                    "timed out waiting for the sandbox daemon to resume",
                ));
            }
        }
        let config = WakeConfirmConfig {
            confirm_timeout: WAKE_CONFIRM_TIMEOUT,
            poll_interval: WAKE_POLL_INTERVAL,
            redial_interval: WAKE_REDIAL_INTERVAL,
            remaining_to_settle: remaining_to_settle(marked_at),
            old_daemon_wake_grace: OLD_DAEMON_WAKE_GRACE,
        };
        let status = await_wake_confirmation(
            config,
            true,
            || async {
                let cleared: Option<bool> = sqlx::query_scalar(
                    "SELECT suspended_at IS NULL FROM environments WHERE id = $1 AND org_id = $2",
                )
                .bind(env_id)
                .bind(org_id)
                .fetch_optional(&state.pool)
                .await?;
                Ok(cleared.unwrap_or(true))
            },
            |budget| async move {
                matches!(
                    tokio::time::timeout(
                        budget.min(WAKE_CONNECT_TIMEOUT),
                        environment_daemon_wake_for_worker(
                            &state.pool,
                            state.runtime.as_deref(),
                            &state.sandbox_cfg.session_secret,
                            namespace,
                            env_id,
                        ),
                    )
                    .await,
                    Ok(Ok(()))
                )
            },
            || async {
                clear_suspended_mark(&state.pool, env_id, marked_at).await?;
                Ok(())
            },
        )
        .await?;
        Ok(StatusResponse { status })
    }
    .await;
    sleep_lock.release().await;
    outcome
}

#[derive(Debug, Clone, Copy)]
struct WakeConfirmConfig {
    confirm_timeout: Duration,
    poll_interval: Duration,
    redial_interval: Duration,
    remaining_to_settle: Duration,
    old_daemon_wake_grace: Duration,
}

async fn await_wake_confirmation<C, CFut, P, PFut, M, MFut>(
    config: WakeConfirmConfig,
    initial_probe_ok: bool,
    mut is_cleared: C,
    mut probe_daemon: P,
    mut clear_mark: M,
) -> AppResult<&'static str>
where
    C: FnMut() -> CFut,
    CFut: std::future::Future<Output = AppResult<bool>>,
    P: FnMut(Duration) -> PFut,
    PFut: std::future::Future<Output = bool>,
    M: FnMut() -> MFut,
    MFut: std::future::Future<Output = AppResult<()>>,
{
    let start = Instant::now();
    let deadline = start + config.confirm_timeout;
    let settle_at = start + config.remaining_to_settle;
    let mut post_settle_probe_ok_at =
        (initial_probe_ok && config.remaining_to_settle.is_zero()).then_some(start);
    let mut next_redial =
        if post_settle_probe_ok_at.is_none() && !config.remaining_to_settle.is_zero() {
            start + config.redial_interval.min(config.remaining_to_settle)
        } else {
            start + config.redial_interval
        };

    loop {
        if is_cleared().await? {
            return Ok("resumed");
        }
        let now = Instant::now();
        if let Some(ok_at) = post_settle_probe_ok_at
            && now.saturating_duration_since(ok_at) >= config.old_daemon_wake_grace
        {
            clear_mark().await?;
            return Ok("resumed");
        }
        if now >= deadline {
            if post_settle_probe_ok_at.is_some() {
                clear_mark().await?;
                return Ok("resumed");
            }
            return Ok("resuming");
        }
        if now >= next_redial {
            let probed_at = Instant::now();
            let ok = probe_daemon(deadline.saturating_duration_since(probed_at)).await;
            let after_probe = Instant::now();
            if ok && probed_at >= settle_at && post_settle_probe_ok_at.is_none() {
                post_settle_probe_ok_at = Some(after_probe);
            }
            next_redial = if post_settle_probe_ok_at.is_none() && after_probe < settle_at {
                (after_probe + config.redial_interval).min(settle_at)
            } else {
                after_probe + config.redial_interval
            };
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if post_settle_probe_ok_at.is_some() {
                clear_mark().await?;
                return Ok("resumed");
            }
            return Ok("resuming");
        }
        tokio::time::sleep(config.poll_interval.min(remaining)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(state: &str, runtime_profile: &str, suspended: bool) -> SuspendTarget {
        SuspendTarget {
            state: state.to_owned(),
            runtime_profile: runtime_profile.to_owned(),
            isolation_tier: "standard".to_owned(),
            suspended_at: suspended.then(time::OffsetDateTime::now_utc),
            budget_exceeded_at: None,
            max_cost_nano_usd: None,
            cumulative_cost_nano_usd: 0,
            namespace: Some("dev-sandboxes".to_owned()),
            pod_name: None,
            node_name: None,
        }
    }

    #[test]
    fn suspend_checks_runtime_state_and_idempotency() {
        assert_eq!(
            check_suspend_target(&target("running", "standard", false)).unwrap(),
            SuspendCheck::Ready
        );
        assert_eq!(
            check_suspend_target(&target("running", "metal-v2", false)).unwrap(),
            SuspendCheck::Ready
        );
        assert_eq!(
            check_suspend_target(&target("running", "standard", true)).unwrap(),
            SuspendCheck::AlreadySuspended
        );
        assert_eq!(
            check_suspend_target(&target("running", "metal-v2", true)).unwrap(),
            SuspendCheck::AlreadySuspended
        );
        // Confidential metal-v2 must fail closed for suspend and resume.
        let mut conf_metal = target("running", "metal-v2", false);
        conf_metal.isolation_tier = "confidential".to_owned();
        let err = check_suspend_target(&conf_metal).unwrap_err();
        assert!(
            format!("{err:?}").contains("suspend_unsupported"),
            "{err:?}"
        );
        let err = check_resume_target(&conf_metal).unwrap_err();
        assert!(
            format!("{err:?}").contains("suspend_unsupported"),
            "{err:?}"
        );
        for profile in ["commodity", "confidential", "runc", ""] {
            let err = check_suspend_target(&target("running", profile, false)).unwrap_err();
            assert!(
                format!("{err:?}").contains("suspend_unsupported"),
                "{profile}: {err:?}"
            );
        }
        let err = check_suspend_target(&target("stopped", "standard", false)).unwrap_err();
        assert!(format!("{err:?}").contains("invalid_state"), "{err:?}");
    }

    #[test]
    fn resume_checks_stopped_runtime_and_idempotency() {
        assert_eq!(
            check_resume_target(&target("running", "standard", true)).unwrap(),
            ResumeCheck::Ready
        );
        assert_eq!(
            check_resume_target(&target("running", "metal-v2", true)).unwrap(),
            ResumeCheck::Ready
        );
        assert_eq!(
            check_resume_target(&target("running", "standard", false)).unwrap(),
            ResumeCheck::AlreadyRunning
        );
        assert_eq!(
            check_resume_target(&target("running", "metal-v2", false)).unwrap(),
            ResumeCheck::AlreadyRunning
        );
        let stopped = check_resume_target(&target("stopped", "standard", false)).unwrap_err();
        assert!(
            format!("{stopped:?}").contains("invalid_state")
                && format!("{stopped:?}").contains("cw start"),
            "{stopped:?}"
        );
        let commodity = check_resume_target(&target("running", "commodity", false)).unwrap_err();
        assert!(
            format!("{commodity:?}").contains("suspend_unsupported"),
            "{commodity:?}"
        );
    }

    #[test]
    fn resume_refuses_budget_exceeded_sandbox() {
        let mut stamped = target("running", "standard", true);
        stamped.budget_exceeded_at = Some(time::OffsetDateTime::now_utc());
        let err = check_resume_target(&stamped).expect_err("stamped budget must refuse resume");
        assert!(format!("{err:?}").contains("budget_exceeded"), "{err:?}");

        let mut reached = target("running", "metal-v2", true);
        reached.max_cost_nano_usd = Some(5_000);
        reached.cumulative_cost_nano_usd = 5_000;
        let err =
            check_resume_target(&reached).expect_err("reached spend ceiling must refuse resume");
        assert!(format!("{err:?}").contains("budget_exceeded"), "{err:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn await_wake_confirmation_handles_fast_wake_old_daemon_fallback_and_frozen_workload() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // 1. Updated daemon: ReportWake clears immediately on the first poll,
        // without waiting for OLD_DAEMON_PAUSE_SETTLE or invoking clear_mark.
        let cleared_fallback = Arc::new(AtomicBool::new(false));
        let cleared_fallback_cb = Arc::clone(&cleared_fallback);
        let status = await_wake_confirmation(
            WakeConfirmConfig {
                confirm_timeout: WAKE_CONFIRM_TIMEOUT,
                poll_interval: WAKE_POLL_INTERVAL,
                redial_interval: WAKE_REDIAL_INTERVAL,
                remaining_to_settle: OLD_DAEMON_PAUSE_SETTLE,
                old_daemon_wake_grace: OLD_DAEMON_WAKE_GRACE,
            },
            true,
            || async { Ok(true) },
            |_budget| async { true },
            move || {
                cleared_fallback_cb.store(true, Ordering::SeqCst);
                async { Ok(()) }
            },
        )
        .await
        .unwrap();
        assert_eq!(status, "resumed");
        assert!(!cleared_fallback.load(Ordering::SeqCst));

        // 2. Older daemon stuck in 30 s QUIET_TICKS after a short (< WAKE_GAP)
        // pause: redials past OLD_DAEMON_PAUSE_SETTLE, proves authenticated
        // GetHealth succeeded after settle, clears the mark after grace, and
        // returns "resumed" in ~3.7 s instead of wedging for 30 s.
        let redials = Arc::new(AtomicUsize::new(0));
        let redials_dial = Arc::clone(&redials);
        let cleared_fallback = Arc::new(AtomicBool::new(false));
        let cleared_fallback_cb = Arc::clone(&cleared_fallback);
        let started = Instant::now();
        let status = await_wake_confirmation(
            WakeConfirmConfig {
                confirm_timeout: WAKE_CONFIRM_TIMEOUT,
                poll_interval: WAKE_POLL_INTERVAL,
                redial_interval: WAKE_REDIAL_INTERVAL,
                remaining_to_settle: OLD_DAEMON_PAUSE_SETTLE,
                old_daemon_wake_grace: OLD_DAEMON_WAKE_GRACE,
            },
            true,
            || async { Ok(false) },
            move |_budget| {
                redials_dial.fetch_add(1, Ordering::SeqCst);
                async { true }
            },
            move || {
                cleared_fallback_cb.store(true, Ordering::SeqCst);
                async { Ok(()) }
            },
        )
        .await
        .unwrap();
        assert_eq!(status, "resumed");
        assert!(cleared_fallback.load(Ordering::SeqCst));
        assert!(redials.load(Ordering::SeqCst) >= 2);
        assert!(started.elapsed() >= OLD_DAEMON_PAUSE_SETTLE + OLD_DAEMON_WAKE_GRACE);
        assert!(started.elapsed() < WAKE_CONFIRM_TIMEOUT);

        // 3. Frozen workload (thaw failed so post-settle GetHealth fails):
        // must NOT clear `suspended_at` and reports "resuming" so liveness
        // moves the Sandbox to error as specified.
        let redials = Arc::new(AtomicUsize::new(0));
        let redials_dial = Arc::clone(&redials);
        let cleared_fallback = Arc::new(AtomicBool::new(false));
        let cleared_fallback_cb = Arc::clone(&cleared_fallback);
        let status = await_wake_confirmation(
            WakeConfirmConfig {
                confirm_timeout: WAKE_CONFIRM_TIMEOUT,
                poll_interval: WAKE_POLL_INTERVAL,
                redial_interval: WAKE_REDIAL_INTERVAL,
                remaining_to_settle: OLD_DAEMON_PAUSE_SETTLE,
                old_daemon_wake_grace: OLD_DAEMON_WAKE_GRACE,
            },
            true,
            || async { Ok(false) },
            move |_budget| {
                redials_dial.fetch_add(1, Ordering::SeqCst);
                async { false }
            },
            move || {
                cleared_fallback_cb.store(true, Ordering::SeqCst);
                async { Ok(()) }
            },
        )
        .await
        .unwrap();
        assert_eq!(status, "resuming");
        assert!(!cleared_fallback.load(Ordering::SeqCst));
        assert!(redials.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test(start_paused = true)]
    async fn await_wake_confirmation_recovers_fast_when_late_pause_races_initial_wake() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // Simulate the rare race where `initial_wake` returns just before the
        // VM pauses: `suspended_at` stays set until the first redial wakes the
        // VM and the daemon's `ReportWake` clears it. Recovery must happen on
        // the short `WAKE_REDIAL_INTERVAL` rather than stalling on
        // `OLD_DAEMON_PAUSE_SETTLE`.
        let cleared = Arc::new(AtomicBool::new(false));
        let cleared_check = Arc::clone(&cleared);
        let cleared_on_redial = Arc::clone(&cleared);
        let redials = Arc::new(AtomicUsize::new(0));
        let redials_cb = Arc::clone(&redials);
        let cleared_fallback = Arc::new(AtomicBool::new(false));
        let cleared_fallback_cb = Arc::clone(&cleared_fallback);

        let started = Instant::now();
        let status = await_wake_confirmation(
            WakeConfirmConfig {
                confirm_timeout: WAKE_CONFIRM_TIMEOUT,
                poll_interval: WAKE_POLL_INTERVAL,
                redial_interval: WAKE_REDIAL_INTERVAL,
                remaining_to_settle: OLD_DAEMON_PAUSE_SETTLE,
                old_daemon_wake_grace: OLD_DAEMON_WAKE_GRACE,
            },
            true,
            move || {
                let is_done = cleared_check.load(Ordering::SeqCst);
                async move { Ok(is_done) }
            },
            move |_budget| {
                redials_cb.fetch_add(1, Ordering::SeqCst);
                let cleared_on_redial = Arc::clone(&cleared_on_redial);
                async move {
                    cleared_on_redial.store(true, Ordering::SeqCst);
                    true
                }
            },
            move || {
                cleared_fallback_cb.store(true, Ordering::SeqCst);
                async { Ok(()) }
            },
        )
        .await
        .unwrap();

        assert_eq!(status, "resumed");
        assert_eq!(redials.load(Ordering::SeqCst), 1);
        assert!(!cleared_fallback.load(Ordering::SeqCst));
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "late-pause race recovery took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn rapid_suspend_resume_suspend_resume_serializes_and_completes_fast() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        /// Simulated environment row + daemon state for back-to-back and
        /// concurrent suspend/resume serialization testing (#7075).
        struct FakeSandbox {
            locks: EnvironmentSleepLocks,
            db_suspended: AtomicBool,
            daemon_busy: AtomicBool,
        }

        impl FakeSandbox {
            fn new() -> Arc<Self> {
                Arc::new(Self {
                    locks: EnvironmentSleepLocks::default(),
                    db_suspended: AtomicBool::new(false),
                    daemon_busy: AtomicBool::new(false),
                })
            }

            async fn suspend(self: &Arc<Self>, env_id: &str) -> &'static str {
                let _guard = self.locks.lock(env_id).await;
                if self.db_suspended.load(Ordering::SeqCst) {
                    return "already suspended";
                }
                let answer = suspend_daemon_with_retry(
                    SUSPEND_BUSY_RETRY_TIMEOUT,
                    SUSPEND_BUSY_RETRY_INTERVAL,
                    || {
                        let me = Arc::clone(self);
                        async move {
                            // Simulate RPC latency before daemon accepts.
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            if me.daemon_busy.swap(true, Ordering::SeqCst) {
                                Ok(DaemonSuspend::NotAccepted)
                            } else {
                                Ok(DaemonSuspend::Accepted)
                            }
                        }
                    },
                )
                .await
                .unwrap();
                assert_eq!(answer, DaemonSuspend::Accepted);
                self.db_suspended.store(true, Ordering::SeqCst);
                "suspended"
            }

            async fn resume(self: &Arc<Self>, env_id: &str) -> &'static str {
                let _guard = self.locks.lock(env_id).await;
                if !self.db_suspended.load(Ordering::SeqCst) {
                    return "already running";
                }
                // Authenticated GetHealth wakes the daemon; daemon reports wake
                // after 15 ms and clears its active suspend flag 30 ms after
                // ReportWake (simulating the post-wake teardown window).
                let me = Arc::clone(self);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    me.db_suspended.store(false, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    me.daemon_busy.store(false, Ordering::SeqCst);
                });
                let me_check = Arc::clone(self);
                await_wake_confirmation(
                    WakeConfirmConfig {
                        confirm_timeout: WAKE_CONFIRM_TIMEOUT,
                        poll_interval: WAKE_POLL_INTERVAL,
                        redial_interval: WAKE_REDIAL_INTERVAL,
                        remaining_to_settle: OLD_DAEMON_PAUSE_SETTLE,
                        old_daemon_wake_grace: OLD_DAEMON_WAKE_GRACE,
                    },
                    true,
                    move || {
                        let cleared = !me_check.db_suspended.load(Ordering::SeqCst);
                        async move { Ok(cleared) }
                    },
                    |_budget| async { true },
                    || async { Ok(()) },
                )
                .await
                .unwrap()
            }
        }

        let sandbox = FakeSandbox::new();
        let env_id = "823b1e0f-01ef-4150-ab63-2816a0f6d229";
        let start = Instant::now();

        // 1. Rapid back-to-back Suspend -> Resume -> Suspend -> Resume.
        // The second Suspend hits the daemon while `daemon_busy` is still
        // clearing after ReportWake and succeeds cleanly via bounded retry.
        assert_eq!(sandbox.suspend(env_id).await, "suspended");
        assert!(sandbox.db_suspended.load(Ordering::SeqCst));
        assert_eq!(sandbox.resume(env_id).await, "resumed");
        assert!(!sandbox.db_suspended.load(Ordering::SeqCst));
        assert_eq!(sandbox.suspend(env_id).await, "suspended");
        assert!(sandbox.db_suspended.load(Ordering::SeqCst));
        assert_eq!(sandbox.resume(env_id).await, "resumed");
        assert!(!sandbox.db_suspended.load(Ordering::SeqCst));
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "rapid 4-step cycle took {:?}",
            start.elapsed()
        );

        // Wait for daemon_busy teardown before concurrent test.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 2. Overlapping concurrent Suspend + immediate Resume: Resume must
        // serialize behind Suspend, observe `db_suspended == true`, wake it,
        // and leave the Sandbox running (never returning "already running"
        // while Suspend is still about to mark `suspended_at`).
        let s1 = Arc::clone(&sandbox);
        let suspend_task = tokio::spawn(async move { s1.suspend(env_id).await });
        tokio::time::sleep(Duration::from_millis(5)).await;
        let s2 = Arc::clone(&sandbox);
        let resume_task = tokio::spawn(async move { s2.resume(env_id).await });

        let (suspend_status, resume_status) = tokio::join!(suspend_task, resume_task);
        assert_eq!(suspend_status.unwrap(), "suspended");
        assert_eq!(resume_status.unwrap(), "resumed");
        assert!(!sandbox.db_suspended.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn direct_metal_v2_suspend_and_resume_skip_legacy_settle_and_preserve_readiness() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::runtime::fake::FakeRuntimeDriver;

        let driver = FakeRuntimeDriver::default();
        *driver.direct_suspend_outcome.lock().unwrap() = Some(Ok(DirectVmSleepOutcome::Applied));
        *driver.direct_resume_outcome.lock().unwrap() = Some(Ok(DirectVmSleepOutcome::Applied));

        // 1. Direct suspend on metal-v2 completes immediately without daemon RPC.
        let started = Instant::now();
        let suspended =
            try_direct_metal_v2_suspend(Some(&driver), RUNTIME_PROFILE_METAL_V2, "env-metal-l4")
                .await
                .unwrap();
        assert_eq!(suspended, DirectSuspendAttempt::Suspended);
        assert_eq!(
            driver.direct_suspend_calls.lock().unwrap().as_slice(),
            ["env-metal-l4"]
        );
        assert!(started.elapsed() < Duration::from_millis(50));

        // 2. Direct resume on metal-v2 tolerates a brief post-unpause daemon
        // probe error, verifies authenticated readiness, and completes far
        // under the legacy 2.5s K8s Pod settle wait (OLD_DAEMON_PAUSE_SETTLE).
        let probes = Arc::new(AtomicUsize::new(0));
        let probes_cb = Arc::clone(&probes);
        let resume_start = Instant::now();
        let resumed = try_direct_metal_v2_resume(
            Some(&driver),
            RUNTIME_PROFILE_METAL_V2,
            "env-metal-l4",
            WAKE_CONNECT_TIMEOUT,
            move || {
                let n = probes_cb.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Err(AppError::InternalMsg("transient post-resume reset".into()))
                    } else {
                        Ok(())
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(resumed, DirectResumeAttempt::Resumed);
        assert_eq!(probes.load(Ordering::SeqCst), 2);
        assert_eq!(
            driver.direct_resume_calls.lock().unwrap().as_slice(),
            ["env-metal-l4"]
        );
        assert!(
            resume_start.elapsed() < Duration::from_millis(350),
            "direct metal-v2 resume must skip legacy 2.5s settle wait; took {:?}",
            resume_start.elapsed()
        );

        // 3. Frozen/unresponsive daemon after direct resume MUST fail closed
        // instead of clearing `suspended_at` prematurely.
        let err = try_direct_metal_v2_resume(
            Some(&driver),
            RUNTIME_PROFILE_METAL_V2,
            "env-metal-l4",
            Duration::from_millis(200),
            || async { Err(AppError::InternalMsg("daemon unreachable".into())) },
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:?}").contains("daemon_unreachable"),
            "expected daemon_unreachable on failed readiness probe: {err:?}"
        );
    }

    #[tokio::test]
    async fn direct_metal_v2_sleep_fails_closed_for_confidential_and_preserves_standard_fallback() {
        use crate::runtime::fake::FakeRuntimeDriver;

        let driver = FakeRuntimeDriver::default();
        *driver.direct_suspend_outcome.lock().unwrap() =
            Some(Ok(DirectVmSleepOutcome::Forbidden {
                reason: "VM suspend is forbidden for confidential SEV-SNP VMs".into(),
            }));
        *driver.direct_resume_outcome.lock().unwrap() = Some(Ok(DirectVmSleepOutcome::Forbidden {
            reason: "VM resume is forbidden for confidential SEV-SNP VMs".into(),
        }));

        // Confidential VM rejection fails closed with suspend_unsupported
        // (never falling back to daemon RPC).
        let suspend_err =
            try_direct_metal_v2_suspend(Some(&driver), RUNTIME_PROFILE_METAL_V2, "env-conf-1")
                .await
                .unwrap_err();
        assert!(
            format!("{suspend_err:?}").contains("suspend_unsupported"),
            "{suspend_err:?}"
        );

        let resume_err = try_direct_metal_v2_resume(
            Some(&driver),
            RUNTIME_PROFILE_METAL_V2,
            "env-conf-1",
            WAKE_CONNECT_TIMEOUT,
            || async { Ok(()) },
        )
        .await
        .unwrap_err();
        assert!(
            format!("{resume_err:?}").contains("suspend_unsupported"),
            "{resume_err:?}"
        );

        // Standard K8s Pod runtime bypasses direct host-side endpoints and
        // stays on the legacy daemon path.
        assert_eq!(
            try_direct_metal_v2_suspend(Some(&driver), "standard", "env-std-1")
                .await
                .unwrap(),
            DirectSuspendAttempt::FallbackToDaemon
        );
        assert_eq!(
            try_direct_metal_v2_resume(
                Some(&driver),
                "standard",
                "env-std-1",
                WAKE_CONNECT_TIMEOUT,
                || async { Ok(()) },
            )
            .await
            .unwrap(),
            DirectResumeAttempt::FallbackToDaemon
        );
        // Only the confidential metal-v2 calls hit the driver, never "standard".
        assert_eq!(
            driver.direct_suspend_calls.lock().unwrap().as_slice(),
            ["env-conf-1"]
        );
        assert_eq!(
            driver.direct_resume_calls.lock().unwrap().as_slice(),
            ["env-conf-1"]
        );
    }
}
