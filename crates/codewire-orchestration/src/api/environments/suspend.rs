//! Manual suspend and resume of a `standard` Sandbox (#5529,
//! `docs/dev/IDLE-STOP.md`, "Manual suspend and resume").

use std::time::Duration;

use tokio::time::Instant;

use super::*;
use crate::api::environment_daemon::{DaemonSuspend, environment_daemon_suspend_for_worker};
use crate::sandbox::template::{
    RUNTIME_PROFILE_STANDARD, WORKSPACE_DAEMON_PORT, workspace_daemon_service_name,
};

const WAKE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WAKE_CONFIRM_TIMEOUT: Duration = Duration::from_secs(5);
const WAKE_POLL_INTERVAL: Duration = Duration::from_millis(100);
// Re-dial port 7777 if `suspended_at` is still set past the daemon's 1 s
// `ANSWER_LEAD`, covering a Resume clicked right after Suspend before the
// guest daemon called `ask_pause`.
const WAKE_REDIAL_INTERVAL: Duration = Duration::from_millis(1_500);

#[derive(Debug, Clone, sqlx::FromRow)]
struct SuspendTarget {
    state: String,
    runtime_profile: String,
    suspended_at: Option<chrono::DateTime<chrono::Utc>>,
    namespace: Option<String>,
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

fn require_standard_runtime(runtime_profile: &str, action: &str) -> AppResult<()> {
    if runtime_profile == RUNTIME_PROFILE_STANDARD {
        return Ok(());
    }
    let profile = if runtime_profile.is_empty() {
        "none"
    } else {
        runtime_profile
    };
    Err(coded_owned(
        StatusCode::PRECONDITION_FAILED,
        "suspend_unsupported",
        format!("only a sandbox on the standard runtime can {action}; this one runs on {profile}"),
    ))
}

fn check_suspend_target(target: &SuspendTarget) -> AppResult<SuspendCheck> {
    require_standard_runtime(&target.runtime_profile, "suspend")?;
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
    require_standard_runtime(&target.runtime_profile, "resume")?;
    if target.suspended_at.is_none() {
        return Ok(ResumeCheck::AlreadyRunning);
    }
    Ok(ResumeCheck::Ready)
}

async fn fetch_suspend_target(
    pool: &PgPool,
    org_id: &str,
    env_id: &str,
) -> AppResult<SuspendTarget> {
    let target: Option<SuspendTarget> = sqlx::query_as(
        "SELECT e.state, e.runtime_profile, e.suspended_at, b.namespace \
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
    let target = fetch_suspend_target(&state.pool, org_id, env_id).await?;
    if check_suspend_target(&target)? == SuspendCheck::AlreadySuspended {
        return Ok(StatusResponse {
            status: "already suspended",
        });
    }
    let namespace = target.namespace.as_deref().ok_or_else(|| {
        coded(
            StatusCode::BAD_REQUEST,
            "invalid_state",
            "environment has no active runtime to suspend",
        )
    })?;
    let answer = environment_daemon_suspend_for_worker(
        &state.pool,
        state.runtime.as_deref(),
        &state.sandbox_cfg.session_secret,
        namespace,
        env_id,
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
                 SELECT pg_catalog.pg_notify('environment_changes', org_id || ':' || id) \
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
    let target = fetch_suspend_target(&state.pool, org_id, env_id).await?;
    if check_resume_target(&target)? == ResumeCheck::AlreadyRunning {
        return Ok(StatusResponse {
            status: "already running",
        });
    }
    let namespace = target.namespace.as_deref().ok_or_else(|| {
        coded(
            StatusCode::BAD_REQUEST,
            "invalid_state",
            "environment has no active runtime to resume",
        )
    })?;
    let address = format!(
        "{}.{namespace}.svc.cluster.local:{WORKSPACE_DAEMON_PORT}",
        workspace_daemon_service_name(env_id)
    );
    match tokio::time::timeout(
        WAKE_CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect(&address),
    )
    .await
    {
        Ok(Ok(_stream)) => {}
        Ok(Err(error)) => {
            tracing::warn!(environment_id = env_id, error = %error, "manual resume connect failed");
            return Err(coded(
                StatusCode::BAD_GATEWAY,
                "daemon_unreachable",
                "could not reach the sandbox daemon to resume it",
            ));
        }
        Err(_) => {
            tracing::warn!(environment_id = env_id, "manual resume connect timed out");
            return Err(coded(
                StatusCode::GATEWAY_TIMEOUT,
                "daemon_unreachable",
                "timed out waiting for the sandbox daemon to resume",
            ));
        }
    }
    // Opening the port-7777 connection already woke the Pod's Suspender; wait
    // briefly for the guest daemon's wake report to clear `suspended_at` so a
    // following `cw ls` or `cw info` immediately reads `running`. If the user
    // resumed right after suspending (within `ANSWER_LEAD`), re-dial once past
    // that window so a pause that landed after the first dial still wakes; if
    // the wake report has not landed by `WAKE_CONFIRM_TIMEOUT` (e.g. a short
    // pause below `WAKE_GAP`), report `resuming` so callers wait for the live
    // change instead of treating the Sandbox as still suspended.
    let status = await_wake_confirmation(
        WAKE_CONFIRM_TIMEOUT,
        WAKE_POLL_INTERVAL,
        WAKE_REDIAL_INTERVAL,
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
        |budget| {
            let address = address.clone();
            async move {
                let _ = tokio::time::timeout(
                    budget.min(WAKE_CONNECT_TIMEOUT),
                    tokio::net::TcpStream::connect(&address),
                )
                .await;
            }
        },
    )
    .await?;
    Ok(StatusResponse { status })
}

async fn await_wake_confirmation<C, CFut, R, RFut>(
    confirm_timeout: Duration,
    poll_interval: Duration,
    redial_interval: Duration,
    mut is_cleared: C,
    mut redial: R,
) -> AppResult<&'static str>
where
    C: FnMut() -> CFut,
    CFut: std::future::Future<Output = AppResult<bool>>,
    R: FnMut(Duration) -> RFut,
    RFut: std::future::Future<Output = ()>,
{
    let deadline = Instant::now() + confirm_timeout;
    let mut next_redial = Instant::now() + redial_interval;
    loop {
        if is_cleared().await? {
            return Ok("resumed");
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok("resuming");
        }
        if now >= next_redial {
            redial(deadline.saturating_duration_since(now)).await;
            next_redial = Instant::now() + redial_interval;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok("resuming");
        }
        tokio::time::sleep(poll_interval.min(remaining)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(state: &str, runtime_profile: &str, suspended: bool) -> SuspendTarget {
        SuspendTarget {
            state: state.to_owned(),
            runtime_profile: runtime_profile.to_owned(),
            suspended_at: suspended.then(chrono::Utc::now),
            namespace: Some("dev-sandboxes".to_owned()),
        }
    }

    #[test]
    fn suspend_checks_runtime_state_and_idempotency() {
        assert_eq!(
            check_suspend_target(&target("running", "standard", false)).unwrap(),
            SuspendCheck::Ready
        );
        assert_eq!(
            check_suspend_target(&target("running", "standard", true)).unwrap(),
            SuspendCheck::AlreadySuspended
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
            check_resume_target(&target("running", "standard", false)).unwrap(),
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

    #[tokio::test(start_paused = true)]
    async fn await_wake_confirmation_redials_and_reports_resuming_until_cleared() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Clears only after a redial (simulating a resume clicked during ANSWER_LEAD).
        let redials = Arc::new(AtomicUsize::new(0));
        let redials_check = Arc::clone(&redials);
        let redials_dial = Arc::clone(&redials);
        let status = await_wake_confirmation(
            Duration::from_secs(5),
            Duration::from_millis(100),
            Duration::from_millis(1_500),
            move || {
                let cleared = redials_check.load(Ordering::SeqCst) >= 1;
                async move { Ok(cleared) }
            },
            move |_budget| {
                redials_dial.fetch_add(1, Ordering::SeqCst);
                async {}
            },
        )
        .await
        .unwrap();
        assert_eq!(status, "resumed");
        assert_eq!(redials.load(Ordering::SeqCst), 1);

        // Stays suspended past WAKE_CONFIRM_TIMEOUT (e.g. short pause below WAKE_GAP):
        // reports "resuming" instead of falsely claiming "resumed".
        let redials = Arc::new(AtomicUsize::new(0));
        let redials_dial = Arc::clone(&redials);
        let status = await_wake_confirmation(
            Duration::from_secs(5),
            Duration::from_millis(100),
            Duration::from_millis(1_500),
            || async { Ok(false) },
            move |_budget| {
                redials_dial.fetch_add(1, Ordering::SeqCst);
                async {}
            },
        )
        .await
        .unwrap();
        assert_eq!(status, "resuming");
        assert!(redials.load(Ordering::SeqCst) >= 2);
    }
}
