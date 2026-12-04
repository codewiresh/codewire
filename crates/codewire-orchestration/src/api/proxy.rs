//! Shared authorization and lifecycle gate for interactive sandbox services.

use axum::http::StatusCode;
use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org::user_org_role;
use codewire_server_core::org::{ORGANIZATION_DELETING, org_admits_streams};
use sqlx::Row;

use super::ApiState;
use super::environments::require_environment_access;
use super::host_operations::{HostEnvironmentState, latest_observation};
use super::host_tunnels::TunnelTarget;
use crate::confidential_storage::{confidential_refusal_reason, require_confidential_access};
use crate::runtime::{Placement, RuntimeProbe};

/// Mirrors `sandboxTarget`.
pub(crate) struct SandboxTarget {
    pub environment_id: String,
    pub namespace: String,
    pub pod_name: String,
    pub pod_ip: String,
}

/// Resolves a running sandbox target or returns its typed gate failure.
pub(crate) async fn resolve_running_sandbox_target(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> Result<SandboxTarget, (StatusCode, &'static str)> {
    resolve_running_sandbox_target_inner(state, user, org_id, env_id, "operator").await
}

pub(crate) async fn resolve_running_sandbox_target_for_repair(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> Result<SandboxTarget, (StatusCode, &'static str)> {
    resolve_running_sandbox_target_inner(state, user, org_id, env_id, "operator").await
}

pub(crate) async fn resolve_running_sandbox_target_for_role(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    required_role: &str,
) -> Result<SandboxTarget, (StatusCode, &'static str)> {
    resolve_running_sandbox_target_inner(state, user, org_id, env_id, required_role).await
}

/// A running environment's daemon: in a sandbox, or on a host (#3609).
pub(crate) enum RunningTarget {
    Sandbox(SandboxTarget),
    Host(TunnelTarget),
}

/// Resolves a running environment wherever it runs, or returns its typed
/// gate failure.
pub(crate) async fn resolve_running_target(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> Result<RunningTarget, (StatusCode, &'static str)> {
    resolve_running_target_inner(state, user, org_id, env_id, "operator").await
}

async fn resolve_running_sandbox_target_inner(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    required_role: &str,
) -> Result<SandboxTarget, (StatusCode, &'static str)> {
    match resolve_running_target_inner(state, user, org_id, env_id, required_role).await? {
        RunningTarget::Sandbox(target) => Ok(target),
        RunningTarget::Host(_) => Err((
            StatusCode::BAD_REQUEST,
            "not supported yet for an environment on a host",
        )),
    }
}

#[tracing::instrument(
    level = "debug",
    name = "resolve_running_sandbox_target",
    skip_all,
    fields(environment_id = %env_id)
)]
async fn resolve_running_target_inner(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    required_role: &str,
) -> Result<RunningTarget, (StatusCode, &'static str)> {
    if user_org_role(&state.pool, user, org_id)
        .await
        .ok()
        .flatten()
        .is_none()
    {
        return Err((StatusCode::NOT_FOUND, "organization not found"));
    }
    if require_environment_access(
        &state.pool,
        user,
        env_id,
        org_id,
        required_role,
        "access denied",
    )
    .await
    .is_err()
    {
        return Err((StatusCode::FORBIDDEN, "access denied"));
    }

    let row = sqlx::query(
        "SELECT id, state, desired_state, type, isolation_tier, runtime_backend, host_id \
         FROM environments WHERE id = $1 AND org_id = $2",
    )
    .bind(env_id)
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    let Some(row) = row else {
        return Err((StatusCode::NOT_FOUND, "environment not found"));
    };
    let id: String = row.get("id");
    let state_value: String = row.get("state");
    let desired_state: String = row.get("desired_state");
    let environment_type: String = row.get("type");
    let isolation_tier: String = row.get("isolation_tier");
    match org_admits_streams(&state.pool, org_id).await {
        Ok(true) => {}
        Ok(false) => return Err((StatusCode::CONFLICT, ORGANIZATION_DELETING)),
        Err(_) => return Err((StatusCode::SERVICE_UNAVAILABLE, "organization unavailable")),
    }
    let runtime_backend: String = row.get("runtime_backend");
    let host_id: Option<String> = row.get("host_id");
    if let Err(error) = require_confidential_access(
        &state.pool,
        state.confidential_storage_flags,
        user,
        org_id,
        &isolation_tier,
    )
    .await
    {
        return match error {
            AppError::Coded { status, code, .. } => {
                Err((status, confidential_refusal_reason(code)))
            }
            _ => Err((StatusCode::FORBIDDEN, "access denied")),
        };
    }
    if let Some(refusal) = session_state_refusal(&state_value, &desired_state) {
        return Err(refusal);
    }
    if environment_type != "sandbox" {
        return Err((
            StatusCode::BAD_REQUEST,
            "only supported for sandbox environments",
        ));
    }

    if runtime_backend == "host" {
        let host_id = host_id.ok_or((StatusCode::SERVICE_UNAVAILABLE, "host backend not found"))?;
        return host_target(state, id, host_id)
            .await
            .map(RunningTarget::Host);
    }

    let backend = sqlx::query(
        "SELECT namespace, COALESCE(pod_name, '') AS pod_name, COALESCE(pod_ip, '') AS pod_ip \
         FROM sandbox_environment_backend WHERE environment_id = $1",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    let namespace: String = backend
        .as_ref()
        .map(|row| row.get::<String, _>("namespace"))
        .unwrap_or_default();
    if namespace.is_empty() {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "sandbox backend not found"));
    }
    let pod_name: String = backend
        .as_ref()
        .map(|row| row.get::<String, _>("pod_name"))
        .unwrap_or_default();
    let pod_ip: String = backend
        .map(|row| row.get::<String, _>("pod_ip"))
        .unwrap_or_default();

    let runtime = state.runtime.as_ref().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "sandbox backend not configured",
    ))?;
    let probe = runtime
        .probe(&Placement::new(&namespace), &id)
        .await
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "environment runtime is unavailable",
            )
        })?;
    if !runtime_is_current(&pod_name, &pod_ip, &probe) {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "environment runtime is not current",
        ));
    }
    let pod_name = probe.pod_name;
    let pod_ip = probe.pod_ip;

    Ok(RunningTarget::Sandbox(SandboxTarget {
        environment_id: id,
        namespace,
        pod_name,
        pod_ip,
    }))
}

/// The host environment's daemon, as its host last reported it: running,
/// so its daemon is ready, at that generation.
async fn host_target(
    state: &ApiState,
    environment_id: String,
    host_id: String,
) -> Result<TunnelTarget, (StatusCode, &'static str)> {
    let reported = latest_observation(&state.pool, &host_id, &environment_id)
        .await
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "host report is unavailable",
            )
        })?;
    let Some((observation, _)) =
        reported.filter(|(observation, _)| observation.state == HostEnvironmentState::Running)
    else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "environment is not running on its host",
        ));
    };
    Ok(TunnelTarget {
        host_id,
        environment_id,
        local_environment_id: observation.local_environment_id.to_string(),
        generation: u64::try_from(observation.generation).map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "host report is unavailable",
            )
        })?,
    })
}

fn runtime_is_current(backend_pod_name: &str, backend_pod_ip: &str, probe: &RuntimeProbe) -> bool {
    probe.claim_exists
        && probe.claim_ready
        && probe.pod_exists
        && probe.pod_phase == "Running"
        && !probe.pod_name.is_empty()
        && !probe.pod_uid.is_empty()
        && !probe.pod_ip.is_empty()
        && backend_pod_name == probe.pod_name
        && backend_pod_ip == probe.pod_ip
}

/// Maps sandbox gate failures into application errors for Connect handlers.
pub(crate) fn huma_error(status: StatusCode, message: &'static str) -> AppError {
    match status {
        StatusCode::UNAUTHORIZED => AppError::Coded {
            status,
            code: "",
            detail: std::borrow::Cow::Borrowed(message),
        },
        StatusCode::NOT_FOUND => AppError::NotFound(std::borrow::Cow::Borrowed(message)),
        StatusCode::BAD_REQUEST => AppError::BadRequest(std::borrow::Cow::Borrowed(message)),
        StatusCode::FORBIDDEN => AppError::Coded {
            status,
            code: "",
            detail: std::borrow::Cow::Borrowed(message),
        },
        StatusCode::SERVICE_UNAVAILABLE => {
            AppError::ServiceUnavailable(std::borrow::Cow::Borrowed(message))
        }
        // The one conflict a runtime target answers.
        StatusCode::CONFLICT => AppError::Coded {
            status,
            code: "organization_deleting",
            detail: std::borrow::Cow::Borrowed(message),
        },
        _ => AppError::InternalMsg(std::borrow::Cow::Borrowed(message)),
    }
}

/// Why a sandbox in this state takes no session now, if it doesn't. One coming
/// back, such as one whose runtime is being replaced (#4311), is a wait the
/// client retries, not a refusal.
fn session_state_refusal(state: &str, desired_state: &str) -> Option<(StatusCode, &'static str)> {
    match (state, desired_state) {
        ("running", "started") => None,
        ("starting", "started") => {
            Some((StatusCode::SERVICE_UNAVAILABLE, "environment is starting"))
        }
        _ => Some((StatusCode::BAD_REQUEST, "environment must be running")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #4311: a sandbox coming back is a wait clients retry; any other state
    /// that isn't running is a refusal, as before.
    #[test]
    fn only_a_starting_sandbox_is_a_wait() {
        assert_eq!(session_state_refusal("running", "started"), None);
        assert_eq!(
            session_state_refusal("starting", "started"),
            Some((StatusCode::SERVICE_UNAVAILABLE, "environment is starting"))
        );
        for (state, desired) in [
            ("stopped", "stopped"),
            ("starting", "stopped"),
            ("error", "started"),
            ("creating", "started"),
            ("running", "stopped"),
            ("destroying", "destroyed"),
        ] {
            assert_eq!(
                session_state_refusal(state, desired),
                Some((StatusCode::BAD_REQUEST, "environment must be running")),
                "{state} {desired}"
            );
        }
    }

    fn current_probe() -> RuntimeProbe {
        RuntimeProbe {
            claim_exists: true,
            claim_ready: true,
            pod_exists: true,
            pod_phase: "Running".into(),
            pod_name: "pod-current".into(),
            pod_uid: "pod-uid-current".into(),
            pod_ip: "10.0.0.9".into(),
            ..Default::default()
        }
    }

    #[test]
    fn interactive_runtime_requires_current_database_pod_binding_and_observed_uid() {
        let current = current_probe();
        assert!(runtime_is_current("pod-current", "10.0.0.9", &current));

        let replacement = current_probe();
        assert!(!runtime_is_current(
            "pod-previous",
            "10.0.0.8",
            &replacement
        ));
    }
}
