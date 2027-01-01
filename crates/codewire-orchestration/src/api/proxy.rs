//! Shared authorization and lifecycle gate for interactive sandbox services.

use axum::http::StatusCode;
use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org::ORGANIZATION_DELETING;
use sqlx::Row;

use super::ApiState;
use super::environments::evaluate_environment_access_from_loaded;
use super::host_operations::{HostEnvironmentState, latest_observation};
use super::host_tunnels::TunnelTarget;
use crate::confidential_storage::{confidential_refusal_reason, require_confidential_access};
use crate::runtime::{Placement, RuntimeProbe};

/// Mirrors `sandboxTarget`.
#[derive(Debug)]
pub(crate) struct SandboxTarget {
    pub environment_id: String,
    pub namespace: String,
    pub pod_name: String,
    pub pod_ip: String,
    pub isolation_tier: String,
    /// Persisted worker node hosting this sandbox (`sandbox_environment_backend.node_name`),
    /// used to seed `MetalDriver`'s O(1) route cache without scanning (#8837).
    pub node_name: String,
    /// Live workspace binding `(pod_uid, credential_scope)` already loaded and
    /// verified during target resolution so daemon callers can derive the
    /// Pod-scoped credential in memory without a redundant DB round-trip.
    pub daemon_binding: Option<(
        String,
        crate::worker::environment_auth::WorkspaceCredentialScope,
    )>,
}

/// Resolves a running sandbox target or returns its typed gate failure.
pub(crate) async fn resolve_running_sandbox_target(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> Result<SandboxTarget, (StatusCode, &'static str)> {
    resolve_running_sandbox_target_inner(state, user, org_id, env_id, "operator", true).await
}

pub(crate) async fn resolve_running_sandbox_target_for_repair(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> Result<SandboxTarget, (StatusCode, &'static str)> {
    resolve_running_sandbox_target_inner(state, user, org_id, env_id, "operator", false).await
}

pub(crate) async fn resolve_running_sandbox_target_for_role(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    required_role: &str,
) -> Result<SandboxTarget, (StatusCode, &'static str)> {
    resolve_running_sandbox_target_inner(state, user, org_id, env_id, required_role, true).await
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
    resolve_running_target_inner(state, user, org_id, env_id, "operator", true).await
}

async fn resolve_running_sandbox_target_inner(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    required_role: &str,
    allow_cached_channel_fast_path: bool,
) -> Result<SandboxTarget, (StatusCode, &'static str)> {
    match resolve_running_target_inner(
        state,
        user,
        org_id,
        env_id,
        required_role,
        allow_cached_channel_fast_path,
    )
    .await?
    {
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
    allow_cached_channel_fast_path: bool,
) -> Result<RunningTarget, (StatusCode, &'static str)> {
    if !user.permits_organization(org_id) {
        return Err((StatusCode::NOT_FOUND, "organization not found"));
    }

    // Consolidate membership, org-deletion, environment access, backend, and
    // live workspace-binding reads into one single SQL round-trip and one
    // PgPool checkout (previously 5 queries across 4 concurrent checkouts).
    let row = sqlx::query(
        "SELECT (SELECT role FROM org_members WHERE org_id = $2 AND user_id = $3) AS org_role, \
                (SELECT deletion_state = 'active' FROM organizations WHERE id = $2) AS org_active, \
                (SELECT suspended_at IS NOT NULL FROM organizations WHERE id = $2) AS org_suspended, \
                e.id, e.created_by, e.visibility, e.state, e.desired_state, e.type, \
                e.isolation_tier, e.runtime_backend, e.host_id, \
                e.environment_operation_generation, \
                (SELECT permission FROM environment_access \
                  WHERE environment_id = e.id AND user_id = $3) AS explicit_permission, \
                COALESCE(b.namespace, '') AS namespace, \
                COALESCE(b.sandbox_claim_name, '') AS claim_name, \
                COALESCE(b.pod_name, '') AS pod_name, \
                COALESCE(b.pod_ip, '') AS pod_ip, \
                COALESCE(b.pod_uid, '') AS pod_uid, \
                COALESCE(b.node_name, '') AS node_name, \
                b.setup_owner_generation, \
                COALESCE(b.setup_owner_status, '') AS setup_owner_status, \
                COALESCE(sb.pod_uid, '') AS binding_pod_uid, \
                COALESCE(sb.credential_scope, '') AS binding_credential_scope \
         FROM (SELECT 1) AS _probe \
         LEFT JOIN environments e \
           ON e.id = $1 AND e.org_id = $2 \
         LEFT JOIN sandbox_environment_backend b \
           ON b.environment_id = e.id \
         LEFT JOIN sandbox_workspace_bindings sb \
           ON sb.environment_id = e.id AND sb.released_at IS NULL",
    )
    .bind(env_id)
    .bind(org_id)
    .bind(&user.user_id)
    .fetch_one(&state.pool)
    .await
    .map_err(|_| (StatusCode::NOT_FOUND, "organization not found"))?;

    let Some(org_role): Option<String> = row.get("org_role") else {
        return Err((StatusCode::NOT_FOUND, "organization not found"));
    };
    let Some(id): Option<String> = row.get("id") else {
        return Err((StatusCode::FORBIDDEN, "access denied"));
    };
    let created_by: Option<String> = row.get("created_by");
    let visibility: String = row.get("visibility");
    let explicit_permission: Option<String> = row.get("explicit_permission");
    if evaluate_environment_access_from_loaded(
        &state.pool,
        user,
        &id,
        org_id,
        required_role,
        "access denied",
        &org_role,
        created_by.as_deref(),
        &visibility,
        explicit_permission.as_deref(),
    )
    .await
    .is_err()
    {
        return Err((StatusCode::FORBIDDEN, "access denied"));
    }
    let state_value: String = row.get("state");
    let desired_state: String = row.get("desired_state");
    let environment_type: String = row.get("type");
    let isolation_tier: String = row.get("isolation_tier");
    let operation_generation: i64 = row.get("environment_operation_generation");
    let org_active: Option<bool> = row.get("org_active");
    if org_active != Some(true) {
        return Err((StatusCode::CONFLICT, ORGANIZATION_DELETING));
    }
    let org_suspended: Option<bool> = row.get("org_suspended");
    if org_suspended != Some(false) {
        return Err((
            StatusCode::FORBIDDEN,
            "this organization is suspended; write to hello@codewire.sh if you think this is a mistake",
        ));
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

    let namespace: String = row.get("namespace");
    if namespace.is_empty() {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "sandbox backend not found"));
    }
    let setup_owner_generation: Option<i64> = row.get("setup_owner_generation");
    let setup_owner_status: String = row.get("setup_owner_status");
    if let Some(refusal) = setup_recovery_refusal(
        operation_generation,
        setup_owner_generation,
        &setup_owner_status,
    ) {
        return Err(refusal);
    }
    let claim_name: String = row.get("claim_name");
    let pod_name: String = row.get("pod_name");
    let pod_ip: String = row.get("pod_ip");
    let pod_uid: String = row.get("pod_uid");
    let node_name: String = row.get("node_name");
    let binding_pod_uid: String = row.get("binding_pod_uid");
    let binding_credential_scope: String = row.get("binding_credential_scope");
    let daemon_binding = (!binding_pod_uid.is_empty())
        .then(|| {
            crate::worker::environment_auth::WorkspaceCredentialScope::parse(
                &binding_credential_scope,
            )
            .map(|scope| (binding_pod_uid.clone(), scope))
        })
        .flatten();

    let runtime = state.runtime.as_ref().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "sandbox backend not configured",
    ))?;
    let placement = Placement::new(&namespace);
    if !node_name.is_empty() {
        runtime.hint_environment_node(&placement, &id, &pod_name, &node_name);
    }
    if claim_name
        .strip_prefix(crate::sandbox::DIRECT_CLAIM_PREFIX)
        .is_some_and(|env_id| env_id == id)
    {
        if pod_name.is_empty() || pod_uid.is_empty() || pod_uid != binding_pod_uid {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "environment runtime is not current",
            ));
        }
        let member = resolve_direct_member(
            runtime.as_ref(),
            &placement,
            &id,
            &pod_name,
            &pod_uid,
            &pod_ip,
        )
        .await?;
        return Ok(RunningTarget::Sandbox(SandboxTarget {
            environment_id: id,
            namespace,
            pod_name,
            pod_ip: member.ip,
            isolation_tier,
            node_name,
            daemon_binding,
        }));
    }
    let pool_endpoint = super::environment_daemon::daemon_pool_endpoint_for_sandbox(
        state, &namespace, &id, &pod_ip,
    );
    let exec_pool_endpoint = (isolation_tier
        != crate::sandbox::template::RUNTIME_PROFILE_CONFIDENTIAL
        && namespace == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
        && state
            .environment_daemon_endpoints
            .override_for(&id)
            .is_none())
    .then(|| crate::daemon_rpc::metal_exec_daemon_pool_endpoint(&namespace, &id));
    let (pod_name, pod_ip) = resolve_probed_sandbox_with_exec(
        allow_cached_channel_fast_path,
        &id,
        &pool_endpoint,
        exec_pool_endpoint.as_deref(),
        &pod_name,
        &pod_ip,
        &pod_uid,
        &binding_pod_uid,
        || runtime.probe(&placement, &id),
    )
    .await?;

    Ok(RunningTarget::Sandbox(SandboxTarget {
        environment_id: id,
        namespace,
        pod_name,
        pod_ip,
        isolation_tier,
        node_name,
        daemon_binding,
    }))
}

/// Resolves a non-direct sandbox's `(pod_name, pod_ip)`, skipping the live
/// `runtime.probe()` round-trip when the process-local daemon channel pool
/// already holds a healthy, unexpired, Ready-verified channel bound to the
/// exact live `pod_uid` (with `pod_uid == binding_pod_uid`), and failing closed
/// to live `runtime.probe()` on any miss, mismatch, or error (#8109).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn resolve_probed_sandbox<F, Fut>(
    allow_fast_path: bool,
    env_id: &str,
    pool_endpoint: &str,
    pod_name: &str,
    pod_ip: &str,
    pod_uid: &str,
    binding_pod_uid: &str,
    probe_fn: F,
) -> Result<(String, String), (StatusCode, &'static str)>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<RuntimeProbe>>,
{
    resolve_probed_sandbox_with_exec(
        allow_fast_path,
        env_id,
        pool_endpoint,
        None,
        pod_name,
        pod_ip,
        pod_uid,
        binding_pod_uid,
        probe_fn,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn resolve_probed_sandbox_with_exec<F, Fut>(
    allow_fast_path: bool,
    env_id: &str,
    pool_endpoint: &str,
    exec_pool_endpoint: Option<&str>,
    pod_name: &str,
    pod_ip: &str,
    pod_uid: &str,
    binding_pod_uid: &str,
    probe_fn: F,
) -> Result<(String, String), (StatusCode, &'static str)>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<RuntimeProbe>>,
{
    let has_healthy_channel = allow_fast_path
        && !pod_name.is_empty()
        && !pod_ip.is_empty()
        && !pod_uid.is_empty()
        && pod_uid == binding_pod_uid
        && (crate::daemon_rpc::has_healthy_daemon_channel_for_pod(
            env_id,
            pool_endpoint,
            crate::daemon_rpc::DaemonRequestBudget::Control,
            pod_uid,
        ) || exec_pool_endpoint.is_some_and(|exec_ep| {
            crate::daemon_rpc::has_healthy_daemon_channel_for_pod(
                env_id,
                exec_ep,
                crate::daemon_rpc::DaemonRequestBudget::Stream,
                pod_uid,
            )
        }));
    if has_healthy_channel {
        return Ok((pod_name.to_owned(), pod_ip.to_owned()));
    }
    let probe = probe_fn().await.map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "environment runtime is unavailable",
        )
    })?;
    if !runtime_is_current(pod_name, pod_ip, &probe) {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "environment runtime is not current",
        ));
    }
    if !probe.pod_uid.is_empty() {
        crate::daemon_rpc::record_daemon_pod_uid(
            env_id,
            pool_endpoint,
            crate::daemon_rpc::DaemonRequestBudget::Control,
            &probe.pod_uid,
        );
    }
    Ok((probe.pod_name, probe.pod_ip))
}

/// Resolves a direct warm-Pod's live `MemberFacts`, reusing a freshly attested
/// cache entry when it matches `(env_id, pod_uid, pod_ip)` to avoid a live
/// kube-apiserver `GET Pod` on every Exec, and failing closed to live
/// `observe_member` on any cache miss or mismatch.
async fn resolve_direct_member(
    runtime: &dyn crate::runtime::RuntimeObservations,
    placement: &Placement,
    env_id: &str,
    pod_name: &str,
    pod_uid: &str,
    pod_ip: &str,
) -> Result<crate::runtime::MemberFacts, (StatusCode, &'static str)> {
    if let Some(cached) = runtime.cached_member(placement, pod_name)
        && direct_member_is_current(env_id, pod_uid, pod_ip, &cached)
    {
        return Ok(cached);
    }
    let member = runtime
        .observe_member(placement, pod_name)
        .await
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "environment runtime is unavailable",
            )
        })?
        .ok_or((
            StatusCode::SERVICE_UNAVAILABLE,
            "environment runtime is not current",
        ))?;
    if !direct_member_is_current(env_id, pod_uid, pod_ip, &member) {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "environment runtime is not current",
        ));
    }
    Ok(member)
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

/// Setup recovery (`setup_owner_status = 'reaping'` on the current
/// `environment_operation_generation`) intentionally deletes and replaces the
/// workspace Pod while `environments.state` stays `running`. Report the
/// replacement window as `environment is starting` so clients wait and retry
/// rather than surfacing an unplanned runtime mismatch (#7985).
fn setup_recovery_refusal(
    operation_generation: i64,
    setup_owner_generation: Option<i64>,
    setup_owner_status: &str,
) -> Option<(StatusCode, &'static str)> {
    if setup_owner_status == "reaping" && setup_owner_generation == Some(operation_generation) {
        Some((StatusCode::SERVICE_UNAVAILABLE, "environment is starting"))
    } else {
        None
    }
}

/// Whether an observed direct warm-pool Pod matches the live bound backend row
/// by UID, IP, readiness, service account, controller absence, pool label, and
/// environment-id label (#7060).
fn direct_member_is_current(
    env_id: &str,
    pod_uid: &str,
    pod_ip: &str,
    member: &crate::runtime::MemberFacts,
) -> bool {
    let is_direct_warm = member
        .labels
        .get(crate::sandbox::DIRECT_WARM_POOL_LABEL)
        .is_some_and(|v| !v.is_empty());
    let is_direct_confidential = member
        .name
        .as_deref()
        .is_some_and(|n| n.starts_with(crate::sandbox::direct_pool::DIRECT_SLOT_PREFIX))
        && member
            .labels
            .get(crate::sandbox::direct_pool::ISOLATION_TIER_LABEL)
            .map(String::as_str)
            == Some(crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL);
    !pod_uid.is_empty()
        && !pod_ip.is_empty()
        && member.uid.as_deref() == Some(pod_uid)
        && member.ip == pod_ip
        && member.is_running()
        && !member.terminating
        && member.service_account.as_deref() == Some(codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT)
        && member.controllers.is_empty()
        && (is_direct_warm || is_direct_confidential)
        && member
            .labels
            .get(crate::sandbox::LABEL_ENV_ID)
            .map(String::as_str)
            == Some(env_id)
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

    /// #7985: setup recovery Pod replacement (`setup_owner_status = "reaping"`
    /// for the current operation generation) is an intentional wait classified
    /// as `environment_starting`, never an unplanned runtime mismatch.
    #[test]
    fn setup_recovery_reaping_is_classified_as_environment_starting() {
        let refusal = setup_recovery_refusal(3, Some(3), "reaping")
            .expect("current-generation reaping must return a retryable wait");
        assert_eq!(
            refusal,
            (StatusCode::SERVICE_UNAVAILABLE, "environment is starting")
        );

        let app_error = huma_error(refusal.0, refusal.1);
        let (rendered, reason) =
            crate::connect::rendered_workspace_error_with_reason(&app_error, None);
        assert_eq!(
            rendered.code,
            codewire_server_core::connect_error::ConnectCode::Unavailable
        );
        assert_eq!(reason, "environment_starting");

        for (op_gen, owner_gen, status) in [
            (3, Some(3), "claimed"),
            (3, Some(3), "running"),
            (3, Some(3), ""),
            (3, None, "reaping"),
            (3, Some(2), "reaping"),
        ] {
            assert_eq!(
                setup_recovery_refusal(op_gen, owner_gen, status),
                None,
                "op_gen={op_gen} owner_gen={owner_gen:?} status={status}"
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

    #[test]
    fn direct_member_is_current_enforces_uid_ip_sa_controllers_and_labels() {
        use std::collections::BTreeMap;

        let valid = || {
            let mut labels = BTreeMap::new();
            labels.insert(
                crate::sandbox::DIRECT_WARM_POOL_LABEL.into(),
                "cw-pool-500m-1024mi-5gi-6b714524".into(),
            );
            labels.insert(crate::sandbox::LABEL_ENV_ID.into(), "env-1".into());
            crate::runtime::MemberFacts {
                name: Some("cw-dpool-500m-1024mi-5gi-6b714524-deadbeef".into()),
                namespace: Some("dev-sandboxes".into()),
                uid: Some("10000000-0000-0000-0000-000000000001".into()),
                terminating: false,
                service_account: Some(codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT.into()),
                controllers: Vec::new(),
                labels,
                annotations: BTreeMap::new(),
                has_spec: false,
                volumes: Vec::new(),
                containers: Vec::new(),
                init_containers: Vec::new(),
                image_ids: Vec::new(),
                ip: "10.244.0.12".into(),
                ips: vec!["10.244.0.12".into()],
                phase: Some("Running".into()),
                node_name: None,
                spec_json: serde_json::Value::Null,
            }
        };
        let uid = "10000000-0000-0000-0000-000000000001";
        assert!(direct_member_is_current(
            "env-1",
            uid,
            "10.244.0.12",
            &valid()
        ));

        // Recycled pod UID or IP is refused.
        let mut wrong_uid = valid();
        wrong_uid.uid = Some("20000000-0000-0000-0000-000000000002".into());
        assert!(!direct_member_is_current(
            "env-1",
            uid,
            "10.244.0.12",
            &wrong_uid
        ));

        let mut wrong_ip = valid();
        wrong_ip.ip = "10.244.0.99".into();
        assert!(!direct_member_is_current(
            "env-1",
            uid,
            "10.244.0.12",
            &wrong_ip
        ));

        // Wrong environment label or missing direct warm-pool label is refused.
        let mut wrong_env = valid();
        wrong_env
            .labels
            .insert(crate::sandbox::LABEL_ENV_ID.into(), "env-2".into());
        assert!(!direct_member_is_current(
            "env-1",
            uid,
            "10.244.0.12",
            &wrong_env
        ));

        let mut no_pool = valid();
        no_pool
            .labels
            .remove(crate::sandbox::DIRECT_WARM_POOL_LABEL);
        assert!(!direct_member_is_current(
            "env-1",
            uid,
            "10.244.0.12",
            &no_pool
        ));

        // Any controller ownerRef or terminating or wrong SA is refused.
        let mut with_ctrl = valid();
        with_ctrl.controllers.push(crate::runtime::ControllerFact {
            api_version: "agents.x-k8s.io/v1beta1".into(),
            kind: "Sandbox".into(),
            name: "sb-1".into(),
            uid: uid.into(),
        });
        assert!(!direct_member_is_current(
            "env-1",
            uid,
            "10.244.0.12",
            &with_ctrl
        ));

        let mut terminating = valid();
        terminating.terminating = true;
        assert!(!direct_member_is_current(
            "env-1",
            uid,
            "10.244.0.12",
            &terminating
        ));

        let mut wrong_sa = valid();
        wrong_sa.service_account = Some("default".into());
        assert!(!direct_member_is_current(
            "env-1",
            uid,
            "10.244.0.12",
            &wrong_sa
        ));
    }

    #[tokio::test]
    async fn resolve_direct_member_reuses_valid_cache_and_falls_back_on_mismatch() {
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CachedTestObservations {
            cached: Option<crate::runtime::MemberFacts>,
            live: Option<crate::runtime::MemberFacts>,
            observe_calls: AtomicUsize,
        }

        #[async_trait::async_trait]
        impl crate::runtime::RuntimeObservations for CachedTestObservations {
            async fn observe(
                &self,
                _: &crate::runtime::ClaimRef,
            ) -> anyhow::Result<crate::runtime::RuntimeObservation> {
                anyhow::bail!("unused")
            }
            async fn observe_member(
                &self,
                _: &Placement,
                _: &str,
            ) -> anyhow::Result<Option<crate::runtime::MemberFacts>> {
                self.observe_calls.fetch_add(1, Ordering::SeqCst);
                Ok(self.live.clone())
            }
            fn cached_member(&self, _: &Placement, _: &str) -> Option<crate::runtime::MemberFacts> {
                self.cached.clone()
            }
            async fn current_member_facts(
                &self,
                _: &Placement,
                _: &str,
            ) -> anyhow::Result<crate::runtime::MemberFacts> {
                anyhow::bail!("unused")
            }
            async fn workspace_volume(
                &self,
                _: &Placement,
                _: &crate::runtime::VolumeRef,
            ) -> anyhow::Result<crate::runtime::WorkspaceVolume> {
                anyhow::bail!("unused")
            }
            async fn wait_member_change(
                &self,
                _: &Placement,
                _: &crate::runtime::RuntimeObservation,
                _: std::time::Duration,
                _: std::time::Duration,
            ) {
            }
            async fn wait_claim_change(
                &self,
                _: &Placement,
                _: &crate::runtime::RuntimeObservation,
                _: std::time::Duration,
            ) {
            }
            async fn wait_runtime_identity(
                &self,
                _: &crate::runtime::ClaimRef,
                _: &crate::runtime::VerifiedChain,
                _: std::time::Duration,
            ) -> anyhow::Result<()> {
                Ok(())
            }
            async fn repin_daemon_image(
                &self,
                _: &Placement,
                _: &str,
                _: &str,
            ) -> anyhow::Result<()> {
                Ok(())
            }
            async fn mark_vm_state_existing(
                &self,
                _: &Placement,
                _: &crate::runtime::RuntimeFacts,
            ) -> anyhow::Result<()> {
                Ok(())
            }
            async fn set_vm_restore_generation(
                &self,
                _: &Placement,
                _: &str,
                _: Option<u64>,
            ) -> anyhow::Result<()> {
                Ok(())
            }
            async fn delete_refused_member(
                &self,
                _: &Placement,
                _: &crate::runtime::Incarnation,
            ) -> anyhow::Result<()> {
                Ok(())
            }
            async fn volume_created_at(
                &self,
                _: &Placement,
                _: &crate::runtime::RuntimeProbe,
            ) -> anyhow::Result<Option<k8s_openapi::jiff::Timestamp>> {
                Ok(None)
            }
        }

        let valid_facts = |uid: &str, ip: &str| {
            let mut labels = BTreeMap::new();
            labels.insert(crate::sandbox::LABEL_ENV_ID.into(), "env-1".into());
            labels.insert(
                crate::sandbox::DIRECT_WARM_POOL_LABEL.into(),
                "cw-pool-standard".into(),
            );
            crate::runtime::MemberFacts {
                name: Some("cw-dpool-pod-1".into()),
                namespace: Some("sandboxes".into()),
                uid: Some(uid.into()),
                terminating: false,
                service_account: Some(codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT.into()),
                controllers: Vec::new(),
                labels,
                annotations: BTreeMap::new(),
                has_spec: false,
                volumes: Vec::new(),
                containers: Vec::new(),
                init_containers: Vec::new(),
                image_ids: Vec::new(),
                ip: ip.into(),
                ips: vec![ip.into()],
                phase: Some("Running".into()),
                node_name: None,
                spec_json: serde_json::Value::Null,
            }
        };

        let placement = Placement::new("sandboxes");
        let uid = "10000000-0000-0000-0000-000000000001";
        let ip = "10.244.0.12";

        // 1. Fresh matching cached entry avoids live observe_member completely.
        let rt_hit = CachedTestObservations {
            cached: Some(valid_facts(uid, ip)),
            live: None,
            observe_calls: AtomicUsize::new(0),
        };
        let resolved =
            resolve_direct_member(&rt_hit, &placement, "env-1", "cw-dpool-pod-1", uid, ip)
                .await
                .expect("cached attested member must resolve");
        assert_eq!(resolved.ip, ip);
        assert_eq!(rt_hit.observe_calls.load(Ordering::SeqCst), 0);

        // 2. Stale/mismatched cached entry fails closed to live observe_member.
        let rt_stale = CachedTestObservations {
            cached: Some(valid_facts("99999999-0000-0000-0000-000000000009", ip)),
            live: Some(valid_facts(uid, ip)),
            observe_calls: AtomicUsize::new(0),
        };
        let resolved =
            resolve_direct_member(&rt_stale, &placement, "env-1", "cw-dpool-pod-1", uid, ip)
                .await
                .expect("mismatch must fall back to live observe_member");
        assert_eq!(resolved.uid.as_deref(), Some(uid));
        assert_eq!(rt_stale.observe_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn resolve_probed_sandbox_skips_probe_on_healthy_matching_channel_and_fails_closed() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let env_id = "env-proxy-probed-fast-path-test";
        let ns = crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;
        let pool_endpoint = crate::daemon_rpc::metal_daemon_pool_endpoint(ns, env_id);
        let pod_name = "vm-pod-1";
        let pod_ip = "10.244.0.42";
        let pod_uid = "uid-1111";
        crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_id);

        // Seed the global pool via a real local metal tunnel channel so the
        // fast-path sees a healthy pooled channel.
        let (client_io, _server_io) = tokio::io::duplex(4096);
        let driver = crate::runtime::fake::FakeRuntimeDriver::default();
        driver
            .daemon_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_back(crate::runtime::RuntimeStream::from_stream(client_io));
        let _ch = crate::daemon_rpc::connect_metal_daemon_channel(
            &driver,
            ns,
            env_id,
            crate::daemon_rpc::DaemonRequestBudget::Control,
        )
        .await
        .expect("connect pooled channel");
        crate::daemon_rpc::record_daemon_capabilities(
            env_id,
            &pool_endpoint,
            crate::daemon_rpc::DaemonRequestBudget::Control,
            codewire_daemon_proto::daemon::v1::GetCapabilitiesResponse {
                state: codewire_daemon_proto::daemon::v1::DaemonState::Ready as i32,
                protocol_version: codewire_daemon_proto::DAEMON_PROTOCOL_VERSION,
                minimum_protocol_version: codewire_daemon_proto::DAEMON_PROTOCOL_VERSION,
                capabilities: vec![codewire_daemon_proto::DAEMON_CAPABILITY_EXEC.to_owned()],
                ..Default::default()
            },
        );
        crate::daemon_rpc::record_daemon_pod_uid(
            env_id,
            &pool_endpoint,
            crate::daemon_rpc::DaemonRequestBudget::Control,
            pod_uid,
        );

        let make_probe = |uid: &str| RuntimeProbe {
            claim_exists: true,
            claim_ready: true,
            pod_exists: true,
            pod_phase: "Running".into(),
            pod_name: pod_name.into(),
            pod_uid: uid.into(),
            pod_ip: pod_ip.into(),
            ..Default::default()
        };

        // 1. Healthy pooled channel with matching pod_uid skips runtime.probe().
        let probe_calls = AtomicUsize::new(0);
        let resolved = resolve_probed_sandbox(
            true,
            env_id,
            &pool_endpoint,
            pod_name,
            pod_ip,
            pod_uid,
            pod_uid,
            || async {
                probe_calls.fetch_add(1, Ordering::SeqCst);
                Ok(make_probe(pod_uid))
            },
        )
        .await
        .expect("healthy matching channel must fast-path");
        assert_eq!(resolved, (pod_name.to_owned(), pod_ip.to_owned()));
        assert_eq!(probe_calls.load(Ordering::SeqCst), 0);

        // 2. Repair path (allow_fast_path = false) always calls runtime.probe().
        let probe_calls = AtomicUsize::new(0);
        let resolved = resolve_probed_sandbox(
            false,
            env_id,
            &pool_endpoint,
            pod_name,
            pod_ip,
            pod_uid,
            pod_uid,
            || async {
                probe_calls.fetch_add(1, Ordering::SeqCst);
                Ok(make_probe(pod_uid))
            },
        )
        .await
        .expect("repair path must probe");
        assert_eq!(resolved, (pod_name.to_owned(), pod_ip.to_owned()));
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

        // 3. Mismatched binding_pod_uid fails closed to runtime.probe().
        let probe_calls = AtomicUsize::new(0);
        let resolved = resolve_probed_sandbox(
            true,
            env_id,
            &pool_endpoint,
            pod_name,
            pod_ip,
            pod_uid,
            "uid-different-binding",
            || async {
                probe_calls.fetch_add(1, Ordering::SeqCst);
                Ok(make_probe(pod_uid))
            },
        )
        .await
        .expect("binding mismatch must fall back to probe");
        assert_eq!(resolved, (pod_name.to_owned(), pod_ip.to_owned()));
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

        // 4. Mismatched pod_uid against pooled channel fails closed to probe().
        let probe_calls = AtomicUsize::new(0);
        let err = resolve_probed_sandbox(
            true,
            env_id,
            &pool_endpoint,
            pod_name,
            pod_ip,
            "uid-2222",
            "uid-2222",
            || async {
                probe_calls.fetch_add(1, Ordering::SeqCst);
                anyhow::bail!("probe unavailable")
            },
        )
        .await
        .expect_err("pod_uid mismatch must fail closed to probe");
        assert_eq!(
            err,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "environment runtime is unavailable"
            )
        );
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

        // 5. Evicted channel fails closed to runtime.probe().
        crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_id);
        let probe_calls = AtomicUsize::new(0);
        let resolved = resolve_probed_sandbox(
            true,
            env_id,
            &pool_endpoint,
            pod_name,
            pod_ip,
            pod_uid,
            pod_uid,
            || async {
                probe_calls.fetch_add(1, Ordering::SeqCst);
                Ok(make_probe(pod_uid))
            },
        )
        .await
        .expect("evicted channel must fall back to probe");
        assert_eq!(resolved, (pod_name.to_owned(), pod_ip.to_owned()));
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

        crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_id);
    }

    #[tokio::test]
    async fn resolve_probed_sandbox_with_exec_skips_probe_for_standard_exec_channel_and_fails_closed_when_absent()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let env_id = "env-probe-exec-fast-path";
        let pod_name = "sandbox-env-probe-exec";
        let pod_ip = "100.64.9.9";
        let pod_uid = "uid-exec-only-1";
        let control_ep = crate::daemon_rpc::metal_daemon_pool_endpoint(
            crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
            env_id,
        );
        let exec_ep = crate::daemon_rpc::metal_exec_daemon_pool_endpoint(
            crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
            env_id,
        );
        crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_id);

        // Seed ONLY the metal-v2-exec Stream channel (no Control channel).
        let (client_stream, _server_stream) = tokio::io::duplex(4096);
        let driver = crate::runtime::fake::FakeRuntimeDriver::default();
        driver
            .daemon_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_back(crate::runtime::RuntimeStream::from_stream(client_stream));
        crate::daemon_rpc::connect_metal_exec_daemon_channel_for_claim(
            &driver,
            crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
            env_id,
            Some(pod_uid),
            crate::daemon_rpc::DaemonPoolPolicy::Pooled,
            crate::daemon_rpc::DaemonRequestBudget::Stream,
        )
        .await
        .expect("seed exec channel");
        crate::daemon_rpc::record_daemon_capabilities_for_claim(
            env_id,
            Some(pod_uid),
            &exec_ep,
            crate::daemon_rpc::DaemonRequestBudget::Stream,
            crate::daemon_rpc::metal_v2_default_exec_capabilities(),
        );
        crate::daemon_rpc::record_daemon_pod_uid(
            env_id,
            &exec_ep,
            crate::daemon_rpc::DaemonRequestBudget::Stream,
            pod_uid,
        );

        // Standard metal-v2 with exec_pool_endpoint skips runtime.probe().
        let probe_calls = AtomicUsize::new(0);
        let resolved = resolve_probed_sandbox_with_exec(
            true,
            env_id,
            &control_ep,
            Some(&exec_ep),
            pod_name,
            pod_ip,
            pod_uid,
            pod_uid,
            || async {
                probe_calls.fetch_add(1, Ordering::SeqCst);
                anyhow::bail!("probe must not be called when exec channel is healthy")
            },
        )
        .await
        .expect("exec-only fast path must skip runtime.probe");
        assert_eq!(resolved, (pod_name.to_owned(), pod_ip.to_owned()));
        assert_eq!(probe_calls.load(Ordering::SeqCst), 0);

        // Confidential targets pass exec_pool_endpoint = None and fail closed to probe().
        let conf_probe_calls = AtomicUsize::new(0);
        let err = resolve_probed_sandbox_with_exec(
            true,
            env_id,
            &control_ep,
            None,
            pod_name,
            pod_ip,
            pod_uid,
            pod_uid,
            || async {
                conf_probe_calls.fetch_add(1, Ordering::SeqCst);
                anyhow::bail!("probe called")
            },
        )
        .await
        .expect_err("absent exec_pool_endpoint must fall back to probe");
        assert_eq!(
            err,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "environment runtime is unavailable"
            )
        );
        assert_eq!(conf_probe_calls.load(Ordering::SeqCst), 1);

        crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_id);
    }
}
