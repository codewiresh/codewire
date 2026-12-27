//! Authenticated platform adapter for the private environment-daemon service.
//!
//! Product clients authenticate to the public Connect service. This adapter
//! resolves their authorized environment, derives the daemon credential of
//! its live workspace binding inside the control plane (the per-Pod
//! credential for an identity-free Pod, the environment token for a legacy
//! one), and never returns that credential to the caller.

use std::sync::Arc;
use std::time::Duration;

use codewire_daemon_bridge::client::DaemonClient;
#[cfg(test)]
use codewire_daemon_proto::DAEMON_PROTOCOL_VERSION;
use codewire_daemon_proto::daemon::v1;
use codewire_daemon_proto::{DAEMON_CAPABILITY_ATTACH, DAEMON_CAPABILITY_SESSIONS};
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org_deletion::{
    RuntimeMutationOutcome, run_environment_runtime_mutation_with_outcome,
};
use codewire_server_core::{AppError, AppResult};
use sqlx::{PgPool, Row};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Streaming;
use tonic::transport::{Channel, Endpoint};

use super::ApiState;
use super::proxy::{
    huma_error, resolve_running_sandbox_target, resolve_running_sandbox_target_for_repair,
};
#[cfg(test)]
use crate::daemon_rpc::{DAEMON_CONNECT_TIMEOUT, SESSION_PRECONDITION_FAILED, send_app_ports};
pub(crate) use crate::daemon_rpc::{
    DAEMON_CONTROL_TIMEOUT, DaemonRequestBudget, DaemonSuspend, SESSION_STORE_REFUSED, authorize,
    daemon_channel_for_endpoint, daemon_channel_for_endpoint_with_token, daemon_connect_failure,
    daemon_session_error, environment_daemon_suspend_for_worker,
    environment_daemon_wake_for_worker, push_environment_access_refresh,
    push_environment_app_ports, query_daemon, require_ready_daemon, streaming_daemon_client,
};
pub use crate::daemon_rpc::{
    EnvironmentDaemonDiagnostic, EnvironmentDaemonEndpointOverrides, EnvironmentDaemonStatus,
    TEST_DAEMON_ENDPOINTS_ENV,
};
use crate::runtime::{Incarnation, Placement, RuntimeDriver};
use crate::worker::activity_authority::{
    ActivityAuthority, await_external_mutation, is_authority_lost,
};
use crate::worker::workspace_binding::bind_replacement_runtime;

mod browser;
mod desktop;
mod host_daemon;
mod metrics;
#[cfg(test)]
mod repair_database_tests;
mod session_client;
mod session_mutation;
mod suspended;

pub(crate) use browser::{BrowserDaemonCall, environment_browser_daemon_core};
pub(crate) use desktop::environment_desktop_daemon_core;
pub(crate) use metrics::{MetricsWindowChoice, open_environment_metrics_stream};
pub(crate) use session_client::session_client_for_target;
#[cfg(test)]
pub(crate) use session_mutation::setup_admits_sessions;

const DAEMON_REPAIR_TIMEOUT: Duration = Duration::from_secs(120);

/// A confidential replacement attests and reopens its encrypted storage
/// before its daemon binds (B2c), so it gets the tier's whole ready budget.
fn daemon_repair_timeout(isolation_tier: &str) -> Duration {
    if isolation_tier == "confidential" {
        crate::sandbox::template::CONFIDENTIAL_WORKSPACE_READY_TIMEOUT
    } else {
        DAEMON_REPAIR_TIMEOUT
    }
}
const DAEMON_STATUS_RETRY_INTERVAL: Duration = Duration::from_millis(250);
const DAEMON_LOG_TAIL_LINES: i64 = 500;

#[derive(Debug, thiserror::Error)]
#[error("environment setup or recovery is in progress")]
struct DaemonRepairSetupBusy;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentDaemonRepair {
    pub status: EnvironmentDaemonStatus,
    pub replaced_pod_name: String,
}

/// Authenticated handle for a durable environment-daemon session attachment.
///
/// The private daemon protocol uses compact status frames. The public Connect
/// adapter resolves those frames to the authoritative session record before it
/// returns them to a product client, so this type deliberately retains the
/// private client and credential inside the control plane.
pub struct EnvironmentDaemonSessionAttachment {
    input: mpsc::Sender<v1::SessionAttachMessage>,
    output: Streaming<v1::SessionAttachMessage>,
    client: v1::daemon_service_client::DaemonServiceClient<Channel>,
    token: String,
}

/// The daemon capabilities a launch needs: each optional launch field an
/// older daemon would silently ignore requires the capability that honours it.
fn launch_capabilities(request: &v1::LaunchSessionRequest) -> Vec<&'static str> {
    let mut required = vec![DAEMON_CAPABILITY_SESSIONS];
    if !request.name.is_empty() || request.parent_session_id.is_some() {
        required.push(codewire_daemon_proto::DAEMON_CAPABILITY_SESSION_METADATA);
    }
    if request.end_after_detached_seconds != 0 {
        required.push(codewire_daemon_proto::DAEMON_CAPABILITY_SESSION_END_AFTER_DETACHED);
    }
    required
}

pub async fn launch_environment_daemon_session_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    request: v1::LaunchSessionRequest,
) -> AppResult<v1::SessionRecord> {
    let required = launch_capabilities(&request);
    let (mut client, token) = session_client_for_target(
        state,
        user,
        org_id,
        environment_id,
        &required,
        DaemonRequestBudget::Launch,
    )
    .await?;
    let request = authorize(request, &token)?;
    session_mutation::run(
        &state.pool,
        org_id,
        environment_id,
        session_mutation::Acknowledgement::Launch,
        async move {
            client
                .launch_session(request)
                .await
                .map(|reply| reply.into_inner().session)
        },
    )
    .await
}

pub async fn list_environment_daemon_sessions_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> AppResult<Vec<v1::SessionRecord>> {
    let (mut client, token) = session_client_for_target(
        state,
        user,
        org_id,
        environment_id,
        &[DAEMON_CAPABILITY_SESSIONS],
        DaemonRequestBudget::Control,
    )
    .await?;
    let result = client
        .list_sessions(authorize(v1::ListSessionsRequest {}, &token)?)
        .await
        .map_err(daemon_session_error)
        .map(|reply| reply.into_inner().sessions);
    crate::daemon_rpc::evict_daemon_channels_on_upstream_error(environment_id, result)
}

pub async fn get_environment_daemon_session_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    session_id: &str,
) -> AppResult<v1::SessionRecord> {
    let (mut client, token) = session_client_for_target(
        state,
        user,
        org_id,
        environment_id,
        &[DAEMON_CAPABILITY_SESSIONS],
        DaemonRequestBudget::Control,
    )
    .await?;
    let result = get_daemon_session(&mut client, &token, session_id).await;
    crate::daemon_rpc::evict_daemon_channels_on_upstream_error(environment_id, result)
}

pub async fn stop_environment_daemon_session_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    session_id: &str,
) -> AppResult<v1::SessionRecord> {
    let (mut client, token) = session_client_for_target(
        state,
        user,
        org_id,
        environment_id,
        &[DAEMON_CAPABILITY_SESSIONS],
        DaemonRequestBudget::Control,
    )
    .await?;
    let request = authorize(
        v1::StopSessionRequest {
            session_id: session_id.to_string(),
        },
        &token,
    )?;
    session_mutation::run(
        &state.pool,
        org_id,
        environment_id,
        session_mutation::Acknowledgement::Stop(session_id.to_string()),
        async move {
            client
                .stop_session(request)
                .await
                .map(|reply| reply.into_inner().session)
        },
    )
    .await
}

pub async fn restart_environment_daemon_session_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    session_id: &str,
    expected_launch_generation: Option<u64>,
) -> AppResult<v1::SessionRecord> {
    let (mut client, token) = session_client_for_target(
        state,
        user,
        org_id,
        environment_id,
        &[DAEMON_CAPABILITY_SESSIONS],
        DaemonRequestBudget::Launch,
    )
    .await?;
    let request = authorize(
        v1::RestartSessionRequest {
            session_id: session_id.to_string(),
            expected_launch_generation,
        },
        &token,
    )?;
    session_mutation::run(
        &state.pool,
        org_id,
        environment_id,
        session_mutation::Acknowledgement::Restart(session_id.to_string()),
        async move {
            client
                .restart_session(request)
                .await
                .map(|reply| reply.into_inner().session)
        },
    )
    .await
}

/// Raw acknowledged input uses the same authorized running-environment target.
/// A deadline has an ambiguous write outcome and is never automatically retried.
pub async fn send_environment_daemon_session_input_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    request: v1::SendSessionInputRequest,
) -> AppResult<()> {
    let (mut client, token) = session_client_for_target(
        state,
        user,
        org_id,
        environment_id,
        &[codewire_daemon_proto::DAEMON_CAPABILITY_SESSION_INPUT],
        DaemonRequestBudget::Control,
    )
    .await?;
    let mut request = authorize(request, &token)?;
    request.set_timeout(codewire_daemon_proto::SESSION_INPUT_TIMEOUT);
    client.send_session_input(request).await.map_err(|error| match error.code() {
        tonic::Code::DeadlineExceeded | tonic::Code::Cancelled | tonic::Code::Unavailable => AppError::Precondition(
            "session input outcome is ambiguous; input may have been written; do not retry automatically".into()),
        _ => daemon_session_error(error),
    })?;
    Ok(())
}

pub async fn read_environment_daemon_session_output_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    request: v1::ReadSessionOutputRequest,
) -> AppResult<v1::ReadSessionOutputResponse> {
    let (mut client, token) = session_client_for_target(
        state,
        user,
        org_id,
        environment_id,
        &[DAEMON_CAPABILITY_SESSIONS],
        DaemonRequestBudget::Control,
    )
    .await?;
    client
        .read_session_output(authorize(request, &token)?)
        .await
        .map_err(daemon_session_error)
        .map(tonic::Response::into_inner)
}

#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
pub async fn attach_environment_daemon_session_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    start: v1::AttachSessionRequest,
) -> AppResult<EnvironmentDaemonSessionAttachment> {
    let (mut client, token) = session_client_for_target(
        state,
        user,
        org_id,
        environment_id,
        &[DAEMON_CAPABILITY_SESSIONS, DAEMON_CAPABILITY_ATTACH],
        DaemonRequestBudget::Control,
    )
    .await?;
    let (input, rx) = mpsc::channel(32);
    input
        .send(v1::SessionAttachMessage {
            payload: Some(v1::session_attach_message::Payload::Attach(start)),
        })
        .await
        .map_err(|_| AppError::InternalMsg("failed to attach environment session".into()))?;
    let output = client
        .attach_session(authorize(ReceiverStream::new(rx), &token)?)
        .await
        .map_err(daemon_session_error)?
        .into_inner();
    Ok(EnvironmentDaemonSessionAttachment {
        input,
        output,
        client,
        token,
    })
}

impl EnvironmentDaemonSessionAttachment {
    /// Both transport halves remain inside orchestration. Dropping them
    /// releases the attachment, never dispatching StopSession.
    pub(crate) fn into_stream_parts(
        self,
    ) -> (
        mpsc::Sender<v1::SessionAttachMessage>,
        Streaming<v1::SessionAttachMessage>,
    ) {
        (self.input, self.output)
    }

    pub async fn send_input(&self, message: v1::SessionAttachMessage) -> AppResult<()> {
        self.input
            .send(message)
            .await
            .map_err(|_| AppError::Upstream("environment session input closed".into()))
    }

    pub async fn next_output(&mut self) -> AppResult<Option<v1::SessionAttachMessage>> {
        let Some(message) = self.output.message().await.map_err(daemon_session_error)? else {
            return Ok(None);
        };
        Ok(Some(message))
    }

    pub async fn session(&mut self, session_id: &str) -> AppResult<v1::SessionRecord> {
        get_daemon_session(&mut self.client, &self.token, session_id).await
    }
}

/// Resolve an authorized environment to the shared host-side daemon client.
pub(crate) use session_client::{
    connect_environment_daemon_bridge_client, connect_environment_exec_daemon_bridge_client,
    connect_running_environment_daemon_bridge_client, daemon_pool_endpoint_for_sandbox,
    resolve_environment_daemon_target,
};
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
pub(crate) async fn environment_daemon_bridge_client_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> AppResult<DaemonClient> {
    let target = resolve_environment_daemon_target(state, user, org_id, environment_id).await?;
    connect_environment_daemon_bridge_client(state, &target).await
}

pub async fn get_environment_daemon_status_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> AppResult<EnvironmentDaemonStatus> {
    // Wherever it runs: an environment on a host answers through its host's
    // tunnel, so a create or start on a host can see it ready (#6397).
    let target = super::proxy::resolve_running_target(state, user, org_id, environment_id)
        .await
        .map_err(|(status, message)| huma_error(status, message))?;
    let pod_name = match &target {
        super::proxy::RunningTarget::Sandbox(target) => target.pod_name.clone(),
        super::proxy::RunningTarget::Host(_) => String::new(),
    };
    if let Some(status) = suspended::status(&state.pool, environment_id, &pod_name).await? {
        return Ok(status);
    }
    let mut allow_stale_retry =
        session_client::daemon_channel_is_cached(state, &target, DaemonRequestBudget::Control);
    loop {
        let (channel, token) =
            session_client::daemon_channel(state, &target, DaemonRequestBudget::Control).await?;
        match query_daemon(channel, token, &pod_name).await {
            Ok(status) => return Ok(status),
            Err(AppError::Upstream(_)) if allow_stale_retry => {
                crate::daemon_rpc::invalidate_daemon_channels_for_environment(environment_id);
                allow_stale_retry = false;
            }
            Err(error) => {
                return crate::daemon_rpc::evict_daemon_channels_on_upstream_error(
                    environment_id,
                    Err(error),
                );
            }
        }
    }
}

pub async fn get_environment_daemon_logs_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> AppResult<Vec<u8>> {
    let target = resolve_target(state, user, org_id, environment_id).await?;
    let runtime = state
        .runtime
        .as_deref()
        .ok_or_else(|| AppError::ServiceUnavailable("sandbox client not configured".into()))?;
    let placement = Placement::new(&target.namespace);
    let pod_name = resolve_pod_name(
        runtime,
        &placement,
        &target.environment_id,
        &target.pod_name,
    )
    .await?;
    runtime
        .workspace_logs(&placement, &pod_name, DAEMON_LOG_TAIL_LINES)
        .await
        .map_err(|error| {
            tracing::warn!(
                environment_id,
                %pod_name,
                %error,
                "read environment daemon logs failed"
            );
            AppError::Upstream("environment daemon logs are unavailable".into())
        })
}

pub async fn repair_environment_daemon_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> AppResult<EnvironmentDaemonRepair> {
    let target = resolve_running_sandbox_target_for_repair(state, user, org_id, environment_id)
        .await
        .map_err(|(status, message)| huma_error(status, message))?;
    // A repair replaces the Pod, so it is a bring-up like a start.
    let env = super::environments::fetch_env_summary(&state.pool, org_id, environment_id).await?;
    crate::egress::confidential_hold::check_tier(&state.sandbox_cfg, &env.isolation_tier)?;
    super::environments::require_systemd_bring_up(state, user, org_id, &env).await?;
    let runtime = state
        .runtime
        .clone()
        .ok_or_else(|| AppError::ServiceUnavailable("sandbox client not configured".into()))?;
    // No database connection is pinned across the long replacement wait.
    // Concurrent callers may observe the same incarnation, but deletion is
    // UID-fenced, replacement wait is keyed by that old UID, and the final
    // database update is generation-authorized. Those operations converge on
    // the same replacement without risking pool exhaustion or deleting a
    // newer Pod.
    let mut setup_check = state.pool.begin().await.map_err(AppError::from)?;
    let current: Option<(String, String, i64, String)> = sqlx::query_as(
        "SELECT state, desired_state, environment_operation_generation, isolation_tier \
           FROM environments WHERE id = $1 FOR UPDATE",
    )
    .bind(&target.environment_id)
    .fetch_optional(&mut *setup_check)
    .await
    .map_err(AppError::from)?;
    let (generation, timeout) = match current.as_ref() {
        Some((state, desired, generation, isolation_tier))
            if state == "running" && desired == "started" && *generation > 0 =>
        {
            (*generation, daemon_repair_timeout(isolation_tier))
        }
        _ => {
            return Err(AppError::Conflict(
                "environment state changed during daemon repair".into(),
            ));
        }
    };
    let setup = sqlx::query(
        "SELECT COALESCE(setup_complete, false) AS setup_complete, setup_owner_status \
           FROM sandbox_environment_backend \
          WHERE environment_id = $1 FOR UPDATE",
    )
    .bind(&target.environment_id)
    .fetch_optional(&mut *setup_check)
    .await
    .map_err(AppError::from)?
    .ok_or_else(|| AppError::ServiceUnavailable("sandbox backend not found".into()))?;
    let setup_complete: bool = setup.get("setup_complete");
    let setup_owner_status: Option<String> = setup.get("setup_owner_status");
    if !daemon_repair_setup_is_idle(setup_complete, setup_owner_status.as_deref()) {
        return Err(AppError::Conflict(
            "environment setup or recovery is in progress".into(),
        ));
    }
    setup_check.commit().await.map_err(AppError::from)?;
    let authority = ActivityAuthority::capture_required(
        &state.pool,
        &target.environment_id,
        "started",
        generation,
    )
    .await
    .map_err(|_| AppError::Conflict("environment state changed during daemon repair".into()))?;
    let current = runtime
        .current_member(&Placement::new(&target.namespace), &target.environment_id)
        .await
        .map_err(|_| AppError::ServiceUnavailable("workspace Pod is unavailable".into()))?
        .ok_or_else(|| AppError::ServiceUnavailable("workspace Pod is unavailable".into()))?;
    run_daemon_repair(
        &state.pool,
        org_id,
        &state.lease_owner,
        DaemonRepair {
            pool: state.pool.clone(),
            runtime,
            session_secret: state.session_secret.clone(),
            daemon_endpoints: state.environment_daemon_endpoints.clone(),
            namespace: target.namespace,
            environment_id: target.environment_id,
            authority,
            current,
            support_image: state.sandbox_cfg.support_image().to_owned(),
            timeout,
        },
    )
    .await
}

/// Everything a daemon repair uses after admission, owned so the repair can
/// outlive the request that started it.
struct DaemonRepair {
    pool: PgPool,
    runtime: Arc<dyn RuntimeDriver>,
    session_secret: String,
    daemon_endpoints: EnvironmentDaemonEndpointOverrides,
    namespace: String,
    environment_id: String,
    authority: ActivityAuthority,
    current: Incarnation,
    /// The support image the replacement's daemon is re-pinned to.
    support_image: String,
    /// How long the replacement may take to come up and bind.
    timeout: Duration,
}

/// Replace the workspace Pod behind the environment runtime fence.
///
/// Admission and the replacement run in the shared runtime-mutation owner
/// task, so a caller that leaves mid-repair cannot strand the lease: each path
/// still releases it or records its own recovery code. The replacement keeps
/// its own Pod and readiness deadlines; the owner adds none, except that a
/// process that fences stops waiting at once (#4523): the abandoned-leases
/// sweep may then count it as gone.
async fn run_daemon_repair(
    pool: &PgPool,
    org_id: &str,
    lease_owner: &crate::lease_owner::LeaseOwner,
    repair: DaemonRepair,
) -> AppResult<EnvironmentDaemonRepair> {
    let fenced = lease_owner.admit()?;
    let environment_id = repair.environment_id.clone();
    run_environment_runtime_mutation_with_outcome(pool, org_id, &environment_id, async move {
        tokio::select! {
            biased;
            () = fenced => RuntimeMutationOutcome::resolution_required(
                "environment_daemon_repair_ambiguous",
                Err(AppError::ServiceUnavailable(
                    "this Codewire server's lease-owner heartbeat failed during the repair; \
                     try again"
                        .into(),
                )),
            ),
            outcome = repair.replace_workspace_pod() => outcome,
        }
    })
    .await?
}

impl DaemonRepair {
    async fn replace_workspace_pod(
        self,
    ) -> RuntimeMutationOutcome<AppResult<EnvironmentDaemonRepair>> {
        let environment_id = self.environment_id.as_str();
        let placement = Placement::new(&self.namespace);
        if let Err(error) = delete_workspace_pod_while_setup_idle(
            &self.authority,
            self.runtime.as_ref(),
            &placement,
            environment_id,
            &self.current,
            &self.support_image,
        )
        .await
        {
            if error.downcast_ref::<DaemonRepairSetupBusy>().is_some() {
                return RuntimeMutationOutcome::release(Err(AppError::Conflict(
                    "environment setup or recovery is in progress".into(),
                )));
            }
            if is_authority_lost(&error) {
                return RuntimeMutationOutcome::release(Err(AppError::Conflict(
                    "environment state changed during daemon repair".into(),
                )));
            }
            tracing::warn!(environment_id, %error, "environment daemon repair failed");
            return RuntimeMutationOutcome::resolution_required(
                "environment_daemon_repair_ambiguous",
                Err(AppError::Upstream(
                    "environment daemon repair did not converge".into(),
                )),
            );
        }
        let replacement = match self
            .authority
            .run_while_authoritative_for_states(
                &["running"],
                self.runtime
                    .wait_replacement(&placement, &self.current, self.timeout),
            )
            .await
        {
            Ok(replacement) => replacement,
            Err(error) => {
                tracing::warn!(
                    environment_id,
                    %error,
                    "environment daemon repair failed"
                );
                return RuntimeMutationOutcome::resolution_required(
                    "environment_daemon_repair_ambiguous",
                    Err(AppError::Upstream(
                        "environment daemon repair did not converge".into(),
                    )),
                );
            }
        };
        // Design §10: the replacement binds before its daemon-status wait; an
        // identity-free daemon listens only once bound, so the wait would
        // otherwise never succeed.
        if let Err(error) = bind_replacement_runtime(
            self.runtime.as_ref(),
            &self.authority,
            &["running"],
            &replacement,
            self.timeout,
        )
        .await
        {
            tracing::warn!(environment_id, %error, "environment daemon repair binding failed");
            return RuntimeMutationOutcome::resolution_required(
                "environment_daemon_repair_binding_ambiguous",
                Err(if is_authority_lost(&error) {
                    AppError::Conflict("environment state changed during daemon repair".into())
                } else {
                    AppError::Upstream("environment daemon repair did not converge".into())
                }),
            );
        }
        let deadline = tokio::time::Instant::now() + self.timeout;
        let status = loop {
            if let Err(error) = self.authority.ensure_for_states(&["running"]).await {
                return RuntimeMutationOutcome::resolution_required(
                    "environment_daemon_repair_readiness_ambiguous",
                    Err(if is_authority_lost(&error) {
                        AppError::Conflict("environment state changed during daemon repair".into())
                    } else {
                        AppError::Upstream("environment daemon repair did not converge".into())
                    }),
                );
            }
            match self.daemon_status(&replacement.name).await {
                Ok(status)
                    if matches!(
                        status.state,
                        v1::DaemonState::Ready
                            | v1::DaemonState::Unsupported
                            | v1::DaemonState::UpgradeRequired
                            | v1::DaemonState::Unhealthy
                    ) =>
                {
                    break status;
                }
                Ok(_) | Err(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(DAEMON_STATUS_RETRY_INTERVAL).await;
                }
                Ok(status) => {
                    break status;
                }
                Err(error) => {
                    return RuntimeMutationOutcome::resolution_required(
                        "environment_daemon_repair_readiness_ambiguous",
                        Err(error),
                    );
                }
            }
        };
        let probe = match self
            .authority
            .run_while_authoritative_for_states(
                &["running"],
                self.runtime
                    .probe(&Placement::new(&self.namespace), environment_id),
            )
            .await
        {
            Ok(probe)
                if probe.pod_exists
                    && probe.pod_name == replacement.name
                    && probe.pod_uid == replacement.uid
                    && !probe.pod_ip.is_empty() =>
            {
                probe
            }
            Ok(_) => {
                return RuntimeMutationOutcome::resolution_required(
                    "environment_daemon_repair_backend_ambiguous",
                    Err(AppError::Upstream(
                        "environment daemon repair did not converge".into(),
                    )),
                );
            }
            Err(error) => {
                tracing::warn!(environment_id, %error, "environment daemon repair backend did not converge");
                return RuntimeMutationOutcome::resolution_required(
                    "environment_daemon_repair_backend_ambiguous",
                    Err(if is_authority_lost(&error) {
                        AppError::Conflict("environment state changed during daemon repair".into())
                    } else {
                        AppError::Upstream("environment daemon repair did not converge".into())
                    }),
                );
            }
        };
        let backend_update = self
            .authority
            .execute_for_states(
                &["running"],
                sqlx::query(
                    "UPDATE sandbox_environment_backend SET pod_name = $1, pod_ip = $2 \
                     WHERE environment_id = $3",
                )
                .bind(&probe.pod_name)
                .bind(&probe.pod_ip)
                .bind(environment_id),
            )
            .await;
        if !matches!(backend_update, Ok(ref result) if result.rows_affected() == 1) {
            return RuntimeMutationOutcome::resolution_required(
                "environment_daemon_repair_backend_ambiguous",
                Err(AppError::Upstream(
                    "environment daemon repair did not converge".into(),
                )),
            );
        }
        RuntimeMutationOutcome::release(Ok(EnvironmentDaemonRepair {
            status,
            replaced_pod_name: replacement.name,
        }))
    }

    async fn daemon_status(&self, known_pod_name: &str) -> AppResult<EnvironmentDaemonStatus> {
        let (channel, token) = daemon_channel_for_endpoint(
            &self.pool,
            Some(self.runtime.as_ref()),
            &self.session_secret,
            &self.environment_id,
            self.daemon_endpoints
                .endpoint(&self.namespace, &self.environment_id),
            DaemonRequestBudget::Control,
        )
        .await?;
        query_daemon(channel, token, known_pod_name).await
    }
}

fn daemon_repair_setup_is_idle(setup_complete: bool, setup_owner_status: Option<&str>) -> bool {
    setup_complete && setup_owner_status.is_none()
}

/// `cw daemon repair` upgrades the daemon: the replacement is built from
/// the Sandbox re-pinned to `support_image`, not from the one it was created
/// with.
async fn delete_workspace_pod_while_setup_idle(
    authority: &ActivityAuthority,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    environment_id: &str,
    member: &Incarnation,
    support_image: &str,
) -> anyhow::Result<()> {
    let mut guard = authority.begin_external_mutation(&["running"]).await?;
    // Setup lease transitions use this same lock order: environment first,
    // backend second. The fresh check and UID-fenced deletion therefore share
    // one serialization boundary with every setup claim and exec attachment.
    let setup = sqlx::query(
        "SELECT COALESCE(setup_complete, false) AS setup_complete, setup_owner_status \
           FROM sandbox_environment_backend \
          WHERE environment_id = $1 \
          FOR UPDATE",
    )
    .bind(environment_id)
    .fetch_optional(&mut **guard.transaction())
    .await?
    .ok_or_else(|| anyhow::anyhow!("sandbox backend not found"))?;
    let setup_complete: bool = setup.get("setup_complete");
    let setup_owner_status: Option<String> = setup.get("setup_owner_status");
    await_external_mutation(delete_workspace_pod_after_setup_recheck(
        setup_complete,
        setup_owner_status,
        runtime.replace_member(placement, environment_id, member, support_image),
    ))
    .await?;
    guard.commit().await
}

async fn delete_workspace_pod_after_setup_recheck<F, T>(
    setup_complete: bool,
    setup_owner_status: Option<String>,
    delete: F,
) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    if !daemon_repair_setup_is_idle(setup_complete, setup_owner_status.as_deref()) {
        return Err(DaemonRepairSetupBusy.into());
    }
    delete.await
}

async fn resolve_target(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> AppResult<super::proxy::SandboxTarget> {
    if state.runtime.is_none() {
        return Err(AppError::ServiceUnavailable(
            "sandbox client not configured".into(),
        ));
    }
    resolve_running_sandbox_target(state, user, org_id, environment_id)
        .await
        .map_err(|(status, message)| huma_error(status, message))
}

async fn get_daemon_session(
    client: &mut v1::daemon_service_client::DaemonServiceClient<Channel>,
    token: &str,
    session_id: &str,
) -> AppResult<v1::SessionRecord> {
    client
        .get_session(authorize(
            v1::GetSessionRequest {
                session_id: session_id.to_string(),
            },
            token,
        )?)
        .await
        .map_err(daemon_session_error)?
        .into_inner()
        .session
        .ok_or_else(|| AppError::InternalMsg("environment daemon returned no session".into()))
}

async fn daemon_channel_for_target(
    state: &ApiState,
    target: &super::proxy::SandboxTarget,
) -> AppResult<(Channel, String)> {
    let is_metal_v2 = target.namespace == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
        && state
            .environment_daemon_endpoints
            .override_for(&target.environment_id)
            .is_none();
    let endpoint = state.environment_daemon_endpoints.endpoint_for_pod(
        &target.namespace,
        &target.environment_id,
        Some(&target.pod_ip),
    );
    if let Some((pod_uid, scope)) = &target.daemon_binding {
        let token = crate::worker::environment_auth::daemon_credential_for(
            &state.session_secret,
            &target.environment_id,
            pod_uid,
            *scope,
        )
        .map_err(|error| {
            tracing::error!(
                environment_id = %target.environment_id,
                %error,
                "issue environment daemon credential from resolved binding failed"
            );
            AppError::InternalMsg("failed to authorize environment daemon".into())
        })?;
        if is_metal_v2 && let Some(runtime) = state.runtime.as_deref() {
            let channel = crate::daemon_rpc::connect_metal_daemon_channel(
                runtime,
                &target.namespace,
                &target.environment_id,
                DaemonRequestBudget::Control,
            )
            .await?;
            return Ok((channel, token));
        }
        return daemon_channel_for_endpoint_with_token(
            &target.environment_id,
            endpoint,
            token,
            DaemonRequestBudget::Control,
        )
        .await;
    }
    if is_metal_v2 && let Some(runtime) = state.runtime.as_deref() {
        return crate::daemon_rpc::daemon_channel_for_runtime_with_budget(
            &state.pool,
            Some(runtime),
            &state.session_secret,
            Some(&state.environment_daemon_endpoints),
            &target.namespace,
            &target.environment_id,
            DaemonRequestBudget::Control,
        )
        .await;
    }
    daemon_channel_for_endpoint(
        &state.pool,
        state.runtime.as_deref(),
        &state.session_secret,
        &target.environment_id,
        endpoint,
        DaemonRequestBudget::Control,
    )
    .await
}

async fn resolve_pod_name(
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    environment_id: &str,
    known_pod_name: &str,
) -> AppResult<String> {
    if !known_pod_name.trim().is_empty() {
        return Ok(known_pod_name.to_string());
    }
    runtime
        .member_name(placement, environment_id)
        .await
        .map_err(|error| {
            tracing::warn!(environment_id, %error, "resolve environment daemon Pod failed");
            AppError::Upstream("environment daemon Pod is unavailable".into())
        })
}

#[cfg(test)]
mod tests {
    use codewire_daemon::service::DaemonRuntimeState;
    use codewire_daemon::{Config, DaemonAuthToken, server};
    use codewire_daemon_proto::DAEMON_CAPABILITY_HEALTH;
    use tempfile::TempDir;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;
    use tokio::time::{Duration as TokioDuration, timeout};
    use tokio_stream::wrappers::TcpListenerStream;

    use super::*;

    /// #3684: the log must tell a refused connection from a DNS failure.
    #[tokio::test]
    async fn a_failed_connection_reports_its_cause() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let error = Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect()
            .await
            .expect_err("nothing listens");
        assert_eq!(error.to_string(), "transport error");
        let failure = daemon_connect_failure(error);
        assert!(failure.contains("refused"), "{failure}");
    }

    #[test]
    fn launch_deadline_accounts_for_projection_without_relaxing_control_or_connect() {
        assert_eq!(DAEMON_CONNECT_TIMEOUT, Duration::from_secs(5));
        assert_eq!(
            DaemonRequestBudget::Control.timeout(),
            Some(Duration::from_secs(5))
        );
        let projection =
            Duration::from_millis(codewire_workload_secrets::MAX_PROJECTION_LIFETIME_MS);
        assert_eq!(projection, Duration::from_secs(30));
        let launch = DaemonRequestBudget::Launch.timeout().unwrap();
        assert!(launch >= projection + Duration::from_secs(10));
        assert!(launch < Duration::from_secs(60));
        // A forwarded preview connection lasts as long as the browser's.
        assert_eq!(DaemonRequestBudget::Stream.timeout(), None);
    }

    #[test]
    fn session_errors_name_a_refused_store_without_its_private_reason() {
        let private = "/home/codewire/.codewire is a directory with mode 0775";
        let error = daemon_session_error(tonic::Status::data_loss(private));
        assert!(matches!(
            &error,
            AppError::Precondition(message) if message.as_ref() == SESSION_STORE_REFUSED
        ));
        assert!(!format!("{error:?}").contains(private));
        // An upgrade-required refusal, a runtime precondition refusal, and an
        // unknown failure keep their meaning without leaking private text.
        let unimplemented = daemon_session_error(tonic::Status::unimplemented(private));
        assert!(matches!(
            &unimplemented,
            AppError::Precondition(message) if message.as_ref()
                == "environment daemon upgrade is required; run `cw daemon repair`"
        ));
        assert!(!format!("{unimplemented:?}").contains(private));
        let precondition = daemon_session_error(tonic::Status::failed_precondition(private));
        assert!(matches!(
            &precondition,
            AppError::Precondition(message) if message.as_ref() == SESSION_PRECONDITION_FAILED
        ));
        assert!(!format!("{precondition:?}").contains(private));
        assert!(matches!(
            daemon_session_error(tonic::Status::internal(private)),
            AppError::InternalMsg(message) if message.as_ref() == "environment session request failed"
        ));
    }

    /// A launch that ends after a grace with no client is refused by a daemon
    /// that would ignore the setting, before anything launches.
    #[test]
    fn a_launch_requires_the_capability_of_each_setting_it_uses() {
        let plain = v1::LaunchSessionRequest::default();
        assert_eq!(launch_capabilities(&plain), [DAEMON_CAPABILITY_SESSIONS]);
        let named = v1::LaunchSessionRequest {
            name: "shell".into(),
            ..Default::default()
        };
        assert_eq!(
            launch_capabilities(&named),
            [
                DAEMON_CAPABILITY_SESSIONS,
                codewire_daemon_proto::DAEMON_CAPABILITY_SESSION_METADATA
            ]
        );
        let ending = v1::LaunchSessionRequest {
            end_after_detached_seconds: 600,
            ..Default::default()
        };
        assert_eq!(
            launch_capabilities(&ending),
            [
                DAEMON_CAPABILITY_SESSIONS,
                codewire_daemon_proto::DAEMON_CAPABILITY_SESSION_END_AFTER_DETACHED
            ]
        );
    }

    #[tokio::test]
    async fn daemon_logs_use_the_known_pod_and_ask_the_runtime_only_without_one() {
        let runtime = crate::runtime::fake::FakeRuntimeDriver::default();
        let placement = Placement::new("dev-sandboxes");

        assert_eq!(
            resolve_pod_name(&runtime, &placement, "env-1", "known-pod")
                .await
                .unwrap(),
            "known-pod"
        );

        // The fake has no answer scripted, so asking it fails.
        let error = resolve_pod_name(&runtime, &placement, "env-1", " ")
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            AppError::Upstream(message) if message == "environment daemon Pod is unavailable"
        ));
    }

    #[test]
    fn daemon_repair_requires_completed_idle_setup() {
        assert!(daemon_repair_setup_is_idle(true, None));
        assert!(!daemon_repair_setup_is_idle(false, None));
        for status in ["claimed", "running", "reaping"] {
            assert!(!daemon_repair_setup_is_idle(true, Some(status)));
        }
    }

    #[tokio::test]
    async fn daemon_repair_busy_recheck_skips_pod_deletion() {
        let delete_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = Arc::clone(&delete_called);
        let result =
            delete_workspace_pod_after_setup_recheck(true, Some("running".into()), async move {
                observed.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
            .await;

        assert!(
            result
                .as_ref()
                .err()
                .and_then(|error| error.downcast_ref::<DaemonRepairSetupBusy>())
                .is_some()
        );
        assert!(!delete_called.load(std::sync::atomic::Ordering::SeqCst));
    }

    const TEST_DAEMON_TOKEN: &str = "daemon-proxy-test-token";

    #[test]
    fn external_wire_endpoint_overrides_are_testing_only_and_loopback_bound() {
        assert!(
            EnvironmentDaemonEndpointOverrides::from_testing_config(
                false,
                Some(r#"{"env":"http://127.0.0.1:7777"}"#),
            )
            .is_err()
        );
        for invalid in [
            "{}",
            r#"{"env":"https://127.0.0.1:7777"}"#,
            r#"{"env":"http://example.test:7777"}"#,
            r#"{"env":"http://127.0.0.1:0"}"#,
            r#"{"env":"http://127.0.0.1:7777/path"}"#,
            r#"{"env":"http://127.0.0.1:7777?query"}"#,
            r#"{"env":"http://127.0.0.1:7777#fragment"}"#,
            r#"{"env":"http://user@127.0.0.1:7777"}"#,
            r#"{"env":"http://user:password@127.0.0.1:7777"}"#,
            r#"{"env":"http://127.0.0.1:7777 "}"#,
            r#"{"../env":"http://127.0.0.1:7777"}"#,
        ] {
            assert!(
                EnvironmentDaemonEndpointOverrides::from_testing_config(true, Some(invalid))
                    .is_err(),
                "accepted invalid endpoint configuration: {invalid}"
            );
        }

        let overrides = EnvironmentDaemonEndpointOverrides::from_testing_config(
            true,
            Some(r#"{"env_wire":"http://127.0.0.1:7777"}"#),
        )
        .expect("valid external wire endpoint");
        assert_eq!(
            overrides.endpoint("wire", "env_wire"),
            "http://127.0.0.1:7777"
        );
        assert_eq!(
            overrides.endpoint("wire", "env_other"),
            "http://cw-daemon-env-other.wire.svc.cluster.local:7777"
        );
        // Explicit testing overrides always win over direct pod IP dialing.
        assert_eq!(
            overrides.endpoint_for_pod("wire", "env_wire", Some("10.244.0.12")),
            "http://127.0.0.1:7777"
        );
        // Verified IPv4/IPv6 pod IPs dial the Pod directly without ClusterIP wait.
        assert_eq!(
            overrides.endpoint_for_pod("wire", "env_other", Some("10.244.0.12")),
            "http://10.244.0.12:7777"
        );
        assert_eq!(
            overrides.endpoint_for_pod("wire", "env_other", Some("fd00::12")),
            "http://[fd00::12]:7777"
        );
        // Empty or invalid pod IPs fall back to the cluster Service endpoint.
        assert_eq!(
            overrides.endpoint_for_pod("wire", "env_other", Some("")),
            "http://cw-daemon-env-other.wire.svc.cluster.local:7777"
        );
        assert_eq!(
            overrides.endpoint_for_pod("wire", "env_other", None),
            "http://cw-daemon-env-other.wire.svc.cluster.local:7777"
        );
    }

    struct DaemonHarness {
        channel: Channel,
        shutdown: Option<oneshot::Sender<()>>,
        task: JoinHandle<()>,
        _temp: TempDir,
    }

    impl DaemonHarness {
        async fn spawn(runtime_state: DaemonRuntimeState) -> Self {
            let temp = tempfile::tempdir().expect("daemon proxy tempdir");
            let workspace_root = temp.path().join("workspace");
            let home_root = temp.path().join("home");
            std::fs::create_dir_all(&workspace_root).expect("workspace root");
            std::fs::create_dir_all(&home_root).expect("home root");
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("daemon proxy listener");
            let address = listener.local_addr().expect("daemon proxy address");
            let config = Config {
                interception: None,
                listen_addr: address.to_string(),
                workspace_root,
                home_root,
                mount_roots: Vec::new(),
                file_roots: Vec::new(),
                auth_token: DaemonAuthToken::new(TEST_DAEMON_TOKEN).unwrap(),
                process_execution: codewire_daemon::execution::ProcessExecution::Native,
                credential_bridge: None,
                managed_credential_clients: Default::default(),
                host: None,
                launch_projection: None,
                session_working_dir: None,
                sandbox_server_url: None,
                cache_env: Vec::new(),
            };
            let (shutdown_tx, shutdown_rx) = oneshot::channel();
            let task = tokio::spawn(async move {
                server::serve_grpc_with_incoming_and_runtime_state(
                    config,
                    runtime_state,
                    TcpListenerStream::new(listener),
                    async {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
                .expect("serve daemon proxy harness");
            });
            let channel = Endpoint::from_shared(format!("http://{address}"))
                .expect("daemon proxy endpoint")
                .connect()
                .await
                .expect("connect daemon proxy harness");
            Self {
                channel,
                shutdown: Some(shutdown_tx),
                task,
                _temp: temp,
            }
        }

        async fn shutdown(mut self) {
            if let Some(shutdown) = self.shutdown.take() {
                let _ = shutdown.send(());
            }
            self.task.await.expect("join daemon proxy harness");
        }
    }

    /// A daemon serving `SetAppPorts` into `app_ports` when given one.
    async fn app_ports_daemon(
        app_ports: Option<codewire_daemon::app_ports::AppPortsSender>,
    ) -> (Channel, TempDir) {
        let temp = tempfile::tempdir().expect("app ports daemon tempdir");
        let config = Config {
            interception: None,
            listen_addr: "unused:0".into(),
            workspace_root: temp.path().to_path_buf(),
            home_root: temp.path().to_path_buf(),
            mount_roots: Vec::new(),
            file_roots: Vec::new(),
            auth_token: DaemonAuthToken::new(TEST_DAEMON_TOKEN).unwrap(),
            process_execution: codewire_daemon::execution::ProcessExecution::Native,
            credential_bridge: None,
            managed_credential_clients: Default::default(),
            host: None,
            launch_projection: None,
            session_working_dir: None,
            sandbox_server_url: None,
            cache_env: Vec::new(),
        };
        let mut daemon = codewire_daemon::service::DaemonServiceImpl::new(config);
        if let Some(app_ports) = app_ports {
            daemon = daemon.with_app_ports(app_ports);
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(v1::daemon_service_server::DaemonServiceServer::new(daemon))
                .serve_with_incoming(TcpListenerStream::new(listener)),
        );
        let channel = Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        (channel, temp)
    }

    #[tokio::test]
    async fn pushed_app_ports_replace_the_bound_daemons_set() {
        let (app_ports, served) =
            tokio::sync::watch::channel(codewire_daemon::app_ports::AppPorts::from([8080]));
        let (channel, _temp) = app_ports_daemon(Some(app_ports)).await;
        // After an expose: the full set, including the new port.
        send_app_ports(channel.clone(), TEST_DAEMON_TOKEN, vec![3000, 8080])
            .await
            .unwrap();
        assert_eq!(
            *served.borrow(),
            codewire_daemon::app_ports::AppPorts::from([3000, 8080])
        );
        // After an unexpose: the set without it.
        send_app_ports(channel.clone(), TEST_DAEMON_TOKEN, vec![8080])
            .await
            .unwrap();
        assert_eq!(
            *served.borrow(),
            codewire_daemon::app_ports::AppPorts::from([8080])
        );
        // Only with the daemon credential.
        assert!(
            send_app_ports(channel, "wrong-daemon-token", vec![])
                .await
                .is_err()
        );
        assert_eq!(served.borrow().len(), 1);

        // A daemon that serves no tailnet refuses, and the caller only logs.
        let (legacy, _legacy_temp) = app_ports_daemon(None).await;
        assert!(
            send_app_ports(legacy, TEST_DAEMON_TOKEN, vec![3000])
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn authenticated_proxy_preserves_health_without_exposing_credential() {
        let harness = DaemonHarness::spawn(DaemonRuntimeState::ready()).await;
        let status = query_daemon(
            harness.channel.clone(),
            TEST_DAEMON_TOKEN.into(),
            "workspace-pod",
        )
        .await
        .expect("authenticated daemon status");

        assert_eq!(status.state, v1::DaemonState::Ready);
        assert_eq!(status.protocol_version, DAEMON_PROTOCOL_VERSION);
        assert_eq!(status.pod_name, "workspace-pod");
        assert!(
            status
                .capabilities
                .iter()
                .any(|capability| capability == DAEMON_CAPABILITY_HEALTH)
        );
        assert!(!format!("{status:?}").contains(TEST_DAEMON_TOKEN));

        let error = query_daemon(
            harness.channel.clone(),
            "wrong-daemon-token".into(),
            "workspace-pod",
        )
        .await
        .expect_err("invalid daemon credential must fail closed");
        let rendered = format!("{error:?}");
        assert!(!rendered.contains(TEST_DAEMON_TOKEN));
        assert!(!rendered.contains("wrong-daemon-token"));
        harness.shutdown().await;
    }

    #[tokio::test]
    async fn authenticated_proxy_preserves_unhealthy_diagnostics() {
        let runtime_state = DaemonRuntimeState::new(
            v1::DaemonState::Unhealthy,
            "workspace filesystem is unavailable",
            vec![v1::HealthDiagnostic {
                name: "workspace".into(),
                healthy: false,
                message: "workspace filesystem is unavailable".into(),
            }],
        );
        let harness = DaemonHarness::spawn(runtime_state).await;
        let status = query_daemon(
            harness.channel.clone(),
            TEST_DAEMON_TOKEN.into(),
            "workspace-pod",
        )
        .await
        .expect("unhealthy status remains a typed response");

        assert_eq!(status.state, v1::DaemonState::Unhealthy);
        assert_eq!(status.message, "workspace filesystem is unavailable");
        assert_eq!(
            status.diagnostics,
            vec![EnvironmentDaemonDiagnostic {
                name: "workspace".into(),
                healthy: false,
                message: "workspace filesystem is unavailable".into(),
            }]
        );
        harness.shutdown().await;
    }

    #[tokio::test]
    async fn authenticated_durable_session_proxy_preserves_resume_and_detach() {
        let harness = DaemonHarness::spawn(DaemonRuntimeState::ready()).await;
        let mut client =
            v1::daemon_service_client::DaemonServiceClient::new(harness.channel.clone());
        require_ready_daemon(
            &mut client,
            TEST_DAEMON_TOKEN,
            &[DAEMON_CAPABILITY_SESSIONS, DAEMON_CAPABILITY_ATTACH],
        )
        .await
        .expect("durable-session capabilities");
        let launched = client
            .launch_session(
                authorize(
                    v1::LaunchSessionRequest {
                        name: String::new(),
                        parent_session_id: None,
                        command: vec![
                            "/bin/sh".into(),
                            "-c".into(),
                            "read line; printf 'durable:%s' \"$line\"; while :; do sleep 1; done"
                                .into(),
                        ],
                        working_dir: String::new(),
                        env: Vec::new(),
                        pty: false,
                        term: String::new(),
                        width: 0,
                        height: 0,
                        end_after_detached_seconds: 0,
                    },
                    TEST_DAEMON_TOKEN,
                )
                .expect("authorize durable launch"),
            )
            .await
            .expect("launch durable session")
            .into_inner()
            .session
            .expect("durable launch record");
        let session_id = launched.session_id;

        let (input, rx) = mpsc::channel(32);
        input
            .send(v1::SessionAttachMessage {
                payload: Some(v1::session_attach_message::Payload::Attach(
                    v1::AttachSessionRequest {
                        session_id: session_id.clone(),
                        output_offset: 0,
                        ..Default::default()
                    },
                )),
            })
            .await
            .expect("queue attach frame");
        let output = client
            .attach_session(
                authorize(ReceiverStream::new(rx), TEST_DAEMON_TOKEN)
                    .expect("authorize durable attach"),
            )
            .await
            .expect("attach durable session")
            .into_inner();
        let mut attachment = EnvironmentDaemonSessionAttachment {
            input,
            output,
            client: client.clone(),
            token: TEST_DAEMON_TOKEN.into(),
        };

        let initial = timeout(TokioDuration::from_secs(5), attachment.next_output())
            .await
            .expect("durable attach initial status deadline")
            .expect("durable attach initial status")
            .expect("durable attach initial frame");
        assert!(matches!(
            initial.payload,
            Some(v1::session_attach_message::Payload::Status(_))
        ));

        attachment
            .send_input(v1::SessionAttachMessage {
                payload: Some(v1::session_attach_message::Payload::Input(
                    v1::SessionInput {
                        data: b"hello\n".to_vec(),
                        offset: None,
                    },
                )),
            })
            .await
            .expect("send durable stdin");
        let mut output_data = Vec::new();
        while !String::from_utf8_lossy(&output_data).contains("durable:hello") {
            let frame = timeout(TokioDuration::from_secs(5), attachment.next_output())
                .await
                .expect("durable attach output deadline")
                .expect("durable attach output")
                .expect("durable attach frame");
            if let Some(v1::session_attach_message::Payload::Output(chunk)) = frame.payload {
                output_data.extend(chunk.data);
            }
        }

        let resumed = attachment
            .session(&session_id)
            .await
            .expect("read authoritative durable record");
        assert!(resumed.output_end_offset >= output_data.len() as u64);

        attachment
            .send_input(v1::SessionAttachMessage {
                payload: Some(v1::session_attach_message::Payload::Detach(
                    v1::DetachSessionRequest {
                        session_id: session_id.clone(),
                    },
                )),
            })
            .await
            .expect("detach durable session");
        let detached = timeout(TokioDuration::from_secs(5), attachment.next_output())
            .await
            .expect("durable detach status deadline")
            .expect("durable detach status")
            .expect("durable detach frame");
        assert!(matches!(
            detached.payload,
            Some(v1::session_attach_message::Payload::Status(_))
        ));

        client
            .stop_session(
                authorize(v1::StopSessionRequest { session_id }, TEST_DAEMON_TOKEN)
                    .expect("authorize durable stop"),
            )
            .await
            .expect("stop detached durable session");
        drop(attachment);
        drop(client);
        harness.shutdown().await;
    }
}
