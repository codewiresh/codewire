//! The daemon client every session call starts from: the environment's
//! target, in a sandbox or on a host, a channel to its daemon, and a prompt
//! readiness check.

use super::*;

pub(crate) async fn resolve_environment_daemon_target(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> AppResult<super::super::proxy::SandboxTarget> {
    resolve_target(state, user, org_id, environment_id).await
}

pub(crate) fn daemon_pool_endpoint_for_sandbox(
    state: &ApiState,
    namespace: &str,
    environment_id: &str,
    pod_ip: &str,
) -> String {
    let is_metal_v2 = namespace == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
        && state
            .environment_daemon_endpoints
            .override_for(environment_id)
            .is_none();
    if is_metal_v2 {
        crate::daemon_rpc::metal_daemon_pool_endpoint(namespace, environment_id)
    } else {
        state
            .environment_daemon_endpoints
            .endpoint_for_pod(namespace, environment_id, Some(pod_ip))
    }
}

fn daemon_pool_endpoint_for_target(
    state: &ApiState,
    target: &super::super::proxy::SandboxTarget,
) -> String {
    daemon_pool_endpoint_for_sandbox(
        state,
        &target.namespace,
        &target.environment_id,
        &target.pod_ip,
    )
}

pub(crate) async fn connect_environment_daemon_bridge_client(
    state: &ApiState,
    target: &super::super::proxy::SandboxTarget,
) -> AppResult<DaemonClient> {
    let endpoint = daemon_pool_endpoint_for_target(state, target);
    let pod_uid = target.daemon_binding.as_ref().map(|(uid, _)| uid.as_str());
    let (channel, token) = daemon_channel_for_target(state, target).await?;
    let client = DaemonClient::from_channel(channel, token)
        .map_err(|_| AppError::InternalMsg("failed to authorize environment daemon".into()))?;
    if let Some(capabilities) = crate::daemon_rpc::cached_daemon_capabilities(
        &target.environment_id,
        &endpoint,
        DaemonRequestBudget::Control,
    ) {
        if let Some(uid) = pod_uid {
            crate::daemon_rpc::record_daemon_pod_uid(
                &target.environment_id,
                &endpoint,
                DaemonRequestBudget::Control,
                uid,
            );
        }
        return Ok(client.with_preverified_capabilities(capabilities));
    }
    // On a cache miss (e.g. a replica that did not run CreateEnvironment),
    // verify capabilities once and cache the Ready response on the pooled
    // channel so subsequent Exec/StreamExec/File calls on this replica skip
    // redundant GetCapabilities round-trips. On error, return the uncached
    // client unchanged so the caller preserves its exact DaemonClientError
    // mapping, evicting any dead pooled channel on transport failure.
    match client.require_ready(&[]).await {
        Ok(capabilities) => {
            crate::daemon_rpc::record_daemon_capabilities(
                &target.environment_id,
                &endpoint,
                DaemonRequestBudget::Control,
                capabilities.clone(),
            );
            if let Some(uid) = pod_uid {
                crate::daemon_rpc::record_daemon_pod_uid(
                    &target.environment_id,
                    &endpoint,
                    DaemonRequestBudget::Control,
                    uid,
                );
            }
            return Ok(client.with_preverified_capabilities(capabilities));
        }
        Err(codewire_daemon_bridge::client::DaemonClientError::Connect) => {
            crate::daemon_rpc::invalidate_daemon_channels_for_environment(&target.environment_id);
        }
        Err(codewire_daemon_bridge::client::DaemonClientError::Status(status))
            if matches!(
                status.code(),
                tonic::Code::Unavailable | tonic::Code::DeadlineExceeded | tonic::Code::Unknown
            ) =>
        {
            crate::daemon_rpc::invalidate_daemon_channels_for_environment(&target.environment_id);
        }
        Err(_) => {}
    }
    Ok(client)
}

/// Connects a `DaemonClient` to any running environment, whether hosted in a
/// Kubernetes Sandbox or on a BYOM Metal Host VM (`RunningTarget::Host`, #7478).
pub(crate) async fn connect_running_environment_daemon_bridge_client(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> AppResult<DaemonClient> {
    let target = super::super::proxy::resolve_running_target(state, user, org_id, environment_id)
        .await
        .map_err(|(status, message)| huma_error(status, message))?;
    let (channel, token) = daemon_channel(state, &target, DaemonRequestBudget::Control).await?;
    DaemonClient::from_channel(channel, token)
        .map_err(|_| AppError::InternalMsg("failed to authorize environment daemon".into()))
}

pub(crate) async fn session_client_for_target(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    required_capabilities: &[&str],
    budget: DaemonRequestBudget,
) -> AppResult<(
    v1::daemon_service_client::DaemonServiceClient<Channel>,
    String,
)> {
    let target = super::super::proxy::resolve_running_target(state, user, org_id, environment_id)
        .await
        .map_err(|(status, message)| huma_error(status, message))?;
    let mut allow_stale_retry = daemon_channel_is_cached(state, &target, budget);
    loop {
        let (channel, token) = daemon_channel(state, &target, budget).await?;
        let mut client = v1::daemon_service_client::DaemonServiceClient::new(channel);
        // Even a launch-budget channel must prove readiness promptly. Do not let
        // this pre-dispatch probe inherit the longer process-start deadline.
        let probe = tokio::time::timeout(
            DAEMON_CONTROL_TIMEOUT,
            require_ready_daemon(&mut client, &token, required_capabilities),
        )
        .await
        .map_err(|_| AppError::Upstream("environment daemon is unavailable".into()))
        .and_then(|res| res);
        match probe {
            Ok(()) => return Ok((client, token)),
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

pub(super) fn daemon_channel_is_cached(
    state: &ApiState,
    target: &super::super::proxy::RunningTarget,
    budget: DaemonRequestBudget,
) -> bool {
    match target {
        super::super::proxy::RunningTarget::Host(_) => false,
        super::super::proxy::RunningTarget::Sandbox(target) => {
            let endpoint = daemon_pool_endpoint_for_target(state, target);
            crate::daemon_rpc::has_cached_daemon_channel(&target.environment_id, &endpoint, budget)
        }
    }
}

/// A channel to a running environment's daemon, wherever it runs: in a
/// sandbox, or on a host through its session's tunnel (#3609).
pub(super) async fn daemon_channel(
    state: &ApiState,
    target: &super::super::proxy::RunningTarget,
    budget: DaemonRequestBudget,
) -> AppResult<(Channel, String)> {
    Ok(match target {
        super::super::proxy::RunningTarget::Host(target) => {
            super::host_daemon::host_daemon_channel(
                state.host_tunnels.clone(),
                target.clone(),
                budget,
            )
            .await?
        }
        super::super::proxy::RunningTarget::Sandbox(target) => {
            let Some(runtime) = state.runtime.as_deref() else {
                return Err(AppError::ServiceUnavailable(
                    "sandbox client not configured".into(),
                ));
            };
            let is_metal_v2 = target.namespace
                == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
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
                if is_metal_v2 {
                    let channel = crate::daemon_rpc::connect_metal_daemon_channel(
                        runtime,
                        &target.namespace,
                        &target.environment_id,
                        budget,
                    )
                    .await?;
                    return Ok((channel, token));
                }
                return daemon_channel_for_endpoint_with_token(
                    &target.environment_id,
                    endpoint,
                    token,
                    budget,
                )
                .await;
            }
            if is_metal_v2 {
                return crate::daemon_rpc::daemon_channel_for_runtime_with_budget(
                    &state.pool,
                    Some(runtime),
                    &state.session_secret,
                    Some(&state.environment_daemon_endpoints),
                    &target.namespace,
                    &target.environment_id,
                    budget,
                )
                .await;
            }
            daemon_channel_for_endpoint(
                &state.pool,
                state.runtime.as_deref(),
                &state.session_secret,
                &target.environment_id,
                endpoint,
                budget,
            )
            .await?
        }
    })
}
