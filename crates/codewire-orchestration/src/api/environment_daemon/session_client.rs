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

/// Refusal message returned fail-closed when control-plane `ExecService` is
/// invoked against a confidential SEV-SNP sandbox (#8838, #8399).
pub(crate) const CONFIDENTIAL_EXEC_REFUSAL: &str = "direct control-plane exec is disabled for confidential sandboxes; use guest-terminated WireGuard SSH";

/// Connects a `DaemonClient` specifically for `ExecService` (`Exec`,
/// `StreamExec`, `Run`) RPCs (#8838).
///
/// Security boundary: strictly disabled on confidential SEV-SNP (`#8399`)
/// sandboxes (`isolation_tier == "confidential"`). On standard non-confidential
/// `metal-v2` sandboxes, routes over the pooled `orchestration -> metal-worker
/// -> /tunnel/exec -> vsock -> cw-daemon` channel with `DaemonRequestBudget::Stream`
/// so long-running interactive `ExecService.Run` streams never hit control
/// timeouts and never share a pool slot with confidential health channels.
pub(crate) async fn connect_environment_exec_daemon_bridge_client(
    state: &ApiState,
    target: &super::super::proxy::SandboxTarget,
) -> AppResult<DaemonClient> {
    if target.isolation_tier == crate::sandbox::template::RUNTIME_PROFILE_CONFIDENTIAL {
        return Err(AppError::Precondition(CONFIDENTIAL_EXEC_REFUSAL.into()));
    }
    let is_metal_v2 = target.namespace == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
        && state
            .environment_daemon_endpoints
            .override_for(&target.environment_id)
            .is_none();
    if !is_metal_v2 {
        return connect_environment_daemon_bridge_client(state, target).await;
    }
    let Some(runtime) = state.runtime.as_deref() else {
        return Err(AppError::ServiceUnavailable(
            "sandbox client not configured".into(),
        ));
    };
    if !target.node_name.is_empty() {
        runtime.hint_environment_node(
            &crate::runtime::Placement::new(&target.namespace),
            &target.environment_id,
            &target.pod_name,
            &target.node_name,
        );
    }
    let endpoint = crate::daemon_rpc::metal_exec_daemon_pool_endpoint(
        &target.namespace,
        &target.environment_id,
    );
    let pod_uid = target.daemon_binding.as_ref().map(|(uid, _)| uid.as_str());
    let token = if let Some((pod_uid, scope)) = &target.daemon_binding {
        crate::worker::environment_auth::daemon_credential_for(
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
        })?
    } else {
        let (_, token) = crate::daemon_rpc::daemon_channel_for_runtime_with_budget(
            &state.pool,
            Some(runtime),
            &state.session_secret,
            Some(&state.environment_daemon_endpoints),
            &target.namespace,
            &target.environment_id,
            DaemonRequestBudget::Stream,
        )
        .await?;
        token
    };
    let channel = crate::daemon_rpc::connect_metal_exec_daemon_channel_for_claim(
        runtime,
        &target.namespace,
        &target.environment_id,
        pod_uid,
        crate::daemon_rpc::DaemonPoolPolicy::Pooled,
        DaemonRequestBudget::Stream,
    )
    .await?;
    let client = DaemonClient::from_channel(channel, token)
        .map_err(|_| AppError::InternalMsg("failed to authorize environment daemon".into()))?;
    // Pinned metal-v2 guest daemons are proven Ready before transitioning to
    // `running` and always implement Exec/PTY on DAEMON_PROTOCOL_VERSION.
    // Skip the redundant first-exec GetCapabilities round-trip (#8109): if the
    // daemon is actually unready or the tunnel broke, ExecSession itself fails
    // and TrackedMetalStream evicts the pooled channel.
    let capabilities = crate::daemon_rpc::cached_daemon_capabilities_for_claim(
        &target.environment_id,
        pod_uid,
        &endpoint,
        DaemonRequestBudget::Stream,
    )
    .or_else(|| {
        let control_endpoint = crate::daemon_rpc::metal_daemon_pool_endpoint(
            &target.namespace,
            &target.environment_id,
        );
        crate::daemon_rpc::cached_daemon_capabilities_for_claim(
            &target.environment_id,
            pod_uid,
            &control_endpoint,
            DaemonRequestBudget::Control,
        )
    })
    .unwrap_or_else(crate::daemon_rpc::metal_v2_default_exec_capabilities);
    crate::daemon_rpc::record_daemon_capabilities_for_claim(
        &target.environment_id,
        pod_uid,
        &endpoint,
        DaemonRequestBudget::Stream,
        capabilities.clone(),
    );
    if let Some(uid) = pod_uid {
        crate::daemon_rpc::record_daemon_pod_uid(
            &target.environment_id,
            &endpoint,
            DaemonRequestBudget::Stream,
            uid,
        );
    }
    Ok(client.with_preverified_capabilities(capabilities))
}

pub(crate) async fn connect_environment_daemon_bridge_client(
    state: &ApiState,
    target: &super::super::proxy::SandboxTarget,
) -> AppResult<DaemonClient> {
    let policy = crate::daemon_rpc::DaemonPoolPolicy::from_isolation_tier(&target.isolation_tier);
    let endpoint = daemon_pool_endpoint_for_target(state, target);
    let pod_uid = target.daemon_binding.as_ref().map(|(uid, _)| uid.as_str());
    let (channel, token) = daemon_channel_for_target(state, target).await?;
    let client = DaemonClient::from_channel(channel, token)
        .map_err(|_| AppError::InternalMsg("failed to authorize environment daemon".into()))?;
    if policy == crate::daemon_rpc::DaemonPoolPolicy::ConfidentialBypass {
        return Ok(client);
    }
    if let Some(capabilities) = crate::daemon_rpc::cached_daemon_capabilities_for_claim(
        &target.environment_id,
        pod_uid,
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
            crate::daemon_rpc::record_daemon_capabilities_for_claim(
                &target.environment_id,
                pod_uid,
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
    match target {
        super::super::proxy::RunningTarget::Sandbox(target) => {
            connect_environment_daemon_bridge_client(state, &target).await
        }
        super::super::proxy::RunningTarget::Host(target) => {
            let (channel, token) = super::host_daemon::host_daemon_channel(
                state.host_tunnels.clone(),
                target,
                DaemonRequestBudget::Control,
            )
            .await?;
            DaemonClient::from_channel(channel, token)
                .map_err(|_| AppError::InternalMsg("failed to authorize environment daemon".into()))
        }
    }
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
            if crate::daemon_rpc::DaemonPoolPolicy::from_isolation_tier(&target.isolation_tier)
                == crate::daemon_rpc::DaemonPoolPolicy::ConfidentialBypass
            {
                return false;
            }
            let endpoint = daemon_pool_endpoint_for_target(state, target);
            let pod_uid = target.daemon_binding.as_ref().map(|(uid, _)| uid.as_str());
            crate::daemon_rpc::has_cached_daemon_channel_for_claim(
                &target.environment_id,
                pod_uid,
                &endpoint,
                budget,
            )
        }
    }
}

/// Connects a daemon gRPC channel for a verified `SandboxTarget`, keying
/// standard sandboxes by `(environment_id, pod_uid, endpoint, budget)` and
/// strictly bypassing `DaemonChannelPool` for confidential SEV-SNP sandboxes
/// (#8109, #8399).
pub(super) async fn daemon_channel_for_sandbox_target(
    state: &ApiState,
    target: &super::super::proxy::SandboxTarget,
    budget: DaemonRequestBudget,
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
    let policy = crate::daemon_rpc::DaemonPoolPolicy::from_isolation_tier(&target.isolation_tier);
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
            let Some(runtime) = state.runtime.as_deref() else {
                return Err(AppError::ServiceUnavailable(
                    "sandbox client not configured".into(),
                ));
            };
            let channel = crate::daemon_rpc::connect_metal_daemon_channel_for_claim(
                runtime,
                &target.namespace,
                &target.environment_id,
                Some(pod_uid.as_str()),
                policy,
                budget,
            )
            .await?;
            return Ok((channel, token));
        }
        return crate::daemon_rpc::daemon_channel_for_endpoint_with_token_and_policy(
            &target.environment_id,
            Some(pod_uid.as_str()),
            endpoint,
            token,
            policy,
            budget,
        )
        .await;
    }
    if is_metal_v2 {
        let Some(runtime) = state.runtime.as_deref() else {
            return Err(AppError::ServiceUnavailable(
                "sandbox client not configured".into(),
            ));
        };
        return crate::daemon_rpc::daemon_channel_for_runtime_with_budget_and_policy(
            &state.pool,
            Some(runtime),
            &state.session_secret,
            Some(&state.environment_daemon_endpoints),
            &target.namespace,
            &target.environment_id,
            policy,
            budget,
        )
        .await;
    }
    crate::daemon_rpc::daemon_channel_for_endpoint(
        &state.pool,
        state.runtime.as_deref(),
        &state.session_secret,
        &target.environment_id,
        None,
        endpoint,
        policy,
        budget,
    )
    .await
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
            daemon_channel_for_sandbox_target(state, target, budget).await?
        }
    })
}

#[cfg(test)]
mod tests;
