//! Policy-gated peer command execution and session launch (`MeshPeerService`, #7478).

use std::time::Duration;

use axum::http::StatusCode;
use codewire_daemon_bridge::client::{DaemonRunInput, DaemonRunOutput, DaemonRunStart};
use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::connect::{AuthenticatedCaller, sandbox_permission_denied};
use codewire_server_core::sandbox_api_token::SandboxCapability;
use codewire_server_core::{AppError, AppResult};

use super::peers::daemon_session_to_peer_session;
use super::{
    DEFAULT_EXEC_TIMEOUT_SECONDS, MAX_EXEC_OUTPUT_BYTES, MAX_EXEC_TIMEOUT_SECONDS,
    effective_access, is_running_environment_state, require_active_sandbox_mesh_attachment,
    require_agent_mesh_enabled, resolve_authorized_peer, sandbox_as_creator_user,
};
use crate::api::ApiState;
use crate::api::environment_daemon::{
    connect_running_environment_daemon_bridge_client, launch_environment_daemon_session_core,
};

pub async fn exec_mesh_peer_command(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::ExecMeshPeerCommandRequest,
) -> AppResult<proto::ExecMeshPeerCommandResponse> {
    let sandbox = match caller {
        AuthenticatedCaller::Sandbox(s) => s,
        AuthenticatedCaller::User(_) => {
            return Err(AppError::BadRequest(
                "ExecMeshPeerCommand is for Mesh peer callers; use ExecService".into(),
            ));
        }
    };
    require_agent_mesh_enabled(state)?;
    if !sandbox.capabilities.allows(SandboxCapability::MeshCommand) {
        return Err(sandbox_permission_denied(
            "this sandbox lacks the mesh-command capability",
        ));
    }
    if request.command.is_empty() {
        return Err(AppError::BadRequest("command must not be empty".into()));
    }

    let attachment =
        require_active_sandbox_mesh_attachment(&state.pool, sandbox, &request.org_id, None).await?;
    let target = resolve_authorized_peer(
        &state.pool,
        &sandbox.org_id,
        &attachment.network_id,
        &sandbox.creator_user_id,
        &request.target_peer,
    )
    .await?;
    if !is_running_environment_state(&target.state) {
        return Err(AppError::Precondition(
            format!("target peer '{}' is not running", target.node_name).into(),
        ));
    }
    let eff = effective_access(
        &attachment.network_policy,
        target.target_network_access.as_deref(),
    );
    if eff != "commands" {
        return Err(sandbox_permission_denied(
            "running commands on this peer requires commands access on the Mesh network and target peer",
        ));
    }

    let caller_user = sandbox_as_creator_user(sandbox);
    let daemon = connect_running_environment_daemon_bridge_client(
        state,
        &caller_user,
        &sandbox.org_id,
        &target.environment_id,
    )
    .await?;

    let timeout_secs = if request.timeout_seconds == 0 {
        DEFAULT_EXEC_TIMEOUT_SECONDS
    } else {
        request.timeout_seconds.min(MAX_EXEC_TIMEOUT_SECONDS)
    };
    let start = DaemonRunStart {
        command: request.command.clone(),
        working_dir: request.working_dir.clone(),
        env: Vec::new(),
        allocate_tty: false,
        term: String::new(),
        columns: 0,
        rows: 0,
    };
    let mut session = daemon
        .start_run(start)
        .await
        .map_err(|err| AppError::Upstream(format!("peer command failed to start: {err}").into()))?;
    session
        .send_input(DaemonRunInput::CloseStdin)
        .await
        .map_err(|err| {
            AppError::Upstream(format!("peer command stdin close failed: {err}").into())
        })?;

    let output = tokio::time::timeout(Duration::from_secs(u64::from(timeout_secs)), async move {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut truncated = false;
        loop {
            match session.next_output().await {
                Ok(Some(DaemonRunOutput::Stdout(chunk))) => {
                    append_bounded(&mut stdout, &stderr, &chunk, &mut truncated);
                }
                Ok(Some(DaemonRunOutput::Stderr(chunk))) => {
                    append_bounded(&mut stderr, &stdout, &chunk, &mut truncated);
                }
                Ok(Some(DaemonRunOutput::Exit(exit_code))) => {
                    return Ok(proto::ExecMeshPeerCommandResponse {
                        exit_code,
                        stdout,
                        stderr,
                        truncated,
                        ..Default::default()
                    });
                }
                Ok(None) => {
                    return Err(AppError::Upstream(
                        "peer command ended without an exit status".into(),
                    ));
                }
                Err(err) => {
                    return Err(AppError::Upstream(
                        format!("peer command failed: {err}").into(),
                    ));
                }
            }
        }
    })
    .await
    .map_err(|_| AppError::Coded {
        status: StatusCode::GATEWAY_TIMEOUT,
        code: "exec_timeout",
        detail: "peer command timed out".into(),
    })??;

    Ok(output)
}

pub(super) fn append_bounded(
    target: &mut Vec<u8>,
    other: &[u8],
    chunk: &[u8],
    truncated: &mut bool,
) {
    let used = target.len().saturating_add(other.len());
    let remaining = MAX_EXEC_OUTPUT_BYTES.saturating_sub(used);
    if chunk.len() <= remaining {
        target.extend_from_slice(chunk);
    } else {
        target.extend_from_slice(&chunk[..remaining]);
        *truncated = true;
    }
}

pub async fn launch_mesh_peer_session(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::LaunchMeshPeerSessionRequest,
) -> AppResult<proto::LaunchMeshPeerSessionResponse> {
    let sandbox = match caller {
        AuthenticatedCaller::Sandbox(s) => s,
        AuthenticatedCaller::User(_) => {
            return Err(AppError::BadRequest(
                "LaunchMeshPeerSession is for Mesh peer callers; use EnvironmentSessionService"
                    .into(),
            ));
        }
    };
    require_agent_mesh_enabled(state)?;
    if !sandbox.capabilities.allows(SandboxCapability::MeshCommand) {
        return Err(sandbox_permission_denied(
            "this sandbox lacks the mesh-command capability",
        ));
    }

    let attachment =
        require_active_sandbox_mesh_attachment(&state.pool, sandbox, &request.org_id, None).await?;
    let target = resolve_authorized_peer(
        &state.pool,
        &sandbox.org_id,
        &attachment.network_id,
        &sandbox.creator_user_id,
        &request.target_peer,
    )
    .await?;
    if !is_running_environment_state(&target.state) {
        return Err(AppError::Precondition(
            format!("target peer '{}' is not running", target.node_name).into(),
        ));
    }
    let eff = effective_access(
        &attachment.network_policy,
        target.target_network_access.as_deref(),
    );
    if eff != "commands" {
        return Err(sandbox_permission_denied(
            "launching sessions on this peer requires commands access on the Mesh network and target peer",
        ));
    }

    let caller_user = sandbox_as_creator_user(sandbox);
    let record = launch_environment_daemon_session_core(
        state,
        &caller_user,
        &sandbox.org_id,
        &target.environment_id,
        daemon_v1::LaunchSessionRequest {
            command: request.command.clone(),
            working_dir: request.working_dir.clone(),
            env: Default::default(),
            pty: request.pty,
            term: String::new(),
            width: 0,
            height: 0,
            name: request.name.clone(),
            parent_session_id: None,
            end_after_detached_seconds: 0,
        },
    )
    .await?;

    Ok(proto::LaunchMeshPeerSessionResponse {
        session: Some(daemon_session_to_peer_session(&record)).into(),
        ..Default::default()
    })
}
