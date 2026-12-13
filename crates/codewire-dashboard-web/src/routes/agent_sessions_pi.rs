//! Pi Durable control helpers for the dashboard Agent Chat BFF:
//! - Resolves active turn coordinates (`expected_active_message_id` / `expected_turn_id`)
//!   for `Interrupt` and `Steer` control actions from `ReadEnvironmentAgent(CURRENT)`.
//! - Orchestrates two-step durable `Fork`: commits `Control(Fork)` on the parent
//!   Pi Durable session, then launches the branched Pi Durable session under the
//!   deterministic child driver ID so the new tab hydrates Turn 1..N independently.

use axum::{http::StatusCode, response::Response};
use codewire_proto::codewire::v1::{
    EnvironmentAgentAction, EnvironmentAgentControl, EnvironmentAgentKind, EnvironmentAgentLaunch,
    EnvironmentAgentPhase, EnvironmentAgentRecordKind, EnvironmentAgentScope,
    EnvironmentAgentServiceClient, EnvironmentAgentSupport, MutateEnvironmentAgentRequest,
    ReadEnvironmentAgentRequest, mutate_environment_agent_request,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use super::agent_sessions::{
    AgentOperationView, ControlAgentBody, connect_failure, normalize_effort, phase_name,
    session_state_name, valid_model_token, valid_working_dir,
};
use crate::{
    routes::{
        terminal::canonical_environment_id,
        terminal_sessions::{failure, json as json_response},
    },
    transport::BrowserTransport,
};

const MAX_FORK_NAME_BYTES: usize = 64;

/// Deterministic forked conversation driver ID derived from a Pi Durable
/// `Fork` control request UUID. Matches
/// `codewire_daemon_proto::platform_managed::platform_managed_fork_driver_id`.
pub(super) fn fork_driver_id(request_id: &str) -> Result<String, &'static str> {
    if !canonical_environment_id(request_id) {
        return Err("invalid platform request");
    }
    let mut h = Sha256::new();
    h.update(b"codewire.platform-managed-fork-driver.v1\0");
    h.update(request_id.as_bytes());
    let digest = h.finalize();
    let mut id: [u8; 16] = digest[..16]
        .try_into()
        .map_err(|_| "invalid derived identity")?;
    id[6] = (id[6] & 0x0f) | 0x80;
    id[8] = (id[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        id[0],
        id[1],
        id[2],
        id[3],
        id[4],
        id[5],
        id[6],
        id[7],
        id[8],
        id[9],
        id[10],
        id[11],
        id[12],
        id[13],
        id[14],
        id[15]
    ))
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ForkLaunchSpec {
    pub(super) model: String,
    pub(super) effort: Option<String>,
    pub(super) working_dir: String,
    pub(super) name: String,
}

/// Extracts `(active_message_id, current_turn_id)` from a `CURRENT` record JSON.
pub(super) fn extract_active_turn(current: &Value) -> (Option<String>, Option<String>) {
    let driver = current.get("driver");
    let active_msg = driver
        .and_then(|d| d.get("active_message_id"))
        .and_then(Value::as_str)
        .filter(|id| canonical_environment_id(id))
        .map(str::to_owned);
    let turn_id = driver
        .and_then(|d| d.get("current_turn_id"))
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty() && id.len() <= 128)
        .map(str::to_owned);
    (active_msg, turn_id)
}

/// Extracts the parent Pi Durable launch parameters needed to start a branched
/// fork session from the parent's `CURRENT` record.
pub(super) fn extract_fork_launch_spec(current: &Value) -> Option<ForkLaunchSpec> {
    let config = current.get("config")?;
    if config.get("agent").and_then(Value::as_str) != Some("pi") {
        return None;
    }
    let model = config
        .get("model")
        .and_then(Value::as_str)
        .filter(|m| valid_model_token(m))
        .unwrap_or("claude-opus-5-5")
        .to_owned();
    let effort = config
        .get("effort")
        .and_then(Value::as_str)
        .and_then(|raw| normalize_effort(Some(raw)).ok().flatten());
    let working_dir = config
        .get("working_dir")
        .and_then(Value::as_str)
        .filter(|dir| valid_working_dir(dir))
        .unwrap_or_default()
        .to_owned();
    let parent_name = config
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|n| !n.is_empty() && !n.chars().any(char::is_control))
        .unwrap_or("Pi Durable");
    let name = format_fork_name(parent_name);
    Some(ForkLaunchSpec {
        model,
        effort,
        working_dir,
        name,
    })
}

fn format_fork_name(parent_name: &str) -> String {
    const SUFFIX: &str = " (fork)";
    let base = parent_name
        .strip_suffix(SUFFIX)
        .unwrap_or(parent_name)
        .trim();
    let base = if base.is_empty() { "Pi Durable" } else { base };
    let max_base = MAX_FORK_NAME_BYTES.saturating_sub(SUFFIX.len());
    let mut end = base.len().min(max_base);
    while end > 0 && !base.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{SUFFIX}", &base[..end])
}

pub(super) async fn read_current_json(
    rpc: &EnvironmentAgentServiceClient<BrowserTransport>,
    org_id: &str,
    environment_id: &str,
    scope: &EnvironmentAgentScope,
    session_id: &str,
    driver_id: &str,
    launch_generation: u64,
) -> Result<Value, Box<Response>> {
    let response = rpc
        .read_environment_agent(ReadEnvironmentAgentRequest {
            org_id: org_id.to_owned(),
            environment_id: environment_id.to_owned(),
            expected_scope: Some(scope.clone()).into(),
            session_id: session_id.to_owned(),
            driver_id: driver_id.to_owned(),
            expected_launch_generation: launch_generation,
            kind: EnvironmentAgentRecordKind::Current.into(),
            limit: 1,
            ..Default::default()
        })
        .await
        .map_err(|error| Box::new(connect_failure(error, false)))?;
    serde_json::from_slice(&response.into_owned().record_json)
        .map_err(|_| Box::new(failure(StatusCode::BAD_GATEWAY, "agents-unavailable")))
}

pub(super) async fn execute_fork(
    rpc: &EnvironmentAgentServiceClient<BrowserTransport>,
    org_id: String,
    environment_id: String,
    scope: EnvironmentAgentScope,
    agents: &[EnvironmentAgentSupport],
    body: ControlAgentBody,
) -> Response {
    let Some(support) = agents.iter().find(|item| {
        item.agent.to_i32() == EnvironmentAgentKind::Pi as i32 && item.proxy_only_qualified
    }) else {
        return failure(StatusCode::CONFLICT, "agent-not-configured");
    };
    let current = match read_current_json(
        rpc,
        &org_id,
        &environment_id,
        &scope,
        &body.session_id,
        &body.driver_id,
        body.launch_generation,
    )
    .await
    {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let Some(spec) = extract_fork_launch_spec(&current) else {
        return failure(StatusCode::CONFLICT, "unsupported-agent");
    };
    let Ok(child_request_id) = fork_driver_id(&body.request_id) else {
        return failure(StatusCode::BAD_REQUEST, "invalid-request");
    };

    // Step 1: commit the durable SQLite fork and fork seed in the parent driver.
    let fork_request = MutateEnvironmentAgentRequest {
        org_id: org_id.clone(),
        environment_id: environment_id.clone(),
        request_id: body.request_id,
        expected_scope: Some(scope.clone()).into(),
        operation: Some(mutate_environment_agent_request::Operation::Control(
            Box::new(EnvironmentAgentControl {
                action: EnvironmentAgentAction::Fork.into(),
                session_id: body.session_id,
                driver_id: body.driver_id,
                expected_launch_generation: body.launch_generation,
                text: body.text,
                ..Default::default()
            }),
        )),
        ..Default::default()
    };
    let fork_op = match rpc.mutate_environment_agent(fork_request).await {
        Ok(response) => match response.into_owned().operation.into_option() {
            Some(op) => op,
            None => return failure(StatusCode::CONFLICT, "agent-outcome-unknown"),
        },
        Err(error) => return connect_failure(error, true),
    };
    if fork_op.phase.to_i32() != EnvironmentAgentPhase::Completed as i32 {
        return json_response(
            StatusCode::OK,
            AgentOperationView {
                request_id: fork_op.request_id,
                session_id: fork_op.session_id,
                driver_id: fork_op.driver_id,
                launch_generation: fork_op.launch_generation,
                message_id: fork_op.message_id,
                phase: phase_name(fork_op.phase.to_i32()),
                state: session_state_name(fork_op.lifecycle.to_i32()),
                reason: fork_op.reason_code,
                name: None,
            },
        );
    }

    // Step 2: launch the branched Pi Durable session under the deterministic
    // child driver ID so prepare() hydrates Turn 1..N from the fork seed.
    let fork_name = spec.name;
    let launch_request = MutateEnvironmentAgentRequest {
        org_id,
        environment_id,
        request_id: child_request_id,
        expected_scope: Some(scope).into(),
        operation: Some(mutate_environment_agent_request::Operation::Launch(
            Box::new(EnvironmentAgentLaunch {
                agent: EnvironmentAgentKind::Pi.into(),
                model: spec.model,
                effort: spec.effort,
                working_dir: spec.working_dir,
                name: fork_name.clone(),
                prompt: None,
                expected_provider_sha256: support.provider_sha256.clone(),
                expected_provider_size: support.provider_size,
                expected_provider_version: support.provider_version.clone(),
                ..Default::default()
            }),
        )),
        ..Default::default()
    };
    match rpc.mutate_environment_agent(launch_request).await {
        Ok(response) => {
            let Some(op) = response.into_owned().operation.into_option() else {
                return failure(StatusCode::CONFLICT, "agent-outcome-unknown");
            };
            json_response(
                StatusCode::OK,
                AgentOperationView {
                    request_id: op.request_id,
                    session_id: op.session_id,
                    driver_id: op.driver_id,
                    launch_generation: op.launch_generation,
                    message_id: op.message_id,
                    phase: phase_name(op.phase.to_i32()),
                    state: session_state_name(op.lifecycle.to_i32()),
                    reason: op.reason_code,
                    name: Some(fork_name),
                },
            )
        }
        Err(error) => connect_failure(error, true),
    }
}
