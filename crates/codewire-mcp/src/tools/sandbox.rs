//! Organization discovery and Sandbox lifecycle tools.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use codewire::{
    CodewireClient, CreateEnvironmentRequest, DeleteEnvironmentRequest, EnumValue, Environment,
    EnvironmentState, GetEnvironmentDaemonStatusRequest, GetEnvironmentRequest,
    HibernateEnvironmentRequest, ListEnvironmentsRequest, ListOrganizationsRequest,
    ResumeEnvironmentRequest, StartEnvironmentRequest, StopEnvironmentRequest,
    SuspendEnvironmentRequest,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::protocol::ToolCallResult;
use crate::tools::{ToolExecError, resolve_org_id};

const MAX_WAIT_READY_SECS: u64 = 120;
const DEFAULT_WAIT_READY_SECS: u64 = 90;

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ListOrganizationsArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateSandboxArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Optional human-readable Sandbox name.
    pub name: Option<String>,
    /// Optional preset ID to inherit image/resources/ports from.
    pub preset_id: Option<String>,
    /// Optional snapshot ID to fork the workspace disk from.
    pub source_snapshot_id: Option<String>,
    /// Optional time-to-live in seconds before auto-stop.
    pub ttl_seconds: Option<i32>,
    /// Optional key-value labels attached to the Sandbox.
    #[serde(default)]
    pub labels: HashMap<String, String>,
    /// Wait until the Sandbox reaches `running` state (default: true).
    #[serde(default = "default_true")]
    pub wait_ready: bool,
    /// Maximum seconds to wait when wait_ready is true (default: 90, max: 120).
    pub wait_timeout_seconds: Option<u64>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ListSandboxesArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Optional label filters (all must match).
    #[serde(default)]
    pub labels: HashMap<String, String>,
    /// Include destroyed Sandboxes (default: false).
    #[serde(default)]
    pub include_destroyed: bool,
    /// Maximum number of Sandboxes to return (default: 50, max: 100).
    pub page_size: Option<i32>,
    /// Pagination token from a previous call.
    pub page_token: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetSandboxArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID.
    pub sandbox_id: String,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SandboxControlAction {
    Start,
    Stop,
    Suspend,
    Resume,
    Hibernate,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ControlSandboxArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID.
    pub sandbox_id: String,
    /// Lifecycle action: start, stop, suspend, resume, or hibernate.
    pub action: SandboxControlAction,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DeleteSandboxArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID to permanently delete.
    pub sandbox_id: String,
}

pub async fn list_organizations(client: &CodewireClient) -> Result<ToolCallResult, ToolExecError> {
    let resp = client
        .list_organizations(ListOrganizationsRequest::default())
        .await?;
    let orgs: Vec<Value> = resp
        .organizations
        .iter()
        .map(|o| {
            json!({
                "id": o.organization.id,
                "name": o.organization.name,
                "slug": o.organization.slug,
            })
        })
        .collect();
    let count = orgs.len();
    Ok(ToolCallResult::ok(
        format!("Found {count} organization(s)."),
        json!({ "organizations": orgs }),
    ))
}

pub async fn create_sandbox(
    client: &CodewireClient,
    args: CreateSandboxArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let req = CreateEnvironmentRequest {
        org_id: org_id.clone(),
        preset_id: args.preset_id,
        name: args.name,
        ttl_seconds: args.ttl_seconds,
        source_snapshot_id: args.source_snapshot_id.unwrap_or_default(),
        labels: args.labels.into_iter().collect(),
        ..Default::default()
    };
    let created = client.create_environment(req).await?;
    let mut env = created.environment.into_option().ok_or_else(|| {
        ToolExecError::UserFacing("server returned no sandbox in create response".into())
    })?;

    if args.wait_ready && !is_terminal_or_running(env.state) {
        let timeout_secs = args
            .wait_timeout_seconds
            .unwrap_or(DEFAULT_WAIT_READY_SECS)
            .min(MAX_WAIT_READY_SECS);
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        while Instant::now() < deadline && !is_terminal_or_running(env.state) {
            tokio::time::sleep(Duration::from_millis(1000)).await;
            let fetched = client
                .get_environment(GetEnvironmentRequest {
                    org_id: org_id.clone(),
                    environment_id: env.id.clone(),
                    ..Default::default()
                })
                .await?;
            if let Some(updated) = fetched.environment.into_option() {
                env = updated;
            }
        }
    }

    let state = state_label(env.state);
    let summary = format!("Sandbox {} is {state}.", env.id);
    Ok(ToolCallResult::ok(summary, serialize_sandbox(&env)))
}

pub async fn list_sandboxes(
    client: &CodewireClient,
    args: ListSandboxesArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let page_size = args.page_size.unwrap_or(50).clamp(1, 100);
    let resp = client
        .list_environments(ListEnvironmentsRequest {
            org_id: org_id.clone(),
            include_destroyed: args.include_destroyed,
            page_size,
            page_token: args.page_token.unwrap_or_default(),
            labels: args.labels.into_iter().collect(),
            ..Default::default()
        })
        .await?;
    let sandboxes: Vec<Value> = resp.environments.iter().map(serialize_sandbox).collect();
    let count = sandboxes.len();
    Ok(ToolCallResult::ok(
        format!("Listed {count} sandbox(es) in organization {org_id}."),
        json!({
            "organization_id": org_id,
            "sandboxes": sandboxes,
            "next_page_token": (!resp.next_page_token.is_empty()).then_some(resp.next_page_token),
        }),
    ))
}

pub async fn get_sandbox(
    client: &CodewireClient,
    args: GetSandboxArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let resp = client
        .get_environment(GetEnvironmentRequest {
            org_id: org_id.clone(),
            environment_id: args.sandbox_id.clone(),
            ..Default::default()
        })
        .await?;
    let env = resp
        .environment
        .into_option()
        .ok_or_else(|| ToolExecError::UserFacing("sandbox not found".into()))?;

    let daemon_status = client
        .get_environment_daemon_status(GetEnvironmentDaemonStatusRequest {
            org_id,
            environment_id: args.sandbox_id,
            ..Default::default()
        })
        .await
        .ok()
        .and_then(|r| r.status.into_option())
        .map(|s| {
            json!({
                "state": format!("{:?}", s.state),
                "daemon_version": s.daemon_version,
            })
        });

    let mut data = serialize_sandbox(&env);
    if let (Some(obj), Some(daemon)) = (data.as_object_mut(), daemon_status) {
        obj.insert("daemon".into(), daemon);
    }
    let state = state_label(env.state);
    Ok(ToolCallResult::ok(
        format!("Sandbox {} ({}) is {state}.", env.id, env.name),
        data,
    ))
}

pub async fn control_sandbox(
    client: &CodewireClient,
    args: ControlSandboxArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let status = match args.action {
        SandboxControlAction::Start => {
            client
                .start_environment(StartEnvironmentRequest {
                    org_id: org_id.clone(),
                    environment_id: args.sandbox_id.clone(),
                    ..Default::default()
                })
                .await?
                .status
        }
        SandboxControlAction::Stop => {
            client
                .stop_environment(StopEnvironmentRequest {
                    org_id: org_id.clone(),
                    environment_id: args.sandbox_id.clone(),
                    ..Default::default()
                })
                .await?
                .status
        }
        SandboxControlAction::Suspend => {
            client
                .suspend_environment(SuspendEnvironmentRequest {
                    org_id: org_id.clone(),
                    environment_id: args.sandbox_id.clone(),
                    ..Default::default()
                })
                .await?
                .status
        }
        SandboxControlAction::Resume => {
            client
                .resume_environment(ResumeEnvironmentRequest {
                    org_id: org_id.clone(),
                    environment_id: args.sandbox_id.clone(),
                    ..Default::default()
                })
                .await?
                .status
        }
        SandboxControlAction::Hibernate => {
            client
                .hibernate_environment(HibernateEnvironmentRequest {
                    org_id: org_id.clone(),
                    environment_id: args.sandbox_id.clone(),
                    ..Default::default()
                })
                .await?
                .status
        }
    };

    Ok(ToolCallResult::ok(
        format!(
            "Sandbox {} action {:?} accepted (status: {status}).",
            args.sandbox_id, args.action
        ),
        json!({
            "organization_id": org_id,
            "sandbox_id": args.sandbox_id,
            "action": format!("{:?}", args.action),
            "status": status,
        }),
    ))
}

pub async fn delete_sandbox(
    client: &CodewireClient,
    args: DeleteSandboxArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    client
        .delete_environment(DeleteEnvironmentRequest {
            org_id: org_id.clone(),
            environment_id: args.sandbox_id.clone(),
            ..Default::default()
        })
        .await?;
    Ok(ToolCallResult::ok(
        format!("Sandbox {} deletion requested.", args.sandbox_id),
        json!({
            "organization_id": org_id,
            "sandbox_id": args.sandbox_id,
            "deleted": true,
        }),
    ))
}

fn is_terminal_or_running(state: EnumValue<EnvironmentState>) -> bool {
    matches!(
        state.as_known(),
        Some(
            EnvironmentState::ENVIRONMENT_STATE_RUNNING
                | EnvironmentState::ENVIRONMENT_STATE_ERROR
                | EnvironmentState::ENVIRONMENT_STATE_BUILD_FAILED
                | EnvironmentState::ENVIRONMENT_STATE_DESTROYED
        )
    )
}

fn state_label(state: EnumValue<EnvironmentState>) -> &'static str {
    match state.as_known() {
        Some(EnvironmentState::ENVIRONMENT_STATE_PENDING) => "pending",
        Some(EnvironmentState::ENVIRONMENT_STATE_PENDING_BUILD) => "pending_build",
        Some(EnvironmentState::ENVIRONMENT_STATE_BUILDING) => "building",
        Some(EnvironmentState::ENVIRONMENT_STATE_BUILD_FAILED) => "build_failed",
        Some(EnvironmentState::ENVIRONMENT_STATE_PULLING_SNAPSHOT) => "pulling_snapshot",
        Some(EnvironmentState::ENVIRONMENT_STATE_CREATING) => "creating",
        Some(EnvironmentState::ENVIRONMENT_STATE_STARTING) => "starting",
        Some(EnvironmentState::ENVIRONMENT_STATE_RUNNING) => "running",
        Some(EnvironmentState::ENVIRONMENT_STATE_STOPPING) => "stopping",
        Some(EnvironmentState::ENVIRONMENT_STATE_STOPPED) => "stopped",
        Some(EnvironmentState::ENVIRONMENT_STATE_ARCHIVING) => "archiving",
        Some(EnvironmentState::ENVIRONMENT_STATE_ARCHIVED) => "archived",
        Some(EnvironmentState::ENVIRONMENT_STATE_RESTORING) => "restoring",
        Some(EnvironmentState::ENVIRONMENT_STATE_RESIZING) => "resizing",
        Some(EnvironmentState::ENVIRONMENT_STATE_DESTROYING) => "destroying",
        Some(EnvironmentState::ENVIRONMENT_STATE_DESTROYED) => "destroyed",
        Some(EnvironmentState::ENVIRONMENT_STATE_ERROR) => "error",
        _ => "unknown",
    }
}

fn serialize_sandbox(env: &Environment) -> Value {
    let ports: Vec<Value> = env
        .ports
        .iter()
        .map(|p| {
            json!({
                "id": p.id,
                "port": p.port,
                "label": p.label,
                "preview_url": p.preview_url,
            })
        })
        .collect();
    json!({
        "sandbox_id": env.id,
        "organization_id": env.org_id,
        "name": env.name,
        "state": state_label(env.state),
        "preset_id": (!env.preset_id.is_empty()).then_some(&env.preset_id),
        "preset_name": (!env.preset_name.is_empty()).then_some(&env.preset_name),
        "cpu_millicores": env.cpu_millicores,
        "memory_mb": env.memory_mb,
        "disk_gb": env.disk_gb,
        "ttl_seconds": env.ttl_seconds,
        "labels": env.labels,
        "ports": ports,
        "error_reason": (!env.error_reason.is_empty()).then_some(&env.error_reason),
    })
}
