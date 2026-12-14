//! Organization discovery and Sandbox lifecycle tools.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use codewire::{
    CodewireClient, CreateEnvironmentRequest, DeleteEnvironmentRequest, EnumValue, Environment,
    EnvironmentDaemonState, EnvironmentState, GetEnvironmentDaemonStatusRequest,
    GetEnvironmentRequest, HibernateEnvironmentRequest, ListEnvironmentsRequest,
    ListOrganizationsRequest, ProjectSpec, ResumeEnvironmentRequest, StartEnvironmentRequest,
    StopEnvironmentRequest, SuspendEnvironmentRequest,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::protocol::ToolCallResult;
use crate::tools::{ToolExecError, resolve_org_id};

const MAX_WAIT_READY_SECS: u64 = 120;
const DEFAULT_WAIT_READY_SECS: u64 = 90;
const DEFAULT_WORKING_DIR: &str = "/workspace";
const PROJECT_SPEC_SCHEMA_VERSION: u32 = 1;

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
    /// Optional OCI container image reference. Defaults to the canonical
    /// Codewire workspace image when neither `image`, `preset_id`, nor
    /// `source_snapshot_id` is specified.
    pub image: Option<String>,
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

impl SandboxControlAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Suspend => "suspend",
            Self::Resume => "resume",
            Self::Hibernate => "hibernate",
        }
    }

    fn reached_steady_state(self, state: EnumValue<EnvironmentState>) -> bool {
        matches!(
            (self, state.as_known()),
            (
                Self::Start | Self::Resume,
                Some(EnvironmentState::ENVIRONMENT_STATE_RUNNING)
            ) | (
                Self::Stop,
                Some(EnvironmentState::ENVIRONMENT_STATE_STOPPED)
            ) | (
                Self::Suspend | Self::Hibernate,
                Some(
                    EnvironmentState::ENVIRONMENT_STATE_ARCHIVED
                        | EnvironmentState::ENVIRONMENT_STATE_STOPPED
                )
            ) | (
                _,
                Some(
                    EnvironmentState::ENVIRONMENT_STATE_ERROR
                        | EnvironmentState::ENVIRONMENT_STATE_BUILD_FAILED
                        | EnvironmentState::ENVIRONMENT_STATE_DESTROYED
                )
            )
        )
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ControlSandboxArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID.
    pub sandbox_id: String,
    /// Lifecycle action: start, stop, suspend, resume, or hibernate.
    pub action: SandboxControlAction,
    /// Wait until the Sandbox reaches the target steady state (default: false).
    #[serde(default)]
    pub wait_ready: bool,
    /// Maximum seconds to wait when wait_ready is true (default: 90, max: 120).
    pub wait_timeout_seconds: Option<u64>,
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
    let wait_ready = args.wait_ready;
    let wait_timeout_seconds = args.wait_timeout_seconds;
    let req = build_create_environment_request(org_id.clone(), args);
    let created = client.create_environment(req).await?;
    let mut env = created.environment.into_option().ok_or_else(|| {
        ToolExecError::UserFacing("server returned no sandbox in create response".into())
    })?;

    if wait_ready && !is_terminal_or_running(env.state) {
        let timeout_secs = wait_timeout_seconds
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

fn non_empty_trimmed(value: Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub(crate) fn build_create_environment_request(
    org_id: String,
    args: CreateSandboxArgs,
) -> CreateEnvironmentRequest {
    let preset_id = non_empty_trimmed(args.preset_id);
    let source_snapshot_id = non_empty_trimmed(args.source_snapshot_id);
    // Leave `project_spec.image` empty when a preset or snapshot is selected so
    // orchestration inherits the preset's or source snapshot's image instead of
    // overriding it with the default workspace image.
    let image = match non_empty_trimmed(args.image) {
        Some(explicit) => explicit,
        None if preset_id.is_some() || source_snapshot_id.is_some() => String::new(),
        None => codewire_workspace_image::PUBLIC_IMAGE.to_owned(),
    };
    let project_spec = ProjectSpec {
        schema_version: PROJECT_SPEC_SCHEMA_VERSION,
        working_directory: DEFAULT_WORKING_DIR.to_owned(),
        image,
        ..Default::default()
    };
    CreateEnvironmentRequest {
        org_id,
        preset_id,
        name: args.name,
        ttl_seconds: args.ttl_seconds,
        project_spec: Some(project_spec).into(),
        source_snapshot_id: source_snapshot_id.unwrap_or_default(),
        labels: args.labels.into_iter().collect(),
        ..Default::default()
    }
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
                "state": daemon_state_label(s.state),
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

    let mut observed_state: Option<&'static str> = None;
    if args.wait_ready {
        let timeout_secs = args
            .wait_timeout_seconds
            .unwrap_or(DEFAULT_WAIT_READY_SECS)
            .min(MAX_WAIT_READY_SECS);
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        loop {
            let fetched = client
                .get_environment(GetEnvironmentRequest {
                    org_id: org_id.clone(),
                    environment_id: args.sandbox_id.clone(),
                    ..Default::default()
                })
                .await?;
            if let Some(env) = fetched.environment.into_option() {
                observed_state = Some(state_label(env.state));
                if args.action.reached_steady_state(env.state) {
                    break;
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    let action_str = args.action.as_str();
    Ok(ToolCallResult::ok(
        format!(
            "Sandbox {} action {action_str} accepted (status: {status}).",
            args.sandbox_id
        ),
        json!({
            "organization_id": org_id,
            "sandbox_id": args.sandbox_id,
            "action": action_str,
            "status": status,
            "state": observed_state,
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

fn daemon_state_label(state: EnumValue<EnvironmentDaemonState>) -> &'static str {
    match state.as_known() {
        Some(EnvironmentDaemonState::ENVIRONMENT_DAEMON_STATE_UNSUPPORTED) => "unsupported",
        Some(EnvironmentDaemonState::ENVIRONMENT_DAEMON_STATE_STARTING) => "starting",
        Some(EnvironmentDaemonState::ENVIRONMENT_DAEMON_STATE_READY) => "ready",
        Some(EnvironmentDaemonState::ENVIRONMENT_DAEMON_STATE_UNHEALTHY) => "unhealthy",
        Some(EnvironmentDaemonState::ENVIRONMENT_DAEMON_STATE_UPGRADE_REQUIRED) => {
            "upgrade_required"
        }
        _ => "unknown",
    }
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
