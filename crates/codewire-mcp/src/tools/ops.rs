//! Snapshots, preview ports, and bounded Sandbox log tools.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use codewire::{
    CodewireClient, CreatePortRequest, CreateSnapshotRequest, EnumValue, GetSnapshotRequest,
    ListPortsRequest, ListSnapshotsRequest, PortAccess, Snapshot, SnapshotState, StreamLogsRequest,
};
use codewire_proto::codewire::v1::stream_logs_response;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::protocol::ToolCallResult;
use crate::tools::{ToolExecError, resolve_org_id};

const DEFAULT_LOG_LINES: usize = 100;
const MAX_LOG_LINES: usize = 500;
const DEFAULT_SNAPSHOT_WAIT_SECS: u64 = 90;
const MAX_SNAPSHOT_WAIT_SECS: u64 = 120;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateSnapshotArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID (must be stopped before capturing a disk snapshot).
    pub sandbox_id: String,
    /// Optional human-readable snapshot name.
    pub name: Option<String>,
    /// Wait until snapshot capture reaches `ready` (default: true).
    #[serde(default = "default_true")]
    pub wait_ready: bool,
    /// Maximum seconds to wait when wait_ready is true (default: 90, max: 120).
    pub wait_timeout_seconds: Option<u64>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ListSnapshotsArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PortAccessLevel {
    #[default]
    OrgMembers,
    Public,
    Creator,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExposePortArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID.
    pub sandbox_id: String,
    /// TCP port number inside the Sandbox (1..=65535).
    pub port: i32,
    /// Optional label for the port (e.g. `web`, `api`).
    pub label: Option<String>,
    /// Who can reach the preview URL: `org_members` (default), `public`, or `creator`.
    #[serde(default)]
    pub access: PortAccessLevel,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetSandboxLogsArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID.
    pub sandbox_id: String,
    /// Maximum recent log entries to return (default: 100, max: 500).
    pub max_lines: Option<usize>,
}

pub async fn create_snapshot(
    client: &CodewireClient,
    args: CreateSnapshotArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let resp = client
        .create_snapshot(CreateSnapshotRequest {
            org_id: org_id.clone(),
            environment_id: args.sandbox_id.clone(),
            name: args.name.unwrap_or_default(),
            ..Default::default()
        })
        .await?;
    let mut snap = resp
        .snapshot
        .into_option()
        .ok_or_else(|| ToolExecError::UserFacing("server returned no snapshot".into()))?;

    if args.wait_ready
        && matches!(
            snap.state.as_known(),
            Some(SnapshotState::SNAPSHOT_STATE_CAPTURING)
        )
    {
        let timeout_secs = args
            .wait_timeout_seconds
            .unwrap_or(DEFAULT_SNAPSHOT_WAIT_SECS)
            .min(MAX_SNAPSHOT_WAIT_SECS);
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        while Instant::now() < deadline
            && matches!(
                snap.state.as_known(),
                Some(SnapshotState::SNAPSHOT_STATE_CAPTURING)
            )
        {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let fetched = client
                .get_snapshot(GetSnapshotRequest {
                    org_id: org_id.clone(),
                    snapshot_id: snap.id.clone(),
                    ..Default::default()
                })
                .await?;
            if let Some(updated) = fetched.snapshot.into_option() {
                snap = updated;
            }
        }
    }

    Ok(ToolCallResult::ok(
        format!(
            "Snapshot {} ({}) state: {}.",
            snap.id,
            snap.name,
            snapshot_state_label(snap.state)
        ),
        serialize_snapshot(&snap),
    ))
}

pub async fn list_snapshots(
    client: &CodewireClient,
    args: ListSnapshotsArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let resp = client
        .list_snapshots(ListSnapshotsRequest {
            org_id: org_id.clone(),
            ..Default::default()
        })
        .await?;
    let snapshots: Vec<Value> = resp.snapshots.iter().map(serialize_snapshot).collect();
    let count = snapshots.len();
    Ok(ToolCallResult::ok(
        format!("Found {count} snapshot(s) in organization {org_id}."),
        json!({
            "organization_id": org_id,
            "snapshots": snapshots,
        }),
    ))
}

pub async fn expose_port(
    client: &CodewireClient,
    args: ExposePortArgs,
) -> Result<ToolCallResult, ToolExecError> {
    if !(1..=65535).contains(&args.port) {
        return Err(ToolExecError::UserFacing(
            "port must be between 1 and 65535".into(),
        ));
    }
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;

    // Idempotent check: reuse an existing port exposure on the same port number.
    let existing = client
        .list_ports(ListPortsRequest {
            org_id: org_id.clone(),
            environment_id: args.sandbox_id.clone(),
            ..Default::default()
        })
        .await?;
    if let Some(found) = existing.ports.into_iter().find(|p| p.port == args.port) {
        return Ok(ToolCallResult::ok(
            format!(
                "Port {} already exposed on sandbox {} ({}).",
                found.port,
                args.sandbox_id,
                found.preview_url.as_deref().unwrap_or("no preview_url")
            ),
            json!({
                "sandbox_id": args.sandbox_id,
                "port_id": found.id,
                "port": found.port,
                "label": found.label,
                "preview_url": found.preview_url,
                "reused": true,
            }),
        ));
    }

    let access = match args.access {
        PortAccessLevel::Public => PortAccess::PORT_ACCESS_PUBLIC,
        PortAccessLevel::OrgMembers => PortAccess::PORT_ACCESS_ORG_MEMBERS,
        PortAccessLevel::Creator => PortAccess::PORT_ACCESS_CREATOR,
    };
    let created = client
        .create_port(CreatePortRequest {
            org_id,
            environment_id: args.sandbox_id.clone(),
            port: args.port,
            label: args.label.unwrap_or_default(),
            access: EnumValue::Known(access),
            ..Default::default()
        })
        .await?;
    let port = created
        .port
        .into_option()
        .ok_or_else(|| ToolExecError::UserFacing("server returned no port".into()))?;
    Ok(ToolCallResult::ok(
        format!(
            "Exposed port {} on sandbox {} ({}).",
            port.port,
            args.sandbox_id,
            port.preview_url.as_deref().unwrap_or("no preview_url")
        ),
        json!({
            "sandbox_id": args.sandbox_id,
            "port_id": port.id,
            "port": port.port,
            "label": port.label,
            "preview_url": port.preview_url,
            "reused": false,
        }),
    ))
}

pub async fn get_sandbox_logs(
    client: &CodewireClient,
    args: GetSandboxLogsArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let max_lines = args
        .max_lines
        .unwrap_or(DEFAULT_LOG_LINES)
        .clamp(1, MAX_LOG_LINES);

    let mut ring: VecDeque<Value> = VecDeque::with_capacity(max_lines);
    let mut total_seen: usize = 0;

    client
        .stream_logs(
            StreamLogsRequest {
                org_id,
                environment_id: args.sandbox_id.clone(),
                follow: false,
                ..Default::default()
            },
            |msg| {
                if let Some(stream_logs_response::Event::Log(log)) = msg.event {
                    total_seen = total_seen.saturating_add(1);
                    if ring.len() == max_lines {
                        ring.pop_front();
                    }
                    ring.push_back(json!({
                        "id": log.id,
                        "phase": log.phase,
                        "status": log.status,
                        "message": log.message,
                    }));
                }
                true
            },
        )
        .await?;

    let logs: Vec<Value> = ring.into_iter().collect();
    let returned = logs.len();
    Ok(ToolCallResult::ok(
        format!(
            "Returned {returned} log entry(ies) for sandbox {} (total seen: {total_seen}).",
            args.sandbox_id
        ),
        json!({
            "sandbox_id": args.sandbox_id,
            "logs": logs,
            "truncated": total_seen > returned,
        }),
    ))
}

fn snapshot_state_label(state: EnumValue<SnapshotState>) -> &'static str {
    match state.as_known() {
        Some(SnapshotState::SNAPSHOT_STATE_CAPTURING) => "capturing",
        Some(SnapshotState::SNAPSHOT_STATE_READY) => "ready",
        Some(SnapshotState::SNAPSHOT_STATE_FAILED) => "failed",
        Some(SnapshotState::SNAPSHOT_STATE_DELETING) => "deleting",
        _ => "unknown",
    }
}

fn serialize_snapshot(s: &Snapshot) -> Value {
    json!({
        "snapshot_id": s.id,
        "organization_id": s.org_id,
        "name": s.name,
        "source_sandbox_id": s.source_environment_id,
        "state": snapshot_state_label(s.state),
        "size_bytes": s.size_bytes,
        "has_live_checkpoint": s.has_live_checkpoint,
        "failure_code": s.failure_code,
    })
}
