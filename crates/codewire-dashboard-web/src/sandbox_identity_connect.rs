//! Dashboard Connect adapter for `SandboxIdentityService` (#7467).

use axum::http::HeaderValue;
use buffa_types::Duration as ProtoDuration;
use codewire_proto::codewire::v1::{
    EnvironmentIdentityGroupGrant, GetEnvironmentIdentityGroupsRequest,
    GrantEnvironmentIdentityGroupRequest, IdentityAuditLogEntry, ListIdentityAuditLogsRequest,
    RevokeEnvironmentIdentityGroupRequest, SandboxIdentityServiceClient,
};
use connectrpc::{ConnectError, client::ClientConfig};
use time::OffsetDateTime;

use crate::{state::AppState, transport::BrowserTransport};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityGroupGrantRow {
    pub(crate) group: String,
    pub(crate) is_expiring: bool,
    pub(crate) expires_at_display: String,
    pub(crate) granted_by: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EnvironmentIdentityGroupsView {
    pub(crate) grants: Vec<IdentityGroupGrantRow>,
    pub(crate) version: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityAuditRow {
    pub(crate) id: String,
    pub(crate) occurred: String,
    pub(crate) action: String,
    pub(crate) actor: String,
    pub(crate) environment_id: String,
    pub(crate) group: String,
    pub(crate) operation: String,
    pub(crate) expires_at: String,
    pub(crate) metadata: String,
    pub(crate) has_metadata: bool,
}

fn client(state: &AppState, cookie: HeaderValue) -> SandboxIdentityServiceClient<BrowserTransport> {
    SandboxIdentityServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone())
            .with_default_timeout(std::time::Duration::from_secs(10)),
    )
}

fn format_timestamp(ts: Option<&buffa_types::Timestamp>) -> String {
    const FMT: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[year]-[month]-[day] [hour]:[minute] UTC");
    ts.and_then(|value| OffsetDateTime::from_unix_timestamp(value.seconds).ok())
        .and_then(|dt| dt.format(FMT).ok())
        .unwrap_or_default()
}

fn map_grant(grant: EnvironmentIdentityGroupGrant) -> IdentityGroupGrantRow {
    let expires_at_display = format_timestamp(grant.expires_at.as_option());
    IdentityGroupGrantRow {
        group: grant.group,
        is_expiring: !expires_at_display.is_empty(),
        expires_at_display,
        granted_by: grant.granted_by,
    }
}

pub(crate) async fn get_groups(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    environment_id: &str,
) -> Result<EnvironmentIdentityGroupsView, ConnectError> {
    let response = client(state, cookie)
        .get_environment_identity_groups(GetEnvironmentIdentityGroupsRequest {
            org_id: org_id.to_owned(),
            environment_id: environment_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    let stored = response.groups.into_option().unwrap_or_default();
    let grants = if !stored.grants.is_empty() {
        stored.grants.into_iter().map(map_grant).collect()
    } else {
        stored
            .groups
            .into_iter()
            .map(|group| IdentityGroupGrantRow {
                group,
                is_expiring: false,
                expires_at_display: String::new(),
                granted_by: String::new(),
            })
            .collect()
    };
    Ok(EnvironmentIdentityGroupsView {
        grants,
        version: stored.version,
    })
}

pub(crate) async fn grant_group(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    environment_id: &str,
    group: &str,
    ttl_seconds: Option<u32>,
) -> Result<(), ConnectError> {
    let _ = client(state, cookie)
        .grant_environment_identity_group(GrantEnvironmentIdentityGroupRequest {
            org_id: org_id.to_owned(),
            environment_id: environment_id.to_owned(),
            group: group.to_owned(),
            ttl: ttl_seconds
                .map(|seconds| ProtoDuration::from_secs(i64::from(seconds)))
                .into(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn revoke_group(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    environment_id: &str,
    group: &str,
) -> Result<(), ConnectError> {
    let _ = client(state, cookie)
        .revoke_environment_identity_group(RevokeEnvironmentIdentityGroupRequest {
            org_id: org_id.to_owned(),
            environment_id: environment_id.to_owned(),
            group: group.to_owned(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn list_audit_logs(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    environment_id: &str,
    action: &str,
    offset: i32,
) -> Result<Vec<IdentityAuditRow>, ConnectError> {
    let response = client(state, cookie)
        .list_identity_audit_logs(ListIdentityAuditLogsRequest {
            org_id: org_id.to_owned(),
            environment_id: environment_id.to_owned(),
            action: action.to_owned(),
            limit: 50,
            offset,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.entries.into_iter().map(map_audit_entry).collect())
}

fn map_audit_entry(entry: IdentityAuditLogEntry) -> IdentityAuditRow {
    let actor = if !entry.actor_email.is_empty() {
        entry.actor_email
    } else if !entry.actor_user_id.is_empty() {
        entry.actor_user_id
    } else {
        "—".to_owned()
    };
    let metadata = if entry.metadata_json.is_empty() {
        String::new()
    } else {
        serde_json::from_str::<serde_json::Value>(&entry.metadata_json)
            .ok()
            .and_then(|value| serde_json::to_string_pretty(&value).ok())
            .unwrap_or(entry.metadata_json)
    };
    let has_metadata = !metadata.is_empty();
    IdentityAuditRow {
        id: entry.id,
        occurred: format_timestamp(entry.timestamp.as_option()),
        action: entry.action,
        actor,
        environment_id: entry.environment_id,
        group: entry.group,
        operation: entry.operation,
        expires_at: format_timestamp(entry.expires_at.as_option()),
        metadata,
        has_metadata,
    }
}
