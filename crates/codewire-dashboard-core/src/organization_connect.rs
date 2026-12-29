use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    ApiKeyPermissionList, ApiKeyServiceClient, CreateApiKeyRequest, CreateInvitationRequest,
    DeleteApiKeyRequest, GetNestedKvmAccessStatusRequest, InvitationStatus, ListApiKeysRequest,
    ListInvitationsRequest, ListMembersRequest, NestedKvmAccessRequest,
    NestedKvmAccessRequestStatus, OrgInvitation, OrgRole, OrganizationServiceClient,
    RemoveMemberRequest, RequestNestedKvmAccessRequest, RevokeInvitationRequest,
    UpdateApiKeyRequest, UpdateMemberAssignmentsRequest, UpdateMemberRoleRequest,
};
use codewire_server_core::auth::ApiKeyPermission;
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{
    api_key_permissions::canonical_permission_names,
    state::AppState,
    time_display::calendar_datetime,
    transport::BrowserTransport,
    view::{ASSIGNMENTS, ApiKeyRow, InvitationRow, MemberRow},
};

fn transport(state: &AppState, cookie: HeaderValue) -> BrowserTransport {
    BrowserTransport {
        http: state.http.clone(),
        cookie: Some(cookie),
        origin: None,
    }
}

fn client_config(state: &AppState) -> ClientConfig {
    ClientConfig::new(state.api_origin.clone())
        .with_default_timeout(std::time::Duration::from_secs(10))
}

/// The raw invitation capability returned only by CreateInvitation.
/// Diagnostics are deliberately value-blind and list/read models use
/// [`InvitationRow`], which cannot carry this value.
pub struct CreatedInvitation {
    pub token: String,
}

impl std::fmt::Debug for CreatedInvitation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CreatedInvitation")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

pub async fn members(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    include_invitations: bool,
) -> Result<(Vec<MemberRow>, Vec<InvitationRow>), ConnectError> {
    let member_client =
        OrganizationServiceClient::new(transport(state, cookie.clone()), client_config(state));
    let member_response = member_client
        .list_members(ListMembersRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();

    let members = member_response
        .members
        .into_iter()
        .map(|member| {
            let role = role_name(member.role.to_i32());
            let display_name = member
                .name
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| member.email.clone());
            let initial = display_name
                .chars()
                .next()
                .unwrap_or('?')
                .to_ascii_uppercase();
            let selected_assignments = member.assignments;
            let assignments = ASSIGNMENTS
                .iter()
                .copied()
                .filter(|assignment| {
                    selected_assignments
                        .iter()
                        .any(|selected| selected == assignment.value)
                })
                .collect();
            MemberRow {
                id: member.id,
                user_id: member.user_id,
                display_name,
                email: member.email,
                initial,
                role,
                is_owner: role == "Owner",
                assignments,
                selected_assignments,
            }
        })
        .collect();

    if !include_invitations {
        return Ok((members, Vec::new()));
    }

    let invitation_client =
        OrganizationServiceClient::new(transport(state, cookie), client_config(state));
    let invitation_response = invitation_client
        .list_invitations(ListInvitationsRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();

    let invitations = invitation_response
        .invitations
        .into_iter()
        .filter_map(invitation_row)
        .collect();

    Ok((members, invitations))
}

fn invitation_row(invitation: OrgInvitation) -> Option<InvitationRow> {
    if invitation.status.to_i32() != InvitationStatus::Pending as i32 {
        return None;
    }
    Some(InvitationRow {
        id: invitation.id,
        email: invitation.email,
        inviter_name: invitation
            .inviter_name
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| "a team administrator".to_owned()),
        role: role_name(invitation.role.to_i32()),
        expires: invitation
            .expires_at
            .into_option()
            .map(|timestamp| future_time(timestamp.seconds))
            .unwrap_or_else(|| "soon".to_owned()),
    })
}

pub async fn create_invitation(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    email: String,
    role: OrgRole,
    assignments: Vec<String>,
) -> Result<CreatedInvitation, ConnectError> {
    let response = OrganizationServiceClient::new(transport(state, cookie), client_config(state))
        .create_invitation(CreateInvitationRequest {
            org_id,
            email,
            role: role.into(),
            assignments,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(CreatedInvitation {
        token: response.token,
    })
}

pub async fn update_member_role(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    user_id: String,
    role: OrgRole,
) -> Result<(), ConnectError> {
    OrganizationServiceClient::new(transport(state, cookie), client_config(state))
        .update_member_role(UpdateMemberRoleRequest {
            org_id,
            user_id,
            role: role.into(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn update_member_assignments(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    member_id: String,
    assignments: Vec<String>,
) -> Result<(), ConnectError> {
    OrganizationServiceClient::new(transport(state, cookie), client_config(state))
        .update_member_assignments(UpdateMemberAssignmentsRequest {
            org_id,
            member_id,
            assignments,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn remove_member(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    user_id: String,
) -> Result<(), ConnectError> {
    OrganizationServiceClient::new(transport(state, cookie), client_config(state))
        .remove_member(RemoveMemberRequest {
            org_id,
            user_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn revoke_invitation(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    invitation_id: String,
) -> Result<(), ConnectError> {
    OrganizationServiceClient::new(transport(state, cookie), client_config(state))
        .revoke_invitation(RevokeInvitationRequest {
            org_id,
            invitation_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn api_keys(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<Vec<ApiKeyRow>, ConnectError> {
    let response = ApiKeyServiceClient::new(transport(state, cookie), client_config(state))
        .list_api_keys(ListApiKeysRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    let now = unix_now();
    Ok(response
        .api_keys
        .into_iter()
        .map(|key| {
            let disabled = key.disabled_at.is_set();
            let expires_at = key.expires_at.into_option();
            let expired = expires_at
                .as_ref()
                .is_some_and(|timestamp| timestamp.seconds < now);
            let expires = expires_at.map_or_else(
                || "Never".to_owned(),
                |timestamp| calendar_datetime(timestamp.seconds),
            );
            let (status, status_tone) = if disabled {
                ("Disabled", "warning")
            } else if expired {
                ("Expired", "danger")
            } else {
                ("Active", "success")
            };
            let created_by = if !key.created_by_name.trim().is_empty() {
                key.created_by_name
            } else if !key.created_by_email.trim().is_empty() {
                key.created_by_email
            } else {
                "—".to_owned()
            };
            ApiKeyRow {
                id: key.id,
                name: key.name,
                prefix: format!("cw_{}…", key.key_prefix),
                created_by,
                created: key
                    .created_at
                    .into_option()
                    .map(|timestamp| past_time(timestamp.seconds))
                    .unwrap_or_else(|| "—".to_owned()),
                expires,
                last_used: key
                    .last_used_at
                    .into_option()
                    .map(|timestamp| past_time(timestamp.seconds))
                    .unwrap_or_else(|| "Never".to_owned()),
                permissions: key.permissions,
                status,
                status_tone,
                disabled,
                expired,
            }
        })
        .collect())
}

pub struct CreatedOrganizationApiKey {
    pub key: String,
    pub permissions: Vec<String>,
    pub expires: String,
}

pub async fn create_api_key(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    name: String,
    expires_in_days: Option<i32>,
    permissions: Option<&[ApiKeyPermission]>,
) -> Result<CreatedOrganizationApiKey, ConnectError> {
    let response = ApiKeyServiceClient::new(transport(state, cookie), client_config(state))
        .create_api_key(CreateApiKeyRequest {
            org_id,
            name,
            scopes: Vec::new(),
            expires_in_days,
            permissions: permissions
                .map(|selected| ApiKeyPermissionList {
                    names: canonical_permission_names(selected),
                    ..Default::default()
                })
                .into(),
            ..Default::default()
        })
        .await?
        .into_owned();
    let (permissions, expires) = response.api_key.into_option().map_or_else(
        || (Vec::new(), "Never".to_owned()),
        |metadata| {
            let expires = metadata.expires_at.into_option().map_or_else(
                || "Never".to_owned(),
                |value| calendar_datetime(value.seconds),
            );
            (metadata.permissions, expires)
        },
    );
    Ok(CreatedOrganizationApiKey {
        key: response.key,
        permissions,
        expires,
    })
}

pub async fn update_api_key(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    key_id: String,
    disabled: bool,
) -> Result<(), ConnectError> {
    ApiKeyServiceClient::new(transport(state, cookie), client_config(state))
        .update_api_key(UpdateApiKeyRequest {
            org_id,
            key_id,
            disabled: Some(disabled),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn delete_api_key(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    key_id: String,
) -> Result<(), ConnectError> {
    ApiKeyServiceClient::new(transport(state, cookie), client_config(state))
        .delete_api_key(DeleteApiKeyRequest {
            org_id,
            key_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

fn role_name(value: i32) -> &'static str {
    match value {
        1 => "Owner",
        2 => "Admin",
        3 => "Member",
        _ => "Member",
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .unwrap_or_default()
}

pub fn past_time(seconds: i64) -> String {
    let elapsed = unix_now().saturating_sub(seconds);
    if elapsed < 60 {
        "just now".to_owned()
    } else if elapsed < 3_600 {
        format!("{}m ago", elapsed / 60)
    } else if elapsed < 86_400 {
        format!("{}h ago", elapsed / 3_600)
    } else {
        format!("{}d ago", elapsed / 86_400)
    }
}

pub fn future_time(seconds: i64) -> String {
    let remaining = seconds.saturating_sub(unix_now());
    if remaining <= 0 {
        "now".to_owned()
    } else if remaining < 86_400 {
        "in less than a day".to_owned()
    } else {
        format!("in {} days", (remaining + 86_399) / 86_400)
    }
}

#[derive(Debug, Clone)]
pub struct OrgNestedKvmAccessRequestRow {
    pub id: String,
    pub requester_email: String,
    pub reason: String,
    pub status: String,
    pub review_note: String,
    pub created_at: String,
    pub reviewed_at: String,
}

impl OrgNestedKvmAccessRequestRow {
    pub fn status_tone(&self) -> &'static str {
        match self.status.as_str() {
            "approved" => "success",
            "pending" => "warning",
            "denied" | "revoked" => "danger",
            _ => "",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct OrgNestedKvmAccessStatusView {
    pub nested_kvm_enabled: bool,
    pub has_pending_request: bool,
    pub latest_request: Option<OrgNestedKvmAccessRequestRow>,
    pub requests: Vec<OrgNestedKvmAccessRequestRow>,
}

fn nested_kvm_status_label(status: buffa::EnumValue<NestedKvmAccessRequestStatus>) -> String {
    match status.as_known() {
        Some(NestedKvmAccessRequestStatus::NESTED_KVM_ACCESS_REQUEST_STATUS_PENDING) => {
            "pending".to_owned()
        }
        Some(NestedKvmAccessRequestStatus::NESTED_KVM_ACCESS_REQUEST_STATUS_APPROVED) => {
            "approved".to_owned()
        }
        Some(NestedKvmAccessRequestStatus::NESTED_KVM_ACCESS_REQUEST_STATUS_DENIED) => {
            "denied".to_owned()
        }
        Some(NestedKvmAccessRequestStatus::NESTED_KVM_ACCESS_REQUEST_STATUS_REVOKED) => {
            "revoked".to_owned()
        }
        _ => "unknown".to_owned(),
    }
}

fn map_nested_kvm_request(req: NestedKvmAccessRequest) -> OrgNestedKvmAccessRequestRow {
    OrgNestedKvmAccessRequestRow {
        id: req.id,
        requester_email: req
            .requester_email
            .or(req.requester_user_id)
            .unwrap_or_else(|| "Organization admin".to_owned()),
        reason: req.reason,
        status: nested_kvm_status_label(req.status),
        review_note: req.review_note.unwrap_or_default(),
        created_at: req
            .created_at
            .into_option()
            .map(|t| calendar_datetime(t.seconds))
            .unwrap_or_else(|| "—".to_owned()),
        reviewed_at: req
            .reviewed_at
            .into_option()
            .map(|t| calendar_datetime(t.seconds))
            .unwrap_or_else(|| "—".to_owned()),
    }
}

pub async fn get_nested_kvm_access_status(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<OrgNestedKvmAccessStatusView, ConnectError> {
    let client = OrganizationServiceClient::new(transport(state, cookie), client_config(state));
    let response = client
        .get_nested_kvm_access_status(GetNestedKvmAccessStatusRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    let requests: Vec<OrgNestedKvmAccessRequestRow> = response
        .requests
        .into_iter()
        .map(map_nested_kvm_request)
        .collect();
    let has_pending_request = requests.iter().any(|row| row.status == "pending");
    let latest_request = response
        .latest_request
        .into_option()
        .map(map_nested_kvm_request);
    Ok(OrgNestedKvmAccessStatusView {
        nested_kvm_enabled: response.nested_kvm_enabled,
        has_pending_request,
        latest_request,
        requests,
    })
}

pub async fn request_nested_kvm_access(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    reason: &str,
) -> Result<(), ConnectError> {
    let client = OrganizationServiceClient::new(transport(state, cookie), client_config(state));
    client
        .request_nested_kvm_access(RequestNestedKvmAccessRequest {
            org_id: org_id.to_owned(),
            reason: reason.to_owned(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_labels_are_bounded_and_human_readable() {
        let now = unix_now();
        assert_eq!(past_time(now), "just now");
        assert_eq!(past_time(now - 7_200), "2h ago");
        assert_eq!(future_time(now + 172_800), "in 2 days");
    }

    #[test]
    fn invitation_mapping_contains_only_display_metadata() {
        let row = invitation_row(OrgInvitation {
            id: "invitation-1".into(),
            email: "member@example.test".into(),
            role: OrgRole::Member.into(),
            status: InvitationStatus::Pending.into(),
            ..Default::default()
        })
        .expect("pending invitation");
        let diagnostic = format!("{row:?}");
        assert!(diagnostic.contains("member@example.test"));
    }

    #[test]
    fn created_invitation_debug_redacts_one_time_token() {
        let created = CreatedInvitation {
            token: "synthetic-invitation-capability-marker".into(),
        };
        let diagnostic = format!("{created:?}");
        assert!(!diagnostic.contains("synthetic-invitation-capability-marker"));
        assert!(diagnostic.contains("[REDACTED]"));
    }
}
