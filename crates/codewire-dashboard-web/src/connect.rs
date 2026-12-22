use std::time::Duration;

use axum::http::HeaderValue;
use codewire_proto::codewire::{
    console::v1::{
        AccountServiceClient, DeleteAccountRequest, GetAccountDeletionPlanRequest,
        GetAccountDeletionPlanResponse, GetGitIdentityRequest, UpdateGitIdentityRequest,
    },
    v1::{
        AcceptInvitationRequest, CreateOrganizationRequest, GetInvitationByTokenRequest,
        ListMyInvitationsRequest, ListOrganizationsRequest, OrgInvitation,
        OrganizationServiceClient,
    },
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{
    dependency::{DependencyResult, PageDependency, resolve_connect},
    error::WebError,
    state::AppState,
    transport::BrowserTransport,
    view::{InvitationView, OrganizationFormView, OrganizationRow, SettingsData},
};

fn transport(state: &AppState, cookie: Option<HeaderValue>) -> BrowserTransport {
    BrowserTransport {
        http: state.http.clone(),
        cookie,
        origin: None,
    }
}

fn client_config(state: &AppState) -> ClientConfig {
    ClientConfig::new(state.api_origin.clone()).with_default_timeout(Duration::from_secs(10))
}

pub(crate) async fn organizations(
    state: &AppState,
    cookie: HeaderValue,
) -> Result<Vec<OrganizationRow>, WebError> {
    let key = crate::singleflight::cookie_flight_key(cookie.as_bytes());
    state
        .organizations_flight
        .run(key, || {
            let cookie = cookie.clone();
            async move {
                let client = OrganizationServiceClient::new(
                    transport(state, Some(cookie)),
                    client_config(state),
                );
                let response = client
                    .list_organizations(ListOrganizationsRequest::default())
                    .await
                    .map_err(|err| {
                        crate::singleflight::CoalescedError::from(&WebError::Connect(err))
                    })?
                    .into_owned();

                Ok(response
                    .organizations
                    .into_iter()
                    .filter_map(|membership| {
                        let organization = membership.organization.into_option()?;
                        let role = role_name(membership.role.to_i32());
                        Some(OrganizationRow {
                            id: organization.id,
                            name: organization.name,
                            slug: organization.slug.clone(),
                            role,
                            can_admin: matches!(role, "Owner" | "Admin")
                                || membership
                                    .assignments
                                    .iter()
                                    .any(|assignment| assignment == "super_admin"),
                            billing_plan: membership.billing_plan,
                            url: format!("/{}/", organization.slug),
                            joined: joined_date(
                                membership.joined_at.into_option().map(|at| at.seconds),
                            ),
                            only_owner: membership.only_owner,
                            agent_chat: organization.agent_chat,
                            automations: organization.automations,
                            gvisor_environments: organization.gvisor_environments,
                            tailscale: organization.tailscale,
                            cloud_activation_pending: organization.cloud_activation_pending,
                            assistant_channels: organization.assistant_channels,
                            artifacts: organization.artifacts,
                            mesh_inbox: organization.mesh_inbox,
                            otel_export: organization.otel_export,
                        })
                    })
                    .collect())
            }
        })
        .await
        .map_err(WebError::from)
}

/// "Nov 13, 2026" for the account page (#4519); empty when unknown.
fn joined_date(seconds: Option<i64>) -> String {
    const FMT: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[month repr:short] [day padding:none], [year]");
    seconds
        .and_then(|seconds| time::OffsetDateTime::from_unix_timestamp(seconds).ok())
        .and_then(|at| at.format(FMT).ok())
        .unwrap_or_default()
}

pub(crate) async fn create_organization(
    state: &AppState,
    cookie: HeaderValue,
    form: &OrganizationFormView,
) -> Result<(), ConnectError> {
    let client =
        OrganizationServiceClient::new(transport(state, Some(cookie)), client_config(state));
    client
        .create_organization(CreateOrganizationRequest {
            name: form.name.clone(),
            slug: form.slug.clone(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// An invitation's public page view by either kind of token (#3840). The
/// browser's `X-Forwarded-For` goes along so the platform's per-address limit
/// counts the visitor, not the dashboard.
pub(crate) async fn invitation(
    state: &AppState,
    token: String,
    forwarded_for: Option<HeaderValue>,
) -> Result<InvitationView, WebError> {
    let transport = crate::transport::ForwardingTransport {
        inner: transport(state, None),
        forwarded_for,
    };
    let client = OrganizationServiceClient::new(transport, client_config(state));
    let response = client
        .get_invitation_by_token(GetInvitationByTokenRequest {
            token,
            ..Default::default()
        })
        .await
        .map_err(WebError::Connect)?
        .into_owned();
    let invitation = response
        .invitation
        .into_option()
        .ok_or_else(|| WebError::Connect(ConnectError::not_found("invitation not found")))?;
    Ok(InvitationView {
        organization_name: invitation.org_name,
        email: invitation.email,
        inviter_name: invitation
            .inviter_name
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "A team administrator".to_owned()),
        role: role_name(invitation.role.to_i32()),
        expires_at: invitation
            .expires_at
            .into_option()
            .map_or(0, |expires_at| expires_at.seconds),
    })
}

pub(crate) async fn accept_invitation(
    state: &AppState,
    cookie: HeaderValue,
    token: String,
) -> Result<(), ConnectError> {
    let client =
        OrganizationServiceClient::new(transport(state, Some(cookie)), client_config(state));
    client
        .accept_invitation(AcceptInvitationRequest {
            token,
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// Pages of ListMyInvitations read before the list stops. An account has
/// few pending invitations; the bound only keeps a misbehaving page token from
/// looping.
const MY_INVITATION_PAGES: usize = 10;

/// The caller's pending, unexpired invitations. The platform returns none
/// while the caller's email address is unverified.
pub(crate) async fn my_invitations(
    state: &AppState,
    cookie: HeaderValue,
) -> Result<Vec<OrgInvitation>, ConnectError> {
    let client =
        OrganizationServiceClient::new(transport(state, Some(cookie)), client_config(state));
    let mut invitations = Vec::new();
    let mut page_token = String::new();
    for _ in 0..MY_INVITATION_PAGES {
        let response = client
            .list_my_invitations(ListMyInvitationsRequest {
                page_token,
                ..Default::default()
            })
            .await?
            .into_owned();
        invitations.extend(response.invitations);
        if response.next_page_token.is_empty() {
            break;
        }
        page_token = response.next_page_token;
    }
    Ok(invitations)
}

/// Accept one of the caller's own invitations by its id, with no token: the
/// platform matches the caller's verified email address to the invitation's.
/// Returns the organization joined.
pub(crate) async fn accept_invitation_by_id(
    state: &AppState,
    cookie: HeaderValue,
    invitation_id: String,
) -> Result<String, ConnectError> {
    let client =
        OrganizationServiceClient::new(transport(state, Some(cookie)), client_config(state));
    let response = client
        .accept_invitation(AcceptInvitationRequest {
            invitation_id,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.org_id)
}

pub(crate) async fn settings_data(
    state: &AppState,
    cookie: HeaderValue,
) -> Result<SettingsData, WebError> {
    let account = AccountServiceClient::new(transport(state, Some(cookie)), client_config(state));
    let identity = account
        .get_git_identity(GetGitIdentityRequest::default())
        .await;
    let identity = resolve_connect(
        PageDependency::SettingsGitIdentity,
        identity.map(|response| response.into_owned()),
    )
    .map_err(WebError::Connect)?;
    let (identity, git_identity_available) = match identity {
        DependencyResult::Available(identity) => (identity, true),
        DependencyResult::Unavailable => (Default::default(), false),
    };
    let identity = identity.git_identity.into_option().unwrap_or_default();
    Ok(SettingsData {
        git_identity_available,
        git_name: identity.git_name,
        git_email: identity.git_email,
    })
}

pub(crate) async fn update_git_identity(
    state: &AppState,
    cookie: HeaderValue,
    git_name: String,
    git_email: String,
) -> Result<(), ConnectError> {
    AccountServiceClient::new(transport(state, Some(cookie)), client_config(state))
        .update_git_identity(UpdateGitIdentityRequest {
            git_name: Some(git_name),
            git_email: Some(git_email),
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// What deleting the caller's account would delete, keep and refuse (#3679).
pub(crate) async fn account_deletion_plan(
    state: &AppState,
    cookie: HeaderValue,
) -> Result<GetAccountDeletionPlanResponse, ConnectError> {
    Ok(
        AccountServiceClient::new(transport(state, Some(cookie)), client_config(state))
            .get_account_deletion_plan(GetAccountDeletionPlanRequest::default())
            .await?
            .into_owned(),
    )
}

/// Disable the caller's account and start its deletion (#3679).
pub(crate) async fn delete_account(
    state: &AppState,
    cookie: HeaderValue,
    confirm_email: String,
) -> Result<(), ConnectError> {
    AccountServiceClient::new(transport(state, Some(cookie)), client_config(state))
        .delete_account(DeleteAccountRequest {
            confirm_email,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) fn role_name(value: i32) -> &'static str {
    match value {
        1 => "Owner",
        2 => "Admin",
        3 => "Member",
        _ => "Member",
    }
}

#[cfg(test)]
mod tests {
    use super::joined_date;

    /// The account page's join date is a UTC calendar date without a
    /// leading zero, and nothing when the server sent none (#4519).
    #[test]
    fn a_join_date_reads_as_a_utc_day_or_nothing() {
        // 2026-11-13T23:59:59Z: still the 13th, in any viewer's zone.
        assert_eq!(joined_date(Some(1_794_614_399)), "Nov 13, 2026");
        assert_eq!(joined_date(Some(1_793_491_200)), "Nov 1, 2026");
        assert_eq!(joined_date(None), "");
        assert_eq!(joined_date(Some(i64::MAX)), "");
    }
}
