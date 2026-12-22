use axum::{
    Form, Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse as _, Response},
};
use codewire_proto::codewire::v1::{
    AuditEventKind, EnvironmentDesktopWallpaper, EnvironmentVisibility,
    UpdateEnvironmentNetworkPolicyRequest,
};
use connectrpc::ErrorCode;
use serde::Deserialize;

use super::{
    environments::{
        apply_confidential_visibility, apply_sandbox_visibility_presentation, edit_sources_view,
    },
    organization_governance::{
        action_context_without_rail, connect_page_error, get_context_without_rail,
        mutation_redirect,
    },
    terminal::{canonical_environment_id, terminal_path},
};
use crate::{
    assistant_channels_connect::{self, InboundChannelsView},
    audit_connect::{self, AuditRead},
    environment_connect, environment_sources,
    error::WebError,
    network_policies_connect,
    response::{error_page, login_redirect, render_template},
    security::csrf_cookie_value,
    state::AppState,
    templates::{
        SandboxInboundChannelsTemplate, SandboxNetworkRefusalsTemplate, SandboxSettingsTemplate,
    },
};

pub(super) async fn fragment(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if !canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let path = terminal_path(&slug, &environment_id);
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &path).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let mut environment = match environment_connect::environment(
        &state,
        cookie.clone(),
        &organization.id,
        &environment_id,
    )
    .await
    {
        Ok(environment) => environment,
        Err(error) => return connect_page_error(error, &path, &headers),
    };
    apply_confidential_visibility(&state, &mut environment);
    apply_sandbox_visibility_presentation(
        &dashboard.account_id,
        organization.can_admin,
        &mut environment,
    );
    if !environment.interactive_actions_allowed() {
        return error_page(WebError::Forbidden);
    }
    let can_edit_visibility = environment.can_destroy
        && (environment.created_by == dashboard.account_id
            || (organization.can_admin && environment.is_organization_visible()));
    let (policy_list, tailscale_list, identity_groups, editor) = tokio::join!(
        network_policies_connect::list(&state, cookie.clone(), &organization.id),
        async {
            crate::tailscale_connect::list(&state, cookie.clone(), &organization.id)
                .await
                .ok()
        },
        async {
            crate::sandbox_identity_connect::get_groups(
                &state,
                cookie.clone(),
                &organization.id,
                &environment_id,
            )
            .await
            .ok()
        },
        async {
            if !environment.can_destroy {
                return None;
            }
            let (fields, ()) = tokio::join!(
                environment_sources::options(&state, cookie.clone(), &organization.id),
                environment_connect::hydrate_bound_sources(
                    &state,
                    cookie.clone(),
                    &organization.id,
                    &mut environment,
                ),
            );
            edit_sources_view(&environment, fields)
        },
    );
    let has_personal_sources = environment
        .sources
        .as_ref()
        .is_some_and(|sources| sources.personal || !sources.profile.is_empty());
    render_template(
        StatusCode::OK,
        SandboxSettingsTemplate {
            organization: &organization,
            environment_id: &environment_id,
            environment_resources: &environment.resources,
            editor,
            visibility: environment.visibility,
            can_edit_visibility,
            desktop_wallpaper: environment.desktop_wallpaper,
            has_personal_sources,
            network_selection: &environment.network_policy,
            network_policies: policy_list.ok(),
            tailscale: environment.tailscale.as_ref(),
            tailscale_connections: tailscale_list,
            identity_groups,
            csrf_token: csrf_cookie_value(&headers).unwrap_or_default(),
        },
    )
}

#[derive(Deserialize)]
pub(super) struct PolicySubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    network_policy: String,
}

fn accepts_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("application/json"))
}

pub(super) async fn update_network_policy(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<PolicySubmission>,
) -> Response {
    let want_json = accepts_json(&headers);
    if !canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return if want_json {
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "ok": false, "error": "Sandbox not found." })),
            )
                .into_response()
        } else {
            error_page(WebError::NotFound)
        };
    }
    let path = terminal_path(&slug, &environment_id);
    let (_, organization, cookie) = match action_context_without_rail(
        &state,
        &headers,
        &slug,
        &form.csrf,
        path.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => {
            if want_json {
                let status = if response.status().is_redirection() {
                    StatusCode::UNAUTHORIZED
                } else {
                    response.status()
                };
                let error = if status == StatusCode::UNAUTHORIZED {
                    "unauthenticated"
                } else {
                    "The network policy could not be saved. Open Edit again to review the current policy."
                };
                return (
                    status,
                    Json(serde_json::json!({ "ok": false, "error": error })),
                )
                    .into_response();
            }
            return response;
        }
    };
    let selected_policy = form.network_policy;
    let request = UpdateEnvironmentNetworkPolicyRequest {
        org_id: organization.id,
        environment_id,
        network_policy: selected_policy.clone(),
        ..Default::default()
    };
    match network_policies_connect::update_sandbox(&state, cookie, request).await {
        Ok(()) if want_json => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "network_policy": selected_policy,
                "message": "Network policy saved.",
            })),
        )
            .into_response(),
        Ok(()) => mutation_redirect(path, "network-policy-updated", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated && want_json => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "unauthenticated" })),
        )
            .into_response(),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(_) if want_json => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({
                "ok": false,
                "error": "The network policy could not be saved. Open Edit again to review the current policy.",
            })),
        )
            .into_response(),
        Err(_) => mutation_redirect(path, "", "network-policy-change-failed", &headers),
    }
}

const RECENT_REFUSALS_WINDOW_SECONDS: i64 = 7 * 86_400;
const RECENT_REFUSALS_LIMIT: u32 = 20;
const RECENT_REFUSALS_SHOWN: usize = 10;

fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

pub(super) async fn network_refusals_fragment(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if !canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let path = terminal_path(&slug, &environment_id);
    let (_, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &path).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let read = AuditRead {
        kinds: vec![AuditEventKind::AUDIT_EVENT_KIND_REFUSED],
        since_seconds: now_seconds().saturating_sub(RECENT_REFUSALS_WINDOW_SECONDS),
        limit: RECENT_REFUSALS_LIMIT,
        cursor: String::new(),
    };
    let (unavailable, error, rows) =
        match audit_connect::list(&state, cookie, &organization.id, &environment_id, &read).await {
            Ok(response) => (
                false,
                "",
                super::sandbox_audit::view::refusal_rows(
                    &response,
                    organization.can_admin,
                    RECENT_REFUSALS_SHOWN,
                ),
            ),
            Err(error) if error.code == ErrorCode::Unimplemented => (true, "", Vec::new()),
            Err(error) if error.code == ErrorCode::DeadlineExceeded => {
                (false, "Reading recent refusals took too long.", Vec::new())
            }
            Err(error)
                if matches!(
                    error.code,
                    ErrorCode::Unauthenticated | ErrorCode::NotFound | ErrorCode::PermissionDenied
                ) =>
            {
                return connect_page_error(error, &path, &headers);
            }
            Err(_) => (false, "Recent refusals could not be loaded.", Vec::new()),
        };
    render_template(
        StatusCode::OK,
        SandboxNetworkRefusalsTemplate {
            organization: &organization,
            environment_id: &environment_id,
            unavailable,
            error,
            rows: &rows,
            csrf_token: csrf_cookie_value(&headers).unwrap_or_default(),
        },
    )
}

#[derive(Deserialize)]
pub(super) struct AllowRefusalSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    policy: String,
    revision: u32,
    target: String,
}

pub(super) async fn allow_network_refusal(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<AllowRefusalSubmission>,
) -> Response {
    let want_json = accepts_json(&headers);
    if !canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return if want_json {
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "ok": false, "error": "Sandbox not found." })),
            )
                .into_response()
        } else {
            error_page(WebError::NotFound)
        };
    }
    let path = terminal_path(&slug, &environment_id);
    let (_, organization, cookie) = match action_context_without_rail(
        &state,
        &headers,
        &slug,
        &form.csrf,
        path.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => {
            if want_json {
                let status = if response.status().is_redirection() {
                    StatusCode::UNAUTHORIZED
                } else {
                    response.status()
                };
                let error = if status == StatusCode::UNAUTHORIZED {
                    "unauthenticated"
                } else {
                    "The policy could not be changed. Try again."
                };
                return (
                    status,
                    Json(serde_json::json!({ "ok": false, "error": error })),
                )
                    .into_response();
            }
            return response;
        }
    };
    if !organization.can_admin {
        return if want_json {
            (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "Only an organization owner or admin can change network policies.",
                })),
            )
                .into_response()
        } else {
            mutation_redirect(path, "", "not-authorized", &headers)
        };
    }
    let Some(rule) = super::sandbox_audit::rule(&form.target) else {
        return if want_json {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "The policy could not be changed. Try again.",
                })),
            )
                .into_response()
        } else {
            mutation_redirect(path, "", "network-policy-change-failed", &headers)
        };
    };
    let result = network_policies_connect::update(
        &state,
        cookie.clone(),
        &organization.id,
        &form.policy,
        &[rule],
        &[],
        form.revision,
    )
    .await;
    match result {
        Ok(()) if want_json => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "message": "Allowed. New refusals of it stop once the Sandbox enforces the new revision.",
            })),
        )
            .into_response(),
        Ok(()) => mutation_redirect(path, "network-policy-updated", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated && want_json => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "unauthenticated" })),
        )
            .into_response(),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(_) => {
            let current =
                network_policies_connect::get(&state, cookie, &organization.id, &form.policy)
                    .await
                    .map(|detail| detail.policy.revision);
            let conflict = current.is_ok_and(|current| current != form.revision);
            if want_json {
                let (status, error) = if conflict {
                    (
                        StatusCode::CONFLICT,
                        "The policy changed since this list was read. Look again before allowing.",
                    )
                } else {
                    (
                        StatusCode::BAD_GATEWAY,
                        "The policy could not be changed. Try again.",
                    )
                };
                (status, Json(serde_json::json!({ "ok": false, "error": error }))).into_response()
            } else {
                mutation_redirect(
                    path,
                    "",
                    if conflict {
                        "revision"
                    } else {
                        "network-policy-change-failed"
                    },
                    &headers,
                )
            }
        }
    }
}

pub(super) async fn inbound_channels_fragment(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if !canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let path = terminal_path(&slug, &environment_id);
    let (_, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &path).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.assistant_channels {
        return error_page(WebError::Forbidden);
    }
    let channels = match assistant_channels_connect::get_environment_inbound_channels(
        &state,
        cookie,
        &organization.id,
        &environment_id,
    )
    .await
    {
        Ok(channels) => channels,
        Err(_) => InboundChannelsView::disabled_default(environment_id.clone()),
    };
    render_template(
        StatusCode::OK,
        SandboxInboundChannelsTemplate {
            organization: &organization,
            environment_id: &environment_id,
            channels: &channels,
            csrf_token: csrf_cookie_value(&headers).unwrap_or_default(),
        },
    )
}

#[derive(Deserialize)]
pub(super) struct InboundChannelsSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    agent: String,
    #[serde(default)]
    wake_on_event: Option<String>,
    #[serde(default)]
    gmail_enabled: Option<String>,
    #[serde(default)]
    gmail_filter: String,
    #[serde(default)]
    slack_enabled: Option<String>,
    #[serde(default)]
    slack_channel_ids: String,
    #[serde(default)]
    messaging_enabled: Option<String>,
    #[serde(default)]
    messaging_default: Option<String>,
    #[serde(default)]
    messaging_allowed_senders: String,
    #[serde(default)]
    messaging_webhook_secret: String,
}

pub(super) async fn update_inbound_channels(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<InboundChannelsSubmission>,
) -> Response {
    if !canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let path = terminal_path(&slug, &environment_id);
    let (_, organization, cookie) = match action_context_without_rail(
        &state,
        &headers,
        &slug,
        &form.csrf,
        path.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !organization.assistant_channels {
        return error_page(WebError::Forbidden);
    }
    let view = InboundChannelsView {
        environment_id: environment_id.clone(),
        enabled: form.enabled.is_some(),
        agent: if form.agent.is_empty() {
            "claude".to_owned()
        } else {
            form.agent
        },
        wake_on_event: form.wake_on_event.is_some(),
        gmail_enabled: form.gmail_enabled.is_some(),
        gmail_filter: form.gmail_filter,
        slack_enabled: form.slack_enabled.is_some(),
        slack_channel_ids: form.slack_channel_ids,
        messaging_enabled: form.messaging_enabled.is_some(),
        messaging_allowed_senders: form.messaging_allowed_senders,
        messaging_webhook_path: String::new(),
        messaging_webhook_secret_configured: false,
        messaging_verified_sender: String::new(),
        messaging_default: form.messaging_default.is_some(),
    };
    match assistant_channels_connect::set_environment_inbound_channels(
        &state,
        cookie,
        &organization.id,
        &view,
        &form.messaging_webhook_secret,
    )
    .await
    {
        Ok(_) => mutation_redirect(path, "inbound-channels-updated", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(_) => mutation_redirect(path, "", "inbound-channels-change-failed", &headers),
    }
}

#[derive(Deserialize)]
pub(super) struct VisibilitySubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    visibility: String,
}

pub(super) async fn update_visibility(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<VisibilitySubmission>,
) -> Response {
    if !canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let path = terminal_path(&slug, &environment_id);
    let (_, organization, cookie) = match action_context_without_rail(
        &state,
        &headers,
        &slug,
        &form.csrf,
        path.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let visibility = match form.visibility.trim() {
        "private" => EnvironmentVisibility::Private,
        "organization" => EnvironmentVisibility::Organization,
        _ => return mutation_redirect(path, "", "visibility-change-failed", &headers),
    };
    match environment_connect::set_visibility(
        &state,
        cookie,
        organization.id,
        environment_id,
        visibility,
    )
    .await
    {
        Ok(_) => mutation_redirect(path, "visibility-updated", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => {
            mutation_redirect(path, "", "visibility-not-authorized", &headers)
        }
        Err(_) => mutation_redirect(path, "", "visibility-change-failed", &headers),
    }
}

#[derive(Deserialize)]
pub(super) struct DesktopWallpaperSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    desktop_wallpaper: String,
}

pub(super) async fn update_desktop_wallpaper(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<DesktopWallpaperSubmission>,
) -> Response {
    if !canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let path = terminal_path(&slug, &environment_id);
    let (_, organization, cookie) = match action_context_without_rail(
        &state,
        &headers,
        &slug,
        &form.csrf,
        path.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let desktop_wallpaper = match form.desktop_wallpaper.trim() {
        "anime" => EnvironmentDesktopWallpaper::Anime,
        "black" => EnvironmentDesktopWallpaper::Black,
        _ => return mutation_redirect(path, "", "desktop-wallpaper-change-failed", &headers),
    };
    match environment_connect::set_desktop_wallpaper(
        &state,
        cookie,
        organization.id,
        environment_id,
        desktop_wallpaper,
    )
    .await
    {
        Ok(_) => mutation_redirect(path, "desktop-wallpaper-updated", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => {
            mutation_redirect(path, "", "desktop-wallpaper-not-authorized", &headers)
        }
        Err(_) => mutation_redirect(path, "", "desktop-wallpaper-change-failed", &headers),
    }
}

#[derive(Deserialize)]
pub(super) struct IdentityGroupGrantSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    group: String,
    #[serde(default)]
    ttl_seconds: String,
}

pub(super) async fn grant_identity_group(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<IdentityGroupGrantSubmission>,
) -> Response {
    if !canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let path = terminal_path(&slug, &environment_id);
    let (_, organization, cookie) = match action_context_without_rail(
        &state,
        &headers,
        &slug,
        &form.csrf,
        path.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !organization.can_admin {
        return mutation_redirect(path, "", "identity-groups-not-authorized", &headers);
    }
    let group = form.group.trim();
    if group.is_empty() || group.len() > 63 {
        return mutation_redirect(path, "", "identity-group-invalid", &headers);
    }
    let ttl_raw = form.ttl_seconds.trim();
    let ttl_seconds = if ttl_raw.is_empty() {
        None
    } else {
        match ttl_raw.parse::<u32>() {
            Ok(seconds) if (60..=86_400).contains(&seconds) => Some(seconds),
            _ => return mutation_redirect(path, "", "identity-group-invalid", &headers),
        }
    };
    match crate::sandbox_identity_connect::grant_group(
        &state,
        cookie,
        &organization.id,
        &environment_id,
        group,
        ttl_seconds,
    )
    .await
    {
        Ok(()) => mutation_redirect(path, "identity-group-granted", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => {
            mutation_redirect(path, "", "identity-groups-not-authorized", &headers)
        }
        Err(error) if error.code == ErrorCode::InvalidArgument => {
            mutation_redirect(path, "", "identity-group-invalid", &headers)
        }
        Err(_) => mutation_redirect(path, "", "identity-group-change-failed", &headers),
    }
}

#[derive(Deserialize)]
pub(super) struct IdentityGroupRevokeSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    group: String,
}

pub(super) async fn revoke_identity_group(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<IdentityGroupRevokeSubmission>,
) -> Response {
    if !canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let path = terminal_path(&slug, &environment_id);
    let (_, organization, cookie) = match action_context_without_rail(
        &state,
        &headers,
        &slug,
        &form.csrf,
        path.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !organization.can_admin {
        return mutation_redirect(path, "", "identity-groups-not-authorized", &headers);
    }
    let group = form.group.trim();
    if group.is_empty() || group.len() > 63 {
        return mutation_redirect(path, "", "identity-group-invalid", &headers);
    }
    match crate::sandbox_identity_connect::revoke_group(
        &state,
        cookie,
        &organization.id,
        &environment_id,
        group,
    )
    .await
    {
        Ok(()) => mutation_redirect(path, "identity-group-revoked", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => {
            mutation_redirect(path, "", "identity-groups-not-authorized", &headers)
        }
        Err(_) => mutation_redirect(path, "", "identity-group-change-failed", &headers),
    }
}

#[cfg(test)]
mod tests {
    use askama::Template as _;
    use axum::{
        Json, Router,
        http::{StatusCode, header},
        response::IntoResponse as _,
        routing::any,
    };
    use buffa::Message as _;
    use codewire_proto::codewire::v1::{
        ListEnvironmentsResponse, ListOrganizationsResponse, OrgRole, Organization,
        OrganizationMembership,
    };

    use crate::{templates::SandboxSettingsTemplate, view::OrganizationContext};

    const ORIGIN: &str = "https://dashboard.synthetic.invalid";
    const ORG: &str = "00000000-0000-4000-8000-000000000002";
    const ENV_ID: &str = "00000000-0000-4000-8000-000000000005";
    const CSRF: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    struct TestServer {
        origin: String,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn serve(router: Router) -> TestServer {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        TestServer { origin, task }
    }

    fn config(upstream: &str) -> crate::Config {
        crate::Config {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            runtime_mode: crate::RuntimeMode::CurrentThread,
            public_origin: ORIGIN.into(),
            api_origin: upstream.parse().unwrap(),
            credential_origin: upstream.parse().unwrap(),
            identity_origin_string: upstream.into(),
            browser_api_origin: ORIGIN.into(),
            billing_origin: upstream.parse().unwrap(),
            docs_root: std::path::PathBuf::new(),
            confidential_storage_enabled: false,
            turnstile_site_key: String::new(),
            github_app_slug: String::new(),
            github_app_client_id: String::new(),
            support_email: None,
            updates_site: None,
            analytics: None,
        }
    }

    #[test]
    fn sandbox_settings_template_formats_builtin_network_policy_labels() {
        let organization = OrganizationContext {
            id: ORG.into(),
            name: "Synthetic".into(),
            slug: "synthetic".into(),
            can_admin: true,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
            environments_url: "/synthetic/".into(),
            presets_url: "/synthetic/presets/".into(),
            secrets_url: "/synthetic/secrets/".into(),
            api_keys_url: "/synthetic/api-keys/".into(),
            members_url: "/synthetic/members/".into(),
            billing_url: "/synthetic/billing/".into(),
            i18n: Default::default(),
        };
        for (wire, expected) in [
            ("", "Hosted default"),
            ("hosted-default", "Hosted default"),
            ("open", "Open"),
            ("web", "Web"),
            ("locked", "Locked"),
            ("custom-policy", "custom-policy"),
        ] {
            let html = SandboxSettingsTemplate {
                organization: &organization,
                environment_id: ENV_ID,
                environment_resources: "2 vCPU · 4 GiB · 20 GiB",
                editor: None,
                visibility: "private",
                can_edit_visibility: true,
                desktop_wallpaper: "anime",
                has_personal_sources: false,
                network_selection: wire,
                network_policies: None,
                tailscale: None,
                tailscale_connections: None,
                identity_groups: None,
                csrf_token: CSRF,
            }
            .render()
            .expect("sandbox settings template");
            assert!(
                html.contains(&format!("data-workspace-network-summary>{expected}</span>")),
                "wire value `{wire}` should render `{expected}`, got:\n{html}"
            );
            // Resources, Privacy, Network policy, and Ports appear in order; Tailscale
            // stays hidden while the organization has not opted in.
            let at = |marker: &str| {
                html.find(marker)
                    .unwrap_or_else(|| panic!("missing {marker}"))
            };
            let order = [
                at("data-workspace-detail-open=\"resources\""),
                at("data-workspace-detail-open=\"privacy\""),
                at("data-workspace-detail-open=\"wallpaper\""),
                at("data-workspace-detail-open=\"network\""),
                at("data-workspace-detail-open=\"ports\""),
                at("data-workspace-detail=\"resources\" hidden"),
                at("data-workspace-detail=\"privacy\""),
                at("data-workspace-detail=\"wallpaper\" hidden"),
                at("data-workspace-detail=\"network\" hidden"),
                at("data-workspace-detail=\"ports\" hidden"),
                at("id=\"sandbox-ports-content\""),
            ];
            assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{order:?}");
            assert!(html.contains("data-workspace-detail-open=\"tailscale\""));
            assert!(html.contains("data-workspace-detail=\"tailscale\" hidden"));
            assert_eq!(
                html.matches("data-workspace-detail-back aria-label=\"Back to Sandbox settings\"")
                    .count(),
                6
            );
            assert!(html.contains("data-workspace-ports-summary>Loading preview ports…</span>"));
        }
    }

    #[tokio::test]
    async fn update_network_policy_validates_slug_and_redirects_to_login_on_unauthenticated() {
        let upstream = serve(Router::new().fallback(any(|request: axum::extract::Request| async move {
            let path = request.uri().path().to_owned();
            if path == "/api/auth/get-session" {
                return Json(serde_json::json!({"user": {"id": "synthetic-account", "email": "synthetic@example.test", "two_factor_enabled": true}})).into_response();
            }
            if path.ends_with("/UpdateEnvironmentNetworkPolicy") {
                return (
                    StatusCode::UNAUTHORIZED,
                    [(header::CONTENT_TYPE, "application/json")],
                    r#"{"code":"unauthenticated","message":"session expired"}"#,
                )
                    .into_response();
            }
            let bytes = if path.ends_with("/ListOrganizations") {
                ListOrganizationsResponse {
                    organizations: vec![OrganizationMembership {
                        organization: Some(Organization {
                            id: ORG.into(),
                            name: "Synthetic".into(),
                            slug: "synthetic".into(),
                            ..Default::default()
                        })
                        .into(),
                        role: OrgRole::Admin.into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ListEnvironments") {
                ListEnvironmentsResponse::default().encode_to_vec()
            } else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/proto")],
                bytes,
            )
                .into_response()
        })))
        .await;

        let dashboard = serve(crate::app(config(&upstream.origin))).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();

        let bad_slug = client
            .post(format!(
                "{}/BAD_SLUG/{ENV_ID}/_actions/network-policy",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[("_csrf", CSRF), ("network_policy", "web")])
            .send()
            .await
            .unwrap();
        assert_eq!(bad_slug.status(), StatusCode::NOT_FOUND);

        let expired = client
            .post(format!(
                "{}/synthetic/{ENV_ID}/_actions/network-policy",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[("_csrf", CSRF), ("network_policy", "web")])
            .send()
            .await
            .unwrap();
        assert_eq!(expired.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            expired
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(format!("/login?return_to=%2Fsynthetic%2F{ENV_ID}%2F").as_str())
        );
    }

    #[tokio::test]
    async fn update_network_policy_returns_json_without_reload_or_org_inventory() {
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let recorded = calls.clone();
        let upstream = serve(Router::new().fallback(any(move |request: axum::extract::Request| {
            let calls = recorded.clone();
            async move {
                let path = request.uri().path().to_owned();
                calls.lock().unwrap().push(path.clone());
                if path == "/api/auth/get-session" {
                    return Json(serde_json::json!({"user": {"id": "synthetic-account", "email": "synthetic@example.test", "two_factor_enabled": true}})).into_response();
                }
                if path.ends_with("/UpdateEnvironmentNetworkPolicy") {
                    return (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/proto")],
                        Vec::<u8>::new(),
                    )
                        .into_response();
                }
                let bytes = if path.ends_with("/ListOrganizations") {
                    ListOrganizationsResponse {
                        organizations: vec![OrganizationMembership {
                            organization: Some(Organization {
                                id: ORG.into(),
                                name: "Synthetic".into(),
                                slug: "synthetic".into(),
                                ..Default::default()
                            })
                            .into(),
                            role: OrgRole::Admin.into(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }
                    .encode_to_vec()
                } else {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                };
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/proto")],
                    bytes,
                )
                    .into_response()
            }
        })))
        .await;

        let dashboard = serve(crate::app(config(&upstream.origin))).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();

        let saved = client
            .post(format!(
                "{}/synthetic/{ENV_ID}/_actions/network-policy",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(header::ACCEPT, "application/json")
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[("_csrf", CSRF), ("network_policy", "web")])
            .send()
            .await
            .unwrap();
        assert_eq!(saved.status(), StatusCode::OK);
        let body: serde_json::Value = saved.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(true));
        assert_eq!(body["network_policy"], serde_json::json!("web"));
        let recorded_calls = calls.lock().unwrap().clone();
        assert!(
            !recorded_calls
                .iter()
                .any(|path| path.ends_with("/ListEnvironments")),
            "updating network policy must not list org environments: {recorded_calls:?}"
        );
    }

    #[test]
    fn sandbox_settings_gates_inbound_channels_on_org_flag() {
        let mut organization = OrganizationContext {
            id: ORG.into(),
            name: "Synthetic".into(),
            slug: "synthetic".into(),
            can_admin: true,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
            tailscale: false,
            environments_url: "/synthetic/".into(),
            presets_url: "/synthetic/presets/".into(),
            secrets_url: "/synthetic/secrets/".into(),
            api_keys_url: "/synthetic/api-keys/".into(),
            members_url: "/synthetic/members/".into(),
            billing_url: "/synthetic/billing/".into(),
            i18n: Default::default(),
        };
        let disabled_html = SandboxSettingsTemplate {
            organization: &organization,
            environment_id: ENV_ID,
            environment_resources: "2 vCPU · 4 GiB · 20 GiB",
            editor: None,
            visibility: "private",
            can_edit_visibility: true,
            desktop_wallpaper: "anime",
            has_personal_sources: false,
            network_selection: "hosted-default",
            network_policies: None,
            tailscale: None,
            tailscale_connections: None,
            identity_groups: None,
            csrf_token: CSRF,
        }
        .render()
        .expect("sandbox settings template");
        assert!(!disabled_html.contains("data-workspace-detail=\"inbound-channels\""));
        assert!(!disabled_html.contains("_fragments/inbound-channels"));

        organization.assistant_channels = true;
        let enabled_html = SandboxSettingsTemplate {
            organization: &organization,
            environment_id: ENV_ID,
            environment_resources: "2 vCPU · 4 GiB · 20 GiB",
            editor: None,
            visibility: "private",
            can_edit_visibility: true,
            desktop_wallpaper: "anime",
            has_personal_sources: false,
            network_selection: "hosted-default",
            network_policies: None,
            tailscale: None,
            tailscale_connections: None,
            identity_groups: None,
            csrf_token: CSRF,
        }
        .render()
        .expect("sandbox settings template");
        assert!(enabled_html.contains("data-workspace-detail=\"inbound-channels\""));
        assert!(enabled_html.contains("_fragments/inbound-channels"));

        let fragment_html = crate::templates::SandboxInboundChannelsTemplate {
            organization: &organization,
            environment_id: ENV_ID,
            channels: &crate::assistant_channels_connect::InboundChannelsView::disabled_default(
                ENV_ID.to_owned(),
            ),
            csrf_token: CSRF,
        }
        .render()
        .expect("inbound channels fragment template");
        assert!(fragment_html.contains("Enable inbound channels for this Sandbox"));
        assert!(fragment_html.contains("cw-checkbox"));
    }

    #[tokio::test]
    async fn update_visibility_calls_rpc_and_redirects_with_status() {
        let upstream = serve(Router::new().fallback(any(|request: axum::extract::Request| async move {
            let path = request.uri().path().to_owned();
            if path == "/api/auth/get-session" {
                return Json(serde_json::json!({"user": {"id": "synthetic-account", "email": "synthetic@example.test", "two_factor_enabled": true}})).into_response();
            }
            let bytes = if path.ends_with("/ListOrganizations") {
                ListOrganizationsResponse {
                    organizations: vec![OrganizationMembership {
                        organization: Some(Organization {
                            id: ORG.into(),
                            name: "Synthetic".into(),
                            slug: "synthetic".into(),
                            ..Default::default()
                        })
                        .into(),
                        role: OrgRole::Admin.into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ListEnvironments") {
                ListEnvironmentsResponse::default().encode_to_vec()
            } else if path.ends_with("/SetEnvironmentVisibility") {
                codewire_proto::codewire::v1::SetEnvironmentVisibilityResponse {
                    visibility: codewire_proto::codewire::v1::EnvironmentVisibility::Organization
                        .into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/proto")],
                bytes,
            )
                .into_response()
        })))
        .await;

        let dashboard = serve(crate::app(config(&upstream.origin))).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();

        let ok = client
            .post(format!(
                "{}/synthetic/{ENV_ID}/_actions/visibility",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[("_csrf", CSRF), ("visibility", "organization")])
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            ok.headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(format!("/synthetic/{ENV_ID}/?message=visibility-updated").as_str())
        );

        let invalid = client
            .post(format!(
                "{}/synthetic/{ENV_ID}/_actions/visibility",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[("_csrf", CSRF), ("visibility", "public")])
            .send()
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            invalid
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(format!("/synthetic/{ENV_ID}/?error=visibility-change-failed").as_str())
        );
    }

    #[test]
    fn sandbox_settings_renders_identity_groups_with_expiry_and_admin_controls() {
        let mut organization = OrganizationContext {
            id: ORG.into(),
            name: "Synthetic".into(),
            slug: "synthetic".into(),
            can_admin: true,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
            tailscale: false,
            environments_url: "/synthetic/".into(),
            presets_url: "/synthetic/presets/".into(),
            secrets_url: "/synthetic/secrets/".into(),
            api_keys_url: "/synthetic/api-keys/".into(),
            members_url: "/synthetic/members/".into(),
            billing_url: "/synthetic/billing/".into(),
            i18n: Default::default(),
        };
        let groups = crate::sandbox_identity_connect::EnvironmentIdentityGroupsView {
            grants: vec![crate::sandbox_identity_connect::IdentityGroupGrantRow {
                group: "k8s-dev-admin".into(),
                is_expiring: true,
                expires_at_display: "2026-12-13 14:00 UTC".into(),
                granted_by: "user-admin".into(),
            }],
            version: 2,
        };
        let admin_html = SandboxSettingsTemplate {
            organization: &organization,
            environment_id: ENV_ID,
            environment_resources: "2 vCPU · 4 GiB · 20 GiB",
            editor: None,
            visibility: "private",
            can_edit_visibility: true,
            desktop_wallpaper: "anime",
            has_personal_sources: false,
            network_selection: "hosted-default",
            network_policies: None,
            tailscale: None,
            tailscale_connections: None,
            identity_groups: Some(groups.clone()),
            csrf_token: CSRF,
        }
        .render()
        .expect("admin identity groups template");
        assert!(admin_html.contains("data-workspace-detail-open=\"identity-groups\""));
        assert!(admin_html.contains("k8s-dev-admin"));
        assert!(admin_html.contains("Expires 2026-12-13 14:00 UTC"));
        assert!(admin_html.contains("_actions/identity-groups/grant"));
        assert!(admin_html.contains("_actions/identity-groups/revoke"));
        assert!(admin_html.contains("/synthetic/identity-audit/?environment_id="));

        organization.can_admin = false;
        let member_html = SandboxSettingsTemplate {
            organization: &organization,
            environment_id: ENV_ID,
            environment_resources: "2 vCPU · 4 GiB · 20 GiB",
            editor: None,
            visibility: "private",
            can_edit_visibility: false,
            desktop_wallpaper: "anime",
            has_personal_sources: false,
            network_selection: "hosted-default",
            network_policies: None,
            tailscale: None,
            tailscale_connections: None,
            identity_groups: Some(groups),
            csrf_token: CSRF,
        }
        .render()
        .expect("member identity groups template");
        assert!(member_html.contains("k8s-dev-admin"));
        assert!(!member_html.contains("_actions/identity-groups/grant"));
        assert!(!member_html.contains("_actions/identity-groups/revoke"));
    }

    #[tokio::test]
    async fn grant_and_revoke_identity_group_enforce_admin_and_ttl() {
        let is_admin = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let is_admin_router = is_admin.clone();
        let upstream = serve(Router::new().fallback(any(
            move |request: axum::extract::Request| {
                let is_admin = is_admin_router.clone();
                async move {
                    let path = request.uri().path().to_owned();
                    if path == "/api/auth/get-session" {
                        return Json(serde_json::json!({
                            "user": {
                                "id": "synthetic-account",
                                "email": "synthetic@example.test",
                                "two_factor_enabled": true
                            }
                        }))
                        .into_response();
                    }
                    let bytes = if path.ends_with("/ListOrganizations") {
                        let role = if is_admin.load(std::sync::atomic::Ordering::SeqCst) {
                            OrgRole::Admin
                        } else {
                            OrgRole::Member
                        };
                        ListOrganizationsResponse {
                            organizations: vec![OrganizationMembership {
                                organization: Some(Organization {
                                    id: ORG.into(),
                                    name: "Synthetic".into(),
                                    slug: "synthetic".into(),
                                    ..Default::default()
                                })
                                .into(),
                                role: role.into(),
                                ..Default::default()
                            }],
                            ..Default::default()
                        }
                        .encode_to_vec()
                    } else if path.ends_with("/GrantEnvironmentIdentityGroup") {
                        codewire_proto::codewire::v1::GrantEnvironmentIdentityGroupResponse {
                            changed: true,
                            ..Default::default()
                        }
                        .encode_to_vec()
                    } else if path.ends_with("/RevokeEnvironmentIdentityGroup") {
                        codewire_proto::codewire::v1::RevokeEnvironmentIdentityGroupResponse {
                            changed: true,
                            ..Default::default()
                        }
                        .encode_to_vec()
                    } else {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    };
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/proto")],
                        bytes,
                    )
                        .into_response()
                }
            },
        )))
        .await;

        let dashboard = serve(crate::app(config(&upstream.origin))).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();

        // Non-admin member is refused before hitting orchestration.
        let denied = client
            .post(format!(
                "{}/synthetic/{ENV_ID}/_actions/identity-groups/grant",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[
                ("_csrf", CSRF),
                ("group", "k8s-dev-admin"),
                ("ttl_seconds", "7200"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            denied
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(format!("/synthetic/{ENV_ID}/?error=identity-groups-not-authorized").as_str())
        );

        // Org admin with valid TTL succeeds, and out-of-range TTL is refused.
        is_admin.store(true, std::sync::atomic::Ordering::SeqCst);
        let bad_ttl = client
            .post(format!(
                "{}/synthetic/{ENV_ID}/_actions/identity-groups/grant",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[
                ("_csrf", CSRF),
                ("group", "k8s-dev-admin"),
                ("ttl_seconds", "999999"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad_ttl
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(format!("/synthetic/{ENV_ID}/?error=identity-group-invalid").as_str())
        );

        let granted = client
            .post(format!(
                "{}/synthetic/{ENV_ID}/_actions/identity-groups/grant",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[
                ("_csrf", CSRF),
                ("group", "k8s-dev-admin"),
                ("ttl_seconds", "7200"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(
            granted
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(format!("/synthetic/{ENV_ID}/?message=identity-group-granted").as_str())
        );

        let revoked = client
            .post(format!(
                "{}/synthetic/{ENV_ID}/_actions/identity-groups/revoke",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[("_csrf", CSRF), ("group", "k8s-dev-admin")])
            .send()
            .await
            .unwrap();
        assert_eq!(
            revoked
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(format!("/synthetic/{ENV_ID}/?message=identity-group-revoked").as_str())
        );
    }

    #[test]
    fn sandbox_network_refusals_template_renders_allow_create_from_locked_ask_and_empty_states() {
        use crate::routes::sandbox_audit::view::{Fragment, Offer, Row};
        use crate::templates::SandboxNetworkRefusalsTemplate;

        let organization = OrganizationContext::from_row(&crate::view::OrganizationRow {
            id: ORG.into(),
            name: "Synthetic".into(),
            slug: "synthetic".into(),
            billing_plan: "none".into(),
            role: "Admin",
            can_admin: true,
            url: "/synthetic/".into(),
            joined: String::new(),
            only_owner: false,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
        });
        let row = |id: &str, offer: Offer| Row {
            id: id.into(),
            kind: "refused",
            label: "Refused",
            tone: "warning",
            time: Fragment::Time {
                iso: "2026-11-23T14:38:00Z".into(),
                text: "14:38".into(),
            },
            sentence: vec![
                Fragment::Text("Refused ".into()),
                Fragment::Code("pypi.org:443".into()),
                Fragment::Text(" (tcp)".into()),
            ],
            details: vec![vec![Fragment::Text("name not allowed".into())]],
            offer,
        };

        let rows = vec![
            row(
                "aud_allow",
                Offer::Allow {
                    policy: "docs".into(),
                    revision: 2,
                    target: "pypi.org:443".into(),
                    host: "pypi.org".into(),
                    port: "443".into(),
                },
            ),
            row(
                "aud_locked",
                Offer::CreateFromLocked {
                    target: "crates.io:443".into(),
                    host: "crates.io".into(),
                    port: "443".into(),
                },
            ),
            row(
                "aud_ask",
                Offer::Ask {
                    target: "docs.rs:443".into(),
                },
            ),
            row("aud_done", Offer::AllowedSince(3)),
        ];
        let html = SandboxNetworkRefusalsTemplate {
            organization: &organization,
            environment_id: ENV_ID,
            unavailable: false,
            error: "",
            rows: &rows,
            csrf_token: CSRF,
        }
        .render()
        .expect("render refusals fragment");
        assert!(html.contains("Recent refusals"));
        assert!(html.contains(&format!(
            r#"action="/synthetic/{ENV_ID}/_actions/network-refusals/allow""#
        )));
        assert!(html.contains("data-workspace-network-refusal-allow"));
        assert!(html.contains(
            r#"href="/synthetic/network-policies/?create=1&amp;target=crates.io&amp;ports=443">Make a policy from locked with crates.io:443</a>"#
        ));
        assert!(html.contains("Ask an owner or admin to allow docs.rs:443"));
        assert!(html.contains("Allowed since rev 3"));

        let empty_html = SandboxNetworkRefusalsTemplate {
            organization: &organization,
            environment_id: ENV_ID,
            unavailable: false,
            error: "",
            rows: &[],
            csrf_token: CSRF,
        }
        .render()
        .expect("render empty refusals");
        assert!(empty_html.contains("Nothing refused in the last 7 days."));

        let unavailable_html = SandboxNetworkRefusalsTemplate {
            organization: &organization,
            environment_id: ENV_ID,
            unavailable: true,
            error: "",
            rows: &[],
            csrf_token: CSRF,
        }
        .render()
        .expect("render unavailable refusals");
        assert!(unavailable_html.contains("Recent refusals aren't available on this server yet."));
    }

    #[test]
    fn network_refusals_fragment_renders_make_policy_from_locked_from_audit_response() {
        use crate::templates::SandboxNetworkRefusalsTemplate;
        use codewire_proto::codewire::v1::{
            AuditActor, AuditEnvironment, AuditEvent, AuditEventKind, AuditPolicyRevision,
            AuditProtocol, AuditRefusal, AuditSandbox, ListAuditEventsResponse,
        };

        let organization = OrganizationContext::from_row(&crate::view::OrganizationRow {
            id: ORG.into(),
            name: "Synthetic".into(),
            slug: "synthetic".into(),
            billing_plan: "none".into(),
            role: "Admin",
            can_admin: true,
            url: "/synthetic/".into(),
            joined: String::new(),
            only_owner: false,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
        });
        let response = ListAuditEventsResponse {
            environment: Some(AuditEnvironment {
                id: ENV_ID.into(),
                name: "locked-box".into(),
                deleted: false,
                ..Default::default()
            })
            .into(),
            policy: Some(AuditPolicyRevision {
                name: "locked".into(),
                revision: 0,
                ..Default::default()
            })
            .into(),
            events: vec![
                AuditEvent {
                    id: "aud_locked_ip".into(),
                    kind: AuditEventKind::AUDIT_EVENT_KIND_REFUSED.into(),
                    first: Some(buffa_types::Timestamp::from_unix(1_763_899_200, 0)).into(),
                    count: 1,
                    actor: Some(AuditActor {
                        actor: Some(AuditSandbox::default().into()),
                        ..Default::default()
                    })
                    .into(),
                    detail: Some(
                        AuditRefusal {
                            destination: String::new(),
                            address: "203.0.113.14".into(),
                            port: Some(443),
                            protocol: AuditProtocol::AUDIT_PROTOCOL_TCP.into(),
                            reason: "address_not_allowed".into(),
                            source: "network".into(),
                            policy: "locked".into(),
                            revision: 0,
                            ..Default::default()
                        }
                        .into(),
                    ),
                    ..Default::default()
                },
                AuditEvent {
                    id: "aud_locked_host".into(),
                    kind: AuditEventKind::AUDIT_EVENT_KIND_REFUSED.into(),
                    first: Some(buffa_types::Timestamp::from_unix(1_763_899_100, 0)).into(),
                    count: 1,
                    actor: Some(AuditActor {
                        actor: Some(AuditSandbox::default().into()),
                        ..Default::default()
                    })
                    .into(),
                    detail: Some(
                        AuditRefusal {
                            destination: "crates.io".into(),
                            port: Some(443),
                            protocol: AuditProtocol::AUDIT_PROTOCOL_TCP.into(),
                            reason: "name_not_allowed".into(),
                            source: "network".into(),
                            policy: "locked".into(),
                            revision: 0,
                            ..Default::default()
                        }
                        .into(),
                    ),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let admin_rows = super::super::sandbox_audit::view::refusal_rows(&response, true, 5);
        let admin_html = SandboxNetworkRefusalsTemplate {
            organization: &organization,
            environment_id: ENV_ID,
            unavailable: false,
            error: "",
            rows: &admin_rows,
            csrf_token: CSRF,
        }
        .render()
        .expect("render admin locked refusals");
        assert!(admin_html.contains(
            r#"href="/synthetic/network-policies/?create=1&amp;target=203.0.113.14&amp;ports=443">Make a policy from locked with 203.0.113.14:443</a>"#
        ));
        assert!(admin_html.contains(
            r#"href="/synthetic/network-policies/?create=1&amp;target=crates.io&amp;ports=443">Make a policy from locked with crates.io:443</a>"#
        ));

        let member_rows = super::super::sandbox_audit::view::refusal_rows(&response, false, 5);
        let member_html = SandboxNetworkRefusalsTemplate {
            organization: &organization,
            environment_id: ENV_ID,
            unavailable: false,
            error: "",
            rows: &member_rows,
            csrf_token: CSRF,
        }
        .render()
        .expect("render member locked refusals");
        assert!(!member_html.contains("Make a policy from locked"));
        assert!(member_html.contains("Ask an owner or admin to allow 203.0.113.14:443"));
        assert!(member_html.contains("Ask an owner or admin to allow crates.io:443"));
    }

    #[tokio::test]
    async fn allow_network_refusal_enforces_csrf_origin_admin_role_and_returns_json() {
        use codewire_proto::codewire::v1::{GetNetworkPolicyResponse, NetworkPolicy};
        let role = std::sync::Arc::new(std::sync::Mutex::new(OrgRole::Member));
        let fail_conflict = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let role_for_server = role.clone();
        let conflict_for_server = fail_conflict.clone();
        let upstream = serve(Router::new().fallback(any(move |request: axum::extract::Request| {
            let role = role_for_server.clone();
            let fail_conflict = conflict_for_server.clone();
            async move {
                let path = request.uri().path().to_owned();
                if path == "/api/auth/get-session" {
                    return Json(serde_json::json!({"user": {"id": "synthetic-account", "email": "synthetic@example.test", "two_factor_enabled": true}})).into_response();
                }
                if path.ends_with("/ListOrganizations") {
                    let current_role = *role.lock().unwrap();
                    let bytes = ListOrganizationsResponse {
                        organizations: vec![OrganizationMembership {
                            organization: Some(Organization {
                                id: ORG.into(),
                                name: "Synthetic".into(),
                                slug: "synthetic".into(),
                                ..Default::default()
                            })
                            .into(),
                            role: current_role.into(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }
                    .encode_to_vec();
                    return (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/proto")],
                        bytes,
                    )
                        .into_response();
                }
                if path.ends_with("/UpdateNetworkPolicy") {
                    if fail_conflict.load(std::sync::atomic::Ordering::SeqCst) {
                        return (
                            StatusCode::PRECONDITION_FAILED,
                            [(header::CONTENT_TYPE, "application/json")],
                            r#"{"code":"failed_precondition","message":"stale revision"}"#,
                        )
                            .into_response();
                    }
                    return (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/proto")],
                        Vec::<u8>::new(),
                    )
                        .into_response();
                }
                if path.ends_with("/GetNetworkPolicy") {
                    let bytes = GetNetworkPolicyResponse {
                        policy: Some(NetworkPolicy {
                            id: "pol-1".into(),
                            name: "docs".into(),
                            revision: 5,
                            ..Default::default()
                        })
                        .into(),
                        hosted_policies_enforced: true,
                        ..Default::default()
                    }
                    .encode_to_vec();
                    return (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/proto")],
                        bytes,
                    )
                        .into_response();
                }
                StatusCode::SERVICE_UNAVAILABLE.into_response()
            }
        })))
        .await;

        let dashboard = serve(crate::app(config(&upstream.origin))).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();
        let url = format!(
            "{}/synthetic/{ENV_ID}/_actions/network-refusals/allow",
            dashboard.origin
        );

        // Wrong Origin is refused before touching upstream.
        let bad_origin = client
            .post(&url)
            .header(header::ORIGIN, "https://evil.example")
            .header(header::ACCEPT, "application/json")
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[
                ("_csrf", CSRF),
                ("policy", "docs"),
                ("revision", "2"),
                ("target", "pypi.org:443"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

        // Member cannot edit policies.
        let member = client
            .post(&url)
            .header(header::ORIGIN, ORIGIN)
            .header(header::ACCEPT, "application/json")
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[
                ("_csrf", CSRF),
                ("policy", "docs"),
                ("revision", "2"),
                ("target", "pypi.org:443"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(member.status(), StatusCode::FORBIDDEN);

        // Admin succeeds and gets JSON without reload.
        *role.lock().unwrap() = OrgRole::Admin;
        let allowed = client
            .post(&url)
            .header(header::ORIGIN, ORIGIN)
            .header(header::ACCEPT, "application/json")
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[
                ("_csrf", CSRF),
                ("policy", "docs"),
                ("revision", "2"),
                ("target", "pypi.org:443"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(allowed.status(), StatusCode::OK);
        let body: serde_json::Value = allowed.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(true));

        // Stale revision returns 409 Conflict.
        fail_conflict.store(true, std::sync::atomic::Ordering::SeqCst);
        let conflict = client
            .post(&url)
            .header(header::ORIGIN, ORIGIN)
            .header(header::ACCEPT, "application/json")
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[
                ("_csrf", CSRF),
                ("policy", "docs"),
                ("revision", "2"),
                ("target", "pypi.org:443"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
    }
}
