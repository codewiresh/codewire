use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
};
use codewire_proto::codewire::v1::OrgRole;
use codewire_server_core::auth::ApiKeyPermission;
use connectrpc::{ConnectError, ErrorCode};
use serde::Deserialize;

use crate::{
    api_key_permissions::default_permissions,
    error::WebError,
    organization_connect,
    response::{
        HTMX_REQUEST, error_page, login_redirect, redirect, render_page, render_template,
        two_factor_redirect,
    },
    routes::dashboard::dashboard_shell_view,
    security::{
        canonical_cookie, csrf_cookie, page_csrf_token, request_has_same_origin, valid_csrf_token,
        with_csrf_cookie,
    },
    state::AppState,
    templates::{
        OrganizationApiKeysContentTemplate, OrganizationApiKeysTemplate,
        OrganizationMembersContentTemplate, OrganizationMembersTemplate,
    },
    view::{
        API_KEY_PERMISSION_OPTIONS, ASSIGNMENTS, ApiKeyCreateSubmission, ApiKeyFilterView,
        ApiKeyFormView, ApiKeyIdSubmission, ApiKeyToggleSubmission, ApiKeysPageView, DashboardView,
        EVERY_KEY_REACH, InvitationIdSubmission, InviteFormView, InviteSubmission,
        MemberIdSubmission, MemberRoleSubmission, MembersPageView, OrganizationContext,
        RemoveMemberSubmission, bad_request_fields,
    },
};

#[derive(Debug, Default, Deserialize)]
pub(super) struct OrganizationQuery {
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    search: String,
    #[serde(default)]
    status: String,
}

pub(super) async fn members_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<OrganizationQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = members_path(&slug);
    let mut timing = crate::server_timing::ServerTiming::start();
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    timing.mark("shell");
    let (members, invitations) = match organization_connect::members(
        &state,
        cookie,
        &organization.id,
        organization.can_admin,
    )
    .await
    {
        Ok(data) => data,
        Err(error) => return connect_page_error(error, &continuation, &headers),
    };
    timing.mark("reads");
    let token = page_csrf_token(&headers);
    let page = MembersPageView {
        members,
        invitations,
        assignment_options: &ASSIGNMENTS,
        invite_form: InviteFormView::default(),
        csrf_token: token.clone(),
        one_time_invitation_url: String::new(),
        has_one_time_invitation: false,
        message: members_message(&query.message).to_owned(),
        error: members_error(&query.error).to_owned(),
    };
    let mut response = with_csrf_cookie(
        render_page(OrganizationMembersTemplate {
            view: &dashboard,
            organization: &organization,
            page: &page,
            active_tab: "members",
        }),
        csrf_cookie(&state.public_origin, &token),
    );
    timing.apply(&mut response);
    response
}

pub(super) async fn invite_member(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<InviteSubmission>,
) -> Response {
    let (dashboard, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        members_path(&slug),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !organization.can_admin {
        return mutation_redirect(members_path(&slug), "", "not-authorized", &headers);
    }

    let assignments = submission.assignments();
    let mut form = InviteFormView {
        email: submission.email.trim().to_lowercase(),
        role: submission.role.clone(),
        assignments: assignments.clone(),
        expanded: true,
        ..Default::default()
    };
    if form.email.is_empty() || form.email.len() > 320 || !form.email.contains('@') {
        form.email_error = "Enter a valid email address".to_owned();
    }
    let role = match form.role.as_str() {
        "member" => Some(OrgRole::Member),
        "admin" => Some(OrgRole::Admin),
        _ => {
            form.role_error = "Choose Member or Admin".to_owned();
            None
        }
    };
    if form.has_errors() {
        return render_members_form_error(
            &state,
            &headers,
            dashboard,
            organization,
            cookie,
            form,
            &submission.csrf,
        )
        .await;
    }

    let result = organization_connect::create_invitation(
        &state,
        cookie.clone(),
        organization.id.clone(),
        form.email.clone(),
        role.expect("validated invitation role"),
        assignments,
    )
    .await;
    match result {
        Ok(created) if created.token.is_empty() => error_page(WebError::Connect(
            ConnectError::internal("empty invitation token"),
        )),
        Ok(created) => {
            let one_time_invitation_url = invitation_url(&state.public_origin, &created.token);
            let (members, invitations) = organization_connect::members(
                &state,
                cookie,
                &organization.id,
                organization.can_admin,
            )
            .await
            .unwrap_or_default();
            let token = page_csrf_token(&headers);
            let page = MembersPageView {
                members,
                invitations,
                assignment_options: &ASSIGNMENTS,
                invite_form: InviteFormView::default(),
                csrf_token: token.clone(),
                one_time_invitation_url,
                has_one_time_invitation: true,
                message: String::new(),
                error: String::new(),
            };
            let response = if headers.contains_key(HTMX_REQUEST) {
                render_template(
                    StatusCode::OK,
                    OrganizationMembersContentTemplate {
                        organization: &organization,
                        page: &page,
                    },
                )
            } else {
                render_page(OrganizationMembersTemplate {
                    view: &dashboard,
                    organization: &organization,
                    page: &page,
                    active_tab: "members",
                })
            };
            with_csrf_cookie(response, csrf_cookie(&state.public_origin, &token))
        }
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&members_path(&slug), &headers)
        }
        Err(error) => {
            apply_invite_error(&mut form, &error);
            render_members_form_error(
                &state,
                &headers,
                dashboard,
                organization,
                cookie,
                form,
                &submission.csrf,
            )
            .await
        }
    }
}

pub(super) async fn update_role(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<MemberRoleSubmission>,
) -> Response {
    let (_, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        members_path(&slug),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !organization.can_admin || !valid_identifier(&submission.user_id) {
        return mutation_redirect(members_path(&slug), "", "not-authorized", &headers);
    }
    let role = match submission.role.as_str() {
        "member" => OrgRole::Member,
        "admin" => OrgRole::Admin,
        _ => return mutation_redirect(members_path(&slug), "", "invalid", &headers),
    };
    let result = organization_connect::update_member_role(
        &state,
        cookie,
        organization.id,
        submission.user_id,
        role,
    )
    .await;
    mutation_result(&headers, &slug, result, "role-updated")
}

pub(super) async fn update_assignments(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<MemberIdSubmission>,
) -> Response {
    let (_, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        members_path(&slug),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !organization.can_admin || !valid_identifier(&submission.member_id) {
        return mutation_redirect(members_path(&slug), "", "not-authorized", &headers);
    }
    let assignments = submission.assignments();
    let result = organization_connect::update_member_assignments(
        &state,
        cookie,
        organization.id,
        submission.member_id,
        assignments,
    )
    .await;
    mutation_result(&headers, &slug, result, "assignments-updated")
}

pub(super) async fn remove_member(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<RemoveMemberSubmission>,
) -> Response {
    let (_, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        members_path(&slug),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !organization.can_admin || !valid_identifier(&submission.user_id) {
        return mutation_redirect(members_path(&slug), "", "not-authorized", &headers);
    }
    let result =
        organization_connect::remove_member(&state, cookie, organization.id, submission.user_id)
            .await;
    mutation_result(&headers, &slug, result, "member-removed")
}

pub(super) async fn revoke_invitation(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<InvitationIdSubmission>,
) -> Response {
    let (_, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        members_path(&slug),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !organization.can_admin || !valid_identifier(&submission.invitation_id) {
        return mutation_redirect(members_path(&slug), "", "not-authorized", &headers);
    }
    let result = organization_connect::revoke_invitation(
        &state,
        cookie,
        organization.id,
        submission.invitation_id,
    )
    .await;
    mutation_result(&headers, &slug, result, "invitation-revoked")
}

pub(super) async fn api_keys_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<OrganizationQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = api_keys_path(&slug);
    let mut timing = crate::server_timing::ServerTiming::start();
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    timing.mark("shell");
    let keys = match organization_connect::api_keys(&state, cookie, &organization.id).await {
        Ok(keys) => keys,
        Err(error) => return connect_page_error(error, &continuation, &headers),
    };
    timing.mark("reads");
    let token = page_csrf_token(&headers);
    let page = ApiKeysPageView {
        keys,
        filter: ApiKeyFilterView::new(&query.search, &query.status),
        form: ApiKeyFormView::for_role(organization.can_admin),
        permission_options: &API_KEY_PERMISSION_OPTIONS,
        every_key_reach: EVERY_KEY_REACH,
        csrf_token: token.clone(),
        one_time_key: String::new(),
        one_time_permissions: Vec::new(),
        one_time_expires: String::new(),
        has_one_time_key: false,
        message: api_keys_message(&query.message).to_owned(),
        error: api_keys_error(&query.error).to_owned(),
    };
    let mut response = with_csrf_cookie(
        render_page(OrganizationApiKeysTemplate {
            view: &dashboard,
            organization: &organization,
            page: &page,
            active_tab: "api-keys",
        }),
        csrf_cookie(&state.public_origin, &token),
    );
    timing.apply(&mut response);
    response
}

pub(super) async fn create_api_key(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<ApiKeyCreateSubmission>,
) -> Response {
    let (dashboard, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        api_keys_path(&slug),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let parsed_permissions = submission.parsed_permissions();
    let retained_permissions = match &parsed_permissions {
        Ok(Some(selected)) => selected.clone(),
        _ => default_permissions(organization.can_admin),
    };
    let mut form = ApiKeyFormView {
        name: submission.name.trim().to_owned(),
        expiration: submission.expiration.clone(),
        permissions: retained_permissions,
        expanded: true,
        ..Default::default()
    };
    if form.name.is_empty() || form.name.len() > 128 {
        form.name_error = "Name is required and must be at most 128 characters".to_owned();
    }
    let expires_in_days = match form.expiration.as_str() {
        "never" => None,
        "30" => Some(30),
        "60" => Some(60),
        "90" => Some(90),
        _ => {
            form.expiration_error = "Choose a supported expiration".to_owned();
            None
        }
    };
    let requested_manage_members = parsed_permissions
        .as_ref()
        .ok()
        .and_then(|selected| selected.as_ref())
        .is_some_and(|selected| selected.contains(&ApiKeyPermission::ManageMembers));
    if parsed_permissions.is_err() {
        form.permissions_error = "Choose supported API key permissions.".to_owned();
    } else if !organization.can_admin && requested_manage_members {
        form.permissions_error =
            "Only organization owners and admins can grant manage:members.".to_owned();
    }
    if form.has_errors() {
        return render_api_key_form_error(
            &state,
            &headers,
            dashboard,
            organization,
            cookie,
            form,
            &submission.csrf,
        )
        .await;
    }

    let permissions = parsed_permissions.expect("validated permissions");
    let created = match organization_connect::create_api_key(
        &state,
        cookie.clone(),
        organization.id.clone(),
        form.name.clone(),
        expires_in_days,
        permissions.as_deref(),
    )
    .await
    {
        Ok(created) if !created.key.is_empty() => created,
        Ok(_) => return error_page(WebError::Connect(ConnectError::internal("empty API key"))),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            return login_redirect(&api_keys_path(&slug), &headers);
        }
        Err(error) => {
            apply_api_key_error(&mut form, &error);
            return render_api_key_form_error(
                &state,
                &headers,
                dashboard,
                organization,
                cookie,
                form,
                &submission.csrf,
            )
            .await;
        }
    };
    let keys = organization_connect::api_keys(&state, cookie, &organization.id)
        .await
        .unwrap_or_default();
    let token = page_csrf_token(&headers);
    let page = ApiKeysPageView {
        keys,
        filter: ApiKeyFilterView::default(),
        form: ApiKeyFormView::for_role(organization.can_admin),
        permission_options: &API_KEY_PERMISSION_OPTIONS,
        every_key_reach: EVERY_KEY_REACH,
        csrf_token: token.clone(),
        one_time_key: created.key,
        one_time_permissions: created.permissions,
        one_time_expires: created.expires,
        has_one_time_key: true,
        message: String::new(),
        error: String::new(),
    };
    let response = if headers.contains_key(HTMX_REQUEST) {
        render_template(
            StatusCode::OK,
            OrganizationApiKeysContentTemplate {
                organization: &organization,
                page: &page,
            },
        )
    } else {
        render_page(OrganizationApiKeysTemplate {
            view: &dashboard,
            organization: &organization,
            page: &page,
            active_tab: "api-keys",
        })
    };
    with_csrf_cookie(response, csrf_cookie(&state.public_origin, &token))
}

pub(super) async fn toggle_api_key(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<ApiKeyToggleSubmission>,
) -> Response {
    let (_, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        api_keys_path(&slug),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !valid_identifier(&submission.key_id) {
        return mutation_redirect(api_keys_path(&slug), "", "invalid", &headers);
    }
    let result = organization_connect::update_api_key(
        &state,
        cookie,
        organization.id,
        submission.key_id,
        submission.disabled,
    )
    .await;
    api_key_mutation_result(&headers, &slug, result, "key-updated")
}

pub(super) async fn delete_api_key(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<ApiKeyIdSubmission>,
) -> Response {
    let (_, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        api_keys_path(&slug),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !organization.can_admin || !valid_identifier(&submission.key_id) {
        return mutation_redirect(api_keys_path(&slug), "", "not-authorized", &headers);
    }
    let result =
        organization_connect::delete_api_key(&state, cookie, organization.id, submission.key_id)
            .await;
    api_key_mutation_result(&headers, &slug, result, "key-deleted")
}

#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
pub(super) async fn get_context(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
    continuation: &str,
) -> Result<(DashboardView, OrganizationContext, HeaderValue), Response> {
    let (mut dashboard, organization, cookie) =
        get_context_without_rail(state, headers, slug, continuation).await?;
    let rail =
        crate::environment_connect::environments(state, cookie.clone(), &organization.id, false)
            .await;
    let rail_available = rail.is_ok();
    let mut sandboxes = rail.unwrap_or_default();
    for environment in &mut sandboxes {
        super::environments::apply_confidential_visibility(state, environment);
        super::environments::apply_sandbox_visibility_presentation(
            &dashboard.account_id,
            organization.can_admin,
            environment,
        );
    }
    dashboard.select_organization(&organization, sandboxes, rail_available);
    dashboard.sandbox_rail_loading = false;
    Ok((dashboard, organization, cookie))
}

/// Resolve current identity and organization without waiting for Sandbox
/// inventory. Create and inventory fragments load the rail independently.
#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
pub(super) async fn get_context_without_rail(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
    continuation: &str,
) -> Result<(DashboardView, OrganizationContext, HeaderValue), Response> {
    let mut dashboard = dashboard_shell_view(state, headers)
        .await
        .map_err(|error| route_error(error, continuation, headers))?;
    let row = dashboard
        .organizations
        .iter()
        .find(|organization| organization.slug == slug)
        .ok_or_else(|| error_page(WebError::NotFound))?;
    let organization = OrganizationContext::from_row(row).with_i18n(dashboard.i18n);
    let cookie = canonical_cookie(headers).map_err(|()| login_redirect(continuation, headers))?;
    dashboard.select_organization(&organization, Vec::new(), false);
    dashboard.sandbox_rail_loading = true;
    Ok((dashboard, organization, cookie))
}

/// Authority for a form mutation without blocking on the unrelated Sandbox
/// inventory; any in-place validation re-render hydrates the sidebar rail from
/// SWR cache and refreshes it asynchronously.
#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
pub(super) async fn action_context(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
    csrf: &str,
    continuation: String,
) -> Result<(DashboardView, OrganizationContext, HeaderValue), Response> {
    action_context_without_rail(state, headers, slug, csrf, continuation).await
}

/// Authority for a Create mutation without the unrelated Sandbox inventory.
#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
pub(super) async fn action_context_without_rail(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
    csrf: &str,
    continuation: String,
) -> Result<(DashboardView, OrganizationContext, HeaderValue), Response> {
    if !request_has_same_origin(headers, &state.public_origin) || !valid_csrf_token(headers, csrf) {
        return Err(error_page(WebError::CsrfRejected));
    }
    get_context_without_rail(state, headers, slug, &continuation).await
}

async fn render_members_form_error(
    state: &AppState,
    headers: &HeaderMap,
    dashboard: DashboardView,
    organization: OrganizationContext,
    cookie: HeaderValue,
    form: InviteFormView,
    csrf: &str,
) -> Response {
    let (members, invitations) = match organization_connect::members(
        state,
        cookie,
        &organization.id,
        organization.can_admin,
    )
    .await
    {
        Ok(data) => data,
        Err(error) => return connect_page_error(error, &organization.members_url, headers),
    };
    let page = MembersPageView {
        members,
        invitations,
        assignment_options: &ASSIGNMENTS,
        invite_form: form,
        csrf_token: csrf.to_owned(),
        one_time_invitation_url: String::new(),
        has_one_time_invitation: false,
        message: String::new(),
        error: String::new(),
    };
    if headers.contains_key(HTMX_REQUEST) {
        render_template(
            StatusCode::UNPROCESSABLE_ENTITY,
            OrganizationMembersContentTemplate {
                organization: &organization,
                page: &page,
            },
        )
    } else {
        render_template(
            StatusCode::UNPROCESSABLE_ENTITY,
            OrganizationMembersTemplate {
                view: &dashboard,
                organization: &organization,
                page: &page,
                active_tab: "members",
            },
        )
    }
}

async fn render_api_key_form_error(
    state: &AppState,
    headers: &HeaderMap,
    dashboard: DashboardView,
    organization: OrganizationContext,
    cookie: HeaderValue,
    form: ApiKeyFormView,
    csrf: &str,
) -> Response {
    let keys = match organization_connect::api_keys(state, cookie, &organization.id).await {
        Ok(keys) => keys,
        Err(error) => return connect_page_error(error, &organization.api_keys_url, headers),
    };
    let page = ApiKeysPageView {
        keys,
        filter: ApiKeyFilterView::default(),
        form,
        permission_options: &API_KEY_PERMISSION_OPTIONS,
        every_key_reach: EVERY_KEY_REACH,
        csrf_token: csrf.to_owned(),
        one_time_key: String::new(),
        one_time_permissions: Vec::new(),
        one_time_expires: String::new(),
        has_one_time_key: false,
        message: String::new(),
        error: String::new(),
    };
    if headers.contains_key(HTMX_REQUEST) {
        render_template(
            StatusCode::UNPROCESSABLE_ENTITY,
            OrganizationApiKeysContentTemplate {
                organization: &organization,
                page: &page,
            },
        )
    } else {
        render_template(
            StatusCode::UNPROCESSABLE_ENTITY,
            OrganizationApiKeysTemplate {
                view: &dashboard,
                organization: &organization,
                page: &page,
                active_tab: "api-keys",
            },
        )
    }
}

fn apply_invite_error(form: &mut InviteFormView, error: &ConnectError) {
    for (field, description) in bad_request_fields(error) {
        match field.trim_start_matches('/') {
            "email" => form.email_error = description,
            "role" => form.role_error = description,
            _ => {}
        }
    }
    if form.email_error.is_empty() && form.role_error.is_empty() {
        let reason = crate::view::connect_error_reason(error);
        form.form_error = if matches!(error.code, ErrorCode::AlreadyExists | ErrorCode::Aborted) {
            "That person is already a member or has a pending invitation.".to_owned()
        } else if error.code == ErrorCode::PermissionDenied {
            "You do not have permission to invite that role.".to_owned()
        } else if reason.as_deref() == Some("EMAIL_NOT_VERIFIED") {
            "Verify your email address before inviting members.".to_owned()
        } else if error.code == ErrorCode::ResourceExhausted
            && reason.as_deref() == Some("INVITATION_LIMIT_REACHED")
        {
            // The platform's own refusal names the limit and when to try
            // again (#4457); any other text stays out of the page.
            invitation_limit_sentence(error.message.as_deref().unwrap_or_default())
        } else {
            "The invitation could not be sent. Please try again.".to_owned()
        };
    }
}

/// "invitation limit reached: …" as a sentence.
fn invitation_limit_sentence(message: &str) -> String {
    let mut characters = message.trim().chars();
    let Some(first) = characters.next() else {
        return "The invitation limit has been reached.".to_owned();
    };
    format!("{}{}.", first.to_uppercase(), characters.as_str())
}

fn apply_api_key_error(form: &mut ApiKeyFormView, error: &ConnectError) {
    for (field, description) in bad_request_fields(error) {
        match field.trim_start_matches('/') {
            "name" => form.name_error = description,
            "expires_in_days" => form.expiration_error = description,
            "permissions/names" => form.permissions_error = description,
            _ => {}
        }
    }
    if form.name_error.is_empty()
        && form.expiration_error.is_empty()
        && form.permissions_error.is_empty()
    {
        form.form_error = if error.code == ErrorCode::PermissionDenied {
            "You do not have permission to create a key with those permissions.".to_owned()
        } else {
            "The API key could not be created. Please try again.".to_owned()
        };
    }
}

fn mutation_result(
    headers: &HeaderMap,
    slug: &str,
    result: Result<(), ConnectError>,
    message: &str,
) -> Response {
    match result {
        Ok(()) => mutation_redirect(members_path(slug), message, "", headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&members_path(slug), headers)
        }
        Err(error) => {
            mutation_redirect(members_path(slug), "", mutation_error_code(&error), headers)
        }
    }
}

fn api_key_mutation_result(
    headers: &HeaderMap,
    slug: &str,
    result: Result<(), ConnectError>,
    message: &str,
) -> Response {
    match result {
        Ok(()) => mutation_redirect(api_keys_path(slug), message, "", headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&api_keys_path(slug), headers)
        }
        Err(error) => mutation_redirect(
            api_keys_path(slug),
            "",
            mutation_error_code(&error),
            headers,
        ),
    }
}

fn mutation_error_code(error: &ConnectError) -> &'static str {
    match error.code {
        ErrorCode::PermissionDenied => "not-authorized",
        ErrorCode::InvalidArgument => "invalid",
        ErrorCode::NotFound => "not-found",
        _ => "unavailable",
    }
}

pub(super) fn mutation_redirect(
    path: String,
    message: &str,
    error: &str,
    headers: &HeaderMap,
) -> Response {
    let mut target = path;
    if !message.is_empty() {
        target.push_str("?message=");
        target.push_str(message);
    } else if !error.is_empty() {
        target.push_str("?error=");
        target.push_str(error);
    }
    // The browser keeps its CSRF token across actions (#4555).
    redirect(target, headers)
}

pub(super) fn connect_page_error(
    error: ConnectError,
    continuation: &str,
    headers: &HeaderMap,
) -> Response {
    if error.code == ErrorCode::Unauthenticated {
        login_redirect(continuation, headers)
    } else if error.code == ErrorCode::NotFound {
        error_page(WebError::NotFound)
    } else if error.code == ErrorCode::PermissionDenied {
        error_page(WebError::Forbidden)
    } else {
        error_page(WebError::Connect(error))
    }
}

fn route_error(error: WebError, continuation: &str, headers: &HeaderMap) -> Response {
    match error {
        WebError::Unauthorized => login_redirect(continuation, headers),
        WebError::TwoFactorRequired => two_factor_redirect(continuation, headers),
        WebError::Connect(error) => connect_page_error(error, continuation, headers),
        error => error_page(error),
    }
}

pub(super) fn valid_identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.bytes().any(|byte| byte.is_ascii_control())
}

fn members_path(slug: &str) -> String {
    format!("/{slug}/members/")
}

fn api_keys_path(slug: &str) -> String {
    format!("/{slug}/api-keys/")
}

fn invitation_url(public_origin: &str, token: &str) -> String {
    super::invitations::invitation_link(public_origin, token)
}

fn members_message(value: &str) -> &'static str {
    match value {
        "role-updated" => "Member role updated.",
        "assignments-updated" => "Member assignments updated.",
        "member-removed" => "Member removed.",
        "invitation-revoked" => "Invitation revoked.",
        _ => "",
    }
}

fn members_error(value: &str) -> &'static str {
    match value {
        "not-authorized" => "You do not have permission to change organization membership.",
        "invalid" => "The requested member change was invalid.",
        "not-found" => "The member or invitation no longer exists.",
        "unavailable" => "The organization service is temporarily unavailable.",
        _ => "",
    }
}

fn api_keys_message(value: &str) -> &'static str {
    match value {
        "key-updated" => "API key status updated.",
        "key-deleted" => "API key deleted.",
        _ => "",
    }
}

fn api_keys_error(value: &str) -> &'static str {
    match value {
        "not-authorized" => "You do not have permission to delete API keys.",
        "invalid" => "The requested API-key change was invalid.",
        "not-found" => "The API key no longer exists.",
        "unavailable" => "The API-key service is temporarily unavailable.",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codewire_proto::google::rpc::BadRequest;

    /// #4457: the platform's invitation limit is shown as it names it, an
    /// unverified inviter is asked to verify, and any other exhausted
    /// resource keeps its text out of the page.
    #[test]
    fn invitation_limits_and_unverified_inviters_read_plainly() {
        let refused = |code, reason: &str, message: &str| {
            let mut error = ConnectError::new(code, message);
            if !reason.is_empty() {
                error.details.push(connectrpc::ErrorDetail::from_message(
                    "google.rpc.ErrorInfo",
                    &codewire_proto::google::rpc::ErrorInfo {
                        domain: "codewire.sh".into(),
                        reason: reason.into(),
                        ..Default::default()
                    },
                ));
            }
            let mut form = InviteFormView::default();
            apply_invite_error(&mut form, &error);
            form.form_error
        };
        assert_eq!(
            refused(
                ErrorCode::ResourceExhausted,
                "INVITATION_LIMIT_REACHED",
                "invitation limit reached: one account can send at most 30 invitations an hour; \
                 try again after Nov 13 14:05 UTC",
            ),
            "Invitation limit reached: one account can send at most 30 invitations an hour; \
             try again after Nov 13 14:05 UTC."
        );
        assert_eq!(
            refused(
                ErrorCode::FailedPrecondition,
                "EMAIL_NOT_VERIFIED",
                "verify your email address before inviting members",
            ),
            "Verify your email address before inviting members."
        );
        assert_eq!(
            refused(
                ErrorCode::FailedPrecondition,
                "ORGANIZATION_WRITE_BLOCKED",
                "synthetic-upstream-private-marker",
            ),
            "The invitation could not be sent. Please try again."
        );
        assert_eq!(
            refused(
                ErrorCode::ResourceExhausted,
                "",
                "synthetic-upstream-private-marker"
            ),
            "The invitation could not be sent. Please try again."
        );
    }

    #[test]
    fn query_feedback_is_allowlisted() {
        assert_eq!(members_message("invite-sent"), "");
        assert_eq!(members_message("<script>"), "");
        assert_eq!(
            api_keys_error("not-authorized"),
            "You do not have permission to delete API keys."
        );
        assert_eq!(api_keys_error("raw-upstream-detail"), "");
    }

    #[test]
    fn one_time_invitation_url_uses_the_canonical_accept_route() {
        assert_eq!(
            invitation_url(
                "https://codewire.test/",
                "synthetic/invitation capability?marker"
            ),
            "https://codewire.test/accept-invite#t=synthetic%2Finvitation+capability%3Fmarker"
        );
    }

    #[test]
    fn members_template_surfaces_invitation_url_only_for_create_response() {
        let organization = OrganizationContext {
            id: "org-1".into(),
            name: "Synthetic Organization".into(),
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
        let marker = "https://codewire.test/accept-invite#t=synthetic-marker";
        let render = |has_one_time_invitation| {
            let page = MembersPageView {
                members: Vec::new(),
                invitations: Vec::new(),
                assignment_options: &ASSIGNMENTS,
                invite_form: InviteFormView::default(),
                csrf_token: "synthetic-csrf".into(),
                one_time_invitation_url: marker.into(),
                has_one_time_invitation,
                message: String::new(),
                error: String::new(),
            };
            askama::Template::render(&OrganizationMembersContentTemplate {
                organization: &organization,
                page: &page,
            })
            .unwrap()
        };

        let ordinary_read = render(false);
        assert!(!ordinary_read.contains("synthetic-marker"));
        assert!(!ordinary_read.contains("hx-history=\"false\""));
        let created = render(true);
        assert!(created.contains("Invitation created"));
        assert!(created.contains("synthetic-marker"));
        assert!(created.contains("will not be shown again"));
        assert!(created.contains("hx-history=\"false\""));
    }

    #[test]
    fn api_keys_template_disables_history_only_for_the_one_time_create_view() {
        let organization = OrganizationContext {
            id: "org-1".into(),
            name: "Synthetic Organization".into(),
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
        let marker = "cw_synthetic_one_time_api_key_marker";
        let render = |has_one_time_key| {
            let page = ApiKeysPageView {
                keys: Vec::new(),
                filter: ApiKeyFilterView::default(),
                form: ApiKeyFormView::default(),
                permission_options: &API_KEY_PERMISSION_OPTIONS,
                every_key_reach: EVERY_KEY_REACH,
                csrf_token: "synthetic-csrf".into(),
                one_time_key: marker.into(),
                one_time_permissions: Vec::new(),
                one_time_expires: "Never".into(),
                has_one_time_key,
                message: String::new(),
                error: String::new(),
            };
            askama::Template::render(&OrganizationApiKeysContentTemplate {
                organization: &organization,
                page: &page,
            })
            .unwrap()
        };

        let ordinary_read = render(false);
        assert!(ordinary_read.starts_with(
            "<section id=\"organization-content\" class=\"cw-org-content\" aria-live=\"polite\">"
        ));
        assert!(!ordinary_read.contains("hx-history=\"false\""));
        assert!(!ordinary_read.contains(marker));
        assert!(!ordinary_read.contains("data-secret-kind=\"api-key\""));

        let created = render(true);
        assert!(created.starts_with(
            "<section id=\"organization-content\" class=\"cw-org-content\" aria-live=\"polite\" hx-history=\"false\">"
        ));
        assert_eq!(created.matches("hx-history=\"false\"").count(), 1);
        assert!(created.contains(marker));
        assert!(created.contains("data-secret-kind=\"api-key\""));
        assert!(created.contains("will not be shown again"));
    }

    #[test]
    fn mutation_identifiers_reject_control_bytes_and_unbounded_values() {
        assert!(valid_identifier("member_123"));
        assert!(!valid_identifier(""));
        assert!(!valid_identifier("member\nother"));
        assert!(!valid_identifier(&"x".repeat(257)));
    }

    #[test]
    fn api_key_bad_request_details_attach_to_the_exact_form_field() {
        let detail = BadRequest {
            field_violations: vec![codewire_proto::google::rpc::bad_request::FieldViolation {
                field: "/name".into(),
                description: "Choose a key name".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let error = ConnectError::invalid_argument("validation failed").with_detail(
            connectrpc::ErrorDetail::from_message("google.rpc.BadRequest", &detail),
        );
        let mut form = ApiKeyFormView::default();
        apply_api_key_error(&mut form, &error);
        assert_eq!(form.name_error, "Choose a key name");
        assert!(form.form_error.is_empty());
    }
}
