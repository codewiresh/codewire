//! `/admin/organizations/{organization_id}/delete`: a global administrator
//! sees what deleting an organization affects, then confirms it with the
//! organization's slug, their own password and a fresh second factor (#4541,
//! journey `org-admin-delete`). The IdP checks all of it again; this page
//! only explains its answer.

use axum::{
    Form,
    extract::{Path, Query, State, rejection::FormRejection},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
};
use serde::Deserialize;

use super::{
    AdminQuery, ORGANIZATIONS_PATH, admin_context, admin_redirect_to, valid_organization_id,
};
use crate::{
    account_two_factor::browser_user_agent,
    admin_connect::AdminOrganizations,
    admin_organization_deletion::{
        AdminOrganizationDeletionView, Confirmation, Refusal, Stage, delete_organization,
        log_refused,
    },
    error::WebError,
    raw_auth::{append_session_cookies, get_json},
    response::{error_page, login_redirect, redirect, render_template},
    routes::settings::{count, exact_pattern},
    security::{
        csrf_cookie, new_csrf_token, page_csrf_token, request_has_same_origin, valid_csrf_token,
        with_csrf_cookie,
    },
    state::AppState,
    templates::AdminOrganizationDeleteTemplate,
    view::DashboardView,
};

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum DeletionState {
    Active,
    Deleting,
    DeleteFailed,
}

/// The IdP's `GET /api/admin/organizations/{org_id}/deletion-plan`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeletionPlanResponse {
    name: String,
    slug: String,
    members: i64,
    sandboxes: i64,
    deletion_state: DeletionState,
    deletion_running: bool,
}

// No Debug: the password and code are secrets, the CSRF field is authority.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct DeleteSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    organization_id: String,
    confirm_slug: String,
    password: String,
    proof: String,
}

fn page_path(organization_id: &str) -> String {
    format!("{ORGANIZATIONS_PATH}{organization_id}/delete")
}

/// "Deletion started for <name>." on `/admin/organizations/` after "Delete
/// organization". The URL names the organization by id; its name comes from
/// the list while the row is still present.
pub(super) fn deletion_started_message(
    query: &AdminQuery,
    organizations: &AdminOrganizations,
) -> Option<String> {
    if query.message != "deletion-started" {
        return None;
    }
    if valid_organization_id(&query.deleted) {
        let target_url = format!("{ORGANIZATIONS_PATH}{}/", query.deleted);
        if let Some(org) = organizations.rows.iter().find(|row| row.url == target_url) {
            return Some(format!("Deletion started for {}.", org.name));
        }
    }
    Some("Organization deletion started.".to_owned())
}

/// The confirmation page.
pub(in crate::routes) async fn page(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
) -> Response {
    if !valid_organization_id(&organization_id) {
        return error_page(WebError::NotFound);
    }
    let continuation = page_path(&organization_id);
    let (dashboard, cookie) = match admin_context(&state, &headers, &continuation, &query.org).await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    render(&state, &headers, &dashboard, cookie, &organization_id, None).await
}

/// "Delete organization": start the deletion, or show the page again saying
/// why it did not start.
pub(in crate::routes) async fn delete(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    form: Result<Form<DeleteSubmission>, FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        log_refused(Stage::Dashboard, "form_rejected", None);
        return error_page(WebError::Forbidden);
    };
    if !request_has_same_origin(&headers, &state.public_origin)
        || !valid_csrf_token(&headers, &form.csrf)
    {
        log_refused(
            Stage::Dashboard,
            "origin_or_csrf",
            valid_organization_id(&form.organization_id).then_some(form.organization_id.as_str()),
        );
        return error_page(WebError::CsrfRejected);
    }
    if !valid_organization_id(&form.organization_id) {
        log_refused(Stage::Dashboard, "invalid_organization_id", None);
        return admin_redirect_to(ORGANIZATIONS_PATH, "", "not-found", &headers);
    }
    let continuation = page_path(&form.organization_id);
    let (dashboard, cookie) = match admin_context(&state, &headers, &continuation, &query.org).await
    {
        Ok(context) => context,
        Err(response) => {
            log_refused(
                Stage::Dashboard,
                "no_admin_session",
                Some(&form.organization_id),
            );
            return response;
        }
    };
    let confirmation = Confirmation {
        slug: &form.confirm_slug,
        password: &form.password,
        proof: &form.proof,
    };
    let result = delete_organization(
        &state,
        cookie.clone(),
        browser_user_agent(&headers),
        &form.organization_id,
        &confirmation,
    )
    .await;
    match result {
        Ok(()) => deletion_started(&form.organization_id, &headers),
        Err(Refusal::Unauthorized) => login_redirect(ORGANIZATIONS_PATH, &headers),
        Err(Refusal::Forbidden) => error_page(WebError::Forbidden),
        Err(Refusal::NotFound) => admin_redirect_to(ORGANIZATIONS_PATH, "", "not-found", &headers),
        Err(refusal) => {
            let failed = Failed {
                refusal,
                confirm_slug: form.confirm_slug.trim(),
            };
            render(
                &state,
                &headers,
                &dashboard,
                cookie,
                &form.organization_id,
                Some(failed),
            )
            .await
        }
    }
}

/// A refused deletion, and the slug the admin typed.
struct Failed<'a> {
    refusal: Refusal,
    confirm_slug: &'a str,
}

fn deletion_started(organization_id: &str, headers: &HeaderMap) -> Response {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("message", "deletion-started")
        .append_pair("deleted", organization_id)
        .finish();
    redirect(format!("{ORGANIZATIONS_PATH}?{query}"), headers)
}

/// The page from a fresh plan, so a refusal is explained by what is true now.
async fn render(
    state: &AppState,
    headers: &HeaderMap,
    dashboard: &DashboardView,
    cookie: HeaderValue,
    organization_id: &str,
    failed: Option<Failed<'_>>,
) -> Response {
    let path = format!("/api/admin/organizations/{organization_id}/deletion-plan");
    let identity = match get_json::<DeletionPlanResponse>(state, &path, cookie).await {
        Ok(identity) => identity,
        Err(()) => return error_page(WebError::IdentityUnavailable),
    };
    match identity.status {
        status if status.is_success() => {}
        StatusCode::UNAUTHORIZED => return login_redirect(&page_path(organization_id), headers),
        StatusCode::FORBIDDEN => return error_page(WebError::Forbidden),
        StatusCode::NOT_FOUND => {
            return admin_redirect_to(ORGANIZATIONS_PATH, "", "not-found", headers);
        }
        _ => return error_page(WebError::IdentityUnavailable),
    }
    let Some(plan) = identity.body.as_ref() else {
        return error_page(WebError::IdentityUnavailable);
    };
    // A session the IdP changed gets a new token, and the form renders with
    // the token the browser keeps.
    let token = if identity.changes_session() {
        new_csrf_token()
    } else {
        page_csrf_token(headers)
    };
    let (error, confirm_slug) = match &failed {
        Some(failed) => (
            error_message(&failed.refusal, plan),
            failed.confirm_slug.to_owned(),
        ),
        None => (String::new(), String::new()),
    };
    let page = deletion_view(organization_id, plan, token, error, confirm_slug);
    let response = with_csrf_cookie(
        render_template(
            StatusCode::OK,
            AdminOrganizationDeleteTemplate {
                view: dashboard,
                page: &page,
            },
        ),
        csrf_cookie(&state.public_origin, &page.csrf_token),
    );
    append_session_cookies(response, &identity)
}

fn deletion_view(
    organization_id: &str,
    plan: &DeletionPlanResponse,
    csrf_token: String,
    error: String,
    confirm_slug: String,
) -> AdminOrganizationDeletionView {
    AdminOrganizationDeletionView {
        organization_id: organization_id.to_owned(),
        name: plan.name.clone(),
        slug_pattern: exact_pattern(&plan.slug),
        slug: plan.slug.clone(),
        confirm_slug,
        csrf_token,
        members_summary: count(plan.members, "member", "members"),
        sandboxes_summary: count(plan.sandboxes, "Sandbox", "Sandboxes"),
        deletion_running: plan.deletion_running || plan.deletion_state == DeletionState::Deleting,
        delete_failed: plan.deletion_state == DeletionState::DeleteFailed,
        error,
    }
}

/// One plain sentence per refusal.
fn error_message(refusal: &Refusal, plan: &DeletionPlanResponse) -> String {
    match refusal {
        Refusal::ProofRejected => {
            "Your password or code is incorrect. Nothing was deleted.".to_owned()
        }
        Refusal::Locked => {
            "Your account is locked after too many failed attempts. Try again later. Nothing was deleted."
                .to_owned()
        }
        Refusal::RateLimited(detail) => {
            format!("You've reached the limit: {detail}. Nothing was deleted.")
        }
        Refusal::Refused => {
            "The slug you typed is not this organization's. Nothing was deleted.".to_owned()
        }
        // A lost answer may have started the deletion; the page then says so.
        Refusal::Unavailable
            if plan.deletion_running || plan.deletion_state == DeletionState::Deleting =>
        {
            String::new()
        }
        Refusal::Unavailable
        | Refusal::Unauthorized
        | Refusal::Forbidden
        | Refusal::NotFound => "The organization could not be deleted. Try again.".to_owned(),
    }
}

#[cfg(test)]
mod tests;
