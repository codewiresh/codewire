//! `/admin/nested-kvm/`: Global administrator review queue for organization
//! nested KVM access requests (#9010).

use axum::{
    Form,
    extract::{Query, State},
    http::HeaderMap,
    response::Response,
};
use connectrpc::ErrorCode;
use serde::Deserialize;

use super::{
    AdminQuery, admin_action_page_context_for, admin_connect_error, admin_context,
    admin_redirect_to, mutation_error, valid_organization_id,
};
use crate::{
    admin_connect,
    response::{login_redirect, render_page},
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::AdminNestedKvmTemplate,
};

const NESTED_KVM_PATH: &str = "/admin/nested-kvm/";

#[derive(Debug, Default, Deserialize)]
pub(in crate::routes) struct AdminNestedKvmQuery {
    #[serde(default)]
    org: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
}

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct ReviewRequestSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    request_id: String,
    #[serde(default)]
    review_note: String,
}

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct RevokeAccessSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    organization_id: String,
    #[serde(default)]
    review_note: String,
}

fn normalized_status_filter(raw: &str) -> &'static str {
    match raw {
        "pending" => "pending",
        "approved" => "approved",
        "denied" => "denied",
        "revoked" => "revoked",
        _ => "",
    }
}

fn approved_message(code: &str) -> &'static str {
    match code {
        "approved" => "Nested KVM access request approved and enabled for the organization.",
        "denied" => "Nested KVM access request denied.",
        "revoked" => "Nested KVM access revoked for the organization.",
        _ => "",
    }
}

fn approved_error(code: &str) -> &'static str {
    match code {
        "not-found" => "The requested item could not be found.",
        "conflict" => "This request was already reviewed.",
        "invalid" => "Check the request parameters and review note length.",
        "not-authorized" => "Global administrator access is required.",
        "unavailable" => "Could not update nested KVM access right now. Try again.",
        _ => "",
    }
}

pub(in crate::routes) async fn page(
    State(state): State<AppState>,
    Query(query): Query<AdminNestedKvmQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = NESTED_KVM_PATH.to_owned();
    let (dashboard, cookie) = match admin_context(&state, &headers, &continuation, &query.org).await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let status_filter = normalized_status_filter(&query.status);
    let rows =
        match admin_connect::list_nested_kvm_access_requests(&state, cookie, status_filter, "")
            .await
        {
            Ok(rows) => rows,
            Err(error) => return admin_connect_error(error, &continuation, &headers),
        };
    let token = page_csrf_token(&headers);
    with_csrf_cookie(
        render_page(AdminNestedKvmTemplate {
            view: &dashboard,
            rows: &rows,
            status_filter,
            csrf_token: &token,
            message: approved_message(&query.message),
            error: approved_error(&query.error),
        }),
        csrf_cookie(&state.public_origin, &token),
    )
}

pub(in crate::routes) async fn approve(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<ReviewRequestSubmission>,
) -> Response {
    let cookie = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        NESTED_KVM_PATH,
    )
    .await
    {
        Ok((_, cookie)) => cookie,
        Err(response) => return response,
    };
    let request_id = submission.request_id.trim();
    if request_id.is_empty() {
        return admin_redirect_to(NESTED_KVM_PATH, "", "invalid", &headers);
    }
    match admin_connect::approve_nested_kvm_access_request(
        &state,
        cookie,
        request_id,
        submission.review_note.trim(),
    )
    .await
    {
        Ok(()) => admin_redirect_to(NESTED_KVM_PATH, "approved", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(NESTED_KVM_PATH, &headers)
        }
        Err(error) => admin_redirect_to(NESTED_KVM_PATH, "", mutation_error(&error), &headers),
    }
}

pub(in crate::routes) async fn deny(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<ReviewRequestSubmission>,
) -> Response {
    let cookie = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        NESTED_KVM_PATH,
    )
    .await
    {
        Ok((_, cookie)) => cookie,
        Err(response) => return response,
    };
    let request_id = submission.request_id.trim();
    if request_id.is_empty() {
        return admin_redirect_to(NESTED_KVM_PATH, "", "invalid", &headers);
    }
    match admin_connect::deny_nested_kvm_access_request(
        &state,
        cookie,
        request_id,
        submission.review_note.trim(),
    )
    .await
    {
        Ok(()) => admin_redirect_to(NESTED_KVM_PATH, "denied", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(NESTED_KVM_PATH, &headers)
        }
        Err(error) => admin_redirect_to(NESTED_KVM_PATH, "", mutation_error(&error), &headers),
    }
}

pub(in crate::routes) async fn revoke(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<RevokeAccessSubmission>,
) -> Response {
    let cookie = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        NESTED_KVM_PATH,
    )
    .await
    {
        Ok((_, cookie)) => cookie,
        Err(response) => return response,
    };
    if !valid_organization_id(&submission.organization_id) {
        return admin_redirect_to(NESTED_KVM_PATH, "", "not-found", &headers);
    }
    match admin_connect::revoke_organization_nested_kvm_access(
        &state,
        cookie,
        &submission.organization_id,
        submission.review_note.trim(),
    )
    .await
    {
        Ok(()) => admin_redirect_to(NESTED_KVM_PATH, "revoked", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(NESTED_KVM_PATH, &headers)
        }
        Err(error) => admin_redirect_to(NESTED_KVM_PATH, "", mutation_error(&error), &headers),
    }
}
