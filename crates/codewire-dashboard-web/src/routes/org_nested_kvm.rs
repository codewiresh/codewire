//! Organization Nested KVM access request and status page (`/{slug}/nested-kvm/`, #9010).

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use connectrpc::ErrorCode;
use serde::Deserialize;

use crate::{
    organization_connect::{self, OrgNestedKvmAccessStatusView},
    response::{login_redirect, render_page},
    routes::organization_governance::{
        action_context, get_context_without_rail, mutation_redirect,
    },
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::OrganizationNestedKvmTemplate,
};

#[derive(Debug, Default, Deserialize)]
pub(super) struct NestedKvmQuery {
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct RequestAccessSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    reason: String,
}

pub(crate) struct OrgNestedKvmPageView {
    pub(crate) unavailable: bool,
    pub(crate) status: OrgNestedKvmAccessStatusView,
    pub(crate) csrf_token: String,
    pub(crate) message: String,
    pub(crate) error: String,
}

fn page_path(slug: &str) -> String {
    format!("/{slug}/nested-kvm/")
}

fn approved_message(code: &str) -> &'static str {
    match code {
        "requested" => {
            "Nested KVM access request submitted. An administrator will review your request."
        }
        _ => "",
    }
}

fn approved_error(code: &str) -> &'static str {
    match code {
        "not-authorized" => "Only organization owners and admins can request nested KVM access.",
        "reason-required" => "Enter a brief use-case justification (up to 2,000 characters).",
        "already-enabled" => "Nested KVM access is already enabled for this organization.",
        "already-pending" => "This organization already has a pending nested KVM access request.",
        "unavailable" => "Nested KVM access status could not be updated right now. Try again.",
        _ => "",
    }
}

pub(super) async fn page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<NestedKvmQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = page_path(&slug);
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let (unavailable, status) =
        match organization_connect::get_nested_kvm_access_status(&state, cookie, &organization.id)
            .await
        {
            Ok(status) => (false, status),
            Err(error) if error.code == ErrorCode::Unauthenticated => {
                return login_redirect(&continuation, &headers);
            }
            Err(_) => (true, OrgNestedKvmAccessStatusView::default()),
        };
    let token = page_csrf_token(&headers);
    let view = OrgNestedKvmPageView {
        unavailable,
        status,
        csrf_token: token.clone(),
        message: approved_message(&query.message).to_owned(),
        error: approved_error(&query.error).to_owned(),
    };
    with_csrf_cookie(
        render_page(OrganizationNestedKvmTemplate {
            view: &dashboard,
            organization: &organization,
            page: &view,
            active_tab: "nested-kvm",
        }),
        csrf_cookie(&state.public_origin, &token),
    )
}

pub(super) async fn request_access(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<RequestAccessSubmission>,
) -> Response {
    let path = page_path(&slug);
    let (_dashboard, organization, cookie) =
        match action_context(&state, &headers, &slug, &submission.csrf, path.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.can_admin {
        return mutation_redirect(path, "", "not-authorized", &headers);
    }
    let reason = submission.reason.trim();
    if reason.is_empty() || reason.chars().count() > 2000 {
        return mutation_redirect(path, "", "reason-required", &headers);
    }
    match organization_connect::request_nested_kvm_access(&state, cookie, &organization.id, reason)
        .await
    {
        Ok(()) => mutation_redirect(path, "requested", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => {
            mutation_redirect(path, "", "not-authorized", &headers)
        }
        Err(error) if error.code == ErrorCode::AlreadyExists => {
            let msg = error.message.as_deref().unwrap_or("");
            let code = if msg.contains("already enabled") {
                "already-enabled"
            } else {
                "already-pending"
            };
            mutation_redirect(path, "", code, &headers)
        }
        Err(error) if error.code == ErrorCode::InvalidArgument => {
            mutation_redirect(path, "", "reason-required", &headers)
        }
        Err(_) => mutation_redirect(path, "", "unavailable", &headers),
    }
}
