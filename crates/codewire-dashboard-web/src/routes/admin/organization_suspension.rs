//! Organization Suspend / Unsuspend kill-switch handlers on `/admin/organizations/<id>/`.

use axum::{
    Form,
    extract::{Query, State},
    http::HeaderMap,
    response::Response,
};
use connectrpc::{ConnectError, ErrorCode};
use serde::Deserialize;

use super::{
    AdminQuery, admin_action_page_context_for, admin_redirect_to, organization_path,
    valid_organization_id,
};
use crate::{
    admin_connect,
    error::WebError,
    response::{error_page, login_redirect},
    state::AppState,
};

const MAX_REASON_CHARS: usize = 2_000;

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct SuspendOrganizationSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    organization_id: String,
    #[serde(default)]
    reason: String,
}

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct UnsuspendOrganizationSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    organization_id: String,
}

pub(in crate::routes) async fn suspend_organization(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<SuspendOrganizationSubmission>,
) -> Response {
    if !valid_organization_id(&submission.organization_id) {
        return error_page(WebError::NotFound);
    }
    let path = organization_path(&submission.organization_id);
    let cookie =
        match admin_action_page_context_for(&state, &headers, &submission.csrf, &query.org, &path)
            .await
        {
            Ok((_, cookie)) => cookie,
            Err(response) => return response,
        };
    let Some(reason) = valid_reason(&submission.reason) else {
        return admin_redirect_to(&path, "", "suspend-reason", &headers);
    };
    match admin_connect::suspend_organization(&state, cookie, submission.organization_id, reason)
        .await
    {
        Ok(0) => admin_redirect_to(&path, "org-suspended", "", &headers),
        Ok(_) => admin_redirect_to(&path, "org-suspended-stopped", "", &headers),
        Err(error) => refused(&error, &path, &headers),
    }
}

pub(in crate::routes) async fn unsuspend_organization(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<UnsuspendOrganizationSubmission>,
) -> Response {
    if !valid_organization_id(&submission.organization_id) {
        return error_page(WebError::NotFound);
    }
    let path = organization_path(&submission.organization_id);
    let cookie =
        match admin_action_page_context_for(&state, &headers, &submission.csrf, &query.org, &path)
            .await
        {
            Ok((_, cookie)) => cookie,
            Err(response) => return response,
        };
    match admin_connect::unsuspend_organization(&state, cookie, submission.organization_id).await {
        Ok(()) => admin_redirect_to(&path, "org-unsuspended", "", &headers),
        Err(error) => refused(&error, &path, &headers),
    }
}

fn valid_reason(reason: &str) -> Option<String> {
    let reason = reason.trim();
    (!reason.is_empty() && reason.chars().count() <= MAX_REASON_CHARS).then(|| reason.to_owned())
}

fn refused(error: &ConnectError, path: &str, headers: &HeaderMap) -> Response {
    match error.code {
        ErrorCode::Unauthenticated => login_redirect(path, headers),
        ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        ErrorCode::NotFound => admin_redirect_to(path, "", "not-found", headers),
        ErrorCode::InvalidArgument => admin_redirect_to(path, "", "suspend-reason", headers),
        ErrorCode::AlreadyExists | ErrorCode::FailedPrecondition | ErrorCode::Aborted => {
            admin_redirect_to(path, "", "org-suspension-changed", headers)
        }
        _ => admin_redirect_to(path, "", "unavailable", headers),
    }
}

pub(super) fn message(value: &str) -> &'static str {
    match value {
        "org-suspended" => {
            "Organization suspended. New Sandbox creates, starts, and sessions are blocked, and exposed ports were narrowed to their creator."
        }
        "org-suspended-stopped" => {
            "Organization suspended. Running Sandboxes are stopping, exposed ports were narrowed to their creator, and new creates, starts, and sessions are blocked."
        }
        "org-unsuspended" => {
            "Organization unsuspended. New creates, starts, and sessions are allowed again. Previously stopped Sandboxes stay stopped."
        }
        _ => "",
    }
}

pub(super) fn error(value: &str) -> &'static str {
    match value {
        "suspend-reason" => {
            "Say why you're suspending this organization, in at most 2,000 characters."
        }
        "org-suspension-changed" => {
            "This organization's suspension state changed meanwhile, or it is being deleted."
        }
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_validation_trims_and_bounds() {
        assert_eq!(
            valid_reason("  egress abuse  ").as_deref(),
            Some("egress abuse")
        );
        assert_eq!(valid_reason("   "), None);
        assert_eq!(valid_reason(""), None);
        let max = "a".repeat(MAX_REASON_CHARS);
        assert_eq!(valid_reason(&max), Some(max.clone()));
        assert_eq!(valid_reason(&format!("{max}b")), None);
    }

    #[test]
    fn suspension_messages_and_errors_are_non_empty() {
        for code in ["org-suspended", "org-suspended-stopped", "org-unsuspended"] {
            assert!(!message(code).is_empty(), "{code}");
        }
        for code in ["suspend-reason", "org-suspension-changed"] {
            assert!(!error(code).is_empty(), "{code}");
        }
    }
}
