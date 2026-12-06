//! Adapter for a global administrator's deletion of an organization (#4541,
//! journey `org-admin-delete`), the IdP's
//! `POST /api/admin/organizations/{org_id}/delete`.
//!
//! Like admin account deletion and the factor controls, it sends only the
//! canonical session cookie, the public Origin and the browser's User-Agent,
//! never follows redirects and bounds the response. From an error body it
//! keeps only a code from a closed list and, with the hourly cap, the IdP's
//! sentence saying when it resets. The password and code are never logged; no
//! credential-carrying type here implements `Debug`.

use axum::http::{HeaderValue, StatusCode};
use serde::{Deserialize, Serialize};

use crate::account_sessions::valid_id;
use crate::account_two_factor::{bounded_json, post};
use crate::state::AppState;

const MAX_SLUG_BYTES: usize = 128;
const MAX_PASSWORD_BYTES: usize = 1024;
const MAX_PROOF_BYTES: usize = 64;
const MAX_DETAIL_BYTES: usize = 200;
const MAX_OPERATION_ID_BYTES: usize = 160;

/// An admin's confirmation page for deleting an organization (#4541): what is
/// affected, whether a deletion is running or previously failed, and the form.
#[derive(Default)]
pub(crate) struct AdminOrganizationDeletionView {
    pub(crate) organization_id: String,
    pub(crate) name: String,
    pub(crate) slug: String,
    /// The slug as an exact-match HTML `pattern`.
    pub(crate) slug_pattern: String,
    /// What the admin typed, kept when the page comes back with an error.
    pub(crate) confirm_slug: String,
    pub(crate) csrf_token: String,
    pub(crate) members_summary: String,
    pub(crate) sandboxes_summary: String,
    pub(crate) deletion_running: bool,
    pub(crate) delete_failed: bool,
    pub(crate) error: String,
}

/// Why an organization deletion did not start. Nothing was deleted in any of
/// them.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The admin's session is gone; sign in again.
    Unauthorized,
    /// The session is no longer an admin's.
    Forbidden,
    /// The organization no longer exists.
    NotFound,
    /// The admin's password or code was wrong.
    ProofRejected,
    /// The admin's account is locked after repeated failures.
    Locked,
    /// The admin asked for more deletions than an hour allows. The IdP's
    /// sentence says when the window resets.
    RateLimited(String),
    /// The typed slug did not match the organization.
    Refused,
    /// The IdP could not be reached or answered something else.
    Unavailable,
}

impl Refusal {
    /// A fixed name for the log, never the IdP's sentence.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::ProofRejected => "proof_rejected",
            Self::Locked => "locked",
            Self::RateLimited(_) => "rate_limited",
            Self::Refused => "refused",
            Self::Unavailable => "identity_unavailable",
        }
    }
}

/// Where an admin organization deletion that did not start was stopped.
#[derive(Clone, Copy)]
pub(crate) enum Stage {
    /// The dashboard's own checks, before any call to the IdP.
    Dashboard,
    /// The IdP's answer.
    IdentityService,
}

/// Logs an admin organization deletion that did not start, so a refusal
/// leaves a trace even where the IdP counts and audits nothing: where it
/// stopped, a fixed reason, and the target organization's id when the form
/// named a valid one. Never the typed slug, the password or the code.
pub(crate) fn log_refused(stage: Stage, reason: &'static str, target_org_id: Option<&str>) {
    let stage = match stage {
        Stage::Dashboard => "dashboard",
        Stage::IdentityService => "identity_service",
    };
    tracing::warn!(
        stage,
        reason,
        target_org_id = target_org_id.unwrap_or(""),
        "admin organization deletion not started"
    );
    #[cfg(test)]
    REFUSALS_LOGGED.with(|logged| {
        logged
            .borrow_mut()
            .push((stage, reason, target_org_id.unwrap_or("").to_owned()));
    });
}

// What `log_refused` logged on this thread, for tests: a test's handlers run
// on its own thread, so this reads only that test's refusals.
#[cfg(test)]
thread_local! {
    pub(crate) static REFUSALS_LOGGED: std::cell::RefCell<Vec<(&'static str, &'static str, String)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[derive(Serialize)]
struct DeleteRequest<'a> {
    confirm_slug: &'a str,
    password: &'a str,
    proof: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Started {
    operation_id: String,
    organization_id: String,
    state: String,
}

/// The parts of an IdP error body the page acts on; the rest is ignored.
#[derive(Deserialize)]
struct ErrorBody {
    code: Option<String>,
    detail: Option<String>,
}

/// The confirmation a browser sent: the organization's slug, the admin's
/// password and an authenticator or recovery code.
pub(crate) struct Confirmation<'a> {
    pub(crate) slug: &'a str,
    pub(crate) password: &'a str,
    pub(crate) proof: &'a str,
}

impl Confirmation<'_> {
    fn proof_is_well_formed(&self) -> bool {
        !self.password.is_empty()
            && self.password.len() <= MAX_PASSWORD_BYTES
            && !self.proof.trim().is_empty()
            && self.proof.len() <= MAX_PROOF_BYTES
    }
}

/// Ask the IdP to delete `org_id`, as the admin whose session `cookie` is.
pub(crate) async fn delete_organization(
    state: &AppState,
    cookie: HeaderValue,
    user_agent: Option<HeaderValue>,
    org_id: &str,
    confirmation: &Confirmation<'_>,
) -> Result<(), Refusal> {
    if !valid_id(org_id) {
        log_refused(Stage::Dashboard, "invalid_organization_id", None);
        return Err(Refusal::NotFound);
    }
    let slug = confirmation.slug.trim();
    if slug.is_empty() || slug.len() > MAX_SLUG_BYTES {
        log_refused(Stage::Dashboard, "confirm_slug_unusable", Some(org_id));
        return Err(Refusal::Refused);
    }
    if !confirmation.proof_is_well_formed() {
        log_refused(Stage::Dashboard, "proof_unusable", Some(org_id));
        return Err(Refusal::ProofRejected);
    }
    let response = post(
        state,
        &format!("/api/admin/organizations/{org_id}/delete"),
        cookie,
        user_agent,
        &DeleteRequest {
            confirm_slug: slug,
            password: confirmation.password,
            proof: confirmation.proof,
        },
    )
    .await
    .map_err(|()| {
        log_refused(Stage::IdentityService, "identity_unreachable", Some(org_id));
        Refusal::Unavailable
    })?;
    let status = response.status();
    if status == StatusCode::OK {
        let started = bounded_json::<Started>(response)
            .await
            .ok()
            .filter(|started| {
                started.operation_id.starts_with("organization-deletion/")
                    && started.operation_id.len() <= MAX_OPERATION_ID_BYTES
                    && started.organization_id == org_id
                    && started.state == "deleting"
            });
        if started.is_none() {
            log_refused(
                Stage::IdentityService,
                "identity_answer_unreadable",
                Some(org_id),
            );
            return Err(Refusal::Unavailable);
        }
        tracing::info!(
            target_org_id = org_id,
            "admin organization deletion started"
        );
        return Ok(());
    }
    let body = bounded_json::<ErrorBody>(response).await.ok();
    let refused = refusal(status, body);
    log_refused(Stage::IdentityService, refused.code(), Some(org_id));
    Err(refused)
}

fn refusal(status: StatusCode, body: Option<ErrorBody>) -> Refusal {
    let code = body.as_ref().and_then(|body| body.code.as_deref());
    match (status, code) {
        (StatusCode::UNAUTHORIZED, _) => Refusal::Unauthorized,
        (StatusCode::FORBIDDEN, _) => Refusal::Forbidden,
        (StatusCode::NOT_FOUND, _) => Refusal::NotFound,
        (StatusCode::UNPROCESSABLE_ENTITY, Some("proof_rejected")) => Refusal::ProofRejected,
        (StatusCode::TOO_MANY_REQUESTS, Some("account_locked")) => Refusal::Locked,
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")) => {
            match body
                .and_then(|body| body.detail)
                .filter(|detail| plain(detail))
            {
                Some(detail) => Refusal::RateLimited(detail),
                None => Refusal::Unavailable,
            }
        }
        (StatusCode::BAD_REQUEST, _) => Refusal::Refused,
        _ => Refusal::Unavailable,
    }
}

/// A short single line of text, safe to show as the IdP wrote it.
fn plain(detail: &str) -> bool {
    !detail.is_empty() && detail.len() <= MAX_DETAIL_BYTES && !detail.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(code: &str, detail: &str) -> Option<ErrorBody> {
        Some(ErrorBody {
            code: Some(code.into()),
            detail: Some(detail.into()),
        })
    }

    #[test]
    fn only_closed_codes_and_a_plain_cap_sentence_leave_the_idp() {
        let cap = "at most 10 organization deletions an hour; try again after 14:05:00 UTC";
        assert!(
            refusal(StatusCode::TOO_MANY_REQUESTS, body("rate_limited", cap))
                == Refusal::RateLimited(cap.into())
        );
        assert!(
            refusal(StatusCode::TOO_MANY_REQUESTS, body("account_locked", "x")) == Refusal::Locked
        );
        assert!(
            refusal(
                StatusCode::UNPROCESSABLE_ENTITY,
                body("proof_rejected", "upstream-private-canary")
            ) == Refusal::ProofRejected
        );
        for detail in ["", "line\nbreak", &"a".repeat(201)] {
            assert!(
                refusal(StatusCode::TOO_MANY_REQUESTS, body("rate_limited", detail))
                    == Refusal::Unavailable,
                "{detail:?}"
            );
        }
        assert!(refusal(StatusCode::TOO_MANY_REQUESTS, None) == Refusal::Unavailable);
        assert!(refusal(StatusCode::BAD_REQUEST, body("", "the slug")) == Refusal::Refused);
        assert!(refusal(StatusCode::CONFLICT, None) == Refusal::Unavailable);
    }
}
