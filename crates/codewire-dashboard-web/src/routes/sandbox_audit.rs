//! A Sandbox's Audit log page (#6189; SPEC.md "Sandbox audit log", "The
//! dashboard page"): its events in `cw audit`'s words, filtered by kind and
//! time, with a one-step Allow on a refusal a rule can allow.

use axum::{
    Form,
    extract::{Path, RawQuery, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use connectrpc::ErrorCode;
use serde::Deserialize;

use crate::{
    audit_connect::{self, AuditRead},
    error::WebError,
    network_policies_connect::{self, RuleInput},
    response::{error_page, render_page},
    routes::organization_governance::{
        action_context, connect_page_error, get_context_without_rail, mutation_redirect,
    },
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::SandboxAuditTemplate,
};

#[path = "sandbox_audit/view.rs"]
pub(crate) mod view;

use view::{AuditPage, Filters};

pub(crate) struct AuditPageView {
    pub(crate) page: AuditPage,
    pub(crate) chips: Vec<view::Chip>,
    pub(crate) ranges: Vec<view::RangeChoice>,
    pub(crate) csrf_token: String,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct AllowSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    policy: String,
    /// The revision the page showed; an edit since is refused, not lost.
    revision: u32,
    /// `pypi.org:443`, `[2001:db8::1]:443` or an address.
    target: String,
}

fn audit_path(slug: &str, environment_id: &str) -> String {
    format!("/{slug}/{environment_id}/audit/")
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

fn error_text(code: &str) -> &'static str {
    match code {
        "not-authorized" => "Only an organization owner or admin can change network policies.",
        "revision" => "The policy changed since this page was read. Look again before allowing.",
        "unavailable" => "The policy could not be changed. Try again.",
        _ => "",
    }
}

pub(super) async fn page(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let query = query.unwrap_or_default();
    let continuation = format!("{}?{query}", audit_path(&slug, &environment_id));
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug)
        || !super::terminal::canonical_environment_id(&environment_id)
    {
        return error_page(WebError::NotFound);
    }
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let filters = Filters::parse(&query);
    let feedback = |name: &str| {
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default()
    };
    let read = AuditRead {
        kinds: filters.proto_kinds(),
        since_seconds: now() - filters.range_seconds(),
        cursor: filters.cursor.clone(),
    };
    let mut page =
        match audit_connect::list(&state, cookie, &organization.id, &environment_id, &read).await {
            Ok(response) => view::page(&response, &filters, now(), organization.can_admin),
            Err(error) if error.code == ErrorCode::Unimplemented => AuditPage {
                environment_id: environment_id.clone(),
                unavailable: true,
                ..AuditPage::default()
            },
            Err(error) if error.code == ErrorCode::DeadlineExceeded => AuditPage {
                environment_id: environment_id.clone(),
                error: "Reading these events took too long. Choose a shorter time.".to_owned(),
                ..AuditPage::default()
            },
            Err(error) => return connect_page_error(error, &continuation, &headers),
        };
    if feedback("message") == "allowed" {
        page.message =
            "Allowed. New refusals of it stop once the Sandbox enforces the new revision."
                .to_owned();
    }
    if page.error.is_empty() {
        page.error = error_text(&feedback("error")).to_owned();
    }
    let token = page_csrf_token(&headers);
    let view = AuditPageView {
        chips: view::chips(&filters),
        ranges: view::ranges(&filters),
        page,
        csrf_token: token.clone(),
    };
    let response = render_page(SandboxAuditTemplate {
        view: &dashboard,
        organization: &organization,
        page: &view,
        active_tab: "sandboxes",
    });
    with_csrf_cookie(
        response.into_response(),
        csrf_cookie(&state.public_origin, &token),
    )
}

/// `pypi.org:443` as the policy's rule: a target and its one port.
fn rule(target: &str) -> Option<RuleInput> {
    // An IPv6 address with a port is bracketed; a bare one has no port.
    let (host, port) = match target.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') || host.starts_with('[') => {
            (host, port.parse::<u32>().ok()?)
        }
        _ => (target, 443),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    (!host.is_empty() && (1..=65_535).contains(&port)).then(|| RuleInput {
        target: host.to_owned(),
        ports: vec![port],
    })
}

/// Allows one refused destination in the Sandbox's own policy: a new
/// revision, as `cw --cloud policy allow POLICY TARGET` makes.
pub(super) async fn allow(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(submission): Form<AllowSubmission>,
) -> Response {
    let back = audit_path(&slug, &environment_id);
    if !super::terminal::canonical_environment_id(&environment_id) {
        return error_page(WebError::NotFound);
    }
    let (_, organization, cookie) =
        match action_context(&state, &headers, &slug, &submission.csrf, back.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.can_admin {
        return mutation_redirect(back, "", "not-authorized", &headers);
    }
    let Some(rule) = rule(&submission.target) else {
        return mutation_redirect(back, "", "unavailable", &headers);
    };
    let result = network_policies_connect::update(
        &state,
        cookie.clone(),
        &organization.id,
        &submission.policy,
        &[rule],
        &[],
        submission.revision,
    )
    .await;
    match result {
        Ok(()) => mutation_redirect(back, "allowed", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            connect_page_error(error, &back, &headers)
        }
        Err(_) => {
            // A refusal against an older revision is a concurrent save.
            let current =
                network_policies_connect::get(&state, cookie, &organization.id, &submission.policy)
                    .await
                    .map(|detail| detail.policy.revision);
            let code = if current.is_ok_and(|current| current != submission.revision) {
                "revision"
            } else {
                "unavailable"
            };
            mutation_redirect(back, "", code, &headers)
        }
    }
}

#[cfg(test)]
#[path = "sandbox_audit_tests.rs"]
mod tests;
