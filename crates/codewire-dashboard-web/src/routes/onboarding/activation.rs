//! Capacity-gated onboarding welcome, skip-plan, CLI install step, and waiting
//! summary screen (docs/journeys/onboarding.md).

use axum::{
    Form, Json,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;

use super::{
    CredentialFlags, chrome, mark_onboarding_completed_best_effort, next_after_plan_live,
    resolve_onboarding_progress, resolve_org, valid_form,
};
use crate::{
    auth::authenticated_identity,
    billing_connect,
    connect::organizations,
    credentials_connect,
    error::WebError,
    response::{error_page, login_redirect, redirect, render_page},
    routes::ONBOARDING_WORKSPACE_PATH,
    security::{canonical_cookie, csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::{OnboardingCliTemplate, OnboardingWaitingTemplate, OnboardingWelcomeTemplate},
    view::{CsrfSubmission, valid_organization_slug},
};

pub(crate) const ONBOARDING_WELCOME_PATH: &str = "/onboarding/welcome";

/// Onboarding start screen (`GET /onboarding/welcome`), shown ONLY for
/// capacity-gated accounts waiting for activation (`!identity.cloud_activated()`).
/// Already-activated accounts skip directly to `/onboarding/workspace` (or
/// their first incomplete step).
pub(in crate::routes) async fn welcome_page(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let Ok(cookie) = canonical_cookie(&headers) else {
        return login_redirect(ONBOARDING_WELCOME_PATH, &headers);
    };
    let identity = match authenticated_identity(&state, &headers).await {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => return login_redirect(ONBOARDING_WELCOME_PATH, &headers),
        Err(error) => return error_page(error),
    };
    let orgs = organizations(&state, cookie.clone())
        .await
        .unwrap_or_default();
    if identity.cloud_activated() || orgs.iter().any(|org| !org.cloud_activation_pending) {
        if orgs.iter().any(|org| valid_organization_slug(&org.slug)) {
            let progress = resolve_onboarding_progress(
                &state,
                &identity,
                &headers,
                cookie.clone(),
                &orgs,
                None,
            )
            .await;
            if let Some(next) = progress.first_incomplete_path() {
                return redirect(next, &headers);
            }
            if !identity.onboarding_completed() {
                mark_onboarding_completed_best_effort(&state, cookie).await;
            }
            return redirect(format!("/{}/", progress.org_slug), &headers);
        }
        return redirect(ONBOARDING_WORKSPACE_PATH.to_owned(), &headers);
    }
    let csrf = page_csrf_token(&headers);
    let step_done = [
        false,
        false,
        identity.two_factor_enabled(),
        false,
        false,
        identity.cli_signed_in(),
    ];
    let chrome = chrome(0, &identity, "", csrf.clone(), step_done, false, &headers);
    with_csrf_cookie(
        render_page(OnboardingWelcomeTemplate { chrome: &chrome }),
        csrf_cookie(&state.public_origin, &csrf),
    )
}

/// Skip adding a card / choosing a plan today (`POST /{slug}/onboarding/plan/_actions/skip`).
pub(in crate::routes) async fn skip_plan_action(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<CsrfSubmission>,
) -> Response {
    if !valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let continuation = format!("/{slug}/onboarding/plan");
    let (identity, org, cookie) =
        match resolve_org(&state, &headers, &slug, &continuation, false).await {
            Ok(resolved) => resolved,
            Err(response) => return response,
        };
    if !valid_form(&state, &headers, &form.csrf) {
        return error_page(WebError::CsrfRejected);
    }
    let next = next_after_plan_live(&state, &identity, cookie, &org.slug, false).await;
    let mut response = crate::security::with_response_cookie(
        redirect(next, &headers),
        crate::security::clear_onboarding_plan_cookie(&state.public_origin),
    );
    if let Some(skipped_cookie) =
        crate::security::onboarding_plan_skipped_cookie(&state.public_origin, &org.slug)
    {
        response = crate::security::with_response_cookie(response, skipped_cookie);
    }
    response
}

/// Step 6: Install the Codewire CLI (`GET /{slug}/onboarding/cli`), shown at
/// the end of onboarding for both waiting and active accounts.
pub(in crate::routes) async fn cli_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let continuation = format!("/{slug}/onboarding/cli");
    let (identity, org, cookie) =
        match resolve_org(&state, &headers, &slug, &continuation, true).await {
            Ok(resolved) => resolved,
            Err(response) => return response,
        };
    let (plan_done, credentials) = tokio::join!(
        billing_connect::organization_onboarding_plan_done(&state, cookie.clone(), &org.id),
        credentials_connect::list_credentials(&state, cookie),
    );
    let plan_done = plan_done.unwrap_or(false);
    let credentials = credentials.unwrap_or_default();
    let flags = CredentialFlags::from_credentials(&credentials);
    let waiting_activation = !identity.cloud_activated() || org.cloud_activation_pending;
    let csrf = page_csrf_token(&headers);
    let step_done = [
        true,
        plan_done,
        identity.two_factor_enabled(),
        flags.code_done(),
        flags.ai_done(),
        identity.cli_signed_in(),
    ];
    let chrome = chrome(
        6,
        &identity,
        &org.slug,
        csrf.clone(),
        step_done,
        false,
        &headers,
    );
    with_csrf_cookie(
        render_page(OnboardingCliTemplate {
            chrome: &chrome,
            cli_signed_in: identity.cli_signed_in(),
            waiting_activation,
        }),
        csrf_cookie(&state.public_origin, &csrf),
    )
}

#[derive(Serialize)]
struct CliStatusResponse {
    cli_signed_in: bool,
}

/// Lightweight live status check (`GET /{slug}/onboarding/cli/_status`) called
/// when the browser tab regains focus after running `cw login` in a terminal.
pub(in crate::routes) async fn cli_status(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !valid_organization_slug(&slug) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let identity = match authenticated_identity(&state, &headers).await {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
    };
    let mut response = Json(CliStatusResponse {
        cli_signed_in: identity.cli_signed_in(),
    })
    .into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(crate::security::PRIVATE_CACHE_CONTROL),
    );
    response
}

/// Onboarding completion waiting state (`GET /{slug}/onboarding/waiting`),
/// shown ONLY while waiting for cloud capacity activation. Already-activated
/// accounts skip directly to their organization dashboard.
pub(in crate::routes) async fn waiting_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let continuation = format!("/{slug}/onboarding/waiting");
    let (identity, org, cookie) =
        match resolve_org(&state, &headers, &slug, &continuation, true).await {
            Ok(resolved) => resolved,
            Err(response) => return response,
        };
    if identity.cloud_activated() && !org.cloud_activation_pending {
        if !identity.onboarding_completed() {
            mark_onboarding_completed_best_effort(&state, cookie).await;
        }
        return redirect(format!("/{}/", org.slug), &headers);
    }
    let facts = billing_connect::onboarding_billing_facts(&state, cookie, &org.id)
        .await
        .ok();
    let (billing_summary, billing_badge_label, billing_badge_tone) = match facts.as_ref() {
        Some(f) if !f.pending_plan.trim().is_empty() => {
            let label =
                billing_connect::pending_plan_display(&f.pending_plan).unwrap_or("Reserved");
            (
                format!("{label} reserved ($0 charged today)"),
                "Saved",
                "success",
            )
        }
        Some(f) if f.has_payment_method => (
            "Card saved ($0 charged today)".to_owned(),
            "Saved",
            "success",
        ),
        _ => (
            "Skipped for now — you can add a card anytime on Billing.".to_owned(),
            "Optional",
            "neutral",
        ),
    };
    let csrf = page_csrf_token(&headers);
    let step_done = [
        true,
        facts.as_ref().is_some_and(|f| f.plan_done),
        identity.two_factor_enabled(),
        true,
        true,
        identity.cli_signed_in(),
    ];
    let chrome = chrome(
        7,
        &identity,
        &org.slug,
        csrf.clone(),
        step_done,
        false,
        &headers,
    );
    with_csrf_cookie(
        render_page(OnboardingWaitingTemplate {
            chrome: &chrome,
            org_name: org.display_name(),
            billing_summary: &billing_summary,
            billing_badge_label,
            billing_badge_tone,
        }),
        csrf_cookie(&state.public_origin, &csrf),
    )
}
