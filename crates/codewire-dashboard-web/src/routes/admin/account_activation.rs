//! Admin 1-click cloud activation (`POST /admin/accounts/_actions/activate`):
//! activates the account and owned organizations in the IdP, starts any
//! reserved pending plan in `codewire-billing` on the saved card, and sends
//! one accurate activation email (docs/journeys/onboarding.md).

use axum::{
    Form,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde::{Deserialize, Serialize};

use super::{ACCOUNTS_PATH, AdminQuery, account_redirect, admin_action_page_context_for};
use crate::{
    billing_connect,
    error::WebError,
    raw_auth::{append_session_cookies, post_json},
    response::{error_page, login_redirect},
    routes::organization_governance::valid_identifier,
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct ActivateAccountSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    user_id: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SetCloudActivationRequest {
    active: bool,
    send_email: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActivatedOrgResponse {
    id: String,
    name: String,
    slug: String,
    #[serde(default)]
    pending_plan: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetCloudActivationResponse {
    #[serde(default)]
    organizations: Vec<ActivatedOrgResponse>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SendActivationEmailRequest<'a> {
    org_name: Option<&'a str>,
    org_slug: Option<&'a str>,
    plan_summary: Option<&'a str>,
    billing_note: Option<&'a str>,
    payment_action_required: bool,
}

#[derive(Debug, Deserialize)]
struct SendActivationEmailResponse {
    #[allow(dead_code)]
    #[serde(default)]
    sent: bool,
}

fn plan_label(plan: &str) -> &'static str {
    match plan.trim().to_ascii_lowercase().as_str() {
        "pro" => "Pro ($40/month)",
        "max" => "Max ($100/month)",
        "ultra" => "Ultra ($500/month)",
        "payg" => "Pay as you go ($0/month)",
        _ => "Cloud",
    }
}

pub(in crate::routes) async fn activate_account(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<ActivateAccountSubmission>,
) -> Response {
    let cookie = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        ACCOUNTS_PATH,
    )
    .await
    {
        Ok((_, cookie)) => cookie,
        Err(response) => return response,
    };
    if !valid_identifier(&submission.user_id) {
        return account_redirect("", "invalid", &headers);
    }

    let path = format!("/api/admin/accounts/{}/activation", submission.user_id);
    let identity = match post_json::<_, SetCloudActivationResponse>(
        &state,
        &path,
        Some(cookie.clone()),
        &SetCloudActivationRequest {
            active: true,
            send_email: false,
        },
    )
    .await
    {
        Ok(identity) => identity,
        Err(()) => return account_redirect("", "unavailable", &headers),
    };
    if identity.status == StatusCode::UNAUTHORIZED {
        return login_redirect(ACCOUNTS_PATH, &headers);
    }
    if identity.status == StatusCode::FORBIDDEN {
        return error_page(WebError::Forbidden);
    }
    if identity.status == StatusCode::NOT_FOUND {
        return append_session_cookies(account_redirect("", "not-found", &headers), &identity);
    }
    if !identity.status.is_success() {
        return append_session_cookies(account_redirect("", "unavailable", &headers), &identity);
    }

    let orgs = identity
        .body
        .as_ref()
        .map(|body| body.organizations.as_slice())
        .unwrap_or(&[]);

    let mut primary_org_name: Option<String> = None;
    let mut primary_org_slug: Option<String> = None;
    let mut plan_summary: Option<String> = None;
    let mut billing_note: Option<String> = None;
    let mut payment_action_required = false;

    for org in orgs {
        if primary_org_name.is_none() {
            primary_org_name = Some(org.name.clone());
            primary_org_slug = Some(org.slug.clone());
        }
        let Some(pending) = org
            .pending_plan
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        match billing_connect::activate_pending_plan(&state, cookie.clone(), org.id.clone()).await {
            Ok(activated) => {
                let effective = if activated.plan.is_empty() {
                    pending
                } else {
                    activated.plan.as_str()
                };
                let label = plan_label(effective);
                plan_summary = Some(label.to_owned());
                if activated.payment_action_required {
                    payment_action_required = true;
                    billing_note = Some(format!(
                        "Your organization is active, but your card needs confirmation to finish starting {label}. Visit Billing to complete payment."
                    ));
                } else {
                    billing_note =
                        Some(format!("Your {label} plan is now active for {}.", org.name));
                }
            }
            Err(error) => {
                tracing::warn!(
                    org_id = %org.id,
                    pending_plan = pending,
                    ?error,
                    "admin activation: failed to start reserved pending plan; account remains activated"
                );
                payment_action_required = true;
                plan_summary = Some(plan_label(pending).to_owned());
                billing_note = Some(format!(
                    "Your organization is active. Visit Billing for {} to confirm your plan and card.",
                    org.name
                ));
            }
        }
    }

    let email_path = format!(
        "/api/admin/accounts/{}/activation-email",
        submission.user_id
    );
    let email_result = post_json::<_, SendActivationEmailResponse>(
        &state,
        &email_path,
        Some(cookie),
        &SendActivationEmailRequest {
            org_name: primary_org_name.as_deref(),
            org_slug: primary_org_slug.as_deref(),
            plan_summary: plan_summary.as_deref(),
            billing_note: billing_note.as_deref(),
            payment_action_required,
        },
    )
    .await;

    let response = match email_result {
        Ok(res) if res.status.is_success() => {
            let message = if payment_action_required {
                "account-activated-payment-action"
            } else {
                "account-activated"
            };
            account_redirect(message, "", &headers)
        }
        _ => account_redirect("", "email-unavailable", &headers),
    };
    append_session_cookies(response, &identity)
}
