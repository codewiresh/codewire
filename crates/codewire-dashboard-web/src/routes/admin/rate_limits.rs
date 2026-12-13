//! `/admin/rate-limits/`: platform-admin rate-limit management for global
//! `rate_limit_settings`, per-user `rate_limit_overrides`, plan defaults in
//! `billing_plan_definitions`, and live active `rate_limit` windows (#7540).

use axum::{
    Form,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use connectrpc::{ConnectError, ErrorCode};
use serde::Deserialize;

use super::{
    ACCOUNTS_PATH, account_redirect, admin_action_page_context_for, admin_context, valid_identifier,
};
use crate::{
    admin_connect::{
        pricing::{self, CardVersion, PlanLimitsUpdate},
        rate_limits::{self, RateLimitsPageView},
    },
    error::WebError,
    response::{error_page, login_redirect, redirect, render_template},
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::AdminRateLimitsTemplate,
    view::DashboardView,
};

#[cfg(test)]
mod tests;

pub(in crate::routes) const RATE_LIMITS_PATH: &str = "/admin/rate-limits/";
const RATE_LIMITS_UNAVAILABLE: &str = "Rate limits can't be loaded right now.";

#[derive(Debug, Default, Deserialize)]
pub(in crate::routes) struct RateLimitsQuery {
    #[serde(default)]
    org: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    user: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    limit: String,
    #[serde(default)]
    plan: String,
}

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct GlobalRateLimitSetSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    max_requests: String,
}

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct GlobalRateLimitClearSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
}

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct UserOverrideSetSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    user_id: String,
    name: String,
    max_requests: String,
    #[serde(default)]
    q: String,
}

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct UserOverrideClearSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    user_id: String,
    name: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    account: String,
}

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct PlanRateLimitsUpdateSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    plan_key: String,
    expected_updated_at: String,
    max_vcpu: String,
    max_memory_gib: String,
    max_disk_gib: String,
    #[serde(default)]
    max_concurrent_sandboxes: String,
    #[serde(default)]
    max_team_members: String,
    max_creates_per_minute: String,
    max_creates_per_hour: String,
    max_starts_per_minute: String,
}

pub(in crate::routes) async fn page(
    State(state): State<AppState>,
    Query(query): Query<RateLimitsQuery>,
    headers: HeaderMap,
) -> Response {
    let (dashboard, cookie) =
        match admin_context(&state, &headers, RATE_LIMITS_PATH, &query.org).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let token = page_csrf_token(&headers);
    let user_query = bounded_query(&query.q);
    let prefill_user_id = if valid_identifier(&query.user) {
        query.user.clone()
    } else {
        String::new()
    };
    let mut page = RateLimitsPageView {
        csrf_token: token.clone(),
        user_query: user_query.clone(),
        prefill_user_id,
        ..Default::default()
    };

    match rate_limits::get_rate_limits(&state, cookie.clone(), user_query, 100).await {
        Ok(overview) => {
            page.global_limits = overview.global_limits;
            page.per_user_limit_names = overview.per_user_limit_names;
            page.user_overrides = overview.user_overrides;
            page.active_windows = overview.active_windows;
            page.matching_users = overview.matching_users;
        }
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            return login_redirect(RATE_LIMITS_PATH, &headers);
        }
        Err(error) if error.code == ErrorCode::PermissionDenied => {
            return error_page(WebError::Forbidden);
        }
        Err(_) => {
            page.rate_limits_unavailable = true;
        }
    }

    match pricing::plan_definitions(&state, cookie).await {
        Ok(plans) => page.plans = plans,
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            return login_redirect(RATE_LIMITS_PATH, &headers);
        }
        Err(error) if error.code == ErrorCode::PermissionDenied => {
            return error_page(WebError::Forbidden);
        }
        Err(_) => {
            page.plans_unavailable = true;
        }
    }

    page.message = message_text(&query.message, &query.limit, &query.plan);
    page.error = if page.rate_limits_unavailable && page.plans_unavailable {
        RATE_LIMITS_UNAVAILABLE.to_owned()
    } else if !query.error.is_empty() {
        error_text(&query.error).to_owned()
    } else if page.rate_limits_unavailable {
        RATE_LIMITS_UNAVAILABLE.to_owned()
    } else {
        String::new()
    };

    with_csrf_cookie(
        render(&dashboard, &page, StatusCode::OK),
        csrf_cookie(&state.public_origin, &token),
    )
}

pub(in crate::routes) async fn set_global(
    State(state): State<AppState>,
    Query(query): Query<RateLimitsQuery>,
    headers: HeaderMap,
    Form(submission): Form<GlobalRateLimitSetSubmission>,
) -> Response {
    let (_, cookie) = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        RATE_LIMITS_PATH,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let Some(name) = valid_limit_name(&submission.name) else {
        return rate_limits_redirect(&[("error", "invalid")], &headers);
    };
    let Some(max_requests) = parse_non_negative_i32(&submission.max_requests) else {
        return rate_limits_redirect(&[("error", "invalid-count")], &headers);
    };
    match rate_limits::set_global_rate_limit(&state, cookie, name.to_owned(), max_requests).await {
        Ok(()) => rate_limits_redirect(&[("message", "global-saved"), ("limit", name)], &headers),
        Err(error) => action_error(&error, &headers),
    }
}

pub(in crate::routes) async fn clear_global(
    State(state): State<AppState>,
    Query(query): Query<RateLimitsQuery>,
    headers: HeaderMap,
    Form(submission): Form<GlobalRateLimitClearSubmission>,
) -> Response {
    let (_, cookie) = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        RATE_LIMITS_PATH,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let Some(name) = valid_limit_name(&submission.name) else {
        return rate_limits_redirect(&[("error", "invalid")], &headers);
    };
    match rate_limits::clear_global_rate_limit(&state, cookie, name.to_owned()).await {
        Ok(true) => {
            rate_limits_redirect(&[("message", "global-cleared"), ("limit", name)], &headers)
        }
        Ok(false) => rate_limits_redirect(&[("message", "unchanged")], &headers),
        Err(error) => action_error(&error, &headers),
    }
}

pub(in crate::routes) async fn set_user_override(
    State(state): State<AppState>,
    Query(query): Query<RateLimitsQuery>,
    headers: HeaderMap,
    Form(submission): Form<UserOverrideSetSubmission>,
) -> Response {
    let (_, cookie) = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        RATE_LIMITS_PATH,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let q = bounded_query(&submission.q);
    if !valid_identifier(&submission.user_id) {
        return rate_limits_redirect_with_query(&[("error", "user-not-found")], &q, &headers);
    }
    let Some(name) = valid_limit_name(&submission.name) else {
        return rate_limits_redirect_with_query(&[("error", "invalid")], &q, &headers);
    };
    let Some(max_requests) = parse_non_negative_i32(&submission.max_requests) else {
        return rate_limits_redirect_with_query(&[("error", "invalid-count")], &q, &headers);
    };
    match rate_limits::set_user_rate_limit_override(
        &state,
        cookie,
        submission.user_id,
        name.to_owned(),
        max_requests,
    )
    .await
    {
        Ok(()) => rate_limits_redirect_with_query(
            &[("message", "override-saved"), ("limit", name)],
            &q,
            &headers,
        ),
        Err(error) => action_error_with_query(&error, &q, &headers),
    }
}

pub(in crate::routes) async fn clear_user_override(
    State(state): State<AppState>,
    Query(query): Query<RateLimitsQuery>,
    headers: HeaderMap,
    Form(submission): Form<UserOverrideClearSubmission>,
) -> Response {
    let (_, cookie) = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        RATE_LIMITS_PATH,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let q = bounded_query(&submission.q);
    if !valid_identifier(&submission.user_id) {
        return rate_limits_redirect_with_query(&[("error", "user-not-found")], &q, &headers);
    }
    let Some(name) = valid_limit_name(&submission.name) else {
        return rate_limits_redirect_with_query(&[("error", "invalid")], &q, &headers);
    };
    match rate_limits::clear_user_rate_limit_override(
        &state,
        cookie,
        submission.user_id,
        name.to_owned(),
    )
    .await
    {
        Ok(true) => rate_limits_redirect_with_query(
            &[("message", "override-cleared"), ("limit", name)],
            &q,
            &headers,
        ),
        Ok(false) => rate_limits_redirect_with_query(&[("message", "unchanged")], &q, &headers),
        Err(error) => action_error_with_query(&error, &q, &headers),
    }
}

/// Remove one per-user rate-limit override from `/admin/accounts/` and return
/// to `/admin/accounts/` (preserving `?account=<id>` when narrowed).
pub(in crate::routes) async fn clear_user_override_from_accounts(
    State(state): State<AppState>,
    Query(query): Query<super::AdminQuery>,
    headers: HeaderMap,
    Form(submission): Form<UserOverrideClearSubmission>,
) -> Response {
    let (_, cookie) = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        ACCOUNTS_PATH,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !valid_identifier(&submission.user_id) {
        return account_redirect("", "not-found", &headers);
    }
    let Some(name) = valid_limit_name(&submission.name) else {
        return account_redirect("", "rate-limit-invalid", &headers);
    };
    match rate_limits::clear_user_rate_limit_override(
        &state,
        cookie,
        submission.user_id,
        name.to_owned(),
    )
    .await
    {
        Ok(_) => {
            if valid_identifier(&submission.account) {
                let target = format!(
                    "{ACCOUNTS_PATH}?{}",
                    url::form_urlencoded::Serializer::new(String::new())
                        .append_pair("account", &submission.account)
                        .append_pair("message", "rate-limit-override-cleared")
                        .finish()
                );
                redirect(target, &headers)
            } else {
                account_redirect("rate-limit-override-cleared", "", &headers)
            }
        }
        Err(error) => match error.code {
            ErrorCode::Unauthenticated => login_redirect(ACCOUNTS_PATH, &headers),
            ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
            ErrorCode::InvalidArgument => account_redirect("", "rate-limit-invalid", &headers),
            _ => account_redirect("", "unavailable", &headers),
        },
    }
}

pub(in crate::routes) async fn update_plan(
    State(state): State<AppState>,
    Query(query): Query<RateLimitsQuery>,
    headers: HeaderMap,
    Form(submission): Form<PlanRateLimitsUpdateSubmission>,
) -> Response {
    let (_, cookie) = match admin_action_page_context_for(
        &state,
        &headers,
        &submission.csrf,
        &query.org,
        RATE_LIMITS_PATH,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let Some(version) = CardVersion::parse(&submission.expected_updated_at)
        .filter(|_| valid_plan_key(&submission.plan_key))
    else {
        return rate_limits_redirect(&[("error", "invalid")], &headers);
    };
    let parsed = (
        parse_positive_i32(&submission.max_vcpu),
        parse_positive_i32(&submission.max_memory_gib),
        parse_positive_i32(&submission.max_disk_gib),
        parse_optional_positive_i32(&submission.max_concurrent_sandboxes),
        parse_optional_positive_i32(&submission.max_team_members),
        parse_positive_i32(&submission.max_creates_per_minute),
        parse_positive_i32(&submission.max_creates_per_hour),
        parse_positive_i32(&submission.max_starts_per_minute),
    );
    let (
        Some(max_vcpu),
        Some(max_memory_gib),
        Some(max_disk_gib),
        Ok(max_concurrent_sandboxes),
        Ok(max_team_members),
        Some(max_creates_per_minute),
        Some(max_creates_per_hour),
        Some(max_starts_per_minute),
    ) = parsed
    else {
        return rate_limits_redirect(&[("error", "plan-invalid")], &headers);
    };
    let limits = PlanLimitsUpdate {
        max_vcpu,
        max_memory_gib,
        max_disk_gib,
        max_concurrent_sandboxes,
        max_team_members,
        max_creates_per_minute: Some(max_creates_per_minute),
        max_creates_per_hour: Some(max_creates_per_hour),
        max_starts_per_minute: Some(max_starts_per_minute),
    };
    match pricing::update_plan_definition(
        &state,
        cookie,
        submission.plan_key.clone(),
        limits,
        version,
    )
    .await
    {
        Ok(()) => rate_limits_redirect(
            &[("message", "plan-saved"), ("plan", &submission.plan_key)],
            &headers,
        ),
        Err(error) if error.code == ErrorCode::FailedPrecondition => {
            rate_limits_redirect(&[("error", "plan-stale")], &headers)
        }
        Err(error) if error.code == ErrorCode::InvalidArgument => {
            rate_limits_redirect(&[("error", "plan-invalid")], &headers)
        }
        Err(error) => action_error(&error, &headers),
    }
}

fn render(dashboard: &DashboardView, page: &RateLimitsPageView, status: StatusCode) -> Response {
    render_template(
        status,
        AdminRateLimitsTemplate {
            view: dashboard,
            page,
        },
    )
}

fn action_error(error: &ConnectError, headers: &HeaderMap) -> Response {
    action_error_with_query(error, "", headers)
}

fn action_error_with_query(error: &ConnectError, q: &str, headers: &HeaderMap) -> Response {
    match error.code {
        ErrorCode::Unauthenticated => login_redirect(RATE_LIMITS_PATH, headers),
        ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        ErrorCode::NotFound => {
            rate_limits_redirect_with_query(&[("error", "user-not-found")], q, headers)
        }
        ErrorCode::InvalidArgument => {
            rate_limits_redirect_with_query(&[("error", "invalid")], q, headers)
        }
        _ => rate_limits_redirect_with_query(&[("error", "unavailable")], q, headers),
    }
}

fn rate_limits_redirect(params: &[(&str, &str)], headers: &HeaderMap) -> Response {
    rate_limits_redirect_with_query(params, "", headers)
}

fn rate_limits_redirect_with_query(
    params: &[(&str, &str)],
    q: &str,
    headers: &HeaderMap,
) -> Response {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in params {
        if !value.is_empty() {
            serializer.append_pair(name, value);
        }
    }
    if !q.is_empty() {
        serializer.append_pair("q", q);
    }
    let query = serializer.finish();
    let target = if query.is_empty() {
        RATE_LIMITS_PATH.to_owned()
    } else {
        format!("{RATE_LIMITS_PATH}?{query}")
    };
    redirect(target, headers)
}

fn valid_limit_name(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    ((1..=63).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'))
    .then_some(trimmed)
}

fn valid_plan_key(raw: &str) -> bool {
    matches!(raw.trim(), "payg" | "pro" | "max" | "ultra")
}

fn bounded_query(raw: &str) -> String {
    raw.trim().chars().take(128).collect()
}

fn parse_non_negative_i32(raw: &str) -> Option<i32> {
    raw.trim().parse::<i32>().ok().filter(|&v| v >= 0)
}

fn parse_positive_i32(raw: &str) -> Option<i32> {
    raw.trim().parse::<i32>().ok().filter(|&v| v >= 1)
}

fn parse_optional_positive_i32(raw: &str) -> Result<Option<i32>, ()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        trimmed
            .parse::<i32>()
            .ok()
            .filter(|&v| v >= 1)
            .map(Some)
            .ok_or(())
    }
}

fn message_text(code: &str, limit: &str, plan: &str) -> String {
    match code {
        "global-saved" => match valid_limit_name(limit) {
            Some(name) => format!("Global override saved for {name}."),
            None => "Global override saved.".to_owned(),
        },
        "global-cleared" => match valid_limit_name(limit) {
            Some(name) => format!("Global override reset to default for {name}."),
            None => "Global override reset to default.".to_owned(),
        },
        "override-saved" => match valid_limit_name(limit) {
            Some(name) => format!("Per-user override saved for {name}."),
            None => "Per-user override saved.".to_owned(),
        },
        "override-cleared" => match valid_limit_name(limit) {
            Some(name) => format!("Per-user override removed for {name}."),
            None => "Per-user override removed.".to_owned(),
        },
        "plan-saved" => match plan {
            "payg" => "Pay as you go rate limits saved.".to_owned(),
            "pro" => "Pro rate limits saved.".to_owned(),
            "max" => "Max rate limits saved.".to_owned(),
            "ultra" => "Ultra rate limits saved.".to_owned(),
            _ => "Plan rate limits saved.".to_owned(),
        },
        "unchanged" => "Nothing changed.".to_owned(),
        _ => String::new(),
    }
}

fn error_text(code: &str) -> &'static str {
    match code {
        "invalid" => {
            "That rate-limit change is not allowed. Only configurable limits can be edited."
        }
        "invalid-count" => "Enter a whole number 0 or greater.",
        "user-not-found" => "That account could not be found.",
        "plan-invalid" => "Plan rate limits must be positive whole numbers (at least 1).",
        "plan-stale" => "This plan changed since you opened it. Reload and try again.",
        "unavailable" => RATE_LIMITS_UNAVAILABLE,
        _ => "",
    }
}
