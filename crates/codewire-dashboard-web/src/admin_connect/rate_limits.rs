//! Connect-RPC client and view models for `/admin/rate-limits/` and the
//! per-user rate-limit overrides section on `/admin/accounts/` (#7540).

use axum::http::HeaderValue;
use buffa_types::Timestamp;
use codewire_admin_proto::codewire::admin::v1::{
    ActiveRateLimitWindow, ClearGlobalRateLimitRequest, ClearUserRateLimitOverrideRequest,
    GetRateLimitsRequest, GlobalRateLimit, RateLimitUserMatch, SetGlobalRateLimitRequest,
    SetUserRateLimitOverrideRequest, UserRateLimitOverride,
};
use connectrpc::ConnectError;

use super::{admin_client, pricing::PlanDefinitionView};
use crate::{state::AppState, time_display::calendar_datetime};

#[derive(Debug, Clone)]
pub(crate) struct GlobalRateLimitView {
    pub(crate) name: String,
    pub(crate) window_label: String,
    pub(crate) scope_label: &'static str,
    pub(crate) per_user: bool,
    pub(crate) default_summary: String,
    pub(crate) has_override: bool,
    pub(crate) override_display: String,
    pub(crate) input_value: String,
    pub(crate) updated_by: String,
    pub(crate) updated_at_iso: String,
    pub(crate) updated_display: String,
}

#[derive(Debug, Clone)]
pub(crate) struct UserRateLimitOverrideView {
    pub(crate) user_id: String,
    pub(crate) user_email: String,
    pub(crate) display_name: String,
    pub(crate) name: String,
    pub(crate) max_requests: i32,
    pub(crate) updated_by: String,
    pub(crate) updated_at_iso: String,
    pub(crate) updated_display: String,
}

#[derive(Debug, Clone)]
pub(crate) struct RateLimitUserMatchView {
    pub(crate) user_id: String,
    pub(crate) label: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ActiveRateLimitWindowView {
    pub(crate) key: String,
    pub(crate) limit_name: String,
    pub(crate) user_id: String,
    pub(crate) has_user_link: bool,
    pub(crate) subject_display: String,
    pub(crate) usage_summary: String,
    pub(crate) usage_tone: &'static str,
    pub(crate) cap_display: String,
    pub(crate) source_label: &'static str,
    pub(crate) source_tone: &'static str,
    pub(crate) resets_at_iso: String,
    pub(crate) resets_at_display: String,
}

#[derive(Debug, Default)]
pub(crate) struct RateLimitsOverviewView {
    pub(crate) global_limits: Vec<GlobalRateLimitView>,
    pub(crate) per_user_limit_names: Vec<String>,
    pub(crate) user_overrides: Vec<UserRateLimitOverrideView>,
    pub(crate) active_windows: Vec<ActiveRateLimitWindowView>,
    pub(crate) matching_users: Vec<RateLimitUserMatchView>,
}

#[derive(Debug, Default)]
pub(crate) struct RateLimitsPageView {
    pub(crate) csrf_token: String,
    pub(crate) message: String,
    pub(crate) error: String,
    pub(crate) user_query: String,
    pub(crate) prefill_user_id: String,
    pub(crate) rate_limits_unavailable: bool,
    pub(crate) plans_unavailable: bool,
    pub(crate) global_limits: Vec<GlobalRateLimitView>,
    pub(crate) per_user_limit_names: Vec<String>,
    pub(crate) user_overrides: Vec<UserRateLimitOverrideView>,
    pub(crate) active_windows: Vec<ActiveRateLimitWindowView>,
    pub(crate) matching_users: Vec<RateLimitUserMatchView>,
    pub(crate) plans: Vec<PlanDefinitionView>,
}

pub(crate) async fn get_rate_limits(
    state: &AppState,
    cookie: HeaderValue,
    user_query: String,
    active_window_limit: i32,
) -> Result<RateLimitsOverviewView, ConnectError> {
    let response = admin_client(state, cookie)
        .get_rate_limits(GetRateLimitsRequest {
            user_query,
            active_window_limit,
            ..Default::default()
        })
        .await?
        .into_owned();

    let global_limits: Vec<GlobalRateLimitView> = response
        .global_limits
        .into_iter()
        .map(global_limit_view)
        .collect();
    let per_user_limit_names: Vec<String> = global_limits
        .iter()
        .filter(|limit| limit.per_user)
        .map(|limit| limit.name.clone())
        .collect();
    let user_overrides = response
        .user_overrides
        .into_iter()
        .map(user_override_view)
        .collect();
    let active_windows = response
        .active_windows
        .into_iter()
        .map(active_window_view)
        .collect();
    let matching_users = response
        .matching_users
        .into_iter()
        .map(user_match_view)
        .collect();

    Ok(RateLimitsOverviewView {
        global_limits,
        per_user_limit_names,
        user_overrides,
        active_windows,
        matching_users,
    })
}

pub(crate) async fn set_global_rate_limit(
    state: &AppState,
    cookie: HeaderValue,
    name: String,
    max_requests: i32,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_global_rate_limit(SetGlobalRateLimitRequest {
            name,
            max_requests,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn clear_global_rate_limit(
    state: &AppState,
    cookie: HeaderValue,
    name: String,
) -> Result<bool, ConnectError> {
    let response = admin_client(state, cookie)
        .clear_global_rate_limit(ClearGlobalRateLimitRequest {
            name,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.cleared)
}

pub(crate) async fn set_user_rate_limit_override(
    state: &AppState,
    cookie: HeaderValue,
    user_id: String,
    name: String,
    max_requests: i32,
) -> Result<(), ConnectError> {
    admin_client(state, cookie)
        .set_user_rate_limit_override(SetUserRateLimitOverrideRequest {
            user_id,
            name,
            max_requests,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn clear_user_rate_limit_override(
    state: &AppState,
    cookie: HeaderValue,
    user_id: String,
    name: String,
) -> Result<bool, ConnectError> {
    let response = admin_client(state, cookie)
        .clear_user_rate_limit_override(ClearUserRateLimitOverrideRequest {
            user_id,
            name,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.cleared)
}

fn global_limit_view(limit: GlobalRateLimit) -> GlobalRateLimitView {
    let window_label = format_window_secs(limit.window_secs);
    let default_summary = match limit.paid_default_max {
        Some(paid) => format!("{} (paid: {paid})", limit.default_max),
        None => limit.default_max.to_string(),
    };
    let (has_override, override_display, input_value) = match limit.override_max {
        Some(value) => (true, value.to_string(), value.to_string()),
        None => (false, String::new(), limit.default_max.to_string()),
    };
    let (updated_at_iso, updated_display) =
        format_optional_timestamp(limit.updated_at.into_option());
    GlobalRateLimitView {
        name: limit.name,
        window_label,
        scope_label: if limit.per_user { "Per user" } else { "Global" },
        per_user: limit.per_user,
        default_summary,
        has_override,
        override_display,
        input_value,
        updated_by: limit.updated_by.unwrap_or_default(),
        updated_at_iso,
        updated_display,
    }
}

fn user_override_view(item: UserRateLimitOverride) -> UserRateLimitOverrideView {
    let display_name = if item.user_name.trim().is_empty() {
        if item.user_email.trim().is_empty() {
            item.user_id.clone()
        } else {
            item.user_email.clone()
        }
    } else {
        item.user_name
    };
    let (updated_at_iso, updated_display) =
        format_optional_timestamp(item.updated_at.into_option());
    UserRateLimitOverrideView {
        user_id: item.user_id,
        user_email: item.user_email,
        display_name,
        name: item.name,
        max_requests: item.max_requests,
        updated_by: item.updated_by,
        updated_at_iso,
        updated_display,
    }
}

fn user_match_view(item: RateLimitUserMatch) -> RateLimitUserMatchView {
    let label = if item.name.trim().is_empty() {
        format!("{} ({})", item.email, item.user_id)
    } else {
        format!("{} — {} ({})", item.email, item.name, item.user_id)
    };
    RateLimitUserMatchView {
        user_id: item.user_id,
        label,
    }
}

fn active_window_view(window: ActiveRateLimitWindow) -> ActiveRateLimitWindowView {
    let (has_user_link, user_id, subject_display) = match window.user_id {
        Some(uid) if !uid.is_empty() => {
            let label = window
                .user_email
                .filter(|email| !email.trim().is_empty())
                .unwrap_or_else(|| uid.clone());
            (true, uid, label)
        }
        _ => (false, String::new(), window.subject),
    };
    let (usage_summary, usage_tone, cap_display) = match window.effective_cap {
        Some(cap) => {
            let tone = if window.count >= cap {
                "danger"
            } else if cap > 0 && i64::from(window.count) * 5 >= i64::from(cap) * 4 {
                "warning"
            } else {
                "success"
            };
            (
                format!("{} / {}", window.count, cap),
                tone,
                format!("{cap} / {}", format_window_secs(window.window_secs)),
            )
        }
        None if window.cap_source == "unlimited" => {
            (window.count.to_string(), "info", "Unlimited".to_owned())
        }
        None => (window.count.to_string(), "neutral", "Unknown".to_owned()),
    };
    let (source_label, source_tone) = match window.cap_source.as_str() {
        "user_override" => ("User override", "purple"),
        "global_setting" => ("Global override", "warning"),
        "plan_default" => ("Plan default", "info"),
        "unlimited" => ("Unlimited", "success"),
        "fixed" => ("Fixed cap", "neutral"),
        "default" => ("Code default", "neutral"),
        _ => ("Unknown", "neutral"),
    };
    let (resets_at_iso, resets_at_display) =
        format_optional_timestamp(window.resets_at.into_option());

    ActiveRateLimitWindowView {
        key: window.key,
        limit_name: window.limit_name,
        user_id,
        has_user_link,
        subject_display,
        usage_summary,
        usage_tone,
        cap_display,
        source_label,
        source_tone,
        resets_at_iso,
        resets_at_display,
    }
}

fn format_window_secs(window_secs: i64) -> String {
    match window_secs {
        60 => "1 min".to_owned(),
        3_600 => "1 hr".to_owned(),
        86_400 => "24 hr".to_owned(),
        other => format!("{other} s"),
    }
}

fn format_optional_timestamp(value: Option<Timestamp>) -> (String, String) {
    let Some(ts) = value else {
        return (String::new(), "—".to_owned());
    };
    let nanos = u32::try_from(ts.nanos).unwrap_or(0).min(999_999_999);
    let Some(dt) = chrono::DateTime::<chrono::Utc>::from_timestamp(ts.seconds, nanos) else {
        return (String::new(), "—".to_owned());
    };
    let iso = dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let display = calendar_datetime(ts.seconds);
    (iso, display)
}
