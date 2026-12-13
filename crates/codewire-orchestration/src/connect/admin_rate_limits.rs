//! Protobuf conversions for AdminService rate-limit RPCs (#7540).

use buffa_types::Timestamp;
use codewire_admin_proto::codewire::admin::v1::{
    ActiveRateLimitWindow, GetRateLimitsResponse, GlobalRateLimit, RateLimitUserMatch,
    UserRateLimitOverride,
};

use crate::api::admin::rate_limits::{
    AdminActiveRateLimitWindow, AdminGlobalRateLimit, AdminRateLimitUserMatch,
    AdminRateLimitsOverview, AdminUserRateLimitOverride,
};

pub(super) fn proto_rate_limits_overview(
    overview: AdminRateLimitsOverview,
) -> GetRateLimitsResponse {
    GetRateLimitsResponse {
        global_limits: overview
            .global_limits
            .into_iter()
            .map(proto_global_rate_limit)
            .collect(),
        user_overrides: overview
            .user_overrides
            .into_iter()
            .map(proto_user_override)
            .collect(),
        active_windows: overview
            .active_windows
            .into_iter()
            .map(proto_active_window)
            .collect(),
        matching_users: overview
            .matching_users
            .into_iter()
            .map(proto_user_match)
            .collect(),
        ..Default::default()
    }
}

pub(super) fn proto_global_rate_limit(limit: AdminGlobalRateLimit) -> GlobalRateLimit {
    GlobalRateLimit {
        name: limit.name,
        key_prefix: limit.key_prefix,
        window_secs: limit.window_secs,
        default_max: limit.default_max,
        paid_default_max: limit.paid_default_max,
        per_user: limit.per_user,
        override_max: limit.override_max,
        updated_by: limit.updated_by,
        updated_at: limit.updated_at.map(proto_timestamp).into(),
        ..Default::default()
    }
}

pub(super) fn proto_user_override(item: AdminUserRateLimitOverride) -> UserRateLimitOverride {
    UserRateLimitOverride {
        user_id: item.user_id,
        user_email: item.user_email,
        user_name: item.user_name,
        name: item.name,
        max_requests: item.max_requests,
        updated_by: item.updated_by,
        updated_at: Some(proto_timestamp(item.updated_at)).into(),
        ..Default::default()
    }
}

fn proto_user_match(item: AdminRateLimitUserMatch) -> RateLimitUserMatch {
    RateLimitUserMatch {
        user_id: item.user_id,
        email: item.email,
        name: item.name,
        ..Default::default()
    }
}

fn proto_active_window(item: AdminActiveRateLimitWindow) -> ActiveRateLimitWindow {
    ActiveRateLimitWindow {
        key: item.key,
        limit_name: item.limit_name,
        subject: item.subject,
        user_id: item.user_id,
        user_email: item.user_email,
        count: item.count,
        effective_cap: item.effective_cap,
        cap_source: item.cap_source.as_str().to_owned(),
        window_secs: item.window_secs,
        resets_at: Some(proto_timestamp(item.resets_at)).into(),
        ..Default::default()
    }
}

fn proto_timestamp(value: chrono::DateTime<chrono::Utc>) -> Timestamp {
    Timestamp::from_unix(
        value.timestamp(),
        i32::try_from(value.timestamp_subsec_nanos()).unwrap_or(0),
    )
}
