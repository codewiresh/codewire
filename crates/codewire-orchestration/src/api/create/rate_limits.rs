//! Organization-aware sandbox creation and start rate limits (#3297, #7338, #7536).
//!
//! Free organizations without a payment card on file stay at the strict
//! abuse-resistance defaults (10 creates/min, 60 creates/hr, 10 starts/min).
//! Active paid plans read their per-plan defaults from
//! `billing_plan_definitions` (`payg`: 20/200/20, `pro`: 120/1,200/120,
//! `max`: 360/4,500/360, `ultra`: 720/15,000/720). Organizations with a
//! cached saved card (`has_payment_method`) and no active paid plan default to
//! the `payg` cap (20/200/20), while billing-exempt and `unlimited` rate-card
//! organizations default to the `ultra` cap (720/15,000/720) — all with zero
//! Stripe API calls on the create or start path. Per-user
//! `rate_limit_overrides` and global `rate_limit_settings` remain higher
//! precedence than any plan default.

use axum::http::StatusCode;
use codewire_server_core::AppResult;
use codewire_server_core::rate_limit;
use sqlx::PgPool;

use super::super::environments::{coded, take_user_rate_limit_with_default};

/// Per-organization fallback sandbox create and start caps when neither
/// `rate_limit_overrides` nor `rate_limit_settings` applies (#7536).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SandboxRateLimits {
    pub(crate) creates_per_minute: i32,
    pub(crate) creates_per_hour: i32,
    pub(crate) starts_per_minute: i32,
}

impl SandboxRateLimits {
    pub(crate) const FREE: Self = Self {
        creates_per_minute: 10,
        creates_per_hour: 60,
        starts_per_minute: 10,
    };

    pub(crate) const CARD_ON_FILE: Self = Self {
        creates_per_minute: 20,
        creates_per_hour: 200,
        starts_per_minute: 20,
    };

    pub(crate) const EXEMPT: Self = Self {
        creates_per_minute: 720,
        creates_per_hour: 15_000,
        starts_per_minute: 720,
    };
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct OrgRateLimitRow {
    billing_plan: String,
    billing_status: String,
    billing_exempt: bool,
    has_payment_method: bool,
    rate_card: String,
    plan_creates_per_minute: Option<i32>,
    plan_creates_per_hour: Option<i32>,
    plan_starts_per_minute: Option<i32>,
}

/// Resolves an organization's fallback sandbox rate limits from its Postgres
/// billing columns and optional joined `billing_plan_definitions` row (#7536).
/// Fails closed to [`SandboxRateLimits::FREE`] for any unknown or inactive
/// plan state without a saved card or billing exemption.
#[allow(clippy::too_many_arguments)]
pub(crate) fn classify_sandbox_rate_limits(
    billing_plan: &str,
    billing_status: &str,
    billing_exempt: bool,
    has_payment_method: bool,
    rate_card: &str,
    plan_creates_per_minute: Option<i32>,
    plan_creates_per_hour: Option<i32>,
    plan_starts_per_minute: Option<i32>,
) -> SandboxRateLimits {
    if billing_exempt || rate_card.trim() == "unlimited" {
        return SandboxRateLimits::EXEMPT;
    }
    let active_paid_plan = matches!(billing_plan.trim(), "payg" | "pro" | "max" | "ultra")
        && matches!(billing_status.trim(), "active" | "trialing" | "past_due");
    if active_paid_plan
        && let (Some(creates_per_minute), Some(creates_per_hour), Some(starts_per_minute)) = (
            plan_creates_per_minute,
            plan_creates_per_hour,
            plan_starts_per_minute,
        )
    {
        return SandboxRateLimits {
            creates_per_minute,
            creates_per_hour,
            starts_per_minute,
        };
    }
    if has_payment_method {
        SandboxRateLimits::CARD_ON_FILE
    } else {
        SandboxRateLimits::FREE
    }
}

async fn resolve_sandbox_rate_limits(pool: &PgPool, org_id: &str) -> AppResult<SandboxRateLimits> {
    let row: Option<OrgRateLimitRow> = sqlx::query_as(
        r#"SELECT o.billing_plan, o.billing_status, o.billing_exempt,
                  o.has_payment_method, o.rate_card,
                  d.max_creates_per_minute AS plan_creates_per_minute,
                  d.max_creates_per_hour AS plan_creates_per_hour,
                  d.max_starts_per_minute AS plan_starts_per_minute
             FROM organizations o
             LEFT JOIN billing_plan_definitions d ON d.plan_key = o.billing_plan
            WHERE o.id = $1 AND o.deletion_state = 'active'"#,
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, org_id, "sandbox rate limit lookup unavailable");
        coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "rate_limit_unavailable",
            "request limits are temporarily unavailable; try again shortly",
        )
    })?;
    Ok(match row {
        Some(row) => classify_sandbox_rate_limits(
            &row.billing_plan,
            &row.billing_status,
            row.billing_exempt,
            row.has_payment_method,
            &row.rate_card,
            row.plan_creates_per_minute,
            row.plan_creates_per_hour,
            row.plan_starts_per_minute,
        ),
        // Missing or non-active organizations fail closed to the strictest tier.
        None => SandboxRateLimits::FREE,
    })
}

/// Counts one Sandbox create against both of its limits (#3297, #7338, #7536):
/// per-minute (`sandbox_create`) and per-hour (`sandbox_create_hourly`),
/// selecting the fallback defaults from `org_id`'s plan and billing state in
/// Postgres while preserving `rate_limit_overrides` and `rate_limit_settings`
/// precedence and leader/follower batch coalescing.
pub(crate) async fn take_create_limits(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
) -> AppResult<()> {
    let limits = resolve_sandbox_rate_limits(pool, org_id).await?;
    take_create_limits_with_defaults(pool, user_id, limits).await
}

/// Counts one Sandbox create against both rate limits concurrently using
/// already-loaded organization plan defaults from the pre-insert admission
/// query (#7140).
pub(crate) async fn take_create_limits_with_defaults(
    pool: &PgPool,
    user_id: &str,
    limits: SandboxRateLimits,
) -> AppResult<()> {
    let per_minute = take_user_rate_limit_with_default(
        pool,
        &rate_limit::SANDBOX_CREATE,
        user_id,
        limits.creates_per_minute,
        "sandbox creates",
    );
    let per_hour = take_user_rate_limit_with_default(
        pool,
        &rate_limit::SANDBOX_CREATE_HOURLY,
        user_id,
        limits.creates_per_hour,
        "sandbox creates",
    );
    tokio::try_join!(per_minute, per_hour)?;
    Ok(())
}

/// Counts one Sandbox start against `sandbox_start` (#7536), scaling the
/// fallback cap by `org_id`'s plan and billing state while preserving
/// `rate_limit_overrides` and `rate_limit_settings` precedence.
pub(crate) async fn take_start_limit(pool: &PgPool, user_id: &str, org_id: &str) -> AppResult<()> {
    let limits = resolve_sandbox_rate_limits(pool, org_id).await?;
    take_user_rate_limit_with_default(
        pool,
        &rate_limit::SANDBOX_START,
        user_id,
        limits.starts_per_minute,
        "sandbox starts",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_no_card_org_stays_at_free_limits() {
        assert_eq!(
            classify_sandbox_rate_limits("none", "none", false, false, "regular", None, None, None),
            SandboxRateLimits::FREE
        );
        assert_eq!(
            classify_sandbox_rate_limits("", "", false, false, "discounted", None, None, None),
            SandboxRateLimits::FREE
        );
        assert_eq!(
            classify_sandbox_rate_limits(
                "free",
                "active",
                false,
                false,
                "regular",
                Some(120),
                Some(1_200),
                Some(120)
            ),
            SandboxRateLimits::FREE
        );
    }

    #[test]
    fn inactive_or_canceled_paid_plans_without_card_stay_at_free_limits() {
        for plan in ["payg", "pro", "max", "ultra"] {
            for status in [
                "none",
                "",
                "canceled",
                "unpaid",
                "incomplete",
                "incomplete_expired",
                "paused",
            ] {
                assert_eq!(
                    classify_sandbox_rate_limits(
                        plan,
                        status,
                        false,
                        false,
                        "regular",
                        Some(360),
                        Some(4_500),
                        Some(360)
                    ),
                    SandboxRateLimits::FREE,
                    "plan={plan} status={status} must stay Free without a card"
                );
            }
        }
    }

    #[test]
    fn active_paid_plans_use_their_plan_definition_limits() {
        let cases = [
            ("payg", 20, 200, 20),
            ("pro", 120, 1_200, 120),
            ("max", 360, 4_500, 360),
            ("ultra", 720, 15_000, 720),
        ];
        for (plan, cpm, cph, spm) in cases {
            for status in ["active", "trialing", "past_due"] {
                assert_eq!(
                    classify_sandbox_rate_limits(
                        plan,
                        status,
                        false,
                        true,
                        "regular",
                        Some(cpm),
                        Some(cph),
                        Some(spm)
                    ),
                    SandboxRateLimits {
                        creates_per_minute: cpm,
                        creates_per_hour: cph,
                        starts_per_minute: spm,
                    },
                    "plan={plan} status={status} must receive its plan caps"
                );
            }
        }
    }

    #[test]
    fn card_on_file_without_active_plan_gets_payg_limits() {
        assert_eq!(
            classify_sandbox_rate_limits("none", "none", false, true, "regular", None, None, None),
            SandboxRateLimits::CARD_ON_FILE
        );
        // Canceled Pro org that still has a card on file falls back to PAYG (20/200/20), not Pro.
        assert_eq!(
            classify_sandbox_rate_limits(
                "pro",
                "canceled",
                false,
                true,
                "regular",
                Some(120),
                Some(1_200),
                Some(120)
            ),
            SandboxRateLimits::CARD_ON_FILE
        );
    }

    #[test]
    fn billing_exempt_and_unlimited_orgs_get_exempt_limits() {
        assert_eq!(
            classify_sandbox_rate_limits("none", "none", true, false, "regular", None, None, None),
            SandboxRateLimits::EXEMPT
        );
        assert_eq!(
            classify_sandbox_rate_limits(
                "none",
                "none",
                false,
                false,
                "unlimited",
                None,
                None,
                None
            ),
            SandboxRateLimits::EXEMPT
        );
        // Exempt/unlimited overrides a lower plan cap.
        assert_eq!(
            classify_sandbox_rate_limits(
                "payg",
                "active",
                true,
                true,
                "regular",
                Some(20),
                Some(200),
                Some(20)
            ),
            SandboxRateLimits::EXEMPT
        );
    }

    #[tokio::test]
    async fn closed_pool_fails_closed_with_rate_limit_unavailable() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/unused")
            .unwrap();
        pool.close().await;
        for err in [
            take_create_limits(&pool, "u1", "org1")
                .await
                .expect_err("closed pool must fail closed for create"),
            take_start_limit(&pool, "u1", "org1")
                .await
                .expect_err("closed pool must fail closed for start"),
        ] {
            match err {
                codewire_server_core::AppError::Coded { status, code, .. } => {
                    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                    assert_eq!(code, "rate_limit_unavailable");
                }
                other => panic!("unexpected error: {other:?}"),
            }
        }
    }
}
