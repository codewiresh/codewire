//! Organization-aware sandbox creation rate limits (#3297, #7338).
//!
//! Free organizations without a payment card on file stay at the strict
//! abuse-resistance defaults (10/min, 60/hr). Organizations with a cached
//! saved card (`has_payment_method`), an active paid plan (`payg`, `pro`,
//! `max`), or billing exemption (`billing_exempt` or `unlimited` rate card)
//! receive the paid tier defaults (120/min, 1,000/hr) with zero Stripe API
//! calls on the create path. Per-user `rate_limit_overrides` and global
//! `rate_limit_settings` remain higher precedence than either tier default.

use axum::http::StatusCode;
use codewire_server_core::AppResult;
use codewire_server_core::rate_limit::{self, DefaultTier};
use sqlx::PgPool;

use super::super::environments::{coded, take_user_rate_limit_for_tier};

#[derive(Debug, Clone, sqlx::FromRow)]
struct OrgRateLimitTierRow {
    billing_plan: String,
    billing_status: String,
    billing_exempt: bool,
    has_payment_method: bool,
    rate_card: String,
}

/// Classifies an organization's sandbox-create fallback tier from its
/// PostgreSQL billing columns (#7338). Fails closed to [`DefaultTier::Free`]
/// for any unknown or inactive plan state.
pub(crate) fn classify_create_rate_limit_tier(
    billing_plan: &str,
    billing_status: &str,
    billing_exempt: bool,
    has_payment_method: bool,
    rate_card: &str,
) -> DefaultTier {
    let active_paid_plan = matches!(billing_plan.trim(), "payg" | "pro" | "max" | "ultra")
        && matches!(billing_status.trim(), "active" | "trialing" | "past_due");
    if has_payment_method || billing_exempt || rate_card.trim() == "unlimited" || active_paid_plan {
        DefaultTier::Paid
    } else {
        DefaultTier::Free
    }
}

async fn resolve_create_rate_limit_tier(pool: &PgPool, org_id: &str) -> AppResult<DefaultTier> {
    let row: Option<OrgRateLimitTierRow> = sqlx::query_as(
        r#"SELECT billing_plan, billing_status, billing_exempt,
                  has_payment_method, rate_card
             FROM organizations
            WHERE id = $1 AND deletion_state = 'active'"#,
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, org_id, "create rate limit tier lookup unavailable");
        coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "rate_limit_unavailable",
            "request limits are temporarily unavailable; try again shortly",
        )
    })?;
    Ok(match row {
        Some(row) => classify_create_rate_limit_tier(
            &row.billing_plan,
            &row.billing_status,
            row.billing_exempt,
            row.has_payment_method,
            &row.rate_card,
        ),
        // Missing or non-active organizations fail closed to the strictest tier.
        None => DefaultTier::Free,
    })
}

/// Counts one Sandbox create against both of its limits (#3297, #7338):
/// per-minute (`sandbox_create`) and per-hour (`sandbox_create_hourly`),
/// selecting the fallback default from `org_id`'s billing state in Postgres
/// while preserving `rate_limit_overrides` and `rate_limit_settings`
/// precedence and leader/follower batch coalescing.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn take_create_limits(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
) -> AppResult<()> {
    let tier = resolve_create_rate_limit_tier(pool, org_id).await?;
    take_create_limits_for_tier(pool, user_id, tier).await
}

/// Counts one Sandbox create against both rate limits using an already-loaded
/// organization billing tier from the pre-insert admission query (#7140).
pub(crate) async fn take_create_limits_for_tier(
    pool: &PgPool,
    user_id: &str,
    tier: DefaultTier,
) -> AppResult<()> {
    for limit in [
        &rate_limit::SANDBOX_CREATE,
        &rate_limit::SANDBOX_CREATE_HOURLY,
    ] {
        take_user_rate_limit_for_tier(pool, limit, user_id, tier, "sandbox creates").await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_no_card_org_stays_in_free_tier() {
        assert_eq!(
            classify_create_rate_limit_tier("none", "none", false, false, "regular"),
            DefaultTier::Free
        );
        assert_eq!(
            classify_create_rate_limit_tier("", "", false, false, "discounted"),
            DefaultTier::Free
        );
        assert_eq!(
            classify_create_rate_limit_tier("free", "active", false, false, "regular"),
            DefaultTier::Free
        );
    }

    #[test]
    fn inactive_or_canceled_paid_plans_without_card_stay_in_free_tier() {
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
                    classify_create_rate_limit_tier(plan, status, false, false, "regular"),
                    DefaultTier::Free,
                    "plan={plan} status={status} must stay Free without a card"
                );
            }
        }
    }

    #[test]
    fn active_paid_plans_card_on_file_and_exempt_orgs_get_paid_tier() {
        // Saved card on file elevates even a no-plan org.
        assert_eq!(
            classify_create_rate_limit_tier("none", "none", false, true, "regular"),
            DefaultTier::Paid
        );
        // Billing-exempt org elevates even without card or plan.
        assert_eq!(
            classify_create_rate_limit_tier("none", "none", true, false, "regular"),
            DefaultTier::Paid
        );
        // Unlimited rate-card org elevates even without card or plan.
        assert_eq!(
            classify_create_rate_limit_tier("none", "none", false, false, "unlimited"),
            DefaultTier::Paid
        );
        // Active, trialing, or past_due paid plans elevate.
        for plan in ["payg", "pro", "max", "ultra"] {
            for status in ["active", "trialing", "past_due"] {
                assert_eq!(
                    classify_create_rate_limit_tier(plan, status, false, false, "regular"),
                    DefaultTier::Paid,
                    "plan={plan} status={status} must receive Paid tier"
                );
            }
        }
    }

    #[tokio::test]
    async fn closed_pool_fails_closed_with_rate_limit_unavailable() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/unused")
            .unwrap();
        pool.close().await;
        let err = take_create_limits(&pool, "u1", "org1")
            .await
            .expect_err("closed pool must fail closed");
        match err {
            codewire_server_core::AppError::Coded { status, code, .. } => {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(code, "rate_limit_unavailable");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }
}
