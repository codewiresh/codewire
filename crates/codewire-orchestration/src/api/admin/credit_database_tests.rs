//! Disposable-PostgreSQL proof for the audited rate card and credit writes
//! (#3381). Only synthetic rows in an isolated test database are used.

use anyhow::{Result, ensure};
use sqlx::PgPool;

use super::credit::{
    adjust_organization_credit_core, organization_credit, set_organization_billing_plan_core,
    set_organization_rate_card_core, set_organization_usage_discount_core,
};
use super::*;

use crate::test_database_support::TestDatabase;

const ADMIN: &str = "credit-admin";
const ORGANIZATION: &str = "credit-organization";
const EURO: i64 = 1_000_000_000;

fn app_error(error: AppError) -> anyhow::Error {
    anyhow::anyhow!("{error:?}")
}

async fn audit_entries(pool: &PgPool, action: &str) -> Result<Vec<serde_json::Value>> {
    Ok(sqlx::query_scalar(
        "SELECT metadata FROM audit_logs WHERE action = $1 AND user_id = $2 \
         AND severity = 'warn' ORDER BY timestamp, id",
    )
    .bind(action)
    .bind(ADMIN)
    .fetch_all(pool)
    .await?)
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_rate_card_switch_is_audited_and_unlimited_lifts_the_quota() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        db.user(ADMIN).await?;
        db.organization(ORGANIZATION).await?;
        let pool = &db.pool;

        let overview = get_organization_overview_core(pool, ORGANIZATION)
            .await
            .map_err(app_error)?;
        ensure!(overview.credit.rate_card == "regular");
        ensure!(overview.credit.balance_nano_eur == 0);
        ensure!(get_org_quota(pool, ORGANIZATION).await?.max_cpu_millicores == 32_000);

        let change = set_organization_rate_card_core(pool, ADMIN, ORGANIZATION, "unlimited")
            .await
            .map_err(app_error)?;
        ensure!(change.previous == "regular" && change.rate_card == "unlimited");
        let quota = get_org_quota(pool, ORGANIZATION).await?;
        ensure!(
            (
                quota.max_concurrent_environments,
                quota.max_concurrent_sandbox,
                quota.max_cpu_millicores,
                quota.max_memory_mb
            ) == (-1, -1, -1, -1),
            "{quota:?}"
        );
        // The same card again changes nothing and audits nothing.
        set_organization_rate_card_core(pool, ADMIN, ORGANIZATION, "unlimited")
            .await
            .map_err(app_error)?;
        set_organization_rate_card_core(pool, ADMIN, ORGANIZATION, "regular")
            .await
            .map_err(app_error)?;
        let entries = audit_entries(pool, "admin.organization.rate_card").await?;
        ensure!(entries.len() == 2, "{entries:?}");
        ensure!(entries[0]["previous"] == "regular" && entries[0]["rate_card"] == "unlimited");
        ensure!(entries[1]["previous"] == "unlimited" && entries[1]["rate_card"] == "regular");
        ensure!(entries[1]["organization_id"] == ORGANIZATION);

        let retired =
            set_organization_rate_card_core(pool, ADMIN, ORGANIZATION, "discounted").await;
        ensure!(
            matches!(retired, Err(AppError::Validation { .. })),
            "{retired:?}"
        );
        let unknown = set_organization_rate_card_core(pool, ADMIN, ORGANIZATION, "gold").await;
        ensure!(
            matches!(unknown, Err(AppError::Validation { .. })),
            "{unknown:?}"
        );
        let missing = set_organization_rate_card_core(pool, ADMIN, "missing", "regular").await;
        ensure!(matches!(missing, Err(AppError::NotFound(_))), "{missing:?}");
        ensure!(
            organization_credit(pool, ORGANIZATION)
                .await
                .map_err(app_error)?
                .rate_card
                == "regular"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_usage_discount_is_bounded_audited_and_visible_in_admin_orgs_list() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        db.user(ADMIN).await?;
        db.organization(ORGANIZATION).await?;
        let pool = &db.pool;

        let change = set_organization_usage_discount_core(pool, ADMIN, ORGANIZATION, 3_000)
            .await
            .map_err(app_error)?;
        ensure!(change.previous == 0 && change.discount_bps == 3_000);

        // Repeating the same value changes nothing and writes no extra audit entry.
        set_organization_usage_discount_core(pool, ADMIN, ORGANIZATION, 3_000)
            .await
            .map_err(app_error)?;
        let entries = audit_entries(pool, "admin.organization.usage_discount").await?;
        ensure!(entries.len() == 1, "{entries:?}");
        ensure!(
            entries[0]["organization_id"] == ORGANIZATION
                && entries[0]["previous_discount_bps"] == 0
                && entries[0]["discount_bps"] == 3_000
        );

        // Out-of-bounds values are rejected.
        for bad in [-1, 10_001] {
            let err = set_organization_usage_discount_core(pool, ADMIN, ORGANIZATION, bad).await;
            ensure!(matches!(err, Err(AppError::Validation { .. })), "{err:?}");
        }
        let missing = set_organization_usage_discount_core(pool, ADMIN, "missing", 1_000).await;
        ensure!(matches!(missing, Err(AppError::NotFound(_))), "{missing:?}");

        ensure!(
            organization_credit(pool, ORGANIZATION)
                .await
                .map_err(app_error)?
                .usage_discount_bps
                == 3_000
        );
        let stored_bps: i32 =
            sqlx::query_scalar("SELECT usage_discount_bps FROM organizations WHERE id = $1")
                .bind(ORGANIZATION)
                .fetch_one(pool)
                .await?;
        ensure!(stored_bps == 3_000);
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_credit_adjustments_move_the_balance_once_and_are_audited() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        db.user(ADMIN).await?;
        db.organization(ORGANIZATION).await?;
        let pool = &db.pool;

        let granted = adjust_organization_credit_core(
            pool,
            ADMIN,
            ORGANIZATION,
            25 * EURO,
            "goodwill",
            "k1",
            None,
        )
        .await
        .map_err(app_error)?;
        ensure!(granted.applied && granted.balance_nano_eur == 25 * EURO);
        // A resubmitted form applies nothing again.
        let repeated = adjust_organization_credit_core(
            pool,
            ADMIN,
            ORGANIZATION,
            25 * EURO,
            "goodwill",
            "k1",
            None,
        )
        .await
        .map_err(app_error)?;
        ensure!(!repeated.applied && repeated.balance_nano_eur == 25 * EURO);
        let removed = adjust_organization_credit_core(
            pool,
            ADMIN,
            ORGANIZATION,
            -10 * EURO,
            " fix ",
            "k2",
            None,
        )
        .await
        .map_err(app_error)?;
        ensure!(removed.applied && removed.balance_nano_eur == 15 * EURO);

        let credit = organization_credit(pool, ORGANIZATION)
            .await
            .map_err(app_error)?;
        ensure!(credit.balance_nano_eur == 15 * EURO);
        let recent: Vec<(&str, i64, &str, &str)> = credit
            .recent
            .iter()
            .map(|entry| {
                (
                    entry.kind.as_str(),
                    entry.amount_nano_eur,
                    entry.reason.as_str(),
                    entry.actor_user_id.as_str(),
                )
            })
            .collect();
        ensure!(
            recent
                == [
                    ("adjustment", -10 * EURO, "fix", ADMIN),
                    ("adjustment", 25 * EURO, "goodwill", ADMIN),
                ],
            "{recent:?}"
        );
        let entries = audit_entries(pool, "admin.organization.credit_adjustment").await?;
        ensure!(entries.len() == 2, "{entries:?}");
        ensure!(entries[1]["amount_nano_eur"] == -10 * EURO);
        ensure!(entries[1]["reason"] == "fix");
        ensure!(entries[1]["balance_nano_eur"] == 15 * EURO);

        // Invalid requests and unknown organizations change nothing.
        for (organization, amount, reason, key) in [
            (ORGANIZATION, 0, "r", "k3"),
            (ORGANIZATION, 1, "", "k3"),
            (ORGANIZATION, 1, "r", "bad key"),
        ] {
            let outcome = adjust_organization_credit_core(
                pool,
                ADMIN,
                organization,
                amount,
                reason,
                key,
                None,
            )
            .await;
            ensure!(
                matches!(outcome, Err(AppError::Validation { .. })),
                "{outcome:?}"
            );
        }
        let missing =
            adjust_organization_credit_core(pool, ADMIN, "missing", 1, "r", "k3", None).await;
        ensure!(matches!(missing, Err(AppError::NotFound(_))), "{missing:?}");
        ensure!(
            organization_credit(pool, ORGANIZATION)
                .await
                .map_err(app_error)?
                .balance_nano_eur
                == 15 * EURO
        );
        ensure!(
            audit_entries(pool, "admin.organization.credit_adjustment")
                .await?
                .len()
                == 2
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// An adjustment that would leave a negative balance asks first (#4754): it
/// writes nothing until the administrator confirms the exact balance it
/// leaves, a balance that moved asks again, and a retry never asks.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_an_adjustment_below_zero_applies_only_once_its_balance_is_confirmed() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        db.user(ADMIN).await?;
        db.organization(ORGANIZATION).await?;
        let pool = &db.pool;
        let adjust = |amount, key, confirmed| {
            adjust_organization_credit_core(
                pool,
                ADMIN,
                ORGANIZATION,
                amount,
                "test",
                key,
                confirmed,
            )
        };
        let balance = || async {
            organization_credit(pool, ORGANIZATION)
                .await
                .map(|credit| credit.balance_nano_eur)
        };
        adjust(5 * EURO, "grant", None).await.map_err(app_error)?;

        // EUR 5 - EUR 6 leaves -EUR 1: refused unasked, and nothing written.
        let unasked = adjust(-6 * EURO, "remove", None).await;
        match &unasked {
            Err(AppError::Coded { code, detail, .. }) => {
                ensure!(*code == "negative_balance_unconfirmed", "{unasked:?}");
                ensure!(detail.contains("-USD 1.00"), "{detail}");
            }
            other => anyhow::bail!("not refused: {other:?}"),
        }
        ensure!(balance().await.map_err(app_error)? == 5 * EURO);
        // Confirming a different balance, as when it moved meanwhile, asks again.
        let stale = adjust(-6 * EURO, "remove", Some(-2 * EURO)).await;
        ensure!(
            matches!(
                &stale,
                Err(AppError::Coded {
                    code: "negative_balance_unconfirmed",
                    ..
                })
            ),
            "{stale:?}"
        );
        ensure!(balance().await.map_err(app_error)? == 5 * EURO);
        ensure!(
            audit_entries(pool, "admin.organization.credit_adjustment")
                .await?
                .len()
                == 1
        );

        // The balance it leaves, confirmed: applied once, and audited.
        let confirmed = adjust(-6 * EURO, "remove", Some(-EURO))
            .await
            .map_err(app_error)?;
        ensure!(confirmed.applied && confirmed.balance_nano_eur == -EURO);
        // Its retry returns it without asking, and applies nothing again.
        let retried = adjust(-6 * EURO, "remove", None).await.map_err(app_error)?;
        ensure!(!retried.applied && retried.balance_nano_eur == -EURO);
        ensure!(
            audit_entries(pool, "admin.organization.credit_adjustment")
                .await?
                .len()
                == 2
        );

        // From below zero, a grant that still leaves it negative asks too.
        let grant = adjust(EURO / 2, "partial", None).await;
        ensure!(
            matches!(
                &grant,
                Err(AppError::Coded {
                    code: "negative_balance_unconfirmed",
                    ..
                })
            ),
            "{grant:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// One usage draw from `organization`, ending at `ended_at`.
async fn usage(pool: &PgPool, organization: &str, nano_eur: i64, ended_at: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO billing_credit_ledger (organization_id, entry_kind, amount_nano_eur, \
         idempotency_key, usage_started_at, usage_ended_at, rate_card) \
         VALUES ($1, 'usage', $2, gen_random_uuid()::text, \
         $3::timestamptz - interval '1 hour', $3::timestamptz, 'regular')",
    )
    .bind(organization)
    .bind(-nano_eur)
    .bind(ended_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// One 1 vCPU, 2 GiB session of a new Sandbox of `organization`, from
/// `started_at` to `ended_at`, with the given `rate_kind`.
async fn session(
    pool: &PgPool,
    organization: &str,
    started_at: &str,
    ended_at: &str,
    rate_kind: &str,
) -> Result<()> {
    let environment: String = sqlx::query_scalar(
        "INSERT INTO environments (id, org_id, created_by, type, preset_id, state, \
         desired_state, project_spec) \
         VALUES ($1 || '-' || gen_random_uuid(), $1, $2, 'sandbox', $1, 'stopped', 'stopped', \
         '{}'::jsonb) RETURNING id",
    )
    .bind(organization)
    .bind(ADMIN)
    .fetch_one(pool)
    .await?;
    sqlx::query(
        "INSERT INTO sandbox_running_sessions (environment_id, organization_id, runtime_uid, \
         runtime_name, runtime_namespace, cpu_millicores, memory_mib, disk_gib, started_at, \
         last_observed_at, ended_at, rate_kind) \
         VALUES ($1, $2, gen_random_uuid()::text, 'sandbox', 'sandboxes', 1000, 2048, \
         10, $3::timestamptz, $4::timestamptz, $4::timestamptz, $5)",
    )
    .bind(environment)
    .bind(organization)
    .bind(started_at)
    .bind(ended_at)
    .bind(rate_kind)
    .execute(pool)
    .await?;
    Ok(())
}

/// Admin → Overview's month figures are every organization's draw and
/// sessions, from the records their own Billing pages read (#5318).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_the_month_figures_sum_every_organization_s_draw_and_sessions() -> Result<()> {
    const OTHER: &str = "credit-other-organization";
    let db = TestDatabase::create().await?;
    let result = async {
        db.user(ADMIN).await?;
        let pool = &db.pool;
        for organization in [ORGANIZATION, OTHER] {
            db.organization(organization).await?;
            sqlx::query(
                "INSERT INTO environment_presets (id, org_id, name, build_status, project_spec) \
                 VALUES ($1, $1, 'Preset', 'ready', '{}'::jsonb)",
            )
            .bind(organization)
            .execute(pool)
            .await?;
        }
        let month_start =
            codewire_orchestration_core::time_util::parse_rfc3339_utc("2026-11-01T00:00:00Z")?;
        ensure!(monthly_usage(pool, month_start).await.map_err(app_error)? == (0.0, 0.0, 0));

        usage(pool, ORGANIZATION, 30_000_000, "2026-11-03T10:00:00Z").await?;
        usage(pool, OTHER, 10_000_000, "2026-11-04T10:00:00Z").await?;
        // Last month's draw and an adjustment are not this month's usage.
        usage(pool, OTHER, 99 * EURO, "2026-10-31T23:00:00Z").await?;
        sqlx::query(
            "INSERT INTO billing_credit_ledger (organization_id, entry_kind, amount_nano_eur, \
             idempotency_key, actor_user_id, reason) \
             VALUES ($1, 'adjustment', -1000000000, gen_random_uuid()::text, $2, 'test')",
        )
        .bind(ORGANIZATION)
        .bind(ADMIN)
        .execute(pool)
        .await?;
        session(
            pool,
            ORGANIZATION,
            "2026-11-03T08:00:00Z",
            "2026-11-03T10:00:00Z",
            "running",
        )
        .await?;
        session(
            pool,
            OTHER,
            "2026-11-04T09:00:00Z",
            "2026-11-04T10:00:00Z",
            "running",
        )
        .await?;
        // Only its hour inside the month counts.
        session(
            pool,
            OTHER,
            "2026-10-31T23:00:00Z",
            "2026-11-01T01:00:00Z",
            "running",
        )
        .await?;
        session(
            pool,
            OTHER,
            "2026-10-30T00:00:00Z",
            "2026-10-30T05:00:00Z",
            "running",
        )
        .await?;
        // Paused and hibernated stretches keep disk and use no vCPU or memory (#5529, #6647).
        session(
            pool,
            ORGANIZATION,
            "2026-11-05T00:00:00Z",
            "2026-11-05T02:00:00Z",
            "paused",
        )
        .await?;
        session(
            pool,
            OTHER,
            "2026-11-06T00:00:00Z",
            "2026-11-06T03:00:00Z",
            "hibernated",
        )
        .await?;

        let (cpu_hours, memory_gb_hours, nano_eur) =
            monthly_usage(pool, month_start).await.map_err(app_error)?;
        ensure!(nano_eur == 40_000_000, "{nano_eur}");
        ensure!((cpu_hours - 4.0).abs() < 1e-9, "{cpu_hours}");
        ensure!((memory_gb_hours - 8.0).abs() < 1e-9, "{memory_gb_hours}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Admin credit grant activates `payg (active)` on an org without an active
/// paid subscription, and `list_admin_organizations_core` exposes both
/// `has_payment_method` and `credit_balance_nano_eur` (#8386).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_admin_credit_grant_activates_payg_and_admin_orgs_list_returns_card_and_credit()
-> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        db.user(ADMIN).await?;
        db.organization(ORGANIZATION).await?;
        let pool = &db.pool;

        // Seed an org with no plan and no card.
        sqlx::query(
            "UPDATE organizations SET billing_plan = 'none', billing_status = 'none', \
             has_payment_method = false WHERE id = $1",
        )
        .bind(ORGANIZATION)
        .execute(pool)
        .await?;

        let adjusted = adjust_organization_credit_core(
            pool,
            ADMIN,
            ORGANIZATION,
            25 * EURO,
            "owner grant",
            "grant-payg-8386",
            None,
        )
        .await
        .map_err(app_error)?;
        ensure!(adjusted.applied && adjusted.balance_nano_eur == 25 * EURO);

        let org_billing: (String, String) =
            sqlx::query_as("SELECT billing_plan, billing_status FROM organizations WHERE id = $1")
                .bind(ORGANIZATION)
                .fetch_one(pool)
                .await?;
        ensure!(org_billing == ("payg".to_owned(), "active".to_owned()));

        let sub_billing: (String, String) =
            sqlx::query_as("SELECT plan, status FROM org_subscriptions WHERE org_id = $1")
                .bind(ORGANIZATION)
                .fetch_one(pool)
                .await?;
        ensure!(sub_billing == ("payg".to_owned(), "active".to_owned()));

        // Verify list_admin_organizations_core exposes has_payment_method + credit_balance_nano_eur.
        let state = crate::api::test_state::offline(pool.clone()).await;
        let orgs = crate::api::admin::list_admin_organizations_core(&state)
            .await
            .map_err(app_error)?;
        let listed = orgs
            .iter()
            .find(|o| o.id == ORGANIZATION)
            .expect("listed org");
        ensure!(!listed.has_payment_method);
        ensure!(listed.credit_balance_nano_eur == 25 * EURO);

        sqlx::query("UPDATE organizations SET has_payment_method = true WHERE id = $1")
            .bind(ORGANIZATION)
            .execute(pool)
            .await?;
        let orgs_after = crate::api::admin::list_admin_organizations_core(&state)
            .await
            .map_err(app_error)?;
        let listed_after = orgs_after
            .iter()
            .find(|o| o.id == ORGANIZATION)
            .expect("listed org");
        ensure!(listed_after.has_payment_method);
        ensure!(listed_after.credit_balance_nano_eur == 25 * EURO);
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_billing_plan_override_activates_without_card_clears_pending_plan_and_is_audited()
-> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        db.user(ADMIN).await?;
        db.organization(ORGANIZATION).await?;
        let pool = &db.pool;

        sqlx::query(
            "UPDATE organizations SET billing_plan = 'none', billing_status = 'none', \
             pending_plan = 'pro', has_payment_method = false WHERE id = $1",
        )
        .bind(ORGANIZATION)
        .execute(pool)
        .await?;

        let change = set_organization_billing_plan_core(pool, ADMIN, ORGANIZATION, "payg")
            .await
            .map_err(app_error)?;
        ensure!(change.previous == "none" && change.plan == "payg");

        let org_row: (String, String, Option<String>) = sqlx::query_as(
            "SELECT billing_plan, billing_status, pending_plan FROM organizations WHERE id = $1",
        )
        .bind(ORGANIZATION)
        .fetch_one(pool)
        .await?;
        ensure!(org_row == ("payg".to_owned(), "active".to_owned(), None));

        let sub_row: (
            String,
            String,
            Option<String>,
            bool,
            Option<time::PrimitiveDateTime>,
        ) = sqlx::query_as(
            "SELECT plan, status, stripe_subscription_id, cancel_at_period_end, \
                 current_period_end FROM org_subscriptions WHERE org_id = $1",
        )
        .bind(ORGANIZATION)
        .fetch_one(pool)
        .await?;
        ensure!(sub_row == ("payg".to_owned(), "active".to_owned(), None, false, None));

        let overview = get_organization_overview_core(pool, ORGANIZATION)
            .await
            .map_err(app_error)?;
        ensure!(overview.billing.billing_plan == "payg");
        ensure!(overview.billing.billing_status == "active");
        ensure!(overview.billing.effective_plan == "payg");
        ensure!(!overview.billing.has_active_stripe_subscription);

        // Repeating the same active non-Stripe plan is a no-op and writes no second audit entry.
        set_organization_billing_plan_core(pool, ADMIN, ORGANIZATION, "payg")
            .await
            .map_err(app_error)?;
        ensure!(
            audit_entries(pool, "admin.organization.billing_plan")
                .await?
                .len()
                == 1
        );

        // Switching through pro, max, ultra updates both tables and audits each change.
        for (expected_prev, next_plan) in [("payg", "pro"), ("pro", "max"), ("max", "ultra")] {
            let switched = set_organization_billing_plan_core(pool, ADMIN, ORGANIZATION, next_plan)
                .await
                .map_err(app_error)?;
            ensure!(switched.previous == expected_prev && switched.plan == next_plan);
            let overview = get_organization_overview_core(pool, ORGANIZATION)
                .await
                .map_err(app_error)?;
            ensure!(overview.billing.effective_plan == next_plan);
            ensure!(overview.billing.billing_plan == next_plan);
            ensure!(overview.billing.billing_status == "active");
        }

        let entries = audit_entries(pool, "admin.organization.billing_plan").await?;
        ensure!(entries.len() == 4, "{entries:?}");
        ensure!(entries[0]["organization_id"] == ORGANIZATION);
        ensure!(entries[0]["previous_plan"] == "none");
        ensure!(entries[0]["plan"] == "payg");
        ensure!(entries[3]["previous_plan"] == "max");
        ensure!(entries[3]["plan"] == "ultra");

        // Invalid plans and unknown organizations are rejected without changing state.
        let invalid = set_organization_billing_plan_core(pool, ADMIN, ORGANIZATION, "gold").await;
        ensure!(
            matches!(invalid, Err(AppError::Validation { .. })),
            "{invalid:?}"
        );
        let missing = set_organization_billing_plan_core(pool, ADMIN, "missing", "payg").await;
        ensure!(matches!(missing, Err(AppError::NotFound(_))), "{missing:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_billing_plan_override_refuses_active_stripe_subscription_and_allows_canceled_one()
-> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        db.user(ADMIN).await?;
        db.organization(ORGANIZATION).await?;
        let pool = &db.pool;

        for live_status in ["active", "trialing", "past_due"] {
            sqlx::query(
                r#"INSERT INTO org_subscriptions (
                       org_id, plan, status, stripe_subscription_id, cancel_at_period_end,
                       current_period_end, updated_at
                   )
                   VALUES ($1, 'pro', $2, 'sub_live_test_123', false, NOW() + interval '10 days', NOW())
                   ON CONFLICT (org_id) DO UPDATE SET
                       plan = 'pro',
                       status = EXCLUDED.status,
                       stripe_subscription_id = 'sub_live_test_123',
                       cancel_at_period_end = false,
                       current_period_end = NOW() + interval '10 days',
                       updated_at = NOW()"#,
            )
            .bind(ORGANIZATION)
            .bind(live_status)
            .execute(pool)
            .await?;

            let overview = get_organization_overview_core(pool, ORGANIZATION)
                .await
                .map_err(app_error)?;
            ensure!(
                overview.billing.has_active_stripe_subscription,
                "expected active Stripe subscription flag for status {live_status}"
            );

            let refused =
                set_organization_billing_plan_core(pool, ADMIN, ORGANIZATION, "max").await;
            match refused {
                Err(AppError::Precondition(msg)) => {
                    ensure!(
                        msg.contains("organization has an active Stripe subscription"),
                        "unexpected precondition message: {msg}"
                    );
                }
                other => anyhow::bail!("expected Precondition for {live_status}, got {other:?}"),
            }
        }
        ensure!(
            audit_entries(pool, "admin.organization.billing_plan")
                .await?
                .is_empty()
        );

        // A canceled or incomplete_expired Stripe subscription may be overridden cleanly.
        for terminal_status in ["canceled", "incomplete_expired"] {
            sqlx::query(
                r#"UPDATE org_subscriptions
                   SET plan = 'pro',
                       status = $2,
                       stripe_subscription_id = 'sub_ended_test_456',
                       cancel_at_period_end = true,
                       current_period_end = NOW() + interval '5 days',
                       updated_at = NOW()
                   WHERE org_id = $1"#,
            )
            .bind(ORGANIZATION)
            .bind(terminal_status)
            .execute(pool)
            .await?;

            let overview = get_organization_overview_core(pool, ORGANIZATION)
                .await
                .map_err(app_error)?;
            ensure!(
                !overview.billing.has_active_stripe_subscription,
                "terminal status {terminal_status} should not block manual override"
            );

            let target = if terminal_status == "canceled" {
                "max"
            } else {
                "payg"
            };
            let change = set_organization_billing_plan_core(pool, ADMIN, ORGANIZATION, target)
                .await
                .map_err(app_error)?;
            ensure!(change.plan == target);

            let sub_row: (String, String, Option<String>, bool, Option<time::PrimitiveDateTime>) =
                sqlx::query_as(
                    "SELECT plan, status, stripe_subscription_id, cancel_at_period_end, \
                     current_period_end FROM org_subscriptions WHERE org_id = $1",
                )
                .bind(ORGANIZATION)
                .fetch_one(pool)
                .await?;
            ensure!(sub_row == (target.to_owned(), "active".to_owned(), None, false, None));
        }

        ensure!(
            audit_entries(pool, "admin.organization.billing_plan")
                .await?
                .len()
                == 2
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}
