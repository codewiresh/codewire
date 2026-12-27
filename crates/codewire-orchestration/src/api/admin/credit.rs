//! An organization's rate card and compute credit, as a global administrator
//! sees and changes them (#3381). Every change is audited in the same
//! transaction as the change itself.

use codewire_server_core::usage_discount::USAGE_DISCOUNT_BPS_MAX;
use codewire_server_core::{AppError, AppResult, ValidationIssue};

/// The two rate cards, in the order the admin page offers them.
pub const RATE_CARDS: [&str; 2] = ["regular", "unlimited"];

/// The billing plans an administrator can manually assign.
pub const BILLING_PLANS: [&str; 4] = ["payg", "pro", "max", "ultra"];

/// The most an administrator moves in one adjustment: EUR 100,000.
pub const MAX_ADJUSTMENT_NANO_EUR: i64 = 100_000 * 1_000_000_000;

/// How many ledger entries the overview shows, newest first.
pub const RECENT_CREDIT_ENTRIES: i64 = 20;

/// One credit ledger entry, for the admin overview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminCreditEntry {
    /// grant, usage, top_up or adjustment.
    pub kind: String,
    pub amount_nano_eur: i64,
    pub created_at: time::OffsetDateTime,
    pub reason: String,
    pub actor_user_id: String,
}

/// An organization's card, balance, automatic top-up and newest ledger
/// entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminOrganizationCredit {
    pub rate_card: String,
    pub usage_discount_bps: i32,
    pub balance_nano_eur: i64,
    pub auto_top_up_enabled: bool,
    pub auto_top_up_cents: i32,
    pub recent: Vec<AdminCreditEntry>,
}

/// The card before and after a switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRateCardChange {
    pub previous: String,
    pub rate_card: String,
}

/// The usage discount before and after an update, in basis points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminUsageDiscountChange {
    pub previous: i32,
    pub discount_bps: i32,
}

/// The billing plan before and after a manual override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminBillingPlanChange {
    pub previous: String,
    pub plan: String,
}

/// The balance after an adjustment, and whether this request applied it (a
/// repeated idempotency key applies nothing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminCreditAdjustment {
    pub balance_nano_eur: i64,
    pub applied: bool,
}

fn failure(action: &'static str) -> impl FnOnce(sqlx::Error) -> AppError {
    move |error| {
        tracing::error!(error = %error, action, "admin: organization credit query failed");
        AppError::InternalMsg(format!("failed to {action}").into())
    }
}

fn invalid(path: &'static str, message: &'static str) -> AppError {
    AppError::Validation {
        errors: vec![ValidationIssue {
            path: path.into(),
            message: message.into(),
        }],
    }
}

async fn lock_organization(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
) -> AppResult<String> {
    sqlx::query_scalar::<_, String>("SELECT rate_card FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(organization_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(failure("read organization"))?
        .ok_or_else(|| AppError::NotFound("organization not found".into()))
}

async fn audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    action: &str,
    actor_user_id: &str,
    metadata: serde_json::Value,
) -> AppResult<()> {
    sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
           VALUES (gen_random_uuid()::text, NOW(), $1, $2, $3, 'warn')"#,
    )
    .bind(action)
    .bind(actor_user_id)
    .bind(metadata)
    .execute(&mut **transaction)
    .await
    .map_err(failure("record organization billing audit"))?;
    Ok(())
}

async fn balance<'e>(executor: impl sqlx::PgExecutor<'e>, organization_id: &str) -> AppResult<i64> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT balance_nano_eur FROM billing_credit_balances WHERE organization_id = $1",
    )
    .bind(organization_id)
    .fetch_optional(executor)
    .await
    .map_err(failure("read credit balance"))?
    .unwrap_or(0))
}

/// The organization's card, balance and newest ledger entries.
pub(crate) async fn organization_credit(
    pool: &sqlx::PgPool,
    organization_id: &str,
) -> AppResult<AdminOrganizationCredit> {
    let (rate_card, usage_discount_bps, auto_top_up_enabled, auto_top_up_cents): (
        String,
        i32,
        bool,
        i32,
    ) = sqlx::query_as(
        "SELECT rate_card, usage_discount_bps, auto_top_up_enabled, auto_top_up_cents \
         FROM organizations WHERE id = $1",
    )
    .bind(organization_id)
    .fetch_optional(pool)
    .await
    .map_err(failure("read rate card"))?
    .ok_or_else(|| AppError::NotFound("organization not found".into()))?;
    let recent = sqlx::query_as::<
        _,
        (
            String,
            i64,
            time::OffsetDateTime,
            Option<String>,
            Option<String>,
        ),
    >(
        r#"SELECT entry_kind, amount_nano_eur, created_at, reason, actor_user_id
           FROM billing_credit_ledger WHERE organization_id = $1
           ORDER BY id DESC LIMIT $2"#,
    )
    .bind(organization_id)
    .bind(RECENT_CREDIT_ENTRIES)
    .fetch_all(pool)
    .await
    .map_err(failure("read credit ledger"))?
    .into_iter()
    .map(
        |(kind, amount_nano_eur, created_at, reason, actor)| AdminCreditEntry {
            kind,
            amount_nano_eur,
            created_at,
            reason: reason.unwrap_or_default(),
            actor_user_id: actor.unwrap_or_default(),
        },
    )
    .collect();
    Ok(AdminOrganizationCredit {
        rate_card,
        usage_discount_bps,
        balance_nano_eur: balance(pool, organization_id).await?,
        auto_top_up_enabled,
        auto_top_up_cents,
        recent,
    })
}

/// Assigns the organization's rate card. A switch to the card it already has
/// changes nothing and writes no audit entry.
pub(crate) async fn set_organization_rate_card_core(
    pool: &sqlx::PgPool,
    actor_user_id: &str,
    organization_id: &str,
    rate_card: &str,
) -> AppResult<AdminRateCardChange> {
    if !RATE_CARDS.contains(&rate_card) {
        return Err(invalid("/rate_card", "must be regular or unlimited"));
    }
    let mut transaction = pool
        .begin()
        .await
        .map_err(failure("start rate card change"))?;
    let previous = lock_organization(&mut transaction, organization_id).await?;
    if previous != rate_card {
        sqlx::query("UPDATE organizations SET rate_card = $2, updated_at = NOW() WHERE id = $1")
            .bind(organization_id)
            .bind(rate_card)
            .execute(&mut *transaction)
            .await
            .map_err(failure("update rate card"))?;
        audit(
            &mut transaction,
            "admin.organization.rate_card",
            actor_user_id,
            serde_json::json!({
                "organization_id": organization_id,
                "previous": previous,
                "rate_card": rate_card,
            }),
        )
        .await?;
    }
    transaction
        .commit()
        .await
        .map_err(failure("commit rate card change"))?;
    codewire_server_core::hot_cache::invalidate_org_entitlements(organization_id).await;
    Ok(AdminRateCardChange {
        previous,
        rate_card: rate_card.to_owned(),
    })
}

/// Sets an organization's metered usage discount in basis points
/// (`0..=10_000`; `3_000` = `30%` off). Writing the value it already has
/// changes nothing and writes no audit entry.
pub(crate) async fn set_organization_usage_discount_core(
    pool: &sqlx::PgPool,
    actor_user_id: &str,
    organization_id: &str,
    discount_bps: i32,
) -> AppResult<AdminUsageDiscountChange> {
    if !(0..=USAGE_DISCOUNT_BPS_MAX).contains(&discount_bps) {
        return Err(invalid(
            "/discount_bps",
            "must be between 0 and 10000 basis points (0% to 100%)",
        ));
    }
    let mut transaction = pool
        .begin()
        .await
        .map_err(failure("start usage discount change"))?;
    let previous: i32 =
        sqlx::query_scalar("SELECT usage_discount_bps FROM organizations WHERE id = $1 FOR UPDATE")
            .bind(organization_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(failure("read organization"))?
            .ok_or_else(|| AppError::NotFound("organization not found".into()))?;
    if previous != discount_bps {
        sqlx::query(
            "UPDATE organizations SET usage_discount_bps = $2, updated_at = NOW() WHERE id = $1",
        )
        .bind(organization_id)
        .bind(discount_bps)
        .execute(&mut *transaction)
        .await
        .map_err(failure("update usage discount"))?;
        audit(
            &mut transaction,
            "admin.organization.usage_discount",
            actor_user_id,
            serde_json::json!({
                "organization_id": organization_id,
                "previous_discount_bps": previous,
                "discount_bps": discount_bps,
            }),
        )
        .await?;
    }
    transaction
        .commit()
        .await
        .map_err(failure("commit usage discount change"))?;
    Ok(AdminUsageDiscountChange {
        previous,
        discount_bps,
    })
}

/// Validates that `plan` is one of the manually assignable billing plans.
pub(crate) fn validate_billing_plan(plan: &str) -> AppResult<()> {
    if !BILLING_PLANS.contains(&plan) {
        return Err(invalid("/plan", "must be payg, pro, max, or ultra"));
    }
    Ok(())
}

/// Manually assigns one organization's billing plan (`payg`, `pro`, `max`, or
/// `ultra`) with `active` status and no card required, and audits the change in
/// one transaction. Refuses with `FAILED_PRECONDITION` when an active
/// non-canceled Stripe recurring subscription is attached so live Stripe
/// subscriptions are never orphaned.
pub(crate) async fn set_organization_billing_plan_core(
    pool: &sqlx::PgPool,
    actor_user_id: &str,
    organization_id: &str,
    plan: &str,
) -> AppResult<AdminBillingPlanChange> {
    validate_billing_plan(plan)?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(failure("start billing plan change"))?;
    let org_row: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT billing_plan, billing_status, pending_plan \
         FROM organizations WHERE id = $1 FOR UPDATE",
    )
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(failure("read organization"))?;
    let Some((previous_plan, previous_status, previous_pending_plan)) = org_row else {
        return Err(AppError::NotFound("organization not found".into()));
    };

    let plan_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM billing_plan_definitions WHERE plan_key = $1)",
    )
    .bind(plan)
    .fetch_one(&mut *transaction)
    .await
    .map_err(failure("read billing plan definition"))?;
    if !plan_exists {
        return Err(invalid("/plan", "unknown billing plan"));
    }

    let existing_sub: Option<(String, String, Option<String>)> = sqlx::query_as(
        r#"SELECT plan, status, stripe_subscription_id
           FROM org_subscriptions
           WHERE org_id = $1
           FOR UPDATE"#,
    )
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(failure("read organization subscription"))?;

    if let Some((_, ref status, Some(ref stripe_sub_id))) = existing_sub
        && !stripe_sub_id.is_empty()
        && !matches!(status.as_str(), "canceled" | "incomplete_expired")
    {
        return Err(AppError::Precondition(
            "organization has an active Stripe subscription; manage or cancel it in Stripe before overriding the plan manually"
                .into(),
        ));
    }

    let already_matching = previous_plan == plan
        && previous_status == "active"
        && previous_pending_plan.is_none()
        && existing_sub
            .as_ref()
            .is_some_and(|(sub_plan, sub_status, sub_id)| {
                sub_plan == plan
                    && sub_status == "active"
                    && sub_id.as_deref().is_none_or(str::is_empty)
            });

    if !already_matching {
        sqlx::query(
            r#"INSERT INTO org_subscriptions (
                   org_id, plan, status, stripe_subscription_id,
                   cancel_at_period_end, current_period_start, current_period_end, updated_at
               )
               VALUES ($1, $2, 'active', NULL, false, NULL, NULL, NOW())
               ON CONFLICT (org_id) DO UPDATE SET
                   plan = EXCLUDED.plan,
                   status = 'active',
                   stripe_subscription_id = NULL,
                   cancel_at_period_end = false,
                   current_period_start = NULL,
                   current_period_end = NULL,
                   updated_at = NOW()"#,
        )
        .bind(organization_id)
        .bind(plan)
        .execute(&mut *transaction)
        .await
        .map_err(failure("upsert organization subscription"))?;

        sqlx::query(
            r#"UPDATE organizations
               SET billing_plan = $2,
                   billing_status = 'active',
                   pending_plan = NULL,
                   updated_at = NOW()
               WHERE id = $1"#,
        )
        .bind(organization_id)
        .bind(plan)
        .execute(&mut *transaction)
        .await
        .map_err(failure("update organization billing plan"))?;

        audit(
            &mut transaction,
            "admin.organization.billing_plan",
            actor_user_id,
            serde_json::json!({
                "organization_id": organization_id,
                "previous_plan": previous_plan,
                "previous_status": previous_status,
                "plan": plan,
            }),
        )
        .await?;
    }

    transaction
        .commit()
        .await
        .map_err(failure("commit billing plan change"))?;
    codewire_server_core::hot_cache::invalidate_org_entitlements(organization_id).await;
    Ok(AdminBillingPlanChange {
        previous: previous_plan,
        plan: plan.to_owned(),
    })
}

/// The refusal of an adjustment that would leave `balance_nano_eur`, below
/// zero, before the administrator confirmed that balance.
fn negative_balance_unconfirmed(balance_nano_eur: i64) -> AppError {
    let cents = balance_nano_eur.unsigned_abs() / 10_000_000;
    AppError::Coded {
        status: axum::http::StatusCode::CONFLICT,
        code: "negative_balance_unconfirmed",
        detail: format!(
            "this leaves the balance at -USD {}.{:02} ({balance_nano_eur} nano-units); confirm that balance to apply it",
            cents / 100,
            cents % 100
        )
        .into(),
    }
}

/// Validates an administrator's adjustment: a non-zero amount of at most
/// EUR 100,000 either way, a reason, and an idempotency key of 1 to 128
/// letters, digits, '-' or '_'. Returns the trimmed reason.
pub(crate) fn validate_adjustment<'a>(
    amount_nano_eur: i64,
    reason: &'a str,
    idempotency_key: &str,
) -> AppResult<&'a str> {
    if amount_nano_eur == 0 || amount_nano_eur.unsigned_abs() > MAX_ADJUSTMENT_NANO_EUR as u64 {
        return Err(invalid(
            "/amount_nano_eur",
            "must be non-zero and at most USD 100,000 either way",
        ));
    }
    let reason = reason.trim();
    if reason.is_empty() || reason.chars().count() > 500 {
        return Err(invalid("/reason", "must be 1 to 500 characters"));
    }
    if idempotency_key.is_empty()
        || idempotency_key.len() > 128
        || !idempotency_key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(invalid(
            "/idempotency_key",
            "must be 1 to 128 letters, digits, '-' or '_'",
        ));
    }
    Ok(reason)
}

/// Adds or removes compute credit as an `adjustment` ledger entry naming the
/// administrator and the reason, and audits it, in one transaction. A
/// repeated idempotency key for the organization applies nothing again.
///
/// An adjustment that would leave the balance below zero is applied only
/// when `confirmed_balance_nano_eur` is that balance, read under the
/// organization's lock: otherwise it writes nothing and is refused with
/// `negative_balance_unconfirmed`, naming the balance, so the administrator
/// is asked and a balance that moved meanwhile asks again (#4754).
pub(crate) async fn adjust_organization_credit_core(
    pool: &sqlx::PgPool,
    actor_user_id: &str,
    organization_id: &str,
    amount_nano_eur: i64,
    reason: &str,
    idempotency_key: &str,
    confirmed_balance_nano_eur: Option<i64>,
) -> AppResult<AdminCreditAdjustment> {
    let reason = validate_adjustment(amount_nano_eur, reason, idempotency_key)?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(failure("start credit adjustment"))?;
    lock_organization(&mut transaction, organization_id).await?;
    let ledger_key = format!("admin:{idempotency_key}");
    // A retry of an applied adjustment returns it below without asking again.
    let retried: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM billing_credit_ledger \
         WHERE organization_id = $1 AND idempotency_key = $2)",
    )
    .bind(organization_id)
    .bind(&ledger_key)
    .fetch_one(&mut *transaction)
    .await
    .map_err(failure("read credit adjustment"))?;
    if !retried {
        let result = balance(&mut *transaction, organization_id)
            .await?
            .saturating_add(amount_nano_eur);
        if result < 0 && confirmed_balance_nano_eur != Some(result) {
            return Err(negative_balance_unconfirmed(result));
        }
    }
    let applied = sqlx::query_scalar::<_, i64>(
        r#"INSERT INTO billing_credit_ledger
               (organization_id, entry_kind, amount_nano_eur, idempotency_key,
                actor_user_id, reason)
           VALUES ($1, 'adjustment', $2, $3, $4, $5)
           ON CONFLICT (organization_id, idempotency_key) DO NOTHING
           RETURNING id"#,
    )
    .bind(organization_id)
    .bind(amount_nano_eur)
    .bind(&ledger_key)
    .bind(actor_user_id)
    .bind(reason)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(failure("record credit adjustment"))?
    .is_some();
    let balance_nano_eur = balance(&mut *transaction, organization_id).await?;
    if applied {
        if balance_nano_eur > 0 {
            // Clear any prior credit exhaustion flag and ensure an organization
            // without an active paid subscription is on active payg so granted
            // credit is immediately spendable without hitting plan_required (#8386).
            sqlx::query(
                "UPDATE organizations SET credit_exhausted_at = NULL \
                 WHERE id = $1 AND credit_exhausted_at IS NOT NULL",
            )
            .bind(organization_id)
            .execute(&mut *transaction)
            .await
            .map_err(failure("clear credit exhaustion state"))?;

            let existing_sub: Option<(String, String, Option<String>)> = sqlx::query_as(
                r#"SELECT plan, status, stripe_subscription_id
                   FROM org_subscriptions
                   WHERE org_id = $1
                   FOR UPDATE"#,
            )
            .bind(organization_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(failure("read organization subscription"))?;

            let has_non_canceled_paid_sub =
                existing_sub
                    .as_ref()
                    .is_some_and(|(_, status, stripe_sub_id)| {
                        stripe_sub_id.as_deref().is_some_and(|id| !id.is_empty())
                            && !matches!(status.as_str(), "canceled" | "incomplete_expired")
                    });
            let already_active_plan = existing_sub.as_ref().is_some_and(|(plan, status, _)| {
                !matches!(plan.as_str(), "" | "none")
                    && matches!(status.as_str(), "active" | "trialing" | "past_due")
            });
            if !has_non_canceled_paid_sub && !already_active_plan {
                sqlx::query(
                    r#"INSERT INTO org_subscriptions (
                           org_id, plan, status, stripe_subscription_id,
                           cancel_at_period_end, updated_at
                       )
                       VALUES ($1, 'payg', 'active', NULL, false, NOW())
                       ON CONFLICT (org_id) DO UPDATE SET
                           plan = 'payg',
                           status = 'active',
                           stripe_subscription_id = NULL,
                           cancel_at_period_end = false,
                           current_period_start = NULL,
                           current_period_end = NULL,
                           updated_at = NOW()"#,
                )
                .bind(organization_id)
                .execute(&mut *transaction)
                .await
                .map_err(failure("activate payg for credited organization"))?;
                sqlx::query(
                    r#"UPDATE organizations
                       SET billing_plan = 'payg', billing_status = 'active', updated_at = NOW()
                       WHERE id = $1"#,
                )
                .bind(organization_id)
                .execute(&mut *transaction)
                .await
                .map_err(failure("sync payg billing plan"))?;
            }
        }
        audit(
            &mut transaction,
            "admin.organization.credit_adjustment",
            actor_user_id,
            serde_json::json!({
                "organization_id": organization_id,
                "amount_nano_eur": amount_nano_eur,
                "reason": reason,
                "balance_nano_eur": balance_nano_eur,
            }),
        )
        .await?;
    }
    transaction
        .commit()
        .await
        .map_err(failure("commit credit adjustment"))?;
    codewire_server_core::hot_cache::invalidate_org_entitlements(organization_id).await;
    Ok(AdminCreditAdjustment {
        balance_nano_eur,
        applied,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjustments_need_an_amount_a_reason_and_a_safe_key() {
        assert_eq!(
            validate_adjustment(1, "  refund  ", "k-1_A").unwrap(),
            "refund"
        );
        assert!(validate_adjustment(-MAX_ADJUSTMENT_NANO_EUR, "r", "k").is_ok());
        for (amount, reason, key) in [
            (0, "r", "k"),
            (MAX_ADJUSTMENT_NANO_EUR + 1, "r", "k"),
            (-MAX_ADJUSTMENT_NANO_EUR - 1, "r", "k"),
            (i64::MIN, "r", "k"),
            (1, "   ", "k"),
            (1, &"x".repeat(501), "k"),
            (1, "r", ""),
            (1, "r", "has space"),
            (1, "r", &"k".repeat(129)),
        ] {
            assert!(
                matches!(
                    validate_adjustment(amount, reason, key),
                    Err(AppError::Validation { .. })
                ),
                "{amount} {reason:?} {key:?}"
            );
        }
    }

    #[test]
    fn billing_plan_validation_allows_only_known_plans() {
        for plan in ["payg", "pro", "max", "ultra"] {
            assert!(validate_billing_plan(plan).is_ok(), "{plan}");
        }
        for invalid_plan in ["", "none", "free", "enterprise", "PRO", " payg "] {
            assert!(
                matches!(
                    validate_billing_plan(invalid_plan),
                    Err(AppError::Validation { .. })
                ),
                "{invalid_plan:?}"
            );
        }
    }
}
