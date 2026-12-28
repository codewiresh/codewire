//! Org billing overview + environment usage for the Connect service.
//!
//! Both require an authenticated org member and hide organization existence
//! from non-members with a 404.
//!
//! The plan catalog lives in `billing_catalog_*`; these queries read it
//! directly. Lookups do not filter `archived_at`; only the public listing does.
//!
//! Stripe `has_payment_method` reads the customer's
//! `invoice_settings.default_payment_method` (expanding it for `default_card`
//! in the same request). When that field is unset — e.g. for an organization
//! that subscribed via Checkout before default-method promotion — it falls
//! back to the organization's active subscription default payment method and
//! then the customer's attached cards so `GetBillingOverview` never disagrees
//! with `ListPaymentMethods`. Codewire stores none of the card details. With
//! no `STRIPE_SECRET_KEY` configured the service reports
//! `billing_enabled:false, has_payment_method:false`.

use codewire_server_core::auth::AuthUser;
use codewire_server_core::org::require_org_member;
use codewire_server_core::usage_discount::apply_usage_discount_bps;
use codewire_server_core::{AppError, AppResult};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime, PrimitiveDateTime};

use crate::routes::BillingState;
use crate::stripe_client::CardSummary;

// ── Response shapes ─────────────────────────────────────────────────

#[derive(Debug)]
pub struct BillingLimitUsage {
    pub used: i32,
    pub max: i32,
}

#[derive(Debug)]
pub struct BillingLimits {
    pub team_members: BillingLimitUsage,
    pub concurrent_workspaces: i32,
    pub storage_gb: i32,
}

#[derive(Debug)]
pub struct UsageSummary {
    pub cpu_hours: f64,
    pub memory_gb_hours: f64,
    pub storage_gb_hours: f64,
}

#[derive(Debug)]
pub struct SubscriptionSummary {
    pub resource_type: String,
    pub plan: String,
    pub plan_display_name: String,
    pub status: String,
    pub monthly_cost_cents: i32,
}

/// A rate card's prices, in nano-euros per unit-hour.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CreditRates {
    pub cpu_per_vcpu_hour: i64,
    pub gvisor_cpu_per_vcpu_hour: i64,
    pub reserved_cpu_per_vcpu_hour: i64,
    pub confidential_cpu_per_vcpu_hour: i64,
    pub memory_per_gib_hour: i64,
    pub disk_per_gib_hour: i64,
    pub parked_storage_per_gib_hour: i64,
    pub snapshot_storage_per_gib_hour: i64,
}

/// An organization's prepaid compute credit (#3381). The card's name is never
/// shown; Discounted is not offered publicly.
#[derive(Debug, Clone, Default)]
pub struct CreditOverview {
    pub balance_nano_eur: i64,
    pub rates: CreditRates,
    /// The Unlimited card: no charge and no quota.
    pub unmetered: bool,
    pub auto_top_up_enabled: bool,
    pub auto_top_up_cents: i32,
    pub exhausted_at: Option<String>,
    /// What automatic top-up is charging the card while the organization is
    /// out of credit, in euro cents; 0 when nothing is (#4754).
    pub top_up_charging_cents: i32,
    /// This deployment enforces credit (`CODEWIRE_CREDIT_ENFORCEMENT`).
    pub credit_enforced: bool,
    pub month_usage_nano_eur: i64,
    /// Per-organization metered usage discount in basis points (`0..=10_000`),
    /// `0` when unmetered.
    pub usage_discount_bps: i32,
}

#[derive(Debug)]
pub struct BillingOverviewResponse {
    pub credit: CreditOverview,
    pub billing_enabled: bool,
    pub has_payment_method: bool,
    /// The default payment method when it is a card.
    pub default_card: Option<CardSummary>,
    pub plan: String,
    pub plan_display_name: String,
    pub status: String,
    pub trial_end: Option<String>,
    pub trial_days: i32,
    pub seat_count: i32,
    pub included_devs: i32,
    pub extra_seat_price_cents: i32,
    pub limits: BillingLimits,
    pub current_period_end: Option<String>,
    pub active_subscriptions: i32,
    pub total_monthly_cost_cents: i32,
    /// The Go handler never populates this; a Go nil slice marshals as
    /// JSON null, so `None` here is the faithful encoding.
    pub subscriptions: Option<Vec<SubscriptionSummary>>,
    pub current_month_usage: UsageSummary,
    /// Monthly subscription price in USD cents (0 for payg/none).
    pub plan_price_cents: i32,
    /// Active cycle monthly compute allowance granted, in nano-USD.
    pub allowance_granted_nano_usd: i64,
    /// Active cycle monthly compute allowance drawn, in nano-USD.
    pub allowance_drawn_nano_usd: i64,
    /// Active cycle monthly compute allowance end timestamp (RFC3339).
    pub allowance_period_end: Option<String>,
    /// Whether the active Stripe subscription cancels at period end.
    pub cancel_at_period_end: bool,
    pub max_vcpu: i32,
    pub max_memory_gib: i32,
    pub max_disk_gib: i32,
    /// -1 for unlimited, 0 when no active plan.
    pub max_concurrent_sandboxes: i32,
    /// -1 for unlimited, 0 when no active plan.
    pub max_team_members: i32,
    /// Optional plan reserved while waiting for cloud activation (`payg`, `pro`, `max`).
    pub pending_plan: Option<String>,
    /// Whether this organization is waiting for capacity activation.
    pub cloud_activation_pending: bool,
    /// Whether adding a payment card to this organization is eligible for the
    /// one-time card-added bonus credit.
    pub card_added_credit_eligible: bool,
    /// Running sandbox disk usage this month, in GiB-hours.
    pub running_disk_gb_hours: f64,
    /// Running sandbox disk cost this month, in nano-USD.
    pub running_disk_cost_nano_usd: i64,
    /// Stopped/paused/hibernated sandbox disk usage this month, in GiB-hours.
    pub parked_disk_gb_hours: f64,
    /// Stopped/paused/hibernated sandbox disk cost this month, in nano-USD (0 when parked storage is free).
    pub parked_disk_cost_nano_usd: i64,
    /// Stored cloud snapshot usage this month, in GiB-hours.
    pub snapshot_storage_gb_hours: f64,
    /// Concurrent free snapshot storage allowance per organization, in GiB.
    pub snapshot_free_tier_gib: i64,
    /// Billable snapshot storage cost this month after the free allowance, in nano-USD.
    pub snapshot_storage_cost_nano_usd: i64,
    /// Effective snapshot storage rate above the free allowance, in nano-USD per GiB-hour.
    pub snapshot_storage_rate_nano_usd_per_gib_hour: i64,
}

// ── Catalog lookups (DB-backed, see module docs) ───────────────────

#[derive(Debug, Default, sqlx::FromRow)]
struct CatalogOrgPlan {
    display_name: String,
    included_devs: i32,
    max_team_members: i32,
}

#[derive(Debug, Default, sqlx::FromRow)]
struct CatalogResourcePlan {
    display_name: String,
    price_cents: i32,
    max_concurrent_ws: i32,
    storage_gb: i32,
    included_cpu_hours: i32,
    included_mem_gb_hours: i32,
}

async fn lookup_org_plan(pool: &PgPool, key: &str) -> AppResult<Option<CatalogOrgPlan>> {
    Ok(sqlx::query_as(
        r#"SELECT display_name, included_devs, max_team_members
           FROM billing_catalog_plans WHERE resource_type = 'org' AND plan_key = $1"#,
    )
    .bind(key)
    .fetch_optional(pool)
    .await?)
}

async fn lookup_resource_plan(
    pool: &PgPool,
    resource_type: &str,
    key: &str,
) -> AppResult<Option<CatalogResourcePlan>> {
    Ok(sqlx::query_as(
        r#"SELECT display_name, price_cents, max_concurrent_ws, storage_gb,
                  included_cpu_hours, included_mem_gb_hours
           FROM billing_catalog_plans WHERE resource_type = $1 AND plan_key = $2"#,
    )
    .bind(resource_type)
    .bind(key)
    .fetch_optional(pool)
    .await?)
}

/// `trial_days` / `extra_seat_cents` with the same compile-time
/// fallbacks Go keeps for a not-yet-seeded database.
async fn lookup_settings(pool: &PgPool) -> AppResult<(i32, i32)> {
    let rows: Vec<(String, i32)> =
        sqlx::query_as(r#"SELECT setting_key, int_value FROM billing_catalog_settings"#)
            .fetch_all(pool)
            .await?;
    let (mut trial_days, mut extra_seat) = (14, 1800);
    for (k, v) in rows {
        match k.as_str() {
            "trial_days" => trial_days = v,
            "extra_seat_cents" => extra_seat = v,
            _ => {}
        }
    }
    Ok((trial_days, extra_seat))
}

// ── Effective plan resolution ───────────────────────────────────────

#[derive(Debug, Default)]
struct EffectiveOrgBilling {
    plan: String,
    plan_display_name: String,
    status: String,
    trial_end: Option<PrimitiveDateTime>,
    current_period_end: Option<PrimitiveDateTime>,
    seat_count: i32,
    cancel_at_period_end: bool,
    pending_plan: Option<String>,
    cloud_activation_pending: bool,
}

#[derive(Debug, sqlx::FromRow)]
struct OrgBillingColumnsRow {
    billing_plan: String,
    billing_status: String,
    trial_ends_at: Option<PrimitiveDateTime>,
    pending_plan: Option<String>,
    cloud_activation_pending: bool,
}

/// Mirrors `billing.ResolveEffectiveOrgEnvironmentPlan` +
/// `api.loadEffectiveOrgBilling`: environment subscription wins, then
/// org subscription, then the denormalized org columns.
async fn load_effective_org_billing(pool: &PgPool, org_id: &str) -> AppResult<EffectiveOrgBilling> {
    let mut state = EffectiveOrgBilling {
        plan: "none".into(),
        status: "none".into(),
        ..Default::default()
    };

    if let Some(row) = sqlx::query_as::<_, OrgBillingColumnsRow>(
        r#"SELECT billing_plan, billing_status, trial_ends_at,
                  pending_plan, cloud_activated_at IS NULL AS cloud_activation_pending
           FROM organizations WHERE id = $1"#,
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await?
    {
        state.plan = row.billing_plan;
        state.status = row.billing_status;
        state.trial_end = row.trial_ends_at;
        state.pending_plan = row.pending_plan;
        state.cloud_activation_pending = row.cloud_activation_pending;
    }

    if let Some((seats, period_end, cancel_at_period_end)) =
        sqlx::query_as::<_, (i32, Option<PrimitiveDateTime>, bool)>(
            r#"SELECT seat_count, current_period_end, cancel_at_period_end
               FROM org_subscriptions WHERE org_id = $1"#,
        )
        .bind(org_id)
        .fetch_optional(pool)
        .await?
    {
        state.seat_count = seats;
        state.current_period_end = period_end;
        state.cancel_at_period_end = cancel_at_period_end;
    }

    if let Some(p) = lookup_org_plan(pool, &state.plan).await? {
        state.plan_display_name = p.display_name;
    } else if !state.plan.is_empty() && state.plan != "none" {
        state.plan_display_name = state.plan.clone();
    }

    // ResolveEffectiveOrgEnvironmentPlan: env subscription first…
    let effective: Option<(String, String, Option<PrimitiveDateTime>)> = sqlx::query_as(
        r#"SELECT plan, status, trial_end
           FROM environment_subscriptions
           WHERE org_id = $1 AND status IN ('active', 'trialing', 'past_due')
           ORDER BY updated_at DESC LIMIT 1"#,
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await?;

    // …then org subscription…
    let effective = match effective {
        Some(e) if !e.0.is_empty() => Some(e),
        _ => sqlx::query_as(
            r#"SELECT os.plan, os.status, COALESCE(os.trial_end, o.trial_ends_at)
               FROM org_subscriptions os
               JOIN organizations o ON o.id = os.org_id
               WHERE os.org_id = $1 AND os.status IN ('active', 'trialing', 'past_due')
               ORDER BY os.updated_at DESC LIMIT 1"#,
        )
        .bind(org_id)
        .fetch_optional(pool)
        .await?
        .filter(|e: &(String, String, Option<PrimitiveDateTime>)| !e.0.is_empty()),
    };

    // …then the denormalized org columns.
    let effective = match effective {
        Some(e) => Some(e),
        None => sqlx::query_as(
            r#"SELECT billing_plan, billing_status, trial_ends_at
               FROM organizations
               WHERE id = $1
                 AND billing_plan NOT IN ('', 'none')
                 AND billing_status IN ('active', 'trialing', 'past_due')"#,
        )
        .bind(org_id)
        .fetch_optional(pool)
        .await?
        .filter(|e: &(String, String, Option<PrimitiveDateTime>)| !e.0.is_empty()),
    };

    if let Some((plan, status, trial_end)) = effective {
        state.plan_display_name = match lookup_resource_plan(pool, "sandbox", &plan).await? {
            Some(p) => p.display_name,
            None => plan.clone(),
        };
        state.plan = plan;
        state.status = status;
        state.trial_end = trial_end;
    }

    Ok(state)
}

fn fmt_naive_utc_opt(t: Option<PrimitiveDateTime>) -> Option<String> {
    t.map(crate::time_util::format_primitive_utc_rfc3339_secs)
}

fn coalesce_plan_display_name(values: &[&str]) -> String {
    for v in values {
        if !v.is_empty() && *v != "none" {
            return (*v).to_string();
        }
    }
    "No plan".to_string()
}

async fn credit_overview(
    pool: &PgPool,
    org_id: &str,
    month_start: OffsetDateTime,
    enforcement: codewire_server_core::credit_enforcement::CreditEnforcement,
    allowance_remaining_nano_usd: i64,
    settlement_deferred: bool,
    subscription_inactive: bool,
) -> AppResult<CreditOverview> {
    type Row = (
        String,
        i32,
        bool,
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
        bool,
        i32,
        Option<OffsetDateTime>,
        bool,
    );
    let row: Row = sqlx::query_as(
        r#"SELECT
               o.rate_card, o.usage_discount_bps, o.billing_exempt,
               r.cpu_nano_eur_per_vcpu_hour,
               r.gvisor_cpu_nano_eur_per_vcpu_hour,
               r.reserved_cpu_nano_eur_per_vcpu_hour,
               r.confidential_cpu_nano_eur_per_vcpu_hour,
               r.memory_nano_eur_per_gib_hour, r.disk_nano_eur_per_gib_hour,
               r.parked_storage_nano_eur_per_gib_hour,
               r.snapshot_storage_nano_eur_per_gib_hour,
               COALESCE((SELECT balance_nano_eur FROM billing_credit_balances
                         WHERE organization_id = o.id), 0),
               o.auto_top_up_enabled,
               o.auto_top_up_cents,
               o.credit_exhausted_at,
               o.stripe_customer_id IS NOT NULL
           FROM organizations o
           JOIN billing_rate_cards r ON r.rate_card = o.rate_card
           WHERE o.id = $1"#,
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("organization not found".into()))?;
    let (
        rate_card,
        usage_discount_bps,
        billing_exempt,
        cpu,
        gvisor_cpu,
        reserved_cpu,
        confidential_cpu,
        memory,
        disk,
        parked_storage,
        snapshot_storage,
        balance,
        enabled,
        cents,
        exhausted_at,
        has_customer,
    ) = row;
    let unmetered = rate_card == crate::credit::UNLIMITED_RATE_CARD || billing_exempt;
    let effective_discount_bps = if unmetered {
        0
    } else {
        usage_discount_bps.clamp(
            0,
            codewire_server_core::usage_discount::USAGE_DISCOUNT_BPS_MAX,
        )
    };
    let month = crate::usage_cost::month_usage_nano_eur(pool, org_id, month_start).await?;
    let effective_balance = if allowance_remaining_nano_usd > 0 {
        balance.max(0).saturating_add(allowance_remaining_nano_usd)
    } else {
        balance
    };
    let effective_exhausted_at = match exhausted_at {
        Some(marked_at) if enforcement.is_on() && !unmetered && effective_balance <= 0 => {
            match crate::credit::re_exhausted_at_for_org(pool, org_id, marked_at).await {
                Ok(Some(re_exhausted)) => Some(re_exhausted),
                Ok(None) => Some(marked_at),
                Err(error) => {
                    tracing::warn!(org_id, %error, "credit overview: re-exhaustion lookup failed");
                    Some(marked_at)
                }
            }
        }
        other => other,
    };
    Ok(CreditOverview {
        balance_nano_eur: balance,
        rates: CreditRates {
            cpu_per_vcpu_hour: apply_usage_discount_bps(cpu, effective_discount_bps),
            gvisor_cpu_per_vcpu_hour: apply_usage_discount_bps(gvisor_cpu, effective_discount_bps),
            reserved_cpu_per_vcpu_hour: apply_usage_discount_bps(
                reserved_cpu,
                effective_discount_bps,
            ),
            confidential_cpu_per_vcpu_hour: apply_usage_discount_bps(
                confidential_cpu,
                effective_discount_bps,
            ),
            memory_per_gib_hour: apply_usage_discount_bps(memory, effective_discount_bps),
            disk_per_gib_hour: apply_usage_discount_bps(disk, effective_discount_bps),
            parked_storage_per_gib_hour: apply_usage_discount_bps(
                parked_storage,
                effective_discount_bps,
            ),
            snapshot_storage_per_gib_hour: apply_usage_discount_bps(
                snapshot_storage,
                effective_discount_bps,
            ),
        },
        unmetered,
        usage_discount_bps: effective_discount_bps,
        auto_top_up_enabled: enabled,
        auto_top_up_cents: cents,
        exhausted_at: if settlement_deferred {
            None
        } else {
            out_of_credit_since(
                enforcement,
                unmetered,
                effective_balance,
                effective_exhausted_at,
                OffsetDateTime::now_utc(),
            )
            .map(crate::time_util::format_rfc3339_secs)
        },
        top_up_charging_cents: if !settlement_deferred
            && !(subscription_inactive && balance == 0)
            && top_up_charging(
                enforcement,
                unmetered,
                effective_balance,
                enabled,
                has_customer,
                effective_exhausted_at,
            ) {
            crate::credit::top_up_charge_cents(balance, cents)
        } else {
            0
        },
        credit_enforced: enforcement.is_on(),
        month_usage_nano_eur: month,
    })
}

/// When the organization ran out of credit, as the console shows it: from the
/// live balance, as orchestration admits creates and starts. Settlement
/// marks `credit_exhausted_at` only on its next minute's tick, so the mark
/// alone said "out of credit" for up to a minute after credit came back, and
/// nothing for up to a minute after it ran out (#4758). Until the mark is
/// set, the time is now.
fn out_of_credit_since(
    enforcement: codewire_server_core::credit_enforcement::CreditEnforcement,
    unmetered: bool,
    balance_nano_eur: i64,
    marked_at: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Option<OffsetDateTime> {
    (enforcement.is_on() && !unmetered && balance_nano_eur <= 0).then(|| marked_at.unwrap_or(now))
}

/// Whether automatic top-up is charging the card for an organization that is
/// out of credit. Settlement marks `credit_exhausted_at` when it cannot get
/// credit (no card, top-up off, or a declined charge) and does not charge a
/// marked organization again, so an unmarked one with top-up on is being
/// charged, or is about to be. Until its next tick, though, an organization
/// that never saved a card is unmarked too; without a Stripe customer there
/// is nothing to charge, so it is not charging (#4754).
fn top_up_charging(
    enforcement: codewire_server_core::credit_enforcement::CreditEnforcement,
    unmetered: bool,
    balance_nano_eur: i64,
    auto_top_up_enabled: bool,
    has_customer: bool,
    marked_at: Option<OffsetDateTime>,
) -> bool {
    enforcement.is_on()
        && !unmetered
        && balance_nano_eur <= 0
        && auto_top_up_enabled
        && has_customer
        && marked_at.is_none()
}

/// The smallest and largest automatic top-up: EUR 5 and EUR 1,000.
pub const AUTO_TOP_UP_CENTS: std::ops::RangeInclusive<i32> = 500..=100_000;

/// Turns automatic top-up on or off and sets its amount, for an organization
/// owner or admin, and audits the change in the same transaction.
pub async fn update_auto_top_up(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    enabled: bool,
    amount_cents: i32,
) -> AppResult<(bool, i32)> {
    crate::checkout_sessions::require_org_billing_admin(pool, user, org_id).await?;
    if !AUTO_TOP_UP_CENTS.contains(&amount_cents) {
        return Err(AppError::Validation {
            errors: vec![codewire_server_core::ValidationIssue {
                path: "/amount_cents".into(),
                message: "must be between 500 and 100000".into(),
            }],
        });
    }
    let mut transaction = pool.begin().await?;
    let previous: (bool, i32) = sqlx::query_as(
        r#"SELECT auto_top_up_enabled, auto_top_up_cents FROM organizations
           WHERE id = $1 FOR UPDATE"#,
    )
    .bind(org_id)
    .fetch_one(&mut *transaction)
    .await?;
    sqlx::query(
        r#"UPDATE organizations
           SET auto_top_up_enabled = $2, auto_top_up_cents = $3, updated_at = NOW()
           WHERE id = $1"#,
    )
    .bind(org_id)
    .bind(enabled)
    .bind(amount_cents)
    .execute(&mut *transaction)
    .await?;
    if previous != (enabled, amount_cents) {
        sqlx::query(
            r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
               VALUES (gen_random_uuid()::text, NOW(), 'organization.billing.auto_top_up', $1,
                       jsonb_build_object('organization_id', $2::text,
                                          'previous_enabled', $3::bool,
                                          'previous_amount_cents', $4::int,
                                          'enabled', $5::bool, 'amount_cents', $6::int),
                       'info')"#,
        )
        .bind(&user.user_id)
        .bind(org_id)
        .bind(previous.0)
        .bind(previous.1)
        .bind(enabled)
        .bind(amount_cents)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok((enabled, amount_cents))
}

/// Shared billing-overview operation used by the Connect adapter.
pub async fn billing_overview(
    state: &BillingState,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<BillingOverviewResponse> {
    let pool = &state.pool;
    require_org_member(pool, user, org_id).await?;

    let effective = load_effective_org_billing(pool, org_id).await?;

    let member_count: i64 =
        sqlx::query_scalar(r#"SELECT COUNT(*) FROM org_members WHERE org_id = $1"#)
            .bind(org_id)
            .fetch_one(pool)
            .await?;

    let billing_enabled = state.stripe.is_configured();
    let payment_method = state.stripe.org_default_payment_method(pool, org_id).await;

    let org_plan = lookup_org_plan(pool, &effective.plan)
        .await?
        .unwrap_or_default();
    let env_plan = lookup_resource_plan(pool, "sandbox", &effective.plan)
        .await?
        .unwrap_or_default();
    let plan_def = crate::plan_subscriptions::lookup_plan_definition(pool, &effective.plan).await?;
    let allowance = crate::plan_subscriptions::active_allowance(pool, org_id).await?;

    let is_active_plan = matches!(
        effective.status.as_str(),
        "active" | "trialing" | "past_due"
    );
    let plan_price_cents = plan_def
        .as_ref()
        .map(|def| def.monthly_price_cents)
        .unwrap_or(env_plan.price_cents);
    let (active_subs, total_monthly) = if is_active_plan {
        (1, plan_price_cents)
    } else {
        (0, 0)
    };

    let now = OffsetDateTime::now_utc();
    let month_start = crate::time_util::month_start_utc(now);
    let usage = usage_sums(pool, org_id, month_start, now).await?;
    let snapshot_intervals = snapshot_storage_intervals(pool, org_id, month_start, now).await?;
    let awaiting_plan_allowance = matches!(effective.plan.as_str(), "pro" | "max" | "ultra")
        && allowance.granted_nano_usd == 0;
    let settlement_deferred = effective.cloud_activation_pending
        || effective
            .pending_plan
            .as_deref()
            .is_some_and(|plan| !plan.trim().is_empty())
        || awaiting_plan_allowance;
    let subscription_inactive = matches!(
        effective.status.as_str(),
        "incomplete" | "incomplete_expired" | "canceled" | "unpaid" | "paused"
    );
    let credit = credit_overview(
        pool,
        org_id,
        month_start,
        state.credit_enforcement,
        allowance.remaining_nano_usd(),
        settlement_deferred,
        subscription_inactive,
    )
    .await?;

    let (trial_days, extra_seat_cents) = lookup_settings(pool).await?;

    let plan_def_name = plan_def
        .as_ref()
        .map(|def| def.display_name.as_str())
        .unwrap_or("");
    let (max_vcpu, max_memory_gib, max_disk_gib, max_concurrent_sandboxes, max_team_members) =
        match (&plan_def, is_active_plan) {
            (Some(def), true) => (
                def.max_vcpu,
                def.max_memory_gib,
                def.max_disk_gib,
                def.max_concurrent_sandboxes.unwrap_or(-1),
                def.max_team_members.unwrap_or(-1),
            ),
            _ => (0, 0, 0, 0, 0),
        };

    let card_added_credit_eligible =
        if billing_enabled && !credit.unmetered && payment_method.is_none() {
            sqlx::query_scalar::<_, bool>(
                r#"SELECT EXISTS(
                   SELECT 1
                     FROM billing_catalog_settings
                    WHERE setting_key = 'card_added_credit_cents'
                      AND int_value > 0
               )
               AND NOT EXISTS(
                   SELECT 1
                     FROM billing_credit_ledger
                    WHERE organization_id = $1
                      AND idempotency_key = 'card_added_credit'
               )
               AND EXISTS(
                   SELECT 1
                     FROM users
                    WHERE id = $2
                      AND card_credit_granted_at IS NULL
               )"#,
            )
            .bind(org_id)
            .bind(&user.user_id)
            .fetch_one(pool)
            .await
            .unwrap_or(false)
        } else {
            false
        };

    let storage =
        compute_storage_breakdown(usage, &snapshot_intervals, credit.rates, credit.unmetered);

    Ok(BillingOverviewResponse {
        credit,
        billing_enabled,
        has_payment_method: payment_method.is_some(),
        default_card: payment_method.and_then(|method| method.card),
        plan_display_name: coalesce_plan_display_name(&[
            plan_def_name,
            &effective.plan_display_name,
            &org_plan.display_name,
            &effective.plan,
        ]),
        plan: effective.plan,
        status: effective.status,
        trial_end: fmt_naive_utc_opt(effective.trial_end),
        trial_days,
        seat_count: effective.seat_count,
        included_devs: org_plan.included_devs,
        extra_seat_price_cents: extra_seat_cents,
        limits: BillingLimits {
            team_members: BillingLimitUsage {
                used: member_count as i32,
                max: if is_active_plan && plan_def.is_some() {
                    max_team_members
                } else {
                    org_plan.max_team_members
                },
            },
            concurrent_workspaces: if is_active_plan && plan_def.is_some() {
                max_concurrent_sandboxes
            } else {
                env_plan.max_concurrent_ws
            },
            storage_gb: if is_active_plan && plan_def.is_some() {
                max_disk_gib
            } else {
                env_plan.storage_gb
            },
        },
        current_period_end: fmt_naive_utc_opt(effective.current_period_end),
        active_subscriptions: active_subs,
        total_monthly_cost_cents: total_monthly,
        subscriptions: None,
        current_month_usage: UsageSummary {
            cpu_hours: usage.cpu_hours,
            memory_gb_hours: usage.mem_gb_hours,
            storage_gb_hours: storage.running_disk_gb_hours,
        },
        plan_price_cents: if is_active_plan { plan_price_cents } else { 0 },
        allowance_granted_nano_usd: allowance.granted_nano_usd,
        allowance_drawn_nano_usd: allowance.drawn_nano_usd,
        allowance_period_end: allowance
            .period_end
            .map(crate::time_util::format_rfc3339_secs),
        cancel_at_period_end: effective.cancel_at_period_end,
        max_vcpu,
        max_memory_gib,
        max_disk_gib,
        max_concurrent_sandboxes,
        max_team_members,
        pending_plan: effective.pending_plan,
        cloud_activation_pending: effective.cloud_activation_pending,
        card_added_credit_eligible,
        running_disk_gb_hours: storage.running_disk_gb_hours,
        running_disk_cost_nano_usd: storage.running_disk_cost_nano_usd,
        parked_disk_gb_hours: storage.parked_disk_gb_hours,
        parked_disk_cost_nano_usd: storage.parked_disk_cost_nano_usd,
        snapshot_storage_gb_hours: storage.snapshot_storage_gb_hours,
        snapshot_free_tier_gib: storage.snapshot_free_tier_gib,
        snapshot_storage_cost_nano_usd: storage.snapshot_storage_cost_nano_usd,
        snapshot_storage_rate_nano_usd_per_gib_hour: storage
            .snapshot_storage_rate_nano_usd_per_gib_hour,
    })
}

const HOUR_MICROSECONDS: i128 = 3_600_000_000;
const BYTES_PER_GIB: f64 = 1_073_741_824.0;

#[derive(Debug, Clone, Copy, Default)]
struct UsageSums {
    cpu_hours: f64,
    mem_gb_hours: f64,
    running_disk_gb_hours: f64,
    running_disk_gib_micros: i128,
    parked_disk_gb_hours: f64,
    parked_disk_gib_micros: i128,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct StorageBreakdown {
    running_disk_gb_hours: f64,
    running_disk_cost_nano_usd: i64,
    parked_disk_gb_hours: f64,
    parked_disk_cost_nano_usd: i64,
    snapshot_storage_gb_hours: f64,
    snapshot_free_tier_gib: i64,
    snapshot_storage_cost_nano_usd: i64,
    snapshot_storage_rate_nano_usd_per_gib_hour: i64,
}

fn disk_cost_nano_usd(gib_micros: i128, rate_per_gib_hour: i64) -> i64 {
    let rate = i128::from(rate_per_gib_hour.max(0));
    if rate == 0 || gib_micros <= 0 {
        return 0;
    }
    i64::try_from(gib_micros.saturating_mul(rate) / HOUR_MICROSECONDS).unwrap_or(i64::MAX)
}

fn compute_storage_breakdown(
    usage: UsageSums,
    snapshot_intervals: &[crate::credit::SnapshotInterval],
    rates: CreditRates,
    unmetered: bool,
) -> StorageBreakdown {
    let snapshot_storage_gb_hours: f64 = snapshot_intervals
        .iter()
        .filter(|iv| iv.size_bytes > 0 && iv.to_micros > iv.from_micros)
        .map(|iv| {
            let gib = iv.size_bytes as f64 / BYTES_PER_GIB;
            let hours = (iv.to_micros - iv.from_micros) as f64 / (HOUR_MICROSECONDS as f64);
            gib * hours
        })
        .sum();
    let (running_disk_cost_nano_usd, parked_disk_cost_nano_usd, snapshot_rate, snapshot_cost) =
        if unmetered {
            (0, 0, 0, 0)
        } else {
            (
                disk_cost_nano_usd(usage.running_disk_gib_micros, rates.disk_per_gib_hour),
                disk_cost_nano_usd(
                    usage.parked_disk_gib_micros,
                    rates.parked_storage_per_gib_hour,
                ),
                rates.snapshot_storage_per_gib_hour,
                crate::credit::snapshot_storage_usage_with_free_allowance_nano_eur(
                    rates.snapshot_storage_per_gib_hour,
                    crate::credit::SNAPSHOT_STORAGE_FREE_BYTES,
                    snapshot_intervals,
                ),
            )
        };
    StorageBreakdown {
        running_disk_gb_hours: usage.running_disk_gb_hours,
        running_disk_cost_nano_usd,
        parked_disk_gb_hours: usage.parked_disk_gb_hours,
        parked_disk_cost_nano_usd,
        snapshot_storage_gb_hours,
        snapshot_free_tier_gib: crate::credit::SNAPSHOT_STORAGE_FREE_GIB,
        snapshot_storage_cost_nano_usd: snapshot_cost,
        snapshot_storage_rate_nano_usd_per_gib_hour: snapshot_rate,
    }
}

fn session_ledger_canonical() -> bool {
    !matches!(
        std::env::var("BILLING_SESSION_LEDGER_CANONICAL")
            .unwrap_or_else(|_| "true".to_string())
            .to_ascii_lowercase()
            .as_str(),
        "0" | "false" | "no" | "off"
    )
}

async fn usage_sums(
    pool: &PgPool,
    org_id: &str,
    since: OffsetDateTime,
    now: OffsetDateTime,
) -> AppResult<UsageSums> {
    if session_ledger_canonical() {
        return session_usage_sums(pool, org_id, since, now).await;
    }
    legacy_event_usage_sums(pool, org_id, since).await
}

async fn legacy_event_usage_sums(
    pool: &PgPool,
    org_id: &str,
    since: OffsetDateTime,
) -> AppResult<UsageSums> {
    let (cpu_hours, mem_gb_hours, disk_gb_hours): (f64, f64, f64) = sqlx::query_as(
        r#"
        SELECT
          COALESCE(SUM((metadata->>'elapsed_seconds')::float / 3600.0 * (metadata->>'cpu_millicores')::float / 1000.0), 0),
          COALESCE(SUM((metadata->>'elapsed_seconds')::float / 3600.0 * (metadata->>'memory_mb')::float / 1024.0), 0),
          COALESCE(SUM((metadata->>'elapsed_seconds')::float / 3600.0 * COALESCE((metadata->>'disk_gb')::float, 0)), 0)
        FROM billing_events
        WHERE event_type = 'environment_usage' AND created_at >= $1 AND org_id = $2
        "#,
    )
    .bind(since)
    .bind(org_id)
    .fetch_one(pool)
    .await?;
    let running_disk_gib_micros = if disk_gb_hours.is_finite() && disk_gb_hours > 0.0 {
        (disk_gb_hours * (HOUR_MICROSECONDS as f64)).round() as i128
    } else {
        0
    };
    Ok(UsageSums {
        cpu_hours,
        mem_gb_hours,
        running_disk_gb_hours: disk_gb_hours,
        running_disk_gib_micros,
        parked_disk_gb_hours: 0.0,
        parked_disk_gib_micros: 0,
    })
}

#[derive(Debug, sqlx::FromRow)]
struct SessionUsageSumsRow {
    cpu_hours: f64,
    mem_gb_hours: f64,
    running_disk_gb_hours: f64,
    running_disk_gib_micros: i64,
    parked_disk_gb_hours: f64,
    parked_disk_gib_micros: i64,
}

async fn session_usage_sums(
    pool: &PgPool,
    org_id: &str,
    month_start: OffsetDateTime,
    now: OffsetDateTime,
) -> AppResult<UsageSums> {
    let row: SessionUsageSumsRow = sqlx::query_as(
        r#"WITH period AS (
               SELECT $1::timestamptz AS start_at,
                      ($1::timestamptz + interval '1 month') AS end_at
           ),
           bounded AS (
               -- A paused or hibernated stretch keeps its disk (billed at the
               -- parked storage rate, $0) and uses no vCPU or memory (#5529, #6647).
               SELECT s.rate_kind IN ('paused', 'hibernated') AS parked,
                      CASE WHEN s.rate_kind IN ('paused', 'hibernated') THEN 0 ELSE s.cpu_millicores END
                          AS cpu_millicores,
                      CASE WHEN s.rate_kind IN ('paused', 'hibernated') THEN 0 ELSE s.memory_mib END
                          AS memory_mib,
                      s.disk_gib,
                      GREATEST(s.started_at, p.start_at) AS bill_start,
                      LEAST(COALESCE(s.ended_at, $3), p.end_at) AS bill_end
               FROM sandbox_running_sessions s
               CROSS JOIN period p
               WHERE s.organization_id = $2
                 AND s.started_at < p.end_at
                 AND COALESCE(s.ended_at, $3) > p.start_at
           )
           SELECT
              COALESCE(SUM(EXTRACT(EPOCH FROM (bill_end - bill_start)) / 3600.0 * cpu_millicores / 1000.0), 0)::float8 AS cpu_hours,
              COALESCE(SUM(EXTRACT(EPOCH FROM (bill_end - bill_start)) / 3600.0 * memory_mib / 1024.0), 0)::float8 AS mem_gb_hours,
              COALESCE(SUM(CASE WHEN NOT parked THEN EXTRACT(EPOCH FROM (bill_end - bill_start)) / 3600.0 * disk_gib ELSE 0 END), 0)::float8 AS running_disk_gb_hours,
              COALESCE(SUM(CASE WHEN NOT parked THEN (EXTRACT(EPOCH FROM (bill_end - bill_start)) * 1000000)::int8 * disk_gib ELSE 0 END), 0)::int8 AS running_disk_gib_micros,
              COALESCE(SUM(CASE WHEN parked THEN EXTRACT(EPOCH FROM (bill_end - bill_start)) / 3600.0 * disk_gib ELSE 0 END), 0)::float8 AS parked_disk_gb_hours,
              COALESCE(SUM(CASE WHEN parked THEN (EXTRACT(EPOCH FROM (bill_end - bill_start)) * 1000000)::int8 * disk_gib ELSE 0 END), 0)::int8 AS parked_disk_gib_micros
           FROM bounded
           WHERE bill_end > bill_start"#,
    )
    .bind(month_start)
    .bind(org_id)
    .bind(now)
    .fetch_one(pool)
    .await?;
    Ok(UsageSums {
        cpu_hours: row.cpu_hours,
        mem_gb_hours: row.mem_gb_hours,
        running_disk_gb_hours: row.running_disk_gb_hours,
        running_disk_gib_micros: i128::from(row.running_disk_gib_micros.max(0)),
        parked_disk_gb_hours: row.parked_disk_gb_hours,
        parked_disk_gib_micros: i128::from(row.parked_disk_gib_micros.max(0)),
    })
}

#[derive(Debug, sqlx::FromRow)]
struct SnapshotIntervalRow {
    size_bytes: i64,
    bill_start: OffsetDateTime,
    bill_end: OffsetDateTime,
}

async fn snapshot_storage_intervals(
    pool: &PgPool,
    org_id: &str,
    month_start: OffsetDateTime,
    now: OffsetDateTime,
) -> AppResult<Vec<crate::credit::SnapshotInterval>> {
    let rows: Vec<SnapshotIntervalRow> = sqlx::query_as(
        r#"WITH period AS (
               SELECT $1::timestamptz AS start_at,
                      LEAST($3::timestamptz, $1::timestamptz + interval '1 month') AS end_at
           ),
           bounded AS (
               SELECT s.size_bytes,
                      GREATEST(s.created_at, p.start_at) AS bill_start,
                      p.end_at AS bill_end
               FROM hosted_snapshots s
               CROSS JOIN period p
               WHERE s.org_id = $2
                 AND s.state = 'ready'
                 AND s.size_bytes > 0
                 AND s.created_at < p.end_at
           )
           SELECT size_bytes, bill_start, bill_end
           FROM bounded
           WHERE bill_end > bill_start"#,
    )
    .bind(month_start)
    .bind(org_id)
    .bind(now)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| crate::credit::SnapshotInterval {
            size_bytes: row.size_bytes,
            from_micros: i64::try_from((row.bill_start - month_start).whole_microseconds())
                .unwrap_or(0),
            to_micros: i64::try_from((row.bill_end - month_start).whole_microseconds())
                .unwrap_or(i64::MAX),
        })
        .collect())
}

// ── Environment usage ───────────────────────────────────────────────

#[derive(Debug)]
pub struct EnvironmentUsageMonth {
    pub cpu_hours: f64,
    pub mem_gb_hours: f64,
    pub disk_gb_hours: f64,
    /// What usage drew from credit this month.
    pub cost_nano_eur: i64,
    pub included_cpu_hours: i32,
    pub included_mem_gb_hours: i32,
}

#[derive(Debug)]
pub struct EnvironmentUsageHour {
    pub hour: String,
    pub cpu_hours: f64,
    pub mem_gb_hours: f64,
    pub cost_nano_eur: i64,
}

#[derive(Debug)]
pub struct EnvironmentUsageEntry {
    pub id: String,
    pub name: String,
    pub running_seconds: i32,
    pub cost_nano_eur: i64,
    pub cpu_millicores: i32,
    pub memory_mb: i32,
    pub hourly_nano_eur: i64,
}

#[derive(Debug)]
pub struct EnvironmentUsageResponse {
    pub current_month: EnvironmentUsageMonth,
    /// Go appends to nil slices, so empty marshals as null — `None`
    /// reproduces that exactly.
    pub hourly_breakdown: Option<Vec<EnvironmentUsageHour>>,
    pub per_environment: Option<Vec<EnvironmentUsageEntry>>,
}

/// Shared environment-usage operation used by the Connect adapter.
pub async fn environment_usage(
    state: &BillingState,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<EnvironmentUsageResponse> {
    let pool = &state.pool;
    require_org_member(pool, user, org_id).await?;

    let now = OffsetDateTime::now_utc();
    let month_start = crate::time_util::month_start_utc(now);
    let usage = usage_sums(pool, org_id, month_start, now).await?;

    let plan_name = load_effective_org_billing(pool, org_id).await?.plan;
    let (included_cpu, included_mem) =
        match lookup_resource_plan(pool, "sandbox", &plan_name).await? {
            Some(p) => (p.included_cpu_hours, p.included_mem_gb_hours),
            None => (0, 0),
        };

    // The last 72 hours, and each sandbox this month (#3954).
    let since = now - Duration::hours(72);
    let (hourly, per_env) = if session_ledger_canonical() {
        let rates = crate::usage_cost::charged_rates(pool, org_id).await?;
        let hourly = crate::usage_cost::hourly_costs(pool, org_id, rates, since, now)
            .await?
            .into_iter()
            .map(|hour| EnvironmentUsageHour {
                hour: crate::time_util::format_rfc3339_secs(hour.hour),
                cpu_hours: hour.cpu_hours,
                mem_gb_hours: hour.mem_gb_hours,
                cost_nano_eur: hour.cost_nano_eur,
            })
            .collect();
        let per_env = crate::usage_cost::sandbox_costs(pool, org_id, rates, month_start, now)
            .await?
            .into_iter()
            .map(|sandbox| EnvironmentUsageEntry {
                id: sandbox.id,
                name: sandbox.name,
                running_seconds: sandbox.running_seconds,
                cost_nano_eur: sandbox.cost_nano_eur,
                cpu_millicores: sandbox.cpu_millicores,
                memory_mb: sandbox.memory_mib,
                hourly_nano_eur: sandbox.hourly_nano_eur,
            })
            .collect();
        (hourly, per_env)
    } else {
        (
            legacy_hourly_usage(pool, org_id, since).await?,
            legacy_per_environment_usage(pool, org_id).await?,
        )
    };
    let month_cost = crate::usage_cost::month_usage_nano_eur(pool, org_id, month_start).await?;

    Ok(EnvironmentUsageResponse {
        current_month: EnvironmentUsageMonth {
            cpu_hours: usage.cpu_hours,
            mem_gb_hours: usage.mem_gb_hours,
            disk_gb_hours: usage.running_disk_gb_hours,
            cost_nano_eur: month_cost,
            included_cpu_hours: included_cpu,
            included_mem_gb_hours: included_mem,
        },
        hourly_breakdown: if hourly.is_empty() {
            None
        } else {
            Some(hourly)
        },
        per_environment: if per_env.is_empty() {
            None
        } else {
            Some(per_env)
        },
    })
}

// The legacy event path (`BILLING_SESSION_LEDGER_CANONICAL` off) keeps its
// old estimate, at the previous overage rates; every deployment runs the
// session path.

async fn legacy_hourly_usage(
    pool: &PgPool,
    org_id: &str,
    since: OffsetDateTime,
) -> AppResult<Vec<EnvironmentUsageHour>> {
    let rows: Vec<(OffsetDateTime, f64, f64)> = sqlx::query_as(
        r#"
        SELECT date_trunc('hour', created_at) AS hour,
          COALESCE(SUM((metadata->>'elapsed_seconds')::float / 3600.0 * (metadata->>'cpu_millicores')::float / 1000.0), 0),
          COALESCE(SUM((metadata->>'elapsed_seconds')::float / 3600.0 * (metadata->>'memory_mb')::float / 1024.0), 0)
        FROM billing_events
        WHERE event_type = 'environment_usage' AND created_at >= $1 AND org_id = $2
        GROUP BY hour ORDER BY hour
        "#,
    )
    .bind(since)
    .bind(org_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(hour, cpu_hours, mem_gb_hours)| {
            let cents = ((cpu_hours * 5.04 + mem_gb_hours * 1.62) + 0.5) as i64;
            EnvironmentUsageHour {
                hour: crate::time_util::format_rfc3339_secs(hour),
                cpu_hours,
                mem_gb_hours,
                cost_nano_eur: cents * crate::credit::NANO_EUR_PER_CENT,
            }
        })
        .collect())
}

async fn legacy_per_environment_usage(
    pool: &PgPool,
    org_id: &str,
) -> AppResult<Vec<EnvironmentUsageEntry>> {
    let rows: Vec<(String, String, i32, i32, i32)> = sqlx::query_as(
        r#"
        SELECT e.id, COALESCE(e.name, e.id), e.total_running_seconds, e.cpu_millicores, e.memory_mb
        FROM environments e
        WHERE e.org_id = $1 AND e.state != 'destroyed' AND e.total_running_seconds > 0
        ORDER BY e.total_running_seconds DESC
        "#,
    )
    .bind(org_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name, running_seconds, cpu, mem)| {
            let rate = f64::from(cpu) / 1000.0 * 0.000014 + f64::from(mem) / 1024.0 * 0.0000045;
            let cents = |seconds: f64| (seconds * rate * 100.0) as i64;
            EnvironmentUsageEntry {
                id,
                name,
                running_seconds,
                cost_nano_eur: cents(f64::from(running_seconds)) * crate::credit::NANO_EUR_PER_CENT,
                cpu_millicores: cpu,
                memory_mb: mem,
                hourly_nano_eur: cents(3600.0) * crate::credit::NANO_EUR_PER_CENT,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests;
