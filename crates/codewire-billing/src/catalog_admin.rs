//! Billing-catalog admin write handlers + subscription migrations.
//!
//! The shared operations write `billing_catalog_plans` and
//! `billing_catalog_subscription_migrations`; BillingCatalogService owns the
//! public protobuf mapping and authorization.
//!
//! `#181` removed the legacy max-instance catalog column; it is deliberately
//! not present here.

use std::borrow::Cow;

use codewire_server_core::{AppError, AppResult, ValidationIssue};
use sqlx::PgPool;

use crate::routes::BillingState;
use crate::subscription_migration::{self, MigrationCandidate};

// ── Plan create / update / archive ──────────────────────────────────

/// Connect plan input with database-native numeric widths.
#[derive(Debug)]
pub struct PlanWriteBody {
    pub display_name: String,
    pub price_cents: i32,
    pub included_devs: i32,
    pub max_concurrent_ws: i32,
    pub max_team_members: i32,
    pub storage_gb: i32,
    pub is_contact_us: bool,
    pub is_admin_only: bool,
    pub included_cpu_hours: i32,
    pub included_mem_gb_hours: i32,
    pub included_disk_gb_hours: i32,
    pub cpu_overage_cents: f64,
    pub mem_overage_cents: f64,
    pub disk_overage_cents: f64,
}
// ── Systemd environments opt-in ─────────────────────────────────────

/// An organization as the systemd opt-in calls name it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OrganizationRef {
    pub organization_id: String,
    pub slug: String,
    pub name: String,
}

/// The organizations opted in to systemd environments
/// (docs/dev/SYSTEMD-WORKSPACE.md), by slug.
pub async fn list_systemd_organizations_core(pool: &PgPool) -> AppResult<Vec<OrganizationRef>> {
    sqlx::query_as(
        r#"SELECT id AS organization_id, slug, name FROM organizations
            WHERE systemd_environments_enabled
            ORDER BY slug"#,
    )
    .fetch_all(pool)
    .await
    .map_err(|_| AppError::InternalMsg("failed to list systemd organizations".into()))
}

/// Opt one organization in to, or out of, systemd environments. The change
/// and its audit entry, naming the actor, the organization and the new value,
/// commit together.
pub async fn set_organization_systemd_environments_core(
    pool: &PgPool,
    actor_user_id: &str,
    organization_slug: &str,
    enabled: bool,
) -> AppResult<OrganizationRef> {
    let failed = |message: &'static str| AppError::InternalMsg(message.into());
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| failed("failed to start the systemd opt-in update"))?;
    let updated: Option<OrganizationRef> = sqlx::query_as(
        r#"UPDATE organizations
              SET systemd_environments_enabled = $2, updated_at = NOW()
            WHERE slug = $1
          RETURNING id AS organization_id, slug, name"#,
    )
    .bind(organization_slug)
    .bind(enabled)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| failed("failed to update the systemd opt-in"))?;
    let organization =
        updated.ok_or_else(|| AppError::NotFound("organization not found".into()))?;
    sqlx::query(
        r#"INSERT INTO audit_logs
               (id, timestamp, action, user_id, metadata, severity)
           VALUES
               (gen_random_uuid()::text, NOW(),
                'admin.organization.systemd_environments', $1,
                jsonb_build_object('organization_id', $2::text,
                                   'systemd_environments_enabled', $3::bool),
                'warn')"#,
    )
    .bind(actor_user_id)
    .bind(&organization.organization_id)
    .bind(enabled)
    .execute(&mut *transaction)
    .await
    .map_err(|_| failed("failed to audit the systemd opt-in update"))?;
    transaction
        .commit()
        .await
        .map_err(|_| failed("failed to commit the systemd opt-in update"))?;
    Ok(organization)
}

/// Shared catalog-plan create operation used by BillingCatalogService.
pub async fn create_plan_core(
    pool: &PgPool,
    resource_type: &str,
    plan_key: &str,
    plan: &PlanWriteBody,
) -> AppResult<()> {
    let p = plan;
    sqlx::query(
        r#"INSERT INTO billing_catalog_plans
           (resource_type, plan_key, display_name, price_cents,
            included_devs, max_concurrent_ws, max_team_members,
            storage_gb, is_contact_us, is_admin_only,
            included_cpu_hours, included_mem_gb_hours, included_disk_gb_hours,
            cpu_overage_cents, mem_overage_cents, disk_overage_cents,
            created_at, updated_at, archived_at)
           VALUES ($1, $2, $3, $4,
                   $5, $6, $7,
                   $8, $9, $10,
                   $11, $12, $13,
                   $14, $15, $16,
                   NOW(), NOW(), NULL)"#,
    )
    .bind(resource_type)
    .bind(plan_key)
    .bind(&p.display_name)
    .bind(p.price_cents)
    .bind(p.included_devs)
    .bind(p.max_concurrent_ws)
    .bind(p.max_team_members)
    .bind(p.storage_gb)
    .bind(p.is_contact_us)
    .bind(p.is_admin_only)
    .bind(p.included_cpu_hours)
    .bind(p.included_mem_gb_hours)
    .bind(p.included_disk_gb_hours)
    .bind(p.cpu_overage_cents)
    .bind(p.mem_overage_cents)
    .bind(p.disk_overage_cents)
    .execute(pool)
    .await
    .map_err(|_| AppError::InternalMsg("failed to create billing catalog plan".into()))?;
    Ok(())
}

/// Shared catalog-plan update operation used by BillingCatalogService.
pub async fn update_plan_core(
    pool: &PgPool,
    resource_type: &str,
    plan_key: &str,
    p: &PlanWriteBody,
) -> AppResult<()> {
    let result = sqlx::query(
        r#"UPDATE billing_catalog_plans
           SET display_name = $3,
               price_cents = $4,
               included_devs = $5,
               max_concurrent_ws = $6,
               max_team_members = $7,
               storage_gb = $8,
               is_contact_us = $9,
               is_admin_only = $10,
               included_cpu_hours = $11,
               included_mem_gb_hours = $12,
               included_disk_gb_hours = $13,
               cpu_overage_cents = $14,
               mem_overage_cents = $15,
               disk_overage_cents = $16,
               updated_at = NOW()
           WHERE resource_type = $1 AND plan_key = $2"#,
    )
    .bind(resource_type)
    .bind(plan_key)
    .bind(&p.display_name)
    .bind(p.price_cents)
    .bind(p.included_devs)
    .bind(p.max_concurrent_ws)
    .bind(p.max_team_members)
    .bind(p.storage_gb)
    .bind(p.is_contact_us)
    .bind(p.is_admin_only)
    .bind(p.included_cpu_hours)
    .bind(p.included_mem_gb_hours)
    .bind(p.included_disk_gb_hours)
    .bind(p.cpu_overage_cents)
    .bind(p.mem_overage_cents)
    .bind(p.disk_overage_cents)
    .execute(pool)
    .await
    .map_err(|_| AppError::InternalMsg("failed to update billing catalog plan".into()))?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("billing catalog plan not found".into()));
    }
    Ok(())
}

/// Shared catalog-plan archive operation used by BillingCatalogService.
pub async fn set_plan_archived_core(
    pool: &PgPool,
    resource_type: &str,
    plan_key: &str,
    archived: bool,
) -> AppResult<()> {
    let result = sqlx::query(
        r#"UPDATE billing_catalog_plans
           SET archived_at = CASE WHEN $3 THEN NOW() ELSE NULL END,
               updated_at = NOW()
           WHERE resource_type = $1 AND plan_key = $2"#,
    )
    .bind(resource_type)
    .bind(plan_key)
    .bind(archived)
    .execute(pool)
    .await
    .map_err(|_| {
        AppError::InternalMsg("failed to update billing catalog plan archive state".into())
    })?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("billing catalog plan not found".into()));
    }
    Ok(())
}

// ── Price create / update / archive + settings ─────────────────────

/// Shared catalog-price create operation used by BillingCatalogService.
pub async fn create_price_core(
    pool: &PgPool,
    resource_type: &str,
    plan_key: &str,
    stripe_mode: &str,
    price_kind: &str,
    stripe_price_id: &str,
) -> AppResult<()> {
    sqlx::query(
        r#"INSERT INTO billing_catalog_prices
           (resource_type, plan_key, stripe_mode, price_kind, stripe_price_id,
            created_at, updated_at, archived_at)
           VALUES ($1, $2, $3, $4, $5, NOW(), NOW(), NULL)"#,
    )
    .bind(resource_type)
    .bind(plan_key)
    .bind(stripe_mode)
    .bind(price_kind)
    .bind(stripe_price_id)
    .execute(pool)
    .await
    .map_err(|_| AppError::InternalMsg("failed to create billing catalog price".into()))?;
    Ok(())
}

/// Shared catalog-price update operation used by BillingCatalogService.
pub async fn update_price_core(
    pool: &PgPool,
    resource_type: &str,
    plan_key: &str,
    stripe_mode: &str,
    price_kind: &str,
    stripe_price_id: &str,
) -> AppResult<()> {
    let result = sqlx::query(
        r#"UPDATE billing_catalog_prices
           SET stripe_price_id = $5, updated_at = NOW()
           WHERE resource_type = $1 AND plan_key = $2 AND stripe_mode = $3 AND price_kind = $4"#,
    )
    .bind(resource_type)
    .bind(plan_key)
    .bind(stripe_mode)
    .bind(price_kind)
    .bind(stripe_price_id)
    .execute(pool)
    .await
    .map_err(|_| AppError::InternalMsg("failed to update billing catalog price".into()))?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("billing catalog price not found".into()));
    }
    Ok(())
}

/// Shared catalog-price archive operation used by BillingCatalogService.
pub async fn set_price_archived_core(
    pool: &PgPool,
    resource_type: &str,
    plan_key: &str,
    stripe_mode: &str,
    price_kind: &str,
    archived: bool,
) -> AppResult<()> {
    let result = sqlx::query(
        r#"UPDATE billing_catalog_prices
           SET archived_at = CASE WHEN $5 THEN NOW() ELSE NULL END,
               updated_at = NOW()
           WHERE resource_type = $1 AND plan_key = $2 AND stripe_mode = $3 AND price_kind = $4"#,
    )
    .bind(resource_type)
    .bind(plan_key)
    .bind(stripe_mode)
    .bind(price_kind)
    .bind(archived)
    .execute(pool)
    .await
    .map_err(|_| {
        AppError::InternalMsg("failed to update billing catalog price archive state".into())
    })?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("billing catalog price not found".into()));
    }
    Ok(())
}

/// The sign-up credit setting: USD cents a new organization is granted once
/// per user account at creation. 0 is off.
pub const SIGNUP_CREDIT_SETTING: &str = "signup_credit_cents";

/// The card-added bonus credit setting: USD cents granted once per user
/// account and unique physical card when adding a card. 0 is off.
pub const CARD_ADDED_CREDIT_SETTING: &str = "card_added_credit_cents";

/// The largest sign-up or card-added credit: $1,000, the largest automatic top-up.
pub const MAX_SIGNUP_CREDIT_CENTS: i32 = 100_000;

/// Shared catalog-setting update operation used by BillingCatalogService.
/// The change and its audit entry, naming the actor and the old and new
/// values, commit together.
pub async fn update_setting_core(
    pool: &PgPool,
    actor_user_id: &str,
    setting_key: &str,
    int_value: i32,
) -> AppResult<()> {
    if matches!(
        setting_key,
        SIGNUP_CREDIT_SETTING | CARD_ADDED_CREDIT_SETTING
    ) && !(0..=MAX_SIGNUP_CREDIT_CENTS).contains(&int_value)
    {
        return Err(AppError::BadRequest(
            format!("{setting_key} must be between 0 and {MAX_SIGNUP_CREDIT_CENTS}").into(),
        ));
    }
    let failed = |_| AppError::InternalMsg("failed to update billing catalog setting".into());
    let mut transaction = pool.begin().await.map_err(failed)?;
    let previous: Option<i32> = sqlx::query_scalar(
        r#"SELECT int_value FROM billing_catalog_settings
           WHERE setting_key = $1
           FOR UPDATE"#,
    )
    .bind(setting_key)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(failed)?;
    let Some(previous) = previous else {
        return Err(AppError::NotFound(
            "billing catalog setting not found".into(),
        ));
    };
    sqlx::query(
        r#"UPDATE billing_catalog_settings
           SET int_value = $2, updated_at = NOW()
           WHERE setting_key = $1"#,
    )
    .bind(setting_key)
    .bind(int_value)
    .execute(&mut *transaction)
    .await
    .map_err(failed)?;
    sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
           VALUES (gen_random_uuid()::text, NOW(), 'admin.billing.catalog.setting_updated', $1,
                   jsonb_build_object('setting_key', $2::text, 'previous_value', $3::int4,
                                      'value', $4::int4),
                   'warn')"#,
    )
    .bind(actor_user_id)
    .bind(setting_key)
    .bind(previous)
    .bind(int_value)
    .execute(&mut *transaction)
    .await
    .map_err(failed)?;
    transaction.commit().await.map_err(failed)?;
    Ok(())
}

// ── Rate cards ──────────────────────────────────────────────────────

/// The card that charges nothing: its rates are all 0 and stay 0.
const UNLIMITED_RATE_CARD: &str = "unlimited";

/// A rate card's four rates, in whole nano-euros per unit-hour
/// (docs/dev/BILLING.md "Prices").
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct RateCardRates {
    pub cpu_nano_eur_per_vcpu_hour: i64,
    pub gvisor_cpu_nano_eur_per_vcpu_hour: i64,
    pub reserved_cpu_nano_eur_per_vcpu_hour: i64,
    pub confidential_cpu_nano_eur_per_vcpu_hour: i64,
    pub memory_nano_eur_per_gib_hour: i64,
    pub disk_nano_eur_per_gib_hour: i64,
    /// Per GiB-hour of disk while a Sandbox is suspended or hibernated.
    pub parked_storage_nano_eur_per_gib_hour: i64,
    /// Per GiB-hour of active stored Codewire Cache above the plan's included quota.
    pub cache_storage_nano_eur_per_gib_hour: i64,
    /// Per GiB-hour of stored hosted snapshot storage.
    pub snapshot_storage_nano_eur_per_gib_hour: i64,
    /// gVisor compute (CPU + memory) multiplier in basis points (`0..=10_000`).
    pub gvisor_compute_multiplier_bps: i32,
}

impl RateCardRates {
    /// Each unit rate by its column name, which is also its request field.
    fn named_unit_rates(self) -> [(&'static str, i64); 9] {
        [
            (
                "cpu_nano_eur_per_vcpu_hour",
                self.cpu_nano_eur_per_vcpu_hour,
            ),
            (
                "gvisor_cpu_nano_eur_per_vcpu_hour",
                self.gvisor_cpu_nano_eur_per_vcpu_hour,
            ),
            (
                "reserved_cpu_nano_eur_per_vcpu_hour",
                self.reserved_cpu_nano_eur_per_vcpu_hour,
            ),
            (
                "confidential_cpu_nano_eur_per_vcpu_hour",
                self.confidential_cpu_nano_eur_per_vcpu_hour,
            ),
            (
                "memory_nano_eur_per_gib_hour",
                self.memory_nano_eur_per_gib_hour,
            ),
            (
                "disk_nano_eur_per_gib_hour",
                self.disk_nano_eur_per_gib_hour,
            ),
            (
                "parked_storage_nano_eur_per_gib_hour",
                self.parked_storage_nano_eur_per_gib_hour,
            ),
            (
                "cache_storage_nano_eur_per_gib_hour",
                self.cache_storage_nano_eur_per_gib_hour,
            ),
            (
                "snapshot_storage_nano_eur_per_gib_hour",
                self.snapshot_storage_nano_eur_per_gib_hour,
            ),
        ]
    }
}

/// Update payload for [`update_rate_card_core`]. Optional fields keep the
/// stored value when `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateCardUpdate {
    pub cpu_nano_eur_per_vcpu_hour: i64,
    pub gvisor_cpu_nano_eur_per_vcpu_hour: Option<i64>,
    pub reserved_cpu_nano_eur_per_vcpu_hour: Option<i64>,
    pub confidential_cpu_nano_eur_per_vcpu_hour: Option<i64>,
    pub memory_nano_eur_per_gib_hour: i64,
    pub disk_nano_eur_per_gib_hour: i64,
    pub parked_storage_nano_eur_per_gib_hour: i64,
    pub cache_storage_nano_eur_per_gib_hour: Option<i64>,
    pub snapshot_storage_nano_eur_per_gib_hour: Option<i64>,
    pub gvisor_compute_multiplier_bps: Option<i32>,
}

impl From<RateCardRates> for RateCardUpdate {
    fn from(rates: RateCardRates) -> Self {
        Self {
            cpu_nano_eur_per_vcpu_hour: rates.cpu_nano_eur_per_vcpu_hour,
            gvisor_cpu_nano_eur_per_vcpu_hour: Some(rates.gvisor_cpu_nano_eur_per_vcpu_hour),
            reserved_cpu_nano_eur_per_vcpu_hour: Some(rates.reserved_cpu_nano_eur_per_vcpu_hour),
            confidential_cpu_nano_eur_per_vcpu_hour: Some(
                rates.confidential_cpu_nano_eur_per_vcpu_hour,
            ),
            memory_nano_eur_per_gib_hour: rates.memory_nano_eur_per_gib_hour,
            disk_nano_eur_per_gib_hour: rates.disk_nano_eur_per_gib_hour,
            parked_storage_nano_eur_per_gib_hour: rates.parked_storage_nano_eur_per_gib_hour,
            cache_storage_nano_eur_per_gib_hour: Some(rates.cache_storage_nano_eur_per_gib_hour),
            snapshot_storage_nano_eur_per_gib_hour: Some(
                rates.snapshot_storage_nano_eur_per_gib_hour,
            ),
            gvisor_compute_multiplier_bps: Some(rates.gvisor_compute_multiplier_bps),
        }
    }
}

/// One rate card as stored.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RateCard {
    pub rate_card: String,
    pub display_name: String,
    #[sqlx(flatten)]
    pub rates: RateCardRates,
    pub updated_at: time::OffsetDateTime,
}

/// Every rate card, by key.
pub async fn list_rate_cards_core(pool: &PgPool) -> AppResult<Vec<RateCard>> {
    sqlx::query_as(
        r#"SELECT rate_card, display_name, cpu_nano_eur_per_vcpu_hour,
                  gvisor_cpu_nano_eur_per_vcpu_hour,
                  reserved_cpu_nano_eur_per_vcpu_hour,
                  confidential_cpu_nano_eur_per_vcpu_hour,
                  memory_nano_eur_per_gib_hour, disk_nano_eur_per_gib_hour,
                  parked_storage_nano_eur_per_gib_hour,
                  cache_storage_nano_eur_per_gib_hour,
                  snapshot_storage_nano_eur_per_gib_hour,
                  gvisor_compute_multiplier_bps, updated_at
             FROM billing_rate_cards
            ORDER BY rate_card"#,
    )
    .fetch_all(pool)
    .await
    .map_err(|_| AppError::InternalMsg("failed to list rate cards".into()))
}

/// Regular's rates, which the public pages show. Regular is chosen by its
/// key, never by its display name, and a missing row is an error, never
/// another card's rates.
pub async fn regular_rates_core<'e>(
    executor: impl sqlx::PgExecutor<'e>,
) -> AppResult<RateCardRates> {
    let rates: Option<RateCardRates> = sqlx::query_as(
        r#"SELECT cpu_nano_eur_per_vcpu_hour,
                  gvisor_cpu_nano_eur_per_vcpu_hour,
                  reserved_cpu_nano_eur_per_vcpu_hour,
                  confidential_cpu_nano_eur_per_vcpu_hour,
                  memory_nano_eur_per_gib_hour,
                  disk_nano_eur_per_gib_hour, parked_storage_nano_eur_per_gib_hour,
                  cache_storage_nano_eur_per_gib_hour,
                  snapshot_storage_nano_eur_per_gib_hour,
                  gvisor_compute_multiplier_bps
             FROM billing_rate_cards
            WHERE rate_card = 'regular'"#,
    )
    .fetch_optional(executor)
    .await
    .map_err(|_| AppError::InternalMsg("failed to read the regular rates".into()))?;
    rates.ok_or_else(|| AppError::InternalMsg("the regular rate card is missing".into()))
}

/// The most a rate may be: EUR 10 per unit-hour, as the database checks
/// (migration 0046), so a mistyped price can't reprice every organization.
pub const MAX_RATE_NANO_EUR_PER_UNIT_HOUR: i64 = 10_000_000_000;

/// A negative rate, one above [`MAX_RATE_NANO_EUR_PER_UNIT_HOUR`], an
/// out-of-range gVisor multiplier, and any rate above 0 on Unlimited, by
/// request field.
fn rate_card_rate_issues(rate_card: &str, rates: RateCardRates) -> Vec<ValidationIssue> {
    let mut issues: Vec<ValidationIssue> = rates
        .named_unit_rates()
        .into_iter()
        .filter_map(|(name, value)| {
            let message = if value < 0 {
                "must not be negative"
            } else if value > MAX_RATE_NANO_EUR_PER_UNIT_HOUR {
                "must be at most 10000000000 (EUR 10 per unit-hour)"
            } else if rate_card == UNLIMITED_RATE_CARD && value != 0 {
                "must be 0: unlimited charges nothing"
            } else {
                return None;
            };
            Some(ValidationIssue {
                path: Cow::Owned(format!("/{name}")),
                message: Cow::Borrowed(message),
            })
        })
        .collect();
    if !(0..=crate::credit::BASIS_POINTS_FULL).contains(&rates.gvisor_compute_multiplier_bps) {
        issues.push(ValidationIssue {
            path: Cow::Borrowed("/gvisor_compute_multiplier_bps"),
            message: Cow::Borrowed("must be between 0 and 10000 basis points"),
        });
    }
    issues
}

/// Set one rate card's rates and optional gVisor compute multiplier. A card
/// changed since the caller read it at `expected_updated_at` is refused, so a
/// page acting on a stale read never overwrites a newer price. The change and
/// its audit entry commit together; metering reads the card inside each draw,
/// so the next draw charges the new rates. Equal values change nothing.
pub async fn update_rate_card_core(
    pool: &PgPool,
    actor_user_id: &str,
    rate_card: &str,
    update: impl Into<RateCardUpdate>,
    expected_updated_at: time::OffsetDateTime,
) -> AppResult<RateCard> {
    let update = update.into();
    let probe = RateCardRates {
        cpu_nano_eur_per_vcpu_hour: update.cpu_nano_eur_per_vcpu_hour,
        gvisor_cpu_nano_eur_per_vcpu_hour: update.gvisor_cpu_nano_eur_per_vcpu_hour.unwrap_or(0),
        reserved_cpu_nano_eur_per_vcpu_hour: update
            .reserved_cpu_nano_eur_per_vcpu_hour
            .unwrap_or(0),
        confidential_cpu_nano_eur_per_vcpu_hour: update
            .confidential_cpu_nano_eur_per_vcpu_hour
            .unwrap_or(0),
        memory_nano_eur_per_gib_hour: update.memory_nano_eur_per_gib_hour,
        disk_nano_eur_per_gib_hour: update.disk_nano_eur_per_gib_hour,
        parked_storage_nano_eur_per_gib_hour: update.parked_storage_nano_eur_per_gib_hour,
        cache_storage_nano_eur_per_gib_hour: update
            .cache_storage_nano_eur_per_gib_hour
            .unwrap_or(0),
        snapshot_storage_nano_eur_per_gib_hour: update
            .snapshot_storage_nano_eur_per_gib_hour
            .unwrap_or(0),
        gvisor_compute_multiplier_bps: update
            .gvisor_compute_multiplier_bps
            .unwrap_or(crate::credit::GVISOR_COMPUTE_MULTIPLIER_BPS),
    };
    let errors = rate_card_rate_issues(rate_card, probe);
    if !errors.is_empty() {
        return Err(AppError::Validation { errors });
    }
    let failed = |_| AppError::InternalMsg("failed to update the rate card".into());
    let mut transaction = pool.begin().await.map_err(failed)?;
    let previous: Option<RateCard> = sqlx::query_as(
        r#"SELECT rate_card, display_name, cpu_nano_eur_per_vcpu_hour,
                  gvisor_cpu_nano_eur_per_vcpu_hour,
                  reserved_cpu_nano_eur_per_vcpu_hour,
                  confidential_cpu_nano_eur_per_vcpu_hour,
                  memory_nano_eur_per_gib_hour, disk_nano_eur_per_gib_hour,
                  parked_storage_nano_eur_per_gib_hour,
                  cache_storage_nano_eur_per_gib_hour,
                  snapshot_storage_nano_eur_per_gib_hour,
                  gvisor_compute_multiplier_bps, updated_at
             FROM billing_rate_cards
            WHERE rate_card = $1
              FOR UPDATE"#,
    )
    .bind(rate_card)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(failed)?;
    let Some(previous) = previous else {
        return Err(AppError::NotFound("rate card not found".into()));
    };
    if previous.updated_at != expected_updated_at {
        return Err(AppError::Precondition(
            "the rate card changed since it was read; reload it and try again".into(),
        ));
    }
    let rates = RateCardRates {
        cpu_nano_eur_per_vcpu_hour: update.cpu_nano_eur_per_vcpu_hour,
        gvisor_cpu_nano_eur_per_vcpu_hour: update
            .gvisor_cpu_nano_eur_per_vcpu_hour
            .unwrap_or(previous.rates.gvisor_cpu_nano_eur_per_vcpu_hour),
        reserved_cpu_nano_eur_per_vcpu_hour: update
            .reserved_cpu_nano_eur_per_vcpu_hour
            .unwrap_or(previous.rates.reserved_cpu_nano_eur_per_vcpu_hour),
        confidential_cpu_nano_eur_per_vcpu_hour: update
            .confidential_cpu_nano_eur_per_vcpu_hour
            .unwrap_or(previous.rates.confidential_cpu_nano_eur_per_vcpu_hour),
        memory_nano_eur_per_gib_hour: update.memory_nano_eur_per_gib_hour,
        disk_nano_eur_per_gib_hour: update.disk_nano_eur_per_gib_hour,
        parked_storage_nano_eur_per_gib_hour: update.parked_storage_nano_eur_per_gib_hour,
        cache_storage_nano_eur_per_gib_hour: update
            .cache_storage_nano_eur_per_gib_hour
            .unwrap_or(previous.rates.cache_storage_nano_eur_per_gib_hour),
        snapshot_storage_nano_eur_per_gib_hour: update
            .snapshot_storage_nano_eur_per_gib_hour
            .unwrap_or(previous.rates.snapshot_storage_nano_eur_per_gib_hour),
        gvisor_compute_multiplier_bps: update
            .gvisor_compute_multiplier_bps
            .unwrap_or(previous.rates.gvisor_compute_multiplier_bps),
    };
    let mut changed: serde_json::Map<String, serde_json::Value> = previous
        .rates
        .named_unit_rates()
        .into_iter()
        .zip(rates.named_unit_rates())
        .filter(|((_, previous), (_, value))| previous != value)
        .map(|((name, previous), (_, value))| {
            (
                name.to_owned(),
                serde_json::json!({ "previous_value": previous, "value": value }),
            )
        })
        .collect();
    if previous.rates.gvisor_compute_multiplier_bps != rates.gvisor_compute_multiplier_bps {
        changed.insert(
            "gvisor_compute_multiplier_bps".to_owned(),
            serde_json::json!({
                "previous_value": previous.rates.gvisor_compute_multiplier_bps,
                "value": rates.gvisor_compute_multiplier_bps,
            }),
        );
    }
    if changed.is_empty() {
        return Ok(previous);
    }
    let updated: RateCard = sqlx::query_as(
        r#"UPDATE billing_rate_cards
              SET cpu_nano_eur_per_vcpu_hour = $2,
                  gvisor_cpu_nano_eur_per_vcpu_hour = $3,
                  reserved_cpu_nano_eur_per_vcpu_hour = $4,
                  confidential_cpu_nano_eur_per_vcpu_hour = $5,
                  memory_nano_eur_per_gib_hour = $6,
                  disk_nano_eur_per_gib_hour = $7,
                  parked_storage_nano_eur_per_gib_hour = $8,
                  cache_storage_nano_eur_per_gib_hour = $9,
                  snapshot_storage_nano_eur_per_gib_hour = $10,
                  gvisor_compute_multiplier_bps = $11,
                  updated_at = NOW()
            WHERE rate_card = $1
        RETURNING rate_card, display_name, cpu_nano_eur_per_vcpu_hour,
                  gvisor_cpu_nano_eur_per_vcpu_hour,
                  reserved_cpu_nano_eur_per_vcpu_hour,
                  confidential_cpu_nano_eur_per_vcpu_hour,
                  memory_nano_eur_per_gib_hour, disk_nano_eur_per_gib_hour,
                  parked_storage_nano_eur_per_gib_hour,
                  cache_storage_nano_eur_per_gib_hour,
                  snapshot_storage_nano_eur_per_gib_hour,
                  gvisor_compute_multiplier_bps, updated_at"#,
    )
    .bind(rate_card)
    .bind(rates.cpu_nano_eur_per_vcpu_hour)
    .bind(rates.gvisor_cpu_nano_eur_per_vcpu_hour)
    .bind(rates.reserved_cpu_nano_eur_per_vcpu_hour)
    .bind(rates.confidential_cpu_nano_eur_per_vcpu_hour)
    .bind(rates.memory_nano_eur_per_gib_hour)
    .bind(rates.disk_nano_eur_per_gib_hour)
    .bind(rates.parked_storage_nano_eur_per_gib_hour)
    .bind(rates.cache_storage_nano_eur_per_gib_hour)
    .bind(rates.snapshot_storage_nano_eur_per_gib_hour)
    .bind(rates.gvisor_compute_multiplier_bps)
    .fetch_one(&mut *transaction)
    .await
    .map_err(failed)?;
    sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
           VALUES (gen_random_uuid()::text, NOW(), 'admin.billing.rate_card_updated', $1, $2,
                   'warn')"#,
    )
    .bind(actor_user_id)
    .bind(serde_json::json!({ "rate_card": rate_card, "rates": changed }))
    .execute(&mut *transaction)
    .await
    .map_err(failed)?;
    transaction.commit().await.map_err(failed)?;
    Ok(updated)
}

// ── Self-serve cloud plan definitions ───────────────────────────────

/// One row from `billing_plan_definitions` for admin management and public
/// pricing display.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct AdminPlanDefinition {
    pub plan_key: String,
    pub display_name: String,
    pub monthly_price_cents: i32,
    pub included_compute_nano_usd: i64,
    pub max_concurrent_sandboxes: Option<i32>,
    pub max_vcpu: i32,
    pub max_memory_gib: i32,
    pub max_disk_gib: i32,
    pub max_team_members: Option<i32>,
    pub max_creates_per_minute: i32,
    pub max_creates_per_hour: i32,
    pub max_starts_per_minute: i32,
    pub included_cache_storage_gib: i32,
    pub updated_at: time::OffsetDateTime,
}

/// Editable entitlement limits for [`update_plan_definition_core`].
/// Monthly price and included allowance remain Stripe/migration-managed so
/// displayed prices never diverge from Stripe Price objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanDefinitionLimits {
    pub max_concurrent_sandboxes: Option<i32>,
    pub max_vcpu: i32,
    pub max_memory_gib: i32,
    pub max_disk_gib: i32,
    pub max_team_members: Option<i32>,
    /// Optional sandbox create/start rate-limit caps (> 0). `None` preserves
    /// the plan's stored value.
    pub max_creates_per_minute: Option<i32>,
    pub max_creates_per_hour: Option<i32>,
    pub max_starts_per_minute: Option<i32>,
    /// Optional included base Codewire Cache storage quota in GiB (>= 0).
    /// `None` preserves the plan's stored value.
    pub included_cache_storage_gib: Option<i32>,
}

/// List every self-serve cloud plan definition ordered by display tier
/// (`payg`, `pro`, `max`, `ultra`).
pub async fn list_plan_definitions_core<'e>(
    executor: impl sqlx::PgExecutor<'e>,
) -> AppResult<Vec<AdminPlanDefinition>> {
    sqlx::query_as(
        r#"SELECT plan_key, display_name, monthly_price_cents,
                  included_compute_nano_usd, max_concurrent_sandboxes,
                  max_vcpu, max_memory_gib, max_disk_gib, max_team_members,
                  max_creates_per_minute, max_creates_per_hour, max_starts_per_minute,
                  included_cache_storage_gib,
                  updated_at
             FROM billing_plan_definitions
            ORDER BY CASE plan_key
                WHEN 'payg' THEN 0
                WHEN 'pro' THEN 1
                WHEN 'max' THEN 2
                WHEN 'ultra' THEN 3
                ELSE 99
            END, plan_key"#,
    )
    .fetch_all(executor)
    .await
    .map_err(|_| AppError::InternalMsg("failed to list plan definitions".into()))
}

/// Enforces the two-sided platform guardrail on plan limits:
/// `CLOUD_DEFAULT <= plan_cap <= HOSTED_MAX`, so an admin can never break
/// default Sandbox creates or advertise sizes above the hosted runtime ceiling.
pub fn plan_definition_limit_issues(limits: PlanDefinitionLimits) -> Vec<ValidationIssue> {
    use codewire_project::compute_defaults::{
        CLOUD_DEFAULT_CPU_MILLICORES, CLOUD_DEFAULT_DISK_GIB, CLOUD_DEFAULT_MEMORY_MIB,
        HOSTED_MAX_DISK_GIB, HOSTED_MAX_MEMORY_GIB, HOSTED_MAX_VCPU,
    };

    let min_vcpu = (CLOUD_DEFAULT_CPU_MILLICORES / 1_000) as i32;
    let max_vcpu = HOSTED_MAX_VCPU as i32;
    let min_memory_gib = (CLOUD_DEFAULT_MEMORY_MIB / 1_024) as i32;
    let max_memory_gib = HOSTED_MAX_MEMORY_GIB as i32;
    let min_disk_gib = CLOUD_DEFAULT_DISK_GIB as i32;
    let max_disk_gib = HOSTED_MAX_DISK_GIB as i32;

    let mut issues = Vec::new();
    if !(min_vcpu..=max_vcpu).contains(&limits.max_vcpu) {
        issues.push(ValidationIssue {
            path: Cow::Borrowed("/max_vcpu"),
            message: Cow::Owned(format!(
                "must be between {min_vcpu} (default) and {max_vcpu} (hosted ceiling) vCPU"
            )),
        });
    }
    if !(min_memory_gib..=max_memory_gib).contains(&limits.max_memory_gib) {
        issues.push(ValidationIssue {
            path: Cow::Borrowed("/max_memory_gib"),
            message: Cow::Owned(format!(
                "must be between {min_memory_gib} (default) and {max_memory_gib} (hosted ceiling) GiB"
            )),
        });
    }
    if !(min_disk_gib..=max_disk_gib).contains(&limits.max_disk_gib) {
        issues.push(ValidationIssue {
            path: Cow::Borrowed("/max_disk_gib"),
            message: Cow::Owned(format!(
                "must be between {min_disk_gib} (default) and {max_disk_gib} (hosted ceiling) GiB"
            )),
        });
    }
    if let Some(sandboxes) = limits.max_concurrent_sandboxes
        && sandboxes < 1
    {
        issues.push(ValidationIssue {
            path: Cow::Borrowed("/max_concurrent_sandboxes"),
            message: Cow::Borrowed("must be at least 1, or omitted for unlimited"),
        });
    }
    if let Some(members) = limits.max_team_members
        && members < 1
    {
        issues.push(ValidationIssue {
            path: Cow::Borrowed("/max_team_members"),
            message: Cow::Borrowed("must be at least 1, or omitted for unlimited"),
        });
    }
    for (value, path) in [
        (limits.max_creates_per_minute, "/max_creates_per_minute"),
        (limits.max_creates_per_hour, "/max_creates_per_hour"),
        (limits.max_starts_per_minute, "/max_starts_per_minute"),
    ] {
        if let Some(cap) = value
            && cap < 1
        {
            issues.push(ValidationIssue {
                path: Cow::Borrowed(path),
                message: Cow::Borrowed("must be at least 1"),
            });
        }
    }
    if let Some(cache_gib) = limits.included_cache_storage_gib
        && cache_gib < 0
    {
        issues.push(ValidationIssue {
            path: Cow::Borrowed("/included_cache_storage_gib"),
            message: Cow::Borrowed("must not be negative"),
        });
    }
    issues
}

/// Update one self-serve cloud plan's resource and concurrency limits. Refuses
/// stale writes (`expected_updated_at`), unknown plans, and any limit outside
/// `[default, hosted_max]`. Commits the update and its audit entry together.
pub async fn update_plan_definition_core(
    pool: &PgPool,
    actor_user_id: &str,
    plan_key: &str,
    limits: PlanDefinitionLimits,
    expected_updated_at: time::OffsetDateTime,
) -> AppResult<AdminPlanDefinition> {
    let errors = plan_definition_limit_issues(limits);
    if !errors.is_empty() {
        return Err(AppError::Validation { errors });
    }
    let failed = |_| AppError::InternalMsg("failed to update the plan definition".into());
    let mut transaction = pool.begin().await.map_err(failed)?;
    let previous: Option<AdminPlanDefinition> = sqlx::query_as(
        r#"SELECT plan_key, display_name, monthly_price_cents,
                  included_compute_nano_usd, max_concurrent_sandboxes,
                  max_vcpu, max_memory_gib, max_disk_gib, max_team_members,
                  max_creates_per_minute, max_creates_per_hour, max_starts_per_minute,
                  included_cache_storage_gib,
                  updated_at
             FROM billing_plan_definitions
            WHERE plan_key = $1
              FOR UPDATE"#,
    )
    .bind(plan_key)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(failed)?;
    let Some(previous) = previous else {
        return Err(AppError::NotFound("plan definition not found".into()));
    };
    if previous.updated_at != expected_updated_at {
        return Err(AppError::Precondition(
            "the plan limits changed since they were read; reload and try again".into(),
        ));
    }

    let mut changed = serde_json::Map::new();
    if previous.max_concurrent_sandboxes != limits.max_concurrent_sandboxes {
        changed.insert(
            "max_concurrent_sandboxes".to_owned(),
            serde_json::json!({
                "previous_value": previous.max_concurrent_sandboxes,
                "value": limits.max_concurrent_sandboxes,
            }),
        );
    }
    if previous.max_vcpu != limits.max_vcpu {
        changed.insert(
            "max_vcpu".to_owned(),
            serde_json::json!({
                "previous_value": previous.max_vcpu,
                "value": limits.max_vcpu,
            }),
        );
    }
    if previous.max_memory_gib != limits.max_memory_gib {
        changed.insert(
            "max_memory_gib".to_owned(),
            serde_json::json!({
                "previous_value": previous.max_memory_gib,
                "value": limits.max_memory_gib,
            }),
        );
    }
    if previous.max_disk_gib != limits.max_disk_gib {
        changed.insert(
            "max_disk_gib".to_owned(),
            serde_json::json!({
                "previous_value": previous.max_disk_gib,
                "value": limits.max_disk_gib,
            }),
        );
    }
    if previous.max_team_members != limits.max_team_members {
        changed.insert(
            "max_team_members".to_owned(),
            serde_json::json!({
                "previous_value": previous.max_team_members,
                "value": limits.max_team_members,
            }),
        );
    }
    let max_creates_per_minute = limits
        .max_creates_per_minute
        .unwrap_or(previous.max_creates_per_minute);
    let max_creates_per_hour = limits
        .max_creates_per_hour
        .unwrap_or(previous.max_creates_per_hour);
    let max_starts_per_minute = limits
        .max_starts_per_minute
        .unwrap_or(previous.max_starts_per_minute);
    let included_cache_storage_gib = limits
        .included_cache_storage_gib
        .unwrap_or(previous.included_cache_storage_gib);
    if previous.max_creates_per_minute != max_creates_per_minute {
        changed.insert(
            "max_creates_per_minute".to_owned(),
            serde_json::json!({
                "previous_value": previous.max_creates_per_minute,
                "value": max_creates_per_minute,
            }),
        );
    }
    if previous.max_creates_per_hour != max_creates_per_hour {
        changed.insert(
            "max_creates_per_hour".to_owned(),
            serde_json::json!({
                "previous_value": previous.max_creates_per_hour,
                "value": max_creates_per_hour,
            }),
        );
    }
    if previous.max_starts_per_minute != max_starts_per_minute {
        changed.insert(
            "max_starts_per_minute".to_owned(),
            serde_json::json!({
                "previous_value": previous.max_starts_per_minute,
                "value": max_starts_per_minute,
            }),
        );
    }
    if previous.included_cache_storage_gib != included_cache_storage_gib {
        changed.insert(
            "included_cache_storage_gib".to_owned(),
            serde_json::json!({
                "previous_value": previous.included_cache_storage_gib,
                "value": included_cache_storage_gib,
            }),
        );
    }
    if changed.is_empty() {
        return Ok(previous);
    }

    let updated: AdminPlanDefinition = sqlx::query_as(
        r#"UPDATE billing_plan_definitions
              SET max_concurrent_sandboxes = $2,
                  max_vcpu = $3,
                  max_memory_gib = $4,
                  max_disk_gib = $5,
                  max_team_members = $6,
                  max_creates_per_minute = $7,
                  max_creates_per_hour = $8,
                  max_starts_per_minute = $9,
                  included_cache_storage_gib = $10,
                  updated_at = NOW()
            WHERE plan_key = $1
        RETURNING plan_key, display_name, monthly_price_cents,
                  included_compute_nano_usd, max_concurrent_sandboxes,
                  max_vcpu, max_memory_gib, max_disk_gib, max_team_members,
                  max_creates_per_minute, max_creates_per_hour, max_starts_per_minute,
                  included_cache_storage_gib,
                  updated_at"#,
    )
    .bind(plan_key)
    .bind(limits.max_concurrent_sandboxes)
    .bind(limits.max_vcpu)
    .bind(limits.max_memory_gib)
    .bind(limits.max_disk_gib)
    .bind(limits.max_team_members)
    .bind(max_creates_per_minute)
    .bind(max_creates_per_hour)
    .bind(max_starts_per_minute)
    .bind(included_cache_storage_gib)
    .fetch_one(&mut *transaction)
    .await
    .map_err(failed)?;
    sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
           VALUES (gen_random_uuid()::text, NOW(), 'admin.billing.plan_definition_updated', $1, $2,
                   'warn')"#,
    )
    .bind(actor_user_id)
    .bind(serde_json::json!({ "plan_key": plan_key, "limits": changed }))
    .execute(&mut *transaction)
    .await
    .map_err(failed)?;
    transaction.commit().await.map_err(failed)?;
    Ok(updated)
}

// ── Subscription migrations ─────────────────────────────────────────

/// Migration sample mapped into the Connect response.
#[derive(Debug)]
pub struct MigrationSample {
    pub scope: String,
    pub org_id: String,
    pub org_slug: String,
    pub stripe_subscription_id: String,
    pub status: String,
    pub current_plan_key: String,
    pub current_stripe_price_id: String,
}

impl From<MigrationCandidate> for MigrationSample {
    fn from(c: MigrationCandidate) -> Self {
        MigrationSample {
            scope: c.scope,
            org_id: c.org_id,
            org_slug: c.org_slug,
            stripe_subscription_id: c.stripe_subscription_id,
            status: c.status,
            current_plan_key: c.current_plan_key,
            current_stripe_price_id: c.current_stripe_price_id,
        }
    }
}

/// Migration preview mapped into the Connect response.
#[derive(Debug)]
pub struct MigrationPreviewResponse {
    pub resource_type: String,
    pub source_plan_key: String,
    pub target_plan_key: String,
    pub target_stripe_price_id: String,
    pub matching_count: i32,
    pub candidate_count: i32,
    pub already_on_target: i32,
    pub samples: Vec<MigrationSample>,
}

/// Migration run mapped into the Connect response.
#[derive(Debug)]
pub struct MigrationRunResponse {
    pub id: String,
    pub resource_type: String,
    pub source_plan_key: String,
    pub target_plan_key: String,
    pub target_stripe_price_id: String,
    pub proration_behavior: String,
    pub migrated_count: i32,
    pub skipped_count: i32,
    pub failed_count: i32,
    pub created_by: String,
    pub created_at: String,
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug)]
pub struct PreviewMigrationBody {
    pub resource_type: String,
    pub source_plan_key: String,
    pub target_plan_key: String,
    pub sample_limit: i32,
}

#[derive(Debug)]
pub struct RunMigrationBody {
    pub resource_type: String,
    pub source_plan_key: String,
    pub target_plan_key: String,
    pub proration_behavior: String,
}

/// Validates the Connect field limit with a protobuf field path.
pub fn validate_connect_migration_limit(limit: i64) -> AppResult<i64> {
    validate_migration_limit_at(limit, "/limit")
}

fn validate_migration_limit_at(limit: i64, path: &'static str) -> AppResult<i64> {
    if limit > 100 {
        return Err(AppError::Validation {
            errors: vec![ValidationIssue {
                path: Cow::Borrowed(path),
                message: Cow::Borrowed("expected number <= 100"),
            }],
        });
    }
    Ok(limit)
}

/// Shared subscription-migration preview used by BillingCatalogService.
///
/// The caller supplies the required configured Stripe handle. No missing-Stripe
/// response is part of either product contract.
pub async fn preview_migration_core(
    state: &BillingState,
    body: &PreviewMigrationBody,
) -> AppResult<MigrationPreviewResponse> {
    let preview = subscription_migration::preview(
        &state.pool,
        &state.stripe,
        &body.resource_type,
        &body.source_plan_key,
        &body.target_plan_key,
        body.sample_limit,
    )
    .await?;

    Ok(MigrationPreviewResponse {
        resource_type: preview.resource_type,
        source_plan_key: preview.source_plan_key,
        target_plan_key: preview.target_plan_key,
        target_stripe_price_id: preview.target_stripe_price_id,
        matching_count: preview.matching_count,
        candidate_count: preview.candidate_count,
        already_on_target: preview.already_on_target,
        samples: preview
            .samples
            .into_iter()
            .map(MigrationSample::from)
            .collect(),
    })
}

/// Shared subscription-migration command used by BillingCatalogService.
pub async fn run_migration_core(
    state: &BillingState,
    body: &RunMigrationBody,
    user_id: &str,
) -> AppResult<MigrationRunResponse> {
    let proration_behavior = if body.proration_behavior.is_empty() {
        subscription_migration::PRORATION_NONE.to_string()
    } else {
        body.proration_behavior.clone()
    };

    let result = subscription_migration::run(
        &state.pool,
        &state.stripe,
        &body.resource_type,
        &body.source_plan_key,
        &body.target_plan_key,
        &proration_behavior,
        user_id,
    )
    .await?;

    // created_by on the response is the actor's email (Go uses
    // user.Email); audit log uses user.ID. Look the email up — empty if
    // the row is gone, matching the omitempty behavior.
    let email: String =
        sqlx::query_scalar(r#"SELECT COALESCE(email, '') FROM users WHERE id = $1"#)
            .bind(user_id)
            .fetch_optional(&state.pool)
            .await?
            .unwrap_or_default();

    let ip = String::new();
    let ua = String::new();
    log_audit_event(
        &state.pool,
        "admin.billing.catalog.subscription_migration",
        user_id,
        &ip,
        &ua,
        serde_json::json!({
            "resource_type": result.resource_type,
            "source_plan_key": result.source_plan_key,
            "target_plan_key": result.target_plan_key,
            "target_stripe_price_id": result.target_stripe_price_id,
            "proration_behavior": result.proration_behavior,
            "migrated_count": result.migrated_count,
            "skipped_count": result.skipped_count,
            "failed_count": result.failed_count,
            "migration_id": result.id,
            "failures": result.failures,
        }),
        "warn",
    )
    .await;

    Ok(MigrationRunResponse {
        id: result.id,
        resource_type: result.resource_type,
        source_plan_key: result.source_plan_key,
        target_plan_key: result.target_plan_key,
        target_stripe_price_id: result.target_stripe_price_id,
        proration_behavior: result.proration_behavior,
        migrated_count: result.migrated_count,
        skipped_count: result.skipped_count,
        failed_count: result.failed_count,
        created_by: email,
        created_at: crate::time_util::format_rfc3339_secs(time::OffsetDateTime::now_utc()),
        metadata: Some(serde_json::json!({ "failures": result.failures })),
    })
}

/// Shared subscription-migration listing used by BillingCatalogService.
pub async fn list_migrations_core(
    pool: &PgPool,
    limit: i64,
) -> AppResult<Vec<MigrationRunResponse>> {
    let rows: Vec<MigrationRunRow> = sqlx::query_as(
        r#"SELECT m.id, m.resource_type, m.source_plan_key, m.target_plan_key,
                  m.target_stripe_price_id, m.proration_behavior,
                  m.migrated_count, m.skipped_count, m.failed_count,
                  COALESCE(u.email, '') AS created_by,
                  COALESCE(m.metadata, '{}'::jsonb) AS metadata,
                  m.created_at
             FROM billing_catalog_subscription_migrations m
             LEFT JOIN users u ON u.id = m.created_by
            ORDER BY m.created_at DESC
            LIMIT $1"#,
    )
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(|_| AppError::InternalMsg("failed to query billing subscription migrations".into()))?;

    let runs: Vec<MigrationRunResponse> = rows
        .into_iter()
        .map(|r| MigrationRunResponse {
            id: r.id,
            resource_type: r.resource_type,
            source_plan_key: r.source_plan_key,
            target_plan_key: r.target_plan_key,
            target_stripe_price_id: r.target_stripe_price_id,
            proration_behavior: r.proration_behavior,
            migrated_count: r.migrated_count,
            skipped_count: r.skipped_count,
            failed_count: r.failed_count,
            created_by: r.created_by,
            created_at: crate::time_util::format_primitive_utc_rfc3339_secs(r.created_at),
            // Go: only set when the row's metadata is valid JSON; the
            // COALESCE guarantees a value, and '{}' parses fine, so this
            // is always Some — matching Go's `omitempty`-but-present
            // behavior for the persisted `{"failures": …}` blob.
            metadata: Some(r.metadata),
        })
        .collect();

    Ok(runs)
}

#[derive(Debug, sqlx::FromRow)]
struct MigrationRunRow {
    id: String,
    resource_type: String,
    source_plan_key: String,
    target_plan_key: String,
    target_stripe_price_id: String,
    proration_behavior: String,
    migrated_count: i32,
    skipped_count: i32,
    failed_count: i32,
    created_by: String,
    metadata: serde_json::Value,
    // `timestamp without time zone`, stored UTC; formatted with a literal
    // Z to match Go's `createdAt.UTC().Format(time.RFC3339)`.
    created_at: time::PrimitiveDateTime,
}

/// Mirrors `auth.LogAuditEvent`: best-effort insert, errors logged not
/// surfaced. Severity is written verbatim (the run handler passes
/// `"warn"`).
async fn log_audit_event(
    pool: &PgPool,
    action: &str,
    user_id: &str,
    ip_address: &str,
    user_agent: &str,
    metadata: serde_json::Value,
    severity: &str,
) {
    // ID generation mirrors the schema default (gen_random_uuid()::text)
    // — the billing crate keeps no uuid dependency, generating IDs in SQL
    // like the webhook handler does.
    if let Err(e) = sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, ip_address, user_agent, metadata, severity)
           VALUES (gen_random_uuid()::text, NOW(), $1, $2, $3, $4, $5, $6)"#,
    )
    .bind(action)
    .bind(user_id)
    .bind(ip_address)
    .bind(user_agent)
    .bind(&metadata)
    .bind(severity)
    .execute(pool)
    .await
    {
        tracing::error!(action, error = %e, "failed to log audit event");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_pool() -> Option<PgPool> {
        let url = match std::env::var("DATABASE_URL") {
            Ok(url) if !url.is_empty() => url,
            _ => {
                eprintln!("DATABASE_URL unset; skipping the billing settings database flow");
                return None;
            }
        };
        Some(
            sqlx::postgres::PgPoolOptions::new()
                .max_connections(2)
                .connect(&url)
                .await
                .expect("connect billing settings test database"),
        )
    }

    async fn signup_credit(pool: &PgPool) -> i32 {
        sqlx::query_scalar("SELECT int_value FROM billing_catalog_settings WHERE setting_key = $1")
            .bind(SIGNUP_CREDIT_SETTING)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn db_the_systemd_opt_in_is_audited_and_listed() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let suffix: String = sqlx::query_scalar("SELECT replace(gen_random_uuid()::text, '-', '')")
            .fetch_one(&pool)
            .await
            .unwrap();
        let actor = format!("u_systemd_{suffix}");
        let organization_id = format!("org_systemd_{suffix}");
        let slug = format!("systemd-{suffix}");
        sqlx::query("INSERT INTO users (id, email, name, is_admin) VALUES ($1, $1 || '@example.test', 'Admin', true)")
            .bind(&actor)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, 'Systemd', $2, $3)",
        )
        .bind(&organization_id)
        .bind(&slug)
        .bind(&actor)
        .execute(&pool)
        .await
        .unwrap();
        let listed = |pool: PgPool, organization_id: String| async move {
            list_systemd_organizations_core(&pool)
                .await
                .unwrap()
                .iter()
                .any(|organization| organization.organization_id == organization_id)
        };
        assert!(!listed(pool.clone(), organization_id.clone()).await);

        for enabled in [true, false] {
            let organization =
                set_organization_systemd_environments_core(&pool, &actor, &slug, enabled)
                    .await
                    .unwrap();
            assert_eq!(
                organization,
                OrganizationRef {
                    organization_id: organization_id.clone(),
                    slug: slug.clone(),
                    name: "Systemd".into(),
                }
            );
            assert_eq!(listed(pool.clone(), organization_id.clone()).await, enabled);
        }
        let audit: Vec<(String, serde_json::Value, String)> = sqlx::query_as(
            "SELECT action, metadata, severity FROM audit_logs WHERE user_id = $1 ORDER BY timestamp",
        )
        .bind(&actor)
        .fetch_all(&pool)
        .await
        .unwrap();
        let expected = |enabled: bool| {
            (
                "admin.organization.systemd_environments".to_string(),
                serde_json::json!({
                    "organization_id": organization_id,
                    "systemd_environments_enabled": enabled,
                }),
                "warn".to_string(),
            )
        };
        assert_eq!(audit, vec![expected(true), expected(false)]);

        // An unknown organization changes nothing and audits nothing.
        assert!(matches!(
            set_organization_systemd_environments_core(&pool, &actor, "no-such-organization", true)
                .await,
            Err(AppError::NotFound(_))
        ));
        let audited: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE user_id = $1")
            .bind(&actor)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(audited, 2);

        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DELETE FROM audit_logs WHERE user_id = '{actor}'; \
             DELETE FROM organizations WHERE id = '{organization_id}'; \
             DELETE FROM users WHERE id = '{actor}';"
        )))
        .execute(&pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn db_a_setting_change_is_audited_and_the_signup_credit_is_bounded() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let actor: String = sqlx::query_scalar("SELECT 'u_settings_' || gen_random_uuid()")
            .fetch_one(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO users (id, email, name, is_admin) VALUES ($1, $1 || '@example.test', 'Admin', true)")
            .bind(&actor)
            .execute(&pool)
            .await
            .unwrap();
        let before = signup_credit(&pool).await;

        update_setting_core(&pool, &actor, SIGNUP_CREDIT_SETTING, 1_000)
            .await
            .unwrap();
        assert_eq!(signup_credit(&pool).await, 1_000);
        let audit: (String, serde_json::Value) =
            sqlx::query_as("SELECT action, metadata FROM audit_logs WHERE user_id = $1")
                .bind(&actor)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(audit.0, "admin.billing.catalog.setting_updated");
        assert_eq!(
            audit.1,
            serde_json::json!({
                "setting_key": SIGNUP_CREDIT_SETTING,
                "previous_value": before,
                "value": 1_000,
            })
        );

        // Out of range or unknown: nothing changes and nothing is audited.
        for value in [-1, MAX_SIGNUP_CREDIT_CENTS + 1] {
            assert!(matches!(
                update_setting_core(&pool, &actor, SIGNUP_CREDIT_SETTING, value).await,
                Err(AppError::BadRequest(_))
            ));
        }
        assert!(matches!(
            update_setting_core(&pool, &actor, "no_such_setting", 1).await,
            Err(AppError::NotFound(_))
        ));
        assert_eq!(signup_credit(&pool).await, 1_000);
        let audited: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE user_id = $1")
            .bind(&actor)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(audited, 1);

        update_setting_core(&pool, &actor, SIGNUP_CREDIT_SETTING, before)
            .await
            .unwrap();
        sqlx::query("DELETE FROM audit_logs WHERE user_id = $1")
            .bind(&actor)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&actor)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[test]
    fn a_rate_card_refuses_negative_rates_and_any_charge_on_unlimited() {
        let rates = RateCardRates {
            cpu_nano_eur_per_vcpu_hour: 1,
            gvisor_cpu_nano_eur_per_vcpu_hour: 0,
            reserved_cpu_nano_eur_per_vcpu_hour: 0,
            confidential_cpu_nano_eur_per_vcpu_hour: 0,
            memory_nano_eur_per_gib_hour: 0,
            disk_nano_eur_per_gib_hour: -1,
            parked_storage_nano_eur_per_gib_hour: 0,
            cache_storage_nano_eur_per_gib_hour: 0,
            snapshot_storage_nano_eur_per_gib_hour: 0,
            gvisor_compute_multiplier_bps: crate::credit::GVISOR_COMPUTE_MULTIPLIER_BPS,
        };
        let issues = |rate_card| {
            rate_card_rate_issues(rate_card, rates)
                .into_iter()
                .map(|issue| (issue.path.into_owned(), issue.message.into_owned()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            issues("discounted"),
            [(
                "/disk_nano_eur_per_gib_hour".to_owned(),
                "must not be negative".to_owned()
            )]
        );
        assert_eq!(
            issues("unlimited"),
            [
                (
                    "/cpu_nano_eur_per_vcpu_hour".to_owned(),
                    "must be 0: unlimited charges nothing".to_owned()
                ),
                (
                    "/disk_nano_eur_per_gib_hour".to_owned(),
                    "must not be negative".to_owned()
                ),
            ]
        );
        let free = RateCardRates {
            cpu_nano_eur_per_vcpu_hour: 0,
            disk_nano_eur_per_gib_hour: 0,
            ..rates
        };
        assert!(rate_card_rate_issues("unlimited", free).is_empty());
    }

    async fn rate_card(pool: &PgPool, rate_card: &str) -> RateCard {
        list_rate_cards_core(pool)
            .await
            .unwrap()
            .into_iter()
            .find(|card| card.rate_card == rate_card)
            .unwrap()
    }

    #[tokio::test]
    async fn db_a_rate_card_change_is_audited_and_a_stale_or_invalid_one_writes_nothing() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let actor: String = sqlx::query_scalar("SELECT 'u_rate_cards_' || gen_random_uuid()")
            .fetch_one(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO users (id, email, name, is_admin) VALUES ($1, $1 || '@example.test', 'Admin', true)")
            .bind(&actor)
            .execute(&pool)
            .await
            .unwrap();
        let before = rate_card(&pool, "regular").await;
        let audit = |pool: PgPool, actor: String| async move {
            sqlx::query_as::<_, (String, serde_json::Value, String)>(
                "SELECT action, metadata, severity FROM audit_logs WHERE user_id = $1",
            )
            .bind(&actor)
            .fetch_all(&pool)
            .await
            .unwrap()
        };

        // A change writes all four rates and one audit entry naming each
        // changed rate's previous and new value.
        let rates = RateCardRates {
            cpu_nano_eur_per_vcpu_hour: before.rates.cpu_nano_eur_per_vcpu_hour + 1,
            parked_storage_nano_eur_per_gib_hour: before.rates.parked_storage_nano_eur_per_gib_hour
                + 5,
            snapshot_storage_nano_eur_per_gib_hour: before
                .rates
                .snapshot_storage_nano_eur_per_gib_hour
                + 11,
            ..before.rates
        };
        let updated = update_rate_card_core(&pool, &actor, "regular", rates, before.updated_at)
            .await
            .unwrap();
        assert_eq!(updated.rates, rates);
        assert!(updated.updated_at > before.updated_at);
        assert_eq!(rate_card(&pool, "regular").await, updated);
        let changed = vec![(
            "admin.billing.rate_card_updated".to_string(),
            serde_json::json!({
                "rate_card": "regular",
                "rates": {
                    "cpu_nano_eur_per_vcpu_hour": {
                        "previous_value": before.rates.cpu_nano_eur_per_vcpu_hour,
                        "value": rates.cpu_nano_eur_per_vcpu_hour,
                    },
                    "parked_storage_nano_eur_per_gib_hour": {
                        "previous_value": before.rates.parked_storage_nano_eur_per_gib_hour,
                        "value": rates.parked_storage_nano_eur_per_gib_hour,
                    },
                    "snapshot_storage_nano_eur_per_gib_hour": {
                        "previous_value": before.rates.snapshot_storage_nano_eur_per_gib_hour,
                        "value": rates.snapshot_storage_nano_eur_per_gib_hour,
                    },
                },
            }),
            "warn".to_string(),
        )];
        assert_eq!(audit(pool.clone(), actor.clone()).await, changed);

        // A stale read, a negative rate, a charging Unlimited and an unknown
        // card change nothing and audit nothing; nor do unchanged rates.
        let unlimited = rate_card(&pool, "unlimited").await;
        assert!(matches!(
            update_rate_card_core(&pool, &actor, "regular", before.rates, before.updated_at).await,
            Err(AppError::Precondition(_))
        ));
        let negative = RateCardRates {
            memory_nano_eur_per_gib_hour: -1,
            ..rates
        };
        assert!(matches!(
            update_rate_card_core(&pool, &actor, "regular", negative, updated.updated_at).await,
            Err(AppError::Validation { .. })
        ));
        // A rate past the bound, such as a price typed with extra zeros, is
        // refused here, and the database refuses it too.
        let excessive = RateCardRates {
            cpu_nano_eur_per_vcpu_hour: MAX_RATE_NANO_EUR_PER_UNIT_HOUR + 1,
            ..rates
        };
        assert!(matches!(
            update_rate_card_core(&pool, &actor, "regular", excessive, updated.updated_at).await,
            Err(AppError::Validation { .. })
        ));
        assert!(
            sqlx::query(
                "UPDATE billing_rate_cards SET cpu_nano_eur_per_vcpu_hour = $1 \
                  WHERE rate_card = 'regular'"
            )
            .bind(MAX_RATE_NANO_EUR_PER_UNIT_HOUR + 1)
            .execute(&pool)
            .await
            .is_err()
        );
        let charging = RateCardRates {
            parked_storage_nano_eur_per_gib_hour: 1,
            ..unlimited.rates
        };
        assert!(matches!(
            update_rate_card_core(&pool, &actor, "unlimited", charging, unlimited.updated_at).await,
            Err(AppError::Validation { .. })
        ));
        assert!(matches!(
            update_rate_card_core(&pool, &actor, "gold", rates, updated.updated_at).await,
            Err(AppError::NotFound(_))
        ));
        assert_eq!(
            update_rate_card_core(&pool, &actor, "regular", rates, updated.updated_at)
                .await
                .unwrap(),
            updated
        );
        assert_eq!(rate_card(&pool, "regular").await, updated);
        assert_eq!(rate_card(&pool, "unlimited").await, unlimited);
        assert_eq!(audit(pool.clone(), actor.clone()).await, changed);

        update_rate_card_core(&pool, &actor, "regular", before.rates, updated.updated_at)
            .await
            .unwrap();
        sqlx::query("DELETE FROM audit_logs WHERE user_id = $1")
            .bind(&actor)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&actor)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn db_the_public_rates_are_regulars_and_never_another_cards() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let cards = list_rate_cards_core(&pool).await.unwrap();
        let rates = |key: &str| {
            cards
                .iter()
                .find(|card| card.rate_card == key)
                .unwrap()
                .rates
        };
        assert_eq!(regular_rates_core(&pool).await.unwrap(), rates("regular"));
        assert_ne!(rates("regular"), rates("unlimited"));

        // Every change below is rolled back, so no other test sees it.
        let mut transaction = pool.begin().await.unwrap();
        let changed = RateCardRates {
            cpu_nano_eur_per_vcpu_hour: 1,
            gvisor_cpu_nano_eur_per_vcpu_hour: 5,
            reserved_cpu_nano_eur_per_vcpu_hour: 6,
            confidential_cpu_nano_eur_per_vcpu_hour: 7,
            memory_nano_eur_per_gib_hour: 2,
            disk_nano_eur_per_gib_hour: 3,
            parked_storage_nano_eur_per_gib_hour: 4,
            cache_storage_nano_eur_per_gib_hour: 8,
            snapshot_storage_nano_eur_per_gib_hour: 9,
            gvisor_compute_multiplier_bps: 7_500,
        };
        sqlx::query(
            "UPDATE billing_rate_cards SET cpu_nano_eur_per_vcpu_hour = $1, \
                    gvisor_cpu_nano_eur_per_vcpu_hour = $6, \
                    reserved_cpu_nano_eur_per_vcpu_hour = $7, \
                    confidential_cpu_nano_eur_per_vcpu_hour = $8, \
                    memory_nano_eur_per_gib_hour = $2, disk_nano_eur_per_gib_hour = $3, \
                    parked_storage_nano_eur_per_gib_hour = $4, \
                    cache_storage_nano_eur_per_gib_hour = $9, \
                    snapshot_storage_nano_eur_per_gib_hour = $10, \
                    gvisor_compute_multiplier_bps = $5 \
              WHERE rate_card = 'regular'",
        )
        .bind(changed.cpu_nano_eur_per_vcpu_hour)
        .bind(changed.memory_nano_eur_per_gib_hour)
        .bind(changed.disk_nano_eur_per_gib_hour)
        .bind(changed.parked_storage_nano_eur_per_gib_hour)
        .bind(changed.gvisor_compute_multiplier_bps)
        .bind(changed.gvisor_cpu_nano_eur_per_vcpu_hour)
        .bind(changed.reserved_cpu_nano_eur_per_vcpu_hour)
        .bind(changed.confidential_cpu_nano_eur_per_vcpu_hour)
        .bind(changed.cache_storage_nano_eur_per_gib_hour)
        .bind(changed.snapshot_storage_nano_eur_per_gib_hour)
        .execute(&mut *transaction)
        .await
        .unwrap();
        assert_eq!(
            regular_rates_core(&mut *transaction).await.unwrap(),
            changed
        );

        // Organizations and ledger rows may name Regular, so its row can't
        // always be deleted. A temporary copy of the cards without it
        // shadows the table for this transaction alone.
        sqlx::query(
            "CREATE TEMPORARY TABLE billing_rate_cards ON COMMIT DROP AS \
             SELECT * FROM public.billing_rate_cards WHERE rate_card <> 'regular'",
        )
        .execute(&mut *transaction)
        .await
        .unwrap();
        let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM billing_rate_cards")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
        assert_eq!(remaining, 1);
        assert!(matches!(
            regular_rates_core(&mut *transaction).await,
            Err(AppError::InternalMsg(_))
        ));
        transaction.rollback().await.unwrap();

        assert_eq!(regular_rates_core(&pool).await.unwrap(), rates("regular"));
    }

    #[test]
    fn plan_definition_limits_enforce_default_floor_and_hosted_ceiling() {
        let valid = PlanDefinitionLimits {
            max_concurrent_sandboxes: Some(10),
            max_vcpu: 8,
            max_memory_gib: 16,
            max_disk_gib: 120,
            max_team_members: Some(5),
            max_creates_per_minute: Some(120),
            max_creates_per_hour: Some(1200),
            max_starts_per_minute: Some(120),
            included_cache_storage_gib: Some(25),
        };
        assert!(plan_definition_limit_issues(valid).is_empty());

        let too_small = PlanDefinitionLimits {
            max_concurrent_sandboxes: Some(0),
            max_vcpu: 1,
            max_memory_gib: 4,
            max_disk_gib: 100,
            max_team_members: Some(0),
            max_creates_per_minute: Some(0),
            max_creates_per_hour: Some(-1),
            max_starts_per_minute: Some(0),
            included_cache_storage_gib: Some(-1),
        };
        let small_paths: Vec<_> = plan_definition_limit_issues(too_small)
            .into_iter()
            .map(|issue| issue.path.into_owned())
            .collect();
        assert_eq!(
            small_paths,
            vec![
                "/max_vcpu",
                "/max_memory_gib",
                "/max_disk_gib",
                "/max_concurrent_sandboxes",
                "/max_team_members",
                "/max_creates_per_minute",
                "/max_creates_per_hour",
                "/max_starts_per_minute",
                "/included_cache_storage_gib",
            ]
        );

        let too_large = PlanDefinitionLimits {
            max_concurrent_sandboxes: None,
            max_vcpu: 32,
            max_memory_gib: 64,
            max_disk_gib: 250,
            max_team_members: None,
            max_creates_per_minute: None,
            max_creates_per_hour: None,
            max_starts_per_minute: None,
            included_cache_storage_gib: None,
        };
        let large_paths: Vec<_> = plan_definition_limit_issues(too_large)
            .into_iter()
            .map(|issue| issue.path.into_owned())
            .collect();
        assert_eq!(
            large_paths,
            vec!["/max_vcpu", "/max_memory_gib", "/max_disk_gib"]
        );
    }

    #[tokio::test]
    async fn db_plan_definition_update_enforces_guardrails_concurrency_and_auditing() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let actor: String = sqlx::query_scalar("SELECT 'u_plan_defs_' || gen_random_uuid()")
            .fetch_one(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO users (id, email, name, is_admin) VALUES ($1, $1 || '@example.test', 'Admin', true)")
            .bind(&actor)
            .execute(&pool)
            .await
            .unwrap();
        let before = list_plan_definitions_core(&pool)
            .await
            .unwrap()
            .into_iter()
            .find(|p| p.plan_key == "pro")
            .expect("pro plan seeded");
        let raised = PlanDefinitionLimits {
            max_concurrent_sandboxes: Some(60),
            max_vcpu: before.max_vcpu,
            max_memory_gib: before.max_memory_gib,
            max_disk_gib: 160,
            max_team_members: before.max_team_members,
            max_creates_per_minute: None,
            max_creates_per_hour: None,
            max_starts_per_minute: None,
            included_cache_storage_gib: None,
        };
        let updated = update_plan_definition_core(&pool, &actor, "pro", raised, before.updated_at)
            .await
            .unwrap();
        assert_eq!(updated.max_disk_gib, 160);
        assert_eq!(updated.max_concurrent_sandboxes, Some(60));
        assert!(updated.updated_at > before.updated_at);

        // Stale read and out-of-bounds limits are refused.
        assert!(matches!(
            update_plan_definition_core(&pool, &actor, "pro", raised, before.updated_at).await,
            Err(AppError::Precondition(_))
        ));
        assert!(matches!(
            update_plan_definition_core(
                &pool,
                &actor,
                "pro",
                PlanDefinitionLimits {
                    max_disk_gib: 100,
                    ..raised
                },
                updated.updated_at,
            )
            .await,
            Err(AppError::Validation { .. })
        ));
        assert!(matches!(
            update_plan_definition_core(
                &pool,
                &actor,
                "pro",
                PlanDefinitionLimits {
                    max_disk_gib: 250,
                    ..raised
                },
                updated.updated_at,
            )
            .await,
            Err(AppError::Validation { .. })
        ));
        assert!(matches!(
            update_plan_definition_core(&pool, &actor, "enterprise", raised, updated.updated_at)
                .await,
            Err(AppError::NotFound(_))
        ));

        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_logs \
              WHERE user_id = $1 AND action = 'admin.billing.plan_definition_updated'",
        )
        .bind(&actor)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audit_count, 1);

        // Restore pro plan limits cleanly.
        update_plan_definition_core(
            &pool,
            &actor,
            "pro",
            PlanDefinitionLimits {
                max_concurrent_sandboxes: before.max_concurrent_sandboxes,
                max_vcpu: before.max_vcpu,
                max_memory_gib: before.max_memory_gib,
                max_disk_gib: before.max_disk_gib,
                max_team_members: before.max_team_members,
                max_creates_per_minute: Some(before.max_creates_per_minute),
                max_creates_per_hour: Some(before.max_creates_per_hour),
                max_starts_per_minute: Some(before.max_starts_per_minute),
                included_cache_storage_gib: Some(before.included_cache_storage_gib),
            },
            updated.updated_at,
        )
        .await
        .unwrap();
        sqlx::query("DELETE FROM audit_logs WHERE user_id = $1")
            .bind(&actor)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&actor)
            .execute(&pool)
            .await
            .unwrap();
    }
}
