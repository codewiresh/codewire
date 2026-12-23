//! Codewire Cache Slice 3 GiB-hour overage billing (#7880).
//!
//! Each self-serve cloud plan includes a base cache storage quota
//! (`billing_plan_definitions.included_cache_storage_gib`) with $0 egress
//! (`CACHE_EGRESS_NANO_EUR_PER_GIB = 0`). Active stored bytes above the
//! organization's included quota are sampled periodically from
//! `codewire-cache-db` (`cache_objects`) and billed per GiB-hour at the
//! organization's rate card (`billing_rate_cards.cache_storage_nano_eur_per_gib_hour`).
//!
//! Each organization's sampling watermark lives in
//! `cache_storage_billing_watermarks` so restarts, concurrent ticks, and
//! leader failovers never double-charge an interval. Charges draw from the
//! organization's active monthly plan allowance first and then prepaid credit
//! via `billing_credit_ledger` (`entry_kind = 'usage'`), using a deterministic
//! idempotency key distinct from sandbox session draws.

use std::collections::BTreeMap;
use std::time::Duration;

use codewire_server_core::usage_discount::apply_usage_discount_bps;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::credit::UNLIMITED_RATE_CARD;

/// Bytes in one binary gibibyte (GiB).
pub const BYTES_PER_GIB: i64 = 1_073_741_824;

/// Cache egress is included at $0 across all plans (#7880).
pub const CACHE_EGRESS_NANO_EUR_PER_GIB: i64 = 0;

/// Fallback included cache storage quota (GiB) if no plan row is found.
pub const DEFAULT_INCLUDED_CACHE_STORAGE_GIB: i32 = 10;

/// How often the billing leader samples active cache bytes from
/// `codewire-cache-db`.
pub const CACHE_STORAGE_METERING_INTERVAL: Duration = Duration::from_secs(300);

/// Environment variable pointing to the dedicated `codewire-cache-db`
/// PostgreSQL database (same name as `codewire-cache`).
pub const CACHE_INDEX_DATABASE_URL_ENV: &str = "CACHE_INDEX_DATABASE_URL";

const HOUR_MICROSECONDS: i128 = 3_600_000_000;
const OVERAGE_DENOMINATOR: i128 = (BYTES_PER_GIB as i128) * HOUR_MICROSECONDS;

/// Convert a plan's included cache storage quota in GiB to bytes.
pub fn included_cache_bytes(included_gib: i32) -> i64 {
    i64::from(included_gib.max(0)).saturating_mul(BYTES_PER_GIB)
}

/// Active stored cache bytes above the organization's included quota.
pub fn overage_bytes(active_bytes: i64, included_bytes: i64) -> i64 {
    active_bytes
        .max(0)
        .saturating_sub(included_bytes.max(0))
        .max(0)
}

/// Cost in nano-euros (rounded down) for storing `overage_bytes` for
/// `elapsed_microseconds` at `rate_nano_eur_per_gib_hour`.
pub fn cache_storage_overage_nano_eur(
    overage_bytes: i64,
    rate_nano_eur_per_gib_hour: i64,
    elapsed_microseconds: i64,
) -> i64 {
    let bytes = i128::from(overage_bytes.max(0));
    let rate = i128::from(rate_nano_eur_per_gib_hour.max(0));
    let elapsed = i128::from(elapsed_microseconds.max(0));
    if bytes == 0 || rate == 0 || elapsed == 0 {
        return 0;
    }
    let numerator = bytes.saturating_mul(rate).saturating_mul(elapsed);
    i64::try_from(numerator / OVERAGE_DENOMINATOR).unwrap_or(i64::MAX)
}

/// Cache egress cost in nano-euros: always 0 ($0 egress across all plans).
pub fn cache_egress_nano_eur(_egress_bytes: i64) -> i64 {
    CACHE_EGRESS_NANO_EUR_PER_GIB
}

/// Deterministic ledger idempotency key for a cache storage overage interval.
pub fn cache_storage_usage_idempotency_key(
    started: OffsetDateTime,
    ended: OffsetDateTime,
) -> String {
    format!(
        "cache_storage_usage:{}:{}",
        crate::time_util::format_rfc3339_micros(started),
        crate::time_util::format_rfc3339_micros(ended),
    )
}

/// One organization's sampled active (non-expired) cache bytes from
/// `codewire-cache-db`.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OrgActiveCacheBytes {
    pub org_id: String,
    pub active_bytes: i64,
}

/// Summary of one cache storage metering pass across organizations.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CacheStorageMeteringSummary {
    pub organizations: usize,
    pub failed: usize,
    pub drawn_nano_eur: i64,
}

#[derive(Debug, sqlx::FromRow)]
struct OrgCacheBillingPolicy {
    rate_card: String,
    usage_discount_bps: i32,
    cache_storage_nano_eur_per_gib_hour: i64,
    included_cache_storage_gib: i32,
}

#[derive(Debug, sqlx::FromRow)]
struct CacheStorageWatermarkRow {
    last_sampled_at: OffsetDateTime,
}

/// Sample active (non-expired) stored cache bytes per organization from
/// `codewire-cache-db`.
pub async fn sample_active_cache_bytes(
    cache_pool: &PgPool,
    as_of: OffsetDateTime,
) -> anyhow::Result<Vec<OrgActiveCacheBytes>> {
    sqlx::query_as::<_, OrgActiveCacheBytes>(
        r#"SELECT org_id, COALESCE(SUM(size_bytes), 0)::bigint AS active_bytes
           FROM cache_objects
           WHERE expires_at IS NULL OR expires_at > $1
           GROUP BY org_id
           ORDER BY org_id"#,
    )
    .bind(as_of)
    .fetch_all(cache_pool)
    .await
    .map_err(|error| anyhow::anyhow!("sample active cache bytes: {error}"))
}

/// Record a sampled active cache byte count for one organization, advancing
/// its watermark and drawing any GiB-hour overage since the previous sample.
pub async fn draw_organization_cache_storage(
    pool: &PgPool,
    organization_id: &str,
    active_bytes: i64,
    sampled_at: OffsetDateTime,
) -> anyhow::Result<i64> {
    let mut transaction = pool.begin().await?;
    let policy: Option<OrgCacheBillingPolicy> = sqlx::query_as(
        r#"SELECT o.rate_card,
                  o.usage_discount_bps,
                  r.cache_storage_nano_eur_per_gib_hour,
                  COALESCE(
                      d.included_cache_storage_gib,
                      (SELECT included_cache_storage_gib
                         FROM billing_plan_definitions
                        WHERE plan_key = 'payg'),
                      $2
                  ) AS included_cache_storage_gib
           FROM organizations o
           JOIN billing_rate_cards r ON r.rate_card = o.rate_card
           LEFT JOIN org_subscriptions os ON os.org_id = o.id
           LEFT JOIN billing_plan_definitions d ON d.plan_key = CASE
               WHEN os.org_id IS NOT NULL THEN
                   CASE
                       WHEN os.status IN ('active', 'trialing', 'past_due') THEN os.plan
                       ELSE NULL
                   END
               WHEN o.billing_status IN ('active', 'trialing', 'past_due') THEN o.billing_plan
               ELSE NULL
           END
           WHERE o.id = $1"#,
    )
    .bind(organization_id)
    .bind(DEFAULT_INCLUDED_CACHE_STORAGE_GIB)
    .fetch_optional(&mut *transaction)
    .await?;

    let Some(policy) = policy else {
        // Organization was deleted; nothing to meter.
        return Ok(0);
    };

    let active = active_bytes.max(0);
    let included = included_cache_bytes(policy.included_cache_storage_gib);
    let overage = overage_bytes(active, included);

    let prior: Option<CacheStorageWatermarkRow> = sqlx::query_as(
        r#"SELECT last_sampled_at
           FROM cache_storage_billing_watermarks
           WHERE organization_id = $1
           FOR UPDATE"#,
    )
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;

    let Some(prior) = prior else {
        sqlx::query(
            r#"INSERT INTO cache_storage_billing_watermarks
                   (organization_id, last_sampled_at, last_active_bytes,
                    last_included_bytes, last_overage_bytes, updated_at)
               VALUES ($1, $2, $3, $4, $5, now())"#,
        )
        .bind(organization_id)
        .bind(sampled_at)
        .bind(active)
        .bind(included)
        .bind(overage)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        return Ok(0);
    };

    if sampled_at <= prior.last_sampled_at {
        transaction.commit().await?;
        return Ok(0);
    }

    let elapsed_micros = i64::try_from((sampled_at - prior.last_sampled_at).whole_microseconds())
        .unwrap_or(i64::MAX);
    let amount = if policy.rate_card == UNLIMITED_RATE_CARD {
        0
    } else {
        cache_storage_overage_nano_eur(
            overage,
            apply_usage_discount_bps(
                policy.cache_storage_nano_eur_per_gib_hour,
                policy.usage_discount_bps,
            ),
            elapsed_micros,
        )
    };

    if amount > 0 {
        let idempotency_key =
            cache_storage_usage_idempotency_key(prior.last_sampled_at, sampled_at);
        crate::credit::record_usage_draw(
            &mut transaction,
            organization_id,
            &policy.rate_card,
            sampled_at,
            (prior.last_sampled_at, sampled_at),
            amount,
            &idempotency_key,
        )
        .await?;
    }

    sqlx::query(
        r#"UPDATE cache_storage_billing_watermarks
           SET last_sampled_at = $2,
               last_active_bytes = $3,
               last_included_bytes = $4,
               last_overage_bytes = $5,
               updated_at = now()
           WHERE organization_id = $1"#,
    )
    .bind(organization_id)
    .bind(sampled_at)
    .bind(active)
    .bind(included)
    .bind(overage)
    .execute(&mut *transaction)
    .await?;

    transaction.commit().await?;
    Ok(amount)
}

/// Sample all organizations' active cache storage from `codewire-cache-db` and
/// meter GiB-hour overages into `codewire-db`.
pub async fn sample_and_draw_cache_storage(
    billing_pool: &PgPool,
    cache_pool: &PgPool,
) -> anyhow::Result<CacheStorageMeteringSummary> {
    let sampled_at: OffsetDateTime = sqlx::query_scalar("SELECT now()")
        .fetch_one(billing_pool)
        .await
        .map_err(|error| anyhow::anyhow!("read billing database clock: {error}"))?;

    let active_samples = sample_active_cache_bytes(cache_pool, sampled_at).await?;
    let tracked_orgs: Vec<String> = sqlx::query_scalar(
        "SELECT organization_id FROM cache_storage_billing_watermarks ORDER BY organization_id",
    )
    .fetch_all(billing_pool)
    .await
    .map_err(|error| anyhow::anyhow!("list watermarked cache billing organizations: {error}"))?;

    let mut samples_by_org: BTreeMap<String, i64> = tracked_orgs
        .into_iter()
        .map(|org_id| (org_id, 0_i64))
        .collect();
    for sample in active_samples {
        samples_by_org.insert(sample.org_id, sample.active_bytes.max(0));
    }

    let mut summary = CacheStorageMeteringSummary::default();
    for (organization_id, active_bytes) in samples_by_org {
        match draw_organization_cache_storage(
            billing_pool,
            &organization_id,
            active_bytes,
            sampled_at,
        )
        .await
        {
            Ok(drawn) => {
                summary.organizations += 1;
                summary.drawn_nano_eur = summary.drawn_nano_eur.saturating_add(drawn);
            }
            Err(error) => {
                summary.failed += 1;
                tracing::error!(
                    organization_id,
                    %error,
                    "cache storage metering: draw failed"
                );
            }
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests;
