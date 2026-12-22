use sqlx::postgres::PgPoolOptions;
use time::{Date, Duration, Month, OffsetDateTime, Time};

use super::*;

#[test]
fn included_cache_bytes_scales_gib_and_clamps_negative_to_zero() {
    assert_eq!(included_cache_bytes(-5), 0);
    assert_eq!(included_cache_bytes(0), 0);
    assert_eq!(included_cache_bytes(10), 10 * BYTES_PER_GIB);
    assert_eq!(included_cache_bytes(25), 25 * BYTES_PER_GIB);
    assert_eq!(included_cache_bytes(50), 50 * BYTES_PER_GIB);
    assert_eq!(included_cache_bytes(100), 100 * BYTES_PER_GIB);
}

#[test]
fn overage_bytes_charges_only_above_included_quota() {
    let included_10_gib = included_cache_bytes(10);
    assert_eq!(overage_bytes(0, included_10_gib), 0);
    assert_eq!(overage_bytes(5 * BYTES_PER_GIB, included_10_gib), 0);
    assert_eq!(overage_bytes(10 * BYTES_PER_GIB, included_10_gib), 0);
    assert_eq!(
        overage_bytes(15 * BYTES_PER_GIB, included_10_gib),
        5 * BYTES_PER_GIB
    );
    assert_eq!(overage_bytes(-100, included_10_gib), 0);
}

#[test]
fn cache_storage_overage_nano_eur_prices_exact_gib_hours_and_rounds_down() {
    let hour_us = 3_600_000_000_i64;
    let rate = 100_000_i64; // $0.0001 / GiB-hr

    // Zero inputs always cost 0.
    assert_eq!(cache_storage_overage_nano_eur(0, rate, hour_us), 0);
    assert_eq!(cache_storage_overage_nano_eur(BYTES_PER_GIB, 0, hour_us), 0);
    assert_eq!(cache_storage_overage_nano_eur(BYTES_PER_GIB, rate, 0), 0);
    assert_eq!(
        cache_storage_overage_nano_eur(-BYTES_PER_GIB, rate, hour_us),
        0
    );

    // 1 GiB for 1 hour = exact rate.
    assert_eq!(
        cache_storage_overage_nano_eur(BYTES_PER_GIB, rate, hour_us),
        rate
    );
    // 5 GiB for 1 hour = 5 * rate.
    assert_eq!(
        cache_storage_overage_nano_eur(5 * BYTES_PER_GIB, rate, hour_us),
        500_000
    );
    // 1 GiB for 5 minutes (1/12 hr) = 100_000 / 12 = 8_333 (rounded down).
    assert_eq!(
        cache_storage_overage_nano_eur(BYTES_PER_GIB, rate, 300_000_000),
        8_333
    );
    // Large multi-TiB storage for 24 hours does not overflow.
    let ten_tib = 10_240_i64 * BYTES_PER_GIB;
    assert_eq!(
        cache_storage_overage_nano_eur(ten_tib, rate, 24 * hour_us),
        10_240 * 24 * rate
    );
}

#[test]
fn cache_egress_is_always_zero() {
    assert_eq!(CACHE_EGRESS_NANO_EUR_PER_GIB, 0);
    assert_eq!(cache_egress_nano_eur(0), 0);
    assert_eq!(cache_egress_nano_eur(1_000 * BYTES_PER_GIB), 0);
}

#[test]
fn idempotency_key_is_distinct_from_sandbox_usage_prefix() {
    let start = OffsetDateTime::new_utc(
        Date::from_calendar_date(2026, Month::December, 21).unwrap(),
        Time::from_hms(10, 0, 0).unwrap(),
    );
    let end = OffsetDateTime::new_utc(
        Date::from_calendar_date(2026, Month::December, 21).unwrap(),
        Time::from_hms(10, 5, 0).unwrap(),
    );
    let key = cache_storage_usage_idempotency_key(start, end);
    assert!(key.starts_with("cache_storage_usage:"));
    assert!(!key.starts_with("usage:"));
    assert_eq!(key, cache_storage_usage_idempotency_key(start, end));
}

async fn test_pool() -> Option<PgPool> {
    let url = std::env::var("DATABASE_URL")
        .or_else(|_| std::env::var("TEST_DATABASE_URL"))
        .ok()?;
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .ok()?;
    codewire_server_core::migrate::ensure_schema(&url)
        .await
        .expect("apply migrations");
    Some(pool)
}

async fn create_cache_index_db() -> Option<(PgPool, String, String)> {
    let base_url = std::env::var("DATABASE_URL")
        .or_else(|_| std::env::var("TEST_DATABASE_URL"))
        .ok()?;
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&base_url)
        .await
        .ok()?;
    let db_name = format!("cw_cache_bill_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {db_name}")))
        .execute(&admin)
        .await
        .expect("create throwaway cache-index db");
    let mut parsed = url::Url::parse(&base_url).expect("parse database url");
    parsed.set_path(&format!("/{db_name}"));
    let cache_url = parsed.to_string();
    let cache_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&cache_url)
        .await
        .expect("connect throwaway cache-index db");
    sqlx::raw_sql(include_str!(
        "../../../codewire-cache/migrations/001_initial_cache_index.sql"
    ))
    .execute(&cache_pool)
    .await
    .expect("apply cache index schema");
    Some((cache_pool, base_url, db_name))
}

async fn drop_cache_index_db(cache_pool: PgPool, base_url: &str, db_name: &str) {
    cache_pool.close().await;
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(base_url)
        .await
        .expect("connect admin db");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {db_name} WITH (FORCE)"
    )))
    .execute(&admin)
    .await
    .expect("drop throwaway cache-index db");
    admin.close().await;
}

async fn seed_org(pool: &PgPool, rate_card: &str, plan: &str) -> (String, String) {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let user_id = format!("u_cache_bill_{suffix}");
    let org_id = format!("org-cache-bill-{suffix}");
    sqlx::query(
        "INSERT INTO users (id, email, name, is_admin) \
         VALUES ($1, $1 || '@example.test', 'Cache User', false)",
    )
    .bind(&user_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, created_by, rate_card, billing_plan, billing_status) \
         VALUES ($1, 'Cache Test Org', $1, $2, $3, $4, 'active')",
    )
    .bind(&org_id)
    .bind(&user_id)
    .bind(rate_card)
    .bind(plan)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO billing_credit_ledger (organization_id, entry_kind, amount_nano_eur, idempotency_key) \
         VALUES ($1, 'grant', 10000000000, $2)",
    )
    .bind(&org_id)
    .bind(format!("grant:{org_id}"))
    .execute(pool)
    .await
    .unwrap();
    (org_id, user_id)
}

async fn cleanup_org(pool: &PgPool, org_id: &str, user_id: &str) {
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn db_cache_storage_within_plan_quota_draws_nothing() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let (org_id, user_id) = seed_org(&pool, "regular", "pro").await; // 25 GiB included
    let t0 = OffsetDateTime::now_utc() - Duration::hours(1);
    let t1 = t0 + Duration::hours(1);

    let first = draw_organization_cache_storage(&pool, &org_id, 20 * BYTES_PER_GIB, t0)
        .await
        .unwrap();
    let second = draw_organization_cache_storage(&pool, &org_id, 25 * BYTES_PER_GIB, t1)
        .await
        .unwrap();
    assert_eq!(first, 0);
    assert_eq!(second, 0);

    let usage_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM billing_credit_ledger \
          WHERE organization_id = $1 AND entry_kind = 'usage'",
    )
    .bind(&org_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(usage_rows, 0);

    cleanup_org(&pool, &org_id, &user_id).await;
}

#[tokio::test]
async fn db_cache_storage_overage_draws_from_allowance_then_credit() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let (org_id, user_id) = seed_org(&pool, "regular", "payg").await; // 10 GiB included, 100_000/GiB-hr
    let t0 = OffsetDateTime::now_utc() - Duration::hours(1);
    let t1 = t0 + Duration::hours(1);

    // Grant a 200_000 nano-USD active plan allowance so 500_000 nano-EUR
    // overage (5 GiB * 1 hr * 100_000) draws 200_000 from allowance and
    // 300_000 from prepaid credit.
    sqlx::query(
        "INSERT INTO billing_plan_allowances \
         (organization_id, plan_key, period_start, period_end, granted_nano_usd, stripe_invoice_id) \
         VALUES ($1, 'payg', $2, $3, 200000, $4)",
    )
    .bind(&org_id)
    .bind(t0 - Duration::days(1))
    .bind(t1 + Duration::days(1))
    .bind(format!("in_cache_{org_id}"))
    .execute(&pool)
    .await
    .unwrap();

    let baseline = draw_organization_cache_storage(&pool, &org_id, 15 * BYTES_PER_GIB, t0)
        .await
        .unwrap();
    assert_eq!(baseline, 0);

    let drawn = draw_organization_cache_storage(&pool, &org_id, 15 * BYTES_PER_GIB, t1)
        .await
        .unwrap();
    assert_eq!(drawn, 500_000);

    // Duplicate sample at the same or earlier timestamp must be a no-op.
    let duplicate = draw_organization_cache_storage(&pool, &org_id, 15 * BYTES_PER_GIB, t1)
        .await
        .unwrap();
    assert_eq!(duplicate, 0);

    let allowance_drawn: i64 = sqlx::query_scalar(
        "SELECT drawn_nano_usd FROM billing_plan_allowances WHERE organization_id = $1",
    )
    .bind(&org_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(allowance_drawn, 200_000);

    let ledger_usage: i64 = sqlx::query_scalar(
        "SELECT COALESCE(-SUM(amount_nano_eur), 0)::bigint FROM billing_credit_ledger \
          WHERE organization_id = $1 AND entry_kind = 'usage'",
    )
    .bind(&org_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ledger_usage, 300_000);

    cleanup_org(&pool, &org_id, &user_id).await;
}

#[tokio::test]
async fn db_cache_storage_unlimited_card_draws_nothing_and_advances_watermark() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let (org_id, user_id) = seed_org(&pool, "unlimited", "payg").await;
    let t0 = OffsetDateTime::now_utc() - Duration::hours(2);
    let t1 = t0 + Duration::hours(1);
    let t2 = t1 + Duration::hours(1);

    assert_eq!(
        draw_organization_cache_storage(&pool, &org_id, 50 * BYTES_PER_GIB, t0)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        draw_organization_cache_storage(&pool, &org_id, 50 * BYTES_PER_GIB, t1)
            .await
            .unwrap(),
        0
    );

    // Switch to regular after t1; only [t1, t2] (1 hour of 40 GiB overage) is billed.
    sqlx::query("UPDATE organizations SET rate_card = 'regular' WHERE id = $1")
        .bind(&org_id)
        .execute(&pool)
        .await
        .unwrap();
    let drawn = draw_organization_cache_storage(&pool, &org_id, 50 * BYTES_PER_GIB, t2)
        .await
        .unwrap();
    assert_eq!(drawn, 40 * 100_000);

    cleanup_org(&pool, &org_id, &user_id).await;
}

#[tokio::test]
async fn db_sample_and_draw_from_cache_index_excludes_expired_and_resets_zero() {
    let Some(billing_pool) = test_pool().await else {
        return;
    };
    let Some((cache_pool, base_url, db_name)) = create_cache_index_db().await else {
        return;
    };
    let (org_id, user_id) = seed_org(&billing_pool, "regular", "payg").await; // 10 GiB included

    // Active 12 GiB + expired 50 GiB -> only 12 GiB counts (2 GiB overage).
    sqlx::query(
        "INSERT INTO cache_objects \
         (org_id, scope, protocol, cache_key, blob_key, size_bytes, expires_at) \
         VALUES \
         ($1, 'main', 'webdav', 'active-obj', 'blob-active', $2, now() + interval '1 day'), \
         ($1, 'main', 'webdav', 'expired-obj', 'blob-expired', $3, now() - interval '1 hour')",
    )
    .bind(&org_id)
    .bind(12 * BYTES_PER_GIB)
    .bind(50 * BYTES_PER_GIB)
    .execute(&cache_pool)
    .await
    .unwrap();

    // First pass establishes watermark at now().
    let s1 = sample_and_draw_cache_storage(&billing_pool, &cache_pool)
        .await
        .unwrap();
    assert_eq!(s1.failed, 0);
    assert_eq!(s1.drawn_nano_eur, 0);

    // Backdate watermark by 1 hour so the second pass bills 1 hour of 2 GiB overage.
    sqlx::query(
        "UPDATE cache_storage_billing_watermarks \
            SET last_sampled_at = last_sampled_at - interval '1 hour' \
          WHERE organization_id = $1",
    )
    .bind(&org_id)
    .execute(&billing_pool)
    .await
    .unwrap();

    let s2 = sample_and_draw_cache_storage(&billing_pool, &cache_pool)
        .await
        .unwrap();
    assert_eq!(s2.failed, 0);
    // 2 GiB * 100_000 nano-EUR/GiB-hr over ~1 hour (slightly >= 1 hr due to wall clock).
    assert!(
        s2.drawn_nano_eur >= 200_000 && s2.drawn_nano_eur <= 201_000,
        "expected ~200_000 nano-EUR for 2 GiB-hr overage, got {}",
        s2.drawn_nano_eur
    );

    // Delete all objects from cache_objects; next pass updates watermark to 0 and draws 0.
    sqlx::query("DELETE FROM cache_objects WHERE org_id = $1")
        .bind(&org_id)
        .execute(&cache_pool)
        .await
        .unwrap();
    let s3 = sample_and_draw_cache_storage(&billing_pool, &cache_pool)
        .await
        .unwrap();
    assert_eq!(s3.failed, 0);
    assert_eq!(s3.drawn_nano_eur, 0);

    let last_active: i64 = sqlx::query_scalar(
        "SELECT last_active_bytes FROM cache_storage_billing_watermarks \
          WHERE organization_id = $1",
    )
    .bind(&org_id)
    .fetch_one(&billing_pool)
    .await
    .unwrap();
    assert_eq!(last_active, 0);

    cleanup_org(&billing_pool, &org_id, &user_id).await;
    drop_cache_index_db(cache_pool, &base_url, &db_name).await;
}
