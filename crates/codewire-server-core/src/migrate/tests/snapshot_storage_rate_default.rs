//! Default snapshot storage rate ($0.08/GiB-month = 109,589 nano-USD/GiB-hr,
//! 0172): upgrading from 0171 sets `regular.snapshot_storage_nano_eur_per_gib_hour`
//! from 0 to 109,589 while preserving any explicit non-zero admin override,
//! keeps `unlimited` at 0, watermarks any unwatermarked ready snapshot so
//! historical storage is never retroactively billed, and keeps the schema
//! fingerprint unchanged.

use super::*;

async fn fingerprint(pool: &PgPool) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(include_str!(
        "../../../tests/data/application_schema_fingerprint.sql"
    ))
    .fetch_one(pool)
    .await?)
}

fn through(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .iter()
                .filter(|migration| migration.version <= version)
                .cloned()
                .collect(),
        ),
        ..sqlx::migrate::Migrator::DEFAULT
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn snapshot_storage_rate_default_upgrade_preserves_override_and_watermarks()
-> anyhow::Result<()> {
    let admin_url = std::env::var("TEST_DATABASE_URL")?;
    let db = TestDatabase::create(&admin_url).await?;
    let override_db = TestDatabase::create(&admin_url).await?;
    let result = async {
        // 1. Default 0 upgrades to 109,589 ($0.08/GiB-month), keeps unlimited at 0,
        //    and watermarks any ready snapshot with NULL credit_drawn_through.
        let mut connection = PgConnection::connect(&db.url).await?;
        through(171).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id, name, slug, created_by) \
             VALUES ('snap-rate-org', 'Snap Rate Org', 'snap-rate-org', 'credential-user-a'); \
             INSERT INTO hosted_snapshots \
                 (id, org_id, created_by, source_environment_id, name, state, size_bytes, credit_drawn_through) \
             VALUES \
                 ('snap-ready-null', 'snap-rate-org', 'credential-user-a', 'env-1', 'ready-null', 'ready', 21474836480, NULL);",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(172).run(&pool).await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "data-only migration 0172 must not alter schema fingerprint"
        );

        let regular_rate: i64 = sqlx::query_scalar(
            "SELECT snapshot_storage_nano_eur_per_gib_hour \
             FROM billing_rate_cards WHERE rate_card = 'regular'",
        )
        .fetch_one(&pool)
        .await?;
        let unlimited_rate: i64 = sqlx::query_scalar(
            "SELECT snapshot_storage_nano_eur_per_gib_hour \
             FROM billing_rate_cards WHERE rate_card = 'unlimited'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(regular_rate == 109_589, "unexpected regular rate: {regular_rate}");
        anyhow::ensure!(unlimited_rate == 0, "unlimited rate must remain 0");

        let watermarked: bool = sqlx::query_scalar(
            "SELECT credit_drawn_through IS NOT NULL FROM hosted_snapshots WHERE id = 'snap-ready-null'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            watermarked,
            "pre-existing ready snapshot without watermark must be watermarked"
        );
        pool.close().await;

        // 2. Explicit non-zero admin rate on regular is preserved.
        let mut connection = PgConnection::connect(&override_db.url).await?;
        through(171).run(&mut connection).await?;
        connection.close().await?;
        let override_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&override_db.url)
            .await?;
        sqlx::query(
            "UPDATE billing_rate_cards \
             SET snapshot_storage_nano_eur_per_gib_hour = 250000 \
             WHERE rate_card = 'regular'",
        )
        .execute(&override_pool)
        .await?;

        through(172).run(&override_pool).await?;
        let preserved_rate: i64 = sqlx::query_scalar(
            "SELECT snapshot_storage_nano_eur_per_gib_hour \
             FROM billing_rate_cards WHERE rate_card = 'regular'",
        )
        .fetch_one(&override_pool)
        .await?;
        anyhow::ensure!(
            preserved_rate == 250_000,
            "explicit admin override must be preserved, got {preserved_rate}"
        );
        override_pool.close().await;
        Ok(())
    }
    .await;
    let drop_a = db.drop().await;
    let drop_b = override_db.drop().await;
    result?;
    drop_a?;
    drop_b
}
