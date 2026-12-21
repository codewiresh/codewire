//! Lower default sign-up credit to $3, add $20 card-added bonus credit setting,
//! per-user `users.card_credit_granted_at`, and `billing_card_credit_fingerprints`
//! dedupe table (0156, #8386): upgrading from 0155 updates only an uncustomized
//! `2000` `signup_credit_cents` to `300`, preserves customized admin overrides,
//! adds `card_added_credit_cents = 2000`, enforces the fingerprint SHA-256 unique
//! key and format check, and rolls back cleanly to the 0155 schema fingerprint.

use super::*;

async fn fingerprint(pool: &PgPool) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(include_str!(
        "../../../tests/data/application_schema_fingerprint.sql"
    ))
    .fetch_one(pool)
    .await?)
}

async fn setting_value(pool: &PgPool, key: &str) -> anyhow::Result<Option<i32>> {
    Ok(
        sqlx::query_scalar("SELECT int_value FROM billing_catalog_settings WHERE setting_key = $1")
            .bind(key)
            .fetch_optional(pool)
            .await?,
    )
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn signup_credit_3_usd_and_card_bonus_upgrade_preserves_override_and_rolls_back()
-> anyhow::Result<()> {
    let admin_url = std::env::var("TEST_DATABASE_URL")?;
    let db = TestDatabase::create(&admin_url).await?;
    let override_db = TestDatabase::create(&admin_url).await?;
    let result = async {
        let before = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(MIGRATOR.iter().take(155).cloned().collect()),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        let through_0156 = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(MIGRATOR.iter().take(156).cloned().collect()),
            ..sqlx::migrate::Migrator::DEFAULT
        };

        // 1. Default 2000 upgrades to 300 ($3), seeds card_added_credit_cents = 2000 ($20),
        //    adds users.card_credit_granted_at and billing_card_credit_fingerprints, and rolls back cleanly.
        let mut connection = PgConnection::connect(&db.url).await?;
        before.run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        anyhow::ensure!(setting_value(&pool, "signup_credit_cents").await? == Some(2_000));
        anyhow::ensure!(setting_value(&pool, "card_added_credit_cents").await?.is_none());
        let previous = fingerprint(&pool).await?;

        through_0156.run(&pool).await?;
        anyhow::ensure!(setting_value(&pool, "signup_credit_cents").await? == Some(300));
        anyhow::ensure!(setting_value(&pool, "card_added_credit_cents").await? == Some(2_000));
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Enforce SHA-256 hex format and uniqueness on billing_card_credit_fingerprints.
        let bad_insert = sqlx::query(
            "INSERT INTO public.billing_card_credit_fingerprints (fingerprint_sha256, user_id) \
             VALUES ('not-a-sha256', 'u-1')",
        )
        .execute(&pool)
        .await;
        anyhow::ensure!(bad_insert.is_err(), "non-hex fingerprint hash must be rejected");

        let valid_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        sqlx::query(
            "INSERT INTO public.billing_card_credit_fingerprints (fingerprint_sha256, user_id, organization_id) \
             VALUES ($1, 'u-1', 'org-1')",
        )
        .bind(valid_hash)
        .execute(&pool)
        .await?;
        let dup_insert = sqlx::query(
            "INSERT INTO public.billing_card_credit_fingerprints (fingerprint_sha256, user_id, organization_id) \
             VALUES ($1, 'u-2', 'org-2')",
        )
        .bind(valid_hash)
        .execute(&pool)
        .await;
        anyhow::ensure!(dup_insert.is_err(), "duplicate fingerprint hash must be rejected");

        // Rollback restores the 0155 schema fingerprint and setting values.
        sqlx::query("DROP TABLE public.billing_card_credit_fingerprints")
            .execute(&pool)
            .await?;
        sqlx::query("ALTER TABLE public.users DROP COLUMN card_credit_granted_at")
            .execute(&pool)
            .await?;
        sqlx::query("DELETE FROM public.billing_catalog_settings WHERE setting_key = 'card_added_credit_cents'")
            .execute(&pool)
            .await?;
        sqlx::query(
            "UPDATE public.billing_catalog_settings SET int_value = 2000 \
             WHERE setting_key = 'signup_credit_cents' AND int_value = 300",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(setting_value(&pool, "signup_credit_cents").await? == Some(2_000));
        anyhow::ensure!(setting_value(&pool, "card_added_credit_cents").await?.is_none());
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        pool.close().await;

        // 2. A customized admin signup_credit_cents value is preserved across the upgrade.
        let mut connection = PgConnection::connect(&override_db.url).await?;
        before.run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&override_db.url)
            .await?;
        sqlx::query(
            "UPDATE public.billing_catalog_settings SET int_value = 1500 \
             WHERE setting_key = 'signup_credit_cents'",
        )
        .execute(&pool)
        .await?;
        through_0156.run(&pool).await?;
        anyhow::ensure!(setting_value(&pool, "signup_credit_cents").await? == Some(1_500));
        anyhow::ensure!(setting_value(&pool, "card_added_credit_cents").await? == Some(2_000));
        pool.close().await;
        Ok(())
    }
    .await;
    let cleanup_main = db.drop().await;
    let cleanup_override = override_db.drop().await;
    result.and(cleanup_main).and(cleanup_override)
}
