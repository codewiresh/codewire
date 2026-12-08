//! Default $20 sign-up credit setting and per-user eligibility column (0106, #7411):
//! an upgrade from 0105 adds `users.signup_credit_granted_at` (backfilling any user
//! whose organization already received a `signup_credit` grant), sets
//! `signup_credit_cents` from 0 to 2000 ($20) while preserving any explicit non-zero
//! admin value, and its rollback restores the 0105 shape.

use super::*;

async fn fingerprint(pool: &PgPool) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(include_str!(
        "../../../tests/data/application_schema_fingerprint.sql"
    ))
    .fetch_one(pool)
    .await?)
}

async fn signup_credit_cents(pool: &PgPool) -> anyhow::Result<i32> {
    Ok(sqlx::query_scalar(
        "SELECT int_value FROM billing_catalog_settings WHERE setting_key = 'signup_credit_cents'",
    )
    .fetch_one(pool)
    .await?)
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn signup_credit_default_20_usd_upgrade_preserves_override_and_rolls_back()
-> anyhow::Result<()> {
    let admin_url = std::env::var("TEST_DATABASE_URL")?;
    let db = TestDatabase::create(&admin_url).await?;
    let override_db = TestDatabase::create(&admin_url).await?;
    let result = async {
        let before = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(MIGRATOR.iter().take(105).cloned().collect()),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        let through_0106 = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(MIGRATOR.iter().take(106).cloned().collect()),
            ..sqlx::migrate::Migrator::DEFAULT
        };

        // 1. Default 0 upgrades to 2000 ($20), adds users.signup_credit_granted_at
        //    (backfilling users who already received a signup_credit grant), and rolls back cleanly.
        let mut connection = PgConnection::connect(&db.url).await?;
        before.run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        anyhow::ensure!(signup_credit_cents(&pool).await? == 0);
        let previous = fingerprint(&pool).await?;

        sqlx::query("INSERT INTO users (id, email) VALUES ('u-prior', 'prior@example.test'), ('u-fresh', 'fresh@example.test')")
            .execute(&pool)
            .await?;
        sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ('org-prior', 'Prior', 'org-prior', 'u-prior')")
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO billing_credit_ledger (organization_id, entry_kind, amount_nano_eur, idempotency_key, reason) \
             VALUES ('org-prior', 'grant', 10000000000, 'signup_credit', 'Sign-up credit')",
        )
        .execute(&pool)
        .await?;

        through_0106.run(&pool).await?;
        anyhow::ensure!(signup_credit_cents(&pool).await? == 2_000);
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let prior_granted: bool = sqlx::query_scalar(
            "SELECT signup_credit_granted_at IS NOT NULL FROM users WHERE id = 'u-prior'",
        )
        .fetch_one(&pool)
        .await?;
        let fresh_granted: bool = sqlx::query_scalar(
            "SELECT signup_credit_granted_at IS NOT NULL FROM users WHERE id = 'u-fresh'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            prior_granted,
            "existing signup_credit recipient must be backfilled"
        );
        anyhow::ensure!(
            !fresh_granted,
            "user without prior grant must stay eligible"
        );

        sqlx::query("DELETE FROM organizations WHERE id = 'org-prior'")
            .execute(&pool)
            .await?;
        sqlx::query("DELETE FROM users WHERE id IN ('u-prior', 'u-fresh')")
            .execute(&pool)
            .await?;
        sqlx::query("ALTER TABLE public.users DROP COLUMN signup_credit_granted_at")
            .execute(&pool)
            .await?;
        sqlx::query(
            "UPDATE billing_catalog_settings SET int_value = 0 \
             WHERE setting_key = 'signup_credit_cents' AND int_value = 2000",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(signup_credit_cents(&pool).await? == 0);
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        pool.close().await;

        // 2. An explicit non-zero admin setting is preserved across the upgrade.
        let mut connection = PgConnection::connect(&override_db.url).await?;
        before.run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&override_db.url)
            .await?;
        sqlx::query(
            "UPDATE billing_catalog_settings SET int_value = 1500 \
             WHERE setting_key = 'signup_credit_cents'",
        )
        .execute(&pool)
        .await?;
        through_0106.run(&pool).await?;
        anyhow::ensure!(signup_credit_cents(&pool).await? == 1_500);
        pool.close().await;
        Ok(())
    }
    .await;
    let cleanup_main = db.drop().await;
    let cleanup_override = override_db.drop().await;
    result.and(cleanup_main).and(cleanup_override)
}
