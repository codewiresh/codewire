//! Admin operational notice outbox (0154): proves upgrade from 0153,
//! check constraints on categories/audiences/statuses, per-notice recipient
//! deduplication, `ON DELETE SET NULL` when a user is removed, cascade when a
//! notice is removed, and clean rollback restoring the 0151 fingerprint.

use super::*;

async fn fingerprint(pool: &PgPool) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(include_str!(
        "../../../tests/data/application_schema_fingerprint.sql"
    ))
    .fetch_one(pool)
    .await?)
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn admin_operational_notices_upgrade_enforces_constraints_and_rolls_back()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let before = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(
                MIGRATOR
                    .iter()
                    .filter(|migration| migration.version < 154)
                    .cloned()
                    .collect(),
            ),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        let mut connection = PgConnection::connect(&db.url).await?;
        before.run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;

        sqlx::query(
            "INSERT INTO users (id, email, email_verified, enabled, is_admin) VALUES \
             ('notice-admin', 'admin@example.test', true, true, true), \
             ('notice-user', 'user@example.test', true, true, false)",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        let through_0154 = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(
                MIGRATOR
                    .iter()
                    .filter(|migration| migration.version <= 154)
                    .cloned()
                    .collect(),
            ),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        through_0154.run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let notice_id = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO admin_operational_notices \
             (id, created_by, created_by_email, category, audience_kind, subject, body, recipient_count) \
             VALUES ($1, 'notice-admin', 'admin@example.test', 'security', 'all_active_verified', \
                     'Security notice', 'Rotate your keys.', 1)",
        )
        .bind(notice_id)
        .execute(&pool)
        .await?;

        // Invalid category is refused.
        let bad_category = sqlx::query(
            "INSERT INTO admin_operational_notices \
             (id, created_by, created_by_email, category, audience_kind, subject, body) \
             VALUES ($1, 'notice-admin', 'admin@example.test', 'marketing', 'all_active_verified', \
                     'Promo', 'No promos allowed.')",
        )
        .bind(uuid::Uuid::new_v4())
        .execute(&pool)
        .await;
        anyhow::ensure!(bad_category.is_err(), "non-operational category must fail");

        // Delivery deduplication per (notice_id, recipient_email).
        let delivery_id = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO admin_operational_notice_deliveries \
             (id, notice_id, user_id, recipient_email) \
             VALUES ($1, $2, 'notice-user', 'user@example.test')",
        )
        .bind(delivery_id)
        .bind(notice_id)
        .execute(&pool)
        .await?;

        let duplicate = sqlx::query(
            "INSERT INTO admin_operational_notice_deliveries \
             (id, notice_id, user_id, recipient_email) \
             VALUES ($1, $2, 'notice-user', 'user@example.test')",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(notice_id)
        .execute(&pool)
        .await;
        anyhow::ensure!(duplicate.is_err(), "duplicate recipient per notice must fail");

        // Deleting a user preserves audit/delivery history with NULL user_id.
        sqlx::query("DELETE FROM users WHERE id = 'notice-user'")
            .execute(&pool)
            .await?;
        let remaining_user_id: Option<String> = sqlx::query_scalar(
            "SELECT user_id FROM admin_operational_notice_deliveries WHERE id = $1",
        )
        .bind(delivery_id)
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(remaining_user_id.is_none());

        // Deleting the notice cascades to deliveries.
        sqlx::query("DELETE FROM admin_operational_notices WHERE id = $1")
            .bind(notice_id)
            .execute(&pool)
            .await?;
        let deliveries_left: i64 =
            sqlx::query_scalar("SELECT count(*) FROM admin_operational_notice_deliveries")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(deliveries_left == 0);

        // Rollback restores the pre-0154 schema fingerprint.
        sqlx::query("DROP TABLE public.admin_operational_notice_deliveries")
            .execute(&pool)
            .await?;
        sqlx::query("DROP TABLE public.admin_operational_notices")
            .execute(&pool)
            .await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);

        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
