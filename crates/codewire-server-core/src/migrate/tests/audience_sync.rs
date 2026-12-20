//! Marketing opt-in columns and `audience_sync_outbox` / `audience_sync_state`
//! (0153): upgrading from 0152 adds `users.marketing_*` columns (defaulting
//! `marketing_opt_in = true` with consent version `'v1'`), creates the outbox
//! and watermark tables, installs `trg_users_audience_sync_outbox`, and rolls
//! back cleanly to the exact 0152 schema fingerprint.

use super::*;

#[derive(sqlx::FromRow, PartialEq, Eq, Debug)]
struct OutboxRow {
    user_id: String,
    email: String,
    action: String,
    consent_version: Option<String>,
    status: String,
}

#[derive(sqlx::FromRow, PartialEq, Eq, Debug)]
struct UserMarketingRow {
    marketing_opt_in: bool,
    marketing_consent_version: String,
    marketing_unsubscribed_at: Option<chrono::DateTime<chrono::Utc>>,
}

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
async fn marketing_opt_in_and_audience_sync_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(152).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        sqlx::query(
            "INSERT INTO users (id, email, email_verified, enabled) \
             VALUES ('u-pre-0153', 'pre@example.test', true, true)",
        )
        .execute(&pool)
        .await?;

        through(153).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let existing: UserMarketingRow = sqlx::query_as(
            "SELECT marketing_opt_in, marketing_consent_version, marketing_unsubscribed_at \
             FROM users WHERE id = 'u-pre-0153'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            existing
                == UserMarketingRow {
                    marketing_opt_in: true,
                    marketing_consent_version: "v1".to_owned(),
                    marketing_unsubscribed_at: None,
                }
        );

        // Unverified signup does not enqueue an upsert.
        sqlx::query(
            "INSERT INTO users (id, email, email_verified, enabled) \
             VALUES ('u-unverified', 'Unverified@Example.Test', false, true)",
        )
        .execute(&pool)
        .await?;

        // Verifying email enqueues an upsert with normalized lowercase email.
        sqlx::query("UPDATE users SET email_verified = true WHERE id = 'u-unverified'")
            .execute(&pool)
            .await?;

        // Changing email enqueues remove(old) + upsert(new).
        sqlx::query("UPDATE users SET email = 'renamed@example.test' WHERE id = 'u-unverified'")
            .execute(&pool)
            .await?;

        // Opting out enqueues remove.
        sqlx::query(
            "UPDATE users SET marketing_opt_in = false, marketing_unsubscribed_at = NOW() \
             WHERE id = 'u-unverified'",
        )
        .execute(&pool)
        .await?;

        // Re-enabling marketing opt-in enqueues upsert.
        sqlx::query("UPDATE users SET marketing_opt_in = true WHERE id = 'u-unverified'")
            .execute(&pool)
            .await?;

        // Disabling account enqueues remove.
        sqlx::query("UPDATE users SET enabled = false WHERE id = 'u-unverified'")
            .execute(&pool)
            .await?;

        // Reverse-sync suppression flag prevents redundant remove when Liminal reports opt-out.
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT set_config('codewire.skip_audience_sync_outbox', 'on', true)")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE users SET marketing_opt_in = false, marketing_unsubscribed_at = NOW() \
             WHERE id = 'u-pre-0153'",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        // Sentinel deleted-user is never enqueued.
        sqlx::query(
            "INSERT INTO users (id, email, email_verified, enabled) \
             VALUES ('deleted-user', 'deleted@example.test', true, true) \
             ON CONFLICT (id) DO NOTHING",
        )
        .execute(&pool)
        .await?;

        let rows: Vec<OutboxRow> = sqlx::query_as(
            "SELECT user_id, email, action, consent_version, status \
             FROM audience_sync_outbox \
             ORDER BY created_at ASC, action ASC",
        )
        .fetch_all(&pool)
        .await?;

        anyhow::ensure!(
            rows == vec![
                OutboxRow {
                    user_id: "u-unverified".to_owned(),
                    email: "unverified@example.test".to_owned(),
                    action: "upsert".to_owned(),
                    consent_version: Some("v1".to_owned()),
                    status: "pending".to_owned(),
                },
                OutboxRow {
                    user_id: "u-unverified".to_owned(),
                    email: "unverified@example.test".to_owned(),
                    action: "remove".to_owned(),
                    consent_version: None,
                    status: "pending".to_owned(),
                },
                OutboxRow {
                    user_id: "u-unverified".to_owned(),
                    email: "renamed@example.test".to_owned(),
                    action: "upsert".to_owned(),
                    consent_version: Some("v1".to_owned()),
                    status: "pending".to_owned(),
                },
                OutboxRow {
                    user_id: "u-unverified".to_owned(),
                    email: "renamed@example.test".to_owned(),
                    action: "remove".to_owned(),
                    consent_version: None,
                    status: "pending".to_owned(),
                },
                OutboxRow {
                    user_id: "u-unverified".to_owned(),
                    email: "renamed@example.test".to_owned(),
                    action: "upsert".to_owned(),
                    consent_version: Some("v1".to_owned()),
                    status: "pending".to_owned(),
                },
                OutboxRow {
                    user_id: "u-unverified".to_owned(),
                    email: "renamed@example.test".to_owned(),
                    action: "remove".to_owned(),
                    consent_version: None,
                    status: "pending".to_owned(),
                },
            ],
            "unexpected outbox rows: {rows:#?}"
        );

        // Rollback restores the exact 0152 schema fingerprint.
        sqlx::query("DROP TRIGGER trg_users_audience_sync_outbox ON public.users")
            .execute(&pool)
            .await?;
        sqlx::query("DROP FUNCTION public.codewire_enqueue_audience_sync()")
            .execute(&pool)
            .await?;
        sqlx::query("DROP TABLE public.audience_sync_state")
            .execute(&pool)
            .await?;
        sqlx::query("DROP TABLE public.audience_sync_outbox")
            .execute(&pool)
            .await?;
        sqlx::query(
            "ALTER TABLE ONLY public.users \
             DROP CONSTRAINT users_marketing_consent_version_check, \
             DROP COLUMN marketing_unsubscribed_at, \
             DROP COLUMN marketing_consent_version, \
             DROP COLUMN marketing_opt_in_at, \
             DROP COLUMN marketing_opt_in",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);

        pool.close().await;
        anyhow::Ok(())
    }
    .await;
    let _ = db.drop().await; // best-effort cleanup of throwaway database
    result
}
