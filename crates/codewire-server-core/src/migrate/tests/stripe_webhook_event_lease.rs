//! `stripe_webhook_events` processing/completed lease tracking (0144, #7979):
//! upgrading from 0143 adds `status` (defaulting existing rows to `'completed'`),
//! nullable `claim_token` and `claim_expires_at` with a CHECK constraint, and
//! rolls back cleanly to the exact 0143 schema fingerprint.

use super::*;

#[derive(sqlx::FromRow, PartialEq, Eq, Debug)]
struct WebhookLeaseRow {
    status: String,
    claim_token: Option<String>,
    claim_expires_at: Option<chrono::DateTime<chrono::Utc>>,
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
async fn stripe_webhook_event_lease_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(143).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        sqlx::query(
            "INSERT INTO stripe_webhook_events (id, event_type) \
             VALUES ('evt_pre_0144', 'invoice.paid')",
        )
        .execute(&pool)
        .await?;

        through(144).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let existing: WebhookLeaseRow = sqlx::query_as(
            "SELECT status, claim_token, claim_expires_at \
             FROM stripe_webhook_events WHERE id = 'evt_pre_0144'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            existing
                == WebhookLeaseRow {
                    status: "completed".to_owned(),
                    claim_token: None,
                    claim_expires_at: None,
                }
        );

        sqlx::query(
            "INSERT INTO stripe_webhook_events \
                (id, event_type, status, claim_token, claim_expires_at) \
             VALUES ('evt_processing', 'invoice.paid', 'processing', 'lease-1', now() + interval '60 seconds')",
        )
        .execute(&pool)
        .await?;

        let processing_without_lease = sqlx::query(
            "INSERT INTO stripe_webhook_events (id, event_type, status) \
             VALUES ('evt_bad_1', 'invoice.paid', 'processing')",
        )
        .execute(&pool)
        .await
        .expect_err("processing without claim_token/claim_expires_at must be rejected");
        anyhow::ensure!(
            processing_without_lease
                .to_string()
                .contains("stripe_webhook_events_lease_check"),
            "unexpected error: {processing_without_lease}"
        );

        let completed_with_token = sqlx::query(
            "INSERT INTO stripe_webhook_events \
                (id, event_type, status, claim_token, claim_expires_at) \
             VALUES ('evt_bad_2', 'invoice.paid', 'completed', 'lease-2', now() + interval '60 seconds')",
        )
        .execute(&pool)
        .await
        .expect_err("completed with lease fields must be rejected");
        anyhow::ensure!(
            completed_with_token
                .to_string()
                .contains("stripe_webhook_events_lease_check"),
            "unexpected error: {completed_with_token}"
        );

        let invalid_status = sqlx::query(
            "INSERT INTO stripe_webhook_events (id, event_type, status) \
             VALUES ('evt_bad_3', 'invoice.paid', 'pending')",
        )
        .execute(&pool)
        .await
        .expect_err("unknown status must be rejected");
        anyhow::ensure!(
            invalid_status
                .to_string()
                .contains("stripe_webhook_events_lease_check"),
            "unexpected error: {invalid_status}"
        );

        // Rollback restores the exact 0143 schema fingerprint.
        sqlx::query(
            "ALTER TABLE ONLY public.stripe_webhook_events \
             DROP CONSTRAINT stripe_webhook_events_lease_check, \
             DROP COLUMN claim_expires_at, \
             DROP COLUMN claim_token, \
             DROP COLUMN status",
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
