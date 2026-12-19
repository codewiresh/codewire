//! `billing_top_ups` claim lease tracking (0142, #7979):
//! upgrading from 0141 adds nullable `claim_token` and `claim_expires_at`
//! columns with a pair CHECK constraint and rolls back cleanly to the exact
//! 0141 schema fingerprint.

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
async fn billing_top_up_claim_lease_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(141).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        sqlx::query("INSERT INTO users (id, email) VALUES ('user-claim', 'claim@example.test')")
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) \
             VALUES ('org-claim', 'Claim', 'org-claim', 'user-claim')",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO billing_top_ups (id, organization_id, amount_cents) \
             VALUES ('top-up-pre-0142', 'org-claim', 2000)",
        )
        .execute(&pool)
        .await?;

        through(142).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let existing: (Option<String>, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
            "SELECT claim_token, claim_expires_at FROM billing_top_ups WHERE id = 'top-up-pre-0142'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(existing == (None, None));

        sqlx::query(
            "UPDATE billing_top_ups \
             SET claim_token = 'lease-1', claim_expires_at = now() + interval '90 seconds' \
             WHERE id = 'top-up-pre-0142'",
        )
        .execute(&pool)
        .await?;

        let token_without_expiry = sqlx::query(
            "UPDATE billing_top_ups \
             SET claim_token = 'lease-2', claim_expires_at = NULL \
             WHERE id = 'top-up-pre-0142'",
        )
        .execute(&pool)
        .await
        .expect_err("claim_token without claim_expires_at must be rejected");
        anyhow::ensure!(
            token_without_expiry
                .to_string()
                .contains("billing_top_ups_claim_pair_check"),
            "unexpected error: {token_without_expiry}"
        );

        let empty_token = sqlx::query(
            "UPDATE billing_top_ups \
             SET claim_token = '', claim_expires_at = now() + interval '90 seconds' \
             WHERE id = 'top-up-pre-0142'",
        )
        .execute(&pool)
        .await
        .expect_err("empty claim_token must be rejected");
        anyhow::ensure!(
            empty_token
                .to_string()
                .contains("billing_top_ups_claim_pair_check"),
            "unexpected error: {empty_token}"
        );

        // Rollback restores the exact 0141 schema fingerprint.
        sqlx::query(
            "ALTER TABLE ONLY public.billing_top_ups \
             DROP CONSTRAINT billing_top_ups_claim_pair_check, \
             DROP COLUMN claim_expires_at, \
             DROP COLUMN claim_token",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);

        pool.close().await;
        anyhow::Ok(())
    }
    .await;
    let cleanup = db.drop().await;
    result.and(cleanup)
}
