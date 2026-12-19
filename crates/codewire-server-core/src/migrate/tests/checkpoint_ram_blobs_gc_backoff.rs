//! `checkpoint_ram_blobs` GC backoff columns (0147, #7979):
//! upgrading from 0146 adds `gc_attempts` (default `0`, non-negative CHECK)
//! and `gc_next_attempt_at` (nullable `timestamptz`) and rolls back cleanly
//! to the exact 0146 schema fingerprint.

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
async fn checkpoint_ram_blobs_gc_backoff_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(146).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        // Insert a pre-existing checkpoint_ram_blobs row before 0147.
        sqlx::query(
            "INSERT INTO checkpoint_ram_blobs \
             (org_id, environment_id, checkpoint_id, operation_generation, \
              object_key, wrapped_dek, state, expires_at) \
             VALUES ('org-1', 'env-1', '20000000-0000-4000-8000-000000000001', 1, \
                     'ram-blobs/orgs/org-1/envs/env-1/checkpoints/20000000-0000-4000-8000-000000000001/gen-1.cwram', \
                     'vault:v1:pre', 'deleting', now() + interval '10 minutes')",
        )
        .execute(&pool)
        .await?;

        through(147).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let (attempts, next_attempt): (i32, Option<chrono::DateTime<chrono::Utc>>) =
            sqlx::query_as(
                "SELECT gc_attempts, gc_next_attempt_at FROM checkpoint_ram_blobs \
                 WHERE checkpoint_id = '20000000-0000-4000-8000-000000000001'",
            )
            .fetch_one(&pool)
            .await?;
        anyhow::ensure!(attempts == 0 && next_attempt.is_none());

        sqlx::query(
            "UPDATE checkpoint_ram_blobs \
             SET gc_attempts = 2, gc_next_attempt_at = now() + interval '60 seconds' \
             WHERE checkpoint_id = '20000000-0000-4000-8000-000000000001'",
        )
        .execute(&pool)
        .await?;

        let bad_attempts = sqlx::query(
            "UPDATE checkpoint_ram_blobs \
             SET gc_attempts = -1 \
             WHERE checkpoint_id = '20000000-0000-4000-8000-000000000001'",
        )
        .execute(&pool)
        .await
        .expect_err("negative gc_attempts must be rejected");
        anyhow::ensure!(
            bad_attempts
                .to_string()
                .contains("checkpoint_ram_blobs_gc_attempts_check"),
            "unexpected error: {bad_attempts}"
        );

        // Rollback restores the exact 0146 schema fingerprint.
        sqlx::query(
            "ALTER TABLE ONLY public.checkpoint_ram_blobs \
             DROP COLUMN gc_next_attempt_at, \
             DROP COLUMN gc_attempts",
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
