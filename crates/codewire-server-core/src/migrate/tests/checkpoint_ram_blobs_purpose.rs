//! `checkpoint_ram_blobs.purpose` tracking (0141, #7979):
//! upgrading from 0140 adds `checkpoint_ram_blobs.purpose` defaulting to
//! `'hibernate'` with a `('hibernate', 'checkpoint', 'snapshot')` CHECK
//! constraint and rolls back cleanly to the exact 0140 schema fingerprint.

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
async fn checkpoint_ram_blobs_purpose_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(140).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        // Insert a pre-existing checkpoint_ram_blobs row before 0141.
        sqlx::query(
            "INSERT INTO checkpoint_ram_blobs \
             (org_id, environment_id, checkpoint_id, operation_generation, \
              object_key, wrapped_dek, state, expires_at) \
             VALUES ('org-1', 'env-1', '10000000-0000-4000-8000-000000000001', 1, \
                     'ram-blobs/orgs/org-1/envs/env-1/checkpoints/10000000-0000-4000-8000-000000000001/gen-1.cwram', \
                     'vault:v1:pre', 'ready', now() + interval '10 minutes')",
        )
        .execute(&pool)
        .await?;

        through(141).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let existing_purpose: String = sqlx::query_scalar(
            "SELECT purpose FROM checkpoint_ram_blobs \
             WHERE checkpoint_id = '10000000-0000-4000-8000-000000000001'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(existing_purpose == "hibernate");

        for (idx, purpose) in [(2, "checkpoint"), (3, "snapshot")] {
            sqlx::query(
                "INSERT INTO checkpoint_ram_blobs \
                 (org_id, environment_id, checkpoint_id, operation_generation, \
                  object_key, wrapped_dek, state, purpose, expires_at) \
                 VALUES ('org-1', 'env-1', $1::uuid, $2, $3, 'vault:v1:p', 'ready', $4, \
                         now() + interval '10 minutes')",
            )
            .bind(format!("10000000-0000-4000-8000-00000000000{idx}"))
            .bind(idx)
            .bind(format!("ram-blobs/orgs/org-1/envs/env-1/checkpoints/{idx}/gen-{idx}.cwram"))
            .bind(purpose)
            .execute(&pool)
            .await?;
        }

        let bad_purpose = sqlx::query(
            "INSERT INTO checkpoint_ram_blobs \
             (org_id, environment_id, checkpoint_id, operation_generation, \
              object_key, wrapped_dek, state, purpose, expires_at) \
             VALUES ('org-1', 'env-1', '10000000-0000-4000-8000-000000000004', 4, \
                     'ram-blobs/orgs/org-1/envs/env-1/checkpoints/4/gen-4.cwram', \
                     'vault:v1:bad', 'ready', 'unknown', now() + interval '10 minutes')",
        )
        .execute(&pool)
        .await
        .expect_err("invalid purpose must be rejected");
        anyhow::ensure!(
            bad_purpose
                .to_string()
                .contains("checkpoint_ram_blobs_purpose_check"),
            "unexpected error: {bad_purpose}"
        );

        // Rollback restores the exact 0140 schema fingerprint.
        sqlx::query("ALTER TABLE ONLY public.checkpoint_ram_blobs DROP COLUMN purpose")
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
