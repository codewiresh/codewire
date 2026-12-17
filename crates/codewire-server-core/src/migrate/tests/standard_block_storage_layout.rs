//! Standard Block storage layout and off-disk RAM blob tracking (0134):
//! upgrading from 0133 adds `environments.storage_layout` defaulting to
//! `'filesystem'`, adds `checkpoint_ram_blobs` with its uniqueness and state
//! invariants for orphan-blob GC, and rolls back cleanly to the exact 0133
//! schema fingerprint.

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
async fn standard_block_storage_layout_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(133).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        through(134).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Existing rows default to 'filesystem', and invalid layouts are rejected.
        sqlx::query("INSERT INTO users (id, email) VALUES ('user-block', 'user-block@example.test')")
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) \
             VALUES ('org-block', 'Org Block', 'org-block', 'user-block')",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO environments (id, org_id, created_by, type, name, project_spec) \
             VALUES ('env-fs', 'org-block', 'user-block', 'sandbox', 'env-fs', '{}'::jsonb)",
        )
        .execute(&pool)
        .await?;
        let default_layout: String =
            sqlx::query_scalar("SELECT storage_layout FROM environments WHERE id = 'env-fs'")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(default_layout == "filesystem");

        sqlx::query(
            "INSERT INTO environments (id, org_id, created_by, type, name, project_spec, storage_layout) \
             VALUES ('env-blk', 'org-block', 'user-block', 'sandbox', 'env-blk', '{}'::jsonb, 'block')",
        )
        .execute(&pool)
        .await?;
        let block_layout: String =
            sqlx::query_scalar("SELECT storage_layout FROM environments WHERE id = 'env-blk'")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(block_layout == "block");

        let bad_layout = sqlx::query(
            "INSERT INTO environments (id, org_id, created_by, type, name, project_spec, storage_layout) \
             VALUES ('env-bad', 'org-block', 'user-block', 'sandbox', 'env-bad', '{}'::jsonb, 'raw')",
        )
        .execute(&pool)
        .await
        .expect_err("invalid storage_layout must be rejected");
        anyhow::ensure!(
            bad_layout
                .to_string()
                .contains("environments_storage_layout_check"),
            "unexpected error: {bad_layout}"
        );

        // checkpoint_ram_blobs enforces valid state and positive operation_generation.
        let ckpt_id = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO checkpoint_ram_blobs \
             (org_id, environment_id, checkpoint_id, operation_generation, object_key, wrapped_dek, expires_at) \
             VALUES ('org-block', 'env-blk', $1, 1, 'ram-blobs/orgs/org-block/envs/env-blk/checkpoints/c1/gen-1.cwram', 'vault:v1:abc', now() + interval '10 minutes')",
        )
        .bind(ckpt_id)
        .execute(&pool)
        .await?;

        let bad_gen = sqlx::query(
            "INSERT INTO checkpoint_ram_blobs \
             (org_id, environment_id, checkpoint_id, operation_generation, object_key, wrapped_dek, expires_at) \
             VALUES ('org-block', 'env-blk', $1, 0, 'ram-blobs/orgs/org-block/envs/env-blk/checkpoints/c1/gen-0.cwram', 'vault:v1:abc', now() + interval '10 minutes')",
        )
        .bind(ckpt_id)
        .execute(&pool)
        .await
        .expect_err("operation_generation = 0 must be rejected");
        anyhow::ensure!(
            bad_gen
                .to_string()
                .contains("checkpoint_ram_blobs_operation_generation_check"),
            "unexpected error: {bad_gen}"
        );

        // Clean up inserted rows and verify exact rollback to 0133 fingerprint.
        sqlx::raw_sql(
            "DROP TABLE public.checkpoint_ram_blobs; \
             ALTER TABLE ONLY public.environments DROP COLUMN storage_layout;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore exact 0133 schema fingerprint"
        );
        Ok(())
    }
    .await;
    let cleanup = db.drop().await;
    result?;
    cleanup
}
