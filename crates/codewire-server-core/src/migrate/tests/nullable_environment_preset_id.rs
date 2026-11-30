//! Nullable environment preset_id (0075, #6815): an upgrade from 0074 drops
//! `chk_env_preset_id` so sandboxes created without selecting a preset store
//! `preset_id = NULL` instead of auto-saving an `environment_presets` row.
//! Existing rows referencing presets remain intact, and rollback (re-adding
//! `chk_env_preset_id`) restores the 0074 schema fingerprint.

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
async fn nullable_environment_preset_id_upgrade_allows_null_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        // The shape before 0075.
        let before = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(MIGRATOR.iter().take(74).cloned().collect()),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        let mut connection = PgConnection::connect(&db.url).await?;
        before.run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) \
             VALUES ('preset-null-org','Org','preset-null-org','credential-user-a'); \
             INSERT INTO environment_presets(id,org_id,name,slug,project_spec,auto_image_ref) \
             VALUES ('preset-historical-auto','preset-null-org','historical-img',NULL, \
             '{\"schema_version\":1,\"image\":\"ghcr.io/example/historical:1\",\"working_directory\":\"/workspace\"}'::jsonb, \
             'ghcr.io/example/historical:1'); \
             INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state,project_spec) \
             VALUES ('env-historical-auto','preset-null-org','credential-user-a','preset-historical-auto', \
             'sandbox','running','started', \
             '{\"schema_version\":1,\"image\":\"ghcr.io/example/historical:1\",\"working_directory\":\"/workspace\"}'::jsonb);",
        )
        .execute(&pool)
        .await?;

        // Before 0075, sandbox rows with NULL preset_id are refused by chk_env_preset_id.
        let before_null_err = sqlx::query(
            "INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state,project_spec) \
             VALUES ('env-null-before','preset-null-org','credential-user-a',NULL,'sandbox','pending','started', \
             '{\"schema_version\":1,\"image\":\"ghcr.io/example/custom:1\",\"working_directory\":\"/workspace\"}'::jsonb)",
        )
        .execute(&pool)
        .await
        .expect_err("0074 must still enforce chk_env_preset_id");
        anyhow::ensure!(before_null_err.to_string().contains("chk_env_preset_id"));

        let previous = fingerprint(&pool).await?;
        anyhow::ensure!(previous != ACCEPTED_APPLICATION_SCHEMA_FINGERPRINT);

        let through_0075 = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(MIGRATOR.iter().take(75).cloned().collect()),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        through_0075.run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // After 0075, direct image sandboxes store NULL preset_id cleanly while
        // historical preset-backed sandboxes keep their preset_id untouched.
        sqlx::query(
            "INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state,project_spec) \
             VALUES ('env-null-after','preset-null-org','credential-user-a',NULL,'sandbox','pending','started', \
             '{\"schema_version\":1,\"image\":\"ghcr.io/example/custom:1\",\"working_directory\":\"/workspace\"}'::jsonb)",
        )
        .execute(&pool)
        .await?;

        let (null_preset, historical_preset): (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT \
               (SELECT preset_id FROM environments WHERE id = 'env-null-after'), \
               (SELECT preset_id FROM environments WHERE id = 'env-historical-auto')",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(null_preset.is_none());
        anyhow::ensure!(historical_preset.as_deref() == Some("preset-historical-auto"));

        // Rollback: removing NULL rows and restoring chk_env_preset_id restores the 0074 schema.
        sqlx::raw_sql(
            "DELETE FROM environments WHERE id = 'env-null-after'; \
             ALTER TABLE public.environments \
               ADD CONSTRAINT chk_env_preset_id CHECK (((type <> 'sandbox'::text) OR (preset_id IS NOT NULL)));",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
