//! OCI image cache & checkpoint storage_node tracking (0146, For #7979):
//! upgrading from 0145 adds nullable `storage_node` and `refresh_storage_node`
//! to `oci_image_cache_entries` and nullable `storage_node` to
//! `environment_checkpoints`, enforces non-blank CHECK constraints, and rolls
//! back cleanly to the exact 0145 schema fingerprint.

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
async fn oci_cache_and_checkpoint_storage_node_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(145).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        sqlx::query("INSERT INTO users (id, email) VALUES ('user-1', 'u1@example.test')")
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) \
             VALUES ('org-1', 'Org 1', 'org-1', 'user-1')",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO environments \
             (id, org_id, created_by, name, type, state, desired_state, project_spec, runtime_profile) \
             VALUES ('env-1', 'org-1', 'user-1', 'env-1', 'sandbox', 'running', 'started', '{}'::jsonb, 'standard')",
        )
        .execute(&pool)
        .await?;

        // Pre-0146 rows exist before the upgrade.
        sqlx::query(
            "INSERT INTO oci_image_cache_entries \
             (cache_key, namespace, canonical_image, storage_class, size_gib, snapshot_name, state, built_at) \
             VALUES ('0000000000000001', 'sandboxes', 'docker.io/library/ubuntu:24.04', \
                     'linstor-local', 20, 'cw-ocicache-0000000000000001', 'ready', now())",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO environment_checkpoints \
             (id, org_id, environment_id, created_by, name, state) \
             VALUES ('ckpt-pre', 'org-1', 'env-1', 'user-1', 'pre-0146', 'ready')",
        )
        .execute(&pool)
        .await?;

        through(146).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let (oci_node, oci_refresh_node): (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT storage_node, refresh_storage_node \
               FROM oci_image_cache_entries \
              WHERE cache_key = '0000000000000001'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(oci_node.is_none() && oci_refresh_node.is_none());

        let ckpt_node: Option<String> = sqlx::query_scalar(
            "SELECT storage_node FROM environment_checkpoints WHERE id = 'ckpt-pre'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(ckpt_node.is_none());

        // Valid node names succeed.
        sqlx::query(
            "UPDATE oci_image_cache_entries \
                SET storage_node = 'node-2', refresh_storage_node = 'node-3' \
              WHERE cache_key = '0000000000000001'",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "UPDATE environment_checkpoints \
                SET storage_node = 'node-2' \
              WHERE id = 'ckpt-pre'",
        )
        .execute(&pool)
        .await?;

        // Blank/whitespace node names are rejected by CHECK constraints.
        let bad_oci = sqlx::query(
            "UPDATE oci_image_cache_entries SET storage_node = '   ' \
              WHERE cache_key = '0000000000000001'",
        )
        .execute(&pool)
        .await
        .expect_err("blank oci storage_node must be rejected");
        anyhow::ensure!(
            bad_oci
                .to_string()
                .contains("oci_image_cache_entries_storage_node_check"),
            "unexpected error: {bad_oci}"
        );

        let bad_refresh = sqlx::query(
            "UPDATE oci_image_cache_entries SET refresh_storage_node = '' \
              WHERE cache_key = '0000000000000001'",
        )
        .execute(&pool)
        .await
        .expect_err("blank oci refresh_storage_node must be rejected");
        anyhow::ensure!(
            bad_refresh
                .to_string()
                .contains("oci_image_cache_entries_refresh_storage_node_check"),
            "unexpected error: {bad_refresh}"
        );

        let bad_ckpt = sqlx::query(
            "UPDATE environment_checkpoints SET storage_node = '  ' WHERE id = 'ckpt-pre'",
        )
        .execute(&pool)
        .await
        .expect_err("blank checkpoint storage_node must be rejected");
        anyhow::ensure!(
            bad_ckpt
                .to_string()
                .contains("environment_checkpoints_storage_node_check"),
            "unexpected error: {bad_ckpt}"
        );

        // Rollback restores the exact 0145 schema fingerprint.
        sqlx::query(
            "ALTER TABLE ONLY public.oci_image_cache_entries \
                 DROP COLUMN IF EXISTS refresh_storage_node, \
                 DROP COLUMN IF EXISTS storage_node",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "ALTER TABLE ONLY public.environment_checkpoints \
                 DROP COLUMN IF EXISTS storage_node",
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
