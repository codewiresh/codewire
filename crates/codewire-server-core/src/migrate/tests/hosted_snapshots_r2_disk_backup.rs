//! Hosted snapshot R2 disk backup tracking (0173, #8109):
//! upgrading from 0172 adds `hosted_snapshots.r2_disk_*` columns and the
//! pending-upload partial index, enforces status/SHA-256/byte CHECK
//! constraints, and rolls back cleanly to the exact 0172 schema fingerprint.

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
async fn hosted_snapshots_r2_disk_backup_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(172).run(&mut connection).await?;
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
            "INSERT INTO hosted_snapshots \
             (id, org_id, created_by, source_environment_id, name, state) \
             VALUES ('snap-pre', 'org-1', 'user-1', 'env-1', 'pre-0173', 'ready')",
        )
        .execute(&pool)
        .await?;

        through(173).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let default_status: String =
            sqlx::query_scalar("SELECT r2_disk_status FROM hosted_snapshots WHERE id = 'snap-pre'")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(default_status == "none");

        let sha = "a".repeat(64);
        sqlx::query(
            "UPDATE hosted_snapshots \
                SET r2_disk_status = 'ready', \
                    r2_disk_object_key = 'metal-v2-disk-snapshots/orgs/org-1/snapshots/snap-pre/disk.cwds', \
                    r2_disk_wrapped_dek = 'vault:v1:wrapped', \
                    r2_disk_sha256 = $1, \
                    r2_disk_ciphertext_bytes = 1024, \
                    r2_disk_plaintext_bytes = 4096, \
                    r2_disk_uploaded_at = now() \
              WHERE id = 'snap-pre'",
        )
        .bind(&sha)
        .execute(&pool)
        .await?;

        let bad_status = sqlx::query(
            "UPDATE hosted_snapshots SET r2_disk_status = 'unknown' WHERE id = 'snap-pre'",
        )
        .execute(&pool)
        .await
        .expect_err("invalid r2_disk_status must be rejected");
        anyhow::ensure!(
            bad_status
                .to_string()
                .contains("hosted_snapshots_r2_disk_status_check"),
            "unexpected error: {bad_status}"
        );

        let bad_sha = sqlx::query(
            "UPDATE hosted_snapshots SET r2_disk_sha256 = 'not-a-sha' WHERE id = 'snap-pre'",
        )
        .execute(&pool)
        .await
        .expect_err("invalid r2_disk_sha256 must be rejected");
        anyhow::ensure!(
            bad_sha
                .to_string()
                .contains("hosted_snapshots_r2_disk_sha256_check"),
            "unexpected error: {bad_sha}"
        );

        let bad_bytes = sqlx::query(
            "UPDATE hosted_snapshots SET r2_disk_ciphertext_bytes = -1 WHERE id = 'snap-pre'",
        )
        .execute(&pool)
        .await
        .expect_err("negative r2_disk_ciphertext_bytes must be rejected");
        anyhow::ensure!(
            bad_bytes
                .to_string()
                .contains("hosted_snapshots_r2_disk_ciphertext_bytes_check"),
            "unexpected error: {bad_bytes}"
        );

        // Rollback restores the exact 0172 schema fingerprint.
        sqlx::query("DROP INDEX IF EXISTS public.hosted_snapshots_r2_disk_pending_idx")
            .execute(&pool)
            .await?;
        sqlx::query(
            "ALTER TABLE ONLY public.hosted_snapshots \
                 DROP COLUMN r2_disk_uploaded_at, \
                 DROP COLUMN r2_disk_plaintext_bytes, \
                 DROP COLUMN r2_disk_ciphertext_bytes, \
                 DROP COLUMN r2_disk_sha256, \
                 DROP COLUMN r2_disk_wrapped_dek, \
                 DROP COLUMN r2_disk_object_key, \
                 DROP COLUMN r2_disk_status",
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
