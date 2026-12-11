//! Pre-populated OCI image.raw ThinSnapshot cache (0114, #7140): proves
//! canonical key/snapshot/builder naming constraints, state invariants,
//! immutable identity trigger, terminal evicting state guard, upgrade from
//! 0113, and clean rollback back to 0113's exact schema fingerprint.

use super::*;

const PREV_FINGERPRINT_0113: &str =
    "bcb87dae1a96f26940902ba972eb8a422e0a8962dec71975424d379e41899d78";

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
async fn oci_image_cache_entries_enforces_invariants_and_rolls_back_cleanly() -> anyhow::Result<()>
{
    let admin_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL is required for migration tests")?;
    let test_db = TestDatabase::create(&admin_url).await?;
    let result = async {
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&test_db.url)
            .await?;

        // 1. Upgrade cleanly from 0113 -> 0114.
        through(113).run(&pool).await?;
        let fp_0113: String =
            sqlx::query_scalar(include_str!("../../../tests/data/application_schema_fingerprint.sql"))
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(
            fp_0113 == PREV_FINGERPRINT_0113,
            "unexpected 0113 fingerprint: {fp_0113}"
        );
        ensure_schema(&test_db.url).await?;

        // 2. Insert a valid pending entry and reject malformed key/snapshot/state rows.
        sqlx::query(
            "INSERT INTO oci_image_cache_entries
                 (cache_key, namespace, canonical_image, storage_class, size_gib, snapshot_name, state)
             VALUES
                 ('0000000000000001', 'sandboxes', 'docker.io/library/ubuntu:24.04', 'linstor-local', 20, 'cw-ocicache-0000000000000001', 'pending')",
        )
        .execute(&pool)
        .await?;

        // Snapshot name mismatch is refused.
        assert!(
            sqlx::query(
                "INSERT INTO oci_image_cache_entries
                     (cache_key, namespace, canonical_image, storage_class, size_gib, snapshot_name, state)
                 VALUES
                     ('fedcba9876543210', 'sandboxes', 'docker.io/library/alpine:3.21', 'linstor-local', 20, 'cw-ocicache-0000000000000000', 'pending')",
            )
            .execute(&pool)
            .await
            .is_err()
        );

        // Ready without built_at is refused.
        assert!(
            sqlx::query(
                "UPDATE oci_image_cache_entries SET state = 'ready' WHERE cache_key = '0000000000000001'",
            )
            .execute(&pool)
            .await
            .is_err()
        );

        // Valid lifecycle: pending -> building -> snapshotting -> ready -> evicting.
        sqlx::query(
            "UPDATE oci_image_cache_entries
                SET state = 'building',
                    builder_pod_name = 'cw-ocicache-0000000000000001-build-deadbeef',
                    builder_pvc_name = 'cw-ocicache-0000000000000001-build-deadbeef-workspace'
              WHERE cache_key = '0000000000000001'",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "UPDATE oci_image_cache_entries
                SET state = 'snapshotting',
                    builder_pod_name = NULL
              WHERE cache_key = '0000000000000001'",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "UPDATE oci_image_cache_entries
                SET state = 'ready',
                    builder_pvc_name = NULL,
                    built_at = now()
              WHERE cache_key = '0000000000000001'",
        )
        .execute(&pool)
        .await?;

        // Identity columns are immutable.
        assert!(
            sqlx::query(
                "UPDATE oci_image_cache_entries
                    SET canonical_image = 'docker.io/library/alpine:3.21'
                  WHERE cache_key = '0000000000000001'",
            )
            .execute(&pool)
            .await
            .is_err()
        );

        // Transition into evicting is terminal.
        sqlx::query(
            "UPDATE oci_image_cache_entries
                SET state = 'evicting'
              WHERE cache_key = '0000000000000001'",
        )
        .execute(&pool)
        .await?;
        assert!(
            sqlx::query(
                "UPDATE oci_image_cache_entries
                    SET state = 'ready'
                  WHERE cache_key = '0000000000000001'",
            )
            .execute(&pool)
            .await
            .is_err()
        );

        // 3. Documented rollback drops all 0114 objects and restores 0113 fingerprint.
        sqlx::raw_sql(
            "DROP TRIGGER IF EXISTS oci_image_cache_entries_guard ON public.oci_image_cache_entries; \
             DROP FUNCTION IF EXISTS public.codewire_oci_image_cache_entry_guard(); \
             DROP TABLE IF EXISTS public.oci_image_cache_entries;",
        )
        .execute(&pool)
        .await?;
        let fp_after_rollback: String =
            sqlx::query_scalar(include_str!("../../../tests/data/application_schema_fingerprint.sql"))
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(
            fp_after_rollback == PREV_FINGERPRINT_0113,
            "rollback fingerprint mismatch: {fp_after_rollback}"
        );
        Ok(())
    }
    .await;
    let drop_res = test_db.drop().await;
    result?;
    drop_res?;
    Ok(())
}
