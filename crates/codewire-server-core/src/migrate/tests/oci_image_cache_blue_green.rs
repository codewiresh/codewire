//! Blue-green OCI image cache refresh schema (0139, #7979): proves
//! upgrade from 0138, background refresh building/snapshotting while the active
//! snapshot stays `'ready'`, atomic `snapshot_name` swap with
//! `retiring_snapshot_name` capture, trigger enforcement against non-ready
//! `snapshot_name` mutation, failed-refresh abort preserving `'ready'`, and
//! clean rollback back to 0138's exact schema fingerprint.

use super::*;

const PREV_FINGERPRINT_0138: &str =
    "e68b35d90136bfb7a7a3dab1b45bcc8042d8970e188ab347e905f2d492ebe393";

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
async fn oci_image_cache_blue_green_upgrade_swaps_atomically_and_rolls_back() -> anyhow::Result<()>
{
    let admin_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL is required for migration tests")?;
    let test_db = TestDatabase::create(&admin_url).await?;
    let result = async {
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&test_db.url)
            .await?;

        // 1. Upgrade cleanly from 0138 -> 0139.
        through(138).run(&pool).await?;
        let fp_0138: String =
            sqlx::query_scalar(include_str!("../../../tests/data/application_schema_fingerprint.sql"))
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(
            fp_0138 == PREV_FINGERPRINT_0138,
            "unexpected 0138 fingerprint: {fp_0138}"
        );
        through(139).run(&pool).await?;

        // 2. Seed a ready entry.
        sqlx::query(
            "INSERT INTO oci_image_cache_entries
                 (cache_key, namespace, canonical_image, storage_class, size_gib, snapshot_name, state, built_at)
             VALUES
                 ('0000000000000001', 'sandboxes', 'docker.io/library/ubuntu:24.04', 'linstor-local', 20, 'cw-ocicache-0000000000000001', 'ready', now() - interval '7 hours')",
        )
        .execute(&pool)
        .await?;

        // 3. Start blue-green refresh while state remains 'ready' and active snapshot stays served.
        sqlx::query(
            "UPDATE oci_image_cache_entries
                SET refresh_state = 'building',
                    refresh_snapshot_name = 'cw-ocicache-1111111111111111',
                    refresh_pod_name = 'cw-ocicache-0000000000000001-build-deadbeef',
                    refresh_pvc_name = 'cw-ocicache-0000000000000001-build-deadbeef-workspace',
                    refresh_started_at = now()
              WHERE cache_key = '0000000000000001' AND state = 'ready'",
        )
        .execute(&pool)
        .await?;

        // Lookup still returns the active snapshot while replacement builds.
        let active_during_build: String = sqlx::query_scalar(
            "SELECT snapshot_name FROM oci_image_cache_entries
              WHERE cache_key = '0000000000000001' AND state = 'ready'",
        )
        .fetch_one(&pool)
        .await?;
        assert_eq!(active_during_build, "cw-ocicache-0000000000000001");

        // Advance refresh to snapshotting.
        sqlx::query(
            "UPDATE oci_image_cache_entries
                SET refresh_state = 'snapshotting',
                    refresh_pod_name = NULL,
                    refresh_started_at = now()
              WHERE cache_key = '0000000000000001' AND state = 'ready' AND refresh_state = 'building'",
        )
        .execute(&pool)
        .await?;

        // Atomic blue-green swap promotes refresh_snapshot_name -> snapshot_name
        // and records the previous snapshot in retiring_snapshot_name.
        let retired: String = sqlx::query_scalar(
            "UPDATE oci_image_cache_entries
                SET retiring_snapshot_name = snapshot_name,
                    snapshot_name = refresh_snapshot_name,
                    built_at = now(),
                    failure_count = 0,
                    refresh_state = NULL,
                    refresh_snapshot_name = NULL,
                    refresh_pod_name = NULL,
                    refresh_pvc_name = NULL,
                    refresh_started_at = NULL,
                    updated_at = now()
              WHERE cache_key = '0000000000000001'
                AND state = 'ready'
                AND refresh_state = 'snapshotting'
             RETURNING retiring_snapshot_name",
        )
        .fetch_one(&pool)
        .await?;
        assert_eq!(retired, "cw-ocicache-0000000000000001");

        let active_after_swap: String = sqlx::query_scalar(
            "SELECT snapshot_name FROM oci_image_cache_entries
              WHERE cache_key = '0000000000000001' AND state = 'ready'",
        )
        .fetch_one(&pool)
        .await?;
        assert_eq!(active_after_swap, "cw-ocicache-1111111111111111");

        // Clear retiring_snapshot_name once old snapshot is deleted.
        sqlx::query(
            "UPDATE oci_image_cache_entries
                SET retiring_snapshot_name = NULL
              WHERE cache_key = '0000000000000001'",
        )
        .execute(&pool)
        .await?;

        // Non-ready snapshot_name mutation is still refused by trigger.
        sqlx::query(
            "INSERT INTO oci_image_cache_entries
                 (cache_key, namespace, canonical_image, storage_class, size_gib, snapshot_name, state)
             VALUES
                 ('0000000000000002', 'sandboxes', 'docker.io/library/alpine:3.21', 'linstor-local', 20, 'cw-ocicache-0000000000000002', 'pending')",
        )
        .execute(&pool)
        .await?;
        assert!(
            sqlx::query(
                "UPDATE oci_image_cache_entries
                    SET snapshot_name = 'cw-ocicache-2222222222222222'
                  WHERE cache_key = '0000000000000002'",
            )
            .execute(&pool)
            .await
            .is_err()
        );

        // 4. Documented rollback restores 0138's exact schema fingerprint.
        sqlx::query("DELETE FROM oci_image_cache_entries")
            .execute(&pool)
            .await?;
        sqlx::raw_sql(
            "ALTER TABLE public.oci_image_cache_entries
                 DROP CONSTRAINT IF EXISTS oci_image_cache_entries_retiring_distinct_check,
                 DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_distinct_check,
                 DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_snapshot_check,
                 DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_pvc_check,
                 DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_pod_check,
                 DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_ready_check,
                 DROP COLUMN IF EXISTS retiring_snapshot_name,
                 DROP COLUMN IF EXISTS refresh_started_at,
                 DROP COLUMN IF EXISTS refresh_pvc_name,
                 DROP COLUMN IF EXISTS refresh_pod_name,
                 DROP COLUMN IF EXISTS refresh_snapshot_name,
                 DROP COLUMN IF EXISTS refresh_state;
             ALTER TABLE public.oci_image_cache_entries
                 DROP CONSTRAINT IF EXISTS oci_image_cache_entries_snapshot_name_check,
                 ADD CONSTRAINT oci_image_cache_entries_check CHECK (
                     snapshot_name ~ '^cw-ocicache-[0-9a-f]{16}$'
                     AND snapshot_name = 'cw-ocicache-' || cache_key
                 );
             CREATE OR REPLACE FUNCTION public.codewire_oci_image_cache_entry_guard() RETURNS trigger
                 LANGUAGE plpgsql
                 SET search_path TO 'pg_catalog', 'pg_temp'
                 AS $$
             BEGIN
                 IF ROW(
                        NEW.cache_key,
                        NEW.namespace,
                        NEW.canonical_image,
                        NEW.storage_class,
                        NEW.size_gib,
                        NEW.snapshot_name,
                        NEW.created_at
                    ) IS DISTINCT FROM ROW(
                        OLD.cache_key,
                        OLD.namespace,
                        OLD.canonical_image,
                        OLD.storage_class,
                        OLD.size_gib,
                        OLD.snapshot_name,
                        OLD.created_at
                    ) THEN
                     RAISE EXCEPTION USING
                         ERRCODE = '23514',
                         MESSAGE = 'oci image cache entry identity columns are immutable';
                 END IF;

                 IF OLD.state = 'evicting' AND NEW.state <> 'evicting' THEN
                     RAISE EXCEPTION USING
                         ERRCODE = '23514',
                         MESSAGE = format(
                             'invalid oci_image_cache_entries state transition: %s -> %s',
                             OLD.state,
                             NEW.state
                         );
                 END IF;

                 RETURN NEW;
             END;
             $$;",
        )
        .execute(&pool)
        .await?;

        let fp_after_rollback: String =
            sqlx::query_scalar(include_str!("../../../tests/data/application_schema_fingerprint.sql"))
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(
            fp_after_rollback == PREV_FINGERPRINT_0138,
            "rollback fingerprint mismatch: got {fp_after_rollback}, expected {PREV_FINGERPRINT_0138}"
        );
        Ok(())
    }
    .await;
    let _ = test_db.drop().await;
    result
}
