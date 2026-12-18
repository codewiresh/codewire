//! Warm-pool slot storage layout tracking (0140, #8177):
//! upgrading from 0139 adds `warm_pool_slots.storage_layout` defaulting to
//! `'filesystem'` with a `('filesystem', 'block')` CHECK constraint and rolls
//! back cleanly to the exact 0139 schema fingerprint.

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
async fn warm_pool_slot_storage_layout_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(139).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        // Insert a pre-existing warm_pool_slots row before 0140.
        let rev_a = "a".repeat(64);
        let rev_b = "b".repeat(64);
        let rev_c = "c".repeat(64);
        sqlx::query(
            "INSERT INTO warm_pool_slots \
             (pod_uid, namespace, pod_name, pod_ip, pool_name, pool_revision, \
              rollout_family, shape, runtime_profile, workspace_pvc_name, \
              workspace_pvc_uid, state) \
             VALUES ('10000000-0000-4000-8000-000000000001', 'dev-sandboxes', 'cw-dpool-pre', '10.0.0.1', \
                     'cw-pool-2000m-8192mi-120gi-aaaaaaaa', $1, \
                     '', '2000m-8192mi-120gi', 'standard', \
                     'cw-dpool-pre-workspace', '20000000-0000-4000-8000-000000000001', 'ready')",
        )
        .bind(&rev_a)
        .execute(&pool)
        .await?;

        through(140).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let existing_layout: String = sqlx::query_scalar(
            "SELECT storage_layout FROM warm_pool_slots WHERE pod_uid = '10000000-0000-4000-8000-000000000001'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(existing_layout == "filesystem");

        sqlx::query(
            "INSERT INTO warm_pool_slots \
             (pod_uid, namespace, pod_name, pod_ip, pool_name, pool_revision, \
              rollout_family, shape, runtime_profile, workspace_pvc_name, \
              workspace_pvc_uid, state, storage_layout) \
             VALUES ('10000000-0000-4000-8000-000000000002', 'dev-sandboxes', 'cw-dpool-blk', '10.0.0.2', \
                     'cw-pool-2000m-8192mi-120gi-bbbbbbbb', $1, \
                     '', '2000m-8192mi-120gi', 'standard', \
                     'cw-dpool-blk-workspace', '20000000-0000-4000-8000-000000000002', 'ready', 'block')",
        )
        .bind(&rev_b)
        .execute(&pool)
        .await?;
        let block_layout: String = sqlx::query_scalar(
            "SELECT storage_layout FROM warm_pool_slots WHERE pod_uid = '10000000-0000-4000-8000-000000000002'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(block_layout == "block");

        let bad_layout = sqlx::query(
            "INSERT INTO warm_pool_slots \
             (pod_uid, namespace, pod_name, pod_ip, pool_name, pool_revision, \
              rollout_family, shape, runtime_profile, workspace_pvc_name, \
              workspace_pvc_uid, state, storage_layout) \
             VALUES ('10000000-0000-4000-8000-000000000003', 'dev-sandboxes', 'cw-dpool-bad', '10.0.0.3', \
                     'cw-pool-2000m-8192mi-120gi-cccccccc', $1, \
                     '', '2000m-8192mi-120gi', 'standard', \
                     'cw-dpool-bad-workspace', '20000000-0000-4000-8000-000000000003', 'ready', 'raw')",
        )
        .bind(&rev_c)
        .execute(&pool)
        .await
        .expect_err("invalid storage_layout must be rejected");
        anyhow::ensure!(
            bad_layout
                .to_string()
                .contains("warm_pool_slots_storage_layout_check"),
            "unexpected error: {bad_layout}"
        );

        // Rollback restores the exact 0139 schema fingerprint.
        sqlx::query("ALTER TABLE ONLY public.warm_pool_slots DROP COLUMN storage_layout")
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
