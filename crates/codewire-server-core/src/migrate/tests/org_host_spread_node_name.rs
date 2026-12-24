//! Org-scoped host spread `node_name` persistence (0165): upgrading from 0164
//! adds `warm_pool_slots.node_name`, `sandbox_environment_backend.node_name`,
//! and `idx_sandbox_environment_backend_node_name`, and rolls back cleanly to
//! 0164's exact schema fingerprint.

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
async fn org_host_spread_node_name_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(164).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;

        let previous = fingerprint(&pool).await?;

        through(165).run(&pool).await?;
        anyhow::ensure!(
            fingerprint(&pool).await? != previous,
            "0165 changes the schema"
        );

        // Verify warm_pool_slots.node_name defaults to '' and can be updated on promotion.
        sqlx::query(
            r#"INSERT INTO warm_pool_slots
                   (pod_uid, namespace, pod_name, pod_ip, pool_name, pool_revision,
                    rollout_family, shape, runtime_profile, workspace_pvc_name,
                    workspace_pvc_uid, storage_layout, state)
               VALUES (
                   '11111111-1111-4111-8111-111111111111',
                   'sandboxes',
                   'cw-dpool-2000m-2048mi-20gi-01234567-abcdef01',
                   '',
                   'cw-pool-2000m-2048mi-20gi-01234567',
                   repeat('a', 64),
                   '',
                   '2000m-2048mi-20gi',
                   'standard',
                   'cw-dpool-2000m-2048mi-20gi-01234567-abcdef01-workspace',
                   '22222222-2222-4222-8222-222222222222',
                   'filesystem',
                   'warming'
               )"#,
        )
        .execute(&pool)
        .await?;

        let default_node: String = sqlx::query_scalar(
            "SELECT node_name FROM warm_pool_slots WHERE pod_uid = '11111111-1111-4111-8111-111111111111'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(default_node.is_empty());

        sqlx::query(
            "UPDATE warm_pool_slots SET state = 'ready', pod_ip = '10.0.0.10', node_name = 'worker-node-1' \
             WHERE pod_uid = '11111111-1111-4111-8111-111111111111'",
        )
        .execute(&pool)
        .await?;

        let updated_node: String = sqlx::query_scalar(
            "SELECT node_name FROM warm_pool_slots WHERE pod_uid = '11111111-1111-4111-8111-111111111111'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(updated_node == "worker-node-1");

        // Rollback restores 0164's exact schema fingerprint.
        sqlx::query("DROP INDEX IF EXISTS public.idx_sandbox_environment_backend_node_name")
            .execute(&pool)
            .await?;
        sqlx::query("ALTER TABLE public.sandbox_environment_backend DROP COLUMN node_name")
            .execute(&pool)
            .await?;
        sqlx::query("ALTER TABLE public.warm_pool_slots DROP COLUMN node_name")
            .execute(&pool)
            .await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
