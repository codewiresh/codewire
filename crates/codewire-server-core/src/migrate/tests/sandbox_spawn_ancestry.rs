//! Phase 2 opt-in `sandbox:spawn` ancestry and bounds (0118, #7192): upgrading
//! from 0117 leaves existing environments with `NULL` ancestry and `0` depth
//! and child caps, enforces non-negative CHECK constraints and `ON DELETE SET
//! NULL` foreign keys, and rolls back cleanly to restore the 0117 schema.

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

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct SpawnAncestryRow {
    parent_environment_id: Option<String>,
    root_environment_id: Option<String>,
    spawn_depth: i32,
    spawn_max_depth: i32,
    spawn_max_children: i32,
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn sandbox_spawn_ancestry_upgrade_constrains_values_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(117).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) VALUES \
             ('spawn-org','Spawn Org','spawn-org','credential-user-a'); \
             INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state,project_spec) VALUES \
             ('spawn-root','spawn-org','credential-user-a',NULL,'sandbox','running','started', \
              '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb), \
             ('spawn-child','spawn-org','credential-user-a',NULL,'sandbox','running','started', \
              '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb);",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(118).run(&pool).await?;
        anyhow::ensure!(
            fingerprint(&pool).await? != previous,
            "0118 changes the schema"
        );

        let default_row: SpawnAncestryRow = sqlx::query_as(
            "SELECT parent_environment_id, root_environment_id, \
                    spawn_depth, spawn_max_depth, spawn_max_children \
               FROM public.environments WHERE id = 'spawn-root'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            default_row
                == SpawnAncestryRow {
                    parent_environment_id: None,
                    root_environment_id: None,
                    spawn_depth: 0,
                    spawn_max_depth: 0,
                    spawn_max_children: 0,
                }
        );

        // Negative bounds violate the CHECK constraints (23514).
        for column in ["spawn_depth", "spawn_max_depth", "spawn_max_children"] {
            let rejected = sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE public.environments SET {column} = -1 WHERE id = 'spawn-root'"
            )))
            .execute(&pool)
            .await
            .expect_err("negative spawn column must fail CHECK constraint");
            anyhow::ensure!(
                rejected
                    .as_database_error()
                    .and_then(|error| error.code())
                    .as_deref()
                    == Some("23514"),
                "unexpected error for {column}: {rejected:?}"
            );
        }

        // Deleting a parent/root row sets ancestry references to NULL.
        sqlx::query(
            "UPDATE public.environments \
                SET parent_environment_id = 'spawn-root', \
                    root_environment_id = 'spawn-root', \
                    spawn_depth = 1, \
                    spawn_max_depth = 1, \
                    spawn_max_children = 2 \
              WHERE id = 'spawn-child'",
        )
        .execute(&pool)
        .await?;
        sqlx::query("DELETE FROM public.environments WHERE id = 'spawn-root'")
            .execute(&pool)
            .await?;
        let after_delete: SpawnAncestryRow = sqlx::query_as(
            "SELECT parent_environment_id, root_environment_id, \
                    spawn_depth, spawn_max_depth, spawn_max_children \
               FROM public.environments WHERE id = 'spawn-child'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            after_delete.parent_environment_id.is_none()
                && after_delete.root_environment_id.is_none()
                && after_delete.spawn_depth == 1
        );

        // Rollback: dropping indexes and columns restores the exact 0117 fingerprint.
        sqlx::raw_sql(
            "DROP INDEX public.idx_environments_root_environment_id; \
             DROP INDEX public.idx_environments_parent_environment_id; \
             ALTER TABLE public.environments \
               DROP COLUMN spawn_max_children, \
               DROP COLUMN spawn_max_depth, \
               DROP COLUMN spawn_depth, \
               DROP COLUMN root_environment_id, \
               DROP COLUMN parent_environment_id;",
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
