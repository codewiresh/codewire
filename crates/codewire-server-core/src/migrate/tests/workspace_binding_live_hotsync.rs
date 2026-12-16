//! Live hot-sync of personal access profile edits into active Pod-scoped
//! workspace bindings (0072, #6736): the upgrade allows updating
//! `managed_credential_clients` and `projection_selection_sha256` on an active,
//! unreleased `'pod'`-scoped binding while keeping `'environment'`-scoped
//! bindings, released bindings, identity columns, release finality,
//! `interception`, `bound_secrets`, and direct DELETE strictly enforced, and
//! rollback restores version 71's schema fingerprint.

use super::*;

/// This migration's version.
const VERSION: i64 = 72;

const POD_LIVE: &str = "4f0c6a1e-8b2d-4c5e-9a7f-1d2b3c4e5f61";
const POD_RELEASED: &str = "4f0c6a1e-8b2d-4c5e-9a7f-1d2b3c4e5f62";
const POD_ENV_SCOPE: &str = "4f0c6a1e-8b2d-4c5e-9a7f-1d2b3c4e5f63";

async fn fingerprint(pool: &PgPool) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(include_str!(
        "../../../tests/data/application_schema_fingerprint.sql"
    ))
    .fetch_one(pool)
    .await?)
}

async fn trigger_source(pool: &PgPool) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(
        "SELECT prosrc FROM pg_catalog.pg_proc \
         WHERE oid = 'public.codewire_workspace_binding_immutable'::regproc",
    )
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

async fn refused(pool: &PgPool, sql: &str) -> Option<String> {
    match sqlx::query(sqlx::AssertSqlSafe(sql)).execute(pool).await {
        Ok(_) => None,
        Err(sqlx::Error::Database(error)) => Some(error.code().unwrap_or_default().into_owned()),
        Err(error) => Some(error.to_string()),
    }
}

async fn seed(pool: &PgPool) -> anyhow::Result<()> {
    seed_platform_credential_owners(pool).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO environment_presets(id,org_id,name,slug,project_spec) VALUES('hotsync-preset',\
         'credential-org-a','HotSync','hotsync','{{\"schema_version\":1,\"working_directory\":\"/workspace\"}}'::jsonb); \
         INSERT INTO environments(id,org_id,created_by,type,preset_id,state,desired_state,environment_operation_generation,project_spec) \
         VALUES('hotsync-env-pod','credential-org-a','credential-user-a','sandbox','hotsync-preset','running','started',3,\
         '{{\"schema_version\":1,\"working_directory\":\"/workspace\"}}'::jsonb), \
         ('hotsync-env-scope','credential-org-a','credential-user-a','sandbox','hotsync-preset','running','started',3,\
         '{{\"schema_version\":1,\"working_directory\":\"/workspace\"}}'::jsonb); \
         INSERT INTO sandbox_workspace_bindings(pod_uid,environment_id,namespace,pod_name,claim_uid,sandbox_uid,\
         operation_generation,projection_selection_sha256,managed_credential_clients,credential_scope,released_at,interception) VALUES \
         ('{POD_RELEASED}','hotsync-env-pod','codewire-sandboxes','sandbox-released','6f2d8c1a-0e4b-4f7a-9c3d-5b8e2a1f0c41',\
         '6f2d8c1a-0e4b-4f7a-9c3d-5b8e2a1f0c42',2,repeat('a',64),'v1:codex','pod',now(),true), \
         ('{POD_LIVE}','hotsync-env-pod','codewire-sandboxes','sandbox-live','6f2d8c1a-0e4b-4f7a-9c3d-5b8e2a1f0c41',\
         '6f2d8c1a-0e4b-4f7a-9c3d-5b8e2a1f0c42',3,repeat('a',64),'v1:codex','pod',NULL,true), \
         ('{POD_ENV_SCOPE}','hotsync-env-scope','codewire-sandboxes','sandbox-env','6f2d8c1a-0e4b-4f7a-9c3d-5b8e2a1f0c43',\
         '6f2d8c1a-0e4b-4f7a-9c3d-5b8e2a1f0c44',3,repeat('a',64),'v1:codex','environment',NULL,false);"
    )))
    .execute(pool)
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn workspace_binding_live_hotsync_upgrade_allows_active_pod_updates_and_rolls_back()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(VERSION - 1).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed(&pool).await?;
        let previous = fingerprint(&pool).await?;
        let previous_source = trigger_source(&pool).await?;

        // Before 0072, updating managed_credential_clients on a live pod binding
        // was rejected with 23514.
        anyhow::ensure!(
            refused(
                &pool,
                &format!(
                    "UPDATE sandbox_workspace_bindings \
                     SET managed_credential_clients = 'v1:anthropic+claude-sign-in', \
                         projection_selection_sha256 = repeat('b', 64) \
                     WHERE pod_uid = '{POD_LIVE}'"
                )
            )
            .await
            .as_deref()
                == Some("23514"),
            "pre-0072 trigger should reject live pod projection update"
        );

        through(VERSION).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        anyhow::ensure!(trigger_source(&pool).await? != previous_source);

        // After 0072, updating managed_credential_clients and
        // projection_selection_sha256 on an active Pod-scoped binding succeeds.
        anyhow::ensure!(
            refused(
                &pool,
                &format!(
                    "UPDATE sandbox_workspace_bindings \
                     SET managed_credential_clients = 'v1:anthropic+claude-sign-in', \
                         projection_selection_sha256 = repeat('b', 64) \
                     WHERE pod_uid = '{POD_LIVE}' AND released_at IS NULL AND credential_scope = 'pod'"
                )
            )
            .await
            .is_none(),
            "live pod binding hot-sync update was refused"
        );
        let updated: (String, Option<String>) = sqlx::query_as(
            "SELECT managed_credential_clients, projection_selection_sha256 \
             FROM sandbox_workspace_bindings WHERE pod_uid = $1",
        )
        .bind(POD_LIVE)
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            updated == ("v1:anthropic+claude-sign-in".to_owned(), Some("b".repeat(64))),
            "unexpected updated columns: {updated:?}"
        );

        // Released pod bindings, environment-scoped bindings, and simultaneous
        // release + projection changes stay refused with 23514.
        for (sql, why) in [
            (
                format!(
                    "UPDATE sandbox_workspace_bindings SET managed_credential_clients = 'v1:openai' \
                     WHERE pod_uid = '{POD_RELEASED}'"
                ),
                "released pod binding clients update",
            ),
            (
                format!(
                    "UPDATE sandbox_workspace_bindings SET projection_selection_sha256 = repeat('c', 64) \
                     WHERE pod_uid = '{POD_RELEASED}'"
                ),
                "released pod binding digest update",
            ),
            (
                format!(
                    "UPDATE sandbox_workspace_bindings SET managed_credential_clients = 'v1:openai' \
                     WHERE pod_uid = '{POD_ENV_SCOPE}'"
                ),
                "environment-scoped binding clients update",
            ),
            (
                format!(
                    "UPDATE sandbox_workspace_bindings SET projection_selection_sha256 = repeat('c', 64) \
                     WHERE pod_uid = '{POD_ENV_SCOPE}'"
                ),
                "environment-scoped binding digest update",
            ),
            (
                format!(
                    "UPDATE sandbox_workspace_bindings \
                     SET managed_credential_clients = 'v1:openai', \
                         released_at = GREATEST(now(), bound_at) \
                     WHERE pod_uid = '{POD_LIVE}'"
                ),
                "simultaneous release and projection update",
            ),
            (
                format!(
                    "UPDATE sandbox_workspace_bindings SET pod_name = 'other-pod' \
                     WHERE pod_uid = '{POD_LIVE}'"
                ),
                "identity column pod_name update on live pod binding",
            ),
            (
                format!(
                    "UPDATE sandbox_workspace_bindings SET credential_scope = 'environment' \
                     WHERE pod_uid = '{POD_LIVE}'"
                ),
                "credential_scope update on live pod binding",
            ),
            (
                format!(
                    "UPDATE sandbox_workspace_bindings SET operation_generation = operation_generation + 1 \
                     WHERE pod_uid = '{POD_LIVE}'"
                ),
                "operation_generation update on live pod binding",
            ),
            (
                format!(
                    "UPDATE sandbox_workspace_bindings SET interception = false \
                     WHERE pod_uid = '{POD_LIVE}'"
                ),
                "interception decision mutation",
            ),
            (
                format!("DELETE FROM sandbox_workspace_bindings WHERE pod_uid = '{POD_LIVE}'"),
                "direct delete of live pod binding",
            ),
        ] {
            anyhow::ensure!(
                refused(&pool, &sql).await.as_deref() == Some("23514"),
                "{why} was not refused with 23514"
            );
        }

        // Releasing the live pod binding still succeeds, and then blocks any
        // subsequent projection update.
        anyhow::ensure!(
            refused(
                &pool,
                &format!(
                    "UPDATE sandbox_workspace_bindings \
                     SET released_at = GREATEST(now(), bound_at) \
                     WHERE pod_uid = '{POD_LIVE}'"
                )
            )
            .await
            .is_none(),
            "releasing live pod binding failed"
        );
        anyhow::ensure!(
            refused(
                &pool,
                &format!(
                    "UPDATE sandbox_workspace_bindings SET managed_credential_clients = '' \
                     WHERE pod_uid = '{POD_LIVE}'"
                )
            )
            .await
            .as_deref()
                == Some("23514"),
            "projection update after release was not refused"
        );

        // Rollback: restore 0070's trigger function and confirm the version-71
        // schema fingerprint is restored.
        let earlier = include_str!("../../../migrations/0070_first_bind_bound_secrets.sql");
        let function = earlier
            .find("CREATE OR REPLACE FUNCTION")
            .map(|start| &earlier[start..])
            .ok_or_else(|| anyhow::anyhow!("0070 defines the trigger function"))?;
        sqlx::raw_sql(function).execute(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        anyhow::ensure!(trigger_source(&pool).await? == previous_source);
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
