//! Widens unplanned-restart cause checks (0127, #6105): upgrading from 0126
//! permits `platform_release`, `platform_restart`, `connection_changed`, and
//! `daemon_restarted` in `environments.restart_cause`,
//! `environments.restart_pending_cause`, and `sandbox_restart_notices.cause`,
//! rejects unknown causes, and rolls back to the exact 0126 schema fingerprint.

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
async fn restart_cause_variants_upgrade_constrains_rows_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(126).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) VALUES \
             ('rc-org-a','Org A','rc-org-a','credential-user-a'); \
             INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state,project_spec) VALUES \
             ('rc-env-a','rc-org-a','credential-user-a',NULL,'sandbox','running','started', \
              '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb);",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(127).run(&pool).await?;

        for cause in [
            "pod_failed",
            "runtime_replaced",
            "node_lost",
            "configuration_changed",
            "platform_release",
            "platform_restart",
            "connection_changed",
            "daemon_restarted",
        ] {
            sqlx::query(
                "UPDATE environments SET restarted_at = now(), restart_cause = $1, \
                 restart_pending_cause = $1 WHERE id = 'rc-env-a'",
            )
            .bind(cause)
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO sandbox_restart_notices (org_id, environment_id, cause, restarted_at) \
                 VALUES ('rc-org-a', 'rc-env-a', $1, now())",
            )
            .bind(cause)
            .execute(&pool)
            .await?;
        }

        for (sql, expected_constraint) in [
            (
                "UPDATE environments SET restarted_at = now(), restart_cause = 'unknown_cause' \
                 WHERE id = 'rc-env-a'",
                "environments_restart_cause_check",
            ),
            (
                "UPDATE environments SET restart_pending_cause = 'unknown_cause' \
                 WHERE id = 'rc-env-a'",
                "environments_restart_pending_cause_check",
            ),
            (
                "INSERT INTO sandbox_restart_notices (org_id, environment_id, cause, restarted_at) \
                 VALUES ('rc-org-a', 'rc-env-a', 'unknown_cause', now())",
                "sandbox_restart_notices_cause_check",
            ),
        ] {
            let err = sqlx::query(sql).execute(&pool).await.unwrap_err();
            let constraint = match err {
                sqlx::Error::Database(db_err) => db_err.constraint().map(str::to_owned),
                _ => None,
            };
            anyhow::ensure!(
                constraint.as_deref() == Some(expected_constraint),
                "expected {expected_constraint}, got {constraint:?}"
            );
        }

        // Roll back to the 0126 constraint shape and verify the exact 0126 fingerprint.
        sqlx::raw_sql(
            "DELETE FROM sandbox_restart_notices; \
             UPDATE environments SET restarted_at = NULL, restart_cause = NULL, \
             restart_pending_cause = NULL WHERE id = 'rc-env-a'; \
             ALTER TABLE ONLY public.environments \
               DROP CONSTRAINT environments_restart_cause_check, \
               ADD CONSTRAINT environments_restart_cause_check \
                 CHECK (restart_cause IN ('pod_failed', 'runtime_replaced', 'node_lost', 'configuration_changed')), \
               DROP CONSTRAINT environments_restart_pending_cause_check, \
               ADD CONSTRAINT environments_restart_pending_cause_check \
                 CHECK (restart_pending_cause IN ('pod_failed', 'runtime_replaced', 'node_lost', 'configuration_changed')); \
             ALTER TABLE ONLY public.sandbox_restart_notices \
               DROP CONSTRAINT sandbox_restart_notices_cause_check, \
               ADD CONSTRAINT sandbox_restart_notices_cause_check \
                 CHECK (cause IN ('pod_failed', 'runtime_replaced', 'node_lost', 'configuration_changed'));",
        )
        .execute(&pool)
        .await?;
        let restored = fingerprint(&pool).await?;
        anyhow::ensure!(
            restored == previous,
            "rollback fingerprint {restored} did not match 0126 fingerprint {previous}"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
