//! Node-maintenance hibernate migration (0077): widens `hibernate_reason` to
//! accept `'maintenance'`, creates `node_maintenance_runs`,
//! `node_maintenance_sandboxes`, and `node_maintenance_emails` with their
//! check constraints, and rolls back cleanly to the exact 0076 schema.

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

async fn refused_by(pool: &PgPool, statement: &str, constraint: &str) -> anyhow::Result<bool> {
    Ok(
        match sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(pool)
            .await
        {
            Err(sqlx::Error::Database(error)) => error.constraint() == Some(constraint),
            Err(error) => return Err(error.into()),
            Ok(_) => false,
        },
    )
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn node_maintenance_hibernate_upgrade_is_checked_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(76).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) \
             VALUES ('maint-org','Org','maint-org','credential-user-a'); \
             INSERT INTO environments(id,org_id,created_by,type,state,desired_state,project_spec) \
             VALUES ('maint-env','maint-org','credential-user-a','sandbox','stopped','stopped', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb);",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(77).run(&pool).await?;

        sqlx::query(
            "UPDATE environments SET hibernated_at = now(), hibernate_reason = 'maintenance', \
             hibernate_record = '{\"restore_generation\":1}'::jsonb WHERE id = 'maint-env'",
        )
        .execute(&pool)
        .await?;

        anyhow::ensure!(
            refused_by(
                &pool,
                "UPDATE environments SET hibernate_reason = 'bogus' WHERE id = 'maint-env'",
                "environments_hibernate_reason_check",
            )
            .await?
        );

        let run_id = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO node_maintenance_runs(id, node_name, started_by) \
             VALUES ($1, 'runtime-worker-1', 'admin-1')",
        )
        .bind(run_id)
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO node_maintenance_sandboxes \
             (run_id, environment_id, org_id, environment_name, runtime_profile, action, phase) \
             VALUES ($1, 'maint-env', 'maint-org', 'maint-box', 'standard', 'hibernate', 'hibernated')",
        )
        .bind(run_id)
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO node_maintenance_emails \
             (id, run_id, environment_id, recipient_email, kind, environment_name) \
             VALUES ($1, $2, 'maint-env', 'owner@example.test', 'starting', 'maint-box')",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(run_id)
        .execute(&pool)
        .await?;

        // Rollback cleanly to 0076.
        sqlx::raw_sql(
            "UPDATE environments SET hibernated_at = NULL, hibernate_reason = NULL, \
             hibernate_record = NULL WHERE hibernate_reason = 'maintenance'; \
             DROP TABLE public.node_maintenance_emails; \
             DROP TABLE public.node_maintenance_sandboxes; \
             DROP TABLE public.node_maintenance_runs; \
             ALTER TABLE ONLY public.environments \
                 DROP CONSTRAINT environments_hibernate_reason_check, \
                 ADD CONSTRAINT environments_hibernate_reason_check \
                     CHECK (hibernate_reason IS NULL OR hibernate_reason IN ('idle', 'user'));",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore exact 0076 schema fingerprint"
        );
        pool.close().await;
        anyhow::Ok(())
    }
    .await;
    let cleanup = db.drop().await;
    result.and(cleanup)
}
