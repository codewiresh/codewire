//! The setup lease's workflow run (0078, #6153): a lease taken before the
//! upgrade carries no run, and a run is recorded only with an owner.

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

/// Sets the lease of `environment` to a `running` owner of `run`, or clears
/// the owner and sets only the run when `owner` is false.
async fn set_lease(
    pool: &PgPool,
    environment: &str,
    owner: bool,
    run: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE sandbox_environment_backend SET \
           setup_owner_generation = CASE WHEN $2 THEN 1 END, \
           setup_owner_activity_id = CASE WHEN $2 THEN '7' END, \
           setup_owner_attempt = CASE WHEN $2 THEN 1 END, \
           setup_owner_phase = CASE WHEN $2 THEN 0 END, \
           setup_owner_status = CASE WHEN $2 THEN 'running' END, \
           setup_owner_pod_uid = CASE WHEN $2 THEN 'pod-a' END, \
           setup_owner_workflow_run_id = $3 \
         WHERE environment_id = $1",
    )
    .bind(environment)
    .bind(owner)
    .bind(run)
    .execute(pool)
    .await
    .map(|_| ())
}

fn constraint(error: &sqlx::Error) -> Option<&str> {
    error
        .as_database_error()
        .and_then(|error| error.constraint())
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn setup_owner_workflow_run_upgrade_keeps_old_leases_runless_and_records_a_run_only_with_an_owner()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(77).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        for statement in [
            "INSERT INTO users(id,email) VALUES ('setup-run-user','setup-run@example.test')",
            "INSERT INTO organizations(id,name,slug,created_by) \
             VALUES ('setup-run-org','Setup run','setup-run-org','setup-run-user')",
            "INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
             VALUES ('setup-run-preset','setup-run-org','Setup run','setup-run', \
                     '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
            "INSERT INTO environments \
               (id,org_id,created_by,type,state,desired_state,preset_id,project_spec) \
             VALUES ('setup-run-env','setup-run-org','setup-run-user','sandbox','running', \
                     'started','setup-run-preset', \
                     '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
            "INSERT INTO sandbox_environment_backend(environment_id,namespace) \
             VALUES ('setup-run-env','setup-run')",
            "UPDATE sandbox_environment_backend SET \
               setup_owner_generation = 1, setup_owner_activity_id = '7', \
               setup_owner_attempt = 3, setup_owner_phase = 0, \
               setup_owner_status = 'running', setup_owner_pod_uid = 'pod-before' \
             WHERE environment_id = 'setup-run-env'",
        ] {
            sqlx::query(statement).execute(&pool).await?;
        }
        let previous = fingerprint(&pool).await?;
        through(78).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let (status, run): (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT setup_owner_status, setup_owner_workflow_run_id \
               FROM sandbox_environment_backend WHERE environment_id = 'setup-run-env'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            status.as_deref() == Some("running") && run.is_none(),
            "a lease from before the upgrade kept its owner and gained no run"
        );

        set_lease(&pool, "setup-run-env", true, Some("run-a")).await?;
        let runless = set_lease(&pool, "setup-run-env", false, Some("run-a"))
            .await
            .expect_err("a run without an owner was accepted");
        anyhow::ensure!(
            constraint(&runless) == Some("chk_sandbox_setup_owner_workflow_run"),
            "{runless}"
        );
        let blank = set_lease(&pool, "setup-run-env", true, Some(" "))
            .await
            .expect_err("a blank run was accepted");
        anyhow::ensure!(
            constraint(&blank) == Some("chk_sandbox_setup_owner_workflow_run"),
            "{blank}"
        );
        set_lease(&pool, "setup-run-env", false, None).await?;
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
