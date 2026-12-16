//! Multi-region and cell placement columns (0123, #7668): upgrading from 0122
//! defaults existing rows to `('eu', 'eu-1')`, allows explicit US
//! placement `('us', 'us-1')`, refuses malformed values and any UPDATE
//! that changes `region` or `cell_id` on `environments`, `hosted_snapshots`,
//! `environment_checkpoints`, and `environment_fork_captures`, while allowing
//! normal lifecycle updates, and rolls back cleanly to 0122's exact schema
//! fingerprint.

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

async fn refused_by_constraint(
    pool: &PgPool,
    statement: &str,
    constraint: &str,
) -> anyhow::Result<bool> {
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

async fn refused_by_immutable_trigger(pool: &PgPool, statement: &str) -> anyhow::Result<bool> {
    Ok(
        match sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(pool)
            .await
        {
            Err(sqlx::Error::Database(error)) => {
                error.code().as_deref() == Some("23514")
                    && error.message().contains("region and cell_id are immutable")
            }
            Err(error) => return Err(error.into()),
            Ok(_) => false,
        },
    )
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn environment_region_cell_upgrade_enforces_immutability_and_rolls_back() -> anyhow::Result<()>
{
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(122).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) \
             VALUES ('reg-org','Region Org','reg-org','credential-user-a'); \
             INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
             VALUES ('reg-preset','reg-org','P','p', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb); \
             INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state, \
             project_spec) \
             VALUES ('env-eu-old','reg-org','credential-user-a','reg-preset', \
             'sandbox','running','started', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb); \
             INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state, \
             project_spec) \
             VALUES ('env-eu-fork','reg-org','credential-user-a','reg-preset', \
             'sandbox','creating','started', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb); \
             INSERT INTO hosted_snapshots(id,org_id,created_by,source_environment_id,name) \
             VALUES ('snap-eu-old','reg-org','credential-user-a','env-eu-old','eu-snap'); \
             INSERT INTO environment_checkpoints(id,org_id,environment_id,created_by,name) \
             VALUES ('cp-eu-old','reg-org','env-eu-old','credential-user-a','eu-cp'); \
             INSERT INTO environment_fork_captures \
             (id,org_id,source_environment_id,target_environment_id,created_by,state) \
             VALUES ('fc-eu-old','reg-org','env-eu-old','env-eu-fork','credential-user-a','capturing');",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(123).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Existing rows default to ('eu', 'eu-1').
        for (table, id) in [
            ("environments", "env-eu-old"),
            ("hosted_snapshots", "snap-eu-old"),
            ("environment_checkpoints", "cp-eu-old"),
            ("environment_fork_captures", "fc-eu-old"),
        ] {
            let (region, cell_id): (String, String) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT region, cell_id FROM public.{table} WHERE id = $1"
            )))
            .bind(id)
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(
                region == "eu" && cell_id == "eu-1",
                "{table} existing row must default to (eu, eu-1), got ({region}, {cell_id})"
            );
        }

        // Explicit US placement rows insert cleanly on all four tables.
        sqlx::raw_sql(
            "INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state, \
             project_spec,region,cell_id) \
             VALUES ('env-us-1','reg-org','credential-user-a','reg-preset', \
             'sandbox','running','started', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb, \
             'us','us-1'); \
             INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state, \
             project_spec,region,cell_id) \
             VALUES ('env-us-fork','reg-org','credential-user-a','reg-preset', \
             'sandbox','creating','started', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb, \
             'us','us-1'); \
             INSERT INTO hosted_snapshots \
             (id,org_id,created_by,source_environment_id,name,region,cell_id) \
             VALUES ('snap-us-1','reg-org','credential-user-a','env-us-1','us-snap','us','us-1'); \
             INSERT INTO environment_checkpoints \
             (id,org_id,environment_id,created_by,name,region,cell_id) \
             VALUES ('cp-us-1','reg-org','env-us-1','credential-user-a','us-cp','us','us-1'); \
             INSERT INTO environment_fork_captures \
             (id,org_id,source_environment_id,target_environment_id,created_by,state,region,cell_id) \
             VALUES ('fc-us-1','reg-org','env-us-1','env-us-fork','credential-user-a','capturing','us','us-1');",
        )
        .execute(&pool)
        .await?;

        // Normal lifecycle transitions (stop / start / hibernate / resume) keep (region, cell_id).
        sqlx::query(
            "UPDATE environments SET state = 'stopped', desired_state = 'stopped', \
             hibernated_at = now(), hibernate_reason = 'user', \
             hibernate_record = '{}'::jsonb WHERE id = 'env-us-1'",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "UPDATE environments SET state = 'running', desired_state = 'started', \
             hibernated_at = NULL, hibernate_reason = NULL, \
             hibernate_record = NULL WHERE id = 'env-us-1'",
        )
        .execute(&pool)
        .await?;
        let (region, cell_id): (String, String) =
            sqlx::query_as("SELECT region, cell_id FROM environments WHERE id = 'env-us-1'")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(region == "us" && cell_id == "us-1");

        // Malformed region/cell_id are refused by CHECK constraints.
        anyhow::ensure!(
            refused_by_constraint(
                &pool,
                "INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state, \
                 project_spec,region,cell_id) \
                 VALUES ('env-bad-region','reg-org','credential-user-a','reg-preset', \
                 'sandbox','running','started', \
                 '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb, \
                 'US','us-1')",
                "environments_region_check",
            )
            .await?,
            "uppercase region must be refused"
        );
        anyhow::ensure!(
            refused_by_constraint(
                &pool,
                "INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state, \
                 project_spec,region,cell_id) \
                 VALUES ('env-bad-cell','reg-org','credential-user-a','reg-preset', \
                 'sandbox','running','started', \
                 '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb, \
                 'us','')",
                "environments_cell_id_check",
            )
            .await?,
            "empty cell_id must be refused"
        );

        // Mutating region or cell_id is refused on all four tables.
        for (table, id) in [
            ("environments", "env-us-1"),
            ("hosted_snapshots", "snap-us-1"),
            ("environment_checkpoints", "cp-us-1"),
            ("environment_fork_captures", "fc-us-1"),
        ] {
            anyhow::ensure!(
                refused_by_immutable_trigger(
                    &pool,
                    &format!("UPDATE public.{table} SET region = 'eu' WHERE id = '{id}'"),
                )
                .await?,
                "{table}.region must be immutable"
            );
            anyhow::ensure!(
                refused_by_immutable_trigger(
                    &pool,
                    &format!(
                        "UPDATE public.{table} SET cell_id = 'eu-1' WHERE id = '{id}'"
                    ),
                )
                .await?,
                "{table}.cell_id must be immutable"
            );
        }

        // Rollback removes all objects and restores 0122's exact fingerprint.
        sqlx::raw_sql(
            "DROP TRIGGER IF EXISTS environment_fork_captures_region_cell_immutable ON public.environment_fork_captures; \
             DROP TRIGGER IF EXISTS environment_checkpoints_region_cell_immutable ON public.environment_checkpoints; \
             DROP TRIGGER IF EXISTS hosted_snapshots_region_cell_immutable ON public.hosted_snapshots; \
             DROP TRIGGER IF EXISTS environments_region_cell_immutable ON public.environments; \
             DROP FUNCTION IF EXISTS public.codewire_region_cell_immutable(); \
             DROP INDEX IF EXISTS public.idx_hosted_snapshots_org_region; \
             DROP INDEX IF EXISTS public.idx_environments_cell_id; \
             DROP INDEX IF EXISTS public.idx_environments_org_region; \
             ALTER TABLE public.environment_fork_captures DROP COLUMN IF EXISTS cell_id, DROP COLUMN IF EXISTS region; \
             ALTER TABLE public.environment_checkpoints DROP COLUMN IF EXISTS cell_id, DROP COLUMN IF EXISTS region; \
             ALTER TABLE public.hosted_snapshots DROP COLUMN IF EXISTS cell_id, DROP COLUMN IF EXISTS region; \
             ALTER TABLE public.environments DROP COLUMN IF EXISTS cell_id, DROP COLUMN IF EXISTS region;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore 0122's exact schema fingerprint"
        );

        pool.close().await;
        anyhow::Ok(())
    }
    .await;
    let cleanup = db.drop().await;
    result.and(cleanup)
}
