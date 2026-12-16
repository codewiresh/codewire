//! Time-bounded (JIT) sandbox identity group grants (0121, #7467;
//! docs/dev/SANDBOX-IDENTITY.md, "Groups"): upgrading from 0120 keeps existing
//! environments and permanent groups, adds `environment_identity_group_grants`
//! and `audit_logs_identity_org_timestamp_idx`, enforces `expires_at >
//! granted_at`, cascades on environment delete, and rolls back cleanly to
//! 0120's exact schema fingerprint.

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
async fn identity_group_grants_upgrade_enforces_checks_cascades_and_rolls_back()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(120).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) \
             VALUES ('jit-org','Org','jit-org','credential-user-a'); \
             INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
             VALUES ('jit-preset','jit-org','P','p', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb); \
             INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state, \
             project_spec) \
             VALUES ('jit-env','jit-org','credential-user-a','jit-preset', \
             'sandbox','running','started', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb); \
             INSERT INTO environment_identity_groups(environment_id,groups,version,updated_by) \
             VALUES ('jit-env', ARRAY['data-readers'], 1, 'credential-user-a');",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(121).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Existing permanent groups survive untouched.
        let permanent: Vec<String> = sqlx::query_scalar(
            "SELECT groups FROM environment_identity_groups WHERE environment_id = 'jit-env'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(permanent == ["data-readers"]);

        // Valid expiring grant inserts cleanly.
        sqlx::query(
            "INSERT INTO environment_identity_group_grants \
             (environment_id, group_name, granted_by, granted_at, expires_at) \
             VALUES ('jit-env', 'k8s-dev-admin', 'credential-user-a', \
                     '2026-12-13T10:00:00Z', '2026-12-13T12:00:00Z')",
        )
        .execute(&pool)
        .await?;

        // Duplicate (environment_id, group_name) is refused by PK.
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO environment_identity_group_grants \
                 (environment_id, group_name, granted_by, granted_at, expires_at) \
                 VALUES ('jit-env', 'k8s-dev-admin', 'credential-user-a', \
                         '2026-12-13T10:00:00Z', '2026-12-13T13:00:00Z')",
                "environment_identity_group_grants_pkey",
            )
            .await?,
            "duplicate grant PK must be refused"
        );

        // Expiry at or before granted_at is refused.
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO environment_identity_group_grants \
                 (environment_id, group_name, granted_by, granted_at, expires_at) \
                 VALUES ('jit-env', 'bad-expiry', 'credential-user-a', \
                         '2026-12-13T10:00:00Z', '2026-12-13T10:00:00Z')",
                "environment_identity_group_grants_expires_after_grant",
            )
            .await?,
            "expires_at == granted_at must be refused"
        );

        // Unknown environment is refused by FK.
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO environment_identity_group_grants \
                 (environment_id, group_name, granted_by, granted_at, expires_at) \
                 VALUES ('no-such-env', 'k8s-dev-admin', 'credential-user-a', \
                         '2026-12-13T10:00:00Z', '2026-12-13T12:00:00Z')",
                "environment_identity_group_grants_environment_fkey",
            )
            .await?,
            "unknown environment FK must be refused"
        );

        // Deleting the environment cascades to its expiring grants.
        sqlx::query("DELETE FROM environments WHERE id = 'jit-env'")
            .execute(&pool)
            .await?;
        let remaining: i64 =
            sqlx::query_scalar("SELECT count(*) FROM environment_identity_group_grants")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(remaining == 0, "grants must cascade on environment delete");

        // Documented rollback restores 0120's exact schema fingerprint.
        sqlx::raw_sql(
            "DROP INDEX public.audit_logs_identity_org_timestamp_idx; \
             DROP TABLE public.environment_identity_group_grants;",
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
