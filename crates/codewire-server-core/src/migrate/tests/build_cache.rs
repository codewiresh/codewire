//! Build cache control-plane schema (0124, #5935; docs/dev/BUILD-CACHE.md):
//! upgrading from 0123 adds `cache_org_configs` and `cache_oidc_rules`,
//! enforces check constraints and uniqueness, cascades on organization delete,
//! and rolls back cleanly to 0123's exact schema fingerprint.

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
async fn build_cache_upgrade_enforces_checks_cascades_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(123).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) \
             VALUES ('cache-org','Cache Org','cache-org','credential-user-a');",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(124).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Default org config inserts with cache disabled and policy_version = 1.
        sqlx::query("INSERT INTO cache_org_configs (org_id) VALUES ('cache-org')")
            .execute(&pool)
            .await?;
        let (enabled, policy_version): (bool, i64) = sqlx::query_as(
            "SELECT enabled, policy_version FROM cache_org_configs WHERE org_id = 'cache-org'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(!enabled && policy_version == 1);

        // Valid OIDC rule inserts cleanly.
        sqlx::query(
            "INSERT INTO cache_oidc_rules \
             (id, org_id, priority, name, issuer, match_claims, read_scopes, write_scope_template, created_by) \
             VALUES ('rule-1', 'cache-org', 10, 'main-ci', 'https://token.actions.githubusercontent.com', \
                     '{\"repository\":\"org/repo\",\"ref\":\"refs/heads/main\",\"event_name\":\"push\"}'::jsonb, \
                     ARRAY['main'], 'main', 'credential-user-a')",
        )
        .execute(&pool)
        .await?;

        // Duplicate (org_id, name) is refused.
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO cache_oidc_rules \
                 (id, org_id, priority, name, issuer, created_by) \
                 VALUES ('rule-2', 'cache-org', 20, 'main-ci', 'https://token.actions.githubusercontent.com', 'credential-user-a')",
                "cache_oidc_rules_org_name_key",
            )
            .await?
        );

        // Non-https issuer is refused.
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO cache_oidc_rules \
                 (id, org_id, priority, name, issuer, created_by) \
                 VALUES ('rule-3', 'cache-org', 20, 'http-rule', 'http://insecure.example', 'credential-user-a')",
                "cache_oidc_rules_issuer_https",
            )
            .await?
        );

        // Deleting the organization cascades both tables.
        sqlx::query("DELETE FROM organizations WHERE id = 'cache-org'")
            .execute(&pool)
            .await?;
        let remaining_configs: i64 =
            sqlx::query_scalar("SELECT count(*) FROM cache_org_configs WHERE org_id = 'cache-org'")
                .fetch_one(&pool)
                .await?;
        let remaining_rules: i64 =
            sqlx::query_scalar("SELECT count(*) FROM cache_oidc_rules WHERE org_id = 'cache-org'")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(remaining_configs == 0 && remaining_rules == 0);

        // Rollback SQL restores 0123's exact schema fingerprint.
        sqlx::raw_sql(
            "DROP INDEX public.cache_oidc_rules_org_issuer_idx; \
             DROP INDEX public.cache_oidc_rules_org_priority_idx; \
             DROP TABLE public.cache_oidc_rules; \
             DROP TABLE public.cache_org_configs;",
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
