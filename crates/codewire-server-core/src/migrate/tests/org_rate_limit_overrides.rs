//! Per-organization rate limit overrides (0167): upgrading from 0166 adds
//! `org_rate_limit_overrides` with foreign-key cascade on `organizations(id)`,
//! enforces name and non-negative count constraints, preserves existing rows,
//! and rolls back cleanly to 0166's exact schema fingerprint.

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
async fn org_rate_limit_overrides_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(166).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id, name, slug, created_by) \
             VALUES ('org-rl-mig', 'Org RL Mig', 'org-rl-mig', 'credential-user-a');",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(167).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Valid org override inserts and reads back cleanly.
        sqlx::query(
            "INSERT INTO org_rate_limit_overrides (org_id, name, max_requests, updated_by) \
             VALUES ('org-rl-mig', 'sandbox_create', 250, 'admin-1')",
        )
        .execute(&pool)
        .await?;
        let max_requests: i32 = sqlx::query_scalar(
            "SELECT max_requests FROM org_rate_limit_overrides \
              WHERE org_id = 'org-rl-mig' AND name = 'sandbox_create'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(max_requests == 250);

        // Zero is allowed (blocks the action); negative counts are rejected.
        sqlx::query(
            "INSERT INTO org_rate_limit_overrides (org_id, name, max_requests, updated_by) \
             VALUES ('org-rl-mig', 'sandbox_start', 0, 'admin-1')",
        )
        .execute(&pool)
        .await?;
        let err = sqlx::query(
            "INSERT INTO org_rate_limit_overrides (org_id, name, max_requests, updated_by) \
             VALUES ('org-rl-mig', 'sandbox_create_hourly', -1, 'admin-1')",
        )
        .execute(&pool)
        .await
        .expect_err("negative max_requests must be rejected");
        anyhow::ensure!(
            err.to_string()
                .contains("org_rate_limit_overrides_max_requests_check"),
            "unexpected error: {err}"
        );

        // Invalid limit names are rejected.
        let err = sqlx::query(
            "INSERT INTO org_rate_limit_overrides (org_id, name, max_requests, updated_by) \
             VALUES ('org-rl-mig', 'Bad-Name', 10, 'admin-1')",
        )
        .execute(&pool)
        .await
        .expect_err("invalid limit name must be rejected");
        anyhow::ensure!(
            err.to_string()
                .contains("org_rate_limit_overrides_name_check"),
            "unexpected error: {err}"
        );

        // Deleting the organization cascades its rate-limit overrides.
        sqlx::query("DELETE FROM organizations WHERE id = 'org-rl-mig'")
            .execute(&pool)
            .await?;
        let remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM org_rate_limit_overrides WHERE org_id = 'org-rl-mig'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(remaining == 0, "deleting org must cascade overrides");

        // Rollback restores exact 0166 schema fingerprint.
        sqlx::raw_sql("DROP TABLE public.org_rate_limit_overrides;")
            .execute(&pool)
            .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore exact 0166 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    let drop_result = db.drop().await;
    result?;
    drop_result
}
