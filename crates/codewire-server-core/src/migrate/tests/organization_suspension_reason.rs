//! Direct organization suspension reason (0164): upgrading from 0163 adds
//! `organizations.suspended_reason`, enforces non-empty bounded reasons only
//! when `suspended_at` is set, relaxes `organizations_suspended_for_check` so
//! direct organization suspensions (`suspended_for IS NULL`) are allowed, and
//! rolls back cleanly to 0163's exact schema fingerprint.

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

async fn refused(pool: &PgPool, sql: &str) -> Option<String> {
    match sqlx::query(sqlx::AssertSqlSafe(sql)).execute(pool).await {
        Ok(_) => None,
        Err(sqlx::Error::Database(error)) => Some(error.constraint().unwrap_or("?").to_owned()),
        Err(error) => Some(error.to_string()),
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn organization_suspension_reason_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(163).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        sqlx::query("INSERT INTO users (id, email) VALUES ('u-org-susp', 'u-org-susp@example.test')")
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) \
             VALUES ('org-susp-test', 'Org Susp Test', 'org-susp-test', 'u-org-susp')",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(164).run(&pool).await?;
        anyhow::ensure!(
            fingerprint(&pool).await? != previous,
            "0164 changes the schema"
        );

        // Direct org suspension with suspended_for = NULL is now allowed.
        anyhow::ensure!(
            refused(
                &pool,
                "UPDATE organizations \
                 SET suspended_at = now(), suspended_by = 'admin', suspended_reason = 'egress abuse' \
                 WHERE id = 'org-susp-test'"
            )
            .await
            .is_none()
        );

        // Blank reason or reason without suspended_at is refused.
        for (sql, constraint) in [
            (
                "UPDATE organizations SET suspended_reason = '   ' WHERE id = 'org-susp-test'",
                "organizations_suspended_reason_check",
            ),
            (
                "UPDATE organizations SET suspended_at = NULL, suspended_by = NULL, suspended_reason = 'stale' WHERE id = 'org-susp-test'",
                "organizations_suspended_reason_check",
            ),
            (
                "UPDATE organizations SET suspended_at = NULL, suspended_by = NULL, suspended_reason = NULL, suspended_for = 'u-org-susp' WHERE id = 'org-susp-test'",
                "organizations_suspended_for_check",
            ),
        ] {
            let refusal = refused(&pool, sql).await;
            anyhow::ensure!(refusal.as_deref() == Some(constraint), "{sql}: {refusal:?}");
        }

        // Rollback restores 0163's exact schema fingerprint.
        sqlx::query(
            "UPDATE organizations SET suspended_at = NULL, suspended_by = NULL, \
             suspended_reason = NULL, suspended_for = NULL WHERE id = 'org-susp-test'",
        )
        .execute(&pool)
        .await?;
        sqlx::query("ALTER TABLE public.organizations DROP COLUMN suspended_reason")
            .execute(&pool)
            .await?;
        sqlx::query("ALTER TABLE public.organizations DROP CONSTRAINT organizations_suspended_for_check")
            .execute(&pool)
            .await?;
        sqlx::query(
            "ALTER TABLE public.organizations ADD CONSTRAINT organizations_suspended_for_check \
             CHECK ((suspended_for IS NULL) = (suspended_at IS NULL))",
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
