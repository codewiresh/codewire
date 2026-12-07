//! Cached card-on-file state on organizations (0103, #7338): upgrading from
//! 0102 leaves every existing organization at `has_payment_method = false`, new
//! organizations default to `false`, NULL is refused, toggling works, and
//! rollback drops the column and restores the exact 0102 schema fingerprint.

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

#[derive(Debug, sqlx::FromRow)]
struct OrgPaymentMethodRow {
    id: String,
    has_payment_method: bool,
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn organization_has_payment_method_upgrade_defaults_false_and_rolls_back()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(102).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        let previous = fingerprint(&pool).await?;
        let organizations: i64 = sqlx::query_scalar("SELECT count(*) FROM organizations")
            .fetch_one(&pool)
            .await?;
        anyhow::ensure!(
            organizations > 0,
            "the upgrade needs existing organizations"
        );

        through(103).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);
        let existing: Vec<OrgPaymentMethodRow> =
            sqlx::query_as("SELECT id, has_payment_method FROM organizations ORDER BY id")
                .fetch_all(&pool)
                .await?;
        anyhow::ensure!(
            i64::try_from(existing.len()).unwrap_or(0) == organizations
                && existing
                    .iter()
                    .all(|row| !row.id.is_empty() && !row.has_payment_method),
            "existing organizations must default to has_payment_method = false: {existing:?}"
        );

        // New organizations default to false and reject NULL.
        sqlx::raw_sql(
            "INSERT INTO organizations(id, name, slug, created_by) \
             VALUES ('pm-new-org', 'New PM Org', 'pm-new-org', 'credential-user-a');",
        )
        .execute(&pool)
        .await?;
        let has_pm: bool = sqlx::query_scalar(
            "SELECT has_payment_method FROM organizations WHERE id = 'pm-new-org'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(!has_pm);

        sqlx::query("UPDATE organizations SET has_payment_method = true WHERE id = 'pm-new-org'")
            .execute(&pool)
            .await?;
        let has_pm_after: bool = sqlx::query_scalar(
            "SELECT has_payment_method FROM organizations WHERE id = 'pm-new-org'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(has_pm_after);

        let null_err = sqlx::query(
            "UPDATE organizations SET has_payment_method = NULL WHERE id = 'pm-new-org'",
        )
        .execute(&pool)
        .await
        .expect_err("has_payment_method must never be NULL");
        anyhow::ensure!(
            null_err
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref()
                == Some("23502")
        );

        // Rollback drops the column and restores the exact 0102 schema fingerprint.
        sqlx::raw_sql(
            r#"
            DELETE FROM organizations WHERE id = 'pm-new-org';
            ALTER TABLE ONLY public.organizations DROP COLUMN has_payment_method;
            "#,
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
