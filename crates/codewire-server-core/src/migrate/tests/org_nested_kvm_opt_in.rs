//! Per-organization hosted Metal V2 nested KVM opt-in (0169): upgrading from
//! 0168 leaves every existing organization at `nested_kvm_enabled = false`, new
//! organizations default to `false`, NULL is refused, toggling works, and
//! rollback drops the column and restores the exact 0168 schema fingerprint.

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
struct OrgNestedKvmRow {
    id: String,
    nested_kvm_enabled: bool,
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn org_nested_kvm_opt_in_upgrade_defaults_false_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(168).run(&mut connection).await?;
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

        through(169).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);
        let existing: Vec<OrgNestedKvmRow> =
            sqlx::query_as("SELECT id, nested_kvm_enabled FROM organizations ORDER BY id")
                .fetch_all(&pool)
                .await?;
        anyhow::ensure!(
            i64::try_from(existing.len()).unwrap_or(0) == organizations
                && existing
                    .iter()
                    .all(|row| !row.id.is_empty() && !row.nested_kvm_enabled),
            "existing organizations must default to nested_kvm_enabled = false: {existing:?}"
        );

        sqlx::raw_sql(
            "INSERT INTO organizations(id, name, slug, created_by) \
             VALUES ('nested-kvm-new-org', 'New Nested KVM Org', 'nested-kvm-new-org', 'credential-user-a');",
        )
        .execute(&pool)
        .await?;
        let enabled: bool = sqlx::query_scalar(
            "SELECT nested_kvm_enabled FROM organizations WHERE id = 'nested-kvm-new-org'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(!enabled);

        let null_err = sqlx::query(
            "UPDATE organizations SET nested_kvm_enabled = NULL WHERE id = 'nested-kvm-new-org'",
        )
        .execute(&pool)
        .await;
        anyhow::ensure!(null_err.is_err(), "NULL nested_kvm_enabled must be refused");

        sqlx::query(
            "UPDATE organizations SET nested_kvm_enabled = true WHERE id = 'nested-kvm-new-org'",
        )
        .execute(&pool)
        .await?;
        let enabled_after: bool = sqlx::query_scalar(
            "SELECT nested_kvm_enabled FROM organizations WHERE id = 'nested-kvm-new-org'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(enabled_after);

        sqlx::raw_sql("ALTER TABLE public.organizations DROP COLUMN nested_kvm_enabled;")
            .execute(&pool)
            .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore exact 0168 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
