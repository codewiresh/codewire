//! Capacity-gated cloud activation (0079, docs/journeys/onboarding.md):
//! existing enabled users and existing organizations are backfilled with
//! `cloud_activated_at`, disabled users stay unactivated, `pending_plan` only
//! accepts `payg`/`pro`/`max`, activation updates emit `credit_changes`, and
//! rollback restores the pre-0079 schema fingerprint.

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

fn constraint(error: &sqlx::Error) -> Option<&str> {
    error
        .as_database_error()
        .and_then(|error| error.constraint())
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn cloud_activation_upgrade_backfills_existing_enforces_pending_plan_and_rolls_back()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(78).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&db.url)
            .await?;

        sqlx::raw_sql(
            "INSERT INTO users(id, email, enabled) VALUES \
               ('existing-enabled', 'enabled@example.test', true), \
               ('existing-disabled', 'disabled@example.test', false); \
             INSERT INTO organizations(id, name, slug, created_by) \
             VALUES ('existing-org', 'Existing Org', 'existing-org', 'existing-enabled');",
        )
        .execute(&pool)
        .await?;

        let previous = fingerprint(&pool).await?;
        through(79).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let enabled_activated: bool = sqlx::query_scalar(
            "SELECT cloud_activated_at IS NOT NULL FROM users WHERE id = 'existing-enabled'",
        )
        .fetch_one(&pool)
        .await?;
        let disabled_activated: bool = sqlx::query_scalar(
            "SELECT cloud_activated_at IS NOT NULL FROM users WHERE id = 'existing-disabled'",
        )
        .fetch_one(&pool)
        .await?;
        let org_activated: bool = sqlx::query_scalar(
            "SELECT cloud_activated_at IS NOT NULL FROM organizations WHERE id = 'existing-org'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(enabled_activated, "existing enabled user must be backfilled");
        anyhow::ensure!(
            !disabled_activated,
            "existing disabled user must remain unactivated"
        );
        anyhow::ensure!(org_activated, "existing org must be backfilled");

        sqlx::query(
            "INSERT INTO users(id, email, enabled) VALUES ('waiting-user', 'waiting@example.test', true)",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO organizations(id, name, slug, created_by) \
             VALUES ('waiting-org', 'Waiting Org', 'waiting-org', 'waiting-user')",
        )
        .execute(&pool)
        .await?;

        let bad_plan = sqlx::query(
            "UPDATE organizations SET pending_plan = 'enterprise' WHERE id = 'waiting-org'",
        )
        .execute(&pool)
        .await
        .expect_err("invalid pending_plan must fail check constraint");
        anyhow::ensure!(
            constraint(&bad_plan) == Some("organizations_pending_plan_check"),
            "{bad_plan}"
        );

        let mut listener = sqlx::postgres::PgListener::connect_with(&pool).await?;
        listener.listen("credit_changes").await?;
        sqlx::query(
            "UPDATE organizations SET pending_plan = 'max', cloud_activated_at = now() \
             WHERE id = 'waiting-org'",
        )
        .execute(&pool)
        .await?;
        let notification =
            tokio::time::timeout(std::time::Duration::from_secs(5), listener.recv()).await??;
        anyhow::ensure!(
            notification.payload() == "waiting-org",
            "expected waiting-org notification, got {}",
            notification.payload()
        );
        drop(listener);

        sqlx::raw_sql(
            "DROP TRIGGER organizations_cloud_activation_changes ON public.organizations; \
             DROP FUNCTION public.codewire_notify_org_activation_change(); \
             DROP INDEX public.organizations_waiting_activation_idx; \
             DROP INDEX public.users_waiting_activation_idx; \
             ALTER TABLE public.organizations \
               DROP CONSTRAINT organizations_pending_plan_check, \
               DROP COLUMN pending_plan, \
               DROP COLUMN cloud_activated_at; \
             ALTER TABLE public.users DROP COLUMN cloud_activated_at;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore pre-0079 schema fingerprint"
        );
        pool.close().await;
        anyhow::Ok(())
    }
    .await;
    let cleanup = db.drop().await;
    result.and(cleanup)
}
