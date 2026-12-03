//! gVisor environments opt-in and constraints (0082, #6935): an upgrade from
//! 0081 leaves every existing organization out, a new organization starts out
//! too, `gvisor` environments pair `isolation_tier = 'gvisor'` with
//! `runtime_profile = 'gvisor'`, `systemd_workspace` is refused on `gvisor`,
//! and rollback restores the 0081 schema fingerprint.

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
async fn organization_gvisor_upgrade_enforces_constraints_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(81).run(&mut connection).await?;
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
        anyhow::ensure!(organizations > 0, "the upgrade needs existing organizations");

        through(82).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);
        let existing: Vec<(String, bool)> = sqlx::query_as(
            "SELECT id, gvisor_environments_enabled FROM organizations ORDER BY id",
        )
        .fetch_all(&pool)
        .await?;
        anyhow::ensure!(
            existing.len() as i64 == organizations && existing.iter().all(|(_, enabled)| !enabled),
            "an existing organization is opted in: {existing:?}"
        );

        // New organizations default to false and reject NULL.
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) \
             VALUES ('gvisor-new-org','New','gvisor-new-org','credential-user-a');",
        )
        .execute(&pool)
        .await?;
        let enabled: bool = sqlx::query_scalar(
            "SELECT gvisor_environments_enabled FROM organizations WHERE id='gvisor-new-org'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(!enabled);
        let null = sqlx::query(
            "UPDATE organizations SET gvisor_environments_enabled=NULL WHERE id='gvisor-new-org'",
        )
        .execute(&pool)
        .await
        .expect_err("the opt-in is never null");
        anyhow::ensure!(
            null.as_database_error()
                .and_then(|error| error.code())
                .as_deref()
                == Some("23502")
        );

        // A gvisor environment gets runtime_profile='gvisor' (even from the
        // default trigger) and forbids mismatched profile or systemd_workspace.
        sqlx::raw_sql(
            "INSERT INTO environments(id,org_id,created_by,type,isolation_tier,project_spec) \
             VALUES ('gvisor-env-1','gvisor-new-org','credential-user-a','sandbox','gvisor','{}'::jsonb);",
        )
        .execute(&pool)
        .await?;
        let recorded: (String, String) = sqlx::query_as(
            "SELECT isolation_tier, runtime_profile FROM environments WHERE id='gvisor-env-1'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(recorded == ("gvisor".into(), "gvisor".into()));

        let mismatched = sqlx::raw_sql(
            "INSERT INTO environments(id,org_id,created_by,type,isolation_tier,runtime_profile,project_spec) \
             VALUES ('gvisor-env-bad','gvisor-new-org','credential-user-a','sandbox','standard','gvisor','{}'::jsonb);",
        )
        .execute(&pool)
        .await
        .expect_err("standard tier must not use gvisor runtime_profile");
        anyhow::ensure!(
            mismatched
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref()
                == Some("23514")
        );

        let systemd_gvisor = sqlx::raw_sql(
            "INSERT INTO environments(id,org_id,created_by,type,isolation_tier,runtime_profile,systemd_workspace,project_spec) \
             VALUES ('gvisor-env-systemd','gvisor-new-org','credential-user-a','sandbox','gvisor','gvisor',true,'{}'::jsonb);",
        )
        .execute(&pool)
        .await
        .expect_err("systemd workspace must be refused on gvisor");
        anyhow::ensure!(
            systemd_gvisor
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref()
                == Some("23514")
        );

        // Billing tiers table accepts runtime_tier='gvisor'.
        sqlx::raw_sql(
            "INSERT INTO environment_usage_billing_tiers(org_id,billing_period_start,runtime_tier) \
             VALUES ('gvisor-new-org','2026-12-01','gvisor');",
        )
        .execute(&pool)
        .await?;

        // Rollback restores the exact 0081 schema fingerprint.
        sqlx::raw_sql(
            r#"
            DELETE FROM environment_usage_billing_tiers WHERE org_id='gvisor-new-org';
            DELETE FROM environments WHERE id='gvisor-env-1';
            DELETE FROM organizations WHERE id='gvisor-new-org';
            ALTER TABLE ONLY public.organizations DROP COLUMN gvisor_environments_enabled;
            ALTER TABLE ONLY public.environments
                DROP CONSTRAINT environments_isolation_tier_check,
                ADD CONSTRAINT environments_isolation_tier_check CHECK (
                    isolation_tier = ANY (ARRAY['standard'::text, 'confidential'::text])
                );
            ALTER TABLE ONLY public.environment_usage_billing_tiers
                DROP CONSTRAINT environment_usage_billing_tiers_runtime_tier_check,
                ADD CONSTRAINT environment_usage_billing_tiers_runtime_tier_check CHECK (
                    runtime_tier = ANY (ARRAY['standard'::text, 'confidential'::text])
                );
            ALTER TABLE ONLY public.environments
                DROP CONSTRAINT environments_runtime_profile_check,
                ADD CONSTRAINT environments_runtime_profile_check CHECK (
                    runtime_profile IN ('commodity', 'standard', 'confidential', 'runc', 'none', '')
                    AND (isolation_tier <> 'confidential' OR runtime_profile = 'confidential')
                    AND (NOT systemd_workspace OR runtime_profile IN ('commodity', 'standard'))
                );
            CREATE OR REPLACE FUNCTION public.codewire_environment_runtime_profile_default() RETURNS trigger
                LANGUAGE plpgsql
                SET search_path TO 'pg_catalog', 'pg_temp'
                AS $$
            BEGIN
                IF NEW.isolation_tier = 'confidential' AND NEW.runtime_profile = 'commodity' THEN
                    NEW.runtime_profile := 'confidential';
                ELSIF NEW.systemd_runtime_profile IS NOT NULL AND NEW.runtime_profile = 'commodity' THEN
                    NEW.runtime_profile := NEW.systemd_runtime_profile;
                END IF;
                RETURN NEW;
            END;
            $$;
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
