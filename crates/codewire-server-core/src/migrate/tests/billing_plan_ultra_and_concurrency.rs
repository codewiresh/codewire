//! Ultra $500/month billing plan and raised Pay as you go / Pro concurrency
//! limits (0105, #7412): upgrading from 0104 adds the `ultra` row, updates
//! `payg` (3 -> 10) and `pro` (10 -> 50) concurrency caps, permits `ultra` in
//! `organizations.pending_plan`, rejects unknown plan keys, and rollback
//! restores the exact 0104 schema fingerprint.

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

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct PlanRow {
    plan_key: String,
    display_name: String,
    monthly_price_cents: i32,
    included_compute_nano_usd: i64,
    max_concurrent_sandboxes: Option<i32>,
    max_vcpu: i32,
    max_memory_gib: i32,
    max_disk_gib: i32,
    max_team_members: Option<i32>,
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn billing_plan_ultra_and_concurrency_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(104).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        let previous = fingerprint(&pool).await?;

        through(105).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let plans: Vec<PlanRow> = sqlx::query_as(
            "SELECT plan_key, display_name, monthly_price_cents, included_compute_nano_usd, \
                    max_concurrent_sandboxes, max_vcpu, max_memory_gib, max_disk_gib, \
                    max_team_members \
             FROM billing_plan_definitions ORDER BY plan_key",
        )
        .fetch_all(&pool)
        .await?;
        anyhow::ensure!(
            plans
                == vec![
                    PlanRow {
                        plan_key: "max".to_owned(),
                        display_name: "Max".to_owned(),
                        monthly_price_cents: 10_000,
                        included_compute_nano_usd: 250_000_000_000,
                        max_concurrent_sandboxes: None,
                        max_vcpu: 16,
                        max_memory_gib: 32,
                        max_disk_gib: 200,
                        max_team_members: None,
                    },
                    PlanRow {
                        plan_key: "payg".to_owned(),
                        display_name: "Pay as you go".to_owned(),
                        monthly_price_cents: 0,
                        included_compute_nano_usd: 0,
                        max_concurrent_sandboxes: Some(10),
                        max_vcpu: 8,
                        max_memory_gib: 16,
                        max_disk_gib: 100,
                        max_team_members: Some(1),
                    },
                    PlanRow {
                        plan_key: "pro".to_owned(),
                        display_name: "Pro".to_owned(),
                        monthly_price_cents: 4_000,
                        included_compute_nano_usd: 100_000_000_000,
                        max_concurrent_sandboxes: Some(50),
                        max_vcpu: 8,
                        max_memory_gib: 16,
                        max_disk_gib: 100,
                        max_team_members: Some(5),
                    },
                    PlanRow {
                        plan_key: "ultra".to_owned(),
                        display_name: "Ultra".to_owned(),
                        monthly_price_cents: 50_000,
                        included_compute_nano_usd: 1_250_000_000_000,
                        max_concurrent_sandboxes: None,
                        max_vcpu: 16,
                        max_memory_gib: 32,
                        max_disk_gib: 200,
                        max_team_members: None,
                    },
                ],
            "unexpected plan catalog after 0105: {plans:?}"
        );

        // Waiting organizations can reserve 'ultra' as pending_plan, and unknown
        // keys are still refused by both CHECK constraints.
        sqlx::query(
            "UPDATE organizations SET pending_plan = 'ultra' WHERE id = 'credential-org-a'",
        )
        .execute(&pool)
        .await?;
        let reserved: Option<String> =
            sqlx::query_scalar("SELECT pending_plan FROM organizations WHERE id = 'credential-org-a'")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(reserved.as_deref() == Some("ultra"));

        let bad_pending = sqlx::query(
            "UPDATE organizations SET pending_plan = 'enterprise' WHERE id = 'credential-org-a'",
        )
        .execute(&pool)
        .await
        .expect_err("unknown pending_plan must be rejected");
        anyhow::ensure!(
            bad_pending
                .to_string()
                .contains("organizations_pending_plan_check"),
            "unexpected error: {bad_pending}"
        );

        let bad_plan = sqlx::query(
            "INSERT INTO billing_plan_definitions \
               (plan_key, display_name, monthly_price_cents, included_compute_nano_usd, \
                max_vcpu, max_memory_gib, max_disk_gib) \
             VALUES ('enterprise', 'Enterprise', 100000, 0, 16, 32, 200)",
        )
        .execute(&pool)
        .await
        .expect_err("unknown plan_key must be rejected");
        anyhow::ensure!(
            bad_plan
                .to_string()
                .contains("billing_plan_definitions_plan_key_check"),
            "unexpected error: {bad_plan}"
        );

        // Rollback removes 'ultra', restores payg/pro concurrency limits, and
        // restores the exact 0104 schema fingerprint.
        sqlx::raw_sql(
            "UPDATE organizations SET pending_plan = NULL WHERE pending_plan = 'ultra'; \
             ALTER TABLE ONLY public.organizations \
                 DROP CONSTRAINT organizations_pending_plan_check, \
                 ADD CONSTRAINT organizations_pending_plan_check \
                     CHECK (pending_plan IS NULL OR pending_plan IN ('payg', 'pro', 'max')); \
             DELETE FROM public.billing_plan_definitions WHERE plan_key = 'ultra'; \
             UPDATE public.billing_plan_definitions SET max_concurrent_sandboxes = 3 WHERE plan_key = 'payg'; \
             UPDATE public.billing_plan_definitions SET max_concurrent_sandboxes = 10 WHERE plan_key = 'pro'; \
             ALTER TABLE ONLY public.billing_plan_definitions \
                 DROP CONSTRAINT billing_plan_definitions_plan_key_check, \
                 ADD CONSTRAINT billing_plan_definitions_plan_key_check \
                     CHECK (plan_key IN ('payg', 'pro', 'max'));",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore pre-0105 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    let drop_result = db.drop().await;
    result?;
    drop_result
}
