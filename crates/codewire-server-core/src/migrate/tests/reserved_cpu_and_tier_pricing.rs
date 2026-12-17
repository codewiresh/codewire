//! Per-VM Reserved CPU and per-tier vCPU pricing (0133): upgrading from 0132
//! adds `environments.dedicated_cpu` defaulting to `false`, allows
//! `runtime_tier = 'reserved'` in `environment_usage_billing_tiers`, adds the
//! three tier-specific vCPU rate columns on `billing_rate_cards`, updates
//! `regular` and `discounted` to the per-tier schedule, and rolls back cleanly
//! to the exact 0132 schema fingerprint.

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
async fn reserved_cpu_and_tier_pricing_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(132).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        through(133).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let rows: Vec<(String, i64, i64, i64, i64, i64, i64)> = sqlx::query_as(
            "SELECT rate_card, cpu_nano_eur_per_vcpu_hour, \
                    gvisor_cpu_nano_eur_per_vcpu_hour, \
                    reserved_cpu_nano_eur_per_vcpu_hour, \
                    confidential_cpu_nano_eur_per_vcpu_hour, \
                    memory_nano_eur_per_gib_hour, \
                    disk_nano_eur_per_gib_hour \
               FROM billing_rate_cards ORDER BY rate_card",
        )
        .fetch_all(&pool)
        .await?;
        anyhow::ensure!(
            rows == vec![
                (
                    "discounted".to_owned(),
                    5_000_000,
                    2_500_000,
                    17_500_000,
                    27_500_000,
                    2_500_000,
                    50_000,
                ),
                (
                    "regular".to_owned(),
                    10_000_000,
                    5_000_000,
                    35_000_000,
                    55_000_000,
                    5_000_000,
                    100_000,
                ),
                ("unlimited".to_owned(), 0, 0, 0, 0, 0, 0),
            ],
            "unexpected rate cards after 0133: {rows:?}"
        );

        let err = sqlx::query(
            "UPDATE billing_rate_cards \
             SET reserved_cpu_nano_eur_per_vcpu_hour = 1 \
             WHERE rate_card = 'unlimited'",
        )
        .execute(&pool)
        .await
        .expect_err("unlimited must reject non-zero reserved CPU rate");
        anyhow::ensure!(
            err.to_string()
                .contains("billing_rate_cards_unlimited_charges_nothing_check"),
            "unexpected error: {err}"
        );

        sqlx::raw_sql(
            "ALTER TABLE ONLY public.environments DROP COLUMN dedicated_cpu; \
             ALTER TABLE ONLY public.environment_usage_billing_tiers \
                 DROP CONSTRAINT environment_usage_billing_tiers_runtime_tier_check, \
                 ADD CONSTRAINT environment_usage_billing_tiers_runtime_tier_check CHECK ( \
                     runtime_tier = ANY (ARRAY['standard'::text, 'confidential'::text, 'gvisor'::text]) \
                 ); \
             ALTER TABLE ONLY public.billing_rate_cards \
                 DROP CONSTRAINT billing_rate_cards_unlimited_charges_nothing_check, \
                 DROP COLUMN gvisor_cpu_nano_eur_per_vcpu_hour, \
                 DROP COLUMN reserved_cpu_nano_eur_per_vcpu_hour, \
                 DROP COLUMN confidential_cpu_nano_eur_per_vcpu_hour, \
                 ADD CONSTRAINT billing_rate_cards_unlimited_charges_nothing_check CHECK ( \
                     rate_card <> 'unlimited' \
                     OR (cpu_nano_eur_per_vcpu_hour = 0 \
                         AND memory_nano_eur_per_gib_hour = 0 \
                         AND disk_nano_eur_per_gib_hour = 0 \
                         AND parked_storage_nano_eur_per_gib_hour = 0) \
                 );",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore exact 0132 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    let drop_result = db.drop().await;
    result?;
    drop_result
}
