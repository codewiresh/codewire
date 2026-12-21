//! Codewire Cache Slice 3 GiB-hour overage billing (0158, #7880): upgrading
//! from 0157 adds `billing_plan_definitions.included_cache_storage_gib`,
//! `billing_rate_cards.cache_storage_nano_eur_per_gib_hour`, and
//! `cache_storage_billing_watermarks`, seeds per-plan quotas and rate cards,
//! enforces constraints and org-delete cascade, and rolls back cleanly to
//! 0157's exact schema fingerprint.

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
struct PlanCacheQuotaRow {
    plan_key: String,
    included_cache_storage_gib: i32,
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct RateCardCacheRow {
    rate_card: String,
    cache_storage_nano_eur_per_gib_hour: i64,
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn cache_storage_billing_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(157).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id, name, slug, created_by) \
             VALUES ('cache-bill-org', 'Cache Bill Org', 'cache-bill-org', 'credential-user-a');",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(158).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let plans: Vec<PlanCacheQuotaRow> = sqlx::query_as(
            "SELECT plan_key, included_cache_storage_gib \
               FROM billing_plan_definitions ORDER BY plan_key",
        )
        .fetch_all(&pool)
        .await?;
        anyhow::ensure!(
            plans
                == vec![
                    PlanCacheQuotaRow {
                        plan_key: "max".to_owned(),
                        included_cache_storage_gib: 50,
                    },
                    PlanCacheQuotaRow {
                        plan_key: "payg".to_owned(),
                        included_cache_storage_gib: 10,
                    },
                    PlanCacheQuotaRow {
                        plan_key: "pro".to_owned(),
                        included_cache_storage_gib: 25,
                    },
                    PlanCacheQuotaRow {
                        plan_key: "ultra".to_owned(),
                        included_cache_storage_gib: 100,
                    },
                ],
            "unexpected plan cache quotas after 0158: {plans:?}"
        );

        let cards: Vec<RateCardCacheRow> = sqlx::query_as(
            "SELECT rate_card, cache_storage_nano_eur_per_gib_hour \
               FROM billing_rate_cards ORDER BY rate_card",
        )
        .fetch_all(&pool)
        .await?;
        anyhow::ensure!(
            cards
                == vec![
                    RateCardCacheRow {
                        rate_card: "discounted".to_owned(),
                        cache_storage_nano_eur_per_gib_hour: 50_000,
                    },
                    RateCardCacheRow {
                        rate_card: "regular".to_owned(),
                        cache_storage_nano_eur_per_gib_hour: 100_000,
                    },
                    RateCardCacheRow {
                        rate_card: "unlimited".to_owned(),
                        cache_storage_nano_eur_per_gib_hour: 0,
                    },
                ],
            "unexpected rate cards after 0158: {cards:?}"
        );

        let err = sqlx::query(
            "UPDATE billing_rate_cards \
             SET cache_storage_nano_eur_per_gib_hour = 1 \
             WHERE rate_card = 'unlimited'",
        )
        .execute(&pool)
        .await
        .expect_err("unlimited must reject non-zero cache storage rate");
        anyhow::ensure!(
            err.to_string()
                .contains("billing_rate_cards_unlimited_charges_nothing_check"),
            "unexpected error: {err}"
        );

        let err = sqlx::query(
            "UPDATE billing_plan_definitions \
             SET included_cache_storage_gib = -1 \
             WHERE plan_key = 'payg'",
        )
        .execute(&pool)
        .await
        .expect_err("negative included_cache_storage_gib must be rejected");
        anyhow::ensure!(
            err.to_string()
                .contains("billing_plan_definitions_cache_storage_check"),
            "unexpected error: {err}"
        );

        sqlx::query(
            "INSERT INTO cache_storage_billing_watermarks \
             (organization_id, last_sampled_at, last_active_bytes, last_included_bytes, last_overage_bytes) \
             VALUES ('cache-bill-org', now(), 30000000000, 10737418240, 19262581760)",
        )
        .execute(&pool)
        .await?;

        sqlx::query("DELETE FROM organizations WHERE id = 'cache-bill-org'")
            .execute(&pool)
            .await?;
        let remaining: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM cache_storage_billing_watermarks \
             WHERE organization_id = 'cache-bill-org'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(remaining == 0, "watermark must cascade on org delete");

        sqlx::raw_sql(
            "DROP TABLE public.cache_storage_billing_watermarks; \
             ALTER TABLE ONLY public.billing_plan_definitions \
                 DROP CONSTRAINT billing_plan_definitions_cache_storage_check, \
                 DROP COLUMN included_cache_storage_gib; \
             ALTER TABLE ONLY public.billing_rate_cards \
                 DROP CONSTRAINT billing_rate_cards_unlimited_charges_nothing_check, \
                 DROP CONSTRAINT billing_rate_cards_cache_storage_rate_check, \
                 DROP COLUMN cache_storage_nano_eur_per_gib_hour, \
                 ADD CONSTRAINT billing_rate_cards_unlimited_charges_nothing_check CHECK ( \
                     rate_card <> 'unlimited' \
                     OR (cpu_nano_eur_per_vcpu_hour = 0 \
                         AND gvisor_cpu_nano_eur_per_vcpu_hour = 0 \
                         AND reserved_cpu_nano_eur_per_vcpu_hour = 0 \
                         AND confidential_cpu_nano_eur_per_vcpu_hour = 0 \
                         AND memory_nano_eur_per_gib_hour = 0 \
                         AND disk_nano_eur_per_gib_hour = 0 \
                         AND parked_storage_nano_eur_per_gib_hour = 0) \
                 );",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore exact 0157 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    let drop_result = db.drop().await;
    result?;
    drop_result
}
