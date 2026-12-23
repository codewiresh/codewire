//! Per-organization usage discount & retirement of `discounted` rate card (0161).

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
async fn org_usage_discount_migrates_discounted_orgs_preserves_ledger_and_rolls_back()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(160).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;

        sqlx::query(
            "INSERT INTO users (id, email, name) VALUES ('u-disc', 'disc@example.com', 'Disc')",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, rate_card) \
             VALUES ('org-disc', 'Disc Org', 'disc-org', 'u-disc', 'discounted')",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO billing_credit_ledger \
                 (organization_id, entry_kind, amount_nano_eur, idempotency_key, \
                  rate_card, usage_started_at, usage_ended_at) \
             VALUES ('org-disc', 'usage', -1000, 'hist-disc-1', 'discounted', \
                     now() - interval '2 minutes', now() - interval '1 minute')",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(161).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Migrated org is now on regular with 50% discount.
        let (card, bps): (String, i32) = sqlx::query_as(
            "SELECT rate_card, usage_discount_bps FROM organizations WHERE id = 'org-disc'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(card == "regular" && bps == 5000);

        // Historical ledger entry kept its immutable 'discounted' rate_card.
        let ledger_card: String = sqlx::query_scalar(
            "SELECT rate_card FROM billing_credit_ledger WHERE idempotency_key = 'hist-disc-1'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(ledger_card == "discounted");

        // `discounted` row is gone and cannot be re-inserted.
        let cards: Vec<String> =
            sqlx::query_scalar("SELECT rate_card FROM billing_rate_cards ORDER BY rate_card")
                .fetch_all(&pool)
                .await?;
        anyhow::ensure!(cards == vec!["regular", "unlimited"]);
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO billing_rate_cards \
                 (rate_card, display_name, cpu_nano_eur_per_vcpu_hour, \
                  memory_nano_eur_per_gib_hour, disk_nano_eur_per_gib_hour) \
                 VALUES ('discounted', 'Discounted', 0, 0, 0)",
                "billing_rate_cards_rate_card_check",
            )
            .await?
        );

        // Discount bounds check (0..=10000).
        anyhow::ensure!(
            refused_by(
                &pool,
                "UPDATE organizations SET usage_discount_bps = -1 WHERE id = 'org-disc'",
                "organizations_usage_discount_bps_check",
            )
            .await?
        );
        anyhow::ensure!(
            refused_by(
                &pool,
                "UPDATE organizations SET usage_discount_bps = 10001 WHERE id = 'org-disc'",
                "organizations_usage_discount_bps_check",
            )
            .await?
        );
        sqlx::query("UPDATE organizations SET usage_discount_bps = 3000 WHERE id = 'org-disc'")
            .execute(&pool)
            .await?;

        // Rollback restores 0160's exact schema fingerprint.
        sqlx::raw_sql(
            "ALTER TABLE ONLY public.billing_rate_cards \
                 DROP CONSTRAINT billing_rate_cards_rate_card_check, \
                 ADD CONSTRAINT billing_rate_cards_rate_card_check \
                     CHECK (rate_card IN ('regular', 'discounted', 'unlimited')); \
             INSERT INTO public.billing_rate_cards \
                 (rate_card, display_name, cpu_nano_eur_per_vcpu_hour, \
                  gvisor_cpu_nano_eur_per_vcpu_hour, reserved_cpu_nano_eur_per_vcpu_hour, \
                  confidential_cpu_nano_eur_per_vcpu_hour, memory_nano_eur_per_gib_hour, \
                  disk_nano_eur_per_gib_hour, parked_storage_nano_eur_per_gib_hour, \
                  cache_storage_nano_eur_per_gib_hour, gvisor_compute_multiplier_bps) \
             SELECT 'discounted', 'Discounted', cpu_nano_eur_per_vcpu_hour / 2, \
                    gvisor_cpu_nano_eur_per_vcpu_hour / 2, \
                    reserved_cpu_nano_eur_per_vcpu_hour / 2, \
                    confidential_cpu_nano_eur_per_vcpu_hour / 2, \
                    memory_nano_eur_per_gib_hour / 2, disk_nano_eur_per_gib_hour / 2, \
                    parked_storage_nano_eur_per_gib_hour / 2, \
                    cache_storage_nano_eur_per_gib_hour / 2, gvisor_compute_multiplier_bps \
               FROM public.billing_rate_cards WHERE rate_card = 'regular'; \
             ALTER TABLE ONLY public.billing_credit_ledger \
                 ADD CONSTRAINT billing_credit_ledger_rate_card_fkey \
                 FOREIGN KEY (rate_card) REFERENCES public.billing_rate_cards(rate_card); \
             ALTER TABLE ONLY public.organizations \
                 DROP COLUMN usage_discount_bps;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore 0160's exact schema fingerprint"
        );
        Ok(())
    }
    .await;
    db.drop().await?;
    result
}
