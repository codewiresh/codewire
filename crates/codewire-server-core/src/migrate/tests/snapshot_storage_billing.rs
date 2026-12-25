//! Stored snapshot storage billing (0166): upgrading from 0165 adds
//! `billing_rate_cards.snapshot_storage_nano_eur_per_gib_hour` initialized at
//! exact parity with `parked_storage_nano_eur_per_gib_hour`, adds
//! `hosted_snapshots.credit_drawn_through` and its partial index (watermarking
//! pre-existing ready snapshots at migration time), enforces rate-card
//! constraints, and rolls back cleanly to 0165's exact schema fingerprint.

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
struct RateCardSnapshotRow {
    rate_card: String,
    parked_storage_nano_eur_per_gib_hour: i64,
    snapshot_storage_nano_eur_per_gib_hour: i64,
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn snapshot_storage_billing_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(165).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id, name, slug, created_by) \
             VALUES ('snap-bill-org', 'Snap Bill Org', 'snap-bill-org', 'credential-user-a'); \
             UPDATE billing_rate_cards \
             SET parked_storage_nano_eur_per_gib_hour = 138889 \
             WHERE rate_card = 'regular'; \
             INSERT INTO hosted_snapshots \
                 (id, org_id, created_by, source_environment_id, name, state, size_bytes) \
             VALUES \
                 ('snap-ready-pre', 'snap-bill-org', 'credential-user-a', 'env-1', 'ready-pre', 'ready', 21474836480), \
                 ('snap-cap-pre', 'snap-bill-org', 'credential-user-a', 'env-1', 'cap-pre', 'capturing', NULL);",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(166).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let cards: Vec<RateCardSnapshotRow> = sqlx::query_as(
            "SELECT rate_card, parked_storage_nano_eur_per_gib_hour, \
                    snapshot_storage_nano_eur_per_gib_hour \
               FROM billing_rate_cards ORDER BY rate_card",
        )
        .fetch_all(&pool)
        .await?;
        anyhow::ensure!(
            cards
                == vec![
                    RateCardSnapshotRow {
                        rate_card: "regular".to_owned(),
                        parked_storage_nano_eur_per_gib_hour: 138_889,
                        snapshot_storage_nano_eur_per_gib_hour: 138_889,
                    },
                    RateCardSnapshotRow {
                        rate_card: "unlimited".to_owned(),
                        parked_storage_nano_eur_per_gib_hour: 0,
                        snapshot_storage_nano_eur_per_gib_hour: 0,
                    },
                ],
            "snapshot storage rate must initialize at parity with parked storage: {cards:?}"
        );

        let ready_watermark: Option<time::OffsetDateTime> = sqlx::query_scalar(
            "SELECT credit_drawn_through FROM hosted_snapshots WHERE id = 'snap-ready-pre'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            ready_watermark.is_some(),
            "pre-existing ready snapshot must be watermarked at migration time"
        );
        let capturing_watermark: Option<time::OffsetDateTime> = sqlx::query_scalar(
            "SELECT credit_drawn_through FROM hosted_snapshots WHERE id = 'snap-cap-pre'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            capturing_watermark.is_none(),
            "capturing snapshot must keep NULL watermark"
        );

        let err = sqlx::query(
            "UPDATE billing_rate_cards \
             SET snapshot_storage_nano_eur_per_gib_hour = 1 \
             WHERE rate_card = 'unlimited'",
        )
        .execute(&pool)
        .await
        .expect_err("unlimited must reject non-zero snapshot storage rate");
        anyhow::ensure!(
            err.to_string()
                .contains("billing_rate_cards_unlimited_charges_nothing_check"),
            "unexpected error: {err}"
        );

        let err = sqlx::query(
            "UPDATE billing_rate_cards \
             SET snapshot_storage_nano_eur_per_gib_hour = -1 \
             WHERE rate_card = 'regular'",
        )
        .execute(&pool)
        .await
        .expect_err("negative snapshot storage rate must be rejected");
        anyhow::ensure!(
            err.to_string()
                .contains("billing_rate_cards_snapshot_storage_rate_check"),
            "unexpected error: {err}"
        );

        let err = sqlx::query(
            "UPDATE billing_rate_cards \
             SET snapshot_storage_nano_eur_per_gib_hour = 10000000001 \
             WHERE rate_card = 'regular'",
        )
        .execute(&pool)
        .await
        .expect_err("snapshot storage rate above cap must be rejected");
        anyhow::ensure!(
            err.to_string()
                .contains("billing_rate_cards_snapshot_storage_rate_check"),
            "unexpected error: {err}"
        );

        sqlx::raw_sql(
            "DROP INDEX public.hosted_snapshots_credit_due_idx; \
             ALTER TABLE ONLY public.hosted_snapshots \
                 DROP COLUMN credit_drawn_through; \
             ALTER TABLE ONLY public.billing_rate_cards \
                 DROP CONSTRAINT billing_rate_cards_unlimited_charges_nothing_check, \
                 DROP CONSTRAINT billing_rate_cards_snapshot_storage_rate_check, \
                 DROP COLUMN snapshot_storage_nano_eur_per_gib_hour, \
                 ADD CONSTRAINT billing_rate_cards_unlimited_charges_nothing_check CHECK ( \
                     rate_card <> 'unlimited' \
                     OR (cpu_nano_eur_per_vcpu_hour = 0 \
                         AND gvisor_cpu_nano_eur_per_vcpu_hour = 0 \
                         AND reserved_cpu_nano_eur_per_vcpu_hour = 0 \
                         AND confidential_cpu_nano_eur_per_vcpu_hour = 0 \
                         AND memory_nano_eur_per_gib_hour = 0 \
                         AND disk_nano_eur_per_gib_hour = 0 \
                         AND parked_storage_nano_eur_per_gib_hour = 0 \
                         AND cache_storage_nano_eur_per_gib_hour = 0) \
                 );",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore exact 0165 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    let drop_result = db.drop().await;
    result?;
    drop_result
}
