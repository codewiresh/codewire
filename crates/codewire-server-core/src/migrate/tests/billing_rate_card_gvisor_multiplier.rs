//! Per-rate-card gVisor compute multiplier (0109): upgrading from 0108 adds
//! `billing_rate_cards.gvisor_compute_multiplier_bps` defaulting to `5000`
//! (`50%` compute rate), enforces `0..=10000`, and rolls back cleanly to the
//! exact 0108 schema fingerprint.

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
async fn billing_rate_card_gvisor_multiplier_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(108).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        through(109).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let rows: Vec<(String, i32)> = sqlx::query_as(
            "SELECT rate_card, gvisor_compute_multiplier_bps \
             FROM billing_rate_cards ORDER BY rate_card",
        )
        .fetch_all(&pool)
        .await?;
        anyhow::ensure!(
            rows == vec![
                ("discounted".to_owned(), 5_000),
                ("regular".to_owned(), 5_000),
                ("unlimited".to_owned(), 5_000),
            ],
            "unexpected rate card multipliers after 0109: {rows:?}"
        );

        for invalid in [-1_i32, 10_001] {
            let err = sqlx::query(
                "UPDATE billing_rate_cards \
                 SET gvisor_compute_multiplier_bps = $1 \
                 WHERE rate_card = 'regular'",
            )
            .bind(invalid)
            .execute(&pool)
            .await
            .expect_err("out-of-range gvisor multiplier must be rejected");
            anyhow::ensure!(
                err.to_string()
                    .contains("billing_rate_cards_gvisor_compute_multiplier_check"),
                "unexpected error for {invalid}: {err}"
            );
        }

        for valid in [0_i32, 7_500, 10_000] {
            sqlx::query(
                "UPDATE billing_rate_cards \
                 SET gvisor_compute_multiplier_bps = $1 \
                 WHERE rate_card = 'regular'",
            )
            .bind(valid)
            .execute(&pool)
            .await?;
        }

        sqlx::query(
            "ALTER TABLE public.billing_rate_cards DROP COLUMN gvisor_compute_multiplier_bps",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore exact 0108 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    let drop_result = db.drop().await;
    result?;
    drop_result
}
