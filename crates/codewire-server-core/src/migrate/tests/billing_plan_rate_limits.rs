//! Plan-based sandbox create and start rate limits (0115, #7536): upgrading
//! from 0114 adds positive `max_creates_per_minute`, `max_creates_per_hour`,
//! and `max_starts_per_minute` columns to `billing_plan_definitions`, seeds
//! the per-plan caps for `payg`, `pro`, `max`, and `ultra`, rejects
//! non-positive caps via CHECK constraint, and rollback restores the exact
//! 0114 schema fingerprint.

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
struct PlanRateLimitRow {
    plan_key: String,
    max_creates_per_minute: i32,
    max_creates_per_hour: i32,
    max_starts_per_minute: i32,
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn billing_plan_rate_limits_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(114).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        through(115).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let plans: Vec<PlanRateLimitRow> = sqlx::query_as(
            "SELECT plan_key, max_creates_per_minute, max_creates_per_hour, max_starts_per_minute \
             FROM billing_plan_definitions ORDER BY plan_key",
        )
        .fetch_all(&pool)
        .await?;
        anyhow::ensure!(
            plans
                == vec![
                    PlanRateLimitRow {
                        plan_key: "max".to_owned(),
                        max_creates_per_minute: 360,
                        max_creates_per_hour: 4_500,
                        max_starts_per_minute: 360,
                    },
                    PlanRateLimitRow {
                        plan_key: "payg".to_owned(),
                        max_creates_per_minute: 20,
                        max_creates_per_hour: 200,
                        max_starts_per_minute: 20,
                    },
                    PlanRateLimitRow {
                        plan_key: "pro".to_owned(),
                        max_creates_per_minute: 120,
                        max_creates_per_hour: 1_200,
                        max_starts_per_minute: 120,
                    },
                    PlanRateLimitRow {
                        plan_key: "ultra".to_owned(),
                        max_creates_per_minute: 720,
                        max_creates_per_hour: 15_000,
                        max_starts_per_minute: 720,
                    },
                ],
            "unexpected plan rate limits after 0115: {plans:?}"
        );

        for (label, sql) in [
            (
                "zero creates/min",
                "UPDATE billing_plan_definitions SET max_creates_per_minute = 0 WHERE plan_key = 'payg'",
            ),
            (
                "negative creates/hr",
                "UPDATE billing_plan_definitions SET max_creates_per_hour = -1 WHERE plan_key = 'pro'",
            ),
            (
                "zero starts/min",
                "UPDATE billing_plan_definitions SET max_starts_per_minute = 0 WHERE plan_key = 'max'",
            ),
        ] {
            let err = sqlx::query(sql)
                .execute(&pool)
                .await
                .expect_err(&format!("{label} must be rejected"));
            let code = err
                .as_database_error()
                .and_then(|db_err| db_err.code())
                .map(|c| c.into_owned());
            anyhow::ensure!(
                code.as_deref() == Some("23514")
                    && err
                        .to_string()
                        .contains("billing_plan_definitions_rate_limits_check"),
                "expected 23514 check violation for {label}, got {err}"
            );
        }

        // Rollback drops the check constraint and the three rate-limit columns,
        // restoring the exact 0114 schema fingerprint.
        sqlx::raw_sql(
            "ALTER TABLE public.billing_plan_definitions \
                 DROP CONSTRAINT billing_plan_definitions_rate_limits_check, \
                 DROP COLUMN max_starts_per_minute, \
                 DROP COLUMN max_creates_per_hour, \
                 DROP COLUMN max_creates_per_minute;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore pre-0115 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    let drop_result = db.drop().await;
    result?;
    drop_result
}
