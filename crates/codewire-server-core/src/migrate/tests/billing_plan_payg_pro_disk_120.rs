//! Raised Pay as you go and Pro per-sandbox disk limits (0107):
//! upgrading from 0106 raises `payg` and `pro` `max_disk_gib` from 100 to 120
//! while preserving any explicit non-100 value, leaves `max` and `ultra` at
//! 200, keeps the exact schema fingerprint, and rolls back cleanly.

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

async fn plan_disk_caps(pool: &PgPool) -> anyhow::Result<Vec<(String, i32)>> {
    Ok(sqlx::query_as(
        "SELECT plan_key, max_disk_gib FROM billing_plan_definitions ORDER BY plan_key",
    )
    .fetch_all(pool)
    .await?)
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn billing_plan_payg_pro_disk_120_upgrade_preserves_override_and_rolls_back()
-> anyhow::Result<()> {
    let admin_url = std::env::var("TEST_DATABASE_URL")?;
    let db = TestDatabase::create(&admin_url).await?;
    let override_db = TestDatabase::create(&admin_url).await?;
    let result = async {
        // 1. Default 100 GiB on payg/pro upgrades to 120 GiB and rolls back cleanly.
        let mut connection = PgConnection::connect(&db.url).await?;
        through(106).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;
        anyhow::ensure!(
            plan_disk_caps(&pool).await?
                == vec![
                    ("max".to_owned(), 200),
                    ("payg".to_owned(), 100),
                    ("pro".to_owned(), 100),
                    ("ultra".to_owned(), 200),
                ]
        );

        through(107).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        anyhow::ensure!(
            plan_disk_caps(&pool).await?
                == vec![
                    ("max".to_owned(), 200),
                    ("payg".to_owned(), 120),
                    ("pro".to_owned(), 120),
                    ("ultra".to_owned(), 200),
                ]
        );

        // Rollback restores 100 GiB for payg and pro.
        sqlx::query(
            "UPDATE public.billing_plan_definitions \
             SET max_disk_gib = 100, updated_at = now() \
             WHERE plan_key IN ('payg', 'pro') AND max_disk_gib = 120",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            plan_disk_caps(&pool).await?
                == vec![
                    ("max".to_owned(), 200),
                    ("payg".to_owned(), 100),
                    ("pro".to_owned(), 100),
                    ("ultra".to_owned(), 200),
                ]
        );
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        pool.close().await;

        // 2. An explicit higher disk limit on pro is preserved across the upgrade.
        let mut connection = PgConnection::connect(&override_db.url).await?;
        through(106).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&override_db.url)
            .await?;
        sqlx::query(
            "UPDATE billing_plan_definitions SET max_disk_gib = 160 WHERE plan_key = 'pro'",
        )
        .execute(&pool)
        .await?;
        through(107).run(&pool).await?;
        anyhow::ensure!(
            plan_disk_caps(&pool).await?
                == vec![
                    ("max".to_owned(), 200),
                    ("payg".to_owned(), 120),
                    ("pro".to_owned(), 160),
                    ("ultra".to_owned(), 200),
                ]
        );
        pool.close().await;
        Ok(())
    }
    .await;
    let cleanup_main = db.drop().await;
    let cleanup_override = override_db.drop().await;
    result.and(cleanup_main).and(cleanup_override)
}
