//! Hosted snapshot live-checkpoint metadata column (0097, #7242): upgrading
//! from 0096 leaves existing rows with `live_checkpoint_record = NULL`, accepts
//! JSONB object payloads, refuses non-object JSONB values by its check
//! constraint, and rolls back to the exact 0096 schema fingerprint.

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
async fn hosted_snapshot_live_checkpoint_upgrade_constrains_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(96).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) \
             VALUES ('live-snap-org','Org','live-snap-org','credential-user-a'); \
             INSERT INTO hosted_snapshots(id,org_id,created_by,source_environment_id,name) \
             VALUES ('live-snap-1','live-snap-org','credential-user-a','env-1','snap-1');",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(97).run(&pool).await?;
        anyhow::ensure!(
            fingerprint(&pool).await? != previous,
            "0097 changes the schema"
        );

        let existing: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT live_checkpoint_record FROM hosted_snapshots WHERE id = 'live-snap-1'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(existing.is_none(), "existing row must default to NULL");

        let payload = serde_json::json!({
            "restore_generation": 3,
            "vmm_sha256": "a".repeat(64),
            "runtime_image_digest": format!("sha256:{}", "b".repeat(64)),
            "image_disk_id": "c".repeat(64),
            "build_id": "d".repeat(32),
            "config_sha256": "e".repeat(64),
            "state_sha256": "f".repeat(64),
            "memory_bytes": 4_294_967_296_u64,
            "vcpu_count": 2,
            "memory_mib": 4096,
            "at_unix_ms": 1_764_249_000_000_u64,
        });
        sqlx::query(
            "UPDATE hosted_snapshots SET live_checkpoint_record = $1 WHERE id = 'live-snap-1'",
        )
        .bind(&payload)
        .execute(&pool)
        .await?;
        let stored: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT live_checkpoint_record FROM hosted_snapshots WHERE id = 'live-snap-1'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(stored.as_ref() == Some(&payload));

        for bad_json in [
            "'[]'::jsonb",
            "'\"str\"'::jsonb",
            "'123'::jsonb",
            "'true'::jsonb",
        ] {
            let stmt = format!(
                "UPDATE hosted_snapshots SET live_checkpoint_record = {bad_json} \
                 WHERE id = 'live-snap-1'"
            );
            anyhow::ensure!(
                refused_by(
                    &pool,
                    &stmt,
                    "hosted_snapshots_live_checkpoint_record_check"
                )
                .await?,
                "{stmt} must be refused by hosted_snapshots_live_checkpoint_record_check"
            );
        }

        // Clearing back to NULL succeeds.
        sqlx::query(
            "UPDATE hosted_snapshots SET live_checkpoint_record = NULL WHERE id = 'live-snap-1'",
        )
        .execute(&pool)
        .await?;

        // Rollback drops the column and restores the exact 0096 schema fingerprint.
        sqlx::query("ALTER TABLE public.hosted_snapshots DROP COLUMN live_checkpoint_record")
            .execute(&pool)
            .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore pre-0097 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
