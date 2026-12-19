//! Hosted snapshot storage layout tracking (0145, #8023):
//! upgrading from 0144 adds `hosted_snapshots.storage_layout` defaulting to
//! `'filesystem'` with a `('filesystem', 'block')` CHECK constraint and rolls
//! back cleanly to the exact 0144 schema fingerprint.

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
async fn hosted_snapshot_storage_layout_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(144).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        sqlx::query("INSERT INTO users (id, email) VALUES ('user-1', 'u1@example.test')")
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) \
             VALUES ('org-1', 'Org 1', 'org-1', 'user-1')",
        )
        .execute(&pool)
        .await?;

        // Insert a pre-existing hosted_snapshots row before 0145.
        sqlx::query(
            "INSERT INTO hosted_snapshots \
             (id, org_id, created_by, source_environment_id, name, state) \
             VALUES ('snap-pre', 'org-1', 'user-1', 'env-1', 'pre-0145', 'ready')",
        )
        .execute(&pool)
        .await?;

        through(145).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let existing_layout: String =
            sqlx::query_scalar("SELECT storage_layout FROM hosted_snapshots WHERE id = 'snap-pre'")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(existing_layout == "filesystem");

        sqlx::query(
            "INSERT INTO hosted_snapshots \
             (id, org_id, created_by, source_environment_id, name, state, storage_layout) \
             VALUES ('snap-blk', 'org-1', 'user-1', 'env-2', 'blk-0145', 'ready', 'block')",
        )
        .execute(&pool)
        .await?;
        let block_layout: String =
            sqlx::query_scalar("SELECT storage_layout FROM hosted_snapshots WHERE id = 'snap-blk'")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(block_layout == "block");

        let bad_layout = sqlx::query(
            "INSERT INTO hosted_snapshots \
             (id, org_id, created_by, source_environment_id, name, state, storage_layout) \
             VALUES ('snap-bad', 'org-1', 'user-1', 'env-3', 'bad-0145', 'ready', 'raw')",
        )
        .execute(&pool)
        .await
        .expect_err("invalid storage_layout must be rejected");
        anyhow::ensure!(
            bad_layout
                .to_string()
                .contains("hosted_snapshots_storage_layout_check"),
            "unexpected error: {bad_layout}"
        );

        // Rollback restores the exact 0144 schema fingerprint.
        sqlx::query("ALTER TABLE ONLY public.hosted_snapshots DROP COLUMN storage_layout")
            .execute(&pool)
            .await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);

        pool.close().await;
        anyhow::Ok(())
    }
    .await;
    let cleanup = db.drop().await;
    result.and(cleanup)
}
