//! Artifact version expected_size_bytes column and non-negative constraint (0163).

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
async fn artifact_versions_expected_size_bytes_backfills_constrains_and_rolls_back()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(162).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;

        sqlx::query(
            "INSERT INTO users (id, email, name) VALUES ('u-art-162', 'art162@example.test', 'Art')",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, artifacts_enabled) \
             VALUES ('org-art-162', 'Art 162', 'art-162', 'u-art-162', true)",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO artifacts (id, org_id, creator_user_id, title, visibility, latest_version) \
             VALUES ('art-162', 'org-art-162', 'u-art-162', 'Report', 'private', 1)",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO artifact_versions \
                 (id, artifact_id, org_id, version_number, state, filename, content_type, \
                  render_kind, size_bytes, sha256, object_key, created_by_user_id, committed_at) \
             VALUES ('ver-art-162-1', 'art-162', 'org-art-162', 1, 'committed', 'report.md', \
                     'text/markdown; charset=utf-8', 'markdown', 4096, repeat('a', 64), \
                     'orgs/org-art-162/artifacts/art-162/v1/ver-art-162-1', 'u-art-162', now())",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(163).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Existing committed row is backfilled to its size_bytes.
        let expected: i64 = sqlx::query_scalar(
            "SELECT expected_size_bytes FROM artifact_versions WHERE id = 'ver-art-162-1'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(expected == 4096);

        // Negative expected_size_bytes is refused by the CHECK constraint.
        anyhow::ensure!(
            refused_by(
                &pool,
                "UPDATE artifact_versions SET expected_size_bytes = -1 WHERE id = 'ver-art-162-1'",
                "artifact_versions_expected_size_nonneg",
            )
            .await?
        );

        // Rollback restores 0162's exact schema fingerprint.
        sqlx::raw_sql(
            "ALTER TABLE ONLY public.artifact_versions \
                 DROP COLUMN expected_size_bytes;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore 0162's exact schema fingerprint"
        );
        Ok(())
    }
    .await;
    db.drop().await?;
    result
}
