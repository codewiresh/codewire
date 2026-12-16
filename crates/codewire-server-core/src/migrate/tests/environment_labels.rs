//! Environment labels (0080, #5804): an upgrade from the migration before it
//! gives every existing environment the empty set, the column holds only a
//! JSON object, and its rollback restores the earlier schema.

use super::*;

const VERSION: i64 = 80;

async fn fingerprint(pool: &PgPool) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(include_str!(
        "../../../tests/data/application_schema_fingerprint.sql"
    ))
    .fetch_one(pool)
    .await?)
}

/// The history up to, or through, this migration, chosen by version so the
/// test does not depend on how many migrations come before it.
fn history(through: bool) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .iter()
                .take_while(|migration| {
                    migration.version < VERSION || (through && migration.version == VERSION)
                })
                .cloned()
                .collect(),
        ),
        ..sqlx::migrate::Migrator::DEFAULT
    }
}

/// Whether `statement` is refused by the check `constraint`.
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
async fn labels_upgrade_gives_existing_environments_none_holds_an_object_and_rolls_back()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        anyhow::ensure!(
            MIGRATOR
                .iter()
                .any(|migration| migration.version == VERSION),
            "migration {VERSION} is not embedded"
        );
        let mut connection = PgConnection::connect(&db.url).await?;
        history(false).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) \
             VALUES ('labels-org','Org','labels-org','credential-user-a'); \
             INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
             VALUES ('labels-preset','labels-org','P','p', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb); \
             INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state, \
             project_spec) \
             VALUES ('labels-env','labels-org','credential-user-a','labels-preset', \
             'sandbox','stopped','stopped', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb);",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        // Through 0080 only, so its rollback restores the earlier shape; later
        // migrations prove their own upgrade and rollback.
        history(true).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);
        let existing: serde_json::Value =
            sqlx::query_scalar("SELECT labels FROM environments WHERE id = 'labels-env'")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(
            existing == serde_json::json!({}),
            "an existing environment: {existing}"
        );

        sqlx::query(
            "UPDATE environments SET labels = '{\"team\":\"search\",\"job\":\"\"}'::jsonb \
             WHERE id = 'labels-env'",
        )
        .execute(&pool)
        .await?;
        for value in ["'[]'", "'\"team\"'", "'null'", "'1'"] {
            anyhow::ensure!(
                refused_by(
                    &pool,
                    &format!(
                        "UPDATE environments SET labels = {value}::jsonb WHERE id = 'labels-env'"
                    ),
                    "environments_labels_object_check",
                )
                .await?,
                "labels {value} are refused"
            );
        }
        let null = sqlx::query("UPDATE environments SET labels = NULL WHERE id = 'labels-env'")
            .execute(&pool)
            .await
            .expect_err("labels are never null");
        anyhow::ensure!(
            null.as_database_error()
                .and_then(|error| error.code())
                .as_deref()
                == Some("23502")
        );

        // Rollback: drop the index and the column, with its check.
        sqlx::raw_sql(
            "DROP INDEX environments_labels_idx; \
             ALTER TABLE environments DROP COLUMN labels;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
