//! Account-suspension Sandbox stop member-email outbox (0129, #6107): upgrading
//! from 0128 adds an empty `sandbox_suspension_notices` table without touching
//! existing environments, enforces its status/attempt/claim/error constraints,
//! cascades with environments and organizations, and rolls back to the exact
//! 0128 schema fingerprint.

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

async fn insert_and_update(
    pool: &PgPool,
    org_id: &str,
    env_id: &str,
    update: Option<&str>,
) -> Result<(), Option<String>> {
    let constraint = |error: sqlx::Error| match error {
        sqlx::Error::Database(error) => error.constraint().map(str::to_owned),
        _ => None,
    };
    let mut tx = pool.begin().await.map_err(|_| None)?;
    let id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO sandbox_suspension_notices (org_id, environment_id, stopped_at) \
         VALUES ($1, $2, now()) RETURNING id",
    )
    .bind(org_id)
    .bind(env_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(constraint)?;
    if let Some(update) = update {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE sandbox_suspension_notices SET {update} WHERE id = $1"
        )))
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(constraint)?;
    }
    tx.commit().await.map_err(constraint)
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct Fresh {
    status: String,
    attempts: i32,
    due: bool,
    claimed: bool,
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn sandbox_suspension_notices_upgrade_constrains_rows_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(128).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) VALUES \
             ('susp-org-a','Org A','susp-org-a','credential-user-a'), \
             ('susp-org-b','Org B','susp-org-b','credential-user-a'); \
             INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state,project_spec) VALUES \
             ('susp-env-a','susp-org-a','credential-user-a',NULL,'sandbox','running','started', \
              '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb), \
             ('susp-env-b','susp-org-b','credential-user-a',NULL,'sandbox','running','started', \
              '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb);",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(129).run(&pool).await?;
        anyhow::ensure!(
            fingerprint(&pool).await? != previous,
            "0129 changes the schema"
        );
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM sandbox_suspension_notices")
            .fetch_one(&pool)
            .await?;
        anyhow::ensure!(rows == 0, "the upgrade queues no notice");

        insert_and_update(&pool, "susp-org-a", "susp-env-a", None)
            .await
            .map_err(|c| anyhow::anyhow!("first row: {c:?}"))?;
        let fresh: Fresh = sqlx::query_as(
            "SELECT status, attempts, next_attempt_at <= now() AS due, \
                    claimed_until IS NOT NULL AS claimed \
             FROM sandbox_suspension_notices WHERE environment_id = 'susp-env-a'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            fresh
                == Fresh {
                    status: "pending".into(),
                    attempts: 0,
                    due: true,
                    claimed: false,
                },
            "{fresh:?}"
        );

        let rejections = [
            (
                "missing org",
                insert_and_update(&pool, "missing-org", "susp-env-a", None).await,
                "sandbox_suspension_notices_org_id_fkey",
            ),
            (
                "missing env",
                insert_and_update(&pool, "susp-org-a", "missing-env", None).await,
                "sandbox_suspension_notices_environment_id_fkey",
            ),
            (
                "unknown status",
                insert_and_update(&pool, "susp-org-a", "susp-env-a", Some("status = 'queued'"))
                    .await,
                "sandbox_suspension_notices_status_check",
            ),
            (
                "negative attempts",
                insert_and_update(&pool, "susp-org-a", "susp-env-a", Some("attempts = -1")).await,
                "sandbox_suspension_notices_attempts_check",
            ),
            (
                "empty last_error",
                insert_and_update(&pool, "susp-org-a", "susp-env-a", Some("last_error = ''")).await,
                "sandbox_suspension_notices_last_error_check",
            ),
            (
                "sent without sent_at",
                insert_and_update(&pool, "susp-org-a", "susp-env-a", Some("status = 'sent'")).await,
                "sandbox_suspension_notices_sent_at_check",
            ),
            (
                "sent_at while pending",
                insert_and_update(&pool, "susp-org-a", "susp-env-a", Some("sent_at = now()")).await,
                "sandbox_suspension_notices_sent_at_check",
            ),
            (
                "claimed_until on terminal status",
                insert_and_update(
                    &pool,
                    "susp-org-a",
                    "susp-env-a",
                    Some("status = 'skipped', claimed_until = now() + interval '1 minute'"),
                )
                .await,
                "sandbox_suspension_notices_claim_check",
            ),
        ];
        for (label, outcome, expected) in rejections {
            anyhow::ensure!(
                outcome.as_ref().err().and_then(|c| c.as_deref()) == Some(expected),
                "{label}: got {outcome:?}, expected {expected}"
            );
        }

        // Cascades on environment deletion and organization deletion.
        insert_and_update(&pool, "susp-org-b", "susp-env-b", None)
            .await
            .map_err(|c| anyhow::anyhow!("second row: {c:?}"))?;
        sqlx::query("DELETE FROM environments WHERE id = 'susp-env-a'")
            .execute(&pool)
            .await?;
        let left_a: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sandbox_suspension_notices WHERE org_id = 'susp-org-a'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(left_a == 0, "env delete cascades: {left_a}");
        sqlx::query("DELETE FROM environments WHERE id = 'susp-env-b'")
            .execute(&pool)
            .await?;
        sqlx::query("DELETE FROM organizations WHERE id = 'susp-org-b'")
            .execute(&pool)
            .await?;
        let left_all: i64 = sqlx::query_scalar("SELECT count(*) FROM sandbox_suspension_notices")
            .fetch_one(&pool)
            .await?;
        anyhow::ensure!(left_all == 0, "org delete cascades: {left_all}");

        // Rollback restores exact 0128 schema fingerprint.
        sqlx::query("DROP TABLE sandbox_suspension_notices")
            .execute(&pool)
            .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore exact 0128 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
