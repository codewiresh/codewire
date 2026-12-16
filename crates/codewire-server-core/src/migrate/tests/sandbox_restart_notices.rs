//! Unplanned Sandbox restart owner-email outbox (0096, #5997): upgrading from
//! 0095 adds an empty `sandbox_restart_notices` table without touching existing
//! environments, enforces its cause/status/attempt/claim/error constraints,
//! cascades with environments and organizations, and rolls back to the exact
//! 0095 schema fingerprint.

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
    cause: &str,
    update: Option<&str>,
) -> Result<(), Option<String>> {
    let constraint = |error: sqlx::Error| match error {
        sqlx::Error::Database(error) => error.constraint().map(str::to_owned),
        _ => None,
    };
    let mut tx = pool.begin().await.map_err(|_| None)?;
    let id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO sandbox_restart_notices (org_id, environment_id, cause, restarted_at) \
         VALUES ($1, $2, $3, now()) RETURNING id",
    )
    .bind(org_id)
    .bind(env_id)
    .bind(cause)
    .fetch_one(&mut *tx)
    .await
    .map_err(constraint)?;
    if let Some(update) = update {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE sandbox_restart_notices SET {update} WHERE id = $1"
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
async fn sandbox_restart_notices_upgrade_constrains_rows_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(95).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) VALUES \
             ('restart-org-a','Org A','restart-org-a','credential-user-a'), \
             ('restart-org-b','Org B','restart-org-b','credential-user-a'); \
             INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state,project_spec) VALUES \
             ('restart-env-a','restart-org-a','credential-user-a',NULL,'sandbox','running','started', \
              '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb), \
             ('restart-env-b','restart-org-b','credential-user-a',NULL,'sandbox','running','started', \
              '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb);",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(96).run(&pool).await?;
        anyhow::ensure!(
            fingerprint(&pool).await? != previous,
            "0096 changes the schema"
        );
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM sandbox_restart_notices")
            .fetch_one(&pool)
            .await?;
        anyhow::ensure!(rows == 0, "the upgrade queues no notice");

        insert_and_update(&pool, "restart-org-a", "restart-env-a", "runtime_replaced", None)
            .await
            .map_err(|c| anyhow::anyhow!("first row: {c:?}"))?;
        let fresh: Fresh = sqlx::query_as(
            "SELECT status, attempts, next_attempt_at <= now() AS due, \
                    claimed_until IS NOT NULL AS claimed \
             FROM sandbox_restart_notices WHERE environment_id = 'restart-env-a'",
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
                }
        );

        let refusals = [
            (
                "missing-org",
                "restart-env-a",
                "pod_failed",
                None,
                "sandbox_restart_notices_org_id_fkey",
                "notice belongs to an existing organization",
            ),
            (
                "restart-org-a",
                "missing-env",
                "pod_failed",
                None,
                "sandbox_restart_notices_environment_id_fkey",
                "notice belongs to an existing environment",
            ),
            (
                "restart-org-a",
                "restart-env-a",
                "member_requested",
                None,
                "sandbox_restart_notices_cause_check",
                "only the four unplanned causes are allowed",
            ),
            (
                "restart-org-a",
                "restart-env-a",
                "pod_failed",
                Some("status = 'sending'"),
                "sandbox_restart_notices_status_check",
                "status is constrained to outbox states",
            ),
            (
                "restart-org-a",
                "restart-env-a",
                "pod_failed",
                Some("attempts = -1"),
                "sandbox_restart_notices_attempts_check",
                "attempts never go below zero",
            ),
            (
                "restart-org-a",
                "restart-env-a",
                "pod_failed",
                Some("last_error = ''"),
                "sandbox_restart_notices_last_error_check",
                "last_error is non-empty when set",
            ),
            (
                "restart-org-a",
                "restart-env-a",
                "pod_failed",
                Some("last_error = repeat('x', 201)"),
                "sandbox_restart_notices_last_error_check",
                "last_error is bounded to 200 characters",
            ),
            (
                "restart-org-a",
                "restart-env-a",
                "pod_failed",
                Some("status = 'sent'"),
                "sandbox_restart_notices_sent_at_check",
                "sent notices record sent_at",
            ),
            (
                "restart-org-a",
                "restart-env-a",
                "pod_failed",
                Some("sent_at = now()"),
                "sandbox_restart_notices_sent_at_check",
                "only sent notices record sent_at",
            ),
            (
                "restart-org-a",
                "restart-env-a",
                "pod_failed",
                Some("status = 'skipped', claimed_until = now()"),
                "sandbox_restart_notices_claim_check",
                "only pending notices hold a claim lease",
            ),
        ];
        for (org, env, cause, update, constraint, why) in refusals {
            anyhow::ensure!(
                insert_and_update(&pool, org, env, cause, update).await
                    == Err(Some(constraint.to_owned())),
                "{why}"
            );
        }

        for cause in ["pod_failed", "node_lost", "configuration_changed"] {
            insert_and_update(
                &pool,
                "restart-org-b",
                "restart-env-b",
                cause,
                Some("status = 'sent', sent_at = now(), attempts = 1"),
            )
            .await
            .map_err(|c| anyhow::anyhow!("valid cause {cause}: {c:?}"))?;
        }

        // Deleting an environment cascades its notices.
        sqlx::query("DELETE FROM environments WHERE id = 'restart-env-a'")
            .execute(&pool)
            .await?;
        let left_a: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sandbox_restart_notices WHERE org_id = 'restart-org-a'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(left_a == 0, "deleting environment deletes its notices");

        // Deleting an organization cascades its remaining notices.
        sqlx::query("DELETE FROM environments WHERE id = 'restart-env-b'")
            .execute(&pool)
            .await?;
        sqlx::query("DELETE FROM organizations WHERE id = 'restart-org-b'")
            .execute(&pool)
            .await?;
        let left_all: i64 = sqlx::query_scalar("SELECT count(*) FROM sandbox_restart_notices")
            .fetch_one(&pool)
            .await?;
        anyhow::ensure!(left_all == 0);

        // Rollback drops the table and restores the exact 0095 schema fingerprint.
        sqlx::query("DROP TABLE sandbox_restart_notices")
            .execute(&pool)
            .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore pre-0096 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
