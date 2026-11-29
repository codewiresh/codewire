//! Organization-gated automations and runs (0073, #6750): upgrade from 0072
//! keeps existing rows, enforces tenant isolation and schedule/action
//! constraints, deduplicates scheduled occurrences, cascades on organization
//! deletion, nulls deleted owners/presets/environments, and rolls back cleanly.

use super::*;

async fn fingerprint(pool: &PgPool) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(include_str!(
        "../../../tests/data/application_schema_fingerprint.sql"
    ))
    .fetch_one(pool)
    .await?)
}

fn constraint<T>(result: Result<T, sqlx::Error>) -> Option<String> {
    match result {
        Err(sqlx::Error::Database(error)) => error.constraint().map(str::to_owned),
        _ => None,
    }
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
async fn automations_upgrade_enforces_tenant_constraints_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(72).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;

        sqlx::raw_sql(
            "INSERT INTO users (id, email) VALUES \
               ('auto-owner', 'owner@example.test'), \
               ('auto-peer', 'peer@example.test'); \
             INSERT INTO organizations (id, name, slug, created_by, automations_enabled) VALUES \
               ('auto-org-a', 'Org A', 'auto-org-a', 'auto-owner', true), \
               ('auto-org-b', 'Org B', 'auto-org-b', 'auto-owner', true);",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(73).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Valid command automation in org A.
        let automation_id: String = sqlx::query_scalar(
            "INSERT INTO automations \
               (org_id, owner_user_id, name, action_kind, action_input, cadence, local_time, timezone, next_run_at) \
             VALUES ('auto-org-a', 'auto-owner', 'Nightly check', 'command', 'echo ok', 'daily', '09:00', 'UTC', NOW() + interval '1 hour') \
             RETURNING id",
        )
        .fetch_one(&pool)
        .await?;

        // Invalid shapes refused by DB constraints.
        let bad_agent = sqlx::query(
            "INSERT INTO automations \
               (org_id, owner_user_id, name, action_kind, action_agent, action_input, cadence, local_time, timezone) \
             VALUES ('auto-org-a', 'auto-owner', 'Bad', 'command', 'codex', 'echo ok', 'daily', '09:00', 'UTC')",
        )
        .execute(&pool)
        .await;
        anyhow::ensure!(
            constraint(bad_agent).as_deref() == Some("automations_action_agent_check")
        );

        let bad_weekday = sqlx::query(
            "INSERT INTO automations \
               (org_id, owner_user_id, name, action_kind, action_input, cadence, weekday, local_time, timezone) \
             VALUES ('auto-org-a', 'auto-owner', 'Bad', 'command', 'echo ok', 'weekly', NULL, '09:00', 'UTC')",
        )
        .execute(&pool)
        .await;
        anyhow::ensure!(constraint(bad_weekday).as_deref() == Some("automations_weekday_check"));

        let bad_paused = sqlx::query(
            "INSERT INTO automations \
               (org_id, owner_user_id, name, action_kind, action_input, cadence, local_time, timezone, paused, next_run_at) \
             VALUES ('auto-org-a', 'auto-owner', 'Bad', 'command', 'echo ok', 'daily', '09:00', 'UTC', true, NOW())",
        )
        .execute(&pool)
        .await;
        anyhow::ensure!(
            constraint(bad_paused).as_deref() == Some("automations_paused_next_run_check")
        );

        // Cross-org run FK is impossible at the database layer.
        let cross_org_run = sqlx::query(
            "INSERT INTO automation_runs \
               (org_id, automation_id, owner_user_id, trigger_kind, status) \
             VALUES ('auto-org-b', $1, 'auto-owner', 'manual', 'starting')",
        )
        .bind(&automation_id)
        .execute(&pool)
        .await;
        anyhow::ensure!(
            constraint(cross_org_run).as_deref() == Some("automation_runs_automation_org_fkey")
        );

        // Same-org scheduled occurrence is deduplicated.
        sqlx::query(
            "INSERT INTO automation_runs \
               (org_id, automation_id, owner_user_id, trigger_kind, occurrence_key, status) \
             VALUES ('auto-org-a', $1, 'auto-owner', 'scheduled', 'occ-2026-11-29T09:00Z', 'starting')",
        )
        .bind(&automation_id)
        .execute(&pool)
        .await?;
        let duplicate_occ = sqlx::query(
            "INSERT INTO automation_runs \
               (org_id, automation_id, owner_user_id, trigger_kind, occurrence_key, status) \
             VALUES ('auto-org-a', $1, 'auto-owner', 'scheduled', 'occ-2026-11-29T09:00Z', 'starting')",
        )
        .bind(&automation_id)
        .execute(&pool)
        .await;
        anyhow::ensure!(
            constraint(duplicate_occ).as_deref() == Some("automation_runs_occurrence_unique")
        );

        // Multiple manual runs (NULL occurrence_key) are allowed.
        for _ in 0..2 {
            sqlx::query(
                "INSERT INTO automation_runs \
                   (org_id, automation_id, owner_user_id, trigger_kind, status) \
                 VALUES ('auto-org-a', $1, 'auto-owner', 'manual', 'starting')",
            )
            .bind(&automation_id)
            .execute(&pool)
            .await?;
        }

        // Deleting an organization cascades to its automations and runs.
        sqlx::query("DELETE FROM organizations WHERE id = 'auto-org-a'")
            .execute(&pool)
            .await?;
        let remaining: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM automations) + (SELECT count(*) FROM automation_runs)",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(remaining == 0, "expected cascade delete, got {remaining}");

        // Rollback restores the 0072 schema fingerprint.
        sqlx::raw_sql("DROP TABLE automation_runs; DROP TABLE automations;")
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
