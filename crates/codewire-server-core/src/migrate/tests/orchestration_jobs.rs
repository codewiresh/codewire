//! Durable orchestration_jobs queue (0171): upgrading from 0170 creates the
//! table and indexes, enforces single-flight active subject uniqueness and
//! check constraints, allows subsequent jobs after completion, and rollback
//! restores the exact 0170 schema fingerprint.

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
async fn orchestration_jobs_upgrade_enforces_single_flight_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(170).run(&mut connection).await?;
        connection.close().await?;

        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        through(171).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Insert an active snapshot_capture job.
        sqlx::query(
            "INSERT INTO public.orchestration_jobs (id, kind, subject_id, environment_id, generation, step)
             VALUES ('job-1', 'snapshot_capture', 'snap-1', 'env-1', 1, 'capture_raw')",
        )
        .execute(&pool)
        .await?;

        // A second active job for the same (kind, subject_id) must be refused.
        let dup_err = sqlx::query(
            "INSERT INTO public.orchestration_jobs (id, kind, subject_id, step)
             VALUES ('job-2', 'snapshot_capture', 'snap-1', 'capture_raw')",
        )
        .execute(&pool)
        .await;
        anyhow::ensure!(
            dup_err.is_err(),
            "duplicate active job for same (kind, subject_id) must be refused"
        );

        // Different kind on the same subject_id is allowed.
        sqlx::query(
            "INSERT INTO public.orchestration_jobs (id, kind, subject_id, step)
             VALUES ('job-3', 'snapshot_delete', 'snap-1', 'delete_objects')",
        )
        .execute(&pool)
        .await?;

        // Invalid kind or state is refused.
        let bad_kind = sqlx::query(
            "INSERT INTO public.orchestration_jobs (id, kind, subject_id, step)
             VALUES ('job-bad-kind', 'unknown_kind', 'snap-2', 'step')",
        )
        .execute(&pool)
        .await;
        anyhow::ensure!(bad_kind.is_err(), "unknown job kind must be refused");

        let bad_state = sqlx::query(
            "INSERT INTO public.orchestration_jobs (id, kind, subject_id, state, step)
             VALUES ('job-bad-state', 'snapshot_capture', 'snap-2', 'bogus', 'capture_raw')",
        )
        .execute(&pool)
        .await;
        anyhow::ensure!(bad_state.is_err(), "unknown job state must be refused");

        // Completing job-1 allows enqueueing a new job for (snapshot_capture, snap-1).
        sqlx::query(
            "UPDATE public.orchestration_jobs
                SET state = 'completed', completed_at = now()
              WHERE id = 'job-1'",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO public.orchestration_jobs (id, kind, subject_id, step)
             VALUES ('job-4', 'snapshot_capture', 'snap-1', 'capture_raw')",
        )
        .execute(&pool)
        .await?;

        // Documented rollback restores exact 0170 schema fingerprint.
        sqlx::raw_sql("DROP TABLE IF EXISTS public.orchestration_jobs;")
            .execute(&pool)
            .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore exact 0170 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
