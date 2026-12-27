use std::collections::HashSet;
use std::time::Duration;

use sqlx::postgres::PgListener;

use super::executor::retry_backoff;
use super::{
    EnqueueJobRequest, EnqueueOutcome, JobKind, JobListFilter, JobState, JobStep,
    ORCHESTRATION_JOBS_CHANNEL, parse_bool_flag, store,
};
use crate::worker::activity_authority::ActivityAuthority;

#[test]
fn job_kind_round_trips_all_variants() {
    let all = [
        JobKind::SnapshotCapture,
        JobKind::SnapshotDelete,
        JobKind::CheckpointCapture,
        JobKind::CheckpointDelete,
        JobKind::ForkCapture,
        JobKind::ForkDelete,
        JobKind::CheckpointRestore,
        JobKind::LiveMigration,
        JobKind::R2Hibernate,
        JobKind::R2UffdWake,
        JobKind::ColdOciPull,
        JobKind::NodeDrain,
        JobKind::DestroyGc,
        JobKind::SevSnpBoot,
    ];
    for kind in all {
        assert_eq!(JobKind::parse(kind.as_str()), Some(kind));
        let step = kind.initial_step();
        assert_eq!(JobStep::parse(step.as_str()), Some(step));
    }
    assert_eq!(JobKind::parse("unknown"), None);
}

#[test]
fn retry_backoff_is_bounded_exponential() {
    assert_eq!(retry_backoff(1), Duration::from_secs(1));
    assert_eq!(retry_backoff(2), Duration::from_secs(2));
    assert_eq!(retry_backoff(3), Duration::from_secs(4));
    assert_eq!(retry_backoff(4), Duration::from_secs(8));
    assert_eq!(retry_backoff(10), Duration::from_secs(60));
    assert_eq!(retry_backoff(99), Duration::from_secs(60));
}

#[test]
fn parse_bool_flag_accepts_truthy_and_rejects_falsy() {
    assert!(parse_bool_flag(Some("1")));
    assert!(parse_bool_flag(Some("true")));
    assert!(parse_bool_flag(Some("TRUE")));
    assert!(parse_bool_flag(Some(" yes ")));
    assert!(!parse_bool_flag(None));
    assert!(!parse_bool_flag(Some("")));
    assert!(!parse_bool_flag(Some("0")));
    assert!(!parse_bool_flag(Some("false")));
    assert!(!parse_bool_flag(Some("no")));
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn atomic_outbox_single_flight_claim_advance_and_reclaim() -> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        // Enqueue atomically in a transaction; duplicate active enqueue is idempotent.
        let req = EnqueueJobRequest::new(JobKind::SnapshotCapture, "snap-d3b-1")
            .with_generation(3)
            .with_max_attempts(2);
        let first = store::enqueue_job(&pool, &req).await?;
        let job_id = match first {
            EnqueueOutcome::Enqueued { job_id } => job_id,
            EnqueueOutcome::AlreadyActive => anyhow::bail!("expected first enqueue to insert"),
        };
        let dup = store::enqueue_job(&pool, &req).await?;
        assert_eq!(dup, EnqueueOutcome::AlreadyActive);

        // Claim with FOR UPDATE SKIP LOCKED; second worker sees None.
        let claimed = store::claim_next_job(&pool, "worker-a", Duration::from_secs(30))
            .await?
            .expect("job should be claimed");
        assert_eq!(claimed.id, job_id);
        assert_eq!(claimed.parsed_kind(), Some(JobKind::SnapshotCapture));
        assert_eq!(claimed.parsed_state(), Some(JobState::Running));
        assert_eq!(claimed.parsed_step(), Some(JobStep::CaptureRaw));
        assert_eq!(claimed.attempts, 1);

        let second_claim =
            store::claim_next_job(&pool, "worker-b", Duration::from_secs(30)).await?;
        assert!(second_claim.is_none(), "active leased job must be skipped");

        // Advance step and verify persistence.
        let lease_a = store::JobLeaseRef {
            job_id: &job_id,
            lease_owner: "worker-a",
            kind: JobKind::SnapshotCapture.as_str(),
            environment_id: None,
        };
        let advanced = store::advance_step(
            &pool,
            lease_a,
            JobStep::CaptureRaw,
            JobStep::Clear,
            &serde_json::json!({ "raw_captured": true }),
        )
        .await?;
        assert!(advanced);

        // Simulate expired lease and verify level-triggered reclaim returns it to pending.
        sqlx::query(
            "UPDATE public.orchestration_jobs
                SET lease_expires_at = now() - interval '5 seconds'
              WHERE id = $1",
        )
        .bind(&job_id)
        .execute(&pool)
        .await?;
        let reclaimed = store::reclaim_expired_leases(&pool).await?;
        assert_eq!(reclaimed, 1);

        // Second worker reclaims at the persisted `Clear` step (no duplicate CaptureRaw).
        let reclaimed_job = store::claim_next_job(&pool, "worker-b", Duration::from_secs(30))
            .await?
            .expect("reclaimed job should be claimable");
        assert_eq!(reclaimed_job.id, job_id);
        assert_eq!(reclaimed_job.parsed_step(), Some(JobStep::Clear));
        assert_eq!(reclaimed_job.attempts, 2);

        // Complete the job and verify admin list filter sees it.
        let lease_b = store::JobLeaseRef {
            job_id: &job_id,
            lease_owner: "worker-b",
            kind: JobKind::SnapshotCapture.as_str(),
            environment_id: None,
        };
        let completed = store::complete_job(
            &pool,
            lease_b,
            JobStep::Clear,
            &serde_json::json!({ "done": true }),
        )
        .await?;
        assert!(completed);

        let rows = store::list_jobs(
            &pool,
            &JobListFilter {
                kind: Some(JobKind::SnapshotCapture),
                state: Some(JobState::Completed),
                subject_id: Some("snap-d3b-1".to_owned()),
                limit: 10,
                ..Default::default()
            },
        )
        .await?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, job_id);

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn notify_fires_on_enqueue_reclaim_drain_and_expired_max_attempts_is_not_reclaimed()
-> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        let mut listener = PgListener::connect_with(&pool).await?;
        listener.listen(ORCHESTRATION_JOBS_CHANNEL).await?;

        // 1. Enqueue fires NOTIFY on `orchestration_jobs` with the job kind.
        let req =
            EnqueueJobRequest::new(JobKind::SnapshotCapture, "snap-notify-1").with_max_attempts(1);
        let EnqueueOutcome::Enqueued { job_id } = store::enqueue_job(&pool, &req).await? else {
            anyhow::bail!("expected enqueue to insert");
        };
        let notif = tokio::time::timeout(Duration::from_secs(3), listener.recv()).await??;
        assert_eq!(notif.channel(), ORCHESTRATION_JOBS_CHANNEL);
        assert_eq!(notif.payload(), JobKind::SnapshotCapture.as_str());

        // 2. Claim the job (attempts = 1 == max_attempts), then gracefully release on drain:
        //    must return to `pending` with attempts = 0 (never `failed`) and fire NOTIFY.
        let claimed = store::claim_next_job(&pool, "worker-drain", Duration::from_secs(30))
            .await?
            .expect("job should be claimed");
        assert_eq!(claimed.id, job_id);
        assert_eq!(claimed.attempts, 1);

        let lease = store::JobLeaseRef {
            job_id: &job_id,
            lease_owner: "worker-drain",
            kind: JobKind::SnapshotCapture.as_str(),
            environment_id: None,
        };
        assert!(store::release_lease_for_drain(&pool, lease).await?);
        let drain_notif = tokio::time::timeout(Duration::from_secs(3), listener.recv()).await??;
        assert_eq!(drain_notif.payload(), JobKind::SnapshotCapture.as_str());

        let (state, attempts): (String, i32) =
            sqlx::query_as("SELECT state, attempts FROM public.orchestration_jobs WHERE id = $1")
                .bind(&job_id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(state, JobState::Pending.as_str());
        assert_eq!(attempts, 0);

        // 3. Re-claim (attempts = 1 == max_attempts) and expire its lease:
        //    claim_next_job MUST NOT re-claim past max_attempts, and reclaim_expired_leases
        //    transitions it to terminal `failed`.
        let reclaimed_once =
            store::claim_next_job(&pool, "worker-crashed", Duration::from_secs(30))
                .await?
                .expect("drained job should be claimable again");
        assert_eq!(reclaimed_once.id, job_id);
        assert_eq!(reclaimed_once.attempts, 1);

        sqlx::query(
            "UPDATE public.orchestration_jobs
                SET lease_expires_at = now() - interval '5 seconds'
              WHERE id = $1",
        )
        .bind(&job_id)
        .execute(&pool)
        .await?;

        let must_not_claim =
            store::claim_next_job(&pool, "worker-other", Duration::from_secs(30)).await?;
        assert!(
            must_not_claim.is_none(),
            "expired lease at attempts == max_attempts must not be re-claimed"
        );

        let expired_count = store::reclaim_expired_leases(&pool).await?;
        assert_eq!(expired_count, 1);
        let final_state: String =
            sqlx::query_scalar("SELECT state FROM public.orchestration_jobs WHERE id = $1")
                .bind(&job_id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(final_state, JobState::Failed.as_str());

        // 4. Reclaiming an expired lease with remaining attempts fires `reclaimed` NOTIFY.
        let req2 =
            EnqueueJobRequest::new(JobKind::ForkDelete, "fork-notify-2").with_max_attempts(3);
        let EnqueueOutcome::Enqueued { job_id: job_id_2 } =
            store::enqueue_job(&pool, &req2).await?
        else {
            anyhow::bail!("expected second enqueue to insert");
        };
        let _ = tokio::time::timeout(Duration::from_secs(3), listener.recv()).await??;
        let _ = store::claim_next_job(&pool, "worker-crashed-2", Duration::from_secs(30))
            .await?
            .expect("second job should be claimed");
        sqlx::query(
            "UPDATE public.orchestration_jobs
                SET lease_expires_at = now() - interval '5 seconds'
              WHERE id = $1",
        )
        .bind(&job_id_2)
        .execute(&pool)
        .await?;
        assert_eq!(store::reclaim_expired_leases(&pool).await?, 1);
        let reclaim_notif = tokio::time::timeout(Duration::from_secs(3), listener.recv()).await??;
        assert_eq!(reclaim_notif.payload(), "reclaimed");

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn skip_locked_concurrent_workers_claim_disjoint_jobs() -> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        const TOTAL_JOBS: usize = 24;
        const WORKERS: usize = 6;

        let mut expected_ids = HashSet::with_capacity(TOTAL_JOBS);
        for idx in 0..TOTAL_JOBS {
            let kind = match idx % 3 {
                0 => JobKind::DestroyGc,
                1 => JobKind::LiveMigration,
                _ => JobKind::SnapshotDelete,
            };
            let req = EnqueueJobRequest::new(kind, format!("subj-concurrent-{idx}"));
            let EnqueueOutcome::Enqueued { job_id } = store::enqueue_job(&pool, &req).await? else {
                anyhow::bail!("expected job {idx} to enqueue");
            };
            expected_ids.insert(job_id);
        }

        let mut handles = Vec::with_capacity(WORKERS);
        for w in 0..WORKERS {
            let pool = pool.clone();
            handles.push(tokio::spawn(async move {
                let owner = format!("worker-{w}");
                let mut claimed = Vec::new();
                while let Some(job) =
                    store::claim_next_job(&pool, &owner, Duration::from_secs(30)).await?
                {
                    claimed.push(job.id);
                }
                Ok::<Vec<String>, sqlx::Error>(claimed)
            }));
        }

        let mut all_claimed = Vec::with_capacity(TOTAL_JOBS);
        for handle in handles {
            let claimed = handle.await??;
            all_claimed.extend(claimed);
        }

        assert_eq!(
            all_claimed.len(),
            TOTAL_JOBS,
            "every enqueued job must be claimed exactly once"
        );
        let unique_claimed: HashSet<String> = all_claimed.into_iter().collect();
        assert_eq!(
            unique_claimed, expected_ids,
            "FOR UPDATE SKIP LOCKED must never double-claim or drop a job"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn transactional_outbox_rollback_leaves_no_job_or_notify_and_commit_is_atomic()
-> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        let mut listener = PgListener::connect_with(&pool).await?;
        listener.listen(ORCHESTRATION_JOBS_CHANNEL).await?;

        // 1. Rolled-back transaction leaves neither the job row nor a NOTIFY.
        let req = EnqueueJobRequest::new(JobKind::DestroyGc, "env-outbox-rollback");
        {
            let mut tx = pool.begin().await?;
            let outcome = store::enqueue_job_in_tx(&mut tx, &req).await?;
            assert!(matches!(outcome, EnqueueOutcome::Enqueued { .. }));
            tx.rollback().await?;
        }

        let count_after_rollback: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM public.orchestration_jobs WHERE subject_id = $1",
        )
        .bind("env-outbox-rollback")
        .fetch_one(&pool)
        .await?;
        assert_eq!(count_after_rollback, 0);

        let spurious_notify =
            tokio::time::timeout(Duration::from_millis(150), listener.recv()).await;
        assert!(
            spurious_notify.is_err(),
            "rolled-back transaction must not deliver pg_notify"
        );

        // 2. Committed transaction persists the job row and delivers pg_notify atomically.
        let committed_id = {
            let mut tx = pool.begin().await?;
            let outcome = store::enqueue_job_in_tx(&mut tx, &req).await?;
            let EnqueueOutcome::Enqueued { job_id } = outcome else {
                anyhow::bail!("expected committed outbox enqueue to insert");
            };
            tx.commit().await?;
            job_id
        };

        let notif = tokio::time::timeout(Duration::from_secs(3), listener.recv()).await??;
        assert_eq!(notif.channel(), ORCHESTRATION_JOBS_CHANNEL);
        assert_eq!(notif.payload(), JobKind::DestroyGc.as_str());

        let persisted_state: String =
            sqlx::query_scalar("SELECT state FROM public.orchestration_jobs WHERE id = $1")
                .bind(&committed_id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(persisted_state, JobState::Pending.as_str());
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn lease_heartbeat_renewal_fences_owner_and_retry_backoff_dead_letters() -> anyhow::Result<()>
{
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        let req =
            EnqueueJobRequest::new(JobKind::LiveMigration, "env-heartbeat-1").with_max_attempts(2);
        let EnqueueOutcome::Enqueued { job_id } = store::enqueue_job(&pool, &req).await? else {
            anyhow::bail!("expected enqueue");
        };

        let claimed = store::claim_next_job(&pool, "worker-a", Duration::from_secs(5))
            .await?
            .expect("expected job claim");
        assert_eq!(claimed.id, job_id);
        let initial_expiry = claimed.lease_expires_at.expect("lease_expires_at set");

        // Active owner can renew; wrong owner is fenced out.
        assert!(store::renew_lease(&pool, &job_id, "worker-a", Duration::from_secs(60)).await?);
        assert!(!store::renew_lease(&pool, &job_id, "worker-b", Duration::from_secs(60)).await?);

        let extended_expiry: time::OffsetDateTime = sqlx::query_scalar(
            "SELECT lease_expires_at FROM public.orchestration_jobs WHERE id = $1",
        )
        .bind(&job_id)
        .fetch_one(&pool)
        .await?;
        assert!(extended_expiry > initial_expiry);

        // Retry attempt 1 of 2 with 30s backoff: returns to pending with run_after in the future.
        let lease_a = store::JobLeaseRef {
            job_id: &job_id,
            lease_owner: "worker-a",
            kind: JobKind::LiveMigration.as_str(),
            environment_id: None,
        };
        let state_after_retry = store::retry_or_fail_job(
            &pool,
            lease_a,
            JobStep::Execute,
            "transient worker timeout",
            Duration::from_secs(30),
        )
        .await?;
        assert_eq!(state_after_retry, Some(JobState::Pending));

        // Immediate claim respects run_after backoff.
        assert!(
            store::claim_next_job(&pool, "worker-b", Duration::from_secs(30))
                .await?
                .is_none()
        );

        // Advance run_after past now(), claim attempt 2 of 2, then fail into terminal dead-letter.
        sqlx::query(
            "UPDATE public.orchestration_jobs SET run_after = now() - interval '1 second' WHERE id = $1",
        )
        .bind(&job_id)
        .execute(&pool)
        .await?;
        let second_claim = store::claim_next_job(&pool, "worker-b", Duration::from_secs(30))
            .await?
            .expect("job should be claimable after backoff");
        assert_eq!(second_claim.attempts, 2);

        let lease_b = store::JobLeaseRef {
            job_id: &job_id,
            lease_owner: "worker-b",
            kind: JobKind::LiveMigration.as_str(),
            environment_id: None,
        };
        let dead_letter_state = store::retry_or_fail_job(
            &pool,
            lease_b,
            JobStep::Execute,
            "exhausted retries",
            Duration::from_secs(30),
        )
        .await?;
        assert_eq!(dead_letter_state, Some(JobState::Failed));

        // Dead-lettered job cannot be renewed and no longer blocks a fresh enqueue for the same subject.
        assert!(!store::renew_lease(&pool, &job_id, "worker-b", Duration::from_secs(30)).await?);
        let (last_error, completed_at): (Option<String>, Option<time::OffsetDateTime>) =
            sqlx::query_as(
                "SELECT last_error, completed_at FROM public.orchestration_jobs WHERE id = $1",
            )
            .bind(&job_id)
            .fetch_one(&pool)
            .await?;
        assert_eq!(last_error.as_deref(), Some("exhausted retries"));
        assert!(completed_at.is_some());

        let fresh = store::enqueue_job(&pool, &req).await?;
        assert!(
            matches!(fresh, EnqueueOutcome::Enqueued { .. }),
            "dead-lettered job must not block a new active enqueue for the same subject"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn request_destroy_with_outbox_and_claim_inline_destroying_fence() -> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let user_id = format!("usr_jobs_{suffix}");
        let org_id = format!("org_jobs_{suffix}");
        let preset_id = format!("pre_jobs_{suffix}");
        let env_id = format!("env_jobs_{suffix}");

        sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
            .bind(&user_id)
            .bind(format!("{suffix}@jobs.invalid"))
            .execute(&pool)
            .await?;
        sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)")
            .bind(&org_id)
            .bind("Jobs test")
            .bind(format!("jobs-{suffix}"))
            .bind(&user_id)
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO environment_presets (id, org_id, name, slug, project_spec)
             VALUES ($1, $2, $3, $4, '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
        )
        .bind(&preset_id)
        .bind(&org_id)
        .bind("Jobs test")
        .bind(format!("jobs-{suffix}"))
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO environments
                    (id, org_id, created_by, type, state, desired_state, preset_id, project_spec)
             VALUES ($1, $2, $3, 'sandbox', 'running', 'started', $4,
                     '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
        )
        .bind(&env_id)
        .bind(&org_id)
        .bind(&user_id)
        .bind(&preset_id)
        .execute(&pool)
        .await?;

        let mut listener = PgListener::connect_with(&pool).await?;
        listener.listen(ORCHESTRATION_JOBS_CHANNEL).await?;

        // 1. Atomic outbox destroy commits state='destroying', desired_state='destroyed',
        //    and enqueues JobKind::DestroyGc + pg_notify in one Postgres transaction.
        let lifecycle = crate::lifecycle::Service::for_pool(pool.clone());
        assert!(lifecycle.request_destroy_with_outbox(&env_id, "running").await?);

        let notif = tokio::time::timeout(Duration::from_secs(3), listener.recv()).await??;
        assert_eq!(notif.payload(), JobKind::DestroyGc.as_str());

        let (state, desired): (String, String) =
            sqlx::query_as("SELECT state, desired_state FROM public.environments WHERE id = $1")
                .bind(&env_id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(state, "destroying");
        assert_eq!(desired, "destroyed");

        let jobs = store::list_jobs(
            &pool,
            &JobListFilter {
                kind: Some(JobKind::DestroyGc),
                state: Some(JobState::Pending),
                subject_id: Some(env_id.clone()),
                limit: 10,
                ..Default::default()
            },
        )
        .await?;
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].environment_id.as_deref(), Some(env_id.as_str()));

        // 2. claim_inline_destroying acquires generation 1 when generation is 0,
        //    blocks concurrent inline claims while active, and hands off after mark_inline_op_done.
        let auth1 = ActivityAuthority::claim_inline_destroying(&pool, &env_id)
            .await?
            .expect("should claim generation 1 for destroying environment");
        assert!(
            ActivityAuthority::claim_inline_destroying(&pool, &env_id)
                .await?
                .is_none(),
            "active inline destroy claim must block concurrent claim"
        );
        auth1.mark_inline_op_done("destroy").await?;

        let auth2 = ActivityAuthority::claim_inline_destroying(&pool, &env_id)
            .await?
            .expect("completed inline claim can be taken over in place");
        auth2.mark_inline_op_done("destroy").await?;

        // 3. When a live Temporal workflow owns the generation, claim_inline_destroying
        //    returns Ok(None) so orchestration_jobs never races Temporal.
        sqlx::query(
            "UPDATE environment_operation_generation_claims
                SET workflow_run_id = 'temporal-live-run-1'
              WHERE environment_id = $1 AND generation = 1",
        )
        .bind(&env_id)
        .execute(&pool)
        .await?;
        assert!(
            ActivityAuthority::claim_inline_destroying(&pool, &env_id)
                .await?
                .is_none(),
            "live Temporal workflow claim must prevent inline destroy takeover"
        );

        Ok(())
    }
    .await;
    db.finish(result).await
}
