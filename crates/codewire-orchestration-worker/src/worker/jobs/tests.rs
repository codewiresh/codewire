use std::time::Duration;

use sqlx::postgres::PgListener;

use super::executor::retry_backoff;
use super::{
    EnqueueJobRequest, EnqueueOutcome, JobKind, JobListFilter, JobState, JobStep,
    ORCHESTRATION_JOBS_CHANNEL, store,
};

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
