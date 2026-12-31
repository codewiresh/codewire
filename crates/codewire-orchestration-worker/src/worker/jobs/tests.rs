use std::collections::HashSet;
use std::time::Duration;

use sqlx::postgres::PgListener;

use super::dispatch::resolve_native_job_kind;
use super::executor::{StepOutcome, retry_backoff};
use super::lifecycle_steps::{
    EnvStateRow, classify_boot_execute_precheck, classify_r2_hibernate_verify,
    classify_r2_uffd_wake_verify,
};
use super::{
    COLD_OCI_PULL_JOBS_ENV, DESTROY_GC_JOBS_ENV, EnqueueJobRequest, EnqueueOutcome, JobKind,
    JobListFilter, JobState, JobStep, MIGRATION_JOBS_ENV, ORCHESTRATION_JOBS_CHANNEL,
    R2_HIBERNATE_JOBS_ENV, R2_UFFD_WAKE_JOBS_ENV, SEV_SNP_BOOT_JOBS_ENV, TEMPORAL_DISABLED_ENV,
    flag_enabled_or_temporal_disabled, parse_bool_flag, store,
};
use crate::worker::activity_authority::ActivityAuthority;

#[test]
fn execute_job_future_stays_within_2_mib_worker_budget() {
    fn future_size_of_4<A, B, C, D, F, Fut>(_: F) -> usize
    where
        F: FnOnce(A, B, C, D) -> Fut,
        Fut: std::future::Future,
    {
        std::mem::size_of::<Fut>()
    }

    let size = future_size_of_4(super::executor::execute_job);
    assert!(
        size <= 16 * 1024,
        "execute_job future grew to {size} bytes; box heavy step state machines"
    );
}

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

#[test]
fn phase2_job_flags_follow_d3b_naming_and_initial_steps() {
    let flags = [
        DESTROY_GC_JOBS_ENV,
        MIGRATION_JOBS_ENV,
        R2_HIBERNATE_JOBS_ENV,
        R2_UFFD_WAKE_JOBS_ENV,
        COLD_OCI_PULL_JOBS_ENV,
        SEV_SNP_BOOT_JOBS_ENV,
    ];
    for flag in flags {
        assert!(
            flag.starts_with("CODEWIRE_D3B_") && flag.ends_with("_JOBS"),
            "unexpected D3B flag naming: {flag}"
        );
    }
    for kind in [
        JobKind::R2Hibernate,
        JobKind::R2UffdWake,
        JobKind::ColdOciPull,
        JobKind::SevSnpBoot,
    ] {
        assert_eq!(kind.initial_step(), JobStep::Execute);
    }
    for step in [
        JobStep::CaptureRaw,
        JobStep::Clear,
        JobStep::Keep,
        JobStep::Abandon,
        JobStep::TriggerTargetCreate,
        JobStep::DeleteObjects,
        JobStep::ExecuteRestore,
        JobStep::RollbackRestore,
        JobStep::Prepare,
        JobStep::Execute,
        JobStep::Verify,
        JobStep::Finalize,
    ] {
        assert_eq!(JobStep::parse(step.as_str()), Some(step));
    }
}

#[test]
fn temporal_disabled_flag_implies_all_d3b_job_flags() {
    assert_eq!(TEMPORAL_DISABLED_ENV, "CODEWIRE_TEMPORAL_DISABLED");
    assert!(flag_enabled_or_temporal_disabled(true, None));
    assert!(flag_enabled_or_temporal_disabled(true, Some("0")));
    assert!(flag_enabled_or_temporal_disabled(true, Some("false")));
    assert!(flag_enabled_or_temporal_disabled(false, Some("1")));
    assert!(flag_enabled_or_temporal_disabled(false, Some("true")));
    assert!(!flag_enabled_or_temporal_disabled(false, None));
    assert!(!flag_enabled_or_temporal_disabled(false, Some("0")));
}

#[test]
fn resolve_native_job_kind_maps_supported_actions_and_rejects_unmigrated() {
    assert_eq!(
        resolve_native_job_kind("destroy", "running", "destroyed", "standard", true, false)
            .unwrap(),
        Some(JobKind::DestroyGc)
    );
    assert_eq!(
        resolve_native_job_kind("stop", "running", "stopped", "standard", true, false).unwrap(),
        Some(JobKind::R2Hibernate)
    );
    assert_eq!(
        resolve_native_job_kind("start", "stopped", "started", "standard", true, false).unwrap(),
        Some(JobKind::R2UffdWake)
    );
    assert_eq!(
        resolve_native_job_kind("restore", "running", "started", "standard", true, false).unwrap(),
        Some(JobKind::CheckpointRestore)
    );
    assert_eq!(
        resolve_native_job_kind("create", "pending", "started", "standard", false, false).unwrap(),
        Some(JobKind::ColdOciPull)
    );
    assert_eq!(
        resolve_native_job_kind("create", "pending", "started", "confidential", false, false)
            .unwrap(),
        Some(JobKind::SevSnpBoot)
    );
    // Inline create already transitioned creating -> running with setup_complete = false:
    // both `create` and `reconcile` must dispatch RetrySetup so setup never hangs.
    assert_eq!(
        resolve_native_job_kind("create", "running", "started", "standard", false, false).unwrap(),
        Some(JobKind::RetrySetup)
    );

    assert_eq!(
        resolve_native_job_kind("resize", "resizing", "resized", "standard", true, false).unwrap(),
        Some(JobKind::EnvironmentResize)
    );
    assert_eq!(
        resolve_native_job_kind(
            "retry_setup",
            "running",
            "started",
            "standard",
            false,
            false
        )
        .unwrap(),
        Some(JobKind::RetrySetup)
    );
    assert_eq!(
        resolve_native_job_kind(
            "restart_sources",
            "stopping",
            "started",
            "standard",
            true,
            false
        )
        .unwrap(),
        Some(JobKind::RestartSources)
    );

    // Reconcile resolves based on desired_state + state + isolation_tier + setup state.
    assert_eq!(
        resolve_native_job_kind(
            "reconcile",
            "destroying",
            "destroyed",
            "standard",
            true,
            false
        )
        .unwrap(),
        Some(JobKind::DestroyGc)
    );
    assert_eq!(
        resolve_native_job_kind("reconcile", "resizing", "resized", "standard", true, false)
            .unwrap(),
        Some(JobKind::EnvironmentResize)
    );
    assert_eq!(
        resolve_native_job_kind("reconcile", "stopping", "started", "standard", true, false)
            .unwrap(),
        Some(JobKind::RestartSources)
    );
    assert_eq!(
        resolve_native_job_kind("reconcile", "restoring", "started", "standard", true, false)
            .unwrap(),
        Some(JobKind::CheckpointRestore)
    );
    assert_eq!(
        resolve_native_job_kind("reconcile", "running", "stopped", "standard", true, false)
            .unwrap(),
        Some(JobKind::R2Hibernate)
    );
    assert_eq!(
        resolve_native_job_kind("reconcile", "stopped", "stopped", "standard", true, false)
            .unwrap(),
        None
    );
    assert_eq!(
        resolve_native_job_kind("reconcile", "pending", "started", "standard", false, false)
            .unwrap(),
        Some(JobKind::ColdOciPull)
    );
    assert_eq!(
        resolve_native_job_kind(
            "reconcile",
            "creating",
            "started",
            "confidential",
            false,
            false
        )
        .unwrap(),
        Some(JobKind::SevSnpBoot)
    );
    assert_eq!(
        resolve_native_job_kind("reconcile", "stopped", "started", "standard", true, false)
            .unwrap(),
        Some(JobKind::R2UffdWake)
    );
    assert_eq!(
        resolve_native_job_kind("reconcile", "running", "started", "standard", false, false)
            .unwrap(),
        Some(JobKind::RetrySetup)
    );
    assert_eq!(
        resolve_native_job_kind("reconcile", "running", "started", "standard", true, false)
            .unwrap(),
        None
    );
    assert_eq!(
        resolve_native_job_kind("reconcile", "running", "started", "standard", false, true)
            .unwrap(),
        None
    );

    // Unknown actions still fail closed when Temporal is disabled.
    assert!(
        resolve_native_job_kind("unknown", "running", "started", "standard", true, false).is_err(),
        "expected unknown action to fail closed without Temporal"
    );
}

#[test]
fn boot_execute_precheck_advances_running_unsetup_sandbox_to_finalize() {
    let running_needs_setup = EnvStateRow {
        state: "running".to_owned(),
        desired_state: "started".to_owned(),
        hibernated: false,
        setup_complete: false,
        setup_failed: false,
    };
    assert!(
        matches!(
            classify_boot_execute_precheck(Some(&running_needs_setup)),
            Some(StepOutcome::Advance {
                next_step: JobStep::Finalize,
                ..
            })
        ),
        "running sandbox with setup_complete=false must advance to Finalize so setup runs"
    );

    let running_setup_done = EnvStateRow {
        state: "running".to_owned(),
        desired_state: "started".to_owned(),
        hibernated: false,
        setup_complete: true,
        setup_failed: false,
    };
    assert!(matches!(
        classify_boot_execute_precheck(Some(&running_setup_done)),
        Some(StepOutcome::Complete { .. })
    ));

    let running_setup_failed = EnvStateRow {
        state: "running".to_owned(),
        desired_state: "started".to_owned(),
        hibernated: false,
        setup_complete: false,
        setup_failed: true,
    };
    assert!(matches!(
        classify_boot_execute_precheck(Some(&running_setup_failed)),
        Some(StepOutcome::Complete { .. })
    ));

    let creating = EnvStateRow {
        state: "creating".to_owned(),
        desired_state: "started".to_owned(),
        hibernated: false,
        setup_complete: false,
        setup_failed: false,
    };
    assert!(classify_boot_execute_precheck(Some(&creating)).is_none());
}

#[test]
fn verify_steps_reschedule_with_backoff_instead_of_hot_spinning_to_execute() {
    let unsettled_hibernate = EnvStateRow {
        state: "running".to_owned(),
        desired_state: "stopped".to_owned(),
        hibernated: false,
        setup_complete: true,
        setup_failed: false,
    };
    assert!(
        matches!(
            classify_r2_hibernate_verify("env-spin-1", Some(&unsettled_hibernate)),
            StepOutcome::RetryAt {
                next_step: JobStep::Execute,
                ..
            }
        ),
        "unsettled hibernate verify must return RetryAt(Execute), never Advance(Execute)"
    );

    let settled_hibernate = EnvStateRow {
        state: "stopped".to_owned(),
        desired_state: "stopped".to_owned(),
        hibernated: true,
        setup_complete: true,
        setup_failed: false,
    };
    assert!(matches!(
        classify_r2_hibernate_verify("env-spin-1", Some(&settled_hibernate)),
        StepOutcome::Complete { .. }
    ));

    let unsettled_wake = EnvStateRow {
        state: "starting".to_owned(),
        desired_state: "started".to_owned(),
        hibernated: false,
        setup_complete: true,
        setup_failed: false,
    };
    assert!(
        matches!(
            classify_r2_uffd_wake_verify("env-spin-2", Some(&unsettled_wake)),
            StepOutcome::RetryAt {
                next_step: JobStep::Execute,
                ..
            }
        ),
        "unsettled wake verify must return RetryAt(Execute), never Advance(Execute)"
    );

    let errored_wake = EnvStateRow {
        state: "error".to_owned(),
        desired_state: "started".to_owned(),
        hibernated: false,
        setup_complete: true,
        setup_failed: false,
    };
    assert!(matches!(
        classify_r2_uffd_wake_verify("env-spin-2", Some(&errored_wake)),
        StepOutcome::FailTerminal(_)
    ));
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

async fn insert_test_environment(
    pool: &sqlx::PgPool,
    suffix: &str,
    state: &str,
    desired_state: &str,
    isolation_tier: &str,
) -> anyhow::Result<(String, String)> {
    insert_test_environment_with_profile(pool, suffix, state, desired_state, isolation_tier, None)
        .await
}

async fn insert_test_environment_with_profile(
    pool: &sqlx::PgPool,
    suffix: &str,
    state: &str,
    desired_state: &str,
    isolation_tier: &str,
    runtime_profile: Option<&str>,
) -> anyhow::Result<(String, String)> {
    let user_id = format!("usr_p2_{suffix}");
    let org_id = format!("org_p2_{suffix}");
    let preset_id = format!("pre_p2_{suffix}");
    let env_id = format!("env_p2_{suffix}");

    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
        .bind(&user_id)
        .bind(format!("{suffix}@jobs-p2.invalid"))
        .execute(pool)
        .await?;
    sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)")
        .bind(&org_id)
        .bind("Jobs Phase 2 test")
        .bind(format!("jobs-p2-{suffix}"))
        .bind(&user_id)
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO environment_presets (id, org_id, name, slug, project_spec)
         VALUES ($1, $2, $3, $4, '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
    )
    .bind(&preset_id)
    .bind(&org_id)
    .bind("Jobs Phase 2 test")
    .bind(format!("jobs-p2-{suffix}"))
    .execute(pool)
    .await?;
    if let Some(profile) = runtime_profile {
        sqlx::query(
            "INSERT INTO environments
                    (id, org_id, created_by, type, state, desired_state, isolation_tier,
                     runtime_profile, preset_id, project_spec)
             VALUES ($1, $2, $3, 'sandbox', $4, $5, $6, $7, $8,
                     '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
        )
        .bind(&env_id)
        .bind(&org_id)
        .bind(&user_id)
        .bind(state)
        .bind(desired_state)
        .bind(isolation_tier)
        .bind(profile)
        .bind(&preset_id)
        .execute(pool)
        .await?;
    } else {
        sqlx::query(
            "INSERT INTO environments
                    (id, org_id, created_by, type, state, desired_state, isolation_tier,
                     preset_id, project_spec)
             VALUES ($1, $2, $3, 'sandbox', $4, $5, $6, $7,
                     '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
        )
        .bind(&env_id)
        .bind(&org_id)
        .bind(&user_id)
        .bind(state)
        .bind(desired_state)
        .bind(isolation_tier)
        .bind(&preset_id)
        .execute(pool)
        .await?;
    }

    Ok((org_id, env_id))
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn phase2_transactional_outbox_hibernate_wake_and_boot_retry_are_atomic() -> anyhow::Result<()>
{
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let (org_id, env_id) =
            insert_test_environment(&pool, &suffix, "running", "started", "standard").await?;

        let mut listener = PgListener::connect_with(&pool).await?;
        listener.listen(ORCHESTRATION_JOBS_CHANNEL).await?;
        let lifecycle = crate::lifecycle::Service::for_pool(pool.clone());

        // 1. Atomic outbox hibernate commits desired_state='stopped', stop_reason,
        //    and enqueues JobKind::R2Hibernate + pg_notify in one transaction.
        assert!(
            lifecycle
                .request_hibernate_with_outbox(&env_id, &org_id, "hibernate_user")
                .await?
        );
        let notif = tokio::time::timeout(Duration::from_secs(3), listener.recv()).await??;
        assert_eq!(notif.payload(), JobKind::R2Hibernate.as_str());

        let (desired, stop_reason): (String, Option<String>) = sqlx::query_as(
            "SELECT desired_state, stop_reason FROM public.environments WHERE id = $1",
        )
        .bind(&env_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(desired, "stopped");
        assert_eq!(stop_reason.as_deref(), Some("hibernate_user"));

        // Second hibernate call when desired_state is already 'stopped' is a clean no-op.
        assert!(
            !lifecycle
                .request_hibernate_with_outbox(&env_id, &org_id, "hibernate_user")
                .await?
        );

        // 2. Move environment to stopped and verify admit_start_with_outbox atomically
        //    sets desired_state='started' and enqueues JobKind::R2UffdWake + pg_notify.
        sqlx::query("UPDATE public.environments SET state = 'stopped' WHERE id = $1")
            .bind(&env_id)
            .execute(&pool)
            .await?;
        lifecycle
            .admit_start_with_outbox(
                &env_id,
                &org_id,
                "standard",
                crate::lifecycle::StartQuota {
                    credit_enforcement:
                        codewire_server_core::credit_enforcement::CreditEnforcement::Off,
                    quota: crate::quota::OrgQuota {
                        max_concurrent_environments: 100,
                        max_concurrent_sandbox: 100,
                        max_cpu_millicores: 64_000,
                        max_memory_mb: 131_072,
                    },
                    env_type: "sandbox",
                    cpu_millicores: 2000,
                    memory_mb: 4096,
                },
                JobKind::R2UffdWake,
            )
            .await?;
        let wake_notif = tokio::time::timeout(Duration::from_secs(3), listener.recv()).await??;
        assert_eq!(wake_notif.payload(), JobKind::R2UffdWake.as_str());

        // 3. Verify reset_for_retry_with_outbox (ColdOciPull) and
        //    retry_confidential_start_with_outbox (SevSnpBoot) commit atomically.
        sqlx::query("UPDATE public.environments SET state = 'error' WHERE id = $1")
            .bind(&env_id)
            .execute(&pool)
            .await?;
        let retry_quota = crate::lifecycle::StartQuota {
            credit_enforcement: codewire_server_core::credit_enforcement::CreditEnforcement::Off,
            quota: crate::quota::OrgQuota {
                max_concurrent_environments: 100,
                max_concurrent_sandbox: 100,
                max_cpu_millicores: 64_000,
                max_memory_mb: 131_072,
            },
            env_type: "sandbox",
            cpu_millicores: 2000,
            memory_mb: 4096,
        };
        lifecycle
            .reset_for_retry_with_outbox(&env_id, &org_id, retry_quota, JobKind::ColdOciPull)
            .await?;
        let cold_notif = tokio::time::timeout(Duration::from_secs(3), listener.recv()).await??;
        assert_eq!(cold_notif.payload(), JobKind::ColdOciPull.as_str());

        let sev_suffix = uuid::Uuid::new_v4().simple().to_string();
        let (sev_org, sev_env) =
            insert_test_environment(&pool, &sev_suffix, "error", "started", "confidential").await?;
        lifecycle
            .retry_confidential_start_with_outbox(&sev_env, &sev_org, retry_quota)
            .await?;
        let sev_notif = tokio::time::timeout(Duration::from_secs(3), listener.recv()).await??;
        assert_eq!(sev_notif.payload(), JobKind::SevSnpBoot.as_str());

        let sev_state: String =
            sqlx::query_scalar("SELECT state FROM public.environments WHERE id = $1")
                .bind(&sev_env)
                .fetch_one(&pool)
                .await?;
        assert_eq!(sev_state, "pending");

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn phase2_inline_authority_fencing_and_temporal_handoff_guards() -> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        // 1. Stopping / hibernate fence
        let s1 = uuid::Uuid::new_v4().simple().to_string();
        let (_, env_stop) =
            insert_test_environment(&pool, &s1, "running", "stopped", "standard").await?;
        let auth = ActivityAuthority::claim_inline_stopping(&pool, &env_stop)
            .await?
            .expect("should claim generation 1 for hibernate");
        assert!(
            ActivityAuthority::claim_inline_stopping(&pool, &env_stop)
                .await?
                .is_none(),
            "active inline hibernate claim must block concurrent worker"
        );
        auth.mark_inline_op_done("hibernate").await?;

        // 2. Starting / wake fence takes over completed inline claim in place
        sqlx::query(
            "UPDATE public.environments SET state = 'stopped', desired_state = 'started' WHERE id = $1",
        )
        .bind(&env_stop)
        .execute(&pool)
        .await?;
        let wake_auth = ActivityAuthority::claim_inline_starting(&pool, &env_stop)
            .await?
            .expect("wake should take over completed inline claim in place");
        assert_eq!(wake_auth.operation_generation(), 1);
        wake_auth.mark_inline_op_done("wake").await?;

        // Live Temporal workflow blocks inline wake so executor hands off cleanly.
        sqlx::query(
            "UPDATE environment_operation_generation_claims
                SET workflow_run_id = 'temporal-live-wake-run'
              WHERE environment_id = $1 AND generation = 1",
        )
        .bind(&env_stop)
        .execute(&pool)
        .await?;
        assert!(
            ActivityAuthority::claim_inline_starting(&pool, &env_stop)
                .await?
                .is_none(),
            "live Temporal workflow claim must prevent inline wake takeover"
        );

        // 3. Booting fence (ColdOciPull / SevSnpBoot)
        let s2 = uuid::Uuid::new_v4().simple().to_string();
        let (_, env_boot) =
            insert_test_environment(&pool, &s2, "pending", "started", "confidential").await?;
        let boot_auth = ActivityAuthority::claim_inline_booting(&pool, &env_boot, "sev_snp_boot")
            .await?
            .expect("should claim generation 1 for sev_snp_boot");
        assert!(
            ActivityAuthority::claim_inline_booting(&pool, &env_boot, "sev_snp_boot")
                .await?
                .is_none()
        );
        boot_auth.mark_inline_op_done("sev_snp_boot").await?;

        sqlx::query(
            "UPDATE environment_operation_generation_claims
                SET workflow_run_id = 'temporal-live-boot-run'
              WHERE environment_id = $1 AND generation = 1",
        )
        .bind(&env_boot)
        .execute(&pool)
        .await?;
        assert!(
            ActivityAuthority::claim_inline_booting(&pool, &env_boot, "sev_snp_boot")
                .await?
                .is_none(),
            "live Temporal workflow claim must prevent inline boot takeover"
        );

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn phase2_step_transitions_and_crash_lease_reclaim_resume_at_finalize() -> anyhow::Result<()>
{
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let (_, env_id) =
            insert_test_environment(&pool, &suffix, "pending", "started", "confidential").await?;

        let req = EnqueueJobRequest::new(JobKind::SevSnpBoot, &env_id).with_environment_id(&env_id);
        let EnqueueOutcome::Enqueued { job_id } = store::enqueue_job(&pool, &req).await? else {
            anyhow::bail!("expected sev_snp_boot enqueue");
        };

        // Worker 1 claims Execute, advances to Finalize, then crashes (lease expires).
        let claimed = store::claim_next_job(&pool, "worker-1", Duration::from_secs(30))
            .await?
            .expect("worker-1 claim");
        assert_eq!(claimed.id, job_id);
        assert_eq!(claimed.parsed_step(), Some(JobStep::Execute));

        let lease1 = store::JobLeaseRef {
            job_id: &job_id,
            lease_owner: "worker-1",
            kind: JobKind::SevSnpBoot.as_str(),
            environment_id: Some(&env_id),
        };
        assert!(
            store::advance_step(
                &pool,
                lease1,
                JobStep::Execute,
                JobStep::Finalize,
                &serde_json::json!({ "booted_native": true, "setup_deferred": true }),
            )
            .await?
        );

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

        // Worker 2 reclaims and resumes directly at Finalize (not Execute).
        let resumed = store::claim_next_job(&pool, "worker-2", Duration::from_secs(30))
            .await?
            .expect("worker-2 reclaim");
        assert_eq!(resumed.id, job_id);
        assert_eq!(resumed.attempts, 2);
        assert_eq!(resumed.parsed_step(), Some(JobStep::Finalize));
        assert_eq!(resumed.checkpoint_json["booted_native"], true);

        let lease2 = store::JobLeaseRef {
            job_id: &job_id,
            lease_owner: "worker-2",
            kind: JobKind::SevSnpBoot.as_str(),
            environment_id: Some(&env_id),
        };
        assert!(
            store::complete_job(
                &pool,
                lease2,
                JobStep::Finalize,
                &serde_json::json!({ "setup_finalized_native": true }),
            )
            .await?
        );

        let journal_count: i64 = sqlx::query_scalar(
            "SELECT count(*)
               FROM public.environment_lifecycle_journal
              WHERE environment_id = $1
                AND actor = 'orchestration_jobs'",
        )
        .bind(&env_id)
        .fetch_one(&pool)
        .await?;
        assert!(
            journal_count >= 2,
            "expected step_transition and completed journal entries, got {journal_count}"
        );

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn verify_retry_at_execute_bounds_attempts_and_cannot_spin_infinitely() -> anyhow::Result<()>
{
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        let req = EnqueueJobRequest::new(JobKind::R2Hibernate, "env-bounded-verify")
            .with_max_attempts(2);
        let EnqueueOutcome::Enqueued { job_id } = store::enqueue_job(&pool, &req).await? else {
            anyhow::bail!("expected enqueue");
        };

        // Attempt 1: Execute -> Verify -> RetryAt(Execute) backs off and resets step to Execute.
        let first = store::claim_next_job(&pool, "worker-1", Duration::from_secs(30))
            .await?
            .expect("attempt 1 claim");
        assert_eq!(first.attempts, 1);
        let lease1 = store::JobLeaseRef {
            job_id: &job_id,
            lease_owner: "worker-1",
            kind: JobKind::R2Hibernate.as_str(),
            environment_id: None,
        };
        assert!(
            store::advance_step(
                &pool,
                lease1,
                JobStep::Execute,
                JobStep::Verify,
                &serde_json::json!({ "stopped_native": true }),
            )
            .await?
        );
        let state1 = store::retry_or_fail_job_at_step(
            &pool,
            lease1,
            JobStep::Verify,
            JobStep::Execute,
            "not yet stopped",
            Duration::from_secs(10),
        )
        .await?;
        assert_eq!(state1, Some(JobState::Pending));

        // Backoff prevents immediate hot-spin reclaim.
        assert!(
            store::claim_next_job(&pool, "worker-2", Duration::from_secs(30))
                .await?
                .is_none(),
            "backoff must prevent immediate reclaim"
        );

        // Once backoff elapses, attempt 2 resumes at Execute and dead-letters at max_attempts.
        sqlx::query(
            "UPDATE public.orchestration_jobs SET run_after = now() - interval '1 second' WHERE id = $1",
        )
        .bind(&job_id)
        .execute(&pool)
        .await?;
        let second = store::claim_next_job(&pool, "worker-2", Duration::from_secs(30))
            .await?
            .expect("attempt 2 claim");
        assert_eq!(second.attempts, 2);
        assert_eq!(second.parsed_step(), Some(JobStep::Execute));

        let lease2 = store::JobLeaseRef {
            job_id: &job_id,
            lease_owner: "worker-2",
            kind: JobKind::R2Hibernate.as_str(),
            environment_id: None,
        };
        let state2 = store::retry_or_fail_job_at_step(
            &pool,
            lease2,
            JobStep::Verify,
            JobStep::Execute,
            "still not stopped",
            Duration::from_secs(10),
        )
        .await?;
        assert_eq!(
            state2,
            Some(JobState::Failed),
            "job must terminate in Failed once attempts reach max_attempts"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn phase4_resize_retry_setup_and_restart_sources_dispatch_and_fencing() -> anyhow::Result<()>
{
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        // 1. Resize dispatch + inline authority fencing + Temporal handoff guard.
        let s1 = uuid::Uuid::new_v4().simple().to_string();
        let (_, env_resize) =
            insert_test_environment(&pool, &s1, "resizing", "resized", "standard").await?;
        let resize_outcome =
            super::dispatch::enqueue_environment_action_job(&pool, &env_resize, "resize").await?;
        assert!(matches!(
            resize_outcome,
            Some(EnqueueOutcome::Enqueued { .. })
        ));
        // Duplicate active dispatch is single-flight idempotent.
        assert_eq!(
            super::dispatch::enqueue_environment_action_job(&pool, &env_resize, "resize").await?,
            Some(EnqueueOutcome::AlreadyActive)
        );
        let claimed = store::claim_next_job(&pool, "worker-p4", Duration::from_secs(30))
            .await?
            .expect("should claim environment_resize job");
        assert_eq!(claimed.parsed_kind(), Some(JobKind::EnvironmentResize));
        assert_eq!(claimed.subject_id, env_resize);

        let resize_auth = ActivityAuthority::claim_inline_resizing(&pool, &env_resize)
            .await?
            .expect("should claim generation 1 for resize");
        assert!(
            ActivityAuthority::claim_inline_resizing(&pool, &env_resize)
                .await?
                .is_none(),
            "active inline resize claim must block concurrent worker"
        );
        resize_auth.mark_inline_op_done("resize").await?;
        sqlx::query(
            "UPDATE environment_operation_generation_claims
                SET workflow_run_id = 'temporal-live-resize-run'
              WHERE environment_id = $1 AND generation = 1",
        )
        .bind(&env_resize)
        .execute(&pool)
        .await?;
        assert!(
            ActivityAuthority::claim_inline_resizing(&pool, &env_resize)
                .await?
                .is_none(),
            "live Temporal workflow claim must prevent inline resize takeover"
        );

        // 2. RetrySetup dispatch + inline authority fencing.
        let s2 = uuid::Uuid::new_v4().simple().to_string();
        let (_, env_setup) =
            insert_test_environment(&pool, &s2, "running", "started", "standard").await?;
        let setup_outcome =
            super::dispatch::enqueue_environment_action_job(&pool, &env_setup, "retry_setup")
                .await?;
        assert!(matches!(
            setup_outcome,
            Some(EnqueueOutcome::Enqueued { .. })
        ));
        let setup_job = store::claim_next_job(&pool, "worker-p4", Duration::from_secs(30))
            .await?
            .expect("should claim retry_setup job");
        assert_eq!(setup_job.parsed_kind(), Some(JobKind::RetrySetup));

        let setup_auth = ActivityAuthority::claim_inline_setup(&pool, &env_setup)
            .await?
            .expect("should claim generation 1 for retry_setup");
        assert!(
            ActivityAuthority::claim_inline_setup(&pool, &env_setup)
                .await?
                .is_none()
        );
        setup_auth.mark_inline_op_done("retry_setup").await?;

        // 3. RestartSources dispatch + reconcile resolution + inline authority fencing.
        let s3 = uuid::Uuid::new_v4().simple().to_string();
        let (_, env_sources) =
            insert_test_environment(&pool, &s3, "stopping", "started", "standard").await?;
        let sources_outcome =
            super::dispatch::enqueue_environment_action_job(&pool, &env_sources, "reconcile")
                .await?;
        assert!(matches!(
            sources_outcome,
            Some(EnqueueOutcome::Enqueued { .. })
        ));
        let sources_job = store::claim_next_job(&pool, "worker-p4", Duration::from_secs(30))
            .await?
            .expect("should claim restart_sources job via reconcile");
        assert_eq!(sources_job.parsed_kind(), Some(JobKind::RestartSources));

        let sources_auth = ActivityAuthority::claim_inline_restart_sources(&pool, &env_sources)
            .await?
            .expect("should claim generation 1 for restart_sources");
        assert!(
            ActivityAuthority::claim_inline_restart_sources(&pool, &env_sources)
                .await?
                .is_none()
        );
        sources_auth.mark_inline_op_done("restart_sources").await?;

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn phase4_billing_kind_isolation_and_defer_without_burning_attempts() -> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        // Billing-owned jobs must NEVER be claimed by orchestration worker's claim_next_job.
        for kind in [
            JobKind::OrgBillingTeardown,
            JobKind::AccountStripeCleanup,
            JobKind::AccountDeletedMail,
        ] {
            let req = EnqueueJobRequest::new(kind, format!("op-{}", kind.as_str()));
            let EnqueueOutcome::Enqueued { .. } = store::enqueue_job(&pool, &req).await? else {
                anyhow::bail!("expected billing job enqueue");
            };
        }
        assert!(
            store::claim_next_job(&pool, "orch-worker-1", Duration::from_secs(30))
                .await?
                .is_none(),
            "orchestration worker must never steal billing-owned jobs"
        );

        // Orchestration-owned OrganizationDeletion and AccountDeletion ARE claimed,
        // and defer_job returns them to pending without burning retry attempts.
        let org_req = EnqueueJobRequest::new(JobKind::OrganizationDeletion, "org-del-op-1")
            .with_generation(1)
            .with_payload_field("operation_id", serde_json::json!("org-del-op-1"))
            .with_payload_field("organization_id", serde_json::json!("org-1"))
            .with_payload_field("generation", serde_json::json!(1));
        let EnqueueOutcome::Enqueued { job_id } = store::enqueue_job(&pool, &org_req).await? else {
            anyhow::bail!("expected organization_deletion enqueue");
        };
        let claimed = store::claim_next_job(&pool, "orch-worker-1", Duration::from_secs(30))
            .await?
            .expect("should claim organization_deletion");
        assert_eq!(claimed.id, job_id);
        assert_eq!(claimed.parsed_kind(), Some(JobKind::OrganizationDeletion));
        assert_eq!(claimed.parsed_step(), Some(JobStep::DestroyEnvironments));
        assert_eq!(claimed.attempts, 1);

        let lease = store::JobLeaseRef {
            job_id: &job_id,
            lease_owner: "orch-worker-1",
            kind: JobKind::OrganizationDeletion.as_str(),
            environment_id: None,
        };
        assert!(store::defer_job(&pool, lease, Duration::from_secs(2)).await?);
        let (state, attempts): (String, i32) =
            sqlx::query_as("SELECT state, attempts FROM public.orchestration_jobs WHERE id = $1")
                .bind(&job_id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(state, "pending");
        assert_eq!(attempts, 0, "defer_job must not consume a retry attempt");

        // AccountDeletion starts at AwaitOrganizations.
        let acct_req = EnqueueJobRequest::new(JobKind::AccountDeletion, "acct-del-op-1")
            .with_payload_field("operation_id", serde_json::json!("acct-del-op-1"));
        store::enqueue_job(&pool, &acct_req).await?;
        let acct_claimed = store::claim_next_job(&pool, "orch-worker-1", Duration::from_secs(30))
            .await?
            .expect("should claim account_deletion");
        assert_eq!(acct_claimed.parsed_kind(), Some(JobKind::AccountDeletion));
        assert_eq!(
            acct_claimed.parsed_step(),
            Some(JobStep::AwaitOrganizations)
        );

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn temporal_disabled_cutover_takeover_non_running_stop_destroy_and_crash_reclaim()
-> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        // 1. Pre-cutover environment with a Temporal workflow run UUID in
        //    environment_operation_generation_claims: blocked when Temporal is
        //    enabled, taken over in place (same generation) when Temporal is
        //    disabled, while active inline claims remain mutually exclusive.
        let s1 = uuid::Uuid::new_v4().simple().to_string();
        let (_, env_legacy) =
            insert_test_environment(&pool, &s1, "running", "stopped", "standard").await?;
        sqlx::query(
            "UPDATE public.environments SET environment_operation_generation = 3 WHERE id = $1",
        )
        .bind(&env_legacy)
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO public.environment_operation_generation_claims
                 (environment_id, workflow_run_id, generation, scheduled_at_unix_nanos)
             VALUES ($1, '019d-pre-cutover-temporal-run', 3, 1700000000000000000)",
        )
        .bind(&env_legacy)
        .execute(&pool)
        .await?;

        assert!(
            ActivityAuthority::claim_inline_for_intent_with_mode(
                &pool,
                &env_legacy,
                "hibernate",
                "stopped",
                &["running", "stopping"],
                false,
            )
            .await?
            .is_none(),
            "enabled Temporal must still decline taking over a Temporal run claim"
        );

        let taken_over = ActivityAuthority::claim_inline_for_intent_with_mode(
            &pool,
            &env_legacy,
            "hibernate",
            "stopped",
            &["running", "stopping"],
            true,
        )
        .await?
        .expect("CODEWIRE_TEMPORAL_DISABLED=1 must take over pre-cutover Temporal claim in place");
        assert_eq!(taken_over.operation_generation(), 3);

        assert!(
            ActivityAuthority::claim_inline_for_intent_with_mode(
                &pool,
                &env_legacy,
                "hibernate",
                "stopped",
                &["running", "stopping"],
                true,
            )
            .await?
            .is_none(),
            "active inline claim must still block concurrent takeover even when Temporal is disabled"
        );
        taken_over.mark_inline_op_done("hibernate").await?;

        // 2. TTL eviction / graced deletion sets desired_state='destroyed' while
        //    state is still 'running' or 'stopped'.
        let s2 = uuid::Uuid::new_v4().simple().to_string();
        let (_, env_ttl) =
            insert_test_environment(&pool, &s2, "running", "destroyed", "standard").await?;
        let ttl_auth = ActivityAuthority::claim_inline_destroying(&pool, &env_ttl)
            .await?
            .expect("claim_inline_destroying must claim running TTL-evicted environment");
        ttl_auth.mark_inline_op_done("destroy").await?;

        // 3. Stopping a non-running environment (e.g. 'starting' or 'error').
        let s3 = uuid::Uuid::new_v4().simple().to_string();
        let (_, env_starting_stop) =
            insert_test_environment(&pool, &s3, "starting", "stopped", "standard").await?;
        let stop_auth = ActivityAuthority::claim_inline_stopping(&pool, &env_starting_stop)
            .await?
            .expect("claim_inline_stopping must claim starting environment");

        // 4. Crashed worker lease expiry releases orphaned inline-op-active claim.
        let req = EnqueueJobRequest::new(JobKind::R2Hibernate, &env_starting_stop)
            .with_environment_id(&env_starting_stop);
        let EnqueueOutcome::Enqueued { job_id } = store::enqueue_job(&pool, &req).await? else {
            anyhow::bail!("expected r2_hibernate enqueue");
        };
        let _claimed = store::claim_next_job(&pool, "crashed-worker", Duration::from_secs(30))
            .await?
            .expect("should claim r2_hibernate job");
        sqlx::query(
            "UPDATE public.orchestration_jobs
                SET lease_expires_at = now() - interval '5 seconds'
              WHERE id = $1",
        )
        .bind(&job_id)
        .execute(&pool)
        .await?;

        // Drop stop_auth without calling mark_inline_op_done to simulate worker crash.
        drop(stop_auth);
        assert!(
            ActivityAuthority::claim_inline_stopping(&pool, &env_starting_stop)
                .await?
                .is_none(),
            "orphaned active claim blocks before lease reclaim"
        );
        let reclaimed = store::reclaim_expired_leases(&pool).await?;
        assert_eq!(reclaimed, 1);

        let recovered_auth = ActivityAuthority::claim_inline_stopping(&pool, &env_starting_stop)
            .await?
            .expect("reclaim_expired_leases must release orphaned inline-op-active claim");
        recovered_auth.mark_inline_op_done("hibernate").await?;

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn metal_v2_inline_needs_setup_dispatches_setup_instead_of_hanging_at_starting()
-> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        // Simulate a Metal V2 inline create that finished TX3 (`creating -> running`)
        // with `setup_complete = false` and marked its inline create claim done.
        let s = uuid::Uuid::new_v4().simple().to_string();
        let (_, env_id) = insert_test_environment_with_profile(
            &pool,
            &s,
            "running",
            "started",
            "standard",
            Some("metal-v2"),
        )
        .await?;
        sqlx::query(
            "UPDATE public.environments
                SET environment_operation_generation = 1
              WHERE id = $1",
        )
        .bind(&env_id)
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO public.sandbox_environment_backend
                (environment_id, namespace, setup_phase, setup_complete)
             VALUES ($1, 'metal-v2', 0, false)
             ON CONFLICT (environment_id) DO UPDATE
               SET setup_phase = 0, setup_complete = false, setup_error = NULL",
        )
        .bind(&env_id)
        .execute(&pool)
        .await?;
        let done_claim = format!("inline-create-done:{env_id}:1");
        sqlx::query(
            "INSERT INTO public.environment_operation_generation_claims
                (environment_id, generation, workflow_run_id, scheduled_at_unix_nanos)
             VALUES ($1, 1, $2, 1)
             ON CONFLICT (environment_id, generation) DO UPDATE
               SET workflow_run_id = EXCLUDED.workflow_run_id,
                   scheduled_at_unix_nanos = 1",
        )
        .bind(&env_id)
        .bind(&done_claim)
        .execute(&pool)
        .await?;

        // 1. Native `reconcile` (e.g. running bootstrap check) and `create` must
        //    both enqueue `RetrySetup` while `setup_complete = false`.
        let reconcile_outcome =
            super::dispatch::enqueue_environment_action_job(&pool, &env_id, "reconcile").await?;
        assert!(matches!(
            reconcile_outcome,
            Some(EnqueueOutcome::Enqueued { .. })
        ));
        let job = store::claim_next_job(&pool, "worker-metal-v2", Duration::from_secs(30))
            .await?
            .expect("reconcile on running unsetup metal-v2 sandbox must enqueue retry_setup");
        assert_eq!(job.parsed_kind(), Some(JobKind::RetrySetup));

        // 2. `claim_inline_setup` must take over the completed inline-create claim
        //    in place without blocking on Temporal.
        let auth = ActivityAuthority::claim_inline_setup(&pool, &env_id)
            .await?
            .expect("claim_inline_setup must take over inline-create-done claim");
        auth.mark_inline_op_done("retry_setup").await?;

        // 3. Once setup completes (`setup_complete = true`), `reconcile` settles
        //    to `Ok(None)` so it stops enqueueing jobs.
        sqlx::query(
            "UPDATE public.sandbox_environment_backend
                SET setup_phase = 2, setup_complete = true
              WHERE environment_id = $1",
        )
        .bind(&env_id)
        .execute(&pool)
        .await?;
        let settled_outcome =
            super::dispatch::enqueue_environment_action_job(&pool, &env_id, "reconcile").await?;
        assert!(
            settled_outcome.is_none(),
            "settled running sandbox with setup_complete=true must not enqueue reconcile jobs"
        );

        Ok(())
    }
    .await;
    db.finish(result).await
}
