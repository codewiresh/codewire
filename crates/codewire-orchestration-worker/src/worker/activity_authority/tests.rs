use super::*;
use crate::worker::setup_lease::{
    PhaseAcquire, PhasePreparation, SetupActivityIdentity, SetupPhaseAuthority,
};

#[tokio::test]
async fn external_mutation_wait_is_bounded() {
    let result = await_external_mutation_with_timeout(
        Duration::from_millis(5),
        std::future::pending::<anyhow::Result<()>>(),
    )
    .await;
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("external mutation exceeded")
    );
}

/// One running Sandbox, for a claim test.
async fn seed_environment(pool: &PgPool) -> String {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let user_id = format!("usr_continued_{suffix}");
    let org_id = format!("org_continued_{suffix}");
    let preset_id = format!("pre_continued_{suffix}");
    let environment_id = format!("env_continued_{suffix}");
    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
        .bind(&user_id)
        .bind(format!("{suffix}@continued.invalid"))
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)")
        .bind(&org_id)
        .bind("Continued test")
        .bind(format!("continued-{suffix}"))
        .bind(&user_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO environment_presets (id, org_id, name, slug, project_spec)
         VALUES ($1, $2, $3, $4, '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
    )
    .bind(&preset_id)
    .bind(&org_id)
    .bind("Continued test")
    .bind(format!("continued-{suffix}"))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO environments
                (id, org_id, created_by, type, state, desired_state, preset_id, project_spec)
         VALUES ($1, $2, $3, 'sandbox', 'running', 'started', $4,
                 '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
    )
    .bind(&environment_id)
    .bind(&org_id)
    .bind(&user_id)
    .bind(&preset_id)
    .execute(pool)
    .await
    .unwrap();
    environment_id
}

async fn generation(pool: &PgPool, environment_id: &str) -> i64 {
    sqlx::query_scalar("SELECT environment_operation_generation FROM environments WHERE id = $1")
        .bind(environment_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// #5950: a run that continued as new from the current holder keeps its
/// generation, once, so a credentialed Sandbox's binding (captured at that
/// generation) stays current; every other claim is fenced as before.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn a_continued_run_takes_over_its_predecessors_generation_once() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let environment_id = seed_environment(&pool).await;
    let claim = |run: &'static str, scheduled: i64, closed_holder: Option<&'static str>| {
        let pool = pool.clone();
        let environment_id = environment_id.clone();
        async move {
            ActivityAuthority::claim_taking_over(
                &pool,
                &environment_id,
                run,
                scheduled,
                closed_holder,
            )
            .await
        }
    };

    assert_eq!(claim("run-a", 10, None).await.unwrap(), 1);
    // A Sandbox bound now captures generation 1.
    let bound_generation = generation(&pool, &environment_id).await;

    // The continued run keeps it, and the environment's generation, which
    // the binding is compared with, does not move.
    assert_eq!(claim("run-b", 20, Some("run-a")).await.unwrap(), 1);
    assert_eq!(generation(&pool, &environment_id).await, bound_generation);
    // Its retry is idempotent; the predecessor's own retry is fenced.
    assert_eq!(claim("run-b", 20, Some("run-a")).await.unwrap(), 1);
    assert!(is_authority_lost(
        &claim("run-a", 10, None).await.unwrap_err()
    ));

    // Once only: a second successor of the same predecessor finds the
    // claim held by run-b and claims as a new run.
    assert_eq!(claim("run-c", 30, Some("run-a")).await.unwrap(), 2);
    // A predecessor that does not hold the current claim hands nothing on.
    assert_eq!(claim("run-d", 40, Some("run-b")).await.unwrap(), 3);
    // Nor does one scheduled later than its successor.
    assert!(is_authority_lost(
        &claim("run-e", 35, Some("run-d")).await.unwrap_err()
    ));
    // A run naming itself is no continuation.
    assert_eq!(claim("run-f", 50, Some("run-f")).await.unwrap(), 4);
    // Without a predecessor, a new run claims the next generation.
    assert_eq!(claim("run-g", 60, None).await.unwrap(), 5);
}

/// The run named by the claim row of `generation`, if any.
async fn holder_of(pool: &PgPool, environment_id: &str, generation: i64) -> Option<String> {
    sqlx::query_scalar(
        "SELECT workflow_run_id FROM environment_operation_generation_claims
          WHERE environment_id = $1 AND generation = $2",
    )
    .bind(environment_id)
    .bind(generation)
    .fetch_optional(pool)
    .await
    .unwrap()
}

/// A claim by `run` whose read of the holder answers `status`, checking
/// that the holder it asks about is `holder`.
async fn claim_reading(
    pool: &PgPool,
    environment_id: &str,
    run: &str,
    scheduled: i64,
    holder: &str,
    status: anyhow::Result<Option<WorkflowExecutionStatus>>,
) -> anyhow::Result<i64> {
    let expected = holder.to_owned();
    ActivityAuthority::claim_after_holder(
        pool,
        environment_id,
        run,
        scheduled,
        |asked| async move {
            assert_eq!(asked, expected, "the claim asks about the current holder");
            status
        },
    )
    .await
}

/// A Sandbox backend row, for the setup lease.
async fn seed_backend(pool: &PgPool, environment_id: &str) {
    sqlx::query(
        "INSERT INTO sandbox_environment_backend (environment_id, namespace)
         VALUES ($1, 'takeover-test')",
    )
    .bind(environment_id)
    .execute(pool)
    .await
    .unwrap();
}

/// Whether the backend row records a setup owner.
async fn setup_owned(pool: &PgPool, environment_id: &str) -> bool {
    sqlx::query_scalar(
        "SELECT setup_owner_generation IS NOT NULL FROM sandbox_environment_backend
          WHERE environment_id = $1",
    )
    .bind(environment_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn setup_identity(generation: i64) -> SetupActivityIdentity {
    // Activity ids are a per-run sequence, so two runs' setups can share one.
    SetupActivityIdentity::new(generation, "7".into(), 1).unwrap()
}

/// #6103: a holder hands its generation on only when Temporal describes it
/// as closed, with any close status.
#[test]
fn only_an_explicitly_closed_holder_hands_its_generation_on() {
    for status in [
        WorkflowExecutionStatus::ContinuedAsNew,
        WorkflowExecutionStatus::Completed,
        WorkflowExecutionStatus::Failed,
        WorkflowExecutionStatus::Terminated,
        WorkflowExecutionStatus::TimedOut,
        WorkflowExecutionStatus::Canceled,
    ] {
        assert!(is_closed(Some(status)), "{status:?}");
    }
    for status in [
        WorkflowExecutionStatus::Running,
        WorkflowExecutionStatus::Unspecified,
    ] {
        assert!(!is_closed(Some(status)), "{status:?}");
    }
    assert!(!is_closed(None), "a run Temporal has no record of");
}

/// #6103: a fresh run, started after the run holding the generation failed,
/// takes the generation over and keeps it, so a credentialed Sandbox bound
/// at it is not restarted. Its retry reads nothing and keeps it; the failed
/// run's own retried claim is fenced.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn a_fresh_run_takes_over_the_generation_of_a_run_that_failed() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let environment_id = seed_environment(&pool).await;
    assert_eq!(
        ActivityAuthority::claim(&pool, &environment_id, "run-a", 10)
            .await
            .unwrap(),
        1
    );

    let failed = Ok(Some(WorkflowExecutionStatus::Failed));
    assert_eq!(
        claim_reading(&pool, &environment_id, "run-b", 20, "run-a", failed)
            .await
            .unwrap(),
        1
    );
    assert_eq!(generation(&pool, &environment_id).await, 1);
    assert_eq!(
        holder_of(&pool, &environment_id, 1).await.as_deref(),
        Some("run-b")
    );

    let retry =
        ActivityAuthority::claim_after_holder(&pool, &environment_id, "run-b", 20, |_| async {
            anyhow::bail!("a run holding the generation reads no holder")
        })
        .await;
    assert_eq!(retry.unwrap(), 1);
    assert!(is_authority_lost(
        &ActivityAuthority::claim(&pool, &environment_id, "run-a", 10)
            .await
            .unwrap_err()
    ));
}

/// #6103: a holder Temporal describes as running, with no status it knows,
/// or has no record of, is not taken over: the new run claims the next
/// generation, which fences it, as a replacement run always has.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn a_holder_still_running_or_unknown_to_temporal_is_not_taken_over() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let environment_id = seed_environment(&pool).await;
    assert_eq!(
        ActivityAuthority::claim(&pool, &environment_id, "run-0", 10)
            .await
            .unwrap(),
        1
    );
    let statuses = [
        Some(WorkflowExecutionStatus::Running),
        Some(WorkflowExecutionStatus::Unspecified),
        None,
    ];
    for (step, status) in (1_i64..).zip(statuses) {
        let holder = format!("run-{}", step - 1);
        let run = format!("run-{step}");
        assert_eq!(
            claim_reading(
                &pool,
                &environment_id,
                &run,
                10 + step * 10,
                &holder,
                Ok(status)
            )
            .await
            .unwrap(),
            step + 1,
            "{status:?}"
        );
        assert_eq!(
            holder_of(&pool, &environment_id, step).await.as_deref(),
            Some(holder.as_str()),
            "{status:?}: the holder's row stays its own"
        );
        assert!(
            is_authority_lost(
                &ActivityAuthority::claim(&pool, &environment_id, &holder, step * 10)
                    .await
                    .unwrap_err()
            ),
            "{status:?}: the holder is fenced"
        );
    }
}

/// #6103: a holder read that fails claims nothing, on every attempt: the
/// generation and the claim rows stay as they were, and the claim activity
/// retries. A read that then succeeds takes over as usual.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn a_failed_holder_read_never_claims_a_new_generation() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let environment_id = seed_environment(&pool).await;
    assert_eq!(
        ActivityAuthority::claim(&pool, &environment_id, "run-a", 10)
            .await
            .unwrap(),
        1
    );
    for attempt in 1..=3 {
        let error = claim_reading(
            &pool,
            &environment_id,
            "run-b",
            20,
            "run-a",
            Err(anyhow::anyhow!("temporal unavailable")),
        )
        .await
        .unwrap_err();
        assert!(!is_authority_lost(&error), "attempt {attempt}: {error:#}");
        assert_eq!(
            generation(&pool, &environment_id).await,
            1,
            "attempt {attempt}"
        );
        assert_eq!(
            holder_of(&pool, &environment_id, 1).await.as_deref(),
            Some("run-a"),
            "attempt {attempt}"
        );
        assert_eq!(
            holder_of(&pool, &environment_id, 2).await,
            None,
            "attempt {attempt}"
        );
    }
    assert_eq!(
        claim_reading(
            &pool,
            &environment_id,
            "run-b",
            20,
            "run-a",
            Ok(Some(WorkflowExecutionStatus::Failed))
        )
        .await
        .unwrap(),
        1
    );
}

/// #6103: two runs that both read the same closed holder race to take it
/// over; the row locks and the conditional UPDATE on the exact row let
/// exactly one of them keep the generation. The other claims as a new run
/// would against the winner: the next generation if it was scheduled later,
/// `AuthorityLost` if earlier.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn two_runs_racing_for_one_closed_holder_take_it_over_once() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    for _ in 0..5 {
        let environment_id = seed_environment(&pool).await;
        assert_eq!(
            ActivityAuthority::claim(&pool, &environment_id, "run-a", 10)
                .await
                .unwrap(),
            1
        );
        // Both runs have read the holder before either claims.
        let both_read = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let racer = |run: &'static str, scheduled: i64| {
            let pool = pool.clone();
            let environment_id = environment_id.clone();
            let both_read = both_read.clone();
            async move {
                ActivityAuthority::claim_after_holder(
                    &pool,
                    &environment_id,
                    run,
                    scheduled,
                    |holder| async move {
                        assert_eq!(holder, "run-a");
                        both_read.wait().await;
                        Ok(Some(WorkflowExecutionStatus::Terminated))
                    },
                )
                .await
            }
        };
        let (b, c) = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(
                tokio::spawn(racer("run-b", 20)),
                tokio::spawn(racer("run-c", 30))
            )
        })
        .await
        .expect("both claims finish");
        let (b, c) = (b.unwrap(), c.unwrap());
        let winner = match (&b, &c) {
            (Ok(1), Ok(2)) => "run-b",
            (Err(error), Ok(1)) if is_authority_lost(error) => "run-c",
            other => panic!("expected exactly one takeover, got {other:?}"),
        };
        assert_eq!(
            holder_of(&pool, &environment_id, 1).await.as_deref(),
            Some(winner)
        );
        let run_a_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM environment_operation_generation_claims
              WHERE environment_id = $1 AND workflow_run_id = 'run-a'",
        )
        .bind(&environment_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(run_a_rows, 0);
    }
}

/// #6103: after a run takes over a terminated run's generation, an activity
/// still executing for the terminated run holds the same generation number,
/// and is refused at its next check by the claim row's run id; the new
/// run's activity writes. A capture outside any run pins the holder too.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn an_activity_of_a_run_whose_generation_was_taken_over_is_refused() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let environment_id = seed_environment(&pool).await;
    assert_eq!(
        ActivityAuthority::claim(&pool, &environment_id, "run-a", 10)
            .await
            .unwrap(),
        1
    );
    let stale = ActivityAuthority::capture_for_run(&pool, &environment_id, 1, "run-a")
        .await
        .unwrap();
    let pinned = ActivityAuthority::capture(&pool, &environment_id, 1)
        .await
        .unwrap();
    assert_eq!(pinned.claim_run(), Some("run-a"));
    assert!(is_authority_lost(
        &ActivityAuthority::capture_for_run(&pool, &environment_id, 1, "run-b")
            .await
            .unwrap_err()
    ));

    let terminated = Ok(Some(WorkflowExecutionStatus::Terminated));
    assert_eq!(
        claim_reading(&pool, &environment_id, "run-b", 20, "run-a", terminated)
            .await
            .unwrap(),
        1
    );
    assert_eq!(stale.operation_generation(), 1);

    let write = |authority: ActivityAuthority, reason: &'static str| {
        let environment_id = environment_id.clone();
        async move {
            authority
                .execute_for_states(
                    &["running"],
                    sqlx::query("UPDATE environments SET error_reason = $1 WHERE id = $2")
                        .bind(reason)
                        .bind(&environment_id),
                )
                .await
        }
    };
    for authority in [stale.clone(), pinned] {
        assert!(is_authority_lost(&authority.ensure().await.unwrap_err()));
        assert!(is_authority_lost(
            &authority.ensure_for_states(&["running"]).await.unwrap_err()
        ));
        assert!(is_authority_lost(
            &write(authority.clone(), "stale").await.unwrap_err()
        ));
        assert!(is_authority_lost(
            &authority
                .begin_external_mutation(&["running"])
                .await
                .err()
                .unwrap()
        ));
    }
    assert!(is_authority_lost(
        &ActivityAuthority::capture_for_run(&pool, &environment_id, 1, "run-a")
            .await
            .unwrap_err()
    ));

    let current = ActivityAuthority::capture_for_run(&pool, &environment_id, 1, "run-b")
        .await
        .unwrap();
    assert_eq!(write(current, "current").await.unwrap().rows_affected(), 1);
    let reason: Option<String> =
        sqlx::query_scalar("SELECT error_reason FROM environments WHERE id = $1")
            .bind(&environment_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reason.as_deref(), Some("current"));
    assert_eq!(
        ActivityAuthority::capture(&pool, &environment_id, 1)
            .await
            .unwrap()
            .claim_run(),
        Some("run-b")
    );
}

/// #6103, #6153: a takeover releases a `claimed` setup owner held at the
/// generation, which has launched nothing, so the old run's next setup step is
/// refused, even with the same activity id and attempt, and the new run's setup
/// acquires the lease as a fresh owner.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn after_a_takeover_the_old_runs_setup_is_refused_and_the_new_runs_acquires() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let environment_id = seed_environment(&pool).await;
    seed_backend(&pool, &environment_id).await;
    assert_eq!(
        ActivityAuthority::claim(&pool, &environment_id, "run-a", 10)
            .await
            .unwrap(),
        1
    );
    let old_setup = SetupPhaseAuthority::new(
        ActivityAuthority::capture_for_run(&pool, &environment_id, 1, "run-a")
            .await
            .unwrap(),
        setup_identity(1),
    )
    .unwrap();
    assert_eq!(
        old_setup.prepare_phase(0).await.unwrap(),
        PhasePreparation::Ready(PhaseAcquire::Acquired)
    );
    assert!(setup_owned(&pool, &environment_id).await);

    let failed = Ok(Some(WorkflowExecutionStatus::Failed));
    assert_eq!(
        claim_reading(&pool, &environment_id, "run-b", 20, "run-a", failed)
            .await
            .unwrap(),
        1
    );
    assert!(!setup_owned(&pool, &environment_id).await);
    assert!(is_authority_lost(
        &old_setup.prepare_phase(0).await.unwrap_err()
    ));

    let new_setup = SetupPhaseAuthority::new(
        ActivityAuthority::capture_for_run(&pool, &environment_id, 1, "run-b")
            .await
            .unwrap(),
        setup_identity(1),
    )
    .unwrap();
    assert_eq!(
        new_setup.prepare_phase(0).await.unwrap(),
        PhasePreparation::Ready(PhaseAcquire::Acquired)
    );
    new_setup.ensure_active(0).await.unwrap();
    // The lease's identity is the old setup's too; the claim row's run id
    // is what refuses it.
    assert!(is_authority_lost(
        &old_setup.ensure_active(0).await.unwrap_err()
    ));
    assert!(is_authority_lost(
        &old_setup
            .emit_log(0, "health_check", "started", "", None)
            .await
            .unwrap_err()
    ));
}

/// #6103: a takeover and the old run's setup step race. The locks are taken
/// in one order (claim row, environment row, backend row), so neither
/// deadlocks, and the outcome is one of two consistent ones: the setup step
/// acquired first and the takeover cleared its owner, or the takeover came
/// first and the setup step was refused. Either way no owner is left and the
/// old setup is fenced.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn a_takeover_and_a_setup_step_race_to_one_consistent_outcome() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    for _ in 0..10 {
        let environment_id = seed_environment(&pool).await;
        seed_backend(&pool, &environment_id).await;
        assert_eq!(
            ActivityAuthority::claim(&pool, &environment_id, "run-a", 10)
                .await
                .unwrap(),
            1
        );
        let old_setup = SetupPhaseAuthority::new(
            ActivityAuthority::capture_for_run(&pool, &environment_id, 1, "run-a")
                .await
                .unwrap(),
            setup_identity(1),
        )
        .unwrap();
        let setup = {
            let old_setup = old_setup.clone();
            tokio::spawn(async move { old_setup.prepare_phase(0).await })
        };
        let takeover = {
            let pool = pool.clone();
            let environment_id = environment_id.clone();
            tokio::spawn(async move {
                claim_reading(
                    &pool,
                    &environment_id,
                    "run-b",
                    20,
                    "run-a",
                    Ok(Some(WorkflowExecutionStatus::Failed)),
                )
                .await
            })
        };
        let (setup, takeover) = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(setup, takeover)
        })
        .await
        .expect("neither the takeover nor the setup step deadlocks");
        assert_eq!(takeover.unwrap().unwrap(), 1);
        match setup.unwrap() {
            Ok(preparation) => {
                assert_eq!(preparation, PhasePreparation::Ready(PhaseAcquire::Acquired))
            }
            Err(error) => assert!(is_authority_lost(&error), "{error:#}"),
        }
        assert!(!setup_owned(&pool, &environment_id).await);
        assert_eq!(
            holder_of(&pool, &environment_id, 1).await.as_deref(),
            Some("run-b")
        );
        assert!(is_authority_lost(
            &old_setup.ensure_active(0).await.unwrap_err()
        ));
    }
}

/// The setup lease's status, attempt and run.
async fn setup_owner(
    pool: &PgPool,
    environment_id: &str,
) -> (Option<String>, Option<i32>, Option<String>) {
    sqlx::query_as(
        "SELECT setup_owner_status, setup_owner_attempt, setup_owner_workflow_run_id
           FROM sandbox_environment_backend WHERE environment_id = $1",
    )
    .bind(environment_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// #6153: a takeover leaves the closed run's `running` setup owner, whose
/// exec may still run. The old run can launch nothing more, and the new
/// run's first setup step outranks the owner, by its run, and recovers it:
/// it marks it `reaping` and returns it to be reaped before anything of its
/// own is launched. That holds when the old owner's attempt is the new
/// run's, and when it is higher.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn a_takeover_leaves_the_old_runs_running_setup_for_the_new_run_to_reap() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    for old_attempt in [1, 3] {
        let environment_id = seed_environment(&pool).await;
        seed_backend(&pool, &environment_id).await;
        assert_eq!(
            ActivityAuthority::claim(&pool, &environment_id, "run-a", 10)
                .await
                .unwrap(),
            1
        );
        let old_setup = SetupPhaseAuthority::new(
            ActivityAuthority::capture_for_run(&pool, &environment_id, 1, "run-a")
                .await
                .unwrap(),
            SetupActivityIdentity::new(1, "7".into(), old_attempt).unwrap(),
        )
        .unwrap();
        assert_eq!(
            old_setup.prepare_phase(0).await.unwrap(),
            PhasePreparation::Ready(PhaseAcquire::Acquired)
        );
        old_setup.mark_running(0, "pod-old").await.unwrap();

        let failed = Ok(Some(WorkflowExecutionStatus::Failed));
        assert_eq!(
            claim_reading(&pool, &environment_id, "run-b", 20, "run-a", failed)
                .await
                .unwrap(),
            1
        );
        let old_lease = (
            Some("running".to_owned()),
            Some(i32::try_from(old_attempt).unwrap()),
            Some("run-a".to_owned()),
        );
        assert_eq!(setup_owner(&pool, &environment_id).await, old_lease);
        assert!(is_authority_lost(
            &old_setup.begin_exec(0, "pod-old").await.err().unwrap()
        ));

        let new_setup = SetupPhaseAuthority::new(
            ActivityAuthority::capture_for_run(&pool, &environment_id, 1, "run-b")
                .await
                .unwrap(),
            setup_identity(1),
        )
        .unwrap();
        let recovered = match new_setup.prepare_phase(0).await.unwrap() {
            PhasePreparation::Recover(owner) => owner,
            other => panic!("the new run must recover the old run's exec, got {other:?}"),
        };
        assert_eq!(recovered.identity, *old_setup.identity());
        assert_eq!(recovered.workflow_run_id.as_deref(), Some("run-a"));
        assert_eq!(recovered.pod_uid.as_deref(), Some("pod-old"));
        assert_eq!(
            setup_owner(&pool, &environment_id).await.0.as_deref(),
            Some("reaping")
        );
        // Nothing of the new run's launches before the reap.
        assert!(is_authority_lost(
            &new_setup.mark_running(0, "pod-new").await.unwrap_err()
        ));
        assert!(is_authority_lost(
            &new_setup.begin_exec(0, "pod-old").await.err().unwrap()
        ));

        new_setup
            .begin_reap(&recovered)
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        new_setup
            .begin_resume(&recovered)
            .await
            .unwrap()
            .expect("the run holding the claim may scale the workspace back up")
            .commit()
            .await
            .unwrap();
        assert_eq!(
            new_setup.finish_recovery(&recovered).await.unwrap(),
            PhaseAcquire::Acquired
        );
        assert_eq!(
            setup_owner(&pool, &environment_id).await,
            (
                Some("claimed".to_owned()),
                Some(1),
                Some("run-b".to_owned())
            )
        );
        new_setup.mark_running(0, "pod-new").await.unwrap();
        // The old run's exit path leaves the new run's lease alone, even
        // when the two share an identity.
        assert_eq!(old_setup.prepare_control_flow_exit(0).await.unwrap(), None);
        new_setup.ensure_active(0).await.unwrap();
        assert!(is_authority_lost(
            &old_setup.ensure_active(0).await.unwrap_err()
        ));
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn generation_claim_and_external_mutation_locking_are_fenced() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let user_id = format!("usr_authority_{suffix}");
    let org_id = format!("org_authority_{suffix}");
    let preset_id = format!("pre_authority_{suffix}");
    let environment_id = format!("env_authority_{suffix}");

    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
        .bind(&user_id)
        .bind(format!("{suffix}@authority.invalid"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)")
        .bind(&org_id)
        .bind("Authority test")
        .bind(format!("authority-{suffix}"))
        .bind(&user_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO environment_presets (id, org_id, name, slug, project_spec)
         VALUES ($1, $2, $3, $4, '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
    )
    .bind(&preset_id)
    .bind(&org_id)
    .bind("Authority test")
    .bind(format!("authority-{suffix}"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO environments
                (id, org_id, created_by, type, state, desired_state, preset_id, project_spec)
         VALUES ($1, $2, $3, 'sandbox', 'running', 'started', $4,
                 '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
    )
    .bind(&environment_id)
    .bind(&org_id)
    .bind(&user_id)
    .bind(&preset_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sandbox_environment_backend (environment_id, namespace)
         VALUES ($1, 'authority-test')",
    )
    .bind(&environment_id)
    .execute(&pool)
    .await
    .unwrap();

    let old = ActivityAuthority::claim(&pool, &environment_id, "run-old", 10)
        .await
        .unwrap();
    assert_eq!(old, 1);
    let old_authority = ActivityAuthority::capture(&pool, &environment_id, old)
        .await
        .unwrap();
    assert_eq!(
        ActivityAuthority::claim(&pool, &environment_id, "run-old", 10)
            .await
            .unwrap(),
        old,
        "an activity retry must reuse its workflow execution generation"
    );
    let mismatched_retry = ActivityAuthority::claim(&pool, &environment_id, "run-old", 11)
        .await
        .unwrap_err();
    assert!(is_authority_lost(&mismatched_retry));

    let replacement = ActivityAuthority::claim(&pool, &environment_id, "run-new", 20)
        .await
        .unwrap();
    assert_eq!(replacement, 2);
    let old_retry = ActivityAuthority::claim(&pool, &environment_id, "run-old", 10)
        .await
        .unwrap_err();
    assert!(is_authority_lost(&old_retry));
    let delayed_old = ActivityAuthority::claim(&pool, &environment_id, "run-delayed", 15)
        .await
        .unwrap_err();
    assert!(is_authority_lost(&delayed_old));

    let stale_backend = old_authority
        .execute_for_states(
            &["running"],
            sqlx::query(
                "UPDATE sandbox_environment_backend SET namespace = 'stale'
                  WHERE environment_id = $1",
            )
            .bind(&environment_id),
        )
        .await
        .unwrap_err();
    assert!(is_authority_lost(&stale_backend));
    let stale_state = old_authority
        .execute_for_states(
            &["running"],
            sqlx::query("UPDATE environments SET error_reason = 'stale' WHERE id = $1")
                .bind(&environment_id),
        )
        .await
        .unwrap_err();
    assert!(is_authority_lost(&stale_state));
    let stale_log = super::super::env_log::emit_authoritative_environment_log_for_states(
        &old_authority,
        &["running"],
        "stale",
        "failed",
        "stale",
        None,
    )
    .await
    .unwrap_err();
    assert!(is_authority_lost(&stale_log));
    let stale_log_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM environment_logs
          WHERE environment_id = $1 AND phase = 'stale'",
    )
    .bind(&environment_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stale_log_count, 0);

    let current_authority = ActivityAuthority::capture(&pool, &environment_id, replacement)
        .await
        .expect("current generation retains authority");

    let guard = current_authority
        .begin_external_mutation(&["running"])
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(2),
        sqlx::query(
            "INSERT INTO confidential_storage_keys
                    (environment_id, kbs_uri, openbao_path, version, state)
             VALUES ($1, $2, $3, 1, 'provisioning')",
        )
        .bind(&environment_id)
        .bind(format!(
            "kbs:///default/codewire-workspace-luks/{environment_id}"
        ))
        .bind(format!("confidential-storage/{environment_id}"))
        .execute(&pool),
    )
    .await
    .expect("child foreign-key insert blocked behind its own authority guard")
    .unwrap();

    let mut competing = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '100ms'")
        .execute(&mut *competing)
        .await
        .unwrap();
    let error = sqlx::query("UPDATE environments SET desired_state = 'stopped' WHERE id = $1")
        .bind(&environment_id)
        .execute(&mut *competing)
        .await
        .unwrap_err();
    match error {
        sqlx::Error::Database(database) => {
            assert_eq!(database.code().as_deref(), Some("55P03"));
        }
        other => panic!("expected PostgreSQL lock timeout, got {other}"),
    }
    competing.rollback().await.unwrap();
    guard.commit().await.unwrap();

    let stale = ActivityAuthority::capture(&pool, &environment_id, old)
        .await
        .unwrap_err();
    assert!(is_authority_lost(&stale));

    let missing_generation = ActivityAuthority::capture(&pool, &environment_id, 0)
        .await
        .unwrap_err();
    assert!(is_authority_lost(&missing_generation));

    let empty_run = ActivityAuthority::claim(&pool, &environment_id, "", 30)
        .await
        .unwrap_err();
    assert!(is_authority_lost(&empty_run));

    sqlx::query("DELETE FROM environments WHERE id = $1")
        .bind(&environment_id)
        .execute(&pool)
        .await
        .unwrap();
    let missing = ActivityAuthority::capture(&pool, &environment_id, replacement)
        .await
        .unwrap_err();
    assert!(is_authority_lost(&missing));
    let missing_claim = ActivityAuthority::claim(&pool, &environment_id, "run-missing", 30)
        .await
        .unwrap_err();
    assert!(is_authority_lost(&missing_claim));
    sqlx::query("DELETE FROM environment_presets WHERE id = $1")
        .bind(&preset_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&org_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user_id)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn claim_inline_creating_and_locked_env_reads_are_atomic_and_fenced() {
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL");
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let environment_id = seed_environment(&pool).await;
    // Reset seeded environment to fresh `pending` generation 0 as `insert_environment` leaves it.
    sqlx::query(
        "UPDATE environments
            SET state = 'pending', desired_state = 'started', environment_operation_generation = 0
          WHERE id = $1",
    )
    .bind(&environment_id)
    .execute(&pool)
    .await
    .unwrap();

    let run_id = inline_create_active_run_id(&environment_id);
    let authority = ActivityAuthority::claim_inline_creating(
        &pool,
        &environment_id,
        &run_id,
        1,
        "dev-sandboxes",
    )
    .await
    .unwrap();
    assert_eq!(authority.operation_generation(), 1);
    assert_eq!(authority.desired_state(), "started");
    assert_eq!(
        authority.inline_create_done_transition(),
        Some((
            1,
            run_id.as_str(),
            inline_create_done_run_id(&environment_id)
        ))
    );

    // Second claim on generation 1 must fail with AuthorityLost.
    let duplicate = ActivityAuthority::claim_inline_creating(
        &pool,
        &environment_id,
        &run_id,
        1,
        "dev-sandboxes",
    )
    .await
    .unwrap_err();
    assert!(is_authority_lost(&duplicate));

    // Verify all CTE side effects landed atomically.
    let log_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM environment_logs WHERE environment_id = $1")
            .bind(&environment_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(log_count, 3);
    let namespace: String = sqlx::query_scalar(
        "SELECT namespace FROM sandbox_environment_backend WHERE environment_id = $1",
    )
    .bind(&environment_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(namespace, "dev-sandboxes");

    // `begin_external_mutation_with_env` locks the row and returns the live row.
    let (guard, env) = authority
        .begin_external_mutation_with_env(&["creating"])
        .await
        .unwrap();
    assert_eq!(env.id, environment_id);
    assert_eq!(env.state, "creating");
    assert_eq!(env.operation_generation, 1);

    let mut competing = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '50ms'")
        .execute(&mut *competing)
        .await
        .unwrap();
    let blocked = sqlx::query("UPDATE environments SET desired_state = 'stopped' WHERE id = $1")
        .bind(&environment_id)
        .execute(&mut *competing)
        .await
        .unwrap_err();
    match blocked {
        sqlx::Error::Database(database) => assert_eq!(database.code().as_deref(), Some("55P03")),
        other => panic!("expected lock timeout, got {other}"),
    }
    competing.rollback().await.unwrap();
    guard.commit().await.unwrap();

    // `lock_transaction_for_states_with_env` enforces the state predicate.
    let mut tx = pool.begin().await.unwrap();
    let locked = authority
        .lock_transaction_for_states_with_env(&mut tx, &["creating"])
        .await
        .unwrap();
    assert_eq!(locked.state, "creating");
    let refused = authority
        .lock_transaction_for_states_with_env(&mut tx, &["running"])
        .await
        .unwrap_err();
    assert!(is_authority_lost(&refused));
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn run_while_authoritative_for_states_after_commit_defers_first_poll() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/unused")
        .unwrap();
    let authority = ActivityAuthority {
        pool,
        environment_id: "env-deferred".to_owned(),
        desired_state: "started".to_owned(),
        operation_generation: 1,
        claim_run: None,
    };

    // Completes before AUTHORITY_POLL_INTERVAL without touching Postgres at t = 0.
    let value = authority
        .run_while_authoritative_for_states_after_commit(&["creating"], async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            Ok::<_, anyhow::Error>("proven")
        })
        .await
        .expect("future finishing before AUTHORITY_POLL_INTERVAL must not poll Postgres at t = 0");
    assert_eq!(value, "proven");
}

/// Verifies terminal destroy external cleanup does not hold a Postgres row
/// lock or transaction open while K8s teardown runs, yet refuses stale or
/// non-destroying states with `AuthorityLost`.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn run_destroy_external_step_releases_db_lock_and_enforces_fencing() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let env_id = seed_environment(&pool).await;
    sqlx::query(
        "UPDATE environments
            SET state = 'destroying', desired_state = 'destroyed',
                environment_operation_generation = 0
          WHERE id = $1",
    )
    .bind(&env_id)
    .execute(&pool)
    .await
    .unwrap();

    let generation = ActivityAuthority::claim(&pool, &env_id, "run-destroy", 10)
        .await
        .unwrap();
    let authority = ActivityAuthority::capture(&pool, &env_id, generation)
        .await
        .unwrap();

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let auth_clone = authority.clone();
    let task = tokio::spawn(async move {
        crate::worker::lifecycle::direct::run_destroy_external_step(&auth_clone, async move {
            let _ = entered_tx.send(());
            let _ = release_rx.await;
            Ok::<_, anyhow::Error>("torn-down")
        })
        .await
    });

    entered_rx.await.unwrap();
    // Competing FOR UPDATE NOWAIT must succeed immediately because no DB
    // transaction is pinned across the external teardown future.
    let mut competing = pool.begin().await.unwrap();
    let row_id: String =
        sqlx::query_scalar("SELECT id FROM environments WHERE id = $1 FOR UPDATE NOWAIT")
            .bind(&env_id)
            .fetch_one(&mut *competing)
            .await
            .expect("destroy external step must not hold an open Postgres lock");
    assert_eq!(row_id, env_id);
    competing.rollback().await.unwrap();

    release_tx.send(()).unwrap();
    assert_eq!(task.await.unwrap().unwrap(), "torn-down");

    // A stale generation is still refused up front with AuthorityLost.
    let _new_gen = ActivityAuthority::claim(&pool, &env_id, "run-destroy-2", 20)
        .await
        .unwrap();
    let err = crate::worker::lifecycle::direct::run_destroy_external_step(&authority, async {
        Ok::<(), anyhow::Error>(())
    })
    .await
    .unwrap_err();
    assert!(is_authority_lost(&err));
}

/// #7399: a positive generation with no matching claim row stays `AuthorityLost`
/// for non-destroyed environments (fencing invariant), but a terminal
/// `desired_state = 'destroyed'` environment can still be claimed by a strictly
/// newer run so external-cleanup recovery can delete leaked direct warm-pool
/// Pods/PVCs/Services instead of looping every 30s forever.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn claim_recovers_missing_generation_claim_only_for_terminal_destroy() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let env_id = seed_environment(&pool).await;
    sqlx::query(
        "UPDATE environments
            SET state = 'running', desired_state = 'started',
                environment_operation_generation = 0
          WHERE id = $1",
    )
    .bind(&env_id)
    .execute(&pool)
    .await
    .unwrap();

    // Generation 1 has a claim row at t=10; simulate an out-of-band bump to
    // generation 2 without a claim row (pre-#7367 restore admission).
    let gen1 = ActivityAuthority::claim(&pool, &env_id, "run-1", 10)
        .await
        .unwrap();
    assert_eq!(gen1, 1);
    sqlx::query("UPDATE environments SET environment_operation_generation = 2 WHERE id = $1")
        .bind(&env_id)
        .execute(&pool)
        .await
        .unwrap();

    // Non-destroyed environment still refuses to claim.
    let non_destroy = ActivityAuthority::claim(&pool, &env_id, "run-2", 20)
        .await
        .unwrap_err();
    assert!(is_authority_lost(&non_destroy));

    // Once desired_state = 'destroyed', an older/equal scheduled_at is still
    // rejected, while a strictly newer run advances to generation 3.
    sqlx::query(
        "UPDATE environments
            SET state = 'destroying', desired_state = 'destroyed'
          WHERE id = $1",
    )
    .bind(&env_id)
    .execute(&pool)
    .await
    .unwrap();

    let stale_retry = ActivityAuthority::claim(&pool, &env_id, "run-stale", 10)
        .await
        .unwrap_err();
    assert!(is_authority_lost(&stale_retry));

    let recovered = ActivityAuthority::claim(&pool, &env_id, "run-destroy-recovery", 20)
        .await
        .unwrap();
    assert_eq!(recovered, 3);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn claim_inline_restoring_takes_over_done_inline_claim_and_defers_to_live_temporal_run() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let env_id = seed_environment(&pool).await;

    // 1. Seed a completed inline-create claim at generation 1, then move to `restoring`.
    let create_run = inline_create_active_run_id(&env_id);
    sqlx::query(
        "UPDATE environments
            SET state = 'restoring',
                desired_state = 'started',
                environment_operation_generation = 1
          WHERE id = $1",
    )
    .bind(&env_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO environment_operation_generation_claims
             (environment_id, workflow_run_id, generation, scheduled_at_unix_nanos)
         VALUES ($1, $2, 1, 1)",
    )
    .bind(&env_id)
    .bind(&create_run)
    .execute(&pool)
    .await
    .unwrap();

    // Active inline-create claim blocks concurrent inline restore takeover.
    assert!(
        ActivityAuthority::claim_inline_restoring(&pool, &env_id)
            .await
            .unwrap()
            .is_none(),
        "active inline claim must block concurrent inline restore"
    );

    // Mark inline create done -> `claim_inline_restoring` takes over gen 1 in place.
    let done_create = inline_create_done_run_id(&env_id);
    sqlx::query(
        "UPDATE environment_operation_generation_claims
            SET workflow_run_id = $2
          WHERE environment_id = $1 AND generation = 1",
    )
    .bind(&env_id)
    .bind(&done_create)
    .execute(&pool)
    .await
    .unwrap();

    let restore_auth = ActivityAuthority::claim_inline_restoring(&pool, &env_id)
        .await
        .unwrap()
        .expect("done inline claim must allow inline restoring takeover");
    assert_eq!(restore_auth.operation_generation(), 1);
    assert!(is_inline_active_claim(restore_auth.claim_run().unwrap()));

    // Marking inline op done lets a subsequent Temporal run take over gen 1 cleanly.
    restore_auth.mark_inline_op_done("restore").await.unwrap();
    let taken_gen = ActivityAuthority::claim_after_holder(
        &pool,
        &env_id,
        "temporal-run-after-inline",
        50,
        |holder| async move {
            Ok(is_inline_done_claim(&holder).then_some(WorkflowExecutionStatus::Completed))
        },
    )
    .await
    .unwrap();
    assert_eq!(
        taken_gen, 1,
        "Temporal must take over a completed inline-op claim without bumping generation"
    );

    // While a live Temporal run holds generation 1, inline restore MUST decline.
    assert!(
        ActivityAuthority::claim_inline_restoring(&pool, &env_id)
            .await
            .unwrap()
            .is_none(),
        "inline restore must defer to a live Temporal workflow run"
    );
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn capture_current_for_states_fences_stale_inline_mutation_after_generation_bump() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let env_id = seed_environment(&pool).await;

    let gen1 = ActivityAuthority::claim(&pool, &env_id, "run-1", 10)
        .await
        .unwrap();
    assert_eq!(gen1, 1);

    let fence =
        ActivityAuthority::capture_current_for_states(&pool, &env_id, "started", &["running"])
            .await
            .unwrap()
            .expect("running environment should yield a generation fence");

    // A concurrent lifecycle command bumps generation to 2.
    let gen2 = ActivityAuthority::claim(&pool, &env_id, "run-2", 20)
        .await
        .unwrap();
    assert_eq!(gen2, 2);

    // Attempting to lock a transaction under the stale gen-1 fence MUST fail closed.
    let mut tx = pool.begin().await.unwrap();
    let err = fence
        .lock_transaction_for_states(&mut tx, &["running"])
        .await
        .unwrap_err();
    assert!(is_authority_lost(&err));
}
