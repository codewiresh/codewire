use super::*;

fn identity(generation: i64, activity: &str, attempt: i32) -> SetupActivityIdentity {
    SetupActivityIdentity {
        generation,
        activity_id: activity.to_string(),
        attempt,
    }
}

/// A `running` lease of `identity`, taken by `run`.
fn lease(identity: SetupActivityIdentity, run: Option<&str>) -> SetupLeaseRecord {
    SetupLeaseRecord {
        identity,
        workflow_run_id: run.map(str::to_owned),
        phase: 0,
        status: SetupLeaseStatus::Running,
        pod_uid: Some("pod".into()),
    }
}

#[test]
fn only_new_generation_or_later_same_activity_attempt_can_take_over() {
    let run = Some("run-a");
    let old = lease(identity(7, "setup", 1), run);
    assert!(takeover_allowed(&identity(8, "replacement", 1), run, &old));
    assert!(takeover_allowed(&identity(7, "setup", 2), run, &old));
    assert!(!takeover_allowed(&identity(7, "other", 2), run, &old));
    assert!(!takeover_allowed(&identity(7, "setup", 1), run, &old));
    assert!(!takeover_allowed(&identity(6, "setup", 3), run, &old));
}

/// #6153: at one generation, the run that took the claim row over outranks
/// an owner of the run it replaced, whatever their attempts; so does any run
/// holding the claim an owner written before runs were recorded.
#[test]
fn the_run_holding_the_claim_outranks_an_owner_of_another_or_no_run() {
    let (run_a, run_b) = (Some("run-a"), Some("run-b"));
    let replaced = lease(identity(7, "7", 3), run_a);
    assert!(takeover_allowed(&identity(7, "7", 1), run_b, &replaced));
    assert!(takeover_allowed(&identity(7, "8", 1), run_b, &replaced));
    assert!(!takeover_allowed(&identity(6, "7", 4), run_b, &replaced));
    let runless = lease(identity(7, "7", 3), None);
    assert!(takeover_allowed(&identity(7, "7", 1), run_a, &runless));
    assert!(!takeover_allowed(&identity(7, "7", 1), None, &runless));
}

fn locked_row(
    generation: i64,
    desired_state: &str,
    state: &str,
    setup_phase: i32,
) -> LockedSetupRow {
    locked_row_with_stop_reason(generation, desired_state, state, None, setup_phase)
}

fn locked_row_with_stop_reason(
    generation: i64,
    desired_state: &str,
    state: &str,
    stop_reason: Option<&str>,
    setup_phase: i32,
) -> LockedSetupRow {
    LockedSetupRow {
        generation,
        desired_state: desired_state.into(),
        state: state.into(),
        stop_reason: stop_reason.map(str::to_owned),
        since_accepted_secs: None,
        setup_phase,
        setup_complete: false,
        setup_owner_generation: None,
        setup_owner_activity_id: None,
        setup_owner_attempt: None,
        setup_owner_phase: None,
        setup_owner_status: None,
        setup_owner_pod_uid: None,
        setup_owner_workflow_run_id: None,
    }
}

fn lease_with_status(
    identity: SetupActivityIdentity,
    run: Option<&str>,
    phase: i32,
    status: SetupLeaseStatus,
) -> SetupLeaseRecord {
    SetupLeaseRecord {
        identity,
        workflow_run_id: run.map(str::to_owned),
        phase,
        status,
        pod_uid: match status {
            SetupLeaseStatus::Claimed => None,
            SetupLeaseStatus::Running | SetupLeaseStatus::Reaping => Some("pod-1".into()),
        },
    }
}

#[test]
fn classify_control_flow_exit_handles_between_exec_states() {
    let id = identity(3, "setup", 1);
    let claimed = lease_with_status(id.clone(), Some("run-a"), 2, SetupLeaseStatus::Claimed);
    let running = lease_with_status(id.clone(), Some("run-a"), 2, SetupLeaseStatus::Running);
    let reaping = lease_with_status(id, Some("run-a"), 2, SetupLeaseStatus::Reaping);

    let healthy = locked_row(3, "started", "running", 2);
    let stopped = locked_row(3, "stopped", "running", 2);
    let stopping = locked_row(3, "started", "stopping", 2);
    let newer_gen = locked_row(4, "started", "running", 2);

    // Another activity already owns the lease: leave it alone.
    assert_eq!(
        classify_control_flow_exit(&healthy, &claimed, false, 2).unwrap(),
        ControlFlowExitAction::NoOp
    );
    assert_eq!(
        classify_control_flow_exit(&stopped, &running, false, 2).unwrap(),
        ControlFlowExitAction::NoOp
    );

    // Own claimed lease: always clear immediately, regardless of desired_state
    // or generation.
    for row in [&healthy, &stopped, &stopping, &newer_gen] {
        assert_eq!(
            classify_control_flow_exit(row, &claimed, true, 2).unwrap(),
            ControlFlowExitAction::ClearOwner
        );
    }

    // Own running lease between execs: do not suspend a healthy running
    // Sandbox, hand off hibernate stops without reaping, and reap when
    // leaving started/running for a non-hibernate reason.
    assert_eq!(
        classify_control_flow_exit(&healthy, &running, true, 2).unwrap(),
        ControlFlowExitAction::NoOp
    );
    assert_eq!(
        classify_control_flow_exit(&newer_gen, &running, true, 2).unwrap(),
        ControlFlowExitAction::NoOp
    );
    assert_eq!(
        classify_control_flow_exit(&stopped, &running, true, 2).unwrap(),
        ControlFlowExitAction::MarkReaping
    );
    assert_eq!(
        classify_control_flow_exit(&stopping, &running, true, 2).unwrap(),
        ControlFlowExitAction::MarkReaping
    );

    for reason in [
        "hibernate_user",
        "hibernate_idle",
        "hibernate_maintenance",
        "hibernate_migrate",
        "hibernate_budget",
    ] {
        for state in ["running", "stopping"] {
            let hibernating = locked_row_with_stop_reason(3, "stopped", state, Some(reason), 2);
            assert_eq!(
                classify_control_flow_exit(&hibernating, &running, true, 2).unwrap(),
                ControlFlowExitAction::ClearOwner,
                "hibernate stop ({reason}, state={state}) must clear setup owner without reaping"
            );
        }
        // Destroying an environment with a stale hibernate stop_reason still reaps.
        let destroying = locked_row_with_stop_reason(3, "destroyed", "running", Some(reason), 2);
        assert_eq!(
            classify_control_flow_exit(&destroying, &running, true, 2).unwrap(),
            ControlFlowExitAction::MarkReaping,
            "destroy must still reap even with stop_reason={reason}"
        );
    }
    let plain_stop = locked_row_with_stop_reason(3, "stopped", "running", Some("user"), 2);
    assert_eq!(
        classify_control_flow_exit(&plain_stop, &running, true, 2).unwrap(),
        ControlFlowExitAction::MarkReaping
    );

    // Own reaping lease already entered teardown (e.g. during an exec wait):
    // do not re-run suspend and quiescence.
    for row in [&healthy, &stopped, &stopping] {
        assert_eq!(
            classify_control_flow_exit(row, &reaping, true, 2).unwrap(),
            ControlFlowExitAction::NoOp
        );
    }

    // Phase mismatch fails closed with AuthorityLost.
    let err = classify_control_flow_exit(&healthy, &claimed, true, 1).unwrap_err();
    assert!(super::super::activity_authority::is_authority_lost(&err));
    let wrong_phase_row = locked_row(3, "started", "running", 3);
    let err = classify_control_flow_exit(&wrong_phase_row, &claimed, true, 2).unwrap_err();
    assert!(super::super::activity_authority::is_authority_lost(&err));
}

#[test]
fn classify_mark_current_reaping_defers_to_hibernate_stop() {
    let id = identity(3, "setup", 1);
    let claimed = lease_with_status(id.clone(), Some("run-a"), 2, SetupLeaseStatus::Claimed);
    let running = lease_with_status(id.clone(), Some("run-a"), 2, SetupLeaseStatus::Running);
    let reaping = lease_with_status(id, Some("run-a"), 2, SetupLeaseStatus::Reaping);

    let healthy = locked_row(3, "started", "running", 2);
    let plain_stop = locked_row_with_stop_reason(3, "stopped", "running", Some("user"), 2);
    let destroy = locked_row_with_stop_reason(3, "destroyed", "running", Some("hibernate_user"), 2);

    assert_eq!(
        classify_mark_current_reaping(&healthy, &claimed),
        MarkCurrentReapingAction::NoOp
    );
    assert_eq!(
        classify_mark_current_reaping(&healthy, &running),
        MarkCurrentReapingAction::MarkReaping
    );
    assert_eq!(
        classify_mark_current_reaping(&plain_stop, &running),
        MarkCurrentReapingAction::MarkReaping
    );
    assert_eq!(
        classify_mark_current_reaping(&destroy, &running),
        MarkCurrentReapingAction::MarkReaping
    );
    assert_eq!(
        classify_mark_current_reaping(&plain_stop, &reaping),
        MarkCurrentReapingAction::AlreadyReaping
    );

    for reason in [
        "hibernate_user",
        "hibernate_idle",
        "hibernate_maintenance",
        "hibernate_migrate",
        "hibernate_budget",
    ] {
        for state in ["running", "stopping"] {
            let hibernating = locked_row_with_stop_reason(3, "stopped", state, Some(reason), 2);
            assert_eq!(
                classify_mark_current_reaping(&hibernating, &claimed),
                MarkCurrentReapingAction::NoOp
            );
            assert_eq!(
                classify_mark_current_reaping(&hibernating, &running),
                MarkCurrentReapingAction::ClearOwnerForHibernate,
                "mid-exec hibernate stop ({reason}, state={state}) must not reap live VM"
            );
            assert_eq!(
                classify_mark_current_reaping(&hibernating, &reaping),
                MarkCurrentReapingAction::ClearOwnerForHibernate,
                "reaping lease during hibernate stop ({reason}, state={state}) must clear without stopping VM"
            );
        }
    }
}

#[test]
fn should_clear_after_no_pod_only_clears_same_generation_leaving_started_running() {
    let old = lease_with_status(
        identity(3, "setup", 1),
        Some("run-a"),
        2,
        SetupLeaseStatus::Reaping,
    );
    assert!(should_clear_after_no_pod(
        &locked_row(3, "stopped", "running", 2),
        &old
    ));
    assert!(should_clear_after_no_pod(
        &locked_row(3, "started", "stopped", 2),
        &old
    ));
    assert!(!should_clear_after_no_pod(
        &locked_row(3, "started", "running", 2),
        &old
    ));
    assert!(!should_clear_after_no_pod(
        &locked_row(4, "stopped", "stopped", 2),
        &old
    ));
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_setup_lease_fences_stale_attempt_writes_and_recovers() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let user_id = format!("usr_setup_lease_{suffix}");
    let org_id = format!("org_setup_lease_{suffix}");
    let preset_id = format!("pre_setup_lease_{suffix}");
    let environment_id = format!("env_setup_lease_{suffix}");

    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
        .bind(&user_id)
        .bind(format!("{suffix}@setup-lease.invalid"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)")
        .bind(&org_id)
        .bind("Setup lease test")
        .bind(format!("setup-lease-{suffix}"))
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
    .bind("Setup lease test")
    .bind(format!("setup-lease-{suffix}"))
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
         VALUES ($1, 'setup-lease-test')",
    )
    .bind(&environment_id)
    .execute(&pool)
    .await
    .unwrap();

    let partial_owner = sqlx::query(
        "UPDATE sandbox_environment_backend SET setup_owner_generation = 1
          WHERE environment_id = $1",
    )
    .bind(&environment_id)
    .execute(&pool)
    .await;
    assert!(
        partial_owner.is_err(),
        "the schema must reject a partial setup owner tuple"
    );

    let generation = ActivityAuthority::claim(&pool, &environment_id, "run-setup", 10)
        .await
        .unwrap();
    let authority = ActivityAuthority::capture(&pool, &environment_id, generation)
        .await
        .unwrap();
    let first = SetupPhaseAuthority::new(
        authority.clone(),
        SetupActivityIdentity::new(generation, "setup".into(), 1).unwrap(),
    )
    .unwrap();
    assert_eq!(
        first.prepare_phase(0).await.unwrap(),
        PhasePreparation::Ready(PhaseAcquire::Acquired)
    );
    first
        .emit_log(0, "health_check", "started", "", None)
        .await
        .unwrap();
    first.mark_running(0, "pod-old").await.unwrap();

    let retry = SetupPhaseAuthority::new(
        authority,
        SetupActivityIdentity::new(generation, "setup".into(), 2).unwrap(),
    )
    .unwrap();
    let old_owner = match retry.prepare_phase(0).await.unwrap() {
        PhasePreparation::Recover(owner) => owner,
        other => panic!("later attempt must recover the old running lease, got {other:?}"),
    };

    for stale_result in [
        first.emit_log(0, "stale", "failed", "", None).await,
        first.set_error(0, "stale error").await,
        first.insert_port(0, 43210, "stale", "creator").await,
        first
            .complete_phase(0, 1, "stale", "completed", "", None)
            .await,
        first.complete_setup(0, None).await.map(|_| ()),
    ] {
        assert!(
            stale_result.is_err_and(|error| {
                super::super::activity_authority::is_authority_lost(&error)
            }),
            "a stale setup owner must not write"
        );
    }

    retry
        .begin_reap(&old_owner)
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    retry
        .begin_resume(&old_owner)
        .await
        .unwrap()
        .expect("current retry retains resume authority")
        .commit()
        .await
        .unwrap();
    assert_eq!(
        retry.finish_recovery(&old_owner).await.unwrap(),
        PhaseAcquire::Acquired
    );
    retry.mark_running(0, "pod-new").await.unwrap();
    retry
        .complete_phase(0, 1, "health_check", "completed", "", None)
        .await
        .unwrap();

    assert_eq!(
        retry.prepare_phase(1).await.unwrap(),
        PhasePreparation::Ready(PhaseAcquire::Acquired)
    );
    retry.mark_running(1, "pod-attempt-two").await.unwrap();
    let replacement_generation =
        ActivityAuthority::claim(&pool, &environment_id, "run-replacement", 20)
            .await
            .unwrap();
    let replacement_authority =
        ActivityAuthority::capture(&pool, &environment_id, replacement_generation)
            .await
            .unwrap();
    let replacement = SetupPhaseAuthority::new(
        replacement_authority,
        SetupActivityIdentity::new(replacement_generation, "replacement-setup".into(), 1).unwrap(),
    )
    .unwrap();
    let dead_worker_owner = match replacement.prepare_phase(1).await.unwrap() {
        PhasePreparation::Recover(owner) => owner,
        other => panic!("new generation must recover dead worker lease, got {other:?}"),
    };
    let stale_after_replacement = retry
        .emit_log(1, "stale", "failed", "", None)
        .await
        .unwrap_err();
    assert!(super::super::activity_authority::is_authority_lost(
        &stale_after_replacement
    ));
    replacement
        .begin_reap(&dead_worker_owner)
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    replacement
        .begin_resume(&dead_worker_owner)
        .await
        .unwrap()
        .expect("replacement generation retains resume authority")
        .commit()
        .await
        .unwrap();
    replacement
        .finish_recovery(&dead_worker_owner)
        .await
        .unwrap();
    replacement
        .mark_running(1, "pod-generation-two")
        .await
        .unwrap();
    replacement
        .complete_phase(1, 2, "configure_environment", "completed", "", None)
        .await
        .unwrap();

    // Program #2238: setup's `complete` row carries how long after the
    // API accepted the create it landed, by the database clock.
    sqlx::query(
        "UPDATE environments SET created_at = created_at - interval '2500 milliseconds'
          WHERE id = $1",
    )
    .bind(&environment_id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        replacement.prepare_phase(2).await.unwrap(),
        PhasePreparation::Ready(PhaseAcquire::Acquired)
    );
    let since_accepted = replacement
        .complete_setup(2, None)
        .await
        .unwrap()
        .expect("the accepted time is read for an existing environment");
    assert!(
        since_accepted >= Duration::from_millis(2_500) && since_accepted < Duration::from_secs(60),
        "since accepted {since_accepted:?}"
    );
    let (complete_ms, setup_complete): (Option<i64>, bool) = sqlx::query_as(
        "SELECT (l.metadata->>'since_accepted_ms')::bigint, b.setup_complete
           FROM environment_logs l
           JOIN sandbox_environment_backend b ON b.environment_id = l.environment_id
          WHERE l.environment_id = $1 AND l.phase = 'complete' AND l.status = 'completed'",
    )
    .bind(&environment_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(setup_complete);
    assert_eq!(
        complete_ms,
        Some(i64::try_from(since_accepted.as_millis()).unwrap())
    );
    assert_eq!(
        super::super::start_timing::since_accepted(&pool, "env_setup_lease_missing").await,
        None
    );

    let (phase, setup_error, stale_ports, stale_logs, owner_generation): (
        i32,
        Option<String>,
        i64,
        i64,
        Option<i64>,
    ) = sqlx::query_as(
        "SELECT b.setup_phase,
                b.setup_error,
                (SELECT COUNT(*) FROM environment_ports p
                  WHERE p.environment_id = b.environment_id AND p.label = 'stale'),
                (SELECT COUNT(*) FROM environment_logs l
                  WHERE l.environment_id = b.environment_id AND l.phase = 'stale'),
                b.setup_owner_generation
           FROM sandbox_environment_backend b
          WHERE b.environment_id = $1",
    )
    .bind(&environment_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(phase, 2);
    assert_eq!(setup_error, None);
    assert_eq!(stale_ports, 0);
    assert_eq!(stale_logs, 0);
    assert_eq!(owner_generation, None);

    sqlx::query("DELETE FROM environments WHERE id = $1")
        .bind(&environment_id)
        .execute(&pool)
        .await
        .unwrap();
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

/// A Retry of a failed setup (#4767): the failure stays recorded until a
/// new activity claims the failed phase, and that claim clears it, so the
/// Sandbox reads as setting up again. The checkpoint does not move.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_a_start_keeps_a_recorded_failure_and_a_retry_claim_clears_it() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let user_id = format!("usr_setup_retry_{suffix}");
    let org_id = format!("org_setup_retry_{suffix}");
    let preset_id = format!("pre_setup_retry_{suffix}");
    let environment_id = format!("env_setup_retry_{suffix}");
    let spec = "'{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb";
    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
        .bind(&user_id)
        .bind(format!("{suffix}@setup-retry.invalid"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, 'Setup retry test', $2, $3)")
        .bind(&org_id)
        .bind(format!("setup-retry-{suffix}"))
        .bind(&user_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO environment_presets (id, org_id, name, slug, project_spec) \
         VALUES ($1, $2, 'Setup retry test', $3, {spec})"
    )))
    .bind(&preset_id)
    .bind(&org_id)
    .bind(format!("setup-retry-{suffix}"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO environments (id, org_id, created_by, type, state, desired_state, preset_id, project_spec) \
         VALUES ($1, $2, $3, 'sandbox', 'running', 'started', $4, {spec})"
    )))
    .bind(&environment_id)
    .bind(&org_id)
    .bind(&user_id)
    .bind(&preset_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sandbox_environment_backend (environment_id, namespace, setup_phase) \
         VALUES ($1, 'setup-retry-test', 3)",
    )
    .bind(&environment_id)
    .execute(&pool)
    .await
    .unwrap();

    let generation = ActivityAuthority::claim(&pool, &environment_id, "run-setup", 10)
        .await
        .unwrap();
    let authority = ActivityAuthority::capture(&pool, &environment_id, generation)
        .await
        .unwrap();
    let read = || async {
        sqlx::query_as::<_, (i32, Option<String>, Option<String>)>(
            "SELECT setup_phase, setup_error, setup_owner_status \
               FROM sandbox_environment_backend WHERE environment_id = $1",
        )
        .bind(&environment_id)
        .fetch_one(&pool)
        .await
        .unwrap()
    };

    // The first setup fails at the install checkpoint.
    let first =
        SetupPhaseAuthority::new(authority.clone(), identity(generation, "setup", 1)).unwrap();
    assert_eq!(
        first.prepare_phase(3).await.unwrap(),
        PhasePreparation::Ready(PhaseAcquire::Acquired)
    );
    first.set_error(3, "install: exited 1").await.unwrap();
    assert_eq!(read().await, (3, Some("install: exited 1".into()), None));

    // A stop then start runs the post-start mutation, which claims and
    // releases the lease. The failure stays recorded and nothing owns
    // setup, which is what session admission admits.
    let start =
        SetupPhaseAuthority::new(authority.clone(), identity(generation, "start", 1)).unwrap();
    assert_eq!(
        start.prepare_post_start_mutation(3).await.unwrap(),
        PhasePreparation::Ready(PhaseAcquire::Acquired)
    );
    assert_eq!(
        read().await,
        (3, Some("install: exited 1".into()), Some("claimed".into()))
    );
    start.complete_post_start_mutation(3).await.unwrap();
    assert_eq!(read().await, (3, Some("install: exited 1".into()), None));

    // The Retry's setup claims the same checkpoint and clears the failure.
    let retry =
        SetupPhaseAuthority::new(authority, identity(generation, "retry-setup", 1)).unwrap();
    assert_eq!(
        retry.prepare_phase(3).await.unwrap(),
        PhasePreparation::Ready(PhaseAcquire::Acquired)
    );
    assert_eq!(read().await, (3, None, Some("claimed".into())));

    for (table, column, id) in [
        ("environments", "id", &environment_id),
        ("environment_presets", "id", &preset_id),
        ("organizations", "id", &org_id),
        ("users", "id", &user_id),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE {column} = $1"
        )))
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    }
}

/// #6153: a lease written by a worker from before runs were recorded carries
/// no run. The run holding the generation's claim outranks it whatever its
/// attempt: a `running` one is recovered before anything is launched, and a
/// `claimed` one is replaced by a lease that records the run.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_a_lease_with_no_run_is_outranked_by_the_run_holding_the_claim() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let user_id = format!("usr_setup_runless_{suffix}");
    let org_id = format!("org_setup_runless_{suffix}");
    let preset_id = format!("pre_setup_runless_{suffix}");
    let environment_id = format!("env_setup_runless_{suffix}");
    let spec = "'{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb";
    for (statement, binds) in [
        (
            "INSERT INTO users (id, email) VALUES ($1, $2 || '@setup-runless.invalid')".to_owned(),
            vec![&user_id, &suffix],
        ),
        (
            "INSERT INTO organizations (id, name, slug, created_by) \
             VALUES ($1, 'Setup runless test', $2, $3)"
                .to_owned(),
            vec![&org_id, &suffix, &user_id],
        ),
        (
            format!(
                "INSERT INTO environment_presets (id, org_id, name, slug, project_spec) \
                 VALUES ($1, $2, 'Setup runless test', $3, {spec})"
            ),
            vec![&preset_id, &org_id, &suffix],
        ),
        (
            format!(
                "INSERT INTO environments \
                   (id, org_id, created_by, type, state, desired_state, preset_id, project_spec) \
                 VALUES ($1, $2, $3, 'sandbox', 'running', 'started', $4, {spec})"
            ),
            vec![&environment_id, &org_id, &user_id, &preset_id],
        ),
        (
            "INSERT INTO sandbox_environment_backend (environment_id, namespace) \
             VALUES ($1, 'setup-runless-test')"
                .to_owned(),
            vec![&environment_id],
        ),
    ] {
        let mut query = sqlx::query(sqlx::AssertSqlSafe(statement.as_str()));
        for bind in binds {
            query = query.bind(bind);
        }
        query.execute(&pool).await.unwrap();
    }

    let generation = ActivityAuthority::claim(&pool, &environment_id, "run-a", 10)
        .await
        .unwrap();
    let authority = ActivityAuthority::capture_for_run(&pool, &environment_id, generation, "run-a")
        .await
        .unwrap();
    let write_runless = |status: &'static str, pod_uid: Option<&'static str>| {
        sqlx::query(
            "UPDATE sandbox_environment_backend
                SET setup_owner_generation = $2, setup_owner_activity_id = '7',
                    setup_owner_attempt = 5, setup_owner_phase = 0,
                    setup_owner_status = $3, setup_owner_pod_uid = $4,
                    setup_owner_workflow_run_id = NULL
              WHERE environment_id = $1",
        )
        .bind(&environment_id)
        .bind(generation)
        .bind(status)
        .bind(pod_uid)
        .execute(&pool)
    };
    let read = || {
        sqlx::query_as::<_, (Option<String>, Option<i32>, Option<String>)>(
            "SELECT setup_owner_status, setup_owner_attempt, setup_owner_workflow_run_id
               FROM sandbox_environment_backend WHERE environment_id = $1",
        )
        .bind(&environment_id)
        .fetch_one(&pool)
    };
    let setup = SetupPhaseAuthority::new(authority, identity(generation, "7", 1)).unwrap();

    write_runless("running", Some("pod-before")).await.unwrap();
    let recovered = match setup.prepare_phase(0).await.unwrap() {
        PhasePreparation::Recover(owner) => owner,
        other => panic!("a running lease with no run must be recovered, got {other:?}"),
    };
    assert_eq!(recovered.identity, identity(generation, "7", 5));
    assert_eq!(recovered.workflow_run_id, None);
    assert_eq!(
        read().await.unwrap(),
        (Some("reaping".into()), Some(5), None)
    );

    write_runless("claimed", None).await.unwrap();
    assert_eq!(
        setup.prepare_phase(0).await.unwrap(),
        PhasePreparation::Ready(PhaseAcquire::Acquired)
    );
    assert_eq!(
        read().await.unwrap(),
        (Some("claimed".into()), Some(1), Some("run-a".into()))
    );

    for (table, id) in [
        ("environments", &environment_id),
        ("environment_presets", &preset_id),
        ("organizations", &org_id),
        ("users", &user_id),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE {column} = $1",
            column = "id"
        )))
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    }
}

/// #6274: between-exec control-flow exit clears a `claimed` owner even after
/// `desired_state` leaves `started`, leaves a `running` owner untouched while
/// the Sandbox is still `running`/`started`, and transitions a `running` owner
/// to `reaping` + clears it in `finish_teardown_after_no_pod` when the same
/// generation leaves `started`/`running` so a later start in the same run can
/// claim the phase.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_between_exec_control_flow_exit_and_teardown() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPool::connect(&database_url).await.unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let user_id = format!("usr_ctrl_exit_{suffix}");
    let org_id = format!("org_ctrl_exit_{suffix}");
    let preset_id = format!("pre_ctrl_exit_{suffix}");
    let environment_id = format!("env_ctrl_exit_{suffix}");
    let spec = "'{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb";
    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
        .bind(&user_id)
        .bind(format!("{suffix}@ctrl-exit.invalid"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, 'Ctrl exit', $2, $3)",
    )
    .bind(&org_id)
    .bind(format!("ctrl-exit-{suffix}"))
    .bind(&user_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO environment_presets (id, org_id, name, slug, project_spec) \
         VALUES ($1, $2, 'Ctrl exit', $3, {spec})"
    )))
    .bind(&preset_id)
    .bind(&org_id)
    .bind(format!("ctrl-exit-{suffix}"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO environments (id, org_id, created_by, type, state, desired_state, preset_id, project_spec) \
         VALUES ($1, $2, $3, 'sandbox', 'running', 'started', $4, {spec})"
    )))
    .bind(&environment_id)
    .bind(&org_id)
    .bind(&user_id)
    .bind(&preset_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sandbox_environment_backend (environment_id, namespace, setup_phase) \
         VALUES ($1, 'ctrl-exit-test', 1)",
    )
    .bind(&environment_id)
    .execute(&pool)
    .await
    .unwrap();

    let generation = ActivityAuthority::claim(&pool, &environment_id, "run-a", 10)
        .await
        .unwrap();
    let authority = ActivityAuthority::capture_for_run(&pool, &environment_id, generation, "run-a")
        .await
        .unwrap();
    let read_status = || async {
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT setup_owner_status FROM sandbox_environment_backend WHERE environment_id = $1",
        )
        .bind(&environment_id)
        .fetch_one(&pool)
        .await
        .unwrap()
    };

    // 1. A `claimed` owner is cleared even after desired_state moved to stopped.
    let first =
        SetupPhaseAuthority::new(authority.clone(), identity(generation, "setup-1", 1)).unwrap();
    assert_eq!(
        first.prepare_phase(1).await.unwrap(),
        PhasePreparation::Ready(PhaseAcquire::Acquired)
    );
    sqlx::query("UPDATE environments SET desired_state = 'stopped' WHERE id = $1")
        .bind(&environment_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(first.prepare_control_flow_exit(1).await.unwrap(), None);
    assert_eq!(read_status().await, None);

    // 2. Restore started/running: a `running` owner between execs on a healthy
    // Sandbox is left alone (no needless suspend).
    sqlx::query(
        "UPDATE environments SET desired_state = 'started', state = 'running' WHERE id = $1",
    )
    .bind(&environment_id)
    .execute(&pool)
    .await
    .unwrap();
    let second =
        SetupPhaseAuthority::new(authority.clone(), identity(generation, "setup-2", 1)).unwrap();
    assert_eq!(
        second.prepare_phase(1).await.unwrap(),
        PhasePreparation::Ready(PhaseAcquire::Acquired)
    );
    second.mark_running(1, "pod-live").await.unwrap();
    assert_eq!(second.prepare_control_flow_exit(1).await.unwrap(), None);
    assert_eq!(read_status().await.as_deref(), Some("running"));

    // 3. Once the Sandbox leaves started/running, prepare_control_flow_exit
    // moves `running` -> `reaping`, a second call does not re-suspend, and
    // finish_teardown_after_no_pod clears the same-generation tuple so a later
    // activity in the same run can claim the phase.
    sqlx::query("UPDATE environments SET desired_state = 'stopped' WHERE id = $1")
        .bind(&environment_id)
        .execute(&pool)
        .await
        .unwrap();
    let reaping = second
        .prepare_control_flow_exit(1)
        .await
        .unwrap()
        .expect("running owner leaving started/running enters reaping");
    assert_eq!(reaping.status, SetupLeaseStatus::Reaping);
    assert_eq!(read_status().await.as_deref(), Some("reaping"));
    assert_eq!(second.prepare_control_flow_exit(1).await.unwrap(), None);

    second.finish_teardown_after_no_pod(&reaping).await.unwrap();
    assert_eq!(read_status().await, None);

    sqlx::query(
        "UPDATE environments SET desired_state = 'started', state = 'running' WHERE id = $1",
    )
    .bind(&environment_id)
    .execute(&pool)
    .await
    .unwrap();
    let third =
        SetupPhaseAuthority::new(authority.clone(), identity(generation, "setup-3", 1)).unwrap();
    assert_eq!(
        third.prepare_phase(1).await.unwrap(),
        PhasePreparation::Ready(PhaseAcquire::Acquired)
    );

    // 4. Hibernate stop handoff: neither between-exec exit, mid-exec reaping,
    // nor begin_reap may tear down the live VM when `desired_state = 'stopped'`
    // has a hibernate stop_reason.
    third.mark_running(1, "pod-hibernate-1").await.unwrap();
    sqlx::query(
        "UPDATE environments SET desired_state = 'stopped', stop_reason = 'hibernate_user' WHERE id = $1",
    )
    .bind(&environment_id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(third.prepare_control_flow_exit(1).await.unwrap(), None);
    assert_eq!(read_status().await, None);

    sqlx::query(
        "UPDATE environments SET desired_state = 'started', state = 'running', stop_reason = NULL WHERE id = $1",
    )
    .bind(&environment_id)
    .execute(&pool)
    .await
    .unwrap();
    let fourth =
        SetupPhaseAuthority::new(authority.clone(), identity(generation, "setup-4", 1)).unwrap();
    assert_eq!(
        fourth.prepare_phase(1).await.unwrap(),
        PhasePreparation::Ready(PhaseAcquire::Acquired)
    );
    fourth.mark_running(1, "pod-hibernate-2").await.unwrap();
    sqlx::query(
        "UPDATE environments SET desired_state = 'stopped', stop_reason = 'hibernate_user' WHERE id = $1",
    )
    .bind(&environment_id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(fourth.mark_current_reaping(1).await.unwrap(), None);
    assert_eq!(read_status().await, None);

    sqlx::query(
        "UPDATE environments SET desired_state = 'started', state = 'running', stop_reason = NULL WHERE id = $1",
    )
    .bind(&environment_id)
    .execute(&pool)
    .await
    .unwrap();
    let fifth = SetupPhaseAuthority::new(authority, identity(generation, "setup-5", 1)).unwrap();
    assert_eq!(
        fifth.prepare_phase(1).await.unwrap(),
        PhasePreparation::Ready(PhaseAcquire::Acquired)
    );
    fifth.mark_running(1, "pod-hibernate-3").await.unwrap();
    let pre_hibernate_reaping = fifth
        .mark_current_reaping(1)
        .await
        .unwrap()
        .expect("running lease enters reaping before hibernate is requested");
    sqlx::query(
        "UPDATE environments SET desired_state = 'stopped', stop_reason = 'hibernate_user' WHERE id = $1",
    )
    .bind(&environment_id)
    .execute(&pool)
    .await
    .unwrap();
    let begin_reap_err = fifth
        .begin_reap(&pre_hibernate_reaping)
        .await
        .err()
        .expect("begin_reap must refuse to scale down a VM requested to hibernate");
    assert!(super::super::activity_authority::is_authority_lost(
        &begin_reap_err
    ));
    assert_eq!(read_status().await, None);

    for (table, id) in [
        ("environments", &environment_id),
        ("environment_presets", &preset_id),
        ("organizations", &org_id),
        ("users", &user_id),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE id = $1"
        )))
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    }
}
