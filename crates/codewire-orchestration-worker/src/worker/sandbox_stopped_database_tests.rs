//! Disposable-PostgreSQL proof of what a user is told when a running sandbox's
//! Pod fails and it comes back (#3772), and of when that notice ends.

use anyhow::{Result, ensure};
use serde_json::to_value;
use sqlx::PgPool;

use crate::lease_owner::INCARNATION_GRACE;
use crate::lifecycle::{
    PgLifecycleStore, RestartCause, SANDBOX_REPLACEMENT_FUSE_ERROR_CODE,
    SANDBOX_REPLACEMENT_FUSE_MESSAGE, SANDBOX_REPLACING_ERROR_CODE, SANDBOX_REPLACING_MESSAGE,
    SANDBOX_RESTARTED_ERROR_CODE, SANDBOX_STOPPED_ERROR_CODE, SANDBOX_STOPPED_MESSAGE, Service,
    StartQuota,
};
use crate::quota::OrgQuota;
use crate::runtime::RuntimeProbe;
use crate::runtime::fake::FakeRuntimeDriver;
use crate::test_database_support::TestDatabase;
use crate::worker::abandoned_leases::{AbandonedLeases, OwnerlessLeases};
use crate::worker::loops::{
    LivenessRow, observe_sandbox_liveness, sandbox_liveness_rows, stuck_environment_ids,
};

const CREATOR: &str = "stopped-creator";
const ORGANIZATION: &str = "stopped-organization";
const PRESET: &str = "stopped-preset";
const ENVIRONMENT: &str = "6d2e8b14-3f7a-4c95-a1d0-7e9c4b2f8a10";

async fn seed(db: &TestDatabase, state: &str) -> Result<()> {
    db.user(CREATOR).await?;
    db.organization(ORGANIZATION).await?;
    let project = to_value(codewire_project::ProjectSpec::default())?;
    sqlx::query(
        "INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
         VALUES ($1,$2,'Stopped','stopped',$3)",
    )
    .bind(PRESET)
    .bind(ORGANIZATION)
    .bind(&project)
    .execute(&db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO environments(id,org_id,created_by,type,preset_id,state,desired_state,project_spec) \
         VALUES ($1,$2,$3,'sandbox',$4,$5,'started',$6)",
    )
    .bind(ENVIRONMENT)
    .bind(ORGANIZATION)
    .bind(CREATOR)
    .bind(PRESET)
    .bind(state)
    .bind(&project)
    .execute(&db.pool)
    .await?;
    Ok(())
}

/// (state, code, reason)
async fn row(pool: &PgPool) -> Result<(String, Option<String>, Option<String>)> {
    Ok(
        sqlx::query_as("SELECT state, error_code, error_reason FROM environments WHERE id = $1")
            .bind(ENVIRONMENT)
            .fetch_one(pool)
            .await?,
    )
}

async fn set_state(pool: &PgPool, state: &str) -> Result<()> {
    sqlx::query("UPDATE environments SET state = $2 WHERE id = $1")
        .bind(ENVIRONMENT)
        .bind(state)
        .execute(pool)
        .await?;
    Ok(())
}

/// Stopped unexpectedly, then back to running, as liveness and a start do it.
async fn stopped_and_restarted(svc: &Service<PgLifecycleStore>, pool: &PgPool) -> Result<()> {
    ensure!(svc.mark_sandbox_stopped(ENVIRONMENT).await?);
    set_state(pool, "running").await?;
    svc.mark_started(ENVIRONMENT).await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_stopped_sandbox_says_so_then_becomes_a_notice() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());

        ensure!(svc.mark_sandbox_stopped(ENVIRONMENT).await?);
        let (state, code, reason) = row(pool).await?;
        ensure!(state == "error", "{state}");
        ensure!(
            code.as_deref() == Some(SANDBOX_STOPPED_ERROR_CODE),
            "{code:?}"
        );
        ensure!(
            reason.as_deref() == Some(SANDBOX_STOPPED_MESSAGE),
            "{reason:?}"
        );
        // Already not running: nothing to say twice.
        ensure!(!svc.mark_sandbox_stopped(ENVIRONMENT).await?);

        // Back to running: it says what happened, and not that it is failing.
        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;
        let (_, code, reason) = row(pool).await?;
        ensure!(
            code.as_deref() == Some(SANDBOX_RESTARTED_ERROR_CODE),
            "{code:?}"
        );
        let reason = reason.unwrap_or_default();
        ensure!(
            reason.starts_with("Restarted at ")
                && reason
                    .ends_with(" UTC after stopping unexpectedly. Running processes were lost."),
            "{reason}"
        );

        // Recording the start again keeps the notice.
        svc.mark_started(ENVIRONMENT).await?;
        let (_, code, again) = row(pool).await?;
        ensure!(
            code.as_deref() == Some(SANDBOX_RESTARTED_ERROR_CODE),
            "{code:?}"
        );
        ensure!(again.as_deref() == Some(reason.as_str()), "{again:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_sandbox_not_running_is_never_marked_stopped() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "creating").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());
        ensure!(!svc.mark_sandbox_stopped(ENVIRONMENT).await?);
        let (state, code, reason) = row(pool).await?;
        ensure!(state == "creating" && code.is_none() && reason.is_none());
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_the_notice_ends_at_the_next_stop_or_start() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());

        // A stop.
        stopped_and_restarted(&svc, pool).await?;
        set_state(pool, "stopped").await?;
        svc.mark_stopped(ENVIRONMENT).await?;
        let (_, code, reason) = row(pool).await?;
        ensure!(code.is_none() && reason.is_none(), "{code:?} {reason:?}");

        // A start.
        set_state(pool, "running").await?;
        stopped_and_restarted(&svc, pool).await?;
        set_state(pool, "stopped").await?;
        let quota = StartQuota {
            quota: OrgQuota {
                max_concurrent_environments: -1,
                max_concurrent_sandbox: -1,
                max_cpu_millicores: -1,
                max_memory_mb: -1,
            },
            env_type: "sandbox",
            cpu_millicores: 1000,
            memory_mb: 1024,
            credit_enforcement: Default::default(),
        };
        svc.admit_start(ENVIRONMENT, ORGANIZATION, "standard", quota)
            .await?;
        let (_, code, reason) = row(pool).await?;
        ensure!(code.is_none() && reason.is_none(), "{code:?} {reason:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_running_again_clears_any_old_reason_and_another_failure_replaces_the_notice()
-> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());

        // Another failure on a restarted sandbox has its own reason and no notice.
        stopped_and_restarted(&svc, pool).await?;
        svc.mark_error_for_states(ENVIRONMENT, "sandbox pod missing", &["running"])
            .await?;
        let (_, code, reason) = row(pool).await?;
        ensure!(code.is_none(), "{code:?}");
        ensure!(
            reason.as_deref() == Some("sandbox pod missing"),
            "{reason:?}"
        );

        // A reason from an earlier failure doesn't outlive the return to running.
        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;
        let (_, code, reason) = row(pool).await?;
        ensure!(code.is_none() && reason.is_none(), "{code:?} {reason:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// A running sandbox as liveness reads it, `running_for` after it got there.
fn liveness_row(generation: i64, running_for: time::Duration) -> LivenessRow {
    LivenessRow {
        id: ENVIRONMENT.into(),
        state: "running".into(),
        desired_state: "started".into(),
        operation_generation: generation,
        state_changed_at: time::OffsetDateTime::now_utc() - running_for,
        restarted_at: None,
        restart_cause: None,
        namespace: "stopped-sandboxes".into(),
        claim_name: String::new(),
        pod_name: "sandbox-stopped".into(),
        pod_ip: "10.0.0.1".into(),
        node_name: String::new(),
        workspace_pvc_name: String::new(),
        bound_pod_uid: Some("pod-uid".into()),
        setup_owner_generation: None,
        setup_owner_status: String::new(),
        runtime_mutation_active: false,
        inline_create_active: false,
    }
}

fn runtime_reporting(claim_ready: bool, reason: &str, phase: &str) -> FakeRuntimeDriver {
    FakeRuntimeDriver {
        probe: RuntimeProbe {
            claim_exists: true,
            claim_ready,
            claim_reason: reason.into(),
            pod_exists: true,
            pod_name: "sandbox-stopped".into(),
            pod_uid: "pod-uid".into(),
            pod_ip: "10.0.0.1".into(),
            pod_phase: phase.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// An operation generation, as a workflow's claim gives a running sandbox.
async fn generation(pool: &PgPool) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "UPDATE environments SET environment_operation_generation = 3 WHERE id = $1 \
         RETURNING environment_operation_generation",
    )
    .bind(ENVIRONMENT)
    .fetch_one(pool)
    .await?)
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_failed_pod_asks_for_recovery_once_it_is_marked() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let row = liveness_row(generation(&db.pool).await?, time::Duration::minutes(10));
        let failed = runtime_reporting(false, "PodFailed", "Failed");
        let now = time::OffsetDateTime::now_utc();

        // Nothing else would look at it for five minutes (#3851).
        let asked = observe_sandbox_liveness(&db.pool, &failed, now, &row).await;
        ensure!(asked.is_some(), "no recovery asked for");
        let (state, code, _) = self::row(&db.pool).await?;
        ensure!(state == "error", "{state}");
        ensure!(
            code.as_deref() == Some(SANDBOX_STOPPED_ERROR_CODE),
            "{code:?}"
        );

        // A second look, from a row read before the mark, asks for nothing more.
        let asked = observe_sandbox_liveness(&db.pool, &failed, now, &row).await;
        ensure!(asked.is_none(), "{asked:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_sandbox_that_fails_soon_after_starting_waits_for_the_sweep() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let row = liveness_row(generation(&db.pool).await?, time::Duration::seconds(10));
        let failed = runtime_reporting(false, "PodFailed", "Failed");

        let asked =
            observe_sandbox_liveness(&db.pool, &failed, time::OffsetDateTime::now_utc(), &row)
                .await;
        ensure!(asked.is_none(), "{asked:?}");
        // It is still marked, so the user is told and the sweep can find it.
        let (state, code, _) = self::row(&db.pool).await?;
        ensure!(state == "error", "{state}");
        ensure!(
            code.as_deref() == Some(SANDBOX_STOPPED_ERROR_CODE),
            "{code:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_healthy_runtime_marks_nothing_and_a_replaced_one_is_starting() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let row = liveness_row(generation(&db.pool).await?, time::Duration::minutes(10));
        let now = time::OffsetDateTime::now_utc();

        let healthy = runtime_reporting(true, "", "Running");
        let asked = observe_sandbox_liveness(&db.pool, &healthy, now, &row).await;
        ensure!(asked.is_none(), "{asked:?}");

        let (state, code, _) = self::row(&db.pool).await?;
        ensure!(state == "running" && code.is_none(), "{state} {code:?}");

        // A Pod replaced under the same name lost the old one's processes,
        // however soon it is Running (#4311).
        let mut replaced = runtime_reporting(true, "", "Running");
        replaced.probe.pod_uid = "new-pod-uid".into();
        let asked = observe_sandbox_liveness(&db.pool, &replaced, now, &row).await;
        ensure!(asked.is_some(), "no start asked for");
        replacing(&db.pool).await
    }
    .await;
    db.finish(result).await
}

/// Marked `starting`, with what the user is told (#4311).
async fn replacing(pool: &PgPool) -> Result<()> {
    let (state, code, reason) = row(pool).await?;
    ensure!(state == "starting", "{state}");
    ensure!(
        code.as_deref() == Some(SANDBOX_REPLACING_ERROR_CODE),
        "{code:?}"
    );
    ensure!(
        reason.as_deref() == Some(SANDBOX_REPLACING_MESSAGE),
        "{reason:?}"
    );
    Ok(())
}

/// A changed address on the same bound Pod loses nothing: it takes the
/// identity reconcile and stays running.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_moved_address_on_the_same_pod_stays_running() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let row = liveness_row(generation(&db.pool).await?, time::Duration::minutes(10));
        let mut moved = runtime_reporting(true, "", "Running");
        moved.probe.pod_ip = "10.0.0.2".into();
        let asked =
            observe_sandbox_liveness(&db.pool, &moved, time::OffsetDateTime::now_utc(), &row).await;
        ensure!(asked.is_some(), "no reconcile asked for");
        let (state, code, _) = self::row(&db.pool).await?;
        ensure!(state == "running" && code.is_none(), "{state} {code:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

fn deleting_at(at: time::OffsetDateTime) -> k8s_openapi::jiff::Timestamp {
    k8s_openapi::jiff::Timestamp::from_second(at.unix_timestamp()).unwrap()
}

/// #3944: a daemon repair deletes the Pod, whose containers then exit. On the
/// real race the claim said `PodSucceeded`, the repair lost its authority and
/// the sandbox stayed in `error`.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_pod_a_repair_is_deleting_marks_nothing_however_it_exited() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let mut row = liveness_row(generation(&db.pool).await?, time::Duration::minutes(10));
        row.runtime_mutation_active = true;
        let now = time::OffsetDateTime::now_utc();

        for (reason, phase) in [("PodSucceeded", "Succeeded"), ("PodFailed", "Failed")] {
            let mut leaving = runtime_reporting(false, reason, phase);
            leaving.probe.pod_deleting_at = Some(deleting_at(now));
            let asked = observe_sandbox_liveness(&db.pool, &leaving, now, &row).await;
            ensure!(asked.is_none(), "{phase}: {asked:?}");
            let (state, code, _) = self::row(&db.pool).await?;
            ensure!(
                state == "running" && code.is_none(),
                "{phase}: {state} {code:?}"
            );
        }
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// The old Pod is gone and the claim still reports how it ended, with no
/// replacement yet: a start, as for any missing runtime, and no error.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_the_gap_before_a_replacement_asks_for_a_start_and_marks_no_error() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let row = liveness_row(generation(&db.pool).await?, time::Duration::minutes(10));
        let now = time::OffsetDateTime::now_utc();

        let mut gone = runtime_reporting(false, "PodSucceeded", "");
        gone.probe.pod_exists = false;
        gone.probe.pod_name = String::new();
        gone.probe.pod_uid = String::new();
        gone.probe.pod_ip = String::new();
        let asked = observe_sandbox_liveness(&db.pool, &gone, now, &row).await;
        ensure!(asked.is_some(), "no start asked for");
        replacing(&db.pool).await?;

        // The replacement exists under the same name and isn't ready. A look
        // from a row read before the mark still asks for the recovery.
        let mut pending = runtime_reporting(false, "SandboxNotReady", "Pending");
        pending.probe.pod_uid = "new-pod-uid".into();
        pending.probe.pod_ip = String::new();
        let asked = observe_sandbox_liveness(&db.pool, &pending, now, &row).await;
        ensure!(asked.is_some(), "no reconcile asked for");
        replacing(&db.pool).await
    }
    .await;
    db.finish(result).await
}

/// A non-zero exit, with the replacement already up: the claim's `PodFailed` is
/// about the old Pod, so it is a replacement, not a failure.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_claim_still_reporting_the_old_pods_failure_is_a_replacement() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let row = liveness_row(generation(&db.pool).await?, time::Duration::minutes(10));
        let now = time::OffsetDateTime::now_utc();

        for phase in ["Pending", "Running"] {
            set_state(&db.pool, "running").await?;
            let mut replaced = runtime_reporting(false, "PodFailed", phase);
            replaced.probe.pod_uid = "new-pod-uid".into();
            let asked = observe_sandbox_liveness(&db.pool, &replaced, now, &row).await;
            ensure!(asked.is_some(), "{phase}: no start asked for");
            replacing(&db.pool).await?;
        }
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// The other direction: a Pod that finished by itself has no deletion mark.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_pod_that_really_finished_still_marks_an_error() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let row = liveness_row(generation(&db.pool).await?, time::Duration::minutes(10));
        let finished = runtime_reporting(false, "PodSucceeded", "Succeeded");

        observe_sandbox_liveness(&db.pool, &finished, time::OffsetDateTime::now_utc(), &row).await;
        let (state, _, reason) = self::row(&db.pool).await?;
        ensure!(state == "error", "{state}");
        ensure!(
            reason.as_deref() == Some("sandbox claim not ready: PodSucceeded"),
            "{reason:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// The bound: a Pod stuck going can't hide a dead sandbox.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_pod_stuck_being_deleted_marks_an_error_after_the_grace() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let mut row = liveness_row(generation(&db.pool).await?, time::Duration::minutes(10));
        row.runtime_mutation_active = true;
        let now = time::OffsetDateTime::now_utc();
        let mut stuck = runtime_reporting(false, "PodSucceeded", "Succeeded");

        stuck.probe.pod_deleting_at = Some(deleting_at(now - time::Duration::seconds(59)));
        observe_sandbox_liveness(&db.pool, &stuck, now, &row).await;
        ensure!(
            self::row(&db.pool).await?.0 == "running",
            "marked inside the grace"
        );

        stuck.probe.pod_deleting_at = Some(deleting_at(now - time::Duration::seconds(61)));
        observe_sandbox_liveness(&db.pool, &stuck, now, &row).await;
        ensure!(
            self::row(&db.pool).await?.0 == "error",
            "not marked after the grace"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// #4311: a Pod deleted by anything but a repair takes its processes with it,
/// so the sandbox says it is restarting at once, not after the grace.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_pod_deleted_from_outside_is_starting_at_once() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let row = liveness_row(generation(&db.pool).await?, time::Duration::minutes(10));
        let now = time::OffsetDateTime::now_utc();
        let mut leaving = runtime_reporting(false, "PodSucceeded", "Succeeded");
        leaving.probe.pod_deleting_at = Some(deleting_at(now));

        let asked = observe_sandbox_liveness(&db.pool, &leaving, now, &row).await;
        ensure!(asked.is_some(), "no start asked for");
        replacing(&db.pool).await?;

        // A second look, from a row read before the mark, changes nothing.
        let asked = observe_sandbox_liveness(&db.pool, &leaving, now, &row).await;
        ensure!(asked.is_none(), "{asked:?}");
        replacing(&db.pool).await
    }
    .await;
    db.finish(result).await
}

/// A repair replaces the Pod itself and rebinds it while running (#3944).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_pod_a_repair_replaced_stays_running() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let mut row = liveness_row(generation(&db.pool).await?, time::Duration::minutes(10));
        row.runtime_mutation_active = true;
        let mut replaced = runtime_reporting(false, "SandboxNotReady", "Pending");
        replaced.probe.pod_uid = "new-pod-uid".into();

        let asked =
            observe_sandbox_liveness(&db.pool, &replaced, time::OffsetDateTime::now_utc(), &row)
                .await;
        ensure!(asked.is_some(), "no reconcile asked for");
        let (state, code, _) = self::row(&db.pool).await?;
        ensure!(state == "running" && code.is_none(), "{state} {code:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Setup owns its own Pod's readiness: liveness doesn't look.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_pod_replaced_under_setup_stays_running() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let mut row = liveness_row(generation(&db.pool).await?, time::Duration::minutes(10));
        row.setup_owner_generation = Some(row.operation_generation);
        row.setup_owner_status = "running".into();
        let mut replaced = runtime_reporting(false, "SandboxNotReady", "Pending");
        replaced.probe.pod_uid = "new-pod-uid".into();

        let asked =
            observe_sandbox_liveness(&db.pool, &replaced, time::OffsetDateTime::now_utc(), &row)
                .await;
        ensure!(asked.is_none(), "{asked:?}");
        let (state, code, _) = self::row(&db.pool).await?;
        ensure!(state == "running" && code.is_none(), "{state} {code:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Whether liveness reads the one sandbox as held by a runtime mutation.
async fn held(pool: &PgPool) -> Result<bool> {
    let rows = sandbox_liveness_rows(pool).await?;
    ensure!(rows.len() == 1, "{} rows", rows.len());
    Ok(rows[0].runtime_mutation_active)
}

/// Liveness sees a runtime mutation's lease only while it is active.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_liveness_reads_an_active_runtime_mutation() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        sqlx::query("INSERT INTO sandbox_environment_backend(environment_id,namespace) VALUES ($1,'stopped-sandboxes')")
            .bind(ENVIRONMENT)
            .execute(pool)
            .await?;
        ensure!(!held(pool).await?, "held with no lease");

        for (id, class, environment) in [
            ("other-class", "control_plane_database", None),
            ("other-environment", "environment_runtime_dispatch", Some("another-environment")),
        ] {
            sqlx::query(
                "INSERT INTO organization_mutation_leases(id,organization_id,mutation_class,deadline_at,environment_id) \
                 VALUES ($1,$2,$3,NOW() + INTERVAL '5 minutes',$4)",
            )
            .bind(id)
            .bind(ORGANIZATION)
            .bind(class)
            .bind(environment)
            .execute(pool)
            .await?;
        }
        ensure!(!held(pool).await?, "held by another class or environment");

        sqlx::query(
            "INSERT INTO organization_mutation_leases(id,organization_id,mutation_class,deadline_at,environment_id) \
             VALUES ('repair',$1,'environment_runtime_dispatch',NOW() + INTERVAL '5 minutes',$2)",
        )
        .bind(ORGANIZATION)
        .bind(ENVIRONMENT)
        .execute(pool)
        .await?;
        ensure!(held(pool).await?, "not held by its own active lease");

        sqlx::query(
            "UPDATE organization_mutation_leases SET state = 'released', released_at = NOW() WHERE id = 'repair'",
        )
        .execute(pool)
        .await?;
        ensure!(!held(pool).await?, "held by a released lease");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// A runtime lease whose owner died holds its sandbox only until the
/// ownerless-lease sweep settles it (#4523, #4458): liveness then reads the
/// sandbox as free, and replacing its runtime is no longer refused.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_lease_the_sweep_settles_no_longer_holds_its_sandbox() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());
        sqlx::query("INSERT INTO sandbox_environment_backend(environment_id,namespace) VALUES ($1,'stopped-sandboxes')")
            .bind(ENVIRONMENT)
            .execute(pool)
            .await?;
        // A daemon repair's lease, admitted ten minutes ago by an owner that
        // died before its first heartbeat; its deadline has not passed.
        sqlx::query(
            "INSERT INTO organization_mutation_leases \
               (id,organization_id,mutation_class,admitted_at,deadline_at,environment_id,owner_incarnation) \
             VALUES ('orphaned-repair',$1,'environment_runtime_dispatch', \
                     LOCALTIMESTAMP - interval '10 minutes',LOCALTIMESTAMP + interval '5 minutes',$2,$3)",
        )
        .bind(ORGANIZATION)
        .bind(ENVIRONMENT)
        .bind(0x4523_0458_i64)
        .execute(pool)
        .await?;
        ensure!(held(pool).await?, "not held by the orphaned lease");
        ensure!(
            !svc.mark_sandbox_replacing(ENVIRONMENT).await?,
            "replaced while the orphaned lease was active"
        );
        let (state, code, _) = row(pool).await?;
        ensure!(state == "running" && code.is_none(), "{state} {code:?}");

        let settled = OwnerlessLeases::new(pool.clone(), INCARNATION_GRACE)
            .sweep(32)
            .await?;
        ensure!(settled == 1, "{settled} settled");
        ensure!(!held(pool).await?, "held by a settled lease");
        ensure!(
            svc.mark_sandbox_replacing(ENVIRONMENT).await?,
            "replacement refused after the sweep settled the lease"
        );
        replacing(pool).await?;
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Back to running after a replacement: what happened, and not that it is
/// failing (#4311).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_replaced_sandbox_says_so_then_becomes_a_notice() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());

        ensure!(svc.mark_sandbox_replacing(ENVIRONMENT).await?);
        replacing(pool).await?;
        // Already not running: nothing to say twice.
        ensure!(!svc.mark_sandbox_replacing(ENVIRONMENT).await?);

        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;
        let (_, code, reason) = row(pool).await?;
        ensure!(
            code.as_deref() == Some(SANDBOX_RESTARTED_ERROR_CODE),
            "{code:?}"
        );
        let reason = reason.unwrap_or_default();
        ensure!(
            reason.starts_with("Restarted at ")
                && reason
                    .ends_with(" UTC after its runtime was replaced. Running processes were lost."),
            "{reason}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Only a running sandbox that should be is marked.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_only_a_running_sandbox_is_marked_replacing() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "creating").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());
        ensure!(!svc.mark_sandbox_replacing(ENVIRONMENT).await?);

        set_state(pool, "running").await?;
        sqlx::query("UPDATE environments SET desired_state = 'stopped' WHERE id = $1")
            .bind(ENVIRONMENT)
            .execute(pool)
            .await?;
        ensure!(!svc.mark_sandbox_replacing(ENVIRONMENT).await?);
        let (state, code, _) = row(pool).await?;
        ensure!(state == "running" && code.is_none(), "{state} {code:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// A stop or a start while it is being replaced ends the notice.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_the_replacing_notice_ends_at_a_stop_or_start() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());

        ensure!(svc.mark_sandbox_replacing(ENVIRONMENT).await?);
        set_state(pool, "stopped").await?;
        svc.mark_stopped(ENVIRONMENT).await?;
        let (_, code, reason) = row(pool).await?;
        ensure!(code.is_none() && reason.is_none(), "{code:?} {reason:?}");

        set_state(pool, "running").await?;
        ensure!(svc.mark_sandbox_replacing(ENVIRONMENT).await?);
        let quota = StartQuota {
            quota: OrgQuota {
                max_concurrent_environments: -1,
                max_concurrent_sandbox: -1,
                max_cpu_millicores: -1,
                max_memory_mb: -1,
            },
            env_type: "sandbox",
            cpu_millicores: 1000,
            memory_mb: 1024,
            credit_enforcement: Default::default(),
        };
        svc.admit_start(ENVIRONMENT, ORGANIZATION, "standard", quota)
            .await?;
        let (_, code, reason) = row(pool).await?;
        ensure!(code.is_none() && reason.is_none(), "{code:?} {reason:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// #4311 on Dev: a Pod deleted while still Running is going too. Its
/// replacement takes its name before liveness would see a new UID, so the
/// deletion mark is what says so.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_running_pod_being_deleted_is_starting_at_once() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let row = liveness_row(generation(&db.pool).await?, time::Duration::minutes(10));
        let now = time::OffsetDateTime::now_utc();
        let mut terminating = runtime_reporting(true, "", "Running");
        terminating.probe.pod_deleting_at = Some(deleting_at(now));

        let asked = observe_sandbox_liveness(&db.pool, &terminating, now, &row).await;
        ensure!(asked.is_some(), "no start asked for");
        replacing(&db.pool).await
    }
    .await;
    db.finish(result).await
}

/// The same deletion by a daemon repair, which holds the runtime-mutation
/// lease, leaves the sandbox running (#3944).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_running_pod_a_repair_is_deleting_stays_running() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let mut row = liveness_row(generation(&db.pool).await?, time::Duration::minutes(10));
        row.runtime_mutation_active = true;
        let now = time::OffsetDateTime::now_utc();
        let mut terminating = runtime_reporting(true, "", "Running");
        terminating.probe.pod_deleting_at = Some(deleting_at(now));

        observe_sandbox_liveness(&db.pool, &terminating, now, &row).await;
        let (state, code, _) = self::row(&db.pool).await?;
        ensure!(state == "running" && code.is_none(), "{state} {code:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// A daemon repair that takes its lease after liveness read the sandbox, but
/// before the mark, still keeps it running: the mark itself re-checks the
/// lease (#4376 review).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_repair_leased_after_the_read_is_never_marked_replacing() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        sqlx::query(
            "INSERT INTO organization_mutation_leases(id,organization_id,mutation_class,deadline_at,environment_id) \
             VALUES ('repair',$1,'environment_runtime_dispatch',NOW() + INTERVAL '5 minutes',$2)",
        )
        .bind(ORGANIZATION)
        .bind(ENVIRONMENT)
        .execute(pool)
        .await?;
        let svc = Service::for_pool(pool.clone());
        ensure!(!svc.mark_sandbox_replacing(ENVIRONMENT).await?);
        let (state, code, _) = row(pool).await?;
        ensure!(state == "running" && code.is_none(), "{state} {code:?}");

        // Released, the same mark applies.
        sqlx::query(
            "UPDATE organization_mutation_leases SET state = 'released', released_at = NOW() WHERE id = 'repair'",
        )
        .execute(pool)
        .await?;
        ensure!(svc.mark_sandbox_replacing(ENVIRONMENT).await?);
        replacing(pool).await
    }
    .await;
    db.finish(result).await
}

/// When and why an unplanned restart happened (#5997).
async fn restart(pool: &PgPool) -> Result<(bool, Option<String>)> {
    Ok(sqlx::query_as(
        "SELECT restarted_at IS NOT NULL, restart_cause FROM environments WHERE id = $1",
    )
    .bind(ENVIRONMENT)
    .fetch_one(pool)
    .await?)
}

/// A replaced runtime and a failed Pod each record when the Sandbox ran again
/// and why, with the notice (#5997).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_restart_nobody_asked_for_records_when_and_why() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());
        ensure!(
            restart(pool).await? == (false, None),
            "nothing recorded yet"
        );

        ensure!(svc.mark_sandbox_replacing(ENVIRONMENT).await?);
        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;
        let recorded = restart(pool).await?;
        ensure!(
            recorded == (true, Some("runtime_replaced".into())),
            "{recorded:?}"
        );

        stopped_and_restarted(&svc, pool).await?;
        let recorded = restart(pool).await?;
        ensure!(
            recorded == (true, Some("pod_failed".into())),
            "{recorded:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// The owner's Dev Sandboxes on 2026-11-23 (#6059): their Pods were replaced,
/// every recovery start was refused for two hours, and the start that
/// finally ran recorded nothing. A restart nobody asked for is recorded with
/// its first cause once the Sandbox runs again, however many recoveries fail
/// first (#5997).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_restart_whose_first_recovery_fails_is_recorded_once_it_runs() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());

        ensure!(svc.mark_sandbox_replacing(ENVIRONMENT).await?);
        for _ in 0..2 {
            ensure!(
                svc.mark_error_for_states(
                    ENVIRONMENT,
                    "workspace bootstrap reconciliation failed",
                    &["starting"],
                )
                .await?
            );
            ensure!(restart(pool).await? == (false, None), "not running yet");
            // Stuck-state recovery starts it again.
            set_state(pool, "starting").await?;
        }
        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;
        let recorded = restart(pool).await?;
        ensure!(
            recorded == (true, Some("runtime_replaced".into())),
            "{recorded:?}"
        );
        let (_, code, _) = row(pool).await?;
        ensure!(code.as_deref() == Some("sandbox_restarted"), "{code:?}");

        // Recorded once: the next start a member asks for records nothing.
        set_state(pool, "stopped").await?;
        svc.mark_stopped(ENVIRONMENT).await?;
        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;
        ensure!(restart(pool).await? == (false, None), "recorded only once");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// A member's start that brings back a Sandbox whose recovery failed still
/// records the outage: its running programs were lost to the replacement,
/// not to the start. A stop, after which nothing ran again, records nothing.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_members_start_after_a_failed_recovery_records_the_outage() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());

        ensure!(svc.mark_sandbox_replacing(ENVIRONMENT).await?);
        ensure!(
            svc.mark_error_for_states(
                ENVIRONMENT,
                "workspace bootstrap reconciliation failed",
                &["starting"],
            )
            .await?
        );
        set_state(pool, "stopped").await?;
        let quota = || StartQuota {
            quota: OrgQuota {
                max_concurrent_environments: -1,
                max_concurrent_sandbox: -1,
                max_cpu_millicores: -1,
                max_memory_mb: -1,
            },
            env_type: "sandbox",
            cpu_millicores: 1000,
            memory_mb: 1024,
            credit_enforcement: Default::default(),
        };
        svc.admit_start(ENVIRONMENT, ORGANIZATION, "standard", quota())
            .await?;
        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;
        let recorded = restart(pool).await?;
        ensure!(
            recorded == (true, Some("runtime_replaced".into())),
            "{recorded:?}"
        );

        // Replaced again, refused, then stopped: nothing ran again, so the
        // start after it records nothing.
        ensure!(svc.mark_sandbox_replacing(ENVIRONMENT).await?);
        ensure!(
            svc.mark_error_for_states(
                ENVIRONMENT,
                "workspace bootstrap reconciliation failed",
                &["starting"],
            )
            .await?
        );
        set_state(pool, "stopped").await?;
        svc.mark_stopped(ENVIRONMENT).await?;
        svc.admit_start(ENVIRONMENT, ORGANIZATION, "standard", quota())
            .await?;
        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;
        ensure!(restart(pool).await? == (false, None), "a stop clears it");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// The bootstrap check's restart keeps the Sandbox running; it records the
/// notice, the time and `configuration_changed`, and only while running.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_bootstrap_restart_records_its_cause() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());

        ensure!(
            svc.mark_restarted(ENVIRONMENT, RestartCause::ConfigurationChanged)
                .await?
        );
        let (state, code, reason) = row(pool).await?;
        ensure!(state == "running", "{state}");
        ensure!(
            code.as_deref() == Some(SANDBOX_RESTARTED_ERROR_CODE),
            "{code:?}"
        );
        let reason = reason.unwrap_or_default();
        ensure!(
            reason.starts_with("Restarted at ")
                && reason.ends_with(
                    " UTC after its credentials or settings changed. Running processes were lost."
                ),
            "{reason}"
        );
        let recorded = restart(pool).await?;
        ensure!(
            recorded == (true, Some("configuration_changed".into())),
            "{recorded:?}"
        );

        set_state(pool, "stopped").await?;
        ensure!(
            !svc.mark_restarted(ENVIRONMENT, RestartCause::ConfigurationChanged)
                .await?,
            "a stopped Sandbox did not restart"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// A stop or a start a member asks for ends what an unplanned restart
/// recorded, as it ends the notice.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_requested_stop_or_start_clears_the_restart() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());

        ensure!(
            svc.mark_restarted(ENVIRONMENT, RestartCause::ConfigurationChanged)
                .await?
        );
        set_state(pool, "stopped").await?;
        svc.mark_stopped(ENVIRONMENT).await?;
        ensure!(restart(pool).await? == (false, None), "a stop clears it");

        set_state(pool, "running").await?;
        ensure!(
            svc.mark_restarted(ENVIRONMENT, RestartCause::ConfigurationChanged)
                .await?
        );
        set_state(pool, "stopped").await?;
        let quota = StartQuota {
            quota: OrgQuota {
                max_concurrent_environments: -1,
                max_concurrent_sandbox: -1,
                max_cpu_millicores: -1,
                max_memory_mb: -1,
            },
            env_type: "sandbox",
            cpu_millicores: 1000,
            memory_mb: 1024,
            credit_enforcement: Default::default(),
        };
        svc.admit_start(ENVIRONMENT, ORGANIZATION, "standard", quota)
            .await?;
        ensure!(restart(pool).await? == (false, None), "a start clears it");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct QueuedRestartNotice {
    org_id: String,
    environment_id: String,
    cause: String,
    status: String,
}

async fn queued_restart_notices(pool: &PgPool) -> Result<Vec<QueuedRestartNotice>> {
    Ok(sqlx::query_as(
        "SELECT org_id, environment_id, cause, status \
         FROM sandbox_restart_notices \
         ORDER BY created_at ASC, id ASC",
    )
    .fetch_all(pool)
    .await?)
}

/// Every unplanned restart cause (`runtime_replaced`, `pod_failed`,
/// `node_lost`, `configuration_changed`) enqueues one outbox notice, and
/// replaying `mark_started` does not enqueue a duplicate (#5997).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_unplanned_restarts_enqueue_owner_email_notices_and_replays_do_not() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());

        // 1. runtime_replaced via mark_sandbox_replacing -> mark_started
        ensure!(svc.mark_sandbox_replacing(ENVIRONMENT).await?);
        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;
        // Replay mark_started: must not enqueue a second notice.
        svc.mark_started(ENVIRONMENT).await?;

        // 2. pod_failed via mark_sandbox_stopped -> mark_started
        stopped_and_restarted(&svc, pool).await?;

        // 3. node_lost via pending cause -> mark_started
        sqlx::query("UPDATE environments SET restart_pending_cause = 'node_lost' WHERE id = $1")
            .bind(ENVIRONMENT)
            .execute(pool)
            .await?;
        svc.mark_started(ENVIRONMENT).await?;

        // 4. configuration_changed via mark_restarted
        ensure!(
            svc.mark_restarted(ENVIRONMENT, RestartCause::ConfigurationChanged)
                .await?
        );

        let notices = queued_restart_notices(pool).await?;
        let causes: Vec<&str> = notices.iter().map(|n| n.cause.as_str()).collect();
        ensure!(
            causes
                == [
                    "runtime_replaced",
                    "pod_failed",
                    "node_lost",
                    "configuration_changed",
                ],
            "{notices:?}"
        );
        for notice in &notices {
            ensure!(notice.org_id == ORGANIZATION, "{notice:?}");
            ensure!(notice.environment_id == ENVIRONMENT, "{notice:?}");
            ensure!(notice.status == "pending", "{notice:?}");
        }
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Member-requested stops and starts never enqueue unplanned restart emails
/// (#5997).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_planned_stop_and_start_enqueue_zero_restart_notices() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());

        svc.mark_started(ENVIRONMENT).await?;
        set_state(pool, "stopped").await?;
        svc.mark_stopped(ENVIRONMENT).await?;
        let quota = StartQuota {
            quota: OrgQuota {
                max_concurrent_environments: -1,
                max_concurrent_sandbox: -1,
                max_cpu_millicores: -1,
                max_memory_mb: -1,
            },
            env_type: "sandbox",
            cpu_millicores: 1000,
            memory_mb: 1024,
            credit_enforcement: Default::default(),
        };
        svc.admit_start(ENVIRONMENT, ORGANIZATION, "standard", quota)
            .await?;
        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;

        let notices = queued_restart_notices(pool).await?;
        ensure!(notices.is_empty(), "planned stop/start queued {notices:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Even if writing the restart email outbox row fails, `mark_started` still
/// succeeds and commits the lifecycle transition and restart record (#5997).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_restart_notice_enqueue_failure_does_not_fail_mark_started() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());

        sqlx::raw_sql(
            "CREATE FUNCTION test_fail_restart_notice_insert() RETURNS trigger AS $$ \
             BEGIN RAISE EXCEPTION 'simulated outbox failure'; END; \
             $$ LANGUAGE plpgsql; \
             CREATE TRIGGER test_fail_restart_notice \
             BEFORE INSERT ON sandbox_restart_notices \
             FOR EACH ROW EXECUTE FUNCTION test_fail_restart_notice_insert();",
        )
        .execute(pool)
        .await?;

        ensure!(svc.mark_sandbox_replacing(ENVIRONMENT).await?);
        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;

        let recorded = restart(pool).await?;
        ensure!(
            recorded == (true, Some("runtime_replaced".into())),
            "lifecycle record must commit despite outbox failure: {recorded:?}"
        );
        let (_, code, _) = row(pool).await?;
        ensure!(code.as_deref() == Some(SANDBOX_RESTARTED_ERROR_CODE));
        ensure!(queued_restart_notices(pool).await?.is_empty());
        Ok(())
    }
    .await;
    db.finish(result).await
}

const DIRECT_SLOT: &str = "cw-dpool-2000m-8192mi-120gi-44f0fd83-1dcea65b";
const DIRECT_PVC: &str = "cw-dpool-2000m-8192mi-120gi-44f0fd83-1dcea65b-workspace";
const DIRECT_POD_UID: &str = "22222222-3333-4444-8555-666666666666";
const DIRECT_PVC_UID: &str = "11111111-2222-4333-8444-555555555555";

async fn seed_direct_backend(pool: &PgPool, setup_complete: bool) -> Result<()> {
    let claim_name = crate::sandbox::direct_pool::direct_claim_name(ENVIRONMENT);
    sqlx::query(
        "INSERT INTO sandbox_workspace_bindings \
         (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid, \
          workspace_pvc_uid, operation_generation, managed_credential_clients, credential_scope) \
         VALUES ($1, $2, 'dev-sandboxes', $3, $1, $1, $4, 1, '', 'pod')",
    )
    .bind(DIRECT_POD_UID)
    .bind(ENVIRONMENT)
    .bind(DIRECT_SLOT)
    .bind(DIRECT_PVC_UID)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO sandbox_environment_backend \
         (environment_id, namespace, sandbox_claim_name, sandbox_claim_uid, \
          pod_name, pod_ip, pod_uid, bound_at, workspace_pvc_name, workspace_pvc_uid, setup_complete) \
         VALUES ($1, 'dev-sandboxes', $2, $3, $4, '10.92.0.10', $3, NOW(), $5, $6, $7)",
    )
    .bind(ENVIRONMENT)
    .bind(claim_name)
    .bind(DIRECT_POD_UID)
    .bind(DIRECT_SLOT)
    .bind(DIRECT_PVC)
    .bind(DIRECT_PVC_UID)
    .bind(setup_complete)
    .execute(pool)
    .await?;
    Ok(())
}

/// #7275: deleting a running direct warm-Pod (no SandboxClaim) must transition
/// to `starting` (`sandbox_replacing`) and trigger immediate auto-recovery with
/// #5997 `runtime_replaced` accounting — never `state=error ("sandbox claim missing")`.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_direct_warm_pod_deleted_triggers_auto_recovery_and_runtime_replaced_accounting()
-> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        seed_direct_backend(pool, true).await?;
        let op_gen = generation(pool).await?;
        sqlx::query(
            "UPDATE environments SET state_changed_at = NOW() - INTERVAL '10 minutes' WHERE id = $1",
        )
        .bind(ENVIRONMENT)
        .execute(pool)
        .await?;

        let rows = sandbox_liveness_rows(pool).await?;
        ensure!(rows.len() == 1, "expected 1 liveness row, got {}", rows.len());
        ensure!(
            rows[0].claim_name == crate::sandbox::direct_pool::direct_claim_name(ENVIRONMENT),
            "liveness row must carry direct-* claim_name: {}",
            rows[0].claim_name
        );

        // Pod deleted -> probe has no claim and no pod.
        let deleted_runtime = FakeRuntimeDriver::default();
        let asked =
            observe_sandbox_liveness(pool, &deleted_runtime, time::OffsetDateTime::now_utc(), &rows[0]).await;
        ensure!(
            asked == Some("workspace runtime is being replaced"),
            "deleted direct Pod must trigger immediate recovery reconcile, got {asked:?}"
        );
        replacing(pool).await?;

        // Recovery start completes -> records runtime_replaced + owner notice.
        let authority =
            crate::worker::activity_authority::ActivityAuthority::capture_required(
                pool,
                ENVIRONMENT,
                "started",
                op_gen,
            )
            .await?;
        let svc = Service::for_activity(pool.clone(), authority);
        svc.complete_start(ENVIRONMENT).await?;
        svc.mark_started(ENVIRONMENT).await?;

        ensure!(
            restart(pool).await? == (true, Some("runtime_replaced".into())),
            "direct Pod deletion recovery must record runtime_replaced"
        );
        let notices = queued_restart_notices(pool).await?;
        ensure!(
            notices.len() == 1 && notices[0].cause == "runtime_replaced",
            "{notices:?}"
        );

        // Planned stop + start clears the restart record and queues no notice.
        set_state(pool, "stopped").await?;
        svc.mark_stopped(ENVIRONMENT).await?;
        let quota = StartQuota {
            quota: OrgQuota {
                max_concurrent_environments: -1,
                max_concurrent_sandbox: -1,
                max_cpu_millicores: -1,
                max_memory_mb: -1,
            },
            env_type: "sandbox",
            cpu_millicores: 1000,
            memory_mb: 1024,
            credit_enforcement: Default::default(),
        };
        Service::for_pool(pool.clone())
            .admit_start(ENVIRONMENT, ORGANIZATION, "standard", quota)
            .await?;
        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;
        ensure!(
            restart(pool).await? == (false, None),
            "planned stop+start must clear restart record"
        );
        ensure!(
            queued_restart_notices(pool).await?.len() == 1,
            "planned stop+start must not queue another notice"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// #7275: crashing the workspace container on a direct warm-Pod (`pod.phase=Failed`)
/// must classify as `pod_failed` (both in liveness and in running-reconcile) and
/// preserve #5997 accounting across both automatic and manual (`reset_for_retry`)
/// replacement.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_direct_warm_pod_failed_reconciles_and_preserves_pod_failed_accounting() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        seed_direct_backend(pool, true).await?;
        let op_gen = generation(pool).await?;
        sqlx::query(
            "UPDATE environments SET state_changed_at = NOW() - INTERVAL '10 minutes' WHERE id = $1",
        )
        .bind(ENVIRONMENT)
        .execute(pool)
        .await?;

        let env = crate::worker::env_data::load_environment(pool, ENVIRONMENT).await?;
        let backend = crate::worker::env_data::load_backend_row(pool, ENVIRONMENT).await?;
        let authority =
            crate::worker::activity_authority::ActivityAuthority::capture_required(
                pool,
                ENVIRONMENT,
                "started",
                op_gen,
            )
            .await?;
        let svc = Service::for_activity(pool.clone(), authority.clone());

        let failed_runtime = FakeRuntimeDriver {
            probe: RuntimeProbe {
                claim_exists: true,
                claim_ready: false,
                claim_reason: "PodFailed".into(),
                pod_exists: true,
                pod_name: DIRECT_SLOT.into(),
                pod_uid: DIRECT_POD_UID.into(),
                pod_ip: "10.92.0.10".into(),
                pod_phase: "Failed".into(),
                ..Default::default()
            },
            ..Default::default()
        };

        let outcome = crate::worker::lifecycle::direct::reconcile_direct_running_runtime(
            pool,
            &failed_runtime,
            &env,
            &backend,
            &authority,
            &svc,
            None,
        )
        .await?;
        ensure!(
            outcome == crate::worker::lifecycle::direct::DirectRunningOutcome::StartNow,
            "crashed direct Pod after min running time must trigger immediate start: {outcome:?}"
        );
        let (state, code, reason) = row(pool).await?;
        ensure!(state == "error", "{state}");
        ensure!(code.as_deref() == Some(SANDBOX_STOPPED_ERROR_CODE), "{code:?}");
        ensure!(reason.as_deref() == Some(SANDBOX_STOPPED_MESSAGE), "{reason:?}");

        // Manual `cw start` from `state=error` runs `reset_for_retry` (error -> pending)
        // followed by create recovery -> `creating` -> `running` -> `mark_started`,
        // which must still record `pod_failed`.
        Service::for_pool(pool.clone())
            .reset_for_retry(ENVIRONMENT)
            .await?;
        svc.transition(ENVIRONMENT, "pending", "creating").await?;
        svc.transition(ENVIRONMENT, "creating", "running").await?;
        svc.mark_started(ENVIRONMENT).await?;

        ensure!(
            restart(pool).await? == (true, Some("pod_failed".into())),
            "manual retry recovery after direct Pod crash must record pod_failed"
        );
        let notices = queued_restart_notices(pool).await?;
        ensure!(
            notices.len() == 1 && notices[0].cause == "pod_failed",
            "{notices:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// #7275: running-reconcile on a direct warm-Pod whose Pod was deleted marks
/// `sandbox_replacing` (`runtime_replaced`) and requests immediate start, while
/// respecting an active runtime mutation lease and crash-loop protection.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_direct_warm_reconcile_running_handles_deleted_pod_lease_and_crash_loop_guard()
-> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        seed_direct_backend(pool, true).await?;
        let op_gen = generation(pool).await?;

        let env = crate::worker::env_data::load_environment(pool, ENVIRONMENT).await?;
        let backend = crate::worker::env_data::load_backend_row(pool, ENVIRONMENT).await?;
        let authority =
            crate::worker::activity_authority::ActivityAuthority::capture_required(
                pool,
                ENVIRONMENT,
                "started",
                op_gen,
            )
            .await?;
        let svc = Service::for_activity(pool.clone(), authority.clone());

        // Active runtime mutation lease prevents reconcile from marking replacing.
        let lease_id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO organization_mutation_leases \
             (id, organization_id, mutation_class, deadline_at, environment_id) \
             VALUES ($1, $2, 'environment_runtime_dispatch', NOW() + INTERVAL '5 minutes', $3)",
        )
        .bind(&lease_id)
        .bind(ORGANIZATION)
        .bind(ENVIRONMENT)
        .execute(pool)
        .await?;
        let deleted_runtime = FakeRuntimeDriver::default();
        let outcome = crate::worker::lifecycle::direct::reconcile_direct_running_runtime(
            pool,
            &deleted_runtime,
            &env,
            &backend,
            &authority,
            &svc,
            None,
        )
        .await?;
        ensure!(
            outcome == crate::worker::lifecycle::direct::DirectRunningOutcome::Continue,
            "active runtime mutation lease must block replacing: {outcome:?}"
        );
        ensure!(row(pool).await?.0 == "running");

        // Once the lease ends, deleted Pod marks replacing + StartNow.
        sqlx::query(
            "UPDATE organization_mutation_leases SET state = 'released', released_at = NOW() WHERE id = $1",
        )
        .bind(&lease_id)
        .execute(pool)
        .await?;
        let outcome = crate::worker::lifecycle::direct::reconcile_direct_running_runtime(
            pool,
            &deleted_runtime,
            &env,
            &backend,
            &authority,
            &svc,
            None,
        )
        .await?;
        ensure!(
            outcome == crate::worker::lifecycle::direct::DirectRunningOutcome::StartNow,
            "deleted direct Pod without active lease must trigger StartNow: {outcome:?}"
        );
        replacing(pool).await?;

        // Crash <60s after reaching running marks pod_failed without tight-loop StartNow.
        set_state(pool, "running").await?;
        sqlx::query("UPDATE environments SET state_changed_at = NOW(), error_code = NULL, error_reason = NULL, restart_pending_cause = NULL WHERE id = $1")
            .bind(ENVIRONMENT)
            .execute(pool)
            .await?;
        let failed_runtime = FakeRuntimeDriver {
            probe: RuntimeProbe {
                claim_exists: true,
                claim_ready: false,
                claim_reason: "PodFailed".into(),
                pod_exists: true,
                pod_name: DIRECT_SLOT.into(),
                pod_uid: DIRECT_POD_UID.into(),
                pod_ip: "10.92.0.10".into(),
                pod_phase: "Failed".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let outcome = crate::worker::lifecycle::direct::reconcile_direct_running_runtime(
            pool,
            &failed_runtime,
            &env,
            &backend,
            &authority,
            &svc,
            None,
        )
        .await?;
        ensure!(
            outcome == crate::worker::lifecycle::direct::DirectRunningOutcome::Continue,
            "crash inside CRASH_RECOVERY_MIN_RUNNING must defer to sweep/manual start: {outcome:?}"
        );
        let (state, code, _) = row(pool).await?;
        ensure!(state == "error" && code.as_deref() == Some(SANDBOX_STOPPED_ERROR_CODE));
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// #7275: `delete_direct_pod_and_wait_absent` deletes a terminal direct warm-Pod
/// matched by `LABEL_ENV_ID` (even if its UID differs from the recorded backend
/// UID), waits until Kubernetes reports 404, and issues zero `SandboxClaim` calls.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_delete_direct_pod_waits_for_label_matched_pod_without_sandbox_claim_lookup()
-> Result<()> {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Method, Request, Response, StatusCode};
    use serde_json::json;

    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "starting").await?;
        let pool = &db.pool;
        seed_direct_backend(pool, true).await?;
        let op_gen = generation(pool).await?;
        let authority =
            crate::worker::activity_authority::ActivityAuthority::capture_required(
                pool,
                ENVIRONMENT,
                "started",
                op_gen,
            )
            .await?;

        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let requests_srv = Arc::clone(&requests);
        let gets_after_delete = Arc::new(AtomicUsize::new(0));
        let gets_srv = Arc::clone(&gets_after_delete);
        let deleted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let deleted_srv = Arc::clone(&deleted);

        let failed_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": DIRECT_SLOT,
                "namespace": "dev-sandboxes",
                "uid": "newer-failed-pod-uid",
                "labels": {
                    (crate::sandbox::DIRECT_WARM_POOL_LABEL): "cw-pool-2000m-8192mi-120gi-44f0fd83",
                    (crate::sandbox::LABEL_ENV_ID): ENVIRONMENT,
                    (crate::sandbox::LABEL_TYPE): "workspace"
                }
            },
            "status": {
                "phase": "Failed"
            }
        });

        let service = Router::new().fallback(move |request: Request<Body>| {
            let requests = Arc::clone(&requests_srv);
            let gets = Arc::clone(&gets_srv);
            let deleted = Arc::clone(&deleted_srv);
            let pod_json = failed_pod.clone();
            async move {
                let method = request.method().clone();
                let path = request.uri().path().to_owned();
                requests.lock().unwrap().push(format!("{method} {path}"));
                let (status, body) = if method == Method::DELETE && path.ends_with(DIRECT_SLOT) {
                    deleted.store(true, Ordering::SeqCst);
                    (StatusCode::OK, pod_json)
                } else if method == Method::GET && path.ends_with(DIRECT_SLOT) {
                    if deleted.load(Ordering::SeqCst) {
                        // Return the terminating Pod once after DELETE, then 404 on the next poll
                        // to prove we wait for the label-matched Pod even though its UID != expected_uid.
                        if gets.fetch_add(1, Ordering::SeqCst) == 0 {
                            (StatusCode::OK, pod_json)
                        } else {
                            (
                                StatusCode::NOT_FOUND,
                                json!({"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404}),
                            )
                        }
                    } else {
                        (StatusCode::OK, pod_json)
                    }
                } else {
                    (
                        StatusCode::NOT_FOUND,
                        json!({"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404}),
                    )
                };
                Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });
        let kube = kube::Client::new(service, "default");

        crate::worker::lifecycle::direct::delete_direct_pod_and_wait_absent(
            &kube,
            "dev-sandboxes",
            DIRECT_SLOT,
            Some("older-recorded-pod-uid"),
            ENVIRONMENT,
            &authority,
            &["starting"],
            std::time::Duration::from_secs(10),
        )
        .await?;

        let seen = requests.lock().unwrap().clone();
        ensure!(
            seen.iter().all(|req| !req.contains("sandboxclaims")),
            "direct Pod deletion must never look up SandboxClaim: {seen:?}"
        );
        ensure!(
            seen.iter().any(|req| req.starts_with("DELETE ")),
            "expected DELETE for failed direct Pod: {seen:?}"
        );
        ensure!(
            gets_after_delete.load(Ordering::SeqCst) >= 2,
            "expected poll loop to wait for label-matched Pod to reach 404: {seen:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// A running Sandbox whose node is lost goes through `error`, recovery and a
/// new runtime; once running again it records `node_lost`, the node-loss
/// notice, and an owner email outbox row (#5997, #6104).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_lost_node_records_node_lost_once_it_runs_again() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let row = liveness_row(generation(pool).await?, time::Duration::minutes(10));
        let lost = runtime_reporting(false, "NodeLost", "Running");

        let asked =
            observe_sandbox_liveness(pool, &lost, time::OffsetDateTime::now_utc(), &row).await;
        ensure!(asked.is_none(), "{asked:?}");
        let (state, code, _) = self::row(pool).await?;
        ensure!(state == "error" && code.is_none(), "{state} {code:?}");
        ensure!(restart(pool).await? == (false, None), "not running yet");

        // Recovery brings it back on a healthy node.
        set_state(pool, "starting").await?;
        set_state(pool, "running").await?;
        Service::for_pool(pool.clone())
            .mark_started(ENVIRONMENT)
            .await?;
        let recorded = restart(pool).await?;
        ensure!(recorded == (true, Some("node_lost".into())), "{recorded:?}");
        let (_, code, reason) = self::row(pool).await?;
        ensure!(
            code.as_deref() == Some(SANDBOX_RESTARTED_ERROR_CODE),
            "{code:?}"
        );
        ensure!(
            reason
                .as_deref()
                .is_some_and(|reason| reason.contains("the machine it ran on stopped responding")),
            "{reason:?}"
        );
        let notices = queued_restart_notices(pool).await?;
        ensure!(
            notices.len() == 1 && notices[0].cause == "node_lost",
            "{notices:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Any other failure liveness finds in a running Sandbox (such as a missing
/// claim) or a failed running reconcile (R4/R16) holds `runtime_replaced`
/// across intermediate retry failures and records it once running again, while
/// a Sandbox meant to stop records nothing (#5997, #6104).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_running_sandbox_marked_error_or_reconcile_failed_records_its_restart() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());
        let row = liveness_row(generation(pool).await?, time::Duration::minutes(10));
        let mut gone = runtime_reporting(true, "", "Running");
        gone.probe.claim_exists = false;

        // 1. Missing claim in liveness -> error -> running records runtime_replaced.
        let asked = observe_sandbox_liveness(pool, &gone, time::OffsetDateTime::now_utc(), &row).await;
        ensure!(asked.is_none(), "{asked:?}");
        ensure!(self::row(pool).await?.0 == "error", "not marked");
        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;
        ensure!(
            restart(pool).await? == (true, Some("runtime_replaced".into())),
            "missing claim recovery must record runtime_replaced"
        );

        // Clear restart record before testing failed running reconcile.
        sqlx::query(
            "UPDATE environments SET restarted_at = NULL, restart_cause = NULL, \
             error_code = NULL, error_reason = NULL WHERE id = $1",
        )
        .bind(ENVIRONMENT)
        .execute(pool)
        .await?;

        // 2. Failed running reconcile (R4 / R16 readiness timeout) -> holds cause
        // across an intermediate failed start attempt.
        ensure!(
            svc.mark_running_failed(
                ENVIRONMENT,
                "environment runtime reconciliation failed: direct warm-Pod runtime recovery timed out",
                RestartCause::RuntimeReplaced,
            )
            .await?
        );
        ensure!(
            !svc.mark_running_failed(ENVIRONMENT, "again", RestartCause::NodeLost)
                .await?
        );
        set_state(pool, "starting").await?;
        ensure!(
            svc.mark_error_for_states(
                ENVIRONMENT,
                "workspace bootstrap reconciliation failed",
                &["starting"],
            )
            .await?
        );
        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;
        ensure!(
            restart(pool).await? == (true, Some("runtime_replaced".into())),
            "failed running reconcile must record runtime_replaced after recovery"
        );

        // 3. When desired_state is stopped, mark_running_failed holds no restart cause.
        sqlx::query(
            "UPDATE environments SET desired_state = 'stopped', restarted_at = NULL, \
             restart_cause = NULL, error_code = NULL, error_reason = NULL WHERE id = $1",
        )
        .bind(ENVIRONMENT)
        .execute(pool)
        .await?;
        ensure!(
            svc.mark_running_failed(ENVIRONMENT, "lost during stop", RestartCause::NodeLost)
                .await?
        );
        set_state(pool, "running").await?;
        svc.mark_started(ENVIRONMENT).await?;
        ensure!(restart(pool).await? == (false, None), "a stop is no restart");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Direct warm-Pod node loss (`NodeLost` while `Running`) and external Pod
/// replacement rebound after a transient runtime lease ends both record their
/// unplanned restart causes and owner notices, while an active runtime lease
/// (such as an in-progress daemon repair) suppresses `mark_restarted_if_unleased`
/// (#5997, #6104).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_direct_warm_node_lost_and_unleased_rebind_record_restart_causes() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        seed_direct_backend(pool, true).await?;
        let op_gen = generation(pool).await?;

        let env = crate::worker::env_data::load_environment(pool, ENVIRONMENT).await?;
        let backend = crate::worker::env_data::load_backend_row(pool, ENVIRONMENT).await?;
        let authority =
            crate::worker::activity_authority::ActivityAuthority::capture_required(
                pool,
                ENVIRONMENT,
                "started",
                op_gen,
            )
            .await?;
        let svc = Service::for_activity(pool.clone(), authority.clone());

        // 1. Direct warm-Pod on a lost node (`phase=Running`, `claim_reason=NodeLost`).
        let node_lost_runtime = FakeRuntimeDriver {
            probe: RuntimeProbe {
                claim_exists: true,
                claim_ready: false,
                claim_reason: "NodeLost".into(),
                pod_exists: true,
                pod_name: DIRECT_SLOT.into(),
                pod_uid: DIRECT_POD_UID.into(),
                pod_ip: "10.92.0.10".into(),
                pod_phase: "Running".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let outcome = crate::worker::lifecycle::direct::reconcile_direct_running_runtime(
            pool,
            &node_lost_runtime,
            &env,
            &backend,
            &authority,
            &svc,
            None,
        )
        .await?;
        ensure!(
            outcome == crate::worker::lifecycle::direct::DirectRunningOutcome::Continue,
            "direct warm-Pod node loss must transition to error and await recovery: {outcome:?}"
        );
        ensure!(row(pool).await?.0 == "error", "expected error state");
        set_state(pool, "starting").await?;
        svc.complete_start(ENVIRONMENT).await?;
        svc.mark_started(ENVIRONMENT).await?;
        ensure!(
            restart(pool).await? == (true, Some("node_lost".into())),
            "direct warm-Pod node loss recovery must record node_lost"
        );
        let (_, code, reason) = row(pool).await?;
        ensure!(
            code.as_deref() == Some("sandbox_restarted"),
            "expected sandbox_restarted error_code, got {code:?}"
        );
        let reason_text = reason.as_deref().unwrap_or("");
        ensure!(
            reason_text.contains(
                "after the machine it ran on stopped responding. Its workspace disk and running processes were lost."
            ),
            "node_lost notice must state plainly that the workspace disk was lost: {reason_text:?}"
        );

        // Clear restart record before testing leased vs unleased rebind.
        sqlx::query(
            "UPDATE environments SET restarted_at = NULL, restart_cause = NULL, \
             error_code = NULL, error_reason = NULL WHERE id = $1",
        )
        .bind(ENVIRONMENT)
        .execute(pool)
        .await?;

        // 2. Active `environment_runtime_dispatch` lease (e.g. daemon repair) suppresses
        // unplanned-restart recording on a rebound replacement Pod.
        let lease_id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO organization_mutation_leases \
             (id, organization_id, mutation_class, deadline_at, environment_id) \
             VALUES ($1, $2, 'environment_runtime_dispatch', NOW() + INTERVAL '5 minutes', $3)",
        )
        .bind(&lease_id)
        .bind(ORGANIZATION)
        .bind(ENVIRONMENT)
        .execute(pool)
        .await?;
        ensure!(
            !svc.mark_restarted_if_unleased(ENVIRONMENT, RestartCause::RuntimeReplaced)
                .await?,
            "active runtime dispatch lease must suppress unplanned restart record"
        );
        ensure!(restart(pool).await? == (false, None));

        // 3. Once the lease is released (e.g. broken SSH/terminal stream after Pod loss),
        // rebinding the replacement Pod records `runtime_replaced` and enqueues a notice.
        sqlx::query(
            "UPDATE organization_mutation_leases SET state = 'released', released_at = NOW() WHERE id = $1",
        )
        .bind(&lease_id)
        .execute(pool)
        .await?;
        ensure!(
            svc.mark_restarted_if_unleased(ENVIRONMENT, RestartCause::RuntimeReplaced)
                .await?,
            "released runtime dispatch lease must allow recording runtime_replaced"
        );
        ensure!(
            restart(pool).await? == (true, Some("runtime_replaced".into())),
            "unleased rebind must record runtime_replaced"
        );
        let notices = queued_restart_notices(pool).await?;
        let causes: Vec<&str> = notices.iter().map(|n| n.cause.as_str()).collect();
        ensure!(causes == ["node_lost", "runtime_replaced"], "{notices:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Proves the outer Pod replacement fuse (#5384):
/// 1. First unrequested terminal-Pod failure recovers and records `restarted_at` + `pod_failed`.
/// 2. Second terminal-Pod failure within 10 minutes trips `sandbox_replacement_fuse`
///    (`state = 'error'`, `desired_state = 'stopped'`) and returns no automatic recovery.
/// 3. `stuck_environment_ids` never re-enqueues a fuse-paused environment.
/// 4. Explicit `cw start` (`reset_for_retry`) resets the fuse (`state = 'pending'`,
///    `desired_state = 'started'`, `restarted_at = NULL`, `restart_cause = NULL`,
///    `error_code = NULL`, `retry_count = 0`).
#[tokio::test]
#[ignore = "requires CODEWIRE_TEST_DATABASE_URL"]
async fn db_replacement_fuse_trips_on_second_failure_and_resets_on_explicit_start() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, "running").await?;
        let pool = &db.pool;
        let op_gen = generation(pool).await?;
        sqlx::query(
            "INSERT INTO sandbox_environment_backend(environment_id, namespace) \
             VALUES ($1, 'stopped-sandboxes')",
        )
        .bind(ENVIRONMENT)
        .execute(pool)
        .await?;
        let svc = Service::for_pool(pool.clone());
        let failed = runtime_reporting(false, "PodFailed", "Failed");
        let now = time::OffsetDateTime::now_utc();

        // 1. First failure after >=60s uptime: allowed to recover once.
        let mut first_row = liveness_row(op_gen, time::Duration::seconds(120));
        first_row.restarted_at = None;
        first_row.restart_cause = None;
        let reason = observe_sandbox_liveness(pool, &failed, now, &first_row).await;
        ensure!(
            reason == Some("sandbox stopped unexpectedly"),
            "first terminal pod should trigger recovery: {reason:?}"
        );
        // Simulate first replacement recovering to `running`.
        set_state(pool, "starting").await?;
        svc.complete_start(ENVIRONMENT).await?;
        svc.mark_started(ENVIRONMENT).await?;
        ensure!(
            restart(pool).await? == (true, Some("pod_failed".into())),
            "first recovery must record restarted_at and pod_failed"
        );

        // 2. Second failure within 10 minutes: trips replacement fuse durably.
        let rows = sandbox_liveness_rows(pool).await?;
        ensure!(rows.len() == 1, "expected 1 running liveness row");
        ensure!(rows[0].restarted_at.is_some());
        ensure!(rows[0].restart_cause.as_deref() == Some("pod_failed"));
        let second_reason =
            observe_sandbox_liveness(pool, &failed, time::OffsetDateTime::now_utc(), &rows[0]).await;
        ensure!(
            second_reason.is_none(),
            "second terminal pod within 10 minutes must not enqueue replacement: {second_reason:?}"
        );

        let (state, desired, code, msg): (String, String, Option<String>, Option<String>) =
            sqlx::query_as(
                "SELECT state, desired_state, error_code, error_reason FROM environments WHERE id = $1",
            )
            .bind(ENVIRONMENT)
            .fetch_one(pool)
            .await?;
        ensure!(state == "error", "expected error state, got {state}");
        ensure!(desired == "stopped", "expected desired_state=stopped, got {desired}");
        ensure!(
            code.as_deref() == Some(SANDBOX_REPLACEMENT_FUSE_ERROR_CODE),
            "unexpected error_code: {code:?}"
        );
        ensure!(
            msg.as_deref() == Some(SANDBOX_REPLACEMENT_FUSE_MESSAGE),
            "unexpected error_reason: {msg:?}"
        );

        // 3. Even after state_changed_at ages past the stuck window, sweep never retries it.
        sqlx::query(
            "UPDATE environments SET state_changed_at = NOW() - INTERVAL '30 minutes' WHERE id = $1",
        )
        .bind(ENVIRONMENT)
        .execute(pool)
        .await?;
        let stuck = stuck_environment_ids(pool).await?;
        ensure!(
            !stuck.iter().any(|(id, _)| id == ENVIRONMENT),
            "fuse-paused environment must never be retried by stuck sweep: {stuck:?}"
        );

        // 4. Explicit `cw start` (`reset_for_retry`) resets the fuse and allows recovery.
        #[derive(sqlx::FromRow)]
        struct FuseResetRow {
            state: String,
            desired_state: String,
            error_code: Option<String>,
            restarted_at: Option<time::OffsetDateTime>,
            restart_cause: Option<String>,
            retry_count: i32,
        }
        svc.reset_for_retry(ENVIRONMENT).await?;
        let reset: FuseResetRow = sqlx::query_as(
            "SELECT state, desired_state, error_code, restarted_at, restart_cause, retry_count \
             FROM environments WHERE id = $1",
        )
        .bind(ENVIRONMENT)
        .fetch_one(pool)
        .await?;
        ensure!(
            reset.state == "pending",
            "expected pending after reset, got {}",
            reset.state
        );
        ensure!(
            reset.desired_state == "started",
            "expected desired_state=started, got {}",
            reset.desired_state
        );
        ensure!(
            reset.error_code.is_none(),
            "expected cleared error_code, got {:?}",
            reset.error_code
        );
        ensure!(
            reset.restarted_at.is_none(),
            "expected cleared restarted_at"
        );
        ensure!(
            reset.restart_cause.is_none(),
            "expected cleared restart_cause"
        );
        ensure!(
            reset.retry_count == 0,
            "expected retry_count reset to 0, got {}",
            reset.retry_count
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}
