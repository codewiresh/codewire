//! Disposable-PostgreSQL proof that billing opens at bind (Program #2238 C3,
//! owner decision 2026-10-02). Only synthetic rows in an isolated test
//! database are used.

use anyhow::{Result, ensure};
use codewire_orchestration_core::time_util::truncate_to_micros;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};

use super::*;
use crate::runtime::fake::FakeRuntimeDriver;
use crate::test_database_support::TestDatabase;
use crate::worker::activity_authority::ActivityAuthority;
use crate::worker::environment_auth::WorkspaceCredentialScope;
use crate::worker::workspace_binding::{BindingRecord, write_binding};

const CREATOR: &str = "billing-bind-creator";
pub(super) const ORGANIZATION: &str = "billing-bind-organization";
const PRESET: &str = "billing-bind-preset";
pub(super) const NAMESPACE: &str = "billing-sandboxes";
pub(super) const ENV: &str = "550e8400-e29b-41d4-a716-446655440000";
const CLAIM: &str = "c0ffee00-e29b-41d4-a716-446655440000";
pub(super) const SANDBOX: &str = "5a4db0c5-e29b-41d4-a716-446655440000";
const OTHER_SANDBOX: &str = "5a4db0c5-9dad-11d1-80b4-00c04fd430c8";
const POD: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb52";
const GENERATION: i64 = 3;

async fn seed(db: &TestDatabase) -> Result<()> {
    seed_profile(db, "commodity").await
}

/// The environment, on runtime `profile`, written once at create.
pub(super) async fn seed_profile(db: &TestDatabase, profile: &str) -> Result<()> {
    db.user(CREATOR).await?;
    db.organization(ORGANIZATION).await?;
    sqlx::query(
        "INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
         VALUES ($1,$2,'Billing','billing', \
         '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
    )
    .bind(PRESET)
    .bind(ORGANIZATION)
    .execute(&db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO environments \
         (id,org_id,created_by,preset_id,type,state,desired_state,project_spec, \
          environment_operation_generation,runtime_profile) \
         VALUES ($1,$2,$3,$4,'sandbox','creating','started', \
         '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb,$5,$6)",
    )
    .bind(ENV)
    .bind(ORGANIZATION)
    .bind(CREATOR)
    .bind(PRESET)
    .bind(GENERATION)
    .bind(profile)
    .execute(&db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO sandbox_environment_backend \
         (environment_id,namespace,sandbox_claim_name,sandbox_claim_uid) VALUES ($1,$2,$3,$4)",
    )
    .bind(ENV)
    .bind(NAMESPACE)
    .bind(format!("sandbox-{ENV}"))
    .bind(CLAIM)
    .execute(&db.pool)
    .await?;
    Ok(())
}

pub(super) fn identity(runtime_uid: &str) -> Identity {
    Identity {
        environment_id: ENV.into(),
        org_id: ORGANIZATION.into(),
        runtime_tier: "standard".into(),
        runtime_uid: runtime_uid.into(),
        runtime_name: "cw-pool-1000m-4096mi-10gi-78909fe3-x7k2p".into(),
        namespace: NAMESPACE.into(),
        destroying_or_destroyed: false,
    }
}

fn resources() -> Resources {
    Resources {
        cpu_millicores: 1500,
        memory_mib: 5120,
        disk_gib: 10,
        runtime_class: Some("commodity".into()),
    }
}

/// The recorder's fenced write of a Pod-scope binding of `SANDBOX`.
pub(super) async fn bind(pool: &PgPool) -> Result<OffsetDateTime> {
    let authority = ActivityAuthority::capture(pool, ENV, GENERATION).await?;
    let mut guard = authority.begin_external_mutation(&["creating"]).await?;
    write_binding(
        guard.transaction(),
        &BindingRecord {
            environment_id: ENV.into(),
            organization_id: ORGANIZATION.into(),
            pod_uid: POD.into(),
            namespace: NAMESPACE.into(),
            pod_name: "cw-pool-1000m-4096mi-10gi-78909fe3-x7k2p".into(),
            claim_uid: CLAIM.into(),
            sandbox_uid: SANDBOX.into(),
            workspace_pvc_uid: None,
            operation_generation: GENERATION,
            projection_selection_sha256: None,
            managed_credential_clients: codewire_access::ManagedCredentialClients::default()
                .encode()
                .to_owned(),
            credential_scope: WorkspaceCredentialScope::Pod,
        },
    )
    .await?;
    guard.commit().await?;
    Ok(
        sqlx::query_scalar("SELECT bound_at FROM sandbox_workspace_bindings WHERE pod_uid = $1")
            .bind(POD)
            .fetch_one(pool)
            .await?,
    )
}

async fn release(pool: &PgPool) -> Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE sandbox_workspace_bindings SET released_at = GREATEST(now(), bound_at) \
          WHERE pod_uid = $1 AND released_at IS NULL",
    )
    .bind(POD)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE sandbox_environment_backend SET pod_uid = NULL, bound_at = NULL \
          WHERE environment_id = $1",
    )
    .bind(ENV)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// (started_at, last_observed_at, ended_at) of each session, oldest first.
type SessionTimes = (OffsetDateTime, OffsetDateTime, Option<OffsetDateTime>);

async fn sessions(pool: &PgPool) -> Result<Vec<SessionTimes>> {
    Ok(sqlx::query_as(
        "SELECT started_at, last_observed_at, ended_at FROM sandbox_running_sessions \
          WHERE environment_id = $1 ORDER BY started_at, id",
    )
    .bind(ENV)
    .fetch_all(pool)
    .await?)
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_billing_opens_at_bind_and_never_before() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        // A Ready, adopted but unbound Sandbox is not billed.
        let observed = OffsetDateTime::now_utc();
        let write = open_or_heartbeat(&db.pool, &identity(SANDBOX), &resources(), observed).await?;
        ensure!(write == SessionWrite::AwaitingBind, "{write:?}");
        ensure!(sessions(&db.pool).await?.is_empty());

        // The bind opens the session at bound_at, even when the poll comes later.
        let bound_at = bind(&db.pool).await?;
        let later = bound_at + Duration::seconds(45);
        let write = open_or_heartbeat(&db.pool, &identity(SANDBOX), &resources(), later).await?;
        ensure!(write == SessionWrite::Opened, "{write:?}");
        let rows = sessions(&db.pool).await?;
        ensure!(rows.len() == 1);
        ensure!(
            rows[0].0 == bound_at,
            "started at {} not {bound_at}",
            rows[0].0
        );
        ensure!(rows[0].1 == later && rows[0].2.is_none());

        // The next poll is a heartbeat of the same row.
        let next = later + Duration::seconds(60);
        let write = open_or_heartbeat(&db.pool, &identity(SANDBOX), &resources(), next).await?;
        ensure!(write == SessionWrite::Heartbeat, "{write:?}");
        let rows = sessions(&db.pool).await?;
        ensure!(rows.len() == 1 && rows[0].0 == bound_at && rows[0].1 == next);
        let (cpu, memory, disk, tier): (i32, i32, i32, String) = sqlx::query_as(
            "SELECT cpu_millicores, memory_mib, disk_gib, runtime_tier \
               FROM sandbox_running_sessions WHERE environment_id = $1",
        )
        .bind(ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!((cpu, memory, disk, tier.as_str()) == (1500, 5120, 10, "standard"));
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_billing_needs_a_live_binding_of_this_exact_sandbox() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        bind(&db.pool).await?;
        // Another Sandbox of the same environment (a stale member, a racing
        // cold create) is never billed through this binding.
        let write = open_or_heartbeat(
            &db.pool,
            &identity(OTHER_SANDBOX),
            &resources(),
            OffsetDateTime::now_utc(),
        )
        .await?;
        ensure!(write == SessionWrite::AwaitingBind, "{write:?}");

        // A released binding opens nothing.
        release(&db.pool).await?;
        let write = open_or_heartbeat(
            &db.pool,
            &identity(SANDBOX),
            &resources(),
            OffsetDateTime::now_utc(),
        )
        .await?;
        ensure!(write == SessionWrite::AwaitingBind, "{write:?}");
        ensure!(sessions(&db.pool).await?.is_empty());
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_reopened_session_never_overlaps_the_previous_one() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let bound_at = bind(&db.pool).await?;
        let opened = bound_at + Duration::seconds(30);
        ensure!(
            open_or_heartbeat(&db.pool, &identity(SANDBOX), &resources(), opened).await?
                == SessionWrite::Opened
        );
        // A terminal Ready condition closed the row while the binding stayed
        // live; Ready again reopens no earlier than that close.
        let closed = bound_at + Duration::seconds(90);
        close_by_uid(&db.pool, SANDBOX, "PodFailed", closed).await?;
        let reopened = bound_at + Duration::seconds(150);
        ensure!(
            open_or_heartbeat(&db.pool, &identity(SANDBOX), &resources(), reopened).await?
                == SessionWrite::Opened
        );
        let rows = sessions(&db.pool).await?;
        ensure!(rows.len() == 2);
        ensure!(rows[0].0 == bound_at && rows[0].2 == Some(closed));
        ensure!(
            rows[1].0 == closed,
            "reopened at {} not {closed}",
            rows[1].0
        );
        ensure!(rows[1].2.is_none());
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_an_open_session_keeps_its_heartbeat_across_a_rebind() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        // A session opened before this release (no binding yet) is not
        // dropped: it keeps its heartbeat, so a Pod replaced while running
        // is billed without a gap.
        let started = truncate_to_micros(OffsetDateTime::now_utc() - Duration::minutes(10));
        sqlx::query(
            "INSERT INTO sandbox_running_sessions \
             (environment_id, organization_id, runtime_type, runtime_uid, runtime_name, \
              runtime_namespace, cpu_millicores, memory_mib, disk_gib, runtime_tier, \
              started_at, last_observed_at, updated_at) \
             VALUES ($1, $2, 'sandbox', $3, 'sandbox-legacy', $4, 1000, 4096, 10, 'standard', \
                     $5, $5, $5)",
        )
        .bind(ENV)
        .bind(ORGANIZATION)
        .bind(SANDBOX)
        .bind(NAMESPACE)
        .bind(started)
        .execute(&db.pool)
        .await?;
        let now = truncate_to_micros(OffsetDateTime::now_utc());
        ensure!(
            open_or_heartbeat(&db.pool, &identity(SANDBOX), &resources(), now).await?
                == SessionWrite::Heartbeat
        );
        let rows = sessions(&db.pool).await?;
        ensure!(rows.len() == 1 && rows[0].0 == started && rows[0].1 == now);
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// A Sandbox of `ENV`, known only by its claim, as the driver lists it.
pub(super) fn member(phase: Phase, phase_reason: &str) -> RuntimeMember {
    RuntimeMember {
        namespace: NAMESPACE.into(),
        name: "cw-pool-1000m-4096mi-10gi-78909fe3-x7k2p".into(),
        uid: SANDBOX.into(),
        environment_id: String::new(),
        organization_id: String::new(),
        claim_uid: CLAIM.into(),
        snapshot_clearing: false,
        phase,
        phase_reason: phase_reason.into(),
        stopped_at: None,
        declared: resources(),
        workspace: Resources {
            cpu_millicores: 1000,
            memory_mib: 4096,
            disk_gib: 10,
            runtime_class: None,
        },
    }
}

fn runtime_listing(members: Vec<RuntimeMember>) -> FakeRuntimeDriver {
    FakeRuntimeDriver {
        members: members.into(),
        ..FakeRuntimeDriver::default()
    }
}

/// The session's times, billed resources and organization.
type SessionRow = (
    OffsetDateTime,
    OffsetDateTime,
    Option<OffsetDateTime>,
    i32,
    i32,
    i32,
    String,
);

async fn session_row(pool: &PgPool) -> Result<SessionRow> {
    Ok(sqlx::query_as(
        "SELECT started_at, last_observed_at, ended_at, cpu_millicores, memory_mib, disk_gib, \
                organization_id \
           FROM sandbox_running_sessions WHERE environment_id = $1",
    )
    .bind(ENV)
    .fetch_one(pool)
    .await?)
}

/// (cpu_millicores, memory_mib, disk_gib) billed on the session.
async fn billed(pool: &PgPool) -> Result<(i32, i32, i32)> {
    let row = session_row(pool).await?;
    Ok((row.3, row.4, row.5))
}

/// The same Sandbox after it was resized: it now declares more.
fn resized_member() -> RuntimeMember {
    RuntimeMember {
        declared: Resources {
            cpu_millicores: 2500,
            memory_mib: 9216,
            disk_gib: 20,
            runtime_class: Some("commodity".into()),
        },
        workspace: Resources {
            cpu_millicores: 2000,
            memory_mib: 8192,
            disk_gib: 20,
            runtime_class: None,
        },
        ..member(Phase::Running, "")
    }
}

/// A resize operation in `state`, created `age_secs` ago, whose last-applied
/// shape is (2000m, 2048 MiB, 30 GiB).
async fn resize_operation(pool: &PgPool, id: &str, state: &str, age_secs: i32) -> Result<()> {
    let terminal = matches!(state, "completed" | "failed");
    let failed = state == "failed";
    sqlx::query(
        "INSERT INTO environment_resize_operations (
             id, org_id, environment_id, request_id,
             previous_cpu_millicores, previous_memory_mb, previous_disk_gb,
             desired_cpu_millicores, desired_memory_mb, desired_disk_gb,
             last_applied_cpu_millicores, last_applied_memory_mb, last_applied_disk_gb,
             previous_state, previous_desired_state, state, planned_mode, applied_mode,
             failure_code, failure_message, created_at, completed_at)
         VALUES ($1, $2, $3, $1, 1000, 4096, 10, 4000, 8192, 40, 2000, 2048, 30,
                 'running', 'started', $4, 'in_place',
                 CASE WHEN $4 = 'completed' THEN 'in_place' END,
                 CASE WHEN $5 THEN 'synthetic_failure' END,
                 CASE WHEN $5 THEN 'synthetic failure' END,
                 NOW() - make_interval(secs => $6),
                 CASE WHEN $7 THEN NOW() END)",
    )
    .bind(id)
    .bind(ORGANIZATION)
    .bind(ENV)
    .bind(state)
    .bind(failed)
    .bind(f64::from(age_secs))
    .bind(terminal)
    .execute(pool)
    .await?;
    Ok(())
}

async fn end_reason(pool: &PgPool) -> Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT end_reason FROM sandbox_running_sessions WHERE environment_id = $1",
    )
    .bind(ENV)
    .fetch_one(pool)
    .await?)
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_listed_member_is_billed_until_it_vanishes() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let bound_at = bind(&db.pool).await?;
        let runtime = runtime_listing(vec![member(Phase::Running, "")]);

        run_cycle(&db.pool, &runtime, NAMESPACE).await;
        let rows = sessions(&db.pool).await?;
        ensure!(rows.len() == 1 && rows[0].0 == bound_at && rows[0].2.is_none());
        let (cpu, memory): (i32, i32) = sqlx::query_as(
            "SELECT cpu_millicores, memory_mib FROM sandbox_running_sessions \
              WHERE environment_id = $1",
        )
        .bind(ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!((cpu, memory) == (1500, 5120), "{cpu} {memory}");

        // A failed listing proves nothing about the member, and changes nothing.
        let before_failure = session_row(&db.pool).await?;
        *runtime.members_error.lock().unwrap() = Some("list refused".into());
        run_cycle(&db.pool, &runtime, NAMESPACE).await;
        ensure!(session_row(&db.pool).await? == before_failure);

        // A vanished member stopped being billable when it was last observed.
        *runtime.members_error.lock().unwrap() = None;
        runtime.members.lock().unwrap().clear();
        run_cycle(&db.pool, &runtime, NAMESPACE).await;
        ensure!(sessions(&db.pool).await?[0].2 == Some(before_failure.1));
        ensure!(end_reason(&db.pool).await?.as_deref() == Some("controller_lost_track"));
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_terminated_member_closes_with_its_reason() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        bind(&db.pool).await?;
        let runtime = runtime_listing(vec![member(Phase::Running, "")]);
        run_cycle(&db.pool, &runtime, NAMESPACE).await;

        // A terminated member that records no stop closes when it is seen.
        *runtime.members.lock().unwrap() = vec![member(Phase::Terminated, "PodFailed")];
        let before_close = truncate_to_micros(OffsetDateTime::now_utc());
        run_cycle(&db.pool, &runtime, NAMESPACE).await;

        ensure!(sessions(&db.pool).await?[0].2 >= Some(before_close));
        ensure!(end_reason(&db.pool).await?.as_deref() == Some("PodFailed"));
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Opens a session for a running member, sets its last observation, then
/// lists the member stopped at `stopped_at` and returns the session's end.
async fn end_after_stop(
    db: &TestDatabase,
    last_observed_at: OffsetDateTime,
    stopped_at: OffsetDateTime,
) -> Result<Option<OffsetDateTime>> {
    let runtime = runtime_listing(vec![member(Phase::Running, "")]);
    run_cycle(&db.pool, &runtime, NAMESPACE).await;
    sqlx::query(
        "UPDATE sandbox_running_sessions SET started_at = $1, last_observed_at = $1 \
          WHERE environment_id = $2",
    )
    .bind(last_observed_at)
    .bind(ENV)
    .execute(&db.pool)
    .await?;
    *runtime.members.lock().unwrap() = vec![RuntimeMember {
        stopped_at: Some(stopped_at),
        ..member(Phase::Terminated, "suspended")
    }];
    run_cycle(&db.pool, &runtime, NAMESPACE).await;
    ensure!(end_reason(&db.pool).await?.as_deref() == Some("suspended"));
    Ok(sessions(&db.pool).await?[0].2)
}

// Owner decision, 2026-11-10 (#3950): charging ends at the observed stop.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_stopped_member_is_billed_until_it_stopped() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        bind(&db.pool).await?;
        let observed = truncate_to_micros(OffsetDateTime::now_utc()) - Duration::seconds(60);
        let stopped = observed + Duration::seconds(1);
        let ended = end_after_stop(&db, observed, stopped).await?;
        ensure!(ended == Some(stopped), "ended at {ended:?}, not {stopped}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_stop_never_ends_a_session_before_its_last_observation() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        bind(&db.pool).await?;
        // The runtime's clock, or its one-second timestamps, can put the stop
        // before the last observation that saw it running.
        let observed = truncate_to_micros(OffsetDateTime::now_utc()) - Duration::seconds(60);
        let ended = end_after_stop(&db, observed, observed - Duration::seconds(5)).await?;
        ensure!(
            ended == Some(observed),
            "ended at {ended:?}, not {observed}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_stop_in_the_future_ends_a_session_now() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        bind(&db.pool).await?;
        let observed = truncate_to_micros(OffsetDateTime::now_utc()) - Duration::seconds(60);
        let before_close = truncate_to_micros(OffsetDateTime::now_utc());
        let ended = end_after_stop(&db, observed, before_close + Duration::hours(1)).await?;
        let after_close = OffsetDateTime::now_utc();
        ensure!(
            ended.is_some_and(|ended| ended >= before_close && ended <= after_close),
            "ended at {ended:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_member_without_an_identity_changes_no_session() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        bind(&db.pool).await?;

        // A snapshot's clearing runtime bills nothing, whatever its claim says.
        let clearing = RuntimeMember {
            snapshot_clearing: true,
            ..member(Phase::Running, "")
        };
        run_cycle(&db.pool, &runtime_listing(vec![clearing]), NAMESPACE).await;
        ensure!(sessions(&db.pool).await?.is_empty());

        // A member the driver listed but couldn't read keeps its open session
        // exactly as it was: it isn't heartbeated or taken for a vanished one.
        let runtime = runtime_listing(vec![member(Phase::Running, "")]);
        run_cycle(&db.pool, &runtime, NAMESPACE).await;
        let before = session_row(&db.pool).await?;
        let sandbox: kube::api::DynamicObject = serde_json::from_value(serde_json::json!({
            "apiVersion": "agents.x-k8s.io/v1alpha1",
            "kind": "Sandbox",
            "metadata": {
                "name": member(Phase::Running, "").name,
                "namespace": NAMESPACE,
                "uid": SANDBOX
            }
        }))?;
        *runtime.members.lock().unwrap() =
            vec![crate::runtime::kubernetes::members::unread_member(&sandbox)];
        run_cycle(&db.pool, &runtime, NAMESPACE).await;
        ensure!(session_row(&db.pool).await? == before);
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_member_of_another_organization_is_never_billed() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        bind(&db.pool).await?;
        let foreign = RuntimeMember {
            environment_id: ENV.into(),
            organization_id: "another-organization".into(),
            ..member(Phase::Running, "")
        };

        // It opens nothing, though the environment has a live binding.
        let reconciled = reconcile(&db.pool, &FakeRuntimeDriver::default(), &foreign).await;
        ensure!(reconciled.unbillable, "{reconciled:?}");
        ensure!(sessions(&db.pool).await?.is_empty());

        // And it doesn't move an open session to that organization.
        reconcile(
            &db.pool,
            &FakeRuntimeDriver::default(),
            &member(Phase::Running, ""),
        )
        .await;
        let before = session_row(&db.pool).await?;
        ensure!(before.6 == ORGANIZATION, "{}", before.6);
        let reconciled = reconcile(&db.pool, &FakeRuntimeDriver::default(), &foreign).await;
        ensure!(reconciled.unbillable, "{reconciled:?}");
        ensure!(session_row(&db.pool).await? == before);
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_an_active_resize_freezes_the_open_session() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        bind(&db.pool).await?;
        reconcile(
            &db.pool,
            &FakeRuntimeDriver::default(),
            &member(Phase::Running, ""),
        )
        .await;
        ensure!(billed(&db.pool).await? == (1500, 5120, 10));

        resize_operation(&db.pool, "resize-active", "pending", 0).await?;
        for state in ["pending", "applying", "restarting"] {
            sqlx::query("UPDATE environment_resize_operations SET state = $1 WHERE id = $2")
                .bind(state)
                .bind("resize-active")
                .execute(&db.pool)
                .await?;
            reconcile(&db.pool, &FakeRuntimeDriver::default(), &resized_member()).await;
            let frozen = billed(&db.pool).await?;
            ensure!(frozen == (1500, 5120, 10), "{state}: {frozen:?}");
        }
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_failed_resize_bills_last_applied_and_keeps_the_sidecars() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        bind(&db.pool).await?;
        reconcile(
            &db.pool,
            &FakeRuntimeDriver::default(),
            &member(Phase::Running, ""),
        )
        .await;

        resize_operation(&db.pool, "resize-failed", "failed", 0).await?;
        reconcile(&db.pool, &FakeRuntimeDriver::default(), &resized_member()).await;

        // The sidecars' 500m and 1024 MiB stay; the workspace is last-applied,
        // whatever the Sandbox declares while its rollback converges.
        let got = billed(&db.pool).await?;
        ensure!(got == (2500, 3072, 30), "{got:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_later_completed_resize_supersedes_a_failure() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        bind(&db.pool).await?;
        reconcile(
            &db.pool,
            &FakeRuntimeDriver::default(),
            &member(Phase::Running, ""),
        )
        .await;

        resize_operation(&db.pool, "resize-failed", "failed", 60).await?;
        resize_operation(&db.pool, "resize-completed", "completed", 0).await?;
        reconcile(&db.pool, &FakeRuntimeDriver::default(), &resized_member()).await;

        // What the Sandbox declares now, not the failure's last-applied shape.
        let got = billed(&db.pool).await?;
        ensure!(got.0 == 2500 && got.1 == 9216, "{got:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_grown_disk_bills_the_environments_applied_size() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        bind(&db.pool).await?;
        sqlx::query("UPDATE environments SET disk_gb = 120 WHERE id = $1")
            .bind(ENV)
            .execute(&db.pool)
            .await?;

        // The member still declares the 10 GiB it was created with.
        reconcile(
            &db.pool,
            &FakeRuntimeDriver::default(),
            &member(Phase::Running, ""),
        )
        .await;

        let got = billed(&db.pool).await?;
        ensure!(got == (1500, 5120, 120), "{got:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_listing_and_sweep_share_one_namespace() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        bind(&db.pool).await?;
        reconcile(
            &db.pool,
            &FakeRuntimeDriver::default(),
            &member(Phase::Running, ""),
        )
        .await;

        // A namespace that lists nothing doesn't reach this one's sessions.
        let runtime = FakeRuntimeDriver::default();
        run_cycle(&db.pool, &runtime, "another-namespace").await;
        ensure!(sessions(&db.pool).await?[0].2.is_none());
        ensure!(*runtime.placements.lock().unwrap() == [Placement::new("another-namespace")]);

        run_cycle(&db.pool, &runtime, NAMESPACE).await;
        ensure!(sessions(&db.pool).await?[0].2.is_some());
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_session_opening_during_a_resize_bills_last_applied() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        bind(&db.pool).await?;

        // No open row to freeze at, so the last-applied shape is all there is.
        resize_operation(&db.pool, "resize-active", "applying", 0).await?;
        reconcile(&db.pool, &FakeRuntimeDriver::default(), &resized_member()).await;

        let got = billed(&db.pool).await?;
        ensure!(got == (2500, 3072, 30), "{got:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_running_member_that_resolves_to_no_environment_is_unbillable() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        bind(&db.pool).await?;
        let unknown_claim = RuntimeMember {
            claim_uid: "00000000-e29b-41d4-a716-446655440000".into(),
            ..member(Phase::Running, "")
        };
        let unknown_environment = RuntimeMember {
            environment_id: "00000000-e29b-41d4-a716-446655440001".into(),
            ..member(Phase::Running, "")
        };

        for (running, expected) in [
            (unknown_claim, "claim_not_found"),
            (unknown_environment, "environment_not_found"),
        ] {
            match resolve_identity(&db.pool, &running).await? {
                IdentityResolution::Unresolved(reason) => ensure!(reason == expected, "{reason}"),
                other => anyhow::bail!("{expected}: {other:?}"),
            }
            let reconciled = reconcile(&db.pool, &FakeRuntimeDriver::default(), &running).await;
            ensure!(reconciled.unbillable, "{expected}: {reconciled:?}");
            ensure!(sessions(&db.pool).await?.is_empty(), "{expected}");

            // Only a running one counts: a pending one isn't owed a bill yet.
            let pending = RuntimeMember {
                phase: Phase::Pending,
                ..running
            };
            let reconciled = reconcile(&db.pool, &FakeRuntimeDriver::default(), &pending).await;
            ensure!(!reconciled.unbillable, "{expected}: {reconciled:?}");
        }
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// #7399: transitioning an environment into `destroying` / `desired_state =
/// 'destroyed'` closes its open billing session at `last_observed_at`, and
/// `billing_sessions::reconcile` / `open_or_heartbeat` never re-open or
/// advance usage billing even if a direct warm-pool Pod stays Running while
/// external cleanup stalls.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_destroying_environment_closes_open_session_and_never_bills_running_pod() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let bound_at = bind(&db.pool).await?;
        sqlx::query("UPDATE environments SET state = 'running' WHERE id = $1")
            .bind(ENV)
            .execute(&db.pool)
            .await?;

        let t1 = bound_at + Duration::minutes(5);
        ensure!(
            open_or_heartbeat(&db.pool, &identity(SANDBOX), &resources(), t1).await?
                == SessionWrite::Opened
        );

        // Transitioning to `destroying` closes the open session at
        // `last_observed_at` (never NOW()) immediately.
        let lifecycle = crate::lifecycle::Service::for_pool(db.pool.clone());
        let snap = crate::lifecycle::Snapshot {
            id: ENV.into(),
            state: "running".into(),
            desired_state: "started".into(),
            external_cleanup_complete: false,
        };
        ensure!(lifecycle.prepare_destroy(&snap).await?);
        lifecycle.set_desired_state(ENV, "destroyed").await?;

        let rows = sessions(&db.pool).await?;
        ensure!(rows.len() == 1, "{rows:?}");
        ensure!(rows[0].2 == Some(truncate_to_micros(t1)), "{rows:?}");
        let end_reason: Option<String> = sqlx::query_scalar(
            "SELECT end_reason FROM sandbox_running_sessions WHERE environment_id = $1",
        )
        .bind(ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!(
            end_reason.as_deref() == Some("environment_destroyed"),
            "{end_reason:?}"
        );

        // Even while the Pod is still Running in K8s, neither `reconcile` nor
        // `open_or_heartbeat` may open a new session or advance `last_observed_at`.
        let running = member(Phase::Running, "");
        let reconciled = reconcile(&db.pool, &FakeRuntimeDriver::default(), &running).await;
        ensure!(!reconciled.unbillable && !reconciled.awaiting_bind);
        let t2 = t1 + Duration::minutes(10);
        ensure!(
            open_or_heartbeat(&db.pool, &identity(SANDBOX), &resources(), t2).await?
                == SessionWrite::AwaitingBind
        );
        let after = sessions(&db.pool).await?;
        ensure!(after.len() == 1, "{after:?}");
        ensure!(after[0].2 == Some(truncate_to_micros(t1)), "{after:?}");

        // If an open session somehow lingers on a `destroying` row (e.g.
        // predating this fix), `reconcile` closes it at `last_observed_at`
        // instead of heartbeating it.
        sqlx::query(
            "UPDATE sandbox_running_sessions
                SET ended_at = NULL, end_reason = NULL
              WHERE environment_id = $1",
        )
        .bind(ENV)
        .execute(&db.pool)
        .await?;
        reconcile(&db.pool, &FakeRuntimeDriver::default(), &running).await;
        let closed = sessions(&db.pool).await?;
        ensure!(closed.len() == 1, "{closed:?}");
        ensure!(closed[0].2 == Some(truncate_to_micros(t1)), "{closed:?}");
        let closed_reason: Option<String> = sqlx::query_scalar(
            "SELECT end_reason FROM sandbox_running_sessions WHERE environment_id = $1",
        )
        .bind(ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!(
            closed_reason.as_deref() == Some("environment_destroyed"),
            "{closed_reason:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// #7399: a hibernated environment whose `desired_state` becomes `'destroyed'`
/// must never re-open or advance a `sandbox_hibernate` session, and closing a
/// lingering one caps `ended_at` at `last_observed_at` (never `now`); likewise
/// `fail_create` closes any open session in the same transaction.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_destroying_hibernated_or_failed_create_never_bills() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed_profile(&db, "standard").await?;
        let t0 = truncate_to_micros(OffsetDateTime::now_utc()) - Duration::minutes(30);
        let t1 = t0 + Duration::minutes(5);
        let t2 = t1 + Duration::minutes(10);
        let t3 = t2 + Duration::minutes(10);

        sqlx::query(
            "UPDATE environments
                SET state = 'stopped',
                    desired_state = 'stopped',
                    hibernated_at = $2,
                    hibernate_reason = 'idle',
                    hibernate_record = '{}'::jsonb
              WHERE id = $1",
        )
        .bind(ENV)
        .bind(t0)
        .execute(&db.pool)
        .await?;

        reconcile_hibernated_sessions(&db.pool, NAMESPACE, t1).await;
        let open_rows = sessions(&db.pool).await?;
        ensure!(open_rows.len() == 1, "{open_rows:?}");
        ensure!(
            open_rows[0].1 == t1 && open_rows[0].2.is_none(),
            "{open_rows:?}"
        );

        // Mark desired_state = 'destroyed' while state is still 'stopped'.
        sqlx::query("UPDATE environments SET desired_state = 'destroyed' WHERE id = $1")
            .bind(ENV)
            .execute(&db.pool)
            .await?;
        reconcile_hibernated_sessions(&db.pool, NAMESPACE, t2).await;

        let closed_rows = sessions(&db.pool).await?;
        ensure!(closed_rows.len() == 1, "{closed_rows:?}");
        ensure!(
            closed_rows[0].2 == Some(t1),
            "destroying hibernated session must close at last_observed_at, got {closed_rows:?}"
        );
        let end_reason: Option<String> = sqlx::query_scalar(
            "SELECT end_reason FROM sandbox_running_sessions WHERE environment_id = $1",
        )
        .bind(ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!(
            end_reason.as_deref() == Some("environment_destroyed"),
            "{end_reason:?}"
        );

        // Subsequent polls must not re-open a hibernated session.
        reconcile_hibernated_sessions(&db.pool, NAMESPACE, t3).await;
        ensure!(sessions(&db.pool).await?.len() == 1);

        // `fail_create` closes any open billing session at `last_observed_at`.
        sqlx::query("DELETE FROM sandbox_running_sessions WHERE environment_id = $1")
            .bind(ENV)
            .execute(&db.pool)
            .await?;
        sqlx::query(
            "UPDATE environments
                SET state = 'creating',
                    desired_state = 'started',
                    hibernated_at = NULL,
                    hibernate_reason = NULL,
                    hibernate_record = NULL
              WHERE id = $1",
        )
        .bind(ENV)
        .execute(&db.pool)
        .await?;
        let bound_at = bind(&db.pool).await?;
        let obs = bound_at + Duration::minutes(2);
        ensure!(
            open_or_heartbeat(&db.pool, &identity(SANDBOX), &resources(), obs).await?
                == SessionWrite::Opened
        );
        let lifecycle = crate::lifecycle::Service::for_pool(db.pool.clone());
        ensure!(
            lifecycle
                .fail_create_for_container_start(ENV, "container failed", &["creating"])
                .await?
        );
        let after_fail = sessions(&db.pool).await?;
        ensure!(after_fail.len() == 1, "{after_fail:?}");
        ensure!(
            after_fail[0].2 == Some(truncate_to_micros(obs)),
            "{after_fail:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_resolve_identity_uses_environment_dedicated_cpu_not_organization() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        sqlx::query("UPDATE organizations SET dedicated_cpu = true WHERE id = $1")
            .bind(ORGANIZATION)
            .execute(&db.pool)
            .await?;

        let shared = resolve_identity(&db.pool, &member(Phase::Running, "")).await?;
        match shared {
            IdentityResolution::Resolved(id) => {
                ensure!(
                    id.runtime_tier == "standard",
                    "legacy org dedicated_cpu must not bill a standard VM as reserved, got {}",
                    id.runtime_tier
                );
            }
            other => anyhow::bail!("expected Resolved, got {other:?}"),
        }

        sqlx::query("UPDATE environments SET dedicated_cpu = true WHERE id = $1")
            .bind(ENV)
            .execute(&db.pool)
            .await?;

        let reserved = resolve_identity(&db.pool, &member(Phase::Running, "")).await?;
        match reserved {
            IdentityResolution::Resolved(id) => {
                ensure!(
                    id.runtime_tier == "reserved",
                    "per-environment dedicated_cpu must bill as reserved, got {}",
                    id.runtime_tier
                );
            }
            other => anyhow::bail!("expected Resolved, got {other:?}"),
        }
        Ok(())
    }
    .await;
    db.finish(result).await
}

const METAL_ENV: &str = "660e8400-e29b-41d4-a716-446655440000";
const METAL_CLAIM: &str = "d0ffee00-e29b-41d4-a716-446655440000";
const METAL_UID: &str = "6a4db0c5-e29b-41d4-a716-446655440000";

async fn seed_metal_v2_env(db: &TestDatabase, disk_gb: i32) -> Result<()> {
    sqlx::query(
        "INSERT INTO environments \
         (id,org_id,created_by,preset_id,type,state,desired_state,project_spec, \
          environment_operation_generation,runtime_profile,disk_gb) \
         VALUES ($1,$2,$3,$4,'sandbox','creating','started', \
         '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb,$5,$6,$7)",
    )
    .bind(METAL_ENV)
    .bind(ORGANIZATION)
    .bind(CREATOR)
    .bind(PRESET)
    .bind(GENERATION)
    .bind(RUNTIME_PROFILE_METAL_V2)
    .bind(disk_gb)
    .execute(&db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO sandbox_environment_backend \
         (environment_id,namespace,sandbox_claim_name,sandbox_claim_uid) VALUES ($1,$2,$3,$4)",
    )
    .bind(METAL_ENV)
    .bind(RUNTIME_PROFILE_METAL_V2)
    .bind(format!("sandbox-{METAL_ENV}"))
    .bind(METAL_CLAIM)
    .execute(&db.pool)
    .await?;
    Ok(())
}

async fn bind_metal_v2(pool: &PgPool) -> Result<OffsetDateTime> {
    let authority = ActivityAuthority::capture(pool, METAL_ENV, GENERATION).await?;
    let mut guard = authority.begin_external_mutation(&["creating"]).await?;
    write_binding(
        guard.transaction(),
        &BindingRecord {
            environment_id: METAL_ENV.into(),
            organization_id: ORGANIZATION.into(),
            pod_uid: METAL_UID.into(),
            namespace: RUNTIME_PROFILE_METAL_V2.into(),
            pod_name: format!("sandbox-{METAL_ENV}"),
            claim_uid: METAL_CLAIM.into(),
            sandbox_uid: METAL_UID.into(),
            workspace_pvc_uid: None,
            operation_generation: GENERATION,
            projection_selection_sha256: None,
            managed_credential_clients: codewire_access::ManagedCredentialClients::default()
                .encode()
                .to_owned(),
            credential_scope: WorkspaceCredentialScope::Pod,
        },
    )
    .await?;
    guard.commit().await?;
    Ok(
        sqlx::query_scalar("SELECT bound_at FROM sandbox_workspace_bindings WHERE pod_uid = $1")
            .bind(METAL_UID)
            .fetch_one(pool)
            .await?,
    )
}

fn metal_member(
    phase: Phase,
    phase_reason: &str,
    stopped_at: Option<OffsetDateTime>,
) -> RuntimeMember {
    let declared = Resources {
        cpu_millicores: 2000,
        memory_mib: 4096,
        disk_gib: 40,
        runtime_class: Some(RUNTIME_PROFILE_METAL_V2.into()),
    };
    RuntimeMember {
        namespace: RUNTIME_PROFILE_METAL_V2.into(),
        name: format!("sandbox-{METAL_ENV}"),
        uid: METAL_UID.into(),
        environment_id: METAL_ENV.into(),
        organization_id: ORGANIZATION.into(),
        claim_uid: METAL_CLAIM.into(),
        snapshot_clearing: false,
        phase,
        phase_reason: phase_reason.into(),
        stopped_at,
        declared: declared.clone(),
        workspace: declared,
    }
}

async fn sessions_for(pool: &PgPool, env_id: &str) -> Result<Vec<SessionTimes>> {
    Ok(sqlx::query_as(
        "SELECT started_at, last_observed_at, ended_at FROM sandbox_running_sessions \
          WHERE environment_id = $1 ORDER BY started_at, id",
    )
    .bind(env_id)
    .fetch_all(pool)
    .await?)
}

/// #8551: live `metal-v2` compute sessions open, heartbeat, and close
/// accurately alongside K8s standard sessions without double-billing or
/// cross-namespace interference.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_metal_v2_live_session_opens_heartbeats_and_closes_alongside_k8s() -> Result<()> {
    use crate::runtime::routing::RoutingRuntimeDriver;

    let db = TestDatabase::create().await?;
    let result = async {
        seed_profile(&db, "standard").await?;
        let k8s_bound_at = bind(&db.pool).await?;
        seed_metal_v2_env(&db, 40).await?;
        let metal_bound_at = bind_metal_v2(&db.pool).await?;

        let primary = Arc::new(runtime_listing(vec![member(Phase::Running, "")]));
        let metal = Arc::new(FakeRuntimeDriver {
            has_metal: true,
            members: vec![metal_member(Phase::Running, "running", None)].into(),
            ..FakeRuntimeDriver::default()
        });
        let routing = RoutingRuntimeDriver::new(primary.clone(), metal.clone());

        // First cycle opens both the K8s session and the metal-v2 session.
        run_cycle(&db.pool, &routing, NAMESPACE).await;
        let k8s_rows = sessions_for(&db.pool, ENV).await?;
        let metal_rows = sessions_for(&db.pool, METAL_ENV).await?;
        ensure!(k8s_rows.len() == 1 && k8s_rows[0].0 == k8s_bound_at && k8s_rows[0].2.is_none());
        ensure!(
            metal_rows.len() == 1 && metal_rows[0].0 == metal_bound_at && metal_rows[0].2.is_none(),
            "expected open metal-v2 session at bind, got {metal_rows:?}"
        );
        let (ns, cpu, mem, disk, class, tier, rate_kind): (
            String,
            i32,
            i32,
            i32,
            Option<String>,
            String,
            String,
        ) = sqlx::query_as(
            "SELECT runtime_namespace, cpu_millicores, memory_mib, disk_gib, runtime_class, \
                    runtime_tier, rate_kind \
               FROM sandbox_running_sessions WHERE environment_id = $1",
        )
        .bind(METAL_ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!(
            (
                ns.as_str(),
                cpu,
                mem,
                disk,
                class.as_deref(),
                tier.as_str(),
                rate_kind.as_str()
            ) == (
                RUNTIME_PROFILE_METAL_V2,
                2000,
                4096,
                40,
                Some(RUNTIME_PROFILE_METAL_V2),
                "standard",
                "running"
            )
        );

        // Second cycle heartbeats both without creating duplicate rows.
        run_cycle(&db.pool, &routing, NAMESPACE).await;
        ensure!(sessions_for(&db.pool, ENV).await?.len() == 1);
        ensure!(sessions_for(&db.pool, METAL_ENV).await?.len() == 1);

        // A transient metal listing error must not close the open metal-v2
        // session, while K8s continues to reconcile normally.
        let before_err = sessions_for(&db.pool, METAL_ENV).await?[0];
        *metal.members_error.lock().unwrap() = Some("metal worker unreachable".into());
        run_cycle(&db.pool, &routing, NAMESPACE).await;
        let during_err = sessions_for(&db.pool, METAL_ENV).await?;
        ensure!(
            during_err.len() == 1 && during_err[0].2.is_none() && during_err[0].1 == before_err.1,
            "transient metal error must leave open metal-v2 session untouched: {during_err:?}"
        );
        ensure!(sessions_for(&db.pool, ENV).await?[0].2.is_none());

        // Stopping the metal-v2 VM closes only the metal-v2 session at
        // `stopped_at` with its reason; the K8s session remains open.
        *metal.members_error.lock().unwrap() = None;
        let observed = truncate_to_micros(OffsetDateTime::now_utc()) - Duration::seconds(30);
        sqlx::query(
            "UPDATE sandbox_running_sessions SET started_at = $1, last_observed_at = $1 \
              WHERE environment_id = $2",
        )
        .bind(observed)
        .bind(METAL_ENV)
        .execute(&db.pool)
        .await?;
        let stopped_at = observed + Duration::seconds(10);
        *metal.members.lock().unwrap() =
            vec![metal_member(Phase::Terminated, "stopped", Some(stopped_at))];
        run_cycle(&db.pool, &routing, NAMESPACE).await;
        let closed_metal = sessions_for(&db.pool, METAL_ENV).await?;
        ensure!(
            closed_metal.len() == 1 && closed_metal[0].2 == Some(stopped_at),
            "metal-v2 session must close at stopped_at, got {closed_metal:?}"
        );
        let metal_reason: Option<String> = sqlx::query_scalar(
            "SELECT end_reason FROM sandbox_running_sessions WHERE environment_id = $1",
        )
        .bind(METAL_ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!(metal_reason.as_deref() == Some("stopped"));
        ensure!(sessions_for(&db.pool, ENV).await?[0].2.is_none());

        // Vanishing a re-opened metal-v2 VM closes it via recovery sweep with
        // `controller_lost_track` at `last_observed_at` without touching K8s.
        sqlx::query("DELETE FROM sandbox_running_sessions WHERE environment_id = $1")
            .bind(METAL_ENV)
            .execute(&db.pool)
            .await?;
        *metal.members.lock().unwrap() = vec![metal_member(Phase::Running, "running", None)];
        run_cycle(&db.pool, &routing, NAMESPACE).await;
        let last_seen = sessions_for(&db.pool, METAL_ENV).await?[0].1;
        metal.members.lock().unwrap().clear();
        run_cycle(&db.pool, &routing, NAMESPACE).await;
        let recovered = sessions_for(&db.pool, METAL_ENV).await?;
        ensure!(
            recovered.len() == 1 && recovered[0].2 == Some(last_seen),
            "vanished metal-v2 VM must close at last_observed_at: {recovered:?}"
        );
        let lost_reason: Option<String> = sqlx::query_scalar(
            "SELECT end_reason FROM sandbox_running_sessions WHERE environment_id = $1",
        )
        .bind(METAL_ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!(lost_reason.as_deref() == Some("controller_lost_track"));
        ensure!(sessions_for(&db.pool, ENV).await?[0].2.is_none());
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// #8551: hibernated `metal-v2` storage sessions open, heartbeat, and close
/// accurately alongside K8s `standard` hibernated sessions without colliding.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_metal_v2_hibernated_session_opens_heartbeats_and_closes_without_colliding() -> Result<()>
{
    let db = TestDatabase::create().await?;
    let result = async {
        seed_profile(&db, "standard").await?;
        seed_metal_v2_env(&db, 40).await?;

        let t0 = truncate_to_micros(OffsetDateTime::now_utc()) - Duration::minutes(30);
        let t1 = t0 + Duration::minutes(5);
        let t2 = t1 + Duration::minutes(10);
        let t3 = t2 + Duration::minutes(10);

        for env_id in [ENV, METAL_ENV] {
            sqlx::query(
                "UPDATE environments
                    SET state = 'stopped',
                        desired_state = 'stopped',
                        hibernated_at = $2,
                        hibernate_reason = 'idle',
                        hibernate_record = '{}'::jsonb
                  WHERE id = $1",
            )
            .bind(env_id)
            .bind(t0)
            .execute(&db.pool)
            .await?;
        }

        // Reconciling both namespaces opens separate hibernated sessions for
        // K8s standard and metal-v2 without double-billing or collision.
        for hib_ns in hibernated_namespaces(NAMESPACE) {
            reconcile_hibernated_sessions(&db.pool, hib_ns, t1).await;
        }
        let k8s_open = sessions_for(&db.pool, ENV).await?;
        let metal_open = sessions_for(&db.pool, METAL_ENV).await?;
        ensure!(
            k8s_open.len() == 1
                && k8s_open[0].0 == t0
                && k8s_open[0].1 == t1
                && k8s_open[0].2.is_none(),
            "unexpected k8s hibernated rows: {k8s_open:?}"
        );
        ensure!(
            metal_open.len() == 1
                && metal_open[0].0 == t0
                && metal_open[0].1 == t1
                && metal_open[0].2.is_none(),
            "unexpected metal-v2 hibernated rows: {metal_open:?}"
        );
        let (rt_type, ns, cpu, mem, disk, class, rate_kind): (
            String,
            String,
            i32,
            i32,
            i32,
            Option<String>,
            String,
        ) = sqlx::query_as(
            "SELECT runtime_type, runtime_namespace, cpu_millicores, memory_mib, disk_gib, \
                    runtime_class, rate_kind \
               FROM sandbox_running_sessions WHERE environment_id = $1",
        )
        .bind(METAL_ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!(
            (
                rt_type.as_str(),
                ns.as_str(),
                cpu,
                mem,
                disk,
                class.as_deref(),
                rate_kind.as_str()
            ) == (
                "sandbox_hibernate",
                RUNTIME_PROFILE_METAL_V2,
                0,
                0,
                40,
                Some(RUNTIME_PROFILE_METAL_V2),
                "hibernated"
            )
        );

        // Heartbeat advances last_observed_at on the existing row.
        for hib_ns in hibernated_namespaces(NAMESPACE) {
            reconcile_hibernated_sessions(&db.pool, hib_ns, t2).await;
        }
        let metal_hb = sessions_for(&db.pool, METAL_ENV).await?;
        ensure!(
            metal_hb.len() == 1 && metal_hb[0].1 == t2 && metal_hb[0].2.is_none(),
            "hibernated metal-v2 session must heartbeat in place: {metal_hb:?}"
        );

        // Waking metal-v2 closes only its hibernated session with
        // `hibernate_ended` while K8s stays open.
        sqlx::query(
            "UPDATE environments
                SET state = 'running',
                    desired_state = 'started',
                    hibernated_at = NULL,
                    hibernate_reason = NULL,
                    hibernate_record = NULL
              WHERE id = $1",
        )
        .bind(METAL_ENV)
        .execute(&db.pool)
        .await?;
        for hib_ns in hibernated_namespaces(NAMESPACE) {
            reconcile_hibernated_sessions(&db.pool, hib_ns, t3).await;
        }
        let metal_closed = sessions_for(&db.pool, METAL_ENV).await?;
        ensure!(
            metal_closed.len() == 1 && metal_closed[0].2 == Some(t3),
            "woken metal-v2 hibernated session must close at t3: {metal_closed:?}"
        );
        let close_reason: Option<String> = sqlx::query_scalar(
            "SELECT end_reason FROM sandbox_running_sessions WHERE environment_id = $1",
        )
        .bind(METAL_ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!(close_reason.as_deref() == Some("hibernate_ended"));
        ensure!(sessions_for(&db.pool, ENV).await?[0].2.is_none());
        Ok(())
    }
    .await;
    db.finish(result).await
}
