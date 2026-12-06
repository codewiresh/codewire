use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::oneshot;

use super::quiesce::{LiveQuiescer, QuiesceConfig};
use super::*;
use crate::daemon_rpc::DaemonSuspend;
use crate::pause_records::{PauseEvent, PauseRecord, Record, StateRecord, VmState};
use crate::runtime::fake::FakeRuntimeDriver;
use crate::runtime::{Placement, VolumeIdentity};

const PROJECT_SPEC: &str = r#"{"schema_version":1,"working_directory":"/workspace"}"#;

#[test]
fn a_block_clearing_has_time_to_overwrite_its_volume_and_never_outlives_its_activity() {
    const GIB: u64 = 1 << 30;
    assert_eq!(
        clearing_timeout(VolumeMode::Filesystem, Some(80 * GIB)),
        CLEARING_TIMEOUT
    );
    // 80 GiB at 128 MiB/s is 640 s, against 244 s measured on Dev.
    assert_eq!(
        clearing_timeout(VolumeMode::Block, Some(80 * GIB)),
        Duration::from_secs(300 + 640)
    );
    assert_eq!(
        clearing_timeout(VolumeMode::Block, Some(200 * GIB)),
        BLOCK_CLEARING_TIMEOUT_CAP
    );
    assert_eq!(
        clearing_timeout(VolumeMode::Block, None),
        BLOCK_CLEARING_TIMEOUT_CAP
    );
    assert_eq!(
        clearing_timeout(VolumeMode::StandardVm, Some(80 * GIB)),
        Duration::from_secs(300 + 640)
    );
    assert_eq!(
        clearing_timeout(VolumeMode::StandardVm, None),
        BLOCK_CLEARING_TIMEOUT_CAP
    );
    assert!(BLOCK_CLEARING_TIMEOUT_CAP < Duration::from_secs(30 * 60));
}

#[test]
fn standard_sources_record_standard_vm_mode_and_clear_on_commodity_vm() {
    assert_eq!(
        source_volume_mode(false, "standard"),
        VolumeMode::StandardVm
    );
    assert_eq!(
        source_volume_mode(false, "commodity"),
        VolumeMode::Filesystem
    );
    assert_eq!(source_volume_mode(true, "commodity"), VolumeMode::Block);
    assert_eq!(source_volume_mode(true, "standard"), VolumeMode::Block);

    assert_eq!(clearing_runtime_class("standard"), "commodity");
    assert_eq!(clearing_runtime_class("commodity"), "commodity");
    assert_eq!(clearing_runtime_class("runc"), "runc");
    assert_eq!(clearing_runtime_class(""), "");

    assert_eq!(
        parse_standard_vm_report("cleared logins=2 trees=3 ms=415\n"),
        Some(("2", "3", "415"))
    );
    for malformed in [
        "",
        "cleared logins=2 trees=3",
        "cleared logins=2 trees=3 ms=abc",
        "cleared logins=2 trees=3 ms=10 extra=1",
        "other logins=2 trees=3 ms=10",
        "cleared logins=0 trees=0 wiped ranges=1 bytes=4096 discard=true discarded=1 fallback=0 written=0 ms=5",
    ] {
        assert_eq!(parse_standard_vm_report(malformed), None, "{malformed}");
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_the_sweep_finds_quiet_work_and_a_deleted_creators_snapshots_only() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await
        .unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let user = format!("user_snapshot_sweep_{suffix}");
    let org = format!("org-sweep-{suffix}");
    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
        .bind(&user)
        .bind(format!("{user}@example.test"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $1, $1, $2)")
        .bind(&org)
        .bind(&user)
        .execute(&pool)
        .await
        .unwrap();
    let gone = format!("deleted-user-{suffix}");
    let rows = [
        ("quiet-capture", &user, "capturing", None, 60),
        ("busy-capture", &user, "capturing", None, 0),
        ("quiet-delete", &user, "deleting", None, 60),
        ("kept", &user, "ready", None, 60),
        ("failed", &user, "failed", Some("capture_failed"), 60),
        ("orphan-ready", &gone, "ready", None, 0),
        ("orphan-failed", &gone, "failed", Some("capture_failed"), 0),
        ("orphan-capture", &gone, "capturing", None, 0),
    ];
    for (name, creator, state, failure, age_minutes) in rows {
        sqlx::query(
            "INSERT INTO hosted_snapshots
               (id, org_id, created_by, source_environment_id, name, state, failure_code,
                updated_at)
             VALUES ($1, $2, $3, 'env', $4, $5, $6, now() - make_interval(mins => $7))",
        )
        .bind(format!("{name}-{suffix}"))
        .bind(&org)
        .bind(creator)
        .bind(name)
        .bind(state)
        .bind(failure)
        .bind(age_minutes)
        .execute(&pool)
        .await
        .unwrap();
    }

    let mut found: Vec<(String, String)> = unsettled_snapshots(&pool)
        .await
        .unwrap()
        .into_iter()
        .filter(|(id, _)| id.ends_with(&suffix))
        .map(|(id, state)| (id.trim_end_matches(&format!("-{suffix}")).to_owned(), state))
        .collect();
    found.sort();
    let expected = [
        ("orphan-failed", "deleting"),
        ("orphan-ready", "deleting"),
        ("quiet-capture", "capturing"),
        ("quiet-delete", "deleting"),
    ]
    .map(|(id, state)| (id.to_owned(), state.to_owned()));
    assert_eq!(found, expected);

    // Its creator's own settled snapshots are untouched.
    let kept: String = sqlx::query_scalar("SELECT state FROM hosted_snapshots WHERE id = $1")
        .bind(format!("kept-{suffix}"))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(kept, "ready");

    // A failed capture admits no further create; a finished one stays ready.
    let quiet = format!("quiet-capture-{suffix}");
    let ran = create_while_capturing(&pool, &quiet, async { Ok(()) })
        .await
        .unwrap();
    assert_eq!(ran, Some(()));
    assert!(mark_failed(&pool, &quiet, FAILURE_CAPTURE).await.unwrap());
    assert!(
        mark_failed(&pool, &quiet, FAILURE_CLEARING).await.unwrap(),
        "a retried abandonment still deletes"
    );
    let code: Option<String> =
        sqlx::query_scalar("SELECT failure_code FROM hosted_snapshots WHERE id = $1")
            .bind(&quiet)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(code.as_deref(), Some(FAILURE_CAPTURE));
    let ran = create_while_capturing(&pool, &quiet, async {
        panic!("no create runs once the capture has settled")
    })
    .await
    .unwrap();
    assert_eq!(ran, None);
    assert!(
        !mark_failed(&pool, &format!("kept-{suffix}"), FAILURE_CAPTURE)
            .await
            .unwrap(),
        "a capture that finished keeps its snapshot"
    );

    sqlx::query("DELETE FROM hosted_snapshots WHERE org_id = $1")
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user)
        .execute(&pool)
        .await
        .unwrap();
}

/// The kept snapshot is taken only after the clearing Pod has stopped, and
/// while the capture's row is held, so an abandonment can't finish its
/// deletes before it. `ready` comes last.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_the_kept_snapshot_is_taken_after_the_clearing_stops_under_the_capture_lock() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPoolOptions::new()
        .max_connections(3)
        .connect(&database_url)
        .await
        .unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let user = format!("user_snapshot_keep_{suffix}");
    let org = format!("org-keep-{suffix}");
    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
        .bind(&user)
        .bind(format!("{user}@example.test"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $1, $1, $2)")
        .bind(&org)
        .bind(&user)
        .execute(&pool)
        .await
        .unwrap();
    let capturing = format!("capturing-{suffix}");
    let settled = format!("settled-{suffix}");
    for (id, state, failure) in [
        (&capturing, "capturing", None),
        (&settled, "failed", Some(FAILURE_CAPTURE)),
    ] {
        sqlx::query(
            "INSERT INTO hosted_snapshots
               (id, org_id, created_by, source_environment_id, name, state, failure_code)
             VALUES ($1, $2, $3, 'env', $1, $4, $5)",
        )
        .bind(id)
        .bind(&org)
        .bind(&user)
        .bind(state)
        .bind(failure)
        .execute(&pool)
        .await
        .unwrap();
    }

    let (begun_tx, begun) = oneshot::channel();
    let (release, release_rx) = oneshot::channel();
    let runtime = FakeRuntimeDriver {
        kept_size: Some("2Gi".to_owned()).into(),
        keep_gate: Some((begun_tx, release_rx)).into(),
        ..Default::default()
    };
    let placement = Placement::new("sandboxes");
    let keep = keep_cleared(&pool, &runtime, &placement, "class", &capturing);
    tokio::pin!(keep);
    // A keep_cleared that returns before its keep fails here, never waits.
    tokio::select! {
        kept = &mut keep => panic!("the capture ended before its keep: {kept:?}"),
        begun = begun => begun.unwrap(),
    }
    assert_eq!(
        *runtime.snapshot_calls.lock().unwrap(),
        [
            format!("stop {capturing}"),
            format!("keep {capturing} class")
        ],
        "the clearing Pod stops before the kept snapshot is taken"
    );
    let error = sqlx::query("SELECT 1 FROM hosted_snapshots WHERE id = $1 FOR UPDATE NOWAIT")
        .bind(&capturing)
        .execute(&pool)
        .await
        .expect_err("the kept snapshot is taken while the capture is held");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("55P03"),
        "{error}"
    );
    release.send(()).unwrap();
    keep.await.unwrap();
    assert_eq!(
        *runtime.snapshot_calls.lock().unwrap(),
        [
            format!("stop {capturing}"),
            format!("keep {capturing} class"),
            format!("wait {capturing} Kept"),
            format!("delete {capturing} Retain"),
        ]
    );
    let (state, size): (String, Option<i64>) =
        sqlx::query_as("SELECT state, size_bytes FROM hosted_snapshots WHERE id = $1")
            .bind(&capturing)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((state.as_str(), size), ("ready", Some(2 << 30)));

    // A retry of a capture that has settled touches nothing.
    runtime.snapshot_calls.lock().unwrap().clear();
    keep_cleared(&pool, &runtime, &placement, "class", &settled)
        .await
        .unwrap();
    assert!(runtime.snapshot_calls.lock().unwrap().is_empty());

    // A `standard` source with 60 GiB billed disk and a 65 GiB PVC restoreSize
    // records 60 GiB (never the +5 GiB unbilled hibernate headroom; #7157).
    let std_env = format!("std-env-{suffix}");
    let std_snap = format!("std-snap-{suffix}");
    sqlx::query(
        "INSERT INTO environments (id, org_id, created_by, name, type, state, desired_state,
                                   project_spec, runtime_profile, disk_gb, memory_mb)
         VALUES ($1, $2, $3, $1, 'sandbox', 'running', 'started',
                 '{}'::jsonb, 'standard', 60, 4096)",
    )
    .bind(&std_env)
    .bind(&org)
    .bind(&user)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hosted_snapshots
           (id, org_id, created_by, source_environment_id, name, state)
         VALUES ($1, $2, $3, $4, $1, 'capturing')",
    )
    .bind(&std_snap)
    .bind(&org)
    .bind(&user)
    .bind(&std_env)
    .execute(&pool)
    .await
    .unwrap();
    let std_runtime = FakeRuntimeDriver {
        kept_size: Some("65Gi".to_owned()).into(),
        ..Default::default()
    };
    keep_cleared(&pool, &std_runtime, &placement, "class", &std_snap)
        .await
        .unwrap();
    let (std_state, std_size): (String, Option<i64>) =
        sqlx::query_as("SELECT state, size_bytes FROM hosted_snapshots WHERE id = $1")
            .bind(&std_snap)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((std_state.as_str(), std_size), ("ready", Some(60 << 30)));

    sqlx::query("DELETE FROM hosted_snapshots WHERE org_id = $1")
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM environments WHERE org_id = $1")
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user)
        .execute(&pool)
        .await
        .unwrap();
}

fn fast_quiesce_cfg() -> QuiesceConfig {
    QuiesceConfig {
        suspend_busy_retry_timeout: Duration::from_millis(200),
        suspend_busy_retry_interval: Duration::from_millis(5),
        pause_wait_timeout: Duration::from_millis(250),
        pause_poll_interval: Duration::from_millis(5),
        wake_attempt_timeout: Duration::from_millis(500),
        wake_max_attempts: 2,
        wake_retry_backoff: Duration::from_millis(5),
    }
}

fn standard_volume() -> VolumeIdentity {
    VolumeIdentity {
        pvc_name: "pvc-live-snap".to_owned(),
        pvc_uid: "pvc-uid-live-snap".to_owned(),
        storage_class_name: "linstor".to_owned(),
        requested_disk_gb: 20,
        applied_disk_gb: Some(20),
        filesystem_resize_pending: false,
        expansion_allowed: true,
        raw_block: false,
        confidential: false,
    }
}

struct FakeLiveQuiescer {
    calls: Mutex<Vec<String>>,
    pause_reads: Mutex<VecDeque<Vec<Record>>>,
    suspend_answer: Mutex<DaemonSuspend>,
}

impl FakeLiveQuiescer {
    fn new(suspend_answer: DaemonSuspend, pause_reads: Vec<Vec<Record>>) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            pause_reads: Mutex::new(pause_reads.into()),
            suspend_answer: Mutex::new(suspend_answer),
        })
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl LiveQuiescer for FakeLiveQuiescer {
    async fn resolve_pod_name(
        &self,
        _namespace: &str,
        _environment_id: &str,
        known_pod_name: &str,
    ) -> anyhow::Result<String> {
        Ok(known_pod_name.to_owned())
    }

    async fn read_pause_records(
        &self,
        _namespace: &str,
        _pod_name: &str,
    ) -> anyhow::Result<Vec<Record>> {
        let mut reads = self.pause_reads.lock().unwrap();
        if reads.len() > 1 {
            Ok(reads.pop_front().expect("more than one read"))
        } else {
            Ok(reads.front().cloned().unwrap_or_default())
        }
    }

    async fn ask_suspend(
        &self,
        namespace: &str,
        environment_id: &str,
    ) -> anyhow::Result<DaemonSuspend> {
        let answer = *self.suspend_answer.lock().unwrap();
        self.calls
            .lock()
            .unwrap()
            .push(format!("suspend {namespace} {environment_id} {answer:?}"));
        Ok(answer)
    }

    async fn wake_vm(&self, namespace: &str, environment_id: &str) -> anyhow::Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("wake {namespace} {environment_id}"));
        Ok(())
    }

    async fn notify_credential_relay(&self, environment_id: &str) {
        self.calls
            .lock()
            .unwrap()
            .push(format!("notify-relay {environment_id}"));
    }
}

struct SeededSource {
    user_id: String,
    org_id: String,
    env_id: String,
    snapshot_id: String,
}

async fn seed_source(
    pool: &PgPool,
    state: &str,
    desired_state: &str,
    isolation_tier: &str,
    runtime_profile: &str,
    suspended_at: Option<DateTime<Utc>>,
) -> SeededSource {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let user_id = format!("user_live_snap_{suffix}");
    let org_id = format!("org-live-snap-{suffix}");
    let env_id = uuid::Uuid::new_v4().to_string();
    let snapshot_id = format!("snap-live-{suffix}");

    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
        .bind(&user_id)
        .bind(format!("{user_id}@example.test"))
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $1, $1, $2)")
        .bind(&org_id)
        .bind(&user_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO environment_presets (id, org_id, name, slug, project_spec)
         VALUES ($1, $2, 'Live snap test', $1, $3::jsonb)",
    )
    .bind(&env_id)
    .bind(&org_id)
    .bind(PROJECT_SPEC)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO environments
           (id, org_id, created_by, type, preset_id, project_spec,
            state, desired_state, isolation_tier, runtime_profile, suspended_at)
         VALUES ($1, $2, $3, 'sandbox', $1, $4::jsonb, $5, $6, $7, $8, $9)",
    )
    .bind(&env_id)
    .bind(&org_id)
    .bind(&user_id)
    .bind(PROJECT_SPEC)
    .bind(state)
    .bind(desired_state)
    .bind(isolation_tier)
    .bind(runtime_profile)
    .bind(suspended_at)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sandbox_environment_backend
           (environment_id, namespace, sandbox_claim_name, sandbox_claim_uid, pod_name)
         VALUES ($1, 'sandboxes', $2, $3, $4)",
    )
    .bind(&env_id)
    .bind(format!("claim-{suffix}"))
    .bind(format!("claim-uid-{suffix}"))
    .bind(format!("pod-{suffix}"))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hosted_snapshots
           (id, org_id, created_by, source_environment_id, name, state)
         VALUES ($1, $2, $3, $4, $1, 'capturing')",
    )
    .bind(&snapshot_id)
    .bind(&org_id)
    .bind(&user_id)
    .bind(&env_id)
    .execute(pool)
    .await
    .unwrap();

    SeededSource {
        user_id,
        org_id,
        env_id,
        snapshot_id,
    }
}

async fn cleanup_source(pool: &PgPool, seeded: &SeededSource) {
    sqlx::query("DELETE FROM hosted_snapshots WHERE id = $1")
        .bind(&seeded.snapshot_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM sandbox_environment_backend WHERE environment_id = $1")
        .bind(&seeded.env_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM environments WHERE id = $1")
        .bind(&seeded.env_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM environment_presets WHERE id = $1")
        .bind(&seeded.env_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&seeded.org_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&seeded.user_id)
        .execute(pool)
        .await
        .unwrap();
}

async fn connect_test_db() -> PgPool {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .unwrap()
}

/// Active running `standard` Sandbox: quiesces (suspend + wait for host pause
/// record), holds `FOR NO KEY UPDATE` and the `codewire_env_quiesce` advisory
/// lock during CSI VolumeSnapshot, resumes immediately afterwards, and keeps
/// `suspended_at` unset (#7116).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_live_snapshot_quiesces_locks_captures_and_resumes_running_standard_sandbox() {
    let pool = connect_test_db().await;
    let seeded = seed_source(&pool, "running", "started", "standard", "standard", None).await;

    let (begun_tx, begun) = oneshot::channel();
    let (release, release_rx) = oneshot::channel();
    let runtime = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        raw_size: Some("20Gi".to_owned()).into(),
        raw_wait_gate: Some((begun_tx, release_rx)).into(),
        ..Default::default()
    };
    let running_0 = Record::State(StateRecord {
        generation: 1,
        sequence: 0,
        state: VmState::Running,
        since_unix_ms: 1_000,
    });
    let paused_1 = Record::Pause(PauseRecord {
        event: PauseEvent::Paused,
        generation: 1,
        sequence: 1,
        at_unix_ms: 2_000,
    });
    let quiescer = FakeLiveQuiescer::new(
        DaemonSuspend::Accepted,
        vec![vec![running_0], vec![running_0], vec![running_0, paused_1]],
    );
    let placement = Placement::new("sandboxes");
    let capture = capture_raw_with(
        &pool,
        &runtime,
        quiescer.clone(),
        RawCaptureOpts {
            placement: &placement,
            class: "linstor-snap",
            snapshot_id: &seeded.snapshot_id,
            capture_timeout: Duration::from_secs(5),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    );
    tokio::pin!(capture);

    tokio::select! {
        done = &mut capture => panic!("capture finished before wait gate: {done:?}"),
        begun = begun => begun.unwrap(),
    }

    // While the CSI VolumeSnapshot is in flight:
    // 1. `environments` is locked `FOR NO KEY UPDATE` (blocking concurrent stop/delete/hibernate).
    let lock_err = sqlx::query("SELECT 1 FROM environments WHERE id = $1 FOR UPDATE NOWAIT")
        .bind(&seeded.env_id)
        .execute(&pool)
        .await
        .expect_err("environment row must be locked during raw capture");
    assert_eq!(
        lock_err
            .as_database_error()
            .and_then(|err| err.code())
            .as_deref(),
        Some("55P03"),
        "{lock_err}"
    );
    // 2. The `codewire_env_quiesce` advisory lock is held so credential_relay does not dial 7777.
    let quiesce_held: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM pg_locks l
              WHERE l.locktype = 'advisory'
                AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
                AND l.objsubid = 1
                AND l.granted
                AND ((l.classid::bigint << 32) | l.objid::bigint)
                    = hashtextextended($1 || $2, 0)
         )",
    )
    .bind(crate::sleep_lock::QUIESCE_ADVISORY_LOCK_PREFIX)
    .bind(&seeded.env_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        quiesce_held,
        "quiesce advisory lock must be held during raw capture"
    );
    // 3. VM has been suspended, not yet woken.
    assert_eq!(
        quiescer.calls(),
        vec![
            format!("notify-relay {}", seeded.env_id),
            format!("suspend sandboxes {} Accepted", seeded.env_id),
        ]
    );

    release.send(()).unwrap();
    let outcome = capture.await.unwrap();
    assert_eq!(outcome, None);

    assert_eq!(
        *runtime.snapshot_calls.lock().unwrap(),
        vec![
            format!("raw {} StandardVm linstor-snap", seeded.snapshot_id),
            format!("wait {} Raw", seeded.snapshot_id),
        ]
    );
    assert_eq!(
        quiescer.calls(),
        vec![
            format!("notify-relay {}", seeded.env_id),
            format!("suspend sandboxes {} Accepted", seeded.env_id),
            format!("wake sandboxes {}", seeded.env_id),
            format!("notify-relay {}", seeded.env_id),
        ]
    );
    let suspended_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT suspended_at FROM environments WHERE id = $1")
            .bind(&seeded.env_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        suspended_at.is_none(),
        "active live snapshot must leave suspended_at NULL"
    );

    cleanup_source(&pool, &seeded).await;
}

/// Guaranteed resume/thaw on both CSI snapshot error and capture timeout, so
/// an active source Sandbox is never left stuck paused (#7116).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_live_snapshot_always_resumes_active_vm_on_error_and_timeout() {
    let pool = connect_test_db().await;
    let placement = Placement::new("sandboxes");
    let running_0 = Record::State(StateRecord {
        generation: 1,
        sequence: 0,
        state: VmState::Running,
        since_unix_ms: 1_000,
    });
    let paused_1 = Record::Pause(PauseRecord {
        event: PauseEvent::Paused,
        generation: 1,
        sequence: 1,
        at_unix_ms: 2_000,
    });

    // 1. Raw CSI VolumeSnapshot creation fails -> VM is still woken.
    let seeded_err = seed_source(&pool, "running", "started", "standard", "standard", None).await;
    let runtime_err = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        raw_snapshot_error: Some("csi unavailable".to_owned()).into(),
        ..Default::default()
    };
    let quiescer_err = FakeLiveQuiescer::new(
        DaemonSuspend::Accepted,
        vec![vec![running_0], vec![running_0, paused_1]],
    );
    let err = capture_raw_with(
        &pool,
        &runtime_err,
        quiescer_err.clone(),
        RawCaptureOpts {
            placement: &placement,
            class: "linstor-snap",
            snapshot_id: &seeded_err.snapshot_id,
            capture_timeout: Duration::from_secs(5),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("csi unavailable"), "{err}");
    assert!(
        quiescer_err
            .calls()
            .contains(&format!("wake sandboxes {}", seeded_err.env_id)),
        "VM must be woken on snapshot error: {:?}",
        quiescer_err.calls()
    );
    cleanup_source(&pool, &seeded_err).await;

    // 2. Raw CSI VolumeSnapshot wait times out -> VM is still woken outside timeout.
    let seeded_to = seed_source(&pool, "running", "started", "standard", "standard", None).await;
    let runtime_to = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        raw_wait_hang: true.into(),
        ..Default::default()
    };
    let quiescer_to = FakeLiveQuiescer::new(
        DaemonSuspend::Accepted,
        vec![vec![running_0], vec![running_0, paused_1]],
    );
    let err = capture_raw_with(
        &pool,
        &runtime_to,
        quiescer_to.clone(),
        RawCaptureOpts {
            placement: &placement,
            class: "linstor-snap",
            snapshot_id: &seeded_to.snapshot_id,
            capture_timeout: Duration::from_millis(80),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("not taken in time"), "{err}");
    assert!(
        quiescer_to
            .calls()
            .contains(&format!("wake sandboxes {}", seeded_to.env_id)),
        "VM must be woken on capture timeout: {:?}",
        quiescer_to.calls()
    );
    cleanup_source(&pool, &seeded_to).await;
}

/// Already VM-paused (`suspended_at IS NOT NULL`) standard Sandbox stays paused
/// without waking, stopped sandboxes skip quiesce, and ineligible sources fail
/// fast with `FAILURE_NOT_STOPPED` (#7116).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_live_snapshot_preserves_already_paused_state_and_refuses_ineligible_sources() {
    let pool = connect_test_db().await;
    let placement = Placement::new("sandboxes");

    // 1. Already VM-paused `standard` Sandbox -> verified paused, never woken,
    // `suspended_at` preserved intact.
    let paused_at = DateTime::from_timestamp_millis(1_764_500_000_000).unwrap();
    let seeded_paused = seed_source(
        &pool,
        "running",
        "started",
        "standard",
        "standard",
        Some(paused_at),
    )
    .await;
    let runtime_paused = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        raw_size: Some("20Gi".to_owned()).into(),
        ..Default::default()
    };
    let quiescer_paused = FakeLiveQuiescer::new(
        DaemonSuspend::Accepted,
        vec![vec![Record::State(StateRecord {
            generation: 1,
            sequence: 3,
            state: VmState::Paused,
            since_unix_ms: 1_764_500_000_000,
        })]],
    );
    let outcome = capture_raw_with(
        &pool,
        &runtime_paused,
        quiescer_paused.clone(),
        RawCaptureOpts {
            placement: &placement,
            class: "linstor-snap",
            snapshot_id: &seeded_paused.snapshot_id,
            capture_timeout: Duration::from_secs(5),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome, None);
    assert!(
        quiescer_paused.calls().is_empty(),
        "already-paused VM must not be re-suspended or woken: {:?}",
        quiescer_paused.calls()
    );
    assert_eq!(
        *runtime_paused.snapshot_calls.lock().unwrap(),
        vec![
            format!("raw {} StandardVm linstor-snap", seeded_paused.snapshot_id),
            format!("wait {} Raw", seeded_paused.snapshot_id),
        ]
    );
    let kept_suspended_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT suspended_at FROM environments WHERE id = $1")
            .bind(&seeded_paused.env_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(kept_suspended_at, Some(paused_at));
    cleanup_source(&pool, &seeded_paused).await;

    // 2. Stopped `standard` Sandbox -> direct capture, no daemon calls.
    let seeded_stopped =
        seed_source(&pool, "stopped", "stopped", "standard", "standard", None).await;
    let runtime_stopped = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        raw_size: Some("20Gi".to_owned()).into(),
        ..Default::default()
    };
    let quiescer_stopped = FakeLiveQuiescer::new(DaemonSuspend::Accepted, vec![]);
    let outcome = capture_raw_with(
        &pool,
        &runtime_stopped,
        quiescer_stopped.clone(),
        RawCaptureOpts {
            placement: &placement,
            class: "linstor-snap",
            snapshot_id: &seeded_stopped.snapshot_id,
            capture_timeout: Duration::from_secs(5),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome, None);
    assert!(quiescer_stopped.calls().is_empty());
    cleanup_source(&pool, &seeded_stopped).await;

    // 3. Running non-standard (`commodity`), stopping `standard`, and confidential fail fast.
    for (state, desired, tier, profile) in [
        ("running", "started", "standard", "commodity"),
        ("running", "stopped", "standard", "standard"),
        ("stopped", "stopped", "confidential", "confidential"),
    ] {
        let seeded = seed_source(&pool, state, desired, tier, profile, None).await;
        let runtime = FakeRuntimeDriver::default();
        let quiescer = FakeLiveQuiescer::new(DaemonSuspend::Accepted, vec![]);
        let outcome = capture_raw_with(
            &pool,
            &runtime,
            quiescer.clone(),
            RawCaptureOpts {
                placement: &placement,
                class: "linstor-snap",
                snapshot_id: &seeded.snapshot_id,
                capture_timeout: Duration::from_secs(5),
                quiesce_cfg: fast_quiesce_cfg(),
            },
        )
        .await
        .unwrap();
        assert_eq!(outcome.as_deref(), Some(FAILURE_NOT_STOPPED));
        assert!(runtime.snapshot_calls.lock().unwrap().is_empty());
        assert!(quiescer.calls().is_empty());
        cleanup_source(&pool, &seeded).await;
    }

    // 4. Older running `standard` Pod whose daemon answers CantSuspend fails
    // fast without waking or taking an unquiesced snapshot.
    let seeded_old = seed_source(&pool, "running", "started", "standard", "standard", None).await;
    let runtime_old = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        ..Default::default()
    };
    let quiescer_old = FakeLiveQuiescer::new(DaemonSuspend::CantSuspend, vec![]);
    let outcome = capture_raw_with(
        &pool,
        &runtime_old,
        quiescer_old.clone(),
        RawCaptureOpts {
            placement: &placement,
            class: "linstor-snap",
            snapshot_id: &seeded_old.snapshot_id,
            capture_timeout: Duration::from_secs(5),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome.as_deref(), Some(FAILURE_NOT_STOPPED));
    assert!(runtime_old.snapshot_calls.lock().unwrap().is_empty());
    assert!(
        !quiescer_old
            .calls()
            .iter()
            .any(|call| call.starts_with("wake "))
    );
    cleanup_source(&pool, &seeded_old).await;
}

#[test]
fn standard_snapshots_record_billed_disk_instead_of_pvc_headroom() {
    const GIB: i64 = 1 << 30;
    let standard_60 = SourceDiskSizingRow {
        runtime_profile: "standard".to_owned(),
        disk_gb: 60,
    };
    // 60 GiB standard Sandbox with 4 GiB RAM allocates a 65 GiB PVC (+5 GiB
    // hibernate headroom); snapshot records billed 60 GiB (#7157).
    assert_eq!(
        snapshot_recorded_size_bytes(Some(&standard_60), Some(65 * GIB)),
        Some(60 * GIB)
    );
    // oci-pull adds +22 GiB more headroom (87 GiB PVC); still records 60 GiB.
    assert_eq!(
        snapshot_recorded_size_bytes(Some(&standard_60), Some(87 * GIB)),
        Some(60 * GIB)
    );
    // If the source somehow grew during clearing, never record more than the
    // actual CSI restoreSize.
    let standard_100 = SourceDiskSizingRow {
        runtime_profile: "standard".to_owned(),
        disk_gb: 100,
    };
    assert_eq!(
        snapshot_recorded_size_bytes(Some(&standard_100), Some(65 * GIB)),
        Some(65 * GIB)
    );
    // Commodity snapshots have no unbilled PVC headroom and keep restoreSize.
    let commodity_60 = SourceDiskSizingRow {
        runtime_profile: "commodity".to_owned(),
        disk_gb: 60,
    };
    assert_eq!(
        snapshot_recorded_size_bytes(Some(&commodity_60), Some(65 * GIB)),
        Some(65 * GIB)
    );
    // Absent source falls back to CSI restoreSize.
    assert_eq!(
        snapshot_recorded_size_bytes(None, Some(65 * GIB)),
        Some(65 * GIB)
    );
}
