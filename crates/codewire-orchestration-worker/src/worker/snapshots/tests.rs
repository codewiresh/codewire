use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;
use tokio::sync::oneshot;

use super::quiesce::{
    LiveQuiescer, QuiesceConfig, RuntimeLogRecords, SnapshotLogBaseline,
    observed_fresh_snapshot_capture,
};
use super::*;
use crate::daemon_rpc::DaemonSuspend;
use crate::pause_records::{PauseEvent, PauseRecord, Record, StateRecord, VmState};
use crate::runtime::fake::FakeRuntimeDriver;
use crate::runtime::{Placement, VolumeIdentity};
use crate::snapshot_records::{
    CaptureFailedRecord, CapturedRecord, LiveCheckpointMetadata, Logged as SnapshotLogged,
    SnapshotRecord,
};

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
    assert_eq!(
        clearing_timeout(VolumeMode::StandardVmLiveCheckpoint, Some(80 * GIB)),
        CLEARING_TIMEOUT
    );
    assert_eq!(
        clearing_timeout(VolumeMode::StandardVmLiveCheckpoint, None),
        CLEARING_TIMEOUT
    );
    assert_eq!(
        clearing_timeout(VolumeMode::StandardVmBlock, Some(80 * GIB)),
        CLEARING_TIMEOUT
            + Duration::from_secs((80 * GIB) / BLOCK_CLEARING_PLANNED_BYTES_PER_SECOND)
    );
    assert_eq!(
        clearing_timeout(VolumeMode::StandardVmBlock, None),
        BLOCK_CLEARING_TIMEOUT_CAP
    );
    assert!(BLOCK_CLEARING_TIMEOUT_CAP < Duration::from_secs(30 * 60));
}

#[test]
fn standard_sources_record_standard_vm_mode_and_clear_on_standard() {
    assert_eq!(
        source_volume_mode(false, "standard", false),
        VolumeMode::StandardVm
    );
    assert_eq!(
        source_volume_mode(false, "standard", true),
        VolumeMode::StandardVmLiveCheckpoint
    );
    assert_eq!(
        source_volume_mode(false, "commodity", true),
        VolumeMode::Filesystem
    );
    assert_eq!(
        source_volume_mode(false, "commodity", false),
        VolumeMode::Filesystem
    );
    assert_eq!(
        source_volume_mode(true, "commodity", true),
        VolumeMode::Block
    );
    assert_eq!(
        source_volume_mode(true, "standard", false),
        VolumeMode::StandardVmBlock
    );
    assert_eq!(
        source_volume_mode(true, "standard", true),
        VolumeMode::StandardVmBlock
    );

    // Clearing mode only selects `--standard-vm-live-checkpoint` when BOTH the
    // raw snapshot label AND the persisted DB metadata agree; otherwise it
    // downgrades to full offline `--standard-vm` clearing.
    assert_eq!(
        effective_clearing_volume_mode(VolumeMode::StandardVmLiveCheckpoint, true),
        VolumeMode::StandardVmLiveCheckpoint
    );
    assert_eq!(
        effective_clearing_volume_mode(VolumeMode::StandardVmLiveCheckpoint, false),
        VolumeMode::StandardVm
    );
    assert_eq!(
        effective_clearing_volume_mode(VolumeMode::StandardVm, true),
        VolumeMode::StandardVm
    );
    assert_eq!(
        effective_clearing_volume_mode(VolumeMode::StandardVm, false),
        VolumeMode::StandardVm
    );
    assert_eq!(
        effective_clearing_volume_mode(VolumeMode::StandardVmBlock, true),
        VolumeMode::StandardVmBlock
    );
    assert_eq!(
        effective_clearing_volume_mode(VolumeMode::Block, true),
        VolumeMode::Block
    );
    assert_eq!(
        effective_clearing_volume_mode(VolumeMode::Filesystem, true),
        VolumeMode::Filesystem
    );

    // All standard VM clearing modes (offline snapshot, live checkpoint/fork,
    // raw Block) clear under `standard` with zero dependency on gVisor nodes
    // (#8110, #8023).
    assert_eq!(
        clearing_runtime_class("standard", VolumeMode::StandardVm),
        "standard"
    );
    assert_eq!(
        clearing_runtime_class("standard", VolumeMode::StandardVmLiveCheckpoint),
        "standard"
    );
    assert_eq!(
        clearing_runtime_class("standard", VolumeMode::StandardVmBlock),
        "standard"
    );
    // Non-standard restores (e.g. gVisor sandboxes on a standard-default
    // cluster) continue clearing under `gvisor`.
    assert_eq!(
        clearing_runtime_class("standard", VolumeMode::Filesystem),
        "gvisor"
    );
    assert_eq!(
        clearing_runtime_class("standard", VolumeMode::Block),
        "gvisor"
    );
    assert_eq!(
        clearing_runtime_class("gvisor", VolumeMode::Filesystem),
        "gvisor"
    );
    assert_eq!(
        clearing_runtime_class("gvisor", VolumeMode::Block),
        "gvisor"
    );
    assert_eq!(
        clearing_runtime_class("runc", VolumeMode::StandardVm),
        "runc"
    );
    assert_eq!(
        clearing_runtime_class("runc", VolumeMode::StandardVmBlock),
        "runc"
    );
    assert_eq!(clearing_runtime_class("", VolumeMode::StandardVmBlock), "");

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
        (
            "old-failed",
            &user,
            "failed",
            Some("capture_failed"),
            FAILED_REAP_AFTER_HOURS * 60 + 5,
        ),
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
        ("old-failed", "deleting"),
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
        snapshot_pause_wait_timeout: Duration::from_millis(250),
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
    log_reads: Mutex<VecDeque<Result<RuntimeLogRecords, String>>>,
    suspend_answer: Mutex<DaemonSuspend>,
}

impl FakeLiveQuiescer {
    fn new(suspend_answer: DaemonSuspend, pause_reads: Vec<Vec<Record>>) -> Arc<Self> {
        let log_reads = pause_reads
            .into_iter()
            .map(|pause| {
                Ok(RuntimeLogRecords {
                    pause,
                    snapshot: Vec::new(),
                })
            })
            .collect();
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            log_reads: Mutex::new(log_reads),
            suspend_answer: Mutex::new(suspend_answer),
        })
    }

    fn with_logs(suspend_answer: DaemonSuspend, log_reads: Vec<RuntimeLogRecords>) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            log_reads: Mutex::new(log_reads.into_iter().map(Ok).collect()),
            suspend_answer: Mutex::new(suspend_answer),
        })
    }

    fn with_log_results(
        suspend_answer: DaemonSuspend,
        log_reads: Vec<Result<RuntimeLogRecords, String>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            log_reads: Mutex::new(log_reads.into()),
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

    async fn read_runtime_log_records(
        &self,
        _namespace: &str,
        _pod_name: &str,
    ) -> anyhow::Result<RuntimeLogRecords> {
        let mut reads = self.log_reads.lock().unwrap();
        let next = if reads.len() > 1 {
            reads.pop_front().expect("more than one read")
        } else {
            reads
                .front()
                .cloned()
                .unwrap_or_else(|| Ok(RuntimeLogRecords::default()))
        };
        next.map_err(anyhow::Error::msg)
    }

    async fn ask_suspend(
        &self,
        namespace: &str,
        environment_id: &str,
        capture_memory: bool,
    ) -> anyhow::Result<DaemonSuspend> {
        let answer = *self.suspend_answer.lock().unwrap();
        self.calls.lock().unwrap().push(format!(
            "suspend {namespace} {environment_id} capture_memory={capture_memory} {answer:?}"
        ));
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
    suspended_at: Option<OffsetDateTime>,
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
            format!(
                "suspend sandboxes {} capture_memory=false Accepted",
                seeded.env_id
            ),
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
            format!(
                "suspend sandboxes {} capture_memory=false Accepted",
                seeded.env_id
            ),
            format!("wake sandboxes {}", seeded.env_id),
            format!("notify-relay {}", seeded.env_id),
        ]
    );
    let suspended_at: Option<OffsetDateTime> =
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
    let paused_at =
        codewire_orchestration_core::time_util::from_unix_timestamp_millis(1_764_500_000_000)
            .unwrap();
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
    let kept_suspended_at: Option<OffsetDateTime> =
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

fn sample_captured_record(generation: u64, at_unix_ms: u64) -> CapturedRecord {
    CapturedRecord {
        restore_generation: generation,
        vmm_sha256: "a".repeat(64),
        runtime_image_digest: format!("sha256:{}", "b".repeat(64)),
        image_disk_id: "c".repeat(64),
        build_id: "d".repeat(32),
        config_sha256: "e".repeat(64),
        state_sha256: "f".repeat(64),
        memory_bytes: 4_294_967_296,
        at_unix_ms,
        verified_clean: false,
    }
}

#[test]
fn observed_fresh_snapshot_capture_requires_fresh_matching_generation_record() {
    let prior = SnapshotLogged {
        at_unix_ms: 1_000,
        record: SnapshotRecord::Captured(sample_captured_record(1, 1_000)),
    };
    let fresh_ok = SnapshotLogged {
        at_unix_ms: 2_000,
        record: SnapshotRecord::Captured(sample_captured_record(1, 2_000)),
    };
    let fresh_failed = SnapshotLogged {
        at_unix_ms: 2_500,
        record: SnapshotRecord::CaptureFailed(CaptureFailedRecord {
            reason: "capture-timed-out".to_owned(),
            at_unix_ms: 2_500,
        }),
    };

    // Baseline empty: fresh matching captured record succeeds.
    assert!(
        observed_fresh_snapshot_capture(
            std::slice::from_ref(&fresh_ok),
            &SnapshotLogBaseline::default(),
            1
        )
        .is_some()
    );
    // Generation mismatch fails closed.
    assert!(
        observed_fresh_snapshot_capture(
            std::slice::from_ref(&fresh_ok),
            &SnapshotLogBaseline::default(),
            2
        )
        .is_none()
    );
    // Prior record already in baseline must NOT be reused when no new line appeared.
    let base = SnapshotLogBaseline::from_entries(std::slice::from_ref(&prior));
    assert!(observed_fresh_snapshot_capture(std::slice::from_ref(&prior), &base, 1).is_none());
    // New captured record after baseline succeeds.
    assert_eq!(
        observed_fresh_snapshot_capture(&[prior.clone(), fresh_ok.clone()], &base, 1),
        Some(sample_captured_record(1, 2_000))
    );
    // New capture-failed record after baseline returns None.
    assert!(observed_fresh_snapshot_capture(&[prior, fresh_ok, fresh_failed], &base, 1).is_none());
}

async fn attach_live_binding(pool: &PgPool, env_id: &str, interception: Option<bool>) {
    let pod_uid = uuid::Uuid::new_v4().to_string();
    let claim_uid = uuid::Uuid::new_v4().to_string();
    let sandbox_uid = uuid::Uuid::new_v4().to_string();
    let pvc_uid = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO sandbox_workspace_bindings
           (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid,
            workspace_pvc_uid, operation_generation, managed_credential_clients,
            credential_scope, interception)
         VALUES ($1, $2, 'sandboxes', 'pod-live', $3, $4, $5, 1, '', 'pod', $6)",
    )
    .bind(&pod_uid)
    .bind(env_id)
    .bind(&claim_uid)
    .bind(&sandbox_uid)
    .bind(&pvc_uid)
    .bind(interception)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE sandbox_environment_backend
            SET pod_uid = $2, bound_at = now()
          WHERE environment_id = $1",
    )
    .bind(env_id)
    .bind(&pod_uid)
    .execute(pool)
    .await
    .unwrap();
}

/// Live `standard` snapshot capture gates `capture_memory = true`,
/// `StandardVmLiveCheckpoint`, and persisted `live_checkpoint_record` strictly
/// on BOTH `interception == true` AND host-observed `vm-snapshot-record
/// {"event":"captured"}` (#7242, #4002).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_live_snapshot_checkpoint_requires_interception_and_host_captured_record() {
    let pool = connect_test_db().await;
    let placement = Placement::new("sandboxes");
    let running_0 = Record::State(StateRecord {
        generation: 3,
        sequence: 0,
        state: VmState::Running,
        since_unix_ms: 1_000,
    });
    let paused_1 = Record::Pause(PauseRecord {
        event: PauseEvent::Paused,
        generation: 3,
        sequence: 1,
        at_unix_ms: 2_000,
    });

    // 1. Live `standard` + interception=true + host-observed `captured` ->
    // sends capture_memory=true, labels StandardVmLiveCheckpoint, persists metadata, wakes VM.
    let seeded_ok = seed_source(&pool, "running", "started", "standard", "standard", None).await;
    sqlx::query("UPDATE environments SET cpu_millicores = 2000, memory_mb = 4096 WHERE id = $1")
        .bind(&seeded_ok.env_id)
        .execute(&pool)
        .await
        .unwrap();
    attach_live_binding(&pool, &seeded_ok.env_id, Some(true)).await;
    let runtime_ok = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        raw_size: Some("20Gi".to_owned()).into(),
        ..Default::default()
    };
    let captured_entry = SnapshotLogged {
        at_unix_ms: 1_900,
        record: SnapshotRecord::Captured(sample_captured_record(3, 1_900)),
    };
    let quiescer_ok = FakeLiveQuiescer::with_logs(
        DaemonSuspend::Accepted,
        vec![
            RuntimeLogRecords {
                pause: vec![running_0],
                snapshot: vec![],
            },
            RuntimeLogRecords {
                pause: vec![running_0, paused_1],
                snapshot: vec![captured_entry.clone()],
            },
        ],
    );
    let outcome = capture_raw_with(
        &pool,
        &runtime_ok,
        quiescer_ok.clone(),
        RawCaptureOpts {
            placement: &placement,
            class: "linstor-snap",
            snapshot_id: &seeded_ok.snapshot_id,
            capture_timeout: LIVE_SNAPSHOT_CAPTURE_TIMEOUT,
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome, None);
    let wait_timeouts = runtime_ok.wait_snapshot_timeouts.lock().unwrap().clone();
    assert_eq!(wait_timeouts.len(), 1);
    assert_eq!(wait_timeouts[0].0, CaptureStage::Raw);
    assert!(
        wait_timeouts[0].1 > EXTERNAL_MUTATION_TIMEOUT
            && wait_timeouts[0].1 <= LIVE_SNAPSHOT_CAPTURE_TIMEOUT,
        "raw wait_snapshot timeout must not clamp to EXTERNAL_MUTATION_TIMEOUT: {:?}",
        wait_timeouts[0].1
    );
    assert_eq!(
        *runtime_ok.snapshot_calls.lock().unwrap(),
        vec![
            format!(
                "raw {} StandardVmLiveCheckpoint linstor-snap",
                seeded_ok.snapshot_id
            ),
            format!("wait {} Raw", seeded_ok.snapshot_id),
        ]
    );
    assert!(quiescer_ok.calls().contains(&format!(
        "suspend sandboxes {} capture_memory=true Accepted",
        seeded_ok.env_id
    )));
    assert!(
        quiescer_ok
            .calls()
            .contains(&format!("wake sandboxes {}", seeded_ok.env_id))
    );
    let stored: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT live_checkpoint_record FROM hosted_snapshots WHERE id = $1")
            .bind(&seeded_ok.snapshot_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let parsed = stored
        .as_ref()
        .and_then(LiveCheckpointMetadata::from_metadata_json)
        .expect("live_checkpoint_record must be persisted and valid");
    assert_eq!(parsed.restore_generation, 3);
    assert_eq!(parsed.vcpu_count, 2);
    assert_eq!(parsed.memory_mib, 4096);
    cleanup_source(&pool, &seeded_ok).await;

    // 2. Live `standard` + interception=false -> capture_memory=false, StandardVm, NULL metadata.
    let seeded_no_int =
        seed_source(&pool, "running", "started", "standard", "standard", None).await;
    attach_live_binding(&pool, &seeded_no_int.env_id, Some(false)).await;
    let runtime_no_int = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        raw_size: Some("20Gi".to_owned()).into(),
        ..Default::default()
    };
    let quiescer_no_int = FakeLiveQuiescer::new(
        DaemonSuspend::Accepted,
        vec![vec![running_0], vec![running_0, paused_1]],
    );
    capture_raw_with(
        &pool,
        &runtime_no_int,
        quiescer_no_int.clone(),
        RawCaptureOpts {
            placement: &placement,
            class: "linstor-snap",
            snapshot_id: &seeded_no_int.snapshot_id,
            capture_timeout: Duration::from_secs(5),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        *runtime_no_int.snapshot_calls.lock().unwrap(),
        vec![
            format!("raw {} StandardVm linstor-snap", seeded_no_int.snapshot_id),
            format!("wait {} Raw", seeded_no_int.snapshot_id),
        ]
    );
    assert!(quiescer_no_int.calls().contains(&format!(
        "suspend sandboxes {} capture_memory=false Accepted",
        seeded_no_int.env_id
    )));
    let stored_no_int: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT live_checkpoint_record FROM hosted_snapshots WHERE id = $1")
            .bind(&seeded_no_int.snapshot_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(stored_no_int.is_none());
    cleanup_source(&pool, &seeded_no_int).await;

    // 3. Live `standard` + interception=true + `capture-failed` -> falls back to
    // StandardVm offline clearing and keeps live_checkpoint_record NULL.
    let seeded_fail = seed_source(&pool, "running", "started", "standard", "standard", None).await;
    attach_live_binding(&pool, &seeded_fail.env_id, Some(true)).await;
    let runtime_fail = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        raw_size: Some("20Gi".to_owned()).into(),
        ..Default::default()
    };
    let failed_entry = SnapshotLogged {
        at_unix_ms: 1_900,
        record: SnapshotRecord::CaptureFailed(CaptureFailedRecord {
            reason: "capture-failed".to_owned(),
            at_unix_ms: 1_900,
        }),
    };
    let quiescer_fail = FakeLiveQuiescer::with_logs(
        DaemonSuspend::Accepted,
        vec![
            RuntimeLogRecords {
                pause: vec![running_0],
                snapshot: vec![],
            },
            RuntimeLogRecords {
                pause: vec![running_0, paused_1],
                snapshot: vec![failed_entry],
            },
        ],
    );
    capture_raw_with(
        &pool,
        &runtime_fail,
        quiescer_fail.clone(),
        RawCaptureOpts {
            placement: &placement,
            class: "linstor-snap",
            snapshot_id: &seeded_fail.snapshot_id,
            capture_timeout: Duration::from_secs(5),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        *runtime_fail.snapshot_calls.lock().unwrap(),
        vec![
            format!("raw {} StandardVm linstor-snap", seeded_fail.snapshot_id),
            format!("wait {} Raw", seeded_fail.snapshot_id),
        ]
    );
    let stored_fail: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT live_checkpoint_record FROM hosted_snapshots WHERE id = $1")
            .bind(&seeded_fail.snapshot_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(stored_fail.is_none());
    cleanup_source(&pool, &seeded_fail).await;

    // 4. Retry where the raw VolumeSnapshot already existed (HTTP 409) clears
    // live_checkpoint_record = NULL so attempt 2's checkpoint metadata can
    // never drift from attempt 1's on-disk VolumeSnapshot.
    let seeded_retry = seed_source(&pool, "running", "started", "standard", "standard", None).await;
    attach_live_binding(&pool, &seeded_retry.env_id, Some(true)).await;
    let runtime_retry = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        raw_size: Some("20Gi".to_owned()).into(),
        raw_snapshot_already_exists: true.into(),
        ..Default::default()
    };
    let quiescer_retry = FakeLiveQuiescer::with_logs(
        DaemonSuspend::Accepted,
        vec![
            RuntimeLogRecords {
                pause: vec![running_0],
                snapshot: vec![],
            },
            RuntimeLogRecords {
                pause: vec![running_0, paused_1],
                snapshot: vec![captured_entry.clone()],
            },
        ],
    );
    capture_raw_with(
        &pool,
        &runtime_retry,
        quiescer_retry.clone(),
        RawCaptureOpts {
            placement: &placement,
            class: "linstor-snap",
            snapshot_id: &seeded_retry.snapshot_id,
            capture_timeout: Duration::from_secs(5),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .unwrap();
    let stored_retry: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT live_checkpoint_record FROM hosted_snapshots WHERE id = $1")
            .bind(&seeded_retry.snapshot_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        stored_retry.is_none(),
        "AlreadyExists retry must leave live_checkpoint_record NULL to prevent drift"
    );
    cleanup_source(&pool, &seeded_retry).await;

    // 5. Live `standard` raw-block VM + interception=true + verified_clean=true ->
    // direct-keep VolumeSnapshot and persisted live_checkpoint_record (#8177).
    let seeded_blk = seed_source(&pool, "running", "started", "standard", "standard", None).await;
    attach_live_binding(&pool, &seeded_blk.env_id, Some(true)).await;
    let mut blk_vol = standard_volume();
    blk_vol.raw_block = true;
    let runtime_blk = FakeRuntimeDriver {
        volume_identity: Some(blk_vol).into(),
        kept_size: Some("20Gi".to_owned()).into(),
        ..Default::default()
    };
    let mut verified_entry = captured_entry.clone();
    if let SnapshotRecord::Captured(ref mut rec) = verified_entry.record {
        rec.verified_clean = true;
    }
    let quiescer_blk = FakeLiveQuiescer::with_logs(
        DaemonSuspend::Accepted,
        vec![
            RuntimeLogRecords {
                pause: vec![running_0],
                snapshot: vec![],
            },
            RuntimeLogRecords {
                pause: vec![running_0, paused_1],
                snapshot: vec![verified_entry],
            },
        ],
    );
    capture_raw_with(
        &pool,
        &runtime_blk,
        quiescer_blk.clone(),
        RawCaptureOpts {
            placement: &placement,
            class: "linstor-snap",
            snapshot_id: &seeded_blk.snapshot_id,
            capture_timeout: Duration::from_secs(5),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        *runtime_blk.snapshot_calls.lock().unwrap(),
        vec![
            format!("direct-keep {} linstor-snap", seeded_blk.snapshot_id),
            format!("wait {} Kept", seeded_blk.snapshot_id),
        ]
    );
    let stored_blk: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT live_checkpoint_record FROM hosted_snapshots WHERE id = $1")
            .bind(&seeded_blk.snapshot_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let parsed_blk = stored_blk
        .as_ref()
        .and_then(LiveCheckpointMetadata::from_metadata_json)
        .expect("raw-block standard live snapshot must persist live_checkpoint_record");
    assert_eq!(parsed_blk.restore_generation, 3);
    cleanup_source(&pool, &seeded_blk).await;
}

#[tokio::test]
async fn quiesce_source_disables_capture_memory_and_refuses_stale_snapshot_on_baseline_log_error() {
    use crate::pause_records::{PauseEvent, PauseRecord};
    use crate::snapshot_records::{Logged as SnapshotLogged, SnapshotRecord};

    let paused_1 = Record::Pause(PauseRecord {
        event: PauseEvent::Paused,
        generation: 1,
        sequence: 1,
        at_unix_ms: 2_000,
    });
    let stale_captured = SnapshotLogged {
        at_unix_ms: 1_500,
        record: SnapshotRecord::Captured(CapturedRecord {
            restore_generation: 1,
            vmm_sha256: "a".repeat(64),
            runtime_image_digest: format!("sha256:{}", "b".repeat(64)),
            image_disk_id: "c".repeat(64),
            build_id: "d".repeat(32),
            config_sha256: "e".repeat(64),
            state_sha256: "f".repeat(64),
            memory_bytes: 4_294_967_296,
            at_unix_ms: 1_500,
            verified_clean: false,
        }),
    };
    let quiescer = FakeLiveQuiescer::with_log_results(
        DaemonSuspend::Accepted,
        vec![
            Err("transient kube-apiserver log read error".to_owned()),
            Ok(RuntimeLogRecords {
                pause: vec![paused_1],
                snapshot: vec![stale_captured],
            }),
        ],
    );
    let mut resume_guard = ResumeGuard::disarmed(
        quiescer.clone(),
        "snap-baseline-err".to_owned(),
        "env-baseline-err".to_owned(),
        fast_quiesce_cfg(),
    );
    let mut relay_notified = false;
    let outcome = quiesce_source(
        &*quiescer,
        CaptureMode::RunningActive,
        QuiesceTarget {
            namespace: "sandboxes",
            environment_id: "env-baseline-err",
            known_pod_name: "pod-1",
            source_interception: true,
        },
        fast_quiesce_cfg(),
        &mut resume_guard,
        &mut relay_notified,
    )
    .await
    .unwrap();
    resume_guard.resume_now().await.unwrap();
    assert!(matches!(
        outcome,
        QuiesceOutcome::Proceed { captured: None }
    ));
    assert!(
        quiescer.calls().contains(
            &"suspend sandboxes env-baseline-err capture_memory=false Accepted".to_owned()
        )
    );
}

#[test]
fn raw_snapshot_wait_uses_remaining_capture_timeout_beyond_external_mutation_timeout() {
    let after_vm_dump =
        raw_snapshot_wait_timeout(LIVE_SNAPSHOT_CAPTURE_TIMEOUT, Duration::from_secs(37));
    assert!(
        after_vm_dump > EXTERNAL_MUTATION_TIMEOUT && after_vm_dump < LIVE_SNAPSHOT_CAPTURE_TIMEOUT,
        "expected remaining budget > {EXTERNAL_MUTATION_TIMEOUT:?}, got {after_vm_dump:?}"
    );
    assert_eq!(after_vm_dump, Duration::from_secs(143));
    assert_eq!(
        raw_snapshot_wait_timeout(LIVE_SNAPSHOT_CAPTURE_TIMEOUT, LIVE_SNAPSHOT_CAPTURE_TIMEOUT),
        Duration::ZERO
    );
    assert_eq!(
        raw_snapshot_wait_timeout(
            LIVE_SNAPSHOT_CAPTURE_TIMEOUT,
            LIVE_SNAPSHOT_CAPTURE_TIMEOUT + Duration::from_secs(5),
        ),
        Duration::ZERO
    );
    // Worst-case pause wait still leaves more than EXTERNAL_MUTATION_TIMEOUT for CSI flush.
    let quiesce_defaults = QuiesceConfig::default();
    assert!(
        raw_snapshot_wait_timeout(
            LIVE_SNAPSHOT_CAPTURE_TIMEOUT,
            quiesce_defaults.snapshot_pause_wait_timeout,
        ) > EXTERNAL_MUTATION_TIMEOUT
    );
    assert!(quiesce_defaults.wake_attempt_timeout >= Duration::from_secs(15));
}

/// Already VM-paused (`suspended_at IS NOT NULL`) intercepted `standard` Sandbox
/// (#6819): briefly wakes to capture a verified live Cloud Hypervisor
/// `vm.snapshot` checkpoint, persists `live_checkpoint_record`, and stays
/// VM-paused with `suspended_at` preserved intact.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_live_snapshot_suspended_intercepted_standard_captures_live_checkpoint_and_stays_paused()
{
    use crate::pause_records::{PauseEvent, PauseRecord, StateRecord};
    use crate::snapshot_records::{Logged as SnapshotLogged, SnapshotRecord};

    let pool = connect_test_db().await;
    let placement = Placement::new("sandboxes");
    let paused_at =
        codewire_orchestration_core::time_util::from_unix_timestamp_millis(1_764_500_000_000)
            .unwrap();
    let seeded = seed_source(
        &pool,
        "running",
        "started",
        "standard",
        "standard",
        Some(paused_at),
    )
    .await;
    attach_live_binding(&pool, &seeded.env_id, Some(true)).await;

    let prior_paused = Record::State(StateRecord {
        generation: 1,
        sequence: 3,
        state: VmState::Paused,
        since_unix_ms: 1_764_500_000_000,
    });
    let fresh_paused = Record::Pause(PauseRecord {
        event: PauseEvent::Paused,
        generation: 1,
        sequence: 5,
        at_unix_ms: 1_764_500_005_000,
    });
    let captured_entry = SnapshotLogged {
        at_unix_ms: 1_764_500_004_900,
        record: SnapshotRecord::Captured(CapturedRecord {
            restore_generation: 1,
            vmm_sha256: "a".repeat(64),
            runtime_image_digest: format!("sha256:{}", "b".repeat(64)),
            image_disk_id: "c".repeat(64),
            build_id: "d".repeat(32),
            config_sha256: "e".repeat(64),
            state_sha256: "f".repeat(64),
            memory_bytes: 4_294_967_296,
            at_unix_ms: 1_764_500_004_900,
            verified_clean: false,
        }),
    };
    let runtime = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        raw_size: Some("20Gi".to_owned()).into(),
        ..Default::default()
    };
    let quiescer = FakeLiveQuiescer::with_logs(
        DaemonSuspend::Accepted,
        vec![
            // 1. wait_for_existing_pause
            RuntimeLogRecords {
                pause: vec![prior_paused],
                snapshot: vec![],
            },
            // 2. baseline read inside quiesce_suspended_for_live_checkpoint
            RuntimeLogRecords {
                pause: vec![prior_paused],
                snapshot: vec![],
            },
            // 3. wait_for_fresh_pause after wake + suspend(capture_memory=true)
            RuntimeLogRecords {
                pause: vec![prior_paused, fresh_paused],
                snapshot: vec![captured_entry],
            },
        ],
    );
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
    assert_eq!(outcome, None);
    assert_eq!(
        quiescer.calls(),
        vec![
            format!("notify-relay {}", seeded.env_id),
            format!("wake sandboxes {}", seeded.env_id),
            format!(
                "suspend sandboxes {} capture_memory=true Accepted",
                seeded.env_id
            ),
            format!("notify-relay {}", seeded.env_id),
        ],
        "suspended intercepted capture must wake once, re-suspend with capture_memory=true, and stay paused"
    );
    assert_eq!(
        *runtime.snapshot_calls.lock().unwrap(),
        vec![
            format!(
                "raw {} StandardVmLiveCheckpoint linstor-snap",
                seeded.snapshot_id
            ),
            format!("wait {} Raw", seeded.snapshot_id),
        ]
    );
    let stored: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT live_checkpoint_record FROM hosted_snapshots WHERE id = $1")
            .bind(&seeded.snapshot_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let parsed = LiveCheckpointMetadata::from_metadata_json(
        stored
            .as_ref()
            .expect("suspended intercepted live snapshot must persist live_checkpoint_record"),
    )
    .expect("stored live_checkpoint_record must be valid");
    assert_eq!(parsed.restore_generation, 1);
    assert_eq!(parsed.memory_bytes, 4_294_967_296);

    let kept_suspended_at: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT suspended_at FROM environments WHERE id = $1")
            .bind(&seeded.env_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(kept_suspended_at, Some(paused_at));
    cleanup_source(&pool, &seeded).await;
}

/// If a suspended intercepted source fails to re-suspend after waking for live
/// capture, `ResumeGuard` stays armed for `Repark` and executes plain
/// `Suspend(capture_memory=false)` outside `capture_timeout` so the Sandbox is
/// never stranded awake (#6819).
#[tokio::test]
async fn quiesce_source_reparks_suspended_source_when_live_capture_suspend_fails() {
    use crate::pause_records::StateRecord;

    let paused_at =
        codewire_orchestration_core::time_util::from_unix_timestamp_millis(1_764_500_000_000)
            .unwrap();
    let prior_paused = Record::State(StateRecord {
        generation: 1,
        sequence: 3,
        state: VmState::Paused,
        since_unix_ms: 1_764_500_000_000,
    });
    let quiescer = FakeLiveQuiescer::with_logs(
        DaemonSuspend::NotAccepted,
        vec![
            RuntimeLogRecords {
                pause: vec![prior_paused],
                snapshot: vec![],
            },
            RuntimeLogRecords {
                pause: vec![prior_paused],
                snapshot: vec![],
            },
        ],
    );
    let mut resume_guard = ResumeGuard::disarmed(
        quiescer.clone(),
        "snap-suspended-repark".to_owned(),
        "env-suspended-repark".to_owned(),
        fast_quiesce_cfg(),
    );
    let mut relay_notified = false;
    let err = quiesce_source(
        &*quiescer,
        CaptureMode::RunningAlreadyPaused {
            suspended_at: paused_at,
        },
        QuiesceTarget {
            namespace: "sandboxes",
            environment_id: "env-suspended-repark",
            known_pod_name: "pod-1",
            source_interception: true,
        },
        fast_quiesce_cfg(),
        &mut resume_guard,
        &mut relay_notified,
    )
    .await
    .err()
    .expect("NotAccepted re-suspend must return an error");
    assert!(err.to_string().contains("re-suspend"), "{err}");
    // Repark runs through the guard outside `capture_timeout`.
    *quiescer.suspend_answer.lock().unwrap() = DaemonSuspend::Accepted;
    resume_guard
        .resume_now()
        .await
        .expect("repark guard must succeed with plain suspend");
    assert!(
        quiescer.calls().iter().any(|call| {
            call == "suspend sandboxes env-suspended-repark capture_memory=false Accepted"
        }),
        "must attempt plain re-suspend via ResumeGuard after waking: {:?}",
        quiescer.calls()
    );
}

/// If the runtime log window rotates between `wait_for_existing_pause` and the
/// baseline read so `latest_pause_state` is `None`, suspended capture falls
/// back to disk-only without waking the VM or arming repark (#6819).
#[tokio::test]
async fn quiesce_suspended_falls_back_to_disk_only_when_pause_baseline_is_missing() {
    use crate::pause_records::StateRecord;

    let paused_at =
        codewire_orchestration_core::time_util::from_unix_timestamp_millis(1_764_500_000_000)
            .unwrap();
    let prior_paused = Record::State(StateRecord {
        generation: 1,
        sequence: 3,
        state: VmState::Paused,
        since_unix_ms: 1_764_500_000_000,
    });
    let quiescer = FakeLiveQuiescer::with_logs(
        DaemonSuspend::Accepted,
        vec![
            RuntimeLogRecords {
                pause: vec![prior_paused],
                snapshot: vec![],
            },
            // Log rotated before baseline read.
            RuntimeLogRecords {
                pause: vec![],
                snapshot: vec![],
            },
        ],
    );
    let mut resume_guard = ResumeGuard::disarmed(
        quiescer.clone(),
        "snap-suspended-missing-baseline".to_owned(),
        "env-suspended-missing-baseline".to_owned(),
        fast_quiesce_cfg(),
    );
    let mut relay_notified = false;
    let outcome = quiesce_source(
        &*quiescer,
        CaptureMode::RunningAlreadyPaused {
            suspended_at: paused_at,
        },
        QuiesceTarget {
            namespace: "sandboxes",
            environment_id: "env-suspended-missing-baseline",
            known_pod_name: "pod-1",
            source_interception: true,
        },
        fast_quiesce_cfg(),
        &mut resume_guard,
        &mut relay_notified,
    )
    .await
    .expect("missing baseline should fall back to disk-only");
    assert!(matches!(
        outcome,
        QuiesceOutcome::Proceed { captured: None }
    ));
    assert!(!relay_notified);
    resume_guard.resume_now().await.unwrap();
    assert!(
        quiescer.calls().is_empty(),
        "must not wake or re-suspend when falling back to disk-only: {:?}",
        quiescer.calls()
    );
}

/// If `capture_timeout` expires after `wake_vm` during a suspended live
/// snapshot capture (e.g. while waiting for `vm.snapshot` + fresh pause),
/// `ResumeGuard` still executes plain `Suspend(capture_memory=false)` outside
/// `capture_timeout` so the previously suspended VM is not stranded awake
/// under `suspended_at IS NOT NULL` (#6819).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_live_snapshot_suspended_reparks_vm_outside_capture_timeout_on_timeout_after_wake() {
    use crate::pause_records::StateRecord;

    let pool = connect_test_db().await;
    let paused_at =
        codewire_orchestration_core::time_util::from_unix_timestamp_millis(1_764_500_000_000)
            .unwrap();
    let seeded = seed_source(
        &pool,
        "running",
        "started",
        "standard",
        "standard",
        Some(paused_at),
    )
    .await;
    attach_live_binding(&pool, &seeded.env_id, Some(true)).await;

    let runtime = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        raw_size: Some("20Gi".to_owned()).into(),
        ..Default::default()
    };
    let prior_paused = Record::State(StateRecord {
        generation: 1,
        sequence: 3,
        state: VmState::Paused,
        since_unix_ms: 1_764_500_000_000,
    });
    // Never emits a fresh pause record (> sequence 3), so `wait_for_fresh_pause`
    // stalls until `capture_timeout` (2 s — generous headroom for Postgres setup
    // under CI load) fires after `wake_vm` + `ask_suspend(true)`.
    let quiescer = FakeLiveQuiescer::with_logs(
        DaemonSuspend::Accepted,
        vec![RuntimeLogRecords {
            pause: vec![prior_paused],
            snapshot: vec![],
        }],
    );
    let mut cfg = fast_quiesce_cfg();
    cfg.snapshot_pause_wait_timeout = Duration::from_secs(10);
    cfg.pause_poll_interval = Duration::from_millis(50);
    let placement = Placement::new("sandboxes");
    let err = capture_raw_with(
        &pool,
        &runtime,
        quiescer.clone(),
        RawCaptureOpts {
            placement: &placement,
            class: "linstor-snap",
            snapshot_id: &seeded.snapshot_id,
            capture_timeout: Duration::from_secs(2),
            quiesce_cfg: cfg,
        },
    )
    .await
    .expect_err("capture_timeout must abort stalled wait_for_fresh_pause");
    assert!(err.to_string().contains("not taken in time"), "{err}");

    let calls = quiescer.calls();
    let wake_idx = calls
        .iter()
        .position(|c| c == &format!("wake sandboxes {}", seeded.env_id))
        .unwrap_or_else(|| panic!("expected wake call: {calls:?}"));
    let live_suspend_idx = calls
        .iter()
        .position(|c| {
            c == &format!(
                "suspend sandboxes {} capture_memory=true Accepted",
                seeded.env_id
            )
        })
        .unwrap_or_else(|| panic!("expected live capture suspend call: {calls:?}"));
    let repark_idx = calls
        .iter()
        .position(|c| {
            c == &format!(
                "suspend sandboxes {} capture_memory=false Accepted",
                seeded.env_id
            )
        })
        .unwrap_or_else(|| panic!("expected plain repark outside capture_timeout: {calls:?}"));
    assert!(
        wake_idx < live_suspend_idx && live_suspend_idx < repark_idx,
        "repark must run after wake and live suspend timeout: {calls:?}"
    );
    let kept_suspended_at: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT suspended_at FROM environments WHERE id = $1")
            .bind(&seeded.env_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(kept_suspended_at, Some(paused_at));
    cleanup_source(&pool, &seeded).await;
}

/// Regression test (#6819): while a suspended `standard` Sandbox holds its
/// per-Sandbox sleep lock (e.g. during a suspended live snapshot capture that
/// briefly wakes the VM for `vm.snapshot` longer than `WAKE_DEADLINE`),
/// `idle_suspend::check_marked` must skip it rather than racing to mark
/// `WAKE_NOT_REPORTED`.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_check_marked_skips_sandbox_while_sleep_lock_is_held() {
    use crate::worker::idle_suspend::{
        Marked, WAKE_NOT_REPORTED, check_marked_with_for_test, marked,
    };

    let pool = connect_test_db().await;
    let paused_at = OffsetDateTime::now_utc() - time::Duration::minutes(10);
    let seeded = seed_source(
        &pool,
        "running",
        "started",
        "standard",
        "standard",
        Some(paused_at),
    )
    .await;

    // Emit a resumed record 90 s ago (> WAKE_DEADLINE = 60 s) so an unlocked
    // check transitions the Sandbox to state = 'error' (WAKE_NOT_REPORTED).
    let resumed_at = OffsetDateTime::now_utc() - time::Duration::seconds(90);
    let resumed_at_ms =
        u64::try_from(codewire_orchestration_core::time_util::unix_timestamp_millis(resumed_at))
            .expect("positive unix ms");
    let resumed_at_rfc3339 = codewire_orchestration_core::time_util::format_rfc3339(resumed_at);
    let runtime = FakeRuntimeDriver::default();
    *runtime.runtime_log.lock().expect("lock runtime_log") = Some(Ok(format!(
        "{resumed_at_rfc3339} {}{{\"event\":\"resumed\",\"generation\":1,\"sequence\":2,\"at_unix_ms\":{resumed_at_ms}}}\n",
        crate::pause_records::RECORD_MARKER
    )
    .into_bytes()));

    let rows: Vec<Marked> = marked(&pool)
        .await
        .expect("query marked")
        .into_iter()
        .filter(|row| row.id == seeded.env_id)
        .collect();
    assert_eq!(rows.len(), 1);

    // 1. While sleep_lock is held, check_marked must skip this Sandbox.
    let sleep_lock = crate::sleep_lock::lock_environment_sleep(&pool, &seeded.env_id)
        .await
        .expect("acquire sleep lock");
    check_marked_with_for_test(&pool, &runtime, rows.clone()).await;

    let (state_locked, error_locked): (String, Option<String>) =
        sqlx::query_as("SELECT state, error_reason FROM environments WHERE id = $1")
            .bind(&seeded.env_id)
            .fetch_one(&pool)
            .await
            .expect("query state while locked");
    assert_eq!(
        state_locked, "running",
        "check_marked must skip a Sandbox while its sleep_lock is held"
    );
    assert!(error_locked.is_none());

    // 2. Once sleep_lock is released, the same check observes WAKE_NOT_REPORTED.
    sleep_lock.release().await;
    check_marked_with_for_test(&pool, &runtime, rows).await;

    let (state_unlocked, error_unlocked): (String, Option<String>) =
        sqlx::query_as("SELECT state, error_reason FROM environments WHERE id = $1")
            .bind(&seeded.env_id)
            .fetch_one(&pool)
            .await
            .expect("query state after unlock");
    assert_eq!(state_unlocked, "error");
    assert_eq!(error_unlocked.as_deref(), Some(WAKE_NOT_REPORTED));

    cleanup_source(&pool, &seeded).await;
}

/// Hosted checkpoint capture on a running intercepted `standard` Sandbox takes
/// a `CaptureKind::Checkpoint` (`cw-ckpt-*`) raw snapshot in
/// `StandardVmLiveCheckpoint` mode, persists `live_checkpoint_record`, resumes
/// the source VM, and transitions the row to `ready` in `keep_cleared` (#6819).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_checkpoint_capture_persists_live_metadata_and_keep_cleared_sets_ready() {
    use crate::worker::checkpoints::{RawCheckpointOpts, capture_raw_with, keep_cleared};

    let pool = connect_test_db().await;
    let seeded = seed_source(&pool, "running", "started", "standard", "standard", None).await;
    attach_live_binding(&pool, &seeded.env_id, Some(true)).await;
    let checkpoint_id = format!("ckpt-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_checkpoints
           (id, org_id, environment_id, created_by, name, state)
         VALUES ($1, $2, $3, $4, 'before-refactor', 'capturing')",
    )
    .bind(&checkpoint_id)
    .bind(&seeded.org_id)
    .bind(&seeded.env_id)
    .bind(&seeded.user_id)
    .execute(&pool)
    .await
    .unwrap();

    let runtime = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        raw_size: Some("20Gi".to_owned()).into(),
        kept_size: Some("20Gi".to_owned()).into(),
        ..Default::default()
    };
    let captured = sample_captured_record(1, 2_000);
    let quiescer = FakeLiveQuiescer::with_logs(
        DaemonSuspend::Accepted,
        vec![
            RuntimeLogRecords::default(),
            RuntimeLogRecords {
                pause: vec![Record::Pause(PauseRecord {
                    event: PauseEvent::Paused,
                    generation: 1,
                    sequence: 1,
                    at_unix_ms: 2_000,
                })],
                snapshot: vec![SnapshotLogged {
                    at_unix_ms: 2_000,
                    record: SnapshotRecord::Captured(captured.clone()),
                }],
            },
        ],
    );
    let placement = Placement::new("sandboxes");
    let refusal = capture_raw_with(
        &pool,
        &runtime,
        quiescer.clone(),
        RawCheckpointOpts {
            placement: &placement,
            class: "linstor-snap",
            checkpoint_id: &checkpoint_id,
            capture_timeout: Duration::from_secs(5),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .expect("capture_raw_with should succeed");
    assert_eq!(refusal, None);

    let rt_calls = runtime.snapshot_calls.lock().unwrap().clone();
    assert!(
        rt_calls.iter().any(|call| {
            call == &format!("raw ckpt:{checkpoint_id} StandardVmLiveCheckpoint linstor-snap")
        }),
        "expected raw ckpt call: {rt_calls:?}"
    );
    assert!(
        quiescer
            .calls()
            .iter()
            .any(|call| call == &format!("wake sandboxes {}", seeded.env_id)),
        "active source VM must be resumed after checkpoint capture: {:?}",
        quiescer.calls()
    );

    let stored_meta: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT live_checkpoint_record FROM environment_checkpoints WHERE id = $1",
    )
    .bind(&checkpoint_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let parsed = LiveCheckpointMetadata::from_metadata_json(
        stored_meta
            .as_ref()
            .expect("live_checkpoint_record must be persisted"),
    )
    .expect("valid LiveCheckpointMetadata");
    assert_eq!(parsed.restore_generation, captured.restore_generation);
    assert_eq!(parsed.memory_bytes, captured.memory_bytes);

    keep_cleared(&pool, &runtime, &placement, "linstor-snap", &checkpoint_id)
        .await
        .expect("keep_cleared should succeed");
    let (state, size_bytes): (String, Option<i64>) =
        sqlx::query_as("SELECT state, size_bytes FROM environment_checkpoints WHERE id = $1")
            .bind(&checkpoint_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "ready");
    assert!(size_bytes.is_some());
    let rt_calls = runtime.snapshot_calls.lock().unwrap().clone();
    assert!(
        rt_calls
            .iter()
            .any(|call| call == &format!("keep ckpt:{checkpoint_id} linstor-snap")),
        "expected keep ckpt call: {rt_calls:?}"
    );
    assert!(
        rt_calls
            .iter()
            .any(|call| call == &format!("delete ckpt:{checkpoint_id} Retain")),
        "expected delete ckpt Retain: {rt_calls:?}"
    );

    sqlx::query("DELETE FROM environment_checkpoints WHERE id = $1")
        .bind(&checkpoint_id)
        .execute(&pool)
        .await
        .unwrap();
    cleanup_source(&pool, &seeded).await;
}

/// Hosted checkpoints fail closed when the source is stopped, lacks live
/// `interception = true`, or pauses without a verified `vm.snapshot` record
/// (#6819).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_checkpoint_capture_fails_closed_when_stopped_unintercepted_or_missing_vm_snapshot() {
    use crate::worker::checkpoints::{
        FAILURE_LIVE_CHECKPOINT_UNAVAILABLE, FAILURE_NOT_CHECKPOINTABLE, RawCheckpointOpts,
        capture_raw_with,
    };

    let pool = connect_test_db().await;
    let placement = Placement::new("sandboxes");

    // 1. Stopped standard Sandbox -> environment_not_checkpointable.
    let stopped = seed_source(&pool, "stopped", "stopped", "standard", "standard", None).await;
    let ckpt_stopped = format!("ckpt-stopped-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_checkpoints
           (id, org_id, environment_id, created_by, name, state)
         VALUES ($1, $2, $3, $4, 'stopped', 'capturing')",
    )
    .bind(&ckpt_stopped)
    .bind(&stopped.org_id)
    .bind(&stopped.env_id)
    .bind(&stopped.user_id)
    .execute(&pool)
    .await
    .unwrap();
    let runtime = FakeRuntimeDriver::default();
    let quiescer = FakeLiveQuiescer::with_logs(DaemonSuspend::Accepted, vec![]);
    let refusal = capture_raw_with(
        &pool,
        &runtime,
        quiescer,
        RawCheckpointOpts {
            placement: &placement,
            class: "linstor-snap",
            checkpoint_id: &ckpt_stopped,
            capture_timeout: Duration::from_secs(5),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .unwrap();
    assert_eq!(refusal.as_deref(), Some(FAILURE_NOT_CHECKPOINTABLE));
    assert!(runtime.snapshot_calls.lock().unwrap().is_empty());
    sqlx::query("DELETE FROM environment_checkpoints WHERE id = $1")
        .bind(&ckpt_stopped)
        .execute(&pool)
        .await
        .unwrap();
    cleanup_source(&pool, &stopped).await;

    // 2. Running standard Sandbox without interception=true -> environment_not_checkpointable.
    let unintercepted =
        seed_source(&pool, "running", "started", "standard", "standard", None).await;
    attach_live_binding(&pool, &unintercepted.env_id, Some(false)).await;
    let ckpt_unint = format!("ckpt-unint-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_checkpoints
           (id, org_id, environment_id, created_by, name, state)
         VALUES ($1, $2, $3, $4, 'unint', 'capturing')",
    )
    .bind(&ckpt_unint)
    .bind(&unintercepted.org_id)
    .bind(&unintercepted.env_id)
    .bind(&unintercepted.user_id)
    .execute(&pool)
    .await
    .unwrap();
    let runtime = FakeRuntimeDriver::default();
    let quiescer = FakeLiveQuiescer::with_logs(DaemonSuspend::Accepted, vec![]);
    let refusal = capture_raw_with(
        &pool,
        &runtime,
        quiescer,
        RawCheckpointOpts {
            placement: &placement,
            class: "linstor-snap",
            checkpoint_id: &ckpt_unint,
            capture_timeout: Duration::from_secs(5),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .unwrap();
    assert_eq!(refusal.as_deref(), Some(FAILURE_NOT_CHECKPOINTABLE));
    assert!(runtime.snapshot_calls.lock().unwrap().is_empty());
    sqlx::query("DELETE FROM environment_checkpoints WHERE id = $1")
        .bind(&ckpt_unint)
        .execute(&pool)
        .await
        .unwrap();
    cleanup_source(&pool, &unintercepted).await;

    // 3. Running intercepted standard Sandbox where vm.snapshot omits captured record
    //    -> fails closed with live_checkpoint_unavailable and still resumes VM.
    let no_mem = seed_source(&pool, "running", "started", "standard", "standard", None).await;
    attach_live_binding(&pool, &no_mem.env_id, Some(true)).await;
    let ckpt_nomem = format!("ckpt-nomem-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_checkpoints
           (id, org_id, environment_id, created_by, name, state)
         VALUES ($1, $2, $3, $4, 'nomem', 'capturing')",
    )
    .bind(&ckpt_nomem)
    .bind(&no_mem.org_id)
    .bind(&no_mem.env_id)
    .bind(&no_mem.user_id)
    .execute(&pool)
    .await
    .unwrap();
    let runtime = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        ..Default::default()
    };
    let quiescer = FakeLiveQuiescer::with_logs(
        DaemonSuspend::Accepted,
        vec![
            RuntimeLogRecords::default(),
            RuntimeLogRecords {
                pause: vec![Record::Pause(PauseRecord {
                    event: PauseEvent::Paused,
                    generation: 1,
                    sequence: 1,
                    at_unix_ms: 2_000,
                })],
                snapshot: vec![SnapshotLogged {
                    at_unix_ms: 2_000,
                    record: SnapshotRecord::CaptureFailed(CaptureFailedRecord {
                        reason: "capture-failed".to_owned(),
                        at_unix_ms: 2_000,
                    }),
                }],
            },
        ],
    );
    let refusal = capture_raw_with(
        &pool,
        &runtime,
        quiescer.clone(),
        RawCheckpointOpts {
            placement: &placement,
            class: "linstor-snap",
            checkpoint_id: &ckpt_nomem,
            capture_timeout: Duration::from_secs(5),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        refusal.as_deref(),
        Some(FAILURE_LIVE_CHECKPOINT_UNAVAILABLE)
    );
    assert!(
        runtime.snapshot_calls.lock().unwrap().is_empty(),
        "must not take a raw VolumeSnapshot when vm.snapshot failed: {:?}",
        runtime.snapshot_calls.lock().unwrap()
    );
    assert!(
        quiescer
            .calls()
            .iter()
            .any(|call| call == &format!("wake sandboxes {}", no_mem.env_id)),
        "must still resume VM after fail-closed live_checkpoint_unavailable"
    );
    sqlx::query("DELETE FROM environment_checkpoints WHERE id = $1")
        .bind(&ckpt_nomem)
        .execute(&pool)
        .await
        .unwrap();
    cleanup_source(&pool, &no_mem).await;
}

/// Checkpoint cascade cleanup on Sandbox destroy and organization deletion,
/// plus reconciler sweep fencing active restore operations (#6819).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_checkpoint_cascade_delete_and_unsettled_sweep() {
    use crate::worker::checkpoints::{
        delete_environment_checkpoints_with, delete_organization_checkpoints_with,
        unsettled_checkpoints,
    };

    let pool = connect_test_db().await;
    let placement = Placement::new("sandboxes");
    let seeded = seed_source(
        &pool,
        "destroyed",
        "destroyed",
        "standard",
        "standard",
        None,
    )
    .await;
    let ckpt_fenced = format!("ckpt-fenced-{}", uuid::Uuid::new_v4().simple());
    let ckpt_orphan = format!("ckpt-orphan-{}", uuid::Uuid::new_v4().simple());
    for (id, name) in [(&ckpt_fenced, "fenced"), (&ckpt_orphan, "orphan")] {
        sqlx::query(
            "INSERT INTO environment_checkpoints
               (id, org_id, environment_id, created_by, name, state)
             VALUES ($1, $2, $3, $4, $5, 'ready')",
        )
        .bind(id)
        .bind(&seeded.org_id)
        .bind(&seeded.env_id)
        .bind(&seeded.user_id)
        .bind(name)
        .execute(&pool)
        .await
        .unwrap();
    }
    let restore_id = format!("restore-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_restore_operations
           (id, environment_id, org_id, checkpoint_id, requested_by, state,
            previous_state, operation_generation)
         VALUES ($1, $2, $3, $4, $5, 'restoring', 'running', 1)",
    )
    .bind(&restore_id)
    .bind(&seeded.env_id)
    .bind(&seeded.org_id)
    .bind(&ckpt_fenced)
    .bind(&seeded.user_id)
    .execute(&pool)
    .await
    .unwrap();

    // Unsettled sweep marks destroyed Sandbox's unfenced checkpoint for deletion
    // while leaving the actively-restored checkpoint untouched.
    let unsettled = unsettled_checkpoints(&pool).await.unwrap();
    assert!(
        unsettled
            .iter()
            .any(|(id, state)| id == &ckpt_orphan && state == "deleting"),
        "destroyed Sandbox checkpoint should enter deleting: {unsettled:?}"
    );
    assert!(
        !unsettled.iter().any(|(id, _)| id == &ckpt_fenced),
        "checkpoint with active restore op must be fenced from sweep: {unsettled:?}"
    );

    // Sandbox destroy cascade removes all cw-ckpt-* objects and DB rows.
    let runtime = FakeRuntimeDriver::default();
    let deleted = delete_environment_checkpoints_with(
        &pool,
        &runtime,
        &placement,
        &seeded.env_id,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(deleted, 2);
    let rt_calls = runtime.snapshot_calls.lock().unwrap().clone();
    for id in [&ckpt_fenced, &ckpt_orphan] {
        assert!(
            rt_calls
                .iter()
                .any(|call| call == &format!("delete ckpt:{id} Delete")),
            "missing delete_capture for {id}: {rt_calls:?}"
        );
    }

    // Re-insert a checkpoint and verify organization cascade also clears it cleanly.
    let ckpt_org = format!("ckpt-org-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_checkpoints
           (id, org_id, environment_id, created_by, name, state)
         VALUES ($1, $2, $3, $4, 'org-cleanup', 'ready')",
    )
    .bind(&ckpt_org)
    .bind(&seeded.org_id)
    .bind(&seeded.env_id)
    .bind(&seeded.user_id)
    .execute(&pool)
    .await
    .unwrap();
    let org_deleted = delete_organization_checkpoints_with(
        &pool,
        &runtime,
        &placement,
        &seeded.org_id,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(org_deleted, 1);

    // Non-cascading FKs allow cleanup_source to delete environments + org now.
    cleanup_source(&pool, &seeded).await;
}

/// In-place checkpoint restore:
/// 1. Pre-stop VolumeSnapshot failure leaves `running` Sandbox + `previous_backend` untouched.
/// 2. Mid-restore failure deletes ONLY staged `sandbox-<env>-r<gen>` and restores `previous_backend`.
/// 3. Successful live restore swaps to `sandbox-<env>-r<gen>`, clears `CODEWIRE_VM_RESTORE_GENERATION`,
///    commits `running` + `succeeded`, deletes old incarnation, and records `ACTION_RESTORED` audit (#6819).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_checkpoint_restore_commits_staged_incarnation_and_rolls_back_without_data_loss() {
    use crate::sandbox::runtime_config::WorkspaceDiskConfig;
    use crate::sandbox::template::StandardRuntime;
    use crate::worker::activity_authority::ActivityAuthority;
    use crate::worker::create::SandboxWorkerCfg;
    use crate::worker::restore::{
        PreviousBackendSnapshot, execute_environment_restore_with,
        rollback_environment_restore_with,
    };

    let pool = connect_test_db().await;
    sqlx::query("SELECT codewire_ensure_sandbox_audit_partitions(now())")
        .execute(&pool)
        .await
        .unwrap();
    let seeded = seed_source(&pool, "running", "started", "standard", "standard", None).await;
    let digest = format!("sha256:{}", "a".repeat(64));
    let ws_img = format!("registry.example/ws@sha256:{}", "1".repeat(64));
    let disk_img = format!("registry.example/disk@sha256:{}", "2".repeat(64));
    let root_hash = "c".repeat(64);
    let salt = "d".repeat(32);
    let std_rt = StandardRuntime::from_config(
        &format!("registry.example/pod-runtime@{digest}"),
        &[WorkspaceDiskConfig {
            workspace_image: ws_img.clone(),
            disk_image: disk_img,
            verity_root_hash: root_hash.clone(),
            verity_salt: salt.clone(),
            dm_verity_root_hash: None,
            dm_verity_data_blocks: None,
        }],
    )
    .unwrap();
    let project_spec = serde_json::json!({
        "schema_version": 1,
        "working_directory": "/workspace",
        "image": ws_img,
    });
    sqlx::query(
        "UPDATE environments
            SET preset_id = NULL,
                project_spec = $2,
                cpu_millicores = 2000,
                memory_mb = 4096,
                disk_gb = 20,
                state = 'restoring',
                desired_state = 'started',
                environment_operation_generation = 4
          WHERE id = $1",
    )
    .bind(&seeded.env_id)
    .bind(&project_spec)
    .execute(&pool)
    .await
    .unwrap();
    let old_claim = format!("sandbox-{}", seeded.env_id);
    let old_pvc_uid = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "UPDATE sandbox_environment_backend
            SET sandbox_claim_name = $2,
                sandbox_claim_uid = 'claim-uid-old',
                pod_name = $2,
                workspace_pvc_name = 'pvc-old',
                workspace_pvc_uid = $3
          WHERE environment_id = $1",
    )
    .bind(&seeded.env_id)
    .bind(&old_claim)
    .bind(&old_pvc_uid)
    .execute(&pool)
    .await
    .unwrap();
    let prev_json = serde_json::to_value(PreviousBackendSnapshot {
        namespace: "sandboxes".to_owned(),
        claim_name: old_claim.clone(),
        claim_uid: "claim-uid-old".to_owned(),
        pod_name: old_claim.clone(),
        pod_uid: None,
        pod_ip: Some("10.0.0.10".to_owned()),
        workspace_pvc_name: Some("pvc-old".to_owned()),
        workspace_pvc_uid: Some(old_pvc_uid.clone()),
    })
    .unwrap();
    let ckpt_id = format!("ckpt-restore-{}", uuid::Uuid::new_v4().simple());
    let meta = LiveCheckpointMetadata {
        restore_generation: 7,
        vmm_sha256: "e".repeat(64),
        runtime_image_digest: digest,
        image_disk_id: root_hash,
        build_id: salt,
        config_sha256: "f".repeat(64),
        state_sha256: "9".repeat(64),
        memory_bytes: 2_147_483_648,
        vcpu_count: 2,
        memory_mib: 4096,
        disk_gib: 20,
        at_unix_ms: 1_764_249_000_000,
        ca_cert_sha256: None,
    }
    .to_metadata_json();
    sqlx::query(
        "INSERT INTO environment_checkpoints
           (id, org_id, environment_id, created_by, name, state, live_checkpoint_record)
         VALUES ($1, $2, $3, $4, 'before-upgrade', 'ready', $5)",
    )
    .bind(&ckpt_id)
    .bind(&seeded.org_id)
    .bind(&seeded.env_id)
    .bind(&seeded.user_id)
    .bind(&meta)
    .execute(&pool)
    .await
    .unwrap();

    let sandbox_cfg = SandboxWorkerCfg {
        sandbox_namespace: "sandboxes".to_owned(),
        standard_runtime: Some(std_rt.clone()),
        ..Default::default()
    };

    // Case 1: Mid-restore failure rolls back staged claim and restores untouched previous_backend.
    let op_fail = format!("op-fail-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_restore_operations
           (id, environment_id, org_id, checkpoint_id, requested_by, state,
            previous_state, allow_cold_fallback, operation_generation, previous_backend)
         VALUES ($1, $2, $3, $4, $5, 'pending', 'running', false, 4, $6)",
    )
    .bind(&op_fail)
    .bind(&seeded.env_id)
    .bind(&seeded.org_id)
    .bind(&ckpt_id)
    .bind(&seeded.user_id)
    .bind(&prev_json)
    .execute(&pool)
    .await
    .unwrap();
    let fail_rt = FakeRuntimeDriver {
        restore_scripted: true.into(),
        kept_size: Some("20Gi".to_owned()).into(),
        wait_claim_ready_error: Some("staged pod scheduling timeout".to_owned()).into(),
        ..Default::default()
    };
    let authority = ActivityAuthority::capture(&pool, &seeded.env_id, 4)
        .await
        .unwrap();
    let err = execute_environment_restore_with(
        &pool,
        &sandbox_cfg,
        None,
        &fail_rt,
        None,
        &seeded.env_id,
        &authority,
    )
    .await
    .expect_err("staged pod failure must error");
    assert!(err.to_string().contains("scheduling timeout"), "{err}");
    rollback_environment_restore_with(
        &pool,
        &sandbox_cfg,
        Some(&fail_rt),
        &seeded.env_id,
        &authority,
        "restore_failed",
        "boom",
    )
    .await
    .expect("rollback must succeed");

    let staged_name = crate::sandbox::restore_claim_name(&seeded.env_id, 4);
    assert!(
        fail_rt
            .incarnation_deletes
            .lock()
            .unwrap()
            .iter()
            .any(|d| d.contains(&staged_name)),
        "rollback must delete staged claim {staged_name}: {:?}",
        fail_rt.incarnation_deletes.lock().unwrap()
    );
    #[derive(sqlx::FromRow)]
    struct RestoredBackendCheck {
        sandbox_claim_name: String,
        workspace_pvc_uid: Option<String>,
        pod_uid: Option<String>,
        pod_ip: Option<String>,
        bound_at: Option<time::OffsetDateTime>,
    }
    let restored: RestoredBackendCheck = sqlx::query_as(
        "SELECT sandbox_claim_name, workspace_pvc_uid, pod_uid, pod_ip, bound_at
           FROM sandbox_environment_backend WHERE environment_id = $1",
    )
    .bind(&seeded.env_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(restored.sandbox_claim_name, old_claim);
    assert_eq!(
        restored.workspace_pvc_uid.as_deref(),
        Some(old_pvc_uid.as_str())
    );
    assert!(restored.pod_uid.is_none());
    assert!(restored.pod_ip.is_none());
    assert!(restored.bound_at.is_none());
    let env_state_after_fail: (String, String) =
        sqlx::query_as("SELECT state, desired_state FROM environments WHERE id = $1")
            .bind(&seeded.env_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (
            env_state_after_fail.0.as_str(),
            env_state_after_fail.1.as_str()
        ),
        ("stopped", "stopped"),
        "post-stop rollback must settle cleanly to stopped rather than advertising running without binding/access"
    );
    let op_fail_state: String =
        sqlx::query_scalar("SELECT state FROM environment_restore_operations WHERE id = $1")
            .bind(&op_fail)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(op_fail_state, "failed");

    // Case 2: Missing host vm-snapshot-record fails CLOSED when allow_cold_fallback = false,
    //         persists staged_pvc_name BEFORE verification, and rollback deletes BOTH staged
    //         claim and staged PVC without touching the old PVC.
    sqlx::query(
        "UPDATE environments SET state = 'restoring', environment_operation_generation = 5 WHERE id = $1",
    )
    .bind(&seeded.env_id)
    .execute(&pool)
    .await
    .unwrap();
    let op_unconfirmed = format!("op-unconfirmed-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_restore_operations
           (id, environment_id, org_id, checkpoint_id, requested_by, state,
            previous_state, allow_cold_fallback, operation_generation, previous_backend)
         VALUES ($1, $2, $3, $4, $5, 'pending', 'running', false, 5, $6)",
    )
    .bind(&op_unconfirmed)
    .bind(&seeded.env_id)
    .bind(&seeded.org_id)
    .bind(&ckpt_id)
    .bind(&seeded.user_id)
    .bind(&prev_json)
    .execute(&pool)
    .await
    .unwrap();
    let unconfirmed_rt = FakeRuntimeDriver {
        restore_scripted: true.into(),
        kept_size: Some("20Gi".to_owned()).into(),
        runtime_log: Some(Ok(
            b"2026-12-07T00:00:00Z booted without restore record\n".to_vec()
        ))
        .into(),
        ..Default::default()
    };
    let authority_unconfirmed = ActivityAuthority::capture(&pool, &seeded.env_id, 5)
        .await
        .unwrap();
    let unconfirmed_err = execute_environment_restore_with(
        &pool,
        &sandbox_cfg,
        None,
        &unconfirmed_rt,
        None,
        &seeded.env_id,
        &authority_unconfirmed,
    )
    .await
    .expect_err("missing host restore confirmation must fail closed");
    assert!(
        unconfirmed_err
            .to_string()
            .contains("vm-snapshot-record restore confirmation"),
        "{unconfirmed_err}"
    );
    let staged_unconfirmed = crate::sandbox::restore_claim_name(&seeded.env_id, 5);
    let expected_staged_pvc = format!("pvc-{staged_unconfirmed}");
    let (persisted_claim, persisted_pvc): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT staged_claim_name, staged_pvc_name FROM environment_restore_operations WHERE id = $1",
    )
    .bind(&op_unconfirmed)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        persisted_claim.as_deref(),
        Some(staged_unconfirmed.as_str())
    );
    assert_eq!(persisted_pvc.as_deref(), Some(expected_staged_pvc.as_str()));
    rollback_environment_restore_with(
        &pool,
        &sandbox_cfg,
        Some(&unconfirmed_rt),
        &seeded.env_id,
        &authority_unconfirmed,
        "live_restore_unconfirmed",
        "no host confirmation",
    )
    .await
    .expect("rollback after verify failure must succeed");
    assert!(
        unconfirmed_rt
            .incarnation_deletes
            .lock()
            .unwrap()
            .iter()
            .any(|d| d.contains(&staged_unconfirmed) && d.contains(&expected_staged_pvc)),
        "rollback must delete BOTH staged claim and staged PVC: {:?}",
        unconfirmed_rt.incarnation_deletes.lock().unwrap()
    );

    // Case 3: Successful live restore commits staged claim, targets ONLY the staged claim
    //         for probe/clear-gen/member-address, emits ACTION_RESTORED audit, and deletes
    //         ONLY the old incarnation.
    sqlx::query(
        "UPDATE environments SET state = 'restoring', environment_operation_generation = 6 WHERE id = $1",
    )
    .bind(&seeded.env_id)
    .execute(&pool)
    .await
    .unwrap();
    let op_ok = format!("op-ok-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_restore_operations
           (id, environment_id, org_id, checkpoint_id, requested_by, state,
            previous_state, allow_cold_fallback, operation_generation, previous_backend)
         VALUES ($1, $2, $3, $4, $5, 'pending', 'running', false, 6, $6)",
    )
    .bind(&op_ok)
    .bind(&seeded.env_id)
    .bind(&seeded.org_id)
    .bind(&ckpt_id)
    .bind(&seeded.user_id)
    .bind(&prev_json)
    .execute(&pool)
    .await
    .unwrap();
    let ok_rt = FakeRuntimeDriver {
        restore_scripted: true.into(),
        kept_size: Some("20Gi".to_owned()).into(),
        runtime_log: Some(Ok(format!(
            "2026-12-07T00:00:00Z {}{{\"event\":\"restored\",\"restore_generation\":7,\"at_unix_ms\":1764249005000}}\n",
            crate::snapshot_records::RECORD_MARKER
        )
        .into_bytes()))
        .into(),
        ..Default::default()
    };
    let authority_ok = ActivityAuthority::capture(&pool, &seeded.env_id, 6)
        .await
        .unwrap();
    execute_environment_restore_with(
        &pool,
        &sandbox_cfg,
        None,
        &ok_rt,
        None,
        &seeded.env_id,
        &authority_ok,
    )
    .await
    .expect("live restore must succeed");

    let staged_ok = crate::sandbox::restore_claim_name(&seeded.env_id, 6);
    let env_state: String = sqlx::query_scalar("SELECT state FROM environments WHERE id = $1")
        .bind(&seeded.env_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(env_state, "running");
    let backend_claim: String = sqlx::query_scalar(
        "SELECT sandbox_claim_name FROM sandbox_environment_backend WHERE environment_id = $1",
    )
    .bind(&seeded.env_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(backend_claim, staged_ok);
    let (op_state, restored_live): (String, Option<bool>) = sqlx::query_as(
        "SELECT state, restored_live FROM environment_restore_operations WHERE id = $1",
    )
    .bind(&op_ok)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (op_state.as_str(), restored_live),
        ("succeeded", Some(true))
    );
    assert_eq!(
        ok_rt.probe_claim_calls.lock().unwrap().as_slice(),
        std::slice::from_ref(&staged_ok),
        "must probe the staged claim explicitly rather than sandbox-<env_id>"
    );
    assert_eq!(
        ok_rt
            .claim_vm_restore_generation_calls
            .lock()
            .unwrap()
            .as_slice(),
        &[(staged_ok.clone(), None)],
        "must clear CODEWIRE_VM_RESTORE_GENERATION on the staged claim explicitly"
    );
    assert_eq!(
        ok_rt.claim_member_address_calls.lock().unwrap().as_slice(),
        std::slice::from_ref(&staged_ok),
        "must read member address from the staged claim explicitly"
    );
    assert!(
        ok_rt.vm_restore_generation_calls.lock().unwrap().is_empty(),
        "must not call ambiguous env-id set_vm_restore_generation during dual-claim restore"
    );
    assert!(
        ok_rt
            .incarnation_deletes
            .lock()
            .unwrap()
            .iter()
            .any(|d| d.contains(&old_claim) && d.contains("pvc-old")),
        "must delete old incarnation after commit: {:?}",
        ok_rt.incarnation_deletes.lock().unwrap()
    );
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sandbox_audit_events
          WHERE environment_id = $1 AND action = 'restored'",
    )
    .bind(&seeded.env_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_count, 1, "must record ACTION_RESTORED audit event");

    sqlx::query("DELETE FROM environment_checkpoints WHERE id = $1")
        .bind(&ckpt_id)
        .execute(&pool)
        .await
        .unwrap();
    cleanup_source(&pool, &seeded).await;
}

#[tokio::test]
async fn verify_restore_outcome_fails_closed_on_log_error_missing_record_or_generation_mismatch() {
    use crate::runtime::Placement;
    use crate::worker::restore::verify_restore_outcome;

    let placement = Placement::new("sandboxes");

    // 1. Log read error propagates for retry (never fails open as restored_live = true).
    let rt_err = FakeRuntimeDriver {
        runtime_log: Some(Err("apiserver timeout".to_owned())).into(),
        ..Default::default()
    };
    let err = verify_restore_outcome(&rt_err, &placement, "pod-staged", Some(7), false)
        .await
        .expect_err("log read error must propagate");
    assert!(err.to_string().contains("runtime log"), "{err}");

    // 2. Missing vm-snapshot-record fails closed when allow_cold_fallback = false.
    let rt_missing = FakeRuntimeDriver {
        runtime_log: Some(Ok(b"boot ok\n".to_vec())).into(),
        ..Default::default()
    };
    let err = verify_restore_outcome(&rt_missing, &placement, "pod-staged", Some(7), false)
        .await
        .expect_err("missing record must fail closed");
    assert!(err.to_string().contains("restore confirmation"), "{err}");

    // 3. Mismatched restore_generation fails closed when allow_cold_fallback = false.
    let rt_wrong_gen = FakeRuntimeDriver {
        runtime_log: Some(Ok(format!(
            "2026-12-07T00:00:00Z {}{{\"event\":\"restored\",\"restore_generation\":6,\"at_unix_ms\":1764249005000}}\n",
            crate::snapshot_records::RECORD_MARKER
        )
        .into_bytes()))
        .into(),
        ..Default::default()
    };
    let err = verify_restore_outcome(&rt_wrong_gen, &placement, "pod-staged", Some(7), false)
        .await
        .expect_err("wrong generation must fail closed");
    assert!(err.to_string().contains("instead of expected 7"), "{err}");

    // 4. Matching restore_generation succeeds with restored_live = true.
    let rt_ok = FakeRuntimeDriver {
        runtime_log: Some(Ok(format!(
            "2026-12-07T00:00:00Z {}{{\"event\":\"restored\",\"restore_generation\":7,\"at_unix_ms\":1764249005000}}\n",
            crate::snapshot_records::RECORD_MARKER
        )
        .into_bytes()))
        .into(),
        ..Default::default()
    };
    let ok = verify_restore_outcome(&rt_ok, &placement, "pod-staged", Some(7), false)
        .await
        .expect("matching record must succeed");
    assert!(ok.restored_live);
    assert_eq!(ok.fallback_reason, None);

    // 5. Fallback record succeeds with restored_live = false when allow_cold_fallback = true.
    let rt_fb = FakeRuntimeDriver {
        runtime_log: Some(Ok(format!(
            "2026-12-07T00:00:00Z {}{{\"event\":\"fallback\",\"restore_generation\":7,\"reason\":\"vmm-digest-mismatch\",\"at_unix_ms\":1764249005000}}\n",
            crate::snapshot_records::RECORD_MARKER
        )
        .into_bytes()))
        .into(),
        ..Default::default()
    };
    let fb = verify_restore_outcome(&rt_fb, &placement, "pod-staged", Some(7), true)
        .await
        .expect("fallback allowed");
    assert!(!fb.restored_live);
    assert_eq!(fb.fallback_reason, Some("vmm_digest_mismatch"));
}

/// Direct ephemeral live fork (#6819 Slice 3): captures `cw-fork-<id>` with
/// `ca_cert_sha256: None` (never handing off source CA), refuses blank-disk
/// create while still capturing, attaches `CaptureKind::EphemeralFork` +
/// `vm_restore_generation` once `ready`, leaves `hosted_snapshots` untouched,
/// deletes immediately after bind/start, transitions `pending` target to
/// `error` on capture failure, and cleans up via sweeper / destroy / org delete.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_ephemeral_fork_capture_keep_intent_finalize_and_gc() {
    use crate::runtime::{CaptureKind, Placement};
    use crate::sandbox::runtime_config::WorkspaceDiskConfig;
    use crate::sandbox::template::StandardRuntime;
    use crate::snapshot_records::LiveCheckpointMetadata;
    use crate::worker::create::snapshot_restore::apply_fork_capture_to_intent;
    use crate::worker::create::{SandboxWorkerCfg, environment_rendering_intent};
    use crate::worker::env_data::load_environment;
    use crate::worker::forks::{
        FAILURE_LIVE_FORK_UNAVAILABLE, RawForkOpts, abandon_capture_with, capture_raw_with,
        delete_environment_fork_captures_with, delete_fork_capture_with,
        delete_organization_fork_captures_with, keep_cleared, mark_target_fork_deleting,
        unsettled_fork_captures,
    };

    let pool = connect_test_db().await;
    let seeded = seed_source(&pool, "running", "started", "standard", "standard", None).await;
    attach_live_binding(&pool, &seeded.env_id, Some(true)).await;

    let digest = format!("sha256:{}", "b".repeat(64));
    let ws_img = format!("registry.example/ws@sha256:{}", "3".repeat(64));
    let disk_img = format!("registry.example/disk@sha256:{}", "4".repeat(64));
    let root_hash = "d".repeat(64);
    let salt = "e".repeat(32);
    let std_rt = StandardRuntime::from_config(
        &format!("registry.example/pod-runtime@{digest}"),
        &[WorkspaceDiskConfig {
            workspace_image: ws_img.clone(),
            disk_image: disk_img,
            verity_root_hash: root_hash.clone(),
            verity_salt: salt.clone(),
            dm_verity_root_hash: None,
            dm_verity_data_blocks: None,
        }],
    )
    .unwrap();
    let project_spec = serde_json::json!({
        "schema_version": 1,
        "working_directory": "/workspace",
        "image": ws_img,
    });
    sqlx::query(
        "UPDATE environments
            SET preset_id = NULL, project_spec = $2,
                cpu_millicores = 2000, memory_mb = 4096, disk_gb = 20
          WHERE id = $1",
    )
    .bind(&seeded.env_id)
    .bind(&project_spec)
    .execute(&pool)
    .await
    .unwrap();

    // Target Sandbox waiting in `pending` for `cw-fork-<id>`.
    let target_env_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO environments
           (id, org_id, created_by, name, type, state, desired_state, isolation_tier,
            runtime_profile, cpu_millicores, memory_mb, disk_gb, project_spec,
            environment_operation_generation)
         VALUES ($1, $2, $3, 'fork-target', 'sandbox', 'pending', 'started', 'standard',
                 'standard', 2000, 4096, 20, $4, 1)",
    )
    .bind(&target_env_id)
    .bind(&seeded.org_id)
    .bind(&seeded.user_id)
    .bind(&project_spec)
    .execute(&pool)
    .await
    .unwrap();
    let fork_id = format!("fork-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_fork_captures
           (id, org_id, source_environment_id, target_environment_id, created_by, state)
         VALUES ($1, $2, $3, $4, $5, 'capturing')",
    )
    .bind(&fork_id)
    .bind(&seeded.org_id)
    .bind(&seeded.env_id)
    .bind(&target_env_id)
    .bind(&seeded.user_id)
    .execute(&pool)
    .await
    .unwrap();

    // 1. Capture raw live VM checkpoint under CaptureKind::EphemeralFork.
    let runtime = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        raw_size: Some("20Gi".to_owned()).into(),
        kept_size: Some("20Gi".to_owned()).into(),
        ..Default::default()
    };
    let captured = crate::snapshot_records::CapturedRecord {
        restore_generation: 9,
        vmm_sha256: "f".repeat(64),
        runtime_image_digest: digest.clone(),
        image_disk_id: root_hash.clone(),
        build_id: salt.clone(),
        config_sha256: "1".repeat(64),
        state_sha256: "2".repeat(64),
        memory_bytes: 2_147_483_648,
        at_unix_ms: 1_764_249_000_000,
        verified_clean: false,
    };
    let quiescer = FakeLiveQuiescer::with_logs(
        DaemonSuspend::Accepted,
        vec![
            RuntimeLogRecords::default(),
            RuntimeLogRecords {
                pause: vec![Record::Pause(PauseRecord {
                    event: PauseEvent::Paused,
                    generation: 9,
                    sequence: 1,
                    at_unix_ms: 2_000,
                })],
                snapshot: vec![SnapshotLogged {
                    at_unix_ms: 2_000,
                    record: SnapshotRecord::Captured(captured),
                }],
            },
        ],
    );
    let placement = Placement::new("sandboxes");
    let refusal = capture_raw_with(
        &pool,
        &runtime,
        quiescer.clone(),
        RawForkOpts {
            placement: &placement,
            class: "linstor",
            fork_id: &fork_id,
            capture_timeout: Duration::from_secs(10),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .expect("capture_raw_with must succeed");
    assert_eq!(refusal, None);

    let stored_meta: serde_json::Value = sqlx::query_scalar(
        "SELECT live_checkpoint_record FROM environment_fork_captures WHERE id = $1",
    )
    .bind(&fork_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let parsed_meta =
        LiveCheckpointMetadata::from_metadata_json(&stored_meta).expect("valid live metadata");
    assert_eq!(parsed_meta.restore_generation, 9);
    assert_eq!(
        parsed_meta.ca_cert_sha256, None,
        "forks must NEVER record ca_cert_sha256 for CA handoff"
    );

    // 2. While still capturing, apply_fork_capture_to_intent MUST fail closed
    //    so create never produces a blank Sandbox.
    let sandbox_cfg = SandboxWorkerCfg {
        sandbox_namespace: "sandboxes".to_owned(),
        standard_runtime: Some(std_rt.clone()),
        ..Default::default()
    };
    let target_env = load_environment(&pool, &target_env_id).await.unwrap();
    let mut intent = environment_rendering_intent(
        &ws_img,
        "ws-base",
        &target_env,
        target_env.operation_generation,
    )
    .unwrap();
    assert!(
        apply_fork_capture_to_intent(&pool, &sandbox_cfg, &target_env, &mut intent)
            .await
            .is_err(),
        "capturing fork must block create before cw-fork-<id> is ready"
    );

    // 3. Keep cleared volume -> marks ready, returns target_env_id, leaves hosted_snapshots empty.
    let returned_target = keep_cleared(&pool, &runtime, &placement, "linstor", &fork_id)
        .await
        .expect("keep_cleared must succeed");
    assert_eq!(returned_target.as_deref(), Some(target_env_id.as_str()));
    let snap_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM hosted_snapshots WHERE org_id = $1 AND id <> $2")
            .bind(&seeded.org_id)
            .bind(&seeded.snapshot_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        snap_count, 0,
        "ephemeral fork must never write hosted_snapshots"
    );

    // 4. Ready fork attaches CaptureKind::EphemeralFork + vm_restore_generation = 9.
    let attached = apply_fork_capture_to_intent(&pool, &sandbox_cfg, &target_env, &mut intent)
        .await
        .expect("ready fork must attach");
    assert!(attached);
    assert_eq!(
        intent.identity.source_snapshot_id.as_deref(),
        Some(fork_id.as_str())
    );
    assert_eq!(
        intent.identity.source_capture_kind,
        Some(CaptureKind::EphemeralFork)
    );
    assert_eq!(intent.identity.vm_restore_generation, Some(9));

    // 5. Finalize marks deleting and delete_fork_capture_with cleans CSI + DB row.
    let marked = mark_target_fork_deleting(&pool, &target_env_id)
        .await
        .unwrap();
    assert_eq!(marked.as_deref(), Some(fork_id.as_str()));
    delete_fork_capture_with(&pool, &runtime, &placement, &fork_id)
        .await
        .unwrap();
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM environment_fork_captures WHERE id = $1")
            .bind(&fork_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);

    // 6. Abandon on capture failure sets target Sandbox to `error` (never hangs `pending`),
    //    and sweeper + env/org cleanup delete leftover rows.
    let fail_fork_id = format!("fork-fail-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_fork_captures
           (id, org_id, source_environment_id, target_environment_id, created_by, state)
         VALUES ($1, $2, $3, $4, $5, 'capturing')",
    )
    .bind(&fail_fork_id)
    .bind(&seeded.org_id)
    .bind(&seeded.env_id)
    .bind(&target_env_id)
    .bind(&seeded.user_id)
    .execute(&pool)
    .await
    .unwrap();
    abandon_capture_with(
        &pool,
        &runtime,
        &placement,
        &fail_fork_id,
        FAILURE_LIVE_FORK_UNAVAILABLE,
    )
    .await
    .unwrap();
    let (target_state, target_code): (String, Option<String>) =
        sqlx::query_as("SELECT state, error_code FROM environments WHERE id = $1")
            .bind(&target_env_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (target_state.as_str(), target_code.as_deref()),
        ("error", Some(FAILURE_LIVE_FORK_UNAVAILABLE))
    );
    let unsettled = unsettled_fork_captures(&pool).await.unwrap();
    assert!(
        unsettled
            .iter()
            .any(|(id, state)| id == &fail_fork_id && state == "deleting"),
        "failed fork capture must transition to deleting on sweep: {unsettled:?}"
    );
    let env_deleted = delete_environment_fork_captures_with(
        &pool,
        &runtime,
        &placement,
        &target_env_id,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(env_deleted, 1);

    // Org deletion cleanup removes any remaining org fork captures.
    let org_fork_id = format!("fork-org-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_fork_captures
           (id, org_id, source_environment_id, target_environment_id, created_by, state)
         VALUES ($1, $2, $3, NULL, $4, 'ready')",
    )
    .bind(&org_fork_id)
    .bind(&seeded.org_id)
    .bind(&seeded.env_id)
    .bind(&seeded.user_id)
    .execute(&pool)
    .await
    .unwrap();
    let org_deleted = delete_organization_fork_captures_with(
        &pool,
        &runtime,
        &placement,
        &seeded.org_id,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(org_deleted, 1);

    sqlx::query("DELETE FROM environments WHERE id = $1")
        .bind(&target_env_id)
        .execute(&pool)
        .await
        .unwrap();
    cleanup_source(&pool, &seeded).await;
}

/// Regression test (#6819): failing a fork capture (`mark_failed`) or sweeping
/// a failed / >15-minute stranded `ready` capture (`unsettled_fork_captures`)
/// must atomically mark any still-`pending` target Sandbox `state = 'error',
/// recoverable = false` BEFORE `cw-fork-<id>` and its DB row can be deleted,
/// so `recover_pending_creates` can never boot a blank Sandbox.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_ephemeral_fork_abandon_and_stranded_sweep_error_pending_target_before_delete() {
    use crate::runtime::Placement;
    use crate::worker::forks::{
        FAILURE_LIVE_FORK_UNAVAILABLE, delete_fork_capture_with, mark_failed,
        unsettled_fork_captures,
    };

    let pool = connect_test_db().await;
    let seeded = seed_source(&pool, "running", "started", "standard", "standard", None).await;
    let runtime = FakeRuntimeDriver::default();
    let placement = Placement::new("sandboxes");

    let mut created_targets = Vec::new();
    let insert_pending_target = |name: &'static str| {
        let env_id = uuid::Uuid::new_v4().to_string();
        let org_id = seeded.org_id.clone();
        let user_id = seeded.user_id.clone();
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO environments
                   (id, org_id, created_by, name, type, state, desired_state, isolation_tier,
                    runtime_profile, cpu_millicores, memory_mb, disk_gb, project_spec)
                 VALUES ($1, $2, $3, $4, 'sandbox', 'pending', 'started', 'standard',
                         'standard', 2000, 4096, 20, '{}'::jsonb)",
            )
            .bind(&env_id)
            .bind(&org_id)
            .bind(&user_id)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
            env_id
        }
    };

    // 1. `mark_failed` (before `delete_capture_for` runs) atomically moves the
    //    `pending` target to `error` with `recoverable = false`.
    let target_mark_failed = insert_pending_target("fork-mark-failed").await;
    created_targets.push(target_mark_failed.clone());
    let fork_mark_failed = format!("fork-mf-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_fork_captures
           (id, org_id, source_environment_id, target_environment_id, created_by, state)
         VALUES ($1, $2, $3, $4, $5, 'capturing')",
    )
    .bind(&fork_mark_failed)
    .bind(&seeded.org_id)
    .bind(&seeded.env_id)
    .bind(&target_mark_failed)
    .bind(&seeded.user_id)
    .execute(&pool)
    .await
    .unwrap();

    let marked_target = mark_failed(&pool, &fork_mark_failed, FAILURE_LIVE_FORK_UNAVAILABLE)
        .await
        .unwrap();
    assert_eq!(
        marked_target.flatten().as_deref(),
        Some(target_mark_failed.as_str())
    );
    let (state, code, recoverable): (String, Option<String>, bool) =
        sqlx::query_as("SELECT state, error_code, recoverable FROM environments WHERE id = $1")
            .bind(&target_mark_failed)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (state.as_str(), code.as_deref(), recoverable),
        ("error", Some(FAILURE_LIVE_FORK_UNAVAILABLE), false),
        "mark_failed must error pending target atomically before runtime.delete_capture_for"
    );

    // 2. A `failed` capture whose target is somehow still `pending` is errored
    //    atomically when `unsettled_fork_captures` transitions it to `deleting`.
    let target_failed_sweep = insert_pending_target("fork-failed-sweep").await;
    created_targets.push(target_failed_sweep.clone());
    let fork_failed_sweep = format!("fork-fs-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_fork_captures
           (id, org_id, source_environment_id, target_environment_id, created_by, state,
            failure_code)
         VALUES ($1, $2, $3, $4, $5, 'failed', 'clearing_failed')",
    )
    .bind(&fork_failed_sweep)
    .bind(&seeded.org_id)
    .bind(&seeded.env_id)
    .bind(&target_failed_sweep)
    .bind(&seeded.user_id)
    .execute(&pool)
    .await
    .unwrap();

    // 3. A >15-minute stranded `ready` capture with a still-`pending` target
    //    is errored atomically when `unsettled_fork_captures` transitions it to
    //    `deleting`, while a fresh `ready` capture (< 15m) stays untouched.
    let target_stranded_ready = insert_pending_target("fork-stranded-ready").await;
    created_targets.push(target_stranded_ready.clone());
    let fork_stranded_ready = format!("fork-sr-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_fork_captures
           (id, org_id, source_environment_id, target_environment_id, created_by, state,
            updated_at)
         VALUES ($1, $2, $3, $4, $5, 'ready', now() - interval '30 minutes')",
    )
    .bind(&fork_stranded_ready)
    .bind(&seeded.org_id)
    .bind(&seeded.env_id)
    .bind(&target_stranded_ready)
    .bind(&seeded.user_id)
    .execute(&pool)
    .await
    .unwrap();

    let target_fresh_ready = insert_pending_target("fork-fresh-ready").await;
    created_targets.push(target_fresh_ready.clone());
    let fork_fresh_ready = format!("fork-fr-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_fork_captures
           (id, org_id, source_environment_id, target_environment_id, created_by, state)
         VALUES ($1, $2, $3, $4, $5, 'ready')",
    )
    .bind(&fork_fresh_ready)
    .bind(&seeded.org_id)
    .bind(&seeded.env_id)
    .bind(&target_fresh_ready)
    .bind(&seeded.user_id)
    .execute(&pool)
    .await
    .unwrap();

    let unsettled = unsettled_fork_captures(&pool).await.unwrap();
    for expected in [&fork_mark_failed, &fork_failed_sweep, &fork_stranded_ready] {
        assert!(
            unsettled
                .iter()
                .any(|(id, st)| id == expected && st == "deleting"),
            "expected {expected} in deleting sweep: {unsettled:?}"
        );
    }
    assert!(
        !unsettled.iter().any(|(id, _)| id == &fork_fresh_ready),
        "fresh ready fork must not be swept: {unsettled:?}"
    );

    // Deleting the swept capture rows leaves both failed/stranded targets in
    // `error` (`recoverable = false`), never `pending`.
    for fork_id in [&fork_mark_failed, &fork_failed_sweep, &fork_stranded_ready] {
        delete_fork_capture_with(&pool, &runtime, &placement, fork_id)
            .await
            .unwrap();
    }
    let (fs_state, fs_code, fs_rec): (String, Option<String>, bool) =
        sqlx::query_as("SELECT state, error_code, recoverable FROM environments WHERE id = $1")
            .bind(&target_failed_sweep)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (fs_state.as_str(), fs_code.as_deref(), fs_rec),
        ("error", Some("clearing_failed"), false)
    );
    let (sr_state, sr_code, sr_rec): (String, Option<String>, bool) =
        sqlx::query_as("SELECT state, error_code, recoverable FROM environments WHERE id = $1")
            .bind(&target_stranded_ready)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (sr_state.as_str(), sr_code.as_deref(), sr_rec),
        ("error", Some(FAILURE_LIVE_FORK_UNAVAILABLE), false)
    );
    let fresh_state: String = sqlx::query_scalar("SELECT state FROM environments WHERE id = $1")
        .bind(&target_fresh_ready)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(fresh_state, "pending");

    sqlx::query("DELETE FROM environment_fork_captures WHERE org_id = $1")
        .bind(&seeded.org_id)
        .execute(&pool)
        .await
        .unwrap();
    for env_id in created_targets {
        sqlx::query("DELETE FROM environments WHERE id = $1")
            .bind(&env_id)
            .execute(&pool)
            .await
            .unwrap();
    }
    cleanup_source(&pool, &seeded).await;
}

/// Host-verified (`verified_clean: true`) intercepted `standard` live snapshot
/// and ephemeral fork take their kept `VolumeSnapshot` directly while paused,
/// mark `ready` immediately without spawning a clearing Pod, and return the
/// fork's `target_environment_id` from `forks::keep_cleared` (#7140).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_verified_clean_live_snapshot_and_fork_direct_keep_skip_clearing_pod() {
    use crate::pause_records::{PauseEvent, PauseRecord};
    use crate::snapshot_records::{Logged as SnapshotLogged, SnapshotRecord};
    use crate::worker::forks::{
        RawForkOpts, capture_raw_with as fork_capture_raw_with, keep_cleared as fork_keep_cleared,
    };

    let pool = connect_test_db().await;
    let placement = Placement::new("sandboxes");
    let seeded = seed_source(&pool, "running", "started", "standard", "standard", None).await;
    attach_live_binding(&pool, &seeded.env_id, Some(true)).await;

    let mut clean_record = sample_captured_record(1, 1_764_500_005_000);
    clean_record.verified_clean = true;
    let paused_log = RuntimeLogRecords {
        pause: vec![Record::Pause(PauseRecord {
            event: PauseEvent::Paused,
            generation: 1,
            sequence: 2,
            at_unix_ms: 1_764_500_005_100,
        })],
        snapshot: vec![SnapshotLogged {
            at_unix_ms: 1_764_500_005_000,
            record: SnapshotRecord::Captured(clean_record.clone()),
        }],
    };
    let runtime = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        kept_size: Some("120Gi".to_owned()).into(),
        ..Default::default()
    };
    let quiescer = FakeLiveQuiescer::with_logs(
        DaemonSuspend::Accepted,
        vec![RuntimeLogRecords::default(), paused_log.clone()],
    );

    // 1. Live snapshot direct-keep.
    let outcome = capture_raw_with(
        &pool,
        &runtime,
        quiescer,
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
    assert_eq!(outcome, None);
    assert_eq!(
        *runtime.snapshot_calls.lock().unwrap(),
        vec![
            format!("direct-keep {} linstor-snap", seeded.snapshot_id),
            format!("wait {} Kept", seeded.snapshot_id),
        ]
    );
    let (snap_state, snap_size, snap_live): (String, Option<i64>, Option<serde_json::Value>) =
        sqlx::query_as(
            "SELECT state, size_bytes, live_checkpoint_record FROM hosted_snapshots WHERE id = $1",
        )
        .bind(&seeded.snapshot_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(snap_state, "ready");
    assert!(snap_size.is_some());
    assert!(
        snap_live
            .as_ref()
            .and_then(LiveCheckpointMetadata::from_metadata_json)
            .is_some()
    );
    // Subsequent keep_cleared is a clean no-op with zero extra K8s calls.
    keep_cleared(
        &pool,
        &runtime,
        &placement,
        "linstor-snap",
        &seeded.snapshot_id,
    )
    .await
    .unwrap();
    assert_eq!(runtime.snapshot_calls.lock().unwrap().len(), 2);

    // 2. Live ephemeral fork direct-keep + keep_cleared returns target_environment_id.
    let target_env_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO environments
           (id, org_id, created_by, name, type, state, desired_state, isolation_tier,
            runtime_profile, cpu_millicores, memory_mb, disk_gb, project_spec,
            environment_operation_generation)
         VALUES ($1, $2, $3, 'fork-direct-target', 'sandbox', 'pending', 'started', 'standard',
                 'standard', 2000, 4096, 20, '{}'::jsonb, 1)",
    )
    .bind(&target_env_id)
    .bind(&seeded.org_id)
    .bind(&seeded.user_id)
    .execute(&pool)
    .await
    .unwrap();
    let fork_id = format!("fork-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO environment_fork_captures
           (id, org_id, source_environment_id, target_environment_id, created_by, state)
         VALUES ($1, $2, $3, $4, $5, 'capturing')",
    )
    .bind(&fork_id)
    .bind(&seeded.org_id)
    .bind(&seeded.env_id)
    .bind(&target_env_id)
    .bind(&seeded.user_id)
    .execute(&pool)
    .await
    .unwrap();
    let fork_runtime = FakeRuntimeDriver {
        volume_identity: Some(standard_volume()).into(),
        kept_size: Some("20Gi".to_owned()).into(),
        ..Default::default()
    };
    let fork_quiescer = FakeLiveQuiescer::with_logs(
        DaemonSuspend::Accepted,
        vec![RuntimeLogRecords::default(), paused_log],
    );
    let fork_outcome = fork_capture_raw_with(
        &pool,
        &fork_runtime,
        fork_quiescer,
        RawForkOpts {
            placement: &placement,
            class: "linstor-snap",
            fork_id: &fork_id,
            capture_timeout: Duration::from_secs(5),
            quiesce_cfg: fast_quiesce_cfg(),
        },
    )
    .await
    .unwrap();
    assert_eq!(fork_outcome, None);
    assert_eq!(
        *fork_runtime.snapshot_calls.lock().unwrap(),
        vec![
            format!("direct-keep fork:{fork_id} linstor-snap"),
            format!("wait fork:{fork_id} Kept"),
        ]
    );
    let ready_target =
        fork_keep_cleared(&pool, &fork_runtime, &placement, "linstor-snap", &fork_id)
            .await
            .unwrap();
    assert_eq!(ready_target.as_deref(), Some(target_env_id.as_str()));
    assert_eq!(fork_runtime.snapshot_calls.lock().unwrap().len(), 2);

    sqlx::query("DELETE FROM environment_fork_captures WHERE id = $1")
        .bind(&fork_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM environments WHERE id = $1")
        .bind(&target_env_id)
        .execute(&pool)
        .await
        .unwrap();
    cleanup_source(&pool, &seeded).await;
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_snapshot_standby_pvc_store_enforces_scoping_order_and_trigger() -> anyhow::Result<()> {
    use anyhow::ensure;
    use codewire_orchestration_core::sandbox::direct_pool::snapshot_standby_store::{
        NewSnapshotStandbyPvc, delete_standby_pvc_row, insert_warming_standby_pvc,
        lease_standby_pvc, list_reconciler_standby_pvcs, load_snapshot_storage_node,
        promote_standby_pvc_ready,
    };

    use crate::test_database_support::TestDatabase;

    let db = TestDatabase::create().await?;
    let res = async {
        db.user("u-snap-1").await?;
        db.organization("org-snap-1").await?;
        db.organization("org-snap-2").await?;
        let pool = &db.pool;

        sqlx::query(
            "INSERT INTO hosted_snapshots
                (id, org_id, created_by, source_environment_id, name, state, storage_node)
             VALUES ('snap-1', 'org-snap-1', 'u-snap-1', 'env-src-1', 's1', 'ready', 'node-alpha')",
        )
        .execute(pool)
        .await?;

        // Storage node lookup is strictly org-scoped.
        ensure!(
            load_snapshot_storage_node(pool, "org-snap-1", "snap-1").await?
                == Some("node-alpha".to_owned())
        );
        ensure!(
            load_snapshot_storage_node(pool, "org-snap-2", "snap-1")
                .await?
                .is_none()
        );

        let rev = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pool_name = "cw-pool-2000m-4096mi-20gi-01234567";
        let slot_warming = "cw-dpool-2000m-4096mi-20gi-01234567-aaaa1111";
        let pvc_warming = "cw-dpool-2000m-4096mi-20gi-01234567-aaaa1111-workspace";
        let slot_ready = "cw-dpool-2000m-4096mi-20gi-01234567-bbbb2222";
        let pvc_ready = "cw-dpool-2000m-4096mi-20gi-01234567-bbbb2222-workspace";

        // Insert two standby PVCs: first warming, second promoted to ready.
        insert_warming_standby_pvc(
            pool,
            &NewSnapshotStandbyPvc {
                pvc_uid: "uid-warming",
                namespace: "sandboxes",
                org_id: "org-snap-1",
                snapshot_id: "snap-1",
                pvc_name: pvc_warming,
                slot_name: slot_warming,
                pool_name,
                pool_revision: rev,
                storage_node: "node-alpha",
                size_gib: 29,
                ttl_seconds: 600,
            },
        )
        .await?;
        insert_warming_standby_pvc(
            pool,
            &NewSnapshotStandbyPvc {
                pvc_uid: "uid-ready",
                namespace: "sandboxes",
                org_id: "org-snap-1",
                snapshot_id: "snap-1",
                pvc_name: pvc_ready,
                slot_name: slot_ready,
                pool_name,
                pool_revision: rev,
                storage_node: "node-alpha",
                size_gib: 29,
                ttl_seconds: 600,
            },
        )
        .await?;
        ensure!(promote_standby_pvc_ready(pool, "uid-ready").await?);

        // Wrong org or wrong pool_revision cannot lease.
        ensure!(
            lease_standby_pvc(
                pool,
                "sandboxes",
                "org-snap-2",
                "snap-1",
                pool_name,
                rev,
                "env-wrong-org",
            )
            .await?
            .is_none()
        );
        ensure!(
            lease_standby_pvc(
                pool,
                "sandboxes",
                "org-snap-1",
                "snap-1",
                pool_name,
                "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
                "env-wrong-rev",
            )
            .await?
            .is_none()
        );

        // First lease prefers 'ready' over older 'warming'.
        let first = lease_standby_pvc(
            pool,
            "sandboxes",
            "org-snap-1",
            "snap-1",
            pool_name,
            rev,
            "env-1",
        )
        .await?
        .expect("should lease ready PVC first");
        ensure!(first.pvc_uid == "uid-ready" && first.was_ready);

        // Second lease adopts in-flight 'warming' PVC.
        let second = lease_standby_pvc(
            pool,
            "sandboxes",
            "org-snap-1",
            "snap-1",
            pool_name,
            rev,
            "env-2",
        )
        .await?
        .expect("should adopt warming PVC");
        ensure!(second.pvc_uid == "uid-warming" && !second.was_ready);

        // Trigger blocks illegal mutation of org_id and state regression from leased -> warming.
        let mutate_org = sqlx::query(
            "UPDATE snapshot_standby_pvcs SET org_id = 'org-snap-2' WHERE pvc_uid = 'uid-ready'",
        )
        .execute(pool)
        .await;
        ensure!(mutate_org.is_err(), "org_id mutation must be rejected");
        let regress = sqlx::query(
            "UPDATE snapshot_standby_pvcs SET state = 'warming', leased_environment_id = NULL WHERE pvc_uid = 'uid-ready'",
        )
        .execute(pool)
        .await;
        ensure!(
            regress.is_err(),
            "leased -> warming regression must be rejected"
        );

        // Reconciler hides freshly leased rows, but surfaces stale (>60s) unreferenced leased rows
        // and marks snapshot_ready = false when hosted_snapshots transitions to deleting.
        ensure!(
            list_reconciler_standby_pvcs(pool, "sandboxes")
                .await?
                .is_empty()
        );
        sqlx::query(
            "UPDATE snapshot_standby_pvcs
                SET updated_at = now() - interval '120 seconds'
              WHERE pvc_uid = 'uid-ready'",
        )
        .execute(pool)
        .await?;
        sqlx::query("UPDATE hosted_snapshots SET state = 'deleting' WHERE id = 'snap-1'")
            .execute(pool)
            .await?;
        let reconciler_rows = list_reconciler_standby_pvcs(pool, "sandboxes").await?;
        ensure!(reconciler_rows.len() == 1);
        ensure!(reconciler_rows[0].pvc_uid == "uid-ready");
        ensure!(!reconciler_rows[0].snapshot_ready);

        delete_standby_pvc_row(pool, "uid-ready").await?;
        delete_standby_pvc_row(pool, "uid-warming").await?;
        Ok(())
    }
    .await;
    db.finish(res).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_snapshot_standby_pvc_ttl_refresh_and_ready_check() -> anyhow::Result<()> {
    use anyhow::ensure;
    use codewire_orchestration_core::sandbox::direct_pool::snapshot_standby_store::{
        NewSnapshotStandbyPvc, insert_warming_standby_pvc, lease_standby_pvc,
        mark_standby_pvc_draining, promote_standby_pvc_ready, refresh_standby_pvcs_ttl,
        snapshot_is_ready,
    };
    use time::OffsetDateTime;

    use crate::test_database_support::TestDatabase;

    let db = TestDatabase::create().await?;
    let res = async {
        db.user("u-ttl-1").await?;
        db.organization("org-ttl-1").await?;
        db.organization("org-ttl-2").await?;
        let pool = &db.pool;

        sqlx::query(
            "INSERT INTO hosted_snapshots
                (id, org_id, created_by, source_environment_id, name, state, storage_node)
             VALUES ('snap-ttl-1', 'org-ttl-1', 'u-ttl-1', 'env-src-ttl', 's1', 'ready', 'node-alpha')",
        )
        .execute(pool)
        .await?;

        ensure!(snapshot_is_ready(pool, "org-ttl-1", "snap-ttl-1").await?);
        ensure!(!snapshot_is_ready(pool, "org-ttl-2", "snap-ttl-1").await?);

        let rev = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pool_name = "cw-pool-2000m-4096mi-20gi-01234567";
        for (uid, suffix, ttl) in [
            ("uid-ttl-ready", "aaaa1111", 60),
            ("uid-ttl-warming", "bbbb2222", 60),
            ("uid-ttl-long", "cccc3333", 3600),
            ("uid-ttl-leased", "dddd4444", 60),
            ("uid-ttl-draining", "eeee5555", 60),
        ] {
            let slot = format!("cw-dpool-2000m-4096mi-20gi-01234567-{suffix}");
            let pvc = format!("{slot}-workspace");
            insert_warming_standby_pvc(
                pool,
                &NewSnapshotStandbyPvc {
                    pvc_uid: uid,
                    namespace: "sandboxes",
                    org_id: "org-ttl-1",
                    snapshot_id: "snap-ttl-1",
                    pvc_name: &pvc,
                    slot_name: &slot,
                    pool_name,
                    pool_revision: rev,
                    storage_node: "node-alpha",
                    size_gib: 29,
                    ttl_seconds: ttl,
                },
            )
            .await?;
        }
        ensure!(promote_standby_pvc_ready(pool, "uid-ttl-ready").await?);
        ensure!(promote_standby_pvc_ready(pool, "uid-ttl-leased").await?);
        ensure!(mark_standby_pvc_draining(pool, "uid-ttl-draining").await?);
        let leased = lease_standby_pvc(
            pool,
            "sandboxes",
            "org-ttl-1",
            "snap-ttl-1",
            pool_name,
            rev,
            "env-lease-1",
        )
        .await?
        .expect("should lease one ready PVC");

        let fetch_expires_at = |uid: &str| {
            let uid = uid.to_owned();
            async move {
                sqlx::query_scalar::<_, OffsetDateTime>(
                    "SELECT expires_at FROM snapshot_standby_pvcs WHERE pvc_uid = $1",
                )
                .bind(uid)
                .fetch_one(pool)
                .await
            }
        };
        let long_before = fetch_expires_at("uid-ttl-long").await?;
        let leased_before = fetch_expires_at(&leased.pvc_uid).await?;
        let draining_before = fetch_expires_at("uid-ttl-draining").await?;
        let warming_before = fetch_expires_at("uid-ttl-warming").await?;

        // Wrong org refreshes nothing.
        ensure!(
            refresh_standby_pvcs_ttl(pool, "sandboxes", "org-ttl-2", "snap-ttl-1", 600).await? == 0
        );

        // Refreshing org-ttl-1 touches the 3 active rows (1 remaining ready + 2 warming).
        let updated =
            refresh_standby_pvcs_ttl(pool, "sandboxes", "org-ttl-1", "snap-ttl-1", 600).await?;
        ensure!(
            updated == 3,
            "expected 3 active rows refreshed, got {updated}"
        );

        // Short TTL row extended; longer TTL row preserved (GREATEST); leased & draining untouched.
        ensure!(fetch_expires_at("uid-ttl-warming").await? > warming_before);
        ensure!(fetch_expires_at("uid-ttl-long").await? == long_before);
        ensure!(fetch_expires_at(&leased.pvc_uid).await? == leased_before);
        ensure!(fetch_expires_at("uid-ttl-draining").await? == draining_before);

        sqlx::query("UPDATE hosted_snapshots SET state = 'deleting' WHERE id = 'snap-ttl-1'")
            .execute(pool)
            .await?;
        ensure!(!snapshot_is_ready(pool, "org-ttl-1", "snap-ttl-1").await?);

        Ok(())
    }
    .await;
    db.finish(res).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_snapshot_standby_pvc_concurrent_warming_fanout_leases_without_duplicates()
-> anyhow::Result<()> {
    use std::collections::BTreeSet;

    use anyhow::ensure;
    use codewire_orchestration_core::sandbox::direct_pool::snapshot_standby_store::{
        NewSnapshotStandbyPvc, insert_warming_standby_pvc, lease_standby_pvc,
        list_reconciler_standby_pvcs,
    };

    use crate::test_database_support::TestDatabase;

    let db = TestDatabase::create().await?;
    let res = async {
        db.user("u-fanout-1").await?;
        db.organization("org-fanout-1").await?;
        let pool = &db.pool;

        // Pre-ready staging runs while hosted_snapshots.state is still 'capturing'.
        sqlx::query(
            "INSERT INTO hosted_snapshots
                (id, org_id, created_by, source_environment_id, name, state, storage_node)
             VALUES ('snap-fanout-1', 'org-fanout-1', 'u-fanout-1', 'env-src-1', 'sf1', 'capturing', 'node-alpha')",
        )
        .execute(pool)
        .await?;

        let rev = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pool_name = "cw-pool-2000m-8192mi-120gi-01234567";
        for i in 0..5 {
            let uid = format!("uid-fanout-{i}");
            let slot_name = format!("cw-dpool-2000m-8192mi-120gi-01234567-aaaa000{i}");
            let pvc_name = format!("{slot_name}-workspace");
            insert_warming_standby_pvc(
                pool,
                &NewSnapshotStandbyPvc {
                    pvc_uid: &uid,
                    namespace: "sandboxes",
                    org_id: "org-fanout-1",
                    snapshot_id: "snap-fanout-1",
                    pvc_name: &pvc_name,
                    slot_name: &slot_name,
                    pool_name,
                    pool_revision: rev,
                    storage_node: "node-alpha",
                    size_gib: 120,
                    ttl_seconds: 600,
                },
            )
            .await?;
        }

        // Reconciler must treat 'capturing' snapshots as active so pre-ready
        // warming standbys are never drained before state = 'ready' commits.
        let capturing_rows = list_reconciler_standby_pvcs(pool, "sandboxes").await?;
        ensure!(capturing_rows.len() == 5);
        ensure!(capturing_rows.iter().all(|r| r.snapshot_ready));

        sqlx::query("UPDATE hosted_snapshots SET state = 'ready' WHERE id = 'snap-fanout-1'")
            .execute(pool)
            .await?;

        // Fire 8 concurrent fanout restore leases against the 5 warming standbys.
        let lease_futs = (0..8).map(|i| {
            let env_id = format!("env-fanout-{i}");
            async move {
                lease_standby_pvc(
                    pool,
                    "sandboxes",
                    "org-fanout-1",
                    "snap-fanout-1",
                    pool_name,
                    rev,
                    &env_id,
                )
                .await
            }
        });
        let outcomes = futures::future::try_join_all(lease_futs).await?;
        let leased: Vec<_> = outcomes.into_iter().flatten().collect();
        ensure!(
            leased.len() == 5,
            "expected exactly 5 warming standby leases, got {}",
            leased.len()
        );
        ensure!(leased.iter().all(|l| !l.was_ready));
        let unique_uids: BTreeSet<&str> = leased.iter().map(|l| l.pvc_uid.as_str()).collect();
        ensure!(
            unique_uids.len() == 5,
            "concurrent fanout produced duplicate standby claims: {unique_uids:?}"
        );
        Ok(())
    }
    .await;
    db.finish(res).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_metal_v2_plain_sandbox_eligible_for_live_checkpoint_and_fails_closed_with_secrets() {
    async fn attach_binding_with_secrets(
        pool: &PgPool,
        env_id: &str,
        interception: Option<bool>,
        managed_credential_clients: &str,
        projection_selection_sha256: Option<&str>,
        bound_secrets: serde_json::Value,
    ) {
        let pod_uid = uuid::Uuid::new_v4().to_string();
        let claim_uid = uuid::Uuid::new_v4().to_string();
        let sandbox_uid = uuid::Uuid::new_v4().to_string();
        let pvc_uid = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO sandbox_workspace_bindings
               (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid,
                workspace_pvc_uid, operation_generation, projection_selection_sha256,
                managed_credential_clients, credential_scope, interception, bound_secrets)
             VALUES ($1, $2, 'metal-v2', 'pod-live', $3, $4, $5, 1, $6, $7, 'pod', $8, $9)",
        )
        .bind(&pod_uid)
        .bind(env_id)
        .bind(&claim_uid)
        .bind(&sandbox_uid)
        .bind(&pvc_uid)
        .bind(projection_selection_sha256)
        .bind(managed_credential_clients)
        .bind(interception)
        .bind(bound_secrets)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE sandbox_environment_backend
                SET pod_uid = $2, bound_at = now()
              WHERE environment_id = $1",
        )
        .bind(env_id)
        .bind(&pod_uid)
        .execute(pool)
        .await
        .unwrap();
    }

    let pool = connect_test_db().await;
    let empty_clients = codewire_access::ManagedCredentialClients::default().encode();
    assert_eq!(empty_clients, "v1:none");

    // 1. Plain metal-v2 sandbox with interception=false, canonical `v1:none`
    //    managed_credential_clients (exact Dev production encoding from
    //    `pod_scope_capture` / `metal_inline`), and explicit bound_secrets='[]'
    //    IS eligible for live memory+disk checkpoint capture.
    let plain_metal_v1_none =
        seed_source(&pool, "running", "started", "standard", "metal-v2", None).await;
    attach_binding_with_secrets(
        &pool,
        &plain_metal_v1_none.env_id,
        Some(false),
        &empty_clients,
        None,
        serde_json::json!([]),
    )
    .await;
    let mut tx = pool.begin().await.unwrap();
    assert!(
        source_live_interception(&mut tx, &plain_metal_v1_none.env_id)
            .await
            .unwrap(),
        "plain metal-v2 sandbox with canonical v1:none managed_credential_clients must be eligible for live checkpoint"
    );
    tx.rollback().await.unwrap();

    // 1b. Legacy empty-string managed_credential_clients remains eligible too.
    let plain_metal = seed_source(&pool, "running", "started", "standard", "metal-v2", None).await;
    attach_binding_with_secrets(
        &pool,
        &plain_metal.env_id,
        Some(false),
        "",
        None,
        serde_json::json!([]),
    )
    .await;
    let mut tx = pool.begin().await.unwrap();
    assert!(
        source_live_interception(&mut tx, &plain_metal.env_id)
            .await
            .unwrap(),
        "plain metal-v2 sandbox with empty managed_credential_clients must be eligible for live checkpoint"
    );
    tx.rollback().await.unwrap();

    // 2. Non-intercepted metal-v2 sandbox with non-empty bound_secrets MUST fail closed.
    let secret_metal = seed_source(&pool, "running", "started", "standard", "metal-v2", None).await;
    attach_binding_with_secrets(
        &pool,
        &secret_metal.env_id,
        Some(false),
        &empty_clients,
        None,
        serde_json::json!(["secret-1"]),
    )
    .await;
    let mut tx = pool.begin().await.unwrap();
    assert!(
        !source_live_interception(&mut tx, &secret_metal.env_id)
            .await
            .unwrap(),
        "non-intercepted metal-v2 sandbox with bound_secrets must fail closed"
    );
    tx.rollback().await.unwrap();

    // 2b. Non-intercepted metal-v2 sandbox with any managed credential client
    //     or projection digest MUST fail closed.
    let dummy_sha = "a".repeat(64);
    for (label, clients, proj) in [
        ("managed_client", "v1:anthropic", None),
        (
            "intercepted_client_pair",
            "v1:none;intercepted=v1:anthropic",
            None,
        ),
        (
            "projection_digest",
            empty_clients.as_str(),
            Some(dummy_sha.as_str()),
        ),
    ] {
        let env = seed_source(&pool, "running", "started", "standard", "metal-v2", None).await;
        attach_binding_with_secrets(
            &pool,
            &env.env_id,
            Some(false),
            clients,
            proj,
            serde_json::json!([]),
        )
        .await;
        let mut tx = pool.begin().await.unwrap();
        assert!(
            !source_live_interception(&mut tx, &env.env_id)
                .await
                .unwrap(),
            "non-intercepted metal-v2 sandbox with {label} must fail closed"
        );
        tx.rollback().await.unwrap();
    }

    // 2c. Confidential metal-v2 sandbox MUST fail closed even with v1:none and empty secrets.
    let conf_metal = seed_source(
        &pool,
        "running",
        "started",
        "confidential",
        "metal-v2",
        None,
    )
    .await;
    attach_binding_with_secrets(
        &pool,
        &conf_metal.env_id,
        Some(false),
        &empty_clients,
        None,
        serde_json::json!([]),
    )
    .await;
    let mut tx = pool.begin().await.unwrap();
    assert!(
        !source_live_interception(&mut tx, &conf_metal.env_id)
            .await
            .unwrap(),
        "confidential metal-v2 sandbox must fail closed"
    );
    tx.rollback().await.unwrap();

    // 3. Non-intercepted K8s `standard` sandbox still fails closed even with v1:none and empty secrets.
    let k8s_std = seed_source(&pool, "running", "started", "standard", "standard", None).await;
    attach_binding_with_secrets(
        &pool,
        &k8s_std.env_id,
        Some(false),
        &empty_clients,
        None,
        serde_json::json!([]),
    )
    .await;
    let mut tx = pool.begin().await.unwrap();
    assert!(
        !source_live_interception(&mut tx, &k8s_std.env_id)
            .await
            .unwrap(),
        "non-intercepted K8s standard sandbox must remain fail-closed"
    );
    tx.rollback().await.unwrap();
}
