//! Quiesced live disk snapshot helpers for running `standard` Sandboxes
//! (#7116, `docs/journeys/snapshots-and-forks.md` `snap-capture-live`).
//!
//! A running `standard` Sandbox's guest disks (`state.raw`, `root.raw`, optional
//! `docker.raw`) are flushed and frozen by the existing suspend path (#5529,
//! #6647): `DaemonService/Suspend` quiets platform connections and asks
//! `cw __pod-runtime` to freeze `/workload`, `syncfs` persistent mounts, and
//! pause vCPUs, emitting a host-observed `vm-pause-record` in the Pod log.
//! Once the CSI `VolumeSnapshot` exists (or fails / times out), active sources
//! are always woken via `DaemonService/GetHealth`, while sources that were
//! already VM-paused (`suspended_at IS NOT NULL`) stay paused.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::daemon_rpc::{
    DaemonSuspend, environment_daemon_suspend_with_options_for_worker,
    environment_daemon_wake_for_worker,
};
use crate::pause_records::{self, PauseEvent, Record, VmState};
use crate::runtime::{DirectVmSleepOutcome, Placement, RuntimeDriver};
use crate::sandbox::template::{RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_STANDARD};
use crate::snapshot_records::{self, CapturedRecord, SnapshotRecord};
use crate::worker::credential_relay::CREDENTIAL_RELAY_BINDINGS_CHANNEL;

/// How far the Pod's node and the database clocks may disagree when matching
/// an already-paused Sandbox's `suspended_at` mark against its pause records.
const CLOCK_SLACK_MS: i64 = 5_000;

/// How a source environment's disk is captured (#3046, #7116).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::worker) enum CaptureMode {
    /// Source is stopped (including hibernated); disk is captured directly.
    Stopped,
    /// Source is a running `standard` Sandbox already VM-paused
    /// (`suspended_at` set); verify the host-observed pause record and capture
    /// without waking it.
    RunningAlreadyPaused { suspended_at: OffsetDateTime },
    /// Source is an active running `standard` Sandbox; quiesce (freeze +
    /// `syncfs` + VM pause), capture the raw VolumeSnapshot, and always
    /// resume/thaw it afterwards.
    RunningActive,
}

/// Source environment columns read under `FOR NO KEY UPDATE` during raw capture.
#[derive(Debug, sqlx::FromRow)]
pub(in crate::worker) struct CaptureSourceRow {
    pub(in crate::worker) state: String,
    pub(in crate::worker) desired_state: String,
    pub(in crate::worker) isolation_tier: String,
    pub(in crate::worker) runtime_profile: String,
    pub(in crate::worker) suspended_at: Option<OffsetDateTime>,
    pub(in crate::worker) cpu_millicores: i32,
    pub(in crate::worker) memory_mb: i32,
    pub(in crate::worker) disk_gb: i32,
}

/// Decides whether a source environment may be captured and how.
///
/// A confidential volume is a raw device only its guest can read and is never
/// capturable. Any non-confidential environment in `stopped/stopped` is
/// captured directly; a running `standard` environment in `running/started` is
/// captured live (quiesced when active, or kept paused when `suspended_at` is
/// already set).
pub(in crate::worker) fn classify_capture_source(row: &CaptureSourceRow) -> Option<CaptureMode> {
    if row.isolation_tier == "confidential" {
        return None;
    }
    match (
        row.state.as_str(),
        row.desired_state.as_str(),
        row.runtime_profile.as_str(),
    ) {
        ("stopped", "stopped", _) => Some(CaptureMode::Stopped),
        ("running", "started", RUNTIME_PROFILE_STANDARD | RUNTIME_PROFILE_METAL_V2) => {
            match row.suspended_at {
                Some(suspended_at) => Some(CaptureMode::RunningAlreadyPaused { suspended_at }),
                None => Some(CaptureMode::RunningActive),
            }
        }
        _ => None,
    }
}

/// Timing bounds for live snapshot quiesce and guaranteed resume.
#[derive(Debug, Clone, Copy)]
pub(in crate::worker) struct QuiesceConfig {
    pub(in crate::worker) suspend_busy_retry_timeout: Duration,
    pub(in crate::worker) suspend_busy_retry_interval: Duration,
    pub(in crate::worker) pause_wait_timeout: Duration,
    /// Longer wait budget when `capture_memory = true` asks `pod-runtime` to
    /// seal Cloud Hypervisor `vm.snapshot` memory files before emitting
    /// `vm-pause-record {"event":"paused"}` (#7242).
    pub(in crate::worker) snapshot_pause_wait_timeout: Duration,
    pub(in crate::worker) pause_poll_interval: Duration,
    pub(in crate::worker) wake_attempt_timeout: Duration,
    pub(in crate::worker) wake_max_attempts: usize,
    pub(in crate::worker) wake_retry_backoff: Duration,
}

impl QuiesceConfig {
    /// Tighter pause-log poll interval and busy-retry cadence for Metal V2
    /// workers whose runtime log is served from an in-memory ring buffer rather
    /// than K8s Pod logs.
    pub(in crate::worker) fn for_metal_v2() -> Self {
        Self {
            suspend_busy_retry_interval: Duration::from_millis(15),
            pause_poll_interval: Duration::from_millis(5),
            ..Self::default()
        }
    }
}

/// Per-phase timings recorded while quiescing a live running source VM for
/// snapshot/checkpoint/fork capture.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct QuiescePhaseTimings {
    pub(super) relay_notify_ms: u64,
    pub(super) resolve_pod_ms: u64,
    pub(super) baseline_log_ms: u64,
    pub(super) ask_suspend_ms: u64,
    pub(super) wait_pause_ms: u64,
    pub(super) pause_polls: u32,
}

impl Default for QuiesceConfig {
    fn default() -> Self {
        Self {
            suspend_busy_retry_timeout: Duration::from_secs(2),
            suspend_busy_retry_interval: Duration::from_millis(50),
            pause_wait_timeout: Duration::from_secs(10),
            snapshot_pause_wait_timeout: Duration::from_secs(120),
            pause_poll_interval: Duration::from_millis(20),
            // Allow headroom when `pod-runtime` unlinks a multi-GiB snapshot
            // checkpoint on LINSTOR during wake; normal wakes return immediately.
            wake_attempt_timeout: Duration::from_secs(15),
            wake_max_attempts: 3,
            wake_retry_backoff: Duration::from_millis(150),
        }
    }
}

/// Latest host-observed pause state and `(generation, sequence)` cursor from
/// `cw __pod-runtime`'s container logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ObservedPauseState {
    pub(super) state: VmState,
    pub(super) generation: u64,
    pub(super) sequence: u64,
    pub(super) since_unix_ms: i64,
}

pub(super) fn latest_pause_state(records: &[Record]) -> Option<ObservedPauseState> {
    records.last().map(|record| match record {
        Record::Pause(pause) => ObservedPauseState {
            state: match pause.event {
                PauseEvent::Paused => VmState::Paused,
                PauseEvent::Resumed => VmState::Running,
            },
            generation: pause.generation,
            sequence: pause.sequence,
            since_unix_ms: i64::try_from(pause.at_unix_ms).unwrap_or(i64::MAX),
        },
        Record::State(state) => ObservedPauseState {
            state: state.state,
            generation: state.generation,
            sequence: state.sequence,
            since_unix_ms: i64::try_from(state.since_unix_ms).unwrap_or(i64::MAX),
        },
    })
}

/// Whether `records` prove a fresh pause completed after `baseline` (the cursor
/// observed before calling `DaemonService/Suspend`).
pub(super) fn observed_fresh_pause(
    records: &[Record],
    baseline: Option<ObservedPauseState>,
) -> bool {
    let Some(latest) = latest_pause_state(records) else {
        return false;
    };
    if latest.state != VmState::Paused {
        return false;
    }
    match baseline {
        Some(prior) => {
            latest.generation > prior.generation
                || (latest.generation == prior.generation && latest.sequence > prior.sequence)
        }
        None => latest.sequence >= 1,
    }
}

/// Whether `records` prove an already-suspended Sandbox (marked at
/// `suspended_at`) is currently VM-paused on the host.
pub(super) fn observed_existing_pause(records: &[Record], suspended_at: OffsetDateTime) -> bool {
    let Some(latest) = latest_pause_state(records) else {
        return false;
    };
    let marked_ms = codewire_orchestration_core::time_util::unix_timestamp_millis(suspended_at);
    latest.state == VmState::Paused
        && latest.since_unix_ms >= marked_ms.saturating_sub(CLOCK_SLACK_MS)
}

/// Host-observed pause and live-snapshot records parsed from one read of
/// `cw __pod-runtime`'s container logs.
#[derive(Debug, Clone, Default)]
pub(in crate::worker) struct RuntimeLogRecords {
    pub(in crate::worker) pause: Vec<Record>,
    pub(in crate::worker) snapshot: Vec<snapshot_records::Logged>,
}

/// Cursor captured before `DaemonService/Suspend` so a live snapshot capture
/// only accepts a `vm-snapshot-record {"event":"captured",...}` emitted for
/// this capture and never an earlier one still inside the log read window.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct SnapshotLogBaseline {
    last: Option<snapshot_records::Logged>,
}

impl SnapshotLogBaseline {
    pub(super) fn from_entries(entries: &[snapshot_records::Logged]) -> Self {
        Self {
            last: entries.last().cloned(),
        }
    }
}

/// Extracts the latest host-observed `vm-snapshot-record {"event":"captured"}`
/// logged strictly after `baseline` whose `restore_generation` matches the
/// observed fresh pause's `generation`. Returns `None` if no fresh snapshot
/// record appeared, the latest fresh record was `capture-failed`, or the
/// generation does not match.
pub(super) fn observed_fresh_snapshot_capture(
    entries: &[snapshot_records::Logged],
    baseline: &SnapshotLogBaseline,
    pause_generation: u64,
) -> Option<CapturedRecord> {
    let fresh: &[snapshot_records::Logged] = match &baseline.last {
        None => entries,
        Some(prior) => {
            if let Some(pos) = entries.iter().rposition(|entry| entry == prior) {
                &entries[pos + 1..]
            } else {
                // `prior` slid out of the rolling log window; keep only entries
                // logged strictly after its timestamp.
                let first_newer = entries
                    .iter()
                    .position(|entry| entry.at_unix_ms > prior.at_unix_ms)?;
                &entries[first_newer..]
            }
        }
    };
    match fresh.last().map(|entry| &entry.record) {
        Some(SnapshotRecord::Captured(captured))
            if captured.restore_generation == pause_generation =>
        {
            Some(captured.clone())
        }
        _ => None,
    }
}

/// Seam for live-snapshot daemon and host-log interactions so unit and
/// disposable-DB tests can drive every quiesce, failure, and timeout path
/// without a Kubernetes cluster.
#[async_trait]
pub(in crate::worker) trait LiveQuiescer: Send + Sync {
    async fn resolve_pod_name(
        &self,
        namespace: &str,
        environment_id: &str,
        known_pod_name: &str,
    ) -> anyhow::Result<String>;

    async fn read_runtime_log_records(
        &self,
        namespace: &str,
        pod_name: &str,
    ) -> anyhow::Result<RuntimeLogRecords>;

    async fn ask_suspend(
        &self,
        namespace: &str,
        environment_id: &str,
        capture_memory: bool,
    ) -> anyhow::Result<DaemonSuspend>;

    async fn wake_vm(&self, namespace: &str, environment_id: &str) -> anyhow::Result<()>;

    /// Fast host-side resume for Metal V2 VMs (`POST /v1/vms/{vm_id}/resume`),
    /// which wakes the paused VMM and thaws `/workload` synchronously without
    /// opening a fresh daemon tunnel + gRPC `GetHealth` round-trip. Returns
    /// `Ok(true)` when applied, or `Ok(false)` to fall back to [`Self::wake_vm`].
    async fn direct_resume_vm(
        &self,
        _namespace: &str,
        _environment_id: &str,
    ) -> anyhow::Result<bool> {
        Ok(false)
    }

    async fn notify_credential_relay(&self, environment_id: &str);
}

/// Production [`LiveQuiescer`] backed by the worker's `RuntimeDriver` and
/// daemon RPC helpers.
pub(in crate::worker) struct RuntimeLiveQuiescer {
    pool: PgPool,
    runtime: Arc<dyn RuntimeDriver>,
    session_secret: Zeroizing<String>,
}

impl RuntimeLiveQuiescer {
    pub(in crate::worker) fn new(
        pool: PgPool,
        runtime: Arc<dyn RuntimeDriver>,
        session_secret: String,
    ) -> Self {
        Self {
            pool,
            runtime,
            session_secret: Zeroizing::new(session_secret),
        }
    }
}

#[async_trait]
impl LiveQuiescer for RuntimeLiveQuiescer {
    async fn resolve_pod_name(
        &self,
        namespace: &str,
        environment_id: &str,
        known_pod_name: &str,
    ) -> anyhow::Result<String> {
        let trimmed = known_pod_name.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
        self.runtime
            .member_name(&Placement::new(namespace), environment_id)
            .await
    }

    async fn read_runtime_log_records(
        &self,
        namespace: &str,
        pod_name: &str,
    ) -> anyhow::Result<RuntimeLogRecords> {
        let log = self
            .runtime
            .runtime_log_since(
                &Placement::new(namespace),
                pod_name,
                snapshot_records::READ_WINDOW,
                snapshot_records::READ_LIMIT_BYTES,
            )
            .await?;
        let pause_parsed = pause_records::read(&log);
        if pause_parsed.refused > 0 {
            tracing::warn!(
                pod_name,
                refused = pause_parsed.refused,
                "hosted snapshot: refused malformed pause records"
            );
        }
        let snapshot_parsed = snapshot_records::read(&log);
        if snapshot_parsed.refused > 0 {
            tracing::warn!(
                pod_name,
                refused = snapshot_parsed.refused,
                "hosted snapshot: refused malformed vm-snapshot-record lines"
            );
        }
        Ok(RuntimeLogRecords {
            pause: pause_parsed.records(),
            snapshot: snapshot_parsed.logged,
        })
    }

    async fn ask_suspend(
        &self,
        namespace: &str,
        environment_id: &str,
        capture_memory: bool,
    ) -> anyhow::Result<DaemonSuspend> {
        environment_daemon_suspend_with_options_for_worker(
            &self.pool,
            Some(self.runtime.as_ref()),
            &self.session_secret,
            namespace,
            environment_id,
            capture_memory,
        )
        .await
        .map_err(|error| anyhow::anyhow!("daemon suspend for live snapshot: {error}"))
    }

    async fn wake_vm(&self, namespace: &str, environment_id: &str) -> anyhow::Result<()> {
        environment_daemon_wake_for_worker(
            &self.pool,
            Some(self.runtime.as_ref()),
            &self.session_secret,
            namespace,
            environment_id,
        )
        .await
        .map_err(|error| anyhow::anyhow!("daemon wake after live snapshot: {error}"))
    }

    async fn direct_resume_vm(
        &self,
        namespace: &str,
        environment_id: &str,
    ) -> anyhow::Result<bool> {
        if namespace != RUNTIME_PROFILE_METAL_V2 {
            return Ok(false);
        }
        match self
            .runtime
            .direct_resume_vm(&Placement::new(namespace), environment_id)
            .await?
        {
            DirectVmSleepOutcome::Applied => Ok(true),
            DirectVmSleepOutcome::Unsupported
            | DirectVmSleepOutcome::Forbidden { .. }
            | DirectVmSleepOutcome::Conflict { .. }
            | DirectVmSleepOutcome::NotFound => Ok(false),
        }
    }

    async fn notify_credential_relay(&self, environment_id: &str) {
        if let Err(error) = sqlx::query("SELECT pg_notify($1, $2)")
            .bind(CREDENTIAL_RELAY_BINDINGS_CHANNEL)
            .bind(environment_id)
            .execute(&self.pool)
            .await
        {
            tracing::debug!(
                environment_id,
                error = %error,
                "hosted snapshot: notify credential relay failed"
            );
        }
    }
}

/// Asks the daemon to suspend, retrying briefly on [`DaemonSuspend::NotAccepted`]
/// while a prior wake finishes clearing the daemon's active suspend flag.
pub(super) async fn ask_suspend_with_retry(
    quiescer: &dyn LiveQuiescer,
    namespace: &str,
    environment_id: &str,
    capture_memory: bool,
    cfg: QuiesceConfig,
) -> anyhow::Result<DaemonSuspend> {
    let deadline = Instant::now() + cfg.suspend_busy_retry_timeout;
    loop {
        match quiescer
            .ask_suspend(namespace, environment_id, capture_memory)
            .await?
        {
            DaemonSuspend::NotAccepted => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(DaemonSuspend::NotAccepted);
                }
                tokio::time::sleep(cfg.suspend_busy_retry_interval.min(remaining)).await;
            }
            other => return Ok(other),
        }
    }
}

/// Polls host-observed `vm-pause-record` / `vm-pause-state` lines until a fresh
/// pause after `baseline` is confirmed. When `capture_memory` is true AND
/// `snapshot_baseline` is `Some` (baseline log read succeeded before suspend),
/// also extracts any fresh `vm-snapshot-record {"event":"captured"}` from the
/// same log read (emitted by `pod-runtime` before `vm-pause-record
/// {"event":"paused"}`).
pub(super) async fn wait_for_fresh_pause(
    quiescer: &dyn LiveQuiescer,
    namespace: &str,
    pod_name: &str,
    baseline: Option<ObservedPauseState>,
    snapshot_baseline: Option<&SnapshotLogBaseline>,
    capture_memory: bool,
    cfg: QuiesceConfig,
) -> anyhow::Result<Option<CapturedRecord>> {
    wait_for_fresh_pause_counted(
        quiescer,
        namespace,
        pod_name,
        baseline,
        snapshot_baseline,
        capture_memory,
        cfg,
    )
    .await
    .map(|(captured, _)| captured)
}

pub(super) async fn wait_for_fresh_pause_counted(
    quiescer: &dyn LiveQuiescer,
    namespace: &str,
    pod_name: &str,
    baseline: Option<ObservedPauseState>,
    snapshot_baseline: Option<&SnapshotLogBaseline>,
    capture_memory: bool,
    cfg: QuiesceConfig,
) -> anyhow::Result<(Option<CapturedRecord>, u32)> {
    let wait_budget = if capture_memory {
        cfg.snapshot_pause_wait_timeout
    } else {
        cfg.pause_wait_timeout
    };
    let deadline = Instant::now() + wait_budget;
    let mut polls = 0u32;
    loop {
        polls = polls.saturating_add(1);
        if let Ok(logs) = quiescer.read_runtime_log_records(namespace, pod_name).await
            && observed_fresh_pause(&logs.pause, baseline)
        {
            let captured = match (capture_memory, snapshot_baseline) {
                (true, Some(snapshot_baseline)) => {
                    latest_pause_state(&logs.pause).and_then(|paused| {
                        observed_fresh_snapshot_capture(
                            &logs.snapshot,
                            snapshot_baseline,
                            paused.generation,
                        )
                    })
                }
                _ => None,
            };
            return Ok((captured, polls));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            anyhow::bail!("timed out waiting for standard VM pause before live snapshot");
        }
        tokio::time::sleep(cfg.pause_poll_interval.min(remaining)).await;
    }
}

/// Polls host-observed pause records until an already-suspended Sandbox is
/// confirmed paused on the host (immediate when already paused; waits briefly
/// if a manual/idle suspend was just accepted).
pub(super) async fn wait_for_existing_pause(
    quiescer: &dyn LiveQuiescer,
    namespace: &str,
    pod_name: &str,
    suspended_at: OffsetDateTime,
    cfg: QuiesceConfig,
) -> anyhow::Result<()> {
    let deadline = Instant::now() + cfg.pause_wait_timeout;
    loop {
        if let Ok(logs) = quiescer.read_runtime_log_records(namespace, pod_name).await
            && observed_existing_pause(&logs.pause, suspended_at)
        {
            return Ok(());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            anyhow::bail!(
                "suspended sandbox did not observe a paused VM state before live snapshot"
            );
        }
        tokio::time::sleep(cfg.pause_poll_interval.min(remaining)).await;
    }
}

/// Wakes a VM that this capture paused, with bounded retries so a transient
/// dial error never leaves the source Sandbox stuck paused.
pub(super) async fn resume_with_retries(
    quiescer: &dyn LiveQuiescer,
    namespace: &str,
    environment_id: &str,
    cfg: QuiesceConfig,
) -> anyhow::Result<()> {
    let attempts = cfg.wake_max_attempts.max(1);
    let mut last_error = None;
    for attempt in 1..=attempts {
        match tokio::time::timeout(
            cfg.wake_attempt_timeout,
            quiescer.wake_vm(namespace, environment_id),
        )
        .await
        {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => {
                last_error = Some(anyhow::anyhow!(
                    "timed out waking quiesced VM after live snapshot"
                ));
            }
        }
        if attempt < attempts {
            tokio::time::sleep(cfg.wake_retry_backoff).await;
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("failed to wake quiesced VM")))
}

/// Re-parks an already-suspended VM woken for live checkpoint capture using a
/// plain `Suspend(capture_memory = false)` with bounded per-attempt timeouts
/// and retries so a transient dial error, capture timeout, or cancellation
/// never leaves a suspended Sandbox stranded awake.
pub(super) async fn repark_with_retries(
    quiescer: &dyn LiveQuiescer,
    namespace: &str,
    environment_id: &str,
    cfg: QuiesceConfig,
) -> anyhow::Result<()> {
    let attempts = cfg.wake_max_attempts.max(1);
    let mut last_error = None;
    for attempt in 1..=attempts {
        match tokio::time::timeout(
            cfg.wake_attempt_timeout,
            ask_suspend_with_retry(quiescer, namespace, environment_id, false, cfg),
        )
        .await
        {
            Ok(Ok(DaemonSuspend::Accepted)) => return Ok(()),
            Ok(Ok(DaemonSuspend::CantSuspend)) => {
                return Err(anyhow::anyhow!(
                    "sandbox daemon refused plain re-suspend after suspended live snapshot"
                ));
            }
            Ok(Ok(DaemonSuspend::NotAccepted)) => {
                last_error = Some(anyhow::anyhow!(
                    "sandbox daemon was busy during plain re-suspend after suspended live snapshot"
                ));
            }
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => {
                last_error = Some(anyhow::anyhow!(
                    "timed out re-parking suspended VM after live snapshot"
                ));
            }
        }
        if attempt < attempts {
            tokio::time::sleep(cfg.wake_retry_backoff).await;
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("failed to re-park suspended VM")))
}

/// Recovery action armed on [`ResumeGuard`].
enum GuardAction {
    Disarmed,
    /// Active VM paused by this capture: wake it after raw capture completes
    /// (or on error, timeout, or cancellation).
    Resume(String),
    /// Previously suspended (`suspended_at IS NOT NULL`) VM woken for live
    /// checkpoint capture: re-park it with plain `Suspend(capture_memory=false)`
    /// unless disarmed once `wait_for_fresh_pause` confirms the fresh pause.
    Repark(String),
}

/// Guarantees that a VM whose pause state was changed by raw capture returns to
/// its prior state on normal completion, error, timeout, or activity
/// cancellation/drop:
/// - Active running VMs (`GuardAction::Resume`) are resumed after capture.
/// - Already-suspended VMs woken for live `vm.snapshot` (`GuardAction::Repark`)
///   are re-parked with plain `Suspend(capture_memory=false)` if fresh pause
///   was not confirmed before unwinding or cancellation.
///
/// Never armed for stopped sources or disk-only suspended captures.
pub(in crate::worker) struct ResumeGuard {
    quiescer: Arc<dyn LiveQuiescer>,
    snapshot_id: String,
    environment_id: String,
    action: GuardAction,
    cfg: QuiesceConfig,
}

impl ResumeGuard {
    pub(in crate::worker) fn disarmed(
        quiescer: Arc<dyn LiveQuiescer>,
        snapshot_id: String,
        environment_id: String,
        cfg: QuiesceConfig,
    ) -> Self {
        Self {
            quiescer,
            snapshot_id,
            environment_id,
            action: GuardAction::Disarmed,
            cfg,
        }
    }

    pub(super) fn arm(&mut self, namespace: String) {
        self.action = GuardAction::Resume(namespace);
    }

    pub(super) fn arm_repark(&mut self, namespace: String) {
        self.action = GuardAction::Repark(namespace);
    }

    pub(super) fn disarm(&mut self) {
        self.action = GuardAction::Disarmed;
    }

    /// Disarms the drop fallback and runs the armed recovery action inline
    /// (waking an active VM or re-parking a woken suspended VM).
    pub(in crate::worker) async fn resume_now(&mut self) -> anyhow::Result<()> {
        self.resume_now_with_mode().await.map(|_| ())
    }

    /// Like [`Self::resume_now`], returning `true` when the fast host-side
    /// Metal V2 direct resume path succeeded (with a background daemon
    /// `GetHealth` poke spawned to release `wait_for_wake`).
    pub(in crate::worker) async fn resume_now_with_mode(&mut self) -> anyhow::Result<bool> {
        match std::mem::replace(&mut self.action, GuardAction::Disarmed) {
            GuardAction::Disarmed => Ok(false),
            GuardAction::Resume(namespace) => {
                match tokio::time::timeout(
                    self.cfg.wake_attempt_timeout,
                    self.quiescer
                        .direct_resume_vm(&namespace, &self.environment_id),
                )
                .await
                {
                    Ok(Ok(true)) => {
                        // The VM is already resumed and thawed on the host; poke
                        // the daemon off-path so `wait_for_wake` releases
                        // `PlatformQuiet` and `CredentialBridge` promptly.
                        let quiescer = Arc::clone(&self.quiescer);
                        let env_id = self.environment_id.clone();
                        let snap_id = self.snapshot_id.clone();
                        let poke_timeout = self.cfg.wake_attempt_timeout;
                        tokio::spawn(async move {
                            match tokio::time::timeout(
                                poke_timeout,
                                quiescer.wake_vm(&namespace, &env_id),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(err)) => {
                                    tracing::debug!(
                                        snapshot_id = %snap_id,
                                        environment_id = %env_id,
                                        error = %err,
                                        "hosted snapshot: post-direct-resume daemon poke failed"
                                    );
                                }
                                Err(_) => {
                                    tracing::debug!(
                                        snapshot_id = %snap_id,
                                        environment_id = %env_id,
                                        "hosted snapshot: post-direct-resume daemon poke timed out"
                                    );
                                }
                            }
                        });
                        return Ok(true);
                    }
                    Ok(Ok(false)) => {}
                    Ok(Err(err)) => {
                        tracing::debug!(
                            snapshot_id = %self.snapshot_id,
                            environment_id = %self.environment_id,
                            error = %err,
                            "hosted snapshot: direct host resume failed; falling back to daemon wake"
                        );
                    }
                    Err(_) => {
                        tracing::debug!(
                            snapshot_id = %self.snapshot_id,
                            environment_id = %self.environment_id,
                            "hosted snapshot: direct host resume timed out; falling back to daemon wake"
                        );
                    }
                }
                resume_with_retries(&*self.quiescer, &namespace, &self.environment_id, self.cfg)
                    .await?;
                Ok(false)
            }
            GuardAction::Repark(namespace) => {
                repark_with_retries(&*self.quiescer, &namespace, &self.environment_id, self.cfg)
                    .await?;
                Ok(false)
            }
        }
    }
}

impl Drop for ResumeGuard {
    fn drop(&mut self) {
        let action = std::mem::replace(&mut self.action, GuardAction::Disarmed);
        if matches!(action, GuardAction::Disarmed) {
            return;
        }
        let quiescer = Arc::clone(&self.quiescer);
        let snapshot_id = self.snapshot_id.clone();
        let environment_id = self.environment_id.clone();
        let cfg = self.cfg;
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        match action {
            GuardAction::Disarmed => {}
            GuardAction::Resume(namespace) => {
                tracing::warn!(
                    snapshot_id,
                    environment_id,
                    "hosted snapshot: capture cancelled while VM was quiesced; spawning fallback resume"
                );
                handle.spawn(async move {
                    if let Err(error) =
                        resume_with_retries(&*quiescer, &namespace, &environment_id, cfg).await
                    {
                        tracing::error!(
                            snapshot_id,
                            environment_id,
                            error = %error,
                            "hosted snapshot: fallback resume after cancellation failed"
                        );
                    }
                    quiescer.notify_credential_relay(&environment_id).await;
                });
            }
            GuardAction::Repark(namespace) => {
                tracing::warn!(
                    snapshot_id,
                    environment_id,
                    "hosted snapshot: suspended live capture cancelled after wake; spawning fallback re-park"
                );
                handle.spawn(async move {
                    if let Err(error) =
                        repark_with_retries(&*quiescer, &namespace, &environment_id, cfg).await
                    {
                        tracing::error!(
                            snapshot_id,
                            environment_id,
                            error = %error,
                            "hosted snapshot: fallback re-park after cancellation failed"
                        );
                    }
                    quiescer.notify_credential_relay(&environment_id).await;
                });
            }
        }
    }
}

#[cfg(test)]
mod tests;
