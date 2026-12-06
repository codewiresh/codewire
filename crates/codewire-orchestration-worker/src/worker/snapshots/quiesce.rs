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
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::daemon_rpc::{
    DaemonSuspend, environment_daemon_suspend_for_worker, environment_daemon_wake_for_worker,
};
use crate::pause_records::{self, PauseEvent, Record, VmState};
use crate::runtime::{Placement, RuntimeDriver};
use crate::sandbox::template::RUNTIME_PROFILE_STANDARD;
use crate::worker::credential_relay::CREDENTIAL_RELAY_BINDINGS_CHANNEL;

/// How far the Pod's node and the database clocks may disagree when matching
/// an already-paused Sandbox's `suspended_at` mark against its pause records.
const CLOCK_SLACK_MS: i64 = 5_000;

/// How a source environment's disk is captured (#3046, #7116).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CaptureMode {
    /// Source is stopped (including hibernated); disk is captured directly.
    Stopped,
    /// Source is a running `standard` Sandbox already VM-paused
    /// (`suspended_at` set); verify the host-observed pause record and capture
    /// without waking it.
    RunningAlreadyPaused { suspended_at: DateTime<Utc> },
    /// Source is an active running `standard` Sandbox; quiesce (freeze +
    /// `syncfs` + VM pause), capture the raw VolumeSnapshot, and always
    /// resume/thaw it afterwards.
    RunningActive,
}

/// Source environment columns read under `FOR NO KEY UPDATE` during raw capture.
#[derive(Debug, sqlx::FromRow)]
pub(super) struct CaptureSourceRow {
    pub(super) state: String,
    pub(super) desired_state: String,
    pub(super) isolation_tier: String,
    pub(super) runtime_profile: String,
    pub(super) suspended_at: Option<DateTime<Utc>>,
}

/// Decides whether a source environment may be captured and how.
///
/// A confidential volume is a raw device only its guest can read and is never
/// capturable. Any non-confidential environment in `stopped/stopped` is
/// captured directly; a running `standard` environment in `running/started` is
/// captured live (quiesced when active, or kept paused when `suspended_at` is
/// already set).
pub(super) fn classify_capture_source(row: &CaptureSourceRow) -> Option<CaptureMode> {
    if row.isolation_tier == "confidential" {
        return None;
    }
    match (
        row.state.as_str(),
        row.desired_state.as_str(),
        row.runtime_profile.as_str(),
    ) {
        ("stopped", "stopped", _) => Some(CaptureMode::Stopped),
        ("running", "started", RUNTIME_PROFILE_STANDARD) => match row.suspended_at {
            Some(suspended_at) => Some(CaptureMode::RunningAlreadyPaused { suspended_at }),
            None => Some(CaptureMode::RunningActive),
        },
        _ => None,
    }
}

/// Timing bounds for live snapshot quiesce and guaranteed resume.
#[derive(Debug, Clone, Copy)]
pub(super) struct QuiesceConfig {
    pub(super) suspend_busy_retry_timeout: Duration,
    pub(super) suspend_busy_retry_interval: Duration,
    pub(super) pause_wait_timeout: Duration,
    pub(super) pause_poll_interval: Duration,
    pub(super) wake_attempt_timeout: Duration,
    pub(super) wake_max_attempts: usize,
    pub(super) wake_retry_backoff: Duration,
}

impl Default for QuiesceConfig {
    fn default() -> Self {
        Self {
            suspend_busy_retry_timeout: Duration::from_secs(2),
            suspend_busy_retry_interval: Duration::from_millis(50),
            pause_wait_timeout: Duration::from_secs(10),
            pause_poll_interval: Duration::from_millis(100),
            wake_attempt_timeout: Duration::from_secs(5),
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
pub(super) fn observed_existing_pause(records: &[Record], suspended_at: DateTime<Utc>) -> bool {
    let Some(latest) = latest_pause_state(records) else {
        return false;
    };
    let marked_ms = suspended_at.timestamp_millis();
    latest.state == VmState::Paused
        && latest.since_unix_ms >= marked_ms.saturating_sub(CLOCK_SLACK_MS)
}

/// Seam for live-snapshot daemon and host-log interactions so unit and
/// disposable-DB tests can drive every quiesce, failure, and timeout path
/// without a Kubernetes cluster.
#[async_trait]
pub(super) trait LiveQuiescer: Send + Sync {
    async fn resolve_pod_name(
        &self,
        namespace: &str,
        environment_id: &str,
        known_pod_name: &str,
    ) -> anyhow::Result<String>;

    async fn read_pause_records(
        &self,
        namespace: &str,
        pod_name: &str,
    ) -> anyhow::Result<Vec<Record>>;

    async fn ask_suspend(
        &self,
        namespace: &str,
        environment_id: &str,
    ) -> anyhow::Result<DaemonSuspend>;

    async fn wake_vm(&self, namespace: &str, environment_id: &str) -> anyhow::Result<()>;

    async fn notify_credential_relay(&self, environment_id: &str);
}

/// Production [`LiveQuiescer`] backed by the worker's `RuntimeDriver` and
/// daemon RPC helpers.
pub(super) struct RuntimeLiveQuiescer {
    pool: PgPool,
    runtime: Arc<dyn RuntimeDriver>,
    session_secret: Zeroizing<String>,
}

impl RuntimeLiveQuiescer {
    pub(super) fn new(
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

    async fn read_pause_records(
        &self,
        namespace: &str,
        pod_name: &str,
    ) -> anyhow::Result<Vec<Record>> {
        let log = self
            .runtime
            .runtime_log_since(
                &Placement::new(namespace),
                pod_name,
                pause_records::READ_WINDOW,
                pause_records::READ_LIMIT_BYTES,
            )
            .await?;
        let parsed = pause_records::read(&log);
        if parsed.refused > 0 {
            tracing::warn!(
                pod_name,
                refused = parsed.refused,
                "hosted snapshot: refused malformed pause records"
            );
        }
        Ok(parsed.records())
    }

    async fn ask_suspend(
        &self,
        namespace: &str,
        environment_id: &str,
    ) -> anyhow::Result<DaemonSuspend> {
        environment_daemon_suspend_for_worker(
            &self.pool,
            Some(self.runtime.as_ref()),
            &self.session_secret,
            namespace,
            environment_id,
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
    cfg: QuiesceConfig,
) -> anyhow::Result<DaemonSuspend> {
    let deadline = Instant::now() + cfg.suspend_busy_retry_timeout;
    loop {
        match quiescer.ask_suspend(namespace, environment_id).await? {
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
/// pause after `baseline` is confirmed.
pub(super) async fn wait_for_fresh_pause(
    quiescer: &dyn LiveQuiescer,
    namespace: &str,
    pod_name: &str,
    baseline: Option<ObservedPauseState>,
    cfg: QuiesceConfig,
) -> anyhow::Result<()> {
    let deadline = Instant::now() + cfg.pause_wait_timeout;
    loop {
        if let Ok(records) = quiescer.read_pause_records(namespace, pod_name).await
            && observed_fresh_pause(&records, baseline)
        {
            return Ok(());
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
    suspended_at: DateTime<Utc>,
    cfg: QuiesceConfig,
) -> anyhow::Result<()> {
    let deadline = Instant::now() + cfg.pause_wait_timeout;
    loop {
        if let Ok(records) = quiescer.read_pause_records(namespace, pod_name).await
            && observed_existing_pause(&records, suspended_at)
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

/// Guarantees that an active VM paused for raw capture is resumed on normal
/// completion, error, timeout, or even activity cancellation/drop.
///
/// Never armed for stopped sources or sources that were already VM-paused
/// (`suspended_at IS NOT NULL`).
pub(super) struct ResumeGuard {
    quiescer: Arc<dyn LiveQuiescer>,
    snapshot_id: String,
    environment_id: String,
    armed_namespace: Option<String>,
    cfg: QuiesceConfig,
}

impl ResumeGuard {
    pub(super) fn disarmed(
        quiescer: Arc<dyn LiveQuiescer>,
        snapshot_id: String,
        environment_id: String,
        cfg: QuiesceConfig,
    ) -> Self {
        Self {
            quiescer,
            snapshot_id,
            environment_id,
            armed_namespace: None,
            cfg,
        }
    }

    pub(super) fn arm(&mut self, namespace: String) {
        self.armed_namespace = Some(namespace);
    }

    /// Disarms the drop fallback and resumes the VM inline when armed.
    pub(super) async fn resume_now(&mut self) -> anyhow::Result<()> {
        let Some(namespace) = self.armed_namespace.take() else {
            return Ok(());
        };
        resume_with_retries(&*self.quiescer, &namespace, &self.environment_id, self.cfg).await
    }
}

impl Drop for ResumeGuard {
    fn drop(&mut self) {
        let Some(namespace) = self.armed_namespace.take() else {
            return;
        };
        let quiescer = Arc::clone(&self.quiescer);
        let snapshot_id = self.snapshot_id.clone();
        let environment_id = self.environment_id.clone();
        let cfg = self.cfg;
        tracing::warn!(
            snapshot_id,
            environment_id,
            "hosted snapshot: capture cancelled while VM was quiesced; spawning fallback resume"
        );
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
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
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::pause_records::{PauseRecord, StateRecord};

    fn source(
        state: &str,
        desired_state: &str,
        isolation_tier: &str,
        runtime_profile: &str,
        suspended_at: Option<DateTime<Utc>>,
    ) -> CaptureSourceRow {
        CaptureSourceRow {
            state: state.to_owned(),
            desired_state: desired_state.to_owned(),
            isolation_tier: isolation_tier.to_owned(),
            runtime_profile: runtime_profile.to_owned(),
            suspended_at,
        }
    }

    #[test]
    fn classify_capture_source_handles_stopped_running_paused_and_refused_states() {
        let paused_at = Utc::now();
        assert_eq!(
            classify_capture_source(&source("stopped", "stopped", "standard", "standard", None)),
            Some(CaptureMode::Stopped)
        );
        assert_eq!(
            classify_capture_source(&source("stopped", "stopped", "standard", "commodity", None)),
            Some(CaptureMode::Stopped)
        );
        assert_eq!(
            classify_capture_source(&source("running", "started", "standard", "standard", None)),
            Some(CaptureMode::RunningActive)
        );
        assert_eq!(
            classify_capture_source(&source(
                "running",
                "started",
                "standard",
                "standard",
                Some(paused_at),
            )),
            Some(CaptureMode::RunningAlreadyPaused {
                suspended_at: paused_at
            })
        );

        for (state, desired, tier, profile) in [
            ("running", "started", "standard", "commodity"),
            ("running", "started", "standard", "runc"),
            ("running", "started", "standard", ""),
            ("running", "stopped", "standard", "standard"),
            ("running", "destroyed", "standard", "standard"),
            ("stopped", "started", "standard", "standard"),
            ("stopping", "stopped", "standard", "standard"),
            ("creating", "started", "standard", "standard"),
            ("stopped", "destroyed", "standard", "standard"),
            ("destroyed", "destroyed", "standard", "standard"),
            ("stopped", "stopped", "confidential", "confidential"),
            ("running", "started", "confidential", "standard"),
        ] {
            assert_eq!(
                classify_capture_source(&source(state, desired, tier, profile, None)),
                None,
                "({state}, {desired}, {tier}, {profile})"
            );
        }
    }

    #[test]
    fn observed_fresh_pause_requires_paused_state_strictly_after_baseline() {
        let state_running_0 = Record::State(StateRecord {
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
        let resumed_2 = Record::Pause(PauseRecord {
            event: PauseEvent::Resumed,
            generation: 1,
            sequence: 2,
            at_unix_ms: 3_000,
        });
        let paused_3 = Record::Pause(PauseRecord {
            event: PauseEvent::Paused,
            generation: 1,
            sequence: 3,
            at_unix_ms: 4_000,
        });

        // Empty or running-only log does not satisfy fresh pause.
        assert!(!observed_fresh_pause(&[], None));
        assert!(!observed_fresh_pause(&[state_running_0], None));

        // First pause of boot matches with baseline None or sequence 0.
        assert!(observed_fresh_pause(&[state_running_0, paused_1], None));
        let base_0 = latest_pause_state(&[state_running_0]);
        assert!(observed_fresh_pause(&[state_running_0, paused_1], base_0));

        // A stale pause already present in baseline does NOT match.
        let base_paused_1 = latest_pause_state(&[paused_1]);
        assert!(!observed_fresh_pause(&[paused_1], base_paused_1));
        assert!(!observed_fresh_pause(&[paused_1, resumed_2], base_paused_1));
        assert!(observed_fresh_pause(
            &[paused_1, resumed_2, paused_3],
            base_paused_1
        ));

        // A pause followed by an unexpected wake does NOT match.
        assert!(!observed_fresh_pause(
            &[state_running_0, paused_1, resumed_2],
            base_0
        ));
    }

    #[test]
    fn observed_existing_pause_accepts_periodic_state_records_and_rejects_resumed() {
        let marked_at = DateTime::from_timestamp_millis(100_000).unwrap();
        // Periodic `vm-pause-state` hours later still reports `since_unix_ms`
        // at the pause start (within CLOCK_SLACK_MS of `suspended_at`).
        let state_paused = Record::State(StateRecord {
            generation: 2,
            sequence: 5,
            state: VmState::Paused,
            since_unix_ms: 99_500,
        });
        assert!(observed_existing_pause(&[state_paused], marked_at));

        // A pause from long before `suspended_at` does not satisfy a newer mark.
        let stale_paused = Record::State(StateRecord {
            generation: 2,
            sequence: 1,
            state: VmState::Paused,
            since_unix_ms: 10_000,
        });
        assert!(!observed_existing_pause(&[stale_paused], marked_at));

        // Once resumed, the Sandbox is no longer paused.
        let resumed = Record::Pause(PauseRecord {
            event: PauseEvent::Resumed,
            generation: 2,
            sequence: 6,
            at_unix_ms: 105_000,
        });
        assert!(!observed_existing_pause(
            &[state_paused, resumed],
            marked_at
        ));
    }

    struct TestQuiescer {
        wake_failures_left: AtomicUsize,
        wake_calls: AtomicUsize,
        relay_notifies: AtomicUsize,
        suspend_responses: Mutex<std::collections::VecDeque<DaemonSuspend>>,
    }

    #[async_trait]
    impl LiveQuiescer for TestQuiescer {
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
            Ok(Vec::new())
        }

        async fn ask_suspend(
            &self,
            _namespace: &str,
            _environment_id: &str,
        ) -> anyhow::Result<DaemonSuspend> {
            Ok(self
                .suspend_responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(DaemonSuspend::Accepted))
        }

        async fn wake_vm(&self, _namespace: &str, _environment_id: &str) -> anyhow::Result<()> {
            self.wake_calls.fetch_add(1, Ordering::SeqCst);
            if self
                .wake_failures_left
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_ok()
            {
                anyhow::bail!("transient dial reset");
            }
            Ok(())
        }

        async fn notify_credential_relay(&self, _environment_id: &str) {
            self.relay_notifies.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn ask_suspend_retries_busy_and_resume_retries_transient_wake_errors() {
        let quiescer = Arc::new(TestQuiescer {
            wake_failures_left: AtomicUsize::new(2),
            wake_calls: AtomicUsize::new(0),
            relay_notifies: AtomicUsize::new(0),
            suspend_responses: Mutex::new(
                [DaemonSuspend::NotAccepted, DaemonSuspend::Accepted].into(),
            ),
        });
        let cfg = QuiesceConfig {
            suspend_busy_retry_timeout: Duration::from_secs(1),
            suspend_busy_retry_interval: Duration::from_millis(5),
            pause_wait_timeout: Duration::from_millis(50),
            pause_poll_interval: Duration::from_millis(5),
            wake_attempt_timeout: Duration::from_secs(1),
            wake_max_attempts: 3,
            wake_retry_backoff: Duration::from_millis(5),
        };
        assert_eq!(
            ask_suspend_with_retry(&*quiescer, "ns", "env-1", cfg)
                .await
                .unwrap(),
            DaemonSuspend::Accepted
        );
        resume_with_retries(&*quiescer, "ns", "env-1", cfg)
            .await
            .unwrap();
        assert_eq!(quiescer.wake_calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn armed_resume_guard_spawns_fallback_wake_when_dropped_without_resume() {
        let quiescer = Arc::new(TestQuiescer {
            wake_failures_left: AtomicUsize::new(0),
            wake_calls: AtomicUsize::new(0),
            relay_notifies: AtomicUsize::new(0),
            suspend_responses: Mutex::new(Default::default()),
        });
        let cfg = QuiesceConfig {
            wake_retry_backoff: Duration::from_millis(5),
            ..QuiesceConfig::default()
        };
        {
            let mut guard =
                ResumeGuard::disarmed(quiescer.clone(), "snap-1".into(), "env-1".into(), cfg);
            guard.arm("ns".into());
            // Dropped without calling `resume_now` (simulating cancellation).
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while quiescer.wake_calls.load(Ordering::SeqCst) == 0
                || quiescer.relay_notifies.load(Ordering::SeqCst) == 0
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("dropped armed ResumeGuard must spawn fallback wake");
    }
}
