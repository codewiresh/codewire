use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::pause_records::{PauseRecord, StateRecord};

fn source(
    state: &str,
    desired_state: &str,
    isolation_tier: &str,
    runtime_profile: &str,
    suspended_at: Option<OffsetDateTime>,
) -> CaptureSourceRow {
    CaptureSourceRow {
        state: state.to_owned(),
        desired_state: desired_state.to_owned(),
        isolation_tier: isolation_tier.to_owned(),
        runtime_profile: runtime_profile.to_owned(),
        suspended_at,
        cpu_millicores: 2000,
        memory_mb: 4096,
        disk_gb: 120,
    }
}

#[test]
fn classify_capture_source_handles_stopped_running_paused_and_refused_states() {
    let paused_at = OffsetDateTime::now_utc();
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
    let marked_at =
        codewire_orchestration_core::time_util::from_unix_timestamp_millis(100_000).unwrap();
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
    suspend_calls: Mutex<Vec<bool>>,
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

    async fn read_runtime_log_records(
        &self,
        _namespace: &str,
        _pod_name: &str,
    ) -> anyhow::Result<RuntimeLogRecords> {
        Ok(RuntimeLogRecords::default())
    }

    async fn ask_suspend(
        &self,
        _namespace: &str,
        _environment_id: &str,
        capture_memory: bool,
    ) -> anyhow::Result<DaemonSuspend> {
        self.suspend_calls.lock().unwrap().push(capture_memory);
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
        suspend_calls: Mutex::new(Vec::new()),
        suspend_responses: Mutex::new([DaemonSuspend::NotAccepted, DaemonSuspend::Accepted].into()),
    });
    let cfg = QuiesceConfig {
        suspend_busy_retry_timeout: Duration::from_secs(1),
        suspend_busy_retry_interval: Duration::from_millis(5),
        pause_wait_timeout: Duration::from_millis(50),
        snapshot_pause_wait_timeout: Duration::from_millis(50),
        pause_poll_interval: Duration::from_millis(5),
        wake_attempt_timeout: Duration::from_secs(1),
        wake_max_attempts: 3,
        wake_retry_backoff: Duration::from_millis(5),
    };
    assert_eq!(
        ask_suspend_with_retry(&*quiescer, "ns", "env-1", false, cfg)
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
        suspend_calls: Mutex::new(Vec::new()),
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

#[tokio::test]
async fn armed_repark_guard_spawns_fallback_plain_suspend_when_dropped_without_disarm() {
    let quiescer = Arc::new(TestQuiescer {
        wake_failures_left: AtomicUsize::new(0),
        wake_calls: AtomicUsize::new(0),
        relay_notifies: AtomicUsize::new(0),
        suspend_calls: Mutex::new(Vec::new()),
        suspend_responses: Mutex::new(Default::default()),
    });
    let cfg = QuiesceConfig {
        wake_retry_backoff: Duration::from_millis(5),
        ..QuiesceConfig::default()
    };
    {
        let mut guard =
            ResumeGuard::disarmed(quiescer.clone(), "snap-2".into(), "env-2".into(), cfg);
        guard.arm_repark("ns".into());
        // Dropped without disarming (simulating activity cancellation after wake_vm).
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        while quiescer.suspend_calls.lock().unwrap().is_empty()
            || quiescer.relay_notifies.load(Ordering::SeqCst) == 0
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("dropped armed Repark guard must spawn fallback plain suspend");
    assert_eq!(*quiescer.suspend_calls.lock().unwrap(), vec![false]);
    assert_eq!(quiescer.wake_calls.load(Ordering::SeqCst), 0);
}

struct DirectResumeTestQuiescer {
    direct_result: Mutex<anyhow::Result<bool>>,
    direct_calls: AtomicUsize,
    wake_calls: AtomicUsize,
    wake_delay: Duration,
}

#[async_trait]
impl LiveQuiescer for DirectResumeTestQuiescer {
    async fn resolve_pod_name(&self, _: &str, _: &str, known: &str) -> anyhow::Result<String> {
        Ok(known.to_owned())
    }

    async fn read_runtime_log_records(
        &self,
        _: &str,
        _: &str,
    ) -> anyhow::Result<RuntimeLogRecords> {
        Ok(RuntimeLogRecords::default())
    }

    async fn ask_suspend(&self, _: &str, _: &str, _: bool) -> anyhow::Result<DaemonSuspend> {
        Ok(DaemonSuspend::Accepted)
    }

    async fn wake_vm(&self, _: &str, _: &str) -> anyhow::Result<()> {
        if !self.wake_delay.is_zero() {
            tokio::time::sleep(self.wake_delay).await;
        }
        self.wake_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn direct_resume_vm(&self, _: &str, _: &str) -> anyhow::Result<bool> {
        self.direct_calls.fetch_add(1, Ordering::SeqCst);
        match &*self.direct_result.lock().unwrap() {
            Ok(applied) => Ok(*applied),
            Err(err) => Err(anyhow::anyhow!("{err}")),
        }
    }

    async fn notify_credential_relay(&self, _: &str) {}
}

#[tokio::test]
async fn resume_guard_uses_direct_resume_fast_path_with_background_daemon_poke() {
    let quiescer = Arc::new(DirectResumeTestQuiescer {
        direct_result: Mutex::new(Ok(true)),
        direct_calls: AtomicUsize::new(0),
        wake_calls: AtomicUsize::new(0),
        wake_delay: Duration::from_millis(60),
    });
    let cfg = QuiesceConfig::for_metal_v2();
    let mut guard =
        ResumeGuard::disarmed(quiescer.clone(), "snap-fast".into(), "env-fast".into(), cfg);
    guard.arm("metal-v2".into());

    let started = Instant::now();
    let used_direct = guard.resume_now_with_mode().await.unwrap();
    assert!(used_direct);
    assert_eq!(quiescer.direct_calls.load(Ordering::SeqCst), 1);
    assert!(
        started.elapsed() < Duration::from_millis(50),
        "direct resume must not block on background daemon GetHealth poke"
    );

    tokio::time::timeout(Duration::from_secs(1), async {
        while quiescer.wake_calls.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("background daemon GetHealth poke must complete after direct resume");
}

#[tokio::test]
async fn resume_guard_falls_back_to_daemon_wake_when_direct_resume_declines_or_errors() {
    for result in [Ok(false), Err(anyhow::anyhow!("transient direct error"))] {
        let quiescer = Arc::new(DirectResumeTestQuiescer {
            direct_result: Mutex::new(result),
            direct_calls: AtomicUsize::new(0),
            wake_calls: AtomicUsize::new(0),
            wake_delay: Duration::ZERO,
        });
        let cfg = QuiesceConfig::for_metal_v2();
        let mut guard =
            ResumeGuard::disarmed(quiescer.clone(), "snap-fb".into(), "env-fb".into(), cfg);
        guard.arm("metal-v2".into());

        let used_direct = guard.resume_now_with_mode().await.unwrap();
        assert!(!used_direct);
        assert_eq!(quiescer.direct_calls.load(Ordering::SeqCst), 1);
        assert_eq!(quiescer.wake_calls.load(Ordering::SeqCst), 1);
    }
}
