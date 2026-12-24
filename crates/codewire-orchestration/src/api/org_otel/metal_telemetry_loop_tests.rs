//! Unit and regression tests for [`MetalTelemetryProcessor`] (#8552):
//! - Fail-closed `CW_METAL_ANTI_ABUSE_MODE` parsing
//! - OTLP export via `vm_telemetry_to_otel_metrics` / `enqueue_vm_telemetry_to_org_otel`
//! - Correlated `AntiAbuseScorer` evaluation, ObserveOnly fail-closed default,
//!   idempotent throttle/quarantine enforcement, and bounded state pruning.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use codewire_orchestration_core::runtime::metal::{
    AbusePolicyMode, AbuseScoreInput, AbuseVerdict, AntiAbuseScorer, CgroupCpuStat, CgroupIoStat,
    CgroupVmStats, ContainmentAction, MetalVmPhase, PsiPressure, PsiWindow, VmCounters,
    VmTelemetrySnapshot,
};
use time::OffsetDateTime;

use super::{
    MetalTelemetryProcessor, MetalTelemetryRuntime, OrgOtelSinkProvider, parse_abuse_policy_mode,
};
use crate::api::org_otel::exporter::{
    CircuitBreakerState, OrgOtelBatcherConfig, OrgOtelExportHandle, spawn_org_otel_batcher,
};
use crate::api::org_otel::otlp_wire::OtelResourceContext;
use crate::api::org_otel::transport::OtelHttpClient;

struct RecordingMetalRuntime {
    snapshots: Mutex<Vec<VmTelemetrySnapshot>>,
    contained: Mutex<Vec<(String, ContainmentAction)>>,
}

impl RecordingMetalRuntime {
    fn new(snapshots: Vec<VmTelemetrySnapshot>) -> Self {
        Self {
            snapshots: Mutex::new(snapshots),
            contained: Mutex::new(Vec::new()),
        }
    }

    fn set_snapshots(&self, snapshots: Vec<VmTelemetrySnapshot>) {
        *self.snapshots.lock().unwrap() = snapshots;
    }

    fn contained_calls(&self) -> Vec<(String, ContainmentAction)> {
        self.contained.lock().unwrap().clone()
    }
}

#[async_trait]
impl MetalTelemetryRuntime for RecordingMetalRuntime {
    async fn list_metal_telemetry(&self) -> anyhow::Result<Vec<VmTelemetrySnapshot>> {
        Ok(self.snapshots.lock().unwrap().clone())
    }

    async fn evaluate_and_contain_metal_vm(
        &self,
        environment_id: &str,
        scorer: &AntiAbuseScorer,
        input: &AbuseScoreInput,
    ) -> anyhow::Result<AbuseVerdict> {
        let verdict = scorer.evaluate(input);
        self.contained
            .lock()
            .unwrap()
            .push((environment_id.to_owned(), verdict.effective_action));
        Ok(verdict)
    }
}

struct InMemoryOtelSinks {
    handles: HashMap<String, OrgOtelExportHandle>,
}

impl InMemoryOtelSinks {
    fn new(handles: HashMap<String, OrgOtelExportHandle>) -> Self {
        Self { handles }
    }
}

#[async_trait]
impl OrgOtelSinkProvider for InMemoryOtelSinks {
    async fn metrics_handle_for_org(
        &mut self,
        org_id: &str,
    ) -> anyhow::Result<Option<OrgOtelExportHandle>> {
        Ok(self.handles.get(org_id).cloned())
    }

    fn retain_orgs(&mut self, active_org_ids: &HashSet<String>) {
        self.handles
            .retain(|org_id, _| active_org_ids.contains(org_id));
    }
}

#[allow(clippy::too_many_arguments)]
fn sample_snapshot(
    vm_id: &str,
    env_id: &str,
    org_id: &str,
    ts_secs: i64,
    cpu_usage_usec: u64,
    tap_drops_total: u64,
    psi_cpu: f64,
    throttled: bool,
    quarantined: bool,
) -> VmTelemetrySnapshot {
    VmTelemetrySnapshot {
        vm_id: vm_id.to_owned(),
        environment_id: env_id.to_owned(),
        organization_id: org_id.to_owned(),
        node_name: "metal-node-0".to_owned(),
        phase: MetalVmPhase::Running,
        confidential: false,
        collected_at: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(ts_secs),
        cpu_quota_us: 200_000,
        cpu_period_us: 100_000,
        baseline_cpu_quota_us: 200_000,
        memory_max_bytes: 2 * 1024 * 1024 * 1024,
        cgroup: CgroupVmStats {
            cpu: CgroupCpuStat {
                usage_usec: cpu_usage_usec,
                throttled_usec: 0,
                ..Default::default()
            },
            memory_current_bytes: 512 * 1024 * 1024,
            pids_current: 24,
            io: CgroupIoStat::default(),
            cpu_pressure: PsiPressure {
                some: PsiWindow {
                    avg10: psi_cpu,
                    ..Default::default()
                },
                full: PsiWindow::default(),
            },
            memory_pressure: PsiPressure::default(),
            io_pressure: PsiPressure::default(),
        },
        counters: VmCounters {
            net_rx_bytes: 10_000,
            net_tx_bytes: 20_000,
            block_read_bytes: 30_000,
            block_write_bytes: 40_000,
            ..Default::default()
        },
        tap_drops_total,
        throttled,
        throttled_cpu_percent: throttled.then_some(25),
        quarantined,
    }
}

#[test]
fn parse_abuse_policy_mode_fails_closed_on_missing_or_unknown() {
    assert_eq!(parse_abuse_policy_mode(None), AbusePolicyMode::ObserveOnly);
    assert_eq!(
        parse_abuse_policy_mode(Some("")),
        AbusePolicyMode::ObserveOnly
    );
    assert_eq!(
        parse_abuse_policy_mode(Some("observe_only")),
        AbusePolicyMode::ObserveOnly
    );
    assert_eq!(
        parse_abuse_policy_mode(Some("enforce_throttle")),
        AbusePolicyMode::EnforceThrottle
    );
    assert_eq!(
        parse_abuse_policy_mode(Some("enforce_full")),
        AbusePolicyMode::EnforceFull
    );
    assert_eq!(
        parse_abuse_policy_mode(Some("invalid-mode")),
        AbusePolicyMode::ObserveOnly
    );
}

#[tokio::test]
async fn processor_enqueues_vm_telemetry_to_eligible_org_and_skips_unconfigured() {
    let client = OtelHttpClient::new(Vec::new()).expect("otel client");
    let mut cfg = OrgOtelBatcherConfig::new(
        "https://127.0.0.1:1/v1".to_owned(),
        Vec::new(),
        OtelResourceContext {
            org_id: "org-otel".to_owned(),
            org_slug: "acme".to_owned(),
            deployment_env: "test".to_owned(),
        },
    );
    cfg.flush_interval = Duration::from_secs(60);
    let handle = spawn_org_otel_batcher(client, cfg, CircuitBreakerState::default(), |_, _, _| {});

    let mut handles = HashMap::new();
    handles.insert("org-otel".to_owned(), handle);
    let mut sinks = InMemoryOtelSinks::new(handles);

    let runtime = RecordingMetalRuntime::new(vec![
        sample_snapshot(
            "vm-1",
            "env-1",
            "org-otel",
            1_700_000_000,
            1_000,
            0,
            0.0,
            false,
            false,
        ),
        sample_snapshot(
            "vm-2",
            "env-2",
            "org-none",
            1_700_000_000,
            2_000,
            0,
            0.0,
            false,
            false,
        ),
    ]);

    let mut processor = MetalTelemetryProcessor::new(AntiAbuseScorer::default());
    let summary = processor
        .process_tick(&runtime, &mut sinks)
        .await
        .expect("process_tick");

    assert_eq!(summary.polled_vms, 2);
    // vm_telemetry_to_otel_metrics emits 14 metrics for org-otel and 0 for org-none.
    assert_eq!(summary.otel_metrics_enqueued, 14);
    assert_eq!(summary.scored_vms, 0, "first tick establishes baseline");
    assert_eq!(processor.tracked_vm_count(), 2);
}

#[tokio::test]
async fn processor_scores_abuse_fail_closed_in_observe_only_and_enforces_idempotently() {
    // Tick 1: baseline at t=0.
    // Tick 2: t=+600s, 95% CPU burn with zero disk I/O (+35), high PSI (+15),
    // and TAP drop burst of 60 (+35) => total score 85 (quarantine threshold for Payg).
    let t0 = 1_700_000_000;
    let t1 = t0 + 600;
    let cpu_burn_usec = 1_140_000_000;

    // 1. ObserveOnly (default): alerts without invoking containment.
    let runtime_obs = RecordingMetalRuntime::new(vec![sample_snapshot(
        "vm-abuse",
        "env-abuse",
        "org-1",
        t0,
        0,
        0,
        0.0,
        false,
        false,
    )]);
    let mut sinks = InMemoryOtelSinks::new(HashMap::new());
    let mut obs_processor = MetalTelemetryProcessor::new(AntiAbuseScorer::default());
    obs_processor
        .process_tick(&runtime_obs, &mut sinks)
        .await
        .expect("tick 1");

    let abusive_snap = sample_snapshot(
        "vm-abuse",
        "env-abuse",
        "org-1",
        t1,
        cpu_burn_usec,
        60,
        30.0,
        false,
        false,
    );
    runtime_obs.set_snapshots(vec![abusive_snap.clone()]);

    let summary = obs_processor
        .process_tick(&runtime_obs, &mut sinks)
        .await
        .expect("tick 2");
    assert_eq!(summary.scored_vms, 1);
    assert_eq!(summary.observe_alerts, 1);
    assert_eq!(summary.containment_actions, 0);
    assert!(runtime_obs.contained_calls().is_empty());

    // 2. EnforceFull: applies quarantine once, skips when already quarantined,
    // and prunes tracked state once VM disappears.
    let runtime_full = RecordingMetalRuntime::new(vec![sample_snapshot(
        "vm-abuse",
        "env-abuse",
        "org-1",
        t0,
        0,
        0,
        0.0,
        false,
        false,
    )]);
    let mut full_processor =
        MetalTelemetryProcessor::new(AntiAbuseScorer::with_mode(AbusePolicyMode::EnforceFull));
    full_processor
        .process_tick(&runtime_full, &mut sinks)
        .await
        .expect("full tick 1");

    runtime_full.set_snapshots(vec![abusive_snap.clone()]);
    let summary_apply = full_processor
        .process_tick(&runtime_full, &mut sinks)
        .await
        .expect("full tick 2");
    assert_eq!(summary_apply.containment_actions, 1);
    assert_eq!(
        runtime_full.contained_calls(),
        vec![(
            "env-abuse".to_owned(),
            ContainmentAction::Quarantine {
                pause_vm: true,
                lock_tap: true,
                capture_forensic_snapshot: false,
            }
        )]
    );

    // Tick 3: VM is now marked quarantined; scorer must not re-invoke quarantine.
    let mut already_quarantined = abusive_snap;
    already_quarantined.collected_at =
        OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(t1 + 600);
    already_quarantined.cgroup.cpu.usage_usec = cpu_burn_usec * 2;
    already_quarantined.tap_drops_total = 120;
    already_quarantined.quarantined = true;
    runtime_full.set_snapshots(vec![already_quarantined]);
    let summary_idempotent = full_processor
        .process_tick(&runtime_full, &mut sinks)
        .await
        .expect("full tick 3");
    assert_eq!(summary_idempotent.containment_actions, 0);
    assert_eq!(runtime_full.contained_calls().len(), 1);

    // Tick 4: VM terminated -> bounded tracked state is pruned to 0.
    runtime_full.set_snapshots(Vec::new());
    let summary_pruned = full_processor
        .process_tick(&runtime_full, &mut sinks)
        .await
        .expect("full tick 4");
    assert_eq!(summary_pruned.polled_vms, 0);
    assert_eq!(full_processor.tracked_vm_count(), 0);
}
