//! Hook and configuration scaffolding for periodic incremental `CWDS02` R2
//! backups (15–30 min + on stop/hibernate) of persistent/named Metal V2
//! sandboxes (#9047).
//!
//! This module provides the configuration parser, eligibility policy, parent
//! capture chain tracker, bounded-cardinality Prometheus metrics, and async
//! lifecycle hook trait so stop/hibernate paths and a follow-up orchestration
//! scheduler PR can trigger incremental `CWDS02` backups cleanly without
//! coupling worker internals to R2 credentials.
//!
//! Safety invariants:
//! - Only persistent/named sandboxes are eligible; ephemeral sandboxes are
//!   never backed up periodically.
//! - AMD SEV-SNP confidential VMs are excluded from plaintext host-side
//!   incremental backups.
//! - Periodic interval is clamped to `[15 min, 30 min]` (`900..=1800` s) to
//!   balance RPO against R2 Class-A write volume and NVMe read load.
//! - Disabled by default (`CW_METAL_PERIODIC_R2_BACKUP_ENABLED=false`) until
//!   the follow-up scheduler & Postgres manifest persistence PR lands.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use prometheus::{Encoder as _, IntCounter, IntCounterVec, Opts, Registry, TextEncoder};

use crate::error::WorkerError;
use crate::types::VmPhase;

/// Environment variables configuring periodic incremental R2 backups.
pub const CW_METAL_PERIODIC_R2_BACKUP_ENABLED_ENV: &str = "CW_METAL_PERIODIC_R2_BACKUP_ENABLED";
pub const CW_METAL_PERIODIC_R2_BACKUP_INTERVAL_SECS_ENV: &str =
    "CW_METAL_PERIODIC_R2_BACKUP_INTERVAL_SECS";
pub const CW_METAL_PERIODIC_R2_BACKUP_ON_STOP_ENV: &str = "CW_METAL_PERIODIC_R2_BACKUP_ON_STOP";
pub const CW_METAL_PERIODIC_R2_BACKUP_ON_HIBERNATE_ENV: &str =
    "CW_METAL_PERIODIC_R2_BACKUP_ON_HIBERNATE";
pub const CW_METAL_PERIODIC_R2_BACKUP_MAX_CONCURRENT_ENV: &str =
    "CW_METAL_PERIODIC_R2_BACKUP_MAX_CONCURRENT";
pub const CW_METAL_PERIODIC_R2_BACKUP_MIN_DIRTY_BYTES_ENV: &str =
    "CW_METAL_PERIODIC_R2_BACKUP_MIN_DIRTY_BYTES";

/// Minimum periodic backup interval (15 min).
pub const MIN_PERIODIC_R2_BACKUP_INTERVAL_SECS: u64 = 900;
/// Default periodic backup interval (20 min).
pub const DEFAULT_PERIODIC_R2_BACKUP_INTERVAL_SECS: u64 = 1_200;
/// Maximum periodic backup interval (30 min).
pub const MAX_PERIODIC_R2_BACKUP_INTERVAL_SECS: u64 = 1_800;
/// Default concurrent incremental backup uploads per node.
pub const DEFAULT_PERIODIC_R2_BACKUP_MAX_CONCURRENT: usize = 2;
/// Default minimum dirty-extent delta (4 MiB) required for periodic triggers.
pub const DEFAULT_PERIODIC_R2_BACKUP_MIN_DIRTY_BYTES: u64 = 4 * 1024 * 1024;

/// Bounded-cardinality Prometheus metric names for periodic incremental R2 backups.
pub const PERIODIC_R2_BACKUP_RUNS_TOTAL_METRIC: &str = "metal_worker_periodic_r2_backup_runs_total";
pub const PERIODIC_R2_BACKUP_DELTA_BYTES_TOTAL_METRIC: &str =
    "metal_worker_periodic_r2_backup_delta_bytes_total";
pub const PERIODIC_R2_BACKUP_SKIPPED_BYTES_TOTAL_METRIC: &str =
    "metal_worker_periodic_r2_backup_skipped_bytes_total";

/// Lifecycle event that triggered an incremental R2 backup evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupTrigger {
    /// Background 15–30 min periodic tick while the sandbox is running.
    Periodic,
    /// Synchronous/pre-teardown hook fired when a persistent sandbox stops.
    OnStop,
    /// Pre-sleep hook fired when a persistent sandbox hibernates.
    OnHibernate,
}

impl BackupTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Periodic => "periodic",
            Self::OnStop => "on_stop",
            Self::OnHibernate => "on_hibernate",
        }
    }
}

/// Outcome of evaluating whether a sandbox should run an incremental R2 backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupEligibility {
    Eligible,
    Disabled,
    TriggerDisabled,
    EphemeralSandbox,
    ConfidentialExcluded,
    InvalidPhase,
    CooldownActive,
}

/// Configuration for periodic and lifecycle-triggered incremental R2 backups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodicR2BackupConfig {
    pub enabled: bool,
    pub interval: Duration,
    pub backup_on_stop: bool,
    pub backup_on_hibernate: bool,
    pub max_concurrent: usize,
    pub min_dirty_bytes: u64,
}

impl Default for PeriodicR2BackupConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval: Duration::from_secs(DEFAULT_PERIODIC_R2_BACKUP_INTERVAL_SECS),
            backup_on_stop: true,
            backup_on_hibernate: true,
            max_concurrent: DEFAULT_PERIODIC_R2_BACKUP_MAX_CONCURRENT,
            min_dirty_bytes: DEFAULT_PERIODIC_R2_BACKUP_MIN_DIRTY_BYTES,
        }
    }
}

impl PeriodicR2BackupConfig {
    /// Parse configuration from environment variables with safe bounds.
    pub fn from_env() -> Self {
        Self::from_raw(
            std::env::var(CW_METAL_PERIODIC_R2_BACKUP_ENABLED_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_R2_BACKUP_INTERVAL_SECS_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_R2_BACKUP_ON_STOP_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_R2_BACKUP_ON_HIBERNATE_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_R2_BACKUP_MAX_CONCURRENT_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_R2_BACKUP_MIN_DIRTY_BYTES_ENV)
                .ok()
                .as_deref(),
        )
    }

    pub fn from_raw(
        enabled_raw: Option<&str>,
        interval_secs_raw: Option<&str>,
        on_stop_raw: Option<&str>,
        on_hibernate_raw: Option<&str>,
        max_concurrent_raw: Option<&str>,
        min_dirty_bytes_raw: Option<&str>,
    ) -> Self {
        let enabled = parse_bool_env(enabled_raw, false);
        let interval_secs = interval_secs_raw
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_PERIODIC_R2_BACKUP_INTERVAL_SECS)
            .clamp(
                MIN_PERIODIC_R2_BACKUP_INTERVAL_SECS,
                MAX_PERIODIC_R2_BACKUP_INTERVAL_SECS,
            );
        let backup_on_stop = parse_bool_env(on_stop_raw, true);
        let backup_on_hibernate = parse_bool_env(on_hibernate_raw, true);
        let max_concurrent = max_concurrent_raw
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_PERIODIC_R2_BACKUP_MAX_CONCURRENT)
            .clamp(1, 8);
        let min_dirty_bytes = min_dirty_bytes_raw
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_PERIODIC_R2_BACKUP_MIN_DIRTY_BYTES);
        Self {
            enabled,
            interval: Duration::from_secs(interval_secs),
            backup_on_stop,
            backup_on_hibernate,
            max_concurrent,
            min_dirty_bytes,
        }
    }
}

fn parse_bool_env(raw: Option<&str>, default: bool) -> bool {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| match s.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        })
        .unwrap_or(default)
}

/// Snapshot of a sandbox's backup-relevant metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxBackupTarget {
    pub vm_id: String,
    pub organization_id: String,
    /// `true` for persistent or named sandboxes that survive across stops;
    /// `false` for ephemeral scratch sandboxes.
    pub persistent_or_named: bool,
    pub confidential: bool,
    pub phase: VmPhase,
    pub last_backup_at: Option<Instant>,
    pub last_parent_capture_name: Option<String>,
}

/// Determine whether `target` should execute an incremental R2 backup for
/// `trigger` at instant `now`.
pub fn evaluate_backup_eligibility(
    cfg: &PeriodicR2BackupConfig,
    target: &SandboxBackupTarget,
    trigger: BackupTrigger,
    now: Instant,
) -> BackupEligibility {
    if !cfg.enabled {
        return BackupEligibility::Disabled;
    }
    match trigger {
        BackupTrigger::OnStop if !cfg.backup_on_stop => {
            return BackupEligibility::TriggerDisabled;
        }
        BackupTrigger::OnHibernate if !cfg.backup_on_hibernate => {
            return BackupEligibility::TriggerDisabled;
        }
        _ => {}
    }
    if !target.persistent_or_named {
        return BackupEligibility::EphemeralSandbox;
    }
    if target.confidential {
        return BackupEligibility::ConfidentialExcluded;
    }
    match trigger {
        BackupTrigger::Periodic => {
            if target.phase != VmPhase::Running {
                return BackupEligibility::InvalidPhase;
            }
            if let Some(last) = target.last_backup_at
                && now.saturating_duration_since(last) < cfg.interval
            {
                return BackupEligibility::CooldownActive;
            }
        }
        BackupTrigger::OnStop | BackupTrigger::OnHibernate => {
            if !matches!(
                target.phase,
                VmPhase::Running | VmPhase::Paused | VmPhase::Stopped
            ) {
                return BackupEligibility::InvalidPhase;
            }
        }
    }
    BackupEligibility::Eligible
}

/// Event delivered to a [`PeriodicR2BackupHook`] when a sandbox is eligible for
/// an incremental `CWDS02` R2 backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncrementalR2BackupHookEvent {
    pub vm_id: String,
    pub organization_id: String,
    pub trigger: BackupTrigger,
    pub parent_capture_name: Option<String>,
}

/// Outcome returned by a [`PeriodicR2BackupHook`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IncrementalR2BackupHookOutcome {
    /// Backup completed and produced a new kept parent capture name.
    Completed {
        capture_name: String,
        ciphertext_bytes: u64,
        delta_bytes_skipped: u64,
    },
    /// Hook skipped backup (e.g., dirty bytes below threshold or scheduler unattached).
    Skipped { reason: &'static str },
}

/// Async lifecycle hook invoked on periodic ticks, stop, and hibernate for
/// eligible persistent/named sandboxes.
#[async_trait]
pub trait PeriodicR2BackupHook: Send + Sync {
    async fn on_backup_requested(
        &self,
        event: IncrementalR2BackupHookEvent,
    ) -> Result<IncrementalR2BackupHookOutcome, WorkerError>;
}

/// Default no-op hook used when no external R2 backup scheduler is attached.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopPeriodicR2BackupHook;

#[async_trait]
impl PeriodicR2BackupHook for NoopPeriodicR2BackupHook {
    async fn on_backup_requested(
        &self,
        _event: IncrementalR2BackupHookEvent,
    ) -> Result<IncrementalR2BackupHookOutcome, WorkerError> {
        Ok(IncrementalR2BackupHookOutcome::Skipped {
            reason: "scheduler_unattached",
        })
    }
}

#[derive(Clone, Debug)]
struct VmBackupState {
    last_backup_at: Instant,
    last_parent_capture_name: String,
}

/// Tracks per-VM backup timestamps and parent capture chains so consecutive
/// incremental backups automatically chain onto the previous capture for
/// `CWDS02` FIEMAP deltas.
#[derive(Default)]
pub struct PeriodicR2BackupTracker {
    state: Mutex<HashMap<String, VmBackupState>>,
}

impl PeriodicR2BackupTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a completed incremental backup and advance the VM's parent pointer.
    pub fn record_completed_backup(&self, vm_id: &str, capture_name: String, at: Instant) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert(
            vm_id.to_owned(),
            VmBackupState {
                last_backup_at: at,
                last_parent_capture_name: capture_name,
            },
        );
    }

    /// Look up the last recorded backup instant and parent capture name for `vm_id`.
    pub fn last_backup_for_vm(&self, vm_id: &str) -> Option<(Instant, String)> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .get(vm_id)
            .map(|s| (s.last_backup_at, s.last_parent_capture_name.clone()))
    }

    /// Remove tracking state when a VM is destroyed.
    pub fn remove_vm(&self, vm_id: &str) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.remove(vm_id);
    }
}

/// Bounded-cardinality Prometheus metrics for periodic incremental R2 backups.
pub struct PeriodicR2BackupMetrics {
    registry: Registry,
    runs_total: IntCounterVec,
    delta_bytes_total: IntCounter,
    skipped_bytes_total: IntCounter,
}

impl PeriodicR2BackupMetrics {
    pub fn new() -> Result<Self, WorkerError> {
        let registry = Registry::new();
        let runs_total = IntCounterVec::new(
            Opts::new(
                PERIODIC_R2_BACKUP_RUNS_TOTAL_METRIC,
                "Total incremental R2 backup attempts by trigger and outcome",
            ),
            &["trigger", "result"],
        )
        .map_err(|err| WorkerError::Vmm(format!("register periodic r2 backup metric: {err}")))?;
        let delta_bytes_total = IntCounter::with_opts(Opts::new(
            PERIODIC_R2_BACKUP_DELTA_BYTES_TOTAL_METRIC,
            "Total ciphertext bytes uploaded by incremental CWDS02 R2 backups",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register periodic r2 backup metric: {err}")))?;
        let skipped_bytes_total = IntCounter::with_opts(Opts::new(
            PERIODIC_R2_BACKUP_SKIPPED_BYTES_TOTAL_METRIC,
            "Total unchanged disk bytes skipped via CWDS02 parent-delta references",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register periodic r2 backup metric: {err}")))?;

        for trigger in ["periodic", "on_stop", "on_hibernate"] {
            for result in ["ok", "skipped", "error"] {
                runs_total.with_label_values(&[trigger, result]);
            }
        }
        registry
            .register(Box::new(runs_total.clone()))
            .map_err(|err| {
                WorkerError::Vmm(format!("register periodic r2 backup metric: {err}"))
            })?;
        registry
            .register(Box::new(delta_bytes_total.clone()))
            .map_err(|err| {
                WorkerError::Vmm(format!("register periodic r2 backup metric: {err}"))
            })?;
        registry
            .register(Box::new(skipped_bytes_total.clone()))
            .map_err(|err| {
                WorkerError::Vmm(format!("register periodic r2 backup metric: {err}"))
            })?;

        Ok(Self {
            registry,
            runs_total,
            delta_bytes_total,
            skipped_bytes_total,
        })
    }

    pub fn record_outcome(
        &self,
        trigger: BackupTrigger,
        outcome: &Result<IncrementalR2BackupHookOutcome, WorkerError>,
    ) {
        match outcome {
            Ok(IncrementalR2BackupHookOutcome::Completed {
                ciphertext_bytes,
                delta_bytes_skipped,
                ..
            }) => {
                self.runs_total
                    .with_label_values(&[trigger.as_str(), "ok"])
                    .inc();
                self.delta_bytes_total.inc_by(*ciphertext_bytes);
                self.skipped_bytes_total.inc_by(*delta_bytes_skipped);
            }
            Ok(IncrementalR2BackupHookOutcome::Skipped { .. }) => {
                self.runs_total
                    .with_label_values(&[trigger.as_str(), "skipped"])
                    .inc();
            }
            Err(_) => {
                self.runs_total
                    .with_label_values(&[trigger.as_str(), "error"])
                    .inc();
            }
        }
    }

    pub fn render_prometheus(&self) -> Result<String, WorkerError> {
        let mut buf = Vec::new();
        TextEncoder::new()
            .encode(&self.registry.gather(), &mut buf)
            .map_err(|err| WorkerError::Vmm(format!("encode periodic r2 backup metrics: {err}")))?;
        String::from_utf8(buf)
            .map_err(|err| WorkerError::Vmm(format!("utf8 periodic r2 backup metrics: {err}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_clamps_periodic_interval_to_15_to_30_minutes() {
        let default_cfg = PeriodicR2BackupConfig::from_raw(None, None, None, None, None, None);
        assert!(!default_cfg.enabled);
        assert_eq!(default_cfg.interval, Duration::from_secs(1_200));
        assert!(default_cfg.backup_on_stop);
        assert!(default_cfg.backup_on_hibernate);

        let too_short = PeriodicR2BackupConfig::from_raw(
            Some("true"),
            Some("60"),
            None,
            None,
            Some("99"),
            None,
        );
        assert!(too_short.enabled);
        assert_eq!(too_short.interval, Duration::from_secs(900));
        assert_eq!(too_short.max_concurrent, 8);

        let too_long = PeriodicR2BackupConfig::from_raw(
            Some("1"),
            Some("7200"),
            Some("false"),
            Some("0"),
            Some("0"),
            Some("8388608"),
        );
        assert!(too_long.enabled);
        assert_eq!(too_long.interval, Duration::from_secs(1_800));
        assert!(!too_long.backup_on_stop);
        assert!(!too_long.backup_on_hibernate);
        assert_eq!(too_long.max_concurrent, 1);
        assert_eq!(too_long.min_dirty_bytes, 8 * 1024 * 1024);
    }

    #[test]
    fn eligibility_enforces_persistent_named_confidential_cooldown_and_triggers() {
        let now = Instant::now();
        let cfg = PeriodicR2BackupConfig {
            enabled: true,
            ..PeriodicR2BackupConfig::default()
        };
        let mut target = SandboxBackupTarget {
            vm_id: "vm-named-1".into(),
            organization_id: "org-1".into(),
            persistent_or_named: true,
            confidential: false,
            phase: VmPhase::Running,
            last_backup_at: None,
            last_parent_capture_name: None,
        };

        assert_eq!(
            evaluate_backup_eligibility(&cfg, &target, BackupTrigger::Periodic, now),
            BackupEligibility::Eligible
        );
        assert_eq!(
            evaluate_backup_eligibility(&cfg, &target, BackupTrigger::OnStop, now),
            BackupEligibility::Eligible
        );
        assert_eq!(
            evaluate_backup_eligibility(&cfg, &target, BackupTrigger::OnHibernate, now),
            BackupEligibility::Eligible
        );

        // Cooldown blocks periodic tick, but stop/hibernate still run.
        target.last_backup_at = Some(now);
        assert_eq!(
            evaluate_backup_eligibility(
                &cfg,
                &target,
                BackupTrigger::Periodic,
                now + Duration::from_secs(300)
            ),
            BackupEligibility::CooldownActive
        );
        assert_eq!(
            evaluate_backup_eligibility(
                &cfg,
                &target,
                BackupTrigger::OnStop,
                now + Duration::from_secs(300)
            ),
            BackupEligibility::Eligible
        );

        // Ephemeral sandboxes are always excluded.
        target.persistent_or_named = false;
        assert_eq!(
            evaluate_backup_eligibility(&cfg, &target, BackupTrigger::OnStop, now),
            BackupEligibility::EphemeralSandbox
        );

        // Confidential VMs are always excluded.
        target.persistent_or_named = true;
        target.confidential = true;
        assert_eq!(
            evaluate_backup_eligibility(&cfg, &target, BackupTrigger::OnHibernate, now),
            BackupEligibility::ConfidentialExcluded
        );
    }

    #[tokio::test]
    async fn tracker_and_noop_hook_and_metrics_work_end_to_end() {
        let tracker = PeriodicR2BackupTracker::new();
        let now = Instant::now();
        assert!(tracker.last_backup_for_vm("vm-1").is_none());
        tracker.record_completed_backup("vm-1", "cw-snap-parent-1".into(), now);
        let (_, parent) = tracker.last_backup_for_vm("vm-1").expect("recorded");
        assert_eq!(parent, "cw-snap-parent-1");

        let hook = NoopPeriodicR2BackupHook;
        let outcome = hook
            .on_backup_requested(IncrementalR2BackupHookEvent {
                vm_id: "vm-1".into(),
                organization_id: "org-1".into(),
                trigger: BackupTrigger::Periodic,
                parent_capture_name: Some(parent),
            })
            .await;
        assert!(matches!(
            outcome,
            Ok(IncrementalR2BackupHookOutcome::Skipped { .. })
        ));

        let metrics = PeriodicR2BackupMetrics::new().expect("metrics");
        metrics.record_outcome(BackupTrigger::Periodic, &outcome);
        metrics.record_outcome(
            BackupTrigger::OnStop,
            &Ok(IncrementalR2BackupHookOutcome::Completed {
                capture_name: "cw-snap-2".into(),
                ciphertext_bytes: 12_345,
                delta_bytes_skipped: 4_194_304,
            }),
        );
        let rendered = metrics.render_prometheus().expect("render");
        assert!(rendered.contains(PERIODIC_R2_BACKUP_RUNS_TOTAL_METRIC));
        assert!(rendered.contains(PERIODIC_R2_BACKUP_DELTA_BYTES_TOTAL_METRIC));
        assert!(rendered.contains(PERIODIC_R2_BACKUP_SKIPPED_BYTES_TOTAL_METRIC));

        tracker.remove_vm("vm-1");
        assert!(tracker.last_backup_for_vm("vm-1").is_none());
    }
}
