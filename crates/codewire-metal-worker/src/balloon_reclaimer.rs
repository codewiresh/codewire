//! Closed-loop `virtio-balloon` memory reclaimer for `cw-metal-worker` (#9046).
//!
//! When host/Pod cgroup RSS reaches [`BALLOON_RECLAIM_TRIGGER_RSS_PERCENT`]
//! (70%) or memory PSI reaches [`BALLOON_RECLAIM_TRIGGER_PSI_SOME_AVG10_BPS`]
//! (5.00%), the reclaimer inflates `virtio-balloon` targets on eligible running
//! non-confidential VMs via Cloud Hypervisor `PUT /api/v1/vm.resize`
//! (`desired_balloon`), prioritizing VMs with the largest measured unused RAM
//! slack while protecting each guest's live working set + headroom. When host
//! pressure drops below [`BALLOON_RECLAIM_RELEASE_RSS_PERCENT`] (65%) with low
//! PSI, previously inflated balloons are gradually deflated back toward zero.
//!
//! Security and safety invariants:
//! - AMD SEV-SNP confidential VMs are unconditionally excluded (they forbid
//!   `--balloon` and pin 100% of encrypted guest RAM).
//! - Missing host or per-VM cgroup telemetry fails closed (never inflates).
//! - A ballooned VM whose live RSS grows above its safe ceiling is immediately
//!   deflated even during hold/reclaim cycles.
//! - Non-confidential VMs keep `--balloon size=0,deflate_on_oom=on,free_page_reporting=on`
//!   and `shared=off,mergeable=off` (no KSM).

use std::collections::HashMap;
use std::sync::PoisonError;
use std::time::Duration;

use futures::stream::{self, StreamExt as _};

use crate::cgroup::CgroupHandle;
use crate::manager::{MetalVmManager, ShardSlot};
use crate::memory_budget::{
    BALLOON_RECLAIM_RELEASE_RSS_PERCENT, BALLOON_RECLAIM_TRIGGER_PSI_SOME_AVG10_BPS,
    BALLOON_RECLAIM_TRIGGER_RSS_PERCENT, MEMORY_SPILLOVER_ADMISSION_RSS_PERCENT,
    MemoryOvercommitRatio, WorkerMemoryPressure,
};
use crate::types::VmPhase;
use crate::vmm::VmmHandle;

/// Optional environment variable explicitly enabling or disabling the
/// closed-loop `virtio-balloon` reclaimer (`true`/`false`). Defaults to
/// enabled when `CW_METAL_MEMORY_OVERCOMMIT_RATIO > 1.0`, disabled at `1.0x`.
pub const CW_METAL_BALLOON_RECLAIM_ENABLED_ENV: &str = "CW_METAL_BALLOON_RECLAIM_ENABLED";

/// Optional environment variable tuning the closed-loop balloon reclaimer poll
/// interval in seconds (default `5`, valid range `1..=60`).
pub const CW_METAL_BALLOON_RECLAIM_INTERVAL_SECS_ENV: &str =
    "CW_METAL_BALLOON_RECLAIM_INTERVAL_SECS";

pub const DEFAULT_BALLOON_RECLAIM_INTERVAL_SECS: u64 = 5;
pub const MIN_BALLOON_RECLAIM_INTERVAL_SECS: u64 = 1;
pub const MAX_BALLOON_RECLAIM_INTERVAL_SECS: u64 = 60;

/// Balloon target alignment in MiB (4 MiB keeps guest page-table churn low and
/// aligns cleanly with 2 MiB transparent/explicit hugepages).
pub const BALLOON_ALIGNMENT_MIB: u32 = 4;

/// Default maximum percentage of a VM's nominal guest RAM that may be inflated
/// into its `virtio-balloon`.
pub const DEFAULT_BALLOON_MAX_FRACTION_PCT: u8 = 50;

/// Default minimum nominal guest RAM (MiB) kept outside the balloon so small
/// VMs are never starved.
pub const DEFAULT_BALLOON_MIN_GUEST_AVAILABLE_MIB: u32 = 512;

/// Default headroom (MiB) preserved above a VM's live measured cgroup RSS when
/// calculating its reclaimable slack.
pub const DEFAULT_BALLOON_RSS_HEADROOM_MIB: u32 = 256;

/// Default maximum balloon inflation step (MiB) applied to one VM per cycle.
pub const DEFAULT_BALLOON_MAX_STEP_MIB: u32 = 256;

/// Default maximum balloon deflation step (MiB) applied to one VM per calm
/// release cycle.
pub const DEFAULT_BALLOON_DEFLATE_STEP_MIB: u32 = 256;

/// Default maximum number of VMs adjusted in a single reclaimer cycle.
pub const DEFAULT_BALLOON_MAX_VMS_PER_TICK: usize = 32;

const BALLOON_APPLY_CONCURRENCY: usize = 16;

/// Configuration for the closed-loop `virtio-balloon` reclaimer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalloonReclaimerConfig {
    pub enabled: bool,
    pub trigger_rss_percent: u8,
    pub release_rss_percent: u8,
    pub trigger_psi_some_avg10_bps: u32,
    pub max_balloon_fraction_pct: u8,
    pub min_guest_available_mib: u32,
    pub rss_headroom_mib: u32,
    pub max_step_mib: u32,
    pub deflate_step_mib: u32,
    pub max_vms_per_tick: usize,
    pub poll_interval: Duration,
}

impl Default for BalloonReclaimerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            trigger_rss_percent: BALLOON_RECLAIM_TRIGGER_RSS_PERCENT,
            release_rss_percent: BALLOON_RECLAIM_RELEASE_RSS_PERCENT,
            trigger_psi_some_avg10_bps: BALLOON_RECLAIM_TRIGGER_PSI_SOME_AVG10_BPS,
            max_balloon_fraction_pct: DEFAULT_BALLOON_MAX_FRACTION_PCT,
            min_guest_available_mib: DEFAULT_BALLOON_MIN_GUEST_AVAILABLE_MIB,
            rss_headroom_mib: DEFAULT_BALLOON_RSS_HEADROOM_MIB,
            max_step_mib: DEFAULT_BALLOON_MAX_STEP_MIB,
            deflate_step_mib: DEFAULT_BALLOON_DEFLATE_STEP_MIB,
            max_vms_per_tick: DEFAULT_BALLOON_MAX_VMS_PER_TICK,
            poll_interval: Duration::from_secs(DEFAULT_BALLOON_RECLAIM_INTERVAL_SECS),
        }
    }
}

impl BalloonReclaimerConfig {
    /// Parse reclaimer settings from process environment, defaulting `enabled`
    /// to `overcommit_ratio.is_overcommitted()`.
    pub fn from_env(overcommit_ratio: MemoryOvercommitRatio) -> Result<Self, String> {
        let enabled_raw = std::env::var(CW_METAL_BALLOON_RECLAIM_ENABLED_ENV).ok();
        let interval_raw = std::env::var(CW_METAL_BALLOON_RECLAIM_INTERVAL_SECS_ENV).ok();
        Self::parse_env(
            overcommit_ratio,
            enabled_raw.as_deref(),
            interval_raw.as_deref(),
        )
    }

    pub fn parse_env(
        overcommit_ratio: MemoryOvercommitRatio,
        enabled_raw: Option<&str>,
        interval_raw: Option<&str>,
    ) -> Result<Self, String> {
        let mut cfg = Self {
            enabled: overcommit_ratio.is_overcommitted(),
            ..Self::default()
        };
        if let Some(raw) = enabled_raw {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                cfg.enabled = match trimmed.to_ascii_lowercase().as_str() {
                    "1" | "true" | "yes" | "on" => true,
                    "0" | "false" | "no" | "off" => false,
                    _ => {
                        return Err(format!(
                            "invalid {CW_METAL_BALLOON_RECLAIM_ENABLED_ENV} value {trimmed:?}: expected true/false"
                        ));
                    }
                };
            }
        }
        if let Some(raw) = interval_raw {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let secs: u64 = trimmed.parse().map_err(|err| {
                    format!(
                        "invalid {CW_METAL_BALLOON_RECLAIM_INTERVAL_SECS_ENV} {trimmed:?}: {err}"
                    )
                })?;
                if !(MIN_BALLOON_RECLAIM_INTERVAL_SECS..=MAX_BALLOON_RECLAIM_INTERVAL_SECS)
                    .contains(&secs)
                {
                    return Err(format!(
                        "{CW_METAL_BALLOON_RECLAIM_INTERVAL_SECS_ENV} {secs} must be in {MIN_BALLOON_RECLAIM_INTERVAL_SECS}..={MAX_BALLOON_RECLAIM_INTERVAL_SECS}"
                    ));
                }
                cfg.poll_interval = Duration::from_secs(secs);
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.release_rss_percent >= self.trigger_rss_percent {
            return Err(format!(
                "balloon release_rss_percent ({}) must be strictly less than trigger_rss_percent ({})",
                self.release_rss_percent, self.trigger_rss_percent
            ));
        }
        if self.trigger_rss_percent >= MEMORY_SPILLOVER_ADMISSION_RSS_PERCENT {
            return Err(format!(
                "balloon trigger_rss_percent ({}) must be strictly less than spillover threshold ({})",
                self.trigger_rss_percent, MEMORY_SPILLOVER_ADMISSION_RSS_PERCENT
            ));
        }
        if self.max_balloon_fraction_pct == 0 || self.max_balloon_fraction_pct > 75 {
            return Err(format!(
                "balloon max_balloon_fraction_pct ({}) must be in 1..=75",
                self.max_balloon_fraction_pct
            ));
        }
        if self.max_step_mib < BALLOON_ALIGNMENT_MIB
            || self.deflate_step_mib < BALLOON_ALIGNMENT_MIB
        {
            return Err(format!(
                "balloon step sizes must be at least {BALLOON_ALIGNMENT_MIB} MiB"
            ));
        }
        if self.max_vms_per_tick == 0 {
            return Err("balloon max_vms_per_tick must be >= 1".into());
        }
        Ok(())
    }
}

/// Closed set of host memory pressure zones driving the balloon reclaimer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BalloonPressureZone {
    /// Live host `memory.current` or `effective_total_memory_mib` is missing;
    /// fail closed and do not inflate any balloons.
    TelemetryUnavailable,
    /// Host RSS is below `release_rss_percent` (65%) and PSI is below trigger;
    /// gradually deflate inflated balloons back to zero.
    Release,
    /// Host RSS is in the hysteresis band (`65%..70%`) with low PSI; hold
    /// current balloon targets unless a specific VM's live RSS grew past its
    /// safe floor.
    Hold,
    /// Host RSS reached `trigger_rss_percent` (70%) or PSI reached trigger;
    /// inflate balloons on highest-slack non-confidential VMs.
    Reclaim,
}

impl BalloonPressureZone {
    pub const fn metric_label(self) -> &'static str {
        match self {
            Self::TelemetryUnavailable => "telemetry_unavailable",
            Self::Release => "release",
            Self::Hold => "hold",
            Self::Reclaim => "reclaim",
        }
    }
}

/// Direction of a planned or executed `virtio-balloon` target change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BalloonDirection {
    Inflate,
    Deflate,
}

impl BalloonDirection {
    pub const fn metric_label(self) -> &'static str {
        match self {
            Self::Inflate => "inflate",
            Self::Deflate => "deflate",
        }
    }
}

/// Snapshot of one supervised VM evaluated by [`plan_balloon_reclaim_tick`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalloonCandidate {
    pub vm_id: String,
    pub guest_memory_mib: u32,
    pub current_balloon_mib: u32,
    pub measured_rss_mib: Option<u32>,
    pub confidential: bool,
    pub eligible: bool,
}

/// Single planned balloon resize action for a running non-confidential VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalloonAction {
    pub vm_id: String,
    pub previous_balloon_mib: u32,
    pub target_balloon_mib: u32,
    pub direction: BalloonDirection,
}

impl BalloonAction {
    pub const fn target_balloon_bytes(&self) -> u64 {
        (self.target_balloon_mib as u64).saturating_mul(1024 * 1024)
    }
}

/// Deterministic output of one closed-loop balloon planning cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalloonReclaimPlan {
    pub zone: BalloonPressureZone,
    pub actions: Vec<BalloonAction>,
}

/// Execution summary returned by [`MetalVmManager::reclaim_balloon_once`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BalloonReclaimSummary {
    pub zone: Option<BalloonPressureZone>,
    pub attempted: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub total_reclaimed_mib: u32,
}

const fn align_down_mib(mib: u32) -> u32 {
    mib - (mib % BALLOON_ALIGNMENT_MIB)
}

/// Classify enclosing worker memory pressure into a closed-loop balloon zone.
pub fn classify_pressure_zone(
    effective_total_memory_mib: u32,
    pressure: WorkerMemoryPressure,
    config: &BalloonReclaimerConfig,
) -> BalloonPressureZone {
    let Some(current_mib) = pressure.memory_current_mib else {
        return BalloonPressureZone::TelemetryUnavailable;
    };
    if effective_total_memory_mib == 0 {
        return BalloonPressureZone::TelemetryUnavailable;
    }
    let total = u64::from(effective_total_memory_mib);
    let current_x100 = u64::from(current_mib).saturating_mul(100);
    let psi_triggered = pressure
        .memory_psi_some_avg10_bps
        .is_some_and(|bps| bps >= config.trigger_psi_some_avg10_bps);
    if current_x100 >= total.saturating_mul(u64::from(config.trigger_rss_percent)) || psi_triggered
    {
        return BalloonPressureZone::Reclaim;
    }
    if current_x100 < total.saturating_mul(u64::from(config.release_rss_percent)) {
        return BalloonPressureZone::Release;
    }
    BalloonPressureZone::Hold
}

/// Maximum safe `virtio-balloon` inflation (MiB, aligned down to
/// [`BALLOON_ALIGNMENT_MIB`]) for a non-confidential VM of `guest_memory_mib`
/// whose live cgroup RSS is `measured_rss_mib`.
pub fn max_safe_balloon_mib(
    guest_memory_mib: u32,
    measured_rss_mib: u32,
    config: &BalloonReclaimerConfig,
) -> u32 {
    let protected_by_rss = measured_rss_mib.saturating_add(config.rss_headroom_mib);
    let floor_mib = protected_by_rss
        .max(config.min_guest_available_mib)
        .min(guest_memory_mib);
    let by_rss = guest_memory_mib.saturating_sub(floor_mib);
    let by_fraction = u32::try_from(
        u64::from(guest_memory_mib).saturating_mul(u64::from(config.max_balloon_fraction_pct))
            / 100,
    )
    .unwrap_or(u32::MAX);
    align_down_mib(by_rss.min(by_fraction))
}

/// Plan one closed-loop `virtio-balloon` reclaim/hold/release cycle across
/// `candidates`. Pure and deterministic for unit testing.
pub fn plan_balloon_reclaim_tick(
    effective_total_memory_mib: u32,
    pressure: WorkerMemoryPressure,
    candidates: &[BalloonCandidate],
    config: &BalloonReclaimerConfig,
) -> BalloonReclaimPlan {
    let zone = classify_pressure_zone(effective_total_memory_mib, pressure, config);
    if zone == BalloonPressureZone::TelemetryUnavailable {
        return BalloonReclaimPlan {
            zone,
            actions: Vec::new(),
        };
    }

    let mut actions = Vec::new();

    if zone == BalloonPressureZone::Release {
        let mut release_candidates: Vec<&BalloonCandidate> = candidates
            .iter()
            .filter(|c| c.eligible && !c.confidential && c.current_balloon_mib > 0)
            .collect();
        release_candidates.sort_by(|a, b| {
            b.current_balloon_mib
                .cmp(&a.current_balloon_mib)
                .then_with(|| a.vm_id.cmp(&b.vm_id))
        });
        for candidate in release_candidates.into_iter().take(config.max_vms_per_tick) {
            let target = candidate
                .current_balloon_mib
                .saturating_sub(config.deflate_step_mib);
            let target = if target < BALLOON_ALIGNMENT_MIB {
                0
            } else {
                align_down_mib(target)
            };
            if target < candidate.current_balloon_mib {
                actions.push(BalloonAction {
                    vm_id: candidate.vm_id.clone(),
                    previous_balloon_mib: candidate.current_balloon_mib,
                    target_balloon_mib: target,
                    direction: BalloonDirection::Deflate,
                });
            }
        }
        return BalloonReclaimPlan { zone, actions };
    }

    // Both `Hold` and `Reclaim` first protect any ballooned VM whose live RSS
    // has grown above its safe floor by deflating it immediately.
    let mut inflate_candidates: Vec<(&BalloonCandidate, u32)> = Vec::new();
    for candidate in candidates {
        if !candidate.eligible || candidate.confidential {
            continue;
        }
        let Some(measured_rss_mib) = candidate.measured_rss_mib else {
            // Fail closed: never inflate a VM without live per-VM RSS stats.
            continue;
        };
        let max_safe = max_safe_balloon_mib(candidate.guest_memory_mib, measured_rss_mib, config);
        if candidate.current_balloon_mib > max_safe {
            actions.push(BalloonAction {
                vm_id: candidate.vm_id.clone(),
                previous_balloon_mib: candidate.current_balloon_mib,
                target_balloon_mib: max_safe,
                direction: BalloonDirection::Deflate,
            });
        } else if zone == BalloonPressureZone::Reclaim {
            let slack = max_safe.saturating_sub(candidate.current_balloon_mib);
            if slack >= BALLOON_ALIGNMENT_MIB {
                inflate_candidates.push((candidate, slack));
            }
        }
    }

    // Sort defensive deflations deterministically and cap to tick budget.
    actions.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));
    actions.truncate(config.max_vms_per_tick);

    if zone != BalloonPressureZone::Reclaim || actions.len() >= config.max_vms_per_tick {
        return BalloonReclaimPlan { zone, actions };
    }

    // Compute how much host memory we aim to reclaim this cycle. When triggered
    // by PSI below the RSS threshold, apply a gentle single-step budget.
    let current_mib = pressure.memory_current_mib.unwrap_or(0);
    let target_host_rss_mib = u32::try_from(
        u64::from(effective_total_memory_mib).saturating_mul(u64::from(config.release_rss_percent))
            / 100,
    )
    .unwrap_or(0);
    let mut remaining_reclaim_mib = current_mib
        .saturating_sub(target_host_rss_mib)
        .max(config.max_step_mib);

    // Inflate highest-slack (idlest) VMs first.
    inflate_candidates.sort_by(|(a, slack_a), (b, slack_b)| {
        slack_b.cmp(slack_a).then_with(|| a.vm_id.cmp(&b.vm_id))
    });

    let remaining_slots = config.max_vms_per_tick.saturating_sub(actions.len());
    for (candidate, slack) in inflate_candidates.into_iter().take(remaining_slots) {
        if remaining_reclaim_mib < BALLOON_ALIGNMENT_MIB {
            break;
        }
        let step = align_down_mib(slack.min(config.max_step_mib).min(remaining_reclaim_mib));
        if step < BALLOON_ALIGNMENT_MIB {
            continue;
        }
        let target = candidate.current_balloon_mib.saturating_add(step);
        actions.push(BalloonAction {
            vm_id: candidate.vm_id.clone(),
            previous_balloon_mib: candidate.current_balloon_mib,
            target_balloon_mib: target,
            direction: BalloonDirection::Inflate,
        });
        remaining_reclaim_mib = remaining_reclaim_mib.saturating_sub(step);
    }

    BalloonReclaimPlan { zone, actions }
}

struct LiveBalloonTarget {
    vm_id: String,
    pod_uid: String,
    guest_memory_mib: u32,
    current_balloon_mib: u32,
    cgroup: CgroupHandle,
    vmm: VmmHandle,
}

impl MetalVmManager {
    /// Execute one closed-loop `virtio-balloon` reclaim/hold/release cycle
    /// across all running non-confidential VMs supervised by this worker.
    pub async fn reclaim_balloon_once(
        &self,
        config: &BalloonReclaimerConfig,
    ) -> BalloonReclaimSummary {
        let effective_total_mib = self.refresh_effective_total_memory_mib();
        let host_pressure = self.cgroups.worker_memory_pressure();
        self.memory_budget_metrics.record_pressure(host_pressure);
        let spillover = self.memory_budget().is_spillover_active(host_pressure);
        self.memory_budget_metrics.set_spillover_active(spillover);

        let targets = self.collect_balloon_targets();
        let mut target_by_id: HashMap<String, LiveBalloonTarget> =
            HashMap::with_capacity(targets.len());
        let mut candidates = Vec::with_capacity(targets.len());

        for target in targets {
            let measured_rss_mib = self
                .cgroups
                .read_stats(&target.cgroup)
                .ok()
                .and_then(|stats| {
                    if stats.memory_current_bytes == 0 {
                        None
                    } else {
                        let mib = stats.memory_current_bytes.div_ceil(1024 * 1024);
                        Some(u32::try_from(mib).unwrap_or(u32::MAX))
                    }
                });
            candidates.push(BalloonCandidate {
                vm_id: target.vm_id.clone(),
                guest_memory_mib: target.guest_memory_mib,
                current_balloon_mib: target.current_balloon_mib,
                measured_rss_mib,
                confidential: false,
                eligible: true,
            });
            target_by_id.insert(target.vm_id.clone(), target);
        }

        let plan =
            plan_balloon_reclaim_tick(effective_total_mib, host_pressure, &candidates, config);
        let attempted = plan.actions.len();

        let results: Vec<(BalloonAction, String, Result<(), crate::error::WorkerError>)> =
            stream::iter(plan.actions.into_iter().filter_map(|action| {
                let target = target_by_id.remove(&action.vm_id)?;
                Some((action, target))
            }))
            .map(|(action, target)| async move {
                let res = self
                    .vmm
                    .resize_balloon(&action.vm_id, &target.vmm, action.target_balloon_bytes())
                    .await;
                (action, target.pod_uid, res)
            })
            .buffer_unordered(BALLOON_APPLY_CONCURRENCY)
            .collect()
            .await;

        let mut succeeded = 0_usize;
        let mut failed = 0_usize;
        for (action, expected_pod_uid, res) in results {
            match res {
                Ok(()) => {
                    succeeded = succeeded.saturating_add(1);
                    self.memory_budget_metrics
                        .record_balloon_adjustment(action.direction.metric_label(), true);
                    let mut shard = self
                        .shard_for(&action.vm_id)
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if let Some(ShardSlot::Ready(vm)) = shard.get_mut(&action.vm_id)
                        && vm.record.pod_uid() == expected_pod_uid
                        && vm.record.phase == VmPhase::Running
                    {
                        vm.balloon_target_mib = action.target_balloon_mib;
                    }
                }
                Err(err) => {
                    failed = failed.saturating_add(1);
                    self.memory_budget_metrics
                        .record_balloon_adjustment(action.direction.metric_label(), false);
                    tracing::warn!(
                        vm_id = %action.vm_id,
                        direction = action.direction.metric_label(),
                        target_balloon_mib = action.target_balloon_mib,
                        error = %err,
                        "virtio-balloon resize failed during closed-loop reclaim cycle"
                    );
                }
            }
        }

        let total_reclaimed_mib = self.total_balloon_reclaimed_mib();
        self.memory_budget_metrics
            .record_balloon_cycle(plan.zone.metric_label(), total_reclaimed_mib);

        BalloonReclaimSummary {
            zone: Some(plan.zone),
            attempted,
            succeeded,
            failed,
            total_reclaimed_mib,
        }
    }

    fn collect_balloon_targets(&self) -> Vec<LiveBalloonTarget> {
        let mut targets = Vec::new();
        for shard in &self.shards {
            let guard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            for slot in guard.values() {
                let ShardSlot::Ready(vm) = slot else {
                    continue;
                };
                if vm.record.confidential
                    || vm.record.phase != VmPhase::Running
                    || vm.stopping
                    || vm.replacing
                    || vm.pending_migration.is_some()
                {
                    continue;
                }
                let Some(vmm) = vm.vmm.clone() else {
                    continue;
                };
                targets.push(LiveBalloonTarget {
                    vm_id: vm.record.vm_id.clone(),
                    pod_uid: vm.record.pod_uid().to_owned(),
                    guest_memory_mib: vm.record.resources.memory_mib,
                    current_balloon_mib: vm.balloon_target_mib,
                    cgroup: vm.cgroup.clone(),
                    vmm,
                });
            }
        }
        targets
    }

    /// Sum of active `virtio-balloon` target sizes (MiB) across all currently
    /// running non-confidential VMs.
    pub fn total_balloon_reclaimed_mib(&self) -> u32 {
        let mut total = 0_u32;
        for shard in &self.shards {
            let guard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            for slot in guard.values() {
                if let ShardSlot::Ready(vm) = slot
                    && !vm.record.confidential
                    && vm.record.phase == VmPhase::Running
                {
                    total = total.saturating_add(vm.balloon_target_mib);
                }
            }
        }
        total
    }
}

#[cfg(test)]
#[path = "balloon_reclaimer_tests.rs"]
mod tests;
