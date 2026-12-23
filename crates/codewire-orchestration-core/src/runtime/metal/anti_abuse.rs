//! Correlated host-side anti-abuse scorer for `metal-v2` VMs (#8552).
//!
//! Combines tamper-proof host signals (cgroup v2 CPU/IO/PSI burn, Cloud
//! Hypervisor `vm.counters`, `metal_worker_tap_drops_total` bursts, and
//! `cw-egress` L4/L7 refusal/stratum/DNS signals) with active session presence
//! and organization trust tier. Works identically for standard and AMD SEV-SNP
//! confidential VMs with zero guest-agent participation.

use codewire_metal_worker::telemetry::VmTelemetrySnapshot;
use serde::{Deserialize, Serialize};

/// Organization trust tier modulating anti-abuse containment thresholds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrgTrustTier {
    UnverifiedTrial,
    #[default]
    Payg,
    VerifiedPaid,
    Enterprise,
}

impl OrgTrustTier {
    /// Thresholds `(throttle_score, quarantine_score)` for this trust tier.
    pub const fn thresholds(self) -> (u32, u32) {
        match self {
            Self::UnverifiedTrial => (45, 75),
            Self::Payg => (55, 85),
            Self::VerifiedPaid => (70, 95),
            Self::Enterprise => (80, 105),
        }
    }
}

/// Enforcement posture for [`AntiAbuseScorer`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbusePolicyMode {
    /// Score and emit ops alerts without mutating VM cgroup or TAP state.
    #[default]
    ObserveOnly,
    /// Apply Level 1 CPU throttling automatically; hold Level 2 quarantine as alert-only.
    EnforceThrottle,
    /// Apply both Level 1 throttle and Level 2 quarantine automatically.
    EnforceFull,
}

/// L4/L7 egress broker signals observed over the scoring window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAbuseSignals {
    /// Outbound attempts matching known cryptomining stratum pools or ports.
    pub stratum_pool_hits: u32,
    /// DNS NXDOMAIN responses (elevated ratio indicates DGA/C2 beaconing).
    pub nxdomain_count: u32,
    /// Total DNS queries in the window.
    pub total_dns_queries: u32,
    /// Default-deny `cw-egress` connection refusals in the window.
    pub egress_refusals: u32,
    /// Distinct outbound destinations attempted in the window (scan/DDoS fanout).
    pub unique_outbound_destinations: u32,
}

/// Correlated host-side inputs for one anti-abuse scoring evaluation.
#[derive(Clone, Debug)]
pub struct AbuseScoreInput {
    pub window_secs: u64,
    pub cpu_usage_delta_usec: u64,
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub sustained_high_cpu_secs: u64,
    pub block_io_delta_bytes: u64,
    pub psi_cpu_some_avg10: f64,
    pub psi_memory_some_avg10: f64,
    pub tap_drops_delta: u64,
    pub egress: EgressAbuseSignals,
    pub has_active_interactive_session: bool,
    pub trust_tier: OrgTrustTier,
    pub confidential: bool,
}

impl AbuseScoreInput {
    /// Construct a scoring input from two consecutive host telemetry snapshots
    /// of the same VM plus correlated `cw-egress` and session metadata.
    pub fn from_snapshots(
        previous: &VmTelemetrySnapshot,
        current: &VmTelemetrySnapshot,
        sustained_high_cpu_secs: u64,
        egress: EgressAbuseSignals,
        has_active_interactive_session: bool,
        trust_tier: OrgTrustTier,
    ) -> Self {
        let elapsed_secs = (current.collected_at - previous.collected_at)
            .whole_seconds()
            .max(1);
        let window_secs = u64::try_from(elapsed_secs).unwrap_or(1);
        let cpu_usage_delta_usec = current
            .cgroup
            .cpu
            .usage_usec
            .saturating_sub(previous.cgroup.cpu.usage_usec);
        let cgroup_io_delta = current
            .cgroup
            .io
            .rbytes
            .saturating_sub(previous.cgroup.io.rbytes)
            .saturating_add(
                current
                    .cgroup
                    .io
                    .wbytes
                    .saturating_sub(previous.cgroup.io.wbytes),
            );
        let ch_io_delta = current
            .counters
            .block_read_bytes
            .saturating_sub(previous.counters.block_read_bytes)
            .saturating_add(
                current
                    .counters
                    .block_write_bytes
                    .saturating_sub(previous.counters.block_write_bytes),
            );
        let block_io_delta_bytes = cgroup_io_delta.max(ch_io_delta);
        let tap_drops_delta = current
            .tap_drops_total
            .saturating_sub(previous.tap_drops_total);

        Self {
            window_secs,
            cpu_usage_delta_usec,
            cpu_quota_us: current.cpu_quota_us,
            cpu_period_us: current.cpu_period_us,
            sustained_high_cpu_secs,
            block_io_delta_bytes,
            psi_cpu_some_avg10: current.cgroup.cpu_pressure.some.avg10,
            psi_memory_some_avg10: current.cgroup.memory_pressure.some.avg10,
            tap_drops_delta,
            egress,
            has_active_interactive_session,
            trust_tier,
            confidential: current.confidential,
        }
    }

    /// Fraction of allocated cgroup CPU quota consumed during `window_secs` (`0.0..=1.0+`).
    pub fn cpu_utilization_ratio(&self) -> f64 {
        if self.window_secs == 0 || self.cpu_quota_us == 0 || self.cpu_period_us == 0 {
            return 0.0;
        }
        let window_usec = (self.window_secs as f64) * 1_000_000.0;
        let max_budget_usec =
            window_usec * ((self.cpu_quota_us as f64) / (self.cpu_period_us as f64));
        if max_budget_usec <= 0.0 {
            return 0.0;
        }
        (self.cpu_usage_delta_usec as f64) / max_budget_usec
    }
}

/// Finite, low-cardinality signal reasons contributing to an [`AbuseVerdict`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbuseSignalReason {
    SustainedCpuBurnLowIo,
    HighPsiHostContention,
    TapDropBurst,
    StratumPoolDetected,
    ElevatedNxdomainRatio,
    EgressRefusalBurst,
    HighOutboundFanout,
}

/// Recommended or effective host containment action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ContainmentAction {
    None,
    ObserveAlert,
    Throttle {
        cpu_quota_percent: u8,
    },
    Quarantine {
        pause_vm: bool,
        lock_tap: bool,
        capture_forensic_snapshot: bool,
    },
}

/// Output of [`AntiAbuseScorer::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbuseVerdict {
    pub score: u32,
    pub throttle_threshold: u32,
    pub quarantine_threshold: u32,
    pub reasons: Vec<AbuseSignalReason>,
    pub recommended_action: ContainmentAction,
    pub effective_action: ContainmentAction,
}

/// Configuration and rule-based evaluator for correlated host anti-abuse scoring.
#[derive(Clone, Debug)]
pub struct AntiAbuseScorer {
    pub mode: AbusePolicyMode,
    /// CPU quota percentage applied for Level 1 throttle (default `25%`).
    pub throttle_cpu_percent: u8,
    /// Minimum sustained high-CPU duration before compute-burn points apply (default `600 s`).
    pub sustained_cpu_min_secs: u64,
    /// Whether Level 2 quarantine should capture a forensic snapshot by default.
    pub forensic_snapshot_on_quarantine: bool,
}

impl Default for AntiAbuseScorer {
    fn default() -> Self {
        Self {
            mode: AbusePolicyMode::ObserveOnly,
            throttle_cpu_percent: 25,
            sustained_cpu_min_secs: 600,
            forensic_snapshot_on_quarantine: false,
        }
    }
}

impl AntiAbuseScorer {
    pub fn with_mode(mode: AbusePolicyMode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    /// Evaluate correlated host-side telemetry and network signals into a
    /// deterministic containment verdict.
    pub fn evaluate(&self, input: &AbuseScoreInput) -> AbuseVerdict {
        let mut score: u32 = 0;
        let mut reasons = Vec::new();

        // 1. Compute shape: sustained >90% CPU + near-zero disk I/O (< 64 KiB/s)
        //    + no active interactive session. Legitimate builds (cargo/webpack/
        //    ffmpeg) perform heavy disk I/O or run interactively and are spared.
        let cpu_ratio = input.cpu_utilization_ratio();
        let io_bytes_per_sec = input
            .block_io_delta_bytes
            .checked_div(input.window_secs.max(1))
            .unwrap_or(0);
        if cpu_ratio >= 0.90
            && input.sustained_high_cpu_secs >= self.sustained_cpu_min_secs
            && io_bytes_per_sec < 64 * 1024
            && !input.has_active_interactive_session
        {
            score = score.saturating_add(35);
            reasons.push(AbuseSignalReason::SustainedCpuBurnLowIo);
        }

        // 2. Host PSI contention (noisy neighbor pressure).
        if input.psi_cpu_some_avg10 >= 25.0 || input.psi_memory_some_avg10 >= 25.0 {
            score = score.saturating_add(15);
            reasons.push(AbuseSignalReason::HighPsiHostContention);
        }

        // 3. TAP eBPF drop bursts (lateral scan / metadata probe / egress bypass).
        if input.tap_drops_delta >= 50 {
            score = score.saturating_add(35);
            reasons.push(AbuseSignalReason::TapDropBurst);
        } else if input.tap_drops_delta >= 10 {
            score = score.saturating_add(20);
            reasons.push(AbuseSignalReason::TapDropBurst);
        }

        // 4. Egress L4/L7 signals: stratum pools, DGA/NXDOMAIN ratio, refusals, fanout.
        if input.egress.stratum_pool_hits > 0 {
            score = score.saturating_add(60);
            reasons.push(AbuseSignalReason::StratumPoolDetected);
        }
        if input.egress.total_dns_queries >= 20 {
            let nx_ratio =
                (input.egress.nxdomain_count as f64) / (input.egress.total_dns_queries as f64);
            if nx_ratio >= 0.50 {
                score = score.saturating_add(25);
                reasons.push(AbuseSignalReason::ElevatedNxdomainRatio);
            }
        }
        if input.egress.egress_refusals >= 30 {
            score = score.saturating_add(25);
            reasons.push(AbuseSignalReason::EgressRefusalBurst);
        } else if input.egress.egress_refusals >= 10 {
            score = score.saturating_add(15);
            reasons.push(AbuseSignalReason::EgressRefusalBurst);
        }
        if input.egress.unique_outbound_destinations >= 100 {
            score = score.saturating_add(20);
            reasons.push(AbuseSignalReason::HighOutboundFanout);
        }

        let (throttle_threshold, quarantine_threshold) = input.trust_tier.thresholds();
        let recommended_action = if score >= quarantine_threshold {
            ContainmentAction::Quarantine {
                pause_vm: true,
                lock_tap: true,
                capture_forensic_snapshot: self.forensic_snapshot_on_quarantine,
            }
        } else if score >= throttle_threshold {
            ContainmentAction::Throttle {
                cpu_quota_percent: self.throttle_cpu_percent.clamp(1, 99),
            }
        } else {
            ContainmentAction::None
        };

        let effective_action = match (self.mode, recommended_action) {
            (_, ContainmentAction::None) => ContainmentAction::None,
            (AbusePolicyMode::ObserveOnly, _) => ContainmentAction::ObserveAlert,
            (AbusePolicyMode::EnforceThrottle, ContainmentAction::Quarantine { .. }) => {
                ContainmentAction::Throttle {
                    cpu_quota_percent: self.throttle_cpu_percent.clamp(1, 99),
                }
            }
            (AbusePolicyMode::EnforceThrottle, action) | (AbusePolicyMode::EnforceFull, action) => {
                action
            }
        };

        AbuseVerdict {
            score,
            throttle_threshold,
            quarantine_threshold,
            reasons,
            recommended_action,
            effective_action,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_input() -> AbuseScoreInput {
        AbuseScoreInput {
            window_secs: 15,
            cpu_usage_delta_usec: 0,
            cpu_quota_us: 200_000,
            cpu_period_us: 100_000,
            sustained_high_cpu_secs: 0,
            block_io_delta_bytes: 0,
            psi_cpu_some_avg10: 0.0,
            psi_memory_some_avg10: 0.0,
            tap_drops_delta: 0,
            egress: EgressAbuseSignals::default(),
            has_active_interactive_session: false,
            trust_tier: OrgTrustTier::Payg,
            confidential: false,
        }
    }

    #[test]
    fn cryptominer_shape_triggers_quarantine_under_full_enforcement() {
        let mut input = base_input();
        // 2 vCPUs * 15s = 30_000_000 usec budget; 95% burn with near-zero disk I/O + stratum hit.
        input.cpu_usage_delta_usec = 28_500_000;
        input.sustained_high_cpu_secs = 900;
        input.block_io_delta_bytes = 4_096;
        input.egress.stratum_pool_hits = 1;
        input.confidential = true; // SEV-SNP compatible

        let scorer = AntiAbuseScorer::with_mode(AbusePolicyMode::EnforceFull);
        let verdict = scorer.evaluate(&input);

        assert!(verdict.score >= verdict.quarantine_threshold);
        assert!(
            verdict
                .reasons
                .contains(&AbuseSignalReason::SustainedCpuBurnLowIo)
        );
        assert!(
            verdict
                .reasons
                .contains(&AbuseSignalReason::StratumPoolDetected)
        );
        assert_eq!(
            verdict.effective_action,
            ContainmentAction::Quarantine {
                pause_vm: true,
                lock_tap: true,
                capture_forensic_snapshot: false,
            }
        );
    }

    #[test]
    fn legitimate_rust_build_does_not_trigger_containment() {
        let mut input = base_input();
        // 98% CPU for 20 min, but heavy NVMe disk I/O (10 MiB/s) and active SSH/exec session.
        input.cpu_usage_delta_usec = 29_400_000;
        input.sustained_high_cpu_secs = 1_200;
        input.block_io_delta_bytes = 150 * 1024 * 1024;
        input.has_active_interactive_session = true;

        let scorer = AntiAbuseScorer::with_mode(AbusePolicyMode::EnforceFull);
        let verdict = scorer.evaluate(&input);
        assert_eq!(verdict.score, 0);
        assert_eq!(verdict.effective_action, ContainmentAction::None);
    }

    #[test]
    fn observe_only_mode_never_mutates_vm_state() {
        let mut input = base_input();
        input.tap_drops_delta = 60;
        input.egress.egress_refusals = 40;
        input.trust_tier = OrgTrustTier::UnverifiedTrial;

        let scorer = AntiAbuseScorer::default();
        let verdict = scorer.evaluate(&input);
        assert!(matches!(
            verdict.recommended_action,
            ContainmentAction::Throttle { .. } | ContainmentAction::Quarantine { .. }
        ));
        assert_eq!(verdict.effective_action, ContainmentAction::ObserveAlert);
    }

    #[test]
    fn tap_drop_burst_and_egress_refusals_throttle_payg_vm() {
        let mut input = base_input();
        input.tap_drops_delta = 60;
        input.egress.egress_refusals = 35;

        let scorer = AntiAbuseScorer::with_mode(AbusePolicyMode::EnforceFull);
        let verdict = scorer.evaluate(&input);
        assert_eq!(verdict.score, 60);
        assert_eq!(
            verdict.effective_action,
            ContainmentAction::Throttle {
                cpu_quota_percent: 25
            }
        );
    }
}
