//! Global-administrator Metal V2 telemetry inspection and host containment
//! (`throttle`, `quarantine`, `unquarantine`) entrypoints (#8552).
//!
//! Every mutating containment action forwards to `MetalDriver` over the
//! worker's mTLS + bearer-authenticated containment API and writes an
//! `audit_logs` entry attributing the action to the global administrator.

use std::sync::Arc;

use codewire_orchestration_core::runtime::RuntimeDriver;
use codewire_orchestration_core::runtime::metal::{
    AbusePolicyMode, AbuseScoreInput, AbuseSignalReason, AbuseVerdict, AntiAbuseScorer,
    ContainmentAction, EgressAbuseSignals, OrgTrustTier, QuarantineVmRequest, QuarantineVmResponse,
    ThrottleVmRequest, ThrottleVmResponse, UnquarantineVmRequest, VmTelemetrySnapshot,
};
use codewire_server_core::{AppError, AppResult, ValidationIssue};
use sqlx::PgPool;

use crate::api::ApiState;
use crate::api::admin::abuse::{OrganizationAbuseSignals, get_organization_abuse_signals};
use crate::api::org_otel::metal_telemetry_loop::anti_abuse_scorer_from_env;

const MAX_REASON_LEN: usize = 512;
const MAX_SNAPSHOT_ID_LEN: usize = 128;

/// Live host-side telemetry, point-in-time anti-abuse verdict, and optional
/// 24-hour organization abuse summary returned by `AdminService.GetMetalVmTelemetry`.
#[derive(Debug, Clone)]
pub struct MetalVmTelemetryView {
    pub snapshot: VmTelemetrySnapshot,
    pub anti_abuse_mode: AbusePolicyMode,
    pub verdict: AbuseVerdict,
    pub organization_abuse: Option<OrganizationAbuseSignals>,
}

pub(crate) fn abuse_policy_mode_label(mode: AbusePolicyMode) -> &'static str {
    match mode {
        AbusePolicyMode::ObserveOnly => "observe_only",
        AbusePolicyMode::EnforceThrottle => "enforce_throttle",
        AbusePolicyMode::EnforceFull => "enforce_full",
    }
}

pub(crate) fn abuse_reason_label(reason: AbuseSignalReason) -> &'static str {
    match reason {
        AbuseSignalReason::SustainedCpuBurnLowIo => "sustained_cpu_burn_low_io",
        AbuseSignalReason::HighPsiHostContention => "high_psi_host_contention",
        AbuseSignalReason::TapDropBurst => "tap_drop_burst",
        AbuseSignalReason::StratumPoolDetected => "stratum_pool_detected",
        AbuseSignalReason::ElevatedNxdomainRatio => "elevated_nxdomain_ratio",
        AbuseSignalReason::EgressRefusalBurst => "egress_refusal_burst",
        AbuseSignalReason::HighOutboundFanout => "high_outbound_fanout",
    }
}

pub(crate) fn containment_action_label(action: ContainmentAction) -> &'static str {
    match action {
        ContainmentAction::None => "none",
        ContainmentAction::ObserveAlert => "observe_alert",
        ContainmentAction::Throttle { .. } => "throttle",
        ContainmentAction::Quarantine { .. } => "quarantine",
    }
}

fn validate_environment_id(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::Validation {
            errors: vec![ValidationIssue {
                path: "/environment_id".into(),
                message: "environment_id is required".into(),
            }],
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_cpu_quota_percent(percent: u32) -> AppResult<u8> {
    if !(1..=100).contains(&percent) {
        return Err(AppError::Validation {
            errors: vec![ValidationIssue {
                path: "/cpu_quota_percent".into(),
                message: "cpu_quota_percent must be between 1 and 100".into(),
            }],
        });
    }
    Ok(percent as u8)
}

fn normalize_optional_text(
    raw: &str,
    max_len: usize,
    path: &'static str,
) -> AppResult<Option<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > max_len {
        return Err(AppError::Validation {
            errors: vec![ValidationIssue {
                path: path.into(),
                message: format!("must be at most {max_len} characters").into(),
            }],
        });
    }
    Ok(Some(trimmed.to_owned()))
}

fn require_metal_runtime(state: &ApiState) -> AppResult<&Arc<dyn RuntimeDriver>> {
    let Some(runtime) = state.runtime.as_ref() else {
        return Err(AppError::Conflict(
            "metal-v2 containment requires MetalDriver (runtime driver is not configured)".into(),
        ));
    };
    if !runtime.has_metal_driver() {
        return Err(AppError::Conflict(
            "metal-v2 containment requires MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)"
                .into(),
        ));
    }
    Ok(runtime)
}

fn map_metal_error(op: &'static str, environment_id: &str, err: anyhow::Error) -> AppError {
    let msg = format!("{err:#}");
    if msg.contains("not found on any configured worker") {
        return AppError::NotFound(
            format!("metal-v2 VM for environment '{environment_id}' not found on any worker")
                .into(),
        );
    }
    tracing::warn!(
        op,
        environment_id,
        error = %msg,
        "admin: metal-v2 containment/telemetry call failed"
    );
    AppError::Internal(err)
}

/// Evaluate a point-in-time [`AbuseVerdict`] from one live telemetry snapshot
/// and optional 24-hour organization egress refusal count.
pub(crate) fn evaluate_snapshot_verdict(
    scorer: &AntiAbuseScorer,
    snapshot: &VmTelemetrySnapshot,
    egress_refusals_24h: u32,
) -> AbuseVerdict {
    let input = AbuseScoreInput {
        window_secs: 15,
        cpu_usage_delta_usec: 0,
        cpu_quota_us: snapshot.cpu_quota_us,
        cpu_period_us: snapshot.cpu_period_us,
        sustained_high_cpu_secs: 0,
        block_io_delta_bytes: 0,
        psi_cpu_some_avg10: snapshot.cgroup.cpu_pressure.some.avg10,
        psi_memory_some_avg10: snapshot.cgroup.memory_pressure.some.avg10,
        tap_drops_delta: snapshot.tap_drops_total,
        egress: EgressAbuseSignals {
            egress_refusals: egress_refusals_24h,
            ..Default::default()
        },
        has_active_interactive_session: false,
        trust_tier: OrgTrustTier::Payg,
        confidential: snapshot.confidential,
    };
    scorer.evaluate(&input)
}

async fn lookup_environment_org_id(pool: &PgPool, environment_id: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT org_id FROM environments WHERE id = $1")
        .bind(environment_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

async fn record_containment_audit(
    pool: &PgPool,
    actor_user_id: &str,
    action: &'static str,
    severity: &'static str,
    metadata: serde_json::Value,
) -> AppResult<()> {
    sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
           VALUES (gen_random_uuid()::text, NOW(), $1, $2, $3, $4)"#,
    )
    .bind(action)
    .bind(actor_user_id)
    .bind(metadata)
    .bind(severity)
    .execute(pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, action, "admin: failed to write containment audit entry");
        AppError::InternalMsg("failed to record containment audit entry".into())
    })?;
    Ok(())
}

/// Fetch live host-side telemetry and anti-abuse scoring state for one Metal V2
/// sandbox.
pub(crate) async fn get_metal_vm_telemetry_core(
    state: &ApiState,
    environment_id: &str,
) -> AppResult<MetalVmTelemetryView> {
    let env_id = validate_environment_id(environment_id)?;
    let runtime = require_metal_runtime(state)?;
    let snapshot = runtime
        .fetch_metal_vm_telemetry(&env_id)
        .await
        .map_err(|err| map_metal_error("fetch_metal_vm_telemetry", &env_id, err))?;

    let organization_abuse = if !snapshot.organization_id.is_empty() {
        Some(get_organization_abuse_signals(&state.pool, &snapshot.organization_id).await?)
    } else {
        None
    };

    let egress_refusals_24h = organization_abuse
        .as_ref()
        .and_then(|abuse| u32::try_from(abuse.egress_refusals_24h.max(0)).ok())
        .unwrap_or(0);
    let scorer = anti_abuse_scorer_from_env();
    let verdict = evaluate_snapshot_verdict(&scorer, &snapshot, egress_refusals_24h);

    Ok(MetalVmTelemetryView {
        snapshot,
        anti_abuse_mode: scorer.mode,
        verdict,
        organization_abuse,
    })
}

/// Apply host-enforced live cgroup v2 `cpu.max` throttling (or restore 100%
/// baseline quota) on a Metal V2 sandbox and write an audit log entry.
pub(crate) async fn throttle_metal_vm_core(
    state: &ApiState,
    actor_user_id: &str,
    environment_id: &str,
    cpu_quota_percent: u32,
    reason: &str,
) -> AppResult<(String, ThrottleVmResponse)> {
    let env_id = validate_environment_id(environment_id)?;
    let quota_percent = validate_cpu_quota_percent(cpu_quota_percent)?;
    let reason = normalize_optional_text(reason, MAX_REASON_LEN, "/reason")?;
    let runtime = require_metal_runtime(state)?;

    let response = runtime
        .throttle_metal_vm(
            &env_id,
            ThrottleVmRequest {
                cpu_quota_percent: quota_percent,
                reason: reason.clone(),
            },
        )
        .await
        .map_err(|err| map_metal_error("throttle_metal_vm", &env_id, err))?;

    let organization_id = lookup_environment_org_id(&state.pool, &env_id).await;
    let (action, severity) = if response.throttled {
        ("sandbox.throttle", "warn")
    } else {
        ("sandbox.unthrottle", "info")
    };
    record_containment_audit(
        &state.pool,
        actor_user_id,
        action,
        severity,
        serde_json::json!({
            "environment_id": env_id,
            "vm_id": response.vm_id,
            "organization_id": organization_id,
            "cpu_quota_percent": response.cpu_quota_percent,
            "cpu_quota_us": response.cpu_quota_us,
            "cpu_period_us": response.cpu_period_us,
            "baseline_cpu_quota_us": response.baseline_cpu_quota_us,
            "throttled": response.throttled,
            "reason": response.reason.as_deref().or(reason.as_deref()),
        }),
    )
    .await?;

    Ok((env_id, response))
}

/// Apply host-enforced quarantine containment on a Metal V2 sandbox and write
/// an audit log entry.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn quarantine_metal_vm_core(
    state: &ApiState,
    actor_user_id: &str,
    environment_id: &str,
    pause_vm: Option<bool>,
    lock_tap: Option<bool>,
    capture_forensic_snapshot: bool,
    snapshot_id: &str,
    reason: &str,
) -> AppResult<(String, QuarantineVmResponse)> {
    let env_id = validate_environment_id(environment_id)?;
    let snapshot_id = normalize_optional_text(snapshot_id, MAX_SNAPSHOT_ID_LEN, "/snapshot_id")?;
    let reason = normalize_optional_text(reason, MAX_REASON_LEN, "/reason")?;
    let runtime = require_metal_runtime(state)?;

    let response = runtime
        .quarantine_metal_vm(
            &env_id,
            QuarantineVmRequest {
                pause_vm: pause_vm.unwrap_or(true),
                lock_tap: lock_tap.unwrap_or(true),
                capture_forensic_snapshot,
                snapshot_id,
                reason: reason.clone(),
            },
        )
        .await
        .map_err(|err| map_metal_error("quarantine_metal_vm", &env_id, err))?;

    let organization_id = lookup_environment_org_id(&state.pool, &env_id).await;
    record_containment_audit(
        &state.pool,
        actor_user_id,
        "sandbox.quarantine",
        "warn",
        serde_json::json!({
            "environment_id": env_id,
            "vm_id": response.vm_id,
            "organization_id": organization_id,
            "phase": response.phase.as_str(),
            "paused": response.paused,
            "tap_locked": response.tap_locked,
            "forensic_snapshot_id": response.forensic_snapshot_id,
            "quarantined": response.quarantined,
            "reason": response.reason.as_deref().or(reason.as_deref()),
        }),
    )
    .await?;

    Ok((env_id, response))
}

/// Lift host-enforced quarantine containment on a Metal V2 sandbox and write
/// an audit log entry.
pub(crate) async fn unquarantine_metal_vm_core(
    state: &ApiState,
    actor_user_id: &str,
    environment_id: &str,
    resume_vm: Option<bool>,
    unlock_tap: Option<bool>,
    reason: &str,
) -> AppResult<(String, QuarantineVmResponse)> {
    let env_id = validate_environment_id(environment_id)?;
    let reason = normalize_optional_text(reason, MAX_REASON_LEN, "/reason")?;
    let runtime = require_metal_runtime(state)?;

    let response = runtime
        .unquarantine_metal_vm(
            &env_id,
            UnquarantineVmRequest {
                resume_vm: resume_vm.unwrap_or(true),
                unlock_tap: unlock_tap.unwrap_or(true),
            },
        )
        .await
        .map_err(|err| map_metal_error("unquarantine_metal_vm", &env_id, err))?;

    let organization_id = lookup_environment_org_id(&state.pool, &env_id).await;
    record_containment_audit(
        &state.pool,
        actor_user_id,
        "sandbox.unquarantine",
        "info",
        serde_json::json!({
            "environment_id": env_id,
            "vm_id": response.vm_id,
            "organization_id": organization_id,
            "phase": response.phase.as_str(),
            "paused": response.paused,
            "tap_locked": response.tap_locked,
            "quarantined": response.quarantined,
            "reason": reason.as_deref(),
        }),
    )
    .await?;

    Ok((env_id, response))
}

#[cfg(test)]
mod tests {
    use super::*;
    use codewire_orchestration_core::runtime::metal::{
        CgroupCpuStat, CgroupIoStat, CgroupVmStats, MetalVmPhase, PsiPressure, PsiWindow,
        VmCounters,
    };

    fn sample_snapshot(tap_drops_total: u64, psi_cpu_avg10: f64) -> VmTelemetrySnapshot {
        VmTelemetrySnapshot {
            vm_id: "vm-env-1".to_owned(),
            environment_id: "env-1".to_owned(),
            organization_id: "org-1".to_owned(),
            node_name: "metal-node-1".to_owned(),
            phase: MetalVmPhase::Running,
            confidential: false,
            collected_at: time::OffsetDateTime::UNIX_EPOCH,
            cpu_quota_us: 200_000,
            cpu_period_us: 100_000,
            baseline_cpu_quota_us: 200_000,
            memory_max_bytes: 2 * 1024 * 1024 * 1024,
            cgroup: CgroupVmStats {
                cpu: CgroupCpuStat::default(),
                memory_current_bytes: 512 * 1024 * 1024,
                pids_current: 42,
                io: CgroupIoStat::default(),
                cpu_pressure: PsiPressure {
                    some: PsiWindow {
                        avg10: psi_cpu_avg10,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                memory_pressure: PsiPressure::default(),
                io_pressure: PsiPressure::default(),
            },
            counters: VmCounters::default(),
            tap_drops_total,
            throttled: false,
            throttled_cpu_percent: None,
            quarantined: false,
        }
    }

    #[test]
    fn validation_rejects_blank_env_id_and_out_of_range_cpu_quota() {
        assert!(matches!(
            validate_environment_id("   "),
            Err(AppError::Validation { .. })
        ));
        assert_eq!(validate_environment_id(" env-123 ").unwrap(), "env-123");

        for invalid in [0, 101, u32::MAX] {
            assert!(matches!(
                validate_cpu_quota_percent(invalid),
                Err(AppError::Validation { .. })
            ));
        }
        assert_eq!(validate_cpu_quota_percent(1).unwrap(), 1);
        assert_eq!(validate_cpu_quota_percent(25).unwrap(), 25);
        assert_eq!(validate_cpu_quota_percent(100).unwrap(), 100);
    }

    #[test]
    fn evaluate_snapshot_verdict_surfaces_tap_drops_psi_and_egress_refusals() {
        let scorer = AntiAbuseScorer::with_mode(AbusePolicyMode::ObserveOnly);
        let snap = sample_snapshot(60, 30.0);
        let verdict = evaluate_snapshot_verdict(&scorer, &snap, 35);
        // TAP drop burst (+35) + high PSI (+15) + egress refusal burst (+25) = 75
        assert_eq!(verdict.score, 75);
        assert_eq!(
            verdict.recommended_action,
            ContainmentAction::Throttle {
                cpu_quota_percent: 25
            }
        );
        assert_eq!(verdict.effective_action, ContainmentAction::ObserveAlert);
        assert!(verdict.reasons.contains(&AbuseSignalReason::TapDropBurst));
        assert!(
            verdict
                .reasons
                .contains(&AbuseSignalReason::HighPsiHostContention)
        );
        assert!(
            verdict
                .reasons
                .contains(&AbuseSignalReason::EgressRefusalBurst)
        );
    }
}
