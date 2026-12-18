//! Hibernate stop and restore-on-start helpers for `standard` Sandboxes
//! (#6647, `docs/dev/SANDBOX-SLEEP.md`).

use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;

use crate::daemon_rpc::{DaemonHibernate, environment_daemon_hibernate_for_worker};
use crate::hibernate_records::{self, HibernateRecord, HibernatedRecord};
use crate::runtime::{Placement, RuntimeDriver};
use crate::sandbox::template::RUNTIME_PROFILE_STANDARD;
use crate::worker::WorkerContext;
use crate::worker::activity_authority::ActivityAuthority;

/// How long orchestration polls the Pod log for a host-observed
/// `vm-hibernate-record {"event":"hibernated"}` (or `hibernate-failed`) line
/// after the daemon accepts `Hibernate`. Exceeds the maximum `standard` VM
/// hibernate timeout (306 s at 64 GiB) while staying inside the Pod's 360 s
/// termination grace period; polling still stops immediately once the record
/// appears or the Pod terminates.
const HIBERNATE_RECORD_WAIT: Duration = Duration::from_secs(330);
/// Scale-down wait for an armed hibernate stop: 30 s past the `standard` Pod's
/// 360 s termination grace period so `wait_scaled_down` never aborts a slow
/// hibernate before kubelet finishes Pod teardown.
const HIBERNATE_DELETED_TIMEOUT: Duration = Duration::from_secs(390);
const HIBERNATE_RECORD_POLL: Duration = Duration::from_millis(250);

pub(super) fn scale_down_timeout(armed: Option<&ArmedHibernate>, default: Duration) -> Duration {
    if armed.is_some() {
        HIBERNATE_DELETED_TIMEOUT
    } else {
        default
    }
}
/// Admission allowlist window for restoring a hibernated Sandbox on its
/// recorded runtime/image-disk digests (`docs/dev/SANDBOX-SLEEP.md`).
const RESTORE_ALLOW_WINDOW_DAYS: i64 = 30;

/// Stored hibernate state loaded from `environments` for stop/start.
#[derive(Debug, Clone)]
pub(crate) struct StoredHibernateState {
    pub(crate) stop_reason: Option<String>,
    pub(crate) hibernated_at: Option<DateTime<Utc>>,
    pub(crate) hibernate_record: Option<serde_json::Value>,
}

pub(crate) async fn load_hibernate_state(
    pool: &PgPool,
    env_id: &str,
) -> Result<StoredHibernateState, sqlx::Error> {
    let row: (
        Option<String>,
        Option<DateTime<Utc>>,
        Option<serde_json::Value>,
    ) = sqlx::query_as(
        "SELECT stop_reason, hibernated_at, hibernate_record FROM environments WHERE id = $1",
    )
    .bind(env_id)
    .fetch_one(pool)
    .await?;
    Ok(StoredHibernateState {
        stop_reason: row.0,
        hibernated_at: row.1,
        hibernate_record: row.2,
    })
}

/// Maps `stop_reason` on a hibernate-requested stop to the stored
/// `hibernate_reason` (`user`, `idle`, `maintenance`, or `migrate`), or `None`
/// for an ordinary stop.
pub(crate) fn hibernate_reason_for_stop(stop_reason: Option<&str>) -> Option<&'static str> {
    match stop_reason {
        Some("hibernate_user") => Some("user"),
        Some("hibernate_idle") => Some("idle"),
        Some("hibernate_maintenance") => Some("maintenance"),
        Some("hibernate_migrate") => Some("migrate"),
        _ => None,
    }
}

/// Armed hibernate handoff waiting for Kubernetes SIGTERM (`scale_down`) to
/// trigger `cw __pod-runtime`'s freeze and memory write
/// (`docs/dev/SANDBOX-SLEEP.md`, "Hibernating a Sandbox" steps 2–5).
#[derive(Debug, Clone)]
pub(super) struct ArmedHibernate {
    pub(super) reason: &'static str,
    pub(super) pod_name: String,
}

/// Step 1 (before `scale_down`): invokes `DaemonService.Hibernate` to drop old
/// Pod credentials and arm hibernate-on-SIGTERM in `pod-runtime`, and captures
/// the target Pod name whose logs will be polled concurrently with
/// `wait_scaled_down` after `scale_down` delivers SIGTERM.
///
/// Returns `None` on non-`standard` profiles, ordinary stops, or any daemon
/// refusal/error so the caller completes a plain stop instead.
pub(super) async fn arm_pre_stop_hibernate(
    ctx: &WorkerContext,
    runtime: &dyn RuntimeDriver,
    runtime_profile: &str,
    namespace: &str,
    env_id: &str,
    pod_name_hint: &str,
    stop_reason: Option<&str>,
) -> Option<ArmedHibernate> {
    if runtime_profile != RUNTIME_PROFILE_STANDARD {
        return None;
    }
    let reason = hibernate_reason_for_stop(stop_reason)?;
    let placement = Placement::new(namespace);
    let pod_name = if !pod_name_hint.trim().is_empty() {
        pod_name_hint.trim().to_owned()
    } else {
        match runtime.member_name(&placement, env_id).await {
            Ok(pod) => pod,
            Err(error) => {
                tracing::warn!(
                    environment_id = env_id,
                    error = %error,
                    "environment.stop: could not resolve pod name to observe hibernate record"
                );
                return None;
            }
        }
    };
    let answer = match environment_daemon_hibernate_for_worker(
        &ctx.pool,
        Some(runtime),
        &ctx.sandbox_cfg.session_secret,
        namespace,
        env_id,
    )
    .await
    {
        Ok(answer) => answer,
        Err(error) => {
            tracing::warn!(
                environment_id = env_id,
                error = %error,
                "environment.stop: daemon hibernate call failed; falling back to plain stop"
            );
            return None;
        }
    };
    if answer != DaemonHibernate::Accepted {
        tracing::info!(
            environment_id = env_id,
            answer = ?answer,
            "environment.stop: daemon did not accept hibernate; falling back to plain stop"
        );
        return None;
    }
    Some(ArmedHibernate { reason, pod_name })
}

/// Step 2 (after `scale_down` delivers SIGTERM, running concurrently with
/// `wait_scaled_down`): polls the terminating Pod's log for a host-observed
/// `standard runtime: vm-hibernate-record {"event":"hibernated",...}` line.
///
/// Stops as soon as `hibernated` or `hibernate-failed` is observed, or does one
/// final read once `scaled_down` cancels after the Pod terminates. Returns
/// `Some((reason, record))` ONLY on a valid host-observed `hibernated` record.
pub(super) async fn observe_hibernate_during_scale_down(
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    env_id: &str,
    armed: &ArmedHibernate,
    scaled_down: tokio_util::sync::CancellationToken,
) -> Option<(&'static str, HibernatedRecord)> {
    let deadline = tokio::time::Instant::now() + HIBERNATE_RECORD_WAIT;
    loop {
        if let Ok(log) = runtime
            .runtime_log_since(
                placement,
                &armed.pod_name,
                hibernate_records::READ_WINDOW,
                hibernate_records::READ_LIMIT_BYTES,
            )
            .await
        {
            let parsed = hibernate_records::read(&log);
            if parsed.refused > 0 {
                tracing::warn!(
                    environment_id = env_id,
                    refused = parsed.refused,
                    "environment.stop: refused malformed hibernate records"
                );
            }
            if let Some((_, record)) = parsed.last_hibernated() {
                tracing::info!(
                    environment_id = env_id,
                    restore_generation = record.restore_generation,
                    memory_bytes = record.memory_bytes,
                    "environment.stop: observed host-side vm-hibernate-record hibernated"
                );
                return Some((armed.reason, record.clone()));
            }
            if parsed
                .records()
                .iter()
                .any(|entry| matches!(entry, HibernateRecord::HibernateFailed(_)))
            {
                tracing::warn!(
                    environment_id = env_id,
                    "environment.stop: runtime reported hibernate-failed; completing plain stop"
                );
                return None;
            }
        }
        if scaled_down.is_cancelled() || tokio::time::Instant::now() >= deadline {
            tracing::warn!(
                environment_id = env_id,
                "environment.stop: pod terminated without host-observed vm-hibernate-record; completing plain stop"
            );
            return None;
        }
        tokio::select! {
            () = scaled_down.cancelled() => {
                // Pod just finished scaling down; loop once more for a final log read.
            }
            () = tokio::time::sleep(HIBERNATE_RECORD_POLL) => {}
        }
    }
}

/// Marks an environment as hibernated after orchestration has observed the
/// host-side `hibernated` record and scaled the Pod down. Invoked while still
/// `stopping` (before `complete_stop` flips `state` to `stopped`) so readers
/// and SSE listeners never observe an intermediate plain-`stopped` state
/// (#7010).
pub(super) async fn mark_hibernated(
    authority: &ActivityAuthority,
    env_id: &str,
    reason: &str,
    record: &HibernatedRecord,
) -> anyhow::Result<()> {
    let at = DateTime::from_timestamp_millis(
        i64::try_from(record.at_unix_ms).unwrap_or_else(|_| Utc::now().timestamp_millis()),
    )
    .unwrap_or_else(Utc::now);
    authority
        .execute_for_states(
            &["stopping", "stopped"],
            sqlx::query(
                "UPDATE environments
                    SET hibernated_at = $2,
                        hibernate_reason = $3,
                        hibernate_record = $4,
                        hibernate_fallback_reason = NULL
                  WHERE id = $1 AND state IN ('stopping', 'stopped')",
            )
            .bind(env_id)
            .bind(at)
            .bind(reason)
            .bind(record.to_metadata_json()),
        )
        .await?;
    Ok(())
}

/// Finalizes hibernate state after a stop: marks the environment hibernated
/// when a host-observed `hibernated` record was captured, or discards any
/// parked hibernate interception CA when the stop fell back to a plain stop
/// (#7009).
pub(super) async fn finalize_stop_hibernate(
    pool: &PgPool,
    authority: &ActivityAuthority,
    env_id: &str,
    outcome: Option<(&str, HibernatedRecord)>,
) {
    if let Some((reason, record)) = outcome {
        if let Err(error) = mark_hibernated(authority, env_id, reason, &record).await {
            tracing::warn!(
                environment_id = env_id,
                error = %error,
                "environment.stop: mark hibernated failed"
            );
        }
    } else {
        discard_hibernated_interception_ca(pool, env_id).await;
    }
}

/// Returns the restore generation for `plan` and discards any parked hibernate
/// interception CA when the start will cold-boot instead of restoring (#7009).
pub(super) async fn prepare_start_restore_generation(
    pool: &PgPool,
    env_id: &str,
    plan: &StartRestorePlan,
) -> Option<u64> {
    match plan {
        StartRestorePlan::Restore { restore_generation } => Some(*restore_generation),
        _ => {
            discard_hibernated_interception_ca(pool, env_id).await;
            None
        }
    }
}

/// Discards any parked hibernate interception CA for `env_id` when a
/// hibernate stop falls back to a plain stop or a start cold-boots instead
/// of restoring (#7009).
async fn discard_hibernated_interception_ca(pool: &PgPool, env_id: &str) {
    if let Err(error) = sqlx::query(
        "DELETE FROM platform_interception_cas \
         WHERE environment_id = $1 AND hibernated_at IS NOT NULL",
    )
    .bind(env_id)
    .execute(pool)
    .await
    {
        tracing::warn!(
            environment_id = env_id,
            error = %error,
            "failed to discard parked hibernate interception CA"
        );
    }
    if let Err(error) = sqlx::query(
        "UPDATE checkpoint_ram_blobs \
         SET state = 'deleting', updated_at = now() \
         WHERE environment_id = $1 AND purpose = 'hibernate' AND state <> 'deleting'",
    )
    .bind(env_id)
    .execute(pool)
    .await
    {
        tracing::warn!(
            environment_id = env_id,
            error = %error,
            "failed to mark unused hibernate RAM blobs for deletion"
        );
    }
}

/// Decision made before scaling up a stopped `standard` Sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StartRestorePlan {
    /// Ordinary cold start (was not hibernated).
    ColdStart,
    /// Restore from the recorded hibernate generation.
    Restore { restore_generation: u64 },
    /// Hibernated state cannot be restored (expired, stale runtime digest, or
    /// invalid metadata); cold-boot on the current runtime and surface `reason`
    /// as `hibernate_fallback_reason`.
    ExpiredFallback { reason: &'static str },
}

pub(crate) fn plan_start_restore(
    runtime_profile: &str,
    state: &StoredHibernateState,
    current_runtime_image_digest: Option<&str>,
    now: DateTime<Utc>,
) -> StartRestorePlan {
    if runtime_profile != RUNTIME_PROFILE_STANDARD {
        return StartRestorePlan::ColdStart;
    }
    let Some(hibernated_at) = state.hibernated_at else {
        return StartRestorePlan::ColdStart;
    };
    if now.signed_duration_since(hibernated_at) > chrono::Duration::days(RESTORE_ALLOW_WINDOW_DAYS)
    {
        return StartRestorePlan::ExpiredFallback {
            reason: "runtime-image-expired",
        };
    }
    match state
        .hibernate_record
        .as_ref()
        .and_then(HibernatedRecord::from_metadata_json)
    {
        Some(record) => {
            if current_runtime_image_digest
                .is_some_and(|current| record.runtime_image_digest != current)
            {
                return StartRestorePlan::ExpiredFallback {
                    reason: "runtime-image-digest-mismatch",
                };
            }
            StartRestorePlan::Restore {
                restore_generation: record.restore_generation,
            }
        }
        None => StartRestorePlan::ExpiredFallback {
            reason: "damaged-memory-file",
        },
    }
}

/// Clears the hibernated mark on start and records any host-observed fallback
/// reason from the restoring Pod's container log.
pub(super) async fn finalize_start_restore(
    runtime: &dyn RuntimeDriver,
    authority: &ActivityAuthority,
    states: &[&str],
    placement: &Placement,
    env_id: &str,
    pod_name: &str,
    plan: &StartRestorePlan,
) {
    finalize_start_restore_inner(
        runtime, authority, states, placement, env_id, pod_name, plan, true,
    )
    .await;
}

/// Clears the hibernated mark after a direct warm-Pod start. Direct Pods have
/// no `Sandbox` CR to strip `CODEWIRE_VM_RESTORE_GENERATION` from because each
/// start renders a fresh Pod from the current `StartRestorePlan`.
pub(crate) async fn finalize_start_restore_direct(
    runtime: &dyn RuntimeDriver,
    authority: &ActivityAuthority,
    states: &[&str],
    placement: &Placement,
    env_id: &str,
    pod_name: &str,
    plan: &StartRestorePlan,
) {
    finalize_start_restore_inner(
        runtime, authority, states, placement, env_id, pod_name, plan, false,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn finalize_start_restore_inner(
    runtime: &dyn RuntimeDriver,
    authority: &ActivityAuthority,
    states: &[&str],
    placement: &Placement,
    env_id: &str,
    pod_name: &str,
    plan: &StartRestorePlan,
    clear_sandbox_cr: bool,
) {
    let fallback_reason: Option<String> = match plan {
        StartRestorePlan::ColdStart => None,
        StartRestorePlan::ExpiredFallback { reason } => Some((*reason).to_owned()),
        StartRestorePlan::Restore { restore_generation } => {
            let mut observed_fallback = None;
            if let Ok(log) = runtime
                .runtime_log_since(
                    placement,
                    pod_name,
                    hibernate_records::READ_WINDOW,
                    hibernate_records::READ_LIMIT_BYTES,
                )
                .await
            {
                let parsed = hibernate_records::read(&log);
                if let Some(HibernateRecord::Fallback(fallback)) =
                    parsed.last_restore_outcome(*restore_generation)
                {
                    observed_fallback = Some(fallback.reason.clone());
                }
            }
            observed_fallback
        }
    };

    // Strip any restore generation from the Sandbox CR so future stops/starts
    // never reuse a consumed generation.
    if clear_sandbox_cr
        && matches!(plan, StartRestorePlan::Restore { .. })
        && let Err(error) = runtime
            .set_vm_restore_generation(placement, env_id, None)
            .await
    {
        tracing::warn!(
            environment_id = env_id,
            error = %error,
            "environment.start: failed to clear CODEWIRE_VM_RESTORE_GENERATION after start"
        );
    }

    if let Err(error) = authority
        .execute_for_states(
            states,
            sqlx::query(
                "UPDATE environments
                    SET hibernated_at = NULL,
                        hibernate_reason = NULL,
                        hibernate_record = NULL,
                        hibernate_fallback_reason = $2
                  WHERE id = $1",
            )
            .bind(env_id)
            .bind(fallback_reason.as_deref()),
        )
        .await
    {
        tracing::warn!(
            environment_id = env_id,
            error = %error,
            "environment.start: failed to finalize hibernate restore state"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(generation: u64) -> serde_json::Value {
        HibernatedRecord {
            restore_generation: generation,
            vmm_sha256: "a".repeat(64),
            runtime_image_digest: format!("sha256:{}", "b".repeat(64)),
            image_disk_id: "c".repeat(64),
            build_id: "d".repeat(32),
            memory_bytes: 4_294_967_296,
            at_unix_ms: 1_764_249_000_000,
        }
        .to_metadata_json()
    }

    #[test]
    fn plan_start_restore_honors_30_day_window_current_digest_and_validates_record() {
        let now = Utc::now();
        let current_digest = format!("sha256:{}", "b".repeat(64));
        let newer_digest = format!("sha256:{}", "e".repeat(64));
        let fresh = StoredHibernateState {
            stop_reason: Some("hibernate_user".into()),
            hibernated_at: Some(now - chrono::Duration::days(5)),
            hibernate_record: Some(sample_record(7)),
        };
        assert_eq!(
            plan_start_restore("standard", &fresh, Some(&current_digest), now),
            StartRestorePlan::Restore {
                restore_generation: 7
            }
        );
        assert_eq!(
            plan_start_restore("standard", &fresh, None, now),
            StartRestorePlan::Restore {
                restore_generation: 7
            }
        );
        // When the cluster's current pod-runtime digest advances past the
        // hibernate record's digest, fall back to a cold boot on the current
        // runtime instead of restoring the stale snapshot (#7066).
        assert_eq!(
            plan_start_restore("standard", &fresh, Some(&newer_digest), now),
            StartRestorePlan::ExpiredFallback {
                reason: "runtime-image-digest-mismatch"
            }
        );
        assert_eq!(
            plan_start_restore("commodity", &fresh, Some(&current_digest), now),
            StartRestorePlan::ColdStart
        );

        let expired = StoredHibernateState {
            hibernated_at: Some(now - chrono::Duration::days(31)),
            ..fresh.clone()
        };
        assert_eq!(
            plan_start_restore("standard", &expired, Some(&current_digest), now),
            StartRestorePlan::ExpiredFallback {
                reason: "runtime-image-expired"
            }
        );

        let corrupt = StoredHibernateState {
            hibernate_record: Some(serde_json::json!({"bad": true})),
            ..fresh
        };
        assert_eq!(
            plan_start_restore("standard", &corrupt, Some(&current_digest), now),
            StartRestorePlan::ExpiredFallback {
                reason: "damaged-memory-file"
            }
        );
    }

    #[test]
    fn hibernate_wait_and_scale_down_timeouts_nest_inside_pod_grace() {
        let pod_grace = Duration::from_secs(
            u64::try_from(crate::sandbox::template::STANDARD_TERMINATION_GRACE_SECONDS)
                .expect("positive grace"),
        );
        // 16 GiB standard hibernate budget in pod-runtime is 114 s; 64 GiB is 306 s.
        assert!(HIBERNATE_RECORD_WAIT >= Duration::from_secs(306));
        assert!(HIBERNATE_RECORD_WAIT < pod_grace);
        assert!(HIBERNATE_DELETED_TIMEOUT > pod_grace);

        let default = Duration::from_secs(120);
        assert_eq!(scale_down_timeout(None, default), default);
        let armed = ArmedHibernate {
            reason: "maintenance",
            pod_name: "sbx-1".into(),
        };
        assert_eq!(
            scale_down_timeout(Some(&armed), default),
            HIBERNATE_DELETED_TIMEOUT
        );
    }

    #[tokio::test]
    #[ignore = "requires isolated TEST_DATABASE_URL"]
    async fn plain_stop_and_cold_start_discard_only_hibernate_ram_blobs() -> anyhow::Result<()> {
        let db = crate::test_database_support::TestDatabase::create().await?;
        let result = async {
            let pool = &db.pool;
            sqlx::query("INSERT INTO users (id, email) VALUES ('u-hib', 'u-hib@example.test')")
                .execute(pool)
                .await?;
            sqlx::query(
                "INSERT INTO organizations (id, name, slug, created_by) \
                 VALUES ('org-hib', 'Org Hib', 'org-hib', 'u-hib')",
            )
            .execute(pool)
            .await?;
            sqlx::query(
                "INSERT INTO environments (id, org_id, created_by, type, name, project_spec, storage_layout) \
                 VALUES ('env-hib', 'org-hib', 'u-hib', 'sandbox', 'env-hib', '{}'::jsonb, 'block')",
            )
            .execute(pool)
            .await?;

            for (idx, purpose) in [(1_i64, "hibernate"), (2, "checkpoint"), (3, "snapshot")] {
                sqlx::query(
                    "INSERT INTO checkpoint_ram_blobs \
                     (org_id, environment_id, checkpoint_id, operation_generation, \
                      object_key, wrapped_dek, state, purpose, expires_at) \
                     VALUES ('org-hib', 'env-hib', $1::uuid, $2, $3, 'vault:v1:dek', 'ready', $4, \
                             now() + interval '10 minutes')",
                )
                .bind(format!("20000000-0000-4000-8000-00000000000{idx}"))
                .bind(idx)
                .bind(format!("ram-blobs/orgs/org-hib/envs/env-hib/checkpoints/{idx}/gen-{idx}.cwram"))
                .bind(purpose)
                .execute(pool)
                .await?;
            }

            // Plain stop / cold start discards parked hibernate interception CA and
            // must mark ONLY purpose='hibernate' blobs as 'deleting'.
            discard_hibernated_interception_ca(pool, "env-hib").await;

            let states: Vec<(String, String)> = sqlx::query_as(
                "SELECT purpose, state FROM checkpoint_ram_blobs \
                 WHERE environment_id = 'env-hib' ORDER BY purpose",
            )
            .fetch_all(pool)
            .await?;
            assert_eq!(
                states,
                vec![
                    ("checkpoint".to_owned(), "ready".to_owned()),
                    ("hibernate".to_owned(), "deleting".to_owned()),
                    ("snapshot".to_owned(), "ready".to_owned()),
                ]
            );
            Ok(())
        }
        .await;
        db.finish(result).await
    }
}
