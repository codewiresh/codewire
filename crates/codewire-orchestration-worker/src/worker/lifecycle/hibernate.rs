//! Hibernate stop and restore-on-start helpers for `standard` Sandboxes
//! (#6647, `docs/dev/SANDBOX-SLEEP.md`).

use std::time::Duration;

use sqlx::PgPool;
use time::OffsetDateTime;

use crate::daemon_rpc::{DaemonHibernate, environment_daemon_hibernate_for_worker};
use crate::env_data::EnvironmentRow;
use crate::hibernate_records::{self, HibernateRamBlobRef, HibernateRecord, HibernatedRecord};
use crate::runtime::metal::{
    MetalUffdHibernateOutcome, MetalUffdHibernateRequest, MetalUffdWakeOutcome,
    MetalUffdWakeRequest,
};
use crate::runtime::{Placement, RuntimeDriver};
use crate::sandbox::direct_pool::PodRamBlobDownloadEnv;
use crate::sandbox::template::{
    RUNTIME_PROFILE_METAL_V2, StandardStorageLayout, supports_vm_sleep,
};
use crate::worker::WorkerContext;
use crate::worker::activity_authority::ActivityAuthority;
use codewire_orchestration_core::ram_blob::{
    DEFAULT_PRESIGN_TTL, RamBlobObjectKey, RamBlobPurpose, RamBlobUploadGrant,
};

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
    pub(crate) hibernated_at: Option<OffsetDateTime>,
    pub(crate) hibernate_record: Option<serde_json::Value>,
}

pub(crate) async fn load_hibernate_state(
    pool: &PgPool,
    env_id: &str,
) -> Result<StoredHibernateState, sqlx::Error> {
    let row: (
        Option<String>,
        Option<OffsetDateTime>,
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
/// `hibernate_reason` (`user`, `idle`, `maintenance`, `migrate`, or `budget`),
/// or `None` for an ordinary stop.
pub(crate) fn hibernate_reason_for_stop(stop_reason: Option<&str>) -> Option<&'static str> {
    match stop_reason {
        Some("hibernate_user") => Some("user"),
        Some("hibernate_idle") => Some("idle"),
        Some("hibernate_maintenance") => Some("maintenance"),
        Some("hibernate_migrate") => Some("migrate"),
        Some("hibernate_budget") => Some("budget"),
        _ => None,
    }
}

/// Pending encrypted R2 RAM blob upload staged for a raw Block PVC hibernate
/// stop (#8320). Confirmed in `checkpoint_ram_blobs` only after `pod-runtime`
/// emits `vm-hibernate-record {"event":"hibernated"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PendingHibernateRamBlob {
    pub(super) blob_id: uuid::Uuid,
    pub(super) checkpoint_id: uuid::Uuid,
    pub(super) operation_generation: u64,
}

/// Armed hibernate handoff waiting for Kubernetes SIGTERM (`scale_down`) to
/// trigger `cw __pod-runtime`'s freeze and memory write
/// (`docs/dev/SANDBOX-SLEEP.md`, "Hibernating a Sandbox" steps 2–5).
#[derive(Debug, Clone)]
pub(super) struct ArmedHibernate {
    pub(super) reason: &'static str,
    pub(super) pod_name: String,
    pub(super) pending_ram_blob: Option<PendingHibernateRamBlob>,
}

/// Result of attempting to arm hibernate-on-SIGTERM before scaling a Pod down.
#[derive(Debug, Clone)]
pub(super) enum ArmHibernateOutcome {
    /// Ordinary stop or non-`standard` profile; hibernate was not requested.
    NotRequested,
    /// Daemon accepted `Hibernate` and `pod-runtime` is armed for SIGTERM.
    Armed(ArmedHibernate),
    /// Hibernate was requested on a `standard` Sandbox, but arming failed and
    /// the stop will fall back to a plain stop with `reason`.
    Fallback { reason: &'static str },
}

impl ArmHibernateOutcome {
    pub(super) fn armed(&self) -> Option<&ArmedHibernate> {
        match self {
            Self::Armed(armed) => Some(armed),
            Self::NotRequested | Self::Fallback { .. } => None,
        }
    }
}

/// Final host-observed outcome of a stop with respect to hibernate state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum HibernateStopOutcome {
    /// Ordinary stop or non-`standard` profile; hibernate was not requested.
    NotRequested,
    /// Host-side runtime emitted a valid `vm-hibernate-record {"event":"hibernated"}`.
    Hibernated {
        reason: &'static str,
        record: HibernatedRecord,
        pending_ram_blob: Option<PendingHibernateRamBlob>,
    },
    /// Hibernate was requested but failed; completed as a plain stop with a
    /// clear fallback reason surfaced to callers and operators.
    Fallback { reason: String },
}

/// Serializes an orchestration-minted [`RamBlobUploadGrant`] into the JSON
/// payload consumed by `cw __pod-runtime-stage-ram-blob-grant` and
/// `pod_runtime::ram_blob::RamBlobUploadGrant::consume_from_file`.
pub(super) fn serialize_ram_blob_upload_grant_json(
    key: &RamBlobObjectKey,
    grant: &RamBlobUploadGrant,
) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
    let multipart = grant.multipart.as_ref().map(|mp| {
        serde_json::json!({
            "part_size_bytes": mp.part_size_bytes,
            "part_urls": mp.part_urls.iter().map(url::Url::as_str).collect::<Vec<_>>(),
            "complete_url": mp.complete_url.as_str(),
            "abort_url": mp.abort_url.as_ref().map(url::Url::as_str),
        })
    });
    let payload = serde_json::json!({
        "presigned_put_url": grant.presigned_put_url.as_str(),
        "dek_b64": grant.dek_b64.as_str(),
        "wrapped_dek": grant.wrapped_dek,
        "org_id": key.org_id,
        "env_id": key.env_id,
        "checkpoint_id": key.checkpoint_id,
        "operation_generation": key.operation_generation,
        "multipart": multipart,
    });
    Ok(zeroize::Zeroizing::new(serde_json::to_vec(&payload)?))
}

/// Step 1 (before `scale_down`): for raw Block PVC Sandboxes, mints and stages
/// a host-only encrypted R2 RAM blob upload grant into `/codewire/run`; then
/// invokes `DaemonService.Hibernate` to drop old Pod credentials and arm
/// hibernate-on-SIGTERM in `pod-runtime`, capturing the target Pod name whose
/// logs will be polled concurrently with `wait_scaled_down` after `scale_down`
/// delivers SIGTERM.
///
/// Returns [`ArmHibernateOutcome::NotRequested`] on non-`standard` profiles or
/// ordinary stops, and [`ArmHibernateOutcome::Fallback`] on any preparation,
/// staging, or daemon refusal/error so the caller completes a plain stop and
/// surfaces the reason.
pub(super) async fn arm_pre_stop_hibernate(
    ctx: &WorkerContext,
    runtime: &dyn RuntimeDriver,
    env: &EnvironmentRow,
    namespace: &str,
    pod_name_hint: &str,
    stop_reason: Option<&str>,
) -> ArmHibernateOutcome {
    if !supports_vm_sleep(&env.runtime_profile, &env.isolation_tier) {
        return ArmHibernateOutcome::NotRequested;
    }
    let Some(reason) = hibernate_reason_for_stop(stop_reason) else {
        return ArmHibernateOutcome::NotRequested;
    };
    let env_id = env.id.as_str();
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
                return ArmHibernateOutcome::Fallback {
                    reason: "pod-name-unresolved",
                };
            }
        }
    };

    let pending_ram_blob = if env.storage_layout == StandardStorageLayout::Block {
        let Some(store) = ctx.ram_blob_store.as_ref() else {
            tracing::warn!(
                environment_id = env_id,
                pod_name = %pod_name,
                "environment.stop: block PVC hibernate refused because RAM blob store is not configured; falling back to plain stop"
            );
            return ArmHibernateOutcome::Fallback {
                reason: "ram-blob-store-unconfigured",
            };
        };
        let checkpoint_id = uuid::Uuid::new_v4();
        let operation_generation = u64::try_from(env.operation_generation).unwrap_or(1).max(1);
        let key = match RamBlobObjectKey::new(
            &env.org_id,
            env_id,
            checkpoint_id,
            operation_generation,
        ) {
            Ok(key) => key,
            Err(error) => {
                tracing::warn!(
                    environment_id = env_id,
                    error = %error,
                    "environment.stop: invalid RAM blob object key for block hibernate; falling back to plain stop"
                );
                return ArmHibernateOutcome::Fallback {
                    reason: "ram-blob-upload-prepare-failed",
                };
            }
        };
        let estimated_plaintext_bytes = u64::try_from(env.memory_mb.max(0))
            .unwrap_or(0)
            .saturating_mul(1024 * 1024)
            .saturating_add(16 * 1024 * 1024);
        let grant = match store
            .prepare_upload_with_purpose(
                &ctx.pool,
                &key,
                RamBlobPurpose::Hibernate,
                DEFAULT_PRESIGN_TTL,
                Some(estimated_plaintext_bytes),
            )
            .await
        {
            Ok(grant) => grant,
            Err(error) => {
                tracing::warn!(
                    environment_id = env_id,
                    error = %error,
                    "environment.stop: failed to prepare encrypted RAM blob upload grant; falling back to plain stop"
                );
                return ArmHibernateOutcome::Fallback {
                    reason: "ram-blob-upload-prepare-failed",
                };
            }
        };
        let grant_json = match serialize_ram_blob_upload_grant_json(&key, &grant) {
            Ok(json) => json,
            Err(error) => {
                tracing::warn!(
                    environment_id = env_id,
                    error = %error,
                    "environment.stop: failed to serialize RAM blob upload grant; falling back to plain stop"
                );
                return ArmHibernateOutcome::Fallback {
                    reason: "ram-blob-upload-stage-failed",
                };
            }
        };
        if let Err(error) = runtime
            .stage_ram_blob_upload_grant(&placement, &pod_name, &grant_json)
            .await
        {
            tracing::warn!(
                environment_id = env_id,
                pod_name = %pod_name,
                error = %error,
                "environment.stop: failed to stage RAM blob upload grant in pod; falling back to plain stop"
            );
            return ArmHibernateOutcome::Fallback {
                reason: "ram-blob-upload-stage-failed",
            };
        }
        Some(PendingHibernateRamBlob {
            blob_id: grant.blob_id,
            checkpoint_id,
            operation_generation,
        })
    } else {
        None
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
            return ArmHibernateOutcome::Fallback {
                reason: "daemon-hibernate-call-failed",
            };
        }
    };
    if answer != DaemonHibernate::Accepted {
        tracing::info!(
            environment_id = env_id,
            answer = ?answer,
            "environment.stop: daemon did not accept hibernate; falling back to plain stop"
        );
        return ArmHibernateOutcome::Fallback {
            reason: "daemon-hibernate-refused",
        };
    }
    ArmHibernateOutcome::Armed(ArmedHibernate {
        reason,
        pod_name,
        pending_ram_blob,
    })
}

/// When a `metal-v2` non-confidential Sandbox has an armed hibernate and R2
/// UFFD is configured on the runtime (`CW_METAL_R2_GATEWAY_URL`), captures a
/// sparse indexed snapshot on the owning worker and streams its AEAD-encrypted
/// RAM chunks to R2 (`POST /v1/snapshots/{id}/upload-r2`). Falls back cleanly
/// to the existing local hibernate/stop path when unconfigured or on error, and
/// refuses confidential SEV-SNP fail-closed (#8538, #8539).
pub(super) async fn maybe_upload_metal_v2_uffd_hibernate(
    runtime: &dyn RuntimeDriver,
    env: &EnvironmentRow,
    arm_outcome: &ArmHibernateOutcome,
) {
    if env.runtime_profile != RUNTIME_PROFILE_METAL_V2
        || env.isolation_tier == "confidential"
        || arm_outcome.armed().is_none()
        || !runtime.metal_r2_uffd_enabled()
    {
        return;
    }
    let req = MetalUffdHibernateRequest {
        environment_id: env.id.clone(),
        organization_id: env.org_id.clone(),
        operation_generation: env.operation_generation,
        key_prefix: None,
    };
    match runtime.hibernate_metal_vm_to_r2(req).await {
        Ok(MetalUffdHibernateOutcome::Uploaded(receipt)) => {
            tracing::info!(
                environment_id = %env.id,
                vm_id = %receipt.vm_id,
                snapshot_id = %receipt.snapshot_id,
                source_node = %receipt.source_node,
                uploaded_chunks = receipt.uploaded_chunks,
                total_ciphertext_bytes = receipt.total_ciphertext_bytes,
                "environment.stop: uploaded metal-v2 sparse hibernate snapshot to R2 for UFFD wake"
            );
        }
        Ok(MetalUffdHibernateOutcome::Unconfigured) => {}
        Ok(MetalUffdHibernateOutcome::NotFound) => {
            tracing::debug!(
                environment_id = %env.id,
                "environment.stop: metal-v2 VM not found for R2 UFFD snapshot upload; continuing local stop"
            );
        }
        Ok(MetalUffdHibernateOutcome::Forbidden { reason }) => {
            tracing::warn!(
                environment_id = %env.id,
                reason = %reason,
                "environment.stop: metal-v2 R2 UFFD hibernate refused fail-closed"
            );
        }
        Ok(MetalUffdHibernateOutcome::Fallback { reason }) => {
            tracing::warn!(
                environment_id = %env.id,
                reason = %reason,
                "environment.stop: metal-v2 R2 UFFD hibernate fell back to local hibernate/stop"
            );
        }
        Err(error) => {
            tracing::warn!(
                environment_id = %env.id,
                error = %error,
                "environment.stop: metal-v2 R2 UFFD hibernate failed; falling back to local hibernate/stop"
            );
        }
    }
}

/// Attempts a cross-host `LaunchMode::UffdLazyWake` restore from R2 for a
/// hibernated non-confidential `metal-v2` Sandbox when `CW_METAL_R2_GATEWAY_URL`
/// is configured (#8538, #8539). Returns `Ok(true)` when the VM has been woken
/// via UFFD (so local `scale_up` is skipped), `Ok(false)` to fall back cleanly
/// to local hibernate restore, or `Err` on fail-closed refusal.
pub(super) async fn try_wake_metal_v2_uffd(
    runtime: &dyn RuntimeDriver,
    env: &EnvironmentRow,
    restore_plan: &StartRestorePlan,
) -> anyhow::Result<bool> {
    if env.runtime_profile != RUNTIME_PROFILE_METAL_V2
        || env.isolation_tier == "confidential"
        || !matches!(restore_plan, StartRestorePlan::Restore { .. })
        || !runtime.metal_r2_uffd_enabled()
    {
        return Ok(false);
    }
    let req = MetalUffdWakeRequest {
        environment_id: env.id.clone(),
        organization_id: env.org_id.clone(),
        operation_generation: env.operation_generation,
        target_node_name: None,
        image_digest: None,
        claim_name_override: None,
    };
    match runtime.wake_metal_vm_from_r2_uffd(req).await {
        Ok(MetalUffdWakeOutcome::Woken(receipt)) => {
            tracing::info!(
                environment_id = %env.id,
                vm_id = %receipt.vm_id,
                target_node = %receipt.target_node,
                snapshot_id = %receipt.snapshot_id,
                present_chunks = receipt.uffd_stats.present_chunks,
                "environment.start: woke hibernated metal-v2 VM via R2 UffdLazyWake"
            );
            Ok(true)
        }
        Ok(MetalUffdWakeOutcome::UnconfiguredOrNoSnapshot) => Ok(false),
        Ok(MetalUffdWakeOutcome::Forbidden { reason }) => {
            anyhow::bail!("metal-v2 R2 UFFD lazy wake refused: {reason}")
        }
        Ok(MetalUffdWakeOutcome::Fallback { reason }) => {
            tracing::warn!(
                environment_id = %env.id,
                reason = %reason,
                "environment.start: metal-v2 R2 UFFD wake fell back to local restore"
            );
            Ok(false)
        }
        Err(error) => {
            tracing::warn!(
                environment_id = %env.id,
                error = %error,
                "environment.start: metal-v2 R2 UFFD wake errored; falling back to local restore"
            );
            Ok(false)
        }
    }
}

/// Step 2 (after `scale_down` delivers SIGTERM, running concurrently with
/// `wait_scaled_down`): polls the terminating Pod's log for a host-observed
/// `standard runtime: vm-hibernate-record {"event":"hibernated",...}` line.
///
/// Stops as soon as `hibernated` or `hibernate-failed` is observed, or does one
/// final read once `scaled_down` cancels after the Pod terminates. Returns
/// [`HibernateStopOutcome::Hibernated`] ONLY on a valid host-observed
/// `hibernated` record; otherwise returns [`HibernateStopOutcome::Fallback`]
/// with the exact runtime failure reason.
pub(super) async fn observe_hibernate_during_scale_down(
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    env_id: &str,
    armed: &ArmedHibernate,
    scaled_down: tokio_util::sync::CancellationToken,
) -> HibernateStopOutcome {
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
                return HibernateStopOutcome::Hibernated {
                    reason: armed.reason,
                    record: record.clone(),
                    pending_ram_blob: armed.pending_ram_blob,
                };
            }
            if let Some((_, failed)) = parsed.last_hibernate_failed() {
                tracing::warn!(
                    environment_id = env_id,
                    pod_name = %armed.pod_name,
                    reason = %failed.reason,
                    at_unix_ms = failed.at_unix_ms,
                    "environment.stop: runtime reported hibernate-failed; completing plain stop"
                );
                return HibernateStopOutcome::Fallback {
                    reason: failed.reason.clone(),
                };
            }
        }
        if scaled_down.is_cancelled() || tokio::time::Instant::now() >= deadline {
            tracing::warn!(
                environment_id = env_id,
                pod_name = %armed.pod_name,
                "environment.stop: pod terminated without host-observed vm-hibernate-record; completing plain stop"
            );
            return HibernateStopOutcome::Fallback {
                reason: "hibernate-record-missing".to_owned(),
            };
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
    let at = codewire_orchestration_core::time_util::from_unix_timestamp_millis(
        i64::try_from(record.at_unix_ms).unwrap_or_else(|_| {
            codewire_orchestration_core::time_util::unix_timestamp_millis(OffsetDateTime::now_utc())
        }),
    )
    .unwrap_or_else(OffsetDateTime::now_utc);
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

/// Persists `hibernate_fallback_reason` when a hibernate-requested stop fell
/// back to a plain stop, clearing any stale hibernated metadata.
async fn record_hibernate_fallback(
    authority: &ActivityAuthority,
    env_id: &str,
    fallback_reason: &str,
) -> anyhow::Result<()> {
    authority
        .execute_for_states(
            &["stopping", "stopped"],
            sqlx::query(
                "UPDATE environments
                    SET hibernated_at = NULL,
                        hibernate_reason = NULL,
                        hibernate_record = NULL,
                        hibernate_fallback_reason = $2
                  WHERE id = $1 AND state IN ('stopping', 'stopped')",
            )
            .bind(env_id)
            .bind(fallback_reason),
        )
        .await?;
    Ok(())
}

/// Finalizes hibernate state after a stop: confirms any Block PVC encrypted
/// RAM blob upload and marks the environment hibernated when a host-observed
/// `hibernated` record was captured, or discards any parked hibernate
/// interception CA and unused hibernate RAM blobs and surfaces
/// `hibernate_fallback_reason` when a hibernate stop fell back to a plain stop
/// (#7009, #8320).
pub(super) async fn finalize_stop_hibernate(
    ctx: &WorkerContext,
    authority: &ActivityAuthority,
    env_id: &str,
    outcome: HibernateStopOutcome,
) {
    match outcome {
        HibernateStopOutcome::Hibernated {
            reason,
            mut record,
            pending_ram_blob,
        } => {
            if let Some(pending) = pending_ram_blob {
                let bytes = i64::try_from(record.memory_bytes).unwrap_or(0);
                let confirmed = match ctx.ram_blob_store.as_ref() {
                    Some(store) => {
                        match store
                            .confirm_hibernate_upload(&ctx.pool, pending.blob_id, bytes, bytes)
                            .await
                        {
                            Ok(true) => true,
                            Ok(false) => {
                                tracing::warn!(
                                    environment_id = env_id,
                                    blob_id = %pending.blob_id,
                                    "environment.stop: hibernate RAM blob row was not in uploading state; falling back to plain stop"
                                );
                                false
                            }
                            Err(error) => {
                                tracing::warn!(
                                    environment_id = env_id,
                                    blob_id = %pending.blob_id,
                                    error = %error,
                                    "environment.stop: confirm hibernate RAM blob upload failed; falling back to plain stop"
                                );
                                false
                            }
                        }
                    }
                    None => false,
                };
                if !confirmed {
                    discard_hibernated_interception_ca(&ctx.pool, env_id).await;
                    if let Err(error) =
                        record_hibernate_fallback(authority, env_id, "ram-blob-confirm-failed")
                            .await
                    {
                        tracing::warn!(
                            environment_id = env_id,
                            error = %error,
                            "environment.stop: record hibernate fallback reason failed"
                        );
                    }
                    return;
                }
                if let Err(error) = sqlx::query(
                    "UPDATE checkpoint_ram_blobs \
                     SET state = 'deleting', updated_at = now() \
                     WHERE environment_id = $1 AND purpose = 'hibernate' \
                       AND id <> $2 AND state <> 'deleting'",
                )
                .bind(env_id)
                .bind(pending.blob_id)
                .execute(&ctx.pool)
                .await
                {
                    tracing::warn!(
                        environment_id = env_id,
                        error = %error,
                        "environment.stop: failed to mark superseded hibernate RAM blobs for deletion"
                    );
                }
                record.ram_blob = Some(HibernateRamBlobRef {
                    checkpoint_id: pending.checkpoint_id,
                    operation_generation: pending.operation_generation,
                });
            }
            if let Err(error) = mark_hibernated(authority, env_id, reason, &record).await {
                tracing::warn!(
                    environment_id = env_id,
                    error = %error,
                    "environment.stop: mark hibernated failed"
                );
            }
        }
        HibernateStopOutcome::Fallback { reason } => {
            discard_hibernated_interception_ca(&ctx.pool, env_id).await;
            if let Err(error) = record_hibernate_fallback(authority, env_id, &reason).await {
                tracing::warn!(
                    environment_id = env_id,
                    reason = %reason,
                    error = %error,
                    "environment.stop: record hibernate fallback reason failed"
                );
            }
        }
        HibernateStopOutcome::NotRequested => {
            discard_hibernated_interception_ca(&ctx.pool, env_id).await;
        }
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
        StartRestorePlan::Restore {
            restore_generation, ..
        } => Some(*restore_generation),
        _ => {
            discard_hibernated_interception_ca(pool, env_id).await;
            None
        }
    }
}

/// Prepares a direct-Pod start from `plan`: for raw Block PVC restores, unwraps
/// the recorded hibernate RAM blob's DEK and mints a one-shot presigned `GET`
/// download grant; falls back cleanly to cold boot if the RAM blob or store is
/// unavailable (#8320).
pub(crate) async fn prepare_start_restore_for_direct(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    plan: StartRestorePlan,
) -> (Option<u64>, Option<PodRamBlobDownloadEnv>, StartRestorePlan) {
    match plan {
        StartRestorePlan::Restore {
            restore_generation,
            ram_blob,
        } => {
            if env.storage_layout != StandardStorageLayout::Block {
                return (
                    Some(restore_generation),
                    None,
                    StartRestorePlan::Restore {
                        restore_generation,
                        ram_blob,
                    },
                );
            }
            let (Some(store), Some(blob_ref)) = (ctx.ram_blob_store.as_ref(), ram_blob) else {
                tracing::warn!(
                    environment_id = %env.id,
                    has_store = ctx.ram_blob_store.is_some(),
                    has_ram_blob_ref = ram_blob.is_some(),
                    "environment.start: block PVC hibernate restore missing RAM blob store or coordinates; falling back to cold boot"
                );
                discard_hibernated_interception_ca(&ctx.pool, &env.id).await;
                return (
                    None,
                    None,
                    StartRestorePlan::ExpiredFallback {
                        reason: "ram-blob-download-unavailable",
                    },
                );
            };
            let key = match RamBlobObjectKey::new(
                &env.org_id,
                &env.id,
                blob_ref.checkpoint_id,
                blob_ref.operation_generation,
            ) {
                Ok(key) => key,
                Err(error) => {
                    tracing::warn!(
                        environment_id = %env.id,
                        error = %error,
                        "environment.start: invalid hibernate RAM blob key; falling back to cold boot"
                    );
                    discard_hibernated_interception_ca(&ctx.pool, &env.id).await;
                    return (
                        None,
                        None,
                        StartRestorePlan::ExpiredFallback {
                            reason: "ram-blob-download-unavailable",
                        },
                    );
                }
            };
            match store
                .prepare_hibernate_download(&ctx.pool, &key, DEFAULT_PRESIGN_TTL)
                .await
            {
                Ok(Some(download)) => (
                    Some(restore_generation),
                    Some(PodRamBlobDownloadEnv {
                        download_url: download.presigned_get_url.to_string(),
                        dek_b64: download.dek_b64,
                        org_id: env.org_id.clone(),
                        env_id: env.id.clone(),
                        checkpoint_id: blob_ref.checkpoint_id,
                        operation_generation: blob_ref.operation_generation,
                    }),
                    StartRestorePlan::Restore {
                        restore_generation,
                        ram_blob: Some(blob_ref),
                    },
                ),
                Ok(None) => {
                    tracing::warn!(
                        environment_id = %env.id,
                        checkpoint_id = %blob_ref.checkpoint_id,
                        "environment.start: ready hibernate RAM blob not found; falling back to cold boot"
                    );
                    discard_hibernated_interception_ca(&ctx.pool, &env.id).await;
                    (
                        None,
                        None,
                        StartRestorePlan::ExpiredFallback {
                            reason: "ram-blob-download-unavailable",
                        },
                    )
                }
                Err(error) => {
                    tracing::warn!(
                        environment_id = %env.id,
                        checkpoint_id = %blob_ref.checkpoint_id,
                        error = %error,
                        "environment.start: prepare hibernate RAM blob download failed; falling back to cold boot"
                    );
                    discard_hibernated_interception_ca(&ctx.pool, &env.id).await;
                    (
                        None,
                        None,
                        StartRestorePlan::ExpiredFallback {
                            reason: "ram-blob-download-unavailable",
                        },
                    )
                }
            }
        }
        other => {
            discard_hibernated_interception_ca(&ctx.pool, &env.id).await;
            (None, None, other)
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
    /// Restore from the recorded hibernate generation (and optional encrypted
    /// R2 RAM blob coordinates on raw Block PVCs).
    Restore {
        restore_generation: u64,
        ram_blob: Option<HibernateRamBlobRef>,
    },
    /// Hibernated state cannot be restored (expired, stale runtime digest, or
    /// invalid metadata); cold-boot on the current runtime and surface `reason`
    /// as `hibernate_fallback_reason`.
    ExpiredFallback { reason: &'static str },
}

pub(crate) fn plan_start_restore(
    runtime_profile: &str,
    isolation_tier: &str,
    state: &StoredHibernateState,
    current_runtime_image_digest: Option<&str>,
    now: OffsetDateTime,
) -> StartRestorePlan {
    if !supports_vm_sleep(runtime_profile, isolation_tier) {
        return StartRestorePlan::ColdStart;
    }
    let Some(hibernated_at) = state.hibernated_at else {
        return StartRestorePlan::ColdStart;
    };
    if now - hibernated_at > time::Duration::days(RESTORE_ALLOW_WINDOW_DAYS) {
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
                ram_blob: record.ram_blob,
            }
        }
        None => StartRestorePlan::ExpiredFallback {
            reason: "damaged-memory-file",
        },
    }
}

/// Clears the hibernated mark on start and records any host-observed fallback
/// reason from the restoring Pod's container log.
#[allow(clippy::too_many_arguments)]
pub(super) async fn finalize_start_restore(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    authority: &ActivityAuthority,
    states: &[&str],
    placement: &Placement,
    env_id: &str,
    pod_name: &str,
    plan: &StartRestorePlan,
) {
    finalize_start_restore_inner(
        pool, runtime, authority, states, placement, env_id, pod_name, plan, true,
    )
    .await;
}

/// Clears the hibernated mark after a direct warm-Pod start. Direct Pods have
/// no `Sandbox` CR to strip `CODEWIRE_VM_RESTORE_GENERATION` from because each
/// start renders a fresh Pod from the current `StartRestorePlan`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize_start_restore_direct(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    authority: &ActivityAuthority,
    states: &[&str],
    placement: &Placement,
    env_id: &str,
    pod_name: &str,
    plan: &StartRestorePlan,
) {
    finalize_start_restore_inner(
        pool, runtime, authority, states, placement, env_id, pod_name, plan, false,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn finalize_start_restore_inner(
    pool: &PgPool,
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
        StartRestorePlan::Restore {
            restore_generation, ..
        } => {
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

    if matches!(plan, StartRestorePlan::Restore { .. })
        && let Err(error) = sqlx::query(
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
            "environment.start: failed to mark consumed hibernate RAM blobs for deletion"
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
            ram_blob: None,
        }
        .to_metadata_json()
    }

    #[test]
    fn plan_start_restore_honors_30_day_window_current_digest_and_validates_record() {
        let now = OffsetDateTime::now_utc();
        let current_digest = format!("sha256:{}", "b".repeat(64));
        let newer_digest = format!("sha256:{}", "e".repeat(64));
        let fresh = StoredHibernateState {
            stop_reason: Some("hibernate_user".into()),
            hibernated_at: Some(now - time::Duration::days(5)),
            hibernate_record: Some(sample_record(7)),
        };
        assert_eq!(
            plan_start_restore("standard", "standard", &fresh, Some(&current_digest), now),
            StartRestorePlan::Restore {
                restore_generation: 7,
                ram_blob: None,
            }
        );
        assert_eq!(
            plan_start_restore("standard", "standard", &fresh, None, now),
            StartRestorePlan::Restore {
                restore_generation: 7,
                ram_blob: None,
            }
        );
        // Confidential metal-v2 must never restore a hibernate snapshot (#8399).
        assert_eq!(
            plan_start_restore(
                "metal-v2",
                "confidential",
                &fresh,
                Some(&current_digest),
                now
            ),
            StartRestorePlan::ColdStart
        );
        // When the cluster's current pod-runtime digest advances past the
        // hibernate record's digest, fall back to a cold boot on the current
        // runtime instead of restoring the stale snapshot (#7066).
        assert_eq!(
            plan_start_restore("standard", "standard", &fresh, Some(&newer_digest), now),
            StartRestorePlan::ExpiredFallback {
                reason: "runtime-image-digest-mismatch"
            }
        );
        assert_eq!(
            plan_start_restore("commodity", "standard", &fresh, Some(&current_digest), now),
            StartRestorePlan::ColdStart
        );

        let expired = StoredHibernateState {
            hibernated_at: Some(now - time::Duration::days(31)),
            ..fresh.clone()
        };
        assert_eq!(
            plan_start_restore("standard", "standard", &expired, Some(&current_digest), now),
            StartRestorePlan::ExpiredFallback {
                reason: "runtime-image-expired"
            }
        );

        let corrupt = StoredHibernateState {
            hibernate_record: Some(serde_json::json!({"bad": true})),
            ..fresh
        };
        assert_eq!(
            plan_start_restore("standard", "standard", &corrupt, Some(&current_digest), now),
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
            pending_ram_blob: None,
        };
        assert_eq!(
            scale_down_timeout(Some(&armed), default),
            HIBERNATE_DELETED_TIMEOUT
        );
    }

    #[tokio::test]
    async fn observe_hibernate_surfaces_exact_hibernate_failed_reason() {
        let runtime = crate::runtime::fake::FakeRuntimeDriver::default();
        let line = format!(
            "2026-12-20T13:24:35.943417378Z {}{{\"at_unix_ms\":1797773075943,\"event\":\"hibernate-failed\",\"reason\":\"missing-ram-blob-upload-grant\"}}\n",
            hibernate_records::RECORD_MARKER
        );
        *runtime.runtime_log.lock().unwrap() = Some(Ok(line.into_bytes()));
        let armed = ArmedHibernate {
            reason: "user",
            pod_name: "sbx-block-1".into(),
            pending_ram_blob: None,
        };
        let token = tokio_util::sync::CancellationToken::new();
        let outcome = observe_hibernate_during_scale_down(
            &runtime,
            &Placement::new("dev-sandboxes"),
            "env-1",
            &armed,
            token,
        )
        .await;
        assert_eq!(
            outcome,
            HibernateStopOutcome::Fallback {
                reason: "missing-ram-blob-upload-grant".to_owned(),
            }
        );
    }

    #[tokio::test]
    async fn observe_hibernate_surfaces_missing_record_when_pod_exits_without_record() {
        let runtime = crate::runtime::fake::FakeRuntimeDriver::default();
        *runtime.runtime_log.lock().unwrap() = Some(Ok(
            b"2026-12-20T13:24:35Z standard runtime: shutting down\n".to_vec(),
        ));
        let armed = ArmedHibernate {
            reason: "user",
            pod_name: "sbx-empty-1".into(),
            pending_ram_blob: None,
        };
        let token = tokio_util::sync::CancellationToken::new();
        token.cancel();
        let outcome = observe_hibernate_during_scale_down(
            &runtime,
            &Placement::new("dev-sandboxes"),
            "env-2",
            &armed,
            token,
        )
        .await;
        assert_eq!(
            outcome,
            HibernateStopOutcome::Fallback {
                reason: "hibernate-record-missing".to_owned(),
            }
        );
    }

    #[tokio::test]
    async fn observe_hibernate_returns_hibernated_record_on_success() {
        let runtime = crate::runtime::fake::FakeRuntimeDriver::default();
        let line = format!(
            "2026-12-20T13:24:35.943417378Z {}{{\"event\":\"hibernated\",\"restore_generation\":3,\"vmm_sha256\":\"{}\",\"runtime_image_digest\":\"sha256:{}\",\"image_disk_id\":\"{}\",\"build_id\":\"{}\",\"memory_bytes\":4294967296,\"at_unix_ms\":1797773075943}}\n",
            hibernate_records::RECORD_MARKER,
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            "d".repeat(32),
        );
        *runtime.runtime_log.lock().unwrap() = Some(Ok(line.into_bytes()));
        let armed = ArmedHibernate {
            reason: "user",
            pod_name: "sbx-ok-1".into(),
            pending_ram_blob: None,
        };
        let token = tokio_util::sync::CancellationToken::new();
        let outcome = observe_hibernate_during_scale_down(
            &runtime,
            &Placement::new("dev-sandboxes"),
            "env-3",
            &armed,
            token,
        )
        .await;
        assert!(matches!(
            outcome,
            HibernateStopOutcome::Hibernated {
                reason: "user",
                record,
                pending_ram_blob: None,
            } if record.restore_generation == 3 && record.memory_bytes == 4_294_967_296
        ));
    }

    #[test]
    fn serialize_ram_blob_upload_grant_json_matches_pod_runtime_schema() {
        let ckpt = uuid::Uuid::new_v4();
        let key = RamBlobObjectKey::new("org-1", "env-1", ckpt, 2).expect("valid key");
        let grant = RamBlobUploadGrant {
            blob_id: uuid::Uuid::new_v4(),
            object_key: key.as_str().to_owned(),
            presigned_put_url: url::Url::parse(
                "https://r2.example.test/bucket/obj?X-Amz-Signature=abc",
            )
            .unwrap(),
            dek_b64: zeroize::Zeroizing::new(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            ),
            wrapped_dek: "vault:v1:wrapped".to_owned(),
            expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(10),
            multipart: Some(
                codewire_orchestration_core::ram_blob::RamBlobMultipartUploadGrant {
                    upload_id: "upload-1".to_owned(),
                    part_size_bytes: 64 * 1024 * 1024,
                    part_urls: vec![
                        url::Url::parse("https://r2.example.test/bucket/obj?partNumber=1").unwrap(),
                    ],
                    complete_url: url::Url::parse("https://r2.example.test/bucket/obj?uploadId=1")
                        .unwrap(),
                    abort_url: Some(
                        url::Url::parse("https://r2.example.test/bucket/obj?uploadId=1&abort=1")
                            .unwrap(),
                    ),
                },
            ),
        };
        let bytes = serialize_ram_blob_upload_grant_json(&key, &grant).expect("serialize grant");
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
        assert_eq!(parsed["org_id"], "org-1");
        assert_eq!(parsed["env_id"], "env-1");
        assert_eq!(parsed["checkpoint_id"], ckpt.to_string());
        assert_eq!(parsed["operation_generation"], 2);
        assert_eq!(parsed["wrapped_dek"], "vault:v1:wrapped");
        assert_eq!(
            parsed["multipart"]["part_size_bytes"],
            serde_json::json!(64 * 1024 * 1024)
        );
        assert_eq!(
            parsed["multipart"]["part_urls"][0],
            "https://r2.example.test/bucket/obj?partNumber=1"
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

    fn sample_metal_env(isolation_tier: &str) -> EnvironmentRow {
        EnvironmentRow {
            id: "env-metal-uffd".into(),
            org_id: "org-metal".into(),
            preset_id: None,
            env_type: "sandbox".into(),
            state: "stopping".into(),
            desired_state: "stopped".into(),
            external_cleanup_completed_at: None,
            cpu_millicores: 2000,
            memory_mb: 1024,
            disk_gb: 20,
            source_snapshot_id: None,
            isolation_tier: isolation_tier.into(),
            dedicated_cpu: false,
            systemd_workspace: false,
            runtime_profile: RUNTIME_PROFILE_METAL_V2.into(),
            storage_layout: StandardStorageLayout::Filesystem,
            systemd_environments_enabled: false,
            nested_kvm_enabled: false,
            never_ran: false,
            ttl_seconds: None,
            project_spec: codewire_project::ProjectSpec::default(),
            operation_generation: 4,
            projection_selection: Ok(None),
            managed_credential_clients: Ok(codewire_access::ManagedCredentialClients::default()),
        }
    }

    #[tokio::test]
    async fn metal_v2_uffd_lifecycle_helpers_gate_on_r2_config_and_refuse_confidential() {
        let armed = ArmHibernateOutcome::Armed(ArmedHibernate {
            reason: "user",
            pod_name: "sandbox-env-metal-uffd".into(),
            pending_ram_blob: None,
        });
        let restore_plan = StartRestorePlan::Restore {
            restore_generation: 4,
            ram_blob: None,
        };

        // 1. Unconfigured R2 UFFD: neither hibernate nor wake calls the metal UFFD hooks.
        let unconf_rt = crate::runtime::fake::FakeRuntimeDriver::default();
        let std_env = sample_metal_env("standard");
        maybe_upload_metal_v2_uffd_hibernate(&unconf_rt, &std_env, &armed).await;
        assert!(
            !try_wake_metal_v2_uffd(&unconf_rt, &std_env, &restore_plan)
                .await
                .unwrap()
        );
        assert!(unconf_rt.uffd_hibernate_calls.lock().unwrap().is_empty());
        assert!(unconf_rt.uffd_wake_calls.lock().unwrap().is_empty());

        // 2. Confidential SEV-SNP: skipped/refused even when R2 UFFD is enabled.
        let conf_rt = crate::runtime::fake::FakeRuntimeDriver {
            has_metal: true,
            metal_r2_uffd_enabled: true,
            ..Default::default()
        };
        let conf_env = sample_metal_env("confidential");
        maybe_upload_metal_v2_uffd_hibernate(&conf_rt, &conf_env, &armed).await;
        assert!(
            !try_wake_metal_v2_uffd(&conf_rt, &conf_env, &restore_plan)
                .await
                .unwrap()
        );
        assert!(conf_rt.uffd_hibernate_calls.lock().unwrap().is_empty());
        assert!(conf_rt.uffd_wake_calls.lock().unwrap().is_empty());

        // 3. Configured R2 UFFD on non-confidential metal-v2: dispatches both
        //    hibernate upload and wake, and surfaces Forbidden fail-closed.
        let enabled_rt = crate::runtime::fake::FakeRuntimeDriver {
            has_metal: true,
            metal_r2_uffd_enabled: true,
            ..Default::default()
        };
        maybe_upload_metal_v2_uffd_hibernate(&enabled_rt, &std_env, &armed).await;
        assert_eq!(enabled_rt.uffd_hibernate_calls.lock().unwrap().len(), 1);

        // ColdStart never invokes UFFD wake.
        assert!(
            !try_wake_metal_v2_uffd(&enabled_rt, &std_env, &StartRestorePlan::ColdStart)
                .await
                .unwrap()
        );
        assert!(enabled_rt.uffd_wake_calls.lock().unwrap().is_empty());

        // Fallback outcome falls back cleanly (Ok(false)).
        *enabled_rt.uffd_wake_outcome.lock().unwrap() = Some(Ok(MetalUffdWakeOutcome::Fallback {
            reason: "r2-timeout".into(),
        }));
        assert!(
            !try_wake_metal_v2_uffd(&enabled_rt, &std_env, &restore_plan)
                .await
                .unwrap()
        );
        assert_eq!(enabled_rt.uffd_wake_calls.lock().unwrap().len(), 1);

        // Forbidden outcome fails closed (Err).
        *enabled_rt.uffd_wake_outcome.lock().unwrap() = Some(Ok(MetalUffdWakeOutcome::Forbidden {
            reason: "confidential SEV-SNP forbidden".into(),
        }));
        let err = try_wake_metal_v2_uffd(&enabled_rt, &std_env, &restore_plan)
            .await
            .expect_err("Forbidden wake must fail closed");
        assert!(err.to_string().contains("confidential"));
    }
}
