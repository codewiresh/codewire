//! Activity bodies and cascade cleanup for hosted named VM checkpoints (#6819).
//!
//! Reuses `#7242`'s Cloud Hypervisor live-checkpoint quiesce, clearing
//! (`--standard-vm-live-checkpoint`), and LINSTOR CSI `VolumeSnapshot` engine
//! under `CaptureKind::Checkpoint` (`cw-ckpt-<id>`), backed by
//! `public.environment_checkpoints`.
//!
//! Unlike durable Snapshots (which may fall back to offline disk-only capture),
//! a Checkpoint ALWAYS guarantees a host-verified live Cloud Hypervisor RAM +
//! disk capture (`LiveCheckpointMetadata`) and fails closed otherwise.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use sqlx::PgPool;
use tracing::Instrument as _;

use super::WorkerContext;
use super::activity_authority::EXTERNAL_MUTATION_TIMEOUT;
use super::env_data::{hint_backend_node, load_backend_row, workspace_pvc_anchor};
use super::snapshots::{
    CAPTURE_SETTLE_LIMIT, CLEARING_POLL, CLEARING_TIMEOUT, CaptureMode, CaptureSourceRow,
    FAILURE_CLEARING, LIVE_SNAPSHOT_CAPTURE_TIMEOUT, LiveQuiescer, OBJECT_TIMEOUT, QuiesceConfig,
    QuiesceOutcome, QuiesceTarget, ResumeGuard, RuntimeLiveQuiescer, STRANDED_AFTER_MINUTES,
    SourceDiskSizingRow, classify_capture_source, clearing_runtime_class, log_clearing_report,
    placement_for_environment, quiesce_source, raw_snapshot_wait_timeout, require_runtime,
    snapshot_class_for_placement, snapshot_recorded_size_bytes, source_live_interception,
};
use crate::runtime::{
    CaptureKind, CaptureStage, ClearingOpts, ClearingProgress, KeptSnapshot, Placement,
    RuntimeDriver, SnapshotCreateOutcome, VolumeMode,
};
use crate::sandbox::direct_pool::snapshot_prebind::resolve_pvc_storage_node;
use crate::sandbox::snapshots::{clearing_capture_volume_name, quantity_bytes};
use crate::sandbox::template::{
    RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_STANDARD, runtime_profile_spec,
    standard_vcpus_for_millicores,
};
use crate::snapshot_records::LiveCheckpointMetadata;

/// The source Sandbox was not an eligible running/suspended intercepted
/// `standard` Sandbox when capture began.
pub const FAILURE_NOT_CHECKPOINTABLE: &str = "environment_not_checkpointable";
/// Cloud Hypervisor `vm.snapshot` did not produce a host-verified live
/// checkpoint record; Checkpoints fail closed rather than degrading to disk-only.
pub const FAILURE_LIVE_CHECKPOINT_UNAVAILABLE: &str = "live_checkpoint_unavailable";

/// Read the lowercase hex SHA-256 of the source Pod's active interception CA
/// public certificate (`platform_interception_cas.certificate_der`, never the
/// private key) so in-place checkpoint restore can hand off a still-live
/// matching CA via #7009 without ever storing CA keys in checkpoints.
async fn active_interception_ca_cert_sha256(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    environment_id: &str,
) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT encode(sha256(c.certificate_der), 'hex')
           FROM platform_interception_cas c
           JOIN sandbox_environment_backend b
             ON b.environment_id = c.environment_id
            AND b.pod_uid = c.pod_uid
          WHERE c.environment_id = $1
            AND c.hibernated_at IS NULL
            AND b.bound_at IS NOT NULL",
    )
    .bind(environment_id)
    .fetch_optional(&mut **tx)
    .await?)
}

async fn lock_capturing(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    checkpoint_id: &str,
) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT environment_id FROM environment_checkpoints
          WHERE id = $1 AND state = 'capturing' FOR SHARE",
    )
    .bind(checkpoint_id)
    .fetch_optional(&mut **tx)
    .await?)
}

async fn lock_capturing_for_update(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    checkpoint_id: &str,
) -> anyhow::Result<Option<(String, Option<serde_json::Value>)>> {
    Ok(sqlx::query_as(
        "SELECT environment_id, live_checkpoint_record FROM environment_checkpoints
          WHERE id = $1 AND state = 'capturing' FOR NO KEY UPDATE",
    )
    .bind(checkpoint_id)
    .fetch_optional(&mut **tx)
    .await?)
}

async fn create_while_capturing<F>(
    pool: &PgPool,
    checkpoint_id: &str,
    create: F,
) -> anyhow::Result<Option<String>>
where
    F: std::future::Future<Output = anyhow::Result<()>>,
{
    let mut tx = pool.begin().await?;
    let Some(environment_id) = lock_capturing(&mut tx, checkpoint_id).await? else {
        return Ok(None);
    };
    tokio::time::timeout(EXTERNAL_MUTATION_TIMEOUT, create)
        .await
        .map_err(|_| anyhow::anyhow!("checkpoint object creation did not finish in time"))??;
    tx.commit().await?;
    Ok(Some(environment_id))
}

async fn capturing_source(pool: &PgPool, checkpoint_id: &str) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT environment_id FROM environment_checkpoints
          WHERE id = $1 AND state = 'capturing'",
    )
    .bind(checkpoint_id)
    .fetch_optional(pool)
    .await?)
}

pub(super) struct RawCheckpointOpts<'a> {
    pub(super) placement: &'a Placement,
    pub(super) class: &'a str,
    pub(super) checkpoint_id: &'a str,
    pub(super) capture_timeout: Duration,
    pub(super) quiesce_cfg: QuiesceConfig,
}

async fn placement_for_checkpoint(
    ctx: &WorkerContext,
    checkpoint_id: &str,
) -> anyhow::Result<Placement> {
    let env_id: Option<String> =
        sqlx::query_scalar("SELECT environment_id FROM environment_checkpoints WHERE id = $1")
            .bind(checkpoint_id)
            .fetch_optional(&ctx.pool)
            .await?;
    match env_id {
        Some(env_id) => {
            placement_for_environment(&ctx.pool, &ctx.sandbox_cfg.sandbox_namespace, &env_id).await
        }
        None => Ok(Placement::new(&ctx.sandbox_cfg.sandbox_namespace)),
    }
}

/// Step 1: under the source's sleep lock and `FOR NO KEY UPDATE` row lock,
/// require an intercepted running/suspended `standard` or `metal-v2` Sandbox,
/// capture a host-verified live Cloud Hypervisor `vm.snapshot` checkpoint, take
/// the raw `cw-ckpt-<id>-raw` capture, and always restore the source VM's
/// prior pause state (resume active / repark suspended) outside the timeout.
#[tracing::instrument(level = "debug", skip_all, fields(checkpoint_id = %checkpoint_id))]
pub async fn capture_raw(
    ctx: &WorkerContext,
    checkpoint_id: &str,
) -> anyhow::Result<Option<String>> {
    let runtime = ctx
        .runtime
        .clone()
        .context("hosted checkpoints require a runtime driver")?;
    let placement = placement_for_checkpoint(ctx, checkpoint_id).await?;
    let class = snapshot_class_for_placement(ctx, &placement)?.to_owned();
    let quiescer: Arc<dyn LiveQuiescer> = Arc::new(RuntimeLiveQuiescer::new(
        ctx.pool.clone(),
        runtime.clone(),
        ctx.sandbox_cfg.session_secret.clone(),
    ));
    let kube = (placement.namespace != RUNTIME_PROFILE_METAL_V2)
        .then_some(ctx.kube.as_ref())
        .flatten();
    let quiesce_cfg = if placement.namespace == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2 {
        QuiesceConfig::for_metal_v2()
    } else {
        QuiesceConfig::default()
    };
    capture_raw_with_kube(
        &ctx.pool,
        kube,
        runtime.as_ref(),
        quiescer,
        RawCheckpointOpts {
            placement: &placement,
            class: &class,
            checkpoint_id,
            capture_timeout: LIVE_SNAPSHOT_CAPTURE_TIMEOUT,
            quiesce_cfg,
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn capture_raw_locked(
    pool: &PgPool,
    kube: Option<&kube::Client>,
    runtime: &dyn RuntimeDriver,
    quiescer: &dyn LiveQuiescer,
    environment_id: &str,
    opts: RawCheckpointOpts<'_>,
    resume_guard: &mut ResumeGuard,
    relay_notified: &mut bool,
) -> anyhow::Result<Option<String>> {
    let capture_started = tokio::time::Instant::now();
    let mut tx = pool.begin().await?;
    // Raise the transaction-local idle timeout to match `EnvironmentSleepGuard`
    // (240s) so CSI VolumeSnapshot waits up to `LIVE_SNAPSHOT_CAPTURE_TIMEOUT`
    // (180s) do not hit the 60s pool default.
    crate::sleep_lock::set_local_idle_tx_timeout(
        &mut tx,
        crate::sleep_lock::SLEEP_GUARD_IDLE_TX_TIMEOUT,
    )
    .await?;
    let Some((_, existing_live_record)) =
        lock_capturing_for_update(&mut tx, opts.checkpoint_id).await?
    else {
        return Ok(None);
    };
    let row: Option<CaptureSourceRow> = sqlx::query_as(
        "SELECT state, desired_state, isolation_tier, runtime_profile, suspended_at,
                cpu_millicores, memory_mb, disk_gb
           FROM environments WHERE id = $1 FOR NO KEY UPDATE",
    )
    .bind(environment_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((mode, row)) = row.and_then(|row| {
        let mode = classify_capture_source(&row)?;
        matches!(
            mode,
            CaptureMode::RunningActive | CaptureMode::RunningAlreadyPaused { .. }
        )
        .then_some((mode, row))
    }) else {
        return Ok(Some(FAILURE_NOT_CHECKPOINTABLE.to_owned()));
    };
    if !source_live_interception(&mut tx, environment_id).await? {
        return Ok(Some(FAILURE_NOT_CHECKPOINTABLE.to_owned()));
    }
    let ca_cert_sha256 = active_interception_ca_cert_sha256(&mut tx, environment_id).await?;
    let backend = load_backend_row(pool, environment_id).await?;
    hint_backend_node(runtime, environment_id, &backend);
    let source = runtime
        .volume(opts.placement, &workspace_pvc_anchor(&backend))
        .await?;
    if source.raw_block
        && !matches!(
            row.runtime_profile.as_str(),
            RUNTIME_PROFILE_STANDARD | RUNTIME_PROFILE_METAL_V2
        )
    {
        return Ok(Some(FAILURE_NOT_CHECKPOINTABLE.to_owned()));
    }
    let pod_namespace = if backend.namespace.trim().is_empty() {
        opts.placement.namespace.clone()
    } else {
        backend.namespace.clone()
    };
    let captured = match quiesce_source(
        quiescer,
        mode,
        QuiesceTarget {
            namespace: &pod_namespace,
            environment_id,
            known_pod_name: &backend.pod_name,
            source_interception: true,
        },
        opts.quiesce_cfg,
        resume_guard,
        relay_notified,
    )
    .await?
    {
        QuiesceOutcome::Proceed { captured } => captured,
        QuiesceOutcome::TerminalFailure(_) => {
            return Ok(Some(FAILURE_NOT_CHECKPOINTABLE.to_owned()));
        }
    };
    let Some(live_metadata) = captured.as_ref().and_then(|record| {
        let vcpu_count =
            u8::try_from(standard_vcpus_for_millicores(i64::from(row.cpu_millicores))).ok()?;
        let memory_mib = u32::try_from(row.memory_mb).ok()?;
        let disk_gib = u32::try_from(row.disk_gb).ok()?;
        LiveCheckpointMetadata::from_captured(record, vcpu_count, memory_mib, disk_gib)
            .map(|meta| meta.with_ca_cert_sha256(ca_cert_sha256))
    }) else {
        // Checkpoints fail closed: never degrade silently to a disk-only copy.
        return Ok(Some(FAILURE_LIVE_CHECKPOINT_UNAVAILABLE.to_owned()));
    };
    if captured
        .as_ref()
        .is_some_and(|record| record.verified_clean)
    {
        let create_outcome = runtime
            .keep_direct_volume_for(
                opts.placement,
                CaptureKind::Checkpoint,
                opts.checkpoint_id,
                &source,
                opts.class,
            )
            .await?;
        let restore_size = runtime
            .wait_snapshot_for(
                opts.placement,
                CaptureKind::Checkpoint,
                opts.checkpoint_id,
                CaptureStage::Kept,
                raw_snapshot_wait_timeout(opts.capture_timeout, capture_started.elapsed()),
            )
            .await?;
        let live_json = match create_outcome {
            SnapshotCreateOutcome::Created => live_metadata.to_metadata_json(),
            SnapshotCreateOutcome::AlreadyExists => match existing_live_record
                .filter(|existing| LiveCheckpointMetadata::from_metadata_json(existing).is_some())
            {
                Some(existing) => existing,
                None => {
                    tracing::warn!(
                        checkpoint_id = opts.checkpoint_id,
                        environment_id,
                        "hosted checkpoint: direct-kept VolumeSnapshot already existed without prior verified live_checkpoint_record; failing closed"
                    );
                    return Ok(Some(FAILURE_LIVE_CHECKPOINT_UNAVAILABLE.to_owned()));
                }
            },
        };
        let storage_node = match kube {
            Some(kube) => resolve_pvc_storage_node(kube, &pod_namespace, &source.pvc_name).await,
            None => None,
        };
        let sizing = SourceDiskSizingRow {
            runtime_profile: row.runtime_profile.clone(),
            disk_gb: row.disk_gb,
        };
        let size_bytes = snapshot_recorded_size_bytes(Some(&sizing), quantity_bytes(&restore_size));
        sqlx::query(
            "UPDATE environment_checkpoints
                SET state = 'ready',
                    size_bytes = $2,
                    live_checkpoint_record = $3,
                    storage_node = COALESCE($4, storage_node),
                    updated_at = now()
              WHERE id = $1 AND state = 'capturing'",
        )
        .bind(opts.checkpoint_id)
        .bind(size_bytes)
        .bind(live_json)
        .bind(storage_node.as_deref())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        tracing::info!(
            checkpoint_id = opts.checkpoint_id,
            environment_id,
            storage_node = ?storage_node,
            "hosted checkpoint: direct-kept host-verified live checkpoint without clearing Pod"
        );
        return Ok(None);
    }
    let create_outcome = runtime
        .snapshot_volume_for(
            opts.placement,
            CaptureKind::Checkpoint,
            opts.checkpoint_id,
            &source,
            VolumeMode::StandardVmLiveCheckpoint,
            opts.class,
        )
        .await?;
    runtime
        .wait_snapshot_for(
            opts.placement,
            CaptureKind::Checkpoint,
            opts.checkpoint_id,
            CaptureStage::Raw,
            raw_snapshot_wait_timeout(opts.capture_timeout, capture_started.elapsed()),
        )
        .await?;
    let live_json = match create_outcome {
        SnapshotCreateOutcome::Created => live_metadata.to_metadata_json(),
        SnapshotCreateOutcome::AlreadyExists => match existing_live_record
            .filter(|existing| LiveCheckpointMetadata::from_metadata_json(existing).is_some())
        {
            Some(existing) => existing,
            None => {
                tracing::warn!(
                    checkpoint_id = opts.checkpoint_id,
                    environment_id,
                    "hosted checkpoint: raw VolumeSnapshot already existed without prior verified live_checkpoint_record; failing closed"
                );
                return Ok(Some(FAILURE_LIVE_CHECKPOINT_UNAVAILABLE.to_owned()));
            }
        },
    };
    sqlx::query(
        "UPDATE environment_checkpoints
            SET live_checkpoint_record = $2, updated_at = now()
          WHERE id = $1 AND state = 'capturing'",
    )
    .bind(opts.checkpoint_id)
    .bind(live_json)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(None)
}

#[cfg(test)]
pub(super) async fn capture_raw_with(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    quiescer: Arc<dyn LiveQuiescer>,
    opts: RawCheckpointOpts<'_>,
) -> anyhow::Result<Option<String>> {
    capture_raw_with_kube(pool, None, runtime, quiescer, opts).await
}

async fn capture_raw_with_kube(
    pool: &PgPool,
    kube: Option<&kube::Client>,
    runtime: &dyn RuntimeDriver,
    quiescer: Arc<dyn LiveQuiescer>,
    opts: RawCheckpointOpts<'_>,
) -> anyhow::Result<Option<String>> {
    let checkpoint_id = opts.checkpoint_id;
    let capture_timeout = opts.capture_timeout;
    let quiesce_cfg = opts.quiesce_cfg;
    let Some(environment_id) = capturing_source(pool, checkpoint_id).await? else {
        return Ok(None);
    };
    // Lock ordering: `sleep_lock` -> `environment_checkpoints` -> `environments`,
    // matching `snapshots::capture_raw_with`, `api::environments::suspend`, and
    // `worker::idle_suspend`.
    let sleep_lock = crate::sleep_lock::lock_environment_sleep(pool, &environment_id)
        .await
        .map_err(|error| anyhow::anyhow!("acquire environment sleep lock: {error}"))?;
    let mut resume_guard = ResumeGuard::disarmed(
        Arc::clone(&quiescer),
        checkpoint_id.to_owned(),
        environment_id.clone(),
        quiesce_cfg,
    );
    let mut relay_notified = false;

    let capture_result = tokio::time::timeout(
        capture_timeout,
        capture_raw_locked(
            pool,
            kube,
            runtime,
            &*quiescer,
            &environment_id,
            opts,
            &mut resume_guard,
            &mut relay_notified,
        ),
    )
    .await;

    let resume_result = resume_guard.resume_now().await;
    sleep_lock.release().await;
    if relay_notified {
        quiescer.notify_credential_relay(&environment_id).await;
    }

    match capture_result {
        Ok(Ok(None)) => {
            resume_result?;
            Ok(None)
        }
        Ok(Ok(Some(failure_code))) => {
            if let Err(guard_error) = resume_result {
                tracing::error!(
                    checkpoint_id,
                    environment_id,
                    failure_code,
                    error = %guard_error,
                    "hosted checkpoint: failed to restore VM pause state after terminal capture refusal"
                );
            }
            Ok(Some(failure_code))
        }
        Ok(Err(error)) => {
            if let Err(guard_error) = resume_result {
                tracing::error!(
                    checkpoint_id,
                    environment_id,
                    error = %guard_error,
                    "hosted checkpoint: failed to restore VM pause state after capture error"
                );
            }
            Err(error)
        }
        Err(_) => {
            if let Err(guard_error) = resume_result {
                tracing::error!(
                    checkpoint_id,
                    environment_id,
                    error = %guard_error,
                    "hosted checkpoint: failed to restore VM pause state after capture timeout"
                );
            }
            Err(anyhow::anyhow!(
                "the raw checkpoint snapshot was not taken in time"
            ))
        }
    }
}

/// Step 2: verify the raw checkpoint volume (`--standard-vm-live-checkpoint`)
/// in an isolated zero-egress clearing Sandbox (`cw-ckpt-<id>-clear`).
#[tracing::instrument(level = "debug", skip_all, fields(checkpoint_id = %checkpoint_id))]
pub async fn run_clearing(
    ctx: &WorkerContext,
    checkpoint_id: &str,
) -> anyhow::Result<Option<String>> {
    let (runtime, _) = require_runtime(ctx)?;
    let Some(environment_id) = capturing_source(&ctx.pool, checkpoint_id).await? else {
        return Ok(None);
    };
    let placement = placement_for_environment(
        &ctx.pool,
        &ctx.sandbox_cfg.sandbox_namespace,
        &environment_id,
    )
    .await?;
    let restore_size = runtime
        .wait_snapshot_for(
            &placement,
            CaptureKind::Checkpoint,
            checkpoint_id,
            CaptureStage::Raw,
            EXTERNAL_MUTATION_TIMEOUT,
        )
        .await?;
    let raw_volume_mode = runtime
        .raw_snapshot_mode_for(&placement, CaptureKind::Checkpoint, checkpoint_id)
        .await?;
    let stored_live_checkpoint: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT live_checkpoint_record FROM environment_checkpoints
          WHERE id = $1 AND state = 'capturing'",
    )
    .bind(checkpoint_id)
    .fetch_optional(&ctx.pool)
    .await?
    .flatten();
    let has_valid_live_checkpoint = stored_live_checkpoint
        .as_ref()
        .and_then(LiveCheckpointMetadata::from_metadata_json)
        .is_some();
    if raw_volume_mode != VolumeMode::StandardVmLiveCheckpoint || !has_valid_live_checkpoint {
        return Ok(Some(FAILURE_LIVE_CHECKPOINT_UNAVAILABLE.to_owned()));
    }
    let cfg = &ctx.sandbox_cfg;
    let profile = runtime_profile_spec(&cfg.runtime_profile, &cfg.docker_mode, cfg.dind_enabled);
    let backend = load_backend_row(&ctx.pool, &environment_id).await;
    let storage_class = match backend {
        Ok(backend) => {
            hint_backend_node(runtime, &environment_id, &backend);
            runtime
                .volume(&placement, &workspace_pvc_anchor(&backend))
                .await
                .map(|storage| storage.storage_class_name)
                .unwrap_or_else(|_| cfg.workspace_storage_class.clone())
        }
        Err(_) => cfg.workspace_storage_class.clone(),
    };
    let opts = ClearingOpts {
        kind: CaptureKind::Checkpoint,
        snapshot_id: checkpoint_id,
        support_image: cfg.support_image(),
        runtime_class: clearing_runtime_class(
            &profile.runtime_class_name,
            VolumeMode::StandardVmLiveCheckpoint,
        ),
        storage_class: &storage_class,
        restore_size: &restore_size,
        volume_mode: VolumeMode::StandardVmLiveCheckpoint,
    };
    if create_while_capturing(
        &ctx.pool,
        checkpoint_id,
        runtime.start_clearing(&placement, &opts),
    )
    .await?
    .is_none()
    {
        return Ok(None);
    }
    let wait = async {
        loop {
            match runtime
                .clearing_progress_for(&placement, CaptureKind::Checkpoint, checkpoint_id)
                .await?
            {
                ClearingProgress::Succeeded { report } => {
                    log_clearing_report(
                        checkpoint_id,
                        VolumeMode::StandardVmLiveCheckpoint,
                        report.as_deref(),
                    );
                    return anyhow::Ok(None);
                }
                ClearingProgress::Failed => return Ok(Some(FAILURE_CLEARING.to_owned())),
                ClearingProgress::Pending => tokio::time::sleep(CLEARING_POLL).await,
            }
        }
    };
    let wait = wait.instrument(tracing::debug_span!(
        "wait_for_checkpoint_clearing",
        checkpoint_id = %checkpoint_id
    ));
    tokio::time::timeout(CLEARING_TIMEOUT, wait)
        .await
        .map_err(|_| anyhow::anyhow!("checkpoint clearing did not finish in time"))?
}

/// Step 3: once the clearing Pod is gone, keep `cw-ckpt-<id>`, delete raw and
/// clearing objects, and mark the checkpoint `ready`.
#[tracing::instrument(level = "debug", skip_all, fields(checkpoint_id = %checkpoint_id))]
pub async fn keep_and_finish(ctx: &WorkerContext, checkpoint_id: &str) -> anyhow::Result<()> {
    let (runtime, _) = require_runtime(ctx)?;
    let placement = placement_for_checkpoint(ctx, checkpoint_id).await?;
    let class = snapshot_class_for_placement(ctx, &placement)?;
    let kube = (placement.namespace != RUNTIME_PROFILE_METAL_V2)
        .then_some(ctx.kube.as_ref())
        .flatten();
    keep_cleared_with_kube(&ctx.pool, kube, runtime, &placement, class, checkpoint_id).await
}

#[cfg(test)]
pub(super) async fn keep_cleared(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    class: &str,
    checkpoint_id: &str,
) -> anyhow::Result<()> {
    keep_cleared_with_kube(pool, None, runtime, placement, class, checkpoint_id).await
}

async fn keep_cleared_with_kube(
    pool: &PgPool,
    kube: Option<&kube::Client>,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    class: &str,
    checkpoint_id: &str,
) -> anyhow::Result<()> {
    let Some(source_environment_id) = capturing_source(pool, checkpoint_id).await? else {
        return Ok(());
    };
    runtime
        .stop_clearing_for(
            placement,
            CaptureKind::Checkpoint,
            checkpoint_id,
            OBJECT_TIMEOUT,
        )
        .await?;
    if create_while_capturing(
        pool,
        checkpoint_id,
        runtime.keep_cleared_volume_for(placement, CaptureKind::Checkpoint, checkpoint_id, class),
    )
    .await?
    .is_none()
    {
        return Ok(());
    }
    let restore_size = runtime
        .wait_snapshot_for(
            placement,
            CaptureKind::Checkpoint,
            checkpoint_id,
            CaptureStage::Kept,
            OBJECT_TIMEOUT,
        )
        .await?;
    let clearing_pvc = clearing_capture_volume_name(CaptureKind::Checkpoint, checkpoint_id);
    let storage_node = match kube {
        Some(kube) => resolve_pvc_storage_node(kube, &placement.namespace, &clearing_pvc).await,
        None => None,
    };
    runtime
        .delete_capture_for(
            placement,
            CaptureKind::Checkpoint,
            checkpoint_id,
            KeptSnapshot::Retain,
            OBJECT_TIMEOUT,
        )
        .await?;
    let source_sizing: Option<SourceDiskSizingRow> =
        sqlx::query_as("SELECT runtime_profile, disk_gb FROM environments WHERE id = $1")
            .bind(&source_environment_id)
            .fetch_optional(pool)
            .await?;
    let size_bytes =
        snapshot_recorded_size_bytes(source_sizing.as_ref(), quantity_bytes(&restore_size));
    sqlx::query(
        "UPDATE environment_checkpoints
            SET state = 'ready',
                size_bytes = $2,
                storage_node = COALESCE($3, storage_node),
                updated_at = now()
          WHERE id = $1 AND state = 'capturing'",
    )
    .bind(checkpoint_id)
    .bind(size_bytes)
    .bind(storage_node.as_deref())
    .execute(pool)
    .await?;
    Ok(())
}

/// Close a failed capture and delete every `cw-ckpt-<id>` object it made.
#[tracing::instrument(level = "debug", skip_all, fields(checkpoint_id = %checkpoint_id))]
pub async fn abandon_capture(
    ctx: &WorkerContext,
    checkpoint_id: &str,
    failure_code: &str,
) -> anyhow::Result<()> {
    if !mark_failed(&ctx.pool, checkpoint_id, failure_code).await? {
        return Ok(());
    }
    let (runtime, _) = require_runtime(ctx)?;
    let placement = placement_for_checkpoint(ctx, checkpoint_id).await?;
    runtime
        .delete_capture_for(
            &placement,
            CaptureKind::Checkpoint,
            checkpoint_id,
            KeptSnapshot::Delete,
            OBJECT_TIMEOUT,
        )
        .await
}

async fn mark_failed(
    pool: &PgPool,
    checkpoint_id: &str,
    failure_code: &str,
) -> anyhow::Result<bool> {
    sqlx::query(
        "UPDATE environment_checkpoints
            SET state = 'failed', failure_code = $2, updated_at = now()
          WHERE id = $1 AND state = 'capturing'",
    )
    .bind(checkpoint_id)
    .bind(failure_code)
    .execute(pool)
    .await?;
    let state: Option<String> =
        sqlx::query_scalar("SELECT state FROM environment_checkpoints WHERE id = $1")
            .bind(checkpoint_id)
            .fetch_optional(pool)
            .await?;
    Ok(state.as_deref() == Some("failed"))
}

/// Delete one checkpoint's `cw-ckpt-<id>` objects, then its DB row.
#[tracing::instrument(
    level = "debug",
    name = "delete_checkpoint_objects",
    skip_all,
    fields(checkpoint_id = %checkpoint_id)
)]
pub async fn delete_checkpoint(ctx: &WorkerContext, checkpoint_id: &str) -> anyhow::Result<()> {
    let (runtime, _) = require_runtime(ctx)?;
    let placement = placement_for_checkpoint(ctx, checkpoint_id).await?;
    delete_checkpoint_with(&ctx.pool, runtime, &placement, checkpoint_id).await
}

pub(super) async fn delete_checkpoint_with(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    checkpoint_id: &str,
) -> anyhow::Result<()> {
    runtime
        .delete_capture_for(
            placement,
            CaptureKind::Checkpoint,
            checkpoint_id,
            KeptSnapshot::Delete,
            OBJECT_TIMEOUT,
        )
        .await?;
    sqlx::query("DELETE FROM environment_checkpoints WHERE id = $1 AND state = 'deleting'")
        .bind(checkpoint_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Reconciler sweep: mark checkpoints whose creator was deleted or whose
/// Sandbox is already destroyed for deletion (unless fenced by an active
/// restore operation), and restart any capture or delete that has gone quiet.
pub async fn reconcile_checkpoints(ctx: &WorkerContext) -> anyhow::Result<()> {
    for (checkpoint_id, state) in unsettled_checkpoints(&ctx.pool).await? {
        let kind = if state == "capturing" {
            super::jobs::JobKind::CheckpointCapture
        } else {
            super::jobs::JobKind::CheckpointDelete
        };
        let req = super::jobs::EnqueueJobRequest::new(kind, &checkpoint_id);
        if let Err(error) = super::jobs::store::enqueue_job(&ctx.pool, &req).await {
            tracing::warn!(
                checkpoint_id,
                error = %error,
                "hosted checkpoint: restart enqueue failed"
            );
        }
    }
    Ok(())
}

pub(super) async fn unsettled_checkpoints(pool: &PgPool) -> anyhow::Result<Vec<(String, String)>> {
    sqlx::query(
        "UPDATE environment_checkpoints c
            SET state = 'deleting', updated_at = now() - make_interval(mins => $1)
          WHERE c.state IN ('ready', 'failed')
            AND NOT EXISTS (
                SELECT 1 FROM environment_restore_operations r
                 WHERE r.checkpoint_id = c.id
                   AND r.state IN ('pending', 'stopping', 'staging', 'restoring')
            )
            AND (
                NOT EXISTS (SELECT 1 FROM users u WHERE u.id = c.created_by)
                OR EXISTS (
                    SELECT 1 FROM environments e
                     WHERE e.id = c.environment_id AND e.state = 'destroyed'
                )
            )",
    )
    .bind(STRANDED_AFTER_MINUTES)
    .execute(pool)
    .await?;
    Ok(sqlx::query_as(
        "SELECT id, state FROM environment_checkpoints
          WHERE state IN ('capturing', 'deleting')
            AND updated_at <= now() - make_interval(mins => $1)",
    )
    .bind(STRANDED_AFTER_MINUTES)
    .fetch_all(pool)
    .await?)
}

/// Sandbox destruction cascade: wait for any in-flight checkpoint captures on
/// `environment_id` to settle, then delete every checkpoint's `cw-ckpt-<id>`
/// CSI objects and DB rows before destroy completes (`environment_checkpoints`
/// has a non-cascading FK on `environments`).
pub async fn delete_environment_checkpoints(
    ctx: &WorkerContext,
    environment_id: &str,
) -> anyhow::Result<usize> {
    let any_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM environment_checkpoints WHERE environment_id = $1)",
    )
    .bind(environment_id)
    .fetch_one(&ctx.pool)
    .await?;
    if !any_exists {
        return Ok(0);
    }
    let (runtime, _) = require_runtime(ctx)?;
    let placement = placement_for_environment(
        &ctx.pool,
        &ctx.sandbox_cfg.sandbox_namespace,
        environment_id,
    )
    .await?;
    delete_environment_checkpoints_with(
        &ctx.pool,
        runtime,
        &placement,
        environment_id,
        CAPTURE_SETTLE_LIMIT,
    )
    .await
}

pub(super) async fn delete_environment_checkpoints_with(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    environment_id: &str,
    settle_limit: Duration,
) -> anyhow::Result<usize> {
    let deadline = tokio::time::Instant::now() + settle_limit;
    loop {
        let capturing: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM environment_checkpoints
              WHERE environment_id = $1 AND state = 'capturing'",
        )
        .bind(environment_id)
        .fetch_one(pool)
        .await?;
        if capturing == 0 {
            break;
        }
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "environment checkpoint captures have not settled"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let checkpoints: Vec<String> = sqlx::query_scalar(
        "UPDATE environment_checkpoints SET state = 'deleting', updated_at = now()
          WHERE environment_id = $1 RETURNING id",
    )
    .bind(environment_id)
    .fetch_all(pool)
    .await?;
    for checkpoint_id in &checkpoints {
        delete_checkpoint_with(pool, runtime, placement, checkpoint_id).await?;
    }
    Ok(checkpoints.len())
}

/// Organization deletion cascade: wait for any in-flight checkpoint captures
/// in `organization_id` to settle, then delete every checkpoint's objects and
/// row before the organization row is deleted (`environment_checkpoints` has a
/// non-cascading FK on `organizations`).
pub async fn delete_organization_checkpoints(
    ctx: &WorkerContext,
    organization_id: &str,
) -> anyhow::Result<usize> {
    let any_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM environment_checkpoints WHERE org_id = $1)",
    )
    .bind(organization_id)
    .fetch_one(&ctx.pool)
    .await?;
    if !any_exists {
        return Ok(0);
    }
    let (runtime, placement) = require_runtime(ctx)?;
    delete_organization_checkpoints_with(
        &ctx.pool,
        runtime,
        &placement,
        organization_id,
        CAPTURE_SETTLE_LIMIT,
    )
    .await
}

pub(super) async fn delete_organization_checkpoints_with(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    organization_id: &str,
    settle_limit: Duration,
) -> anyhow::Result<usize> {
    let deadline = tokio::time::Instant::now() + settle_limit;
    loop {
        let capturing: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM environment_checkpoints
              WHERE org_id = $1 AND state = 'capturing'",
        )
        .bind(organization_id)
        .fetch_one(pool)
        .await?;
        if capturing == 0 {
            break;
        }
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "organization checkpoint captures have not settled"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let checkpoints: Vec<(String, String)> = sqlx::query_as(
        "UPDATE environment_checkpoints SET state = 'deleting', updated_at = now()
          WHERE org_id = $1 RETURNING id, environment_id",
    )
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    for (checkpoint_id, environment_id) in &checkpoints {
        let item_placement =
            placement_for_environment(pool, &placement.namespace, environment_id).await?;
        delete_checkpoint_with(pool, runtime, &item_placement, checkpoint_id).await?;
    }
    Ok(checkpoints.len())
}
