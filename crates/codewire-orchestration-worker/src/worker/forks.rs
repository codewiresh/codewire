//! Activity bodies and ephemeral GC for direct hosted live forks (#6819,
//! `docs/journeys/snapshots-and-forks.md` `fork-cloud-live`).
//!
//! Reuses `#7242`'s Cloud Hypervisor live-checkpoint quiesce, clearing
//! (`--standard-vm-live-checkpoint`), and LINSTOR CSI `VolumeSnapshot` engine
//! under `CaptureKind::EphemeralFork` (`cw-fork-<id>`), backed by
//! `public.environment_fork_captures`.
//!
//! Security & lifecycle invariants:
//! - Never writes to `hosted_snapshots` (never appears on `/snapshots/` or
//!   `cw snapshot ls`).
//! - Always records `ca_cert_sha256: None`: a fork ALWAYS mints a fresh
//!   per-Pod interception CA and never inherits the source's CA.
//! - Fails closed if Cloud Hypervisor `vm.snapshot` does not produce a
//!   host-verified `LiveCheckpointMetadata` (marking the target Sandbox
//!   `error` so callers never hang in `creating`).
//! - Ephemeral cleanup deletes `cw-fork-<id>` and its DB row immediately once
//!   the forked Sandbox reaches `running`, fails, or is destroyed, backed by a
//!   15-minute reconciler sweep and explicit organization-deletion cleanup.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use sqlx::PgPool;
use tracing::Instrument as _;

use super::WorkerContext;
use super::activity_authority::EXTERNAL_MUTATION_TIMEOUT;
use super::env_data::{load_backend_row, workspace_pvc_anchor};
use super::snapshots::{
    CAPTURE_SETTLE_LIMIT, CLEARING_POLL, CLEARING_TIMEOUT, CaptureMode, CaptureSourceRow,
    FAILURE_CLEARING, LIVE_SNAPSHOT_CAPTURE_TIMEOUT, LiveQuiescer, OBJECT_TIMEOUT, QuiesceConfig,
    QuiesceOutcome, QuiesceTarget, ResumeGuard, RuntimeLiveQuiescer, STRANDED_AFTER_MINUTES,
    classify_capture_source, clearing_runtime_class, log_clearing_report,
    placement_for_environment, quiesce_source, raw_snapshot_wait_timeout, require_runtime,
    snapshot_class_for_placement, source_live_interception,
};
use crate::runtime::{
    CaptureKind, CaptureStage, ClearingOpts, ClearingProgress, KeptSnapshot, Placement,
    RuntimeDriver, SnapshotCreateOutcome, VolumeMode,
};
use crate::sandbox::template::{
    RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_STANDARD, runtime_profile_spec,
    standard_vcpus_for_millicores,
};
use crate::snapshot_records::LiveCheckpointMetadata;

/// The source Sandbox was not an eligible running/suspended intercepted
/// `standard` Sandbox when fork capture began.
pub const FAILURE_NOT_FORKABLE: &str = "environment_not_forkable";
/// Cloud Hypervisor `vm.snapshot` did not produce a host-verified live
/// checkpoint record; direct live forks fail closed rather than degrading.
pub const FAILURE_LIVE_FORK_UNAVAILABLE: &str = "live_fork_unavailable";
/// Raw live-fork capture step failed before clearing.
pub const FAILURE_FORK_CAPTURE_RAW: &str = "fork_capture_raw_failed";
/// Finalizing the cleared fork capture failed.
pub const FAILURE_FORK_KEEP: &str = "fork_keep_failed";
/// Triggering target Sandbox creation from the kept fork capture failed.
pub const FAILURE_FORK_TARGET_CREATE: &str = "fork_target_create_failed";
/// Live fork was explicitly cancelled via `cw ops cancel`.
pub const FAILURE_FORK_CANCELLED: &str = "fork_cancelled";

async fn lock_capturing(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    fork_id: &str,
) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT source_environment_id FROM environment_fork_captures
          WHERE id = $1 AND state = 'capturing' FOR SHARE",
    )
    .bind(fork_id)
    .fetch_optional(&mut **tx)
    .await?)
}

async fn lock_capturing_for_update(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    fork_id: &str,
) -> anyhow::Result<Option<(String, Option<serde_json::Value>)>> {
    Ok(sqlx::query_as(
        "SELECT source_environment_id, live_checkpoint_record
           FROM environment_fork_captures
          WHERE id = $1 AND state = 'capturing' FOR NO KEY UPDATE",
    )
    .bind(fork_id)
    .fetch_optional(&mut **tx)
    .await?)
}

async fn create_while_capturing<F>(
    pool: &PgPool,
    fork_id: &str,
    create: F,
) -> anyhow::Result<Option<String>>
where
    F: std::future::Future<Output = anyhow::Result<()>>,
{
    let mut tx = pool.begin().await?;
    let Some(source_environment_id) = lock_capturing(&mut tx, fork_id).await? else {
        return Ok(None);
    };
    tokio::time::timeout(EXTERNAL_MUTATION_TIMEOUT, create)
        .await
        .map_err(|_| anyhow::anyhow!("fork capture object creation did not finish in time"))??;
    tx.commit().await?;
    Ok(Some(source_environment_id))
}

async fn capturing_source(pool: &PgPool, fork_id: &str) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT source_environment_id FROM environment_fork_captures
          WHERE id = $1 AND state = 'capturing'",
    )
    .bind(fork_id)
    .fetch_optional(pool)
    .await?)
}

pub(super) struct RawForkOpts<'a> {
    pub(super) placement: &'a Placement,
    pub(super) class: &'a str,
    pub(super) fork_id: &'a str,
    pub(super) capture_timeout: Duration,
    pub(super) quiesce_cfg: QuiesceConfig,
}

async fn placement_for_fork(ctx: &WorkerContext, fork_id: &str) -> anyhow::Result<Placement> {
    let env_id: Option<String> = sqlx::query_scalar(
        "SELECT source_environment_id FROM environment_fork_captures WHERE id = $1",
    )
    .bind(fork_id)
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
/// capture a host-verified live Cloud Hypervisor `vm.snapshot` checkpoint (with
/// `ca_cert_sha256: None` so the fork always mints a fresh per-Pod/VM CA), take
/// the raw `cw-fork-<id>-raw` capture, and always restore the source VM's
/// prior pause state outside the capture timeout.
#[tracing::instrument(level = "debug", skip_all, fields(fork_id = %fork_id))]
pub async fn capture_raw(ctx: &WorkerContext, fork_id: &str) -> anyhow::Result<Option<String>> {
    let runtime = ctx
        .runtime
        .clone()
        .context("hosted live forks require a runtime driver")?;
    let placement = placement_for_fork(ctx, fork_id).await?;
    let class = snapshot_class_for_placement(ctx, &placement)?.to_owned();
    let quiescer: Arc<dyn LiveQuiescer> = Arc::new(RuntimeLiveQuiescer::new(
        ctx.pool.clone(),
        runtime.clone(),
        ctx.sandbox_cfg.session_secret.clone(),
    ));
    let quiesce_cfg = if placement.namespace == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2 {
        QuiesceConfig::for_metal_v2()
    } else {
        QuiesceConfig::default()
    };
    capture_raw_with(
        &ctx.pool,
        runtime.as_ref(),
        quiescer,
        RawForkOpts {
            placement: &placement,
            class: &class,
            fork_id,
            capture_timeout: LIVE_SNAPSHOT_CAPTURE_TIMEOUT,
            quiesce_cfg,
        },
    )
    .await
}

async fn capture_raw_locked(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    quiescer: &dyn LiveQuiescer,
    source_environment_id: &str,
    opts: RawForkOpts<'_>,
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
    let Some((_, existing_live_record)) = lock_capturing_for_update(&mut tx, opts.fork_id).await?
    else {
        return Ok(None);
    };
    let row: Option<CaptureSourceRow> = sqlx::query_as(
        "SELECT state, desired_state, isolation_tier, runtime_profile, suspended_at,
                cpu_millicores, memory_mb, disk_gb
           FROM environments WHERE id = $1 FOR NO KEY UPDATE",
    )
    .bind(source_environment_id)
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
        return Ok(Some(FAILURE_NOT_FORKABLE.to_owned()));
    };
    if !source_live_interception(&mut tx, source_environment_id).await? {
        return Ok(Some(FAILURE_NOT_FORKABLE.to_owned()));
    }
    let backend = load_backend_row(pool, source_environment_id).await?;
    super::env_data::hint_backend_node(runtime, source_environment_id, &backend);
    let source = runtime
        .volume(opts.placement, &workspace_pvc_anchor(&backend))
        .await?;
    if source.raw_block
        && !matches!(
            row.runtime_profile.as_str(),
            RUNTIME_PROFILE_STANDARD | RUNTIME_PROFILE_METAL_V2
        )
    {
        return Ok(Some(FAILURE_NOT_FORKABLE.to_owned()));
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
            environment_id: source_environment_id,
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
            return Ok(Some(FAILURE_NOT_FORKABLE.to_owned()));
        }
    };
    // Forks NEVER hand off the source Pod's interception CA (`ca_cert_sha256`
    // stays `None` on `LiveCheckpointMetadata`).
    let Some(live_metadata) = captured.as_ref().and_then(|record| {
        let vcpu_count =
            u8::try_from(standard_vcpus_for_millicores(i64::from(row.cpu_millicores))).ok()?;
        let memory_mib = u32::try_from(row.memory_mb).ok()?;
        let disk_gib = u32::try_from(row.disk_gb).ok()?;
        LiveCheckpointMetadata::from_captured(record, vcpu_count, memory_mib, disk_gib)
    }) else {
        return Ok(Some(FAILURE_LIVE_FORK_UNAVAILABLE.to_owned()));
    };
    if captured
        .as_ref()
        .is_some_and(|record| record.verified_clean)
    {
        let create_outcome = runtime
            .keep_direct_volume_for(
                opts.placement,
                CaptureKind::EphemeralFork,
                opts.fork_id,
                &source,
                opts.class,
            )
            .await?;
        let _restore_size = runtime
            .wait_snapshot_for(
                opts.placement,
                CaptureKind::EphemeralFork,
                opts.fork_id,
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
                        fork_id = opts.fork_id,
                        source_environment_id,
                        "hosted fork: direct-kept VolumeSnapshot already existed without prior verified live_checkpoint_record; failing closed"
                    );
                    return Ok(Some(FAILURE_LIVE_FORK_UNAVAILABLE.to_owned()));
                }
            },
        };
        sqlx::query(
            "UPDATE environment_fork_captures
                SET state = 'ready', live_checkpoint_record = $2, updated_at = now()
              WHERE id = $1 AND state = 'capturing'",
        )
        .bind(opts.fork_id)
        .bind(live_json)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        tracing::info!(
            fork_id = opts.fork_id,
            source_environment_id,
            "hosted fork: direct-kept host-verified live checkpoint without clearing Pod"
        );
        return Ok(None);
    }
    let create_outcome = runtime
        .snapshot_volume_for(
            opts.placement,
            CaptureKind::EphemeralFork,
            opts.fork_id,
            &source,
            VolumeMode::StandardVmLiveCheckpoint,
            opts.class,
        )
        .await?;
    runtime
        .wait_snapshot_for(
            opts.placement,
            CaptureKind::EphemeralFork,
            opts.fork_id,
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
                    fork_id = opts.fork_id,
                    source_environment_id,
                    "hosted fork: raw VolumeSnapshot already existed without prior verified live_checkpoint_record; failing closed"
                );
                return Ok(Some(FAILURE_LIVE_FORK_UNAVAILABLE.to_owned()));
            }
        },
    };
    sqlx::query(
        "UPDATE environment_fork_captures
            SET live_checkpoint_record = $2, updated_at = now()
          WHERE id = $1 AND state = 'capturing'",
    )
    .bind(opts.fork_id)
    .bind(live_json)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(None)
}

pub(super) async fn capture_raw_with(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    quiescer: Arc<dyn LiveQuiescer>,
    opts: RawForkOpts<'_>,
) -> anyhow::Result<Option<String>> {
    let fork_id = opts.fork_id;
    let capture_timeout = opts.capture_timeout;
    let quiesce_cfg = opts.quiesce_cfg;
    let Some(source_environment_id) = capturing_source(pool, fork_id).await? else {
        return Ok(None);
    };
    // Lock ordering: `sleep_lock` -> `environment_fork_captures` -> `environments`,
    // matching `snapshots::capture_raw_with` and `checkpoints::capture_raw_with`.
    let sleep_lock = crate::sleep_lock::lock_environment_sleep(pool, &source_environment_id)
        .await
        .map_err(|error| anyhow::anyhow!("acquire environment sleep lock: {error}"))?;
    let mut resume_guard = ResumeGuard::disarmed(
        Arc::clone(&quiescer),
        fork_id.to_owned(),
        source_environment_id.clone(),
        quiesce_cfg,
    );
    let mut relay_notified = false;

    let capture_result = tokio::time::timeout(
        capture_timeout,
        capture_raw_locked(
            pool,
            runtime,
            &*quiescer,
            &source_environment_id,
            opts,
            &mut resume_guard,
            &mut relay_notified,
        ),
    )
    .await;

    let resume_result = resume_guard.resume_now().await;
    sleep_lock.release().await;
    if relay_notified {
        quiescer
            .notify_credential_relay(&source_environment_id)
            .await;
    }

    match capture_result {
        Ok(Ok(None)) => {
            resume_result?;
            Ok(None)
        }
        Ok(Ok(Some(failure_code))) => {
            if let Err(guard_error) = resume_result {
                tracing::error!(
                    fork_id,
                    source_environment_id,
                    failure_code,
                    error = %guard_error,
                    "hosted fork: failed to restore VM pause state after terminal capture refusal"
                );
            }
            Ok(Some(failure_code))
        }
        Ok(Err(error)) => {
            if let Err(guard_error) = resume_result {
                tracing::error!(
                    fork_id,
                    source_environment_id,
                    error = %guard_error,
                    "hosted fork: failed to restore VM pause state after capture error"
                );
            }
            Err(error)
        }
        Err(_) => {
            if let Err(guard_error) = resume_result {
                tracing::error!(
                    fork_id,
                    source_environment_id,
                    error = %guard_error,
                    "hosted fork: failed to restore VM pause state after capture timeout"
                );
            }
            Err(anyhow::anyhow!(
                "the raw fork capture snapshot was not taken in time"
            ))
        }
    }
}

/// Step 2: verify the raw fork volume (`--standard-vm-live-checkpoint`) in an
/// isolated zero-egress clearing Sandbox (`cw-fork-<id>-clear`).
#[tracing::instrument(level = "debug", skip_all, fields(fork_id = %fork_id))]
pub async fn run_clearing(ctx: &WorkerContext, fork_id: &str) -> anyhow::Result<Option<String>> {
    let (runtime, _) = require_runtime(ctx)?;
    let Some(source_environment_id) = capturing_source(&ctx.pool, fork_id).await? else {
        return Ok(None);
    };
    let placement = placement_for_environment(
        &ctx.pool,
        &ctx.sandbox_cfg.sandbox_namespace,
        &source_environment_id,
    )
    .await?;
    let restore_size = runtime
        .wait_snapshot_for(
            &placement,
            CaptureKind::EphemeralFork,
            fork_id,
            CaptureStage::Raw,
            EXTERNAL_MUTATION_TIMEOUT,
        )
        .await?;
    let raw_volume_mode = runtime
        .raw_snapshot_mode_for(&placement, CaptureKind::EphemeralFork, fork_id)
        .await?;
    let stored_live_checkpoint: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT live_checkpoint_record FROM environment_fork_captures
          WHERE id = $1 AND state = 'capturing'",
    )
    .bind(fork_id)
    .fetch_optional(&ctx.pool)
    .await?
    .flatten();
    let has_valid_live_checkpoint = stored_live_checkpoint
        .as_ref()
        .and_then(LiveCheckpointMetadata::from_metadata_json)
        .is_some();
    if raw_volume_mode != VolumeMode::StandardVmLiveCheckpoint || !has_valid_live_checkpoint {
        return Ok(Some(FAILURE_LIVE_FORK_UNAVAILABLE.to_owned()));
    }
    let cfg = &ctx.sandbox_cfg;
    let profile = runtime_profile_spec(&cfg.runtime_profile, &cfg.docker_mode, cfg.dind_enabled);
    let backend = load_backend_row(&ctx.pool, &source_environment_id).await;
    let storage_class = match backend {
        Ok(backend) => {
            super::env_data::hint_backend_node(runtime, &source_environment_id, &backend);
            runtime
                .volume(&placement, &workspace_pvc_anchor(&backend))
                .await
                .map(|storage| storage.storage_class_name)
                .unwrap_or_else(|_| cfg.workspace_storage_class.clone())
        }
        Err(_) => cfg.workspace_storage_class.clone(),
    };
    let opts = ClearingOpts {
        kind: CaptureKind::EphemeralFork,
        snapshot_id: fork_id,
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
        fork_id,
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
                .clearing_progress_for(&placement, CaptureKind::EphemeralFork, fork_id)
                .await?
            {
                ClearingProgress::Succeeded { report } => {
                    log_clearing_report(
                        fork_id,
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
        "wait_for_fork_clearing",
        fork_id = %fork_id
    ));
    tokio::time::timeout(CLEARING_TIMEOUT, wait)
        .await
        .map_err(|_| anyhow::anyhow!("fork clearing did not finish in time"))?
}

/// Step 3: once the clearing Pod is gone, keep `cw-fork-<id>`, delete raw and
/// clearing objects, mark the fork capture `ready`, and return the target
/// `environment_id` so the workflow starts its `create` immediately.
#[tracing::instrument(level = "debug", skip_all, fields(fork_id = %fork_id))]
pub async fn keep_and_finish(ctx: &WorkerContext, fork_id: &str) -> anyhow::Result<Option<String>> {
    let (runtime, _) = require_runtime(ctx)?;
    let placement = placement_for_fork(ctx, fork_id).await?;
    let class = snapshot_class_for_placement(ctx, &placement)?;
    keep_cleared(&ctx.pool, runtime, &placement, class, fork_id).await
}

pub(super) async fn keep_cleared(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    class: &str,
    fork_id: &str,
) -> anyhow::Result<Option<String>> {
    if capturing_source(pool, fork_id).await?.is_none() {
        let ready_target: Option<Option<String>> = sqlx::query_scalar(
            "SELECT target_environment_id
               FROM environment_fork_captures
              WHERE id = $1 AND state = 'ready'",
        )
        .bind(fork_id)
        .fetch_optional(pool)
        .await?;
        return Ok(ready_target.flatten());
    }
    runtime
        .stop_clearing_for(
            placement,
            CaptureKind::EphemeralFork,
            fork_id,
            OBJECT_TIMEOUT,
        )
        .await?;
    if create_while_capturing(
        pool,
        fork_id,
        runtime.keep_cleared_volume_for(placement, CaptureKind::EphemeralFork, fork_id, class),
    )
    .await?
    .is_none()
    {
        return Ok(None);
    }
    let _restore_size = runtime
        .wait_snapshot_for(
            placement,
            CaptureKind::EphemeralFork,
            fork_id,
            CaptureStage::Kept,
            OBJECT_TIMEOUT,
        )
        .await?;
    runtime
        .delete_capture_for(
            placement,
            CaptureKind::EphemeralFork,
            fork_id,
            KeptSnapshot::Retain,
            OBJECT_TIMEOUT,
        )
        .await?;
    let target_env_id: Option<Option<String>> = sqlx::query_scalar(
        "UPDATE environment_fork_captures
            SET state = 'ready', updated_at = now()
          WHERE id = $1 AND state = 'capturing'
          RETURNING target_environment_id",
    )
    .bind(fork_id)
    .fetch_optional(pool)
    .await?;
    Ok(target_env_id.flatten())
}

/// Step 4: dispatch `EnvironmentWorkflow("create")` for the fork's target
/// Sandbox once `cw-fork-<id>` is `ready`.
#[tracing::instrument(level = "debug", skip_all, fields(target_environment_id = %target_environment_id))]
pub async fn trigger_target_create(
    ctx: &WorkerContext,
    target_environment_id: &str,
) -> anyhow::Result<()> {
    ctx.trigger_environment(target_environment_id, "create")
        .await
}

/// Close a failed fork capture, delete every `cw-fork-<id>` object it made,
/// and mark its target Sandbox `error` if it is still `creating`.
#[tracing::instrument(level = "debug", skip_all, fields(fork_id = %fork_id))]
pub async fn abandon_capture(
    ctx: &WorkerContext,
    fork_id: &str,
    failure_code: &str,
) -> anyhow::Result<()> {
    let (runtime, _) = require_runtime(ctx)?;
    let placement = placement_for_fork(ctx, fork_id).await?;
    abandon_capture_with(&ctx.pool, runtime, &placement, fork_id, failure_code).await
}

fn failure_reason(failure_code: &str) -> &'static str {
    match failure_code {
        FAILURE_NOT_FORKABLE => "source sandbox is no longer eligible for a live fork",
        FAILURE_LIVE_FORK_UNAVAILABLE => "failed to capture a live VM checkpoint for the fork",
        FAILURE_CLEARING => "live fork verification failed",
        FAILURE_FORK_CAPTURE_RAW => "raw live fork capture step failed before verification",
        FAILURE_FORK_KEEP => "failed to finalize the verified live fork capture",
        FAILURE_FORK_TARGET_CREATE => "failed to start the forked sandbox after capture",
        FAILURE_FORK_CANCELLED => "live fork was cancelled",
        _ => "failed to capture live fork from source sandbox",
    }
}

pub(super) async fn abandon_capture_with(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    fork_id: &str,
    failure_code: &str,
) -> anyhow::Result<()> {
    // Atomically mark both the fork capture `'failed'` and any still-`pending`
    // or `creating` target Sandbox `'error'` BEFORE deleting `cw-fork-<id>`.
    // Otherwise a transient `delete_capture_for` failure could let the sweep
    // delete the capture row while the target is still `pending`, allowing
    // `recover_pending_creates` to boot a blank Sandbox.
    if mark_failed(pool, fork_id, failure_code).await?.is_none() {
        return Ok(());
    }
    runtime
        .delete_capture_for(
            placement,
            CaptureKind::EphemeralFork,
            fork_id,
            KeptSnapshot::Delete,
            OBJECT_TIMEOUT,
        )
        .await?;
    Ok(())
}

pub(super) async fn mark_failed(
    pool: &PgPool,
    fork_id: &str,
    failure_code: &str,
) -> anyhow::Result<Option<Option<String>>> {
    let mut tx = pool.begin().await?;
    let updated: Option<Option<String>> = sqlx::query_scalar(
        "UPDATE environment_fork_captures
            SET state = 'failed', failure_code = $2, updated_at = now()
          WHERE id = $1 AND state = 'capturing'
          RETURNING target_environment_id",
    )
    .bind(fork_id)
    .bind(failure_code)
    .fetch_optional(&mut *tx)
    .await?;
    let target = match updated {
        Some(target) => Some(target),
        None => {
            let existing: Option<(String, Option<String>)> = sqlx::query_as(
                "SELECT state, target_environment_id FROM environment_fork_captures WHERE id = $1",
            )
            .bind(fork_id)
            .fetch_optional(&mut *tx)
            .await?;
            existing
                .filter(|(state, _)| state == "failed")
                .map(|(_, target)| target)
        }
    };
    if let Some(Some(target_id)) = target.as_ref() {
        sqlx::query(
            "UPDATE environments
                SET state = 'error',
                    error_code = $2,
                    error_reason = $3,
                    recoverable = false
              WHERE id = $1 AND state IN ('pending', 'creating')",
        )
        .bind(target_id)
        .bind(failure_code)
        .bind(failure_reason(failure_code))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(target)
}

/// Mark the ephemeral fork capture for `target_environment_id` as `'deleting'`
/// once the forked Sandbox has bound/started or failed, returning its ID so
/// the caller can immediately trigger `ForkDeleteWorkflow`.
pub(super) async fn mark_target_fork_deleting(
    pool: &PgPool,
    target_environment_id: &str,
) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "UPDATE environment_fork_captures
            SET state = 'deleting', updated_at = now()
          WHERE target_environment_id = $1
            AND state IN ('ready', 'failed')
          RETURNING id",
    )
    .bind(target_environment_id)
    .fetch_optional(pool)
    .await?)
}

/// Delete one ephemeral fork capture's `cw-fork-<id>` objects, then its DB row.
#[tracing::instrument(
    level = "debug",
    name = "delete_fork_capture_objects",
    skip_all,
    fields(fork_id = %fork_id)
)]
pub async fn delete_fork_capture(ctx: &WorkerContext, fork_id: &str) -> anyhow::Result<()> {
    let (runtime, _) = require_runtime(ctx)?;
    let placement = placement_for_fork(ctx, fork_id).await?;
    delete_fork_capture_with(&ctx.pool, runtime, &placement, fork_id).await
}

pub(crate) async fn delete_fork_capture_with(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    fork_id: &str,
) -> anyhow::Result<()> {
    runtime
        .delete_capture_for(
            placement,
            CaptureKind::EphemeralFork,
            fork_id,
            KeptSnapshot::Delete,
            OBJECT_TIMEOUT,
        )
        .await?;
    sqlx::query("DELETE FROM environment_fork_captures WHERE id = $1 AND state = 'deleting'")
        .bind(fork_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Reconciler sweep: mark settled, failed, orphaned, or >15-minute stranded
/// ephemeral fork captures for deletion, and restart any capture or delete
/// that has gone quiet.
pub async fn reconcile_fork_captures(ctx: &WorkerContext) -> anyhow::Result<()> {
    for (fork_id, state) in unsettled_fork_captures(&ctx.pool).await? {
        let kind = if state == "capturing" {
            super::jobs::JobKind::ForkCapture
        } else {
            super::jobs::JobKind::ForkDelete
        };
        let req = super::jobs::EnqueueJobRequest::new(kind, &fork_id);
        if let Err(error) = super::jobs::store::enqueue_job(&ctx.pool, &req).await {
            tracing::warn!(
                fork_id,
                error = %error,
                "hosted fork capture: restart enqueue failed"
            );
        }
    }
    Ok(())
}

pub(super) async fn unsettled_fork_captures(
    pool: &PgPool,
) -> anyhow::Result<Vec<(String, String)>> {
    let mut tx = pool.begin().await?;
    // Before transitioning any failed or >15-minute stranded `ready` capture to
    // `'deleting'`, atomically fail any target Sandbox still in `pending` or
    // `creating` so deleting the capture row can never expose a `pending`
    // target to `recover_pending_creates` as a blank Sandbox.
    sqlx::query(
        "UPDATE environments e
            SET state = 'error',
                error_code = COALESCE(NULLIF(f.failure_code, ''), $2),
                error_reason = CASE
                    WHEN f.state = 'failed' THEN $3
                    ELSE $4
                END,
                recoverable = false
           FROM environment_fork_captures f
          WHERE e.id = f.target_environment_id
            AND e.state IN ('pending', 'creating')
            AND (
                f.state = 'failed'
                OR (
                    f.state = 'ready'
                    AND f.updated_at <= now() - make_interval(mins => $1)
                )
            )",
    )
    .bind(STRANDED_AFTER_MINUTES)
    .bind(FAILURE_LIVE_FORK_UNAVAILABLE)
    .bind("failed to capture live fork from source sandbox")
    .bind("live fork capture expired before the sandbox started")
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE environment_fork_captures f
            SET state = 'deleting', updated_at = now() - make_interval(mins => $1)
          WHERE f.state = 'failed'
             OR (
                 f.state = 'ready'
                 AND (
                     f.target_environment_id IS NULL
                     OR f.updated_at <= now() - make_interval(mins => $1)
                     OR NOT EXISTS (
                         SELECT 1 FROM environments e WHERE e.id = f.target_environment_id
                     )
                     OR EXISTS (
                         SELECT 1 FROM environments e
                          WHERE e.id = f.target_environment_id
                            AND e.state IN ('running', 'stopped', 'error', 'destroyed')
                     )
                 )
             )",
    )
    .bind(STRANDED_AFTER_MINUTES)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(sqlx::query_as(
        "SELECT id, state FROM environment_fork_captures
          WHERE (state = 'capturing' AND updated_at <= now() - make_interval(mins => $1))
             OR state = 'deleting'",
    )
    .bind(STRANDED_AFTER_MINUTES)
    .fetch_all(pool)
    .await?)
}

/// Sandbox destruction cleanup: remove any ephemeral fork capture targeting
/// `environment_id` so destroying a still-creating fork never orphans a
/// `cw-fork-*` CSI VolumeSnapshot.
pub async fn delete_environment_fork_captures(
    ctx: &WorkerContext,
    environment_id: &str,
) -> anyhow::Result<u64> {
    let has_any: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM environment_fork_captures WHERE target_environment_id = $1)",
    )
    .bind(environment_id)
    .fetch_one(&ctx.pool)
    .await?;
    if !has_any {
        return Ok(0);
    }
    let (runtime, placement) = require_runtime(ctx)?;
    delete_environment_fork_captures_with(
        &ctx.pool,
        runtime,
        &placement,
        environment_id,
        CAPTURE_SETTLE_LIMIT,
    )
    .await
}

pub(super) async fn delete_environment_fork_captures_with(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    environment_id: &str,
    settle_limit: Duration,
) -> anyhow::Result<u64> {
    let deadline = tokio::time::Instant::now() + settle_limit;
    loop {
        let capturing: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM environment_fork_captures
              WHERE target_environment_id = $1 AND state = 'capturing'",
        )
        .bind(environment_id)
        .fetch_one(pool)
        .await?;
        if capturing == 0 {
            break;
        }
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "fork capture for environment {environment_id} is still capturing"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let ids: Vec<(String, String)> = sqlx::query_as(
        "UPDATE environment_fork_captures SET state = 'deleting', updated_at = now()
          WHERE target_environment_id = $1 AND state <> 'capturing'
          RETURNING id, source_environment_id",
    )
    .bind(environment_id)
    .fetch_all(pool)
    .await?;
    let mut deleted = 0_u64;
    for (id, source_env_id) in ids {
        let item_placement =
            placement_for_environment(pool, &placement.namespace, &source_env_id).await?;
        delete_fork_capture_with(pool, runtime, &item_placement, &id).await?;
        deleted += 1;
    }
    Ok(deleted)
}

/// Organization deletion cleanup: delete every `cw-fork-*` CSI object and row
/// before the organization row is deleted (`environment_fork_captures` has a
/// non-cascading FK to `organizations`).
pub async fn delete_organization_fork_captures(
    ctx: &WorkerContext,
    org_id: &str,
) -> anyhow::Result<u64> {
    let has_any: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM environment_fork_captures WHERE org_id = $1)",
    )
    .bind(org_id)
    .fetch_one(&ctx.pool)
    .await?;
    if !has_any {
        return Ok(0);
    }
    let (runtime, placement) = require_runtime(ctx)?;
    delete_organization_fork_captures_with(
        &ctx.pool,
        runtime,
        &placement,
        org_id,
        CAPTURE_SETTLE_LIMIT,
    )
    .await
}

pub(super) async fn delete_organization_fork_captures_with(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    org_id: &str,
    settle_limit: Duration,
) -> anyhow::Result<u64> {
    let deadline = tokio::time::Instant::now() + settle_limit;
    loop {
        let capturing: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM environment_fork_captures
              WHERE org_id = $1 AND state = 'capturing'",
        )
        .bind(org_id)
        .fetch_one(pool)
        .await?;
        if capturing == 0 {
            break;
        }
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "organization {org_id} still has {capturing} fork capture(s) in flight"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let ids: Vec<(String, String)> = sqlx::query_as(
        "UPDATE environment_fork_captures SET state = 'deleting', updated_at = now()
          WHERE org_id = $1 AND state <> 'capturing'
          RETURNING id, source_environment_id",
    )
    .bind(org_id)
    .fetch_all(pool)
    .await?;
    let mut deleted = 0_u64;
    for (id, source_env_id) in ids {
        let item_placement =
            placement_for_environment(pool, &placement.namespace, &source_env_id).await?;
        delete_fork_capture_with(pool, runtime, &item_placement, &id).await?;
        deleted += 1;
    }
    Ok(deleted)
}
