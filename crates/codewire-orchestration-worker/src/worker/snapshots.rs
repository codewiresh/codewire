//! The activity bodies of a hosted disk snapshot (#3046 H1, #7116).
//!
//! Capture: take a raw snapshot of a stopped environment's disk — or a
//! quiesced (frozen, `syncfs`-flushed, VM-paused) snapshot of a running
//! `standard` Sandbox's disk, always resuming active sources afterwards —
//! clear a restore of it in a clearing Sandbox, keep a snapshot of that, and
//! delete the rest. Every step is idempotent and keyed by the snapshot's id,
//! so a Temporal retry resumes it. The raw snapshot holds delivered sign-ins
//! whole, so any failure ends in [`abandon_capture`], which retries until it
//! is gone.
//!
//! The environment's row is only ever read here. Holding its lock while the raw
//! snapshot is taken serializes with every lifecycle write the API commits, as
//! [`super::activity_authority::ExternalMutationGuard`] does for other external
//! mutations.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use sqlx::PgPool;
use tracing::Instrument as _;

mod quiesce;
pub mod r2_disk;
#[cfg(test)]
mod tests;

pub use r2_disk::{
    FRESH_SNAPSHOT_R2_WAIT_TIMEOUT, delete_metal_disk_snapshot_r2_object,
    prepare_metal_snapshot_r2_download_for_claim, reconcile_pending_metal_r2_uploads,
    spawn_metal_disk_snapshot_r2_upload, upload_metal_disk_snapshot_to_r2,
};

pub(super) use quiesce::{
    CaptureMode, CaptureSourceRow, LiveQuiescer, QuiesceConfig, ResumeGuard, RuntimeLiveQuiescer,
    classify_capture_source,
};
use quiesce::{
    QuiescePhaseTimings, SnapshotLogBaseline, ask_suspend_with_retry, latest_pause_state,
    wait_for_existing_pause, wait_for_fresh_pause, wait_for_fresh_pause_counted,
};

use super::WorkerContext;
use super::activity_authority::EXTERNAL_MUTATION_TIMEOUT;
use super::create::load_environment_template_config_for_runtime;
use super::create::snapshot_restore::plan_snapshot_live_restore;
use super::env_data::{load_backend_row, load_environment, workspace_pvc_anchor};
use crate::daemon_rpc::DaemonSuspend;
use crate::runtime::{
    CaptureStage, ClearingOpts, ClearingProgress, KeptSnapshot, Placement, RuntimeDriver,
    SnapshotCreateOutcome, VolumeMode,
};
use crate::sandbox::direct_pool::snapshot_prebind::resolve_pvc_storage_node;
use crate::sandbox::direct_pool::snapshot_standby::{
    StageSnapshotStandbyInput, drain_and_delete_standby_pvcs_for_snapshot,
    stage_standby_pvcs_for_snapshot,
};
use crate::sandbox::snapshots::quantity_bytes;
use crate::sandbox::template::{
    RUNTIME_CLASS_GVISOR, RUNTIME_CLASS_STANDARD, RUNTIME_PROFILE_METAL_V2,
    RUNTIME_PROFILE_STANDARD, runtime_profile_spec, standard_vcpus_for_millicores,
};
use crate::sandbox::warm_pool::WorkspaceShape;
use crate::snapshot_records::{CapturedRecord, LiveCheckpointMetadata};
use crate::worker_config::SandboxWorkerCfg;

/// The source environment wasn't stopped when the raw snapshot was to be taken.
pub const FAILURE_NOT_STOPPED: &str = "environment_not_stopped";
/// The clearing container failed, so nothing is kept.
pub const FAILURE_CLEARING: &str = "clearing_failed";
/// Raw disk/checkpoint capture step failed before clearing.
pub const FAILURE_CAPTURE_RAW: &str = "capture_raw_failed";
/// Live VM quiesce or pause handshake timed out during raw capture.
pub const FAILURE_QUIESCE_TIMEOUT: &str = "quiesce_timeout";
/// Keeping or finalizing the cleared snapshot failed.
pub const FAILURE_SNAPSHOT_KEEP: &str = "snapshot_keep_failed";
/// Capture was explicitly cancelled via `cw ops cancel`.
pub const FAILURE_CAPTURE_CANCELLED: &str = "capture_cancelled";
/// Legacy fallback code kept for compatibility with older persisted rows.
pub const FAILURE_CAPTURE: &str = "capture_failed";

/// How long the clearing container may take to start and finish.
pub(super) const CLEARING_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// The rate a Block clearing's timeout plans for, if every range fell back to
/// writes: a third of the 80 GiB worst case measured on Dev (211.4 s to write,
/// 32.5 s to read back, 2026-11-01).
const BLOCK_CLEARING_PLANNED_BYTES_PER_SECOND: u64 = 128 * 1024 * 1024;
/// The longest a Block clearing may wait, inside its activity's 30 minutes.
const BLOCK_CLEARING_TIMEOUT_CAP: Duration = Duration::from_secs(25 * 60);
pub(super) const CLEARING_POLL: Duration = Duration::from_millis(200);
/// How long one Kubernetes teardown or the kept snapshot may take.
pub(super) const OBJECT_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// A capture or delete untouched for this long may have no workflow.
pub(super) const STRANDED_AFTER_MINUTES: i32 = 15;
/// Failed snapshots older than this are transitioned to `deleting` so the
/// reconciler reaps their rows and any stray capture objects.
pub(super) const FAILED_REAP_AFTER_HOURS: i32 = 24;
/// How long organization deletion waits for captures in progress.
pub(super) const CAPTURE_SETTLE_LIMIT: Duration = Duration::from_secs(10 * 60);
/// Outer timeout for `capture_raw`, covering live `vm.snapshot` memory dump
/// (up to `QuiesceConfig::snapshot_pause_wait_timeout`) plus raw CSI
/// `VolumeSnapshot` creation while keeping the source lock bounded (#7242).
pub(super) const LIVE_SNAPSHOT_CAPTURE_TIMEOUT: Duration = Duration::from_secs(180);

pub(super) fn require_runtime(
    ctx: &WorkerContext,
) -> anyhow::Result<(&dyn RuntimeDriver, Placement)> {
    let runtime = ctx
        .runtime
        .as_deref()
        .context("hosted snapshots require Kubernetes")?;
    Ok((runtime, Placement::new(&ctx.sandbox_cfg.sandbox_namespace)))
}

/// Resolve the runtime [`Placement`] for a capture owned by `environment_id`:
/// uses `sandbox_environment_backend.namespace` when present and non-empty,
/// falling back to `metal-v2` when `environments.runtime_profile = 'metal-v2'`,
/// and otherwise `default_namespace` (#8549).
pub(super) async fn placement_for_environment(
    pool: &PgPool,
    default_namespace: &str,
    environment_id: &str,
) -> anyhow::Result<Placement> {
    let namespace: Option<Option<String>> = sqlx::query_scalar(
        "SELECT NULLIF(btrim(b.namespace), '')
           FROM sandbox_environment_backend b
          WHERE b.environment_id = $1",
    )
    .bind(environment_id)
    .fetch_optional(pool)
    .await?;
    if let Some(Some(ns)) = namespace {
        return Ok(Placement::new(&ns));
    }
    let profile: Option<String> =
        sqlx::query_scalar("SELECT runtime_profile FROM environments WHERE id = $1")
            .bind(environment_id)
            .fetch_optional(pool)
            .await?;
    if profile.as_deref() == Some(RUNTIME_PROFILE_METAL_V2) {
        return Ok(Placement::new(RUNTIME_PROFILE_METAL_V2));
    }
    Ok(Placement::new(default_namespace))
}

async fn placement_for_snapshot(
    ctx: &WorkerContext,
    snapshot_id: &str,
) -> anyhow::Result<Placement> {
    let env_id: Option<String> =
        sqlx::query_scalar("SELECT source_environment_id FROM hosted_snapshots WHERE id = $1")
            .bind(snapshot_id)
            .fetch_optional(&ctx.pool)
            .await?;
    match env_id {
        Some(env_id) => {
            placement_for_environment(&ctx.pool, &ctx.sandbox_cfg.sandbox_namespace, &env_id).await
        }
        None => Ok(Placement::new(&ctx.sandbox_cfg.sandbox_namespace)),
    }
}

pub(super) fn snapshot_class(ctx: &WorkerContext) -> anyhow::Result<&str> {
    let class = ctx.sandbox_cfg.volume_snapshot_class.as_str();
    anyhow::ensure!(!class.is_empty(), "hosted snapshots are not configured");
    Ok(class)
}

pub(super) fn snapshot_class_for_placement<'a>(
    ctx: &'a WorkerContext,
    placement: &Placement,
) -> anyhow::Result<&'a str> {
    if placement.namespace == RUNTIME_PROFILE_METAL_V2 {
        return Ok(ctx.sandbox_cfg.volume_snapshot_class.as_str());
    }
    snapshot_class(ctx)
}

/// Hold the row's capture open and return its source. An attempt whose heartbeat
/// was lost keeps running after Temporal retries it, and could otherwise create an
/// object after [`abandon_capture`] finished. Every create runs under this share
/// lock; [`abandon_capture`] marks the row first, so it waits for any create in
/// flight, and none starts after it.
async fn lock_capturing(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    snapshot_id: &str,
) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT source_environment_id FROM hosted_snapshots
          WHERE id = $1 AND state = 'capturing' FOR SHARE",
    )
    .bind(snapshot_id)
    .fetch_optional(&mut **tx)
    .await?)
}

/// Hold the row's capture open for update during `capture_raw` so persisting
/// `live_checkpoint_record` inside the same transaction never upgrades a
/// `FOR SHARE` lock.
async fn lock_capturing_for_update(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    snapshot_id: &str,
) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT source_environment_id FROM hosted_snapshots
          WHERE id = $1 AND state = 'capturing' FOR NO KEY UPDATE",
    )
    .bind(snapshot_id)
    .fetch_optional(&mut **tx)
    .await?)
}

/// Whether `environment_id`'s live bound Pod/VM is eligible for live VM
/// memory+disk capture (snapshots, checkpoints, and live forks) without
/// leaking unintercepted credentials (#4002):
/// - `interception = true` on any runtime (credentials stay behind the TLS
///   front door), or
/// - a plain non-confidential `metal-v2` sandbox with `interception = false`,
///   no credential projection, no managed credential clients (`""` or canonical
///   `ManagedCredentialClients::default().encode()` = `"v1:none"`),
///   `bound_secrets = []`, and no access bindings (zero credentials or secrets
///   ever entered the guest).
///
/// Fails closed (`false`) if unbound, released, undecided, confidential, or
/// carrying any non-intercepted credential or secret material.
pub async fn source_live_capture_eligible<'e, E>(
    executor: E,
    environment_id: &str,
) -> Result<bool, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let empty_clients = codewire_access::ManagedCredentialClients::default().encode();
    let eligible: Option<bool> = sqlx::query_scalar(
        "SELECT (
                    w.interception IS TRUE
                    OR (
                        e.runtime_profile = 'metal-v2'
                        AND e.isolation_tier = 'standard'
                        AND w.interception IS FALSE
                        AND w.projection_selection_sha256 IS NULL
                        AND COALESCE(btrim(w.managed_credential_clients), '') IN ('', $2)
                        AND w.bound_secrets = '[]'::jsonb
                        AND NOT EXISTS (
                            SELECT 1
                              FROM platform_environment_access_bindings ab
                             WHERE ab.environment_id = w.environment_id
                        )
                    )
                )
           FROM sandbox_workspace_bindings w
           JOIN sandbox_environment_backend b
             ON b.environment_id = w.environment_id
            AND b.pod_uid = w.pod_uid
           JOIN environments e
             ON e.id = w.environment_id
          WHERE w.environment_id = $1
            AND w.released_at IS NULL
            AND b.bound_at IS NOT NULL",
    )
    .bind(environment_id)
    .bind(empty_clients)
    .fetch_optional(executor)
    .await?;
    Ok(eligible.unwrap_or(false))
}

pub(super) async fn source_live_interception(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    environment_id: &str,
) -> anyhow::Result<bool> {
    Ok(source_live_capture_eligible(&mut **tx, environment_id).await?)
}

/// Run one create while the capture is open, bounded because a lock is held.
/// `None` means the capture has settled and nothing was created.
async fn create_while_capturing<F>(
    pool: &PgPool,
    snapshot_id: &str,
    create: F,
) -> anyhow::Result<Option<()>>
where
    F: std::future::Future<Output = anyhow::Result<()>>,
{
    tokio::time::timeout(EXTERNAL_MUTATION_TIMEOUT, async {
        let mut tx = pool.begin().await?;
        if lock_capturing(&mut tx, snapshot_id).await?.is_none() {
            return anyhow::Ok(None);
        }
        create.await?;
        tx.rollback().await?;
        Ok(Some(()))
    })
    .await
    .map_err(|_| anyhow::anyhow!("a capture's create did not finish in time"))?
}

/// The row's source, while its capture is still running. `None` means there is
/// nothing to do, as after a retry of a settled capture.
async fn capturing_source(pool: &PgPool, snapshot_id: &str) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT source_environment_id FROM hosted_snapshots
          WHERE id = $1 AND state = 'capturing'",
    )
    .bind(snapshot_id)
    .fetch_optional(pool)
    .await?)
}

/// The clearing layout recorded on a raw snapshot. A raw Block PVC on a
/// `standard` environment holds the VM's unified ext4 state disk directly and
/// uses `--standard-vm-block` (#8023); a non-standard Block PVC uses `--block`;
/// a Filesystem PVC belonging to a `standard` environment holds `state.raw`
/// and uses `--standard-vm-live-checkpoint` ONLY when an intercepted live
/// source produced a verified Cloud Hypervisor `vm.snapshot` checkpoint
/// (#7242), otherwise `--standard-vm` offline clearing (#5602).
fn is_standard_or_metal_v2(runtime_profile: &str) -> bool {
    matches!(
        runtime_profile,
        RUNTIME_PROFILE_STANDARD | RUNTIME_PROFILE_METAL_V2
    )
}

fn source_volume_mode(
    raw_block: bool,
    runtime_profile: &str,
    verified_live_checkpoint: bool,
) -> VolumeMode {
    if raw_block {
        if is_standard_or_metal_v2(runtime_profile) {
            VolumeMode::StandardVmBlock
        } else {
            VolumeMode::Block
        }
    } else if is_standard_or_metal_v2(runtime_profile) {
        if verified_live_checkpoint {
            VolumeMode::StandardVmLiveCheckpoint
        } else {
            VolumeMode::StandardVm
        }
    } else {
        VolumeMode::Filesystem
    }
}

/// Defense-in-depth clearing mode selector: invokes
/// `--standard-vm-live-checkpoint` ONLY when BOTH the raw snapshot carries
/// `VolumeMode::StandardVmLiveCheckpoint` AND `hosted_snapshots` holds a valid
/// persisted [`LiveCheckpointMetadata`] record. Otherwise falls back to
/// offline `--standard-vm` clearing.
fn effective_clearing_volume_mode(
    raw_mode: VolumeMode,
    has_valid_live_checkpoint: bool,
) -> VolumeMode {
    match (raw_mode, has_valid_live_checkpoint) {
        (VolumeMode::StandardVmLiveCheckpoint, true) => VolumeMode::StandardVmLiveCheckpoint,
        (VolumeMode::StandardVmLiveCheckpoint, false) => VolumeMode::StandardVm,
        (other, _) => other,
    }
}

/// The RuntimeClass a clearing Pod runs under.
///
/// All `standard` VM restores (`StandardVm`, `StandardVmLiveCheckpoint`,
/// `StandardVmBlock`) run non-root (`1000:1000`, `capabilities: drop=[ALL]`,
/// `readOnlyRootFilesystem`, zero network, no mount, plus `hostUsers: false`
/// for Filesystem PVCs) under `standard` so standard snapshots, checkpoints,
/// and forks have zero runtime dependency on `gvisor` worker nodes (#8110,
/// #8023).
///
/// Non-`standard` restores (`Filesystem`, `Block` — e.g. `gvisor` sandboxes
/// on a `standard`-default cluster) continue clearing under `gvisor` (`runsc`)
/// so untrusted guest filesystems are never parsed directly on the host kernel
/// (Kata `commodity` was retired in #7506).
pub(super) fn clearing_runtime_class(profile_runtime_class: &str, volume_mode: VolumeMode) -> &str {
    if profile_runtime_class == RUNTIME_CLASS_STANDARD {
        match volume_mode {
            VolumeMode::StandardVm
            | VolumeMode::StandardVmLiveCheckpoint
            | VolumeMode::StandardVmBlock => RUNTIME_CLASS_STANDARD,
            VolumeMode::Filesystem | VolumeMode::Block => RUNTIME_CLASS_GVISOR,
        }
    } else {
        profile_runtime_class
    }
}

/// Step 1: under the source's sleep lock and `FOR NO KEY UPDATE` row lock,
/// require it stopped (or running on `standard`), quiesce active `standard`
/// VMs before taking the raw snapshot, and always resume/thaw active sources
/// afterwards — even on error or timeout (#3046, #7116,
/// `docs/journeys/snapshots-and-forks.md` `snap-capture-live`).
///
/// Returns a terminal failure code when the source can't be captured. The raw
/// capture itself runs under [`LIVE_SNAPSHOT_CAPTURE_TIMEOUT`] because the row
/// lock is held throughout, and the raw CSI `VolumeSnapshot` wait receives the
/// remaining budget within that timeout; guaranteed resume runs outside that
/// timeout so a slow CSI snapshot can never strand a paused VM.
#[tracing::instrument(level = "debug", skip_all, fields(snapshot_id = %snapshot_id))]
pub async fn capture_raw(ctx: &WorkerContext, snapshot_id: &str) -> anyhow::Result<Option<String>> {
    let runtime = ctx
        .runtime
        .clone()
        .context("hosted snapshots require a runtime driver")?;
    let placement = placement_for_snapshot(ctx, snapshot_id).await?;
    let class = snapshot_class_for_placement(ctx, &placement)?.to_owned();
    let quiescer: Arc<dyn LiveQuiescer> = Arc::new(RuntimeLiveQuiescer::new(
        ctx.pool.clone(),
        runtime.clone(),
        ctx.sandbox_cfg.session_secret.clone(),
    ));
    let standby_ctx = if placement.namespace == RUNTIME_PROFILE_METAL_V2 {
        None
    } else {
        ctx.kube
            .as_ref()
            .map(|kube| (kube.clone(), ctx.sandbox_cfg.clone()))
    };
    let quiesce_cfg = if placement.namespace == RUNTIME_PROFILE_METAL_V2 {
        QuiesceConfig::for_metal_v2()
    } else {
        QuiesceConfig::default()
    };
    let outcome = capture_raw_inner(
        &ctx.pool,
        runtime.as_ref(),
        quiescer,
        RawCaptureOpts {
            placement: &placement,
            class: &class,
            snapshot_id,
            capture_timeout: LIVE_SNAPSHOT_CAPTURE_TIMEOUT,
            quiesce_cfg,
        },
        standby_ctx,
    )
    .await?;
    if outcome.is_none() && placement.namespace == RUNTIME_PROFILE_METAL_V2 {
        spawn_metal_disk_snapshot_r2_upload(ctx, snapshot_id.to_owned());
    }
    Ok(outcome)
}

pub(super) struct QuiesceTarget<'a> {
    pub(super) namespace: &'a str,
    pub(super) environment_id: &'a str,
    pub(super) known_pod_name: &'a str,
    /// True ONLY when the live source binding has `interception = true` (#4002).
    pub(super) source_interception: bool,
}

pub(super) enum QuiesceOutcome {
    Proceed { captured: Option<CapturedRecord> },
    TerminalFailure(String),
}

/// Captures a live Cloud Hypervisor `vm.snapshot` checkpoint from an already
/// VM-paused (`suspended_at IS NOT NULL`) intercepted `standard` Sandbox
/// (#6819): briefly wakes the VM, re-suspends with `capture_memory = true`,
/// waits for the host-observed `vm-snapshot-record {"event":"captured"}` +
/// fresh pause, and leaves the VM paused so `suspended_at` stays intact.
///
/// Arms `resume_guard` with `Repark` immediately before `wake_vm` and disarms
/// it only after `wait_for_fresh_pause` confirms the fresh pause, so any error,
/// `capture_timeout` expiry, or activity cancellation runs plain
/// `Suspend(capture_memory = false)` outside `capture_timeout` (or on `Drop`).
async fn quiesce_suspended_for_live_checkpoint(
    quiescer: &dyn LiveQuiescer,
    target: QuiesceTarget<'_>,
    pod_name: &str,
    quiesce_cfg: QuiesceConfig,
    resume_guard: &mut ResumeGuard,
    relay_notified: &mut bool,
) -> anyhow::Result<QuiesceOutcome> {
    let (baseline, snapshot_baseline) = match quiescer
        .read_runtime_log_records(target.namespace, pod_name)
        .await
    {
        Ok(logs) => (
            latest_pause_state(&logs.pause),
            SnapshotLogBaseline::from_entries(&logs.snapshot),
        ),
        Err(error) => {
            tracing::warn!(
                environment_id = target.environment_id,
                pod_name,
                error = %error,
                "hosted snapshot: baseline runtime log read failed on suspended source; keeping disk-only capture"
            );
            return Ok(QuiesceOutcome::Proceed { captured: None });
        }
    };
    let Some(baseline) = baseline else {
        tracing::warn!(
            environment_id = target.environment_id,
            pod_name,
            "hosted snapshot: pause baseline missing after existing-pause check on suspended source; keeping disk-only capture"
        );
        return Ok(QuiesceOutcome::Proceed { captured: None });
    };
    quiescer
        .notify_credential_relay(target.environment_id)
        .await;
    *relay_notified = true;
    // Arm repark before `wake_vm` so a wake timeout, suspend failure,
    // `capture_timeout` expiry, or activity drop re-parks the suspended VM
    // outside `capture_timeout`.
    resume_guard.arm_repark(target.namespace.to_owned());
    quiescer
        .wake_vm(target.namespace, target.environment_id)
        .await?;
    match ask_suspend_with_retry(
        quiescer,
        target.namespace,
        target.environment_id,
        true,
        quiesce_cfg,
    )
    .await?
    {
        DaemonSuspend::Accepted => {
            let captured = wait_for_fresh_pause(
                quiescer,
                target.namespace,
                pod_name,
                Some(baseline),
                Some(&snapshot_baseline),
                true,
                quiesce_cfg,
            )
            .await?;
            // Fresh pause is confirmed; the VM is parked again with
            // `suspended_at` intact.
            resume_guard.disarm();
            if captured.is_none() {
                tracing::info!(
                    environment_id = target.environment_id,
                    "hosted snapshot: suspended standard VM re-paused without host-verified vm-snapshot-record captured; falling back to offline --standard-vm clearing"
                );
            }
            Ok(QuiesceOutcome::Proceed { captured })
        }
        DaemonSuspend::CantSuspend => Ok(QuiesceOutcome::TerminalFailure(
            FAILURE_NOT_STOPPED.to_owned(),
        )),
        DaemonSuspend::NotAccepted => {
            anyhow::bail!(
                "sandbox daemon could not re-suspend for live snapshot; try again shortly"
            );
        }
    }
}

/// Quiesces a running `standard` source according to `mode`. Returns
/// [`QuiesceOutcome::TerminalFailure`] with `FAILURE_NOT_STOPPED` when an older
/// running Pod cannot suspend.
pub(super) async fn quiesce_source(
    quiescer: &dyn LiveQuiescer,
    mode: CaptureMode,
    target: QuiesceTarget<'_>,
    quiesce_cfg: QuiesceConfig,
    resume_guard: &mut ResumeGuard,
    relay_notified: &mut bool,
) -> anyhow::Result<QuiesceOutcome> {
    quiesce_source_timed(
        quiescer,
        mode,
        target,
        quiesce_cfg,
        resume_guard,
        relay_notified,
    )
    .await
    .map(|(outcome, _)| outcome)
}

async fn quiesce_source_timed(
    quiescer: &dyn LiveQuiescer,
    mode: CaptureMode,
    target: QuiesceTarget<'_>,
    quiesce_cfg: QuiesceConfig,
    resume_guard: &mut ResumeGuard,
    relay_notified: &mut bool,
) -> anyhow::Result<(QuiesceOutcome, QuiescePhaseTimings)> {
    let mut timings = QuiescePhaseTimings::default();
    match mode {
        CaptureMode::Stopped => Ok((QuiesceOutcome::Proceed { captured: None }, timings)),
        CaptureMode::RunningAlreadyPaused { suspended_at } => {
            let t_resolve = tokio::time::Instant::now();
            let pod_name = quiescer
                .resolve_pod_name(
                    target.namespace,
                    target.environment_id,
                    target.known_pod_name,
                )
                .await?;
            timings.resolve_pod_ms = t_resolve.elapsed().as_millis() as u64;
            let t_wait = tokio::time::Instant::now();
            wait_for_existing_pause(
                quiescer,
                target.namespace,
                &pod_name,
                suspended_at,
                quiesce_cfg,
            )
            .await?;
            timings.wait_pause_ms = t_wait.elapsed().as_millis() as u64;
            if !target.source_interception {
                return Ok((QuiesceOutcome::Proceed { captured: None }, timings));
            }
            let outcome = quiesce_suspended_for_live_checkpoint(
                quiescer,
                target,
                &pod_name,
                quiesce_cfg,
                resume_guard,
                relay_notified,
            )
            .await?;
            Ok((outcome, timings))
        }
        CaptureMode::RunningActive => {
            // Notify credential_relay immediately so it observes the held
            // sleep/quiesce lock and does not dial port 7777 during capture.
            let t_relay = tokio::time::Instant::now();
            quiescer
                .notify_credential_relay(target.environment_id)
                .await;
            timings.relay_notify_ms = t_relay.elapsed().as_millis() as u64;
            *relay_notified = true;
            let t_resolve = tokio::time::Instant::now();
            let pod_name = quiescer
                .resolve_pod_name(
                    target.namespace,
                    target.environment_id,
                    target.known_pod_name,
                )
                .await?;
            timings.resolve_pod_ms = t_resolve.elapsed().as_millis() as u64;
            let t_baseline = tokio::time::Instant::now();
            let (baseline, snapshot_baseline) = match quiescer
                .read_runtime_log_records(target.namespace, &pod_name)
                .await
            {
                Ok(logs) => (
                    latest_pause_state(&logs.pause),
                    Some(SnapshotLogBaseline::from_entries(&logs.snapshot)),
                ),
                Err(error) => {
                    tracing::warn!(
                        environment_id = target.environment_id,
                        pod_name = %pod_name,
                        error = %error,
                        "hosted snapshot: baseline runtime log read failed; disabling live checkpoint capture"
                    );
                    (None, None)
                }
            };
            timings.baseline_log_ms = t_baseline.elapsed().as_millis() as u64;
            let capture_memory = target.source_interception && snapshot_baseline.is_some();
            let t_suspend = tokio::time::Instant::now();
            match ask_suspend_with_retry(
                quiescer,
                target.namespace,
                target.environment_id,
                capture_memory,
                quiesce_cfg,
            )
            .await?
            {
                DaemonSuspend::Accepted => {
                    // Arm resume before waiting for the host pause record so
                    // any error, timeout, or cancellation wakes the VM and
                    // releases the daemon's held platform connections.
                    resume_guard.arm(target.namespace.to_owned());
                }
                DaemonSuspend::CantSuspend => {
                    return Ok((
                        QuiesceOutcome::TerminalFailure(FAILURE_NOT_STOPPED.to_owned()),
                        timings,
                    ));
                }
                DaemonSuspend::NotAccepted => {
                    anyhow::bail!(
                        "sandbox daemon could not suspend for live snapshot; try again shortly"
                    );
                }
            }
            timings.ask_suspend_ms = t_suspend.elapsed().as_millis() as u64;
            let t_wait = tokio::time::Instant::now();
            let (captured, pause_polls) = wait_for_fresh_pause_counted(
                quiescer,
                target.namespace,
                &pod_name,
                baseline,
                snapshot_baseline.as_ref(),
                capture_memory,
                quiesce_cfg,
            )
            .await?;
            timings.wait_pause_ms = t_wait.elapsed().as_millis() as u64;
            timings.pause_polls = pause_polls;
            if capture_memory && captured.is_none() {
                tracing::info!(
                    environment_id = target.environment_id,
                    "hosted snapshot: live standard VM paused without host-verified vm-snapshot-record captured; falling back to offline --standard-vm clearing"
                );
            }
            Ok((QuiesceOutcome::Proceed { captured }, timings))
        }
    }
}

struct RawCaptureOpts<'a> {
    placement: &'a Placement,
    class: &'a str,
    snapshot_id: &'a str,
    capture_timeout: Duration,
    quiesce_cfg: QuiesceConfig,
}

/// Remaining wait budget for raw CSI `VolumeSnapshot` readiness inside
/// `capture_raw`'s outer `capture_timeout`.
pub(super) fn raw_snapshot_wait_timeout(capture_timeout: Duration, elapsed: Duration) -> Duration {
    capture_timeout.saturating_sub(elapsed)
}

#[allow(clippy::too_many_arguments)]
async fn capture_raw_locked(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    quiescer: &dyn LiveQuiescer,
    environment_id: &str,
    opts: RawCaptureOpts<'_>,
    standby_ctx: Option<(kube::Client, SandboxWorkerCfg)>,
    resume_guard: &mut ResumeGuard,
    relay_notified: &mut bool,
) -> anyhow::Result<Option<String>> {
    let capture_started = tokio::time::Instant::now();
    let mut tx = pool.begin().await?;
    // This transaction holds `FOR NO KEY UPDATE` across quiesce + CSI
    // VolumeSnapshot wait (up to `LIVE_SNAPSHOT_CAPTURE_TIMEOUT` = 180s).
    // Raise the transaction-local idle timeout to match `EnvironmentSleepGuard`
    // (240s) so slow CSI snapshots do not hit the 60s pool default.
    crate::sleep_lock::set_local_idle_tx_timeout(
        &mut tx,
        crate::sleep_lock::SLEEP_GUARD_IDLE_TX_TIMEOUT,
    )
    .await?;
    if lock_capturing_for_update(&mut tx, opts.snapshot_id)
        .await?
        .is_none()
    {
        return Ok(None);
    }
    // NO KEY UPDATE conflicts with every lifecycle write and still lets
    // other connections insert rows that reference the environment, as
    // `ExternalMutationGuard` does.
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
        Some((mode, row))
    }) else {
        return Ok(Some(FAILURE_NOT_STOPPED.to_owned()));
    };
    let source_interception = if matches!(
        mode,
        CaptureMode::RunningActive | CaptureMode::RunningAlreadyPaused { .. }
    ) {
        source_live_interception(&mut tx, environment_id).await?
    } else {
        false
    };
    let backend = load_backend_row(pool, environment_id).await?;
    let source = runtime
        .volume(opts.placement, &workspace_pvc_anchor(&backend))
        .await?;
    let pod_namespace = if backend.namespace.trim().is_empty() {
        opts.placement.namespace.clone()
    } else {
        backend.namespace.clone()
    };
    let t_quiesce = tokio::time::Instant::now();
    let (captured, quiesce_timings) = match quiesce_source_timed(
        quiescer,
        mode,
        QuiesceTarget {
            namespace: &pod_namespace,
            environment_id,
            known_pod_name: &backend.pod_name,
            source_interception,
        },
        opts.quiesce_cfg,
        resume_guard,
        relay_notified,
    )
    .await?
    {
        (QuiesceOutcome::Proceed { captured }, timings) => (captured, timings),
        (QuiesceOutcome::TerminalFailure(failure_code), _) => return Ok(Some(failure_code)),
    };
    let quiesce_ms = t_quiesce.elapsed().as_millis() as u64;
    let live_metadata = if source_interception
        && (!source.raw_block || is_standard_or_metal_v2(&row.runtime_profile))
    {
        captured.as_ref().and_then(|record| {
            let vcpu_count =
                u8::try_from(standard_vcpus_for_millicores(i64::from(row.cpu_millicores))).ok()?;
            let memory_mib = u32::try_from(row.memory_mb).ok()?;
            let disk_gib = u32::try_from(row.disk_gb).ok()?;
            LiveCheckpointMetadata::from_captured(record, vcpu_count, memory_mib, disk_gib)
        })
    } else {
        None
    };
    if live_metadata.is_some()
        && captured
            .as_ref()
            .is_some_and(|record| record.verified_clean)
    {
        let t_create_capture = tokio::time::Instant::now();
        let create_outcome = runtime
            .keep_direct_volume_for(
                opts.placement,
                crate::runtime::CaptureKind::Snapshot,
                opts.snapshot_id,
                &source,
                opts.class,
            )
            .await?;
        let create_capture_ms = t_create_capture.elapsed().as_millis() as u64;
        let t_wait_snapshot = tokio::time::Instant::now();
        let restore_size = runtime
            .wait_snapshot(
                opts.placement,
                opts.snapshot_id,
                CaptureStage::Kept,
                raw_snapshot_wait_timeout(opts.capture_timeout, capture_started.elapsed()),
            )
            .await?;
        let wait_snapshot_ms = t_wait_snapshot.elapsed().as_millis() as u64;
        let live_json = match create_outcome {
            SnapshotCreateOutcome::Created => live_metadata
                .as_ref()
                .map(LiveCheckpointMetadata::to_metadata_json),
            SnapshotCreateOutcome::AlreadyExists => {
                tracing::warn!(
                    snapshot_id = opts.snapshot_id,
                    environment_id,
                    "hosted snapshot: direct-kept VolumeSnapshot already existed on retry; clearing live_checkpoint_record to prevent metadata drift"
                );
                None
            }
        };
        let t_storage_node = tokio::time::Instant::now();
        let storage_node = match standby_ctx.as_ref() {
            Some((kube, _)) => {
                resolve_pvc_storage_node(kube, &pod_namespace, &source.pvc_name).await
            }
            None if opts.placement.namespace == RUNTIME_PROFILE_METAL_V2 => runtime
                .capture_storage_node(
                    opts.placement,
                    crate::runtime::CaptureKind::Snapshot,
                    opts.snapshot_id,
                )
                .await
                .ok()
                .flatten(),
            None => None,
        };
        let storage_node_ms = t_storage_node.elapsed().as_millis() as u64;
        // Stage zero-RAM CoW standby PVCs before committing `state = 'ready'`
        // so immediate concurrent fanout restores lease these in-flight
        // `'warming'` PVCs instead of missing them and creating duplicate
        // LINSTOR volumes on the same storage node (#8009). Staging only posts
        // the PVC manifests and records `'warming'` rows (without waiting for
        // CSI bind), and is bounded so a slow API server never blocks capture.
        if let (Some((kube, worker_cfg)), Some(storage_node_ref)) =
            (standby_ctx.as_ref(), storage_node.as_deref())
        {
            let stage_fut = stage_standby_pvcs_after_direct_keep(
                kube.clone(),
                pool.clone(),
                worker_cfg.clone(),
                opts.placement.namespace.clone(),
                opts.snapshot_id.to_owned(),
                environment_id.to_owned(),
                storage_node_ref.to_owned(),
                quantity_bytes(&restore_size),
                live_json.clone(),
            );
            if tokio::time::timeout(STAGE_STANDBY_BEFORE_READY_TIMEOUT, stage_fut)
                .await
                .is_err()
            {
                tracing::warn!(
                    snapshot_id = opts.snapshot_id,
                    environment_id,
                    timeout_ms = STAGE_STANDBY_BEFORE_READY_TIMEOUT.as_millis() as u64,
                    "snapshot standby PVC: pre-ready staging timed out; continuing snapshot commit"
                );
            }
        }
        let t_db_commit = tokio::time::Instant::now();
        let sizing = SourceDiskSizingRow {
            runtime_profile: row.runtime_profile.clone(),
            disk_gb: row.disk_gb,
        };
        let size_bytes = snapshot_recorded_size_bytes(Some(&sizing), quantity_bytes(&restore_size));
        sqlx::query(
            "UPDATE hosted_snapshots
                SET state = 'ready',
                    size_bytes = $2,
                    live_checkpoint_record = $3,
                    storage_node = COALESCE($4, storage_node),
                    updated_at = now()
              WHERE id = $1 AND state = 'capturing'",
        )
        .bind(opts.snapshot_id)
        .bind(size_bytes)
        .bind(&live_json)
        .bind(storage_node.as_deref())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let db_commit_ms = t_db_commit.elapsed().as_millis() as u64;
        tracing::info!(
            snapshot_id = opts.snapshot_id,
            environment_id,
            storage_node = ?storage_node,
            quiesce_ms,
            quiesce_relay_notify_ms = quiesce_timings.relay_notify_ms,
            quiesce_resolve_pod_ms = quiesce_timings.resolve_pod_ms,
            quiesce_baseline_log_ms = quiesce_timings.baseline_log_ms,
            quiesce_ask_suspend_ms = quiesce_timings.ask_suspend_ms,
            quiesce_wait_pause_ms = quiesce_timings.wait_pause_ms,
            quiesce_pause_polls = quiesce_timings.pause_polls,
            create_capture_ms,
            wait_snapshot_ms,
            storage_node_ms,
            db_commit_ms,
            locked_total_ms = capture_started.elapsed().as_millis() as u64,
            "hosted snapshot: direct-kept host-verified live checkpoint without clearing Pod"
        );
        return Ok(None);
    }
    // A confidential source never reaches here (`classify_capture_source`),
    // so a Block source is a commodity one the guest formats, and a
    // standard source is a Filesystem volume holding `state.raw`.
    let source_mode = source_volume_mode(
        source.raw_block,
        &row.runtime_profile,
        live_metadata.is_some(),
    );
    let create_outcome = runtime
        .snapshot_volume(
            opts.placement,
            opts.snapshot_id,
            &source,
            source_mode,
            opts.class,
        )
        .await?;
    // The lock is held until the snapshot is ready, so a start, stop,
    // hibernate or destroy can't race the disk under it. After a large dirty
    // live `vm.snapshot` dump, CSI can take longer than
    // `EXTERNAL_MUTATION_TIMEOUT` to flush and mark `readyToUse: true`, so pass
    // the remaining `capture_timeout` budget rather than clamping to 30 s.
    runtime
        .wait_snapshot(
            opts.placement,
            opts.snapshot_id,
            CaptureStage::Raw,
            raw_snapshot_wait_timeout(opts.capture_timeout, capture_started.elapsed()),
        )
        .await?;
    let live_json = match create_outcome {
        SnapshotCreateOutcome::Created => live_metadata
            .as_ref()
            .map(LiveCheckpointMetadata::to_metadata_json),
        SnapshotCreateOutcome::AlreadyExists => {
            if live_metadata.is_some() {
                tracing::warn!(
                    snapshot_id = opts.snapshot_id,
                    environment_id,
                    "hosted snapshot: raw VolumeSnapshot already existed on retry; clearing live_checkpoint_record to prevent metadata drift"
                );
            }
            None
        }
    };
    sqlx::query(
        "UPDATE hosted_snapshots
            SET live_checkpoint_record = $2, updated_at = now()
          WHERE id = $1 AND state = 'capturing'",
    )
    .bind(opts.snapshot_id)
    .bind(live_json)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(None)
}

/// Upper bound for inline standby PVC staging before committing a direct-kept
/// snapshot as `'ready'`. Staging only creates the K8s PVC manifests and
/// `'warming'` rows (no CSI bind wait), so it normally finishes in tens of
/// milliseconds.
const STAGE_STANDBY_BEFORE_READY_TIMEOUT: Duration = Duration::from_secs(2);

/// Best-effort staging of zero-RAM CoW standby PVCs right before a direct-kept
/// live `standard` snapshot commits `'ready'` (#7140, #8009).
#[allow(clippy::too_many_arguments)]
async fn stage_standby_pvcs_after_direct_keep(
    kube: kube::Client,
    pool: PgPool,
    worker_cfg: SandboxWorkerCfg,
    namespace: String,
    snapshot_id: String,
    environment_id: String,
    storage_node: String,
    restore_bytes: Option<i64>,
    live_checkpoint_record: Option<serde_json::Value>,
) {
    let env = match load_environment(&pool, &environment_id).await {
        Ok(env) => env,
        Err(err) => {
            tracing::warn!(
                snapshot_id = %snapshot_id,
                environment_id = %environment_id,
                error = %err,
                "snapshot standby PVC: failed to load source environment for staging"
            );
            return;
        }
    };
    if env.runtime_profile != RUNTIME_PROFILE_STANDARD || env.isolation_tier != "standard" {
        return;
    }
    let (image_ref, _) = match load_environment_template_config_for_runtime(
        &pool,
        worker_cfg.standard_runtime.as_ref(),
        &env,
    )
    .await
    {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::warn!(
                snapshot_id = %snapshot_id,
                environment_id = %environment_id,
                error = %err,
                "snapshot standby PVC: failed to resolve source image for staging"
            );
            return;
        }
    };
    let shape = WorkspaceShape {
        cpu_millicores: i64::from(env.cpu_millicores),
        memory_mib: i64::from(env.memory_mb),
        disk_gib: i64::from(env.disk_gb),
    };
    let restore_size_gib = restore_bytes
        .and_then(|b| u64::try_from(b).ok())
        .map(|b| i64::try_from(b.div_ceil(1 << 30)).unwrap_or(shape.disk_gib))
        .unwrap_or(shape.disk_gib);
    let vm_restore_generation = plan_snapshot_live_restore(
        &env.runtime_profile,
        &env.isolation_tier,
        worker_cfg.standard_runtime.as_ref(),
        &image_ref,
        shape,
        false,
        live_checkpoint_record.as_ref(),
    );
    let input = StageSnapshotStandbyInput {
        namespace,
        org_id: env.org_id,
        snapshot_id: snapshot_id.clone(),
        storage_node,
        shape,
        image: image_ref,
        systemd_workspace: env.systemd_workspace,
        dedicated_cpu: env.dedicated_cpu,
        storage_layout: env.storage_layout,
        restore_size_gib,
        vm_restore_generation,
    };
    if let Err(err) = stage_standby_pvcs_for_snapshot(&kube, &pool, &worker_cfg, &input).await {
        tracing::warn!(
            snapshot_id = %snapshot_id,
            error = %format!("{err:#}"),
            "snapshot standby PVC: background staging failed"
        );
    }
}

/// [`capture_raw`] over its parts, so tests can drive every quiesce, error,
/// timeout, and lock path with fakes against a disposable Postgres database.
#[cfg(test)]
async fn capture_raw_with(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    quiescer: Arc<dyn LiveQuiescer>,
    opts: RawCaptureOpts<'_>,
) -> anyhow::Result<Option<String>> {
    capture_raw_inner(pool, runtime, quiescer, opts, None).await
}

async fn capture_raw_inner(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    quiescer: Arc<dyn LiveQuiescer>,
    opts: RawCaptureOpts<'_>,
    standby_ctx: Option<(kube::Client, SandboxWorkerCfg)>,
) -> anyhow::Result<Option<String>> {
    let inner_started = tokio::time::Instant::now();
    let snapshot_id = opts.snapshot_id;
    let capture_timeout = opts.capture_timeout;
    let quiesce_cfg = opts.quiesce_cfg;
    let Some(environment_id) = capturing_source(pool, snapshot_id).await? else {
        return Ok(None);
    };
    // Lock ordering: `sleep_lock` -> `hosted_snapshots` -> `environments`,
    // matching `api::environments::suspend` and `worker::idle_suspend` so
    // concurrent manual/idle suspend or resume can never deadlock with capture.
    let t_sleep_lock = tokio::time::Instant::now();
    let sleep_lock = crate::sleep_lock::lock_environment_sleep(pool, &environment_id)
        .await
        .map_err(|error| anyhow::anyhow!("acquire environment sleep lock: {error}"))?;
    let sleep_lock_ms = t_sleep_lock.elapsed().as_millis() as u64;
    let mut resume_guard = ResumeGuard::disarmed(
        Arc::clone(&quiescer),
        snapshot_id.to_owned(),
        environment_id.clone(),
        quiesce_cfg,
    );
    let mut relay_notified = false;

    let t_capture_locked = tokio::time::Instant::now();
    let capture_result = tokio::time::timeout(
        capture_timeout,
        capture_raw_locked(
            pool,
            runtime,
            &*quiescer,
            &environment_id,
            opts,
            standby_ctx,
            &mut resume_guard,
            &mut relay_notified,
        ),
    )
    .await;
    let capture_locked_ms = t_capture_locked.elapsed().as_millis() as u64;

    // Guaranteed VM state recovery (resume active VM or re-park woken suspended
    // VM) runs outside `capture_timeout` and after `tx` has rolled back (or
    // dropped), so the source Sandbox is never left stuck paused or stranded
    // awake on error or timeout.
    let t_resume = tokio::time::Instant::now();
    let resume_outcome = resume_guard.resume_now_with_mode().await;
    let resume_ms = t_resume.elapsed().as_millis() as u64;
    let direct_resume = matches!(resume_outcome, Ok(true));
    let resume_result = resume_outcome.map(|_| ());
    sleep_lock.release().await;
    if relay_notified {
        quiescer.notify_credential_relay(&environment_id).await;
    }
    tracing::info!(
        snapshot_id,
        environment_id,
        sleep_lock_ms,
        capture_locked_ms,
        resume_ms,
        direct_resume,
        total_ms = inner_started.elapsed().as_millis() as u64,
        "hosted snapshot: capture_raw completed"
    );

    match capture_result {
        Ok(Ok(None)) => {
            resume_result?;
            Ok(None)
        }
        Ok(Ok(Some(failure_code))) => {
            if let Err(guard_error) = resume_result {
                tracing::error!(
                    snapshot_id,
                    environment_id,
                    failure_code,
                    error = %guard_error,
                    "hosted snapshot: failed to restore VM pause state after terminal capture refusal"
                );
            }
            Ok(Some(failure_code))
        }
        Ok(Err(error)) => {
            if let Err(wake_error) = resume_result {
                tracing::error!(
                    snapshot_id,
                    environment_id,
                    error = %wake_error,
                    "hosted snapshot: failed to restore VM pause state after capture error"
                );
            }
            Err(error)
        }
        Err(_) => {
            if let Err(wake_error) = resume_result {
                tracing::error!(
                    snapshot_id,
                    environment_id,
                    error = %wake_error,
                    "hosted snapshot: failed to restore VM pause state after capture timeout"
                );
            }
            Err(anyhow::anyhow!("the raw snapshot was not taken in time"))
        }
    }
}

/// Step 2: clear a restore of the raw snapshot.
#[tracing::instrument(level = "debug", skip_all, fields(snapshot_id = %snapshot_id))]
pub async fn run_clearing(
    ctx: &WorkerContext,
    snapshot_id: &str,
) -> anyhow::Result<Option<String>> {
    let (runtime, _) = require_runtime(ctx)?;
    let Some(environment_id) = capturing_source(&ctx.pool, snapshot_id).await? else {
        return Ok(None);
    };
    let placement = placement_for_environment(
        &ctx.pool,
        &ctx.sandbox_cfg.sandbox_namespace,
        &environment_id,
    )
    .await?;
    let restore_size = runtime
        .wait_snapshot(
            &placement,
            snapshot_id,
            CaptureStage::Raw,
            EXTERNAL_MUTATION_TIMEOUT,
        )
        .await?;
    let raw_volume_mode = runtime.raw_snapshot_mode(&placement, snapshot_id).await?;
    let stored_live_checkpoint: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT live_checkpoint_record FROM hosted_snapshots
          WHERE id = $1 AND state = 'capturing'",
    )
    .bind(snapshot_id)
    .fetch_optional(&ctx.pool)
    .await?
    .flatten();
    let has_valid_live_checkpoint = stored_live_checkpoint
        .as_ref()
        .and_then(LiveCheckpointMetadata::from_metadata_json)
        .is_some();
    let volume_mode = effective_clearing_volume_mode(raw_volume_mode, has_valid_live_checkpoint);
    if volume_mode != VolumeMode::StandardVmLiveCheckpoint && stored_live_checkpoint.is_some() {
        sqlx::query(
            "UPDATE hosted_snapshots
                SET live_checkpoint_record = NULL, updated_at = now()
              WHERE id = $1 AND state = 'capturing'",
        )
        .bind(snapshot_id)
        .execute(&ctx.pool)
        .await?;
    }
    let cfg = &ctx.sandbox_cfg;
    let profile = runtime_profile_spec(&cfg.runtime_profile, &cfg.docker_mode, cfg.dind_enabled);
    let backend = load_backend_row(&ctx.pool, &environment_id).await;
    // The source's storage class, when it is still there; a source destroyed
    // since the raw snapshot restores into the deployment's class.
    let storage_class = match backend {
        Ok(backend) => runtime
            .volume(&placement, &workspace_pvc_anchor(&backend))
            .await
            .map(|storage| storage.storage_class_name)
            .unwrap_or_else(|_| cfg.workspace_storage_class.clone()),
        Err(_) => cfg.workspace_storage_class.clone(),
    };
    let opts = ClearingOpts {
        kind: crate::runtime::CaptureKind::Snapshot,
        snapshot_id,
        support_image: cfg.support_image(),
        runtime_class: clearing_runtime_class(&profile.runtime_class_name, volume_mode),
        storage_class: &storage_class,
        restore_size: &restore_size,
        volume_mode,
    };
    if create_while_capturing(
        &ctx.pool,
        snapshot_id,
        runtime.start_clearing(&placement, &opts),
    )
    .await?
    .is_none()
    {
        return Ok(None);
    }
    let wait = async {
        loop {
            match runtime.clearing_progress(&placement, snapshot_id).await? {
                ClearingProgress::Succeeded { report } => {
                    log_clearing_report(snapshot_id, volume_mode, report.as_deref());
                    return anyhow::Ok(None);
                }
                ClearingProgress::Failed => return Ok(Some(FAILURE_CLEARING.to_owned())),
                ClearingProgress::Pending => tokio::time::sleep(CLEARING_POLL).await,
            }
        }
    };
    let restore_bytes = quantity_bytes(&restore_size).and_then(|bytes| u64::try_from(bytes).ok());
    let timeout = clearing_timeout(volume_mode, restore_bytes);
    let wait =
        wait.instrument(tracing::debug_span!("wait_for_clearing", snapshot_id = %snapshot_id));
    tokio::time::timeout(timeout, wait).await.map_err(|_| match volume_mode {
        VolumeMode::Filesystem | VolumeMode::StandardVmLiveCheckpoint => {
            anyhow::anyhow!("clearing did not finish in time")
        }
        VolumeMode::Block | VolumeMode::StandardVm | VolumeMode::StandardVmBlock => anyhow::anyhow!(
            "clearing a {restore_size} {} restore did not finish within {} s, planned at {} MiB/s of writes beyond {} s",
            volume_mode.as_str(),
            timeout.as_secs(),
            BLOCK_CLEARING_PLANNED_BYTES_PER_SECOND / (1024 * 1024),
            CLEARING_TIMEOUT.as_secs()
        ),
    })?
}

/// A Filesystem or live-checkpoint verification touches metadata only. A Block
/// or offline StandardVm clearing may overwrite all of its free space when
/// discards/hole-punches don't clear it, so it is given time for that at the
/// planned rate, within the cap. A size that can't be read takes the cap.
fn clearing_timeout(volume_mode: VolumeMode, restore_bytes: Option<u64>) -> Duration {
    match volume_mode {
        VolumeMode::Filesystem | VolumeMode::StandardVmLiveCheckpoint => CLEARING_TIMEOUT,
        VolumeMode::Block | VolumeMode::StandardVm | VolumeMode::StandardVmBlock => restore_bytes
            .map(|bytes| {
                CLEARING_TIMEOUT
                    + Duration::from_secs(bytes / BLOCK_CLEARING_PLANNED_BYTES_PER_SECOND)
            })
            .unwrap_or(BLOCK_CLEARING_TIMEOUT_CAP)
            .min(BLOCK_CLEARING_TIMEOUT_CAP),
    }
}

/// Parse a `cw __snapshot-clear --standard-vm` report line
/// (`cleared logins=<n> trees=<n> ms=<ms>`). Returns `None` if malformed.
fn parse_standard_vm_report(report: &str) -> Option<(&str, &str, &str)> {
    fn field<'a>(token: &'a str, name: &str) -> Option<&'a str> {
        token
            .strip_prefix(name)?
            .strip_prefix('=')
            .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
    }
    let mut tokens = report.split_whitespace();
    if tokens.next()? != "cleared" {
        return None;
    }
    let logins = field(tokens.next()?, "logins")?;
    let trees = field(tokens.next()?, "trees")?;
    let ms = field(tokens.next()?, "ms")?;
    tokens.next().is_none().then_some((logins, trees, ms))
}

/// Log a Block or StandardVm clearing's report (`cw __snapshot-clear --block` /
/// `--standard-vm`). For Block, warns when any range was overwritten because
/// discards didn't clear it; for StandardVm, logs `logins`, `trees` and `ms`
/// at info level and warns if the report is missing or malformed.
pub(super) fn log_clearing_report(
    snapshot_id: &str,
    volume_mode: VolumeMode,
    report: Option<&str>,
) {
    match volume_mode {
        VolumeMode::Filesystem => return,
        VolumeMode::StandardVm | VolumeMode::StandardVmLiveCheckpoint => {
            let mode = volume_mode.as_str();
            let Some(report) = report else {
                tracing::warn!(
                    snapshot_id,
                    mode,
                    "hosted snapshot: standard VM clearing left no report"
                );
                return;
            };
            let Some((logins, trees, ms)) = parse_standard_vm_report(report) else {
                tracing::warn!(
                    snapshot_id,
                    mode,
                    "hosted snapshot: standard VM clearing report was malformed"
                );
                return;
            };
            tracing::info!(
                snapshot_id,
                mode,
                logins,
                trees,
                ms,
                "hosted snapshot: standard VM clearing finished"
            );
            return;
        }
        VolumeMode::Block | VolumeMode::StandardVmBlock => {}
    }
    let Some(report) = report else {
        tracing::warn!(
            snapshot_id,
            "hosted snapshot: Block clearing left no report"
        );
        return;
    };
    let field = |name: &str| {
        report
            .split_whitespace()
            .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
            .unwrap_or("?")
    };
    let (ranges, discard, fallback, written, ms) = (
        field("ranges"),
        field("discard"),
        field("fallback"),
        field("written"),
        field("ms"),
    );
    if discard != "true" || fallback != "0" {
        tracing::warn!(
            snapshot_id,
            ranges,
            discard,
            fallback_ranges = fallback,
            written_bytes = written,
            ms,
            "hosted snapshot: Block clearing overwrote free space because discards didn't clear it"
        );
    } else {
        tracing::info!(
            snapshot_id,
            ranges,
            fallback_ranges = fallback,
            written_bytes = written,
            ms,
            "hosted snapshot: Block clearing discarded its free space"
        );
    }
}

/// Step 3: once the clearing Pod is gone, take the kept snapshot and record it.
/// The row turns `ready` only after everything else is deleted, in the same
/// activity, so `ready` means the raw snapshot is gone.
#[tracing::instrument(level = "debug", skip_all, fields(snapshot_id = %snapshot_id))]
pub async fn keep_and_finish(ctx: &WorkerContext, snapshot_id: &str) -> anyhow::Result<()> {
    let (runtime, _) = require_runtime(ctx)?;
    let placement = placement_for_snapshot(ctx, snapshot_id).await?;
    let class = snapshot_class_for_placement(ctx, &placement)?;
    keep_cleared(&ctx.pool, runtime, &placement, class, snapshot_id).await?;
    if placement.namespace == RUNTIME_PROFILE_METAL_V2 {
        spawn_metal_disk_snapshot_r2_upload(ctx, snapshot_id.to_owned());
    }
    Ok(())
}

/// The source environment sizing read when a snapshot completes, so a
/// `standard` snapshot records its billed workspace disk rather than its
/// unbilled PVC hibernate / `oci-pull` headroom (#7157).
#[derive(sqlx::FromRow)]
pub(super) struct SourceDiskSizingRow {
    pub(super) runtime_profile: String,
    pub(super) disk_gb: i32,
}

/// The logical size recorded in `hosted_snapshots.size_bytes` when a capture
/// finishes (#7157). `standard` volumes add unbilled hibernate and `oci-pull`
/// PVC headroom that never sizes guest sparse disks or billing; recording the
/// billed `disk_gb` (clamped to `restore_bytes` if the source grew during
/// clearing) keeps matching-disk restores working without inflating each
/// generation. Non-`standard` profiles keep the CSI `restoreSize`.
pub(super) fn snapshot_recorded_size_bytes(
    source: Option<&SourceDiskSizingRow>,
    restore_bytes: Option<i64>,
) -> Option<i64> {
    if let Some(source) = source
        && is_standard_or_metal_v2(&source.runtime_profile)
        && source.disk_gb > 0
        && let Some(billed_bytes) = i64::from(source.disk_gb).checked_mul(1 << 30)
    {
        return Some(restore_bytes.map_or(billed_bytes, |restore| restore.min(billed_bytes)));
    }
    restore_bytes
}

/// [`keep_and_finish`] over its parts, so a test can drive it with a fake.
async fn keep_cleared(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    class: &str,
    snapshot_id: &str,
) -> anyhow::Result<()> {
    let Some(source_environment_id) = capturing_source(pool, snapshot_id).await? else {
        return Ok(());
    };
    runtime
        .stop_clearing(placement, snapshot_id, OBJECT_TIMEOUT)
        .await?;
    if create_while_capturing(
        pool,
        snapshot_id,
        runtime.keep_cleared_volume(placement, snapshot_id, class),
    )
    .await?
    .is_none()
    {
        return Ok(());
    }
    let restore_size = runtime
        .wait_snapshot(placement, snapshot_id, CaptureStage::Kept, OBJECT_TIMEOUT)
        .await?;
    runtime
        .delete_capture(placement, snapshot_id, KeptSnapshot::Retain, OBJECT_TIMEOUT)
        .await?;
    let source_sizing: Option<SourceDiskSizingRow> =
        sqlx::query_as("SELECT runtime_profile, disk_gb FROM environments WHERE id = $1")
            .bind(&source_environment_id)
            .fetch_optional(pool)
            .await?;
    let size_bytes =
        snapshot_recorded_size_bytes(source_sizing.as_ref(), quantity_bytes(&restore_size));
    let storage_node = if placement.namespace == RUNTIME_PROFILE_METAL_V2 {
        runtime
            .capture_storage_node(
                placement,
                crate::runtime::CaptureKind::Snapshot,
                snapshot_id,
            )
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    sqlx::query(
        "UPDATE hosted_snapshots
            SET state = 'ready',
                size_bytes = $2,
                storage_node = COALESCE($3, storage_node),
                updated_at = now()
          WHERE id = $1 AND state = 'capturing'",
    )
    .bind(snapshot_id)
    .bind(size_bytes)
    .bind(storage_node.as_deref())
    .execute(pool)
    .await?;
    Ok(())
}

/// Close a failed capture, then delete everything it made. The row turns `failed`
/// first, so no attempt still running can create anything after the deletes (see
/// [`lock_capturing`]). The workflow retries this until it succeeds, so the raw
/// snapshot never outlives a capture. A capture that finished, whose last attempt
/// only failed to report it, keeps its snapshot.
#[tracing::instrument(level = "debug", skip_all, fields(snapshot_id = %snapshot_id))]
pub async fn abandon_capture(
    ctx: &WorkerContext,
    snapshot_id: &str,
    failure_code: &str,
) -> anyhow::Result<()> {
    if !mark_failed(&ctx.pool, snapshot_id, failure_code).await? {
        return Ok(());
    }
    let (runtime, _) = require_runtime(ctx)?;
    let placement = placement_for_snapshot(ctx, snapshot_id).await?;
    delete_metal_disk_snapshot_r2_object(ctx, snapshot_id).await?;
    runtime
        .delete_capture(
            &placement,
            snapshot_id,
            KeptSnapshot::Delete,
            OBJECT_TIMEOUT,
        )
        .await
}

/// Whether the capture is `failed`, by this call or an earlier attempt's.
async fn mark_failed(pool: &PgPool, snapshot_id: &str, failure_code: &str) -> anyhow::Result<bool> {
    sqlx::query(
        "UPDATE hosted_snapshots
            SET state = 'failed', failure_code = $2, updated_at = now()
          WHERE id = $1 AND state = 'capturing'",
    )
    .bind(snapshot_id)
    .bind(failure_code)
    .execute(pool)
    .await?;
    let state: Option<String> =
        sqlx::query_scalar("SELECT state FROM hosted_snapshots WHERE id = $1")
            .bind(snapshot_id)
            .fetch_optional(pool)
            .await?;
    Ok(state.as_deref() == Some("failed"))
}

/// Delete a snapshot's objects, then its row.
#[tracing::instrument(
    level = "debug",
    name = "delete_snapshot_objects",
    skip_all,
    fields(snapshot_id = %snapshot_id)
)]
pub async fn delete_snapshot(ctx: &WorkerContext, snapshot_id: &str) -> anyhow::Result<()> {
    let (runtime, _) = require_runtime(ctx)?;
    let placement = placement_for_snapshot(ctx, snapshot_id).await?;
    if placement.namespace != RUNTIME_PROFILE_METAL_V2
        && let Some(kube) = ctx.kube.as_ref()
        && let Err(err) = drain_and_delete_standby_pvcs_for_snapshot(
            kube,
            &ctx.pool,
            &placement.namespace,
            snapshot_id,
        )
        .await
    {
        tracing::warn!(
            snapshot_id,
            error = %format!("{err:#}"),
            "hosted snapshot: failed to drain standby PVCs before snapshot delete"
        );
    }
    runtime
        .delete_capture(
            &placement,
            snapshot_id,
            KeptSnapshot::Delete,
            OBJECT_TIMEOUT,
        )
        .await?;
    delete_metal_disk_snapshot_r2_object(ctx, snapshot_id).await?;
    sqlx::query("DELETE FROM hosted_snapshots WHERE id = $1 AND state = 'deleting'")
        .bind(snapshot_id)
        .execute(&ctx.pool)
        .await?;
    Ok(())
}

/// The leader's sweep: mark a deleted creator's snapshots for deletion, and
/// restart any capture or delete that has gone quiet. Starting a workflow that
/// is running changes nothing, so a slow capture is unaffected.
pub async fn reconcile_snapshots(ctx: &WorkerContext) -> anyhow::Result<()> {
    for (snapshot_id, state) in unsettled_snapshots(&ctx.pool).await? {
        let kind = if state == "capturing" {
            super::jobs::JobKind::SnapshotCapture
        } else {
            super::jobs::JobKind::SnapshotDelete
        };
        let req = super::jobs::EnqueueJobRequest::new(kind, &snapshot_id);
        if let Err(error) = super::jobs::store::enqueue_job(&ctx.pool, &req).await {
            tracing::warn!(snapshot_id, error = %error, "hosted snapshot: restart enqueue failed");
        }
    }
    reconcile_pending_metal_r2_uploads(ctx).await?;
    Ok(())
}

/// Mark a deleted creator's snapshots and expired `failed` snapshots for
/// deletion, already overdue, and return every capture or delete that has gone
/// quiet.
async fn unsettled_snapshots(pool: &PgPool) -> anyhow::Result<Vec<(String, String)>> {
    sqlx::query(
        "UPDATE hosted_snapshots
            SET state = 'deleting', updated_at = now() - make_interval(mins => $1)
          WHERE (state IN ('ready', 'failed')
                 AND NOT EXISTS (SELECT 1 FROM users WHERE users.id = hosted_snapshots.created_by))
             OR (state = 'failed'
                 AND updated_at <= now() - make_interval(hours => $2))",
    )
    .bind(STRANDED_AFTER_MINUTES)
    .bind(FAILED_REAP_AFTER_HOURS)
    .execute(pool)
    .await?;
    Ok(sqlx::query_as(
        "SELECT id, state FROM hosted_snapshots
          WHERE state IN ('capturing', 'deleting')
            AND updated_at <= now() - make_interval(mins => $1)",
    )
    .bind(STRANDED_AFTER_MINUTES)
    .fetch_all(pool)
    .await?)
}

/// Organization deletion: wait for captures in progress, then delete every
/// snapshot's objects and row. Part of the environments phase, so it finishes
/// before the organization's row goes; its foreign key has no cascade.
pub async fn delete_organization_snapshots(
    ctx: &WorkerContext,
    organization_id: &str,
) -> anyhow::Result<usize> {
    let deadline = tokio::time::Instant::now() + CAPTURE_SETTLE_LIMIT;
    loop {
        let capturing: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM hosted_snapshots WHERE org_id = $1 AND state = 'capturing'",
        )
        .bind(organization_id)
        .fetch_one(&ctx.pool)
        .await?;
        if capturing == 0 {
            break;
        }
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "organization snapshot captures have not settled"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let snapshots: Vec<String> = sqlx::query_scalar(
        "UPDATE hosted_snapshots SET state = 'deleting', updated_at = now()
          WHERE org_id = $1 RETURNING id",
    )
    .bind(organization_id)
    .fetch_all(&ctx.pool)
    .await?;
    for snapshot_id in &snapshots {
        delete_snapshot(ctx, snapshot_id).await?;
    }
    Ok(snapshots.len())
}
