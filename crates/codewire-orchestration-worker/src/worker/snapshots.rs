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
#[cfg(test)]
mod tests;

use quiesce::{
    CaptureMode, CaptureSourceRow, LiveQuiescer, QuiesceConfig, ResumeGuard, RuntimeLiveQuiescer,
    ask_suspend_with_retry, classify_capture_source, latest_pause_state, wait_for_existing_pause,
    wait_for_fresh_pause,
};

use super::WorkerContext;
use super::activity_authority::EXTERNAL_MUTATION_TIMEOUT;
use super::env_data::{load_backend_row, workspace_pvc_anchor};
use crate::daemon_rpc::DaemonSuspend;
use crate::runtime::{
    CaptureStage, ClearingOpts, ClearingProgress, KeptSnapshot, Placement, RuntimeDriver,
    VolumeMode,
};
use crate::sandbox::snapshots::quantity_bytes;
use crate::sandbox::template::{
    RUNTIME_CLASS_COMMODITY, RUNTIME_CLASS_STANDARD, RUNTIME_PROFILE_STANDARD, runtime_profile_spec,
};

/// The source environment wasn't stopped when the raw snapshot was to be taken.
pub const FAILURE_NOT_STOPPED: &str = "environment_not_stopped";
/// The clearing container failed, so nothing is kept.
pub const FAILURE_CLEARING: &str = "clearing_failed";
/// Any other failure, after its retries.
pub const FAILURE_CAPTURE: &str = "capture_failed";

/// How long the clearing container may take to start and finish.
const CLEARING_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// The rate a Block clearing's timeout plans for, if every range fell back to
/// writes: a third of the 80 GiB worst case measured on Dev (211.4 s to write,
/// 32.5 s to read back, 2026-11-01).
const BLOCK_CLEARING_PLANNED_BYTES_PER_SECOND: u64 = 128 * 1024 * 1024;
/// The longest a Block clearing may wait, inside its activity's 30 minutes.
const BLOCK_CLEARING_TIMEOUT_CAP: Duration = Duration::from_secs(25 * 60);
const CLEARING_POLL: Duration = Duration::from_secs(1);
/// How long one Kubernetes teardown or the kept snapshot may take.
const OBJECT_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// A capture or delete untouched for this long may have no workflow.
const STRANDED_AFTER_MINUTES: i32 = 15;
/// How long organization deletion waits for captures in progress.
const CAPTURE_SETTLE_LIMIT: Duration = Duration::from_secs(10 * 60);

fn require_runtime(ctx: &WorkerContext) -> anyhow::Result<(&dyn RuntimeDriver, Placement)> {
    let runtime = ctx
        .runtime
        .as_deref()
        .context("hosted snapshots require Kubernetes")?;
    Ok((runtime, Placement::new(&ctx.sandbox_cfg.sandbox_namespace)))
}

fn snapshot_class(ctx: &WorkerContext) -> anyhow::Result<&str> {
    let class = ctx.sandbox_cfg.volume_snapshot_class.as_str();
    anyhow::ensure!(!class.is_empty(), "hosted snapshots are not configured");
    Ok(class)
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

/// The clearing layout recorded on a raw snapshot. A Block PVC is always a
/// commodity guest-formatted disk; a Filesystem PVC belonging to a `standard`
/// environment holds `state.raw` and must be cleared with `--standard-vm` so
/// logins inside `state.raw` are never missed (#5602).
fn source_volume_mode(raw_block: bool, runtime_profile: &str) -> VolumeMode {
    if raw_block {
        VolumeMode::Block
    } else if runtime_profile == RUNTIME_PROFILE_STANDARD {
        VolumeMode::StandardVm
    } else {
        VolumeMode::Filesystem
    }
}

/// The RuntimeClass a clearing Pod runs under. `standard` only admits
/// `pod-runtime`, whereas a clearing Pod runs the support image inside a Kata
/// VM so untrusted guest filesystems are never parsed on the host.
fn clearing_runtime_class(profile_runtime_class: &str) -> &str {
    if profile_runtime_class == RUNTIME_CLASS_STANDARD {
        RUNTIME_CLASS_COMMODITY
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
/// capture itself runs under [`EXTERNAL_MUTATION_TIMEOUT`] because the row lock
/// is held throughout; guaranteed resume runs outside that timeout so a slow
/// CSI snapshot can never strand a paused VM.
#[tracing::instrument(level = "debug", skip_all, fields(snapshot_id = %snapshot_id))]
pub async fn capture_raw(ctx: &WorkerContext, snapshot_id: &str) -> anyhow::Result<Option<String>> {
    let runtime = ctx
        .runtime
        .clone()
        .context("hosted snapshots require Kubernetes")?;
    let placement = Placement::new(&ctx.sandbox_cfg.sandbox_namespace);
    let class = snapshot_class(ctx)?.to_owned();
    let quiescer: Arc<dyn LiveQuiescer> = Arc::new(RuntimeLiveQuiescer::new(
        ctx.pool.clone(),
        runtime.clone(),
        ctx.sandbox_cfg.session_secret.clone(),
    ));
    capture_raw_with(
        &ctx.pool,
        runtime.as_ref(),
        quiescer,
        RawCaptureOpts {
            placement: &placement,
            class: &class,
            snapshot_id,
            capture_timeout: EXTERNAL_MUTATION_TIMEOUT,
            quiesce_cfg: QuiesceConfig::default(),
        },
    )
    .await
}

struct QuiesceTarget<'a> {
    namespace: &'a str,
    environment_id: &'a str,
    known_pod_name: &'a str,
}

/// Quiesces a running `standard` source according to `mode`. Returns
/// `Ok(Some(FAILURE_NOT_STOPPED))` when an older running Pod cannot suspend.
async fn quiesce_source(
    quiescer: &dyn LiveQuiescer,
    mode: CaptureMode,
    target: QuiesceTarget<'_>,
    quiesce_cfg: QuiesceConfig,
    resume_guard: &mut ResumeGuard,
    relay_notified: &mut bool,
) -> anyhow::Result<Option<String>> {
    match mode {
        CaptureMode::Stopped => Ok(None),
        CaptureMode::RunningAlreadyPaused { suspended_at } => {
            let pod_name = quiescer
                .resolve_pod_name(
                    target.namespace,
                    target.environment_id,
                    target.known_pod_name,
                )
                .await?;
            wait_for_existing_pause(
                quiescer,
                target.namespace,
                &pod_name,
                suspended_at,
                quiesce_cfg,
            )
            .await?;
            Ok(None)
        }
        CaptureMode::RunningActive => {
            // Notify credential_relay immediately so it observes the held
            // sleep/quiesce lock and does not dial port 7777 during capture.
            quiescer
                .notify_credential_relay(target.environment_id)
                .await;
            *relay_notified = true;
            let pod_name = quiescer
                .resolve_pod_name(
                    target.namespace,
                    target.environment_id,
                    target.known_pod_name,
                )
                .await?;
            let baseline = quiescer
                .read_pause_records(target.namespace, &pod_name)
                .await
                .ok()
                .and_then(|records| latest_pause_state(&records));
            match ask_suspend_with_retry(
                quiescer,
                target.namespace,
                target.environment_id,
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
                    return Ok(Some(FAILURE_NOT_STOPPED.to_owned()));
                }
                DaemonSuspend::NotAccepted => {
                    anyhow::bail!(
                        "sandbox daemon could not suspend for live snapshot; try again shortly"
                    );
                }
            }
            wait_for_fresh_pause(quiescer, target.namespace, &pod_name, baseline, quiesce_cfg)
                .await?;
            Ok(None)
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

/// [`capture_raw`] over its parts, so tests can drive every quiesce, error,
/// timeout, and lock path with fakes against a disposable Postgres database.
async fn capture_raw_with(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    quiescer: Arc<dyn LiveQuiescer>,
    opts: RawCaptureOpts<'_>,
) -> anyhow::Result<Option<String>> {
    let RawCaptureOpts {
        placement,
        class,
        snapshot_id,
        capture_timeout,
        quiesce_cfg,
    } = opts;
    let Some(environment_id) = capturing_source(pool, snapshot_id).await? else {
        return Ok(None);
    };
    // Lock ordering: `sleep_lock` -> `hosted_snapshots` -> `environments`,
    // matching `api::environments::suspend` and `worker::idle_suspend` so
    // concurrent manual/idle suspend or resume can never deadlock with capture.
    let sleep_lock = crate::sleep_lock::lock_environment_sleep(pool, &environment_id)
        .await
        .map_err(|error| anyhow::anyhow!("acquire environment sleep lock: {error}"))?;
    let mut resume_guard = ResumeGuard::disarmed(
        Arc::clone(&quiescer),
        snapshot_id.to_owned(),
        environment_id.clone(),
        quiesce_cfg,
    );
    let mut relay_notified = false;

    let capture_result = tokio::time::timeout(capture_timeout, async {
        let mut tx = pool.begin().await?;
        if lock_capturing(&mut tx, snapshot_id).await?.is_none() {
            return anyhow::Ok(None);
        }
        // NO KEY UPDATE conflicts with every lifecycle write and still lets
        // other connections insert rows that reference the environment, as
        // `ExternalMutationGuard` does.
        let row: Option<CaptureSourceRow> = sqlx::query_as(
            "SELECT state, desired_state, isolation_tier, runtime_profile, suspended_at
               FROM environments WHERE id = $1 FOR NO KEY UPDATE",
        )
        .bind(&environment_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((mode, runtime_profile)) = row.and_then(|row| {
            let mode = classify_capture_source(&row)?;
            Some((mode, row.runtime_profile))
        }) else {
            return Ok(Some(FAILURE_NOT_STOPPED.to_owned()));
        };
        let backend = load_backend_row(pool, &environment_id).await?;
        let source = runtime
            .volume(placement, &workspace_pvc_anchor(&backend))
            .await?;
        let pod_namespace = if backend.namespace.trim().is_empty() {
            placement.namespace.clone()
        } else {
            backend.namespace.clone()
        };
        if let Some(failure_code) = quiesce_source(
            &*quiescer,
            mode,
            QuiesceTarget {
                namespace: &pod_namespace,
                environment_id: &environment_id,
                known_pod_name: &backend.pod_name,
            },
            quiesce_cfg,
            &mut resume_guard,
            &mut relay_notified,
        )
        .await?
        {
            return Ok(Some(failure_code));
        }
        // A confidential source never reaches here (`classify_capture_source`),
        // so a Block source is a commodity one the guest formats, and a
        // standard source is a Filesystem volume holding `state.raw`.
        let source_mode = source_volume_mode(source.raw_block, &runtime_profile);
        runtime
            .snapshot_volume(placement, snapshot_id, &source, source_mode, class)
            .await?;
        // The lock is held until the snapshot exists, so a start, stop,
        // hibernate or destroy can't race the disk under it. Measured at ~1.2 s.
        runtime
            .wait_snapshot(placement, snapshot_id, CaptureStage::Raw, capture_timeout)
            .await?;
        tx.rollback().await?;
        Ok(None)
    })
    .await;

    // Guaranteed resume/thaw runs outside `capture_timeout` and after `tx` has
    // rolled back (or dropped), so the source Sandbox is never left stuck
    // paused on error or timeout.
    let resume_result = resume_guard.resume_now().await;
    sleep_lock.release().await;
    if relay_notified {
        quiescer.notify_credential_relay(&environment_id).await;
    }

    match capture_result {
        Ok(Ok(failure_code)) => {
            resume_result?;
            Ok(failure_code)
        }
        Ok(Err(error)) => {
            if let Err(wake_error) = resume_result {
                tracing::error!(
                    snapshot_id,
                    environment_id,
                    error = %wake_error,
                    "hosted snapshot: failed to resume quiesced VM after capture error"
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
                    "hosted snapshot: failed to resume quiesced VM after capture timeout"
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
    let (runtime, placement) = require_runtime(ctx)?;
    let Some(environment_id) = capturing_source(&ctx.pool, snapshot_id).await? else {
        return Ok(None);
    };
    let restore_size = runtime
        .wait_snapshot(
            &placement,
            snapshot_id,
            CaptureStage::Raw,
            EXTERNAL_MUTATION_TIMEOUT,
        )
        .await?;
    let volume_mode = runtime.raw_snapshot_mode(&placement, snapshot_id).await?;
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
        snapshot_id,
        support_image: cfg.support_image(),
        runtime_class: clearing_runtime_class(&profile.runtime_class_name),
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
        VolumeMode::Filesystem => anyhow::anyhow!("clearing did not finish in time"),
        VolumeMode::Block | VolumeMode::StandardVm => anyhow::anyhow!(
            "clearing a {restore_size} {} restore did not finish within {} s, planned at {} MiB/s of writes beyond {} s",
            volume_mode.as_str(),
            timeout.as_secs(),
            BLOCK_CLEARING_PLANNED_BYTES_PER_SECOND / (1024 * 1024),
            CLEARING_TIMEOUT.as_secs()
        ),
    })?
}

/// A Filesystem clearing touches files only. A Block or StandardVm clearing
/// may overwrite all of its free space when discards/hole-punches don't clear
/// it, so it is given time for that at the planned rate, within the cap. A
/// size that can't be read takes the cap.
fn clearing_timeout(volume_mode: VolumeMode, restore_bytes: Option<u64>) -> Duration {
    match volume_mode {
        VolumeMode::Filesystem => CLEARING_TIMEOUT,
        VolumeMode::Block | VolumeMode::StandardVm => restore_bytes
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
fn log_clearing_report(snapshot_id: &str, volume_mode: VolumeMode, report: Option<&str>) {
    match volume_mode {
        VolumeMode::Filesystem => return,
        VolumeMode::StandardVm => {
            let Some(report) = report else {
                tracing::warn!(
                    snapshot_id,
                    "hosted snapshot: StandardVm clearing left no report"
                );
                return;
            };
            let Some((logins, trees, ms)) = parse_standard_vm_report(report) else {
                tracing::warn!(
                    snapshot_id,
                    "hosted snapshot: StandardVm clearing report was malformed"
                );
                return;
            };
            tracing::info!(
                snapshot_id,
                logins,
                trees,
                ms,
                "hosted snapshot: StandardVm clearing finished"
            );
            return;
        }
        VolumeMode::Block => {}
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
    let (runtime, placement) = require_runtime(ctx)?;
    let class = snapshot_class(ctx)?;
    keep_cleared(&ctx.pool, runtime, &placement, class, snapshot_id).await
}

/// The source environment sizing read when a snapshot completes, so a
/// `standard` snapshot records its billed workspace disk rather than its
/// unbilled PVC hibernate / `oci-pull` headroom (#7157).
#[derive(sqlx::FromRow)]
struct SourceDiskSizingRow {
    runtime_profile: String,
    disk_gb: i32,
}

/// The logical size recorded in `hosted_snapshots.size_bytes` when a capture
/// finishes (#7157). `standard` volumes add unbilled hibernate and `oci-pull`
/// PVC headroom that never sizes guest sparse disks or billing; recording the
/// billed `disk_gb` (clamped to `restore_bytes` if the source grew during
/// clearing) keeps matching-disk restores working without inflating each
/// generation. Non-`standard` profiles keep the CSI `restoreSize`.
fn snapshot_recorded_size_bytes(
    source: Option<&SourceDiskSizingRow>,
    restore_bytes: Option<i64>,
) -> Option<i64> {
    if let Some(source) = source
        && source.runtime_profile == RUNTIME_PROFILE_STANDARD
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
    sqlx::query(
        "UPDATE hosted_snapshots
            SET state = 'ready', size_bytes = $2, updated_at = now()
          WHERE id = $1 AND state = 'capturing'",
    )
    .bind(snapshot_id)
    .bind(size_bytes)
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
    let (runtime, placement) = require_runtime(ctx)?;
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
    let (runtime, placement) = require_runtime(ctx)?;
    runtime
        .delete_capture(
            &placement,
            snapshot_id,
            KeptSnapshot::Delete,
            OBJECT_TIMEOUT,
        )
        .await?;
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
        let started = if state == "capturing" {
            ctx.temporal_trigger
                .trigger_snapshot_capture(&snapshot_id)
                .await
        } else {
            ctx.temporal_trigger
                .trigger_snapshot_delete(&snapshot_id)
                .await
        };
        if let Err(error) = started {
            tracing::warn!(snapshot_id, error = %error, "hosted snapshot: restart failed");
        }
    }
    Ok(())
}

/// Mark a deleted creator's snapshots for deletion, already overdue, and return
/// every capture or delete that has gone quiet.
async fn unsettled_snapshots(pool: &PgPool) -> anyhow::Result<Vec<(String, String)>> {
    sqlx::query(
        "UPDATE hosted_snapshots
            SET state = 'deleting', updated_at = now() - make_interval(mins => $1)
          WHERE state IN ('ready', 'failed')
            AND NOT EXISTS (SELECT 1 FROM users WHERE users.id = hosted_snapshots.created_by)",
    )
    .bind(STRANDED_AFTER_MINUTES)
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
