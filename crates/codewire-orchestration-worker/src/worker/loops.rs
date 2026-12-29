//! Leader-gated background loops — port of `worker/leader.go`,
//! `worker/reconciler.go` (the environment reconciliation half; trial
//! expiry lives in the billing service), and `worker/sandbox_liveness.go`.
//!
//! `WORKER_LOOPS` is the allow-list of loops this worker runs; the
//! orchestration replicas elect a leader among themselves under a
//! dedicated pg advisory lock so only one runs the loops at a time.
//! The `image-cache` loop is the exception: it runs on every replica. The
//! `warm-pool` loop is leader-gated and inert until warm-pool shapes are
//! configured.

use std::sync::Arc;
use std::time::Duration;

use sqlx::{Connection, PgConnection, PgPool, Row};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

mod leadership;
mod release_notice;
pub(crate) mod transient_errors;
pub use leadership::LeaderPass;
pub use leadership::Leadership;

use super::WorkerContext;
use crate::lifecycle::{PgLifecycleStore, RestartCause, Service, StopReason};
use crate::runtime::{Placement, RuntimeDriver, RuntimeProbe};
use crate::worker::activity_authority::{ActivityAuthority, is_authority_lost};

/// The orchestration worker's leadership domain (see module docs).
const ADVISORY_LOCK_ID: i64 = 0x636F646577697265; // "codewire"

const RECONCILER_INTERVAL: Duration = Duration::from_secs(30);
const SANDBOX_LIVENESS_INTERVAL: Duration = Duration::from_secs(5);
/// How long a draining leader waits for its running passes before it
/// releases the lock anyway: longer than a reconciliation pass takes, well
/// inside the 300 s termination grace.
const PASS_DRAIN_BOUND: Duration = Duration::from_secs(60);
const SANDBOX_TRANSITIONAL_LIVENESS_GRACE: Duration = Duration::from_secs(60);
/// Extended transitional grace when a direct cold create has persisted its
/// pre-binding `workspace_pvc_name` before Pod creation (#7674) while waiting
/// up to `SNAPSHOT_PREBIND_MAX_WAIT` (60s) for CSI volume binding. Prevents
/// `sandbox_liveness_loop` from racing `wait_for_snapshot_pvc_bound` at 60s
/// and marking the sandbox `error: sandbox claim missing during creating`,
/// while still failing closed if the create workflow dies before creating the
/// Pod.
const SANDBOX_PVC_PREBIND_LIVENESS_GRACE: Duration = Duration::from_secs(180);
/// A sandbox that stops this soon after reaching `running` waits for the
/// stuck-state sweep instead of restarting at once, so one that can't stay up
/// doesn't restart in a tight loop (#3851).
pub(super) const CRASH_RECOVERY_MIN_RUNNING: Duration = Duration::from_secs(60);
const RECOVERY_ACTIVITY_WINDOW_SECS: i32 = 300; // environmentRecoveryActivityWindow
const PENDING_CREATE_RECOVERY_SECS: i32 = 60;
const DESTROY_WITHOUT_BACKEND_RECOVERY_SECS: i32 = 60;
const INCOMPLETE_EXTERNAL_CLEANUP_STATES: [&str; 3] = ["destroying", "destroyed", "error"];

/// Mirrors `RecoveryJournalKinds`.
const RECOVERY_JOURNAL_KINDS: [&str; 4] =
    ["transition", "checkpoint", "error", "reconcile_request"];

/// Bounded grace period for draining the Temporal worker thread and
/// `leader_loop` after HTTP/gRPC listeners close, well inside the 300 s Pod
/// termination grace period.
pub const BACKGROUND_SHUTDOWN_GRACE: Duration = Duration::from_secs(90);

/// Handles returned by [`start_loops`] and [`start_loops_for_cell`] so callers
/// can share [`Leadership`] and await the leader loop's clean step-down on
/// shutdown.
pub struct StartedLoops {
    pub leadership: Arc<Leadership>,
    pub leader_handle: tokio::task::JoinHandle<()>,
}

/// Result of [`drain_background_workers`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackgroundDrainOutcome {
    pub leader_drained: bool,
    pub temporal_drained: bool,
}

/// Extra bounded wait after cancelling `force_abort` so the Temporal worker
/// thread finishes dropping its runtime before the main Tokio runtime exits.
const TEMPORAL_FORCE_ABORT_JOIN_GRACE: Duration = Duration::from_secs(2);

/// Awaits `leader_handle` and `temporal_handle` concurrently up to `grace` so
/// in-flight Temporal activities and leader advisory-lock step-down finish
/// cleanly before the orchestration process exits.
///
/// If the Temporal worker exceeds `grace`, its `force_abort` token is
/// cancelled and the thread is given a brief bounded window to drop in-flight
/// activities before the main Tokio runtime tears down shared clients.
pub async fn drain_background_workers(
    temporal_handle: Option<crate::temporal::TemporalWorkerHandle>,
    leader_handle: Option<tokio::task::JoinHandle<()>>,
    grace: Duration,
) -> BackgroundDrainOutcome {
    let deadline = tokio::time::Instant::now() + grace;

    let leader_fut = async move {
        let Some(mut handle) = leader_handle else {
            return true;
        };
        match tokio::time::timeout_at(deadline, &mut handle).await {
            Ok(Ok(())) => {
                tracing::info!("leader loop stepped down cleanly");
                true
            }
            Ok(Err(error)) => {
                tracing::warn!(%error, "leader loop task ended with join error during shutdown");
                true
            }
            Err(_) => {
                tracing::warn!(
                    grace = ?grace,
                    "leader loop did not finish within shutdown grace; aborting"
                );
                handle.abort();
                false
            }
        }
    };

    let temporal_fut = async move {
        let Some(handle) = temporal_handle else {
            return true;
        };
        let (thread_handle, force_abort) = handle.into_parts();
        let mut join = tokio::task::spawn_blocking(move || thread_handle.join());
        match tokio::time::timeout_at(deadline, &mut join).await {
            Ok(Ok(Ok(()))) => {
                tracing::info!("temporal worker drained cleanly");
                true
            }
            Ok(Ok(Err(_panic))) => {
                tracing::warn!("temporal worker thread panicked during shutdown");
                true
            }
            Ok(Err(error)) => {
                tracing::warn!(%error, "temporal worker join task failed during shutdown");
                true
            }
            Err(_) => {
                tracing::warn!(
                    grace = ?grace,
                    "temporal worker did not finish within shutdown grace; aborting in-flight activities"
                );
                force_abort.cancel();
                match tokio::time::timeout(TEMPORAL_FORCE_ABORT_JOIN_GRACE, &mut join).await {
                    Ok(Ok(Ok(()))) => {
                        tracing::info!("temporal worker thread exited after force abort");
                    }
                    Ok(Ok(Err(_panic))) => {
                        tracing::warn!("temporal worker thread panicked during force abort");
                    }
                    Ok(Err(error)) => {
                        tracing::warn!(%error, "temporal worker join task failed after force abort");
                    }
                    Err(_) => {
                        tracing::warn!(
                            grace = ?TEMPORAL_FORCE_ABORT_JOIN_GRACE,
                            "temporal worker thread did not exit after force abort; exiting"
                        );
                    }
                }
                false
            }
        }
    };

    let (leader_drained, temporal_drained) = tokio::join!(leader_fut, temporal_fut);
    BackgroundDrainOutcome {
        leader_drained,
        temporal_drained,
    }
}

/// Launches the requested loops for a primary control-plane process.
pub fn start_loops(
    ctx: Arc<WorkerContext>,
    database_url: String,
    loops: &[String],
    draining: CancellationToken,
) -> Option<StartedLoops> {
    start_loops_for_cell(
        ctx,
        database_url,
        ADVISORY_LOCK_ID,
        codewire_orchestration_core::cell_control::CellRole::Primary,
        loops,
        draining,
    )
}

/// Launches the requested loops scoped to a specific cell role and leader DB.
///
/// In [`CellRole::Execution`] mode, leader election runs against the local
/// `cell-pool-db` using the cell-scoped `advisory_lock_id`, and global EU-only
/// loops (`env-reconciler`, `sandbox-liveness`, `billing-session`,
/// `credential-relay`, `abandoned-leases`, `audit-log`, `automations`) are
/// disabled.
pub fn start_loops_for_cell(
    ctx: Arc<WorkerContext>,
    leader_database_url: String,
    advisory_lock_id: i64,
    cell_role: codewire_orchestration_core::cell_control::CellRole,
    loops: &[String],
    draining: CancellationToken,
) -> Option<StartedLoops> {
    use codewire_orchestration_core::cell_control::{CellRole, EXECUTION_CELL_ALLOWED_LOOPS};

    let effective_loops: Vec<String> = match cell_role {
        CellRole::Primary => loops.to_vec(),
        CellRole::Execution => {
            let mut allowed = Vec::new();
            for name in loops {
                if EXECUTION_CELL_ALLOWED_LOOPS.contains(&name.as_str()) {
                    allowed.push(name.clone());
                } else {
                    tracing::info!(
                        loop_name = name,
                        cell_id = %ctx.cell_id,
                        "worker: disabling EU-only loop in execution-cell mode"
                    );
                }
            }
            allowed
        }
    };

    if effective_loops.is_empty() {
        return None;
    }
    let leadership = Arc::new(Leadership::default());
    let leader_notify = Arc::new(Notify::new());

    let leader_handle = {
        let leadership = leadership.clone();
        let leader_notify = leader_notify.clone();
        tokio::spawn(async move {
            leader_loop(
                &leader_database_url,
                advisory_lock_id,
                leadership,
                leader_notify,
                draining,
            )
            .await;
        })
    };

    for name in &effective_loops {
        match name.as_str() {
            "env-reconciler" => {
                // Program #2238 B1: shadow-record claim-time workspace
                // bindings and first PVC UIDs as their own leader task, off
                // the reconciler's cadence and with their own time budget.
                // Nothing reads the records yet.
                let backfill_ctx = ctx.clone();
                let backfill_leader = leadership.clone();
                tokio::spawn(async move {
                    super::workspace_binding::workspace_binding_backfill_loop(
                        backfill_ctx,
                        backfill_leader,
                    )
                    .await;
                });
                let ctx = ctx.clone();
                let leadership = leadership.clone();
                let leader_notify = leader_notify.clone();
                tokio::spawn(async move {
                    reconciler_loop(ctx, leadership, leader_notify).await;
                });
            }
            "sandbox-liveness" => {
                let ctx = ctx.clone();
                let leadership = leadership.clone();
                tokio::spawn(async move {
                    sandbox_liveness_loop(ctx, leadership).await;
                });
            }
            // Sandbox billing-session lifecycle controller (port of
            // `internal/billing/sessions`).
            "billing-session" => {
                let ctx = ctx.clone();
                let leadership = leadership.clone();
                // Mirrors the retired Go composition-root default:
                // firstNonEmpty(BillingControllerNamespace, SandboxNamespace).
                let namespace = ctx.sandbox_cfg.sandbox_namespace.clone();
                tokio::spawn(async move {
                    super::billing_sessions::billing_session_loop(ctx, leadership, namespace).await;
                });
            }
            // Program #2238 C2: shared identity-free warm pools. Inert, with no
            // Kubernetes access at all, until SANDBOX_WARM_POOL_SHAPES names a
            // shape.
            "warm-pool" => {
                let ctx = ctx.clone();
                let leadership = leadership.clone();
                tokio::spawn(async move {
                    super::warm_pool::warm_pool_loop(ctx, leadership).await;
                });
            }
            // Design §4: the credential relay pulls every bound daemon's
            // bridge to the broker. Leader-gated, so one relay serves each
            // environment; inert without the platform credential runtime.
            "credential-relay" => {
                let ctx = ctx.clone();
                let leadership = leadership.clone();
                tokio::spawn(async move {
                    super::credential_relay::credential_relay_loop(ctx, leadership).await;
                });
            }
            // #4518: driven in main.rs with API journals under the returned Leadership.
            "abandoned-leases" => {}
            // #6189: the Sandbox audit log's partitions, flush and expiry.
            "audit-log" => {
                let ctx = ctx.clone();
                let leadership = leadership.clone();
                tokio::spawn(async move {
                    audit_log_loop(ctx, leadership).await;
                });
            }
            // #6750: driven in main.rs with ApiState under the returned Leadership.
            "automations" => {}
            // Not leader-gated: every orchestration Pod adds the image set it
            // renders, so a rolling deploy's new Pods warm their release
            // before the old leader steps down.
            "image-cache" => {
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    super::image_cache::image_cache_loop(ctx).await;
                });
            }
            other => {
                tracing::warn!(name = other, "worker: unknown loop name, ignoring");
            }
        }
    }
    tracing::info!(
        count = effective_loops.len(),
        cell_role = cell_role.as_str(),
        cell_id = %ctx.cell_id,
        "worker loops started"
    );
    Some(StartedLoops {
        leadership,
        leader_handle,
    })
}

/// How often finished audit folds and sessions move into the events.
const AUDIT_FLUSH_INTERVAL: Duration = Duration::from_secs(60);
/// How often audit partitions are made ahead and old events expire.
const AUDIT_EXPIRE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// The leader's upkeep of the Sandbox audit log (#6189).
pub(crate) async fn audit_log_loop(ctx: Arc<WorkerContext>, leadership: Arc<Leadership>) {
    if let Err(error) = crate::audit::store::ensure_partitions(&ctx.pool).await {
        tracing::warn!(%error, "audit log: making partitions failed");
    }
    let mut flush = tokio::time::interval(AUDIT_FLUSH_INTERVAL);
    let mut expire = tokio::time::interval(AUDIT_EXPIRE_INTERVAL);
    loop {
        tokio::select! {
            _ = flush.tick() => {
                let Some(_pass) = leadership.pass() else { continue };
                if let Err(error) = crate::audit::store::flush(&ctx.pool, crate::lease_owner::INCARNATION_GRACE).await {
                    tracing::warn!(%error, "audit log: flush failed");
                }
            }
            _ = expire.tick() => {
                let Some(_pass) = leadership.pass() else { continue };
                if let Err(error) = crate::audit::store::ensure_partitions(&ctx.pool).await {
                    tracing::warn!(%error, "audit log: making partitions failed");
                }
                if let Err(error) = crate::audit::store::expire(&ctx.pool, crate::audit::RETENTION).await {
                    tracing::warn!(%error, "audit log: expiry failed");
                }
            }
        }
    }
}

/// Interval between leader primary-health heartbeats.
const LEADER_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);

/// Upper bound on leader connect, lock-acquire, and `NOT pg_is_in_recovery()`
/// heartbeats so an unplanned CNPG primary crash cannot hold leadership for
/// the OS TCP retransmission timeout (13-15m).
const LEADER_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(5);

/// Mirrors `runLeaderLoop`/`holdLock`: a dedicated connection holds
/// pg_try_advisory_lock; lost connection = lost leadership. Draining (#4426)
/// gives leadership up for good: no new pass starts, the running ones finish
/// (within [`PASS_DRAIN_BOUND`]), and the lock is released with a notice the
/// standbys wait on, so the next replica leads at once (#6099) while this one
/// finishes its open streams.
async fn leader_loop(
    database_url: &str,
    advisory_lock_id: i64,
    leadership: Arc<Leadership>,
    leader_notify: Arc<Notify>,
    draining: CancellationToken,
) {
    let mut notice = None;
    while !draining.is_cancelled() {
        if notice.is_none() {
            notice = release_notice::subscribe(database_url).await;
        }
        let mut conn = match tokio::select! {
            biased;
            () = draining.cancelled() => return,
            res = tokio::time::timeout(
                LEADER_HEARTBEAT_TIMEOUT,
                PgConnection::connect(database_url),
            ) => res,
        } {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                tracing::error!(error = %e, "leader: failed to acquire connection");
                drained_during(&draining, Duration::from_secs(5)).await;
                continue;
            }
            Err(_) => {
                tracing::error!(
                    timeout = ?LEADER_HEARTBEAT_TIMEOUT,
                    "leader: timed out acquiring connection"
                );
                drained_during(&draining, Duration::from_secs(5)).await;
                continue;
            }
        };

        let acquired: bool = match tokio::select! {
            biased;
            () = draining.cancelled() => return,
            res = tokio::time::timeout(
                LEADER_HEARTBEAT_TIMEOUT,
                sqlx::query_scalar(
                    "SELECT CASE WHEN pg_is_in_recovery() THEN FALSE ELSE pg_try_advisory_lock($1) END",
                )
                .bind(advisory_lock_id)
                .fetch_one(&mut conn),
            ) => res,
        } {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                tracing::error!(error = %e, "leader: failed to acquire advisory lock");
                drop(conn);
                drained_during(&draining, Duration::from_secs(2)).await;
                continue;
            }
            Err(_) => {
                tracing::error!(
                    timeout = ?LEADER_HEARTBEAT_TIMEOUT,
                    "leader: timed out acquiring advisory lock"
                );
                drop(conn);
                drained_during(&draining, Duration::from_secs(2)).await;
                continue;
            }
        };

        if !acquired {
            tracing::debug!("leader: lock held by another instance, waiting for its release");
            release_notice::wait(&mut notice, &draining, Duration::from_secs(5)).await;
            continue;
        }

        notice = None;
        let published_leader = configured_leader_endpoint();
        if let Some((pod_ip, internal_port)) = &published_leader
            && let Err(e) = publish_leader_endpoint(&mut conn, pod_ip, *internal_port).await
        {
            tracing::warn!(error = %e, "leader: publishing leader endpoint failed");
        }
        tracing::info!("leader: acquired leadership");
        leadership.acquired();
        leader_notify.notify_waiters();

        if hold_leadership(&mut conn, &draining).await {
            if !leadership.step_down(PASS_DRAIN_BOUND).await {
                tracing::warn!(
                    bound = ?PASS_DRAIN_BOUND,
                    "leader: a pass still runs at the drain bound; releasing leadership"
                );
            }
            if let Some((pod_ip, _)) = &published_leader
                && let Err(e) = tokio::time::timeout(
                    Duration::from_secs(5),
                    clear_leader_endpoint(&mut conn, pod_ip),
                )
                .await
            {
                tracing::warn!(error = %e, "leader: clearing leader endpoint timed out");
            }
            match tokio::time::timeout(
                Duration::from_secs(5),
                release_notice::release(&mut conn, advisory_lock_id),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::warn!(error = %e, "leader: announcing the release failed"),
                Err(_) => tracing::warn!("leader: announcing the release timed out"),
            }
            // Closing the session releases the lock if the release above
            // failed; a close that stalls is abandoned, and dropping the
            // connection closes its socket.
            match tokio::time::timeout(Duration::from_secs(5), conn.close()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "leader: closing the lock connection failed")
                }
                Err(_) => tracing::warn!("leader: closing the lock connection timed out"),
            }
            tracing::info!("leader: draining, released leadership");
            return;
        }
        leadership.lost();
        drop(conn);
        tracing::warn!("leader: connection lost, will retry");
        drained_during(&draining, Duration::from_secs(2)).await;
    }
}

/// Holds the lock with bounded primary-health heartbeats until the connection
/// fails, stalls, or enters standby recovery (false), or draining starts (true).
async fn hold_leadership(conn: &mut PgConnection, draining: &CancellationToken) -> bool {
    hold_leadership_with_probe(
        conn,
        draining,
        LEADER_HEARTBEAT_INTERVAL,
        LEADER_HEARTBEAT_TIMEOUT,
        |conn| {
            Box::pin(async move {
                sqlx::query_scalar::<_, bool>("SELECT NOT pg_is_in_recovery()")
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| e.to_string())
            })
        },
    )
    .await
}

async fn hold_leadership_with_probe<C, F>(
    conn: &mut C,
    draining: &CancellationToken,
    heartbeat_interval: Duration,
    heartbeat_timeout: Duration,
    mut is_primary: F,
) -> bool
where
    F: for<'a> FnMut(
        &'a mut C,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<bool, String>> + Send + 'a>,
    >,
{
    loop {
        if drained_during(draining, heartbeat_interval).await {
            return true;
        }
        let outcome = tokio::select! {
            biased;
            () = draining.cancelled() => return true,
            res = tokio::time::timeout(heartbeat_timeout, is_primary(conn)) => res,
        };
        match outcome {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => {
                tracing::error!(
                    "leader: postgres connection is in recovery (standby); relinquishing leadership"
                );
                return false;
            }
            Ok(Err(error)) => {
                tracing::error!(%error, "leader: connection health check failed");
                return false;
            }
            Err(_) => {
                tracing::error!(
                    timeout = ?heartbeat_timeout,
                    "leader: connection health check timed out; relinquishing leadership"
                );
                return false;
            }
        }
    }
}

fn configured_leader_endpoint() -> Option<(String, i32)> {
    let ip_raw = std::env::var("POD_IP").ok()?;
    let ip: std::net::IpAddr = ip_raw.trim().parse().ok()?;
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    let port: u16 = std::env::var("ORCHESTRATION_INTERNAL_TLS_PORT")
        .ok()
        .and_then(|raw| raw.trim().parse().ok())
        .filter(|&p| p > 0)
        .unwrap_or(8088);
    Some((ip.to_string(), i32::from(port)))
}

async fn publish_leader_endpoint(
    conn: &mut PgConnection,
    pod_ip: &str,
    internal_port: i32,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO orchestration_leader (singleton, pod_ip, internal_port, updated_at)
         VALUES (TRUE, $1, $2, NOW())
         ON CONFLICT (singleton) DO UPDATE
            SET pod_ip = EXCLUDED.pod_ip,
                internal_port = EXCLUDED.internal_port,
                updated_at = NOW()",
    )
    .bind(pod_ip)
    .bind(internal_port)
    .execute(conn)
    .await?;
    Ok(())
}

async fn clear_leader_endpoint(conn: &mut PgConnection, pod_ip: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM orchestration_leader WHERE singleton = TRUE AND pod_ip = $1")
        .bind(pod_ip)
        .execute(conn)
        .await?;
    Ok(())
}

/// Sleeps for `period` unless draining starts first; true when it has.
async fn drained_during(draining: &CancellationToken, period: Duration) -> bool {
    tokio::select! {
        () = draining.cancelled() => true,
        () = tokio::time::sleep(period) => false,
    }
}

/// Mirrors `StartReconciler`'s tick loop: startup recovery once per
/// leadership acquisition, then the reconciliation cycle every 30s.
async fn reconciler_loop(
    ctx: Arc<WorkerContext>,
    leadership: Arc<Leadership>,
    leader_notify: Arc<Notify>,
) {
    let mut ticker = tokio::time::interval(RECONCILER_INTERVAL);
    ticker.tick().await; // align with Go's NewTicker (first fire after interval)
    let mut startup_recovery_observed = false;
    loop {
        tokio::select! {
            _ = leader_notify.notified() => {
                if let Some(_pass) = leadership.pass() {
                    recover_on_startup(&ctx).await;
                    startup_recovery_observed = true;
                }
            }
            _ = ticker.tick() => {
                if let Some(_pass) = leadership.pass() {
                    // Notify does not retain a permit when leadership is won
                    // before this task begins waiting. The first leader tick
                    // is therefore the fallback that makes startup recovery,
                    // including CPV authorization migration, deterministic.
                    if !startup_recovery_observed {
                        recover_on_startup(&ctx).await;
                        startup_recovery_observed = true;
                    }
                    run_reconciliation(&ctx).await;
                } else {
                    startup_recovery_observed = false;
                }
            }
        }
    }
}

async fn run_reconciliation(ctx: &WorkerContext) {
    tracing::debug!("reconciler: running reconciliation cycle");
    reconcile_pending_organization_deletions(ctx).await;
    reconcile_pending_account_deletions(ctx).await;
    super::unverified_purge::purge_unverified_signups(ctx).await;
    evict_expired_environments(ctx).await;
    stop_credit_exhausted_environments(ctx).await;
    super::budget_stop::stop_budget_exceeded_environments(ctx).await;
    stop_suspended_environments(ctx).await;
    super::systemd_stop::stop_refused_systemd_workspaces(ctx).await;
    super::idle_stop::stop_idle_environments(ctx).await;
    super::idle_suspend::suspend_idle_environments(ctx).await;
    super::idle_hibernate::hibernate_idle_environments(ctx).await;
    super::identity_mints::delete_expired_identity_mints(ctx).await;
    process_graced_deletions(ctx).await;
    warn_expiring_environments(ctx).await;
    reconcile_incomplete_external_cleanup(ctx).await;
    recover_pending_creates(ctx).await;
    reconcile_stuck_environments(ctx).await;
    transient_errors::clear_stale_transient_scheduling_errors(ctx).await;
    if let Err(error) = super::snapshots::reconcile_snapshots(ctx).await {
        tracing::warn!(error = %error, "reconciler: hosted snapshot reconcile failed");
    }
    if let Err(error) = super::checkpoints::reconcile_checkpoints(ctx).await {
        tracing::warn!(error = %error, "reconciler: hosted checkpoint reconcile failed");
    }
    if let Err(error) = super::forks::reconcile_fork_captures(ctx).await {
        tracing::warn!(error = %error, "reconciler: hosted fork capture reconcile failed");
    }
    if let Err(error) = super::jobs::reconciler::reconcile_orchestration_jobs(ctx).await {
        tracing::warn!(error = %error, "reconciler: orchestration_jobs reconcile failed");
    }
    // Trial expiry checks stay with the Go reconciler until the
    // billing-usage port (billing concern, not orchestration).
}

/// Mirrors `evictExpiredEnvironments`.
async fn evict_expired_environments(ctx: &WorkerContext) {
    let svc = Service::<PgLifecycleStore>::for_pool(ctx.pool.clone());
    let ids: Vec<(String,)> = match sqlx::query_as(
        r#"SELECT id FROM environments
           WHERE shutdown_at < NOW()
           AND state NOT IN ('destroyed', 'destroying', 'error')
           AND NOT protected"#,
    )
    .fetch_all(&ctx.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "reconciler: query expired environments");
            return;
        }
    };

    for (id,) in ids {
        tracing::info!(
            environment_id = id,
            "reconciler: evicting expired environment"
        );
        if let Err(e) = sqlx::query(
            "UPDATE browser_sessions \
                SET ended_at = COALESCE(ended_at, NOW()), \
                    end_reason = COALESCE(end_reason, 'timed_out') \
              WHERE environment_id = $1",
        )
        .bind(&id)
        .execute(&ctx.pool)
        .await
        {
            tracing::warn!(
                environment_id = id,
                error = %e,
                "reconciler: mark browser session timed_out for expired environment"
            );
        }
        if let Err(e) = svc.set_desired_state(&id, "destroyed").await {
            tracing::error!(environment_id = id, error = %e, "reconciler: set desired_state=destroyed for expired environment");
            continue;
        }
        if let Err(e) = enqueue_environment_reconcile(ctx, &id, false, "ttl eviction").await {
            tracing::error!(environment_id = id, error = %e, "reconciler: failed to enqueue reconcile for expired environment");
        }
    }
}

/// Stops the running sandboxes of organizations that have had no compute
/// credit, and no way to get it, for 24 hours (#3381). Storage is kept.
async fn stop_credit_exhausted_environments(ctx: &WorkerContext) {
    let svc = Service::<PgLifecycleStore>::for_pool(ctx.pool.clone());
    let ids = match super::credit_stop::credit_exhausted_environment_ids(
        &ctx.pool,
        ctx.credit_enforcement,
    )
    .await
    {
        Ok(ids) => ids,
        Err(e) => {
            tracing::error!(error = %e, "reconciler: query credit-exhausted environments");
            return;
        }
    };
    for id in ids {
        tracing::info!(
            environment_id = id,
            "reconciler: stopping a sandbox whose organization ran out of credit"
        );
        if let Err(e) = svc.request_stop(&id, StopReason::Credit).await {
            tracing::error!(environment_id = id, error = %e, "reconciler: set desired_state=stopped for credit exhaustion");
            continue;
        }
        if let Err(e) = enqueue_environment_reconcile(ctx, &id, false, "credit exhausted").await {
            tracing::error!(environment_id = id, error = %e, "reconciler: failed to enqueue reconcile for credit exhaustion");
        }
    }
}

/// Stops the running sandboxes of suspended organizations (#3297). Storage is
/// kept.
async fn stop_suspended_environments(ctx: &WorkerContext) {
    let svc = Service::<PgLifecycleStore>::for_pool(ctx.pool.clone());
    let ids = match super::suspension_stop::suspended_environment_ids(&ctx.pool).await {
        Ok(ids) => ids,
        Err(e) => {
            tracing::error!(error = %e, "reconciler: query suspended environments");
            return;
        }
    };
    for id in ids {
        tracing::info!(
            environment_id = id,
            "reconciler: stopping a sandbox whose organization is suspended"
        );
        if let Err(e) = svc.request_stop(&id, StopReason::Suspended).await {
            tracing::error!(environment_id = id, error = %e, "reconciler: set desired_state=stopped for suspension");
            continue;
        }
        if let Err(e) =
            enqueue_environment_reconcile(ctx, &id, false, "organization suspended").await
        {
            tracing::error!(environment_id = id, error = %e, "reconciler: failed to enqueue reconcile for suspension");
        }
    }
}

/// Mirrors `processGracedDeletions`.
async fn process_graced_deletions(ctx: &WorkerContext) {
    let svc = Service::<PgLifecycleStore>::for_pool(ctx.pool.clone());
    let ids: Vec<(String,)> = match sqlx::query_as(
        r#"SELECT id FROM environments
           WHERE deletion_grace_until IS NOT NULL
           AND deletion_grace_until < NOW()
           AND desired_state != 'destroyed'
           AND state NOT IN ('destroyed', 'destroying')
           AND NOT protected"#,
    )
    .fetch_all(&ctx.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "reconciler: query graced deletions");
            return;
        }
    };

    for (id,) in ids {
        tracing::info!(
            environment_id = id,
            "reconciler: grace period expired, destroying environment"
        );
        if let Err(e) = svc.clear_deletion_grace(&id).await {
            tracing::error!(environment_id = id, error = %e, "reconciler: clear deletion grace for expired request");
            continue;
        }
        if let Err(e) = svc.set_desired_state(&id, "destroyed").await {
            tracing::error!(environment_id = id, error = %e, "reconciler: set desired_state=destroyed for graced deletion");
            continue;
        }
        if let Err(e) = enqueue_environment_reconcile(ctx, &id, false, "grace period expired").await
        {
            tracing::error!(environment_id = id, error = %e, "reconciler: failed to enqueue reconcile for graced deletion");
        }
    }
}

/// Mirrors `warnExpiringEnvironments`.
async fn warn_expiring_environments(ctx: &WorkerContext) {
    let svc = Service::<PgLifecycleStore>::for_pool(ctx.pool.clone());
    let ids: Vec<(String,)> = match sqlx::query_as(
        r#"SELECT id FROM environments
           WHERE shutdown_at IS NOT NULL
           AND shutdown_at BETWEEN NOW() AND NOW() + INTERVAL '5 minutes'
           AND state = 'running'
           AND NOT protected
           AND ttl_warning_sent_at IS NULL"#,
    )
    .fetch_all(&ctx.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "reconciler: query expiring environments");
            return;
        }
    };

    for (id,) in ids {
        tracing::info!(environment_id = id, "reconciler: environment expiring soon");
        if let Err(e) = svc.mark_ttl_warning_sent(&id).await {
            tracing::error!(environment_id = id, error = %e, "reconciler: mark ttl warning sent");
        }
    }
}

/// Re-signal environments that accepted create but stayed pending long
/// enough that the primary SignalWithStart path may have been lost or
/// delayed. The create activity is idempotent, so duplicate signals are
/// safer than leaving a user-visible env in pending until the general
/// 5-minute stuck-state recovery window.
async fn recover_pending_creates(ctx: &WorkerContext) {
    let ids: Vec<(String,)> = match sqlx::query_as(
        r#"SELECT id
             FROM environments
            WHERE state = 'pending'
              AND desired_state = 'started'
              AND state_changed_at < NOW() - ($1 * INTERVAL '1 second')
              AND NOT EXISTS (
                  SELECT 1 FROM environment_fork_captures f
                   WHERE f.target_environment_id = environments.id
                     AND f.state = 'capturing'
              )"#,
    )
    .bind(PENDING_CREATE_RECOVERY_SECS)
    .fetch_all(&ctx.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "reconciler: query pending create environments");
            return;
        }
    };

    for (id,) in ids {
        if let Err(e) = enqueue_environment_create(ctx, &id, "pending-create recovery").await {
            tracing::error!(environment_id = id, error = %e, "reconciler: enqueue pending create failed");
        }
    }
}

/// Retry every destroy whose external absence proof is still missing. This
/// includes historical `destroyed` rows: state alone is not provider absence
/// evidence. Provider failures record `error` without clearing destroyed
/// intent, so those rows must also return to the canonical Temporal workflow,
/// which re-enumerates retained backend/session namespaces before writing the
/// marker.
async fn reconcile_incomplete_external_cleanup(ctx: &WorkerContext) {
    let states: Vec<String> = INCOMPLETE_EXTERNAL_CLEANUP_STATES
        .iter()
        .map(|state| (*state).to_string())
        .collect();
    let ids: Vec<(String,)> = match sqlx::query_as(
        r#"SELECT e.id
             FROM environments e
            WHERE e.state = ANY($1)
              AND e.desired_state = 'destroyed'
              AND e.external_cleanup_completed_at IS NULL
              AND e.state_changed_at < NOW() - ($2 * INTERVAL '1 second')"#,
    )
    .bind(&states)
    .bind(DESTROY_WITHOUT_BACKEND_RECOVERY_SECS)
    .fetch_all(&ctx.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "reconciler: query incomplete external cleanup");
            return;
        }
    };

    if ids.is_empty() {
        return;
    }

    for (id,) in ids {
        tracing::info!(
            environment_id = id,
            "reconciler: retrying incomplete external cleanup"
        );
        if let Err(e) =
            enqueue_environment_reconcile(ctx, &id, true, "external-cleanup recovery").await
        {
            tracing::error!(environment_id = id, error = %e, "reconciler: enqueue external cleanup failed");
        }
    }
}

/// The environments not in their desired state and quiet for the recovery
/// window. A running Sandbox whose desired state is `started` is swept on
/// purpose: its reconcile re-checks the workspace bootstrap and recovers a
/// stale one (a republished selection, new managed clients, a new
/// generation), and nothing else asks for that on a running Sandbox. Its
/// SSH access check logs in as the access probe, which idle stop doesn't
/// count as use (#3384). A suspended one waits for its wake: that login
/// would wake it (#5529). Each comes with the reason its trigger records.
pub(super) async fn stuck_environment_ids(
    pool: &PgPool,
) -> sqlx::Result<Vec<(String, &'static str)>> {
    let kinds: Vec<String> = RECOVERY_JOURNAL_KINDS
        .iter()
        .map(|s| s.to_string())
        .collect();
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        r#"SELECT e.id, e.state, e.desired_state
             FROM environments e
             LEFT JOIN LATERAL (
               SELECT MAX(created_at) AS last_activity_at
                 FROM environment_lifecycle_journal
                WHERE environment_id = e.id
                  AND kind = ANY($1)
             ) log_activity ON true
            WHERE e.state != e.desired_state
              AND GREATEST(e.state_changed_at, COALESCE(log_activity.last_activity_at, e.state_changed_at)) < NOW() - ($2 * INTERVAL '1 second')
              AND e.state NOT IN ('destroyed', 'build_failed')
              AND (e.state != 'error' OR e.retry_count < 3)
              AND COALESCE(e.error_code, '') != 'sandbox_replacement_fuse'
              AND NOT (e.state = 'running' AND e.desired_state = 'started'
                       AND e.suspended_at IS NOT NULL)
              AND NOT EXISTS (
                  SELECT 1 FROM environment_fork_captures f
                   WHERE f.target_environment_id = e.id
                     AND f.state = 'capturing'
              )"#,
    )
    .bind(&kinds)
    .bind(RECOVERY_ACTIVITY_WINDOW_SECS)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, state, desired_state)| (id, sweep_reason(&state, &desired_state)))
        .collect())
}

/// A running Sandbox is swept for its bootstrap check, not because it is
/// stuck (#5913): its logs say so.
fn sweep_reason(state: &str, desired_state: &str) -> &'static str {
    if state == "running" && desired_state == "started" {
        "running bootstrap check"
    } else {
        "stuck-state recovery"
    }
}

/// Mirrors `reconcileStuckEnvironments`.
async fn reconcile_stuck_environments(ctx: &WorkerContext) {
    let ids = match stuck_environment_ids(&ctx.pool).await {
        Ok(ids) => ids,
        Err(e) => {
            tracing::error!(error = %e, "reconciler: query stuck environments");
            return;
        }
    };

    for (id, reason) in ids {
        if let Err(e) = enqueue_environment_reconcile(ctx, &id, false, reason).await {
            tracing::error!(environment_id = id, error = %e, "reconciler: enqueue stuck environment reconcile failed");
        }
    }
}

/// Mirrors `recoverOnStartup` + `recoverInterruptedEnvironments`.
async fn recover_on_startup(ctx: &WorkerContext) {
    reconcile_pending_organization_deletions(ctx).await;
    reconcile_pending_account_deletions(ctx).await;

    let kinds: Vec<String> = RECOVERY_JOURNAL_KINDS
        .iter()
        .map(|s| s.to_string())
        .collect();
    let rows: Vec<(String, String)> = match sqlx::query_as(
        r#"SELECT e.id, e.state
             FROM environments e
             LEFT JOIN LATERAL (
               SELECT MAX(created_at) AS last_activity_at
                 FROM environment_lifecycle_journal
                WHERE environment_id = e.id
                  AND kind = ANY($1)
             ) log_activity ON true
            WHERE e.state IN ('creating', 'starting', 'stopping', 'destroying')
              AND (
                log_activity.last_activity_at IS NULL OR
                log_activity.last_activity_at < NOW() - ($2 * INTERVAL '1 second')
              )"#,
    )
    .bind(&kinds)
    .bind(RECOVERY_ACTIVITY_WINDOW_SECS)
    .fetch_all(&ctx.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "reconciler: startup recovery query interrupted environments");
            return;
        }
    };

    let mut recovered = 0;
    for (id, state) in rows {
        if let Err(e) = enqueue_environment_reconcile(ctx, &id, true, "startup recovery").await {
            tracing::error!(environment_id = id, state, error = %e, "reconciler: startup recovery enqueue failed");
            continue;
        }
        recovered += 1;
    }
    if recovered > 0 {
        tracing::info!(recovered, "reconciler: startup recovery complete");
    } else {
        tracing::debug!("reconciler: startup recovery — no interrupted environments found");
    }
}

/// Recover the transactionally committed organization-deletion outbox. A
/// start attempt is recorded before Temporal is contacted, and the operation
/// is acknowledged only after the deterministic workflow start succeeds.
/// `UseExisting` in the trigger closes the crash window between those events.
async fn reconcile_pending_organization_deletions(ctx: &WorkerContext) {
    use codewire_server_core::org_deletion::{
        mark_organization_deletion_started, pending_organization_deletion_operations,
        record_organization_deletion_start_attempt,
    };

    let operations = match pending_organization_deletion_operations(&ctx.pool, 100).await {
        Ok(operations) => operations,
        Err(error) => {
            tracing::error!(error = %error, "reconciler: query pending organization deletions");
            return;
        }
    };

    for operation in operations {
        if let Err(error) = record_organization_deletion_start_attempt(
            &ctx.pool,
            &operation.id,
            operation.generation,
        )
        .await
        {
            tracing::warn!(
                operation_id = operation.id,
                organization_id = operation.organization_id,
                generation = operation.generation,
                error = %error,
                "reconciler: organization deletion start attempt was not recorded"
            );
            continue;
        }

        if let Some(temporal_trigger) = ctx.temporal_trigger.as_deref() {
            let input = super::organization_deletion::OrganizationDeletionWorkflowInput {
                operation_id: operation.id.clone(),
                organization_id: operation.organization_id.clone(),
                generation: operation.generation,
            };
            if let Err(error) = temporal_trigger.trigger_organization_deletion(input).await {
                tracing::warn!(
                    operation_id = operation.id,
                    organization_id = operation.organization_id,
                    generation = operation.generation,
                    error = %error,
                    "reconciler: organization deletion workflow start remains pending"
                );
                continue;
            }
        } else {
            let req = super::jobs::EnqueueJobRequest::new(
                super::jobs::JobKind::OrganizationDeletion,
                &operation.id,
            )
            .with_generation(operation.generation)
            .with_payload_field("operation_id", serde_json::json!(operation.id))
            .with_payload_field(
                "organization_id",
                serde_json::json!(operation.organization_id),
            )
            .with_payload_field("generation", serde_json::json!(operation.generation));
            if let Err(error) = super::jobs::store::enqueue_job(&ctx.pool, &req).await {
                tracing::warn!(
                    operation_id = operation.id,
                    organization_id = operation.organization_id,
                    generation = operation.generation,
                    error = %error,
                    "reconciler: native organization deletion job enqueue remains pending"
                );
                continue;
            }
        }

        match mark_organization_deletion_started(&ctx.pool, &operation.id, operation.generation)
            .await
        {
            Ok(_) => tracing::info!(
                operation_id = operation.id,
                organization_id = operation.organization_id,
                generation = operation.generation,
                "reconciler: organization deletion workflow started"
            ),
            Err(error) => tracing::warn!(
                operation_id = operation.id,
                organization_id = operation.organization_id,
                generation = operation.generation,
                error = %error,
                "reconciler: organization deletion workflow start acknowledgement remains pending"
            ),
        }
    }
}

/// Recover the transactionally committed account-deletion outbox (#3679), as
/// for organization deletions: record the attempt, start the deterministic
/// workflow, then acknowledge it.
async fn reconcile_pending_account_deletions(ctx: &WorkerContext) {
    use codewire_server_core::account_deletion::{
        AccountDeletionWorkflowInput, mark_account_deletion_started,
        pending_account_deletion_operations, record_account_deletion_start_attempt,
    };

    let operations = match pending_account_deletion_operations(&ctx.pool, 100).await {
        Ok(operations) => operations,
        Err(error) => {
            tracing::error!(error = %error, "reconciler: query pending account deletions");
            return;
        }
    };

    for operation in operations {
        if let Err(error) = record_account_deletion_start_attempt(&ctx.pool, &operation.id).await {
            tracing::warn!(
                operation_id = operation.id,
                error = %error,
                "reconciler: account deletion start attempt was not recorded"
            );
            continue;
        }
        if let Some(temporal_trigger) = ctx.temporal_trigger.as_deref() {
            let input = AccountDeletionWorkflowInput {
                operation_id: operation.id.clone(),
            };
            if let Err(error) = temporal_trigger.trigger_account_deletion(input).await {
                tracing::warn!(
                    operation_id = operation.id,
                    error = %error,
                    "reconciler: account deletion workflow start remains pending"
                );
                continue;
            }
        } else {
            let req = super::jobs::EnqueueJobRequest::new(
                super::jobs::JobKind::AccountDeletion,
                &operation.id,
            )
            .with_payload_field("operation_id", serde_json::json!(operation.id));
            if let Err(error) = super::jobs::store::enqueue_job(&ctx.pool, &req).await {
                tracing::warn!(
                    operation_id = operation.id,
                    error = %error,
                    "reconciler: native account deletion job enqueue remains pending"
                );
                continue;
            }
        }
        match mark_account_deletion_started(&ctx.pool, &operation.id).await {
            Ok(()) => tracing::info!(
                operation_id = operation.id,
                "reconciler: account deletion workflow started"
            ),
            Err(error) => tracing::warn!(
                operation_id = operation.id,
                error = %error,
                "reconciler: account deletion workflow start acknowledgement remains pending"
            ),
        }
    }
}

async fn enqueue_environment_create(
    ctx: &WorkerContext,
    env_id: &str,
    reason: &str,
) -> anyhow::Result<()> {
    if let Err(e) = ctx.trigger_environment(env_id, "create").await {
        tracing::error!(environment_id = env_id, reason, error = %e, "reconciler: trigger environment create failed");
        return Err(e);
    }
    super::env_log::emit_environment_log(
        &ctx.pool,
        env_id,
        "create_enqueue",
        "completed",
        "Create requested",
        Some(serde_json::json!({ "reason": reason, "recovery": true })),
    )
    .await;
    tracing::info!(
        environment_id = env_id,
        reason,
        "reconciler: trigger environment create"
    );
    Ok(())
}

/// Mirrors `enqueueEnvironmentReconcile`: SignalWithStart the
/// environment workflow (D3 — Temporal is the only trigger path).
///
/// `recovery` distinguishes startup recovery from steady-state
/// reconciles; the old NATS path purged a stale `TENANT_LOCKS` entry on
/// recovery, but per-environment serialization is now structural (one
/// workflow per environment id) so there is nothing to purge.
pub(super) async fn enqueue_environment_reconcile(
    ctx: &WorkerContext,
    env_id: &str,
    recovery: bool,
    reason: &str,
) -> anyhow::Result<()> {
    if let Err(e) = ctx.trigger_environment(env_id, "reconcile").await {
        tracing::error!(environment_id = env_id, reason, recovery, error = %e, "reconciler: trigger environment reconcile failed");
        return Err(e);
    }
    super::env_log::emit_environment_log(
        &ctx.pool,
        env_id,
        "reconcile_enqueue",
        "completed",
        "Reconcile requested",
        Some(serde_json::json!({ "reason": reason, "recovery": recovery })),
    )
    .await;
    tracing::info!(
        environment_id = env_id,
        reason,
        recovery,
        "reconciler: trigger environment reconcile"
    );
    Ok(())
}

// ── Sandbox liveness (port of sandbox_liveness.go) ─────────────────────

#[derive(Clone)]
pub(super) struct LivenessRow {
    pub(super) id: String,
    pub(super) state: String,
    pub(super) desired_state: String,
    pub(super) operation_generation: i64,
    pub(super) state_changed_at: time::OffsetDateTime,
    pub(super) restarted_at: Option<time::OffsetDateTime>,
    pub(super) restart_cause: Option<String>,
    pub(super) namespace: String,
    pub(super) claim_name: String,
    pub(super) pod_name: String,
    pub(super) pod_ip: String,
    pub(super) node_name: String,
    pub(super) workspace_pvc_name: String,
    /// The bound workspace Pod UID (Program #2238 design §10).
    pub(super) bound_pod_uid: Option<String>,
    pub(super) setup_owner_generation: Option<i64>,
    pub(super) setup_owner_status: String,
    /// A runtime mutation, such as a daemon repair, holds the environment: it
    /// owns any replacement of its runtime (#3944, #4311).
    pub(super) runtime_mutation_active: bool,
    /// An inline create fast-path request still holds the active generation
    /// claim (`inline-create:active:%`). Defer liveness within transitional
    /// grace so a concurrent reconcile never bumps the generation and triggers
    /// a spurious cold-reboot while inline create is finalizing (#8109).
    pub(super) inline_create_active: bool,
}

impl LivenessRow {
    fn is_direct_warm(&self) -> bool {
        crate::sandbox::direct_pool::is_direct_claim_name(&self.claim_name)
    }

    /// True while a direct cold create has persisted its pre-binding snapshot /
    /// OCI-cache `workspace_pvc_name` on `sandbox_environment_backend` and has
    /// not yet created its Pod (`claim_name` and `pod_name` still unset).
    fn is_prebinding_workspace_pvc(&self) -> bool {
        self.state == "creating"
            && !self.workspace_pvc_name.is_empty()
            && self.claim_name.is_empty()
            && self.pod_name.is_empty()
    }
}

async fn sandbox_liveness_loop(ctx: Arc<WorkerContext>, leadership: Arc<Leadership>) {
    // Mirrors the Backend==nil early return.
    if ctx.runtime.is_none() {
        return;
    }
    let mut ticker = tokio::time::interval(SANDBOX_LIVENESS_INTERVAL);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let Some(_pass) = leadership.pass() else {
            continue;
        };
        reconcile_sandbox_liveness(&ctx).await;
    }
}

async fn reconcile_sandbox_liveness(ctx: &WorkerContext) {
    let rows = match sandbox_liveness_rows_for_cell(&ctx.pool, ctx.cell_id.as_str()).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "sandbox liveness: query environments");
            return;
        }
    };
    let now = time::OffsetDateTime::now_utc();
    for row in rows {
        reconcile_single_sandbox_liveness(ctx, now, row).await;
    }
}

/// The sandboxes liveness looks at, as it reads them (primary cell default).
#[cfg(test)]
pub(super) async fn sandbox_liveness_rows(pool: &PgPool) -> sqlx::Result<Vec<LivenessRow>> {
    sandbox_liveness_rows_for_cell(
        pool,
        codewire_orchestration_core::cell_control::DEFAULT_PRIMARY_CELL_ID,
    )
    .await
}

/// The sandboxes liveness looks at for `cell_id`, so a primary control plane
/// never probes remote-cell sandboxes against its local Kubernetes API.
pub(super) async fn sandbox_liveness_rows_for_cell(
    pool: &PgPool,
    cell_id: &str,
) -> sqlx::Result<Vec<LivenessRow>> {
    let mut rows = Vec::new();
    for row in sqlx::query(
        r#"SELECT e.id, e.state, e.desired_state, e.state_changed_at,
                  e.restarted_at, e.restart_cause,
                  e.environment_operation_generation,
                  COALESCE(b.namespace, '') AS namespace,
                  COALESCE(b.sandbox_claim_name, '') AS claim_name,
                  COALESCE(b.pod_name, '') AS pod_name,
                  COALESCE(b.pod_ip, '') AS pod_ip,
                  COALESCE(b.node_name, '') AS node_name,
                  COALESCE(b.workspace_pvc_name, '') AS workspace_pvc_name,
                  b.pod_uid AS bound_pod_uid,
                  b.setup_owner_generation,
                  COALESCE(b.setup_owner_status, '') AS setup_owner_status,
                  EXISTS (
                      SELECT 1 FROM organization_mutation_leases l
                       WHERE l.environment_id = e.id
                         AND l.mutation_class = 'environment_runtime_dispatch'
                         AND l.state = 'active'
                  ) AS runtime_mutation_active,
                  EXISTS (
                      SELECT 1 FROM environment_operation_generation_claims c
                       WHERE c.environment_id = e.id
                         AND c.generation = e.environment_operation_generation
                         AND c.workflow_run_id LIKE 'inline-create:active:%'
                  ) AS inline_create_active
             FROM environments e
             JOIN sandbox_environment_backend b ON b.environment_id = e.id
            WHERE e.type = 'sandbox'
              AND e.cell_id = $1
              AND e.desired_state = 'started'
              AND e.state IN ('running', 'creating', 'starting')"#,
    )
    .bind(cell_id)
    .fetch_all(pool)
    .await?
    {
        // state_changed_at is timestamp WITHOUT time zone — read naive
        // and interpret as UTC like pgx does.
        let state_changed_at: time::PrimitiveDateTime = match row.try_get("state_changed_at") {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "sandbox liveness: scan row failed");
                continue;
            }
        };
        rows.push(LivenessRow {
            id: row.try_get("id").unwrap_or_default(),
            state: row.try_get("state").unwrap_or_default(),
            desired_state: row.try_get("desired_state").unwrap_or_default(),
            operation_generation: row
                .try_get("environment_operation_generation")
                .unwrap_or_default(),
            state_changed_at: state_changed_at.assume_utc(),
            restarted_at: row.try_get("restarted_at").unwrap_or(None),
            restart_cause: row.try_get("restart_cause").unwrap_or(None),
            namespace: row.try_get("namespace").unwrap_or_default(),
            claim_name: row.try_get("claim_name").unwrap_or_default(),
            pod_name: row.try_get("pod_name").unwrap_or_default(),
            pod_ip: row.try_get("pod_ip").unwrap_or_default(),
            node_name: row.try_get("node_name").unwrap_or_default(),
            workspace_pvc_name: row.try_get("workspace_pvc_name").unwrap_or_default(),
            bound_pod_uid: row.try_get("bound_pod_uid").unwrap_or(None),
            setup_owner_generation: row.try_get("setup_owner_generation").unwrap_or(None),
            setup_owner_status: row.try_get("setup_owner_status").unwrap_or_default(),
            runtime_mutation_active: row.try_get("runtime_mutation_active").unwrap_or(true),
            inline_create_active: row.try_get("inline_create_active").unwrap_or(false),
        });
    }
    Ok(rows)
}

async fn reconcile_single_sandbox_liveness(
    ctx: &WorkerContext,
    now: time::OffsetDateTime,
    row: LivenessRow,
) {
    let Some(runtime) = &ctx.runtime else { return };
    let Some(reason) = observe_sandbox_liveness(&ctx.pool, runtime.as_ref(), now, &row).await
    else {
        return;
    };
    // Should this fail, the stuck-state sweep still recovers the sandbox.
    if let Err(error) = enqueue_environment_reconcile(ctx, &row.id, true, reason).await {
        tracing::warn!(
            environment_id = row.id,
            reason,
            error = %error,
            "sandbox liveness: enqueue reconcile failed"
        );
    }
}

/// Compares a sandbox with its runtime and records what it finds. Returns why
/// a reconcile is needed now, if one is.
pub(super) async fn observe_sandbox_liveness(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    now: time::OffsetDateTime,
    row: &LivenessRow,
) -> Option<&'static str> {
    if row.desired_state != "started" {
        tracing::debug!(
            environment_id = row.id,
            state = row.state,
            desired_state = row.desired_state,
            "sandbox liveness: lifecycle transition owns sandbox readiness"
        );
        return None;
    }
    if setup_activity_active(row) {
        tracing::debug!(
            environment_id = row.id,
            operation_generation = row.operation_generation,
            setup_owner_status = row.setup_owner_status,
            "sandbox liveness: current setup activity owns sandbox readiness"
        );
        return None;
    }
    let grace = time::Duration::try_from(SANDBOX_TRANSITIONAL_LIVENESS_GRACE).unwrap();
    if inline_create_active_within_grace(now, row, grace) {
        tracing::debug!(
            environment_id = row.id,
            operation_generation = row.operation_generation,
            state = row.state,
            "sandbox liveness: active inline create owns sandbox readiness"
        );
        return None;
    }
    if row.namespace.is_empty() {
        if row.state != "running" && now - row.state_changed_at < grace {
            return None;
        }
        mark_sandbox_env_error(
            pool,
            row,
            "sandbox backend namespace missing",
            RestartCause::RuntimeReplaced,
        )
        .await;
        return None;
    }

    let placement = Placement::new(&row.namespace);
    if !row.node_name.is_empty() {
        runtime.hint_environment_node(&placement, &row.id, &row.pod_name, &row.node_name);
    }

    let probe = match runtime
        .probe_known(&placement, &row.id, &row.pod_name)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(environment_id = row.id, namespace = row.namespace, error = %e, "sandbox liveness: probe failed");
            return None;
        }
    };

    // A workspace Pod being deleted takes its processes with it, whatever its
    // phase: a Pod still Running while it terminates is replaced under the
    // same name before liveness sees its new UID (#4311). Say so now. Only a
    // daemon repair deletes a running sandbox's Pod on purpose, and it holds
    // the runtime-mutation lease; resize replaces it only while `resizing`,
    // and create and start never while `running`.
    if row.state == "running" && probe.pod_deleting_at.is_some() && !row.runtime_mutation_active {
        if crate::lifecycle::replacement_fuse_active(
            row.restarted_at,
            row.restart_cause.as_deref(),
            now,
        ) {
            trip_sandbox_replacement_fuse(pool, row, "workspace Pod is being deleted").await;
            return None;
        }
        if mark_sandbox_replacing(pool, row, "workspace Pod is being deleted").await {
            return Some("workspace runtime is being replaced");
        }
    }

    if running_pod_is_leaving(now, row, &probe) {
        tracing::info!(
            environment_id = row.id,
            pod_uid = probe.pod_uid,
            pod_phase = probe.pod_phase,
            "sandbox liveness: a Pod being deleted has not failed"
        );
        return None;
    }

    if running_runtime_recovery_required(row, &probe) {
        // The bound Pod is gone or replaced, so no runtime serves it until the
        // start brings the replacement up (#4311). A changed address on the
        // same Pod loses nothing and stays running.
        if running_pod_replaced(row, &probe) && !row.runtime_mutation_active {
            if crate::lifecycle::replacement_fuse_active(
                row.restarted_at,
                row.restart_cause.as_deref(),
                now,
            ) {
                trip_sandbox_replacement_fuse(pool, row, "workspace Pod was replaced").await;
                return None;
            }
            if mark_sandbox_replacing(pool, row, "workspace Pod was replaced").await {
                return Some("workspace runtime is being replaced");
            }
        }
        return Some("workspace Pod runtime identity is not current");
    }

    if let Some(reason) = sandbox_liveness_reason(now, row, &probe) {
        if sandbox_pod_failed_on_its_node(row, &probe) {
            if crate::lifecycle::replacement_fuse_active(
                row.restarted_at,
                row.restart_cause.as_deref(),
                now,
            ) {
                trip_sandbox_replacement_fuse(pool, row, &reason).await;
                return None;
            }
            // The user is told it is restarting, and the volume is still
            // there, so start now rather than at the next sweep.
            if mark_sandbox_stopped(pool, row, &reason).await && crash_recovery_due(now, row) {
                return Some("sandbox stopped unexpectedly");
            }
        } else {
            let cause = running_failure_cause(&probe);
            if row.state == "running"
                && matches!(
                    cause,
                    RestartCause::PodFailed | RestartCause::RuntimeReplaced
                )
                && crate::lifecycle::replacement_fuse_active(
                    row.restarted_at,
                    row.restart_cause.as_deref(),
                    now,
                )
            {
                trip_sandbox_replacement_fuse(pool, row, &reason).await;
            } else {
                mark_sandbox_env_error(pool, row, &reason, cause).await;
            }
        }
        return None;
    }

    if !probe.pod_name.is_empty() || !probe.pod_ip.is_empty() {
        sync_sandbox_backend_pod_info(pool, row, &probe).await;
    }
    None
}

/// Whether a sandbox that just stopped had been running long enough to restart
/// at once.
fn crash_recovery_due(now: time::OffsetDateTime, row: &LivenessRow) -> bool {
    now - row.state_changed_at >= time::Duration::try_from(CRASH_RECOVERY_MIN_RUNNING).unwrap()
}

/// A deleted Pod's containers exit as it goes, and it can show `Succeeded` or
/// `Failed` before it is removed. Something asked for that, such as a daemon
/// repair replacing it, so it says nothing about the sandbox (#3944). Kubernetes
/// holds the mark, so this survives a restart and needs no agreement between
/// workers. The grace bounds it: a Pod stuck going counts as failed again.
fn running_pod_is_leaving(
    now: time::OffsetDateTime,
    row: &LivenessRow,
    probe: &RuntimeProbe,
) -> bool {
    row.state == "running"
        && matches!(probe.pod_phase.as_str(), "Failed" | "Succeeded")
        && probe.pod_deleting_at.is_some_and(|deleting_at| {
            now.unix_timestamp() - deleting_at.as_second()
                < SANDBOX_TRANSITIONAL_LIVENESS_GRACE.as_secs() as i64
        })
}

/// The bound Pod is gone, or another Pod has taken its place (#4311). Only
/// what `running_runtime_recovery_required` already found worth a recovery.
fn running_pod_replaced(row: &LivenessRow, probe: &RuntimeProbe) -> bool {
    !probe.pod_exists
        || probe.pod_uid.is_empty()
        || row
            .bound_pod_uid
            .as_deref()
            .is_some_and(|bound| bound != probe.pod_uid)
}

fn running_runtime_recovery_required(row: &LivenessRow, probe: &RuntimeProbe) -> bool {
    if row.state != "running"
        || row.desired_state != "started"
        || (!probe.claim_exists && !row.is_direct_warm())
        || (is_terminal_claim_reason(&probe.claim_reason)
            && !claim_failure_is_of_an_earlier_pod(probe))
        || matches!(probe.pod_phase.as_str(), "Failed" | "Succeeded")
    {
        return false;
    }
    // A Pod replaced under the same name, and possibly the same IP, keeps
    // both. Its UID differs from the bound one, so the reconcile records the
    // replacement's binding before any gateway wait; until then its daemon
    // stays unbound and unreachable, never serving the old binding.
    (!probe.claim_ready && !is_transient_claim_reason(&probe.claim_reason))
        || !probe.pod_exists
        || probe.pod_name.is_empty()
        || probe.pod_uid.is_empty()
        || probe.pod_ip.is_empty()
        || probe.pod_name != row.pod_name
        || probe.pod_ip != row.pod_ip
        || row
            .bound_pod_uid
            .as_deref()
            .is_some_and(|bound| bound != probe.pod_uid)
}

/// A terminal phase is final for a Pod, so a live Pod isn't the one a claim's
/// `PodFailed` describes: the claim hasn't caught up with its replacement (#3944).
fn claim_failure_is_of_an_earlier_pod(probe: &RuntimeProbe) -> bool {
    probe.claim_reason == "PodFailed"
        && probe.pod_exists
        && !matches!(probe.pod_phase.as_str(), "" | "Failed" | "Succeeded")
}

fn setup_activity_active(row: &LivenessRow) -> bool {
    row.state == "running"
        && row.desired_state == "started"
        && row.setup_owner_generation == Some(row.operation_generation)
        && matches!(
            row.setup_owner_status.as_str(),
            "claimed" | "running" | "reaping"
        )
}

fn inline_create_active_within_grace(
    now: time::OffsetDateTime,
    row: &LivenessRow,
    grace: time::Duration,
) -> bool {
    row.inline_create_active && now - row.state_changed_at < grace
}

/// A claim that is not Ready for a reason that resolves on its own while the
/// Pod keeps running. `SandboxUpdatePending` (agent-sandbox fork, Program
/// #2238 C0): the Sandbox controller has not yet applied the Sandbox's
/// current generation, for example a claim's metadata after a warm adoption,
/// to the Pod. Liveness neither fails nor recovers the runtime for it; the Pod
/// checks still apply.
fn is_transient_claim_reason(reason: &str) -> bool {
    matches!(reason, "SandboxUpdatePending")
}

/// Mirrors `sandbox.IsTerminalClaimReason`.
fn is_terminal_claim_reason(reason: &str) -> bool {
    matches!(
        reason,
        "SandboxExpired"
            | "SandboxDeleted"
            | "SandboxFailed"
            | "PodFailed"
            | "NodeLost"
            | "NodeDeleted"
            | "Evicted"
            | "Failed"
    )
}

/// Mirrors `sandboxLivenessReason`.
fn sandbox_liveness_reason(
    now: time::OffsetDateTime,
    row: &LivenessRow,
    probe: &RuntimeProbe,
) -> Option<String> {
    if row.desired_state != "started" {
        return None;
    }
    let grace = time::Duration::try_from(SANDBOX_TRANSITIONAL_LIVENESS_GRACE).unwrap();
    match row.state.as_str() {
        "running" => {
            if !probe.claim_exists {
                if row.is_direct_warm() {
                    Some("sandbox pod missing".to_string())
                } else {
                    Some("sandbox claim missing".to_string())
                }
            } else if !probe.claim_ready && !is_transient_claim_reason(&probe.claim_reason) {
                if probe.claim_reason.is_empty() {
                    Some("sandbox claim not ready".to_string())
                } else {
                    Some(format!("sandbox claim not ready: {}", probe.claim_reason))
                }
            } else if !probe.pod_exists {
                Some("sandbox pod missing".to_string())
            } else if probe.pod_uid.is_empty() {
                Some("sandbox pod missing UID".to_string())
            } else if probe.pod_phase == "Failed" || probe.pod_phase == "Succeeded" {
                Some(format!(
                    "sandbox pod entered {} unexpectedly",
                    probe.pod_phase.to_lowercase()
                ))
            } else if probe.pod_ip.is_empty() {
                Some("sandbox pod missing IP".to_string())
            } else {
                None
            }
        }
        state @ ("creating" | "starting") => {
            let grace = if row.is_prebinding_workspace_pvc() {
                time::Duration::try_from(SANDBOX_PVC_PREBIND_LIVENESS_GRACE).unwrap()
            } else {
                grace
            };
            if now - row.state_changed_at < grace {
                return None;
            }
            if !probe.claim_exists {
                if row.is_direct_warm() {
                    Some(format!("sandbox pod missing during {state}"))
                } else {
                    Some(format!("sandbox claim missing during {state}"))
                }
            } else if probe.pod_phase == "Failed" || probe.pod_phase == "Succeeded" {
                Some(format!(
                    "sandbox pod entered {} during {state}",
                    probe.pod_phase.to_lowercase()
                ))
            } else if !probe.claim_ready {
                if !probe.claim_reason.is_empty() && is_terminal_claim_reason(&probe.claim_reason) {
                    Some(format!(
                        "sandbox did not become ready during {state}: {}",
                        probe.claim_reason
                    ))
                } else {
                    None
                }
            } else if !probe.pod_exists {
                Some(format!("sandbox pod missing during {state}"))
            } else if probe.pod_ip.is_empty() {
                Some(format!("sandbox pod missing IP during {state}"))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Why a running sandbox that liveness marks `error` restarts once recovery
/// brings it back on a new runtime (#5997, #6104).
fn running_failure_cause(probe: &RuntimeProbe) -> RestartCause {
    if matches!(probe.claim_reason.as_str(), "NodeLost" | "NodeDeleted") {
        RestartCause::NodeLost
    } else {
        RestartCause::RuntimeReplaced
    }
}

/// A running sandbox's Pod failed while its node stayed, which leaves its volume
/// and its way back. Whatever killed it isn't known here (#3772).
fn sandbox_pod_failed_on_its_node(row: &LivenessRow, probe: &RuntimeProbe) -> bool {
    row.state == "running"
        && !matches!(probe.claim_reason.as_str(), "NodeLost" | "NodeDeleted")
        && (probe.pod_phase == "Failed" || probe.claim_reason == "PodFailed")
}

async fn sync_sandbox_backend_pod_info(pool: &PgPool, row: &LivenessRow, probe: &RuntimeProbe) {
    if probe.pod_name == row.pod_name && probe.pod_ip == row.pod_ip {
        return;
    }
    let authority = match ActivityAuthority::capture_required(
        pool,
        &row.id,
        &row.desired_state,
        row.operation_generation,
    )
    .await
    {
        Ok(authority) => authority,
        Err(error) if is_authority_lost(&error) => return,
        Err(error) => {
            tracing::warn!(environment_id = row.id, error = %error, "sandbox liveness: capture pod-info authority failed");
            return;
        }
    };
    let result = async {
        let mut tx = pool.begin().await?;
        authority.lock_transaction(&mut tx).await?;
        sqlx::query(
            "UPDATE sandbox_environment_backend
                SET pod_name = $1, pod_ip = $2
              WHERE environment_id = $3",
        )
        .bind(&probe.pod_name)
        .bind(&probe.pod_ip)
        .bind(&row.id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if let Err(e) = result {
        if is_authority_lost(&e) {
            return;
        }
        tracing::warn!(environment_id = row.id, error = %e, "sandbox liveness: sync pod info failed");
    }
}

/// Trips the outer Pod replacement fuse (#5384) when a running sandbox suffers
/// a second unrequested terminal-Pod or runtime-replacement failure within 10
/// minutes.
async fn trip_sandbox_replacement_fuse(pool: &PgPool, row: &LivenessRow, reason: &str) -> bool {
    let authority = match ActivityAuthority::capture_required(
        pool,
        &row.id,
        &row.desired_state,
        row.operation_generation,
    )
    .await
    {
        Ok(authority) => authority,
        Err(error) if is_authority_lost(&error) => return false,
        Err(error) => {
            tracing::error!(environment_id = row.id, error = %error, "sandbox liveness: capture replacement-fuse authority failed");
            return false;
        }
    };
    let svc = Service::<PgLifecycleStore>::for_activity(pool.clone(), authority);
    match svc.trip_replacement_fuse(&row.id).await {
        Err(e) => {
            tracing::error!(environment_id = row.id, error = %e, "sandbox liveness: trip replacement fuse failed");
            false
        }
        Ok(true) => {
            tracing::warn!(
                environment_id = row.id,
                reason,
                "sandbox liveness: replacement fuse tripped; sandbox paused until explicit start"
            );
            true
        }
        Ok(false) => false,
    }
}

/// The internal reason stays in the worker's log; the user gets the plain message.
/// Returns whether this call marked it.
async fn mark_sandbox_stopped(pool: &PgPool, row: &LivenessRow, reason: &str) -> bool {
    let authority = match ActivityAuthority::capture_required(
        pool,
        &row.id,
        &row.desired_state,
        row.operation_generation,
    )
    .await
    {
        Ok(authority) => authority,
        Err(error) if is_authority_lost(&error) => return false,
        Err(error) => {
            tracing::error!(environment_id = row.id, error = %error, "sandbox liveness: capture stopped authority failed");
            return false;
        }
    };
    let svc = Service::<PgLifecycleStore>::for_activity(pool.clone(), authority);
    match svc.mark_sandbox_stopped(&row.id).await {
        Err(e) => {
            tracing::error!(environment_id = row.id, error = %e, "sandbox liveness: mark stopped failed");
            false
        }
        Ok(true) => {
            // Infra's unplanned-restart alert matches this line's text
            // (docs/CONFIGURATION.md, "Unplanned restarts").
            tracing::warn!(
                environment_id = row.id,
                reason,
                "sandbox liveness: running sandbox stopped unexpectedly"
            );
            true
        }
        Ok(false) => false,
    }
}

/// The running sandbox's runtime is being replaced: it is `starting` with its
/// notice until the start brings the replacement up (#4311). Returns whether
/// this call marked it.
async fn mark_sandbox_replacing(pool: &PgPool, row: &LivenessRow, reason: &str) -> bool {
    let authority = match ActivityAuthority::capture_required(
        pool,
        &row.id,
        &row.desired_state,
        row.operation_generation,
    )
    .await
    {
        Ok(authority) => authority,
        Err(error) if is_authority_lost(&error) => return false,
        Err(error) => {
            tracing::error!(environment_id = row.id, error = %error, "sandbox liveness: capture replacing authority failed");
            return false;
        }
    };
    let svc = Service::<PgLifecycleStore>::for_activity(pool.clone(), authority);
    match svc.mark_sandbox_replacing(&row.id).await {
        Err(e) => {
            tracing::error!(environment_id = row.id, error = %e, "sandbox liveness: mark replacing failed");
            false
        }
        Ok(true) => {
            // Infra's unplanned-restart alert matches this line's text
            // (docs/CONFIGURATION.md, "Unplanned restarts").
            tracing::warn!(
                environment_id = row.id,
                reason,
                "sandbox liveness: running sandbox's runtime is being replaced"
            );
            true
        }
        Ok(false) => false,
    }
}

async fn mark_sandbox_env_error(
    pool: &PgPool,
    row: &LivenessRow,
    reason: &str,
    running_cause: RestartCause,
) {
    let authority = match ActivityAuthority::capture_required(
        pool,
        &row.id,
        &row.desired_state,
        row.operation_generation,
    )
    .await
    {
        Ok(authority) => authority,
        Err(error) if is_authority_lost(&error) => return,
        Err(error) => {
            tracing::error!(environment_id = row.id, state = row.state, error = %error, "sandbox liveness: capture error authority failed");
            return;
        }
    };
    let svc = Service::<PgLifecycleStore>::for_activity(pool.clone(), authority);
    let marked = if row.state == "running" {
        svc.mark_running_failed(&row.id, reason, running_cause)
            .await
    } else {
        svc.mark_error_for_states(&row.id, reason, &[row.state.as_str()])
            .await
    };
    match marked {
        Err(e) => {
            tracing::error!(environment_id = row.id, state = row.state, error = %e, "sandbox liveness: mark error failed");
        }
        Ok(true) => {
            tracing::warn!(
                environment_id = row.id,
                from_state = row.state,
                reason,
                "sandbox liveness: environment marked error"
            );
        }
        Ok(false) => {}
    }
}

#[cfg(test)]
mod leader_database_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_external_cleanup_recovery_includes_errored_destroy_intent() {
        assert_eq!(
            INCOMPLETE_EXTERNAL_CLEANUP_STATES,
            ["destroying", "destroyed", "error"]
        );
    }

    fn row(state: &str, age_secs: i64) -> LivenessRow {
        LivenessRow {
            id: "env-1".into(),
            state: state.into(),
            desired_state: "started".into(),
            operation_generation: 1,
            state_changed_at: time::OffsetDateTime::now_utc() - time::Duration::seconds(age_secs),
            restarted_at: None,
            restart_cause: None,
            namespace: "ns".into(),
            claim_name: String::new(),
            pod_name: "p".into(),
            pod_ip: "10.0.0.1".into(),
            node_name: String::new(),
            workspace_pvc_name: String::new(),
            bound_pod_uid: None,
            setup_owner_generation: None,
            setup_owner_status: String::new(),
            runtime_mutation_active: false,
            inline_create_active: false,
        }
    }

    #[test]
    fn only_a_sandbox_that_stayed_up_restarts_at_once() {
        let running = row("running", 0);
        let minimum = time::Duration::try_from(CRASH_RECOVERY_MIN_RUNNING).unwrap();
        let at = running.state_changed_at + minimum;
        assert!(crash_recovery_due(at, &running));
        assert!(!crash_recovery_due(
            at - time::Duration::seconds(1),
            &running
        ));
    }

    #[test]
    fn current_generation_setup_lease_suppresses_liveness_interference() {
        let mut active = row("running", 300);
        active.setup_owner_generation = Some(active.operation_generation);
        for status in ["claimed", "running", "reaping"] {
            active.setup_owner_status = status.into();
            assert!(setup_activity_active(&active));
        }

        let mut stale = active;
        stale.setup_owner_generation = Some(stale.operation_generation - 1);
        assert!(!setup_activity_active(&stale));
    }

    fn probe(
        exists: bool,
        ready: bool,
        reason: &str,
        pod: bool,
        phase: &str,
        ip: &str,
    ) -> RuntimeProbe {
        RuntimeProbe {
            claim_exists: exists,
            claim_ready: ready,
            claim_reason: reason.into(),
            pod_exists: pod,
            pod_phase: phase.into(),
            pod_uid: if pod { "pod-uid" } else { "" }.into(),
            pod_ip: ip.into(),
            ..Default::default()
        }
    }

    #[test]
    fn running_replacement_recovers_before_liveness_marks_error() {
        let mut running = row("running", 300);
        running.pod_name = "old-pod".into();
        running.pod_ip = "10.1.1.1".into();

        let pending = probe(true, false, "", false, "", "");
        assert!(running_runtime_recovery_required(&running, &pending));

        let mut replacement = probe(true, true, "", true, "Running", "10.1.1.2");
        replacement.pod_name = "new-pod".into();
        replacement.pod_uid = "new-pod-uid".into();
        assert!(running_runtime_recovery_required(&running, &replacement));

        let terminal = probe(true, false, "PodFailed", false, "", "");
        assert!(!running_runtime_recovery_required(&running, &terminal));
    }

    /// A claim waiting for the Sandbox controller to apply its current
    /// generation to a still-running Pod is neither an error nor a reason to
    /// recover the runtime; the Pod checks still apply.
    #[test]
    fn sandbox_update_pending_is_transient() {
        let now = time::OffsetDateTime::now_utc();
        let mut running = row("running", 300);
        running.pod_name = "pod".into();
        running.pod_ip = "10.1.1.1".into();
        let mut pending = probe(
            true,
            false,
            "SandboxUpdatePending",
            true,
            "Running",
            "10.1.1.1",
        );
        pending.pod_name = "pod".into();
        assert!(is_transient_claim_reason("SandboxUpdatePending"));
        assert!(!is_terminal_claim_reason("SandboxUpdatePending"));
        assert!(!running_runtime_recovery_required(&running, &pending));
        assert_eq!(sandbox_liveness_reason(now, &running, &pending), None);

        // The Pod checks still apply while the update is pending.
        let mut lost = pending.clone();
        lost.pod_exists = false;
        lost.pod_uid = String::new();
        assert!(running_runtime_recovery_required(&running, &lost));
        assert_eq!(
            sandbox_liveness_reason(now, &running, &lost),
            Some("sandbox pod missing".into())
        );

        // Other not-ready reasons keep their behavior.
        let mut not_ready = pending.clone();
        not_ready.claim_reason = "SandboxNotReady".into();
        assert!(running_runtime_recovery_required(&running, &not_ready));
        assert_eq!(
            sandbox_liveness_reason(now, &running, &not_ready),
            Some("sandbox claim not ready: SandboxNotReady".into())
        );

        // Transitional states keep waiting on it, as on any non-terminal reason.
        assert_eq!(
            sandbox_liveness_reason(
                now,
                &row("starting", 120),
                &probe(true, false, "SandboxUpdatePending", true, "Running", "")
            ),
            None
        );
    }

    /// #3944: what a daemon repair's deleted Pod looks like, and what doesn't.
    #[test]
    fn only_a_finished_pod_being_deleted_is_leaving() {
        let now = time::OffsetDateTime::now_utc();
        let seconds_ago = |seconds: i64| {
            k8s_openapi::jiff::Timestamp::from_second(now.unix_timestamp() - seconds).unwrap()
        };
        let observed = |state: &str, phase: &str, deleting: Option<i64>| {
            let mut observed = probe(true, false, "PodSucceeded", true, phase, "");
            observed.pod_deleting_at = deleting.map(seconds_ago);
            running_pod_is_leaving(now, &row(state, 300), &observed)
        };

        assert!(observed("running", "Succeeded", Some(0)));
        assert!(observed("running", "Failed", Some(0)));
        // A mark ahead of now: the time it will be force-killed.
        assert!(observed("running", "Succeeded", Some(-30)));
        assert!(observed("running", "Succeeded", Some(59)));

        assert!(
            !observed("running", "Succeeded", None),
            "finished by itself"
        );
        assert!(!observed("running", "Failed", None), "failed by itself");
        assert!(!observed("running", "Succeeded", Some(60)), "stuck going");
        // Still running while it goes: the identity reconcile decides.
        assert!(!observed("running", "Running", Some(0)));
        // A start or create has its own window and its own checks.
        assert!(!observed("starting", "Succeeded", Some(0)));
        assert!(!observed("creating", "Failed", Some(0)));
    }

    /// Design §10: a Pod replaced under the same name and IP is found by its
    /// UID, and only once the environment is bound.
    #[test]
    fn a_replacement_under_the_same_name_and_ip_is_found_by_pod_uid() {
        let mut running = row("running", 300);
        let mut same = probe(true, true, "", true, "Running", "10.0.0.1");
        same.pod_name = "p".into();
        same.pod_uid = "7e7b20f6-0bd2-4f11-8b16-9c239851eb52".into();
        // Unbound (a legacy Pod the backfill has not bound): name and IP only.
        assert!(!running_runtime_recovery_required(&running, &same));
        running.bound_pod_uid = Some(same.pod_uid.clone());
        assert!(!running_runtime_recovery_required(&running, &same));
        let mut replaced = same.clone();
        replaced.pod_uid = "a1560db3-8899-40c9-b521-500f223b04fb".into();
        assert!(running_runtime_recovery_required(&running, &replaced));
        // Never for a non-running or terminal runtime.
        let mut starting = running.clone();
        starting.state = "starting".into();
        assert!(!running_runtime_recovery_required(&starting, &replaced));
        let mut failed = replaced.clone();
        failed.pod_phase = "Failed".into();
        assert!(!running_runtime_recovery_required(&running, &failed));
    }

    #[test]
    fn only_a_failed_pod_on_a_live_node_counts_as_stopped_unexpectedly() {
        let running = row("running", 300);
        for (probe, expected) in [
            (probe(true, false, "PodFailed", true, "Failed", ""), true),
            (probe(true, false, "PodFailed", false, "", ""), true),
            (probe(true, true, "", true, "Failed", "10.0.0.1"), true),
            // The node went, and the volume may have with it.
            (probe(true, false, "NodeLost", true, "Failed", ""), false),
            (probe(true, false, "NodeDeleted", false, "", ""), false),
            // Not a failed Pod.
            (probe(false, false, "", false, "", ""), false),
            (probe(true, true, "", true, "Succeeded", "10.0.0.1"), false),
        ] {
            assert_eq!(
                sandbox_pod_failed_on_its_node(&running, &probe),
                expected,
                "{probe:?}"
            );
        }
        // A create that never ran has no files or processes to speak of.
        let creating = row("creating", 300);
        let failed = probe(true, false, "PodFailed", true, "Failed", "");
        assert!(!sandbox_pod_failed_on_its_node(&creating, &failed));
    }

    #[test]
    fn liveness_reasons_mirror_go() {
        let now = time::OffsetDateTime::now_utc();
        // Running: every failure branch.
        assert_eq!(
            sandbox_liveness_reason(
                now,
                &row("running", 300),
                &probe(false, false, "", false, "", "")
            ),
            Some("sandbox claim missing".into())
        );
        assert_eq!(
            sandbox_liveness_reason(
                now,
                &row("running", 300),
                &probe(true, false, "PodFailed", false, "", "")
            ),
            Some("sandbox claim not ready: PodFailed".into())
        );
        assert_eq!(
            sandbox_liveness_reason(
                now,
                &row("running", 300),
                &probe(true, true, "", false, "", "")
            ),
            Some("sandbox pod missing".into())
        );
        assert_eq!(
            sandbox_liveness_reason(
                now,
                &row("running", 300),
                &probe(true, true, "", true, "Failed", "")
            ),
            Some("sandbox pod entered failed unexpectedly".into())
        );
        assert_eq!(
            sandbox_liveness_reason(
                now,
                &row("running", 300),
                &probe(true, true, "", true, "Running", "")
            ),
            Some("sandbox pod missing IP".into())
        );
        assert_eq!(
            sandbox_liveness_reason(
                now,
                &row("running", 300),
                &probe(true, true, "", true, "Running", "10.1.1.1")
            ),
            None
        );

        // Stop and destroy intent transfer readiness ownership to the
        // lifecycle workflow. A suspended or deleted claim during teardown is
        // expected and must never overwrite that intent with state=error.
        for desired_state in ["stopped", "destroyed"] {
            let mut transitioning = row("running", 300);
            transitioning.desired_state = desired_state.into();
            assert_eq!(
                sandbox_liveness_reason(
                    now,
                    &transitioning,
                    &probe(true, false, "SandboxSuspended", false, "", "")
                ),
                None,
                "liveness interfered with desired_state={desired_state}"
            );
        }

        // Transitional states get the 60s grace window.
        assert_eq!(
            sandbox_liveness_reason(
                now,
                &row("creating", 10),
                &probe(false, false, "", false, "", "")
            ),
            None
        );
        assert_eq!(
            sandbox_liveness_reason(
                now,
                &row("creating", 120),
                &probe(false, false, "", false, "", "")
            ),
            Some("sandbox claim missing during creating".into())
        );
        // A direct cold create pre-binding a snapshot/OCI-cache PVC persists
        // workspace_pvc_name before Pod creation and waits up to 60s for CSI
        // binding; liveness extends grace to 180s instead of racing at 60s,
        // while still failing closed if the create workflow dies permanently.
        let mut prebinding = row("creating", 90);
        prebinding.pod_name.clear();
        prebinding.workspace_pvc_name =
            "cw-dpool-2000m-8192mi-120gi-68d92c42-d00bf08e-workspace".into();
        assert_eq!(
            sandbox_liveness_reason(now, &prebinding, &probe(false, false, "", false, "", "")),
            None
        );
        let mut prebinding_stuck = row("creating", 185);
        prebinding_stuck.pod_name.clear();
        prebinding_stuck.workspace_pvc_name =
            "cw-dpool-2000m-8192mi-120gi-68d92c42-d00bf08e-workspace".into();
        assert_eq!(
            sandbox_liveness_reason(
                now,
                &prebinding_stuck,
                &probe(false, false, "", false, "", "")
            ),
            Some("sandbox claim missing during creating".into())
        );
        // Non-terminal claim reasons keep waiting; terminal ones fail.
        assert_eq!(
            sandbox_liveness_reason(
                now,
                &row("starting", 120),
                &probe(true, false, "Pending", false, "", "")
            ),
            None
        );
        assert_eq!(
            sandbox_liveness_reason(
                now,
                &row("starting", 120),
                &probe(true, false, "SandboxFailed", false, "", "")
            ),
            Some("sandbox did not become ready during starting: SandboxFailed".into())
        );
        // Stopped state never flags.
        assert_eq!(
            sandbox_liveness_reason(
                now,
                &row("stopped", 300),
                &probe(false, false, "", false, "", "")
            ),
            None
        );
    }

    #[test]
    fn direct_warm_liveness_recovers_deleted_pod_instead_of_sandbox_claim_missing() {
        let now = time::OffsetDateTime::now_utc();
        let mut direct_running = row("running", 300);
        direct_running.claim_name = crate::sandbox::direct_pool::direct_claim_name("env-1");
        direct_running.pod_name = "cw-dpool-2000m-8192mi-120gi-44f0fd83-1dcea65b".into();
        direct_running.bound_pod_uid = Some("pod-uid-1".into());

        // Direct warm-Pod deleted: probe has no claim and no pod.
        let deleted = RuntimeProbe::default();
        assert!(running_runtime_recovery_required(&direct_running, &deleted));
        assert!(running_pod_replaced(&direct_running, &deleted));
        assert_eq!(
            sandbox_liveness_reason(now, &direct_running, &deleted),
            Some("sandbox pod missing".into())
        );

        // Ordinary SandboxClaim-backed row still treats missing claim as error.
        let claim_running = row("running", 300);
        assert!(!running_runtime_recovery_required(&claim_running, &deleted));
        assert_eq!(
            sandbox_liveness_reason(now, &claim_running, &deleted),
            Some("sandbox claim missing".into())
        );

        // Direct warm-Pod container crash (phase=Failed) routes to pod_failed,
        // not running_runtime_recovery_required.
        let mut failed = probe(true, false, "PodFailed", true, "Failed", "10.0.0.1");
        failed.pod_name = direct_running.pod_name.clone();
        failed.pod_uid = "pod-uid-1".into();
        assert!(!running_runtime_recovery_required(&direct_running, &failed));
        assert!(sandbox_pod_failed_on_its_node(&direct_running, &failed));

        // Starting past grace without a Pod reports missing pod, not missing claim.
        let mut direct_starting = direct_running;
        direct_starting.state = "starting".into();
        assert_eq!(
            sandbox_liveness_reason(now, &direct_starting, &deleted),
            Some("sandbox pod missing during starting".into())
        );
    }

    #[test]
    fn running_failure_cause_distinguishes_node_lost_from_runtime_replaced() {
        for reason in ["NodeLost", "NodeDeleted"] {
            assert_eq!(
                running_failure_cause(&probe(true, false, reason, true, "Running", "")),
                RestartCause::NodeLost,
                "reason={reason}"
            );
        }
        for reason in ["", "SandboxDeleted", "SandboxExpired", "Evicted", "Failed"] {
            assert_eq!(
                running_failure_cause(&probe(true, false, reason, false, "", "")),
                RestartCause::RuntimeReplaced,
                "reason={reason}"
            );
        }
    }

    #[test]
    fn terminal_claim_reasons_mirror_go() {
        for r in [
            "SandboxExpired",
            "SandboxDeleted",
            "SandboxFailed",
            "PodFailed",
            "NodeLost",
            "NodeDeleted",
            "Evicted",
            "Failed",
        ] {
            assert!(is_terminal_claim_reason(r), "{r}");
        }
        assert!(!is_terminal_claim_reason("Pending"));
        assert!(!is_terminal_claim_reason(""));
    }

    #[tokio::test]
    async fn drain_background_workers_awaits_both_handles_to_completion() {
        let leader_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let temporal_done = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let leader_flag = leader_done.clone();
        let leader_handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            leader_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        });

        let temporal_flag = temporal_done.clone();
        let temporal_handle = crate::temporal::TemporalWorkerHandle::from_parts(
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(30));
                temporal_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }),
            CancellationToken::new(),
        );

        let outcome = drain_background_workers(
            Some(temporal_handle),
            Some(leader_handle),
            Duration::from_secs(2),
        )
        .await;

        assert_eq!(
            outcome,
            BackgroundDrainOutcome {
                leader_drained: true,
                temporal_drained: true,
            }
        );
        assert!(leader_done.load(std::sync::atomic::Ordering::SeqCst));
        assert!(temporal_done.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn drain_background_workers_bounds_hung_leader_and_temporal_handles() {
        let hung_leader = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        let force_abort = CancellationToken::new();
        let thread_abort = force_abort.clone();
        let exited_on_abort = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let exited_flag = exited_on_abort.clone();
        let hung_temporal = crate::temporal::TemporalWorkerHandle::from_parts(
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    tokio::select! {
                        biased;
                        () = thread_abort.cancelled() => {
                            exited_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                        () = std::future::pending::<()>() => {}
                    }
                });
            }),
            force_abort,
        );

        let started = std::time::Instant::now();
        let outcome = drain_background_workers(
            Some(hung_temporal),
            Some(hung_leader),
            Duration::from_millis(80),
        )
        .await;
        let elapsed = started.elapsed();

        assert_eq!(
            outcome,
            BackgroundDrainOutcome {
                leader_drained: false,
                temporal_drained: false,
            }
        );
        assert!(
            exited_on_abort.load(std::sync::atomic::Ordering::SeqCst),
            "force_abort must stop the temporal worker thread before drain returns"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "bounded grace should return promptly, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn hold_leadership_relinquishes_on_heartbeat_timeout() {
        let draining = CancellationToken::new();
        let mut state = 0usize;
        let started = std::time::Instant::now();
        let drained = hold_leadership_with_probe(
            &mut state,
            &draining,
            Duration::from_millis(10),
            Duration::from_millis(40),
            |calls| {
                *calls += 1;
                Box::pin(async { std::future::pending::<Result<bool, String>>().await })
            },
        )
        .await;
        assert!(!drained, "timed-out heartbeat must relinquish leadership");
        assert_eq!(state, 1);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "heartbeat timeout must bound blackholed primary socket"
        );
    }

    #[tokio::test]
    async fn hold_leadership_relinquishes_when_connection_enters_recovery() {
        let draining = CancellationToken::new();
        let mut responses = std::collections::VecDeque::from([Ok(true), Ok(false)]);
        let drained = hold_leadership_with_probe(
            &mut responses,
            &draining,
            Duration::from_millis(5),
            Duration::from_millis(50),
            |queue| {
                let next = queue.pop_front().unwrap_or(Ok(false));
                Box::pin(async move { next })
            },
        )
        .await;
        assert!(
            !drained,
            "demoted standby (pg_is_in_recovery = true) must relinquish leadership"
        );
        assert!(responses.is_empty());
    }

    #[tokio::test]
    async fn hold_leadership_returns_draining_during_hung_heartbeat() {
        let draining = CancellationToken::new();
        let cancel = draining.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            cancel.cancel();
        });
        let mut state = ();
        let started = std::time::Instant::now();
        let drained = hold_leadership_with_probe(
            &mut state,
            &draining,
            Duration::from_millis(5),
            Duration::from_secs(5),
            |_| Box::pin(async { std::future::pending::<Result<bool, String>>().await }),
        )
        .await;
        assert!(drained, "draining during hung heartbeat must return true");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn inline_create_active_defers_liveness_within_grace_and_expires_after() {
        let grace = time::Duration::try_from(SANDBOX_TRANSITIONAL_LIVENESS_GRACE).unwrap();
        let now = time::OffsetDateTime::now_utc();

        let mut fresh = row("running", 4);
        fresh.inline_create_active = true;
        assert!(inline_create_active_within_grace(now, &fresh, grace));

        let mut inactive = row("running", 4);
        inactive.inline_create_active = false;
        assert!(!inline_create_active_within_grace(now, &inactive, grace));

        let mut expired = row("running", 65);
        expired.inline_create_active = true;
        assert!(!inline_create_active_within_grace(now, &expired, grace));
    }
}
