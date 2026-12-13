//! Per-host-session in-guest workspace setup runner (#3609, slice 3b).
//!
//! Runs on the replica holding an enrolled capability >= 4 host's live
//! `AttachHost` session alongside [`super::credential_relay`]. When
//! `host_lifecycle` transitions a placed VM to `running` and writes a
//! `host_setup` `pending` row, this runner waits for the VM's credential
//! bridge epoch (when platform credentials or secrets are selected), opens a
//! `HOST_TUNNEL_KIND_DAEMON_GRPC` tunnel to the guest `DaemonService`, runs
//! repository checkout, `install_command`, and `startup_script` inside the VM,
//! and writes the terminal `host_setup` row that `host_lifecycle` waits on.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use codewire_orchestration_worker::worker::host_lifecycle::credential_bridge::HOST_SETUP_PHASE;
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::CREDENTIALS_CAPABILITY;
use super::credential_relay::AdmittedHostEpochs;
use crate::api::host_tunnels::{HostTunnels, TunnelTarget};
use crate::api::log_notifications::ENVIRONMENT_LOGS_CHANNEL;

mod exec;

const RECONCILE_INTERVAL: Duration = Duration::from_secs(2);
const LISTENER_RETRY: Duration = Duration::from_secs(1);
const CREDENTIAL_BRIDGE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PENDING_SETUPS: i64 = 64;

/// Owned by an attached `Serving` host session; cancels all in-flight host
/// setup tasks of that session on drop.
pub(super) struct HostSetupSessionGuard {
    cancellation: CancellationToken,
    poke: mpsc::Sender<()>,
}

impl HostSetupSessionGuard {
    pub(super) fn poke(&self) {
        // Coalesces into the already-queued reconcile pass when full.
        let _ = self.poke.try_send(());
    }
}

impl Drop for HostSetupSessionGuard {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

pub(super) fn start_session(
    pool: PgPool,
    tunnels: Arc<HostTunnels>,
    host_id: &str,
    session_generation: i64,
    admitted_epochs: Option<Arc<AdmittedHostEpochs>>,
) -> Option<HostSetupSessionGuard> {
    let parsed_host_id = Uuid::parse_str(host_id).ok().filter(|id| !id.is_nil())?;
    let cancellation = CancellationToken::new();
    let (poke, pokes) = mpsc::channel(1);
    let loop_cancel = cancellation.clone();
    tokio::spawn(async move {
        run_setup_loop(
            pool,
            tunnels,
            admitted_epochs,
            parsed_host_id,
            session_generation,
            pokes,
            loop_cancel,
        )
        .await;
    });
    Some(HostSetupSessionGuard { cancellation, poke })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PendingSetup {
    pub(super) host_id: String,
    pub(super) session_generation: i64,
    pub(super) environment_id: String,
    pub(super) local_environment_id: String,
    pub(super) host_boot_generation: u64,
    pub(super) operation_generation: i64,
    pub(super) host_operation_id: String,
    pub(super) mode: String,
}

async fn run_setup_loop(
    pool: PgPool,
    tunnels: Arc<HostTunnels>,
    admitted_epochs: Option<Arc<AdmittedHostEpochs>>,
    host_id: Uuid,
    session_generation: i64,
    mut pokes: mpsc::Receiver<()>,
    cancellation: CancellationToken,
) {
    let (log_tx, mut log_rx) = mpsc::channel(1);
    spawn_log_listener(pool.clone(), log_tx, cancellation.clone());

    let mut running: HashMap<String, JoinHandle<()>> = HashMap::new();
    let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let host_id_str = host_id.to_string();

    loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            _ = ticker.tick() => {}
            Some(()) = pokes.recv() => {}
            Some(()) = log_rx.recv() => {}
        }
        if cancellation.is_cancelled() {
            break;
        }
        running.retain(|_, task| !task.is_finished());
        let pending = match query_pending_setups(&pool, &host_id_str, session_generation).await {
            Ok(pending) => pending,
            Err(error) => {
                tracing::warn!(%host_id, %error, "host setup: failed to read pending setups");
                continue;
            }
        };
        for target in pending {
            let key = format!("{}:{}", target.environment_id, target.host_operation_id);
            if running.contains_key(&key) {
                continue;
            }
            let task = tokio::spawn(run_single_setup(
                pool.clone(),
                Arc::clone(&tunnels),
                admitted_epochs.clone(),
                target,
                cancellation.clone(),
            ));
            running.insert(key, task);
        }
    }

    for (_, task) in running.drain() {
        // Session cancellation has fired; wait briefly for tasks to unwind.
        let _ = task.await;
    }
}

fn spawn_log_listener(pool: PgPool, wake: mpsc::Sender<()>, cancellation: CancellationToken) {
    tokio::spawn(async move {
        while !cancellation.is_cancelled() {
            let mut listener = match PgListener::connect_with(&pool).await {
                Ok(listener) => listener,
                Err(_) => {
                    tokio::select! {
                        () = cancellation.cancelled() => return,
                        () = tokio::time::sleep(LISTENER_RETRY) => continue,
                    }
                }
            };
            if listener.listen(ENVIRONMENT_LOGS_CHANNEL).await.is_err() {
                tokio::select! {
                    () = cancellation.cancelled() => return,
                    () = tokio::time::sleep(LISTENER_RETRY) => continue,
                }
            }
            loop {
                tokio::select! {
                    biased;
                    () = cancellation.cancelled() => return,
                    note = listener.recv() => match note {
                        Ok(_) => {
                            // Coalesces into the already-queued wakeup when full.
                            let _ = wake.try_send(());
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });
}

#[derive(sqlx::FromRow)]
struct PendingSetupRow {
    environment_id: String,
    local_environment_id: Uuid,
    host_boot_generation: i64,
    operation_generation: i64,
    host_operation_id: String,
    mode: String,
}

async fn query_pending_setups(
    pool: &PgPool,
    host_id: &str,
    session_generation: i64,
) -> anyhow::Result<Vec<PendingSetup>> {
    let rows: Vec<PendingSetupRow> = sqlx::query_as(
        r#"SELECT e.id AS environment_id,
                  he.local_environment_id,
                  he.generation AS host_boot_generation,
                  e.environment_operation_generation AS operation_generation,
                  COALESCE(l.metadata->>'host_operation_id', '') AS host_operation_id,
                  COALESCE(l.metadata->>'mode', 'create') AS mode
             FROM environment_logs l
             JOIN environments e
               ON e.id = l.environment_id
              AND e.type = 'sandbox'
              AND e.runtime_backend = 'host'
              AND e.host_id = $1
              AND e.state = 'running'
              AND e.desired_state = 'started'
              AND e.deletion_requested_at IS NULL
              AND (l.metadata->>'operation_generation')::bigint = e.environment_operation_generation
             JOIN hosts h
               ON h.id = e.host_id
              AND h.revoked_at IS NULL
              AND h.session_generation = $2
              AND h.capability_version >= $3
             JOIN host_environments he
               ON he.host_id = h.id
              AND he.environment_id = e.id
              AND he.state = 'running'
              AND he.generation >= 1
            WHERE l.phase = $4
              AND l.status = 'pending'
              AND COALESCE(l.metadata->>'host_operation_id', '') <> ''
              AND NOT EXISTS (
                  SELECT 1 FROM environment_logs done
                   WHERE done.environment_id = e.id
                     AND done.phase = $4
                     AND done.metadata->>'host_operation_id' = l.metadata->>'host_operation_id'
                     AND done.status IN ('completed', 'failed')
              )
            ORDER BY l.created_at ASC, l.id ASC
            LIMIT $5"#,
    )
    .bind(host_id)
    .bind(session_generation)
    .bind(CREDENTIALS_CAPABILITY)
    .bind(HOST_SETUP_PHASE)
    .bind(MAX_PENDING_SETUPS)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let boot_gen = u64::try_from(row.host_boot_generation).ok()?;
            Some(PendingSetup {
                host_id: host_id.to_owned(),
                session_generation,
                environment_id: row.environment_id,
                local_environment_id: row.local_environment_id.to_string(),
                host_boot_generation: boot_gen,
                operation_generation: row.operation_generation,
                host_operation_id: row.host_operation_id,
                mode: row.mode,
            })
        })
        .collect())
}

async fn run_single_setup(
    pool: PgPool,
    tunnels: Arc<HostTunnels>,
    admitted_epochs: Option<Arc<AdmittedHostEpochs>>,
    pending: PendingSetup,
    cancellation: CancellationToken,
) {
    let env = match crate::env_data::load_environment(&pool, &pending.environment_id).await {
        Ok(env) => env,
        Err(error) => {
            tracing::warn!(
                environment_id = %pending.environment_id,
                %error,
                "host setup: failed to load environment"
            );
            return;
        }
    };
    if env.operation_generation != pending.operation_generation
        || env.state != "running"
        || env.desired_state != "started"
    {
        return;
    }

    let needs_live_bridge = env
        .projection_selection
        .as_ref()
        .ok()
        .and_then(Option::as_ref)
        .is_some()
        || env
            .managed_credential_clients
            .as_ref()
            .is_ok_and(|clients| *clients != codewire_access::ManagedCredentialClients::default());
    if needs_live_bridge
        && let Some(epochs) = &admitted_epochs
        && let (Ok(env_uuid), Ok(op_gen)) = (
            Uuid::parse_str(&pending.environment_id),
            u64::try_from(pending.operation_generation),
        )
    {
        let waited = tokio::time::timeout(
            CREDENTIAL_BRIDGE_WAIT_TIMEOUT,
            epochs.wait_admitted(env_uuid, op_gen, &cancellation),
        )
        .await;
        match waited {
            Ok(true) => {}
            Ok(false) => return,
            Err(_) => {
                record_terminal_outcome(
                    &pool,
                    &pending,
                    "failed",
                    "the host's credential bridge did not become ready within 30 seconds",
                )
                .await;
                return;
            }
        }
    }

    emit_started_once(&pool, &pending).await;

    let tunnel_target = TunnelTarget {
        host_id: pending.host_id.clone(),
        environment_id: pending.environment_id.clone(),
        local_environment_id: pending.local_environment_id.clone(),
        generation: pending.host_boot_generation,
    };
    let daemon = match exec::connect_ready_daemon(&tunnels, &tunnel_target, &cancellation).await {
        Ok(daemon) => daemon,
        Err(exec::ExecOutcome::Cancelled) => return,
        Err(exec::ExecOutcome::DefinitiveFailure(reason)) => {
            record_terminal_outcome(&pool, &pending, "failed", &reason).await;
            return;
        }
        Err(exec::ExecOutcome::Done) => return,
    };

    match exec::execute_setup_steps(&pool, &daemon, &pending, &env, &cancellation).await {
        exec::ExecOutcome::Done => {
            record_terminal_outcome(
                &pool,
                &pending,
                "completed",
                "Workspace setup completed on its host",
            )
            .await;
        }
        exec::ExecOutcome::Cancelled => {}
        exec::ExecOutcome::DefinitiveFailure(reason) => {
            record_terminal_outcome(&pool, &pending, "failed", &reason).await;
        }
    }
}

async fn still_current_on_session(pool: &PgPool, pending: &PendingSetup) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS ( \
            SELECT 1 FROM environments e \
              JOIN hosts h ON h.id = e.host_id \
             WHERE e.id = $1 AND e.runtime_backend = 'host' AND e.host_id = $2 \
               AND e.state = 'running' AND e.desired_state = 'started' \
               AND e.deletion_requested_at IS NULL \
               AND e.environment_operation_generation = $3 \
               AND h.revoked_at IS NULL AND h.session_generation = $4 \
        )",
    )
    .bind(&pending.environment_id)
    .bind(&pending.host_id)
    .bind(pending.operation_generation)
    .bind(pending.session_generation)
    .fetch_one(pool)
    .await
    .unwrap_or(false)
}

async fn emit_started_once(pool: &PgPool, pending: &PendingSetup) {
    if !still_current_on_session(pool, pending).await {
        return;
    }
    let already: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM environment_logs \
         WHERE environment_id = $1 AND phase = $2 AND status = 'started' \
           AND metadata->>'host_operation_id' = $3)",
    )
    .bind(&pending.environment_id)
    .bind(HOST_SETUP_PHASE)
    .bind(&pending.host_operation_id)
    .fetch_one(pool)
    .await
    .unwrap_or(true);
    if !already {
        emit_phase_log(
            pool,
            pending,
            HOST_SETUP_PHASE,
            "started",
            "Running workspace setup on its host",
        )
        .await;
    }
}

pub(super) async fn phase_completed(
    pool: &PgPool,
    environment_id: &str,
    phase: &str,
    host_operation_id: &str,
) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM environment_logs \
         WHERE environment_id = $1 AND phase = $2 AND status = 'completed' \
           AND metadata->>'host_operation_id' = $3)",
    )
    .bind(environment_id)
    .bind(phase)
    .bind(host_operation_id)
    .fetch_one(pool)
    .await
    .unwrap_or(false)
}

pub(super) async fn emit_phase_log(
    pool: &PgPool,
    pending: &PendingSetup,
    phase: &str,
    status: &str,
    message: &str,
) {
    if !still_current_on_session(pool, pending).await {
        return;
    }
    codewire_orchestration_worker::worker::env_log::emit_environment_log(
        pool,
        &pending.environment_id,
        phase,
        status,
        message,
        Some(serde_json::json!({
            "host_operation_id": pending.host_operation_id,
            "operation_generation": pending.operation_generation,
            "mode": pending.mode,
        })),
    )
    .await;
}

async fn record_terminal_outcome(
    pool: &PgPool,
    pending: &PendingSetup,
    status: &str,
    message: &str,
) {
    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(_) => return,
    };
    let still_valid: Option<String> = sqlx::query_scalar(
        "SELECT e.id FROM environments e \
           JOIN hosts h ON h.id = e.host_id \
          WHERE e.id = $1 AND e.runtime_backend = 'host' AND e.host_id = $2 \
            AND e.state = 'running' AND e.desired_state = 'started' \
            AND e.deletion_requested_at IS NULL \
            AND e.environment_operation_generation = $3 \
            AND h.revoked_at IS NULL AND h.session_generation = $4 \
          FOR SHARE OF e",
    )
    .bind(&pending.environment_id)
    .bind(&pending.host_id)
    .bind(pending.operation_generation)
    .bind(pending.session_generation)
    .fetch_optional(&mut *tx)
    .await
    .unwrap_or(None);
    if still_valid.is_none() {
        return;
    }
    let already_terminal: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM environment_logs \
         WHERE environment_id = $1 AND phase = $2 \
           AND metadata->>'host_operation_id' = $3 \
           AND status IN ('completed', 'failed'))",
    )
    .bind(&pending.environment_id)
    .bind(HOST_SETUP_PHASE)
    .bind(&pending.host_operation_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap_or(true);
    if already_terminal {
        return;
    }
    if codewire_orchestration_worker::worker::env_log::emit_environment_log_in_transaction(
        &mut tx,
        &pending.environment_id,
        HOST_SETUP_PHASE,
        status,
        message,
        Some(serde_json::json!({
            "host_operation_id": pending.host_operation_id,
            "operation_generation": pending.operation_generation,
            "mode": pending.mode,
        })),
    )
    .await
    .is_ok()
    {
        // Best-effort commit of the terminal setup log row.
        let _ = tx.commit().await;
    }
}
