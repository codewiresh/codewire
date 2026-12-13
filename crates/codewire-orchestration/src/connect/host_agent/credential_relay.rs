//! Per-host-session credential-bridge relay (#3609, slice 3b).
//!
//! Runs on the replica holding an enrolled host's live `AttachHost` session
//! (capability version 4 or later), so `HostTunnels::open_kind` always reaches
//! the host locally across multi-replica deployments without cross-replica
//! tunnel routing. When the session ends, is superseded, or is revoked, its
//! guard drops and cancels every open credential-bridge relay and tunnel for
//! that host at once.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use codewire_daemon_proto::CREDENTIAL_RELAY_TOKEN_PATH;
use codewire_tls::ClientTlsEndpoint;
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::{Notify, broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::api::host_tunnels::HostTunnels;
use crate::api::log_notifications::ENVIRONMENT_LOGS_CHANNEL;
use crate::worker::credential_relay::{
    BrokerEndpoint, CREDENTIAL_RELAY_BINDINGS_CHANNEL, EnvironmentBudget, Limits,
};

mod epoch;
mod tunnel;

#[cfg(test)]
mod tests;

/// The host capability version from which the control plane opens
/// `HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE` tunnels (#3609, slice 3b).
pub const CREDENTIALS_CAPABILITY: i32 = 4;

const RECONCILE_INTERVAL: Duration = Duration::from_secs(2);
const RESTART_DELAY: Duration = Duration::from_secs(1);
const LISTENER_RETRY: Duration = Duration::from_secs(1);
const NOTIFICATION_CAPACITY: usize = 256;
const MAX_HOST_RELAYS: i64 = 256;

/// Tracks `(environment_id, operation_generation)` epochs whose
/// `CredentialBridgeOpen` frame has been delivered to the attached host so
/// post-boot in-guest setup waits for live credentials before cloning or
/// running user commands.
#[derive(Default)]
pub(super) struct AdmittedHostEpochs {
    active: Mutex<HashSet<(Uuid, u64)>>,
    changed: Notify,
}

impl AdmittedHostEpochs {
    pub(super) fn mark_admitted(&self, environment_id: Uuid, operation_generation: u64) {
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((environment_id, operation_generation));
        self.changed.notify_waiters();
    }

    pub(super) fn mark_closed(&self, environment_id: Uuid, operation_generation: u64) {
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(environment_id, operation_generation));
    }

    pub(super) fn is_admitted(&self, environment_id: Uuid, operation_generation: u64) -> bool {
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&(environment_id, operation_generation))
    }

    pub(super) async fn wait_admitted(
        &self,
        environment_id: Uuid,
        operation_generation: u64,
        cancellation: &CancellationToken,
    ) -> bool {
        loop {
            let notified = self.changed.notified();
            if self.is_admitted(environment_id, operation_generation) {
                return true;
            }
            tokio::select! {
                biased;
                () = cancellation.cancelled() => return false,
                () = notified => {}
            }
        }
    }
}

/// Process-wide settings shared across all attached host sessions on this
/// replica. Owns a single Postgres `LISTEN` connection for environment state
/// and live profile-edit notifications.
pub struct HostCredentialRelaySettings {
    relay_token: PathBuf,
    broker: BrokerEndpoint,
    limits: Limits,
    notifications: broadcast::Sender<Uuid>,
}

impl HostCredentialRelaySettings {
    pub fn production(pool: PgPool, broker: ClientTlsEndpoint) -> Arc<Self> {
        Self::with_endpoint(
            pool,
            PathBuf::from(CREDENTIAL_RELAY_TOKEN_PATH),
            BrokerEndpoint::Tls(broker),
            Limits::DEFAULT,
        )
    }

    pub fn with_endpoint(
        pool: PgPool,
        relay_token: PathBuf,
        broker: BrokerEndpoint,
        limits: Limits,
    ) -> Arc<Self> {
        let (notifications, _) = broadcast::channel(NOTIFICATION_CAPACITY);
        spawn_notification_listener(pool, notifications.clone());
        Arc::new(Self {
            relay_token,
            broker,
            limits,
            notifications,
        })
    }

    pub(super) fn start_session(
        self: &Arc<Self>,
        pool: PgPool,
        tunnels: Arc<HostTunnels>,
        host_id: &str,
        session_generation: i64,
    ) -> Option<HostCredentialSessionGuard> {
        let parsed_host_id = Uuid::parse_str(host_id).ok().filter(|id| !id.is_nil())?;
        let cancellation = CancellationToken::new();
        let (poke, pokes) = mpsc::channel(1);
        let admitted_epochs = Arc::new(AdmittedHostEpochs::default());
        let loop_admitted = Arc::clone(&admitted_epochs);
        let notifications = self.notifications.subscribe();
        let settings = Arc::clone(self);
        let session_cancel = cancellation.clone();
        tokio::spawn(async move {
            run_session_loop(
                settings,
                pool,
                tunnels,
                loop_admitted,
                parsed_host_id,
                session_generation,
                pokes,
                notifications,
                session_cancel,
            )
            .await;
        });
        Some(HostCredentialSessionGuard {
            cancellation,
            poke,
            admitted_epochs,
        })
    }
}

/// Owned by an attached `Serving` host session; cancels all credential-bridge
/// relays of that session on drop.
pub(super) struct HostCredentialSessionGuard {
    cancellation: CancellationToken,
    poke: mpsc::Sender<()>,
    admitted_epochs: Arc<AdmittedHostEpochs>,
}

impl HostCredentialSessionGuard {
    pub(super) fn poke(&self) {
        // Coalesces into the already-queued reconcile pass when full.
        let _ = self.poke.try_send(());
    }

    pub(super) fn admitted_epochs(&self) -> Arc<AdmittedHostEpochs> {
        Arc::clone(&self.admitted_epochs)
    }
}

impl Drop for HostCredentialSessionGuard {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

/// One running host-placed environment generation and credential selection to
/// relay. Any change replaces the relay with a fresh epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct HostRelayTarget {
    pub(super) host_id: Uuid,
    pub(super) environment_id: Uuid,
    pub(super) local_environment_id: String,
    pub(super) host_boot_generation: u64,
    pub(super) operation_generation: u64,
    pub(super) projection_selection_sha256: String,
    pub(super) managed_credential_clients: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Plan {
    pub(super) stop: Vec<Uuid>,
    pub(super) start: Vec<HostRelayTarget>,
}

pub(super) fn plan<'a>(
    running: impl Iterator<Item = &'a HostRelayTarget>,
    desired: &[HostRelayTarget],
) -> Plan {
    let running: HashMap<Uuid, &HostRelayTarget> = running
        .map(|target| (target.environment_id, target))
        .collect();
    let wanted: HashMap<Uuid, &HostRelayTarget> = desired
        .iter()
        .map(|target| (target.environment_id, target))
        .collect();
    let mut out = Plan::default();
    for (environment, current) in &running {
        if wanted.get(environment) != Some(current) {
            out.stop.push(*environment);
        }
    }
    for target in desired {
        if running.get(&target.environment_id) != Some(&target) {
            out.start.push(target.clone());
        }
    }
    out.stop.sort();
    out.start.sort_by_key(|target| target.environment_id);
    out
}

struct RunningHostRelay {
    target: HostRelayTarget,
    cancellation: CancellationToken,
    task: JoinHandle<()>,
}

#[derive(Default)]
struct HostRelays {
    running: HashMap<Uuid, RunningHostRelay>,
    stopping: HashMap<Uuid, JoinHandle<()>>,
}

impl HostRelays {
    fn reconcile(
        &mut self,
        settings: &Arc<HostCredentialRelaySettings>,
        tunnels: &Arc<HostTunnels>,
        admitted_epochs: &Arc<AdmittedHostEpochs>,
        desired: &[HostRelayTarget],
    ) {
        self.stopping.retain(|_, task| !task.is_finished());
        let changes = plan(self.running.values().map(|entry| &entry.target), desired);
        for environment in changes.stop {
            self.stop(environment);
        }
        for target in changes.start {
            let environment = target.environment_id;
            let previous = self.stopping.remove(&environment);
            let cancellation = CancellationToken::new();
            let task = tokio::spawn(relay_host_environment(
                Arc::clone(settings),
                Arc::clone(tunnels),
                Arc::clone(admitted_epochs),
                target.clone(),
                previous,
                cancellation.clone(),
            ));
            self.running.insert(
                environment,
                RunningHostRelay {
                    target,
                    cancellation,
                    task,
                },
            );
        }
    }

    fn stop(&mut self, environment: Uuid) {
        if let Some(running) = self.running.remove(&environment) {
            running.cancellation.cancel();
            self.stopping.insert(environment, running.task);
        }
    }

    async fn stop_all_and_wait(&mut self) {
        let environments: Vec<Uuid> = self.running.keys().copied().collect();
        for environment in environments {
            self.stop(environment);
        }
        for (_, task) in self.stopping.drain() {
            // Waits for producer teardown before session cleanup finishes.
            let _ = task.await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_session_loop(
    settings: Arc<HostCredentialRelaySettings>,
    pool: PgPool,
    tunnels: Arc<HostTunnels>,
    admitted_epochs: Arc<AdmittedHostEpochs>,
    host_id: Uuid,
    session_generation: i64,
    mut pokes: mpsc::Receiver<()>,
    mut notifications: broadcast::Receiver<Uuid>,
    cancellation: CancellationToken,
) {
    let mut relays = HostRelays::default();
    let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            _ = ticker.tick() => {}
            Some(()) = pokes.recv() => {}
            note = notifications.recv() => {
                if matches!(note, Err(broadcast::error::RecvError::Closed)) {
                    break;
                }
            }
        }
        if cancellation.is_cancelled() {
            break;
        }
        match live_host_targets(&pool, host_id, session_generation).await {
            Ok(desired) => relays.reconcile(&settings, &tunnels, &admitted_epochs, &desired),
            Err(error) => {
                tracing::warn!(
                    %host_id,
                    %error,
                    "host credential relay: failed to read live host targets"
                );
            }
        }
    }

    relays.stop_all_and_wait().await;
}

async fn relay_host_environment(
    settings: Arc<HostCredentialRelaySettings>,
    tunnels: Arc<HostTunnels>,
    admitted_epochs: Arc<AdmittedHostEpochs>,
    target: HostRelayTarget,
    previous: Option<JoinHandle<()>>,
    cancellation: CancellationToken,
) {
    if let Some(previous) = previous {
        // Wait for the previous generation/selection relay to finish draining
        // before opening a replacement tunnel for the same environment.
        let _ = previous.await;
    }
    if cancellation.is_cancelled() {
        return;
    }
    let config = epoch::HostEpochConfig {
        tunnels,
        host_id: target.host_id,
        environment_id: target.environment_id,
        local_environment_id: target.local_environment_id.clone(),
        host_boot_generation: target.host_boot_generation,
        operation_generation: target.operation_generation,
        relay_token: settings.relay_token.clone(),
        broker: settings.broker.clone(),
        budget: EnvironmentBudget::new(settings.limits),
        admitted_epochs: Some(Arc::clone(&admitted_epochs)),
    };
    let (_admissible_tx, admissible_rx) = watch::channel(true);
    tracing::info!(
        event = "host_credential_relay_started",
        host_id = %target.host_id,
        environment_id = %target.environment_id,
        operation_generation = target.operation_generation,
        host_boot_generation = target.host_boot_generation,
        "host credential relay started"
    );
    while epoch::run(&config, admissible_rx.clone(), cancellation.cancelled())
        .await
        .is_err()
    {
        tracing::error!(
            event = "host_credential_relay_drain_failed",
            host_id = %target.host_id,
            environment_id = %target.environment_id,
            "host credential relay did not drain; starting a fresh relay"
        );
        tokio::select! {
            () = cancellation.cancelled() => break,
            () = tokio::time::sleep(RESTART_DELAY) => {}
        }
    }
    tracing::info!(
        event = "host_credential_relay_stopped",
        host_id = %target.host_id,
        environment_id = %target.environment_id,
        "host credential relay stopped"
    );
    admitted_epochs.mark_closed(target.environment_id, target.operation_generation);
}

#[derive(Debug, sqlx::FromRow)]
struct HostCandidateRow {
    environment_id: String,
    local_environment_id: Uuid,
    host_boot_generation: i64,
    operation_generation: i64,
}

async fn live_host_targets(
    pool: &PgPool,
    host_id: Uuid,
    session_generation: i64,
) -> anyhow::Result<Vec<HostRelayTarget>> {
    let host_id_str = host_id.to_string();
    let candidates: Vec<HostCandidateRow> = sqlx::query_as(
        r#"SELECT he.environment_id,
                  he.local_environment_id,
                  he.generation AS host_boot_generation,
                  e.environment_operation_generation AS operation_generation
             FROM host_environments he
             JOIN environments e ON e.id = he.environment_id
             JOIN hosts h ON h.id = he.host_id
             JOIN organizations o ON o.id = e.org_id AND o.deletion_state = 'active'
            WHERE he.host_id = $1
              AND he.state IN ('starting', 'running')
              AND he.generation > 0
              AND e.runtime_backend = 'host'
              AND e.host_id = $1
              AND e.type = 'sandbox'
              AND e.state IN ('creating', 'starting', 'running')
              AND e.desired_state = 'started'
              AND e.deletion_requested_at IS NULL
              AND e.environment_operation_generation > 0
              AND h.org_id = e.org_id
              AND h.revoked_at IS NULL
              AND h.provide = TRUE
              AND h.capability_version >= $3
              AND h.session_generation = $2
              AND EXISTS (
                  SELECT 1 FROM org_members hm
                   WHERE hm.org_id = h.org_id AND hm.user_id = h.owner_user_id
              )
            ORDER BY he.environment_id
            LIMIT $4"#,
    )
    .bind(&host_id_str)
    .bind(session_generation)
    .bind(CREDENTIALS_CAPABILITY)
    .bind(MAX_HOST_RELAYS)
    .fetch_all(pool)
    .await?;

    let mut targets = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        if let Some(target) = resolve_candidate_target(pool, host_id, candidate).await {
            targets.push(target);
        }
    }
    Ok(targets)
}

async fn resolve_candidate_target(
    pool: &PgPool,
    host_id: Uuid,
    candidate: HostCandidateRow,
) -> Option<HostRelayTarget> {
    if candidate.local_environment_id.is_nil() {
        return None;
    }
    let environment_id = Uuid::parse_str(&candidate.environment_id)
        .ok()
        .filter(|id| !id.is_nil())?;
    let host_boot_generation = u64::try_from(candidate.host_boot_generation)
        .ok()
        .filter(|value| *value > 0)?;
    let operation_generation = u64::try_from(candidate.operation_generation)
        .ok()
        .filter(|value| *value > 0)?;

    let env =
        codewire_orchestration_core::env_data::load_environment(pool, &candidate.environment_id)
            .await
            .ok()?;
    if env.operation_generation != candidate.operation_generation {
        return None;
    }
    let Ok(Some(selection)) = &env.projection_selection else {
        return None;
    };
    let Ok(clients) = &env.managed_credential_clients else {
        return None;
    };
    let digest = selection.sha256().ok()?;
    let projection_selection_sha256: String =
        digest.iter().map(|byte| format!("{byte:02x}")).collect();

    Some(HostRelayTarget {
        host_id,
        environment_id,
        local_environment_id: candidate.local_environment_id.to_string(),
        host_boot_generation,
        operation_generation,
        projection_selection_sha256,
        managed_credential_clients: clients.encode().to_owned(),
    })
}

fn spawn_notification_listener(pool: PgPool, sender: broadcast::Sender<Uuid>) {
    tokio::spawn(async move {
        loop {
            if let Err(error) = forward_notifications(&pool, &sender).await {
                tracing::warn!(
                    %error,
                    "host credential relay: notification listener disconnected"
                );
            }
            tokio::time::sleep(LISTENER_RETRY).await;
        }
    });
}

async fn forward_notifications(
    pool: &PgPool,
    sender: &broadcast::Sender<Uuid>,
) -> anyhow::Result<()> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener.listen(ENVIRONMENT_LOGS_CHANNEL).await?;
    listener.listen(CREDENTIAL_RELAY_BINDINGS_CHANNEL).await?;
    loop {
        let Some(notification) = listener.try_recv().await? else {
            anyhow::bail!("host credential notification connection lost");
        };
        if let Ok(environment_id) = Uuid::parse_str(notification.payload()) {
            // No active capability-4 host sessions means nobody needs the hint.
            let _ = sender.send(environment_id);
        }
    }
}
