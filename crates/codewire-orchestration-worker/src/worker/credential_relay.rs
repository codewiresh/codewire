//! The credential relay (design §4): orchestration pulls each bound
//! workspace daemon's credential bridge and relays it to the isolated broker,
//! as the per-environment gateway did.
//!
//! The direction stays pull: orchestration dials the daemon over the existing
//! orchestration → workspace ingress, and no stream is ever initiated by the
//! tenant. The broker authenticates orchestration's projected relay token
//! (`CredentialRelay`, pinned to this ServiceAccount and namespace) with the
//! daemon's workspace token, and takes the environment from the workspace
//! Pod's live binding. Every authority decision stays in the broker.
//!
//! A leader-gated loop relays exactly the live bindings with a credential
//! selection: one relay per bound environment, started when its binding
//! appears and replaced when the binding names another Pod or generation. A
//! daemon bound without a selection has no bridge and refuses every epoch,
//! so its environment gets no relay. A released binding stops its
//! relay at the next pass; the broker refuses it already.
//!
//! The broker admits an epoch only once the environment is running, which
//! comes after the binding, SSH access and the Pod's readiness. Each pass
//! therefore also tells every relay whether its environment is running, and
//! a relay starts its first epoch only then. A pass runs every second and,
//! for one environment, on each of its log notifications: create logs
//! `mark_running` right after the running transition commits, so the first
//! epoch starts within a notification of it rather than a retry delay.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use codewire_daemon_proto::CREDENTIAL_RELAY_TOKEN_PATH;
use codewire_tls::ClientTlsEndpoint;
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::WorkerContext;
use super::environment_auth::{WorkspaceCredentialScope, daemon_credential_for};
use super::loops::{LeaderPass, Leadership};
use crate::log_notifications::ENVIRONMENT_LOGS_CHANNEL;
use crate::runtime::RuntimeDriver;

mod budget;
mod connection;
mod epoch;
mod front_door;

pub use budget::{Charge, EnvironmentBudget, Limits, Oversized, StreamBudget};
pub use connection::inject_broker_trace_metadata;
use connection::{DaemonEndpoint, DaemonTarget};
use epoch::EpochConfig;
pub use epoch::read_relay_token;
pub use epoch::{
    Admitted, BROKER_ADMISSION_TIMEOUT, BrokerEndpoint, BrokerExpiry, DrainFailure,
    EPOCH_MAX_LIFETIME, Ended, EpochFuture, EpochStart, ExpiryRejected, FRAME_BUFFER,
    OutgoingQueue, PREPARE_TIMEOUT, Queued, RelayOutput, broker_bound_credentials,
    broker_capabilities, broker_expiry, broker_managed_clients, broker_placeholders,
    broker_registry_credentials, broker_selection_sha256, extends, forward_guest, named_refusal,
    relay as relay_epochs, transport_failure,
};

/// Between passes over the live bindings.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(1);
/// After a relay that failed to drain, before its environment's next one.
const RESTART_DELAY: Duration = Duration::from_secs(1);
/// Bounds one pass's read. More live bindings than this relay only the first.
const MAX_RELAYS: i64 = 4096;
/// Environment notifications queued for the loop; more are dropped, and the
/// next full pass finds what they announced.
const NOTIFICATION_BUFFER: usize = 1024;
/// Before listening again after the notification connection failed.
const LISTENER_RETRY: Duration = Duration::from_secs(1);
pub use crate::credential_relay_client::CREDENTIAL_RELAY_BROKER_ROOTS_FILE;

/// Live Pod IP verification inputs for production relays.
struct PodLookup {
    pool: PgPool,
    runtime: Arc<dyn RuntimeDriver>,
}

/// What every relay of this orchestration process presents.
struct RelayConfig {
    namespace: String,
    session_secret: Zeroizing<String>,
    relay_token: PathBuf,
    broker: BrokerEndpoint,
    limits: Limits,
    front_doors: Option<Arc<crate::front_door::FrontDoorEpochs>>,
    pod_lookup: Option<PodLookup>,
}

/// One live binding to relay. Any change is a different relay.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    environment_id: Uuid,
    namespace: String,
    pod_uid: String,
    generation: u64,
    scope: WorkspaceCredentialScope,
    /// What the Pod's first bind stored (#4001): every epoch says so to the
    /// credential service.
    interception: bool,
    /// Live projection selection digest; changes when a bound personal profile
    /// is edited (#6736), replacing the relay so a fresh epoch carries the
    /// updated grants, placeholders, managed clients, and digest immediately.
    projection_selection_sha256: String,
    /// Live encoded managed credential clients (#6736).
    managed_credential_clients: String,
}

/// A live binding, and whether the broker can admit its epochs yet. Only the
/// target identifies a relay; admissibility changes never replace one.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Live {
    target: Target,
    admissible: bool,
}

type TargetRow = (
    String,
    String,
    String,
    i64,
    String,
    bool,
    bool,
    String,
    String,
);

/// The live bindings of this sandbox namespace (plus `metal-v2` VM bindings):
/// the backend pointer names the binding, it is not released, and it carries
/// the projection selection without which the bound daemon serves no bridge,
/// and the interception its Pod's first bind stored, without which no epoch is
/// made (#4001). `admissible` is the environment half of the broker's admission
/// scope, which refuses every other state, and is false while the Sandbox is
/// suspended or held under its sleep/quiesce lock (`codewire_env_quiesce:`): an
/// epoch would wake it, and its daemon closed its own before the pause (#5529,
/// #7116).
macro_rules! live_targets {
    ($filter:literal) => {
        concat!(
            "SELECT b.environment_id, w.namespace, w.pod_uid, w.operation_generation, w.credential_scope, \
                    (e.state = 'running' OR (w.namespace = 'metal-v2' AND e.state = 'creating')) \
                    AND e.desired_state = 'started' \
                    AND e.suspended_at IS NULL \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM pg_locks l \
                         WHERE l.locktype = 'advisory' \
                           AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
                           AND l.objsubid = 1 \
                           AND l.granted \
                           AND ((l.classid::bigint << 32) | l.objid::bigint) \
                               = hashtextextended('codewire_env_quiesce:' || e.id, 0) \
                    ), w.interception, \
                    w.projection_selection_sha256, w.managed_credential_clients \
               FROM sandbox_environment_backend b \
               JOIN sandbox_workspace_bindings w \
                 ON w.environment_id = b.environment_id AND w.pod_uid = b.pod_uid \
               JOIN environments e ON e.id = b.environment_id \
              WHERE b.bound_at IS NOT NULL AND w.released_at IS NULL \
                AND w.namespace IN ($1, 'metal-v2') \
                AND w.projection_selection_sha256 IS NOT NULL AND w.interception IS NOT NULL",
            $filter,
            " ORDER BY b.environment_id LIMIT $2"
        )
    };
}
const LIVE_TARGETS: &str = live_targets!("");
/// One environment's live binding, for a pass on its notification.
const LIVE_TARGET: &str = live_targets!(" AND b.environment_id = $3");

/// Fail-closed admissibility check run right before dialing a `metal-v2`
/// daemon tunnel so a peer replica's in-flight epoch cannot race `pg_notify`
/// and wake a suspended VM or cancel a live-snapshot suspend during
/// `ANSWER_LEAD`.
pub(super) async fn environment_admissible_for_relay(pool: &PgPool, environment_id: &str) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS ( \
             SELECT 1 \
               FROM environments e \
              WHERE e.id = $1 \
                AND e.state IN ('creating', 'running') \
                AND e.desired_state = 'started' \
                AND e.suspended_at IS NULL \
                AND NOT EXISTS ( \
                    SELECT 1 FROM pg_locks l \
                     WHERE l.locktype = 'advisory' \
                       AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
                       AND l.objsubid = 1 \
                       AND l.granted \
                       AND ((l.classid::bigint << 32) | l.objid::bigint) \
                           = hashtextextended('codewire_env_quiesce:' || e.id, 0) \
                ) \
         )",
    )
    .bind(environment_id)
    .fetch_one(pool)
    .await
    .unwrap_or(false)
}

/// While this deployment doesn't intercept, every undecided live binding of
/// the namespace is decided not intercepted, as its Pod's bind would decide
/// it, and with the same write-once. One bound by a replica that predates the
/// stored decision then still gets its epochs, since its daemon binds only
/// once per start. With interception on, only the bind decides: the relay
/// can't see the Pod's egress mode.
#[cfg(test)]
async fn settle_not_intercepted(pool: &PgPool, namespace: &str) -> anyhow::Result<()> {
    settle_not_intercepted_older_than(pool, namespace, Duration::ZERO).await
}

/// As `settle_not_intercepted`, but only settles bindings older than
/// `min_age` so a brand-new binding's first `BindWorkspace` RPC never races
/// `interception: NULL -> false` during its own `confirm()` check (#6790).
async fn settle_not_intercepted_older_than(
    pool: &PgPool,
    namespace: &str,
    min_age: Duration,
) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE sandbox_workspace_bindings SET interception = false \
          WHERE namespace IN ($1, 'metal-v2') AND released_at IS NULL AND interception IS NULL \
            AND bound_at <= now() - make_interval(secs => $2)",
    )
    .bind(namespace)
    .bind(min_age.as_secs_f64())
    .execute(pool)
    .await?;
    Ok(())
}

async fn live_targets(pool: &PgPool, namespace: &str) -> anyhow::Result<Vec<Live>> {
    let rows: Vec<TargetRow> = sqlx::query_as(LIVE_TARGETS)
        .bind(namespace)
        .bind(MAX_RELAYS)
        .fetch_all(pool)
        .await?;
    if rows.len() as i64 == MAX_RELAYS {
        tracing::warn!(
            limit = MAX_RELAYS,
            "credential relay: more live bindings than relays; relaying the first"
        );
    }
    Ok(rows.into_iter().filter_map(live_from_row).collect())
}

async fn live_target(
    pool: &PgPool,
    namespace: &str,
    environment: Uuid,
) -> anyhow::Result<Option<Live>> {
    let row: Option<TargetRow> = sqlx::query_as(LIVE_TARGET)
        .bind(namespace)
        .bind(1_i64)
        .bind(environment.to_string())
        .fetch_optional(pool)
        .await?;
    Ok(row.and_then(live_from_row))
}

fn live_from_row(
    (
        environment_id,
        namespace,
        pod_uid,
        generation,
        scope,
        admissible,
        interception,
        projection_selection_sha256,
        managed_credential_clients,
    ): TargetRow,
) -> Option<Live> {
    let target = Uuid::parse_str(&environment_id)
        .ok()
        .and_then(|environment| {
            Some(Target {
                environment_id: environment,
                namespace,
                pod_uid,
                generation: u64::try_from(generation).ok().filter(|value| *value > 0)?,
                scope: WorkspaceCredentialScope::parse(&scope)?,
                interception,
                projection_selection_sha256,
                managed_credential_clients,
            })
        });
    if target.is_none() {
        tracing::warn!(
            %environment_id,
            "credential relay: skipping a binding with an invalid environment, generation or scope"
        );
    }
    Some(Live {
        target: target?,
        admissible,
    })
}

/// Which relays a pass stops and which it starts. A changed target is both.
#[derive(Debug, Default, PartialEq, Eq)]
struct Plan {
    stop: Vec<Uuid>,
    start: Vec<Target>,
}

fn plan<'a>(running: impl Iterator<Item = &'a Target>, desired: &[Target]) -> Plan {
    let running: HashMap<Uuid, &Target> = running
        .map(|target| (target.environment_id, target))
        .collect();
    let wanted: HashMap<Uuid, &Target> = desired
        .iter()
        .map(|target| (target.environment_id, target))
        .collect();
    let mut plan = Plan::default();
    for (environment, target) in &running {
        if wanted.get(environment) != Some(target) {
            plan.stop.push(*environment);
        }
    }
    for target in desired {
        if running.get(&target.environment_id) != Some(&target) {
            plan.start.push(target.clone());
        }
    }
    plan.stop.sort();
    plan.start.sort_by_key(|target| target.environment_id);
    plan
}

struct Running {
    target: Target,
    admissible: watch::Sender<bool>,
    cancellation: CancellationToken,
    task: JoinHandle<()>,
}

/// The relays this process runs. A stopped relay is awaited by its
/// environment's next relay, so one environment never has two at once.
#[derive(Default)]
struct Relays {
    running: HashMap<Uuid, Running>,
    stopping: HashMap<Uuid, JoinHandle<()>>,
}

impl Relays {
    /// A pass over `desired`, the live bindings of every environment, or of
    /// `only` that one.
    fn reconcile(&mut self, config: &Arc<RelayConfig>, desired: &[Live], only: Option<Uuid>) {
        self.stopping.retain(|_, task| !task.is_finished());
        let targets: Vec<Target> = desired.iter().map(|live| live.target.clone()).collect();
        let plan = plan(
            self.running
                .values()
                .map(|running| &running.target)
                .filter(|target| only.is_none_or(|only| target.environment_id == only)),
            &targets,
        );
        for environment in plan.stop {
            self.stop(environment);
        }
        for target in plan.start {
            let environment = target.environment_id;
            let previous = self.stopping.remove(&environment);
            let cancellation = CancellationToken::new();
            let (admissible, admission) = watch::channel(false);
            let task = tokio::spawn(relay_environment(
                config.clone(),
                target.clone(),
                admission,
                previous,
                cancellation.clone(),
            ));
            self.running.insert(
                environment,
                Running {
                    target,
                    admissible,
                    cancellation,
                    task,
                },
            );
        }
        for live in desired {
            if let Some(running) = self.running.get(&live.target.environment_id) {
                running.admissible.send_if_modified(|current| {
                    std::mem::replace(current, live.admissible) != live.admissible
                });
            }
        }
    }

    /// Whether a notification for `environment` may change a relay: none is
    /// running for it yet, or its broker cannot admit it yet. A running,
    /// admissible environment's log lines change nothing here.
    fn awaits(&self, environment: Uuid) -> bool {
        self.running
            .get(&environment)
            .is_none_or(|running| !*running.admissible.borrow())
    }

    /// Whether `notification` should trigger an immediate `live_target` read
    /// and reconcile pass. Log lines still skip running admissible relays; a
    /// live binding change always reconciles immediately (#6736).
    fn should_reconcile(&self, notification: RelayNotification) -> bool {
        match notification {
            RelayNotification::EnvironmentLog(environment) => self.awaits(environment),
            RelayNotification::BindingChanged(_) => true,
        }
    }

    fn stop(&mut self, environment: Uuid) {
        if let Some(running) = self.running.remove(&environment) {
            running.cancellation.cancel();
            self.stopping.insert(environment, running.task);
        }
    }

    fn stop_all(&mut self) {
        let environments: Vec<Uuid> = self.running.keys().copied().collect();
        for environment in environments {
            self.stop(environment);
        }
    }
}

/// Notification channel that announces live workspace binding hot-syncs
/// (payload: `environment_id`), so the relay rotates its epoch immediately
/// instead of waiting for the periodic reconcile tick (#6736).
pub const CREDENTIAL_RELAY_BINDINGS_CHANNEL: &str = "credential_relay_bindings";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayNotification {
    EnvironmentLog(Uuid),
    BindingChanged(Uuid),
}

impl RelayNotification {
    fn environment_id(self) -> Uuid {
        match self {
            Self::EnvironmentLog(id) | Self::BindingChanged(id) => id,
        }
    }
}

/// Relays one binding until cancelled. A relay that fails to drain is logged
/// and replaced after [`RESTART_DELAY`]; its producers were already cancelled.
async fn relay_environment(
    config: Arc<RelayConfig>,
    target: Target,
    admissible: watch::Receiver<bool>,
    previous: Option<JoinHandle<()>>,
    cancellation: CancellationToken,
) {
    if let Some(previous) = previous {
        let _ = previous.await;
    }
    let environment = target.environment_id.to_string();
    let daemon = match daemon_target(&config, &target) {
        Ok(daemon) => daemon,
        Err(error) => {
            tracing::error!(
                environment_id = %environment,
                %error,
                "credential relay: cannot authorize the workspace daemon"
            );
            return;
        }
    };
    let epochs = EpochConfig {
        environment_id: target.environment_id,
        generation: target.generation,
        daemon,
        relay_token: config.relay_token.clone(),
        broker: config.broker.clone(),
        budget: EnvironmentBudget::new(config.limits),
        pod_uid: target.pod_uid.clone(),
        front_doors: config.front_doors.clone(),
        interception: target.interception,
        metal_v2: target.namespace == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
    };
    tracing::info!(
        event = "credential_relay_started",
        environment_id = %environment,
        generation = target.generation,
        "credential relay started for the bound workspace Pod"
    );
    while epoch::run(&epochs, admissible.clone(), cancellation.cancelled())
        .await
        .is_err()
    {
        tracing::error!(
            event = "credential_relay_drain_failed",
            environment_id = %environment,
            "credential relay did not drain; starting a fresh relay"
        );
        tokio::select! {
            _ = cancellation.cancelled() => break,
            _ = tokio::time::sleep(RESTART_DELAY) => {}
        }
    }
    tracing::info!(
        event = "credential_relay_stopped",
        environment_id = %environment,
        "credential relay stopped"
    );
}

/// The bound Pod's or `metal-v2` VM's daemon, preferring its live-verified Pod
/// IP over the cluster Service (or the `MetalDriver` daemon tunnel on
/// `metal-v2`), with the credential of exactly that workspace. Each epoch opens
/// its own connection to it.
fn daemon_target(config: &RelayConfig, target: &Target) -> anyhow::Result<DaemonTarget> {
    let environment = target.environment_id.to_string();
    let endpoint = if target.namespace == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2 {
        let Some(lookup) = &config.pod_lookup else {
            anyhow::bail!("metal-v2 credential relay requires a runtime driver");
        };
        DaemonEndpoint::MetalV2 {
            pool: lookup.pool.clone(),
            runtime: Arc::clone(&lookup.runtime),
            namespace: target.namespace.clone(),
            environment_id: environment.clone(),
        }
    } else {
        match &config.pod_lookup {
            Some(lookup) => DaemonEndpoint::LiveVerifiedPod {
                pool: lookup.pool.clone(),
                runtime: Arc::clone(&lookup.runtime),
                namespace: config.namespace.clone(),
                environment_id: environment.clone(),
                pod_uid: target.pod_uid.clone(),
            },
            None => DaemonEndpoint::Static(crate::daemon_rpc::cluster_daemon_endpoint(
                &config.namespace,
                &environment,
            )),
        }
    };
    Ok(DaemonTarget {
        endpoint,
        credential: Zeroizing::new(daemon_credential_for(
            &config.session_secret,
            &environment,
            &target.pod_uid,
            target.scope,
        )?),
    })
}

/// Runs while this process leads, relaying every live binding of its sandbox
/// namespace. Inert without the platform credential runtime.
pub(crate) async fn credential_relay_loop(ctx: Arc<WorkerContext>, leadership: Arc<Leadership>) {
    let Some(runtime) = ctx.sandbox_cfg.credential_runtime.as_ref() else {
        tracing::info!("credential relay: no platform credential runtime; inert");
        return;
    };
    let broker = match ClientTlsEndpoint::new(
        runtime.broker_https_origin(),
        PathBuf::from(CREDENTIAL_RELAY_BROKER_ROOTS_FILE),
    ) {
        Ok(broker) => broker,
        Err(error) => {
            tracing::error!(%error, "credential relay: invalid broker endpoint; inert");
            return;
        }
    };
    let config = Arc::new(RelayConfig {
        namespace: ctx.sandbox_cfg.sandbox_namespace.clone(),
        session_secret: Zeroizing::new(ctx.sandbox_cfg.session_secret.clone()),
        relay_token: PathBuf::from(CREDENTIAL_RELAY_TOKEN_PATH),
        broker: BrokerEndpoint::Tls(broker),
        limits: Limits::DEFAULT,
        front_doors: ctx.front_doors.clone(),
        pod_lookup: ctx.runtime.as_ref().map(|runtime| PodLookup {
            pool: ctx.pool.clone(),
            runtime: Arc::clone(runtime),
        }),
    });
    let mut relays = Relays::default();
    let mut _serving: Option<LeaderPass> = None;
    // Hold the environment-notifications PgListener only while leading so
    // standby orchestration replicas do not pin an idle main-pool connection.
    let mut notifications: Option<(
        mpsc::Receiver<RelayNotification>,
        tokio::task::JoinHandle<()>,
    )> = None;
    let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        // `None` is the periodic pass over every environment; a notification
        // passes over only its environment.
        let notification = match notifications.as_mut() {
            Some((rx, _)) => tokio::select! {
                _ = ticker.tick() => None,
                Some(notification) = rx.recv() => Some(notification),
            },
            None => {
                ticker.tick().await;
                None
            }
        };
        // Live relays are one long pass: a draining leader waits until they
        // are stopped here before the next one can start its own.
        match leadership.pass() {
            Some(pass) => {
                _serving = Some(pass);
                if notifications.is_none() {
                    notifications = Some(spawn_environment_notifications(ctx.pool.clone()));
                }
            }
            None => {
                relays.stop_all();
                if let Some((_, handle)) = notifications.take() {
                    handle.abort();
                }
                _serving = None;
                continue;
            }
        }
        if notification.is_none()
            && config.front_doors.is_none()
            && let Err(error) = settle_not_intercepted_older_than(
                &ctx.pool,
                &config.namespace,
                Duration::from_secs(10),
            )
            .await
        {
            tracing::warn!(%error, "credential relay: settle undecided bindings failed");
        }
        let only = notification.map(RelayNotification::environment_id);
        let live = match notification {
            None => live_targets(&ctx.pool, &config.namespace).await,
            Some(notification) if relays.should_reconcile(notification) => {
                live_target(&ctx.pool, &config.namespace, notification.environment_id())
                    .await
                    .map(|live| live.into_iter().collect())
            }
            Some(_) => continue,
        };
        match live {
            Ok(live) => relays.reconcile(&config, &live, only),
            // Keep the current relays; the broker still decides each request.
            Err(error) => tracing::warn!(%error, "credential relay: read live bindings failed"),
        }
    }
}

/// Every environment log or live binding hot-sync notification, from this
/// process's own listener. Each is a hint: the loop reads the environment's
/// live binding again before acting on it.
fn spawn_environment_notifications(
    pool: PgPool,
) -> (
    mpsc::Receiver<RelayNotification>,
    tokio::task::JoinHandle<()>,
) {
    let (sender, receiver) = mpsc::channel(NOTIFICATION_BUFFER);
    let handle = tokio::spawn(async move {
        loop {
            if let Err(error) = forward_notifications(&pool, &sender).await {
                tracing::warn!(%error, "credential relay: environment notifications failed");
            }
            tokio::time::sleep(LISTENER_RETRY).await;
        }
    });
    (receiver, handle)
}

async fn forward_notifications(
    pool: &PgPool,
    sender: &mpsc::Sender<RelayNotification>,
) -> anyhow::Result<()> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener.listen(ENVIRONMENT_LOGS_CHANNEL).await?;
    listener.listen(CREDENTIAL_RELAY_BINDINGS_CHANNEL).await?;
    loop {
        let Some(notification) = listener.try_recv().await? else {
            anyhow::bail!("environment notification connection lost");
        };
        if let Ok(environment) = Uuid::parse_str(notification.payload()) {
            let event = if notification.channel() == CREDENTIAL_RELAY_BINDINGS_CHANNEL {
                RelayNotification::BindingChanged(environment)
            } else {
                RelayNotification::EnvironmentLog(environment)
            };
            // A full queue drops the hint; the periodic pass still runs.
            let _ = sender.try_send(event);
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod database_tests;
