//! The leader `warm-pool` loop (Program #2238 C2): which warm pools this
//! replica wants, and when the runtime driver keeps them.
//!
//! `SANDBOX_WARM_POOL_SHAPES` names the shapes, each rendered by C1's
//! identity-free renderer (`render_configured_warm_pool`), and
//! `SANDBOX_WARM_POOL_MAX_NODE_PERCENT` the share of each schedulable runtime
//! node they may reserve together: 25% unless a deployment sets its own budget
//! (owner, 2026-11-08, #2238). Every 30 s the leader asks the driver for one
//! pass toward them ([`RuntimePools::keep_pools`]); on every tick it is not the
//! leader, it has the driver forget what earlier passes remembered.
//!
//! A starting replica warms its own pool of each shape a release is rotating
//! before it reports ready ([`warm_own_pools`], #3572), while the outgoing
//! replicas keep claiming from theirs.
//!
//! Inert by default: with `SANDBOX_WARM_POOL_SHAPES` empty or unset the loop
//! logs once and returns before it asks the driver for anything. An invalid
//! value is logged and wants no pool, so every existing one drains.
//!
//! [`RuntimePools::keep_pools`]: crate::runtime::RuntimePools::keep_pools

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use prometheus::{IntCounterVec, Opts, register_int_counter_vec};

use super::WorkerContext;
#[cfg(test)]
use super::create::SandboxWorkerCfg;
use super::image_cache::ImageCacheConfig;
use super::loops::Leadership;
use crate::runtime::{PoolPass, RuntimeDriver, WantedPools};
use crate::sandbox::direct_pool::reconciler::{
    DirectPoolReconcilerState, reconcile_once as reconcile_direct_pools_once,
};
pub use crate::worker_config::{
    MAX_NODE_PERCENT_ENV, Startup, WarmPoolConfig, parse_max_node_percent, startup,
    warm_pool_config_valid_metric as config_valid_metric,
};

const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
/// Fast reconcile cadence for direct warm-Pod pools so leased slots promote
/// and refill quickly without waiting 30 s.
const DIRECT_RECONCILE_INTERVAL: Duration = Duration::from_secs(3);

static DIRECT_POOL_REFILL_NOTIFY: OnceLock<tokio::sync::Notify> = OnceLock::new();
static DIRECT_POOL_LAST_LEASE_EPOCH_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

fn direct_pool_refill_notify() -> &'static tokio::sync::Notify {
    DIRECT_POOL_REFILL_NOTIFY.get_or_init(tokio::sync::Notify::new)
}

fn epoch_millis_now() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

/// Wake the local leader's direct warm-pool reconciler right after a create
/// leases a slot so refill begins once any active burst quiets down.
pub(crate) fn notify_direct_pool_refill() {
    DIRECT_POOL_LAST_LEASE_EPOCH_MS.store(epoch_millis_now(), std::sync::atomic::Ordering::Relaxed);
    direct_pool_refill_notify().notify_one();
}

fn direct_lease_recently_active(quiet: Duration) -> bool {
    let last = DIRECT_POOL_LAST_LEASE_EPOCH_MS.load(std::sync::atomic::Ordering::Relaxed);
    if last == 0 {
        return false;
    }
    let quiet_ms = u64::try_from(quiet.as_millis()).unwrap_or(u64::MAX);
    epoch_millis_now().saturating_sub(last) < quiet_ms
}
/// Quiet period after a direct warm-pool lease notification before running a
/// refill pass so replacement Pod/PVC creation does not contend with an active
/// burst on kube-apiserver, bounded by [`DIRECT_REFILL_DEBOUNCE_MAX`].
const DIRECT_REFILL_DEBOUNCE_QUIET: Duration = Duration::from_secs(2);
const DIRECT_REFILL_DEBOUNCE_MAX: Duration = Duration::from_secs(5);

async fn debounce_refill_notification(
    refill: &tokio::sync::Notify,
    quiet: Duration,
    max_wait: Duration,
) {
    let deadline = tokio::time::Instant::now() + max_wait;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return;
        }
        let step = quiet.min(deadline.saturating_duration_since(now));
        tokio::select! {
            _ = tokio::time::sleep(step) => return,
            _ = refill.notified() => {}
        }
    }
}

/// Leader-gated; runs until the process exits. Inert without configuration.
pub(crate) async fn warm_pool_loop(ctx: Arc<WorkerContext>, leadership: Arc<Leadership>) {
    let image_cache = ImageCacheConfig::from_env(&ctx.sandbox_cfg)
        .map(|config| config.map(|config| config.render.namespace));
    let config = match startup(&ctx.sandbox_cfg, image_cache) {
        Startup::Reconcile(config) => config,
        Startup::Inert => {
            tracing::info!("warm pools: no shapes configured; the reconciler is inert");
            return;
        }
    };
    if config.wanted.draining {
        record_result(PassResult::InvalidConfig);
    } else {
        config_valid_metric().set(1);
    }
    let Some(runtime) = ctx.runtime.clone() else {
        tracing::warn!("warm pools: Kubernetes access unavailable; not reconciling");
        return;
    };
    tracing::info!(
        namespace = %config.placement.namespace,
        pools = config.wanted.pools.len(),
        max_node_percent = config.wanted.max_host_percent,
        image_cache = config.wanted.image_cache_namespace.as_deref().unwrap_or("disabled"),
        draining = config.wanted.draining,
        "warm pools: reconciling configured shapes"
    );
    run_direct_warm_pool_loop(ctx, leadership, runtime, &config).await;
}

/// Leader-gated direct warm-Pod pool loop. Drains any leftover legacy
/// `SandboxWarmPool`s alongside maintaining direct slots.
async fn run_direct_warm_pool_loop(
    ctx: Arc<WorkerContext>,
    leadership: Arc<Leadership>,
    runtime: Arc<dyn RuntimeDriver>,
    config: &WarmPoolConfig,
) {
    let Some(kube) = ctx.kube.clone() else {
        tracing::warn!("direct warm pools: Kubernetes client unavailable; not reconciling");
        return;
    };
    tracing::info!(
        namespace = %config.placement.namespace,
        pools = config.wanted.pools.len(),
        max_node_percent = config.wanted.max_host_percent,
        "direct warm pools: enabled; reconciling direct Pod+PVC slots"
    );
    let legacy_drain_config = WarmPoolConfig {
        placement: config.placement.clone(),
        wanted: WantedPools {
            pools: Vec::new(),
            max_host_percent: config.wanted.max_host_percent,
            image_cache_namespace: None,
            draining: true,
        },
    };
    let mut state = DirectPoolReconcilerState::default();
    let mut ticker = tokio::time::interval(DIRECT_RECONCILE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut legacy_drain_ticker = tokio::time::interval(RECONCILE_INTERVAL);
    legacy_drain_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let refill = direct_pool_refill_notify();
    loop {
        let mut run_legacy_drain = false;
        tokio::select! {
            _ = ticker.tick() => {
                if direct_lease_recently_active(DIRECT_REFILL_DEBOUNCE_QUIET) {
                    debounce_refill_notification(
                        refill,
                        DIRECT_REFILL_DEBOUNCE_QUIET,
                        DIRECT_REFILL_DEBOUNCE_MAX,
                    )
                    .await;
                }
            }
            _ = refill.notified() => {
                debounce_refill_notification(
                    refill,
                    DIRECT_REFILL_DEBOUNCE_QUIET,
                    DIRECT_REFILL_DEBOUNCE_MAX,
                )
                .await;
            }
            _ = legacy_drain_ticker.tick() => {
                run_legacy_drain = true;
            }
        }
        let pass = leadership.pass();
        if pass.is_none() {
            state.reset();
            runtime.forget_pool_memory();
            continue;
        }
        if let Err(error) = runtime.ensure_placement(&config.placement).await {
            tracing::warn!(error = %format!("{error:#}"), "direct warm pools: the Sandbox namespace is not ready; nothing written");
            record_result(PassResult::Error);
            drop(pass);
            continue;
        }
        let result = match reconcile_direct_pools_once(
            &kube,
            &ctx.pool_db,
            runtime.as_ref(),
            &ctx.sandbox_cfg,
            &config.placement,
            &config.wanted,
            &mut state,
            ctx.cell_control.as_deref(),
        )
        .await
        {
            Ok(outcome) => PassResult::from(outcome),
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "direct warm pools: reconcile failed; retrying");
                PassResult::Error
            }
        };
        record_result(result);
        if run_legacy_drain {
            let _ = tick(runtime.as_ref(), &legacy_drain_config, true).await;
        }
        drop(pass);
    }
}

/// One tick of the loop: the leader has the driver keep the pools; any other
/// replica has it forget what earlier passes remembered, so a leader elected
/// later starts afresh. `None` when no pass ran.
async fn tick(
    runtime: &dyn RuntimeDriver,
    config: &WarmPoolConfig,
    leader: bool,
) -> Option<PassResult> {
    if !leader {
        runtime.forget_pool_memory();
        return None;
    }
    // The cluster's Sandbox network and admission policies select the
    // namespace by its labels; a pool member in a namespace without them would
    // run outside both, so nothing is written there.
    if let Err(error) = runtime.ensure_placement(&config.placement).await {
        tracing::warn!(error = %format!("{error:#}"), "warm pools: the Sandbox namespace is not ready; nothing written");
        return Some(PassResult::Error);
    }
    Some(
        match runtime.keep_pools(&config.placement, &config.wanted).await {
            Ok(pass) => PassResult::from(pass),
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "warm pools: reconcile failed; retrying");
                PassResult::Error
            }
        },
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PassResult {
    Unchanged,
    /// The controller lacks C0's claim safety: nothing was written.
    Held,
    Wrote,
    Conflict,
    Error,
    InvalidConfig,
}

impl PassResult {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Held => "held",
            Self::Wrote => "wrote",
            Self::Conflict => "conflict",
            Self::Error => "error",
            Self::InvalidConfig => "invalid_config",
        }
    }
}

impl From<PoolPass> for PassResult {
    fn from(pass: PoolPass) -> Self {
        match pass {
            PoolPass::Unchanged => Self::Unchanged,
            PoolPass::Held => Self::Held,
            PoolPass::Wrote => Self::Wrote,
            PoolPass::Conflict => Self::Conflict,
        }
    }
}

static RECONCILES: OnceLock<IntCounterVec> = OnceLock::new();

fn record_result(result: PassResult) {
    RECONCILES
        .get_or_init(|| {
            register_int_counter_vec!(
                Opts::new(
                    "codewire_warm_pool_reconciles_total",
                    "Warm-pool reconcile passes by closed result."
                ),
                &["result"]
            )
            .expect("warm pool reconcile metric registration must be unique")
        })
        .with_label_values(&[result.as_str()])
        .inc();
}

#[cfg(test)]
#[path = "warm_pool/tests.rs"]
mod tests;
