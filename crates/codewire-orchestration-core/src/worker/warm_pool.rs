//! The leader `warm-pool` loop (Program #2238 C2): which warm pools this
//! replica wants, and when the runtime driver keeps them.
//!
//! `SANDBOX_WARM_POOL_SHAPES` names the shapes, each rendered by C1's
//! identity-free renderer (`render_configured_warm_pool`), and
//! `SANDBOX_WARM_POOL_MAX_NODE_PERCENT` the share of the smallest runtime node
//! they may reserve together: 25% unless a deployment sets its own budget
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

use prometheus::{IntCounterVec, IntGauge, Opts};
use prometheus::{register_int_counter_vec, register_int_gauge};
use tokio::sync::watch;

use super::WorkerContext;
use super::create::{SandboxWorkerCfg, render_configured_warm_pool_for_profile};
use super::image_cache::ImageCacheConfig;
use super::loops::Leadership;
use crate::runtime::{Placement, PoolPass, RuntimeDriver, WantedPool, WantedPools};
use crate::sandbox::direct_pool::{
    direct_warm_pool_enabled,
    reconciler::{DirectPoolReconcilerState, reconcile_once as reconcile_direct_pools_once},
};
use crate::sandbox::runtime_config::DEFAULT_WARM_POOL_MAX_NODE_PERCENT;

const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
/// Faster reconcile cadence when `CODEWIRE_DIRECT_WARM_POOL=true` so leased
/// slots promote and refill quickly without waiting 30 s.
const DIRECT_RECONCILE_INTERVAL: Duration = Duration::from_secs(3);

static DIRECT_POOL_REFILL_NOTIFY: OnceLock<tokio::sync::Notify> = OnceLock::new();

fn direct_pool_refill_notify() -> &'static tokio::sync::Notify {
    DIRECT_POOL_REFILL_NOTIFY.get_or_init(tokio::sync::Notify::new)
}

/// Wake the local leader's direct warm-pool reconciler right after a create
/// leases a slot so refill begins immediately.
pub(crate) fn notify_direct_pool_refill() {
    direct_pool_refill_notify().notify_one();
}
pub const MAX_NODE_PERCENT_ENV: &str = "SANDBOX_WARM_POOL_MAX_NODE_PERCENT";
const DEFAULT_MAX_NODE_PERCENT: u8 = DEFAULT_WARM_POOL_MAX_NODE_PERCENT;
/// How long a starting replica waits for its own revision's pools before it
/// reports ready anyway, so a release never stalls on a pool (#3572).
pub const WARM_UP_BOUND: Duration = Duration::from_secs(3 * 60);
/// How long a starting replica may take to tell whether a release is rotating
/// its pools. Past it, the start is treated as not rotating, so a slow API
/// never holds a start that has nothing to warm.
const ROTATION_CHECK_BOUND: Duration = Duration::from_secs(15);

pub(crate) fn parse_max_node_percent(value: &str) -> anyhow::Result<u8> {
    if value.is_empty() {
        return Ok(DEFAULT_MAX_NODE_PERCENT);
    }
    let percent = value.parse::<u8>().ok();
    anyhow::ensure!(
        value.bytes().all(|byte| byte.is_ascii_digit())
            && percent.is_some_and(|percent| (1..=100).contains(&percent)),
        "{MAX_NODE_PERCENT_ENV} must be a whole number from 1 to 100"
    );
    Ok(percent.expect("the percentage was validated"))
}

/// What this replica reconciles toward, and where.
#[derive(Clone, Debug)]
pub struct WarmPoolConfig {
    pub placement: Placement,
    pub wanted: WantedPools,
}

/// What the loop does at startup.
#[derive(Debug)]
pub enum Startup {
    /// No shape configured: no Kubernetes access at all.
    Inert,
    Reconcile(WarmPoolConfig),
}

/// Decide startup. No shape configured is inert. A configured value that is
/// invalid, or that any renderer refusal rejects, never leaves existing pools
/// unmanaged: the reconciler runs with no desired pool, so each existing one
/// is drained and removed once unreferenced (review L7), still only on a
/// capable controller.
pub fn startup(cfg: &SandboxWorkerCfg, image_cache: anyhow::Result<Option<String>>) -> Startup {
    if !cfg.has_warm_pools_configured() {
        return Startup::Inert;
    }
    match image_cache.and_then(|namespace| WarmPoolConfig::from_cfg(cfg, namespace)) {
        Ok(Some(config)) => Startup::Reconcile(config),
        Ok(None) => Startup::Inert,
        Err(error) => {
            config_valid_metric().set(0);
            tracing::error!(error = %format!("{error:#}"), "warm pools: invalid configuration; draining every existing pool");
            let namespace = cfg.sandbox_namespace.trim();
            if namespace.is_empty() {
                return Startup::Inert;
            }
            Startup::Reconcile(WarmPoolConfig {
                placement: Placement::new(namespace),
                wanted: WantedPools {
                    pools: Vec::new(),
                    max_host_percent: DEFAULT_MAX_NODE_PERCENT,
                    image_cache_namespace: None,
                    draining: true,
                },
            })
        }
    }
}

impl WarmPoolConfig {
    /// `Ok(None)` when no shape is configured. Every configured shape renders
    /// through C1's identity-free renderer, so a missing binding listener, a
    /// confidential or unmanaged runtime, or an unpinned image outside a
    /// diagnostic cluster refuses the whole configuration.
    pub fn from_cfg(
        cfg: &SandboxWorkerCfg,
        image_cache_namespace: Option<String>,
    ) -> anyhow::Result<Option<Self>> {
        let Some(resolved) = cfg.configured_warm_pools()? else {
            return Ok(None);
        };
        let max_node_percent = resolved.max_node_percent;
        let namespace = cfg.sandbox_namespace.trim();
        anyhow::ensure!(!namespace.is_empty(), "sandbox namespace is not configured");
        let pools = resolved
            .pools
            .into_iter()
            .map(|entry| {
                // Rendered once here only to refuse a configuration that
                // cannot render; the driver renders what it keeps.
                render_configured_warm_pool_for_profile(
                    cfg,
                    entry.configured.shape,
                    entry.configured.members,
                    entry.profile.as_deref(),
                )?;
                Ok(WantedPool {
                    configured: entry.configured,
                    profile: entry.profile,
                    allow_unpinned_images: cfg.allow_diagnostic_runtime,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(Some(Self {
            placement: Placement::new(namespace),
            wanted: WantedPools {
                pools,
                max_host_percent: max_node_percent,
                image_cache_namespace,
                draining: false,
            },
        }))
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
    if direct_warm_pool_enabled() {
        run_direct_warm_pool_loop(ctx, leadership, runtime, &config).await;
        return;
    }
    if !config.wanted.pools.is_empty() {
        let cache_runtime = runtime.clone();
        let cache_placement = config.placement.clone();
        let cache_pools = config.wanted.pools.clone();
        tokio::spawn(async move {
            let mut refresh = tokio::time::interval(Duration::from_secs(2));
            refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                refresh.tick().await;
                for pool in &cache_pools {
                    cache_runtime.trigger_warm_pool_cache_refresh(&cache_placement, pool);
                }
            }
        });
    }
    let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);
    loop {
        ticker.tick().await;
        let pass = leadership.pass();
        if let Some(result) = tick(runtime.as_ref(), &config, pass.is_some()).await {
            record_result(result);
        }
        drop(pass);
    }
}

/// Leader-gated direct warm-Pod pool loop active when `CODEWIRE_DIRECT_WARM_POOL=true`.
/// Drains any leftover legacy `SandboxWarmPool`s alongside maintaining direct slots.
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
            _ = ticker.tick() => {}
            _ = refill.notified() => {}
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
            &ctx.pool,
            runtime.as_ref(),
            &ctx.sandbox_cfg,
            &config.placement,
            &config.wanted,
            &mut state,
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

/// #3572: during a release, this replica reports ready only once its own
/// revision's pool of each rotating shape has a ready member, so the outgoing
/// replicas keep serving from their full pools meanwhile and no create misses.
/// A shape rotates when this revision's pool is missing and a pool of the
/// shape at another revision exists: only then does this create the missing
/// template and pool, with one member, and wait. The leader then sizes it to
/// the node cap and drains the older revision (`plan`). Not leader-gated.
///
/// `ready` gates both of orchestration's ways in: `/readyz`, which holds its
/// HTTP traffic, and the start of its Temporal worker ([`pools_warmed`]), which
/// would otherwise run workflow and activity tasks, a create among them, from
/// the still-empty pool (#3572: one create missed so on Dev, 2026-10-30).
/// Anything else is ready at once and left to the leader: a restart beside its
/// own pools, even empty ones, a scale-up, a release that changes no template,
/// a fresh cluster and a newly configured shape. So stops, starts and deletes
/// wait only when a release rotates a pool, and then for at most
/// [`WARM_UP_BOUND`]. `ready` is also set on any error, and when telling
/// whether this start rotates takes longer than [`ROTATION_CHECK_BOUND`].
pub async fn warm_own_pools(ctx: Arc<WorkerContext>, ready: watch::Sender<bool>) {
    if direct_warm_pool_enabled() {
        ready.send_replace(true);
        return;
    }
    hold_until_warm(
        &ready,
        rotation(&ctx),
        |rotation| async { warm(ctx.require_runtime()?, rotation).await },
        ROTATION_CHECK_BOUND,
        WARM_UP_BOUND,
    )
    .await;
}

/// Waits until `ready` holds, or its sender is gone: the start of a replica's
/// Temporal worker during a release ([`warm_own_pools`]).
pub async fn pools_warmed(ready: &mut watch::Receiver<bool>) {
    let _ = ready.wait_for(|warm| *warm).await;
}

/// [`warm_own_pools`]'s gate: `decide` tells whether this start rotates, and
/// only a rotating start waits for `warm`, each within its bound.
async fn hold_until_warm<R, D, W, F>(
    ready: &watch::Sender<bool>,
    decide: D,
    warm: W,
    decide_bound: Duration,
    warm_bound: Duration,
) where
    D: std::future::Future<Output = anyhow::Result<Option<R>>>,
    W: FnOnce(R) -> F,
    F: std::future::Future<Output = anyhow::Result<()>>,
{
    match tokio::time::timeout(decide_bound, decide).await {
        Ok(Ok(Some(rotation))) => match tokio::time::timeout(warm_bound, warm(rotation)).await {
            Ok(Ok(())) => tracing::info!("warm pools: this revision's pools have ready members"),
            Ok(Err(error)) => tracing::warn!(
                error = %format!("{error:#}"),
                "warm pools: warm-up failed; ready, and starting the Temporal worker, without it"
            ),
            Err(_) => tracing::warn!(
                bound_seconds = warm_bound.as_secs(),
                "warm pools: this revision's pools have no ready member within the bound; \
                 ready, and starting the Temporal worker, without them"
            ),
        },
        Ok(Ok(None)) => {}
        Ok(Err(error)) => tracing::warn!(
            error = %format!("{error:#}"),
            "warm pools: could not tell whether this start rotates its pools; ready at once"
        ),
        Err(_) => tracing::warn!(
            bound_seconds = decide_bound.as_secs(),
            "warm pools: could not tell in time whether this start rotates its pools; ready at once"
        ),
    }
    ready.send_replace(true);
}

/// The pools a release is rotating, and where.
struct Rotation {
    placement: Placement,
    rotating: Vec<WantedPool>,
}

/// `None` when there is nothing to warm.
async fn rotation(ctx: &WorkerContext) -> anyhow::Result<Option<Rotation>> {
    let image_cache = ImageCacheConfig::from_env(&ctx.sandbox_cfg)
        .map(|config| config.map(|config| config.render.namespace));
    let Startup::Reconcile(config) = startup(&ctx.sandbox_cfg, image_cache) else {
        return Ok(None);
    };
    let Some(runtime) = ctx.runtime.as_deref() else {
        return Ok(None);
    };
    let rotating = runtime
        .rotating_pools(&config.placement, &config.wanted)
        .await?;
    if rotating.is_empty() {
        return Ok(None);
    }
    Ok(Some(Rotation {
        placement: config.placement,
        rotating,
    }))
}

/// Create each rotating shape's template and one-member pool, then wait until
/// every one has a ready member.
async fn warm(runtime: &dyn RuntimeDriver, rotation: Rotation) -> anyhow::Result<()> {
    // As `tick`: never a pool member in a namespace the cluster's Sandbox
    // policies don't select.
    runtime.ensure_placement(&rotation.placement).await?;
    runtime
        .warm_pools(&rotation.placement, &rotation.rotating)
        .await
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
static CONFIG_VALID: OnceLock<IntGauge> = OnceLock::new();

fn config_valid_metric() -> &'static IntGauge {
    CONFIG_VALID.get_or_init(|| {
        register_int_gauge!(
            "codewire_warm_pool_config_valid",
            "0 when warm-pool configuration is invalid and every existing pool drains."
        )
        .expect("warm pool config metric registration must be unique")
    })
}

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
