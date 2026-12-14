//! Routing a create to a shared warm pool (Program #2238 C3).
//!
//! A create claims from a pool only when every condition holds: a poolable
//! tier (`standard` or `gvisor`), exactly the canonical workspace image, no
//! dedicated CPU the pools do
//! not give (#3635), a binding listener, an
//! exact configured shape with members, an own identity-free rendering equal
//! to the pool's (design invariant 10, which covers CPU, memory, disk,
//! storage class, runtime and images), a controller that shows C0's claim
//! safety, a live pool and template at this replica's own revision and spec,
//! and no unclaimed member of another revision. Anything else goes cold,
//! unchanged. With no shape configured the decision is made before any
//! Kubernetes read.
//!
//! A pool Claim carries only `warmPoolRef` and the identity labels, so the
//! agent-sandbox controller may adopt a member. The bind then requires the
//! adopted Sandbox to be exactly this environment's rendering; a definitive
//! failure re-claims cold ([`super::reclaim_cold`]).

use std::sync::OnceLock;

use prometheus::{IntCounterVec, Opts, register_int_counter_vec};

use super::{SandboxWorkerCfg, workspace_binding_configured};
use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::runtime::{Placement, PoolState, RenderingIntent, RuntimeDriver, WantedPool};
use crate::sandbox::canonical_workspace_runtime_image;
use crate::sandbox::template::CpuSharingRatio;
use crate::worker::env_data::EnvironmentRow;

/// Where one create claims from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    /// The shared pool named here.
    Pool {
        name: String,
    },
    Cold(ColdReason),
}

/// Why a create went cold. Closed metric labels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColdReason {
    /// No shape is configured (or the configuration is invalid).
    Unconfigured,
    /// Not a poolable tier (`standard` or `gvisor`): confidential is never pooled.
    Tier,
    /// Not exactly the canonical workspace image.
    Image,
    /// The organization has dedicated CPU and the pools share (#3635).
    DedicatedCpu,
    /// No binding listener to render the workspace against.
    Identity,
    /// No configured shape with members equals this environment's shape.
    Shape,
    /// The environment's own rendering differs from the pool's.
    Rendering,
    /// The live pool or template is missing, empty, terminating or at another
    /// revision or spec (a rotation, or another release's replica).
    Revision,
    /// The agent-sandbox controller shows no C0 claim safety on the pool: no
    /// `status.observedGeneration` at its generation (review H1).
    Controller,
    /// An unclaimed member still carries another revision in its Pod spec;
    /// the reconciler replaces it first (review M1).
    StaleMembers,
    /// The live pool could not be read.
    Unavailable,
    /// A pool-born Claim failed its first bind and was re-claimed.
    Reclaimed,
    /// It starts from a hosted snapshot, and a pool member already has a disk.
    SourceSnapshot,
}

impl ColdReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unconfigured => "cold_unconfigured",
            Self::Tier => "cold_tier",
            Self::Image => "cold_image",
            Self::DedicatedCpu => "cold_dedicated_cpu",
            Self::Identity => "cold_identity",
            Self::Shape => "cold_shape",
            Self::Rendering => "cold_rendering",
            Self::Revision => "cold_revision",
            Self::Controller => "cold_controller",
            Self::StaleMembers => "cold_stale_members",
            Self::Unavailable => "cold_unavailable",
            Self::Reclaimed => "cold_reclaimed",
            Self::SourceSnapshot => "cold_source_snapshot",
        }
    }
}

/// The configuration half: the pool this environment may claim from, when
/// every static condition holds.
pub fn pool_candidate(
    cfg: &SandboxWorkerCfg,
    env: &EnvironmentRow,
    image_ref: &str,
    intent: &RenderingIntent,
) -> Result<WantedPool, ColdReason> {
    let resolved = match cfg.configured_warm_pools() {
        Ok(Some(resolved)) if !resolved.pools.is_empty() => resolved,
        _ => return Err(ColdReason::Unconfigured),
    };
    if !matches!(env.isolation_tier.as_str(), "standard" | "gvisor") {
        return Err(ColdReason::Tier);
    }
    if env.source_snapshot_id.is_some() || intent.identity.source_snapshot_id.is_some() {
        return Err(ColdReason::SourceSnapshot);
    }
    fn effective_profile<'a>(
        profile_override: Option<&'a str>,
        default_profile: &'a str,
    ) -> &'a str {
        profile_override
            .map(str::trim)
            .filter(|profile| !profile.is_empty())
            .unwrap_or(default_profile)
    }
    let default_profile = cfg.runtime_profile.trim();
    let pooled_image_for = |profile: &str| {
        crate::sandbox::template::default_workspace_image(
            profile,
            cfg.standard_runtime.as_ref(),
            canonical_workspace_runtime_image(),
        )
    };
    let env_profile = KubernetesRenderConfig::from(cfg)
        .intent_runtime_spec(intent)
        .profile;
    let trimmed_image = image_ref.trim();
    let any_profile_matches_image = resolved.pools.iter().any(|entry| {
        trimmed_image
            == pooled_image_for(effective_profile(entry.profile.as_deref(), default_profile))
    });
    if !any_profile_matches_image {
        return Err(ColdReason::Image);
    }
    if env.dedicated_cpu && cfg.cpu_sharing_ratio != CpuSharingRatio::NONE {
        return Err(ColdReason::DedicatedCpu);
    }
    if !workspace_binding_configured(cfg) {
        return Err(ColdReason::Identity);
    }
    let shape = intent.shape;
    // Prefer a pool entry whose shape, member count, profile, and pooled image
    // match this environment; otherwise fall back to any active entry of the
    // exact shape so the driver reports `RenderingDiffers` when profiles differ.
    let entry = resolved
        .pools
        .iter()
        .find(|entry| {
            let profile = effective_profile(entry.profile.as_deref(), default_profile);
            entry.configured.shape == shape
                && entry.configured.members > 0
                && entry.prewarm_browser == intent.prewarm_browser
                && profile == env_profile
                && trimmed_image == pooled_image_for(profile)
        })
        .or_else(|| {
            resolved.pools.iter().find(|entry| {
                entry.configured.shape == shape
                    && entry.configured.members > 0
                    && entry.prewarm_browser == intent.prewarm_browser
            })
        })
        .ok_or(ColdReason::Shape)?;
    // The driver renders the pool, and answers whether it renders at all
    // (`cold_shape`) and whether this environment's rendering is the pool's
    // (`cold_rendering`).
    Ok(WantedPool {
        configured: entry.configured,
        profile: entry.profile.clone(),
        prewarm_browser: entry.prewarm_browser,
        allow_unpinned_images: cfg.allow_diagnostic_runtime,
    })
}

/// The live half: what the driver says of the pool, as a route.
async fn live_route(
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    pool: &WantedPool,
    intent: &RenderingIntent,
) -> anyhow::Result<Route> {
    Ok(match runtime.pool_state(placement, pool, intent).await? {
        PoolState::Claimable { pool } => Route::Pool { name: pool },
        PoolState::NoPools => Route::Cold(ColdReason::Unconfigured),
        PoolState::Unrenderable => Route::Cold(ColdReason::Shape),
        PoolState::RenderingDiffers => Route::Cold(ColdReason::Rendering),
        PoolState::NotCurrent => Route::Cold(ColdReason::Revision),
        PoolState::ControllerIncapable => Route::Cold(ColdReason::Controller),
        PoolState::StaleMembers => Route::Cold(ColdReason::StaleMembers),
    })
}

fn record_route(env_id: &str, route: &Route) {
    // The counter resets with the replica; the log keeps why a create of a
    // pooled deployment went cold (#3852). No pool configured is not news.
    if let Route::Cold(reason) = route
        && !matches!(reason, ColdReason::Unconfigured)
    {
        tracing::info!(
            env = env_id,
            route = reason.as_str(),
            "environment creating cold"
        );
    }
    routes_metric()
        .with_label_values(&[match route {
            Route::Pool { .. } => "pool",
            Route::Cold(reason) => reason.as_str(),
        }])
        .inc();
}

/// Classify a cold create when direct warm-Pod pools are enabled, without
/// querying legacy `SandboxWarmPool` objects or routing to `Route::Pool`.
pub(crate) fn route_cold_for_direct_pool(
    cfg: &SandboxWorkerCfg,
    env: &EnvironmentRow,
    image_ref: &str,
    intent: &RenderingIntent,
    reclaimed: bool,
) -> Route {
    let route = if reclaimed {
        Route::Cold(ColdReason::Reclaimed)
    } else {
        match pool_candidate(cfg, env, image_ref, intent) {
            Err(reason) => Route::Cold(reason),
            Ok(_) => Route::Cold(ColdReason::Unavailable),
        }
    };
    record_route(&env.id, &route);
    route
}

/// Decide one create's route, and count it.
pub(crate) async fn route(
    cfg: &SandboxWorkerCfg,
    env: &EnvironmentRow,
    image_ref: &str,
    intent: &RenderingIntent,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    reclaimed: bool,
) -> Route {
    let route = if reclaimed {
        Route::Cold(ColdReason::Reclaimed)
    } else {
        match pool_candidate(cfg, env, image_ref, intent) {
            Err(reason) => Route::Cold(reason),
            Ok(pool) => match live_route(runtime, placement, &pool, intent).await {
                Ok(route) => route,
                Err(error) => {
                    tracing::warn!(env = %env.id, error = %format!("{error:#}"), "warm pool unavailable; creating cold");
                    Route::Cold(ColdReason::Unavailable)
                }
            },
        }
    };
    record_route(&env.id, &route);
    route
}

/// Count one pre-routed inline warm-pool claim (#6790).
pub(crate) fn record_pool_route() {
    routes_metric().with_label_values(&["pool"]).inc();
}

static ROUTES: OnceLock<IntCounterVec> = OnceLock::new();
static RECLAIMS: OnceLock<IntCounterVec> = OnceLock::new();

fn routes_metric() -> &'static IntCounterVec {
    ROUTES.get_or_init(|| {
        register_int_counter_vec!(
            Opts::new(
                "codewire_warm_pool_routes_total",
                "Environment creates by route: a shared warm pool, or cold with a closed reason."
            ),
            &["route"]
        )
        .expect("warm pool route metric registration must be unique")
    })
}

/// Count one cold re-claim of a pool-born Claim by its result.
pub(crate) fn record_reclaim(result: &str) {
    RECLAIMS
        .get_or_init(|| {
            register_int_counter_vec!(
                Opts::new(
                    "codewire_warm_pool_reclaims_total",
                    "Pool-born Claims deleted and re-claimed cold after a definitive bind-check failure."
                ),
                &["result"]
            )
            .expect("warm pool reclaim metric registration must be unique")
        })
        .with_label_values(&[result])
        .inc();
}

#[cfg(test)]
#[path = "pool_route_tests.rs"]
mod tests;
