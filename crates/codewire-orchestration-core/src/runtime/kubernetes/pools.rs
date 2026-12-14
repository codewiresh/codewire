//! Pool-birth verification for legacy `SandboxWarmPool`-born claims.

use super::super::{RuntimeObservation, WantedPool};
use super::rendering::KubernetesRenderConfig;
use super::warm_pools::render_pool_from;
use crate::egress::own_mode::SandboxMode;
use crate::sandbox::warm_pool::{pod_spec_pool_revision, sandbox_matches_rendering};

/// Whether `observation` is a member born of `pool` as this replica renders
/// it (Program #2238 C3): the Claim names the pool, the Sandbox is exactly
/// its template, and the Pod booted from its revision. The pool is rendered
/// in the member's own egress mode, read from its Sandbox, so a member
/// claimed before a switch is judged by its own pool revision and a broker
/// one by a broker pool's (#6070). `Err` names the first path that differs.
pub(super) fn pool_birth(
    config: &KubernetesRenderConfig,
    namespace: &str,
    pool: &WantedPool,
    observation: &RuntimeObservation,
) -> Result<(), String> {
    let member = SandboxMode::of(
        observation.runtime.name.as_deref().unwrap_or_default(),
        &observation.runtime.json,
    );
    let expected = config
        .pool_of_profile(pool.configured.shape, pool.profile.as_deref(), &member)
        .and_then(|opts| render_pool_from(namespace, &opts, pool))
        .map_err(|error| format!("pool rendering: {error:#}"))?
        .objects;
    if observation.pool != expected.name {
        return Err("/spec/warmPoolRef/name".to_owned());
    }
    sandbox_matches_rendering(&observation.runtime.json, &expected.template)?;
    if pod_spec_pool_revision(&observation.member.spec_json) != Some(expected.revision.as_str()) {
        return Err("pod /spec/containers/workspace/env".to_owned());
    }
    Ok(())
}
