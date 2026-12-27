//! Leader-gated direct warm-Pod pool reconciler (#7060).
//!
//! Active only when `CODEWIRE_DIRECT_WARM_POOL=true`. Maintains pre-warmed,
//! identity-free workspace Pods paired 1:1 with workspace PVCs, backed by
//! `public.warm_pool_slots` for atomic `FOR UPDATE SKIP LOCKED` leasing across
//! orchestration replicas.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::Context as _;
use k8s_openapi::api::core::v1::{Node, PersistentVolumeClaim, Pod, TypedLocalObjectReference};
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, DeleteParams, ListParams, PostParams, Preconditions};
use prometheus::{IntGaugeVec, Opts, register_int_gauge_vec};
use sqlx::PgPool;

use super::attest::{
    attest_bound_direct_pvc, attest_warming_slot, expected_runtime_facts_from_template,
    pod_is_ready, pod_terminally_failed,
};
use super::blank_pvc::{blank_pvc_lease_key, pvc_matches_layout};
use super::blank_pvc_store::{delete_blank_pvc_row, lease_ready_blank_pvc_for_warm_slot};
use super::node_balance::{
    MAX_REBALANCE_DRAINS_PER_PASS, NODE_REBALANCE_MEMORY_CAP_PERCENT, RebalancePoolInput,
    RebalanceSlotCandidate, compute_node_memory_states, plan_node_rebalance_drains,
    plan_preferred_nodes_for_refill, subtract_pod_memory,
};
use super::oci_cache::{
    configured_oci_cache_config, primary_standard_oci_warm_shape, render_seeded_oci_warm_pool_opts,
};
use super::oci_cache_store::{OciCacheEntryRow, OciCacheState, list_oci_cache_entries};
use super::orphan_sweeper::{CELL_ORPHAN_SWEEP_GRACE, select_orphan_leased_slots};
use super::snapshot_prebind::{
    SNAPSHOT_PREBIND_MAX_WAIT, annotate_pvc_selected_node, pick_storage_node_for_snapshot_pvc,
    wait_for_snapshot_pvc_bound,
};
use super::store::{
    DirectSlotState, NewWarmPoolSlot, WarmPoolSlotRow, backfill_ready_slot_node_name,
    delete_slot_row, insert_warming_slot, list_destroyed_leased_slots, list_reconciler_slots,
    list_stale_leased_slots, mark_slot_draining, promote_slot_ready,
};
#[cfg(test)]
use super::warming_policy::{
    WARMING_BOUND_STARTING_STUCK_AGE, WARMING_PVC_PROVISIONING_STUCK_AGE, WARMING_STUCK_AGE,
    plan_fair_refill_indices,
};
use super::warming_policy::{
    plan_fair_refill_indices_with_warming, pod_is_unschedulable, warming_slot_stuck_age,
};
use super::{
    DIRECT_SLOT_PREFIX, generate_slot_name, render_direct_slot_objects,
    set_pod_workspace_pvc_claim_name,
};
use crate::cell_control::{CellControlClient, MAX_EXISTENCE_LOOKUP_IDS};
use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::runtime::kubernetes::warm_pools::{
    self, Budget, ClassOverheads, DesiredPool, RenderedPools, Reservation,
    age_rotation_drain_count, available_pool_budget_with_host_memory, clamp_members,
    image_cache_gate, member_max_age_for_slot, member_reservation, node_budget, node_unfit,
    pod_overhead, runtime_classes, selector_of, settle_effective_budget,
};
use crate::runtime::{
    Isolation, Placement, PoolPass, RuntimeDriver, RuntimeFacts, WantedPool, WantedPools,
};
use crate::sandbox::runtime_config::WARM_POOL_PRELOAD_BROWSER;
use crate::sandbox::template::{
    RUNTIME_CLASS_STANDARD, RUNTIME_PROFILE_STANDARD, StandardStorageLayout, TemplateOpts,
};
use crate::sandbox::warm_pool::{
    ConfiguredShape, RolloutFamilyKey, configured_rollout_epoch, pool_rollout_family,
    previous_pool_rollout_family, shape_label,
};
use crate::sandbox::{
    DIRECT_WARM_CLAIMED_NETWORK_POLICY, DIRECT_WARM_POOL_LABEL, DIRECT_WARM_POOL_NETWORK_POLICY,
    LABEL_ENV_ID, LABEL_TYPE,
};
use crate::worker_config::SandboxWorkerCfg;

/// Maximum new direct warm-Pod slots created per reconcile pass in steady state.
const MAX_CREATES_PER_PASS: usize = 16;

/// Maximum direct warm-Pod slots allowed in `warming` state concurrently across
/// passes during steady-state and rolling updates so rollouts stay within the
/// `+16` surge headroom budget (#7140, #7979).
const MAX_CONCURRENT_WARMING: usize = 16;

/// Burst-aware surge warming cap when a pool is severely depleted (empty or
/// high total deficit with low fill ratio) and neither a rollout, node
/// scheduling pressure, nor a storage delete storm is active.
const SURGE_CONCURRENT_WARMING: usize = 32;

/// Maximum new direct warm-Pod slots created per reconcile pass during burst surge.
const SURGE_CREATES_PER_PASS: usize = 32;

/// Minimum target size for a pool to trigger burst-aware surge refill.
const BURST_REFILL_MIN_POOL_TARGET: usize = 4;

/// Total deficit across all pools required (alongside a <25% pool) to trigger
/// burst-aware surge refill when no pool is completely empty.
const BURST_REFILL_TOTAL_DEFICIT_THRESHOLD: usize = 24;

/// Concurrency for parallel PVC+Pod creation during pool refill.
const CREATE_CONCURRENCY: usize = 12;

/// Maximum draining/orphan teardowns initiated per pass.
const MAX_TEARDOWNS_PER_PASS: usize = 16;

/// Maximum pool PVCs allowed in `Terminating` concurrently before the
/// reconciler defers further pool PVC deletes so CSI `DeleteVolume` RPCs do
/// not starve concurrent `CreateVolume` RPCs.
const MAX_TERMINATING_POOL_PVCS: usize = 8;

/// Stricter pool PVC termination cap while burst refill is actively recovering
/// depleted pools, reserving CSI worker capacity for `CreateVolume`.
const MAX_TERMINATING_POOL_PVCS_DURING_BURST: usize = 4;

/// A `ready` `standard` slot whose guest daemon never recorded `daemon_parked_at`
/// within this window (e.g. paused while orchestration was unreachable, or left
/// unparked across an upgrade) cannot be leased and is drained and replaced.
const UNPARKED_READY_STUCK_AGE: Duration = Duration::from_secs(2 * 60);

/// Unrecorded `cw-dpool-*` Pods/PVCs younger than this are skipped so in-flight
/// creates or Start-from-stopped recreations are never raced.
const UNRECORDED_ORPHAN_GRACE: Duration = Duration::from_secs(60);

static DIRECT_WARM_POOL_SLOTS: OnceLock<IntGaugeVec> = OnceLock::new();

fn direct_warm_pool_slots_metric() -> &'static IntGaugeVec {
    DIRECT_WARM_POOL_SLOTS.get_or_init(|| {
        register_int_gauge_vec!(
            Opts::new(
                "codewire_direct_warm_pool_slots",
                "Direct warm-Pod pool slots by shape, runtime profile, and state (target, ready, stale_ready, warming, draining)."
            ),
            &["shape", "profile", "state"]
        )
        .expect("direct warm pool slots metric registration must be unique")
    })
}

/// Leader memory across direct warm-pool passes; reset on leadership loss.
#[derive(Default)]
pub struct DirectPoolReconcilerState {
    budget: Option<(Budget, u8)>,
    clamped: BTreeMap<(String, String, String), i32>,
}

impl DirectPoolReconcilerState {
    pub fn reset(&mut self) {
        self.budget = None;
        self.clamped.clear();
    }
}

struct RenderedDirectPool {
    desired: DesiredPool,
    rollout_family: String,
    previous_rollout_family: String,
    shape: String,
    profile: String,
    opts: TemplateOpts,
    expected_runtime: RuntimeFacts,
    /// Optional ready OCI image cache `VolumeSnapshot` (`cw-ocicache-<16hex>`)
    /// used as the PVC `dataSource` for seeded custom-OCI warm-Pod slots.
    source_snapshot_name: Option<String>,
    /// Recorded LINSTOR storage node hosting `source_snapshot_name`, when known.
    source_snapshot_storage_node: Option<String>,
}

/// Run one leader reconciliation pass for direct warm-Pod pools.
#[allow(clippy::too_many_arguments)]
pub async fn reconcile_once(
    client: &kube::Client,
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    cfg: &SandboxWorkerCfg,
    placement: &Placement,
    wanted: &WantedPools,
    state: &mut DirectPoolReconcilerState,
    cell_control: Option<&dyn CellControlClient>,
) -> anyhow::Result<PoolPass> {
    let namespace = placement.namespace.as_str();
    let render_cfg = KubernetesRenderConfig::from(cfg);
    // Budget small seeded OCI warm pools (default 2 slots per seeded image)
    // ahead of large default burst pools so budget-clamped single-node
    // clusters do not starve seeded OCI slots to zero.
    let mut rendered = Vec::new();
    append_seeded_oci_warm_pools(&render_cfg, cfg, pool, namespace, wanted, &mut rendered).await?;
    rendered.extend(render_wanted_pools(&render_cfg, namespace, wanted)?);
    let rendered_pools = RenderedPools {
        pools: rendered.iter().map(|p| p.desired.clone()).collect(),
        max_node_percent: wanted.max_host_percent,
        image_cache_namespace: wanted.image_cache_namespace.clone(),
        draining: wanted.draining,
    };

    let pods_api: Api<Pod> = Api::namespaced(client.clone(), namespace);
    let pvcs_api: Api<PersistentVolumeClaim> = Api::namespaced(client.clone(), namespace);

    // List all namespace PVCs (matching pods_api above) so warm-pool slots
    // backed by leased `cw-bpool-*` blank PVCs (which do not carry
    // `codewire.sh/direct-warm-pool`) are visible to `attest_warming_slot` and
    // teardown. `sweep_unrecorded_orphans` remains gated on `DIRECT_SLOT_PREFIX`.
    let (slots, all_pods_list, live_pvcs_list) = tokio::try_join!(
        list_reconciler_slots(pool, namespace),
        async {
            pods_api
                .list(&ListParams::default())
                .await
                .map_err(anyhow::Error::from)
        },
        async {
            pvcs_api
                .list(&ListParams::default())
                .await
                .map_err(anyhow::Error::from)
        },
    )?;

    let non_pool_pods: Vec<&Pod> = all_pods_list
        .items
        .iter()
        .filter(|p| is_non_pool_occupancy_pod(p))
        .collect();
    let warm_pool_pods: Vec<&Pod> = all_pods_list
        .items
        .iter()
        .filter(|p| is_unclaimed_warm_pool_pod(p))
        .collect();

    let ComputedTargets {
        nodes,
        overheads,
        reservations,
        allowed: allowed_targets,
    } = compute_targets(
        client,
        &rendered,
        &rendered_pools,
        &non_pool_pods,
        &warm_pool_pods,
        &cfg.capacity_prometheus_url,
        state,
    )
    .await?;
    let mut node_memory = compute_node_memory_states(&nodes, &all_pods_list.items, &overheads);
    let slot_memory_by_pool_key: BTreeMap<(String, String, String), i128> = rendered
        .iter()
        .zip(reservations.iter())
        .map(|(p, res)| {
            (
                (
                    p.shape.clone(),
                    p.profile.clone(),
                    p.desired.objects.name.clone(),
                ),
                res.map_or(0, |r| r.memory_bytes),
            )
        })
        .collect();
    let cache_warm = if wanted.draining || rendered.is_empty() {
        false
    } else {
        image_cache_gate(client, &rendered_pools).await?
    };

    let hosted_egress = cfg.hosted_egress.enabled;
    let direct_pool_policy_ok = if hosted_egress {
        verify_direct_pool_network_policy(runtime, placement).await?
    } else {
        true
    };

    let mut live_pods: BTreeMap<String, Pod> = BTreeMap::new();
    let mut claimed_workspace_pods: Vec<Pod> = Vec::new();
    for pod in all_pods_list.items {
        if is_claimed_workspace_pod(&pod) {
            claimed_workspace_pods.push(pod.clone());
        }
        if pod
            .metadata
            .labels
            .as_ref()
            .is_some_and(|l| l.contains_key(DIRECT_WARM_POOL_LABEL))
            && let Some(name) = pod.metadata.name.clone()
        {
            live_pods.insert(name, pod);
        }
    }
    let live_pvcs: BTreeMap<String, PersistentVolumeClaim> = live_pvcs_list
        .items
        .into_iter()
        .filter_map(|p| Some((p.metadata.name.clone()?, p)))
        .collect();

    let by_pool_key: BTreeMap<(String, String, String), (&RenderedDirectPool, i32)> = rendered
        .iter()
        .zip(allowed_targets.iter().copied())
        .map(|(p, target)| {
            (
                (
                    p.shape.clone(),
                    p.profile.clone(),
                    p.desired.objects.name.clone(),
                ),
                (p, target),
            )
        })
        .collect();
    let by_family_key = build_family_lookup(&rendered, &allowed_targets);

    let now = Timestamp::now();
    let mut wrote = false;

    // 1. Evaluate warming & ready slots: promote attested warming slots, drain unhealthy/stale/excess.
    let mut active_by_key: BTreeMap<(String, String, String), Vec<&WarmPoolSlotRow>> =
        BTreeMap::new();
    let mut current_ready_by_key: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    let mut warming_by_key: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    let mut unschedulable_warming_by_key: BTreeMap<(String, String, String), usize> =
        BTreeMap::new();
    let mut compatible_stale_by_current_key: BTreeMap<
        (String, String, String),
        Vec<&WarmPoolSlotRow>,
    > = BTreeMap::new();
    let mut aged_ready_uids: BTreeSet<&str> = BTreeSet::new();
    let mut to_teardown: Vec<&WarmPoolSlotRow> = Vec::new();
    let mut in_flight_warming: usize = 0;

    for slot in &slots {
        let slot_state = slot.slot_state()?;
        match slot_state {
            DirectSlotState::Draining => {
                to_teardown.push(slot);
            }
            DirectSlotState::Leased if slot.leased_environment_id.is_none() => {
                to_teardown.push(slot);
            }
            DirectSlotState::Leased => {}
            DirectSlotState::Warming => {
                let key = (
                    slot.shape.clone(),
                    slot.runtime_profile.clone(),
                    slot.pool_name.clone(),
                );
                let matched = by_pool_key.get(&key).filter(|(p, target)| {
                    *target > 0
                        && p.desired.objects.name == slot.pool_name
                        && p.desired.objects.revision == slot.pool_revision
                });
                let Some((pool_def, _)) = matched else {
                    if mark_slot_draining(pool, &slot.pod_uid).await? {
                        wrote = true;
                        to_teardown.push(slot);
                    }
                    continue;
                };
                let pod = live_pods.get(&slot.pod_name);
                let pvc = live_pvcs.get(&slot.workspace_pvc_name);
                match (pod, pvc) {
                    (Some(pod), Some(pvc)) => {
                        let stuck_age = warming_slot_stuck_age(pod, pvc);
                        if pod_terminally_failed(pod)
                            || pod_older_than(pod, now, stuck_age)
                            || pod_node_unfit(pod, &nodes)
                        {
                            tracing::warn!(
                                slot = %slot.pod_name,
                                pool = %slot.pool_name,
                                pod_phase = pod.status.as_ref().and_then(|s| s.phase.as_deref()).unwrap_or("Unknown"),
                                pvc_phase = pvc.status.as_ref().and_then(|s| s.phase.as_deref()).unwrap_or("Unknown"),
                                stuck_age_secs = stuck_age.as_secs(),
                                "direct warm pool: draining failed or stuck warming slot"
                            );
                            if mark_slot_draining(pool, &slot.pod_uid).await? {
                                wrote = true;
                                to_teardown.push(slot);
                            }
                            continue;
                        }
                        match attest_warming_slot(
                            slot,
                            pod,
                            pvc,
                            &pool_def.expected_runtime,
                            &pool_def.opts,
                            hosted_egress,
                            direct_pool_policy_ok,
                        ) {
                            Ok(pod_ip) => {
                                let node_name = pod
                                    .spec
                                    .as_ref()
                                    .and_then(|s| s.node_name.as_deref())
                                    .unwrap_or("");
                                if promote_slot_ready(pool, &slot.pod_uid, &pod_ip, node_name)
                                    .await?
                                {
                                    wrote = true;
                                    tracing::debug!(
                                        slot = %slot.pod_name,
                                        pool = %slot.pool_name,
                                        node_name,
                                        "direct warm pool: promoted attested slot to ready"
                                    );
                                }
                                *current_ready_by_key.entry(key.clone()).or_default() += 1;
                                active_by_key.entry(key).or_default().push(slot);
                            }
                            Err(reason) => {
                                if reason != "pod_not_ready"
                                    && reason != "pod_ip_missing"
                                    && reason != "pvc_not_bound"
                                {
                                    tracing::warn!(
                                        slot = %slot.pod_name,
                                        pool = %slot.pool_name,
                                        reason,
                                        "direct warm pool: warming slot failed attestation"
                                    );
                                }
                                if pod_is_unschedulable(pod) {
                                    *unschedulable_warming_by_key
                                        .entry(key.clone())
                                        .or_default() += 1;
                                }
                                *warming_by_key.entry(key.clone()).or_default() += 1;
                                active_by_key.entry(key).or_default().push(slot);
                                in_flight_warming += 1;
                            }
                        }
                    }
                    _ => {
                        // Missing Pod or PVC for a warming row: drain and clean up.
                        if mark_slot_draining(pool, &slot.pod_uid).await? {
                            wrote = true;
                            to_teardown.push(slot);
                        }
                    }
                }
            }
            DirectSlotState::Ready => {
                let key = (
                    slot.shape.clone(),
                    slot.runtime_profile.clone(),
                    slot.pool_name.clone(),
                );
                let wanted_current = by_pool_key.get(&key).is_some_and(|(p, target)| {
                    *target > 0
                        && p.desired.objects.name == slot.pool_name
                        && p.desired.objects.revision == slot.pool_revision
                });
                let pod_healthy = live_pods.get(&slot.pod_name).is_some_and(|pod| {
                    pod.metadata.uid.as_deref() == Some(slot.pod_uid.as_str())
                        && pod.metadata.deletion_timestamp.is_none()
                        && pod_is_ready(pod)
                        && !pod_terminally_failed(pod)
                        && !pod_node_unfit(pod, &nodes)
                        && !ready_standard_slot_unparked_stuck(slot, pod, now)
                });
                let pod_aged_out = live_pods.get(&slot.pod_name).is_some_and(|pod| {
                    pod_older_than(pod, now, member_max_age_for_slot(&slot.pod_uid))
                });
                let pvc_present = live_pvcs.get(&slot.workspace_pvc_name).is_some_and(|pvc| {
                    pvc.metadata.uid.as_deref() == Some(slot.workspace_pvc_uid.as_str())
                        && pvc.metadata.deletion_timestamp.is_none()
                });
                let healthy_and_locked =
                    pod_healthy && pvc_present && (!hosted_egress || direct_pool_policy_ok);
                if !healthy_and_locked {
                    if mark_slot_draining(pool, &slot.pod_uid).await? {
                        wrote = true;
                        to_teardown.push(slot);
                    }
                    continue;
                }
                if slot.node_name.is_empty()
                    && let Some(node_name) = live_pods
                        .get(&slot.pod_name)
                        .and_then(|pod| pod.spec.as_ref())
                        .and_then(|spec| spec.node_name.as_deref())
                        .filter(|n| !n.trim().is_empty())
                    && backfill_ready_slot_node_name(pool, &slot.pod_uid, node_name).await?
                {
                    wrote = true;
                }
                if wanted_current {
                    if pod_aged_out {
                        aged_ready_uids.insert(slot.pod_uid.as_str());
                    }
                    *current_ready_by_key.entry(key.clone()).or_default() += 1;
                    active_by_key.entry(key).or_default().push(slot);
                } else {
                    // Compatible N-1 rollout slot: keep ready and leasable during
                    // surge-before-drain replacement; incompatible or aged-out slots
                    // tear down immediately (#7979).
                    let family_target =
                        (!wanted.draining && !pod_aged_out && !slot.rollout_family.is_empty())
                            .then(|| {
                                by_family_key.get(&(
                                    slot.shape.clone(),
                                    slot.runtime_profile.clone(),
                                    slot.rollout_family.clone(),
                                ))
                            })
                            .flatten();
                    if let Some(current_key) = family_target {
                        compatible_stale_by_current_key
                            .entry(current_key.clone())
                            .or_default()
                            .push(slot);
                    } else if mark_slot_draining(pool, &slot.pod_uid).await? {
                        wrote = true;
                        to_teardown.push(slot);
                    }
                }
            }
        }
    }

    // 2. Drain excess current-revision slots above clamped target (oldest first).
    for (key, (_pool_def, target)) in &by_pool_key {
        let target = usize::try_from((*target).max(0)).unwrap_or(0);
        if let Some(active) = active_by_key.get_mut(key)
            && active.len() > target
        {
            let excess = active.len() - target;
            for slot in active.drain(..excess) {
                if mark_slot_draining(pool, &slot.pod_uid).await? {
                    wrote = true;
                    to_teardown.push(slot);
                    if let Some(ready) = current_ready_by_key.get_mut(key) {
                        *ready = ready.saturating_sub(1);
                    }
                }
            }
        }
    }

    let mut draining_by_current_key: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    for slot in &to_teardown {
        if let Some(current_key) = resolve_current_pool_key(slot, &by_pool_key, &by_family_key) {
            *draining_by_current_key.entry(current_key).or_default() += 1;
        }
    }

    // 2a. Rate-limited age rotation for healthy current-revision slots past their
    // jittered MEMBER_MAX_AGE, so a synchronized 24h wave never drains a pool.
    for (key, (_pool_def, target)) in &by_pool_key {
        let target = usize::try_from((*target).max(0)).unwrap_or(0);
        let Some(active) = active_by_key.get_mut(key) else {
            continue;
        };
        let aged_count = active
            .iter()
            .filter(|slot| aged_ready_uids.contains(slot.pod_uid.as_str()))
            .count();
        let current_ready = current_ready_by_key.get(key).copied().unwrap_or(0);
        let already_draining = draining_by_current_key.get(key).copied().unwrap_or(0);
        let drain_count =
            age_rotation_drain_count(target, current_ready, aged_count, already_draining);
        if drain_count == 0 {
            continue;
        }
        let mut drained = 0usize;
        let mut kept = Vec::with_capacity(active.len());
        for slot in active.drain(..) {
            if drained < drain_count
                && aged_ready_uids.contains(slot.pod_uid.as_str())
                && mark_slot_draining(pool, &slot.pod_uid).await?
            {
                wrote = true;
                to_teardown.push(slot);
                drained += 1;
                *draining_by_current_key.entry(key.clone()).or_default() += 1;
                if let Some(ready) = current_ready_by_key.get_mut(key) {
                    *ready = ready.saturating_sub(1);
                }
                continue;
            }
            kept.push(slot);
        }
        *active = kept;
    }

    // 2b. Surge-before-drain for compatible N-1 stale-revision Ready slots (#7979):
    // keep stale ready slots serving traffic while !cache_warm and while new-revision
    // slots warm up; drain oldest stale slots 1-for-1 as new-revision slots become
    // ready (or relieve unschedulable warming Pods on tight clusters).
    for (current_key, stale_slots) in &mut compatible_stale_by_current_key {
        let target = by_pool_key
            .get(current_key)
            .map_or(0, |(_, t)| usize::try_from((*t).max(0)).unwrap_or(0));
        let current_ready = current_ready_by_key.get(current_key).copied().unwrap_or(0);
        let unschedulable = unschedulable_warming_by_key
            .get(current_key)
            .copied()
            .unwrap_or(0);
        let already_draining = draining_by_current_key
            .get(current_key)
            .copied()
            .unwrap_or(0);
        let drain_count = stale_ready_drain_count(
            cache_warm,
            target,
            current_ready,
            stale_slots.len(),
            unschedulable,
            already_draining,
        );
        for slot in stale_slots.drain(..drain_count) {
            if mark_slot_draining(pool, &slot.pod_uid).await? {
                wrote = true;
                to_teardown.push(slot);
                *draining_by_current_key
                    .entry(current_key.clone())
                    .or_default() += 1;
            }
        }
    }

    // Exclude already-draining slots from per-node memory before rebalance and refill planning.
    for slot in &to_teardown {
        if let Some(pod) = live_pods.get(&slot.pod_name) {
            subtract_pod_memory(&mut node_memory, pod, &overheads);
        }
    }

    // 2c. Gentle bounded per-node rebalancing: when a node exceeds 80%
    // requested RAM and another schedulable node has headroom, drain at most
    // MAX_REBALANCE_DRAINS_PER_PASS idle unclaimed Ready slots without dipping
    // below any pool's healthy ready floor or slashing total warm-pool counts.
    if !wanted.draining
        && cache_warm
        && direct_pool_policy_ok
        && compatible_stale_by_current_key.is_empty()
    {
        let rebalance_inputs: Vec<RebalancePoolInput<'_>> = by_pool_key
            .iter()
            .filter_map(|(key, (_, target))| {
                let target = usize::try_from((*target).max(0)).unwrap_or(0);
                let active = active_by_key.get(key)?;
                let ready_slots = active
                    .iter()
                    .filter(|slot| slot.state == DirectSlotState::Ready.as_str())
                    .filter_map(|slot| {
                        let node_name = live_pods
                            .get(&slot.pod_name)
                            .and_then(|pod| pod.spec.as_ref())
                            .and_then(|spec| spec.node_name.as_deref())
                            .filter(|name| !name.is_empty())
                            .unwrap_or(slot.node_name.as_str());
                        (!node_name.is_empty()).then_some(RebalanceSlotCandidate {
                            pod_uid: slot.pod_uid.as_str(),
                            pod_name: slot.pod_name.as_str(),
                            node_name,
                        })
                    })
                    .collect();
                Some(RebalancePoolInput {
                    pool_key: key.clone(),
                    target,
                    current_ready: current_ready_by_key.get(key).copied().unwrap_or(0),
                    already_draining: draining_by_current_key.get(key).copied().unwrap_or(0),
                    slot_memory_bytes: slot_memory_by_pool_key.get(key).copied().unwrap_or(0),
                    ready_slots,
                })
            })
            .collect();
        let rebalance_drains = plan_node_rebalance_drains(
            &node_memory,
            &rebalance_inputs,
            NODE_REBALANCE_MEMORY_CAP_PERCENT,
            MAX_REBALANCE_DRAINS_PER_PASS,
        );
        for decision in rebalance_drains {
            if !mark_slot_draining(pool, &decision.pod_uid).await? {
                continue;
            }
            wrote = true;
            if let Some(active) = active_by_key.get_mut(&decision.pool_key)
                && let Some(pos) = active.iter().position(|s| s.pod_uid == decision.pod_uid)
            {
                let slot = active.remove(pos);
                if let Some(pod) = live_pods.get(&slot.pod_name) {
                    subtract_pod_memory(&mut node_memory, pod, &overheads);
                }
                to_teardown.push(slot);
            }
            if let Some(ready) = current_ready_by_key.get_mut(&decision.pool_key) {
                *ready = ready.saturating_sub(1);
            }
            *draining_by_current_key
                .entry(decision.pool_key.clone())
                .or_default() += 1;
            tracing::info!(
                slot = %decision.pod_name,
                pool = %decision.pool_key.2,
                source_node = %decision.source_node,
                target_node = %decision.target_node,
                "direct warm pool: draining idle slot for gentle per-node memory rebalance"
            );
        }
    }

    // 3. Tear down draining / orphaned leased slots strictly: Pod -> absent -> PVC -> absent -> DB row.
    let mut teardown_owned: Vec<WarmPoolSlotRow> = to_teardown.into_iter().cloned().collect();
    if let Some(cell_control) = cell_control {
        let lookup_limit = i64::try_from(MAX_EXISTENCE_LOOKUP_IDS).unwrap_or(256);
        match list_stale_leased_slots(pool, namespace, CELL_ORPHAN_SWEEP_GRACE, lookup_limit).await
        {
            Ok(stale) if !stale.is_empty() => {
                let confirmed_orphans = select_orphan_leased_slots(&stale, cell_control).await;
                teardown_owned.extend(confirmed_orphans);
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(
                    namespace,
                    error = %error,
                    "direct warm pool: failed to query stale leased slots; skipping cell orphan sweep"
                );
            }
        }
    } else {
        let lookup_limit = i64::try_from(MAX_TEARDOWNS_PER_PASS).unwrap_or(16);
        match list_destroyed_leased_slots(pool, namespace, lookup_limit).await {
            Ok(destroyed_slots) => {
                for slot in destroyed_slots {
                    tracing::warn!(
                        slot = %slot.pod_name,
                        pod_uid = %slot.pod_uid,
                        environment_id = slot.leased_environment_id.as_deref().unwrap_or(""),
                        "direct warm pool: tearing down leased slot of destroyed environment"
                    );
                    teardown_owned.push(slot);
                }
            }
            Err(error) => {
                tracing::warn!(
                    namespace,
                    error = %error,
                    "direct warm pool: failed to query destroyed leased slots; skipping local slot orphan sweep"
                );
            }
        }
    }
    let demands: Vec<(usize, usize)> = rendered
        .iter()
        .zip(allowed_targets.iter().copied())
        .map(|(pool_def, target)| {
            let target = usize::try_from(target.max(0)).unwrap_or(0);
            let key = (
                pool_def.shape.clone(),
                pool_def.profile.clone(),
                pool_def.desired.objects.name.clone(),
            );
            let current = active_by_key.get(&key).map_or(0, Vec::len);
            (current, target)
        })
        .collect();
    let terminating_pvcs = live_pvcs
        .values()
        .filter(|p| p.metadata.deletion_timestamp.is_some())
        .count();
    let burst_refill_active = !wanted.draining && is_burst_refill_demands(&demands);
    let mut remaining_pvc_delete_budget =
        pool_pvc_delete_budget(terminating_pvcs, burst_refill_active);

    for slot in teardown_owned.iter().take(MAX_TEARDOWNS_PER_PASS) {
        if teardown_slot(
            &pods_api,
            &pvcs_api,
            pool,
            slot,
            &live_pods,
            &live_pvcs,
            &mut remaining_pvc_delete_budget,
        )
        .await?
        {
            wrote = true;
        }
    }

    // 4. Sweep unrecorded orphan `cw-dpool-*` Pods and PVCs older than grace period,
    // and (in local control-plane mode) claimed workspace Pods of destroyed environments.
    let cell_pool_only = cell_control.is_some();
    if sweep_unrecorded_orphans(
        &pods_api,
        &pvcs_api,
        pool,
        namespace,
        &slots,
        &live_pods,
        &live_pvcs,
        now,
        cell_pool_only,
        &mut remaining_pvc_delete_budget,
    )
    .await?
    {
        wrote = true;
    }
    if !cell_pool_only
        && sweep_destroyed_environment_pods(
            &pods_api,
            pool,
            &claimed_workspace_pods,
            &teardown_owned,
            now,
        )
        .await
    {
        wrote = true;
    }

    // 5. Refill deficits behind the image-cache gate (and broker lockdown gate when enabled).
    // Allocate the shared warming budget fairly (empty pools first, then lowest
    // fill ratio) so a large pool (e.g. 100-slot burst pool) cannot starve smaller pools (#7979).
    // Count in-flight draining slots of active pools against the surge budget so a completed
    // wave's terminating Pods finish freeing node capacity before the next surge wave launches.
    let has_stale_rollout = !compatible_stale_by_current_key.is_empty();
    let has_unschedulable_warming = unschedulable_warming_by_key.values().any(|&c| c > 0);
    let (max_warming, max_creates) = effective_warming_limits(
        &demands,
        has_stale_rollout,
        has_unschedulable_warming,
        terminating_pvcs,
    );
    let in_flight_pool_draining: usize = draining_by_current_key.values().sum();
    let create_budget = refill_create_budget_with_limits(
        in_flight_warming,
        in_flight_pool_draining,
        max_warming,
        max_creates,
    );
    if !wanted.draining && cache_warm && direct_pool_policy_ok && create_budget > 0 {
        let warming_counts: Vec<usize> = rendered
            .iter()
            .map(|pool_def| {
                let key = (
                    pool_def.shape.clone(),
                    pool_def.profile.clone(),
                    pool_def.desired.objects.name.clone(),
                );
                warming_by_key.get(&key).copied().unwrap_or(0)
            })
            .collect();
        let create_indices =
            plan_fair_refill_indices_with_warming(&demands, &warming_counts, create_budget);
        let slot_memories: Vec<i128> = create_indices
            .iter()
            .map(|&idx| reservations[idx].map_or(0, |r| r.memory_bytes))
            .collect();
        let preferred_nodes_per_create = plan_preferred_nodes_for_refill(
            &node_memory,
            &slot_memories,
            NODE_REBALANCE_MEMORY_CAP_PERCENT,
        );
        let create_queue: Vec<(&RenderedDirectPool, Vec<String>)> = create_indices
            .into_iter()
            .zip(preferred_nodes_per_create)
            .map(|(idx, preferred)| (&rendered[idx], preferred))
            .collect();

        if !create_queue.is_empty() {
            let created =
                create_slots_bounded(client, &pods_api, &pvcs_api, pool, namespace, &create_queue)
                    .await;
            if created > 0 {
                wrote = true;
            }
        }
    }

    // Emit per-(shape, profile) direct warm-pool inventory gauges for alerting (#7979).
    #[derive(Default)]
    struct PoolSlotMetricCounts {
        target: usize,
        ready: usize,
        stale_ready: usize,
        warming: usize,
        draining: usize,
    }
    let mut metrics_by_sp: BTreeMap<(String, String), PoolSlotMetricCounts> = BTreeMap::new();
    for ((shape, profile, _), (_, target)) in &by_pool_key {
        let entry = metrics_by_sp
            .entry((shape.clone(), profile.clone()))
            .or_default();
        entry.target += usize::try_from((*target).max(0)).unwrap_or(0);
    }
    for ((shape, profile, _), &count) in &current_ready_by_key {
        metrics_by_sp
            .entry((shape.clone(), profile.clone()))
            .or_default()
            .ready += count;
    }
    for ((shape, profile, _), stale_slots) in &compatible_stale_by_current_key {
        metrics_by_sp
            .entry((shape.clone(), profile.clone()))
            .or_default()
            .stale_ready += stale_slots.len();
    }
    for ((shape, profile, _), &count) in &warming_by_key {
        metrics_by_sp
            .entry((shape.clone(), profile.clone()))
            .or_default()
            .warming += count;
    }
    for slot in &teardown_owned {
        metrics_by_sp
            .entry((slot.shape.clone(), slot.runtime_profile.clone()))
            .or_default()
            .draining += 1;
    }
    let slot_gauge = direct_warm_pool_slots_metric();
    for ((shape, profile), counts) in metrics_by_sp {
        slot_gauge
            .with_label_values(&[&shape, &profile, "target"])
            .set(i64::try_from(counts.target).unwrap_or(0));
        slot_gauge
            .with_label_values(&[&shape, &profile, "ready"])
            .set(i64::try_from(counts.ready).unwrap_or(0));
        slot_gauge
            .with_label_values(&[&shape, &profile, "stale_ready"])
            .set(i64::try_from(counts.stale_ready).unwrap_or(0));
        slot_gauge
            .with_label_values(&[&shape, &profile, "warming"])
            .set(i64::try_from(counts.warming).unwrap_or(0));
        slot_gauge
            .with_label_values(&[&shape, &profile, "draining"])
            .set(i64::try_from(counts.draining).unwrap_or(0));
    }

    // 6. Reconcile opt-in pre-provisioned blank workspace PVCs for direct cold creates (#7414).
    let blank_pvc_csi_busy = in_flight_warming >= MAX_CONCURRENT_WARMING
        || burst_refill_active
        || terminating_pvcs > MAX_TERMINATING_POOL_PVCS_DURING_BURST;
    match super::blank_pvc::reconcile_blank_pvc_pool(
        client,
        pool,
        cfg,
        namespace,
        &nodes,
        wanted.draining,
        blank_pvc_csi_busy,
    )
    .await
    {
        Ok(true) => wrote = true,
        Ok(false) => {}
        Err(error) => {
            tracing::warn!(namespace, error = %error, "blank pvc pool reconcile failed");
        }
    }

    // 7. Reconcile opt-in Linstor ThinSnapshot cache for public custom OCI images (#7140).
    match super::oci_cache::reconcile_oci_image_cache(client, pool, cfg, namespace, wanted.draining)
        .await
    {
        Ok(true) => wrote = true,
        Ok(false) => {}
        Err(error) => {
            tracing::warn!(namespace, error = %error, "oci image cache reconcile failed");
        }
    }

    // 8. Reconcile zero-RAM standby CoW PVCs staged for live hosted snapshots (#7140).
    match super::snapshot_standby::reconcile_snapshot_standby_pvcs(
        client,
        pool,
        namespace,
        wanted.draining,
    )
    .await
    {
        Ok(true) => wrote = true,
        Ok(false) => {}
        Err(error) => {
            tracing::warn!(namespace, error = %error, "snapshot standby PVC reconcile failed");
        }
    }

    Ok(if wrote {
        PoolPass::Wrote
    } else {
        PoolPass::Unchanged
    })
}

fn render_wanted_pools(
    render_cfg: &KubernetesRenderConfig,
    namespace: &str,
    wanted: &WantedPools,
) -> anyhow::Result<Vec<RenderedDirectPool>> {
    let epoch = configured_rollout_epoch();
    let mut out = Vec::with_capacity(wanted.pools.len());
    for entry in &wanted.pools {
        let opts = render_cfg.pool_for_profile_and_preload(
            entry.configured.shape,
            entry.profile.as_deref(),
            entry.prewarm_browser,
        )?;
        let profile = opts.runtime_profile_spec().profile;
        let desired = warm_pools::render_pool_from(namespace, &opts, entry)?;
        let rollout_family = pool_rollout_family(&RolloutFamilyKey {
            shape: entry.configured.shape,
            runtime_profile: &profile,
            preload: entry.prewarm_browser.then_some(WARM_POOL_PRELOAD_BROWSER),
            seeded_image_ref: None,
            security_epoch: &epoch,
        });
        let previous_rollout_family =
            previous_pool_rollout_family(&desired.objects.template["spec"], &profile, &epoch);
        let expected_runtime = expected_runtime_facts_from_template(&desired.objects.template);
        out.push(RenderedDirectPool {
            desired,
            rollout_family,
            previous_rollout_family,
            shape: shape_label(entry.configured.shape),
            profile,
            opts,
            expected_runtime,
            source_snapshot_name: None,
            source_snapshot_storage_node: None,
        });
    }
    Ok(out)
}

/// Selects the `Ready` OCI cache entry for `canonical_image` that fits within
/// `max_size_gib`, preferring `preferred_storage_class` and falling back to an
/// alternate `Ready` storage class (for example `linstor-local` while
/// `linstor-standard-block` snapshots are still building during block cutover)
/// so existing Ready seeded OCI warm-pool Pods are not drained prematurely.
fn select_seeded_oci_cache_entry<'a>(
    entries: &'a [OciCacheEntryRow],
    canonical_image: &str,
    preferred_storage_class: &str,
    max_size_gib: i32,
) -> Option<&'a OciCacheEntryRow> {
    let is_ready = |entry: &&OciCacheEntryRow| {
        entry.canonical_image == canonical_image
            && entry.state == OciCacheState::Ready.as_str()
            && entry.size_gib <= max_size_gib
    };
    entries
        .iter()
        .find(|entry| is_ready(entry) && entry.storage_class == preferred_storage_class)
        .or_else(|| entries.iter().find(|entry| is_ready(entry)))
}

fn render_seeded_oci_warm_pools_from_entries(
    render_cfg: &KubernetesRenderConfig,
    cfg: &SandboxWorkerCfg,
    namespace: &str,
    shape: crate::sandbox::warm_pool::WorkspaceShape,
    seed_images: &[String],
    warm_members: i32,
    entries: &[OciCacheEntryRow],
) -> Vec<RenderedDirectPool> {
    let mut rendered = Vec::new();
    let Some(sr) = cfg.standard_runtime.as_ref() else {
        return rendered;
    };
    // Seeded OCI warm pools run in `oci-pull` mode, which always uses
    // Filesystem layout on `workspace_storage_class`.
    let storage_class = cfg.workspace_storage_class.trim();
    let max_size_gib = i32::try_from(shape.disk_gib).unwrap_or(i32::MAX);
    let epoch = configured_rollout_epoch();
    for seed_image in seed_images {
        if !sr.uses_oci_pull(seed_image) {
            continue;
        }
        let Some(entry) =
            select_seeded_oci_cache_entry(entries, seed_image, storage_class, max_size_gib)
        else {
            continue;
        };
        let mut opts = match render_seeded_oci_warm_pool_opts(render_cfg, shape, seed_image) {
            Ok(opts) => opts,
            Err(error) => {
                tracing::warn!(image = %seed_image, error = %format!("{error:#}"), "direct warm pool: failed to render seeded OCI pool opts");
                continue;
            }
        };
        if entry.storage_class != storage_class {
            opts.workspace_storage_class = entry.storage_class.clone();
            opts.standard_storage_layout = StandardStorageLayout::Filesystem;
        }
        let synthetic_wanted = WantedPool {
            configured: ConfiguredShape {
                shape,
                members: warm_members,
            },
            profile: Some(RUNTIME_PROFILE_STANDARD.to_owned()),
            prewarm_browser: false,
            allow_unpinned_images: cfg.allow_diagnostic_runtime,
        };
        let desired = match warm_pools::render_pool_from(namespace, &opts, &synthetic_wanted) {
            Ok(desired) => desired,
            Err(error) => {
                tracing::warn!(image = %seed_image, error = %format!("{error:#}"), "direct warm pool: failed to render seeded OCI pool");
                continue;
            }
        };
        let rollout_family = pool_rollout_family(&RolloutFamilyKey {
            shape,
            runtime_profile: RUNTIME_PROFILE_STANDARD,
            preload: None,
            seeded_image_ref: Some(seed_image.as_str()),
            security_epoch: &epoch,
        });
        let previous_rollout_family = previous_pool_rollout_family(
            &desired.objects.template["spec"],
            RUNTIME_PROFILE_STANDARD,
            &epoch,
        );
        let expected_runtime = expected_runtime_facts_from_template(&desired.objects.template);
        rendered.push(RenderedDirectPool {
            desired,
            rollout_family,
            previous_rollout_family,
            shape: shape_label(shape),
            profile: RUNTIME_PROFILE_STANDARD.to_owned(),
            opts,
            expected_runtime,
            source_snapshot_name: Some(entry.snapshot_name.clone()),
            source_snapshot_storage_node: entry.storage_node.clone(),
        });
    }
    rendered
}

/// Appends pre-warmed direct `standard` pools for ready seeded public OCI
/// images (from `CODEWIRE_OCI_IMAGE_CACHE_SPEC`) after the primary configured
/// warm pools so primary pools always keep node-budget priority (#7140).
///
/// Propagates database errors so a transient `oci_image_cache_entries` query
/// failure aborts the pass instead of emitting zero seeded pools and draining
/// healthy Ready seeded OCI warm-pool Pods.
async fn append_seeded_oci_warm_pools(
    render_cfg: &KubernetesRenderConfig,
    cfg: &SandboxWorkerCfg,
    pool: &PgPool,
    namespace: &str,
    wanted: &WantedPools,
    rendered: &mut Vec<RenderedDirectPool>,
) -> anyhow::Result<()> {
    let Some(cache_cfg) = configured_oci_cache_config() else {
        return Ok(());
    };
    append_seeded_oci_warm_pools_with_config(
        render_cfg,
        cfg,
        pool,
        namespace,
        wanted,
        &cache_cfg.seed_images,
        cache_cfg.warm_members,
        rendered,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn append_seeded_oci_warm_pools_with_config(
    render_cfg: &KubernetesRenderConfig,
    cfg: &SandboxWorkerCfg,
    pool: &PgPool,
    namespace: &str,
    wanted: &WantedPools,
    seed_images: &[String],
    warm_members: i32,
    rendered: &mut Vec<RenderedDirectPool>,
) -> anyhow::Result<()> {
    if warm_members <= 0 || seed_images.is_empty() {
        return Ok(());
    }
    if cfg.standard_runtime.is_none() {
        return Ok(());
    }
    let Some(shape) = primary_standard_oci_warm_shape(
        wanted
            .pools
            .iter()
            .map(|entry| (entry.configured, entry.profile.as_deref())),
        cfg.runtime_profile.trim(),
    ) else {
        return Ok(());
    };
    let entries = list_oci_cache_entries(pool, namespace)
        .await
        .context("list oci cache entries for seeded warm pools")?;
    rendered.extend(render_seeded_oci_warm_pools_from_entries(
        render_cfg,
        cfg,
        namespace,
        shape,
        seed_images,
        warm_members,
        &entries,
    ));
    Ok(())
}

/// Whether `pod` in the sandbox namespace is an active non-pool workload
/// (cold workspace Pod, legacy adopted Pod, or leased direct warm-pool Pod
/// carrying `LABEL_ENV_ID`) that occupies runtime node capacity alongside
/// unclaimed direct warm-pool slots.
fn is_non_pool_occupancy_pod(pod: &Pod) -> bool {
    if matches!(
        pod.status.as_ref().and_then(|s| s.phase.as_deref()),
        Some("Succeeded" | "Failed")
    ) {
        return false;
    }
    let labels = pod.metadata.labels.as_ref();
    let is_direct_pool = labels.is_some_and(|l| l.contains_key(DIRECT_WARM_POOL_LABEL));
    let is_leased_to_env = labels.is_some_and(|l| l.contains_key(LABEL_ENV_ID));
    !is_direct_pool || is_leased_to_env
}

/// Whether `pod` in the sandbox namespace is an active, unclaimed direct
/// warm-pool slot (strictly disjoint from [`is_non_pool_occupancy_pod`]):
/// carries `DIRECT_WARM_POOL_LABEL`, does not carry `LABEL_ENV_ID`, and is not
/// in a terminal `Succeeded` or `Failed` phase.
fn is_unclaimed_warm_pool_pod(pod: &Pod) -> bool {
    if matches!(
        pod.status.as_ref().and_then(|s| s.phase.as_deref()),
        Some("Succeeded" | "Failed")
    ) {
        return false;
    }
    let labels = pod.metadata.labels.as_ref();
    let is_direct_pool = labels.is_some_and(|l| l.contains_key(DIRECT_WARM_POOL_LABEL));
    let is_leased_to_env = labels.is_some_and(|l| l.contains_key(LABEL_ENV_ID));
    is_direct_pool && !is_leased_to_env
}

struct ComputedTargets {
    nodes: BTreeMap<String, Node>,
    overheads: ClassOverheads,
    reservations: Vec<Option<Reservation>>,
    allowed: Vec<i32>,
}

#[allow(clippy::too_many_arguments)]
async fn compute_targets(
    client: &kube::Client,
    rendered: &[RenderedDirectPool],
    rendered_pools: &RenderedPools,
    non_pool_pods: &[&Pod],
    warm_pool_pods: &[&Pod],
    capacity_prometheus_url: &str,
    state: &mut DirectPoolReconcilerState,
) -> anyhow::Result<ComputedTargets> {
    if rendered.is_empty() || rendered_pools.draining {
        return Ok(ComputedTargets {
            nodes: BTreeMap::new(),
            overheads: ClassOverheads::new(),
            reservations: vec![None; rendered.len()],
            allowed: vec![0; rendered.len()],
        });
    }
    let classes = runtime_classes(rendered_pools);
    let (overheads, node_selectors) = read_all_runtime_classes(client, &classes).await?;
    let mut nodes_by_name: BTreeMap<String, Node> = BTreeMap::new();
    for node_selector in &node_selectors {
        let items = Api::<Node>::all(client.clone())
            .list(&ListParams::default().labels(&selector_of(node_selector)))
            .await?
            .items;
        for node in items {
            if let Some(name) = node.metadata.name.clone() {
                nodes_by_name.insert(name, node);
            }
        }
    }
    let nodes_list: Vec<Node> = nodes_by_name.values().cloned().collect();
    let reservations: Vec<Option<Reservation>> = rendered_pools
        .pools
        .iter()
        .map(|pool| {
            let pod_spec = &pool.objects.template["spec"]["podTemplate"]["spec"];
            member_reservation(pod_spec, pod_overhead(pod_spec, &overheads)?)
        })
        .collect();
    let kvm = reservations
        .iter()
        .flatten()
        .any(|reservation| reservation.kvm_devices > 0);
    let static_budget = node_budget(&nodes_list, rendered_pools.max_node_percent, kvm);
    let host_memory = super::host_memory::fetch_host_memory_samples(capacity_prometheus_url).await;
    let headroom_budget = available_pool_budget_with_host_memory(
        &nodes_list,
        non_pool_pods,
        warm_pool_pods,
        &overheads,
        rendered_pools.max_node_percent,
        kvm,
        &host_memory,
    );
    let (effective_budget, lower) =
        settle_effective_budget(state.budget, static_budget, headroom_budget);
    state.budget = Some((effective_budget, lower));
    let allowed = clamp_members(&rendered_pools.pools, &reservations, effective_budget);
    for (pool_def, &target) in rendered.iter().zip(&allowed) {
        let key = (
            pool_def.shape.clone(),
            pool_def.profile.clone(),
            pool_def.desired.objects.name.clone(),
        );
        let configured = pool_def.desired.configured.members;
        if target < configured && state.clamped.get(&key) != Some(&target) {
            tracing::info!(
                shape = %pool_def.shape,
                profile = %pool_def.profile,
                configured,
                allowed = target,
                max_node_percent = rendered_pools.max_node_percent,
                "direct warm pool: clamped member count to node budget"
            );
            state.clamped.insert(key, target);
        } else if target >= configured {
            state.clamped.remove(&key);
        }
    }
    Ok(ComputedTargets {
        nodes: nodes_by_name,
        overheads,
        reservations,
        allowed,
    })
}

async fn read_all_runtime_classes(
    client: &kube::Client,
    names: &[&str],
) -> kube::Result<(
    crate::runtime::kubernetes::warm_pools::ClassOverheads,
    Vec<BTreeMap<String, String>>,
)> {
    let api = Api::<k8s_openapi::api::node::v1::RuntimeClass>::all(client.clone());
    let mut overheads = crate::runtime::kubernetes::warm_pools::ClassOverheads::new();
    let mut selectors: Vec<BTreeMap<String, String>> = Vec::new();
    for name in names {
        let class = api.get(name).await?;
        let overhead = class
            .overhead
            .and_then(|overhead| overhead.pod_fixed)
            .unwrap_or_default()
            .into_iter()
            .map(|(resource, quantity)| (resource, quantity.0))
            .collect();
        overheads.insert((*name).to_owned(), overhead);
        let selector = class
            .scheduling
            .and_then(|scheduling| scheduling.node_selector)
            .unwrap_or_default();
        if !selectors.contains(&selector) {
            selectors.push(selector);
        }
    }
    if selectors.is_empty() {
        selectors.push(BTreeMap::new());
    }
    Ok((overheads, selectors))
}

async fn verify_direct_pool_network_policy(
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
) -> anyhow::Result<bool> {
    let Some(expected) = runtime.rendered_direct_warm_pool_network_policy(Isolation::Standard)?
    else {
        tracing::warn!(
            namespace = %placement.namespace,
            "direct warm pool: hosted egress enabled but no direct-pool NetworkPolicy rendering available; holding promotions"
        );
        return Ok(false);
    };
    let live = runtime
        .workspace_network_policies(&placement.namespace)
        .await?;
    let matches = live
        .iter()
        .find(|p| p.name == DIRECT_WARM_POOL_NETWORK_POLICY)
        .is_some_and(|p| p.facts == expected);
    if !matches {
        tracing::warn!(
            namespace = %placement.namespace,
            policy = DIRECT_WARM_POOL_NETWORK_POLICY,
            "direct warm pool: cluster NetworkPolicy missing or drifted from broker rendering; holding promotions"
        );
        return Ok(false);
    }
    if let Some(live_claimed) = live
        .iter()
        .find(|p| p.name == DIRECT_WARM_CLAIMED_NETWORK_POLICY)
    {
        let expected_claimed = runtime.rendered_direct_warm_claimed_network_policy(
            Isolation::Standard,
            Some(RUNTIME_CLASS_STANDARD),
        )?;
        if !expected_claimed.as_ref().is_some_and(|expected| {
            crate::egress::lockdown::direct_warm_claimed_facts_match(&live_claimed.facts, expected)
        }) {
            tracing::warn!(
                namespace = %placement.namespace,
                policy = DIRECT_WARM_CLAIMED_NETWORK_POLICY,
                "direct warm pool: cluster claimed NetworkPolicy drifted from broker rendering; holding promotions"
            );
            return Ok(false);
        }
    }
    Ok(true)
}

async fn teardown_slot(
    pods_api: &Api<Pod>,
    pvcs_api: &Api<PersistentVolumeClaim>,
    pool: &PgPool,
    slot: &WarmPoolSlotRow,
    live_pods: &BTreeMap<String, Pod>,
    live_pvcs: &BTreeMap<String, PersistentVolumeClaim>,
    remaining_pvc_delete_budget: &mut usize,
) -> anyhow::Result<bool> {
    let mut wrote = false;
    // Step 1: ensure Pod with exact UID is deleted and absent before deleting PVC.
    let pod_still_present = live_pods
        .get(&slot.pod_name)
        .is_some_and(|p| p.metadata.uid.as_deref() == Some(slot.pod_uid.as_str()));
    if pod_still_present {
        let pod_deleting = live_pods
            .get(&slot.pod_name)
            .is_some_and(|p| p.metadata.deletion_timestamp.is_some());
        if !pod_deleting {
            delete_with_uid(pods_api, &slot.pod_name, &slot.pod_uid).await?;
            wrote = true;
        }
        // Wait for next pass to confirm Pod absence before deleting PVC.
        return Ok(wrote);
    }

    // Step 2: Pod is absent; ensure PVC with exact UID is deleted and absent.
    // Pace new PVC deletions so CSI DeleteVolume RPCs do not saturate worker
    // threads needed by concurrent CreateVolume calls.
    let pvc_still_present = live_pvcs
        .get(&slot.workspace_pvc_name)
        .is_some_and(|p| p.metadata.uid.as_deref() == Some(slot.workspace_pvc_uid.as_str()));
    if pvc_still_present {
        let pvc_deleting = live_pvcs
            .get(&slot.workspace_pvc_name)
            .is_some_and(|p| p.metadata.deletion_timestamp.is_some());
        if !pvc_deleting && *remaining_pvc_delete_budget > 0 {
            delete_with_uid(pvcs_api, &slot.workspace_pvc_name, &slot.workspace_pvc_uid).await?;
            *remaining_pvc_delete_budget -= 1;
            wrote = true;
        }
        return Ok(wrote);
    }

    // Step 3: Both Pod and PVC are proven absent; remove slot row.
    delete_slot_row(pool, &slot.pod_uid).await?;
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
async fn sweep_unrecorded_orphans(
    pods_api: &Api<Pod>,
    pvcs_api: &Api<PersistentVolumeClaim>,
    pool: &PgPool,
    namespace: &str,
    slots: &[WarmPoolSlotRow],
    live_pods: &BTreeMap<String, Pod>,
    live_pvcs: &BTreeMap<String, PersistentVolumeClaim>,
    now: Timestamp,
    cell_pool_only: bool,
    remaining_pvc_delete_budget: &mut usize,
) -> anyhow::Result<bool> {
    let slot_pod_uids: BTreeSet<&str> = slots.iter().map(|s| s.pod_uid.as_str()).collect();
    let slot_pvc_uids: BTreeSet<&str> =
        slots.iter().map(|s| s.workspace_pvc_uid.as_str()).collect();

    let candidate_pods: Vec<&Pod> = live_pods
        .values()
        .filter(|pod| {
            let Some(name) = pod.metadata.name.as_deref() else {
                return false;
            };
            let Some(uid) = pod.metadata.uid.as_deref() else {
                return false;
            };
            name.starts_with(DIRECT_SLOT_PREFIX)
                && !slot_pod_uids.contains(uid)
                && pod.metadata.deletion_timestamp.is_none()
                && !pod
                    .metadata
                    .labels
                    .as_ref()
                    .is_some_and(|l| l.contains_key(LABEL_ENV_ID))
                && pod_older_than(pod, now, UNRECORDED_ORPHAN_GRACE)
        })
        .collect();

    let candidate_pvcs: Vec<&PersistentVolumeClaim> = live_pvcs
        .values()
        .filter(|pvc| {
            let Some(name) = pvc.metadata.name.as_deref() else {
                return false;
            };
            let Some(uid) = pvc.metadata.uid.as_deref() else {
                return false;
            };
            let matching_slot_pod = name.strip_suffix("-workspace").unwrap_or_default();
            name.starts_with(DIRECT_SLOT_PREFIX)
                && !slot_pvc_uids.contains(uid)
                && pvc.metadata.deletion_timestamp.is_none()
                && !live_pods.contains_key(matching_slot_pod)
                && pvc_older_than(pvc, now, UNRECORDED_ORPHAN_GRACE)
        })
        .collect();

    if candidate_pods.is_empty() && candidate_pvcs.is_empty() {
        return Ok(false);
    }

    // Load all referenced direct Pod/PVC UIDs so we never touch any leased or
    // stopped environment's PVC/Pod. In execution-cell mode (`cell_pool_only`),
    // `cell-pool-db` does not hold EU-only tables (`sandbox_environment_backend`,
    // `snapshot_standby_pvcs`), so we query only local pool tables.
    let (known_pod_uids, known_pvc_uids): (BTreeSet<String>, BTreeSet<String>) = if cell_pool_only {
        let pods: BTreeSet<String> =
            sqlx::query_scalar("SELECT pod_uid FROM warm_pool_slots WHERE namespace = $1")
                .bind(namespace)
                .fetch_all(pool)
                .await?
                .into_iter()
                .collect();
        let pvcs: BTreeSet<String> = sqlx::query_scalar(
            r#"SELECT workspace_pvc_uid FROM warm_pool_slots WHERE namespace = $1
               UNION
               SELECT pvc_uid FROM blank_pvc_slots WHERE namespace = $1"#,
        )
        .bind(namespace)
        .fetch_all(pool)
        .await?
        .into_iter()
        .collect();
        (pods, pvcs)
    } else {
        let pods: BTreeSet<String> = sqlx::query_scalar(
            r#"SELECT b.pod_uid
                 FROM sandbox_environment_backend b
                 JOIN environments e ON e.id = b.environment_id
                WHERE b.namespace = $1
                  AND b.pod_uid IS NOT NULL
                  AND NOT (e.state = 'destroyed' AND e.external_cleanup_completed_at IS NOT NULL)
               UNION
               SELECT s.pod_uid
                 FROM warm_pool_slots s
                 LEFT JOIN environments e ON e.id = s.leased_environment_id
                WHERE s.namespace = $1
                  AND NOT (
                      s.state = 'leased'
                      AND s.leased_environment_id IS NOT NULL
                      AND (
                          e.id IS NULL
                          OR (e.state = 'destroyed' AND e.external_cleanup_completed_at IS NOT NULL)
                      )
                  )"#,
        )
        .bind(namespace)
        .fetch_all(pool)
        .await?
        .into_iter()
        .collect();
        let pvcs: BTreeSet<String> = sqlx::query_scalar(
            r#"SELECT b.workspace_pvc_uid
                 FROM sandbox_environment_backend b
                 JOIN environments e ON e.id = b.environment_id
                WHERE b.namespace = $1
                  AND b.workspace_pvc_uid IS NOT NULL
                  AND NOT (e.state = 'destroyed' AND e.external_cleanup_completed_at IS NOT NULL)
               UNION
               SELECT s.workspace_pvc_uid
                 FROM warm_pool_slots s
                 LEFT JOIN environments e ON e.id = s.leased_environment_id
                WHERE s.namespace = $1
                  AND NOT (
                      s.state = 'leased'
                      AND s.leased_environment_id IS NOT NULL
                      AND (
                          e.id IS NULL
                          OR (e.state = 'destroyed' AND e.external_cleanup_completed_at IS NOT NULL)
                      )
                  )
               UNION
               SELECT pvc_uid FROM snapshot_standby_pvcs WHERE namespace = $1"#,
        )
        .bind(namespace)
        .fetch_all(pool)
        .await?
        .into_iter()
        .collect();
        (pods, pvcs)
    };

    let mut wrote = false;
    for pod in candidate_pods.into_iter().take(MAX_TEARDOWNS_PER_PASS) {
        let name = pod.metadata.name.as_deref().unwrap_or_default();
        let uid = pod.metadata.uid.as_deref().unwrap_or_default();
        if known_pod_uids.contains(uid) {
            continue;
        }
        tracing::warn!(
            pod = name,
            uid,
            "direct warm pool: sweeping unrecorded orphan Pod"
        );
        delete_with_uid(pods_api, name, uid).await?;
        wrote = true;
    }
    for pvc in candidate_pvcs.into_iter().take(MAX_TEARDOWNS_PER_PASS) {
        if *remaining_pvc_delete_budget == 0 {
            break;
        }
        let name = pvc.metadata.name.as_deref().unwrap_or_default();
        let uid = pvc.metadata.uid.as_deref().unwrap_or_default();
        if known_pvc_uids.contains(uid) {
            continue;
        }
        tracing::warn!(
            pvc = name,
            uid,
            "direct warm pool: sweeping unrecorded orphan PVC"
        );
        delete_with_uid(pvcs_api, name, uid).await?;
        *remaining_pvc_delete_budget -= 1;
        wrote = true;
    }
    Ok(wrote)
}

fn is_claimed_workspace_pod(pod: &Pod) -> bool {
    if pod.metadata.deletion_timestamp.is_some() {
        return false;
    }
    let Some(labels) = pod.metadata.labels.as_ref() else {
        return false;
    };
    let has_env_id = labels
        .get(LABEL_ENV_ID)
        .is_some_and(|v| !v.trim().is_empty());
    if !has_env_id {
        return false;
    }
    let is_direct_slot = pod
        .metadata
        .name
        .as_deref()
        .is_some_and(|n| n.starts_with(DIRECT_SLOT_PREFIX));
    let is_codewire_workspace = labels
        .get("app.kubernetes.io/managed-by")
        .is_some_and(|v| v == "codewire")
        && labels.get(LABEL_TYPE).is_some_and(|v| v == "workspace");
    is_direct_slot || is_codewire_workspace
}

/// Selects claimed workspace Pods whose owning environment is absent or
/// terminally destroyed with external cleanup completed (i.e. not in
/// `active_env_ids`). Skips Pods already queued for slot teardown, terminating
/// Pods, and Pods younger than `UNRECORDED_ORPHAN_GRACE`.
fn select_destroyed_environment_pods<'a>(
    claimed_pods: &'a [Pod],
    skip_pod_uids: &BTreeSet<&str>,
    active_env_ids: &BTreeSet<String>,
    now: Timestamp,
) -> Vec<(&'a str, &'a str, &'a str)> {
    claimed_pods
        .iter()
        .filter_map(|pod| {
            if !is_claimed_workspace_pod(pod) || !pod_older_than(pod, now, UNRECORDED_ORPHAN_GRACE)
            {
                return None;
            }
            let name = pod.metadata.name.as_deref()?;
            let uid = pod.metadata.uid.as_deref()?;
            if skip_pod_uids.contains(uid) {
                return None;
            }
            let env_id = pod.metadata.labels.as_ref()?.get(LABEL_ENV_ID)?.trim();
            if env_id.is_empty() || active_env_ids.contains(env_id) {
                return None;
            }
            Some((name, uid, env_id))
        })
        .collect()
}

/// Local control-plane safety net: sweeps claimed workspace Pods whose
/// `codewire.sh/environment-id` is absent from `environments` or already has
/// `state = 'destroyed' AND external_cleanup_completed_at IS NOT NULL`.
/// Fails closed on any database error so active sandboxes are never evicted.
async fn sweep_destroyed_environment_pods(
    pods_api: &Api<Pod>,
    pool: &PgPool,
    claimed_pods: &[Pod],
    already_tearing_down: &[WarmPoolSlotRow],
    now: Timestamp,
) -> bool {
    let skip_pod_uids: BTreeSet<&str> = already_tearing_down
        .iter()
        .map(|s| s.pod_uid.as_str())
        .collect();
    let candidate_env_ids: Vec<String> = claimed_pods
        .iter()
        .filter(|pod| {
            is_claimed_workspace_pod(pod)
                && pod_older_than(pod, now, UNRECORDED_ORPHAN_GRACE)
                && pod
                    .metadata
                    .uid
                    .as_deref()
                    .is_some_and(|uid| !skip_pod_uids.contains(uid))
        })
        .filter_map(|pod| {
            pod.metadata
                .labels
                .as_ref()?
                .get(LABEL_ENV_ID)
                .map(|id| id.trim().to_owned())
                .filter(|id| !id.is_empty())
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if candidate_env_ids.is_empty() {
        return false;
    }

    let active_env_ids: BTreeSet<String> = match sqlx::query_scalar(
        r#"SELECT id
             FROM environments
            WHERE id = ANY($1)
              AND NOT (state = 'destroyed' AND external_cleanup_completed_at IS NOT NULL)"#,
    )
    .bind(&candidate_env_ids)
    .fetch_all(pool)
    .await
    {
        Ok(ids) => ids.into_iter().collect(),
        Err(error) => {
            tracing::warn!(
                error = %error,
                candidate_count = candidate_env_ids.len(),
                "direct warm pool: failed to query environment states; failing closed and skipping destroyed-Pod sweep"
            );
            return false;
        }
    };

    let mut wrote = false;
    for (name, uid, env_id) in
        select_destroyed_environment_pods(claimed_pods, &skip_pod_uids, &active_env_ids, now)
            .into_iter()
            .take(MAX_TEARDOWNS_PER_PASS)
    {
        tracing::warn!(
            pod = name,
            uid,
            environment_id = env_id,
            "direct warm pool: sweeping orphaned Pod for destroyed environment"
        );
        if let Err(error) = delete_with_uid(pods_api, name, uid).await {
            tracing::warn!(
                pod = name,
                uid,
                environment_id = env_id,
                error = %format!("{error:#}"),
                "direct warm pool: failed to delete orphaned Pod for destroyed environment"
            );
            continue;
        }
        wrote = true;
    }
    wrote
}

async fn create_slots_bounded(
    client: &kube::Client,
    pods_api: &Api<Pod>,
    pvcs_api: &Api<PersistentVolumeClaim>,
    pool: &PgPool,
    namespace: &str,
    queue: &[(&RenderedDirectPool, Vec<String>)],
) -> usize {
    let mut created = 0usize;
    for chunk in queue.chunks(CREATE_CONCURRENCY) {
        let futs = chunk.iter().map(|(pool_def, preferred_nodes)| {
            create_one_slot(
                client,
                pods_api,
                pvcs_api,
                pool,
                namespace,
                pool_def,
                preferred_nodes,
            )
        });
        let results = futures::future::join_all(futs).await;
        for result in results {
            match result {
                Ok(()) => created += 1,
                Err(error) => {
                    tracing::warn!(error = %format!("{error:#}"), "direct warm pool: failed to create warming slot");
                }
            }
        }
    }
    created
}

/// Configure a direct warm-pool PVC to restore from `snapshot_name` and
/// pre-bind on `selected_node` when known.
///
/// Unclaimed warm-pool Pods must never set `spec.affinity` (forbidden by the
/// `codewire-orchestration-direct-warm-pool` ValidatingAdmissionPolicy, which
/// restricts `spec.affinity` to identity-labeled non-confidential Start Pods).
/// Stamping `volume.kubernetes.io/selected-node` and pre-binding the PVC before
/// Pod creation lets `kube-scheduler` pin the Pod via the bound PV's
/// `nodeAffinity` without mutating `pod.spec.affinity`.
fn apply_snapshot_prebind_to_warming_slot(
    pvc: &mut PersistentVolumeClaim,
    snapshot_name: &str,
    selected_node: Option<&str>,
) -> bool {
    if let Some(spec) = pvc.spec.as_mut() {
        spec.data_source = Some(TypedLocalObjectReference {
            api_group: Some("snapshot.storage.k8s.io".to_owned()),
            kind: "VolumeSnapshot".to_owned(),
            name: snapshot_name.to_owned(),
        });
    }
    if let Some(node) = selected_node.map(str::trim).filter(|n| !n.is_empty()) {
        annotate_pvc_selected_node(pvc, node);
        true
    } else {
        false
    }
}

async fn create_one_slot(
    client: &kube::Client,
    pods_api: &Api<Pod>,
    pvcs_api: &Api<PersistentVolumeClaim>,
    pool: &PgPool,
    namespace: &str,
    pool_def: &RenderedDirectPool,
    preferred_nodes: &[String],
) -> anyhow::Result<()> {
    let pool_name = &pool_def.desired.objects.name;
    let pool_revision = &pool_def.desired.objects.revision;
    let slot = generate_slot_name(pool_name)?;
    let mut objects = render_direct_slot_objects(
        namespace,
        pool_name,
        pool_revision,
        &slot,
        &pool_def.desired.objects.template,
        None,
    )?;

    let (pvc_name, pvc_uid, leased_blank) = acquire_warm_slot_pvc(
        client,
        pvcs_api,
        pool,
        namespace,
        &slot,
        pool_def,
        preferred_nodes,
        &mut objects,
    )
    .await?;

    let created_pod = match pods_api.create(&PostParams::default(), &objects.pod).await {
        Ok(pod) => pod,
        Err(error) => {
            // Best-effort rollback of the orphan PVC; never return a touched blank PVC to the pool.
            let _ = delete_with_uid(pvcs_api, &pvc_name, &pvc_uid).await;
            if leased_blank {
                let _ = delete_blank_pvc_row(pool, &pvc_uid).await;
            }
            return Err(error.into());
        }
    };
    let pod_uid = match created_pod.metadata.uid.filter(|u| !u.is_empty()) {
        Some(uid) => uid,
        None => {
            // Best-effort rollback of the orphan PVC; unrecorded-orphan sweep catches retries.
            let _ = delete_with_uid(pvcs_api, &pvc_name, &pvc_uid).await;
            if leased_blank {
                let _ = delete_blank_pvc_row(pool, &pvc_uid).await;
            }
            anyhow::bail!(
                "created direct warm-pool Pod {} missing UID",
                objects.slot_name
            );
        }
    };

    if let Err(error) = insert_warming_slot(
        pool,
        &NewWarmPoolSlot {
            pod_uid: &pod_uid,
            namespace,
            pod_name: &objects.slot_name,
            pod_ip: "",
            node_name: created_pod
                .spec
                .as_ref()
                .and_then(|s| s.node_name.as_deref())
                .unwrap_or(""),
            pool_name,
            pool_revision,
            rollout_family: &pool_def.rollout_family,
            shape: &pool_def.shape,
            runtime_profile: &pool_def.profile,
            workspace_pvc_name: &pvc_name,
            workspace_pvc_uid: &pvc_uid,
            storage_layout: pool_def.opts.standard_storage_layout.as_str(),
        },
    )
    .await
    {
        // Best-effort rollback of unrecorded Pod + PVC; orphan sweep cleans up after 60s if this fails.
        let _ = delete_with_uid(pods_api, &objects.slot_name, &pod_uid).await;
        let _ = delete_with_uid(pvcs_api, &pvc_name, &pvc_uid).await;
        if leased_blank {
            let _ = delete_blank_pvc_row(pool, &pvc_uid).await;
        }
        return Err(error);
    }

    tracing::debug!(
        slot = %objects.slot_name,
        pool = %pool_name,
        shape = %pool_def.shape,
        profile = %pool_def.profile,
        pvc = %pvc_name,
        leased_blank,
        "direct warm pool: created warming slot"
    );
    Ok(())
}

/// Lease a pre-provisioned `Bound` blank PVC for a non-snapshot warm-pool
/// refill slot when one is ready and matches `pool_def.opts.standard_storage_layout`;
/// otherwise create `objects.pvc` on demand. Returns `(pvc_name, pvc_uid, leased_blank)`.
#[allow(clippy::too_many_arguments)]
async fn acquire_warm_slot_pvc(
    client: &kube::Client,
    pvcs_api: &Api<PersistentVolumeClaim>,
    pool: &PgPool,
    namespace: &str,
    slot: &str,
    pool_def: &RenderedDirectPool,
    preferred_nodes: &[String],
    objects: &mut super::DirectSlotObjects,
) -> anyhow::Result<(String, String, bool)> {
    if pool_def.source_snapshot_name.is_none()
        && let Some((storage_class, size_gib)) = blank_pvc_lease_key(&objects.pvc)
    {
        match lease_ready_blank_pvc_for_warm_slot(
            pool,
            namespace,
            &storage_class,
            size_gib,
            slot,
            preferred_nodes,
        )
        .await
        {
            Ok(Some(leased)) => {
                let live_ok = pvcs_api
                    .get_opt(&leased.pvc_name)
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|pvc| {
                        attest_bound_direct_pvc(&pvc, &leased.pvc_name, &leased.pvc_uid).is_ok()
                            && pvc_matches_layout(&pvc, pool_def.opts.standard_storage_layout)
                    });
                if live_ok {
                    set_pod_workspace_pvc_claim_name(&mut objects.pod, &leased.pvc_name)?;
                    tracing::debug!(
                        slot,
                        pvc = %leased.pvc_name,
                        size_gib,
                        node = %leased.node_name,
                        "direct warm pool: leased pre-provisioned blank PVC for refill slot"
                    );
                    return Ok((leased.pvc_name, leased.pvc_uid, true));
                }
                tracing::warn!(
                    slot,
                    pvc = %leased.pvc_name,
                    "direct warm pool: leased blank PVC failed live Bound/layout check; deleting and falling back to fresh PVC"
                );
                let _ = delete_with_uid(pvcs_api, &leased.pvc_name, &leased.pvc_uid).await;
                let _ = delete_blank_pvc_row(pool, &leased.pvc_uid).await;
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(
                    slot,
                    error = %err,
                    "direct warm pool: blank PVC lease failed; falling back to fresh PVC"
                );
            }
        }
    }

    let prebind_snapshot = if let Some(snapshot_name) = pool_def.source_snapshot_name.as_deref() {
        let selected_node = match pool_def
            .source_snapshot_storage_node
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
        {
            Some(pinned) => Some(pinned.to_owned()),
            None => pick_storage_node_for_snapshot_pvc(client, true).await,
        };
        apply_snapshot_prebind_to_warming_slot(
            &mut objects.pvc,
            snapshot_name,
            selected_node.as_deref(),
        )
    } else {
        false
    };

    let created_pvc = pvcs_api
        .create(&PostParams::default(), &objects.pvc)
        .await?;
    let pvc_uid = created_pvc
        .metadata
        .uid
        .filter(|u| !u.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "created direct warm-pool PVC {} missing UID",
                objects.pvc_name
            )
        })?;

    if prebind_snapshot
        && let Err(error) = wait_for_snapshot_pvc_bound(
            pvcs_api,
            &objects.pvc_name,
            &pvc_uid,
            SNAPSHOT_PREBIND_MAX_WAIT,
        )
        .await
    {
        let _ = delete_with_uid(pvcs_api, &objects.pvc_name, &pvc_uid).await;
        return Err(error);
    }

    Ok((objects.pvc_name.clone(), pvc_uid, false))
}

async fn delete_with_uid<K>(api: &Api<K>, name: &str, uid: &str) -> anyhow::Result<()>
where
    K: k8s_openapi::Resource + serde::de::DeserializeOwned + Clone + std::fmt::Debug,
{
    let params = DeleteParams {
        preconditions: Some(Preconditions {
            uid: Some(uid.to_owned()),
            resource_version: None,
        }),
        ..DeleteParams::default()
    };
    match api.delete(name, &params).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(status)) if status.code == 404 || status.code == 409 => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn pod_node_unfit(pod: &Pod, nodes: &BTreeMap<String, Node>) -> bool {
    let Some(spec) = pod.spec.as_ref() else {
        return false;
    };
    let Some(node_name) = spec.node_name.as_deref().filter(|n| !n.is_empty()) else {
        return false;
    };
    let tolerations = spec.tolerations.as_deref().unwrap_or_default();
    node_unfit(nodes.get(node_name), tolerations)
}

fn pod_older_than(pod: &Pod, now: Timestamp, max_age: Duration) -> bool {
    let Some(created) = pod.metadata.creation_timestamp.as_ref() else {
        return false;
    };
    let Ok(age) = now.duration_since(created.0).try_into() else {
        return false;
    };
    let age: Duration = age;
    age >= max_age
}

fn ready_standard_slot_unparked_stuck(slot: &WarmPoolSlotRow, pod: &Pod, now: Timestamp) -> bool {
    slot.runtime_profile == RUNTIME_PROFILE_STANDARD
        && slot.daemon_parked_at.is_none()
        && pod_older_than(pod, now, UNPARKED_READY_STUCK_AGE)
}

fn pvc_older_than(pvc: &PersistentVolumeClaim, now: Timestamp, max_age: Duration) -> bool {
    let Some(created) = pvc.metadata.creation_timestamp.as_ref() else {
        return false;
    };
    let Ok(age) = now.duration_since(created.0).try_into() else {
        return false;
    };
    let age: Duration = age;
    age >= max_age
}

fn is_burst_refill_demands(demands: &[(usize, usize)]) -> bool {
    let any_burst_pool_empty = demands
        .iter()
        .any(|&(active, target)| target >= BURST_REFILL_MIN_POOL_TARGET && active == 0);
    if any_burst_pool_empty {
        return true;
    }
    let total_deficit: usize = demands
        .iter()
        .map(|&(active, target)| target.saturating_sub(active))
        .sum();
    let any_low_headroom = demands.iter().any(|&(active, target)| {
        target >= BURST_REFILL_MIN_POOL_TARGET && active.saturating_mul(4) < target
    });
    total_deficit >= BURST_REFILL_TOTAL_DEFICIT_THRESHOLD && any_low_headroom
}

fn pool_pvc_delete_budget(terminating_pvcs: usize, burst_refill_active: bool) -> usize {
    let limit = if burst_refill_active {
        MAX_TERMINATING_POOL_PVCS_DURING_BURST
    } else {
        MAX_TERMINATING_POOL_PVCS
    };
    limit.saturating_sub(terminating_pvcs)
}

fn effective_warming_limits(
    demands: &[(usize, usize)],
    has_stale_rollout: bool,
    has_unschedulable_warming: bool,
    terminating_pvcs: usize,
) -> (usize, usize) {
    if !has_stale_rollout
        && !has_unschedulable_warming
        && terminating_pvcs <= MAX_TERMINATING_POOL_PVCS_DURING_BURST
        && is_burst_refill_demands(demands)
    {
        (SURGE_CONCURRENT_WARMING, SURGE_CREATES_PER_PASS)
    } else {
        (MAX_CONCURRENT_WARMING, MAX_CREATES_PER_PASS)
    }
}

fn refill_create_budget_with_limits(
    in_flight_warming: usize,
    in_flight_draining: usize,
    max_concurrent_warming: usize,
    max_creates_per_pass: usize,
) -> usize {
    max_concurrent_warming
        .saturating_sub(in_flight_warming.saturating_add(in_flight_draining))
        .min(max_creates_per_pass)
}

#[cfg(test)]
fn refill_create_budget_with_draining(
    in_flight_warming: usize,
    in_flight_draining: usize,
) -> usize {
    refill_create_budget_with_limits(
        in_flight_warming,
        in_flight_draining,
        MAX_CONCURRENT_WARMING,
        MAX_CREATES_PER_PASS,
    )
}

fn build_family_lookup(
    rendered: &[RenderedDirectPool],
    allowed_targets: &[i32],
) -> BTreeMap<(String, String, String), (String, String, String)> {
    let mut by_family_key = BTreeMap::new();
    for (p, target) in rendered.iter().zip(allowed_targets.iter().copied()) {
        if target <= 0 || p.rollout_family.is_empty() {
            continue;
        }
        let current_key = (
            p.shape.clone(),
            p.profile.clone(),
            p.desired.objects.name.clone(),
        );
        by_family_key.insert(
            (p.shape.clone(), p.profile.clone(), p.rollout_family.clone()),
            current_key.clone(),
        );
        if !p.previous_rollout_family.is_empty() {
            by_family_key.insert(
                (
                    p.shape.clone(),
                    p.profile.clone(),
                    p.previous_rollout_family.clone(),
                ),
                current_key,
            );
        }
    }
    by_family_key
}

fn resolve_current_pool_key(
    slot: &WarmPoolSlotRow,
    by_pool_key: &BTreeMap<(String, String, String), (&RenderedDirectPool, i32)>,
    by_family_key: &BTreeMap<(String, String, String), (String, String, String)>,
) -> Option<(String, String, String)> {
    let direct_key = (
        slot.shape.clone(),
        slot.runtime_profile.clone(),
        slot.pool_name.clone(),
    );
    if by_pool_key.contains_key(&direct_key) {
        return Some(direct_key);
    }
    if !slot.rollout_family.is_empty() {
        return by_family_key
            .get(&(
                slot.shape.clone(),
                slot.runtime_profile.clone(),
                slot.rollout_family.clone(),
            ))
            .cloned();
    }
    None
}

/// Surge-before-drain calculation for compatible N-1 stale-revision Ready slots
/// (#7979). Keeps stale slots serving creates while `!cache_warm` and while new
/// revision slots warm up, draining oldest stale slots 1-for-1 as new slots
/// become Ready (or relieving Unschedulable warming Pods on tight nodes while
/// subtracting already-draining slots and keeping at least 1 Ready slot when
/// `current_ready == 0`).
fn stale_ready_drain_count(
    cache_warm: bool,
    target: usize,
    current_ready: usize,
    stale_ready: usize,
    unschedulable_current_warming: usize,
    already_draining: usize,
) -> usize {
    if stale_ready == 0 {
        return 0;
    }
    if target == 0 {
        return stale_ready;
    }
    if !cache_warm {
        return 0;
    }
    let overlap_excess = (current_ready + stale_ready).saturating_sub(target);
    let unschedulable_relief = if unschedulable_current_warming > already_draining {
        let keep_floor = usize::from(current_ready == 0);
        unschedulable_current_warming
            .saturating_sub(already_draining)
            .min(stale_ready.saturating_sub(keep_floor))
    } else {
        0
    };
    overlap_excess.max(unschedulable_relief).min(stale_ready)
}

#[cfg(test)]
mod tests {
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};
    use time::OffsetDateTime;

    use super::*;

    fn test_slot(
        runtime_profile: &str,
        daemon_parked_at: Option<time::OffsetDateTime>,
    ) -> WarmPoolSlotRow {
        WarmPoolSlotRow {
            pod_uid: "11111111-1111-1111-1111-111111111111".to_owned(),
            namespace: "dev-sandboxes".to_owned(),
            pod_name: "cw-dpool-test-aaaa1111".to_owned(),
            pod_ip: "10.244.0.10".to_owned(),
            node_name: String::new(),
            pool_name: "cw-pool-test".to_owned(),
            pool_revision: "a".repeat(64),
            rollout_family: String::new(),
            shape: "1000m-4096mi-120gi".to_owned(),
            runtime_profile: runtime_profile.to_owned(),
            workspace_pvc_name: "cw-dpool-test-aaaa1111-workspace".to_owned(),
            workspace_pvc_uid: "22222222-2222-2222-2222-222222222222".to_owned(),
            storage_layout: "filesystem".to_owned(),
            state: "ready".to_owned(),
            daemon_parked_at,
            leased_environment_id: None,
        }
    }

    fn pod_with_created_at(created_at: Timestamp) -> Pod {
        Pod {
            metadata: ObjectMeta {
                creation_timestamp: Some(Time(created_at)),
                ..ObjectMeta::default()
            },
            ..Pod::default()
        }
    }

    #[test]
    fn unparked_ready_stuck_drains_only_old_unparked_standard_slots() {
        let now = Timestamp::from_second(1_765_000_600).unwrap();
        let old_pod = pod_with_created_at(Timestamp::from_second(1_765_000_000).unwrap());
        let fresh_pod = pod_with_created_at(Timestamp::from_second(1_765_000_570).unwrap());

        assert!(ready_standard_slot_unparked_stuck(
            &test_slot(RUNTIME_PROFILE_STANDARD, None),
            &old_pod,
            now
        ));
        assert!(!ready_standard_slot_unparked_stuck(
            &test_slot(RUNTIME_PROFILE_STANDARD, None),
            &fresh_pod,
            now
        ));
        assert!(!ready_standard_slot_unparked_stuck(
            &test_slot(RUNTIME_PROFILE_STANDARD, Some(OffsetDateTime::now_utc())),
            &old_pod,
            now
        ));
        assert!(!ready_standard_slot_unparked_stuck(
            &test_slot("gvisor", None),
            &old_pod,
            now
        ));
        assert!(!ready_standard_slot_unparked_stuck(
            &test_slot("runc", None),
            &old_pod,
            now
        ));
    }

    #[test]
    fn refill_create_budget_caps_total_concurrent_warming_slots() {
        assert_eq!(
            refill_create_budget_with_draining(0, 0),
            MAX_CONCURRENT_WARMING
        );
        assert_eq!(refill_create_budget_with_draining(10, 0), 6);
        assert_eq!(refill_create_budget_with_draining(10, 4), 2);
        assert_eq!(
            refill_create_budget_with_draining(0, MAX_CONCURRENT_WARMING),
            0
        );
        assert_eq!(
            refill_create_budget_with_draining(MAX_CONCURRENT_WARMING, 0),
            0
        );
        assert_eq!(
            refill_create_budget_with_draining(MAX_CONCURRENT_WARMING + 9, 0),
            0
        );
    }

    #[test]
    fn fair_refill_prevents_large_pool_from_starving_smaller_pools() {
        // Large 100-slot burst pool ordered first, followed by smaller pools.
        // Active=64/80 on the large pool while the 2000m/8192Mi pool is at 1/4
        // with only 1 warming slot left in the budget.
        let demands = [(64, 80), (1, 4), (2, 2)];
        assert_eq!(plan_fair_refill_indices(&demands, 1), vec![1]);
        assert_eq!(plan_fair_refill_indices(&demands, 5), vec![1, 1, 1, 0, 0]);
    }

    #[test]
    fn fair_refill_cold_start_gives_every_pool_headroom_in_first_wave() {
        // Mirrors production rollout with Burst-100 + browser-16 + default-8 + small pools.
        let demands = [(0, 100), (0, 16), (0, 8), (0, 2), (0, 1), (0, 1)];
        let plan = plan_fair_refill_indices(&demands, MAX_CONCURRENT_WARMING);
        assert_eq!(plan.len(), MAX_CONCURRENT_WARMING);
        let count = |pool_idx: usize| plan.iter().filter(|&&i| i == pool_idx).count();
        // Every empty pool gets at least 1 slot in the first wave, then slots
        // follow lowest fill ratio so large pools recover proportionally alongside
        // medium pools without starving small pools to 0.
        assert_eq!(count(4), 1);
        assert_eq!(count(5), 1);
        assert_eq!(count(3), 1);
        assert!(count(2) >= 1);
        assert!(count(1) >= 2);
        assert!(count(0) >= 8);
    }

    #[test]
    fn fair_refill_prioritizes_low_headroom_large_pool_without_starving_medium_pools() {
        // Large 100-slot pool at 8% (LowHeadroom) vs medium 44-slot pool at 34%
        // and 50-slot pool at 24%: the 8% pool receives priority and the largest
        // share while neither medium deficit pool is starved to zero.
        let demands = [(8, 100), (15, 44), (12, 50)];
        let plan = plan_fair_refill_indices(&demands, 4);
        assert_eq!(plan, vec![0, 0, 2, 1]);
    }

    #[test]
    fn warming_slot_stuck_age_stages_by_pvc_and_pod_progress() {
        use k8s_openapi::api::core::v1::{PersistentVolumeClaimStatus, PodStatus};

        let pending_pod = Pod {
            status: Some(PodStatus {
                phase: Some("Pending".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let running_pod = Pod {
            status: Some(PodStatus {
                phase: Some("Running".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pending_pvc = PersistentVolumeClaim {
            status: Some(PersistentVolumeClaimStatus {
                phase: Some("Pending".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let bound_pvc = PersistentVolumeClaim {
            status: Some(PersistentVolumeClaimStatus {
                phase: Some("Bound".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };

        assert_eq!(
            warming_slot_stuck_age(&pending_pod, &pending_pvc),
            WARMING_PVC_PROVISIONING_STUCK_AGE
        );
        assert_eq!(
            warming_slot_stuck_age(&pending_pod, &bound_pvc),
            WARMING_STUCK_AGE
        );
        assert_eq!(
            warming_slot_stuck_age(&running_pod, &bound_pvc),
            WARMING_BOUND_STARTING_STUCK_AGE
        );
    }

    #[test]
    fn apply_snapshot_prebind_to_warming_slot_prebinds_pvc_without_pod_affinity() {
        let mut pvc = PersistentVolumeClaim {
            spec: Some(Default::default()),
            ..Default::default()
        };
        let prebind = apply_snapshot_prebind_to_warming_slot(
            &mut pvc,
            "cw-ocicache-1111111111111111",
            Some("runtime-node-1"),
        );
        assert!(
            prebind,
            "pinned snapshot storage node must pre-bind PVC so Pod needs no spec.affinity"
        );
        let ds = pvc
            .spec
            .as_ref()
            .and_then(|s| s.data_source.as_ref())
            .expect("data_source set");
        assert_eq!(ds.kind, "VolumeSnapshot");
        assert_eq!(ds.name, "cw-ocicache-1111111111111111");
        assert_eq!(
            pvc.metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(super::super::blank_pvc::SELECTED_NODE_ANNOTATION))
                .map(String::as_str),
            Some("runtime-node-1")
        );

        let mut unpinned = PersistentVolumeClaim {
            spec: Some(Default::default()),
            ..Default::default()
        };
        assert!(!apply_snapshot_prebind_to_warming_slot(
            &mut unpinned,
            "cw-ocicache-2222222222222222",
            None,
        ));
        assert!(unpinned.metadata.annotations.is_none());
    }

    #[test]
    fn effective_warming_limits_surges_on_burst_depletion_and_backs_off_under_pressure() {
        // Empty 50-slot browser pool or 100-slot burst pool triggers surge (32/32).
        assert_eq!(
            effective_warming_limits(&[(0, 100), (50, 50)], false, false, 0),
            (SURGE_CONCURRENT_WARMING, SURGE_CREATES_PER_PASS)
        );
        // High total deficit (>=24) with <25% fill ratio triggers surge.
        assert_eq!(
            effective_warming_limits(&[(10, 100), (10, 50)], false, false, 4),
            (SURGE_CONCURRENT_WARMING, SURGE_CREATES_PER_PASS)
        );
        // Small steady-state deficit stays at normal 16/16 cap.
        assert_eq!(
            effective_warming_limits(&[(90, 100), (45, 50)], false, false, 0),
            (MAX_CONCURRENT_WARMING, MAX_CREATES_PER_PASS)
        );
        // Tiny pool (target < 4) empty alone does not trigger surge.
        assert_eq!(
            effective_warming_limits(&[(0, 2), (100, 100)], false, false, 0),
            (MAX_CONCURRENT_WARMING, MAX_CREATES_PER_PASS)
        );
        // Active rollout keeps +16 headroom cap to preserve node memory bounds.
        assert_eq!(
            effective_warming_limits(&[(0, 100)], true, false, 0),
            (MAX_CONCURRENT_WARMING, MAX_CREATES_PER_PASS)
        );
        // Any Unschedulable warming Pod immediately backs off surge to 16/16.
        assert_eq!(
            effective_warming_limits(&[(0, 100)], false, true, 0),
            (MAX_CONCURRENT_WARMING, MAX_CREATES_PER_PASS)
        );
        // Elevated terminating PVCs back off surge so CSI deletes clear first.
        assert_eq!(
            effective_warming_limits(
                &[(0, 100)],
                false,
                false,
                MAX_TERMINATING_POOL_PVCS_DURING_BURST + 1
            ),
            (MAX_CONCURRENT_WARMING, MAX_CREATES_PER_PASS)
        );
    }

    #[test]
    fn pool_pvc_delete_budget_paces_terminations_stricter_during_burst() {
        assert_eq!(pool_pvc_delete_budget(0, false), MAX_TERMINATING_POOL_PVCS);
        assert_eq!(
            pool_pvc_delete_budget(5, false),
            MAX_TERMINATING_POOL_PVCS - 5
        );
        assert_eq!(pool_pvc_delete_budget(MAX_TERMINATING_POOL_PVCS, false), 0);
        assert_eq!(
            pool_pvc_delete_budget(0, true),
            MAX_TERMINATING_POOL_PVCS_DURING_BURST
        );
        assert_eq!(
            pool_pvc_delete_budget(MAX_TERMINATING_POOL_PVCS_DURING_BURST, true),
            0
        );
        assert_eq!(
            pool_pvc_delete_budget(MAX_TERMINATING_POOL_PVCS_DURING_BURST + 3, true),
            0
        );
    }

    #[test]
    fn fair_refill_handles_zero_budget_and_satisfied_pools() {
        assert!(plan_fair_refill_indices(&[(0, 10)], 0).is_empty());
        assert!(plan_fair_refill_indices(&[], 16).is_empty());
        assert!(plan_fair_refill_indices(&[(5, 5), (8, 4)], 16).is_empty());
        // Total deficit smaller than budget stops at exact deficit.
        assert_eq!(plan_fair_refill_indices(&[(7, 8), (0, 1)], 16), vec![1, 0]);
    }

    #[test]
    fn non_pool_occupancy_pod_classifies_active_workloads_and_excludes_unclaimed_slots() {
        use k8s_openapi::api::core::v1::PodStatus;

        let make_pod = |labels: &[(&str, &str)], phase: Option<&str>| Pod {
            metadata: ObjectMeta {
                labels: Some(
                    labels
                        .iter()
                        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                        .collect(),
                ),
                ..ObjectMeta::default()
            },
            status: phase.map(|p| PodStatus {
                phase: Some(p.to_owned()),
                ..PodStatus::default()
            }),
            ..Pod::default()
        };

        // Unclaimed direct warm-pool Pod: excluded from non-pool occupancy and
        // included in unclaimed warm-pool occupancy.
        let unclaimed = make_pod(&[(DIRECT_WARM_POOL_LABEL, "cw-pool-test")], Some("Running"));
        assert!(!is_non_pool_occupancy_pod(&unclaimed));
        assert!(is_unclaimed_warm_pool_pod(&unclaimed));

        // Leased direct warm-pool Pod (carries environment-id): counted as active
        // non-pool workload, never as an unclaimed warm-pool slot.
        let leased = make_pod(
            &[
                (DIRECT_WARM_POOL_LABEL, "cw-pool-test"),
                (LABEL_ENV_ID, "env-123"),
            ],
            Some("Running"),
        );
        assert!(is_non_pool_occupancy_pod(&leased));
        assert!(!is_unclaimed_warm_pool_pod(&leased));

        // Cold workspace Pod (no direct warm-pool label): counted even while Pending.
        let cold_pending = make_pod(&[(LABEL_ENV_ID, "env-456")], Some("Pending"));
        assert!(is_non_pool_occupancy_pod(&cold_pending));
        assert!(!is_unclaimed_warm_pool_pod(&cold_pending));

        // Terminal Pods never hold node resources.
        let succeeded = make_pod(&[(LABEL_ENV_ID, "env-789")], Some("Succeeded"));
        let failed = make_pod(&[(LABEL_ENV_ID, "env-999")], Some("Failed"));
        let failed_warm = make_pod(&[(DIRECT_WARM_POOL_LABEL, "cw-pool-test")], Some("Failed"));
        let succeeded_warm = make_pod(
            &[(DIRECT_WARM_POOL_LABEL, "cw-pool-test")],
            Some("Succeeded"),
        );
        assert!(!is_non_pool_occupancy_pod(&succeeded));
        assert!(!is_non_pool_occupancy_pod(&failed));
        assert!(!is_unclaimed_warm_pool_pod(&failed_warm));
        assert!(!is_unclaimed_warm_pool_pod(&succeeded_warm));
    }

    #[test]
    fn render_wanted_pools_propagates_browser_preload_and_matches_claim_target() {
        use codewire_daemon_proto::PREWARM_BROWSER_ENV;

        use crate::egress::own_mode::HostedEgress;
        use crate::runtime::WantedPool;
        use crate::sandbox::canonical_workspace_runtime_image;
        use crate::sandbox::template::{GatewayPeer, HostedEgressTemplate, StandardRuntime};
        use crate::sandbox::warm_pool::{ConfiguredShape, WorkspaceShape};

        crate::egress::gateway_check::assume_verified();
        let canonical = canonical_workspace_runtime_image();
        let standard_runtime = StandardRuntime::parse(
            "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            &format!(
                "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
                 3333333333333333333333333333333333333333333333333333333333333333 \
                 44444444444444444444444444444444 \
                 {canonical}"
            ),
        )
        .unwrap()
        .map(|sr| sr.with_arbitrary_images(true));
        let hosted_egress = HostedEgress::on(HostedEgressTemplate {
            stream_addr: "10.44.0.89:8089".into(),
            binding_addr: "10.44.0.87:8087".into(),
            fence_revision: "4".into(),
            gateway: GatewayPeer {
                namespace: "gateway-proxies".into(),
                gateway_name: "public".into(),
                gateway_namespace: "gateway".into(),
                port: 10443,
            },
            derp_tls_port: 8443,
            gateway_addr: "10.44.0.43:443".into(),
            derp_addr: "derp.example.invalid=10.44.0.84:8443".into(),
            cluster_dns_ip: "10.44.0.10".into(),
            udp_relay_peers: Vec::new(),
            oci_mirror_addr: None,
        });
        let render_cfg = KubernetesRenderConfig {
            runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
            server_namespace: "dev".into(),
            workspace_binding_url: "https://binding.dev.svc.cluster.local:8443".into(),
            workspace_storage_class: "linstor-thin".into(),
            hosted_egress,
            standard_runtime,
            ..Default::default()
        };
        let shape = WorkspaceShape {
            cpu_millicores: 4000,
            memory_mib: 4096,
            disk_gib: 120,
        };
        let shared_entry = WantedPool {
            configured: ConfiguredShape { shape, members: 1 },
            profile: Some(RUNTIME_PROFILE_STANDARD.to_owned()),
            prewarm_browser: false,
            allow_unpinned_images: false,
        };
        let prewarm_entry = WantedPool {
            configured: ConfiguredShape { shape, members: 2 },
            profile: Some(RUNTIME_PROFILE_STANDARD.to_owned()),
            prewarm_browser: true,
            allow_unpinned_images: false,
        };
        let wanted = WantedPools {
            max_host_percent: 84,
            image_cache_namespace: None,
            draining: false,
            pools: vec![shared_entry, prewarm_entry.clone()],
        };

        let rendered = render_wanted_pools(&render_cfg, "dev-sandboxes", &wanted).unwrap();
        assert_eq!(rendered.len(), 2);
        let shared = &rendered[0];
        let prewarm = &rendered[1];

        let has_prewarm_env = |pool: &RenderedDirectPool| {
            pool.desired.objects.template["spec"]["podTemplate"]["spec"]["containers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["name"] == "workspace")
                .unwrap()["env"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["name"] == PREWARM_BROWSER_ENV && e["value"] == "true")
        };

        assert!(!shared.opts.prewarm_browser);
        assert!(!has_prewarm_env(shared));

        assert!(prewarm.opts.prewarm_browser);
        assert!(has_prewarm_env(prewarm));

        // Reconciled pool_name and pool_revision must match warm_pools::render_pool
        // (used by configured_browser_prewarm_pool / CreateBrowserSession).
        let claim_target =
            warm_pools::render_pool(&render_cfg, "dev-sandboxes", &prewarm_entry).unwrap();
        assert_eq!(prewarm.desired.objects.name, claim_target.objects.name);
        assert_eq!(
            prewarm.desired.objects.revision,
            claim_target.objects.revision
        );
        assert_ne!(prewarm.desired.objects.name, shared.desired.objects.name);
        assert_ne!(
            prewarm.desired.objects.revision,
            shared.desired.objects.revision
        );
        assert_ne!(
            prewarm.rollout_family, shared.rollout_family,
            "browser-prewarmed and shared pools must never share a rollout_family"
        );
    }

    #[test]
    fn surge_before_drain_keeps_stale_slots_serving_until_new_slots_are_ready() {
        // While image cache is warming (!cache_warm), keep 100% of compatible
        // stale slots alive and serving traffic (#7979).
        assert_eq!(stale_ready_drain_count(false, 100, 0, 100, 0, 0), 0);
        assert_eq!(stale_ready_drain_count(false, 100, 0, 100, 16, 0), 0);

        // Once cache_warm flips true and first wave is warming (current_ready=0),
        // drain 0 stale slots while nodes have surge headroom.
        assert_eq!(stale_ready_drain_count(true, 100, 0, 100, 0, 0), 0);

        // As 16 new-revision slots become Ready, drain exactly 16 stale slots
        // (1-for-1) so total ready never drops below target=100.
        assert_eq!(stale_ready_drain_count(true, 100, 16, 100, 0, 0), 16);
        assert_eq!(stale_ready_drain_count(true, 100, 100, 16, 0, 0), 16);

        // On tight nodes where warming Pods are Unschedulable, relieve just
        // enough stale slots to unblock scheduling while keeping >=1 Ready slot
        // whenever current_ready == 0.
        assert_eq!(stale_ready_drain_count(true, 2, 0, 2, 2, 0), 1);
        assert_eq!(stale_ready_drain_count(true, 2, 0, 1, 1, 0), 0);
        assert_eq!(stale_ready_drain_count(true, 2, 1, 1, 1, 0), 1);
        assert_eq!(stale_ready_drain_count(true, 10, 0, 10, 4, 0), 4);

        // Target clamped to 0 drains all remaining stale slots.
        assert_eq!(stale_ready_drain_count(true, 0, 0, 5, 0, 0), 5);
        assert_eq!(stale_ready_drain_count(false, 0, 0, 5, 0, 0), 5);
    }

    #[test]
    fn unschedulable_relief_subtracts_already_draining_to_prevent_over_drain_loop() {
        // Pass 1: 4 unschedulable warming pods with 0 draining -> drain 4 of 50 stale slots.
        let pass1 = stale_ready_drain_count(true, 50, 0, 50, 4, 0);
        assert_eq!(pass1, 4);

        // Pass 2..12 (3s later while the 4 draining VMs are still terminating):
        // the same 4 warming pods are still Unschedulable, but already_draining == 4,
        // so 0 additional healthy stale slots are drained instead of wiping to 1.
        assert_eq!(stale_ready_drain_count(true, 50, 0, 46, 4, 4), 0);
        assert_eq!(stale_ready_drain_count(true, 50, 0, 46, 4, 6), 0);

        // If a 5th warming pod becomes Unschedulable while 4 are draining, relieve only 1 more.
        assert_eq!(stale_ready_drain_count(true, 50, 0, 46, 5, 4), 1);

        // Overlap excess still drains 1-for-1 as new slots become Ready even while slots drain.
        assert_eq!(stale_ready_drain_count(true, 50, 10, 46, 4, 4), 6);
    }

    #[test]
    fn prod_198_slot_rollout_family_rotation_keeps_zero_capacity_drop_with_surge_headroom() {
        // Mirrors Production EU: 4x3 seeded OCI + 6 primary pools = 198 slots,
        // rotating from previous_rollout_family -> rollout_family with
        // MAX_CONCURRENT_WARMING = 16 and +16 surge headroom.
        let targets = [3usize, 3, 3, 3, 2, 32, 50, 1, 1, 100];
        let total_target: usize = targets.iter().sum();
        assert_eq!(total_target, 198);

        #[derive(Default)]
        struct SimPool {
            target: usize,
            new_ready: usize,
            old_ready: usize,
            // Remaining passes until scheduled warming slots reach Ready (0 = Ready).
            warming_scheduled: Vec<u8>,
            warming_unschedulable: usize,
            // Remaining passes until draining slots finish Pod+PVC teardown.
            draining: Vec<u8>,
        }

        let mut pools: Vec<SimPool> = targets
            .iter()
            .map(|&t| SimPool {
                target: t,
                old_ready: t,
                ..SimPool::default()
            })
            .collect();
        let max_cluster_pods = total_target + MAX_CONCURRENT_WARMING;
        let mut passes = 0usize;

        loop {
            passes += 1;
            assert!(
                passes <= 200,
                "198-slot rollout must converge without deadlock"
            );

            // 1. Advance scheduled warming slots -> Ready.
            for p in &mut pools {
                let mut still_warming = Vec::new();
                for rem in p.warming_scheduled.drain(..) {
                    if rem <= 1 {
                        p.new_ready += 1;
                    } else {
                        still_warming.push(rem - 1);
                    }
                }
                p.warming_scheduled = still_warming;
            }

            // 2. Surge-before-drain per pool (step 2b).
            for p in &mut pools {
                let drain = stale_ready_drain_count(
                    true,
                    p.target,
                    p.new_ready,
                    p.old_ready,
                    p.warming_unschedulable,
                    p.draining.len(),
                );
                p.old_ready -= drain;
                for _ in 0..drain {
                    p.draining.push(2);
                }
            }

            // Invariant (i): Ready slots available for lease NEVER drop below target
            // (both fleet-wide and per-pool).
            let total_ready: usize = pools.iter().map(|p| p.new_ready + p.old_ready).sum();
            assert!(
                total_ready >= total_target,
                "pass {passes}: total ready {total_ready} dropped below target {total_target}"
            );
            for (idx, p) in pools.iter().enumerate() {
                assert!(
                    p.new_ready + p.old_ready >= p.target,
                    "pass {passes}: pool {idx} ready {} dropped below target {}",
                    p.new_ready + p.old_ready,
                    p.target
                );
            }

            // 3. Advance draining teardowns (capped at MAX_TEARDOWNS_PER_PASS).
            let mut teardown_budget = MAX_TEARDOWNS_PER_PASS;
            for p in &mut pools {
                let mut still_draining = Vec::new();
                for rem in p.draining.drain(..) {
                    if teardown_budget > 0 {
                        teardown_budget -= 1;
                        if rem > 1 {
                            still_draining.push(rem - 1);
                        }
                    } else {
                        still_draining.push(rem);
                    }
                }
                p.draining = still_draining;
            }

            // Schedule any pending unschedulable warming pods that now fit.
            let mut used_pods: usize = pools
                .iter()
                .map(|p| p.new_ready + p.old_ready + p.warming_scheduled.len() + p.draining.len())
                .sum();
            for p in &mut pools {
                while p.warming_unschedulable > 0 && used_pods < max_cluster_pods {
                    p.warming_unschedulable -= 1;
                    p.warming_scheduled.push(2);
                    used_pods += 1;
                }
            }

            // 5. Fair refill up to MAX_CONCURRENT_WARMING.
            let in_flight_warming: usize = pools
                .iter()
                .map(|p| p.warming_scheduled.len() + p.warming_unschedulable)
                .sum();
            let in_flight_draining: usize = pools.iter().map(|p| p.draining.len()).sum();
            let create_budget =
                refill_create_budget_with_draining(in_flight_warming, in_flight_draining);
            let demands: Vec<(usize, usize)> = pools
                .iter()
                .map(|p| {
                    (
                        p.new_ready + p.warming_scheduled.len() + p.warming_unschedulable,
                        p.target,
                    )
                })
                .collect();
            for idx in plan_fair_refill_indices(&demands, create_budget) {
                if used_pods < max_cluster_pods {
                    pools[idx].warming_scheduled.push(2);
                    used_pods += 1;
                } else {
                    pools[idx].warming_unschedulable += 1;
                }
            }

            assert!(
                used_pods <= max_cluster_pods,
                "pass {passes}: scheduled pods {used_pods} exceeded cluster cap {max_cluster_pods}"
            );

            // Converged once all 198 slots are new-family Ready with 0 old-family/draining.
            let all_new_ready: usize = pools.iter().map(|p| p.new_ready).sum();
            let all_old_ready: usize = pools.iter().map(|p| p.old_ready).sum();
            let all_draining: usize = pools.iter().map(|p| p.draining.len()).sum();
            if all_new_ready == total_target && all_old_ready == 0 && all_draining == 0 {
                break;
            }
        }

        // Invariant (ii): old-family slots drained cleanly to 0.
        assert_eq!(pools.iter().map(|p| p.new_ready).sum::<usize>(), 198);
        assert_eq!(pools.iter().map(|p| p.old_ready).sum::<usize>(), 0);
        assert_eq!(pools.iter().map(|p| p.draining.len()).sum::<usize>(), 0);
    }

    #[test]
    fn prod_198_slot_rollout_under_tight_headroom_converges_without_deadlock_or_pool_collapse() {
        // Tight headroom: only +4 surge slots across the 198-slot Prod fleet
        // (simulating Prod EU at ~90% budget). Proves no deadlock and bounded
        // ready floor (never drops below target - MAX_CONCURRENT_WARMING).
        let targets = [3usize, 3, 3, 3, 2, 32, 50, 1, 1, 100];
        let total_target: usize = targets.iter().sum();
        let max_cluster_pods = total_target + 4;

        #[derive(Default)]
        struct SimPool {
            target: usize,
            new_ready: usize,
            old_ready: usize,
            warming_scheduled: Vec<u8>,
            warming_unschedulable: usize,
            draining: Vec<u8>,
        }

        let mut pools: Vec<SimPool> = targets
            .iter()
            .map(|&t| SimPool {
                target: t,
                old_ready: t,
                ..SimPool::default()
            })
            .collect();

        let mut min_total_ready = total_target;
        let mut passes = 0usize;

        loop {
            passes += 1;
            assert!(
                passes <= 400,
                "tight-headroom 198-slot rollout must converge without deadlock"
            );

            for p in &mut pools {
                let mut still_warming = Vec::new();
                for rem in p.warming_scheduled.drain(..) {
                    if rem <= 1 {
                        p.new_ready += 1;
                    } else {
                        still_warming.push(rem - 1);
                    }
                }
                p.warming_scheduled = still_warming;
            }

            for p in &mut pools {
                let drain = stale_ready_drain_count(
                    true,
                    p.target,
                    p.new_ready,
                    p.old_ready,
                    p.warming_unschedulable,
                    p.draining.len(),
                );
                p.old_ready -= drain;
                for _ in 0..drain {
                    p.draining.push(2);
                }
            }

            let total_ready: usize = pools.iter().map(|p| p.new_ready + p.old_ready).sum();
            min_total_ready = min_total_ready.min(total_ready);
            // Every pool retains at least 1 Ready slot throughout the tight rollout.
            for (idx, p) in pools.iter().enumerate() {
                assert!(
                    p.new_ready + p.old_ready >= 1,
                    "pass {passes}: pool {idx} dropped to 0 Ready slots"
                );
            }

            let mut teardown_budget = MAX_TEARDOWNS_PER_PASS;
            for p in &mut pools {
                let mut still_draining = Vec::new();
                for rem in p.draining.drain(..) {
                    if teardown_budget > 0 {
                        teardown_budget -= 1;
                        if rem > 1 {
                            still_draining.push(rem - 1);
                        }
                    } else {
                        still_draining.push(rem);
                    }
                }
                p.draining = still_draining;
            }

            let mut used_pods: usize = pools
                .iter()
                .map(|p| p.new_ready + p.old_ready + p.warming_scheduled.len() + p.draining.len())
                .sum();
            for p in &mut pools {
                while p.warming_unschedulable > 0 && used_pods < max_cluster_pods {
                    p.warming_unschedulable -= 1;
                    p.warming_scheduled.push(2);
                    used_pods += 1;
                }
            }

            let in_flight_warming: usize = pools
                .iter()
                .map(|p| p.warming_scheduled.len() + p.warming_unschedulable)
                .sum();
            let in_flight_draining: usize = pools.iter().map(|p| p.draining.len()).sum();
            let create_budget =
                refill_create_budget_with_draining(in_flight_warming, in_flight_draining);
            let demands: Vec<(usize, usize)> = pools
                .iter()
                .map(|p| {
                    (
                        p.new_ready + p.warming_scheduled.len() + p.warming_unschedulable,
                        p.target,
                    )
                })
                .collect();
            for idx in plan_fair_refill_indices(&demands, create_budget) {
                if used_pods < max_cluster_pods {
                    pools[idx].warming_scheduled.push(2);
                    used_pods += 1;
                } else {
                    pools[idx].warming_unschedulable += 1;
                }
            }

            let all_new_ready: usize = pools.iter().map(|p| p.new_ready).sum();
            let all_old_ready: usize = pools.iter().map(|p| p.old_ready).sum();
            let all_draining: usize = pools.iter().map(|p| p.draining.len()).sum();
            if all_new_ready == total_target && all_old_ready == 0 && all_draining == 0 {
                break;
            }
        }

        // Bounded floor: at most MAX_CONCURRENT_WARMING slots are ever trading
        // headroom for unschedulable warming pods, never a fleet-wide wipe.
        assert!(
            min_total_ready >= total_target - MAX_CONCURRENT_WARMING,
            "tight-headroom min_total_ready={min_total_ready} fell below bounded floor {}",
            total_target - MAX_CONCURRENT_WARMING
        );
        assert_eq!(pools.iter().map(|p| p.new_ready).sum::<usize>(), 198);
        assert_eq!(pools.iter().map(|p| p.old_ready).sum::<usize>(), 0);
    }

    #[test]
    fn select_destroyed_environment_pods_reaps_only_aged_destroyed_or_absent_workspace_pods() {
        let now = Timestamp::from_second(1_765_000_600).unwrap();
        let old = Timestamp::from_second(1_765_000_000).unwrap();
        let fresh = Timestamp::from_second(1_765_000_580).unwrap();

        let make_pod = |name: &str,
                        uid: &str,
                        created_at: Timestamp,
                        labels: &[(&str, &str)],
                        terminating: bool| {
            Pod {
                metadata: ObjectMeta {
                    name: Some(name.to_owned()),
                    uid: Some(uid.to_owned()),
                    creation_timestamp: Some(Time(created_at)),
                    deletion_timestamp: terminating.then_some(Time(now)),
                    labels: Some(
                        labels
                            .iter()
                            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                            .collect(),
                    ),
                    ..ObjectMeta::default()
                },
                ..Pod::default()
            }
        };

        let pods = vec![
            // Claimed direct-pool Pod whose environment is destroyed+cleaned-up: MUST reap.
            make_pod(
                "cw-dpool-2000m-8192mi-120gi-aaaa1111-11112222",
                "uid-destroyed-dpool",
                old,
                &[
                    (DIRECT_WARM_POOL_LABEL, "cw-pool-test"),
                    (LABEL_ENV_ID, "env-destroyed"),
                    ("app.kubernetes.io/managed-by", "codewire"),
                    (LABEL_TYPE, "workspace"),
                ],
                false,
            ),
            // Non-pool Codewire workspace Pod whose environment is absent: MUST reap.
            make_pod(
                "cw-ws-legacy-1",
                "uid-absent-ws",
                old,
                &[
                    (LABEL_ENV_ID, "env-absent"),
                    ("app.kubernetes.io/managed-by", "codewire"),
                    (LABEL_TYPE, "workspace"),
                ],
                false,
            ),
            // Active running/destroying/error/uncleaned-destroyed Pod: MUST NOT reap.
            make_pod(
                "cw-dpool-2000m-8192mi-120gi-aaaa1111-33334444",
                "uid-active",
                old,
                &[
                    (DIRECT_WARM_POOL_LABEL, "cw-pool-test"),
                    (LABEL_ENV_ID, "env-active"),
                    ("app.kubernetes.io/managed-by", "codewire"),
                    (LABEL_TYPE, "workspace"),
                ],
                false,
            ),
            // Pod younger than UNRECORDED_ORPHAN_GRACE: MUST NOT reap.
            make_pod(
                "cw-dpool-2000m-8192mi-120gi-aaaa1111-55556666",
                "uid-fresh",
                fresh,
                &[
                    (DIRECT_WARM_POOL_LABEL, "cw-pool-test"),
                    (LABEL_ENV_ID, "env-destroyed"),
                ],
                false,
            ),
            // Pod already being torn down via warm_pool_slots: skipped here.
            make_pod(
                "cw-dpool-2000m-8192mi-120gi-aaaa1111-77778888",
                "uid-slot-teardown",
                old,
                &[
                    (DIRECT_WARM_POOL_LABEL, "cw-pool-test"),
                    (LABEL_ENV_ID, "env-destroyed"),
                ],
                false,
            ),
            // Pod already terminating: MUST NOT reap again.
            make_pod(
                "cw-dpool-2000m-8192mi-120gi-aaaa1111-99990000",
                "uid-terminating",
                old,
                &[
                    (DIRECT_WARM_POOL_LABEL, "cw-pool-test"),
                    (LABEL_ENV_ID, "env-destroyed"),
                ],
                true,
            ),
            // Non-workspace Pod carrying environment-id: MUST NOT reap.
            make_pod(
                "helper-sidecar-1",
                "uid-non-workspace",
                old,
                &[
                    (LABEL_ENV_ID, "env-destroyed"),
                    ("app.kubernetes.io/managed-by", "codewire"),
                    (LABEL_TYPE, "helper"),
                ],
                false,
            ),
        ];

        let skip_uids = BTreeSet::from(["uid-slot-teardown"]);
        let active_env_ids = BTreeSet::from(["env-active".to_owned()]);

        let selected = select_destroyed_environment_pods(&pods, &skip_uids, &active_env_ids, now);
        assert_eq!(
            selected,
            vec![
                (
                    "cw-dpool-2000m-8192mi-120gi-aaaa1111-11112222",
                    "uid-destroyed-dpool",
                    "env-destroyed",
                ),
                ("cw-ws-legacy-1", "uid-absent-ws", "env-absent"),
            ]
        );
    }

    #[test]
    fn seeded_oci_warm_pools_fall_back_to_ready_prior_storage_class_during_block_cutover() {
        use time::OffsetDateTime;

        use crate::egress::own_mode::HostedEgress;
        use crate::sandbox::canonical_workspace_runtime_image;
        use crate::sandbox::template::{GatewayPeer, HostedEgressTemplate, StandardRuntime};
        use crate::sandbox::warm_pool::WorkspaceShape;

        crate::egress::gateway_check::assume_verified();
        let canonical = canonical_workspace_runtime_image();
        let standard_runtime = StandardRuntime::parse(
            "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            &format!(
                "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
                 3333333333333333333333333333333333333333333333333333333333333333 \
                 44444444444444444444444444444444 \
                 {canonical}"
            ),
        )
        .unwrap()
        .map(|sr| sr.with_arbitrary_images(true));
        let hosted_egress = HostedEgress::on(HostedEgressTemplate {
            stream_addr: "10.44.0.89:8089".into(),
            binding_addr: "10.44.0.87:8087".into(),
            fence_revision: "4".into(),
            gateway: GatewayPeer {
                namespace: "gateway-proxies".into(),
                gateway_name: "public".into(),
                gateway_namespace: "gateway".into(),
                port: 10443,
            },
            derp_tls_port: 8443,
            gateway_addr: "10.44.0.43:443".into(),
            derp_addr: "derp.example.invalid=10.44.0.84:8443".into(),
            cluster_dns_ip: "10.44.0.10".into(),
            udp_relay_peers: Vec::new(),
            oci_mirror_addr: None,
        });
        let cfg = SandboxWorkerCfg {
            runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
            workspace_storage_class: "linstor-local".into(),
            standard_block_storage_class: "linstor-standard-block".into(),
            standard_storage_layout: StandardStorageLayout::Block,
            hosted_egress: hosted_egress.clone(),
            standard_runtime,
            ..Default::default()
        };
        let mut render_cfg = KubernetesRenderConfig::from(&cfg);
        render_cfg.server_namespace = "dev".into();
        render_cfg.workspace_binding_url = "https://binding.dev.svc.cluster.local:8443".into();
        let shape = WorkspaceShape {
            cpu_millicores: 2000,
            memory_mib: 4096,
            disk_gib: 120,
        };
        let seed_image = "docker.io/library/python:3.12-slim".to_owned();
        let now = OffsetDateTime::now_utc();
        let make_entry =
            |cache_key: &str, storage_class: &str, state: &str, snap: &str| OciCacheEntryRow {
                cache_key: cache_key.to_owned(),
                namespace: "sandboxes".to_owned(),
                canonical_image: seed_image.clone(),
                storage_class: storage_class.to_owned(),
                size_gib: 20,
                snapshot_name: snap.to_owned(),
                storage_node: Some("node-2".to_owned()),
                builder_pod_name: None,
                builder_pvc_name: None,
                state: state.to_owned(),
                last_used_at: now,
                built_at: (state == OciCacheState::Ready.as_str()).then_some(now),
                failure_count: 0,
                created_at: now,
                updated_at: now,
                refresh_state: None,
                refresh_snapshot_name: None,
                refresh_storage_node: None,
                refresh_pod_name: None,
                refresh_pvc_name: None,
                refresh_started_at: None,
                retiring_snapshot_name: None,
            };

        // Even when the cluster defaults standard workspaces to raw Block,
        // seeded OCI warm pools run in oci-pull mode and stay on Filesystem
        // (`linstor-local`), never selecting Block layout.
        let entries = vec![
            make_entry(
                "1111111111111111",
                "linstor-local",
                "ready",
                "cw-ocicache-1111111111111111",
            ),
            make_entry(
                "2222222222222222",
                "linstor-standard-block",
                "ready",
                "cw-ocicache-2222222222222222",
            ),
        ];
        let rendered = render_seeded_oci_warm_pools_from_entries(
            &render_cfg,
            &cfg,
            "sandboxes",
            shape,
            std::slice::from_ref(&seed_image),
            2,
            &entries,
        );
        assert_eq!(rendered.len(), 1);
        assert_eq!(
            rendered[0].source_snapshot_name.as_deref(),
            Some("cw-ocicache-1111111111111111")
        );
        assert_eq!(
            rendered[0].source_snapshot_storage_node.as_deref(),
            Some("node-2")
        );
        assert_eq!(rendered[0].opts.workspace_storage_class, "linstor-local");
        assert_eq!(
            rendered[0].opts.standard_storage_layout,
            StandardStorageLayout::Filesystem
        );
    }

    #[test]
    fn family_lookup_dual_matches_explicit_and_v0498_legacy_slots_and_separates_security_epoch() {
        use crate::egress::own_mode::HostedEgress;
        use crate::runtime::WantedPool;
        use crate::sandbox::canonical_workspace_runtime_image;
        use crate::sandbox::template::{GatewayPeer, HostedEgressTemplate, StandardRuntime};
        use crate::sandbox::warm_pool::WorkspaceShape;

        crate::egress::gateway_check::assume_verified();
        let canonical = canonical_workspace_runtime_image();
        let make_render_cfg = |pod_runtime_hex: char, block_layout: bool| {
            let pod_digest = pod_runtime_hex.to_string().repeat(64);
            let standard_runtime = StandardRuntime::parse(
                &format!("registry.example.invalid/codewire/pod-runtime@sha256:{pod_digest}"),
                &format!(
                    "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
                     3333333333333333333333333333333333333333333333333333333333333333 \
                     44444444444444444444444444444444 \
                     {canonical}"
                ),
            )
            .unwrap();
            let hosted_egress = HostedEgress::on(HostedEgressTemplate {
                stream_addr: "10.44.0.89:8089".into(),
                binding_addr: "10.44.0.87:8087".into(),
                fence_revision: "4".into(),
                gateway: GatewayPeer {
                    namespace: "gateway-proxies".into(),
                    gateway_name: "public".into(),
                    gateway_namespace: "gateway".into(),
                    port: 10443,
                },
                derp_tls_port: 8443,
                gateway_addr: "10.44.0.43:443".into(),
                derp_addr: "derp.example.invalid=10.44.0.84:8443".into(),
                cluster_dns_ip: "10.44.0.10".into(),
                udp_relay_peers: Vec::new(),
                oci_mirror_addr: None,
            });
            KubernetesRenderConfig {
                runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
                server_namespace: "dev".into(),
                workspace_binding_url: "https://binding.dev.svc.cluster.local:8443".into(),
                workspace_storage_class: "linstor-local".into(),
                standard_block_storage_class: if block_layout {
                    "linstor-standard-block".into()
                } else {
                    String::new()
                },
                standard_storage_layout: if block_layout {
                    StandardStorageLayout::Block
                } else {
                    StandardStorageLayout::Filesystem
                },
                hosted_egress,
                standard_runtime,
                ..Default::default()
            }
        };

        let shape = WorkspaceShape {
            cpu_millicores: 2000,
            memory_mib: 8192,
            disk_gib: 120,
        };
        let wanted = WantedPools {
            max_host_percent: 84,
            image_cache_namespace: None,
            draining: false,
            pools: vec![
                WantedPool {
                    configured: ConfiguredShape { shape, members: 10 },
                    profile: Some(RUNTIME_PROFILE_STANDARD.to_owned()),
                    prewarm_browser: false,
                    allow_unpinned_images: true,
                },
                WantedPool {
                    configured: ConfiguredShape { shape, members: 2 },
                    profile: Some(RUNTIME_PROFILE_STANDARD.to_owned()),
                    prewarm_browser: true,
                    allow_unpinned_images: true,
                },
            ],
        };

        // Release A (v0.4.98 Filesystem) -> Release B (v0.4.99 Block + new digest).
        let render_cfg_a = make_render_cfg('1', false);
        let render_cfg_b = make_render_cfg('a', true);
        let rendered_a =
            render_wanted_pools(&render_cfg_a, "sandboxes", &wanted).expect("render release A");
        let rendered_b =
            render_wanted_pools(&render_cfg_b, "sandboxes", &wanted).expect("render release B");
        let allowed_targets = vec![10, 2];
        let by_family_b = build_family_lookup(&rendered_b, &allowed_targets);

        let expected_shared_key = (
            rendered_b[0].shape.clone(),
            rendered_b[0].profile.clone(),
            rendered_b[0].desired.objects.name.clone(),
        );
        let expected_browser_key = (
            rendered_b[1].shape.clone(),
            rendered_b[1].profile.clone(),
            rendered_b[1].desired.objects.name.clone(),
        );
        assert_ne!(
            rendered_a[0].desired.objects.revision,
            rendered_b[0].desired.objects.revision
        );

        // (a) Non-breaking Pod spec edits keep explicit rollout_family identical ->
        //     Release A explicit-key Ready slot resolves to Release B current_key
        //     for surge-before-drain (0 drained while new slots warm).
        assert_eq!(rendered_a[0].rollout_family, rendered_b[0].rollout_family);
        assert_eq!(
            by_family_b.get(&(
                rendered_a[0].shape.clone(),
                rendered_a[0].profile.clone(),
                rendered_a[0].rollout_family.clone(),
            )),
            Some(&expected_shared_key)
        );
        assert_eq!(stale_ready_drain_count(true, 10, 0, 10, 0, 0), 0);

        // (c) Existing v0.4.98 legacy-hashed Ready slots (previous_rollout_family)
        //     also resolve to the exact matching Release B pool (shared vs browser
        //     never cross-match) and do not drain during the transition release.
        assert_eq!(
            rendered_a[0].previous_rollout_family,
            rendered_b[0].previous_rollout_family
        );
        assert_eq!(
            by_family_b.get(&(
                rendered_a[0].shape.clone(),
                rendered_a[0].profile.clone(),
                rendered_a[0].previous_rollout_family.clone(),
            )),
            Some(&expected_shared_key)
        );
        assert_eq!(
            by_family_b.get(&(
                rendered_a[1].shape.clone(),
                rendered_a[1].profile.clone(),
                rendered_a[1].previous_rollout_family.clone(),
            )),
            Some(&expected_browser_key)
        );

        // (b) Bumping security_epoch produces a distinct rollout_family that does
        //     not match v1 slots in by_family_key.
        let v2_family = pool_rollout_family(&RolloutFamilyKey {
            shape,
            runtime_profile: RUNTIME_PROFILE_STANDARD,
            preload: None,
            seeded_image_ref: None,
            security_epoch: "v2",
        });
        assert_ne!(v2_family, rendered_b[0].rollout_family);
        assert_eq!(
            by_family_b.get(&(
                rendered_b[0].shape.clone(),
                rendered_b[0].profile.clone(),
                v2_family,
            )),
            None
        );
    }

    #[tokio::test]
    async fn append_seeded_oci_warm_pools_propagates_database_error() {
        use crate::runtime::WantedPool;
        use crate::sandbox::canonical_workspace_runtime_image;
        use crate::sandbox::template::StandardRuntime;
        use crate::sandbox::warm_pool::{ConfiguredShape, WorkspaceShape};

        let canonical = canonical_workspace_runtime_image();
        let standard_runtime = StandardRuntime::parse(
            "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            &format!(
                "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
                 3333333333333333333333333333333333333333333333333333333333333333 \
                 44444444444444444444444444444444 \
                 {canonical}"
            ),
        )
        .unwrap()
        .map(|sr| sr.with_arbitrary_images(true));
        let cfg = SandboxWorkerCfg {
            runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
            workspace_storage_class: "linstor-local".into(),
            standard_runtime,
            ..Default::default()
        };
        let render_cfg = KubernetesRenderConfig::from(&cfg);
        let shape = WorkspaceShape {
            cpu_millicores: 2000,
            memory_mib: 4096,
            disk_gib: 120,
        };
        let wanted = WantedPools {
            max_host_percent: 84,
            image_cache_namespace: None,
            draining: false,
            pools: vec![WantedPool {
                configured: ConfiguredShape { shape, members: 2 },
                profile: Some(RUNTIME_PROFILE_STANDARD.to_owned()),
                prewarm_browser: false,
                allow_unpinned_images: false,
            }],
        };

        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1:1/unused")
            .expect("lazy pool");
        pool.close().await;

        let mut rendered = Vec::new();
        let err = append_seeded_oci_warm_pools_with_config(
            &render_cfg,
            &cfg,
            &pool,
            "sandboxes",
            &wanted,
            &["docker.io/library/python:3.12-slim".to_owned()],
            2,
            &mut rendered,
        )
        .await
        .expect_err("DB error listing oci_image_cache_entries must abort reconcile pass");
        assert!(
            format!("{err:#}").contains("list oci cache entries for seeded warm pools"),
            "unexpected error: {err:#}"
        );
        assert!(rendered.is_empty());
    }

    #[test]
    fn warm_pool_blank_pvc_rewiring_and_layout_matching_contract() {
        use super::super::blank_pvc::render_blank_pvc_for_layout;

        let template = serde_json::json!({
            "spec": {
                "podTemplate": {
                    "metadata": { "labels": {} },
                    "spec": {
                        "serviceAccountName": "codewire-sandbox",
                        "automountServiceAccountToken": false,
                        "containers": [{ "name": "workspace", "image": "example.invalid/ws@sha256:0000000000000000000000000000000000000000000000000000000000000000" }],
                        "volumes": [
                            { "name": "codewire-run", "emptyDir": { "medium": "Memory", "sizeLimit": "16Mi" } }
                        ]
                    }
                },
                "volumeClaimTemplates": [{
                    "metadata": { "name": "workspace" },
                    "spec": {
                        "accessModes": ["ReadWriteOnce"],
                        "storageClassName": "linstor-local",
                        "resources": { "requests": { "storage": "122Gi" } }
                    }
                }]
            }
        });
        let pool_name = "cw-pool-1000m-1024mi-120gi-5a2b46c6";
        let pool_rev = "0".repeat(64);
        let slot = "cw-dpool-1000m-1024mi-120gi-5a2b46c6-abcdef12";
        let mut objects =
            render_direct_slot_objects("sandboxes", pool_name, &pool_rev, slot, &template, None)
                .expect("render direct slot objects");

        // Fresh non-snapshot warm-pool PVC extracts (storage_class, size_gib) for blank PVC lease.
        assert_eq!(
            blank_pvc_lease_key(&objects.pvc),
            Some(("linstor-local".to_owned(), 122))
        );

        // Rewiring the workspace volume to a leased cw-bpool-* PVC preserves all other volumes.
        let leased_name = "cw-bpool-122gi-deadbeef-workspace";
        set_pod_workspace_pvc_claim_name(&mut objects.pod, leased_name)
            .expect("rewire workspace claimName");
        let volumes = objects.pod.spec.as_ref().unwrap().volumes.as_ref().unwrap();
        assert_eq!(volumes.len(), 2);
        let ws = volumes.iter().find(|v| v.name == "workspace").unwrap();
        assert_eq!(
            ws.persistent_volume_claim.as_ref().unwrap().claim_name,
            leased_name
        );

        // Layout check accepts matching Filesystem/Block blank PVCs and rejects mismatched ones.
        let fs_blank = render_blank_pvc_for_layout(
            "sandboxes",
            "linstor-local",
            122,
            "node-1",
            leased_name,
            StandardStorageLayout::Filesystem,
        )
        .expect("render fs blank pvc");
        let block_blank = render_blank_pvc_for_layout(
            "sandboxes",
            "linstor-local",
            125,
            "node-1",
            "cw-bpool-125gi-deadbeef-workspace",
            StandardStorageLayout::Block,
        )
        .expect("render block blank pvc");
        assert!(pvc_matches_layout(
            &fs_blank,
            StandardStorageLayout::Filesystem
        ));
        assert!(!pvc_matches_layout(&fs_blank, StandardStorageLayout::Block));
        assert!(pvc_matches_layout(
            &block_blank,
            StandardStorageLayout::Block
        ));
        assert!(!pvc_matches_layout(
            &block_blank,
            StandardStorageLayout::Filesystem
        ));

        // A snapshot-seeded PVC (with dataSource) must never lease from the blank PVC pool.
        let mut snap_pvc = objects.pvc.clone();
        snap_pvc.spec.as_mut().unwrap().data_source = Some(TypedLocalObjectReference {
            api_group: Some("snapshot.storage.k8s.io".to_owned()),
            kind: "VolumeSnapshot".to_owned(),
            name: "cw-ocicache-deadbeef".to_owned(),
        });
        assert_eq!(blank_pvc_lease_key(&snap_pvc), None);
    }
}
