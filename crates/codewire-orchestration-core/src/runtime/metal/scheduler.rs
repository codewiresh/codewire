//! Capacity- and warm-pool-aware multi-node scheduler with automatic
//! `503`/unreachable failover for [`super::MetalDriver`] (#8109).

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, anyhow};
use codewire_metal_worker::memory_budget::vm_proportional_memory_footprint_mib;
use codewire_metal_worker::types::{CreateVmRequest, NodeCapacity, VmRecord, VmResources};
use codewire_server_core::hot_cache::{
    METAL_CAPACITY_TTL_SECS, NS_METAL_CAPACITY, ValkeyHotCache, global_hot_cache,
    metal_capacity_key,
};
use futures_util::future::join_all;
use reqwest::StatusCode;

use super::MetalDriver;
use super::MetalTraceExt as _;
use super::config::MetalDriverConfig;

/// Short TTL for cached `GET /v1/capacity` snapshots across worker nodes.
pub(super) const DEFAULT_CAPACITY_CACHE_TTL: Duration = Duration::from_millis(1_500);
/// Per-node cap on `/v1/capacity` probe latency so an unreachable node cannot
/// stall scheduling for the full `request_timeout`.
const CAPACITY_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// Brief cooldown applied to a node that just returned `503` or failed with a
/// transport error during `create_vm` or `/v1/capacity` probing.
const UNHEALTHY_NODE_COOLDOWN: Duration = Duration::from_secs(2);
/// Upper bound on per-org per-node spread priority (#9048). The first
/// `ORG_SPREAD_BOUND_PER_NODE` VMs for an org spread across nodes for HA;
/// once every eligible node reaches this count, placement falls through to
/// hybrid bin-packing / headroom scoring.
const ORG_SPREAD_BOUND_PER_NODE: u32 = 4;
/// Shapes at or below this memory threshold use best-fit bin-packing to
/// consolidate small VMs onto already-active nodes and preserve large-shape
/// headroom on emptier hosts (#9048).
const SMALL_SHAPE_BIN_PACK_MAX_MEMORY_MIB: u32 = 4_096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum WarmAffinityTier {
    Cold = 0,
    CachedOci = 1,
    WarmStandby = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CandidateScore {
    warm_tier: WarmAffinityTier,
    /// Higher means fewer active/reserved VMs for the requesting org on this
    /// host, capped at `ORG_SPREAD_BOUND_PER_NODE`.
    org_spread_rank: u32,
    /// Primary capacity fit score: best-fit (higher = tighter remaining
    /// headroom) for `<= 4 GiB` shapes; worst-fit (higher = more headroom)
    /// for `> 4 GiB` shapes.
    fit_score_bps: u64,
    fit_memory_rank: u32,
    fit_vcpu_rank: u32,
    rotation_rank: usize,
}

#[derive(Clone, Debug, Default)]
struct NodeSnapshot {
    capacity: Option<NodeCapacity>,
    last_updated: Option<Instant>,
    last_local_commit: Option<Instant>,
    reserved_vcpus: u32,
    reserved_memory_mib: u32,
    reserved_vms: u32,
    reserved_vms_by_org: HashMap<String, u32>,
    unhealthy_until: Option<Instant>,
}

impl NodeSnapshot {
    fn is_fresh(&self, now: Instant, ttl: Duration) -> bool {
        self.last_updated
            .is_some_and(|at| now.saturating_duration_since(at) < ttl)
    }

    fn is_in_unhealthy_cooldown(&self, now: Instant) -> bool {
        self.unhealthy_until.is_some_and(|until| now < until)
    }
}

struct SchedulerState {
    nodes: Vec<NodeSnapshot>,
}

#[derive(Clone, Debug)]
pub(super) struct ReservationReceipt {
    idx: usize,
    org_id: String,
    vcpus: u32,
    memory_mib: u32,
    warm_slot_idx: Option<usize>,
}

/// Multi-node capacity cache and scoring state owned by [`MetalDriver`].
pub(super) struct MetalScheduler {
    capacity_ttl: Duration,
    refresh_lock: tokio::sync::Mutex<()>,
    state: Mutex<SchedulerState>,
    valkey: Option<Arc<ValkeyHotCache>>,
}

impl MetalScheduler {
    pub(super) fn new(endpoint_count: usize, capacity_ttl: Duration) -> Self {
        Self::with_valkey(endpoint_count, capacity_ttl, global_hot_cache().cloned())
    }

    pub(super) fn with_valkey(
        endpoint_count: usize,
        capacity_ttl: Duration,
        valkey: Option<Arc<ValkeyHotCache>>,
    ) -> Self {
        Self {
            capacity_ttl,
            refresh_lock: tokio::sync::Mutex::new(()),
            state: Mutex::new(SchedulerState {
                nodes: vec![NodeSnapshot::default(); endpoint_count],
            }),
            valkey,
        }
    }

    /// Return ordered endpoint indices for placing a VM of `resources` and
    /// optional `image_ref`. When `require_sev_snp` is `true`, only nodes
    /// advertising `sev_snp_capable == true` are eligible and zero fallback to
    /// non-SEV-SNP nodes is permitted (#8399).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn rank_candidates(
        &self,
        client: &reqwest::Client,
        config: &MetalDriverConfig,
        org_id: &str,
        resources: VmResources,
        image_ref: Option<&str>,
        nested_kvm: bool,
        require_sev_snp: bool,
        tie_break_cursor: usize,
    ) -> Vec<usize> {
        let len = config.endpoints.len();
        if len == 0 {
            return Vec::new();
        }
        if len == 1 && !require_sev_snp {
            return vec![0];
        }

        let refreshed_now = self.refresh_if_stale(client, config, false).await;

        let mut ranked = self.score_eligible(
            org_id,
            resources,
            image_ref,
            nested_kvm,
            require_sev_snp,
            tie_break_cursor,
        );
        if ranked.is_empty() && !refreshed_now {
            self.refresh_if_stale(client, config, true).await;
            ranked = self.score_eligible(
                org_id,
                resources,
                image_ref,
                nested_kvm,
                require_sev_snp,
                tie_break_cursor,
            );
        }

        if ranked.is_empty() {
            if require_sev_snp {
                // Fail closed: confidential SEV-SNP VMs must never fall back to
                // non-SEV-SNP or unverified worker nodes (#8399).
                return Vec::new();
            }
            // Fall back to rotated endpoint order so the worker returns the
            // authoritative capacity/connectivity error if every node is full
            // or momentarily failed `/v1/capacity`.
            let start = tie_break_cursor % len;
            return (0..len).map(|offset| (start + offset) % len).collect();
        }

        ranked
    }

    /// Return `true` when worker `idx` is currently healthy, uncordoned, and
    /// has capacity for `resources` (without falling back to rotated order).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn is_node_eligible(
        &self,
        client: &reqwest::Client,
        config: &MetalDriverConfig,
        idx: usize,
        org_id: &str,
        resources: VmResources,
        image_ref: Option<&str>,
        nested_kvm: bool,
        require_sev_snp: bool,
    ) -> bool {
        if idx >= config.endpoints.len() {
            return false;
        }
        self.refresh_if_stale(client, config, false).await;
        self.score_eligible(org_id, resources, image_ref, nested_kvm, require_sev_snp, 0)
            .contains(&idx)
    }

    /// Returns the cached runtime transport zone for worker `idx`, if present.
    pub(super) fn cached_transport_zone(&self, idx: usize) -> Option<String> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .nodes
            .get(idx)
            .and_then(|node| node.capacity.as_ref())
            .and_then(|cap| cap.transport_zone.as_deref())
            .map(str::trim)
            .filter(|z| !z.is_empty())
            .map(str::to_owned)
    }

    /// Returns the runtime transport zone for worker `idx`, refreshing
    /// `/v1/capacity` once if this node has no cached capacity snapshot yet.
    pub(super) async fn node_transport_zone(
        &self,
        client: &reqwest::Client,
        config: &MetalDriverConfig,
        idx: usize,
    ) -> Option<String> {
        if idx >= config.endpoints.len() {
            return None;
        }
        let has_capacity = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .nodes
                .get(idx)
                .is_some_and(|node| node.capacity.is_some())
        };
        if !has_capacity {
            self.refresh_if_stale(client, config, false).await;
        }
        self.cached_transport_zone(idx)
    }

    /// Force the next scheduling/eligibility check to refresh `/v1/capacity`
    /// (e.g. immediately after `cordon_node` or `uncordon_node`). Preserves
    /// in-flight `reserved_*` deltas across all nodes.
    pub(super) fn invalidate_capacity_cache(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for slot in &mut state.nodes {
            slot.last_updated = None;
            slot.unhealthy_until = None;
        }
    }

    /// Return cached or concurrently refreshed [`NodeCapacity`] snapshots
    /// across all reachable workers, avoiding serial per-node scans.
    pub(super) async fn list_capacities(
        &self,
        client: &reqwest::Client,
        config: &MetalDriverConfig,
    ) -> Vec<NodeCapacity> {
        self.refresh_if_stale(client, config, false).await;
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .nodes
            .iter()
            .filter_map(|slot| slot.capacity.clone())
            .collect()
    }

    /// Return the count of healthy worker nodes currently advertising
    /// `sev_snp_capable == true` (#8399).
    pub(super) async fn sev_snp_host_count(
        &self,
        client: &reqwest::Client,
        config: &MetalDriverConfig,
    ) -> u32 {
        self.refresh_if_stale(client, config, false).await;
        let now = Instant::now();
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let count = state
            .nodes
            .iter()
            .filter(|snapshot| {
                !snapshot.unhealthy_until.is_some_and(|until| now < until)
                    && snapshot.capacity.as_ref().is_some_and(|cap| {
                        cap.sev_snp_capable && !cap.cordoned && !cap.disk_pressured
                    })
            })
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    /// Apply a push-based capacity heartbeat received over the persistent H2
    /// `/v1/capacity/watch` stream (#8837, #9048). Freshness is tracked
    /// per-node so one slow or offline peer never invalidates the fleet or
    /// forces global refreshes, and in-flight `reserved_*` deltas are always
    /// preserved.
    pub(super) fn apply_pushed_capacity(&self, idx: usize, cap: NodeCapacity) {
        let now = Instant::now();
        let mut publish_to_valkey = None;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = state.nodes.get_mut(idx) {
            let in_flight_create = slot.reserved_vms > 0;
            let stale_after_commit = slot
                .last_local_commit
                .is_some_and(|at| now.duration_since(at) < Duration::from_millis(500))
                && slot.capacity.as_ref().is_some_and(|prev| {
                    cap.cordoned == prev.cordoned
                        && cap.disk_pressured == prev.disk_pressured
                        && cap.active_vms < prev.active_vms
                });
            if in_flight_create {
                match slot.capacity.as_mut() {
                    Some(prev) => {
                        prev.cordoned = cap.cordoned;
                        prev.disk_pressured = cap.disk_pressured;
                        prev.nvme_used_percent = cap.nvme_used_percent;
                        prev.nvme_available_bytes = cap.nvme_available_bytes;
                    }
                    None => slot.capacity = Some(cap),
                }
            } else if !stale_after_commit {
                if self.valkey.is_some() && !cap.node_name.is_empty() {
                    publish_to_valkey = Some(cap.clone());
                }
                slot.capacity = Some(cap);
            }
            slot.last_updated = Some(now);
            slot.unhealthy_until = None;
        }
        drop(state);
        if let (Some(valkey), Some(cap)) = (self.valkey.as_ref(), publish_to_valkey) {
            valkey.spawn_set_json(
                metal_capacity_key(&cap.node_name),
                &cap,
                METAL_CAPACITY_TTL_SECS,
            );
        }
    }

    /// Return whether worker node `idx` explicitly advertises
    /// `inline_async_access == true` in its latest capacity snapshot. Serves
    /// directly from memory when pushed/cached capacity for `idx` is fresh,
    /// avoiding a synchronous `GET /v1/capacity` round-trip on create (#8837).
    pub(super) async fn node_supports_inline_async_access(
        &self,
        client: &reqwest::Client,
        config: &MetalDriverConfig,
        idx: usize,
    ) -> bool {
        if !self.is_node_fresh(idx) {
            self.refresh_if_stale(client, config, false).await;
        }
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .nodes
            .get(idx)
            .and_then(|snapshot| snapshot.capacity.as_ref())
            .is_some_and(|cap| cap.inline_async_access)
    }

    fn is_node_fresh(&self, idx: usize) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.nodes.get(idx).is_some_and(|slot| {
            slot.capacity.is_some()
                && slot
                    .last_updated
                    .is_some_and(|at| at.elapsed() < self.capacity_ttl)
        })
    }

    fn stale_node_indices(&self, now: Instant, force: bool) -> Vec<usize> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if force {
            return (0..state.nodes.len()).collect();
        }
        state
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| {
                (!slot.is_fresh(now, self.capacity_ttl) && !slot.is_in_unhealthy_cooldown(now))
                    .then_some(idx)
            })
            .collect()
    }

    async fn refresh_if_stale(
        &self,
        client: &reqwest::Client,
        config: &MetalDriverConfig,
        force: bool,
    ) -> bool {
        if self.stale_node_indices(Instant::now(), force).is_empty() {
            return false;
        }
        let _guard = self.refresh_lock.lock().await;
        let stale_indices = self.stale_node_indices(Instant::now(), force);
        if stale_indices.is_empty() {
            return false;
        }

        let mut cached_by_pos: Vec<Option<NodeCapacity>> = vec![None; stale_indices.len()];
        if !force && let Some(valkey) = self.valkey.as_ref() {
            let keys: Vec<String> = stale_indices
                .iter()
                .map(|&idx| metal_capacity_key(&config.endpoints[idx].node_name))
                .collect();
            let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
            if let Some(raw_values) = valkey.mget_raw(NS_METAL_CAPACITY, &refs).await {
                for (pos, raw) in raw_values.into_iter().enumerate() {
                    let idx = stale_indices[pos];
                    if let Some(json) = raw
                        && let Ok(cap) = serde_json::from_str::<NodeCapacity>(&json)
                        && cap.node_name == config.endpoints[idx].node_name
                    {
                        cached_by_pos[pos] = Some(cap);
                    }
                }
            }
        }

        let probe_timeout = config.request_timeout.min(CAPACITY_PROBE_TIMEOUT);
        let auth_token = config.auth_token.as_str();
        let fetches = stale_indices
            .iter()
            .copied()
            .enumerate()
            .filter(|(pos, _)| cached_by_pos[*pos].is_none())
            .map(|(_, idx)| {
                let ep = &config.endpoints[idx];
                async move {
                    let url = format!("{}/v1/capacity", ep.base_url.trim_end_matches('/'));
                    let result = fetch_node_capacity(client, &url, auth_token, probe_timeout).await;
                    (idx, result)
                }
            });
        let probe_results = join_all(fetches).await;

        let now = Instant::now();
        let mut to_publish: Vec<(String, NodeCapacity)> = Vec::new();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for (pos, cached_cap) in cached_by_pos.into_iter().enumerate() {
            let idx = stale_indices[pos];
            if let Some(cap) = cached_cap
                && let Some(slot) = state.nodes.get_mut(idx)
            {
                apply_refreshed_capacity(slot, cap, now);
            }
        }
        for (idx, result) in probe_results {
            let Some(slot) = state.nodes.get_mut(idx) else {
                continue;
            };
            match result {
                Ok(cap) => {
                    if self.valkey.is_some() && slot.reserved_vms == 0 {
                        to_publish.push((config.endpoints[idx].node_name.clone(), cap.clone()));
                    }
                    apply_refreshed_capacity(slot, cap, now);
                }
                Err(err) => {
                    tracing::warn!(
                        node = %config.endpoints[idx].node_name,
                        error = %err,
                        "metal worker /v1/capacity poll failed"
                    );
                    slot.capacity = None;
                    slot.last_updated = None;
                    slot.unhealthy_until = Some(now + UNHEALTHY_NODE_COOLDOWN);
                }
            }
        }
        drop(state);
        if let Some(valkey) = self.valkey.as_ref() {
            for (node_name, cap) in to_publish {
                if !node_name.is_empty() {
                    valkey.spawn_set_json(
                        metal_capacity_key(&node_name),
                        &cap,
                        METAL_CAPACITY_TTL_SECS,
                    );
                }
            }
        }
        true
    }

    fn score_eligible(
        &self,
        org_id: &str,
        resources: VmResources,
        image_ref: Option<&str>,
        nested_kvm: bool,
        require_sev_snp: bool,
        tie_break_cursor: usize,
    ) -> Vec<usize> {
        let now = Instant::now();
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let len = state.nodes.len();
        if len == 0 {
            return Vec::new();
        }
        let start = tie_break_cursor % len;

        let mut scored: Vec<(CandidateScore, usize)> = Vec::with_capacity(len);

        for (idx, snapshot) in state.nodes.iter().enumerate() {
            if snapshot.unhealthy_until.is_some_and(|until| now < until) {
                continue;
            }
            let Some(cap) = snapshot.capacity.as_ref() else {
                continue;
            };
            if cap.cordoned || cap.disk_pressured {
                continue;
            }
            if require_sev_snp && !cap.sev_snp_capable {
                continue;
            }
            let used_vcpus = cap.used_vcpus.saturating_add(snapshot.reserved_vcpus);
            let used_memory_mib = cap
                .used_memory_mib
                .saturating_add(snapshot.reserved_memory_mib);
            let active_vms = cap.active_vms.saturating_add(snapshot.reserved_vms);

            let free_vcpus = cap.total_vcpus.saturating_sub(used_vcpus);
            let memory_ceiling_mib = cap.effective_schedulable_memory_mib(require_sev_snp);
            let free_memory_mib = memory_ceiling_mib.saturating_sub(used_memory_mib);
            let free_vm_slots = cap.max_vms.saturating_sub(active_vms);
            let required_memory_mib = vm_proportional_memory_footprint_mib(resources.memory_mib);
            let warm_tier = if require_sev_snp {
                WarmAffinityTier::Cold
            } else {
                warm_affinity_tier(cap, resources, image_ref, nested_kvm)
            };
            // CoW-aware workers advertise `warm_pool_memory_mib`: all idle
            // warm-pool standbys are evictable on demand so active VMs may
            // claim up to `free_memory_mib + warm_pool_memory_mib` (still
            // strictly reserving 100% of `required_memory_mib` on the node),
            // unless real-RSS pressure clamped `memory_ceiling_mib` to 0.
            // Legacy workers omit `warm_pool_memory_mib` and pre-reserve 100%
            // nominal RAM per warm standby, so a matching warm claim needs 0
            // net extra RAM there.
            let effective_free_memory_mib = if memory_ceiling_mib == 0 {
                0
            } else {
                match cap.warm_pool_memory_mib {
                    Some(warm_pool_mib) => free_memory_mib.saturating_add(warm_pool_mib),
                    None if warm_tier == WarmAffinityTier::WarmStandby => {
                        free_memory_mib.saturating_add(required_memory_mib)
                    }
                    None => free_memory_mib,
                }
            };

            if free_vcpus < resources.vcpus
                || required_memory_mib > cap.total_memory_mib
                || effective_free_memory_mib < required_memory_mib
                || free_vm_slots == 0
            {
                continue;
            }
            let org_active_vms = cap
                .active_vms_by_org
                .get(org_id)
                .copied()
                .unwrap_or(0)
                .saturating_add(
                    snapshot
                        .reserved_vms_by_org
                        .get(org_id)
                        .copied()
                        .unwrap_or(0),
                );
            let bounded_org_vms = org_active_vms.min(ORG_SPREAD_BOUND_PER_NODE);
            let org_spread_rank = ORG_SPREAD_BOUND_PER_NODE.saturating_sub(bounded_org_vms);
            let headroom_bps =
                headroom_score_bps(cap, free_vcpus, free_memory_mib, memory_ceiling_mib);
            let bin_pack_small = resources.memory_mib <= SMALL_SHAPE_BIN_PACK_MAX_MEMORY_MIB;
            let (fit_score_bps, fit_memory_rank, fit_vcpu_rank) = if bin_pack_small {
                (
                    10_000_u64.saturating_sub(headroom_bps),
                    u32::MAX.saturating_sub(free_memory_mib),
                    u32::MAX.saturating_sub(free_vcpus),
                )
            } else {
                (headroom_bps, free_memory_mib, free_vcpus)
            };
            // Reverse distance from rotating cursor so ties spread evenly
            // rather than pinning to node 0.
            let rotation_rank = len - ((idx + len - start) % len);

            scored.push((
                CandidateScore {
                    warm_tier,
                    org_spread_rank,
                    fit_score_bps,
                    fit_memory_rank,
                    fit_vcpu_rank,
                    rotation_rank,
                },
                idx,
            ));
        }

        scored.sort_by_key(|a| std::cmp::Reverse(a.0));
        scored.into_iter().map(|(_, idx)| idx).collect()
    }

    pub(super) fn reserve(
        &self,
        idx: usize,
        org_id: &str,
        resources: VmResources,
        image_ref: Option<&str>,
        nested_kvm: bool,
    ) -> ReservationReceipt {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let reserved_memory_mib = vm_proportional_memory_footprint_mib(resources.memory_mib);
        let mut warm_slot_idx = None;
        let mut charged_memory_mib = reserved_memory_mib;
        if let Some(slot) = state.nodes.get_mut(idx) {
            slot.reserved_vcpus = slot.reserved_vcpus.saturating_add(resources.vcpus);
            slot.reserved_vms = slot.reserved_vms.saturating_add(1);
            let org_reserved = slot
                .reserved_vms_by_org
                .entry(org_id.to_owned())
                .or_insert(0);
            *org_reserved = org_reserved.saturating_add(1);
            if let Some(cap) = slot.capacity.as_mut()
                && let Some((pos, hint)) = cap
                    .warm_pool
                    .iter_mut()
                    .enumerate()
                    .find(|(_, h)| warm_slot_matches(h, resources, image_ref, nested_kvm))
            {
                hint.ready_count = hint.ready_count.saturating_sub(1);
                warm_slot_idx = Some(pos);
                // CoW-aware workers account each idle standby only for its
                // `warm_pool_slot_memory_mib` working set inside
                // `cap.used_memory_mib`; promoting it to an active VM charges
                // the remaining nominal delta (`required - slot_idle`). Legacy
                // workers omit `warm_pool_slot_memory_mib` and already include
                // 100% nominal RAM in `cap.used_memory_mib`.
                charged_memory_mib = match cap.warm_pool_slot_memory_mib {
                    Some(slot_mib) => {
                        reserved_memory_mib.saturating_sub(slot_mib.min(reserved_memory_mib))
                    }
                    None => 0,
                };
            }
            slot.reserved_memory_mib = slot.reserved_memory_mib.saturating_add(charged_memory_mib);
        }
        ReservationReceipt {
            idx,
            org_id: org_id.to_owned(),
            vcpus: resources.vcpus,
            memory_mib: charged_memory_mib,
            warm_slot_idx,
        }
    }

    /// Commit an in-flight reservation once `POST /v1/vms` returns `201 Created`:
    /// removes the in-flight `reserved_*` entry and applies the delta
    /// optimistically to the cached `NodeCapacity` so subsequent push heartbeats
    /// from `/v1/capacity/watch` replace `capacity` cleanly without double-counting.
    pub(super) fn commit_reservation(&self, receipt: ReservationReceipt) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = state.nodes.get_mut(receipt.idx) {
            slot.reserved_vcpus = slot.reserved_vcpus.saturating_sub(receipt.vcpus);
            slot.reserved_memory_mib = slot.reserved_memory_mib.saturating_sub(receipt.memory_mib);
            slot.reserved_vms = slot.reserved_vms.saturating_sub(1);
            if let Some(org_reserved) = slot.reserved_vms_by_org.get_mut(&receipt.org_id) {
                *org_reserved = org_reserved.saturating_sub(1);
                if *org_reserved == 0 {
                    slot.reserved_vms_by_org.remove(&receipt.org_id);
                }
            }
            if let Some(cap) = slot.capacity.as_mut() {
                cap.used_vcpus = cap.used_vcpus.saturating_add(receipt.vcpus);
                cap.used_memory_mib = cap.used_memory_mib.saturating_add(receipt.memory_mib);
                cap.active_vms = cap.active_vms.saturating_add(1);
                *cap.active_vms_by_org.entry(receipt.org_id).or_insert(0) += 1;
            }
            slot.last_local_commit = Some(Instant::now());
        }
    }

    pub(super) fn release_reservation(&self, receipt: ReservationReceipt) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = state.nodes.get_mut(receipt.idx) {
            slot.reserved_vcpus = slot.reserved_vcpus.saturating_sub(receipt.vcpus);
            slot.reserved_memory_mib = slot.reserved_memory_mib.saturating_sub(receipt.memory_mib);
            slot.reserved_vms = slot.reserved_vms.saturating_sub(1);
            if let Some(org_reserved) = slot.reserved_vms_by_org.get_mut(&receipt.org_id) {
                *org_reserved = org_reserved.saturating_sub(1);
                if *org_reserved == 0 {
                    slot.reserved_vms_by_org.remove(&receipt.org_id);
                }
            }
            if let Some(pos) = receipt.warm_slot_idx
                && let Some(cap) = slot.capacity.as_mut()
                && let Some(hint) = cap.warm_pool.get_mut(pos)
            {
                hint.ready_count = hint.ready_count.saturating_add(1);
            }
        }
    }

    pub(super) fn mark_node_degraded(&self, idx: usize) {
        let mut evicted_node = None;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = state.nodes.get_mut(idx) {
            if let Some(cap) = slot.capacity.take()
                && !cap.node_name.is_empty()
            {
                evicted_node = Some(cap.node_name);
            }
            slot.unhealthy_until = Some(Instant::now() + UNHEALTHY_NODE_COOLDOWN);
        }
        drop(state);
        if let (Some(valkey), Some(node_name)) = (self.valkey.as_ref(), evicted_node) {
            valkey.spawn_del(NS_METAL_CAPACITY, metal_capacity_key(&node_name));
        }
    }
}

fn apply_refreshed_capacity(slot: &mut NodeSnapshot, cap: NodeCapacity, now: Instant) {
    // Preserve in-flight `reserved_*` deltas across refreshes so concurrent
    // creates on this or sibling nodes can never be double-booked.
    if slot.reserved_vms > 0 {
        match slot.capacity.as_mut() {
            Some(prev) => {
                prev.cordoned = cap.cordoned;
                prev.disk_pressured = cap.disk_pressured;
                prev.nvme_used_percent = cap.nvme_used_percent;
                prev.nvme_available_bytes = cap.nvme_available_bytes;
            }
            None => slot.capacity = Some(cap),
        }
    } else {
        slot.capacity = Some(cap);
    }
    slot.last_updated = Some(now);
    slot.unhealthy_until = None;
}

async fn fetch_node_capacity(
    client: &reqwest::Client,
    url: &str,
    auth_token: &str,
    probe_timeout: Duration,
) -> anyhow::Result<NodeCapacity> {
    let resp = client
        .get(url)
        .timeout(probe_timeout)
        .bearer_auth(auth_token)
        .with_trace_context()
        .send()
        .await
        .with_context(|| format!("GET {url}"))?
        .error_for_status()
        .with_context(|| format!("GET {url} status"))?;
    resp.json().await.with_context(|| format!("decode {url}"))
}

fn headroom_score_bps(
    cap: &NodeCapacity,
    free_vcpus: u32,
    free_memory_mib: u32,
    memory_ceiling_mib: u32,
) -> u64 {
    let total_mem = u64::from(memory_ceiling_mib.max(1));
    let total_vcpu = u64::from(cap.total_vcpus.max(1));
    let mem_bps = (u64::from(free_memory_mib).saturating_mul(10_000) / total_mem).min(10_000);
    let vcpu_bps = (u64::from(free_vcpus).saturating_mul(10_000) / total_vcpu).min(10_000);
    // Weight RAM headroom slightly higher than vCPU since memory is typically
    // the tighter bin-packing constraint on bare-metal VM hosts.
    (mem_bps
        .saturating_mul(6)
        .saturating_add(vcpu_bps.saturating_mul(4)))
        / 10
}

fn warm_affinity_tier(
    cap: &NodeCapacity,
    resources: VmResources,
    image_ref: Option<&str>,
    nested_kvm: bool,
) -> WarmAffinityTier {
    if cap
        .warm_pool
        .iter()
        .any(|slot| warm_slot_matches(slot, resources, image_ref, nested_kvm))
    {
        return WarmAffinityTier::WarmStandby;
    }
    if let Some(req_img) = image_ref
        && cap
            .cached_oci_images
            .iter()
            .any(|cached| image_refs_match(cached, req_img))
    {
        return WarmAffinityTier::CachedOci;
    }
    WarmAffinityTier::Cold
}

pub(super) fn warm_slot_matches(
    slot: &codewire_metal_worker::types::WarmPoolSlotHint,
    resources: VmResources,
    image_ref: Option<&str>,
    nested_kvm: bool,
) -> bool {
    if !slot.matches_shape(
        resources.vcpus,
        resources.memory_mib,
        resources.disk_gib,
        nested_kvm,
    ) {
        return false;
    }
    match (slot.image_ref.as_deref(), image_ref) {
        (None, None) => true,
        (Some(a), Some(b)) => image_refs_match(a, b),
        _ => false,
    }
}

fn canonical_image_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("docker.io/library/")
        .or_else(|| trimmed.strip_prefix("index.docker.io/library/"))
    {
        return rest.to_owned();
    }
    trimmed.to_owned()
}

fn image_refs_match(a: &str, b: &str) -> bool {
    let a = a.trim();
    let b = b.trim();
    if a == b {
        return true;
    }
    canonical_image_key(a) == canonical_image_key(b)
}

pub(super) enum CreateVmAttemptOutcome {
    Created {
        idx: usize,
        record: Box<VmRecord>,
        inline_binding_skipped_for_capability: bool,
    },
    Conflict,
}

impl MetalDriver {
    /// Schedule and execute `POST /v1/vms` across ranked eligible worker nodes,
    /// automatically failing over to the next candidate on HTTP `503` or
    /// transport-unreachable errors.
    pub(super) async fn create_vm_with_failover(
        &self,
        req: &CreateVmRequest,
    ) -> anyhow::Result<CreateVmAttemptOutcome> {
        let cursor = self.pick_endpoint_index();
        let require_sev_snp = req.confidential.is_some();
        let candidates = self
            .scheduler
            .rank_candidates(
                &self.control_client(),
                &self.config,
                &req.organization_id,
                req.resources,
                req.image_ref.as_deref(),
                req.nested_kvm,
                require_sev_snp,
                cursor,
            )
            .await;

        if candidates.is_empty() && require_sev_snp {
            return Err(anyhow!(
                "no SEV-SNP-capable metal worker node available to create confidential VM {}",
                req.vm_id
            ));
        }

        let mut last_failover_err: Option<anyhow::Error> = None;

        for (attempt, idx) in candidates.iter().copied().enumerate() {
            let ep = &self.config.endpoints[idx];
            let receipt = self.scheduler.reserve(
                idx,
                &req.organization_id,
                req.resources,
                req.image_ref.as_deref(),
                req.nested_kvm,
            );
            // Record the target worker before awaiting `POST /v1/vms` so guest
            // daemon `BindWorkspace` and `EgressService::Admit` attestation
            // calls that arrive while `vmm.launch()` awaits terminal readiness
            // hit the owning worker on attempt #1 instead of scanning.
            self.record_vm_endpoint(&req.vm_id, idx);

            let (effective_req, inline_binding_skipped_for_capability) = if req
                .inline_binding
                .is_some()
                && !self
                    .scheduler
                    .node_supports_inline_async_access(&self.control_client(), &self.config, idx)
                    .await
            {
                tracing::warn!(
                    vm_id = %req.vm_id,
                    environment_id = %req.environment_id,
                    node = %ep.node_name,
                    "metal worker does not advertise inline_async_access; stripping SignedInlineBinding to fall back to BindWorkspace"
                );
                let mut stripped = req.clone();
                stripped.inline_binding = None;
                (Cow::Owned(stripped), true)
            } else {
                (Cow::Borrowed(req), false)
            };

            let url = format!("{}/v1/vms", ep.base_url.trim_end_matches('/'));
            let create_timeout = super::confidential::create_vm_http_timeout(
                self.config.request_timeout,
                req.confidential.is_some(),
            );
            let raw_response = match self
                .control_client()
                .post(&url)
                .timeout(create_timeout)
                .bearer_auth(&self.config.auth_token)
                .with_trace_context()
                .json(effective_req.as_ref())
                .send()
                .await
            {
                Ok(resp) => resp,
                Err(err) => {
                    self.scheduler.release_reservation(receipt);
                    self.forget_vm_endpoint(&req.vm_id);
                    self.scheduler.mark_node_degraded(idx);
                    tracing::warn!(
                        vm_id = %req.vm_id,
                        node = %ep.node_name,
                        attempt = attempt + 1,
                        remaining = candidates.len().saturating_sub(attempt + 1),
                        error = %err,
                        "metal worker unreachable during create_vm; failing over to next node"
                    );
                    last_failover_err = Some(anyhow!(err).context(format!("POST {url}")));
                    continue;
                }
            };

            let status = raw_response.status();
            if status == StatusCode::CONFLICT {
                self.scheduler.release_reservation(receipt);
                return Ok(CreateVmAttemptOutcome::Conflict);
            }

            if status == StatusCode::SERVICE_UNAVAILABLE {
                let body = raw_response.text().await.unwrap_or_default();
                self.scheduler.release_reservation(receipt);
                self.forget_vm_endpoint(&req.vm_id);
                self.scheduler.mark_node_degraded(idx);
                tracing::warn!(
                    vm_id = %req.vm_id,
                    node = %ep.node_name,
                    attempt = attempt + 1,
                    remaining = candidates.len().saturating_sub(attempt + 1),
                    body = %body,
                    "metal worker returned 503 during create_vm; failing over to next node"
                );
                last_failover_err = Some(anyhow!(
                    "POST {url} returned 503 Service Unavailable: {body}"
                ));
                continue;
            }

            let response = match raw_response
                .error_for_status()
                .with_context(|| format!("POST {url} status"))
            {
                Ok(resp) => resp,
                Err(err) => {
                    self.scheduler.release_reservation(receipt);
                    self.forget_vm_endpoint(&req.vm_id);
                    return Err(err);
                }
            };

            let record: VmRecord = match response
                .json()
                .await
                .with_context(|| format!("decode {url}"))
            {
                Ok(record) => record,
                Err(err) => {
                    self.scheduler.release_reservation(receipt);
                    self.forget_vm_endpoint(&req.vm_id);
                    return Err(err);
                }
            };

            self.scheduler.commit_reservation(receipt);
            return Ok(CreateVmAttemptOutcome::Created {
                idx,
                record: Box::new(record),
                inline_binding_skipped_for_capability,
            });
        }

        Err(last_failover_err.unwrap_or_else(|| {
            anyhow!(
                "no eligible metal worker node available to create VM {}",
                req.vm_id
            )
        }))
    }
}
