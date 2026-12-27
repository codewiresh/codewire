//! Per-node requested-memory accounting, node-aware blank-PVC preference
//! ranking, and gentle bounded warm-pool rebalancing across asymmetric runtime
//! nodes.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::core::v1::{Node, Pod};

use crate::runtime::kubernetes::warm_pools::{
    ClassOverheads, node_memory_pressured, node_schedulable, pod_reservation, quantity_units,
};

/// Per-node requested-memory ceiling (percent of node allocatable memory) used
/// to steer new warm-pool blank-PVC leases away from overloaded nodes and to
/// trigger gentle rebalancing when an underloaded peer node has headroom.
pub const NODE_REBALANCE_MEMORY_CAP_PERCENT: u8 = 80;

/// Maximum healthy idle unclaimed warm-pool slots marked draining for per-node
/// rebalancing in a single reconcile pass.
pub const MAX_REBALANCE_DRAINS_PER_PASS: usize = 2;

/// Observed allocatable and requested memory for one schedulable runtime node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeMemoryState {
    pub node_name: String,
    pub allocatable_bytes: i128,
    pub requested_bytes: i128,
}

impl NodeMemoryState {
    /// Per-node requested-memory ceiling in bytes at `cap_percent`.
    pub fn cap_bytes(&self, cap_percent: u8) -> i128 {
        self.allocatable_bytes.max(0) * i128::from(cap_percent) / 100
    }

    /// Remaining memory headroom below `cap_percent`, floored at zero.
    pub fn headroom_bytes(&self, cap_percent: u8) -> i128 {
        (self.cap_bytes(cap_percent) - self.requested_bytes).max(0)
    }

    /// Memory requested above `cap_percent`, floored at zero.
    pub fn excess_bytes(&self, cap_percent: u8) -> i128 {
        (self.requested_bytes - self.cap_bytes(cap_percent)).max(0)
    }

    /// Whether this node's requested memory strictly exceeds `cap_percent` of
    /// its allocatable memory.
    pub fn is_overloaded(&self, cap_percent: u8) -> bool {
        self.allocatable_bytes > 0
            && self.requested_bytes * 100 > self.allocatable_bytes * i128::from(cap_percent)
    }

    /// Whether adding `slot_memory_bytes` keeps this node at or below
    /// `cap_percent` of its allocatable memory.
    pub fn can_accept_warm_slot(&self, slot_memory_bytes: i128, cap_percent: u8) -> bool {
        let add = slot_memory_bytes.max(0);
        self.allocatable_bytes > 0
            && (self.requested_bytes + add) * 100
                <= self.allocatable_bytes * i128::from(cap_percent)
    }

    /// Requested memory share in tenths of a percent (e.g. `931` = `93.1%`)
    /// for structured operator logs.
    pub fn requested_percent_tenths(&self) -> u32 {
        if self.allocatable_bytes <= 0 {
            return 0;
        }
        let tenths = self.requested_bytes.max(0).saturating_mul(1000) / self.allocatable_bytes;
        u32::try_from(tenths).unwrap_or(u32::MAX)
    }
}

/// Compute per-node requested-memory state across all schedulable,
/// non-memory-pressured runtime nodes from live namespace Pods.
pub fn compute_node_memory_states(
    nodes: &BTreeMap<String, Node>,
    pods: &[Pod],
    overheads: &ClassOverheads,
) -> Vec<NodeMemoryState> {
    let mut requested_by_node: BTreeMap<&str, i128> = BTreeMap::new();
    for pod in pods {
        let mem = pod_reservation(pod, overheads).memory_bytes;
        if mem <= 0 {
            continue;
        }
        if let Some(node_name) = pod
            .spec
            .as_ref()
            .and_then(|spec| spec.node_name.as_deref())
            .filter(|name| !name.is_empty())
        {
            *requested_by_node.entry(node_name).or_default() += mem;
        }
    }

    let mut states = Vec::with_capacity(nodes.len());
    for (node_name, node) in nodes {
        if !node_schedulable(node) || node_memory_pressured(node) {
            continue;
        }
        let Some(allocatable_bytes) = node
            .status
            .as_ref()
            .and_then(|status| status.allocatable.as_ref())
            .and_then(|alloc| alloc.get("memory"))
            .and_then(|qty| quantity_units(&qty.0))
            .filter(|&bytes| bytes > 0)
        else {
            continue;
        };
        let requested_bytes = requested_by_node
            .get(node_name.as_str())
            .copied()
            .unwrap_or(0);
        states.push(NodeMemoryState {
            node_name: node_name.clone(),
            allocatable_bytes,
            requested_bytes,
        });
    }
    states
}

/// Subtract memory of Pods already scheduled for teardown in this pass so
/// rebalance planning and refill preference ranking do not double-count
/// departing slots.
pub fn subtract_pod_memory(
    node_states: &mut [NodeMemoryState],
    pod: &Pod,
    overheads: &ClassOverheads,
) {
    let mem = pod_reservation(pod, overheads).memory_bytes;
    if mem <= 0 {
        return;
    }
    let Some(node_name) = pod
        .spec
        .as_ref()
        .and_then(|spec| spec.node_name.as_deref())
        .filter(|name| !name.is_empty())
    else {
        return;
    };
    if let Some(state) = node_states.iter_mut().find(|n| n.node_name == node_name) {
        state.requested_bytes = (state.requested_bytes - mem).max(0);
    }
}

/// Exact rational comparison of two nodes as destinations for a warm slot of
/// `slot_memory_bytes`: lowest projected requested-RAM ratio first, then
/// largest headroom bytes below `cap_percent`, then node name for determinism.
fn cmp_destination_node(
    a: &NodeMemoryState,
    b: &NodeMemoryState,
    slot_memory_bytes: i128,
    cap_percent: u8,
) -> Ordering {
    let add = slot_memory_bytes.max(0);
    let lhs = (a.requested_bytes + add).saturating_mul(b.allocatable_bytes);
    let rhs = (b.requested_bytes + add).saturating_mul(a.allocatable_bytes);
    lhs.cmp(&rhs)
        .then_with(|| {
            b.headroom_bytes(cap_percent)
                .cmp(&a.headroom_bytes(cap_percent))
        })
        .then_with(|| a.node_name.cmp(&b.node_name))
}

/// Rank schedulable nodes for leasing a blank PVC for a warm-pool slot.
///
/// When at least one node can absorb `slot_memory_bytes` while staying at or
/// below `cap_percent`, only those under-cap nodes are returned (excluding
/// overloaded nodes so blank-PVC leasing never pins new warm Pods onto an
/// overloaded node while an underloaded peer has headroom). When every node is
/// already above `cap_percent` (e.g. a single-node Dev cluster), all nodes are
/// returned ordered by lowest projected requested-RAM ratio.
pub fn rank_nodes_for_warm_slot(
    nodes: &[NodeMemoryState],
    slot_memory_bytes: i128,
    cap_percent: u8,
) -> Vec<String> {
    let mut eligible: Vec<&NodeMemoryState> = nodes
        .iter()
        .filter(|n| n.can_accept_warm_slot(slot_memory_bytes, cap_percent))
        .collect();
    if eligible.is_empty() {
        eligible = nodes.iter().filter(|n| n.allocatable_bytes > 0).collect();
    }
    eligible.sort_by(|a, b| cmp_destination_node(a, b, slot_memory_bytes, cap_percent));
    eligible.into_iter().map(|n| n.node_name.clone()).collect()
}

/// Plan per-slot preferred node lists for a refill batch, projecting each
/// slot's memory onto its top-ranked node so multi-slot refills spread
/// proportionally across asymmetric nodes (e.g. 500 GiB vs 750 GiB).
pub fn plan_preferred_nodes_for_refill(
    nodes: &[NodeMemoryState],
    slot_memory_bytes_per_create: &[i128],
    cap_percent: u8,
) -> Vec<Vec<String>> {
    let mut projected = nodes.to_vec();
    let mut out = Vec::with_capacity(slot_memory_bytes_per_create.len());
    for &slot_mem in slot_memory_bytes_per_create {
        let ranked = rank_nodes_for_warm_slot(&projected, slot_mem, cap_percent);
        if let Some(top_node) = ranked.first()
            && let Some(state) = projected.iter_mut().find(|n| &n.node_name == top_node)
        {
            state.requested_bytes += slot_mem.max(0);
        }
        out.push(ranked);
    }
    out
}

/// One healthy, idle, unclaimed `Ready` warm-pool slot eligible for rebalance.
#[derive(Clone, Copy, Debug)]
pub struct RebalanceSlotCandidate<'a> {
    pub pod_uid: &'a str,
    pub pod_name: &'a str,
    pub node_name: &'a str,
}

/// Current-revision pool state inspected by [`plan_node_rebalance_drains`].
#[derive(Clone, Debug)]
pub struct RebalancePoolInput<'a> {
    pub pool_key: (String, String, String),
    pub target: usize,
    pub current_ready: usize,
    pub already_draining: usize,
    pub slot_memory_bytes: i128,
    pub ready_slots: Vec<RebalanceSlotCandidate<'a>>,
}

/// Planned drain of one idle unclaimed warm-pool slot from an overloaded node
/// onto a specific underloaded destination node with verified headroom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RebalanceDrainDecision {
    pub pool_key: (String, String, String),
    pub pod_uid: String,
    pub pod_name: String,
    pub source_node: String,
    pub target_node: String,
    pub slot_memory_bytes: i128,
}

/// Minimum healthy `Ready` slots a pool must retain after rebalance drains in
/// one pass: never below half of `target`, never below `target - max_drains`,
/// and never below 1.
pub fn healthy_rebalance_ready_floor(target: usize, max_drains_per_pass: usize) -> usize {
    target
        .saturating_sub(max_drains_per_pass)
        .max(target.div_ceil(2))
        .max(1)
}

/// Plan up to `max_drains` bounded gentle drains of idle unclaimed `Ready`
/// warm-pool slots off overloaded nodes (`> cap_percent` requested RAM) when
/// another schedulable node can absorb the slot while staying `<= cap_percent`.
///
/// Never reduces total warm-pool targets, never drains a pool below its
/// healthy ready floor (or while the pool is already below `target` or has
/// in-flight drains), and stops as soon as overloaded nodes drop to or below
/// `cap_percent` or destination headroom is exhausted.
pub fn plan_node_rebalance_drains(
    nodes: &[NodeMemoryState],
    pools: &[RebalancePoolInput<'_>],
    cap_percent: u8,
    max_drains: usize,
) -> Vec<RebalanceDrainDecision> {
    if max_drains == 0 || nodes.len() < 2 {
        return Vec::new();
    }

    let mut projected = nodes.to_vec();
    let mut remaining_ready: Vec<usize> = pools.iter().map(|p| p.current_ready).collect();
    let mut used_uids: BTreeSet<&str> = BTreeSet::new();
    let mut decisions = Vec::with_capacity(max_drains);

    for _ in 0..max_drains {
        let mut overloaded_indices: Vec<usize> = projected
            .iter()
            .enumerate()
            .filter(|(_, n)| n.is_overloaded(cap_percent))
            .map(|(idx, _)| idx)
            .collect();
        if overloaded_indices.is_empty() {
            break;
        }
        // Most overloaded node first (highest requested-RAM ratio, then largest
        // excess bytes, then node name).
        overloaded_indices.sort_by(|&ia, &ib| {
            let a = &projected[ia];
            let b = &projected[ib];
            let lhs = b.requested_bytes.saturating_mul(a.allocatable_bytes);
            let rhs = a.requested_bytes.saturating_mul(b.allocatable_bytes);
            lhs.cmp(&rhs)
                .then_with(|| {
                    b.excess_bytes(cap_percent)
                        .cmp(&a.excess_bytes(cap_percent))
                })
                .then_with(|| a.node_name.cmp(&b.node_name))
        });

        let mut chosen: Option<(usize, usize, usize, RebalanceSlotCandidate<'_>)> = None;
        for source_idx in overloaded_indices {
            let source_name = projected[source_idx].node_name.as_str();
            let mut best_on_source: Option<(usize, usize, RebalanceSlotCandidate<'_>)> = None;

            for (pool_idx, pool) in pools.iter().enumerate() {
                if pool.target < 2
                    || pool.already_draining > 0
                    || pool.current_ready < pool.target
                    || pool.slot_memory_bytes <= 0
                {
                    continue;
                }
                let floor = healthy_rebalance_ready_floor(pool.target, max_drains);
                if remaining_ready[pool_idx] <= floor {
                    continue;
                }
                let Some(dest_idx) = projected
                    .iter()
                    .enumerate()
                    .filter(|&(idx, n)| {
                        idx != source_idx
                            && n.can_accept_warm_slot(pool.slot_memory_bytes, cap_percent)
                    })
                    .min_by(|(_, a), (_, b)| {
                        cmp_destination_node(a, b, pool.slot_memory_bytes, cap_percent)
                    })
                    .map(|(idx, _)| idx)
                else {
                    continue;
                };
                let Some(slot) = pool
                    .ready_slots
                    .iter()
                    .copied()
                    .filter(|s| s.node_name == source_name && !used_uids.contains(s.pod_uid))
                    .min_by(|a, b| {
                        a.pod_name
                            .cmp(b.pod_name)
                            .then_with(|| a.pod_uid.cmp(b.pod_uid))
                    })
                else {
                    continue;
                };

                let replace = match best_on_source {
                    None => true,
                    Some((best_pool_idx, _, best_slot)) => {
                        let best_pool = &pools[best_pool_idx];
                        pool.slot_memory_bytes
                            .cmp(&best_pool.slot_memory_bytes)
                            .reverse()
                            .then_with(|| pool.pool_key.cmp(&best_pool.pool_key))
                            .then_with(|| slot.pod_name.cmp(best_slot.pod_name))
                            .is_lt()
                    }
                };
                if replace {
                    best_on_source = Some((pool_idx, dest_idx, slot));
                }
            }

            if let Some((pool_idx, dest_idx, slot)) = best_on_source {
                chosen = Some((source_idx, pool_idx, dest_idx, slot));
                break;
            }
        }

        let Some((source_idx, pool_idx, dest_idx, slot)) = chosen else {
            break;
        };
        let pool = &pools[pool_idx];
        let slot_mem = pool.slot_memory_bytes;
        let source_node = projected[source_idx].node_name.clone();
        let target_node = projected[dest_idx].node_name.clone();

        projected[source_idx].requested_bytes =
            (projected[source_idx].requested_bytes - slot_mem).max(0);
        projected[dest_idx].requested_bytes += slot_mem;
        remaining_ready[pool_idx] = remaining_ready[pool_idx].saturating_sub(1);
        used_uids.insert(slot.pod_uid);

        decisions.push(RebalanceDrainDecision {
            pool_key: pool.pool_key.clone(),
            pod_uid: slot.pod_uid.to_owned(),
            pod_name: slot.pod_name.to_owned(),
            source_node,
            target_node,
            slot_memory_bytes: slot_mem,
        });
    }

    decisions
}

#[cfg(test)]
mod tests;
