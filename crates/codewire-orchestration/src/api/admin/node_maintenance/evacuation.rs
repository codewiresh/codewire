//! Peer runtime-node discovery and capacity-aware evacuation planning for
//! Phase 1C node maintenance (#8022).
//!
//! When `PrepareNodeMaintenance` prepares a runtime node for planned
//! maintenance, it inspects healthy, schedulable peer runtime nodes in the same
//! region and assigns each running `standard` Sandbox to a peer node that has
//! sufficient CPU and memory headroom. Sandboxes that do not fit on any peer
//! fall back to same-node `hibernate_maintenance`.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use k8s_openapi::api::core::v1::{Node, Pod, Toleration};
use kube::Api;
use kube::api::ListParams;

use crate::api::ApiState;
use crate::runtime::kubernetes::warm_pools::{
    node_unfit, quantity_millis, quantity_units, read_runtime_classes,
};
use crate::sandbox::warm_pool::WorkspaceShape;
use crate::worker::create::render_configured_warm_pool;

const KUBERNETES_TIMEOUT: Duration = Duration::from_secs(10);
const REGION_LABEL_NODE_PRIMARY: &str = "node.codewire.sh/runtime-region";
const REGION_LABEL_PRIMARY: &str = "codewire.sh/runtime-region";
const REGION_LABEL_TOPOLOGY: &str = "topology.kubernetes.io/region";
const KVM_DEVICE_RESOURCE: &str = "devices.squat.ai/kvm";
const LABEL_ENVIRONMENT_ID: &str = "codewire.sh/environment-id";
const LABEL_TYPE: &str = "codewire.sh/type";

/// Observed capacity and scheduling state of one candidate peer runtime node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PeerNodeCapacity {
    pub node_name: String,
    pub region: Option<String>,
    pub ready: bool,
    pub schedulable: bool,
    pub free_cpu_millicores: i64,
    pub free_memory_mib: i64,
    pub active_sandboxes: usize,
}

/// Snapshot of the draining node's region and its candidate peer runtime nodes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PeerClusterSnapshot {
    pub source_region: Option<String>,
    pub peers: Vec<PeerNodeCapacity>,
}

/// Stateful greedy planner that spreads evacuated Sandboxes across eligible
/// same-region peer nodes while tracking remaining CPU and memory headroom.
#[derive(Debug, Clone)]
pub(crate) struct EvacuationPlanner {
    peers: Vec<PeerNodeCapacity>,
}

impl EvacuationPlanner {
    pub(crate) fn new(
        source_node: &str,
        source_region: Option<&str>,
        candidates: &[PeerNodeCapacity],
    ) -> Self {
        let peers = candidates
            .iter()
            .filter(|peer| {
                peer.node_name != source_node
                    && peer.ready
                    && peer.schedulable
                    && peer.region.as_deref() == source_region
            })
            .cloned()
            .collect();
        Self { peers }
    }

    /// Assign the next Sandbox requiring `(need_cpu_millicores, need_memory_mib)`
    /// to the best eligible peer node, deducting its resources from that peer's
    /// remaining headroom. Returns `None` when no peer has enough headroom,
    /// signalling fallback to same-node hibernation.
    pub(crate) fn assign(
        &mut self,
        need_cpu_millicores: i64,
        need_memory_mib: i64,
    ) -> Option<String> {
        let need_cpu = need_cpu_millicores.max(0);
        let need_mem = need_memory_mib.max(0);

        let best_idx = self
            .peers
            .iter()
            .enumerate()
            .filter(|(_, peer)| {
                peer.free_cpu_millicores >= need_cpu && peer.free_memory_mib >= need_mem
            })
            .min_by(|(_, a), (_, b)| {
                a.active_sandboxes
                    .cmp(&b.active_sandboxes)
                    .then_with(|| b.free_memory_mib.cmp(&a.free_memory_mib))
                    .then_with(|| b.free_cpu_millicores.cmp(&a.free_cpu_millicores))
                    .then_with(|| a.node_name.cmp(&b.node_name))
            })
            .map(|(idx, _)| idx)?;

        let peer = &mut self.peers[best_idx];
        peer.free_cpu_millicores = peer.free_cpu_millicores.saturating_sub(need_cpu);
        peer.free_memory_mib = peer.free_memory_mib.saturating_sub(need_mem);
        peer.active_sandboxes = peer.active_sandboxes.saturating_add(1);
        Some(peer.node_name.clone())
    }
}

fn node_region(node: &Node) -> Option<String> {
    let labels = node.metadata.labels.as_ref()?;
    labels
        .get(REGION_LABEL_NODE_PRIMARY)
        .or_else(|| labels.get(REGION_LABEL_PRIMARY))
        .or_else(|| labels.get(REGION_LABEL_TOPOLOGY))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn node_is_ready(node: &Node) -> bool {
    node.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .is_some_and(|conds| {
            conds
                .iter()
                .any(|c| c.type_ == "Ready" && c.status == "True")
        })
}

fn node_has_kvm(node: &Node) -> bool {
    node.status
        .as_ref()
        .and_then(|s| s.allocatable.as_ref())
        .and_then(|a| a.get(KVM_DEVICE_RESOURCE))
        .and_then(|q| q.0.trim().parse::<u64>().ok())
        .is_some_and(|count| count > 0)
}

fn parse_allocatable_cpu_millicores(node: &Node) -> i64 {
    let millis = node
        .status
        .as_ref()
        .and_then(|s| s.allocatable.as_ref())
        .and_then(|a| a.get("cpu"))
        .and_then(|q| quantity_millis(&q.0))
        .unwrap_or(0);
    i64::try_from(millis).unwrap_or(i64::MAX)
}

fn parse_allocatable_memory_mib(node: &Node) -> i64 {
    let bytes = node
        .status
        .as_ref()
        .and_then(|s| s.allocatable.as_ref())
        .and_then(|a| a.get("memory"))
        .and_then(|q| quantity_units(&q.0))
        .unwrap_or(0);
    i64::try_from(bytes / (1024 * 1024)).unwrap_or(i64::MAX)
}

fn pod_requests_cpu_and_mib(pod: &Pod) -> (i64, i64) {
    let Some(spec) = pod.spec.as_ref() else {
        return (0, 0);
    };
    let mut cpu_millis: i64 = 0;
    let mut mem_bytes: i64 = 0;
    for container in &spec.containers {
        let Some(requests) = container
            .resources
            .as_ref()
            .and_then(|r| r.requests.as_ref())
        else {
            continue;
        };
        if let Some(cpu) = requests.get("cpu").and_then(|q| quantity_millis(&q.0)) {
            cpu_millis = cpu_millis.saturating_add(i64::try_from(cpu).unwrap_or(i64::MAX));
        }
        if let Some(mem) = requests.get("memory").and_then(|q| quantity_units(&q.0)) {
            mem_bytes = mem_bytes.saturating_add(i64::try_from(mem).unwrap_or(i64::MAX));
        }
    }
    (cpu_millis, mem_bytes / (1024 * 1024))
}

#[derive(Default)]
struct NodeUsage {
    requested_cpu_millicores: i64,
    requested_memory_mib: i64,
    active_sandboxes: usize,
}

fn summarize_sandbox_pod_usage(pods: &[Pod]) -> HashMap<String, NodeUsage> {
    let mut usage: HashMap<String, NodeUsage> = HashMap::new();
    for pod in pods {
        let phase = pod
            .status
            .as_ref()
            .and_then(|s| s.phase.as_deref())
            .unwrap_or("");
        if phase != "Running" && phase != "Pending" {
            continue;
        }
        let Some(node_name) = pod.spec.as_ref().and_then(|s| s.node_name.as_deref()) else {
            continue;
        };
        let entry = usage.entry(node_name.to_owned()).or_default();
        let (cpu, mem_mib) = pod_requests_cpu_and_mib(pod);
        entry.requested_cpu_millicores = entry.requested_cpu_millicores.saturating_add(cpu);
        entry.requested_memory_mib = entry.requested_memory_mib.saturating_add(mem_mib);

        let is_claimed_workspace = pod.metadata.labels.as_ref().is_some_and(|labels| {
            labels.get(LABEL_TYPE).map(String::as_str) == Some("workspace")
                && labels
                    .get(LABEL_ENVIRONMENT_ID)
                    .is_some_and(|id| !id.is_empty())
        });
        if is_claimed_workspace {
            entry.active_sandboxes = entry.active_sandboxes.saturating_add(1);
        }
    }
    usage
}

fn node_matches_selector(node: &Node, node_selector: &BTreeMap<String, String>) -> bool {
    if node_selector.is_empty() {
        return true;
    }
    let labels = node.metadata.labels.as_ref();
    node_selector
        .iter()
        .all(|(key, value)| labels.and_then(|m| m.get(key)) == Some(value))
}

async fn load_standard_scheduling_rules(
    state: &ApiState,
    kube: &kube::Client,
) -> (Vec<Toleration>, BTreeMap<String, String>) {
    let rendered = render_configured_warm_pool(
        &state.sandbox_cfg,
        WorkspaceShape {
            cpu_millicores: 2000,
            memory_mib: 8192,
            disk_gib: 80,
        },
        0,
    );
    let Ok(rendered) = rendered else {
        return (Vec::new(), BTreeMap::new());
    };
    let pod_spec = &rendered.template["spec"]["podTemplate"]["spec"];
    let tolerations: Vec<Toleration> =
        serde_json::from_value(pod_spec["tolerations"].clone()).unwrap_or_default();
    let runtime_class = pod_spec["runtimeClassName"]
        .as_str()
        .filter(|s| !s.is_empty());
    let Some(class_name) = runtime_class else {
        return (tolerations, BTreeMap::new());
    };
    match tokio::time::timeout(
        KUBERNETES_TIMEOUT,
        read_runtime_classes(kube, &[class_name]),
    )
    .await
    {
        Ok(Ok((_, selector))) => (tolerations, selector),
        Ok(Err(error)) => {
            tracing::warn!(
                runtime_class = class_name,
                error = %error,
                "node_maintenance: failed to read RuntimeClass for peer discovery"
            );
            (tolerations, BTreeMap::new())
        }
        Err(_) => {
            tracing::warn!(
                runtime_class = class_name,
                "node_maintenance: timed out reading RuntimeClass for peer discovery"
            );
            (tolerations, BTreeMap::new())
        }
    }
}

/// Inspect cluster runtime nodes and sandbox-namespace Pods to discover healthy
/// same-region peer nodes with available CPU/RAM headroom for evacuation.
///
/// Failures during peer discovery log a warning and return an empty peer list
/// so `PrepareNodeMaintenance` safely falls back to same-node hibernation
/// instead of blocking maintenance.
pub(crate) async fn inspect_peer_nodes(state: &ApiState, source_node: &str) -> PeerClusterSnapshot {
    let Some(kube) = state.kube.as_ref() else {
        return PeerClusterSnapshot::default();
    };
    let (tolerations, node_selector) = load_standard_scheduling_rules(state, kube).await;
    let nodes_api: Api<Node> = Api::all(kube.clone());
    let pods_api: Api<Pod> = Api::namespaced(kube.clone(), &state.sandbox_cfg.sandbox_namespace);

    let list_params = ListParams::default();
    let result = tokio::time::timeout(KUBERNETES_TIMEOUT, async {
        tokio::try_join!(nodes_api.list(&list_params), pods_api.list(&list_params))
    })
    .await;

    let (nodes, pods) = match result {
        Ok(Ok((nodes, pods))) => (nodes.items, pods.items),
        Ok(Err(error)) => {
            tracing::warn!(
                node = source_node,
                error = %error,
                "node_maintenance: peer node inspection failed; falling back to hibernate"
            );
            return PeerClusterSnapshot::default();
        }
        Err(_) => {
            tracing::warn!(
                node = source_node,
                "node_maintenance: timed out inspecting peer nodes; falling back to hibernate"
            );
            return PeerClusterSnapshot::default();
        }
    };

    let source_node_obj = nodes
        .iter()
        .find(|n| n.metadata.name.as_deref() == Some(source_node));
    let source_region = source_node_obj.and_then(node_region);
    let require_kvm = source_node_obj.is_some_and(node_has_kvm);
    let usage_by_node = summarize_sandbox_pod_usage(&pods);

    let mut peers = Vec::new();
    for node in &nodes {
        let Some(name) = node.metadata.name.as_deref() else {
            continue;
        };
        if name == source_node {
            continue;
        }
        if !node_matches_selector(node, &node_selector) {
            continue;
        }
        if require_kvm && !node_has_kvm(node) {
            continue;
        }
        let ready = node_is_ready(node);
        let schedulable = !node_unfit(Some(node), &tolerations);
        let alloc_cpu = parse_allocatable_cpu_millicores(node);
        let alloc_mem_mib = parse_allocatable_memory_mib(node);
        let usage = usage_by_node.get(name);
        let free_cpu_millicores = alloc_cpu
            .saturating_sub(usage.map_or(0, |u| u.requested_cpu_millicores))
            .max(0);
        let free_memory_mib = alloc_mem_mib
            .saturating_sub(usage.map_or(0, |u| u.requested_memory_mib))
            .max(0);
        peers.push(PeerNodeCapacity {
            node_name: name.to_owned(),
            region: node_region(node),
            ready,
            schedulable,
            free_cpu_millicores,
            free_memory_mib,
            active_sandboxes: usage.map_or(0, |u| u.active_sandboxes),
        });
    }

    PeerClusterSnapshot {
        source_region,
        peers,
    }
}
