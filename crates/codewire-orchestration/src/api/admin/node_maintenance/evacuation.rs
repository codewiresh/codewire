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
use crate::runtime::metal::MetalNodeCapacity;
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

fn extract_pod_node_selector(pod_spec: &serde_json::Value) -> BTreeMap<String, String> {
    serde_json::from_value(pod_spec["nodeSelector"].clone()).unwrap_or_default()
}

fn merge_node_selectors(
    mut pod_selector: BTreeMap<String, String>,
    runtime_class_selector: BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    pod_selector.extend(runtime_class_selector);
    pod_selector
}

async fn load_standard_scheduling_rules(
    state: &ApiState,
    kube: &kube::Client,
) -> Option<(Vec<Toleration>, BTreeMap<String, String>)> {
    let rendered = match render_configured_warm_pool(
        &state.sandbox_cfg,
        WorkspaceShape {
            cpu_millicores: 2000,
            memory_mib: 8192,
            disk_gib: 80,
        },
    ) {
        Ok(rendered) => rendered,
        Err(error) => {
            tracing::warn!(
                error = %error,
                "node_maintenance: failed to render standard scheduling template for peer discovery; falling back to hibernate"
            );
            return None;
        }
    };
    let pod_spec = &rendered.template["spec"]["podTemplate"]["spec"];
    let tolerations: Vec<Toleration> =
        serde_json::from_value(pod_spec["tolerations"].clone()).unwrap_or_default();
    let pod_selector = extract_pod_node_selector(pod_spec);
    let runtime_class = pod_spec["runtimeClassName"]
        .as_str()
        .filter(|s| !s.is_empty());
    let Some(class_name) = runtime_class else {
        return Some((tolerations, pod_selector));
    };
    match tokio::time::timeout(
        KUBERNETES_TIMEOUT,
        read_runtime_classes(kube, &[class_name]),
    )
    .await
    {
        Ok(Ok((_, selector))) => Some((tolerations, merge_node_selectors(pod_selector, selector))),
        Ok(Err(error)) => {
            tracing::warn!(
                runtime_class = class_name,
                error = %error,
                "node_maintenance: failed to read RuntimeClass for peer discovery; falling back to hibernate"
            );
            None
        }
        Err(_) => {
            tracing::warn!(
                runtime_class = class_name,
                "node_maintenance: timed out reading RuntimeClass for peer discovery; falling back to hibernate"
            );
            None
        }
    }
}

/// Inspect cluster runtime nodes and sandbox-namespace Pods to discover healthy
/// same-region peer nodes with available CPU/RAM headroom for evacuation.
///
/// Returns an empty peer list when replica sync is not configured or when peer
/// discovery fails, so `PrepareNodeMaintenance` safely falls back to same-node
/// hibernation instead of dispatching migrations that cannot execute.
pub(crate) async fn inspect_peer_nodes(state: &ApiState, source_node: &str) -> PeerClusterSnapshot {
    if !state.storage_replica_sync_configured {
        tracing::info!(
            node = source_node,
            "node_maintenance: storage replica sync is not configured; falling back to hibernate"
        );
        return PeerClusterSnapshot::default();
    }
    let Some(kube) = state.kube.as_ref() else {
        return PeerClusterSnapshot::default();
    };
    let Some((tolerations, node_selector)) = load_standard_scheduling_rules(state, kube).await
    else {
        return PeerClusterSnapshot::default();
    };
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

/// Convert `cw-metal-worker` `GET /v1/capacity` snapshots into
/// [`PeerNodeCapacity`] entries for [`EvacuationPlanner`], excluding
/// `source_node` and marking cordoned or full workers unschedulable.
pub(crate) fn metal_capacities_to_peer_nodes(
    source_node: &str,
    capacities: &[MetalNodeCapacity],
) -> Vec<PeerNodeCapacity> {
    capacities
        .iter()
        .filter(|cap| cap.node_name != source_node)
        .map(|cap| {
            let free_vcpus = cap.total_vcpus.saturating_sub(cap.used_vcpus);
            let free_mem = cap.total_memory_mib.saturating_sub(cap.used_memory_mib);
            PeerNodeCapacity {
                node_name: cap.node_name.clone(),
                region: None,
                ready: cap.max_vms > cap.active_vms,
                schedulable: !cap.cordoned,
                free_cpu_millicores: i64::from(free_vcpus).saturating_mul(1_000),
                free_memory_mib: i64::from(free_mem),
                active_sandboxes: usize::try_from(cap.active_vms).unwrap_or(usize::MAX),
            }
        })
        .collect()
}

/// Inspect reachable Metal V2 peer worker capacities for `source_node`.
pub(crate) async fn inspect_metal_peer_capacities(
    state: &ApiState,
    source_node: &str,
) -> Vec<PeerNodeCapacity> {
    let Some(runtime) = state
        .runtime
        .as_ref()
        .filter(|rt| rt.has_metal_node(source_node))
    else {
        return Vec::new();
    };
    match runtime.list_metal_capacities().await {
        Ok(caps) => metal_capacities_to_peer_nodes(source_node, &caps),
        Err(error) => {
            tracing::warn!(
                node = source_node,
                error = %error,
                "node_maintenance: failed to inspect metal-v2 peer capacities; falling back to hibernate"
            );
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use k8s_openapi::api::core::v1::{
        Container, Node, Pod, PodSpec, PodStatus, ResourceRequirements,
    };
    use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use serde_json::json;

    use super::{
        LABEL_ENVIRONMENT_ID, LABEL_TYPE, REGION_LABEL_NODE_PRIMARY, REGION_LABEL_PRIMARY,
        REGION_LABEL_TOPOLOGY, extract_pod_node_selector, inspect_peer_nodes, merge_node_selectors,
        node_matches_selector, node_region, summarize_sandbox_pod_usage,
    };

    fn node_with_labels(labels: &[(&str, &str)]) -> Node {
        Node {
            metadata: ObjectMeta {
                labels: Some(
                    labels
                        .iter()
                        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                        .collect(),
                ),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn pod_on_node(
        node_name: Option<&str>,
        phase: &str,
        cpu: &str,
        memory: &str,
        labels: &[(&str, &str)],
    ) -> Pod {
        let mut requests = BTreeMap::new();
        requests.insert("cpu".to_owned(), Quantity(cpu.to_owned()));
        requests.insert("memory".to_owned(), Quantity(memory.to_owned()));
        Pod {
            metadata: ObjectMeta {
                labels: Some(
                    labels
                        .iter()
                        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                        .collect(),
                ),
                ..Default::default()
            },
            spec: Some(PodSpec {
                node_name: node_name.map(ToOwned::to_owned),
                containers: vec![Container {
                    name: "sandbox".to_owned(),
                    resources: Some(ResourceRequirements {
                        requests: Some(requests),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            status: Some(PodStatus {
                phase: Some(phase.to_owned()),
                ..Default::default()
            }),
        }
    }

    #[test]
    fn node_region_prefers_node_runtime_region_over_fallbacks() {
        let all_three = node_with_labels(&[
            (REGION_LABEL_NODE_PRIMARY, " eu-primary "),
            (REGION_LABEL_PRIMARY, "eu-legacy"),
            (REGION_LABEL_TOPOLOGY, "eu-topo"),
        ]);
        assert_eq!(node_region(&all_three).as_deref(), Some("eu-primary"));

        let legacy_and_topo = node_with_labels(&[
            (REGION_LABEL_PRIMARY, "eu-legacy"),
            (REGION_LABEL_TOPOLOGY, "eu-topo"),
        ]);
        assert_eq!(node_region(&legacy_and_topo).as_deref(), Some("eu-legacy"));

        let topo_only = node_with_labels(&[(REGION_LABEL_TOPOLOGY, "eu-topo")]);
        assert_eq!(node_region(&topo_only).as_deref(), Some("eu-topo"));

        let blank = node_with_labels(&[(REGION_LABEL_NODE_PRIMARY, "   ")]);
        assert_eq!(node_region(&blank), None);
    }

    #[test]
    fn extract_and_merge_node_selectors_combines_pod_and_runtime_class() {
        let pod_spec = json!({
            "nodeSelector": {
                "node.codewire.sh/role": "sandbox",
                "shared": "from-pod"
            }
        });
        let pod_selector = extract_pod_node_selector(&pod_spec);
        let rc_selector = BTreeMap::from([
            ("codewire.sh/runtime".to_owned(), "standard".to_owned()),
            ("shared".to_owned(), "from-rc".to_owned()),
        ]);
        let merged = merge_node_selectors(pod_selector, rc_selector);
        assert_eq!(
            merged,
            BTreeMap::from([
                ("node.codewire.sh/role".to_owned(), "sandbox".to_owned()),
                ("codewire.sh/runtime".to_owned(), "standard".to_owned()),
                ("shared".to_owned(), "from-rc".to_owned()),
            ])
        );
    }

    #[test]
    fn node_matches_selector_requires_all_selector_labels() {
        let selector = BTreeMap::from([
            ("node.codewire.sh/role".to_owned(), "sandbox".to_owned()),
            ("codewire.sh/runtime".to_owned(), "standard".to_owned()),
        ]);
        let matching = node_with_labels(&[
            ("node.codewire.sh/role", "sandbox"),
            ("codewire.sh/runtime", "standard"),
            ("extra", "ok"),
        ]);
        let missing_one = node_with_labels(&[("node.codewire.sh/role", "sandbox")]);
        let wrong_value = node_with_labels(&[
            ("node.codewire.sh/role", "sandbox"),
            ("codewire.sh/runtime", "confidential"),
        ]);
        assert!(node_matches_selector(&matching, &selector));
        assert!(!node_matches_selector(&missing_one, &selector));
        assert!(!node_matches_selector(&wrong_value, &selector));
        assert!(node_matches_selector(&missing_one, &BTreeMap::new()));
    }

    #[test]
    fn summarize_sandbox_pod_usage_counts_running_and_pending_workspace_pods() {
        let pods = vec![
            pod_on_node(
                Some("worker-1"),
                "Running",
                "2000m",
                "4Gi",
                &[(LABEL_TYPE, "workspace"), (LABEL_ENVIRONMENT_ID, "env-1")],
            ),
            pod_on_node(
                Some("worker-1"),
                "Pending",
                "1",
                "2Gi",
                &[(LABEL_TYPE, "workspace")],
            ),
            // Succeeded / Failed / unscheduled pods do not consume active headroom.
            pod_on_node(
                Some("worker-1"),
                "Succeeded",
                "4000m",
                "8Gi",
                &[
                    (LABEL_TYPE, "workspace"),
                    (LABEL_ENVIRONMENT_ID, "env-done"),
                ],
            ),
            pod_on_node(
                None,
                "Pending",
                "4000m",
                "8Gi",
                &[
                    (LABEL_TYPE, "workspace"),
                    (LABEL_ENVIRONMENT_ID, "env-unsched"),
                ],
            ),
        ];

        let usage = summarize_sandbox_pod_usage(&pods);
        let worker_1 = usage.get("worker-1").expect("worker-1 usage");
        assert_eq!(worker_1.requested_cpu_millicores, 3_000);
        assert_eq!(worker_1.requested_memory_mib, 6_144);
        assert_eq!(worker_1.active_sandboxes, 1);
    }

    #[tokio::test]
    async fn inspect_peer_nodes_returns_empty_when_replica_sync_not_configured() {
        let pool =
            sqlx::PgPool::connect_lazy("postgres://synthetic@127.0.0.1:1/none").expect("lazy pool");
        let state = crate::api::test_state::offline(pool).await;
        assert!(!state.storage_replica_sync_configured);

        let snapshot = inspect_peer_nodes(&state, "worker-1").await;
        assert!(snapshot.source_region.is_none());
        assert!(snapshot.peers.is_empty());
    }
}
