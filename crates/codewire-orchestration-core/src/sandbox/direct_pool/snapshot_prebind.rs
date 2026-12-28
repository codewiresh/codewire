//! Pre-bind snapshot-backed direct workspace PVCs before Pod creation.
//!
//! On `WaitForFirstConsumer` local-storage clusters (such as LINSTOR
//! `linstor-local`), a `VolumeSnapshot` resides on a single storage node.
//! Creating a snapshot-backed PVC and its Pod simultaneously lets
//! `kube-scheduler` tentatively pick a different runtime node before the PV
//! exists; once the CSI provisioner binds the PV on the snapshot's actual node,
//! `kube-scheduler` fails `PreBind` (`VolumeBinding`: PV node affinity
//! mismatch) and parks the Pod in backoff for 30-120s.
//!
//! Stamping `volume.kubernetes.io/selected-node` with an eligible storage node
//! triggers immediate CSI provisioning (the CSI provisioner still passes every
//! storage node in `requisite` topology so LINSTOR binds the PV on whichever
//! node holds the snapshot). Waiting for the PVC to reach `Bound` before
//! creating the Pod lets `kube-scheduler`'s `Filter` phase read the bound PV's
//! `nodeAffinity` and place the Pod on the snapshot's node on the first try.

use std::collections::BTreeMap;
use std::time::Duration;

use futures::StreamExt;
use k8s_openapi::api::core::v1::{
    Affinity, Node, NodeAffinity, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm,
    PersistentVolume, PersistentVolumeClaim, Pod, Toleration,
};
use k8s_openapi::api::node::v1::RuntimeClass;
use kube::api::{Api, ListParams, WatchEvent, WatchParams};

use super::blank_pvc::{SELECTED_NODE_ANNOTATION, node_eligible_for_blank_pvc};
use crate::sandbox::template::RUNTIME_CLASS_STANDARD;

const SNAPSHOT_PREBIND_WATCH_FALLBACK: Duration = Duration::from_secs(2);
const SNAPSHOT_PREBIND_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Maximum time spent waiting for a snapshot-backed PVC to pre-bind before
/// falling back to creating the Pod anyway so normal readiness diagnostics run.
pub const SNAPSHOT_PREBIND_MAX_WAIT: Duration = Duration::from_secs(60);

/// Whether `pvc` restores from a `VolumeSnapshot` (`spec.dataSource`).
pub fn pvc_has_snapshot_data_source(pvc: &PersistentVolumeClaim) -> bool {
    pvc.spec
        .as_ref()
        .and_then(|s| s.data_source.as_ref())
        .is_some_and(|ds| ds.kind == "VolumeSnapshot" && !ds.name.trim().is_empty())
}

/// Stamp `volume.kubernetes.io/selected-node` on `pvc` when not already set so
/// `WaitForFirstConsumer` CSI provisioners start provisioning immediately.
pub fn annotate_pvc_selected_node(pvc: &mut PersistentVolumeClaim, node_name: &str) {
    let annotations = pvc.metadata.annotations.get_or_insert_with(BTreeMap::new);
    annotations
        .entry(SELECTED_NODE_ANNOTATION.to_owned())
        .or_insert_with(|| node_name.to_owned());
}

/// Pin an identity-labeled non-confidential Start `pod` to `node_name` via
/// `spec.affinity.nodeAffinity` (`kubernetes.io/hostname In [node_name]`),
/// which is admitted by the direct warm-pool VAP (unlike `spec.nodeName`) and
/// lets a snapshot-backed Start Pod pipeline concurrently with PVC binding
/// without scheduler node-affinity mismatches (#7140).
///
/// Do NOT call this on unclaimed warm-pool Pods (`cw-dpool-*`): the VAP
/// forbids `spec.affinity` on warm-pool Pods; pre-bind the PVC via
/// `annotate_pvc_selected_node` + `wait_for_snapshot_pvc_bound` instead.
pub fn set_pod_storage_node_affinity(pod: &mut Pod, node_name: &str) {
    let node_name = node_name.trim();
    if node_name.is_empty() {
        return;
    }
    let requirement = NodeSelectorRequirement {
        key: "kubernetes.io/hostname".to_owned(),
        operator: "In".to_owned(),
        values: Some(vec![node_name.to_owned()]),
    };
    let spec = pod.spec.get_or_insert_with(Default::default);
    let affinity = spec.affinity.get_or_insert_with(Affinity::default);
    let node_affinity = affinity
        .node_affinity
        .get_or_insert_with(NodeAffinity::default);
    let required = node_affinity
        .required_during_scheduling_ignored_during_execution
        .get_or_insert_with(|| NodeSelector {
            node_selector_terms: Vec::new(),
        });
    if required.node_selector_terms.is_empty() {
        required.node_selector_terms.push(NodeSelectorTerm {
            match_expressions: Some(vec![requirement]),
            match_fields: None,
        });
    } else {
        for term in &mut required.node_selector_terms {
            let exprs = term.match_expressions.get_or_insert_with(Vec::new);
            if !exprs.iter().any(|existing| {
                existing.key == requirement.key
                    && existing.operator == requirement.operator
                    && existing.values == requirement.values
            }) {
                exprs.push(requirement.clone());
            }
        }
    }
}

/// Extract a single pinned storage node from a `PersistentVolume`'s
/// `spec.nodeAffinity.required`, checking LINSTOR and standard Kubernetes
/// hostname topology keys.
pub fn extract_pv_storage_node(pv: &PersistentVolume) -> Option<String> {
    const TOPOLOGY_KEYS: [&str; 4] = [
        "linbit.com/hostname",
        "topology.linstor.csi.linbit.com/node",
        "kubernetes.io/hostname",
        "topology.kubernetes.io/hostname",
    ];
    let terms = pv
        .spec
        .as_ref()?
        .node_affinity
        .as_ref()?
        .required
        .as_ref()?
        .node_selector_terms
        .as_slice();
    for key in TOPOLOGY_KEYS {
        for term in terms {
            let Some(exprs) = term.match_expressions.as_ref() else {
                continue;
            };
            for expr in exprs {
                if expr.key == key
                    && expr.operator == "In"
                    && let Some(values) = expr.values.as_ref()
                    && values.len() == 1
                {
                    let candidate = values[0].trim();
                    if !candidate.is_empty() {
                        return Some(candidate.to_owned());
                    }
                }
            }
        }
    }
    None
}

/// Resolve the Kubernetes storage node hosting `pvc_name` in `namespace` by
/// inspecting its bound `PersistentVolume`'s `nodeAffinity` first and falling
/// back to the PVC's `volume.kubernetes.io/selected-node` annotation (#7140).
pub async fn resolve_pvc_storage_node(
    kube: &kube::Client,
    namespace: &str,
    pvc_name: &str,
) -> Option<String> {
    let pvcs_api: Api<PersistentVolumeClaim> = Api::namespaced(kube.clone(), namespace);
    let pvc = match pvcs_api.get_opt(pvc_name).await {
        Ok(Some(pvc)) => pvc,
        Ok(None) => return None,
        Err(err) => {
            tracing::debug!(pvc = pvc_name, error = %err, "resolve_pvc_storage_node: failed to get PVC");
            return None;
        }
    };
    if let Some(pv_name) = pvc
        .spec
        .as_ref()
        .and_then(|s| s.volume_name.as_deref())
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        let pvs_api: Api<PersistentVolume> = Api::all(kube.clone());
        match pvs_api.get_opt(pv_name).await {
            Ok(Some(pv)) => {
                if let Some(node) = extract_pv_storage_node(&pv) {
                    return Some(node);
                }
            }
            Ok(None) => {}
            Err(err) => {
                tracing::debug!(pv = pv_name, error = %err, "resolve_pvc_storage_node: failed to get PV");
            }
        }
    }
    pvc.metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(SELECTED_NODE_ANNOTATION))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Choose an eligible storage node from `nodes` only when the cluster has a
/// single eligible node. On multi-node clusters, an unpinned `VolumeSnapshot`
/// may reside on any node, so stamping `.min()` would skew 100% of restores to
/// one node and fail local snapshot restores hosted on other nodes; returning
/// `None` falls back to simultaneous PVC+Pod creation so `kube-scheduler` and
/// CSI topology bind on the snapshot's actual node.
pub fn select_snapshot_storage_node(
    nodes: &[Node],
    tolerations: &[Toleration],
    node_selector: &BTreeMap<String, String>,
    require_kvm: bool,
) -> Option<String> {
    let mut eligible = nodes
        .iter()
        .filter(|node| node_eligible_for_blank_pvc(node, tolerations, node_selector, require_kvm))
        .filter_map(|node| node.metadata.name.as_deref())
        .filter(|name| !name.is_empty());
    let first = eligible.next()?;
    if eligible.next().is_some() {
        return None;
    }
    Some(first.to_owned())
}

/// Query cluster nodes and `RuntimeClass/standard` to pick an eligible storage
/// node for triggering immediate `WaitForFirstConsumer` snapshot PVC binding.
/// Returns `None` on lookup failure or when no eligible KVM storage node exists.
pub async fn pick_storage_node_for_snapshot_pvc(
    kube: &kube::Client,
    require_kvm: bool,
) -> Option<String> {
    let nodes_api: Api<Node> = Api::all(kube.clone());
    let rc_api: Api<RuntimeClass> = Api::all(kube.clone());
    let list_params = ListParams::default();
    let (nodes_res, rc_res) = tokio::join!(
        nodes_api.list(&list_params),
        rc_api.get_opt(RUNTIME_CLASS_STANDARD),
    );
    let nodes = match nodes_res {
        Ok(list) => list.items,
        Err(err) => {
            tracing::debug!(
                error = %err,
                "snapshot pre-bind: failed to list nodes; falling back to simultaneous Pod+PVC create"
            );
            return None;
        }
    };
    let scheduling = match rc_res {
        Ok(Some(rc)) => rc.scheduling,
        Ok(None) => None,
        Err(err) => {
            tracing::debug!(
                error = %err,
                "snapshot pre-bind: failed to read standard RuntimeClass; falling back to simultaneous Pod+PVC create"
            );
            return None;
        }
    };
    let tolerations: Vec<Toleration> = scheduling
        .as_ref()
        .and_then(|s| s.tolerations.clone())
        .unwrap_or_default();
    let node_selector: BTreeMap<String, String> =
        scheduling.and_then(|s| s.node_selector).unwrap_or_default();
    select_snapshot_storage_node(&nodes, &tolerations, &node_selector, require_kvm)
}

/// Outcome of inspecting a snapshot PVC while waiting for it to pre-bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotPvcBindCheck {
    Bound,
    Pending,
    ReplacedOrTerminating,
}

/// Inspect a live PVC object against `expected_uid`.
pub fn check_snapshot_pvc_bind(
    pvc: &PersistentVolumeClaim,
    expected_uid: &str,
) -> SnapshotPvcBindCheck {
    if pvc.metadata.uid.as_deref() != Some(expected_uid)
        || pvc.metadata.deletion_timestamp.is_some()
    {
        return SnapshotPvcBindCheck::ReplacedOrTerminating;
    }
    let bound_phase = pvc.status.as_ref().and_then(|s| s.phase.as_deref()) == Some("Bound");
    let has_volume = pvc
        .spec
        .as_ref()
        .and_then(|s| s.volume_name.as_deref())
        .is_some_and(|v| !v.trim().is_empty());
    if bound_phase && has_volume {
        SnapshotPvcBindCheck::Bound
    } else {
        SnapshotPvcBindCheck::Pending
    }
}

/// Wait for `pvc_name` (matching `expected_uid`) to reach `Bound` before
/// creating its Pod. Returns `Ok(true)` once bound, `Ok(false)` on timeout so
/// the caller can still create the Pod for normal scheduler diagnostics, and
/// `Err` if the PVC disappeared, was replaced, or began terminating.
pub async fn wait_for_snapshot_pvc_bound(
    pvcs_api: &Api<PersistentVolumeClaim>,
    pvc_name: &str,
    expected_uid: &str,
    timeout: Duration,
) -> anyhow::Result<bool> {
    let started = std::time::Instant::now();
    let deadline = tokio::time::Instant::now() + timeout.min(SNAPSHOT_PREBIND_MAX_WAIT);
    let mut watch_allowed = true;
    loop {
        let Some(pvc) = pvcs_api.get_opt(pvc_name).await? else {
            anyhow::bail!("direct snapshot PVC {pvc_name} disappeared while pre-binding");
        };
        match check_snapshot_pvc_bind(&pvc, expected_uid) {
            SnapshotPvcBindCheck::Bound => {
                tracing::info!(
                    pvc = pvc_name,
                    duration_ms = started.elapsed().as_millis(),
                    "direct snapshot PVC pre-bound before Pod creation"
                );
                return Ok(true);
            }
            SnapshotPvcBindCheck::ReplacedOrTerminating => {
                anyhow::bail!(
                    "direct snapshot PVC {pvc_name} was replaced or deleted while pre-binding"
                );
            }
            SnapshotPvcBindCheck::Pending => {}
        }
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            tracing::warn!(
                pvc = pvc_name,
                duration_ms = started.elapsed().as_millis(),
                "direct snapshot PVC did not pre-bind before timeout; proceeding to Pod creation"
            );
            return Ok(false);
        };
        if !watch_allowed {
            tokio::time::sleep(SNAPSHOT_PREBIND_POLL_INTERVAL.min(remaining)).await;
            continue;
        }
        let wait_window = remaining.min(SNAPSHOT_PREBIND_WATCH_FALLBACK);
        let poll_backoff = SNAPSHOT_PREBIND_POLL_INTERVAL.min(wait_window);
        let version = pvc.metadata.resource_version.as_deref().unwrap_or("");
        let mut saw_change = false;
        let mut forbidden = false;
        let changed = async {
            let params = WatchParams::default()
                .fields(&format!("metadata.name={pvc_name}"))
                .timeout(wait_window.as_secs().clamp(1, 290) as u32)
                .disable_bookmarks();
            let events = match pvcs_api.watch(&params, version).await {
                Ok(events) => events,
                Err(kube::Error::Api(error)) if error.code == 403 => {
                    forbidden = true;
                    return;
                }
                Err(_) => return,
            };
            let mut events = std::pin::pin!(events);
            while let Some(event) = events.next().await {
                match event {
                    Ok(WatchEvent::Added(_) | WatchEvent::Modified(_) | WatchEvent::Deleted(_)) => {
                        saw_change = true;
                        return;
                    }
                    Ok(WatchEvent::Error(error)) if error.code == 403 => {
                        forbidden = true;
                        return;
                    }
                    Err(kube::Error::Api(error)) if error.code == 403 => {
                        forbidden = true;
                        return;
                    }
                    Ok(WatchEvent::Error(_)) | Err(_) => return,
                    Ok(WatchEvent::Bookmark(_)) => {}
                }
            }
        };
        let timed_out = tokio::time::timeout(wait_window, changed).await.is_err();
        if forbidden {
            watch_allowed = false;
        }
        if !saw_change && !timed_out {
            tokio::time::sleep(poll_backoff).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::template::KVM_DEVICE_RESOURCE;
    use k8s_openapi::api::core::v1::{
        NodeCondition, NodeStatus, PersistentVolumeClaimSpec, PersistentVolumeClaimStatus,
        TypedLocalObjectReference,
    };
    use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};

    fn make_node(name: &str, kvm: Option<&str>, labels: &[(&str, &str)]) -> Node {
        let mut allocatable = BTreeMap::new();
        if let Some(v) = kvm {
            allocatable.insert(KVM_DEVICE_RESOURCE.to_owned(), Quantity(v.to_owned()));
        }
        Node {
            metadata: ObjectMeta {
                name: Some(name.to_owned()),
                labels: Some(
                    labels
                        .iter()
                        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                        .collect(),
                ),
                ..Default::default()
            },
            status: Some(NodeStatus {
                allocatable: Some(allocatable),
                conditions: Some(vec![NodeCondition {
                    type_: "Ready".to_owned(),
                    status: "True".to_owned(),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn pvc_has_snapshot_data_source_detects_volume_snapshots_only() {
        let mut pvc = PersistentVolumeClaim::default();
        assert!(!pvc_has_snapshot_data_source(&pvc));

        pvc.spec = Some(PersistentVolumeClaimSpec {
            data_source: Some(TypedLocalObjectReference {
                api_group: Some("snapshot.storage.k8s.io".to_owned()),
                kind: "VolumeSnapshot".to_owned(),
                name: "cw-snap-11111111-1111-4111-8111-111111111111".to_owned(),
            }),
            ..Default::default()
        });
        assert!(pvc_has_snapshot_data_source(&pvc));

        pvc.spec
            .as_mut()
            .unwrap()
            .data_source
            .as_mut()
            .unwrap()
            .kind = "PersistentVolumeClaim".to_owned();
        assert!(!pvc_has_snapshot_data_source(&pvc));
    }

    #[test]
    fn annotate_pvc_selected_node_sets_once_without_overwriting() {
        let mut pvc = PersistentVolumeClaim::default();
        annotate_pvc_selected_node(&mut pvc, "runtime-a");
        assert_eq!(
            pvc.metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(SELECTED_NODE_ANNOTATION))
                .map(String::as_str),
            Some("runtime-a")
        );

        annotate_pvc_selected_node(&mut pvc, "runtime-b");
        assert_eq!(
            pvc.metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(SELECTED_NODE_ANNOTATION))
                .map(String::as_str),
            Some("runtime-a")
        );
    }

    #[test]
    fn select_snapshot_storage_node_pins_only_single_node_and_avoids_multi_node_min_skew() {
        let selector = BTreeMap::from([("node-role".to_owned(), "sandbox".to_owned())]);
        let single_eligible = vec![
            make_node("worker-0", None, &[]),
            make_node("runtime-b", Some("100"), &[("node-role", "sandbox")]),
        ];
        assert_eq!(
            select_snapshot_storage_node(&single_eligible, &[], &selector, true).as_deref(),
            Some("runtime-b")
        );

        // Multi-node clusters must return None for unpinned snapshots rather than
        // always stamping `.min()` and failing/skewing restores on other nodes.
        let multi_eligible = vec![
            make_node("worker-0", None, &[]),
            make_node("runtime-b", Some("100"), &[("node-role", "sandbox")]),
            make_node("runtime-a", Some("100"), &[("node-role", "sandbox")]),
        ];
        assert_eq!(
            select_snapshot_storage_node(&multi_eligible, &[], &selector, true),
            None
        );

        // Kind / non-KVM nodes return None when require_kvm is true.
        let kind_nodes = vec![make_node("kind-control-plane", None, &[])];
        assert_eq!(
            select_snapshot_storage_node(&kind_nodes, &[], &BTreeMap::new(), true),
            None
        );
    }

    #[test]
    fn check_snapshot_pvc_bind_validates_uid_phase_volume_and_deletion() {
        let mut pvc = PersistentVolumeClaim {
            metadata: ObjectMeta {
                uid: Some("uid-1".to_owned()),
                ..Default::default()
            },
            spec: Some(PersistentVolumeClaimSpec::default()),
            status: Some(PersistentVolumeClaimStatus {
                phase: Some("Pending".to_owned()),
                ..Default::default()
            }),
        };
        assert_eq!(
            check_snapshot_pvc_bind(&pvc, "uid-1"),
            SnapshotPvcBindCheck::Pending
        );

        pvc.status.as_mut().unwrap().phase = Some("Bound".to_owned());
        // Bound without spec.volumeName is still treated as pending until PV name is recorded.
        assert_eq!(
            check_snapshot_pvc_bind(&pvc, "uid-1"),
            SnapshotPvcBindCheck::Pending
        );

        pvc.spec.as_mut().unwrap().volume_name = Some("pv-123".to_owned());
        assert_eq!(
            check_snapshot_pvc_bind(&pvc, "uid-1"),
            SnapshotPvcBindCheck::Bound
        );
        assert_eq!(
            check_snapshot_pvc_bind(&pvc, "uid-other"),
            SnapshotPvcBindCheck::ReplacedOrTerminating
        );

        pvc.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::UNIX_EPOCH));
        assert_eq!(
            check_snapshot_pvc_bind(&pvc, "uid-1"),
            SnapshotPvcBindCheck::ReplacedOrTerminating
        );
    }

    #[test]
    fn set_pod_storage_node_affinity_pins_hostname_and_preserves_existing_terms() {
        let mut pod = Pod::default();
        set_pod_storage_node_affinity(&mut pod, "node-a");
        // Calling twice is idempotent.
        set_pod_storage_node_affinity(&mut pod, "node-a");
        let terms = &pod
            .spec
            .as_ref()
            .unwrap()
            .affinity
            .as_ref()
            .unwrap()
            .node_affinity
            .as_ref()
            .unwrap()
            .required_during_scheduling_ignored_during_execution
            .as_ref()
            .unwrap()
            .node_selector_terms;
        assert_eq!(terms.len(), 1);
        let exprs = terms[0].match_expressions.as_ref().unwrap();
        assert_eq!(exprs.len(), 1);
        assert_eq!(exprs[0].key, "kubernetes.io/hostname");
        assert_eq!(exprs[0].operator, "In");
        assert_eq!(exprs[0].values.as_deref(), Some(&["node-a".to_owned()][..]));

        // Preserves pre-existing match expressions when adding hostname pin.
        let mut pod_existing = Pod {
            spec: Some(k8s_openapi::api::core::v1::PodSpec {
                affinity: Some(Affinity {
                    node_affinity: Some(NodeAffinity {
                        required_during_scheduling_ignored_during_execution: Some(NodeSelector {
                            node_selector_terms: vec![NodeSelectorTerm {
                                match_expressions: Some(vec![NodeSelectorRequirement {
                                    key: "codewire.sh/runtime".to_owned(),
                                    operator: "In".to_owned(),
                                    values: Some(vec!["kvm".to_owned()]),
                                }]),
                                match_fields: None,
                            }],
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        set_pod_storage_node_affinity(&mut pod_existing, "node-b");
        let exprs = pod_existing
            .spec
            .as_ref()
            .unwrap()
            .affinity
            .as_ref()
            .unwrap()
            .node_affinity
            .as_ref()
            .unwrap()
            .required_during_scheduling_ignored_during_execution
            .as_ref()
            .unwrap()
            .node_selector_terms[0]
            .match_expressions
            .as_ref()
            .unwrap();
        assert_eq!(exprs.len(), 2);
        assert_eq!(exprs[0].key, "codewire.sh/runtime");
        assert_eq!(exprs[1].key, "kubernetes.io/hostname");
        assert_eq!(exprs[1].values.as_deref(), Some(&["node-b".to_owned()][..]));
    }

    #[test]
    fn extract_pv_storage_node_reads_linstor_and_hostname_and_ignores_multi_node() {
        use k8s_openapi::api::core::v1::{PersistentVolumeSpec, VolumeNodeAffinity};

        let make_pv = |key: &str, values: Vec<&str>| PersistentVolume {
            spec: Some(PersistentVolumeSpec {
                node_affinity: Some(VolumeNodeAffinity {
                    required: Some(NodeSelector {
                        node_selector_terms: vec![NodeSelectorTerm {
                            match_expressions: Some(vec![NodeSelectorRequirement {
                                key: key.to_owned(),
                                operator: "In".to_owned(),
                                values: Some(values.into_iter().map(str::to_owned).collect()),
                            }]),
                            match_fields: None,
                        }],
                    }),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        assert_eq!(
            extract_pv_storage_node(&make_pv("linbit.com/hostname", vec!["w0"])),
            Some("w0".to_owned())
        );
        assert_eq!(
            extract_pv_storage_node(&make_pv("linbit.com/hostname", vec!["w0", "w1"])),
            None
        );
        assert_eq!(
            extract_pv_storage_node(&make_pv("topology.linstor.csi.linbit.com/node", vec!["w1"])),
            Some("w1".to_owned())
        );
        assert_eq!(
            extract_pv_storage_node(&make_pv("kubernetes.io/hostname", vec!["w2"])),
            Some("w2".to_owned())
        );
        assert_eq!(
            extract_pv_storage_node(&make_pv("kubernetes.io/hostname", vec!["w1", "w2"])),
            None
        );

        let pv_with_both = PersistentVolume {
            spec: Some(PersistentVolumeSpec {
                node_affinity: Some(VolumeNodeAffinity {
                    required: Some(NodeSelector {
                        node_selector_terms: vec![NodeSelectorTerm {
                            match_expressions: Some(vec![
                                NodeSelectorRequirement {
                                    key: "kubernetes.io/hostname".to_owned(),
                                    operator: "In".to_owned(),
                                    values: Some(vec!["stale-node".to_owned()]),
                                },
                                NodeSelectorRequirement {
                                    key: "linbit.com/hostname".to_owned(),
                                    operator: "In".to_owned(),
                                    values: Some(vec!["actual-linstor-node".to_owned()]),
                                },
                            ]),
                            match_fields: None,
                        }],
                    }),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            extract_pv_storage_node(&pv_with_both),
            Some("actual-linstor-node".to_owned())
        );
    }

    #[tokio::test]
    async fn wait_for_snapshot_pvc_bound_backs_off_when_watch_is_forbidden() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::Router;
        use axum::body::Body;
        use axum::http::{Request, Response, StatusCode};
        use serde_json::json;

        let get_count = Arc::new(AtomicUsize::new(0));
        let watch_count = Arc::new(AtomicUsize::new(0));
        let gets = get_count.clone();
        let watches = watch_count.clone();

        let service = Router::new().fallback(move |request: Request<Body>| {
            let gets = gets.clone();
            let watches = watches.clone();
            async move {
                let query = request.uri().query().unwrap_or("");
                if query.contains("watch=true") {
                    watches.fetch_add(1, Ordering::SeqCst);
                    let body = json!({
                        "apiVersion": "v1",
                        "kind": "Status",
                        "status": "Failure",
                        "message": "persistentvolumeclaims is forbidden: watch not granted",
                        "reason": "Forbidden",
                        "code": 403,
                    });
                    return Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap();
                }

                let attempt = gets.fetch_add(1, Ordering::SeqCst) + 1;
                let (phase, volume_name) = if attempt >= 3 {
                    ("Bound", Some("pvc-vol-1"))
                } else {
                    ("Pending", None)
                };
                let body = json!({
                    "apiVersion": "v1",
                    "kind": "PersistentVolumeClaim",
                    "metadata": {
                        "name": "cw-dpool-snap-workspace",
                        "namespace": "dev-sandboxes",
                        "uid": "uid-1",
                        "resourceVersion": attempt.to_string(),
                    },
                    "spec": {
                        "volumeName": volume_name,
                    },
                    "status": {
                        "phase": phase,
                    },
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });

        let client = kube::Client::new(service, "default");
        let pvcs_api: Api<PersistentVolumeClaim> = Api::namespaced(client, "dev-sandboxes");
        let started = std::time::Instant::now();
        let bound = wait_for_snapshot_pvc_bound(
            &pvcs_api,
            "cw-dpool-snap-workspace",
            "uid-1",
            Duration::from_secs(5),
        )
        .await
        .expect("PVC should bind via bounded polling after 403 watch");

        assert!(bound);
        assert_eq!(get_count.load(Ordering::SeqCst), 3);
        assert_eq!(
            watch_count.load(Ordering::SeqCst),
            1,
            "must latch watch_allowed=false after first 403 Forbidden"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(450),
            "must back off between polls instead of spinning (elapsed={:?})",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn wait_for_snapshot_pvc_bound_backs_off_when_watch_stream_closes_empty() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::Router;
        use axum::body::Body;
        use axum::http::{Request, Response, StatusCode};
        use serde_json::json;

        let get_count = Arc::new(AtomicUsize::new(0));
        let gets = get_count.clone();

        let service = Router::new().fallback(move |request: Request<Body>| {
            let gets = gets.clone();
            async move {
                let query = request.uri().query().unwrap_or("");
                if query.contains("watch=true") {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Body::empty())
                        .unwrap();
                }

                let attempt = gets.fetch_add(1, Ordering::SeqCst) + 1;
                let (phase, volume_name) = if attempt >= 3 {
                    ("Bound", Some("pvc-vol-2"))
                } else {
                    ("Pending", None)
                };
                let body = json!({
                    "apiVersion": "v1",
                    "kind": "PersistentVolumeClaim",
                    "metadata": {
                        "name": "cw-dpool-snap-eof-workspace",
                        "namespace": "dev-sandboxes",
                        "uid": "uid-2",
                        "resourceVersion": attempt.to_string(),
                    },
                    "spec": {
                        "volumeName": volume_name,
                    },
                    "status": {
                        "phase": phase,
                    },
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });

        let client = kube::Client::new(service, "default");
        let pvcs_api: Api<PersistentVolumeClaim> = Api::namespaced(client, "dev-sandboxes");
        let started = std::time::Instant::now();
        let bound = wait_for_snapshot_pvc_bound(
            &pvcs_api,
            "cw-dpool-snap-eof-workspace",
            "uid-2",
            Duration::from_secs(5),
        )
        .await
        .expect("PVC should bind via bounded polling after empty watch stream");

        assert!(bound);
        assert_eq!(get_count.load(Ordering::SeqCst), 3);
        assert!(
            started.elapsed() >= Duration::from_millis(450),
            "must sleep poll_backoff after empty watch EOF (elapsed={:?})",
            started.elapsed()
        );
    }
}
