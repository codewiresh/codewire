use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{
    Container, Node, NodeCondition, NodeSpec, NodeStatus, Pod, PodSpec, PodStatus,
    ResourceRequirements,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

use super::*;

const GIB: i128 = 1024 * 1024 * 1024;

fn node_state(name: &str, alloc_gib: i128, req_gib: i128) -> NodeMemoryState {
    NodeMemoryState {
        node_name: name.to_owned(),
        allocatable_bytes: alloc_gib * GIB,
        requested_bytes: req_gib * GIB,
    }
}

fn pool_key(shape: &str) -> (String, String, String) {
    (
        shape.to_owned(),
        "standard".to_owned(),
        format!("cw-pool-{shape}"),
    )
}

fn make_k8s_node(name: &str, mem_gib: i32, unschedulable: bool, memory_pressure: bool) -> Node {
    Node {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            ..ObjectMeta::default()
        },
        spec: Some(NodeSpec {
            unschedulable: Some(unschedulable),
            ..NodeSpec::default()
        }),
        status: Some(NodeStatus {
            allocatable: Some(BTreeMap::from([(
                "memory".to_owned(),
                Quantity(format!("{mem_gib}Gi")),
            )])),
            conditions: Some(vec![
                NodeCondition {
                    type_: "Ready".to_owned(),
                    status: "True".to_owned(),
                    ..NodeCondition::default()
                },
                NodeCondition {
                    type_: "MemoryPressure".to_owned(),
                    status: if memory_pressure { "True" } else { "False" }.to_owned(),
                    ..NodeCondition::default()
                },
            ]),
            ..NodeStatus::default()
        }),
    }
}

fn make_k8s_pod(
    name: &str,
    node: &str,
    mem_mi: i32,
    phase: &str,
    runtime_class: Option<&str>,
) -> Pod {
    Pod {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            ..ObjectMeta::default()
        },
        spec: Some(PodSpec {
            node_name: Some(node.to_owned()),
            runtime_class_name: runtime_class.map(str::to_owned),
            containers: vec![Container {
                name: "workspace".to_owned(),
                resources: Some(ResourceRequirements {
                    requests: Some(BTreeMap::from([(
                        "memory".to_owned(),
                        Quantity(format!("{mem_mi}Mi")),
                    )])),
                    ..ResourceRequirements::default()
                }),
                ..Container::default()
            }],
            ..PodSpec::default()
        }),
        status: Some(PodStatus {
            phase: Some(phase.to_owned()),
            ..PodStatus::default()
        }),
    }
}

#[test]
fn asymmetric_500gib_vs_750gib_refill_spreads_proportionally() {
    let nodes = vec![node_state("fra-1", 500, 0), node_state("fra-2", 750, 0)];
    let creates = vec![4 * GIB; 50];

    let planned =
        plan_preferred_nodes_for_refill(&nodes, &creates, NODE_REBALANCE_MEMORY_CAP_PERCENT);
    assert_eq!(planned.len(), 50);

    let fra1_primary = planned
        .iter()
        .filter(|prefs| prefs.first().map(String::as_str) == Some("fra-1"))
        .count();
    let fra2_primary = planned
        .iter()
        .filter(|prefs| prefs.first().map(String::as_str) == Some("fra-2"))
        .count();

    assert_eq!(fra1_primary, 20, "500 GiB node should receive 40% of slots");
    assert_eq!(fra2_primary, 30, "750 GiB node should receive 60% of slots");
}

#[test]
fn rank_nodes_excludes_overloaded_node_when_underloaded_peer_exists() {
    // Prod-like state: fra-1 (500 GiB) at ~93%, fra-2 (750 GiB) at ~42%.
    let nodes = vec![node_state("fra-1", 500, 465), node_state("fra-2", 750, 315)];
    let ranked = rank_nodes_for_warm_slot(&nodes, 4 * GIB, NODE_REBALANCE_MEMORY_CAP_PERCENT);
    assert_eq!(ranked, vec!["fra-2".to_owned()]);

    // Even just under 80% (398/500 = 79.6%), adding 4 GiB would push fra-1
    // over 80%, so fra-1 must still be excluded while fra-2 has headroom.
    let near_cap_nodes = vec![node_state("fra-1", 500, 398), node_state("fra-2", 750, 315)];
    let ranked_near =
        rank_nodes_for_warm_slot(&near_cap_nodes, 4 * GIB, NODE_REBALANCE_MEMORY_CAP_PERCENT);
    assert_eq!(ranked_near, vec!["fra-2".to_owned()]);
}

#[test]
fn rank_nodes_falls_back_to_least_loaded_when_all_nodes_above_cap() {
    // Single-node cluster over 80% still returns that node for blank-PVC leasing.
    let single = vec![node_state("dev-1", 256, 210)];
    assert_eq!(
        rank_nodes_for_warm_slot(&single, 4 * GIB, NODE_REBALANCE_MEMORY_CAP_PERCENT),
        vec!["dev-1".to_owned()]
    );

    // Multi-node cluster where all nodes are over 80% still prefers lowest %.
    let both_over = vec![
        node_state("fra-1", 500, 465), // 93.0%
        node_state("fra-2", 750, 615), // 82.0%
    ];
    assert_eq!(
        rank_nodes_for_warm_slot(&both_over, 4 * GIB, NODE_REBALANCE_MEMORY_CAP_PERCENT),
        vec!["fra-2".to_owned(), "fra-1".to_owned()]
    );
}

#[test]
fn gentle_rebalance_converges_asymmetric_prod_nodes_without_slashing_counts() {
    // Exact Prod-like scenario: fra-1 (500 GiB) at 93.2% (466 GiB: 44x4GiB +
    // 10x1GiB warm + 280 GiB other), fra-2 (750 GiB) at 42.1% (316 GiB).
    let mut nodes = vec![node_state("fra-1", 500, 466), node_state("fra-2", 750, 316)];

    let mut large_slots: Vec<(String, String, String)> = (0..44)
        .map(|i| {
            (
                format!("uid-4g-a-{i:02}"),
                format!("cw-dpool-4g-a-{i:02}"),
                "fra-1".to_owned(),
            )
        })
        .chain((0..6).map(|i| {
            (
                format!("uid-4g-b-{i:02}"),
                format!("cw-dpool-4g-b-{i:02}"),
                "fra-2".to_owned(),
            )
        }))
        .collect();
    let mut small_slots: Vec<(String, String, String)> = (0..10)
        .map(|i| {
            (
                format!("uid-1g-a-{i:02}"),
                format!("cw-dpool-1g-a-{i:02}"),
                "fra-1".to_owned(),
            )
        })
        .chain((0..5).map(|i| {
            (
                format!("uid-1g-b-{i:02}"),
                format!("cw-dpool-1g-b-{i:02}"),
                "fra-2".to_owned(),
            )
        }))
        .collect();

    let mut ticks = 0usize;
    loop {
        let large_candidates: Vec<RebalanceSlotCandidate<'_>> = large_slots
            .iter()
            .map(|(uid, name, node)| RebalanceSlotCandidate {
                pod_uid: uid.as_str(),
                pod_name: name.as_str(),
                node_name: node.as_str(),
            })
            .collect();
        let small_candidates: Vec<RebalanceSlotCandidate<'_>> = small_slots
            .iter()
            .map(|(uid, name, node)| RebalanceSlotCandidate {
                pod_uid: uid.as_str(),
                pod_name: name.as_str(),
                node_name: node.as_str(),
            })
            .collect();
        let pools = vec![
            RebalancePoolInput {
                pool_key: pool_key("4000m-4096mi-120gi"),
                target: 50,
                current_ready: large_slots.len(),
                already_draining: 0,
                slot_memory_bytes: 4 * GIB,
                ready_slots: large_candidates,
            },
            RebalancePoolInput {
                pool_key: pool_key("1000m-1024mi-120gi"),
                target: 15,
                current_ready: small_slots.len(),
                already_draining: 0,
                slot_memory_bytes: GIB,
                ready_slots: small_candidates,
            },
        ];

        let decisions = plan_node_rebalance_drains(
            &nodes,
            &pools,
            NODE_REBALANCE_MEMORY_CAP_PERCENT,
            MAX_REBALANCE_DRAINS_PER_PASS,
        );
        if decisions.is_empty() {
            break;
        }
        ticks += 1;
        assert!(
            decisions.len() <= MAX_REBALANCE_DRAINS_PER_PASS,
            "tick {ticks} exceeded MAX_REBALANCE_DRAINS_PER_PASS"
        );
        // First tick must prefer the larger 4 GiB slots to relieve RAM fastest.
        if ticks == 1 {
            assert_eq!(decisions.len(), 2);
            assert!(decisions.iter().all(|d| d.slot_memory_bytes == 4 * GIB));
            assert!(decisions.iter().all(|d| d.source_node == "fra-1"));
            assert!(decisions.iter().all(|d| d.target_node == "fra-2"));
        }

        // Simulate draining on fra-1 and refilling the exact same slot count on fra-2.
        for d in decisions {
            let ranked = rank_nodes_for_warm_slot(
                &nodes,
                d.slot_memory_bytes,
                NODE_REBALANCE_MEMORY_CAP_PERCENT,
            );
            assert_eq!(ranked, vec!["fra-2".to_owned()]);
            nodes[0].requested_bytes -= d.slot_memory_bytes;
            nodes[1].requested_bytes += d.slot_memory_bytes;
            if let Some(slot) = large_slots.iter_mut().find(|s| s.0 == d.pod_uid) {
                slot.2 = "fra-2".to_owned();
            } else if let Some(slot) = small_slots.iter_mut().find(|s| s.0 == d.pod_uid) {
                slot.2 = "fra-2".to_owned();
            }
        }
        assert!(ticks < 30, "rebalance failed to converge within 30 ticks");
    }

    // Converged: fra-1 <= 80% (<= 400 GiB), fra-2 still well below 80%, and
    // total warm-pool counts are completely preserved (50 + 15 = 65).
    assert!(!nodes[0].is_overloaded(NODE_REBALANCE_MEMORY_CAP_PERCENT));
    assert!(!nodes[1].is_overloaded(NODE_REBALANCE_MEMORY_CAP_PERCENT));
    assert_eq!(nodes[0].requested_bytes, 398 * GIB);
    assert_eq!(nodes[1].requested_bytes, 384 * GIB);
    assert_eq!(large_slots.len(), 50);
    assert_eq!(small_slots.len(), 15);
    assert_eq!(
        ticks, 9,
        "68 GiB excess / 4 GiB = 17 slots -> 9 bounded ticks"
    );
}

#[test]
fn rebalance_respects_healthy_ready_floor_and_in_flight_drains() {
    let nodes = vec![node_state("fra-1", 500, 465), node_state("fra-2", 750, 315)];

    // 1. Target = 1 pool must never be drained (would drop to 0 ready).
    let one_slot_pool = vec![RebalancePoolInput {
        pool_key: pool_key("single"),
        target: 1,
        current_ready: 1,
        already_draining: 0,
        slot_memory_bytes: 4 * GIB,
        ready_slots: vec![RebalanceSlotCandidate {
            pod_uid: "u1",
            pod_name: "cw-dpool-1",
            node_name: "fra-1",
        }],
    }];
    assert!(
        plan_node_rebalance_drains(&nodes, &one_slot_pool, 80, MAX_REBALANCE_DRAINS_PER_PASS)
            .is_empty()
    );

    // 2. Target = 2 pool drains at most 1 slot, keeping 1 ready (50% floor).
    let two_slot_pool = vec![RebalancePoolInput {
        pool_key: pool_key("pair"),
        target: 2,
        current_ready: 2,
        already_draining: 0,
        slot_memory_bytes: 4 * GIB,
        ready_slots: vec![
            RebalanceSlotCandidate {
                pod_uid: "u1",
                pod_name: "cw-dpool-1",
                node_name: "fra-1",
            },
            RebalanceSlotCandidate {
                pod_uid: "u2",
                pod_name: "cw-dpool-2",
                node_name: "fra-1",
            },
        ],
    }];
    let pair_decisions =
        plan_node_rebalance_drains(&nodes, &two_slot_pool, 80, MAX_REBALANCE_DRAINS_PER_PASS);
    assert_eq!(pair_decisions.len(), 1);

    // 3. Depleted pool (current_ready < target) is never drained for rebalance.
    let depleted_pool = vec![RebalancePoolInput {
        pool_key: pool_key("depleted"),
        target: 10,
        current_ready: 9,
        already_draining: 0,
        slot_memory_bytes: 4 * GIB,
        ready_slots: vec![RebalanceSlotCandidate {
            pod_uid: "u1",
            pod_name: "cw-dpool-1",
            node_name: "fra-1",
        }],
    }];
    assert!(
        plan_node_rebalance_drains(&nodes, &depleted_pool, 80, MAX_REBALANCE_DRAINS_PER_PASS)
            .is_empty()
    );

    // 4. Pool with in-flight drains waits until previous drain completes.
    let draining_pool = vec![RebalancePoolInput {
        pool_key: pool_key("draining"),
        target: 10,
        current_ready: 10,
        already_draining: 1,
        slot_memory_bytes: 4 * GIB,
        ready_slots: vec![RebalanceSlotCandidate {
            pod_uid: "u1",
            pod_name: "cw-dpool-1",
            node_name: "fra-1",
        }],
    }];
    assert!(
        plan_node_rebalance_drains(&nodes, &draining_pool, 80, MAX_REBALANCE_DRAINS_PER_PASS)
            .is_empty()
    );
}

#[test]
fn rebalance_does_not_oscillate_or_drain_without_destination_headroom() {
    let pool = vec![RebalancePoolInput {
        pool_key: pool_key("4000m-4096mi-120gi"),
        target: 10,
        current_ready: 10,
        already_draining: 0,
        slot_memory_bytes: 4 * GIB,
        ready_slots: vec![
            RebalanceSlotCandidate {
                pod_uid: "u1",
                pod_name: "cw-dpool-1",
                node_name: "fra-1",
            },
            RebalanceSlotCandidate {
                pod_uid: "u2",
                pod_name: "cw-dpool-2",
                node_name: "fra-1",
            },
        ],
    }];

    // Single-node cluster: never drains.
    let single = vec![node_state("fra-1", 500, 465)];
    assert!(plan_node_rebalance_drains(&single, &pool, 80, 2).is_empty());

    // Both nodes already above 80%: never drains.
    let both_over = vec![node_state("fra-1", 500, 465), node_state("fra-2", 750, 620)];
    assert!(plan_node_rebalance_drains(&both_over, &pool, 80, 2).is_empty());

    // Destination fra-2 has only 3 GiB below 80% (597/750); 4 GiB slot would
    // push it to 601/750 (>80%): never drains (prevents ping-pong).
    let tight_dest = vec![node_state("fra-1", 500, 430), node_state("fra-2", 750, 597)];
    assert!(plan_node_rebalance_drains(&tight_dest, &pool, 80, 2).is_empty());

    // fra-1 is only 2 GiB over 80% (402/500): draining 1x4GiB brings it to
    // 398/500 (<=80%), so the planner stops at 1 drain instead of draining 2.
    let barely_over = vec![node_state("fra-1", 500, 402), node_state("fra-2", 750, 315)];
    let decisions = plan_node_rebalance_drains(&barely_over, &pool, 80, 2);
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].pod_uid, "u1");
}

#[test]
fn compute_node_memory_states_filters_unfit_nodes_and_accounts_overhead() {
    let nodes = BTreeMap::from([
        (
            "fra-1".to_owned(),
            make_k8s_node("fra-1", 500, false, false),
        ),
        (
            "fra-2".to_owned(),
            make_k8s_node("fra-2", 750, false, false),
        ),
        (
            "cordoned".to_owned(),
            make_k8s_node("cordoned", 500, true, false),
        ),
        (
            "pressured".to_owned(),
            make_k8s_node("pressured", 500, false, true),
        ),
    ]);
    let overheads = ClassOverheads::from([(
        "kata-clh".to_owned(),
        BTreeMap::from([("memory".to_owned(), "256Mi".to_owned())]),
    )]);
    let p1 = make_k8s_pod("p1", "fra-1", 4096, "Running", Some("kata-clh"));
    let p2 = make_k8s_pod("p2", "fra-1", 1024, "Succeeded", Some("kata-clh"));
    let p3 = make_k8s_pod("p3", "fra-2", 2048, "Running", None);
    let pods = vec![p1.clone(), p2, p3];

    let mut states = compute_node_memory_states(&nodes, &pods, &overheads);
    assert_eq!(states.len(), 2);
    assert_eq!(states[0].node_name, "fra-1");
    assert_eq!(states[0].allocatable_bytes, 500 * GIB);
    assert_eq!(
        states[0].requested_bytes,
        (4096 + 256) * 1024 * 1024,
        "Running pod + RuntimeClass overhead counted; Succeeded pod excluded"
    );
    assert_eq!(states[1].node_name, "fra-2");
    assert_eq!(states[1].allocatable_bytes, 750 * GIB);
    assert_eq!(states[1].requested_bytes, 2048 * 1024 * 1024);

    subtract_pod_memory(&mut states, &p1, &overheads);
    assert_eq!(states[0].requested_bytes, 0);
}
