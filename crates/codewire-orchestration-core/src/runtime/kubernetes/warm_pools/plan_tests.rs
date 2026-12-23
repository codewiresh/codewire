//! Warm-pool reconciler decisions (Program #2238 C2).

use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::core::v1::Node;
use k8s_openapi::jiff::Timestamp;
use kube::api::DynamicObject;
use serde_json::{Value, json};

use super::*;
use crate::sandbox::client::sandbox_name_hash;
use crate::sandbox::image_cache::{CacheState, DesiredSet, RenderConfig, merge, render_daemon_set};
use crate::sandbox::template::{
    CredentialRuntimeTemplateConfig, DOCKER_MODE_PROFILE_DEFAULT, RUNTIME_PROFILE_GVISOR,
};
use crate::worker_config::SandboxWorkerCfg;
use crate::worker_config::WarmPoolConfig;

const NAMESPACE: &str = "dev-sandboxes";
const NOW: i64 = 1_790_000_000;

/// The Dev warm-pool configuration with synthetic, approved digests.
fn dev_cfg(shapes: &str) -> SandboxWorkerCfg {
    SandboxWorkerCfg {
        sandbox_namespace: NAMESPACE.into(),
        credential_runtime: Some(CredentialRuntimeTemplateConfig::synthetic(NAMESPACE)),
        daemon_image: "registry.example.invalid/codewire/daemon@sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
        dind_image: "docker.io/library/docker:29.7.1-dind@sha256:3333333333333333333333333333333333333333333333333333333333333333".into(),
        runtime_profile: RUNTIME_PROFILE_GVISOR.into(),
        docker_mode: DOCKER_MODE_PROFILE_DEFAULT.into(),
        workspace_storage_class: "linstor-local".into(),
        network_policy_management: "Managed".into(),
        api_base_url: "https://codewire-dev.sh".into(),
        coordinator_url: "http://codewire-coordinator.dev.svc.cluster.local:8090".into(),
        pod_namespace: "dev".into(),
        warm_pool_shapes: shapes.into(),
        ..Default::default()
    }
}

/// The pools this configuration wants, as the driver renders them.
fn rendered(cfg: &SandboxWorkerCfg) -> super::super::RenderedPools {
    let config = WarmPoolConfig::from_cfg(cfg, Some(NAMESPACE.into()))
        .unwrap()
        .unwrap();
    super::super::render(&cfg.into(), NAMESPACE, &config.wanted).unwrap()
}

fn desired() -> Vec<DesiredPool> {
    rendered(&dev_cfg("1000m/4096Mi/10Gi=2,2000m/8192Mi/10Gi=2")).pools
}

fn object(value: Value) -> DynamicObject {
    serde_json::from_value(value).unwrap()
}

/// A live copy of a rendered object, as the API server returns it.
fn live(rendered: &Value, uid: &str) -> DynamicObject {
    let mut value = rendered.clone();
    value["metadata"]["uid"] = json!(uid);
    value["metadata"]["resourceVersion"] = json!("41");
    object(value)
}

fn legacy_warm_pool_json(pool: &DesiredPool, replicas: i64) -> Value {
    json!({
        "apiVersion": crate::sandbox::EXTENSIONS_API_VERSION,
        "kind": "SandboxWarmPool",
        "metadata": {
            "name": pool.objects.name,
            "namespace": NAMESPACE,
            "labels": {
                "app.kubernetes.io/managed-by": "codewire",
                "codewire.sh/type": crate::sandbox::warm_pool::WARM_POOL_TYPE,
            },
            "annotations": {
                crate::sandbox::warm_pool::POOL_REVISION_ANNOTATION: pool.objects.revision,
            },
        },
        "spec": {
            "replicas": replicas,
            "sandboxTemplateRef": { "name": pool.objects.name },
            "updateStrategy": { "type": "Recreate" },
        },
    })
}

fn live_pool(pool: &DesiredPool, uid: &str, replicas: i64, ready: i64) -> DynamicObject {
    let mut value = legacy_warm_pool_json(pool, replicas);
    value["metadata"]["uid"] = json!(uid);
    value["metadata"]["resourceVersion"] = json!("52");
    value["status"] = json!({ "replicas": replicas, "readyReplicas": ready });
    object(value)
}

/// An unclaimed member the controller built from `template`.
fn member(pool: &DesiredPool, pool_uid: &str, name: &str, template: &Value) -> Value {
    json!({
        "apiVersion": "agents.x-k8s.io/v1beta1",
        "kind": "Sandbox",
        "metadata": {
            "name": name,
            "namespace": NAMESPACE,
            "uid": format!("uid-{name}"),
            "resourceVersion": "77",
            "creationTimestamp": Timestamp::from_second(NOW - 60).unwrap().to_string(),
            "labels": { MEMBER_POOL_LABEL: sandbox_name_hash(&pool.objects.name) },
            "ownerReferences": [{
                "apiVersion": EXTENSIONS_API_VERSION,
                "kind": "SandboxWarmPool",
                "name": pool.objects.name,
                "uid": pool_uid,
                "controller": true,
            }],
        },
        "spec": template["spec"].clone(),
    })
}

#[test]
fn legacy_drain_scales_to_zero_deletes_members_and_waits_for_claims_and_template_users() {
    let pool_spec = &desired()[0];
    let name = pool_spec.objects.name.clone();
    let template = live(&pool_spec.objects.template, "tmpl-uid");
    let pool_nonzero = live_pool(pool_spec, "pool-uid", 2, 2);
    let m1 = object(member(
        pool_spec,
        "pool-uid",
        "member-1",
        &pool_spec.objects.template,
    ));
    let m2 = object(member(
        pool_spec,
        "pool-uid",
        "member-2",
        &pool_spec.objects.template,
    ));

    let templates = BTreeMap::from([(name.clone(), template.clone())]);
    let pools_nonzero = BTreeMap::from([(name.clone(), pool_nonzero)]);
    let no_claims = BTreeSet::new();
    let no_users = BTreeSet::new();

    // Step 1: non-zero replicas -> scale to zero before deleting members or removing pool/template.
    let writes = plan_legacy_drain(
        &templates,
        &pools_nonzero,
        &[m1.clone(), m2.clone()],
        &no_claims,
        &no_users,
    );
    assert_eq!(writes.len(), 1);
    match &writes[0] {
        DrainWrite::ScalePoolZero { name: n, body } => {
            assert_eq!(n, &name);
            assert_eq!(body["spec"]["replicas"], 0);
            assert!(body.get("status").is_none());
        }
        other => panic!("expected ScalePoolZero, got {other:?}"),
    }

    // Step 2: replicas == 0 with unclaimed members -> delete members with preconditions (bounded per pass).
    let pool_zero = live_pool(pool_spec, "pool-uid", 0, 0);
    let pools_zero = BTreeMap::from([(name.clone(), pool_zero)]);
    let many_members: Vec<DynamicObject> = (0..6)
        .map(|i| {
            object(member(
                pool_spec,
                "pool-uid",
                &format!("member-{i}"),
                &pool_spec.objects.template,
            ))
        })
        .collect();
    let writes = plan_legacy_drain(
        &templates,
        &pools_zero,
        &many_members,
        &no_claims,
        &no_users,
    );
    assert_eq!(writes.len(), MAX_MEMBER_DELETES_PER_PASS);
    assert!(
        writes
            .iter()
            .all(|w| matches!(w, DrainWrite::DeleteMember { .. }))
    );

    // Step 3: replicas == 0, no members, but a SandboxClaim still names the pool -> keep pool and template.
    let referenced = BTreeSet::from([name.clone()]);
    let writes = plan_legacy_drain(&templates, &pools_zero, &[], &referenced, &no_users);
    assert!(writes.is_empty(), "claim still names pool: {writes:?}");

    // Step 4: no claim, but a live Sandbox still references the template hash -> delete pool, keep template.
    let users = BTreeSet::from([sandbox_name_hash(&name)]);
    let writes = plan_legacy_drain(&templates, &pools_zero, &[], &no_claims, &users);
    assert_eq!(
        writes,
        vec![DrainWrite::DeletePool {
            name: name.clone(),
            uid: "pool-uid".to_owned(),
            resource_version: "52".to_owned(),
        }]
    );

    // Step 5: no claim and no template users -> delete pool then template.
    let writes = plan_legacy_drain(&templates, &pools_zero, &[], &no_claims, &no_users);
    assert_eq!(
        writes,
        vec![
            DrainWrite::DeletePool {
                name: name.clone(),
                uid: "pool-uid".to_owned(),
                resource_version: "52".to_owned(),
            },
            DrainWrite::DeleteTemplate {
                name: name.clone(),
                uid: "tmpl-uid".to_owned(),
                resource_version: "41".to_owned(),
            },
        ]
    );
}

#[test]
fn legacy_drain_skips_terminating_objects() {
    let pool_spec = &desired()[0];
    let name = pool_spec.objects.name.clone();
    let mut pool = legacy_warm_pool_json(pool_spec, 2);
    pool["metadata"]["uid"] = json!("pool-uid");
    pool["metadata"]["resourceVersion"] = json!("52");
    pool["metadata"]["deletionTimestamp"] = json!("2026-12-17T00:00:00Z");
    let mut template = pool_spec.objects.template.clone();
    template["metadata"]["uid"] = json!("tmpl-uid");
    template["metadata"]["resourceVersion"] = json!("41");
    template["metadata"]["deletionTimestamp"] = json!("2026-12-17T00:00:00Z");

    let writes = plan_legacy_drain(
        &BTreeMap::from([(name.clone(), object(template))]),
        &BTreeMap::from([(name, object(pool))]),
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
    );
    assert!(writes.is_empty());
}

fn node(name: &str, cpu: &str, memory: &str, ready: bool, cordoned: bool) -> Node {
    serde_json::from_value(json!({
        "metadata": { "name": name },
        "spec": { "unschedulable": cordoned },
        "status": {
            "allocatable": { "cpu": cpu, "memory": memory },
            "conditions": [{ "type": "Ready", "status": if ready { "True" } else { "False" } }],
        },
    }))
    .unwrap()
}

#[test]
fn the_node_cap_sums_the_configured_percentage_across_schedulable_nodes() {
    let nodes = [
        node("large", "16", "64Gi", true, false),
        node("medium", "7800m", "32Gi", true, false),
        node("cordoned", "2", "8Gi", true, true),
        node("not-ready", "1", "4Gi", false, false),
    ];
    // Multi-node: large (4000m / 16Gi) + medium (1950m / 8Gi); cordoned & not-ready excluded.
    let budget = node_budget(&nodes, 25, false);
    assert_eq!((budget.cpu_millis, budget.memory_bytes), (5950, 24 << 30));
    let half = node_budget(&nodes, 50, false);
    assert_eq!((half.cpu_millis, half.memory_bytes), (11_900, 48 << 30));
    // Single schedulable node (or when peer is cordoned): capped to that node alone.
    let single = node_budget(&nodes[1..], 50, false);
    assert_eq!((single.cpu_millis, single.memory_bytes), (3900, 16 << 30));
    assert_eq!(node_budget(&[], 50, false), Budget::default());
    assert_eq!(node_budget(&nodes[2..], 25, false), Budget::default());
    let unreadable = node("odd", "lots", "64Gi", true, false);
    assert_eq!(
        node_budget(&[nodes[0].clone(), unreadable], 50, false),
        Budget::default()
    );
    assert!(node_unfit(Some(&nodes[2]), &[]) && !node_unfit(Some(&nodes[0]), &[]));
}

/// #5602: a `standard` member takes a `/dev/kvm` device, so its budget counts
/// only the nodes that advertise one, and sums their capped slices.
#[test]
fn a_kvm_budget_counts_only_nodes_with_the_device_and_caps_it() {
    let with_kvm = |name: &str, cpu: &str, memory: &str, devices: &str| {
        let mut node = node(name, cpu, memory, true, false);
        node.status
            .as_mut()
            .unwrap()
            .allocatable
            .as_mut()
            .unwrap()
            .insert(
                "codewire.sh/kvm".into(),
                k8s_openapi::apimachinery::pkg::api::resource::Quantity(devices.into()),
            );
        node
    };
    let nodes = [
        with_kvm("kvm-large", "16", "64Gi", "110"),
        with_kvm("kvm-medium", "8", "32Gi", "40"),
        // No device: excluded when kvm=true, included when kvm=false.
        node("plain", "2", "8Gi", true, false),
    ];
    let budget = node_budget(&nodes, 50, true);
    assert_eq!(
        budget,
        Budget {
            cpu_millis: 12_000,
            memory_bytes: 48 << 30,
            kvm_devices: 75,
        }
    );
    let plain = node_budget(&nodes, 50, false);
    assert_eq!((plain.cpu_millis, plain.kvm_devices), (13_000, 0));
    assert_eq!(node_budget(&nodes[2..], 50, true), Budget::default());
}

/// #5602: members that take a device are clamped by the device budget as
/// well as CPU and memory.
#[test]
fn kvm_members_are_clamped_by_the_device_budget() {
    let pools = desired();
    let member = Reservation {
        cpu_millis: 100,
        memory_bytes: 1 << 20,
        kvm_devices: 1,
    };
    let budget = Budget {
        cpu_millis: 1_000_000,
        memory_bytes: 1 << 40,
        kvm_devices: 3,
    };
    // Two shapes of two members each, three devices: the first shape gets
    // both, the second one.
    assert_eq!(
        clamp_members(&pools, &[Some(member), Some(member)], budget),
        [2, 1]
    );
}

#[test]
fn member_reservations_count_requests_sidecars_and_runtime_overhead() {
    let pools = desired();
    let overhead = BTreeMap::from([
        ("cpu".to_owned(), "250m".to_owned()),
        ("memory".to_owned(), "130Mi".to_owned()),
    ]);
    // Workspace requests plus the RuntimeClass overhead (gvisor has no DinD/flush sidecar).
    let small = member_reservation(
        &pools[0].objects.template["spec"]["podTemplate"]["spec"],
        &overhead,
    )
    .unwrap();
    assert_eq!(small.cpu_millis, 1000 + 250);
    assert_eq!(small.memory_bytes, (4096 + 130) << 20);

    let spec = json!({
        "containers": [{ "resources": { "requests": { "cpu": "1", "memory": "1Gi" } } }],
        "initContainers": [
            { "restartPolicy": "Always", "resources": { "requests": { "cpu": "100m", "memory": "64Mi" } } },
            { "resources": { "requests": { "cpu": "3", "memory": "128Mi" } } },
        ],
    });
    let reservation = member_reservation(&spec, &BTreeMap::new()).unwrap();
    assert_eq!(reservation.cpu_millis, 3100);
    assert_eq!(reservation.memory_bytes, (1024 + 64) << 20);
    let unparsable = json!({ "containers": [{ "resources": { "requests": { "cpu": "fast" } } }] });
    assert_eq!(member_reservation(&unparsable, &BTreeMap::new()), None);
    // A `standard` member's device is its container's limit (#5602).
    let standard = json!({ "containers": [{ "resources": {
        "requests": { "cpu": "2", "memory": "4Gi" },
        "limits": { "cpu": "2250m", "memory": "4352Mi", "codewire.sh/kvm": "1" },
    } }] });
    let reservation = member_reservation(&standard, &BTreeMap::new()).unwrap();
    assert_eq!((reservation.cpu_millis, reservation.kvm_devices), (2000, 1));
    assert_eq!(reservation.memory_bytes, 4 << 30);
    assert_eq!(
        member_reservation(&spec, &BTreeMap::new())
            .unwrap()
            .kvm_devices,
        0
    );
}

#[test]
fn a_pod_takes_its_own_runtime_class_overhead() {
    let tier = |memory: &str| BTreeMap::from([("memory".to_owned(), memory.to_owned())]);
    let overheads = ClassOverheads::from([
        ("commodity".to_owned(), tier("1536Mi")),
        ("commodity-32g".to_owned(), tier("4Gi")),
    ]);
    let class = |name: &str| json!({ "runtimeClassName": name });
    assert_eq!(
        pod_overhead(&class("commodity"), &overheads),
        Some(&tier("1536Mi"))
    );
    assert_eq!(
        pod_overhead(&class("commodity-32g"), &overheads),
        Some(&tier("4Gi"))
    );
    // No class adds nothing; a class that was not read can't be counted.
    assert_eq!(pod_overhead(&json!({}), &overheads), Some(&BTreeMap::new()));
    assert_eq!(pod_overhead(&class(""), &overheads), Some(&BTreeMap::new()));
    assert_eq!(pod_overhead(&class("confidential"), &overheads), None);
}

#[test]
fn members_are_clamped_in_configuration_order() {
    let pools = desired();
    let small = Reservation {
        cpu_millis: 1750,
        memory_bytes: 5250 << 20,
        kvm_devices: 0,
    };
    let large = Reservation {
        cpu_millis: 2750,
        memory_bytes: 9346 << 20,
        kvm_devices: 0,
    };
    let budget = |cpu: i128, memory_gib: i128| Budget {
        cpu_millis: cpu,
        memory_bytes: memory_gib << 30,
        kvm_devices: 0,
    };
    let reservations = [Some(small), Some(large)];
    assert_eq!(
        clamp_members(&pools, &reservations, budget(16_000, 64)),
        [2, 2]
    );
    assert_eq!(
        clamp_members(&pools, &reservations, budget(4_000, 16)),
        [2, 0]
    );
    assert_eq!(
        clamp_members(&pools, &reservations, budget(1_000, 64)),
        [0, 0]
    );
    assert_eq!(
        clamp_members(&pools, &[None, Some(large)], budget(16_000, 64)),
        [0, 2]
    );
    assert_eq!(
        clamp_members(&pools, &reservations, Budget::default()),
        [0, 0]
    );
}

fn cache(images: &[&str], complete: bool) -> Value {
    let desired = DesiredSet {
        images: images.iter().map(|image| (*image).to_owned()).collect(),
        skipped: 0,
        release: 3,
    };
    let mut state = CacheState::default();
    merge(&mut state, &desired);
    let (mut daemon_set, _) = render_daemon_set(
        &RenderConfig {
            namespace: NAMESPACE.into(),
        },
        &state,
    );
    daemon_set["metadata"]["generation"] = json!(4);
    daemon_set["status"] = json!({
        "observedGeneration": 4,
        "desiredNumberScheduled": 1,
        "updatedNumberScheduled": if complete { 1 } else { 0 },
        "numberAvailable": 1,
        "numberReady": 1,
    });
    daemon_set
}

#[test]
fn the_image_cache_gate_needs_every_cacheable_image_held_and_rolled_out() {
    let cfg = dev_cfg("1000m/4096Mi/10Gi=2");
    let config = WarmPoolConfig::from_cfg(&cfg, Some(NAMESPACE.into()))
        .unwrap()
        .unwrap();
    let rendered = super::super::render(&(&cfg).into(), NAMESPACE, &config.wanted).unwrap();
    let images = super::super::images(&rendered);
    assert_eq!(images.len(), 2, "workspace and the daemon support image");
    assert!(image_cache_warm(Some(&cache(&images, true)), &images));
    assert!(!image_cache_warm(Some(&cache(&images, false)), &images));
    assert!(!image_cache_warm(Some(&cache(&images[..1], true)), &images));
    assert!(!image_cache_warm(None, &images));
    let mut unreadable = cache(&images, true);
    unreadable["metadata"]["annotations"] = json!({});
    assert!(!image_cache_warm(Some(&unreadable), &images));
    // An image the cache never holds does not block.
    let mut with_local = images.clone();
    with_local.push("codewire-daemon:e2e");
    assert!(image_cache_warm(Some(&cache(&images, true)), &with_local));
}

/// Review L6: a lower budget waits three passes; a higher one applies now.
#[test]
fn a_lower_budget_applies_only_after_it_holds() {
    let high = Budget {
        cpu_millis: 8000,
        memory_bytes: 32 << 30,
        kvm_devices: 0,
    };
    let low = Budget {
        cpu_millis: 2000,
        memory_bytes: 32 << 30,
        kvm_devices: 0,
    };
    assert_eq!(settle_budget(None, low), (low, 0));
    let mut state = settle_budget(None, high);
    for expected in [1, 2] {
        state = settle_budget(Some(state), low);
        assert_eq!(state, (high, expected));
    }
    assert_eq!(settle_budget(Some(state), low), (low, 0));
    // A recovery resets the count.
    let state = settle_budget(Some((high, 2)), high);
    assert_eq!(state, (high, 0));
}

fn scheduled_pod(
    node_name: Option<&str>,
    cpu: &str,
    memory: &str,
    kvm: Option<&str>,
    overhead_cpu: Option<&str>,
    overhead_mem: Option<&str>,
    phase: &str,
) -> k8s_openapi::api::core::v1::Pod {
    use k8s_openapi::api::core::v1::{Container, Pod, PodSpec, PodStatus, ResourceRequirements};
    use k8s_openapi::apimachinery::pkg::api::resource::Quantity;

    let mut requests = BTreeMap::from([
        ("cpu".to_owned(), Quantity(cpu.to_owned())),
        ("memory".to_owned(), Quantity(memory.to_owned())),
    ]);
    let mut limits = BTreeMap::new();
    if let Some(kvm) = kvm {
        requests.insert("codewire.sh/kvm".to_owned(), Quantity(kvm.to_owned()));
        limits.insert("codewire.sh/kvm".to_owned(), Quantity(kvm.to_owned()));
    }
    let mut overhead = BTreeMap::new();
    if let Some(c) = overhead_cpu {
        overhead.insert("cpu".to_owned(), Quantity(c.to_owned()));
    }
    if let Some(m) = overhead_mem {
        overhead.insert("memory".to_owned(), Quantity(m.to_owned()));
    }
    Pod {
        spec: Some(PodSpec {
            node_name: node_name.map(str::to_owned),
            runtime_class_name: Some("standard".to_owned()),
            overhead: (!overhead.is_empty()).then_some(overhead),
            containers: vec![Container {
                name: "workspace".to_owned(),
                resources: Some(ResourceRequirements {
                    requests: Some(requests),
                    limits: (!limits.is_empty()).then_some(limits),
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
        ..Pod::default()
    }
}

#[test]
fn pod_reservation_counts_requests_overhead_kvm_and_ignores_terminal_pods() {
    let mut overheads = ClassOverheads::new();
    overheads.insert(
        "standard".to_owned(),
        BTreeMap::from([
            ("cpu".to_owned(), "250m".to_owned()),
            ("memory".to_owned(), "256Mi".to_owned()),
        ]),
    );

    // Explicit Pod.spec.overhead takes precedence.
    let pod_with_overhead = scheduled_pod(
        Some("rt-1"),
        "500m",
        "8Gi",
        Some("1"),
        Some("250m"),
        Some("256Mi"),
        "Running",
    );
    assert_eq!(
        pod_reservation(&pod_with_overhead, &overheads),
        Reservation {
            cpu_millis: 750,
            memory_bytes: (8192 + 256) << 20,
            kvm_devices: 1,
        }
    );

    // Fallback to RuntimeClass overhead when Pod.spec.overhead is absent.
    let pod_fallback = scheduled_pod(
        Some("rt-1"),
        "500m",
        "4Gi",
        Some("1"),
        None,
        None,
        "Pending",
    );
    assert_eq!(
        pod_reservation(&pod_fallback, &overheads),
        Reservation {
            cpu_millis: 750,
            memory_bytes: (4096 + 256) << 20,
            kvm_devices: 1,
        }
    );

    // Terminal pods reserve nothing.
    let succeeded = scheduled_pod(
        Some("rt-1"),
        "500m",
        "8Gi",
        Some("1"),
        Some("250m"),
        Some("256Mi"),
        "Succeeded",
    );
    let failed = scheduled_pod(
        Some("rt-1"),
        "500m",
        "8Gi",
        Some("1"),
        Some("250m"),
        Some("256Mi"),
        "Failed",
    );
    assert_eq!(
        pod_reservation(&succeeded, &overheads),
        Reservation::default()
    );
    assert_eq!(pod_reservation(&failed, &overheads), Reservation::default());
}

/// Regression: when a single runtime node runs active leased/cold workspaces
/// alongside a large warm pool (e.g. Dev's 256 GiB node with 78% max_node_percent
/// and 100 x 1c/1GiB Burst-100 slots), `available_pool_budget` shrinks excess
/// warm-pool capacity so at least 15% node headroom stays free for cold creates
/// and stop/start cycles (such as host-key rotation) instead of filling the node
/// to 99% and triggering `Insufficient memory`.
#[test]
fn available_pool_budget_preserves_headroom_when_active_workspaces_fill_runtime_node() {
    use k8s_openapi::apimachinery::pkg::api::resource::Quantity;

    let mut rt_node = node("rt-dev-1", "128", "256Gi", true, false);
    rt_node
        .status
        .as_mut()
        .unwrap()
        .allocatable
        .as_mut()
        .unwrap()
        .insert("codewire.sh/kvm".into(), Quantity("240".into()));
    let nodes = [rt_node];
    let overheads = ClassOverheads::new();
    let static_cap = node_budget(&nodes, 78, true);

    let cfg = dev_cfg(
        "1000m/4096Mi/120Gi=2,2000m/8192Mi/120Gi=2,2000m/16384Mi/120Gi=1,8000m/16384Mi/120Gi=1,1000m/1024Mi/120Gi=16",
    );
    let mut pools = rendered(&cfg).pools;
    // SANDBOX_RUNTIME_CONFIG_JSON allows >16 members (Dev configures 100 for Burst-100).
    pools[4].configured.members = 100;
    let res = |cpu: i128, mem_mib: i128| {
        Some(Reservation {
            cpu_millis: cpu,
            memory_bytes: mem_mib << 20,
            kvm_devices: 1,
        })
    };
    let reservations = [
        res(500, 4096 + 256),
        res(750, 8192 + 256),
        res(750, 16384 + 256),
        res(2250, 16384 + 256),
        res(500, 1024 + 256),
    ];

    // 1. Clean node (1 continuity sandbox = 4352 MiB): full Burst-100 pool fits.
    let continuity = scheduled_pod(
        Some("rt-dev-1"),
        "500m",
        "4Gi",
        Some("1"),
        Some("250m"),
        Some("256Mi"),
        "Running",
    );
    let clean_pods = [&continuity];
    let clean_budget = static_cap.min_with(available_pool_budget(
        &nodes,
        &clean_pods,
        &overheads,
        78,
        true,
    ));
    assert_eq!(
        clamp_members(&pools, &reservations, clean_budget),
        [2, 2, 1, 1, 100]
    );

    // 2. Busy Dev node (7 x 8 GiB + 1 x 4 GiB active sandboxes = 63,488 MiB):
    //    static_cap alone would keep all 100 slots (186,880 MiB + 63,488 MiB = 95.5%+),
    //    crowding out host-key stop/start. Intersecting with available_pool_budget
    //    preserves all primary interactive shapes and shrinks the tail 1 GiB pool
    //    so >= 15% (~38.4 GiB) of the 256 GiB node remains free.
    let mut busy_owned = vec![continuity];
    for _ in 0..7 {
        busy_owned.push(scheduled_pod(
            Some("rt-dev-1"),
            "500m",
            "8Gi",
            Some("1"),
            Some("250m"),
            Some("256Mi"),
            "Running",
        ));
    }
    let busy_pods: Vec<&_> = busy_owned.iter().collect();
    let busy_budget = static_cap.min_with(available_pool_budget(
        &nodes, &busy_pods, &overheads, 78, true,
    ));
    let allowed = clamp_members(&pools, &reservations, busy_budget);
    assert_eq!(&allowed[..4], &[2, 2, 1, 1]);
    assert!(
        allowed[4] < 100 && allowed[4] >= 70,
        "tail 1 GiB pool should shrink to preserve 15% headroom, got {}",
        allowed[4]
    );
    let warm_mem: i128 = allowed
        .iter()
        .zip(&reservations)
        .map(|(&n, r)| i128::from(n) * r.unwrap().memory_bytes)
        .sum();
    let active_mem: i128 = busy_pods
        .iter()
        .map(|p| pod_reservation(p, &overheads).memory_bytes)
        .sum();
    let free_mem = (256_i128 << 30) - warm_mem - active_mem;
    assert!(
        free_mem >= (38_i128 << 30),
        "must keep >= 38 GiB headroom free for cold creates and stop/start, got {} MiB",
        free_mem >> 20
    );

    // 3. A Pending non-pool Pod waiting to schedule immediately reduces available
    //    pool budget further so idle slots drain to admit it.
    let pending_start = scheduled_pod(
        None,
        "500m",
        "4Gi",
        Some("1"),
        Some("250m"),
        Some("256Mi"),
        "Pending",
    );
    busy_owned.push(pending_start);
    let with_pending: Vec<&_> = busy_owned.iter().collect();
    let pending_budget = static_cap.min_with(available_pool_budget(
        &nodes,
        &with_pending,
        &overheads,
        78,
        true,
    ));
    assert_eq!(
        pending_budget.memory_bytes,
        busy_budget.memory_bytes - ((4096 + 256) << 20)
    );
}

#[test]
fn available_pool_budget_keeps_full_pool_on_multi_node_cluster_with_free_peer_nodes() {
    use k8s_openapi::apimachinery::pkg::api::resource::Quantity;

    let with_kvm = |name: &str| {
        let mut n = node(name, "64", "256Gi", true, false);
        n.status
            .as_mut()
            .unwrap()
            .allocatable
            .as_mut()
            .unwrap()
            .insert("codewire.sh/kvm".into(), Quantity("100".into()));
        n
    };
    let nodes = [with_kvm("rt-1"), with_kvm("rt-2")];
    let overheads = ClassOverheads::new();
    let static_cap = node_budget(&nodes, 30, true); // 153.6 GiB across 2 nodes

    // rt-1 is 90% full (230 GiB), but rt-2 is idle (217.6 GiB available under 85% cap).
    let heavy_on_rt1 = scheduled_pod(
        Some("rt-1"),
        "32",
        "230Gi",
        Some("50"),
        None,
        None,
        "Running",
    );
    let pods = [&heavy_on_rt1];
    let effective = static_cap.min_with(available_pool_budget(&nodes, &pods, &overheads, 30, true));
    assert_eq!(effective, static_cap);
}

#[test]
fn available_pool_budget_zeroes_node_under_kubernetes_memory_pressure() {
    use k8s_openapi::api::core::v1::NodeCondition;

    let mut pressured = node("rt-1", "64", "256Gi", true, false);
    pressured
        .status
        .as_mut()
        .unwrap()
        .conditions
        .as_mut()
        .unwrap()
        .push(NodeCondition {
            type_: "MemoryPressure".into(),
            status: "True".into(),
            ..NodeCondition::default()
        });
    assert!(node_memory_pressured(&pressured));

    let healthy = node("rt-2", "64", "256Gi", true, false);
    assert!(!node_memory_pressured(&healthy));

    let overheads = ClassOverheads::new();
    // Single pressured node contributes zero warm-pool budget even with 0 Pods.
    assert_eq!(
        available_pool_budget(std::slice::from_ref(&pressured), &[], &overheads, 50, false),
        Budget::default()
    );

    // Multi-node cluster: pressured node drops out, healthy peer still contributes.
    let single_healthy =
        available_pool_budget(std::slice::from_ref(&healthy), &[], &overheads, 50, false);
    let mixed = available_pool_budget(&[pressured, healthy], &[], &overheads, 50, false);
    assert_eq!(mixed, single_healthy);
}

#[test]
fn available_pool_budget_guards_real_host_rss_and_psi_under_memory_overcommit() {
    const GIB: i128 = 1024 * 1024 * 1024;
    let nodes = [
        node("rt-1", "64", "100Gi", true, false),
        node("rt-2", "64", "100Gi", true, false),
    ];
    let overheads = ClassOverheads::new();

    // Under 2:1 overcommit, memory.requests is only 40 GiB (45 GiB request
    // headroom under 85% cap), but real host RSS is 76 GiB (> 75% RSS cap) on
    // rt-1 -> rt-1 must contribute 0 headroom so warm pools never drive OOM.
    // On rt-2, 20 GiB of warm-pool requests are already running (their physical
    // RSS is already inside used_bytes = 60 GiB), leaving 15 GiB of incremental
    // physical headroom below 75% -> total warm-pool request cap is 20 + 15 = 35 GiB.
    let pod_rt1 = scheduled_pod(Some("rt-1"), "8", "40Gi", None, None, None, "Running");
    let warm_rt2 = scheduled_pod(Some("rt-2"), "4", "20Gi", None, None, None, "Running");
    let mut host_mem = BTreeMap::new();
    host_mem.insert(
        "rt-1".to_owned(),
        HostMemorySample {
            used_bytes: 76 * GIB,
            psi_some_avg10: Some(0.5),
            psi_full_avg10: Some(0.0),
        },
    );
    host_mem.insert(
        "rt-2".to_owned(),
        HostMemorySample {
            used_bytes: 60 * GIB, // 75 - 60 = 15 GiB incremental physical RSS headroom
            psi_some_avg10: Some(0.5),
            psi_full_avg10: Some(0.0),
        },
    );
    let budget = available_pool_budget_with_host_memory(
        &nodes,
        &[&pod_rt1],
        &[&warm_rt2],
        &overheads,
        50,
        false,
        &host_mem,
    );
    assert_eq!(budget.memory_bytes, 35 * GIB);

    // PSI `some >= 10%` or `full >= 2%` or NaN zeroes that node immediately
    // even when RSS is low and warm pools are already running.
    for (psi_some, psi_full) in [
        (Some(MAX_HOST_MEMORY_PSI_SOME_AVG10), Some(0.0)),
        (Some(1.0), Some(MAX_HOST_MEMORY_PSI_FULL_AVG10)),
        (Some(f64::NAN), Some(0.0)),
    ] {
        let mut psi_mem = BTreeMap::new();
        psi_mem.insert(
            "rt-1".to_owned(),
            HostMemorySample {
                used_bytes: 20 * GIB,
                psi_some_avg10: psi_some,
                psi_full_avg10: psi_full,
            },
        );
        let warm_rt1 = scheduled_pod(Some("rt-1"), "4", "20Gi", None, None, None, "Running");
        let single = available_pool_budget_with_host_memory(
            &nodes[..1],
            &[],
            &[&warm_rt1],
            &overheads,
            50,
            false,
            &psi_mem,
        );
        assert_eq!(
            single,
            Budget::default(),
            "PSI ({psi_some:?}, {psi_full:?}) must zero warm-pool budget"
        );
    }
}

#[test]
fn available_pool_budget_preserves_dev_256gib_warm_pools_and_avoids_oscillation() {
    const GIB: i128 = 1024 * 1024 * 1024;
    let dev = [node("cw-dev-1", "64", "256Gi", true, false)];
    let overheads = ClassOverheads::new();
    let static_cap = node_budget(&dev, 84, false); // 256 * 84% = 215.04 GiB

    // Case 1 (Dev 256 GiB, memory sharing OFF / 1:1):
    // 207 GiB of warm-pool memory.requests already running, consuming ~40 GiB of
    // real physical RSS (15.6% of 256 GiB). Must NOT clamp/drain any warm pools.
    let existing_warm_off =
        scheduled_pod(Some("cw-dev-1"), "20", "207Gi", None, None, None, "Running");
    let mut host_mem = BTreeMap::new();
    host_mem.insert(
        "cw-dev-1".to_owned(),
        HostMemorySample {
            used_bytes: 40 * GIB,
            psi_some_avg10: Some(0.2),
            psi_full_avg10: Some(0.0),
        },
    );
    let effective_off = static_cap.min_with(available_pool_budget_with_host_memory(
        &dev,
        &[],
        &[&existing_warm_off],
        &overheads,
        84,
        false,
        &host_mem,
    ));
    assert_eq!(
        effective_off, static_cap,
        "healthy Dev 256 GiB node with 207 GiB warm-pool requests and 40 GiB RSS must not drain"
    );

    // Case 2 (Dev 256 GiB, 2:1 memory sharing ON, heavy builds approaching 75% RSS):
    // Non-pool Pods reserve 100 GiB (so request headroom is 217.6 - 100 = 117.6 GiB),
    // existing warm pools reserve 20 GiB, and real host RSS is 188 GiB (73.4%,
    // 4 GiB below 75% = 192 GiB). Total warm-pool cap is 20 + 4 = 24 GiB: preserves
    // existing warm pools while blocking expansion into OOM.
    let active_non_pool =
        scheduled_pod(Some("cw-dev-1"), "16", "100Gi", None, None, None, "Running");
    let existing_warm_on =
        scheduled_pod(Some("cw-dev-1"), "4", "20Gi", None, None, None, "Running");
    host_mem.insert(
        "cw-dev-1".to_owned(),
        HostMemorySample {
            used_bytes: 188 * GIB,
            psi_some_avg10: Some(1.0),
            psi_full_avg10: Some(0.0),
        },
    );
    let near_cap = available_pool_budget_with_host_memory(
        &dev,
        &[&active_non_pool],
        &[&existing_warm_on],
        &overheads,
        84,
        false,
        &host_mem,
    );
    assert_eq!(near_cap.memory_bytes, 24 * GIB);

    // Case 3 (Real RSS crosses 75% = 192 GiB): zeroes warm-pool budget so warm
    // pools drain off the pressured node.
    host_mem.insert(
        "cw-dev-1".to_owned(),
        HostMemorySample {
            used_bytes: 195 * GIB,
            psi_some_avg10: Some(1.0),
            psi_full_avg10: Some(0.0),
        },
    );
    let over_cap = available_pool_budget_with_host_memory(
        &dev,
        &[&active_non_pool],
        &[&existing_warm_on],
        &overheads,
        84,
        false,
        &host_mem,
    );
    assert_eq!(over_cap, Budget::default());

    // Case 4 (Post-drain recovery at 190 GiB = 74.2% RSS with 8 GiB remaining warm
    // pools): allows only 8 + 2 = 10 GiB rather than oscillating back to 117.6 GiB.
    let remaining_warm = scheduled_pod(Some("cw-dev-1"), "2", "8Gi", None, None, None, "Running");
    host_mem.insert(
        "cw-dev-1".to_owned(),
        HostMemorySample {
            used_bytes: 190 * GIB,
            psi_some_avg10: Some(0.5),
            psi_full_avg10: Some(0.0),
        },
    );
    let post_drain = available_pool_budget_with_host_memory(
        &dev,
        &[&active_non_pool],
        &[&remaining_warm],
        &overheads,
        84,
        false,
        &host_mem,
    );
    assert_eq!(post_drain.memory_bytes, 10 * GIB);
}

#[test]
fn settle_effective_budget_debounces_transient_headroom_drops() {
    let static_budget = Budget {
        cpu_millis: 160_000,
        memory_bytes: 800 << 30,
        kvm_devices: 200,
    };
    let full_headroom = static_budget;
    let blipped_headroom = Budget {
        cpu_millis: 80_000,
        memory_bytes: 400 << 30,
        kvm_devices: 100,
    };

    // Steady state establishes the full budget.
    let state = settle_effective_budget(None, static_budget, full_headroom);
    assert_eq!(state, (static_budget, 0));

    // A 1-pass or 2-pass headroom blip (e.g. transient PSI/RSS spike on one node)
    // must NOT shrink the effective budget immediately.
    let pass1 = settle_effective_budget(Some(state), static_budget, blipped_headroom);
    assert_eq!(pass1, (static_budget, 1));
    let pass2 = settle_effective_budget(Some(pass1), static_budget, blipped_headroom);
    assert_eq!(pass2, (static_budget, 2));

    // Recovery before the 3rd consecutive lower pass resets hysteresis with zero drain.
    let recovered = settle_effective_budget(Some(pass2), static_budget, full_headroom);
    assert_eq!(recovered, (static_budget, 0));

    // Three consecutive lower headroom observations apply the reduced budget.
    let pass3 = settle_effective_budget(Some(pass2), static_budget, blipped_headroom);
    assert_eq!(pass3, (blipped_headroom, 0));
}

#[test]
fn member_max_age_for_slot_jitters_deterministically_within_window() {
    use std::collections::BTreeSet;

    let min_age = MEMBER_MAX_AGE - MEMBER_MAX_AGE_JITTER;
    let mut ages = BTreeSet::new();
    for i in 0..198 {
        let uid = format!("10000000-0000-4000-8000-{i:012}");
        let age = member_max_age_for_slot(&uid);
        assert_eq!(age, member_max_age_for_slot(&uid));
        assert!(
            age >= min_age && age <= MEMBER_MAX_AGE,
            "slot {uid} age {age:?} outside [{min_age:?}, {MEMBER_MAX_AGE:?}]"
        );
        ages.insert(age);
    }
    // 198 slots spread across the 4-hour jitter window rather than expiring together.
    assert!(
        ages.len() > 150,
        "expected wide spread across 198 slots, got {} unique ages",
        ages.len()
    );
}

#[test]
fn age_rotation_drain_count_caps_rate_and_preserves_ready_floor() {
    // Even if all 50 slots are aged out simultaneously, cap to 2 per pass.
    assert_eq!(age_rotation_drain_count(50, 50, 50, 0), 2);
    // Subtract in-flight draining slots so 3s passes do not stack up drains.
    assert_eq!(age_rotation_drain_count(50, 50, 50, 1), 1);
    assert_eq!(age_rotation_drain_count(50, 50, 50, 2), 0);
    // Once 2 slots start draining and ready drops below target, wait for refill.
    assert_eq!(age_rotation_drain_count(50, 48, 48, 0), 0);
    // For target == 2, keep at least 1 Ready slot serving traffic.
    assert_eq!(age_rotation_drain_count(2, 2, 2, 0), 1);
    // For target == 1, allow rotating the single slot when healthy and not already draining.
    assert_eq!(age_rotation_drain_count(1, 1, 1, 0), 1);
    assert_eq!(age_rotation_drain_count(1, 1, 1, 1), 0);
    // Zero aged or zero target returns 0.
    assert_eq!(age_rotation_drain_count(50, 50, 0, 0), 0);
    assert_eq!(age_rotation_drain_count(0, 0, 5, 0), 0);
}
