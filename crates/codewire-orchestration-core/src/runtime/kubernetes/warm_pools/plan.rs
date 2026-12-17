//! Pure decisions for warm-pool budgeting, node fitness, image-cache gating,
//! and draining leftover legacy `SandboxWarmPool` / `SandboxTemplate` objects.
//! Nothing here reads or writes Kubernetes.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use k8s_openapi::api::core::v1::{Container, Node, Pod, Taint, Toleration};
use kube::api::DynamicObject;
use serde_json::Value;

use crate::sandbox::client::{parse_quantity_ratio, sandbox_name_hash};
use crate::sandbox::image_cache::{CacheState, cached_images, is_approved_image, rollout};
use crate::sandbox::template::KVM_DEVICE_RESOURCE;
use crate::sandbox::warm_pool::{
    DesiredPool, MEMBER_POOL_LABEL, has_pool_labels, is_warm_pool_name,
};
use crate::sandbox::{EXTENSIONS_API_VERSION, image_cache::IMAGE_CACHE_STATE_ANNOTATION};

/// An unclaimed member older than this is replaced, so a member never holds
/// a day-old image or node state when a claim adopts it.
pub const MEMBER_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// Member deletions per pass while draining leftover legacy `SandboxWarmPool`s.
pub const MAX_MEMBER_DELETES_PER_PASS: usize = 4;

/// What one member reserves on its node: its effective Pod requests plus the
/// RuntimeClass overhead, as the scheduler counts them, and the `/dev/kvm`
/// devices a `standard` member takes (#5602).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reservation {
    pub cpu_millis: i128,
    pub memory_bytes: i128,
    pub kvm_devices: i128,
}

/// Maximum share of each runtime node's allocatable resources that
/// `(non-pool Pods + warm-pool Pods)` may occupy together before the warm pool
/// shrinks to keep headroom free for cold creates, stop/start restarts, and
/// cluster DaemonSets. When `max_node_percent <= 85`, at least 15% of each
/// runtime node stays free; when an operator explicitly sets
/// `max_node_percent > 85`, the ceiling rises to `max_node_percent`.
pub const MAX_TOTAL_NODE_PERCENT_WITH_WARM_POOL: u8 = 85;

/// What all pools together may reserve. `kvm_devices` bounds only members
/// that take a device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Budget {
    pub cpu_millis: i128,
    pub memory_bytes: i128,
    pub kvm_devices: i128,
}

impl Budget {
    /// Component-wise minimum of two budgets.
    pub fn min_with(self, other: Self) -> Self {
        Self {
            cpu_millis: self.cpu_millis.min(other.cpu_millis),
            memory_bytes: self.memory_bytes.min(other.memory_bytes),
            kvm_devices: self.kvm_devices.min(other.kvm_devices),
        }
    }
}

/// A quantity in thousandths of its unit (CPU millicores), rounded up.
pub fn quantity_millis(quantity: &str) -> Option<i128> {
    let (numerator, denominator) = parse_quantity_ratio(quantity)?;
    let scaled = numerator.checked_mul(1000)?;
    Some((scaled + denominator - 1) / denominator)
}

/// A quantity in whole units (memory bytes), rounded up.
pub fn quantity_units(quantity: &str) -> Option<i128> {
    let (numerator, denominator) = parse_quantity_ratio(quantity)?;
    Some((numerator + denominator - 1) / denominator)
}

/// Requests of one container; an absent request is zero. `None` when a
/// present request cannot be parsed, which refuses the pool rather than
/// under-counting it.
fn container_requests(container: &Value) -> Option<Reservation> {
    let requests = container.pointer("/resources/requests");
    let read = |name: &str, parse: fn(&str) -> Option<i128>| -> Option<i128> {
        match requests.and_then(|requests| requests.get(name)) {
            None => Some(0),
            Some(value) => parse(value.as_str()?),
        }
    };
    // An extended resource is requested at its limit, and the template sets
    // only the limit.
    let kvm_devices = match container
        .pointer("/resources/limits")
        .and_then(|limits| limits.get(KVM_DEVICE_RESOURCE))
    {
        None => 0,
        Some(value) => quantity_units(value.as_str()?)?,
    };
    Some(Reservation {
        cpu_millis: read("cpu", quantity_millis)?,
        memory_bytes: read("memory", quantity_units)?,
        kvm_devices,
    })
}

/// Each RuntimeClass's fixed Pod overhead, by class name.
pub type ClassOverheads = BTreeMap<String, BTreeMap<String, String>>;

/// The fixed overhead the scheduler adds to a Pod of `pod_spec`: its
/// RuntimeClass's, and none without one. `None` when the class was not read.
pub fn pod_overhead<'a>(
    pod_spec: &Value,
    overheads: &'a ClassOverheads,
) -> Option<&'a BTreeMap<String, String>> {
    static NONE: BTreeMap<String, String> = BTreeMap::new();
    match pod_spec["runtimeClassName"].as_str() {
        Some(class) if !class.is_empty() => overheads.get(class),
        _ => Some(&NONE),
    }
}

/// The effective requests of a Pod spec (Kubernetes' rule: the larger of
/// the regular containers plus restartable sidecars, and each init container
/// plus the sidecars started before it), plus the RuntimeClass overhead.
pub fn member_reservation(
    pod_spec: &Value,
    overhead: &BTreeMap<String, String>,
) -> Option<Reservation> {
    let list = |field: &str| pod_spec[field].as_array().cloned().unwrap_or_default();
    let mut running = Reservation::default();
    for container in list("containers") {
        let requests = container_requests(&container)?;
        running.cpu_millis += requests.cpu_millis;
        running.memory_bytes += requests.memory_bytes;
        running.kvm_devices += requests.kvm_devices;
    }
    let mut sidecars = Reservation::default();
    let mut init_peak = Reservation::default();
    for container in list("initContainers") {
        let requests = container_requests(&container)?;
        if container["restartPolicy"].as_str() == Some("Always") {
            sidecars.cpu_millis += requests.cpu_millis;
            sidecars.memory_bytes += requests.memory_bytes;
        } else {
            init_peak.cpu_millis = init_peak
                .cpu_millis
                .max(requests.cpu_millis + sidecars.cpu_millis);
            init_peak.memory_bytes = init_peak
                .memory_bytes
                .max(requests.memory_bytes + sidecars.memory_bytes);
        }
    }
    let overhead_cpu = match overhead.get("cpu") {
        Some(value) => quantity_millis(value)?,
        None => 0,
    };
    let overhead_memory = match overhead.get("memory") {
        Some(value) => quantity_units(value)?,
        None => 0,
    };
    Some(Reservation {
        cpu_millis: (running.cpu_millis + sidecars.cpu_millis).max(init_peak.cpu_millis)
            + overhead_cpu,
        memory_bytes: (running.memory_bytes + sidecars.memory_bytes).max(init_peak.memory_bytes)
            + overhead_memory,
        kvm_devices: running.kvm_devices,
    })
}

fn container_spec_requests(container: &Container) -> Reservation {
    let resources = container.resources.as_ref();
    let requests = resources.and_then(|r| r.requests.as_ref());
    let limits = resources.and_then(|r| r.limits.as_ref());
    let cpu_millis = requests
        .and_then(|r| r.get("cpu"))
        .and_then(|q| quantity_millis(&q.0))
        .unwrap_or(0);
    let memory_bytes = requests
        .and_then(|r| r.get("memory"))
        .and_then(|q| quantity_units(&q.0))
        .unwrap_or(0);
    let kvm_devices = requests
        .and_then(|r| r.get(KVM_DEVICE_RESOURCE))
        .or_else(|| limits.and_then(|l| l.get(KVM_DEVICE_RESOURCE)))
        .and_then(|q| quantity_units(&q.0))
        .unwrap_or(0);
    Reservation {
        cpu_millis,
        memory_bytes,
        kvm_devices,
    }
}

/// Effective scheduler reservation of a live Kubernetes `Pod` (containers,
/// restartable sidecars, init-container peak, `/dev/kvm`, and Pod overhead).
/// Terminal Pods (`Succeeded` / `Failed`) reserve nothing.
pub fn pod_reservation(pod: &Pod, overheads: &ClassOverheads) -> Reservation {
    if matches!(
        pod.status.as_ref().and_then(|s| s.phase.as_deref()),
        Some("Succeeded" | "Failed")
    ) {
        return Reservation::default();
    }
    let Some(spec) = pod.spec.as_ref() else {
        return Reservation::default();
    };
    let mut running = Reservation::default();
    for container in &spec.containers {
        let req = container_spec_requests(container);
        running.cpu_millis += req.cpu_millis;
        running.memory_bytes += req.memory_bytes;
        running.kvm_devices += req.kvm_devices;
    }
    let mut sidecars = Reservation::default();
    let mut init_peak = Reservation::default();
    for container in spec.init_containers.as_deref().unwrap_or_default() {
        let req = container_spec_requests(container);
        if container.restart_policy.as_deref() == Some("Always") {
            sidecars.cpu_millis += req.cpu_millis;
            sidecars.memory_bytes += req.memory_bytes;
        } else {
            init_peak.cpu_millis = init_peak
                .cpu_millis
                .max(req.cpu_millis + sidecars.cpu_millis);
            init_peak.memory_bytes = init_peak
                .memory_bytes
                .max(req.memory_bytes + sidecars.memory_bytes);
        }
    }
    let (overhead_cpu, overhead_memory) = match spec.overhead.as_ref().filter(|ov| !ov.is_empty()) {
        Some(ov) => (
            ov.get("cpu")
                .and_then(|q| quantity_millis(&q.0))
                .unwrap_or(0),
            ov.get("memory")
                .and_then(|q| quantity_units(&q.0))
                .unwrap_or(0),
        ),
        None => match spec
            .runtime_class_name
            .as_deref()
            .filter(|name| !name.is_empty())
            .and_then(|name| overheads.get(name))
        {
            Some(ov) => (
                ov.get("cpu")
                    .and_then(|value| quantity_millis(value))
                    .unwrap_or(0),
                ov.get("memory")
                    .and_then(|value| quantity_units(value))
                    .unwrap_or(0),
            ),
            None => (0, 0),
        },
    };
    Reservation {
        cpu_millis: (running.cpu_millis + sidecars.cpu_millis).max(init_peak.cpu_millis)
            + overhead_cpu,
        memory_bytes: (running.memory_bytes + sidecars.memory_bytes).max(init_peak.memory_bytes)
            + overhead_memory,
        kvm_devices: running.kvm_devices,
    }
}

/// Whether a node can take a new member: Ready and not cordoned.
pub fn node_schedulable(node: &Node) -> bool {
    let cordoned = node
        .spec
        .as_ref()
        .and_then(|spec| spec.unschedulable)
        .unwrap_or(false);
    let ready = node
        .status
        .as_ref()
        .and_then(|status| status.conditions.as_deref())
        .unwrap_or_default()
        .iter()
        .any(|condition| condition.type_ == "Ready" && condition.status == "True");
    !cordoned && ready
}

/// Whether `toleration` tolerates `taint` (the scheduler's rule).
fn tolerates(toleration: &Toleration, taint: &Taint) -> bool {
    let effect_matches = toleration
        .effect
        .as_deref()
        .is_none_or(|effect| effect.is_empty() || effect == taint.effect);
    let key = toleration.key.as_deref().unwrap_or_default();
    let key_matches = match toleration.operator.as_deref() {
        Some("Exists") => key.is_empty() || key == taint.key,
        _ => {
            key == taint.key
                && toleration.value.as_deref().unwrap_or_default()
                    == taint.value.as_deref().unwrap_or_default()
        }
    };
    effect_matches && key_matches
}

/// Review M3: an unclaimed member's node can no longer hold it. The node is
/// gone, not Ready, cordoned, or carries a NoSchedule or NoExecute taint the
/// member's Pod does not tolerate. A claim adopting such a member would
/// stall, so it is replaced instead.
pub fn node_unfit(node: Option<&Node>, tolerations: &[Toleration]) -> bool {
    let Some(node) = node else {
        return true;
    };
    !node_schedulable(node)
        || node
            .spec
            .as_ref()
            .and_then(|spec| spec.taints.as_deref())
            .unwrap_or_default()
            .iter()
            .any(|taint| {
                matches!(taint.effect.as_str(), "NoSchedule" | "NoExecute")
                    && !tolerations
                        .iter()
                        .any(|toleration| tolerates(toleration, taint))
            })
}

/// Review L6: a lower budget applies only after it held for this many
/// passes, so one node flapping NotReady does not shrink every pool.
pub const BUDGET_DECREASE_PASSES: u8 = 3;

/// The budget to apply: a higher one at once, a lower one once it has been
/// observed for [`BUDGET_DECREASE_PASSES`] consecutive passes. Returns the
/// applied budget and the count of consecutive lower observations.
pub fn settle_budget(previous: Option<(Budget, u8)>, observed: Budget) -> (Budget, u8) {
    match previous {
        Some((applied, lower))
            if observed.cpu_millis < applied.cpu_millis
                || observed.memory_bytes < applied.memory_bytes
                || observed.kvm_devices < applied.kvm_devices =>
        {
            if lower + 1 >= BUDGET_DECREASE_PASSES {
                (observed, 0)
            } else {
                (applied, lower + 1)
            }
        }
        _ => (observed, 0),
    }
}

/// The configured percentage (validated by `WarmPoolConfig`) of each
/// schedulable eligible runtime node, summed across the fleet per resource.
/// No schedulable node, or an unreadable allocatable on any eligible node,
/// is a zero budget. Members that take a `/dev/kvm` device (`kvm`) run only
/// on nodes that advertise one, so only those count, and their device count
/// is capped the same way (#5602).
///
/// Matches [`available_pool_budget`]: on a single-node cluster the cap is
/// `max_node_percent` of that node; on a multi-node cluster every schedulable
/// runtime node contributes its own `max_node_percent` slice, and a cordoned
/// or NotReady node drops out automatically.
pub fn node_budget(runtime_nodes: &[Node], max_node_percent: u8, kvm: bool) -> Budget {
    let percent = i128::from(max_node_percent);
    let mut total = Budget::default();
    let mut eligible_nodes = 0usize;
    for node in runtime_nodes.iter().filter(|node| node_schedulable(node)) {
        let allocatable = node
            .status
            .as_ref()
            .and_then(|status| status.allocatable.as_ref());
        let read = |name: &str, parse: fn(&str) -> Option<i128>| {
            allocatable
                .and_then(|allocatable| allocatable.get(name))
                .and_then(|quantity| parse(&quantity.0))
        };
        let devices = read(KVM_DEVICE_RESOURCE, quantity_units).unwrap_or(0);
        if kvm && devices <= 0 {
            continue;
        }
        let (Some(cpu), Some(memory)) =
            (read("cpu", quantity_millis), read("memory", quantity_units))
        else {
            return Budget::default();
        };
        eligible_nodes += 1;
        total.cpu_millis += cpu * percent / 100;
        total.memory_bytes += memory * percent / 100;
        if kvm {
            total.kvm_devices += devices * percent / 100;
        }
    }
    if eligible_nodes == 0 {
        return Budget::default();
    }
    total
}

/// Live headroom budget left for unclaimed warm-pool Pods across schedulable
/// runtime nodes after accounting for active non-pool Pods (leased warm slots,
/// cold workspace Pods, and any Pending workspace Pods waiting to schedule).
///
/// Each eligible runtime node contributes up to
/// `allocatable * max(max_node_percent, MAX_TOTAL_NODE_PERCENT_WITH_WARM_POOL)%`
/// minus the non-pool Pods already scheduled on it, so idle warm-pool Pods
/// automatically shrink instead of crowding out cold creates or stop/start
/// cycles on busy nodes. Unscheduled (Pending) non-pool Pods are subtracted
/// from the aggregate headroom so excess warm slots drain immediately.
pub fn available_pool_budget(
    runtime_nodes: &[Node],
    non_pool_pods: &[&Pod],
    overheads: &ClassOverheads,
    max_node_percent: u8,
    kvm: bool,
) -> Budget {
    let mut occupied_by_node: BTreeMap<&str, Reservation> = BTreeMap::new();
    let mut pending = Reservation::default();
    for pod in non_pool_pods {
        let res = pod_reservation(pod, overheads);
        if res == Reservation::default() {
            continue;
        }
        match pod
            .spec
            .as_ref()
            .and_then(|spec| spec.node_name.as_deref())
            .filter(|name| !name.is_empty())
        {
            Some(node_name) => {
                let entry = occupied_by_node.entry(node_name).or_default();
                entry.cpu_millis += res.cpu_millis;
                entry.memory_bytes += res.memory_bytes;
                entry.kvm_devices += res.kvm_devices;
            }
            None => {
                pending.cpu_millis += res.cpu_millis;
                pending.memory_bytes += res.memory_bytes;
                pending.kvm_devices += res.kvm_devices;
            }
        }
    }

    let total_cap_percent = i128::from(max_node_percent.max(MAX_TOTAL_NODE_PERCENT_WITH_WARM_POOL));
    let mut cluster_avail = Budget::default();
    let mut eligible_nodes = 0usize;
    for node in runtime_nodes.iter().filter(|node| node_schedulable(node)) {
        let allocatable = node
            .status
            .as_ref()
            .and_then(|status| status.allocatable.as_ref());
        let read = |name: &str, parse: fn(&str) -> Option<i128>| {
            allocatable
                .and_then(|allocatable| allocatable.get(name))
                .and_then(|quantity| parse(&quantity.0))
        };
        let devices = read(KVM_DEVICE_RESOURCE, quantity_units).unwrap_or(0);
        if kvm && devices <= 0 {
            continue;
        }
        let (Some(cpu), Some(memory)) =
            (read("cpu", quantity_millis), read("memory", quantity_units))
        else {
            return Budget::default();
        };
        eligible_nodes += 1;
        let occupied = node
            .metadata
            .name
            .as_deref()
            .and_then(|name| occupied_by_node.get(name))
            .copied()
            .unwrap_or_default();
        let cap_cpu = cpu * total_cap_percent / 100;
        let cap_mem = memory * total_cap_percent / 100;
        let cap_kvm = if kvm {
            devices * total_cap_percent / 100
        } else {
            0
        };
        cluster_avail.cpu_millis += (cap_cpu - occupied.cpu_millis).max(0);
        cluster_avail.memory_bytes += (cap_mem - occupied.memory_bytes).max(0);
        cluster_avail.kvm_devices += (cap_kvm - occupied.kvm_devices).max(0);
    }
    if eligible_nodes == 0 {
        return Budget::default();
    }
    Budget {
        cpu_millis: (cluster_avail.cpu_millis - pending.cpu_millis).max(0),
        memory_bytes: (cluster_avail.memory_bytes - pending.memory_bytes).max(0),
        kvm_devices: if kvm {
            (cluster_avail.kvm_devices - pending.kvm_devices).max(0)
        } else {
            0
        },
    }
}

/// Members each pool may hold under `budget`, in configuration order: each
/// pool gets its configured count, or as many as still fit. A pool whose
/// reservation could not be computed gets none.
pub fn clamp_members(
    pools: &[DesiredPool],
    reservations: &[Option<Reservation>],
    budget: Budget,
) -> Vec<i32> {
    let mut remaining = budget;
    pools
        .iter()
        .zip(reservations)
        .map(|(pool, reservation)| {
            let Some(reservation) = reservation
                .filter(|reservation| reservation.cpu_millis > 0 && reservation.memory_bytes > 0)
            else {
                return 0;
            };
            let mut fit = (remaining.cpu_millis / reservation.cpu_millis)
                .min(remaining.memory_bytes / reservation.memory_bytes);
            if reservation.kvm_devices > 0 {
                fit = fit.min(remaining.kvm_devices / reservation.kvm_devices);
            }
            let allowed = i128::from(pool.configured.members).min(fit.max(0));
            remaining.cpu_millis -= allowed * reservation.cpu_millis;
            remaining.memory_bytes -= allowed * reservation.memory_bytes;
            remaining.kvm_devices -= allowed * reservation.kvm_devices;
            i32::try_from(allowed).unwrap_or(0)
        })
        .collect()
}

/// The node cap left after `held`, never below zero.
pub fn budget_after(budget: Budget, held: Reservation) -> Budget {
    Budget {
        cpu_millis: (budget.cpu_millis - held.cpu_millis).max(0),
        memory_bytes: (budget.memory_bytes - held.memory_bytes).max(0),
        kvm_devices: (budget.kvm_devices - held.kvm_devices).max(0),
    }
}

/// The image-cache gate (A2b): every image the pools run that the cache can
/// hold is held in its current or previous set, and the DaemonSet rollout of
/// that spec is complete on every eligible node. Images the cache never
/// holds (not digest-pinned, or outside the approved registries) do not
/// block. A missing DaemonSet or an unreadable record is cold.
pub fn image_cache_warm(daemon_set: Option<&Value>, images: &[&str]) -> bool {
    let Some(daemon_set) = daemon_set else {
        return false;
    };
    let Some(state) = daemon_set
        .pointer("/metadata/annotations")
        .and_then(|annotations| annotations.get(IMAGE_CACHE_STATE_ANNOTATION))
        .and_then(Value::as_str)
        .and_then(|annotation| CacheState::parse(annotation).ok())
    else {
        return false;
    };
    let held = cached_images(&state.sets);
    images
        .iter()
        .filter(|image| is_approved_image(image))
        .all(|image| held.iter().any(|held| held == image))
        && rollout(daemon_set).complete
}

/// One write issued while draining leftover legacy `SandboxWarmPool` and
/// `SandboxTemplate` objects.
#[derive(Clone, Debug, PartialEq)]
pub enum DrainWrite {
    ScalePoolZero {
        name: String,
        body: Value,
    },
    DeleteMember {
        pool: String,
        name: String,
        uid: String,
        resource_version: String,
    },
    DeletePool {
        name: String,
        uid: String,
        resource_version: String,
    },
    DeleteTemplate {
        name: String,
        uid: String,
        resource_version: String,
    },
}

fn deleting(object: &DynamicObject) -> bool {
    object.metadata.deletion_timestamp.is_some()
}

fn uid_and_version(object: &DynamicObject) -> Option<(String, String)> {
    Some((
        object.metadata.uid.clone().filter(|uid| !uid.is_empty())?,
        object
            .metadata
            .resource_version
            .clone()
            .filter(|version| !version.is_empty())?,
    ))
}

/// The unclaimed members a legacy `SandboxWarmPool` owns: labelled for it,
/// controlled by its UID and not terminating. An adopted member has lost both.
fn owned_members<'a>(
    pool_name: &str,
    pool: &DynamicObject,
    members: &'a [DynamicObject],
) -> Vec<&'a DynamicObject> {
    let hash = sandbox_name_hash(pool_name);
    let Some(pool_uid) = pool.metadata.uid.as_deref() else {
        return Vec::new();
    };
    members
        .iter()
        .filter(|member| {
            !deleting(member)
                && member
                    .metadata
                    .labels
                    .as_ref()
                    .and_then(|labels| labels.get(MEMBER_POOL_LABEL))
                    == Some(&hash)
                && member
                    .metadata
                    .owner_references
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .filter(|owner| owner.controller == Some(true))
                    .map(|owner| {
                        (
                            owner.api_version.as_str(),
                            owner.kind.as_str(),
                            owner.uid.as_str(),
                        )
                    })
                    .eq([(EXTENSIONS_API_VERSION, "SandboxWarmPool", pool_uid)])
        })
        .collect()
}

/// The live pool with its replica count set to zero and nothing else changed.
fn with_zero_replicas(pool: &DynamicObject) -> Option<Value> {
    let mut body = serde_json::to_value(pool).ok()?;
    body.as_object_mut()?.remove("status");
    body["spec"]["replicas"] = Value::from(0);
    Some(body)
}

/// Decide one legacy drain pass:
///
/// - Any leftover `SandboxWarmPool` with non-zero replicas is scaled to zero
///   first so the controller stops refilling before members are deleted.
/// - Unclaimed members of zero-replica pools are deleted with UID and
///   resourceVersion preconditions, capped at [`MAX_MEMBER_DELETES_PER_PASS`].
/// - Empty pools with no `SandboxClaim` naming them are deleted, followed by
///   any `SandboxTemplate` no longer named by a pool, claim, or live `Sandbox`.
pub fn plan_legacy_drain(
    templates: &BTreeMap<String, DynamicObject>,
    pools: &BTreeMap<String, DynamicObject>,
    members: &[DynamicObject],
    referenced_pools: &BTreeSet<String>,
    template_users: &BTreeSet<String>,
) -> Vec<DrainWrite> {
    let mut scales = Vec::new();
    let mut deletes = Vec::new();
    let mut removals = Vec::new();
    let mut removed_pools: BTreeSet<&str> = BTreeSet::new();

    for (name, pool) in pools {
        if !is_warm_pool_name(name)
            || !has_pool_labels(pool.metadata.labels.as_ref())
            || deleting(pool)
        {
            continue;
        }
        let live_replicas = pool
            .data
            .pointer("/spec/replicas")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if live_replicas != 0 {
            if let Some(body) = with_zero_replicas(pool) {
                scales.push(DrainWrite::ScalePoolZero {
                    name: name.clone(),
                    body,
                });
            }
            continue;
        }
        let owned = owned_members(name, pool, members);
        if !owned.is_empty() {
            for member in owned {
                if let (Some(member_name), Some((uid, resource_version))) =
                    (member.metadata.name.clone(), uid_and_version(member))
                {
                    deletes.push(DrainWrite::DeleteMember {
                        pool: name.clone(),
                        name: member_name,
                        uid,
                        resource_version,
                    });
                }
            }
            continue;
        }
        if !referenced_pools.contains(name)
            && let Some((uid, resource_version)) = uid_and_version(pool)
        {
            removals.push(DrainWrite::DeletePool {
                name: name.clone(),
                uid,
                resource_version,
            });
            removed_pools.insert(name.as_str());
        }
    }

    for (name, template) in templates {
        if !is_warm_pool_name(name)
            || !has_pool_labels(template.metadata.labels.as_ref())
            || deleting(template)
        {
            continue;
        }
        let still_named = pools.iter().any(|(pool_name, pool)| {
            !removed_pools.contains(pool_name.as_str())
                && (pool_name == name
                    || pool
                        .data
                        .pointer("/spec/sandboxTemplateRef/name")
                        .and_then(Value::as_str)
                        == Some(name.as_str()))
        });
        let claimed = referenced_pools.contains(name);
        let in_use = template_users.contains(&sandbox_name_hash(name));
        if !still_named
            && !claimed
            && !in_use
            && let Some((uid, resource_version)) = uid_and_version(template)
        {
            removals.push(DrainWrite::DeleteTemplate {
                name: name.clone(),
                uid,
                resource_version,
            });
        }
    }

    deletes.truncate(MAX_MEMBER_DELETES_PER_PASS);
    let mut writes = scales;
    writes.extend(deletes);
    writes.extend(removals);
    writes
}

#[cfg(test)]
#[path = "plan_tests.rs"]
mod tests;
