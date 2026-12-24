//! What each runtime node has reserved and used, and how many more sandboxes of
//! each shape fit, for the global admin capacity view (#3635).
//!
//! Reservations and usage come from the cluster's own Prometheus, the one source
//! that sees every Pod on a node without a cluster-wide Pod read. It is optional
//! and may be slow or down, so its reads are bounded, and a number it can't give
//! is absent: never zero, and never a count of what fits.

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::Context;
use codewire_server_core::{AppError, AppResult};
use futures::StreamExt;
use k8s_openapi::api::core::v1::{Node, Pod, Toleration};
use kube::Api;
use kube::api::ListParams;
use prometheus::{IntGaugeVec, Opts, register_int_gauge_vec};
use serde_json::Value;
use sqlx::Row;

use crate::runtime::kubernetes::warm_pools::{
    ClassOverheads, Reservation, member_reservation, node_unfit, pod_overhead, quantity_millis,
    quantity_units, read_runtime_classes, selector_of,
};
use crate::sandbox::warm_pool::{MEMBER_POOL_LABEL, WorkspaceShape};
use crate::worker::create::render_configured_warm_pool;

use super::ApiState;

/// How long the whole read may take, so a slow Prometheus can't hold the page.
const PROMETHEUS_TIMEOUT: Duration = Duration::from_secs(3);
/// How long the Kubernetes reads may take.
const KUBERNETES_TIMEOUT: Duration = Duration::from_secs(5);
/// One answer's size limit. These queries return a few series per node.
const PROMETHEUS_RESPONSE_LIMIT: usize = 1024 * 1024;

/// The product's shapes people choose, by name. The disk doesn't affect what a
/// shape reserves on the node.
const SHAPES: [(&str, i64, i64); 4] = [
    ("small", 1000, 4096),
    ("default", 2000, 8192),
    ("large", 4000, 16384),
    ("xlarge", 8000, 32768),
];
const SHAPE_DISK_GIB: i64 = 80;

/// A Pod the scheduler still counts. The node comes from the series themselves,
/// so a Pod not yet placed reserves nothing, as for the scheduler.
const LIVE_PODS: &str =
    r#"max by (namespace, pod, uid) (kube_pod_status_phase{phase=~"Pending|Running"}) == 1"#;

fn requests_query() -> String {
    format!(
        r#"sum by (node, resource) (kube_pod_container_resource_requests{{resource=~"cpu|memory"}} * on (namespace, pod, uid) group_left () ({LIVE_PODS}))"#
    )
}

fn overhead_query(metric: &str) -> String {
    format!(
        "sum by (node) ({metric} * on (namespace, pod, uid) group_left (node) (kube_pod_info * on (namespace, pod, uid) group_left () ({LIVE_PODS})))"
    )
}

fn pods_query() -> String {
    format!(
        "count by (node) (kube_pod_info * on (namespace, pod, uid) group_left () ({LIVE_PODS}))"
    )
}

const REQUESTS_AT_QUERY: &str = "max by (node) (timestamp(kube_pod_info))";
const USED_CPU_QUERY: &str = r#"sum by (nodename) ((1 - rate(node_cpu_seconds_total{mode="idle"}[2m])) * on (instance) group_left (nodename) node_uname_info)"#;
const USED_MEMORY_QUERY: &str = "(node_memory_MemTotal_bytes - node_memory_MemAvailable_bytes) * on (instance) group_left (nodename) node_uname_info";
const USED_AT_QUERY: &str = "timestamp(node_memory_MemAvailable_bytes) * on (instance) group_left (nodename) node_uname_info";

// Per-node PSI & NVMe storage queries (bounded, optional).
const PSI_CPU_QUERY: &str = r#"100 * rate(node_pressure_cpu_waiting_seconds_total[5m]) * on (instance) group_left (nodename) node_uname_info"#;
const PSI_MEM_QUERY: &str = r#"100 * rate(node_pressure_memory_waiting_seconds_total[5m]) * on (instance) group_left (nodename) node_uname_info"#;
const PSI_IO_QUERY: &str = r#"100 * rate(node_pressure_io_waiting_seconds_total[5m]) * on (instance) group_left (nodename) node_uname_info"#;
const NVME_DISK_USED_PCT_QUERY: &str = r#"100 * (1 - node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"}) * on (instance) group_left (nodename) node_uname_info"#;
const NVME_IO_MBPS_QUERY: &str = r#"(sum by (instance) (rate(node_disk_read_bytes_total{device=~"nvme[0-9]+n[0-9]+"}[2m]) + rate(node_disk_written_bytes_total{device=~"nvme[0-9]+n[0-9]+"}[2m])) / 1e6) * on (instance) group_left (nodename) node_uname_info"#;
const NVME_QUEUE_DEPTH_QUERY: &str = r#"sum by (instance) (rate(node_disk_io_time_weighted_seconds_total{device=~"nvme[0-9]+n[0-9]+"}[2m])) * on (instance) group_left (nodename) node_uname_info"#;
const NVME_WEAR_PCT_QUERY: &str = r#"max by (instance) (smartmon_percentage_used) * on (instance) group_left (nodename) node_uname_info"#;

// Cluster-wide subsystem health queries (bounded, optional).
const WARM_POOL_HIT_RATE_QUERY: &str = r#"100 * sum(increase(codewire_warm_pool_routes_total{route="pool"}[1h])) / sum(increase(codewire_warm_pool_routes_total[1h]))"#;
const WARM_POOL_CONTROLLER_READY_QUERY: &str = r#"max(codewire_warm_pool_controller_ready)"#;
const NETPOL_CANARY_READY_QUERY: &str = r#"max(kube_daemonset_status_number_ready{namespace="networkpolicy-canary",daemonset="networkpolicy-canary"})"#;
const NETPOL_CANARY_DESIRED_QUERY: &str = r#"max(kube_daemonset_status_desired_number_scheduled{namespace="networkpolicy-canary",daemonset="networkpolicy-canary"})"#;
const NETPOL_CANARY_AGE_QUERY: &str = r#"time() - max(kube_cronjob_status_last_successful_time{namespace="networkpolicy-canary",cronjob="networkpolicy-canary-prober"})"#;
const FLOOR_CANARY_READY_QUERY: &str =
    r#"sum(kube_pod_status_ready{namespace="sandbox-floor-canary",condition="true"})"#;
const FLOOR_CANARY_TOTAL_QUERY: &str = r#"count(kube_pod_info{namespace="sandbox-floor-canary"})"#;
const CILIUM_DROPS_RATE_QUERY: &str = r#"sum(rate(cilium_drop_count_total[5m]))"#;
const CILIUM_BPF_PRESSURE_QUERY: &str = r#"100 * max(cilium_bpf_map_pressure)"#;
const TAP_EBPF_DROPS_5M_QUERY: &str = r#"sum(increase(metal_worker_tap_drops_total[5m]))"#;

/// Low-cardinality gauge of sandbox counts by lifecycle state (`running`,
/// `hibernated`, `stopped`, `creating`), refreshed on capacity reads so
/// Grafana's VM & Node Health dashboard can graph DB-backed states alongside
/// Prometheus host metrics.
static SANDBOXES_BY_STATE: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    register_int_gauge_vec!(
        Opts::new(
            "codewire_sandboxes_by_state",
            "Current number of Codewire sandboxes in the orchestration database by lifecycle state"
        ),
        &["state"]
    )
    .expect("register codewire_sandboxes_by_state gauge")
});

/// What the scheduler counts on one node, and when it was read.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct NodeReserved {
    pub cpu_millicores: i64,
    pub memory_bytes: i64,
    pub pods: i64,
    pub unix_seconds: i64,
}

/// What one node is really using, and when it was read.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct NodeUsed {
    pub cpu_millicores: i64,
    pub memory_bytes: i64,
    pub unix_seconds: i64,
}

/// How many more of one shape fit on a node. `more` is absent when the node's
/// reservations aren't known; then the limit is empty too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShapeFit {
    pub shape: &'static str,
    pub more: Option<i64>,
    pub limit: &'static str,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct NodeHealthTelemetry {
    pub psi_cpu_waiting_pct: Option<f64>,
    pub psi_memory_waiting_pct: Option<f64>,
    pub psi_io_waiting_pct: Option<f64>,
    pub nvme_disk_used_pct: Option<f64>,
    pub nvme_io_mbps: Option<f64>,
    pub nvme_queue_depth: Option<f64>,
    pub nvme_wear_pct: Option<f64>,
}

impl NodeHealthTelemetry {
    pub fn is_empty(&self) -> bool {
        self.psi_cpu_waiting_pct.is_none()
            && self.psi_memory_waiting_pct.is_none()
            && self.psi_io_waiting_pct.is_none()
            && self.nvme_disk_used_pct.is_none()
            && self.nvme_io_mbps.is_none()
            && self.nvme_queue_depth.is_none()
            && self.nvme_wear_pct.is_none()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct FleetSubsystemHealth {
    pub warm_pool_hit_rate_pct: Option<f64>,
    pub warm_pool_controller_ready: Option<bool>,
    pub networkpolicy_canary_ready: Option<i64>,
    pub networkpolicy_canary_desired: Option<i64>,
    pub networkpolicy_canary_age_seconds: Option<i64>,
    pub sandbox_floor_canary_ready: Option<i64>,
    pub sandbox_floor_canary_total: Option<i64>,
    pub cilium_drops_per_second: Option<f64>,
    pub cilium_bpf_map_pressure_pct: Option<f64>,
    pub tap_ebpf_drops_5m: Option<f64>,
}

impl FleetSubsystemHealth {
    pub fn is_empty(&self) -> bool {
        self.warm_pool_hit_rate_pct.is_none()
            && self.warm_pool_controller_ready.is_none()
            && self.networkpolicy_canary_ready.is_none()
            && self.networkpolicy_canary_desired.is_none()
            && self.networkpolicy_canary_age_seconds.is_none()
            && self.sandbox_floor_canary_ready.is_none()
            && self.sandbox_floor_canary_total.is_none()
            && self.cilium_drops_per_second.is_none()
            && self.cilium_bpf_map_pressure_pct.is_none()
            && self.tap_ebpf_drops_5m.is_none()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NodeCapacity {
    pub name: String,
    pub schedulable: bool,
    pub allocatable_cpu_millicores: i64,
    pub allocatable_memory_bytes: i64,
    pub allocatable_pods: i64,
    pub reserved: Option<NodeReserved>,
    pub used: Option<NodeUsed>,
    pub sandboxes: i64,
    pub idle_warm_members: i64,
    pub fits: Vec<ShapeFit>,
    pub telemetry: Option<NodeHealthTelemetry>,
    pub capabilities: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClusterCapacity {
    pub nodes: Vec<NodeCapacity>,
    /// Sandbox Pods no node has taken yet.
    pub unplaced_sandboxes: i64,
    /// Whether this deployment names a Prometheus at all.
    pub prometheus_configured: bool,
    /// Hibernated sandboxes in the database ready to resume.
    pub hibernated_sandboxes: Option<i64>,
    /// Non-hibernated stopped sandboxes in the database.
    pub stopped_sandboxes: Option<i64>,
    /// Cluster-wide subsystem health from Prometheus.
    pub subsystems: Option<FleetSubsystemHealth>,
}

/// One instant query's vector, as (labels, value). A failed query, or any value
/// that isn't a finite number, fails the whole answer.
async fn instant_query(
    client: &reqwest::Client,
    base: &str,
    query: &str,
) -> anyhow::Result<Vec<(HashMap<String, String>, f64)>> {
    let response = client
        .get(format!("{base}/api/v1/query"))
        .query(&[("query", query)])
        .send()
        .await?
        .error_for_status()?;
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        anyhow::ensure!(
            body.len() + chunk.len() <= PROMETHEUS_RESPONSE_LIMIT,
            "Prometheus answer over {PROMETHEUS_RESPONSE_LIMIT} bytes"
        );
        body.extend_from_slice(&chunk);
    }
    let answer: Value = serde_json::from_slice(&body)?;
    anyhow::ensure!(
        answer["status"] == "success" && answer["data"]["resultType"] == "vector",
        "Prometheus answered without a vector"
    );
    answer["data"]["result"]
        .as_array()
        .context("Prometheus answered without a result")?
        .iter()
        .map(|series| {
            let labels = serde_json::from_value(series["metric"].clone())?;
            let value: f64 = series["value"][1]
                .as_str()
                .context("Prometheus series without a value")?
                .parse()?;
            anyhow::ensure!(value.is_finite(), "Prometheus value is not a number");
            Ok((labels, value))
        })
        .collect()
}

fn by_label(series: &[(HashMap<String, String>, f64)], label: &str) -> BTreeMap<String, f64> {
    series
        .iter()
        .filter_map(|(labels, value)| Some((labels.get(label)?.clone(), *value)))
        .filter(|(name, _)| !name.is_empty())
        .collect()
}

async fn read_reserved(
    client: &reqwest::Client,
    base: &str,
) -> anyhow::Result<BTreeMap<String, NodeReserved>> {
    let requests = requests_query();
    let pods = pods_query();
    let overhead_cpu = overhead_query("kube_pod_overhead_cpu_cores");
    let overhead_memory = overhead_query("kube_pod_overhead_memory_bytes");
    let (requests, overhead_cpu, overhead_memory, pods, read_at) = tokio::try_join!(
        instant_query(client, base, &requests),
        instant_query(client, base, &overhead_cpu),
        instant_query(client, base, &overhead_memory),
        instant_query(client, base, &pods),
        instant_query(client, base, REQUESTS_AT_QUERY),
    )?;
    let requested = |resource: &str| -> BTreeMap<String, f64> {
        let series: Vec<_> = requests
            .iter()
            .filter(|(labels, _)| labels.get("resource").map(String::as_str) == Some(resource))
            .cloned()
            .collect();
        by_label(&series, "node")
    };
    let (cpu, memory) = (requested("cpu"), requested("memory"));
    let (overhead_cpu, overhead_memory) = (
        by_label(&overhead_cpu, "node"),
        by_label(&overhead_memory, "node"),
    );
    let pods = by_label(&pods, "node");
    // A node missing any of these wasn't read. No Pod overhead is a real answer.
    Ok(by_label(&read_at, "node")
        .into_iter()
        .filter_map(|(node, at)| {
            let reserved = NodeReserved {
                cpu_millicores: ((cpu.get(&node)? + overhead_cpu.get(&node).unwrap_or(&0.0))
                    * 1000.0)
                    .ceil() as i64,
                memory_bytes: (memory.get(&node)? + overhead_memory.get(&node).unwrap_or(&0.0))
                    .ceil() as i64,
                pods: *pods.get(&node)? as i64,
                unix_seconds: at as i64,
            };
            Some((node, reserved))
        })
        .collect())
}

async fn read_used(
    client: &reqwest::Client,
    base: &str,
) -> anyhow::Result<BTreeMap<String, NodeUsed>> {
    let (cpu, memory, read_at) = tokio::try_join!(
        instant_query(client, base, USED_CPU_QUERY),
        instant_query(client, base, USED_MEMORY_QUERY),
        instant_query(client, base, USED_AT_QUERY),
    )?;
    let (cpu, memory) = (by_label(&cpu, "nodename"), by_label(&memory, "nodename"));
    Ok(by_label(&read_at, "nodename")
        .into_iter()
        .filter_map(|(node, at)| {
            let used = NodeUsed {
                cpu_millicores: (cpu.get(&node)? * 1000.0).round() as i64,
                memory_bytes: *memory.get(&node)? as i64,
                unix_seconds: at as i64,
            };
            Some((node, used))
        })
        .collect())
}

fn settle<T>(
    family: &'static str,
    result: Result<anyhow::Result<BTreeMap<String, T>>, tokio::time::error::Elapsed>,
) -> BTreeMap<String, T> {
    match result {
        Ok(Ok(nodes)) => nodes,
        Ok(Err(error)) => {
            tracing::warn!(family, error = %format!("{error:#}"), "capacity: Prometheus read failed");
            BTreeMap::new()
        }
        Err(_) => {
            tracing::warn!(family, "capacity: Prometheus read timed out");
            BTreeMap::new()
        }
    }
}

async fn optional_by_nodename(
    client: &reqwest::Client,
    base: &str,
    query: &str,
) -> BTreeMap<String, f64> {
    match instant_query(client, base, query).await {
        Ok(series) => by_label(&series, "nodename"),
        Err(_) => BTreeMap::new(),
    }
}

async fn optional_scalar(client: &reqwest::Client, base: &str, query: &str) -> Option<f64> {
    let series = instant_query(client, base, query).await.ok()?;
    series.first().map(|(_, v)| *v).filter(|v| v.is_finite())
}

async fn read_node_telemetry(
    client: &reqwest::Client,
    base: &str,
) -> BTreeMap<String, NodeHealthTelemetry> {
    let (psi_cpu, psi_mem, psi_io, disk_pct, io_mbps, queue_depth, wear_pct) = tokio::join!(
        optional_by_nodename(client, base, PSI_CPU_QUERY),
        optional_by_nodename(client, base, PSI_MEM_QUERY),
        optional_by_nodename(client, base, PSI_IO_QUERY),
        optional_by_nodename(client, base, NVME_DISK_USED_PCT_QUERY),
        optional_by_nodename(client, base, NVME_IO_MBPS_QUERY),
        optional_by_nodename(client, base, NVME_QUEUE_DEPTH_QUERY),
        optional_by_nodename(client, base, NVME_WEAR_PCT_QUERY),
    );
    let mut out: BTreeMap<String, NodeHealthTelemetry> = BTreeMap::new();
    for (k, v) in psi_cpu {
        out.entry(k).or_default().psi_cpu_waiting_pct = Some(v);
    }
    for (k, v) in psi_mem {
        out.entry(k).or_default().psi_memory_waiting_pct = Some(v);
    }
    for (k, v) in psi_io {
        out.entry(k).or_default().psi_io_waiting_pct = Some(v);
    }
    for (k, v) in disk_pct {
        out.entry(k).or_default().nvme_disk_used_pct = Some(v);
    }
    for (k, v) in io_mbps {
        out.entry(k).or_default().nvme_io_mbps = Some(v);
    }
    for (k, v) in queue_depth {
        out.entry(k).or_default().nvme_queue_depth = Some(v);
    }
    for (k, v) in wear_pct {
        out.entry(k).or_default().nvme_wear_pct = Some(v);
    }
    out
}

async fn read_subsystem_health(client: &reqwest::Client, base: &str) -> FleetSubsystemHealth {
    let (
        hit_rate,
        ctrl_ready,
        np_ready,
        np_desired,
        np_age,
        floor_ready,
        floor_total,
        cilium_drops,
        cilium_bpf,
        tap_drops,
    ) = tokio::join!(
        optional_scalar(client, base, WARM_POOL_HIT_RATE_QUERY),
        optional_scalar(client, base, WARM_POOL_CONTROLLER_READY_QUERY),
        optional_scalar(client, base, NETPOL_CANARY_READY_QUERY),
        optional_scalar(client, base, NETPOL_CANARY_DESIRED_QUERY),
        optional_scalar(client, base, NETPOL_CANARY_AGE_QUERY),
        optional_scalar(client, base, FLOOR_CANARY_READY_QUERY),
        optional_scalar(client, base, FLOOR_CANARY_TOTAL_QUERY),
        optional_scalar(client, base, CILIUM_DROPS_RATE_QUERY),
        optional_scalar(client, base, CILIUM_BPF_PRESSURE_QUERY),
        optional_scalar(client, base, TAP_EBPF_DROPS_5M_QUERY),
    );
    FleetSubsystemHealth {
        warm_pool_hit_rate_pct: hit_rate,
        warm_pool_controller_ready: ctrl_ready.map(|v| v >= 1.0),
        networkpolicy_canary_ready: np_ready.map(|v| v.round() as i64),
        networkpolicy_canary_desired: np_desired.map(|v| v.round() as i64),
        networkpolicy_canary_age_seconds: np_age.map(|v| v.round().max(0.0) as i64),
        sandbox_floor_canary_ready: floor_ready.map(|v| v.round() as i64),
        sandbox_floor_canary_total: floor_total.map(|v| v.round() as i64),
        cilium_drops_per_second: cilium_drops,
        cilium_bpf_map_pressure_pct: cilium_bpf,
        tap_ebpf_drops_5m: tap_drops,
    }
}

struct PrometheusRead {
    reserved: BTreeMap<String, NodeReserved>,
    used: BTreeMap<String, NodeUsed>,
    telemetry: BTreeMap<String, NodeHealthTelemetry>,
    subsystems: Option<FleetSubsystemHealth>,
}

/// Each family alone within `timeout`. One failing leaves the other's numbers;
/// a failure says "not available" on the page and in the log, never a number.
async fn read_prometheus_all(
    client: &reqwest::Client,
    base: &str,
    timeout: Duration,
) -> PrometheusRead {
    if base.is_empty() {
        return PrometheusRead {
            reserved: BTreeMap::new(),
            used: BTreeMap::new(),
            telemetry: BTreeMap::new(),
            subsystems: None,
        };
    }
    let (reserved, used, telemetry, subsystems) = tokio::join!(
        tokio::time::timeout(timeout, read_reserved(client, base)),
        tokio::time::timeout(timeout, read_used(client, base)),
        tokio::time::timeout(timeout, read_node_telemetry(client, base)),
        tokio::time::timeout(timeout, read_subsystem_health(client, base)),
    );
    let subsystems = subsystems.ok().filter(|s| !s.is_empty());
    PrometheusRead {
        reserved: settle("reserved", reserved),
        used: settle("used", used),
        telemetry: telemetry.unwrap_or_default(),
        subsystems,
    }
}

#[cfg(test)]
async fn read_prometheus(
    client: &reqwest::Client,
    base: &str,
    timeout: Duration,
) -> (BTreeMap<String, NodeReserved>, BTreeMap<String, NodeUsed>) {
    let read = read_prometheus_all(client, base, timeout).await;
    (read.reserved, read.used)
}

#[derive(Clone, Copy, Debug, Default)]
struct DbSandboxStates {
    running: i64,
    hibernated: i64,
    stopped: i64,
    creating: i64,
}

async fn read_db_sandbox_states(pool: &sqlx::PgPool) -> Option<DbSandboxStates> {
    let row = sqlx::query(
        r#"SELECT
               COUNT(*) FILTER (WHERE state = 'running') AS running,
               COUNT(*) FILTER (WHERE state = 'stopped' AND hibernated_at IS NOT NULL) AS hibernated,
               COUNT(*) FILTER (WHERE state = 'stopped' AND hibernated_at IS NULL) AS stopped,
               COUNT(*) FILTER (WHERE state = 'creating') AS creating
           FROM environments
           WHERE state <> 'deleted'"#,
    )
    .fetch_one(pool)
    .await
    .inspect_err(|error| {
        tracing::warn!(error = %error, "capacity: DB sandbox state count failed");
    })
    .ok()?;
    let counts = DbSandboxStates {
        running: row.try_get("running").unwrap_or(0),
        hibernated: row.try_get("hibernated").unwrap_or(0),
        stopped: row.try_get("stopped").unwrap_or(0),
        creating: row.try_get("creating").unwrap_or(0),
    };
    SANDBOXES_BY_STATE
        .with_label_values(&["running"])
        .set(counts.running);
    SANDBOXES_BY_STATE
        .with_label_values(&["hibernated"])
        .set(counts.hibernated);
    SANDBOXES_BY_STATE
        .with_label_values(&["stopped"])
        .set(counts.stopped);
    SANDBOXES_BY_STATE
        .with_label_values(&["creating"])
        .set(counts.creating);
    Some(counts)
}

fn node_capabilities(node: &Node) -> Vec<String> {
    let Some(labels) = node.metadata.labels.as_ref() else {
        return Vec::new();
    };
    let mut caps = Vec::new();
    if labels
        .get("codewire.sh/metal-worker")
        .or_else(|| labels.get("codewire.sh/runtime"))
        .is_some_and(|v| v == "true" || v == "metal-v2" || v == "metal")
    {
        caps.push("metal-v2".to_owned());
    }
    if labels
        .get("codewire.sh/sev-snp")
        .or_else(|| labels.get("amd.com/sev-snp"))
        .is_some_and(|v| v == "true")
    {
        caps.push("SEV-SNP".to_owned());
    }
    if labels.get("codewire.sh/uffd").is_some_and(|v| v == "true") {
        caps.push("UFFD".to_owned());
    }
    caps
}

/// Each shape's reservation at the live ratio and overhead, the way the warm
/// pool reconciler counts a member. A shape that can't be rendered has none.
fn shape_reservations(
    state: &ApiState,
    overheads: &ClassOverheads,
) -> Vec<(&'static str, Option<Reservation>)> {
    SHAPES
        .iter()
        .map(|(name, cpu_millicores, memory_mib)| {
            let shape = WorkspaceShape {
                cpu_millicores: *cpu_millicores,
                memory_mib: *memory_mib,
                disk_gib: SHAPE_DISK_GIB,
            };
            let reservation = render_configured_warm_pool(&state.sandbox_cfg, shape)
                .inspect_err(|error| {
                    tracing::warn!(shape = name, error = %format!("{error:#}"), "capacity: shape not rendered");
                })
                .ok()
                .and_then(|objects| {
                    let pod_spec = &objects.template["spec"]["podTemplate"]["spec"];
                    member_reservation(pod_spec, pod_overhead(pod_spec, overheads)?)
                });
            (*name, reservation)
        })
        .collect()
}

/// How many more of a shape fit, by the scheduler's arithmetic: the smallest of
/// free CPU, free memory and free Pod slots, each over what one reserves.
fn shape_fit(
    shape: &'static str,
    node: (i64, i64, i64),
    reserved: Option<NodeReserved>,
    schedulable: bool,
    each: Option<Reservation>,
) -> ShapeFit {
    let (Some(reserved), Some(each)) = (reserved, each) else {
        return ShapeFit {
            shape,
            more: None,
            limit: "",
        };
    };
    if !schedulable {
        return ShapeFit {
            shape,
            more: Some(0),
            limit: "node",
        };
    }
    if each.cpu_millis <= 0 || each.memory_bytes <= 0 {
        return ShapeFit {
            shape,
            more: None,
            limit: "",
        };
    }
    let (cpu, memory, pods) = node;
    let by_cpu = (i128::from(cpu - reserved.cpu_millicores) / each.cpu_millis).max(0) as i64;
    let by_memory = (i128::from(memory - reserved.memory_bytes) / each.memory_bytes).max(0) as i64;
    let by_pods = (pods - reserved.pods).max(0);
    let more = by_cpu.min(by_memory).min(by_pods);
    let limit = if more == by_cpu {
        "cpu"
    } else if more == by_memory {
        "memory"
    } else {
        "pods"
    };
    ShapeFit {
        shape,
        more: Some(more),
        limit,
    }
}

/// A node's allocatable CPU (millicores), memory (bytes) and Pod slots.
fn allocatable(node: &Node) -> Option<(i64, i64, i64)> {
    let values = node.status.as_ref()?.allocatable.as_ref()?;
    Some((
        i64::try_from(quantity_millis(&values.get("cpu")?.0)?).ok()?,
        i64::try_from(quantity_units(&values.get("memory")?.0)?).ok()?,
        i64::try_from(quantity_units(&values.get("pods")?.0)?).ok()?,
    ))
}

/// Sandbox Pods by node, as (sandboxes, idle warm members), and the unplaced.
fn count_sandbox_pods(pods: &[Pod]) -> (BTreeMap<String, (i64, i64)>, i64) {
    let mut by_node: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    let mut unplaced = 0;
    for pod in pods {
        let phase = pod
            .status
            .as_ref()
            .and_then(|status| status.phase.as_deref());
        if !matches!(phase, Some("Pending" | "Running")) {
            continue;
        }
        let idle = pod
            .metadata
            .labels
            .as_ref()
            .is_some_and(|labels| labels.contains_key(MEMBER_POOL_LABEL));
        match pod.spec.as_ref().and_then(|spec| spec.node_name.clone()) {
            Some(node) => {
                let counts = by_node.entry(node).or_default();
                if idle {
                    counts.1 += 1;
                } else {
                    counts.0 += 1;
                }
            }
            None if !idle => unplaced += 1,
            None => {}
        }
    }
    (by_node, unplaced)
}

struct ClusterRead {
    nodes: Vec<Node>,
    pods: Vec<Pod>,
    overheads: ClassOverheads,
    tolerations: Vec<Toleration>,
}

async fn read_cluster(state: &ApiState, kube: &kube::Client) -> anyhow::Result<ClusterRead> {
    let cfg = &state.sandbox_cfg;
    // The RuntimeClasses the shapes render say where sandboxes go and what
    // each shape's tier adds.
    let mut tolerations = None;
    let mut classes: Vec<String> = Vec::new();
    for (_, cpu_millicores, memory_mib) in SHAPES {
        let template = render_configured_warm_pool(
            cfg,
            WorkspaceShape {
                cpu_millicores,
                memory_mib,
                disk_gib: SHAPE_DISK_GIB,
            },
        )?
        .template;
        let pod_spec = &template["spec"]["podTemplate"]["spec"];
        tolerations.get_or_insert_with(|| {
            serde_json::from_value(pod_spec["tolerations"].clone()).unwrap_or_default()
        });
        if let Some(class) = pod_spec["runtimeClassName"].as_str()
            && !class.is_empty()
            && !classes.iter().any(|known| known == class)
        {
            classes.push(class.to_owned());
        }
    }
    let tolerations = tolerations.unwrap_or_default();
    let names: Vec<&str> = classes.iter().map(String::as_str).collect();
    let (overheads, selector) = read_runtime_classes(kube, &names).await?;
    let node_api = Api::<Node>::all(kube.clone());
    let pod_api = Api::<Pod>::namespaced(kube.clone(), &cfg.sandbox_namespace);
    let node_params = ListParams::default().labels(&selector_of(&selector));
    let pod_params = ListParams::default();
    let (nodes, pods) = tokio::try_join!(node_api.list(&node_params), pod_api.list(&pod_params))?;
    Ok(ClusterRead {
        nodes: nodes.items,
        pods: pods.items,
        overheads,
        tolerations,
    })
}

fn assemble(
    read: &ClusterRead,
    shapes: &[(&'static str, Option<Reservation>)],
    reserved: &BTreeMap<String, NodeReserved>,
    used: &BTreeMap<String, NodeUsed>,
    prometheus_configured: bool,
) -> ClusterCapacity {
    let (sandboxes, unplaced_sandboxes) = count_sandbox_pods(&read.pods);
    let mut nodes: Vec<NodeCapacity> = read
        .nodes
        .iter()
        .filter_map(|node| {
            let name = node.metadata.name.clone()?;
            let totals = allocatable(node)?;
            let schedulable = !node_unfit(Some(node), &read.tolerations);
            let node_reserved = reserved.get(&name).copied();
            let (cpu, memory, pods) = totals;
            let (node_sandboxes, idle_warm_members) =
                sandboxes.get(&name).copied().unwrap_or_default();
            Some(NodeCapacity {
                schedulable,
                allocatable_cpu_millicores: cpu,
                allocatable_memory_bytes: memory,
                allocatable_pods: pods,
                reserved: node_reserved,
                used: used.get(&name).copied(),
                sandboxes: node_sandboxes,
                idle_warm_members,
                fits: shapes
                    .iter()
                    .map(|(shape, each)| {
                        shape_fit(shape, totals, node_reserved, schedulable, *each)
                    })
                    .collect(),
                telemetry: None,
                capabilities: node_capabilities(node),
                name,
            })
        })
        .collect();
    nodes.sort_by(|left, right| left.name.cmp(&right.name));
    ClusterCapacity {
        nodes,
        unplaced_sandboxes,
        prometheus_configured,
        hibernated_sandboxes: None,
        stopped_sandboxes: None,
        subsystems: None,
    }
}

/// The capacity view's read: bounded and read-only.
pub async fn cluster_capacity_core(state: &ApiState) -> AppResult<ClusterCapacity> {
    let Some(kube) = state.kube.as_ref() else {
        return Err(AppError::ServiceUnavailable(
            "no sandbox cluster is configured".into(),
        ));
    };
    let base = state.sandbox_cfg.capacity_prometheus_url.as_str();
    let (cluster, prom, db_states) = tokio::join!(
        tokio::time::timeout(KUBERNETES_TIMEOUT, read_cluster(state, kube)),
        read_prometheus_all(&state.http_client, base, PROMETHEUS_TIMEOUT),
        read_db_sandbox_states(&state.pool),
    );
    let read = cluster
        .map_err(|_| AppError::Upstream("the cluster did not answer in time".into()))?
        .map_err(|error| {
            tracing::warn!(error = %format!("{error:#}"), "capacity: cluster read failed");
            AppError::Upstream("the cluster could not be read".into())
        })?;
    let shapes = shape_reservations(state, &read.overheads);
    let mut capacity = assemble(&read, &shapes, &prom.reserved, &prom.used, !base.is_empty());
    for node in &mut capacity.nodes {
        if let Some(t) = prom.telemetry.get(&node.name).copied()
            && !t.is_empty()
        {
            node.telemetry = Some(t);
        }
    }
    if let Some(states) = db_states {
        capacity.hibernated_sandboxes = Some(states.hibernated);
        capacity.stopped_sandboxes = Some(states.stopped);
    }
    capacity.subsystems = prom.subsystems;
    Ok(capacity)
}

#[cfg(test)]
#[path = "capacity_tests.rs"]
mod tests;
