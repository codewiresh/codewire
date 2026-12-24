//! Fleet & Node Health view models and `GetClusterCapacity` Connect client
//! adapter for `/admin/fleet/`.
//!
//! Combines `AdminService.GetClusterCapacity` (Kubernetes node capacity,
//! Prometheus reserved/used CPU & RAM, per-node sandbox and warm-pool counts,
//! and shape fit headroom) with structured slots for host telemetry (#8552 /
//! #8569: NVMe disk/IO/wear, PSI, TAP eBPF drops, throttled/quarantined VMs)
//! and subsystem health (warm pool, canaries, Cilium/egress). Any metric not
//! yet reported by the backend renders as `—`, never a fabricated zero.

use axum::http::HeaderValue;
use codewire_admin_proto::codewire::admin::v1::{
    GetClusterCapacityRequest, GetClusterCapacityResponse, NodeCapacity,
};
use connectrpc::ConnectError;

use super::admin_client;
use crate::state::AppState;

const MIB: f64 = 1024.0 * 1024.0;
const GIB: f64 = 1024.0 * MIB;

/// High-level summary for `/admin/fleet/`.
#[derive(Clone, Debug)]
pub struct FleetHealthView {
    pub overall_status: &'static str,
    pub overall_tone: &'static str,
    pub freshness: String,
    pub prometheus_configured: bool,
    pub prometheus_degraded: bool,
    pub attention_items: Vec<String>,
    pub total_running_vms: i64,
    pub total_hibernated_vms: Option<i64>,
    pub total_warm_ready: i64,
    pub total_nodes: usize,
    pub ready_nodes: usize,
    pub unplaced_sandboxes: i64,
    pub fleet_cpu_used_pct: Option<u8>,
    pub fleet_cpu_used_label: String,
    pub fleet_cpu_overcommit: String,
    pub fleet_cpu_tone: &'static str,
    pub fleet_ram_used_pct: Option<u8>,
    pub fleet_ram_used_label: String,
    pub fleet_ram_overcommit: String,
    pub fleet_ram_tone: &'static str,
    pub headroom_summary: String,
    pub subsystems: Vec<SubsystemCardView>,
    pub nodes: Vec<FleetNodeRowView>,
    pub grafana_url: Option<String>,
}

/// One card in the 4-column subsystem health strip.
#[derive(Clone, Debug)]
pub struct SubsystemCardView {
    pub title: &'static str,
    pub status: String,
    pub tone: &'static str,
    pub facts: Vec<(&'static str, String)>,
}

/// One node row in the Fleet & Node Health matrix.
#[derive(Clone, Debug)]
pub struct FleetNodeRowView {
    pub name: String,
    pub status_label: &'static str,
    pub status_tone: &'static str,
    pub row_state: &'static str,
    pub tags: Vec<String>,
    pub running_vms: i64,
    pub hibernated_vms: String,
    pub warm_vms: i64,
    pub vm_cap_label: String,
    pub cpu_pct: Option<u8>,
    pub cpu_pct_label: String,
    pub cpu_detail: String,
    pub cpu_tone: &'static str,
    pub ram_pct: Option<u8>,
    pub ram_pct_label: String,
    pub ram_detail: String,
    pub ram_tone: &'static str,
    pub nvme_primary: String,
    pub nvme_detail: String,
    pub nvme_tone: &'static str,
    pub psi_cpu: String,
    pub psi_cpu_tone: &'static str,
    pub psi_mem: String,
    pub psi_mem_tone: &'static str,
    pub psi_io: String,
    pub psi_io_tone: &'static str,
    pub headroom_primary: String,
    pub headroom_detail: String,
}

/// Fetch live cluster capacity from `AdminService.GetClusterCapacity` and
/// project it into the `/admin/fleet/` view model.
pub async fn fleet_health(
    state: &AppState,
    cookie: HeaderValue,
) -> Result<FleetHealthView, ConnectError> {
    let response = admin_client(state, cookie)
        .get_cluster_capacity(GetClusterCapacityRequest::default())
        .await?
        .into_owned();
    Ok(project_capacity(response))
}

/// Project a `GetClusterCapacityResponse` into a `FleetHealthView`.
/// Separated from transport so unit tests and fixtures can exercise every
/// nominal, degraded, and empty state directly.
pub fn project_capacity(response: GetClusterCapacityResponse) -> FleetHealthView {
    let total_nodes = response.nodes.len();
    let ready_nodes = response.nodes.iter().filter(|n| n.schedulable).count();
    let total_running_vms: i64 = response.nodes.iter().map(|n| n.sandboxes).sum();
    let total_warm_ready: i64 = response.nodes.iter().map(|n| n.idle_warm_members).sum();
    let unplaced_sandboxes = response.unplaced_sandboxes;

    let total_alloc_cpu_m: i64 = response
        .nodes
        .iter()
        .map(|n| n.allocatable_cpu_millicores)
        .sum();
    let total_alloc_ram_b: i64 = response
        .nodes
        .iter()
        .map(|n| n.allocatable_memory_bytes)
        .sum();

    let any_used = response.nodes.iter().any(|n| n.used.is_set());
    let any_reserved = response.nodes.iter().any(|n| n.reserved.is_set());
    let prometheus_degraded =
        !response.prometheus_configured || (total_nodes > 0 && !any_used && !any_reserved);

    let total_used_cpu_m: i64 = response
        .nodes
        .iter()
        .filter_map(|n| n.used.as_option().map(|u| u.cpu_millicores))
        .sum();
    let total_reserved_cpu_m: i64 = response
        .nodes
        .iter()
        .filter_map(|n| n.reserved.as_option().map(|r| r.cpu_millicores))
        .sum();
    let total_used_ram_b: i64 = response
        .nodes
        .iter()
        .filter_map(|n| n.used.as_option().map(|u| u.memory_bytes))
        .sum();
    let total_reserved_ram_b: i64 = response
        .nodes
        .iter()
        .filter_map(|n| n.reserved.as_option().map(|r| r.memory_bytes))
        .sum();

    let fleet_cpu_used_pct = if any_used && total_alloc_cpu_m > 0 {
        Some(pct(total_used_cpu_m as f64, total_alloc_cpu_m as f64))
    } else {
        None
    };
    let fleet_ram_used_pct = if any_used && total_alloc_ram_b > 0 {
        Some(pct(total_used_ram_b as f64, total_alloc_ram_b as f64))
    } else {
        None
    };

    let fleet_cpu_used_label = fleet_cpu_used_pct
        .map(|p| format!("{p}%"))
        .unwrap_or_else(|| "—".to_owned());
    let fleet_ram_used_label = fleet_ram_used_pct
        .map(|p| format!("{p}%"))
        .unwrap_or_else(|| "—".to_owned());

    let fleet_cpu_overcommit = if any_reserved && total_alloc_cpu_m > 0 {
        let ratio = total_reserved_cpu_m as f64 / total_alloc_cpu_m as f64;
        format!(
            "{:.1} / {:.0} vCPU · {:.2}× res",
            total_used_cpu_m as f64 / 1000.0,
            total_alloc_cpu_m as f64 / 1000.0,
            ratio
        )
    } else if total_alloc_cpu_m > 0 {
        format!("{:.0} vCPU allocatable", total_alloc_cpu_m as f64 / 1000.0)
    } else {
        "No CPU capacity reported".to_owned()
    };

    let fleet_ram_overcommit = if any_reserved && total_alloc_ram_b > 0 {
        let ratio = total_reserved_ram_b as f64 / total_alloc_ram_b as f64;
        format!(
            "{:.0} / {:.0} GiB · {:.2}× res",
            total_used_ram_b as f64 / GIB,
            total_alloc_ram_b as f64 / GIB,
            ratio
        )
    } else if total_alloc_ram_b > 0 {
        format!("{:.0} GiB allocatable", total_alloc_ram_b as f64 / GIB)
    } else {
        "No memory capacity reported".to_owned()
    };

    let default_fits: Option<i64> = sum_shape_fits(&response.nodes, "default");
    let large_fits: Option<i64> = sum_shape_fits(&response.nodes, "large");
    let headroom_summary = match (default_fits, large_fits) {
        (Some(d), Some(l)) => format!("+{d} default · +{l} large"),
        _ => "—".to_owned(),
    };

    let subsystems_raw = response.subsystems.as_option();

    let mut attention_items = Vec::new();
    if unplaced_sandboxes > 0 {
        attention_items.push(format!(
            "{unplaced_sandboxes} sandbox(es) waiting for node placement."
        ));
    }
    let unschedulable = total_nodes.saturating_sub(ready_nodes);
    if unschedulable > 0 {
        attention_items.push(format!(
            "{unschedulable} of {total_nodes} runtime node(s) currently unschedulable or draining."
        ));
    }
    if let Some(sub) = subsystems_raw {
        if let (Some(r), Some(d)) = (
            sub.networkpolicy_canary_ready,
            sub.networkpolicy_canary_desired,
        ) && r < d
        {
            attention_items.push(format!(
                "NetworkPolicy canary degraded: {r}/{d} nodes ready."
            ));
        }
        if let (Some(r), Some(t)) = (
            sub.sandbox_floor_canary_ready,
            sub.sandbox_floor_canary_total,
        ) && r < t
        {
            attention_items.push(format!(
                "Sandbox floor canary degraded: {r}/{t} pods ready."
            ));
        }
    }
    for node in &response.nodes {
        if let Some(t) = node.telemetry.as_option()
            && t.psi_cpu_waiting_pct.is_some_and(|p| p >= 10.0)
        {
            attention_items.push(format!(
                "{}: elevated CPU PSI ({:.1}%).",
                node.name,
                t.psi_cpu_waiting_pct.unwrap_or(0.0)
            ));
        }
    }
    if !response.prometheus_configured {
        attention_items.push(
            "Cluster Prometheus URL is not configured; live usage, overcommit, and headroom are unavailable."
                .to_owned(),
        );
    } else if prometheus_degraded {
        attention_items.push(
            "Prometheus metrics did not answer in time; showing Kubernetes node inventory only."
                .to_owned(),
        );
    }

    let (overall_status, overall_tone) =
        if unplaced_sandboxes > 0 || (total_nodes > 0 && ready_nodes == 0) {
            ("Attention needed", "danger")
        } else if !attention_items.is_empty()
            || fleet_cpu_used_pct.is_some_and(|p| p >= 85)
            || fleet_ram_used_pct.is_some_and(|p| p >= 85)
        {
            ("Degraded", "warning")
        } else if total_nodes == 0 {
            ("No nodes", "neutral")
        } else {
            ("All systems nominal", "success")
        };

    let wp_hit_rate = subsystems_raw
        .and_then(|s| s.warm_pool_hit_rate_pct)
        .map(|v| format!("{v:.1}%"))
        .unwrap_or_else(|| "—".to_owned());
    let wp_ctrl = subsystems_raw
        .and_then(|s| s.warm_pool_controller_ready)
        .map(|ready| if ready { "Ready" } else { "Not ready" }.to_owned())
        .unwrap_or_else(|| "—".to_owned());
    let wp_healthy = total_warm_ready > 0
        && subsystems_raw
            .and_then(|s| s.warm_pool_controller_ready)
            .unwrap_or(true);

    let (np_label, np_ok) = match (
        subsystems_raw.and_then(|s| s.networkpolicy_canary_ready),
        subsystems_raw.and_then(|s| s.networkpolicy_canary_desired),
        subsystems_raw.and_then(|s| s.networkpolicy_canary_age_seconds),
    ) {
        (Some(r), Some(d), Some(age)) => (format!("{r}/{d} · {}s ago", age), r >= d && age <= 1800),
        (Some(r), Some(d), None) => (format!("{r}/{d} nodes"), r >= d),
        _ => ("—".to_owned(), true),
    };
    let (floor_label, floor_ok) = match (
        subsystems_raw.and_then(|s| s.sandbox_floor_canary_ready),
        subsystems_raw.and_then(|s| s.sandbox_floor_canary_total),
    ) {
        (Some(r), Some(t)) => (format!("{r}/{t} Ready"), r >= t && t > 0),
        _ => ("—".to_owned(), true),
    };
    let any_canary = np_label != "—" || floor_label != "—";
    let (canary_status, canary_tone) = if !any_canary {
        ("No data".to_owned(), "neutral")
    } else if np_ok && floor_ok {
        ("Passing".to_owned(), "success")
    } else {
        ("Degraded".to_owned(), "danger")
    };

    let cilium_drops_val = subsystems_raw.and_then(|s| s.cilium_drops_per_second);
    let cilium_bpf_val = subsystems_raw.and_then(|s| s.cilium_bpf_map_pressure_pct);
    let tap_drops_val = subsystems_raw.and_then(|s| s.tap_ebpf_drops_5m);
    let (cilium_status, cilium_tone) = match (cilium_drops_val, cilium_bpf_val) {
        (None, None) => ("No data".to_owned(), "neutral"),
        (_, Some(bpf)) if bpf >= 80.0 => ("BPF high".to_owned(), "danger"),
        (Some(d), _) if d >= 50.0 => ("Elevated".to_owned(), "warning"),
        _ => ("Nominal".to_owned(), "success"),
    };

    let subsystems = vec![
        SubsystemCardView {
            title: "Warm pool",
            status: if wp_healthy {
                "Healthy".to_owned()
            } else {
                "Attention".to_owned()
            },
            tone: if wp_healthy { "success" } else { "warning" },
            facts: vec![
                ("Idle standby", total_warm_ready.to_string()),
                ("Hit rate (1h)", wp_hit_rate),
                ("Controller", wp_ctrl),
            ],
        },
        SubsystemCardView {
            title: "Canaries",
            status: canary_status,
            tone: canary_tone,
            facts: vec![("NetworkPolicy", np_label), ("Sandbox floor", floor_label)],
        },
        SubsystemCardView {
            title: "Cilium & Egress",
            status: cilium_status,
            tone: cilium_tone,
            facts: vec![
                (
                    "Cilium drops/s",
                    cilium_drops_val
                        .map(|v| format!("{v:.1} /s"))
                        .unwrap_or_else(|| "—".to_owned()),
                ),
                (
                    "BPF map pressure",
                    cilium_bpf_val
                        .map(|v| format!("{v:.0}%"))
                        .unwrap_or_else(|| "—".to_owned()),
                ),
                (
                    "TAP eBPF drops (5m)",
                    tap_drops_val
                        .map(|v| format!("{v:.0}"))
                        .unwrap_or_else(|| "—".to_owned()),
                ),
            ],
        },
        SubsystemCardView {
            title: "Scheduling & Capacity",
            status: if unplaced_sandboxes > 0 {
                format!("{unplaced_sandboxes} unplaced")
            } else {
                "Clear".to_owned()
            },
            tone: if unplaced_sandboxes > 0 {
                "danger"
            } else {
                "success"
            },
            facts: vec![
                ("Unplaced VMs", unplaced_sandboxes.to_string()),
                (
                    "Stopped (non-hib)",
                    response
                        .stopped_sandboxes
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "—".to_owned()),
                ),
                ("Cluster headroom", headroom_summary.clone()),
            ],
        },
    ];

    let nodes = response.nodes.iter().map(project_node).collect();

    FleetHealthView {
        overall_status,
        overall_tone,
        freshness: "Live snapshot".to_owned(),
        prometheus_configured: response.prometheus_configured,
        prometheus_degraded,
        attention_items,
        total_running_vms,
        total_hibernated_vms: response.hibernated_sandboxes,
        total_warm_ready,
        total_nodes,
        ready_nodes,
        unplaced_sandboxes,
        fleet_cpu_used_pct,
        fleet_cpu_used_label,
        fleet_cpu_overcommit,
        fleet_cpu_tone: util_tone(fleet_cpu_used_pct),
        fleet_ram_used_pct,
        fleet_ram_used_label,
        fleet_ram_overcommit,
        fleet_ram_tone: util_tone(fleet_ram_used_pct),
        headroom_summary,
        subsystems,
        nodes,
        grafana_url: None,
    }
}

fn project_node(node: &NodeCapacity) -> FleetNodeRowView {
    let cpu_pct = node
        .used
        .as_option()
        .filter(|_| node.allocatable_cpu_millicores > 0)
        .map(|u| {
            pct(
                u.cpu_millicores as f64,
                node.allocatable_cpu_millicores as f64,
            )
        });
    let ram_pct = node
        .used
        .as_option()
        .filter(|_| node.allocatable_memory_bytes > 0)
        .map(|u| pct(u.memory_bytes as f64, node.allocatable_memory_bytes as f64));

    let cpu_overcommit = node
        .reserved
        .as_option()
        .filter(|_| node.allocatable_cpu_millicores > 0)
        .map(|r| {
            format!(
                "{:.2}×",
                r.cpu_millicores as f64 / node.allocatable_cpu_millicores as f64
            )
        });
    let ram_overcommit = node
        .reserved
        .as_option()
        .filter(|_| node.allocatable_memory_bytes > 0)
        .map(|r| {
            format!(
                "{:.2}×",
                r.memory_bytes as f64 / node.allocatable_memory_bytes as f64
            )
        });

    let cpu_detail = match (node.used.as_option(), cpu_overcommit) {
        (Some(u), Some(oc)) => format!(
            "{:.1} / {:.0}c · {oc}",
            u.cpu_millicores as f64 / 1000.0,
            node.allocatable_cpu_millicores as f64 / 1000.0
        ),
        (Some(u), None) => format!(
            "{:.1} / {:.0}c",
            u.cpu_millicores as f64 / 1000.0,
            node.allocatable_cpu_millicores as f64 / 1000.0
        ),
        (None, _) => format!(
            "{:.0}c alloc",
            node.allocatable_cpu_millicores as f64 / 1000.0
        ),
    };

    let ram_detail = match (node.used.as_option(), ram_overcommit) {
        (Some(u), Some(oc)) => format!(
            "{:.0} / {:.0} GiB · {oc}",
            u.memory_bytes as f64 / GIB,
            node.allocatable_memory_bytes as f64 / GIB
        ),
        (Some(u), None) => format!(
            "{:.0} / {:.0} GiB",
            u.memory_bytes as f64 / GIB,
            node.allocatable_memory_bytes as f64 / GIB
        ),
        (None, _) => format!(
            "{:.0} GiB alloc",
            node.allocatable_memory_bytes as f64 / GIB
        ),
    };

    let default_fit = node.fits.iter().find(|f| f.shape == "default");
    let large_fit = node.fits.iter().find(|f| f.shape == "large");
    let (headroom_primary, headroom_detail) = match (default_fit, large_fit) {
        (Some(d), Some(l)) => match (d.more, l.more) {
            (Some(dm), Some(lm)) => (
                format!("+{dm} def · +{lm} lg"),
                if d.limit.is_empty() {
                    "—".to_owned()
                } else {
                    format!("limit: {}", d.limit)
                },
            ),
            _ => ("—".to_owned(), "no reservations".to_owned()),
        },
        _ => ("—".to_owned(), "—".to_owned()),
    };

    let (status_label, status_tone, row_state) = if !node.schedulable {
        ("Cordoned", "warning", "degraded")
    } else if cpu_pct.is_some_and(|p| p >= 90) || ram_pct.is_some_and(|p| p >= 90) {
        ("Hot", "danger", "critical")
    } else if cpu_pct.is_some_and(|p| p >= 75) || ram_pct.is_some_and(|p| p >= 75) {
        ("Elevated", "warning", "degraded")
    } else {
        ("Ready", "success", "nominal")
    };

    let pods_used = node
        .reserved
        .as_option()
        .map(|r| format!("{} / {} pods", r.pods, node.allocatable_pods))
        .unwrap_or_else(|| format!("max {} pods", node.allocatable_pods));

    let telemetry = node.telemetry.as_option();
    let (nvme_primary, nvme_detail, nvme_tone) = match telemetry {
        Some(t) => {
            let disk = t.nvme_disk_used_pct.map(|v| format!("{v:.0}%"));
            let io = t.nvme_io_mbps.map(|v| format!("{v:.0} MB/s"));
            let primary = match (disk, io) {
                (Some(d), Some(i)) => format!("{d} · {i}"),
                (Some(d), None) => d,
                (None, Some(i)) => i,
                (None, None) => "—".to_owned(),
            };
            let q = t
                .nvme_queue_depth
                .map(|v| format!("q={v:.1}"))
                .unwrap_or_else(|| "q=—".to_owned());
            let wear = t
                .nvme_wear_pct
                .map(|v| format!("Wear {v:.0}%"))
                .unwrap_or_else(|| "Wear —".to_owned());
            let tone = if t.nvme_disk_used_pct.is_some_and(|v| v >= 85.0)
                || t.nvme_wear_pct.is_some_and(|v| v >= 80.0)
            {
                "danger"
            } else if t.nvme_disk_used_pct.is_some_and(|v| v >= 70.0)
                || t.nvme_queue_depth.is_some_and(|v| v >= 5.0)
            {
                "warning"
            } else if primary == "—" {
                "muted"
            } else {
                "success"
            };
            (primary, format!("{q} · {wear}"), tone)
        }
        None => ("—".to_owned(), "No telemetry".to_owned(), "muted"),
    };

    let format_psi = |val: Option<f64>| -> (String, &'static str) {
        match val {
            Some(v) if v >= 15.0 => (format!("{v:.1}%"), "danger"),
            Some(v) if v >= 5.0 => (format!("{v:.1}%"), "warning"),
            Some(v) => (format!("{v:.1}%"), "muted"),
            None => ("—".to_owned(), "muted"),
        }
    };
    let (psi_cpu, psi_cpu_tone) = format_psi(telemetry.and_then(|t| t.psi_cpu_waiting_pct));
    let (psi_mem, psi_mem_tone) = format_psi(telemetry.and_then(|t| t.psi_memory_waiting_pct));
    let (psi_io, psi_io_tone) = format_psi(telemetry.and_then(|t| t.psi_io_waiting_pct));

    let tags = if node.capabilities.is_empty() {
        vec!["runtime".to_owned()]
    } else {
        node.capabilities.clone()
    };

    FleetNodeRowView {
        name: node.name.clone(),
        status_label,
        status_tone,
        row_state,
        tags,
        running_vms: node.sandboxes,
        hibernated_vms: "—".to_owned(),
        warm_vms: node.idle_warm_members,
        vm_cap_label: pods_used,
        cpu_pct,
        cpu_pct_label: cpu_pct
            .map(|p| format!("{p}%"))
            .unwrap_or_else(|| "—".to_owned()),
        cpu_detail,
        cpu_tone: util_tone(cpu_pct),
        ram_pct,
        ram_pct_label: ram_pct
            .map(|p| format!("{p}%"))
            .unwrap_or_else(|| "—".to_owned()),
        ram_detail,
        ram_tone: util_tone(ram_pct),
        nvme_primary,
        nvme_detail,
        nvme_tone,
        psi_cpu,
        psi_cpu_tone,
        psi_mem,
        psi_mem_tone,
        psi_io,
        psi_io_tone,
        headroom_primary,
        headroom_detail,
    }
}

fn sum_shape_fits(nodes: &[NodeCapacity], shape: &str) -> Option<i64> {
    let mut sum = 0_i64;
    let mut any = false;
    for node in nodes {
        if let Some(fit) = node.fits.iter().find(|f| f.shape == shape)
            && let Some(more) = fit.more
        {
            sum += more;
            any = true;
        }
    }
    any.then_some(sum)
}

fn pct(part: f64, total: f64) -> u8 {
    if total <= 0.0 {
        return 0;
    }
    ((part / total) * 100.0).round().clamp(0.0, 100.0) as u8
}

fn util_tone(pct: Option<u8>) -> &'static str {
    match pct {
        Some(p) if p >= 85 => "danger",
        Some(p) if p >= 70 => "warning",
        Some(_) => "success",
        None => "muted",
    }
}

#[cfg(test)]
mod tests {
    use codewire_admin_proto::codewire::admin::v1::{
        NodeReservedCapacity, NodeUsedCapacity, ShapeFit,
    };

    use super::*;

    #[test]
    fn projects_nominal_fleet_and_detects_degraded_node() {
        let resp = GetClusterCapacityResponse {
            nodes: vec![
                NodeCapacity {
                    name: "cw-prod-metal-01".into(),
                    schedulable: true,
                    allocatable_cpu_millicores: 64_000,
                    allocatable_memory_bytes: (256.0 * GIB) as i64,
                    allocatable_pods: 110,
                    reserved: Some(NodeReservedCapacity {
                        cpu_millicores: 92_000,
                        memory_bytes: (200.0 * GIB) as i64,
                        pods: 28,
                        ..Default::default()
                    })
                    .into(),
                    used: Some(NodeUsedCapacity {
                        cpu_millicores: 32_000,
                        memory_bytes: (128.0 * GIB) as i64,
                        ..Default::default()
                    })
                    .into(),
                    sandboxes: 14,
                    idle_warm_members: 4,
                    fits: vec![
                        ShapeFit {
                            shape: "default".into(),
                            more: Some(6),
                            limit: "memory".into(),
                            ..Default::default()
                        },
                        ShapeFit {
                            shape: "large".into(),
                            more: Some(3),
                            limit: "memory".into(),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                NodeCapacity {
                    name: "cw-prod-metal-02".into(),
                    schedulable: false,
                    allocatable_cpu_millicores: 64_000,
                    allocatable_memory_bytes: (256.0 * GIB) as i64,
                    allocatable_pods: 110,
                    sandboxes: 2,
                    idle_warm_members: 0,
                    ..Default::default()
                },
            ],
            unplaced_sandboxes: 0,
            prometheus_configured: true,
            ..Default::default()
        };

        let view = project_capacity(resp);
        assert_eq!(view.total_nodes, 2);
        assert_eq!(view.ready_nodes, 1);
        assert_eq!(view.total_running_vms, 16);
        assert_eq!(view.total_warm_ready, 4);
        assert_eq!(view.overall_status, "Degraded");
        assert_eq!(view.overall_tone, "warning");
        assert_eq!(view.nodes[0].status_label, "Ready");
        assert_eq!(view.nodes[0].cpu_pct, Some(50));
        assert_eq!(view.nodes[0].ram_pct, Some(50));
        assert_eq!(view.nodes[1].status_label, "Cordoned");
        assert_eq!(view.nodes[1].cpu_pct_label, "—");
    }
}
