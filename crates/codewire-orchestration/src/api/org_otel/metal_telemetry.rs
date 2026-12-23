//! Bridges host-measured `metal-v2` VM telemetry snapshots (#8552) into
//! organization-level OTLP/HTTP export (`#7761`).

use codewire_orchestration_core::runtime::metal::VmTelemetrySnapshot;

use super::exporter::{OrgOtelBatchItem, OrgOtelExportHandle};
use super::otlp_wire::{
    AnyValue, Gauge, KeyValue, Metric, NumberDataPoint, any_value, metric, number_data_point,
};

fn str_attr(key: &str, value: impl Into<String>) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(value.into())),
        }),
    }
}

fn bool_attr(key: &str, value: bool) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(any_value::Value::BoolValue(value)),
        }),
    }
}

fn gauge_int(
    name: &str,
    description: &str,
    unit: &str,
    time_unix_nano: u64,
    attributes: &[KeyValue],
    value: i64,
) -> OrgOtelBatchItem {
    let item = Metric {
        name: name.to_owned(),
        description: description.to_owned(),
        unit: unit.to_owned(),
        data: Some(metric::Data::Gauge(Gauge {
            data_points: vec![NumberDataPoint {
                attributes: attributes.to_vec(),
                start_time_unix_nano: 0,
                time_unix_nano,
                value: Some(number_data_point::Value::AsInt(value)),
            }],
        })),
    };
    let approx_bytes = prost::Message::encoded_len(&item);
    OrgOtelBatchItem::Metric { item, approx_bytes }
}

fn gauge_double(
    name: &str,
    description: &str,
    unit: &str,
    time_unix_nano: u64,
    attributes: &[KeyValue],
    value: f64,
) -> OrgOtelBatchItem {
    let item = Metric {
        name: name.to_owned(),
        description: description.to_owned(),
        unit: unit.to_owned(),
        data: Some(metric::Data::Gauge(Gauge {
            data_points: vec![NumberDataPoint {
                attributes: attributes.to_vec(),
                start_time_unix_nano: 0,
                time_unix_nano,
                value: Some(number_data_point::Value::AsDouble(value)),
            }],
        })),
    };
    let approx_bytes = prost::Message::encoded_len(&item);
    OrgOtelBatchItem::Metric { item, approx_bytes }
}

fn sat_i64(val: u64) -> i64 {
    i64::try_from(val).unwrap_or(i64::MAX)
}

/// Convert one host-measured [`VmTelemetrySnapshot`] into OTLP metric batch
/// items tagged with `codewire.telemetry.source = "host_enforced"`.
pub fn vm_telemetry_to_otel_metrics(snapshot: &VmTelemetrySnapshot) -> Vec<OrgOtelBatchItem> {
    let ts_ns = u64::try_from(snapshot.collected_at.unix_timestamp_nanos().max(0)).unwrap_or(0);
    let attrs = vec![
        str_attr("sandbox.id", &snapshot.vm_id),
        str_attr("environment.id", &snapshot.environment_id),
        str_attr("host.name", &snapshot.node_name),
        str_attr("codewire.telemetry.source", "host_enforced"),
        bool_attr("codewire.sandbox.confidential", snapshot.confidential),
    ];

    vec![
        gauge_int(
            "codewire.sandbox.cpu.usage_usec",
            "Host-measured cgroup v2 CPU usage in microseconds",
            "us",
            ts_ns,
            &attrs,
            sat_i64(snapshot.cgroup.cpu.usage_usec),
        ),
        gauge_int(
            "codewire.sandbox.cpu.throttled_usec",
            "Host-measured cgroup v2 CPU throttled duration in microseconds",
            "us",
            ts_ns,
            &attrs,
            sat_i64(snapshot.cgroup.cpu.throttled_usec),
        ),
        gauge_int(
            "codewire.sandbox.memory.current_bytes",
            "Host-measured cgroup v2 current memory usage in bytes",
            "By",
            ts_ns,
            &attrs,
            sat_i64(snapshot.cgroup.memory_current_bytes),
        ),
        gauge_int(
            "codewire.sandbox.pids.current",
            "Host-measured cgroup v2 active process/thread count",
            "{process}",
            ts_ns,
            &attrs,
            i64::from(snapshot.cgroup.pids_current),
        ),
        gauge_double(
            "codewire.sandbox.psi.cpu.some_avg10",
            "Host-measured cgroup v2 CPU PSI some avg10 percentage",
            "%",
            ts_ns,
            &attrs,
            snapshot.cgroup.cpu_pressure.some.avg10,
        ),
        gauge_double(
            "codewire.sandbox.psi.memory.some_avg10",
            "Host-measured cgroup v2 memory PSI some avg10 percentage",
            "%",
            ts_ns,
            &attrs,
            snapshot.cgroup.memory_pressure.some.avg10,
        ),
        gauge_double(
            "codewire.sandbox.psi.io.some_avg10",
            "Host-measured cgroup v2 IO PSI some avg10 percentage",
            "%",
            ts_ns,
            &attrs,
            snapshot.cgroup.io_pressure.some.avg10,
        ),
        gauge_int(
            "codewire.sandbox.net.rx_bytes",
            "Host-measured Cloud Hypervisor virtio-net received bytes",
            "By",
            ts_ns,
            &attrs,
            sat_i64(snapshot.counters.net_rx_bytes),
        ),
        gauge_int(
            "codewire.sandbox.net.tx_bytes",
            "Host-measured Cloud Hypervisor virtio-net transmitted bytes",
            "By",
            ts_ns,
            &attrs,
            sat_i64(snapshot.counters.net_tx_bytes),
        ),
        gauge_int(
            "codewire.sandbox.block.read_bytes",
            "Host-measured Cloud Hypervisor virtio-block read bytes",
            "By",
            ts_ns,
            &attrs,
            sat_i64(snapshot.counters.block_read_bytes),
        ),
        gauge_int(
            "codewire.sandbox.block.write_bytes",
            "Host-measured Cloud Hypervisor virtio-block written bytes",
            "By",
            ts_ns,
            &attrs,
            sat_i64(snapshot.counters.block_write_bytes),
        ),
        gauge_int(
            "codewire.sandbox.tap.drops_total",
            "Host-enforced TAP eBPF dropped packet count",
            "{packet}",
            ts_ns,
            &attrs,
            sat_i64(snapshot.tap_drops_total),
        ),
        gauge_int(
            "codewire.sandbox.containment.throttled",
            "Whether host CPU throttling containment is active (0 or 1)",
            "1",
            ts_ns,
            &attrs,
            i64::from(snapshot.throttled),
        ),
        gauge_int(
            "codewire.sandbox.containment.quarantined",
            "Whether host quarantine containment is active (0 or 1)",
            "1",
            ts_ns,
            &attrs,
            i64::from(snapshot.quarantined),
        ),
    ]
}

/// Non-blockingly enqueue all host-measured metrics from `snapshot` into an
/// organization's OTLP export handle (`#7761`), returning the count enqueued.
pub fn enqueue_vm_telemetry_to_org_otel(
    handle: &OrgOtelExportHandle,
    snapshot: &VmTelemetrySnapshot,
) -> usize {
    let mut enqueued = 0;
    for item in vm_telemetry_to_otel_metrics(snapshot) {
        if handle.try_enqueue(item) {
            enqueued += 1;
        }
    }
    enqueued
}

#[cfg(test)]
mod tests {
    use codewire_orchestration_core::runtime::metal::{
        CgroupCpuStat, CgroupIoStat, CgroupVmStats, MetalVmPhase, PsiPressure, PsiWindow,
        VmCounters,
    };
    use prost::Message as _;
    use time::OffsetDateTime;

    use super::*;
    use crate::api::org_otel::otlp_wire::{
        ExportMetricsServiceRequest, OtelResourceContext, encode_metrics_batch,
    };

    #[test]
    fn encodes_host_vm_telemetry_into_valid_otlp_metrics_batch() {
        let snapshot = VmTelemetrySnapshot {
            vm_id: "sandbox-env-1".to_owned(),
            environment_id: "env-1".to_owned(),
            organization_id: "org-1".to_owned(),
            node_name: "metal-node-1".to_owned(),
            phase: MetalVmPhase::Running,
            confidential: true,
            collected_at: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_700_000_000),
            cpu_quota_us: 200_000,
            cpu_period_us: 100_000,
            baseline_cpu_quota_us: 200_000,
            memory_max_bytes: 2 * 1024 * 1024 * 1024,
            cgroup: CgroupVmStats {
                cpu: CgroupCpuStat {
                    usage_usec: 1_500_000,
                    throttled_usec: 12_000,
                    ..Default::default()
                },
                memory_current_bytes: 512 * 1024 * 1024,
                pids_current: 18,
                io: CgroupIoStat::default(),
                cpu_pressure: PsiPressure {
                    some: PsiWindow {
                        avg10: 4.5,
                        ..Default::default()
                    },
                    full: PsiWindow::default(),
                },
                memory_pressure: PsiPressure::default(),
                io_pressure: PsiPressure::default(),
            },
            counters: VmCounters {
                net_rx_bytes: 4096,
                net_tx_bytes: 8192,
                block_read_bytes: 16_384,
                block_write_bytes: 32_768,
                ..Default::default()
            },
            tap_drops_total: 7,
            throttled: true,
            throttled_cpu_percent: Some(25),
            quarantined: false,
        };

        let items = vm_telemetry_to_otel_metrics(&snapshot);
        assert_eq!(items.len(), 14);
        let metrics: Vec<Metric> = items
            .into_iter()
            .map(|item| match item {
                OrgOtelBatchItem::Metric { item, .. } => item,
                _ => panic!("expected metric item"),
            })
            .collect();

        let encoded = encode_metrics_batch(
            &OtelResourceContext {
                org_id: "org-1".to_owned(),
                org_slug: "acme".to_owned(),
                deployment_env: "prod".to_owned(),
            },
            metrics,
        );
        let decoded = ExportMetricsServiceRequest::decode(encoded.as_slice()).unwrap();
        let exported = &decoded.resource_metrics[0].scope_metrics[0].metrics;
        assert_eq!(exported.len(), 14);
        assert_eq!(exported[0].name, "codewire.sandbox.cpu.usage_usec");
        assert_eq!(exported[11].name, "codewire.sandbox.tap.drops_total");
        assert_eq!(exported[12].name, "codewire.sandbox.containment.throttled");
    }
}
