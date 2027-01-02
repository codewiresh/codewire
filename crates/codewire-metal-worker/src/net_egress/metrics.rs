//! Prometheus metrics for per-VM TC network egress shaping.

use prometheus::{Encoder as _, IntCounterVec, IntGauge, Opts, Registry, TextEncoder};

use super::{
    NET_EGRESS_ALLOCATED_MBPS_METRIC, NET_EGRESS_KERNEL_QDISCS_METRIC,
    NET_EGRESS_OPERATIONS_METRIC, NET_EGRESS_SHAPED_VMS_METRIC,
};
use crate::error::WorkerError;

/// Prometheus metrics for per-VM TC network egress shaping.
#[derive(Debug)]
pub struct NetworkEgressMetrics {
    registry: Registry,
    shaped_vms: IntGauge,
    kernel_qdiscs: IntGauge,
    allocated_mbps: IntGauge,
    operations_total: IntCounterVec,
}

impl NetworkEgressMetrics {
    pub fn new() -> Result<Self, WorkerError> {
        let registry = Registry::new();
        let shaped_vms = IntGauge::new(
            NET_EGRESS_SHAPED_VMS_METRIC,
            "Active VMs with per-VM network egress shaping policies tracked on this worker.",
        )
        .map_err(|err| WorkerError::Netns(format!("create net egress shaped_vms metric: {err}")))?;
        let kernel_qdiscs = IntGauge::new(
            NET_EGRESS_KERNEL_QDISCS_METRIC,
            "Active VMs with live kernel TC tbf+fq_codel egress qdiscs installed on TAP interfaces.",
        )
        .map_err(|err| {
            WorkerError::Netns(format!("create net egress kernel_qdiscs metric: {err}"))
        })?;
        let allocated_mbps = IntGauge::new(
            NET_EGRESS_ALLOCATED_MBPS_METRIC,
            "Sum of active per-VM network egress rate caps (Mbps) on this worker.",
        )
        .map_err(|err| {
            WorkerError::Netns(format!("create net egress allocated_mbps metric: {err}"))
        })?;
        let operations_total = IntCounterVec::new(
            Opts::new(
                NET_EGRESS_OPERATIONS_METRIC,
                "Total per-VM network egress TC shaping operations by op and result.",
            ),
            &["op", "result"],
        )
        .map_err(|err| WorkerError::Netns(format!("create net egress operations metric: {err}")))?;

        registry
            .register(Box::new(shaped_vms.clone()))
            .map_err(|err| WorkerError::Netns(format!("register shaped_vms metric: {err}")))?;
        registry
            .register(Box::new(kernel_qdiscs.clone()))
            .map_err(|err| WorkerError::Netns(format!("register kernel_qdiscs metric: {err}")))?;
        registry
            .register(Box::new(allocated_mbps.clone()))
            .map_err(|err| WorkerError::Netns(format!("register allocated_mbps metric: {err}")))?;
        registry
            .register(Box::new(operations_total.clone()))
            .map_err(|err| {
                WorkerError::Netns(format!("register operations_total metric: {err}"))
            })?;

        Ok(Self {
            registry,
            shaped_vms,
            kernel_qdiscs,
            allocated_mbps,
            operations_total,
        })
    }

    pub fn record_op(&self, op: &'static str, ok: bool) {
        let result = if ok { "ok" } else { "error" };
        self.operations_total.with_label_values(&[op, result]).inc();
    }

    pub fn record_op_unsupported(&self, op: &'static str) {
        self.operations_total
            .with_label_values(&[op, "unsupported"])
            .inc();
    }

    pub fn set_gauges(&self, shaped_vms: usize, kernel_qdiscs: usize, allocated_mbps: u64) {
        self.shaped_vms
            .set(i64::try_from(shaped_vms).unwrap_or(i64::MAX));
        self.kernel_qdiscs
            .set(i64::try_from(kernel_qdiscs).unwrap_or(i64::MAX));
        self.allocated_mbps
            .set(i64::try_from(allocated_mbps).unwrap_or(i64::MAX));
    }

    pub fn render_prometheus(&self) -> Result<String, WorkerError> {
        let encoder = TextEncoder::new();
        let metric_families = self.registry.gather();
        let mut buf = Vec::new();
        encoder
            .encode(&metric_families, &mut buf)
            .map_err(|err| WorkerError::Netns(format!("encode net egress metrics: {err}")))?;
        String::from_utf8(buf)
            .map_err(|err| WorkerError::Netns(format!("utf8 net egress metrics: {err}")))
    }
}
