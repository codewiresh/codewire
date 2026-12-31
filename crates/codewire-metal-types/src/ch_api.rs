//! Cloud Hypervisor counter wire types.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::error::WorkerError;

/// Aggregated device counters parsed from Cloud Hypervisor
/// `GET /api/v1/vm.counters` (virtio-net RX/TX and virtio-block read/write).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmCounters {
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub net_rx_frames: u64,
    pub net_tx_frames: u64,
    pub block_read_bytes: u64,
    pub block_write_bytes: u64,
    pub block_read_ops: u64,
    pub block_write_ops: u64,
}

/// Per-device counter entry from Cloud Hypervisor `GET /api/v1/vm.counters`.
///
/// Cloud Hypervisor includes non-numeric metadata fields such as
/// `"device_type": "block"` / `"device_type": "net"` alongside numeric
/// counters and latency fields, so unknown fields must be ignored.
#[derive(Default, Deserialize)]
struct ChDeviceCounters {
    #[serde(default)]
    rx_bytes: u64,
    #[serde(default)]
    tx_bytes: u64,
    #[serde(default)]
    rx_frames: u64,
    #[serde(default)]
    tx_frames: u64,
    #[serde(default)]
    read_bytes: u64,
    #[serde(default)]
    write_bytes: u64,
    #[serde(default)]
    read_ops: u64,
    #[serde(default)]
    write_ops: u64,
}

impl VmCounters {
    /// Decode and aggregate Cloud Hypervisor's `GET /api/v1/vm.counters` JSON
    /// payload (`device_id -> {counter/metadata -> value}`) into totals across
    /// all attached virtio-net and virtio-block devices.
    pub fn from_ch_json(body: &[u8]) -> Result<Self, WorkerError> {
        if body.is_empty() {
            return Ok(Self::default());
        }
        let devices: HashMap<String, ChDeviceCounters> = serde_json::from_slice(body)
            .map_err(|err| WorkerError::Vmm(format!("decode vm.counters JSON: {err}")))?;
        let mut out = Self::default();
        for counters in devices.values() {
            out.net_rx_bytes = out.net_rx_bytes.saturating_add(counters.rx_bytes);
            out.net_tx_bytes = out.net_tx_bytes.saturating_add(counters.tx_bytes);
            out.net_rx_frames = out.net_rx_frames.saturating_add(counters.rx_frames);
            out.net_tx_frames = out.net_tx_frames.saturating_add(counters.tx_frames);
            out.block_read_bytes = out.block_read_bytes.saturating_add(counters.read_bytes);
            out.block_write_bytes = out.block_write_bytes.saturating_add(counters.write_bytes);
            out.block_read_ops = out.block_read_ops.saturating_add(counters.read_ops);
            out.block_write_ops = out.block_write_ops.saturating_add(counters.write_ops);
        }
        Ok(out)
    }
}
