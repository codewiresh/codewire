//! Wire types for worker persistent volume provisioning and inspection.

use serde::{Deserialize, Serialize};

/// Backing mode currently active for persistent volumes on this worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeBackendKind {
    XfsRaw,
    DmThin,
}

/// Request payload for `POST /v1/volumes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnsureVolumeRequest {
    pub volume_id: String,
    pub organization_id: String,
    pub size_gib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_volume_id: Option<String>,
}

/// Worker-side metadata returned for a provisioned or inspected persistent volume.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerVolumeInfo {
    pub volume_id: String,
    pub backend: VolumeBackendKind,
    pub size_bytes: u64,
    pub allocated_bytes: u64,
    pub attached_vm_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_mode: Option<String>,
}
