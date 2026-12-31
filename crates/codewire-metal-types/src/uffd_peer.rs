//! Wire types for UFFD demand-fault control RPCs.

use serde::{Deserialize, Serialize};

use crate::uffd::{FaultResolution, UffdPagerStats};

/// Request body for `POST /v1/vms/{vm_id}/uffd/fault`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemandFaultRequest {
    pub guest_offset: u64,
}

/// Serializable summary of a [`FaultResolution`] returned by `POST /v1/vms/{vm_id}/uffd/fault`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FaultResolutionKind {
    CopiedChunk { chunk_index: u32, byte_len: usize },
    ZeroPage { chunk_index: u32, byte_len: usize },
    AlreadyResolved { chunk_index: u32 },
}

impl From<FaultResolution> for FaultResolutionKind {
    fn from(value: FaultResolution) -> Self {
        match value {
            FaultResolution::CopiedChunk {
                chunk_index,
                byte_len,
            } => Self::CopiedChunk {
                chunk_index,
                byte_len,
            },
            FaultResolution::ZeroPage {
                chunk_index,
                byte_len,
            } => Self::ZeroPage {
                chunk_index,
                byte_len,
            },
            FaultResolution::AlreadyResolved { chunk_index } => {
                Self::AlreadyResolved { chunk_index }
            }
        }
    }
}

/// Response body for `POST /v1/vms/{vm_id}/uffd/fault`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemandFaultResponse {
    pub resolution: FaultResolutionKind,
    pub stats: UffdPagerStats,
}
