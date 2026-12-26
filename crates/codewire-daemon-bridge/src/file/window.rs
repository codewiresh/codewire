//! Replica-wide in-flight byte budget for pipelined file streams.
//!
//! Each active `DownloadFile`, `UploadFile`, `UploadFilePart`, or `WriteFiles`
//! stream may pipeline up to 16 MiB of daemon RPCs in flight to saturate
//! high-BDP paths. This semaphore caps total pipelined in-flight bytes across
//! all concurrent streams on one `FileBridge` replica so concurrent transfers
//! cannot exhaust the replica's memory limit while still letting every active
//! stream make forward progress with at least one RPC in flight.

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Maximum total pipelined bytes held in flight across all active file
/// streams on one `FileBridge` replica (64 MiB: four full 16 MiB streams,
/// matching `WRITE_FILES_BODY_BUDGET`).
pub(super) const STREAM_WINDOW_REPLICA_BUDGET_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone)]
pub(super) struct StreamWindowBudget {
    permits: Arc<Semaphore>,
}

impl Default for StreamWindowBudget {
    fn default() -> Self {
        Self::new(STREAM_WINDOW_REPLICA_BUDGET_BYTES)
    }
}

impl StreamWindowBudget {
    pub(super) fn new(bytes: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(bytes)),
        }
    }

    /// Tries to reserve `bytes` from the replica budget without blocking.
    pub(super) fn try_acquire(&self, bytes: usize) -> Option<OwnedSemaphorePermit> {
        let permits = u32::try_from(bytes).ok()?;
        if permits == 0 {
            return None;
        }
        self.permits.clone().try_acquire_many_owned(permits).ok()
    }

    #[cfg(test)]
    pub(super) fn available_bytes(&self) -> usize {
        self.permits.available_permits()
    }
}
