//! `MetalVmManager` sleep helpers: hibernate restore generation, host-observed
//! runtime record logs, and tunnel auto-wake (#8109 Gate 1).

use std::sync::PoisonError;
use std::time::Duration;

use crate::error::WorkerError;
use crate::manager::{MetalVmManager, ShardSlot};

impl MetalVmManager {
    /// Records or clears the hibernate restore generation to use on the next
    /// `start_vm` for `vm_id`.
    pub fn set_restore_generation(
        &self,
        vm_id: &str,
        generation: Option<u64>,
    ) -> Result<(), WorkerError> {
        let mut shard = self
            .shard_for(vm_id)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let vm = match shard.get_mut(vm_id) {
            Some(ShardSlot::Ready(vm)) => vm,
            _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
        };
        if vm.record.confidential && generation.is_some() {
            return Err(WorkerError::InvalidRequest(
                "VM hibernate/restore is forbidden for confidential SEV-SNP VMs".into(),
            ));
        }
        vm.restore_generation = generation;
        vm.record.restore_generation = generation;
        Ok(())
    }

    /// Reads host-observed runtime records (`vm-pause-record`,
    /// `vm-pause-state`, `vm-hibernate-record`) for `vm_id` from the last
    /// `since` window, bounded to `limit_bytes`.
    pub fn runtime_logs_since(
        &self,
        vm_id: &str,
        since: Duration,
        limit_bytes: usize,
    ) -> Result<Vec<u8>, WorkerError> {
        {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !matches!(
                shard.get(vm_id),
                Some(ShardSlot::Ready(_) | ShardSlot::Launching(_))
            ) {
                return Err(WorkerError::NotFound(vm_id.to_owned()));
            }
        }
        Ok(self.vmm.runtime_logs_since(vm_id, since, limit_bytes))
    }

    /// Fast-path wake before dialing an inbound `daemon` or `ssh` tunnel:
    /// wakes the VM only if the supervisor reported it paused.
    pub async fn wake_vm_if_paused(&self, vm_id: &str) -> Result<(), WorkerError> {
        self.vmm.wake_if_paused(vm_id).await
    }

    /// Unconditional wake fallback when an inbound tunnel dial fails while a
    /// pause transition may have raced the fast-path flag.
    pub async fn wake_vm_force(&self, vm_id: &str) -> Result<(), WorkerError> {
        self.vmm.wake_force(vm_id).await
    }
}
