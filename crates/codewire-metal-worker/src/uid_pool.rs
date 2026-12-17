//! Per-VM unprivileged UID/GID slot allocator (#8109).
//!
//! Guarantees that every concurrent VMM process runs as a distinct, non-root
//! `(uid, gid)` pair (`>= 1000`, default range `200_000..204_096`) with O(1)
//! allocation and release.

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};

use crate::error::WorkerError;

/// Default base UID/GID for per-VM VMM processes.
pub const DEFAULT_UID_BASE: u32 = 200_000;
/// Minimum unprivileged UID/GID allowed for any slot.
pub const MIN_UID_BASE: u32 = 1_000;

/// Allocated per-VM unprivileged `(uid, gid)` slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UidSlot {
    pub slot_index: u32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug)]
struct UidPoolState {
    free: Vec<u32>,
    in_use: HashSet<u32>,
}

/// Bounded, collision-free per-VM UID/GID allocator supporting `1,000+` VMs/node.
#[derive(Debug)]
pub struct UidPool {
    base: u32,
    capacity: u32,
    state: Mutex<UidPoolState>,
}

impl UidPool {
    pub fn new(base: u32, capacity: u32) -> Result<Self, WorkerError> {
        if base < MIN_UID_BASE {
            return Err(WorkerError::InvalidRequest(format!(
                "uid base {base} must be >= {MIN_UID_BASE}"
            )));
        }
        if capacity == 0 {
            return Err(WorkerError::InvalidRequest(
                "uid pool capacity must be > 0".into(),
            ));
        }
        if base.checked_add(capacity).is_none() {
            return Err(WorkerError::InvalidRequest(
                "uid base + capacity overflows u32".into(),
            ));
        }
        // Populate in reverse so `pop()` hands out slots in ascending order.
        let free = (0..capacity).rev().collect();
        Ok(Self {
            base,
            capacity,
            state: Mutex::new(UidPoolState {
                free,
                in_use: HashSet::with_capacity(usize::try_from(capacity).unwrap_or(0)),
            }),
        })
    }

    pub fn allocate(&self) -> Result<UidSlot, WorkerError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let slot_index = guard.free.pop().ok_or(WorkerError::UidPoolExhausted)?;
        guard.in_use.insert(slot_index);
        let id = self.base + slot_index;
        Ok(UidSlot {
            slot_index,
            uid: id,
            gid: id,
        })
    }

    pub fn release(&self, slot: UidSlot) {
        if slot.slot_index >= self.capacity {
            return;
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.in_use.remove(&slot.slot_index) {
            guard.free.push(slot.slot_index);
        }
    }

    pub fn active_count(&self) -> u32 {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        u32::try_from(guard.in_use.len()).unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_unique_unprivileged_slots_and_recycles_on_release() {
        let pool = UidPool::new(200_000, 3).expect("valid pool");
        let s0 = pool.allocate().expect("slot 0");
        let s1 = pool.allocate().expect("slot 1");
        let s2 = pool.allocate().expect("slot 2");
        assert_eq!(s0.uid, 200_000);
        assert_eq!(s1.uid, 200_001);
        assert_eq!(s2.uid, 200_002);
        assert!(matches!(
            pool.allocate(),
            Err(WorkerError::UidPoolExhausted)
        ));

        pool.release(s1);
        // Double release is a safe no-op.
        pool.release(s1);
        assert_eq!(pool.active_count(), 2);

        let recycled = pool.allocate().expect("recycled slot");
        assert_eq!(recycled.uid, 200_001);
        assert_eq!(pool.active_count(), 3);
    }

    #[test]
    fn refuses_root_or_system_uid_base() {
        assert!(UidPool::new(0, 10).is_err());
        assert!(UidPool::new(999, 10).is_err());
        assert!(UidPool::new(200_000, 0).is_err());
    }
}
