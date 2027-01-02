//! Per-VM unprivileged UID/GID slot allocator (#8109).
//!
//! Guarantees that every concurrent VMM process runs as a distinct, non-root
//! `(uid, gid)` pair (`>= 1000`, default range `200_000..204_096`) with FIFO
//! reuse ordering, optional reuse cooldown, and quarantine for slots whose
//! cgroup teardown did not verify clean process exit.

use std::collections::{HashSet, VecDeque};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::error::WorkerError;

/// Default base UID/GID for per-VM VMM processes.
pub const DEFAULT_UID_BASE: u32 = 200_000;
/// Minimum unprivileged UID/GID allowed for any slot.
pub const MIN_UID_BASE: u32 = 1_000;
/// Disjoint UID offset above `uid_base` reserved for warm-pool standby slots.
pub const WARM_POOL_UID_OFFSET: u32 = 10_000;
/// Capacity of the disjoint warm-pool standby UID range (`[base + 10_000, base + 20_000)`).
pub const WARM_POOL_UID_CAPACITY: u32 = 10_000;
/// Default cooldown before a released UID/GID slot can be assigned to a new VM
/// in production deployments.
pub const DEFAULT_UID_REUSE_COOLDOWN: Duration = Duration::from_secs(60);

/// Returns `true` when `uid` lies within the disjoint warm-pool standby UID
/// range `[uid_base + WARM_POOL_UID_OFFSET, uid_base + WARM_POOL_UID_OFFSET + WARM_POOL_UID_CAPACITY)`.
pub const fn is_warm_pool_standby_uid(uid: u32, uid_base: u32) -> bool {
    let Some(warm_base) = uid_base.checked_add(WARM_POOL_UID_OFFSET) else {
        return false;
    };
    match uid.checked_sub(warm_base) {
        Some(offset) => offset < WARM_POOL_UID_CAPACITY,
        None => false,
    }
}

/// Allocated per-VM unprivileged `(uid, gid)` slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UidSlot {
    pub slot_index: u32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug)]
struct UidPoolState {
    /// Ready-to-allocate slots in strict FIFO order.
    free: VecDeque<u32>,
    /// Recently released slots waiting for the reuse cooldown to elapse.
    cooling: VecDeque<(u32, Instant)>,
    in_use: HashSet<u32>,
    /// Slots whose cgroup/VMM teardown failed verification; never recycled.
    quarantined: HashSet<u32>,
}

/// Bounded, collision-free per-VM UID/GID allocator supporting `1,000+` VMs/node.
#[derive(Debug)]
pub struct UidPool {
    base: u32,
    capacity: u32,
    cooldown: Duration,
    state: Mutex<UidPoolState>,
}

impl UidPool {
    pub fn new(base: u32, capacity: u32) -> Result<Self, WorkerError> {
        Self::new_with_cooldown(base, capacity, Duration::ZERO)
    }

    pub fn new_with_cooldown(
        base: u32,
        capacity: u32,
        cooldown: Duration,
    ) -> Result<Self, WorkerError> {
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
        let free = (0..capacity).collect();
        Ok(Self {
            base,
            capacity,
            cooldown,
            state: Mutex::new(UidPoolState {
                free,
                cooling: VecDeque::new(),
                in_use: HashSet::with_capacity(usize::try_from(capacity).unwrap_or(0)),
                quarantined: HashSet::new(),
            }),
        })
    }

    pub fn allocate(&self) -> Result<UidSlot, WorkerError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        while let Some(&(_, ready_at)) = guard.cooling.front() {
            if now >= ready_at {
                if let Some((slot_index, _)) = guard.cooling.pop_front() {
                    guard.free.push_back(slot_index);
                }
            } else {
                break;
            }
        }
        let slot_index = guard
            .free
            .pop_front()
            .ok_or(WorkerError::UidPoolExhausted)?;
        guard.in_use.insert(slot_index);
        let id = self.base + slot_index;
        Ok(UidSlot {
            slot_index,
            uid: id,
            gid: id,
        })
    }

    /// Re-reserve a specific `(slot_index, uid, gid)` owned by an adopted live
    /// VM at startup before opening `:9443`, preventing cross-tenant UID
    /// collisions across `cw-metal-worker` restarts (#8109).
    pub fn reserve_slot(&self, slot: UidSlot) -> Result<UidSlot, WorkerError> {
        if slot.slot_index >= self.capacity {
            return Err(WorkerError::InvalidRequest(format!(
                "adopted uid_slot {} exceeds pool capacity {}",
                slot.slot_index, self.capacity
            )));
        }
        let expected_id = self.base + slot.slot_index;
        if slot.uid != expected_id || slot.gid != expected_id {
            return Err(WorkerError::InvalidRequest(format!(
                "adopted uid_slot {} has uid/gid ({}, {}), expected ({expected_id}, {expected_id})",
                slot.slot_index, slot.uid, slot.gid
            )));
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.quarantined.contains(&slot.slot_index) {
            return Err(WorkerError::InvalidRequest(format!(
                "adopted uid_slot {} is quarantined",
                slot.slot_index
            )));
        }
        if !guard.in_use.insert(slot.slot_index) {
            return Err(WorkerError::InvalidRequest(format!(
                "adopted uid_slot {} is already in use",
                slot.slot_index
            )));
        }
        guard.free.retain(|&idx| idx != slot.slot_index);
        guard.cooling.retain(|&(idx, _)| idx != slot.slot_index);
        Ok(slot)
    }

    /// Release a slot whose cgroup and VMM processes have been verified dead.
    /// Places the slot at the back of the FIFO queue (after cooldown if set).
    pub fn release(&self, slot: UidSlot) {
        if slot.slot_index >= self.capacity {
            return;
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.in_use.remove(&slot.slot_index) {
            if self.cooldown.is_zero() {
                guard.free.push_back(slot.slot_index);
            } else {
                guard
                    .cooling
                    .push_back((slot.slot_index, Instant::now() + self.cooldown));
            }
        }
    }

    /// Permanently quarantine a slot whose cgroup teardown failed, preventing
    /// any surviving process under that UID from colliding with a future tenant.
    pub fn quarantine(&self, slot: UidSlot) {
        if slot.slot_index >= self.capacity {
            return;
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.in_use.remove(&slot.slot_index);
        guard.free.retain(|&idx| idx != slot.slot_index);
        guard.cooling.retain(|&(idx, _)| idx != slot.slot_index);
        guard.quarantined.insert(slot.slot_index);
    }

    /// Quarantine the slot corresponding to `uid` if it falls within this
    /// pool's `[base, base + capacity)` range. Used during holder adoption to
    /// prevent cross-tenant UID collisions with live orphan/standby/unadoptable
    /// holder processes.
    pub fn quarantine_uid_if_in_range(&self, uid: u32) -> bool {
        let Some(slot_index) = uid.checked_sub(self.base) else {
            return false;
        };
        if slot_index >= self.capacity {
            return false;
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.in_use.remove(&slot_index);
        guard.free.retain(|&idx| idx != slot_index);
        guard.cooling.retain(|&(idx, _)| idx != slot_index);
        guard.quarantined.insert(slot_index);
        true
    }

    /// Returns `true` when `uid` falls within this pool's `[base, base + capacity)` range.
    pub const fn contains_uid(&self, uid: u32) -> bool {
        match uid.checked_sub(self.base) {
            Some(slot_index) => slot_index < self.capacity,
            None => false,
        }
    }

    /// Reserve the slot corresponding to `uid` if it falls within this pool's
    /// `[base, base + capacity)` range. Returns `Some(slot)` if reserved, or
    /// `None` when out of range or already allocated/quarantined.
    pub fn reserve_uid_if_in_range(&self, uid: u32) -> Option<UidSlot> {
        let slot_index = uid.checked_sub(self.base)?;
        if slot_index >= self.capacity {
            return None;
        }
        let slot = UidSlot {
            slot_index,
            uid,
            gid: uid,
        };
        self.reserve_slot(slot).ok()
    }

    pub fn active_count(&self) -> u32 {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        u32::try_from(guard.in_use.len()).unwrap_or(u32::MAX)
    }

    pub fn quarantined_count(&self) -> u32 {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        u32::try_from(guard.quarantined.len()).unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_unique_unprivileged_slots_and_recycles_fifo_on_release() {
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
        pool.release(s0);
        assert_eq!(pool.active_count(), 1);

        // FIFO: s1 was released before s0, so s1 is handed out first.
        let recycled_first = pool.allocate().expect("recycled slot 1");
        assert_eq!(recycled_first.uid, 200_001);
        let recycled_second = pool.allocate().expect("recycled slot 0");
        assert_eq!(recycled_second.uid, 200_000);
        assert_eq!(pool.active_count(), 3);
    }

    #[test]
    fn cooldown_and_quarantine_prevent_premature_uid_reuse() {
        let pool =
            UidPool::new_with_cooldown(200_000, 2, Duration::from_secs(60)).expect("valid pool");
        let s0 = pool.allocate().expect("slot 0");
        let s1 = pool.allocate().expect("slot 1");

        // Released slot stays in cooldown and cannot be immediately re-allocated.
        pool.release(s0);
        assert!(matches!(
            pool.allocate(),
            Err(WorkerError::UidPoolExhausted)
        ));

        // Quarantined slot is permanently excluded from reuse.
        pool.quarantine(s1);
        assert_eq!(pool.quarantined_count(), 1);
        assert_eq!(pool.active_count(), 0);
        assert!(matches!(
            pool.allocate(),
            Err(WorkerError::UidPoolExhausted)
        ));
    }

    #[test]
    fn refuses_root_or_system_uid_base() {
        assert!(UidPool::new(0, 10).is_err());
        assert!(UidPool::new(999, 10).is_err());
        assert!(UidPool::new(200_000, 0).is_err());
    }

    #[test]
    fn quarantine_uid_if_in_range_excludes_slot_from_future_allocations() {
        let pool = UidPool::new(200_000, 2).expect("valid pool");
        assert!(!pool.quarantine_uid_if_in_range(199_999));
        assert!(!pool.quarantine_uid_if_in_range(200_002));
        assert!(pool.quarantine_uid_if_in_range(200_000));
        assert_eq!(pool.quarantined_count(), 1);

        let allocated = pool.allocate().expect("only slot 1 remains free");
        assert_eq!(allocated.uid, 200_001);
        assert!(matches!(
            pool.allocate(),
            Err(WorkerError::UidPoolExhausted)
        ));
    }

    #[test]
    fn warm_pool_standby_uid_range_boundaries_are_disjoint_from_regular_slots() {
        assert!(!is_warm_pool_standby_uid(200_001, DEFAULT_UID_BASE));
        assert!(!is_warm_pool_standby_uid(209_999, DEFAULT_UID_BASE));
        assert!(is_warm_pool_standby_uid(210_000, DEFAULT_UID_BASE));
        assert!(is_warm_pool_standby_uid(210_020, DEFAULT_UID_BASE));
        assert!(is_warm_pool_standby_uid(219_999, DEFAULT_UID_BASE));
        assert!(!is_warm_pool_standby_uid(220_000, DEFAULT_UID_BASE));
        assert!(!is_warm_pool_standby_uid(u32::MAX, u32::MAX));
    }
}
