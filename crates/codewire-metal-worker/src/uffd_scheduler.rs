//! Host-level shared UFFD download worker pool and REAP access-order recorder
//! (#8540, For #8109).
//!
//! Coordinates chunk downloads across all concurrently waking VMs on a host:
//! - Bounded host-wide worker pool (default 48 workers, 32–64 range).
//! - Strict priority: demand faults preempt prefetch and always have dedicated
//!   reserved worker capacity so prefetch saturation cannot cause head-of-line
//!   blocking.
//! - Fair-share prefetch scheduling: among VMs with queued prefetch work, the
//!   scheduler always dispatches the VM with the fewest in-flight downloads
//!   (breaking ties by oldest dispatch sequence so no VM starves).
//! - Memory backpressure tied to [`WorkerMemoryBudget`]: low headroom throttles
//!   or pauses background prefetch while never throttling demand faults.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, watch};

use crate::memory_budget::WorkerMemoryBudget;
use crate::uffd::ChunkDescriptor;

/// Default host-wide concurrent UFFD download workers (within the 32–64 target).
pub const DEFAULT_DOWNLOAD_WORKERS: usize = 48;
/// Minimum permitted host download worker count.
pub const MIN_DOWNLOAD_WORKERS: usize = 1;
/// Maximum permitted host download worker count.
pub const MAX_DOWNLOAD_WORKERS: usize = 64;
/// Available memory headroom (MiB) below which background prefetch pauses.
pub const DEFAULT_PREFETCH_PAUSE_HEADROOM_MIB: u32 = 256;
/// Available memory headroom (MiB) below which background prefetch throttles.
pub const DEFAULT_PREFETCH_THROTTLE_HEADROOM_MIB: u32 = 1024;
/// Maximum ordered demand-fault chunk IDs retained per wake for REAP prefetch.
pub const MAX_REAP_HOT_CHUNKS: usize = 4096;

/// Poll interval used only while a prefetch waiter is parked under zero-cap
/// memory backpressure so recovery is noticed even if `active_vm_memory_mib`
/// drops externally.
const BACKPRESSURE_RECHECK_INTERVAL: Duration = Duration::from_millis(25);

/// Scheduling priority class for a host UFFD download slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadPriority {
    /// Guest vCPU is blocked on a missing page; preempts all prefetch and
    /// bypasses memory backpressure.
    Demand,
    /// Background streaming prefetch; fair-shared across waking VMs and
    /// throttled under memory pressure.
    Prefetch,
}

/// Configuration for [`DownloadScheduler`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadSchedulerConfig {
    /// Total concurrent download workers shared across all waking VMs on the host.
    pub total_workers: usize,
    /// Worker slots reserved exclusively for [`DownloadPriority::Demand`] faults
    /// so saturated prefetch cannot block guest page-fault resolution.
    pub demand_reserve: usize,
    /// Available host memory headroom (MiB) below which background prefetch pauses.
    pub prefetch_pause_headroom_mib: u32,
    /// Available host memory headroom (MiB) below which background prefetch scales down.
    pub prefetch_throttle_headroom_mib: u32,
}

impl Default for DownloadSchedulerConfig {
    fn default() -> Self {
        Self::with_workers(DEFAULT_DOWNLOAD_WORKERS)
    }
}

impl DownloadSchedulerConfig {
    /// Build a scheduler configuration with `total_workers` (clamped to
    /// `1..=64`) and an automatic demand-fault reserve.
    pub fn with_workers(total_workers: usize) -> Self {
        let clamped = total_workers.clamp(MIN_DOWNLOAD_WORKERS, MAX_DOWNLOAD_WORKERS);
        let demand_reserve = default_demand_reserve(clamped);
        Self {
            total_workers: clamped,
            demand_reserve,
            prefetch_pause_headroom_mib: DEFAULT_PREFETCH_PAUSE_HEADROOM_MIB,
            prefetch_throttle_headroom_mib: DEFAULT_PREFETCH_THROTTLE_HEADROOM_MIB,
        }
    }

    fn normalized(mut self) -> Self {
        self.total_workers = self
            .total_workers
            .clamp(MIN_DOWNLOAD_WORKERS, MAX_DOWNLOAD_WORKERS);
        let max_reserve = self.total_workers.saturating_sub(1);
        self.demand_reserve = self.demand_reserve.min(max_reserve);
        if self.prefetch_throttle_headroom_mib < self.prefetch_pause_headroom_mib {
            self.prefetch_throttle_headroom_mib = self.prefetch_pause_headroom_mib;
        }
        self
    }

    fn base_prefetch_cap(&self) -> usize {
        self.total_workers.saturating_sub(self.demand_reserve)
    }
}

fn default_demand_reserve(total_workers: usize) -> usize {
    if total_workers <= 1 {
        0
    } else {
        (total_workers / 4).clamp(1, 8).min(total_workers - 1)
    }
}

/// Telemetry snapshot for [`DownloadScheduler`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadSchedulerStats {
    pub total_workers: usize,
    pub demand_reserve: usize,
    pub effective_prefetch_cap: usize,
    pub in_flight_total: usize,
    pub in_flight_demand: usize,
    pub in_flight_prefetch: usize,
    pub queued_demand: usize,
    pub queued_prefetch: usize,
    pub active_vms: usize,
    pub demand_grants: u64,
    pub prefetch_grants: u64,
    pub backpressure_throttles: u64,
}

struct Waiter {
    vm_id: String,
    tx: oneshot::Sender<DownloadPermit>,
}

#[derive(Default)]
struct SchedulerState {
    in_flight_total: usize,
    in_flight_demand: usize,
    in_flight_prefetch: usize,
    in_flight_by_vm: HashMap<String, usize>,
    demand_waiters: VecDeque<Waiter>,
    prefetch_waiters: HashMap<String, VecDeque<Waiter>>,
    last_dispatched_seq: HashMap<String, u64>,
    dispatch_seq: u64,
}

impl SchedulerState {
    fn next_seq(&mut self) -> u64 {
        self.dispatch_seq = self.dispatch_seq.saturating_add(1);
        self.dispatch_seq
    }

    fn increment_in_flight(&mut self, vm_id: &str, priority: DownloadPriority) {
        self.in_flight_total = self.in_flight_total.saturating_add(1);
        match priority {
            DownloadPriority::Demand => {
                self.in_flight_demand = self.in_flight_demand.saturating_add(1);
            }
            DownloadPriority::Prefetch => {
                self.in_flight_prefetch = self.in_flight_prefetch.saturating_add(1);
            }
        }
        *self.in_flight_by_vm.entry(vm_id.to_owned()).or_insert(0) += 1;
    }

    fn decrement_in_flight(&mut self, vm_id: &str, priority: DownloadPriority) {
        self.in_flight_total = self.in_flight_total.saturating_sub(1);
        match priority {
            DownloadPriority::Demand => {
                self.in_flight_demand = self.in_flight_demand.saturating_sub(1);
            }
            DownloadPriority::Prefetch => {
                self.in_flight_prefetch = self.in_flight_prefetch.saturating_sub(1);
            }
        }
        if let Some(count) = self.in_flight_by_vm.get_mut(vm_id) {
            if *count <= 1 {
                self.in_flight_by_vm.remove(vm_id);
            } else {
                *count -= 1;
            }
        }
    }

    fn select_fairest_prefetch_vm(&self) -> Option<String> {
        let mut best: Option<(&String, usize, u64)> = None;
        for (vm_id, queue) in &self.prefetch_waiters {
            if queue.is_empty() {
                continue;
            }
            let in_flight = self.in_flight_by_vm.get(vm_id).copied().unwrap_or(0);
            let last_seq = self.last_dispatched_seq.get(vm_id).copied().unwrap_or(0);
            let is_better = match best {
                None => true,
                Some((best_vm, best_in_flight, best_seq)) => {
                    (in_flight, last_seq, vm_id.as_str())
                        < (best_in_flight, best_seq, best_vm.as_str())
                }
            };
            if is_better {
                best = Some((vm_id, in_flight, last_seq));
            }
        }
        best.map(|(vm_id, _, _)| vm_id.clone())
    }

    fn queued_prefetch_count(&self) -> usize {
        self.prefetch_waiters.values().map(VecDeque::len).sum()
    }
}

struct SchedulerInner {
    config: DownloadSchedulerConfig,
    memory_budget: Option<WorkerMemoryBudget>,
    warm_pool_memory_mib: AtomicU32,
    state: Mutex<SchedulerState>,
    demand_grants: AtomicU64,
    prefetch_grants: AtomicU64,
    backpressure_throttles: AtomicU64,
}

impl SchedulerInner {
    fn effective_prefetch_cap(&self) -> usize {
        let base = self.config.base_prefetch_cap();
        if base == 0 {
            return 0;
        }
        let Some(budget) = &self.memory_budget else {
            return base;
        };
        let warm_mib = self.warm_pool_memory_mib.load(Ordering::Acquire);
        let available_mib = budget.available_memory_mib(warm_mib);
        if available_mib < self.config.prefetch_pause_headroom_mib {
            return 0;
        }
        if available_mib >= self.config.prefetch_throttle_headroom_mib {
            return base;
        }
        let span = self
            .config
            .prefetch_throttle_headroom_mib
            .saturating_sub(self.config.prefetch_pause_headroom_mib)
            .max(1);
        let above = available_mib.saturating_sub(self.config.prefetch_pause_headroom_mib);
        let base_u64 = u64::try_from(base).unwrap_or(u64::MAX);
        let scaled = u64::from(above).saturating_mul(base_u64) / u64::from(span);
        usize::try_from(scaled).unwrap_or(base).clamp(1, base)
    }

    fn dispatch_locked(self: &Arc<Self>, state: &mut SchedulerState) {
        // 1. Strict priority: drain demand-fault waiters first while any worker slot is free.
        while state.in_flight_total < self.config.total_workers {
            let Some(waiter) = state.demand_waiters.pop_front() else {
                break;
            };
            if waiter.tx.is_closed() {
                continue;
            }
            let vm_id = waiter.vm_id;
            state.increment_in_flight(&vm_id, DownloadPriority::Demand);
            let permit = DownloadPermit {
                inner: Arc::clone(self),
                vm_id: vm_id.clone(),
                priority: DownloadPriority::Demand,
                active: true,
            };
            match waiter.tx.send(permit) {
                Ok(()) => {
                    self.demand_grants.fetch_add(1, Ordering::AcqRel);
                }
                Err(mut returned) => {
                    returned.disarm();
                    state.decrement_in_flight(&vm_id, DownloadPriority::Demand);
                }
            }
        }

        // Never wake prefetch while any demand fault is waiting.
        if !state.demand_waiters.is_empty() {
            return;
        }

        // 2. Fair-share prefetch: schedule the VM with the fewest in-flight downloads.
        let prefetch_cap = self.effective_prefetch_cap();
        let base_cap = self.config.base_prefetch_cap();
        if prefetch_cap < base_cap && state.queued_prefetch_count() > 0 {
            self.backpressure_throttles.fetch_add(1, Ordering::AcqRel);
        }

        while state.in_flight_total < self.config.total_workers
            && state.in_flight_prefetch < prefetch_cap
        {
            let Some(vm_id) = state.select_fairest_prefetch_vm() else {
                break;
            };
            let waiter = state
                .prefetch_waiters
                .get_mut(&vm_id)
                .and_then(VecDeque::pop_front);
            if state
                .prefetch_waiters
                .get(&vm_id)
                .is_some_and(VecDeque::is_empty)
            {
                state.prefetch_waiters.remove(&vm_id);
            }
            let Some(waiter) = waiter else {
                continue;
            };
            if waiter.tx.is_closed() {
                continue;
            }
            state.increment_in_flight(&vm_id, DownloadPriority::Prefetch);
            let seq = state.next_seq();
            state.last_dispatched_seq.insert(vm_id.clone(), seq);
            let permit = DownloadPermit {
                inner: Arc::clone(self),
                vm_id: vm_id.clone(),
                priority: DownloadPriority::Prefetch,
                active: true,
            };
            match waiter.tx.send(permit) {
                Ok(()) => {
                    self.prefetch_grants.fetch_add(1, Ordering::AcqRel);
                }
                Err(mut returned) => {
                    returned.disarm();
                    state.decrement_in_flight(&vm_id, DownloadPriority::Prefetch);
                }
            }
        }
    }
}

/// RAII permit representing one active download worker slot in [`DownloadScheduler`].
///
/// Dropping the permit immediately releases the slot and dispatches the next
/// highest-priority eligible waiter (demand faults first, then fairest prefetch VM).
pub struct DownloadPermit {
    inner: Arc<SchedulerInner>,
    vm_id: String,
    priority: DownloadPriority,
    active: bool,
}

impl std::fmt::Debug for DownloadPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DownloadPermit")
            .field("vm_id", &self.vm_id)
            .field("priority", &self.priority)
            .field("active", &self.active)
            .finish()
    }
}

impl DownloadPermit {
    pub fn vm_id(&self) -> &str {
        &self.vm_id
    }

    pub fn priority(&self) -> DownloadPriority {
        self.priority
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for DownloadPermit {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.decrement_in_flight(&self.vm_id, self.priority);
        self.inner.dispatch_locked(&mut guard);
    }
}

/// Host-wide shared download worker pool across all waking VMs.
#[derive(Clone)]
pub struct DownloadScheduler {
    inner: Arc<SchedulerInner>,
}

impl std::fmt::Debug for DownloadScheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DownloadScheduler")
            .field("stats", &self.stats())
            .finish()
    }
}

impl DownloadScheduler {
    /// Create a scheduler with `config` and an optional [`WorkerMemoryBudget`]
    /// for memory-headroom backpressure on background prefetch.
    pub fn new(config: DownloadSchedulerConfig, memory_budget: Option<WorkerMemoryBudget>) -> Self {
        let config = config.normalized();
        Self {
            inner: Arc::new(SchedulerInner {
                config,
                memory_budget,
                warm_pool_memory_mib: AtomicU32::new(0),
                state: Mutex::new(SchedulerState::default()),
                demand_grants: AtomicU64::new(0),
                prefetch_grants: AtomicU64::new(0),
                backpressure_throttles: AtomicU64::new(0),
            }),
        }
    }

    /// Create a scheduler with default worker count (`48`) and optional memory budget.
    pub fn with_memory_budget(memory_budget: WorkerMemoryBudget) -> Self {
        Self::new(DownloadSchedulerConfig::default(), Some(memory_budget))
    }

    /// Update the warm-pool memory reservation (MiB) factored into headroom
    /// backpressure and immediately re-evaluate queued prefetch waiters.
    pub fn set_warm_pool_memory_mib(&self, warm_pool_mib: u32) {
        self.inner
            .warm_pool_memory_mib
            .store(warm_pool_mib, Ordering::Release);
        self.kick_dispatch();
    }

    /// Re-run dispatch (e.g. after memory headroom recovers).
    pub fn kick_dispatch(&self) {
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.inner.dispatch_locked(&mut guard);
    }

    /// Acquire a high-priority demand-fault worker permit for `vm_id`.
    ///
    /// Demand permits preempt all queued prefetch requests and are never
    /// throttled by memory backpressure.
    pub async fn acquire_demand(&self, vm_id: &str) -> DownloadPermit {
        let rx = {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if guard.in_flight_total < self.inner.config.total_workers
                && guard.demand_waiters.is_empty()
            {
                guard.increment_in_flight(vm_id, DownloadPriority::Demand);
                self.inner.demand_grants.fetch_add(1, Ordering::AcqRel);
                return DownloadPermit {
                    inner: Arc::clone(&self.inner),
                    vm_id: vm_id.to_owned(),
                    priority: DownloadPriority::Demand,
                    active: true,
                };
            }
            let (tx, rx) = oneshot::channel();
            guard.demand_waiters.push_back(Waiter {
                vm_id: vm_id.to_owned(),
                tx,
            });
            rx
        };

        // The sender is owned by `SchedulerState` and only resolved by
        // `dispatch_locked`; if the channel ever closes unexpectedly, retry.
        match rx.await {
            Ok(permit) => permit,
            Err(_) => Box::pin(self.acquire_demand(vm_id)).await,
        }
    }

    /// Acquire a fair-share background prefetch worker permit for `vm_id`,
    /// returning `None` if `cancel` becomes `true` while waiting.
    pub async fn acquire_prefetch(
        &self,
        vm_id: &str,
        mut cancel: Option<watch::Receiver<bool>>,
    ) -> Option<DownloadPermit> {
        if cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
            return None;
        }

        let mut rx = {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let prefetch_cap = self.inner.effective_prefetch_cap();
            let base_cap = self.inner.config.base_prefetch_cap();
            if prefetch_cap < base_cap {
                self.inner
                    .backpressure_throttles
                    .fetch_add(1, Ordering::AcqRel);
            }
            let can_grant_now = guard.demand_waiters.is_empty()
                && guard.in_flight_total < self.inner.config.total_workers
                && guard.in_flight_prefetch < prefetch_cap
                && guard.queued_prefetch_count() == 0;
            if can_grant_now {
                guard.increment_in_flight(vm_id, DownloadPriority::Prefetch);
                let seq = guard.next_seq();
                guard.last_dispatched_seq.insert(vm_id.to_owned(), seq);
                self.inner.prefetch_grants.fetch_add(1, Ordering::AcqRel);
                return Some(DownloadPermit {
                    inner: Arc::clone(&self.inner),
                    vm_id: vm_id.to_owned(),
                    priority: DownloadPriority::Prefetch,
                    active: true,
                });
            }
            let (tx, rx) = oneshot::channel();
            guard
                .prefetch_waiters
                .entry(vm_id.to_owned())
                .or_default()
                .push_back(Waiter {
                    vm_id: vm_id.to_owned(),
                    tx,
                });
            rx
        };

        loop {
            let cancelled_fut = async {
                match cancel.as_mut() {
                    Some(cancel_rx) => loop {
                        if *cancel_rx.borrow() {
                            return;
                        }
                        if cancel_rx.changed().await.is_err() {
                            return;
                        }
                    },
                    None => std::future::pending::<()>().await,
                }
            };

            let throttled = self.inner.effective_prefetch_cap() == 0;
            tokio::select! {
                biased;
                () = cancelled_fut => {
                    return None;
                }
                res = &mut rx => {
                    return res.ok();
                }
                () = tokio::time::sleep(BACKPRESSURE_RECHECK_INTERVAL), if throttled => {
                    self.kick_dispatch();
                }
            }
        }
    }

    /// Remove per-VM fairness tracking metadata once a VM's wake session ends.
    pub fn forget_vm(&self, vm_id: &str) {
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.prefetch_waiters.remove(vm_id);
        guard.last_dispatched_seq.remove(vm_id);
    }

    /// Current effective prefetch concurrency cap after memory backpressure.
    pub fn effective_prefetch_cap(&self) -> usize {
        self.inner.effective_prefetch_cap()
    }

    /// Snapshot live scheduler telemetry.
    pub fn stats(&self) -> DownloadSchedulerStats {
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        DownloadSchedulerStats {
            total_workers: self.inner.config.total_workers,
            demand_reserve: self.inner.config.demand_reserve,
            effective_prefetch_cap: self.inner.effective_prefetch_cap(),
            in_flight_total: guard.in_flight_total,
            in_flight_demand: guard.in_flight_demand,
            in_flight_prefetch: guard.in_flight_prefetch,
            queued_demand: guard.demand_waiters.len(),
            queued_prefetch: guard.queued_prefetch_count(),
            active_vms: guard.in_flight_by_vm.len(),
            demand_grants: self.inner.demand_grants.load(Ordering::Acquire),
            prefetch_grants: self.inner.prefetch_grants.load(Ordering::Acquire),
            backpressure_throttles: self.inner.backpressure_throttles.load(Ordering::Acquire),
        }
    }
}

/// Records the ordered, deduplicated sequence of demand-faulted non-zero chunk
/// indices during a VM wake (REAP working-set capture, #8540).
#[derive(Debug)]
pub struct ReapAccessRecorder {
    max_entries: usize,
    inner: Mutex<ReapAccessState>,
}

#[derive(Default, Debug)]
struct ReapAccessState {
    ordered: Vec<u32>,
    seen: HashSet<u32>,
}

impl Default for ReapAccessRecorder {
    fn default() -> Self {
        Self::new(MAX_REAP_HOT_CHUNKS)
    }
}

impl ReapAccessRecorder {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            inner: Mutex::new(ReapAccessState::default()),
        }
    }

    /// Record a demand-faulted chunk index in first-touch order.
    pub fn record(&self, chunk_index: u32) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.ordered.len() >= self.max_entries {
            return;
        }
        if guard.seen.insert(chunk_index) {
            guard.ordered.push(chunk_index);
        }
    }

    /// Snapshot the recorded working-set chunk indices in access order.
    pub fn snapshot(&self) -> Vec<u32> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ordered
            .clone()
    }

    /// Number of unique demand-faulted chunks recorded so far.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ordered
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Compute the background prefetch chunk order for a [`crate::uffd::ChunkManifest`]:
/// front-load valid, present `hot_chunks` in their exact recorded REAP access
/// order, followed by all remaining present chunks in ascending index order.
pub fn compute_reap_prefetch_order(
    present_chunks: &[ChunkDescriptor],
    hot_chunks: &[u32],
) -> Vec<u32> {
    let present_set: HashSet<u32> = present_chunks.iter().map(|d| d.chunk_index).collect();
    let mut seen = HashSet::with_capacity(present_chunks.len());
    let mut order = Vec::with_capacity(present_chunks.len());

    for &idx in hot_chunks {
        if present_set.contains(&idx) && seen.insert(idx) {
            order.push(idx);
        }
    }

    let mut remaining: Vec<u32> = present_chunks
        .iter()
        .map(|d| d.chunk_index)
        .filter(|idx| seen.insert(*idx))
        .collect();
    remaining.sort_unstable();
    order.extend(remaining);
    order
}

/// Merge recorded demand-faulted chunk IDs from a wake with dirty chunks from
/// the last run, filtered to chunks present in `present_chunks`, deduplicated,
/// and bounded to [`MAX_REAP_HOT_CHUNKS`].
pub fn build_reap_hot_chunks(
    demand_fault_order: &[u32],
    dirty_chunks: &[u32],
    present_chunks: &[ChunkDescriptor],
) -> Vec<u32> {
    let present_set: HashSet<u32> = present_chunks.iter().map(|d| d.chunk_index).collect();
    let mut seen = HashSet::with_capacity(
        demand_fault_order
            .len()
            .saturating_add(dirty_chunks.len())
            .min(MAX_REAP_HOT_CHUNKS),
    );
    let mut hot = Vec::new();
    for &idx in demand_fault_order.iter().chain(dirty_chunks.iter()) {
        if hot.len() >= MAX_REAP_HOT_CHUNKS {
            break;
        }
        if present_set.contains(&idx) && seen.insert(idx) {
            hot.push(idx);
        }
    }
    hot
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;

    use super::*;
    use crate::memory_budget::{DEFAULT_WORKER_MEMORY_HEADROOM_MIB, PER_VM_MEMORY_OVERHEAD_MIB};

    #[tokio::test]
    async fn demand_faults_preempt_prefetch_and_use_reserved_capacity() {
        let scheduler = DownloadScheduler::new(
            DownloadSchedulerConfig {
                total_workers: 4,
                demand_reserve: 1,
                prefetch_pause_headroom_mib: 256,
                prefetch_throttle_headroom_mib: 1024,
            },
            None,
        );

        // Prefetch can occupy at most 3 of 4 workers (1 reserved for demand).
        let p1 = scheduler
            .acquire_prefetch("vm-1", None)
            .await
            .expect("prefetch 1");
        let p2 = scheduler
            .acquire_prefetch("vm-1", None)
            .await
            .expect("prefetch 2");
        let p3 = scheduler
            .acquire_prefetch("vm-1", None)
            .await
            .expect("prefetch 3");
        assert_eq!(scheduler.stats().in_flight_prefetch, 3);

        // A 4th prefetch queues behind the cap, while a demand fault succeeds immediately.
        let sched_bg = scheduler.clone();
        let queued_prefetch =
            tokio::spawn(async move { sched_bg.acquire_prefetch("vm-2", None).await });
        tokio::task::yield_now().await;

        let demand =
            tokio::time::timeout(Duration::from_millis(200), scheduler.acquire_demand("vm-3"))
                .await
                .expect("demand fault must not wait behind prefetch");
        assert_eq!(demand.priority(), DownloadPriority::Demand);
        assert_eq!(scheduler.stats().in_flight_total, 4);

        drop(demand);
        drop(p1);
        let p4 = tokio::time::timeout(Duration::from_millis(200), queued_prefetch)
            .await
            .expect("queued prefetch wakes once slot frees")
            .expect("join")
            .expect("permit");
        assert_eq!(p4.vm_id(), "vm-2");
        drop((p2, p3, p4));
        assert_eq!(scheduler.stats().in_flight_total, 0);
    }

    #[tokio::test]
    async fn prefetch_fair_share_picks_vm_with_fewest_in_flight() {
        let scheduler = DownloadScheduler::new(
            DownloadSchedulerConfig {
                total_workers: 3,
                demand_reserve: 1, // prefetch_cap = 2
                prefetch_pause_headroom_mib: 256,
                prefetch_throttle_headroom_mib: 1024,
            },
            None,
        );

        // vm-heavy holds both prefetch slots.
        let h1 = scheduler.acquire_prefetch("vm-heavy", None).await.unwrap();
        let h2 = scheduler.acquire_prefetch("vm-heavy", None).await.unwrap();

        // Queue another request from vm-heavy FIRST, then vm-starved SECOND.
        let s1 = scheduler.clone();
        let heavy_wait = tokio::spawn(async move { s1.acquire_prefetch("vm-heavy", None).await });
        tokio::task::yield_now().await;

        let s2 = scheduler.clone();
        let starved_wait =
            tokio::spawn(async move { s2.acquire_prefetch("vm-starved", None).await });
        tokio::task::yield_now().await;

        // Releasing one slot must wake vm-starved (0 in-flight) ahead of vm-heavy (1 in-flight).
        drop(h1);
        let granted = tokio::time::timeout(Duration::from_millis(200), starved_wait)
            .await
            .expect("vm-starved must be scheduled first")
            .expect("join")
            .expect("permit");
        assert_eq!(granted.vm_id(), "vm-starved");

        drop(h2);
        let heavy_granted = tokio::time::timeout(Duration::from_millis(200), heavy_wait)
            .await
            .expect("vm-heavy gets next slot")
            .expect("join")
            .expect("permit");
        assert_eq!(heavy_granted.vm_id(), "vm-heavy");
        drop((granted, heavy_granted));
    }

    #[tokio::test]
    async fn memory_backpressure_throttles_prefetch_never_demand() {
        let active_mib = Arc::new(AtomicU32::new(0));
        // 4096 MiB total, 512 MiB worker headroom => 3584 MiB available initially.
        let budget = WorkerMemoryBudget::new(
            4096,
            DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
            PER_VM_MEMORY_OVERHEAD_MIB,
            Arc::clone(&active_mib),
        );
        let scheduler = DownloadScheduler::new(
            DownloadSchedulerConfig {
                total_workers: 16,
                demand_reserve: 4, // base prefetch cap = 12
                prefetch_pause_headroom_mib: 256,
                prefetch_throttle_headroom_mib: 1024,
            },
            Some(budget),
        );
        assert_eq!(scheduler.effective_prefetch_cap(), 12);

        // Push active VMs to 3456 MiB => available = 4096 - 512 - 3456 = 128 MiB (< 256 MiB pause threshold).
        active_mib.store(3456, Ordering::Release);
        assert_eq!(scheduler.effective_prefetch_cap(), 0);

        // Demand faults STILL proceed immediately despite zero prefetch headroom!
        let demand = tokio::time::timeout(
            Duration::from_millis(200),
            scheduler.acquire_demand("vm-urgent"),
        )
        .await
        .expect("demand fault must bypass memory backpressure");
        drop(demand);

        // Prefetch pauses while headroom is below pause threshold, then resumes when memory frees.
        let s = scheduler.clone();
        let prefetch_task = tokio::spawn(async move { s.acquire_prefetch("vm-bg", None).await });
        tokio::time::sleep(Duration::from_millis(35)).await;
        assert!(!prefetch_task.is_finished());

        // Free memory => available = 4096 - 512 - 2048 = 1536 MiB (> 1024 MiB).
        active_mib.store(2048, Ordering::Release);
        let permit = tokio::time::timeout(Duration::from_millis(300), prefetch_task)
            .await
            .expect("prefetch must resume once memory headroom recovers")
            .expect("join")
            .expect("permit");
        assert_eq!(permit.vm_id(), "vm-bg");
        drop(permit);
    }

    #[test]
    fn reap_access_recorder_preserves_first_touch_order_and_bounds_size() {
        let rec = ReapAccessRecorder::new(3);
        rec.record(42);
        rec.record(7);
        rec.record(42); // duplicate ignored
        rec.record(99);
        rec.record(100); // beyond cap ignored
        assert_eq!(rec.snapshot(), vec![42, 7, 99]);
    }
}
