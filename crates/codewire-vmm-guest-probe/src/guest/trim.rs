//! Bounded, best-effort `FITRIM` discard for the VM's writable ext4 mounts.
//!
//! Cloud Hypervisor attaches `state.raw`, `root.raw`, and optional `docker.raw`
//! with `sparse=on` (`VIRTIO_BLK_T_DISCARD` -> `fallocate(FALLOC_FL_PUNCH_HOLE)`),
//! and guest PID 1 holds guest `CAP_SYS_ADMIN` with zero host capability changes.
//!
//! One dedicated `"codewire-trim"` worker thread serializes every trim pass:
//! - **Pre-freeze (`trim_for_freeze`)**: invoked from `checkpoint::act` after
//!   `/workload` is frozen and `syncfs` has committed freed blocks, bounded so
//!   a slow or unsupported mount never delays or fails snapshot capture.
//! - **On idle**: periodically samples `/proc/stat` and mount free space while
//!   `/workload` is thawed, reclaiming sparse blocks once the guest goes quiet
//!   after activity or free-space growth without disturbing `idle_stop`.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};

use crate::workload_cgroup::{FreezerState, WorkloadCgroup};

/// `_IOWR('X', 121, struct fstrim_range)` on x86_64 and aarch64 Linux.
const FITRIM: u32 = 0xC018_5879;

/// Maximum bytes trimmed per single `FITRIM` ioctl (256 MiB = two 4 KiB-block
/// ext4 block groups), keeping each kernel call short so deadlines and
/// pre-freeze preemption take effect promptly.
const TRIM_CHUNK_BYTES: u64 = 256 * 1024 * 1024;

/// Minimum contiguous free extent length passed to `FITRIM`. `0` lets the
/// filesystem and virtio-blk queue apply `max(block_size, discard_granularity)`
/// so fragmented deletions (`node_modules`, build caches) are reclaimed too.
const TRIM_MINLEN_BYTES: u64 = 0;

/// How often the background worker samples guest CPU and mount free space.
const IDLE_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// Guest CPU busy time in one 30 s sample below which the VM counts as idle:
/// 1.5 s (5% of one vCPU), half of `idle_stop`'s 10% threshold.
const IDLE_CPU_BUSY_THRESHOLD_USEC: u64 = 1_500_000;

/// `/proc/stat` counts in `USER_HZ` ticks (100/s on Linux).
const MICROSECONDS_PER_TICK: u64 = 10_000;

/// Free-space growth on any mount that triggers an idle trim once the cooldown
/// has elapsed.
const IDLE_FREE_GROWTH_THRESHOLD_BYTES: u64 = 1024 * 1024;

/// Minimum spacing between two trim passes initiated by the idle loop.
const IDLE_TRIM_MIN_COOLDOWN: Duration = Duration::from_secs(60);

/// Periodic catch-all idle trim interval when neither CPU activity nor net
/// free-space growth was observed (for example, delete-then-rewrite churn).
const IDLE_TRIM_PERIODIC_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// Wall-clock ceiling for one background idle trim pass across all mounts.
const IDLE_TRIM_BUDGET: Duration = Duration::from_secs(5);

const PROC_STAT_PATH: &str = "/proc/stat";

/// Linux `struct fstrim_range` (`<linux/fs.h>`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FsTrimRange {
    pub start: u64,
    pub len: u64,
    pub minlen: u64,
}

const _: () = assert!(std::mem::size_of::<FsTrimRange>() == 24);

/// One writable guest mount eligible for `FITRIM`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TrimMount {
    pub path: &'static str,
    pub required: bool,
}

/// Persistent writable VM filesystems backed by sparse raw disk images in
/// legacy 3-disk layout:
/// - `/state` (`state.raw`): workspace, home, agent homes, control state
/// - `/generation` (`root.raw`): overlayfs upper, work, `/tmp` backing
/// - `/var/lib/docker` (`docker.raw`): optional Docker data disk
pub(super) const TRIM_MOUNTS: [TrimMount; 3] = [
    TrimMount {
        path: super::STATE_MOUNT_PATH,
        required: true,
    },
    TrimMount {
        path: super::ROOT_MOUNT_PATH,
        required: true,
    },
    TrimMount {
        path: super::DOCKER_DATA_PATH,
        required: false,
    },
];

/// Persistent writable VM filesystem in unified 1-disk layout (#7265):
/// `/state` backs `/generation` and optional `/var/lib/docker` via bind mounts
/// on the same ext4 superblock, so one `FITRIM` pass on `/state` covers the
/// entire disk without scanning it three times.
pub(super) const UNIFIED_TRIM_MOUNTS: [TrimMount; 1] = [TrimMount {
    path: super::STATE_MOUNT_PATH,
    required: true,
}];

pub(super) const fn trim_mounts_for_layout(unified: bool) -> &'static [TrimMount] {
    if unified {
        &UNIFIED_TRIM_MOUNTS
    } else {
        &TRIM_MOUNTS
    }
}

/// Result of attempting `FITRIM` on a single mount point.
#[derive(Debug)]
pub(crate) enum TrimMountOutcome {
    Trimmed {
        trimmed_bytes: u64,
    },
    TimedOut {
        trimmed_bytes: u64,
    },
    Cancelled {
        trimmed_bytes: u64,
    },
    Absent,
    Unsupported,
    ReadOnly,
    Busy {
        trimmed_bytes: u64,
    },
    Error {
        trimmed_bytes: u64,
        error: io::Error,
    },
}

impl TrimMountOutcome {
    pub(crate) fn trimmed_bytes(&self) -> u64 {
        match self {
            Self::Trimmed { trimmed_bytes }
            | Self::TimedOut { trimmed_bytes }
            | Self::Cancelled { trimmed_bytes }
            | Self::Busy { trimmed_bytes }
            | Self::Error { trimmed_bytes, .. } => *trimmed_bytes,
            Self::Absent | Self::Unsupported | Self::ReadOnly => 0,
        }
    }
}

/// Summary of one `FITRIM` pass across the VM's writable mounts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct TrimPassSummary {
    pub trimmed_bytes: u64,
    pub timed_out: bool,
    pub cancelled: bool,
}

/// Outcome returned to `checkpoint::Freeze` after requesting pre-freeze `FITRIM`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FreezeTrimResult {
    Completed(TrimPassSummary),
    TimedOut,
    Skipped,
}

/// Per-mount state retained across passes by the single trim worker.
#[derive(Clone, Copy, Debug, Default)]
struct MountState {
    unsupported: bool,
    low_water_free_bytes: Option<u64>,
}

/// Pure idle-trim scheduler state, tested without real clocks or syscalls.
#[derive(Debug)]
struct IdleScheduler {
    prev_cpu_busy_usec: Option<u64>,
    saw_activity_since_trim: bool,
    last_trim_at: Option<Instant>,
    min_cooldown: Duration,
    periodic_interval: Duration,
    busy_threshold_usec: u64,
    free_growth_threshold_bytes: u64,
}

impl IdleScheduler {
    fn new(
        min_cooldown: Duration,
        periodic_interval: Duration,
        busy_threshold_usec: u64,
        free_growth_threshold_bytes: u64,
    ) -> Self {
        Self {
            prev_cpu_busy_usec: None,
            saw_activity_since_trim: false,
            last_trim_at: None,
            min_cooldown,
            periodic_interval,
            busy_threshold_usec,
            free_growth_threshold_bytes,
        }
    }

    fn default_production() -> Self {
        Self::new(
            IDLE_TRIM_MIN_COOLDOWN,
            IDLE_TRIM_PERIODIC_INTERVAL,
            IDLE_CPU_BUSY_THRESHOLD_USEC,
            IDLE_FREE_GROWTH_THRESHOLD_BYTES,
        )
    }

    /// Records a completed trim pass (either pre-freeze or idle) and resets
    /// per-mount free-space baselines to `current_free`.
    fn note_trimmed(
        &mut self,
        now: Instant,
        mounts: &mut [MountState],
        current_free: &[Option<u64>],
    ) {
        self.last_trim_at = Some(now);
        self.saw_activity_since_trim = false;
        for (state, free) in mounts.iter_mut().zip(current_free.iter().copied()) {
            if free.is_some() {
                state.low_water_free_bytes = free;
            }
        }
    }

    /// Evaluates one poll tick and returns `true` when an idle trim should run.
    fn poll(
        &mut self,
        now: Instant,
        workload_thawed: bool,
        cpu_busy_usec: Option<u64>,
        mounts: &mut [MountState],
        current_free: &[Option<u64>],
    ) -> bool {
        let mut free_grew = false;
        for (state, free) in mounts.iter_mut().zip(current_free.iter().copied()) {
            if state.unsupported {
                continue;
            }
            let Some(free) = free else {
                continue;
            };
            match state.low_water_free_bytes {
                None => state.low_water_free_bytes = Some(free),
                Some(low_water) if free < low_water => {
                    state.low_water_free_bytes = Some(free);
                }
                Some(low_water)
                    if free.saturating_sub(low_water) >= self.free_growth_threshold_bytes =>
                {
                    free_grew = true;
                }
                Some(_) => {}
            }
        }

        let is_cpu_idle = match (self.prev_cpu_busy_usec, cpu_busy_usec) {
            (None, Some(current)) => {
                self.prev_cpu_busy_usec = Some(current);
                // First sample establishes the CPU baseline; wait one interval
                // before declaring the guest idle.
                return false;
            }
            (Some(prev), Some(current)) => {
                self.prev_cpu_busy_usec = Some(current);
                let busy = current.saturating_sub(prev) >= self.busy_threshold_usec;
                if busy {
                    self.saw_activity_since_trim = true;
                }
                !busy
            }
            (_, None) => false,
        };

        if !workload_thawed || !is_cpu_idle {
            return false;
        }

        let elapsed = self
            .last_trim_at
            .map(|last| now.saturating_duration_since(last));
        let cooldown_passed = elapsed.is_none_or(|d| d >= self.min_cooldown);
        let periodic_due = elapsed.is_none_or(|d| d >= self.periodic_interval);

        (cooldown_passed && (free_grew || self.saw_activity_since_trim)) || periodic_due
    }
}

struct PreFreezeRequest {
    id: u64,
    deadline: Instant,
    sync_first: bool,
    reply: mpsc::SyncSender<TrimPassSummary>,
}

#[derive(Default)]
struct SharedState {
    next_id: u64,
    pending_freeze: Option<PreFreezeRequest>,
    shutdown: bool,
}

struct TrimHandle {
    shared: Arc<(Mutex<SharedState>, Condvar)>,
    preempt_idle: Arc<AtomicBool>,
}

impl TrimHandle {
    fn trim_for_freeze(&self, budget: Duration) -> FreezeTrimResult {
        self.trim_with_sync(budget, false)
    }

    fn trim_with_sync(&self, budget: Duration, sync_first: bool) -> FreezeTrimResult {
        if budget.is_zero() {
            return FreezeTrimResult::Skipped;
        }
        let deadline = Instant::now() + budget;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let request_id = {
            let mut state = self.shared.0.lock().unwrap_or_else(PoisonError::into_inner);
            state.next_id = state.next_id.wrapping_add(1);
            let id = state.next_id;
            state.pending_freeze = Some(PreFreezeRequest {
                id,
                deadline,
                sync_first,
                reply: reply_tx,
            });
            self.preempt_idle.store(true, Ordering::Release);
            self.shared.1.notify_one();
            id
        };
        let wait = deadline.saturating_duration_since(Instant::now());
        match reply_rx.recv_timeout(wait) {
            Ok(summary) => FreezeTrimResult::Completed(summary),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let mut state = self.shared.0.lock().unwrap_or_else(PoisonError::into_inner);
                if state
                    .pending_freeze
                    .as_ref()
                    .is_some_and(|pending| pending.id == request_id)
                {
                    state.pending_freeze = None;
                    self.preempt_idle.store(false, Ordering::Release);
                }
                eprintln!(
                    "codewire guest: pre-freeze FITRIM timed out after {} ms; continuing freeze",
                    budget.as_millis()
                );
                FreezeTrimResult::TimedOut
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.preempt_idle.store(false, Ordering::Release);
                FreezeTrimResult::Skipped
            }
        }
    }
}

static WORKER: OnceLock<TrimHandle> = OnceLock::new();

/// Starts the single serialized guest `FITRIM` worker thread (`codewire-trim`).
/// Safe to call once during PID 1 boot after writable mounts and cgroups exist.
pub(super) fn start(unified_disk: bool) -> Result<()> {
    let shared = Arc::new((Mutex::new(SharedState::default()), Condvar::new()));
    let preempt_idle = Arc::new(AtomicBool::new(false));
    let worker_shared = Arc::clone(&shared);
    let worker_preempt = Arc::clone(&preempt_idle);
    thread::Builder::new()
        .name("codewire-trim".to_owned())
        .spawn(move || {
            run_worker_loop(
                worker_shared,
                worker_preempt,
                IDLE_POLL_INTERVAL,
                IDLE_TRIM_BUDGET,
                IdleScheduler::default_production(),
                production_backend(unified_disk),
            );
        })
        .context("spawn the guest FITRIM worker")?;
    if let Err(handle) = WORKER.set(TrimHandle {
        shared,
        preempt_idle,
    }) {
        // Only one trim worker is installed per boot.
        let mut state = handle
            .shared
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.shutdown = true;
        handle.shared.1.notify_one();
    }
    Ok(())
}

/// Runs a bounded, best-effort `FITRIM` pass across `/state`, `/generation`,
/// and optional `/var/lib/docker` before the VMM pauses for a snapshot,
/// suspend, or hibernate. Never fails or thaws the workload.
pub(super) fn trim_for_freeze(budget: Duration) -> FreezeTrimResult {
    if budget.is_zero() {
        return FreezeTrimResult::Skipped;
    }
    match WORKER.get() {
        Some(handle) => handle.trim_for_freeze(budget),
        None => FreezeTrimResult::Skipped,
    }
}

/// Runs a bounded, best-effort `syncfs` + `FITRIM` pass across writable mounts
/// before sparse snapshot capture or direct host-side suspend when the guest
/// has not already run `checkpoint::Freeze` (#9045).
pub(super) fn trim_for_capture(budget: Duration) -> FreezeTrimResult {
    if budget.is_zero() {
        return FreezeTrimResult::Skipped;
    }
    match WORKER.get() {
        Some(handle) => handle.trim_with_sync(budget, true),
        None => FreezeTrimResult::Skipped,
    }
}

trait WorkerBackend {
    fn mount_count(&self) -> usize;
    fn workload_thawed(&self) -> bool;
    fn read_cpu_busy_usec(&self) -> Option<u64>;
    fn read_free_bytes(&self, index: usize) -> Option<u64>;
    fn trim_mount(
        &mut self,
        index: usize,
        deadline: Instant,
        sync_first: bool,
        cancel: Option<&AtomicBool>,
    ) -> TrimMountOutcome;
    fn mount_label(&self, index: usize) -> &str;
}

struct ProductionBackend {
    mounts: &'static [TrimMount],
}

fn production_backend(unified_disk: bool) -> ProductionBackend {
    ProductionBackend {
        mounts: trim_mounts_for_layout(unified_disk),
    }
}

impl WorkerBackend for ProductionBackend {
    fn mount_count(&self) -> usize {
        self.mounts.len()
    }

    fn workload_thawed(&self) -> bool {
        WorkloadCgroup::at(Path::new(super::CGROUP_HIERARCHY_PATH))
            .state()
            .is_ok_and(|state| state == FreezerState::Thawed)
    }

    fn read_cpu_busy_usec(&self) -> Option<u64> {
        let stat = fs::read_to_string(PROC_STAT_PATH).ok()?;
        parse_guest_busy_usec(&stat)
    }

    fn read_free_bytes(&self, index: usize) -> Option<u64> {
        let mount = self.mounts.get(index)?;
        let file = open_mount_dir(Path::new(mount.path)).ok()?;
        filesystem_free_bytes(&file)
    }

    fn trim_mount(
        &mut self,
        index: usize,
        deadline: Instant,
        sync_first: bool,
        cancel: Option<&AtomicBool>,
    ) -> TrimMountOutcome {
        let mount = self.mounts[index];
        trim_mount_path_inner(
            Path::new(mount.path),
            mount.required,
            deadline,
            sync_first,
            cancel,
        )
    }

    fn mount_label(&self, index: usize) -> &str {
        self.mounts[index].path
    }
}

fn run_worker_loop(
    shared: Arc<(Mutex<SharedState>, Condvar)>,
    preempt_idle: Arc<AtomicBool>,
    poll_interval: Duration,
    idle_budget: Duration,
    mut scheduler: IdleScheduler,
    mut backend: impl WorkerBackend,
) {
    let mount_count = backend.mount_count();
    let mut mount_states = vec![MountState::default(); mount_count];
    // Capture initial free-space baselines at startup so a deletion right after
    // boot is visible on the first idle poll.
    let initial_free: Vec<_> = (0..mount_count)
        .map(|index| backend.read_free_bytes(index))
        .collect();
    for (state, free) in mount_states.iter_mut().zip(initial_free) {
        state.low_water_free_bytes = free;
    }

    loop {
        let request = {
            let mut state = shared.0.lock().unwrap_or_else(PoisonError::into_inner);
            if state.shutdown {
                return;
            }
            let pending = if let Some(req) = state.pending_freeze.take() {
                Some(req)
            } else {
                let (mut state, _) = shared
                    .1
                    .wait_timeout(state, poll_interval)
                    .unwrap_or_else(PoisonError::into_inner);
                if state.shutdown {
                    return;
                }
                state.pending_freeze.take()
            };
            if pending.is_some() {
                preempt_idle.store(false, Ordering::Release);
            }
            pending
        };

        if let Some(req) = request {
            let summary = run_trim_pass(
                &mut backend,
                &mut mount_states,
                req.deadline,
                req.sync_first,
                None,
                if req.sync_first {
                    "pre-capture"
                } else {
                    "pre-freeze"
                },
            );
            let now = Instant::now();
            let current_free: Vec<_> = (0..mount_count)
                .map(|index| {
                    if mount_states[index].unsupported {
                        None
                    } else {
                        backend.read_free_bytes(index)
                    }
                })
                .collect();
            scheduler.note_trimmed(now, &mut mount_states, &current_free);
            // Best effort: the freeze caller may have already timed out and moved on.
            let _ = req.reply.send(summary);
            continue;
        }

        if preempt_idle.load(Ordering::Acquire) {
            continue;
        }

        let now = Instant::now();
        let current_free: Vec<_> = (0..mount_count)
            .map(|index| {
                if mount_states[index].unsupported {
                    None
                } else {
                    backend.read_free_bytes(index)
                }
            })
            .collect();
        let workload_thawed = backend.workload_thawed();
        let cpu_busy_usec = backend.read_cpu_busy_usec();
        if !scheduler.poll(
            now,
            workload_thawed,
            cpu_busy_usec,
            &mut mount_states,
            &current_free,
        ) {
            continue;
        }

        let summary = run_trim_pass(
            &mut backend,
            &mut mount_states,
            Instant::now() + idle_budget,
            true,
            Some(&preempt_idle),
            "idle",
        );
        if !summary.cancelled {
            let after_free: Vec<_> = (0..mount_count)
                .map(|index| {
                    if mount_states[index].unsupported {
                        None
                    } else {
                        backend.read_free_bytes(index)
                    }
                })
                .collect();
            scheduler.note_trimmed(Instant::now(), &mut mount_states, &after_free);
        }
    }
}

fn run_trim_pass(
    backend: &mut impl WorkerBackend,
    mount_states: &mut [MountState],
    deadline: Instant,
    sync_first: bool,
    cancel: Option<&AtomicBool>,
    context_label: &str,
) -> TrimPassSummary {
    let mut summary = TrimPassSummary::default();
    for (index, state) in mount_states.iter_mut().enumerate() {
        if state.unsupported {
            continue;
        }
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            summary.cancelled = true;
            break;
        }
        if Instant::now() >= deadline {
            summary.timed_out = true;
            break;
        }
        let outcome = backend.trim_mount(index, deadline, sync_first, cancel);
        summary.trimmed_bytes = summary
            .trimmed_bytes
            .saturating_add(outcome.trimmed_bytes());
        match outcome {
            TrimMountOutcome::Trimmed { .. } | TrimMountOutcome::Absent => {}
            TrimMountOutcome::Unsupported => {
                state.unsupported = true;
            }
            TrimMountOutcome::ReadOnly => {
                eprintln!(
                    "codewire guest: {context_label} FITRIM skipped read-only mount {}",
                    backend.mount_label(index)
                );
            }
            TrimMountOutcome::Busy { .. } => {
                eprintln!(
                    "codewire guest: {context_label} FITRIM skipped busy mount {}",
                    backend.mount_label(index)
                );
            }
            TrimMountOutcome::TimedOut { .. } => {
                summary.timed_out = true;
                break;
            }
            TrimMountOutcome::Cancelled { .. } => {
                summary.cancelled = true;
                break;
            }
            TrimMountOutcome::Error { error, .. } => {
                eprintln!(
                    "codewire guest: {context_label} FITRIM failed on {}: {error}",
                    backend.mount_label(index)
                );
            }
        }
    }
    summary
}

/// Runs chunked, deadline-bounded `FITRIM` on a single filesystem mount point.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn trim_mount_path(path: &Path, required: bool, deadline: Instant) -> TrimMountOutcome {
    trim_mount_path_inner(path, required, deadline, false, None)
}

fn trim_mount_path_inner(
    path: &Path,
    required: bool,
    deadline: Instant,
    sync_first: bool,
    cancel: Option<&AtomicBool>,
) -> TrimMountOutcome {
    let file = match open_mount_dir(path) {
        Ok(file) => file,
        Err(error) if !required && error.kind() == io::ErrorKind::NotFound => {
            return TrimMountOutcome::Absent;
        }
        Err(error) => {
            return TrimMountOutcome::Error {
                trimmed_bytes: 0,
                error,
            };
        }
    };
    if sync_first {
        // Best-effort flush before an idle trim so recently unlinked extents
        // are committed in ext4's journal before scanning free groups; failure
        // (e.g. read-only mount) is handled cleanly by the FITRIM call below.
        let _ = rustix::fs::syncfs(&file);
    }
    let total_bytes = filesystem_total_bytes(&file);
    trim_range_loop(total_bytes, TRIM_CHUNK_BYTES, deadline, cancel, |range| {
        ioctl_fitrim(&file, range)
    })
}

fn trim_range_loop(
    total_bytes: Option<u64>,
    chunk_bytes: u64,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
    mut issue_ioctl: impl FnMut(&mut FsTrimRange) -> io::Result<u64>,
) -> TrimMountOutcome {
    let mut trimmed_bytes = 0_u64;
    let Some(total) = total_bytes.filter(|bytes| *bytes > 0) else {
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return TrimMountOutcome::Cancelled { trimmed_bytes };
        }
        if Instant::now() >= deadline {
            return TrimMountOutcome::TimedOut { trimmed_bytes };
        }
        let mut range = FsTrimRange {
            start: 0,
            len: u64::MAX,
            minlen: TRIM_MINLEN_BYTES,
        };
        return match issue_ioctl(&mut range) {
            Ok(bytes) => TrimMountOutcome::Trimmed {
                trimmed_bytes: bytes,
            },
            Err(error) => classify_fitrim_error(error, 0, 0),
        };
    };

    let step = chunk_bytes.max(1);
    let mut offset = 0_u64;
    while offset < total {
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return TrimMountOutcome::Cancelled { trimmed_bytes };
        }
        if Instant::now() >= deadline {
            return TrimMountOutcome::TimedOut { trimmed_bytes };
        }
        let len = step.min(total - offset);
        let mut range = FsTrimRange {
            start: offset,
            len,
            minlen: TRIM_MINLEN_BYTES,
        };
        match issue_ioctl(&mut range) {
            Ok(bytes) => {
                trimmed_bytes = trimmed_bytes.saturating_add(bytes);
                offset = offset.saturating_add(len);
            }
            Err(error) => {
                if offset > 0 && error.raw_os_error() == Some(libc::EINVAL) {
                    // `ext4_trim_fs` returns EINVAL once `start` reaches or
                    // passes the last filesystem block.
                    return TrimMountOutcome::Trimmed { trimmed_bytes };
                }
                return classify_fitrim_error(error, offset, trimmed_bytes);
            }
        }
    }
    TrimMountOutcome::Trimmed { trimmed_bytes }
}

fn classify_fitrim_error(error: io::Error, _offset: u64, trimmed_bytes: u64) -> TrimMountOutcome {
    match error.raw_os_error() {
        Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::ENOSYS) => TrimMountOutcome::Unsupported,
        Some(libc::EROFS) => TrimMountOutcome::ReadOnly,
        Some(libc::EBUSY) => TrimMountOutcome::Busy { trimmed_bytes },
        _ => TrimMountOutcome::Error {
            trimmed_bytes,
            error,
        },
    }
}

fn open_mount_dir(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn filesystem_total_bytes(file: &File) -> Option<u64> {
    let stat = rustix::fs::fstatvfs(file).ok()?;
    let total = stat.f_blocks.saturating_mul(stat.f_frsize);
    (total > 0).then_some(total)
}

fn filesystem_free_bytes(file: &File) -> Option<u64> {
    let stat = rustix::fs::fstatvfs(file).ok()?;
    Some(stat.f_bfree.saturating_mul(stat.f_frsize))
}

// `FITRIM as _`: ioctl(2)'s request is `c_ulong` on glibc and `c_int` on musl,
// the guest's libc.
fn ioctl_fitrim(file: &File, range: &mut FsTrimRange) -> io::Result<u64> {
    // SAFETY: `file` is a live open directory descriptor and `range` points to
    // an initialized, writable `struct fstrim_range` of the exact ABI layout
    // read and updated by Linux's `FITRIM` ioctl.
    if unsafe { libc::ioctl(file.as_raw_fd(), FITRIM as _, range as *mut FsTrimRange) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(range.len)
}

/// Parses guest busy CPU microseconds (`user + nice + system + irq + softirq`)
/// from `/proc/stat`'s aggregate `cpu ` line.
fn parse_guest_busy_usec(stat: &str) -> Option<u64> {
    let times = stat
        .lines()
        .find_map(|line| line.strip_prefix("cpu "))?
        .split_whitespace()
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    // user nice system idle iowait irq softirq
    let [user, nice, system, _idle, _iowait, irq, softirq, ..] = times[..] else {
        return None;
    };
    Some(
        user.saturating_add(nice)
            .saturating_add(system)
            .saturating_add(irq)
            .saturating_add(softirq)
            .saturating_mul(MICROSECONDS_PER_TICK),
    )
}

#[cfg(test)]
mod tests;
