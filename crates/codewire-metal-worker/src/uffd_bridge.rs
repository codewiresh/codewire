//! Linux `userfaultfd` fault-loop adapter with fail-closed fallback (#8109
//! Milestone 3 Slice 3).
//!
//! Bridges kernel `UFFD_EVENT_PAGEFAULT` notifications (via `/dev/userfaultfd`
//! or `SYS_userfaultfd`) to [`UffdPager::handle_demand_fault`] while streaming
//! remaining chunks in the background. When kernel `userfaultfd` is unavailable
//! (e.g. unprivileged test containers with `vm.unprivileged_userfaultfd=0`),
//! [`UffdFallbackPolicy::FailClosed`] refuses startup cleanly while
//! [`UffdFallbackPolicy::InMemoryFallback`] allows deterministic container
//! tests without weakening production defaults.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::error::WorkerError;
use crate::uffd::{
    CachedChunkSource, ChunkManifest, ChunkSource, FaultResolution, InMemoryPageResolver,
    PageResolver, UffdCapability, UffdPager, UffdPagerStats, UffdRegionMapping,
    probe_uffd_capability,
};
use crate::uffd_scheduler::DownloadScheduler;

/// Default timeout for the Cloud Hypervisor `vm.restore` external UFFD
/// `SCM_RIGHTS` handover over `<vm_state_dir>/uffd.sock`.
pub const DEFAULT_UFFD_HANDOVER_TIMEOUT: Duration = Duration::from_secs(15);

/// Default bounded concurrency for concurrent `AsyncFd` UFFD demand-fault
/// resolution workers (#8109, #8538).
pub const DEFAULT_UFFD_FAULT_CONCURRENCY: usize = 16;

/// Hard upper bound on concurrent UFFD demand-fault resolution workers per VM.
pub const MAX_UFFD_FAULT_CONCURRENCY: usize = 64;

/// Handshake request sent by `cw-metal-worker` to a restoring VMM over
/// `uffd.sock` (optionally carrying an open `/dev/userfaultfd` descriptor via
/// `SCM_RIGHTS` so the VMM can call `USERFAULTFD_IOC_NEW` while
/// `SYS_userfaultfd` remains denied in seccomp).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UffdHandoverRequest {
    pub op: String,
}

impl UffdHandoverRequest {
    pub fn create_uffd() -> Self {
        Self {
            op: "create_uffd".to_owned(),
        }
    }
}

/// Guest-RAM mapping table sent by a restoring VMM alongside its `userfaultfd`
/// descriptor over `uffd.sock` (`SCM_RIGHTS`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UffdHandoverMessage {
    pub regions: Vec<UffdRegionMapping>,
}

/// Ready acknowledgement sent by `cw-metal-worker` once `UFFDIO_REGISTER` and
/// the kernel fault-loop thread are active so the VMM may resume vCPUs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UffdHandoverAck {
    pub status: String,
}

impl UffdHandoverAck {
    pub fn ready() -> Self {
        Self {
            status: "ready".to_owned(),
        }
    }
}

/// Callback invoked when the kernel UFFD fault loop aborts on an unrecoverable
/// error, allowing a VM supervisor to terminate the guest instead of letting it
/// execute on missing RAM.
pub type FatalFaultCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// Policy governing behavior when host kernel `userfaultfd` is unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UffdFallbackPolicy {
    /// Production default: fail closed if neither `/dev/userfaultfd` nor
    /// `SYS_userfaultfd` is permitted by the host kernel.
    FailClosed,
    /// Unprivileged test-container fallback: degrade cleanly to
    /// [`InMemoryPageResolver`] when kernel UFFD is unavailable.
    InMemoryFallback,
}

/// Active backing mode selected by [`UffdBridge::start`] or
/// [`UffdBridge::attach_external_uffd`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UffdBridgeMode {
    /// Local kernel `userfaultfd` over an internal `AnonymousGuestMapping`.
    KernelUffd,
    /// Kernel `userfaultfd` attached directly to an external Cloud Hypervisor
    /// VMM's guest RAM via `SCM_RIGHTS` handover during `vm.restore`.
    ExternalKernelUffd,
    /// Explicit test-only in-memory fallback when kernel UFFD is unavailable.
    InMemoryFallback,
}

#[cfg(target_os = "linux")]
mod kernel_bridge {
    use std::io;
    use std::os::fd::{AsRawFd, RawFd};
    use std::ptr::NonNull;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};

    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;
    use tokio::sync::{Semaphore, watch};
    use tokio::task::{JoinHandle, JoinSet};

    use super::{DEFAULT_UFFD_FAULT_CONCURRENCY, FatalFaultCallback, MAX_UFFD_FAULT_CONCURRENCY};
    use crate::error::WorkerError;
    use crate::uffd::linux_uffd::LinuxUffdSession;
    use crate::uffd::{HOST_PAGE_SIZE, UffdPager};

    /// Maximum `UffdMsg` events drained per `read(2)` syscall.
    const UFFD_READ_BATCH_SIZE: usize = 32;

    /// RAII anonymous `MAP_PRIVATE | MAP_ANONYMOUS` guest-RAM mapping.
    ///
    /// Note: any [`LinuxUffdSession`] registered over this mapping MUST be
    /// unregistered before [`AnonymousGuestMapping`] is unmapped.
    pub struct AnonymousGuestMapping {
        ptr: NonNull<u8>,
        len: usize,
    }

    // SAFETY: The underlying anonymous mapping is owned exclusively by this
    // struct and synchronized through `userfaultfd` page-resolution ioctls.
    unsafe impl Send for AnonymousGuestMapping {}
    // SAFETY: Concurrent reads of resolved pages and UFFD ioctls are thread-safe.
    unsafe impl Sync for AnonymousGuestMapping {}

    impl AnonymousGuestMapping {
        pub fn allocate(len: usize) -> Result<Self, WorkerError> {
            if len == 0 || !len.is_multiple_of(HOST_PAGE_SIZE) {
                return Err(WorkerError::Uffd(format!(
                    "anonymous guest mapping length {len} must be non-zero and {HOST_PAGE_SIZE}-byte aligned"
                )));
            }
            // SAFETY: Anonymous private mapping with `fd = -1` and `offset = 0`.
            let raw = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if raw == libc::MAP_FAILED {
                return Err(WorkerError::Uffd(format!(
                    "mmap anonymous guest memory ({len} bytes) failed: {}",
                    io::Error::last_os_error()
                )));
            }
            let ptr = NonNull::new(raw.cast::<u8>())
                .ok_or_else(|| WorkerError::Uffd("mmap returned null pointer".into()))?;
            Ok(Self { ptr, len })
        }

        pub fn base_addr(&self) -> usize {
            self.ptr.as_ptr() as usize
        }

        pub fn len(&self) -> usize {
            self.len
        }

        pub fn as_ptr(&self) -> *const u8 {
            self.ptr.as_ptr()
        }
    }

    impl Drop for AnonymousGuestMapping {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was returned by `mmap` with length `self.len`.
            let _ = unsafe { libc::munmap(self.ptr.as_ptr().cast::<libc::c_void>(), self.len) };
        }
    }

    /// Wrapper keeping `Arc<LinuxUffdSession>` alive for the exact lifetime of
    /// its `tokio::io::unix::AsyncFd` epoll registration.
    struct UffdFdRef(Arc<LinuxUffdSession>);

    impl AsRawFd for UffdFdRef {
        fn as_raw_fd(&self) -> RawFd {
            self.0.raw_fd()
        }
    }

    /// Running fault-dispatcher handle (direct Tokio task on multi-threaded
    /// runtimes, or dedicated single-thread Tokio reactor thread when invoked
    /// from a `current_thread` runtime so synchronous `read_guest_bytes` calls
    /// in unit tests never deadlock).
    pub enum FaultLoopHandle {
        Task(JoinHandle<()>),
        Thread(std::thread::JoinHandle<()>),
    }

    /// Synchronous VMM kill target pinning a live external VMM process via
    /// `pidfd_open(2)` (with `libc::kill` fallback) so `abort_fatal` can
    /// synchronously `SIGKILL` the VMM strictly BEFORE `UFFDIO_UNREGISTER`.
    pub struct VmmKillTarget {
        pid: u32,
        pidfd: Option<std::os::fd::OwnedFd>,
    }

    impl VmmKillTarget {
        /// Construct a kill target for `pid`, refusing PID 0, PID 1, or the
        /// current worker process itself.
        pub fn from_pid(pid: u32) -> Option<Self> {
            if pid <= 1 || pid == std::process::id() {
                return None;
            }
            let raw_pid = libc::pid_t::try_from(pid).ok()?;
            // SAFETY: `SYS_pidfd_open` takes a positive `pid_t` and `flags=0`,
            // returning a new fd or `-1` on error.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, raw_pid, 0 as libc::c_uint) };
            let pidfd = if fd >= 0 {
                use std::os::fd::FromRawFd as _;
                // SAFETY: `fd` is a newly created valid file descriptor owned by us.
                Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as RawFd) })
            } else {
                None
            };
            Some(Self { pid, pidfd })
        }

        /// Synchronously deliver `SIGKILL` to the target VMM process via
        /// `pidfd_send_signal(2)` (falling back to `libc::kill(2)`).
        pub fn kill_sync(&self) {
            if let Some(pidfd) = self.pidfd.as_ref() {
                // SAFETY: `pidfd` is a valid open pidfd; `siginfo` is null and `flags=0`.
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        pidfd.as_raw_fd(),
                        libc::SIGKILL,
                        std::ptr::null::<libc::siginfo_t>(),
                        0 as libc::c_uint,
                    )
                };
                if rc == 0 {
                    return;
                }
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOSYS) {
                    // ESRCH means the process already exited; other errors are logged.
                    if err.raw_os_error() != Some(libc::ESRCH) {
                        tracing::warn!(
                            pid = self.pid,
                            error = %err,
                            "pidfd_send_signal(SIGKILL) failed during fatal UFFD abort"
                        );
                    }
                    return;
                }
            }
            if let Ok(raw_pid) = libc::pid_t::try_from(self.pid)
                && raw_pid > 1
            {
                // SAFETY: `raw_pid` is strictly > 1 and not the current process.
                let rc = unsafe { libc::kill(raw_pid, libc::SIGKILL) };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ESRCH) {
                        tracing::warn!(
                            pid = self.pid,
                            error = %err,
                            "kill(SIGKILL) failed during fatal UFFD abort"
                        );
                    }
                }
            }
        }
    }

    #[derive(Clone)]
    struct FaultDispatcherContext {
        session: Arc<LinuxUffdSession>,
        pager: Arc<UffdPager>,
        stop_flag: Arc<AtomicBool>,
        stop_tx: watch::Sender<bool>,
        fatal_error: Arc<Mutex<Option<String>>>,
        on_fatal_fault: Option<FatalFaultCallback>,
        vmm_kill_target: Option<Arc<VmmKillTarget>>,
        mapping: Option<Arc<AnonymousGuestMapping>>,
        concurrency: usize,
    }

    /// Execute the fatal UFFD abort sequence in strict order:
    /// 1. Synchronously `SIGKILL` the VMM (when `first_abort` and a target is
    ///    pinned) so faulted vCPUs can never resume on zero-filled pages.
    /// 2. Invoke `on_fatal_fault` (when `first_abort`) to schedule full VM
    ///    teardown.
    /// 3. Call `unregister()` so any remaining kernel waiter exits cleanly.
    pub(super) fn run_fatal_abort_sequence(
        first_abort: bool,
        vmm_kill_target: Option<&VmmKillTarget>,
        on_fatal_fault: Option<&FatalFaultCallback>,
        reason: &str,
        unregister: impl FnOnce(),
    ) {
        if first_abort {
            if let Some(target) = vmm_kill_target {
                target.kill_sync();
            }
            if let Some(cb) = on_fatal_fault {
                cb(reason);
            }
        }
        unregister();
    }

    impl FaultDispatcherContext {
        fn is_stopped(&self) -> bool {
            self.stop_flag.load(Ordering::Acquire) || self.pager.is_cancelled()
        }

        fn abort_fatal(&self, reason: String) {
            let first_abort = !self.stop_flag.swap(true, Ordering::AcqRel);
            {
                let mut slot = self
                    .fatal_error
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if slot.is_none() {
                    *slot = Some(reason.clone());
                }
            }
            let _ = self.stop_tx.send_replace(true);
            self.pager.cancel();
            run_fatal_abort_sequence(
                first_abort,
                self.vmm_kill_target.as_deref(),
                self.on_fatal_fault.as_ref(),
                &reason,
                || self.session.unregister(),
            );
        }
    }

    fn spawn_fault_worker(
        in_flight: &mut JoinSet<()>,
        ctx: FaultDispatcherContext,
        permit: tokio::sync::OwnedSemaphorePermit,
        guest_offset: u64,
    ) {
        in_flight.spawn(async move {
            let _permit = permit;
            let _mapping_guard = ctx.mapping.as_ref().map(Arc::clone);
            if ctx.is_stopped() {
                return;
            }
            if let Err(err) = ctx.pager.handle_demand_fault(guest_offset).await {
                if ctx.stop_flag.load(Ordering::Acquire) {
                    return;
                }
                let reason = format!(
                    "kernel UFFD demand fault resolution failed at offset {guest_offset}: {err}"
                );
                tracing::warn!(
                    snapshot_id = %ctx.pager.manifest().snapshot_id,
                    guest_offset,
                    error = %err,
                    "kernel UFFD demand fault resolution failed; unregistering UFFD region"
                );
                ctx.abort_fatal(reason);
            }
        });
    }

    async fn run_async_fault_loop(async_fd: AsyncFd<UffdFdRef>, ctx: FaultDispatcherContext) {
        let mut stop_rx = ctx.stop_tx.subscribe();
        let permits = Arc::new(Semaphore::new(ctx.concurrency));
        let mut in_flight: JoinSet<()> = JoinSet::new();
        let mut batch: Vec<u64> = Vec::with_capacity(UFFD_READ_BATCH_SIZE);

        'outer: loop {
            while let Some(joined) = in_flight.try_join_next() {
                if let Err(err) = joined
                    && err.is_panic()
                {
                    ctx.abort_fatal(format!("kernel UFFD fault worker panicked: {err}"));
                    break 'outer;
                }
            }
            if ctx.is_stopped() {
                break;
            }

            let mut guard = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                Some(joined) = in_flight.join_next(), if !in_flight.is_empty() => {
                    if let Err(err) = joined && err.is_panic() {
                        ctx.abort_fatal(format!("kernel UFFD fault worker panicked: {err}"));
                        break;
                    }
                    continue;
                }
                readable = async_fd.readable() => match readable {
                    Ok(g) => g,
                    Err(err) => {
                        let reason = format!("kernel UFFD AsyncFd readable error: {err}");
                        tracing::warn!(
                            snapshot_id = %ctx.pager.manifest().snapshot_id,
                            error = %err,
                            "kernel UFFD AsyncFd readable error; unregistering UFFD region"
                        );
                        ctx.abort_fatal(reason);
                        break;
                    }
                },
            };

            loop {
                if ctx.is_stopped() {
                    break 'outer;
                }
                batch.clear();
                match guard.try_io(|inner| {
                    inner
                        .get_ref()
                        .0
                        .try_read_pagefault_batch(&mut batch, UFFD_READ_BATCH_SIZE)
                }) {
                    Ok(Ok(_count)) => {
                        for &guest_offset in &batch {
                            if ctx.is_stopped() {
                                break 'outer;
                            }
                            let permit = tokio::select! {
                                biased;
                                _ = stop_rx.changed() => break 'outer,
                                acquired = Arc::clone(&permits).acquire_owned() => match acquired {
                                    Ok(p) => p,
                                    Err(_) => break 'outer,
                                },
                            };
                            if ctx.is_stopped() {
                                break 'outer;
                            }
                            spawn_fault_worker(&mut in_flight, ctx.clone(), permit, guest_offset);
                        }
                    }
                    Ok(Err(err)) => {
                        let reason = format!("kernel UFFD fault loop read error: {err}");
                        tracing::warn!(
                            snapshot_id = %ctx.pager.manifest().snapshot_id,
                            error = %err,
                            "kernel UFFD fault loop read error; unregistering UFFD region"
                        );
                        ctx.abort_fatal(reason);
                        break 'outer;
                    }
                    Err(_would_block) => {
                        break;
                    }
                }
            }
        }

        in_flight.abort_all();
    }

    /// Spawn a bounded concurrent `AsyncFd` UFFD fault dispatcher.
    ///
    /// On multi-threaded Tokio runtimes (production `cw-metal-worker`), the
    /// `AsyncFd` dispatcher and its bounded fault workers run directly on
    /// `rt_handle` with zero dedicated OS threads. On `current_thread` runtimes
    /// (e.g. default `#[tokio::test]`), it hosts the same async `AsyncFd`
    /// dispatcher on a dedicated single-thread Tokio reactor so synchronous
    /// `read_guest_bytes()` calls on the test thread cannot deadlock.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_fault_loop(
        session: Arc<LinuxUffdSession>,
        pager: Arc<UffdPager>,
        stop_flag: Arc<AtomicBool>,
        stop_tx: watch::Sender<bool>,
        fatal_error: Arc<Mutex<Option<String>>>,
        on_fatal_fault: Option<FatalFaultCallback>,
        vmm_kill_target: Option<Arc<VmmKillTarget>>,
        mapping: Option<Arc<AnonymousGuestMapping>>,
        concurrency: usize,
        rt_handle: tokio::runtime::Handle,
    ) -> Result<FaultLoopHandle, WorkerError> {
        let bounded_concurrency = concurrency
            .clamp(1, MAX_UFFD_FAULT_CONCURRENCY)
            .max(1.min(DEFAULT_UFFD_FAULT_CONCURRENCY));
        let ctx = FaultDispatcherContext {
            session: Arc::clone(&session),
            pager,
            stop_flag,
            stop_tx,
            fatal_error,
            on_fatal_fault,
            vmm_kill_target,
            mapping,
            concurrency: bounded_concurrency,
        };

        if rt_handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            let _enter = rt_handle.enter();
            // SAFETY: `UffdFdRef` holds an `Arc<LinuxUffdSession>` whose
            // `OwnedFd` stays open and valid until after `AsyncFd` drops.
            let async_fd =
                unsafe { AsyncFd::register_with_interest(UffdFdRef(session), Interest::READABLE) }
                    .map_err(|err| WorkerError::Uffd(format!("register UFFD AsyncFd: {err}")))?;
            let task = rt_handle.spawn(run_async_fault_loop(async_fd, ctx));
            return Ok(FaultLoopHandle::Task(task));
        }

        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), WorkerError>>(1);
        let thread_name = format!("uffd-async-{}", ctx.pager.manifest().snapshot_id);
        let thread = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = ready_tx.send(Err(WorkerError::Uffd(format!(
                            "build UFFD AsyncFd runtime: {err}"
                        ))));
                        return;
                    }
                };
                rt.block_on(async move {
                    // SAFETY: `UffdFdRef` holds an `Arc<LinuxUffdSession>` whose
                    // `OwnedFd` stays open and valid until after `AsyncFd` drops.
                    let async_fd = match unsafe {
                        AsyncFd::register_with_interest(UffdFdRef(session), Interest::READABLE)
                    } {
                        Ok(fd) => {
                            let _ = ready_tx.send(Ok(()));
                            fd
                        }
                        Err(err) => {
                            let _ = ready_tx.send(Err(WorkerError::Uffd(format!(
                                "register UFFD AsyncFd: {err}"
                            ))));
                            return;
                        }
                    };
                    run_async_fault_loop(async_fd, ctx).await;
                });
            })
            .map_err(|err| WorkerError::Uffd(format!("spawn UFFD AsyncFd thread: {err}")))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(FaultLoopHandle::Thread(thread)),
            Ok(Err(err)) => {
                // Join the thread that exited immediately on setup failure.
                let _ = thread.join();
                Err(err)
            }
            Err(_) => {
                let _ = thread.join();
                Err(WorkerError::Uffd(
                    "UFFD AsyncFd thread terminated before initialization".into(),
                ))
            }
        }
    }
}

/// Active UFFD lazy-paging bridge pairing a [`UffdPager`] with either a real
/// Linux kernel `userfaultfd` fault-loop or an explicit test-only in-memory
/// fallback.
pub struct UffdBridge {
    mode: UffdBridgeMode,
    pager: Arc<UffdPager>,
    stop_flag: Arc<AtomicBool>,
    stop_tx: tokio::sync::watch::Sender<bool>,
    fatal_error: Arc<Mutex<Option<String>>>,
    prefetch_task: Mutex<Option<JoinHandle<Result<UffdPagerStats, WorkerError>>>>,
    #[cfg(target_os = "linux")]
    fault_loop: Mutex<Option<kernel_bridge::FaultLoopHandle>>,
    #[cfg(target_os = "linux")]
    _kernel_session: Option<Arc<crate::uffd::linux_uffd::LinuxUffdSession>>,
    // Field drop order: `_kernel_session` MUST be declared before `_mapping` so
    // `UFFDIO_UNREGISTER` runs before `munmap`.
    #[cfg(target_os = "linux")]
    _mapping: Option<Arc<kernel_bridge::AnonymousGuestMapping>>,
    in_memory_resolver: Option<Arc<InMemoryPageResolver>>,
}

impl UffdBridge {
    /// Start a UFFD bridge using the host kernel's real `userfaultfd`
    /// capability probe and the supplied [`UffdFallbackPolicy`].
    pub fn start(
        manifest: ChunkManifest,
        upstream: Arc<dyn ChunkSource>,
        max_mem_cache_bytes: usize,
        policy: UffdFallbackPolicy,
        spawn_background_prefetch: bool,
    ) -> Result<Self, WorkerError> {
        let cap = probe_uffd_capability();
        Self::start_with_capability(
            manifest,
            upstream,
            max_mem_cache_bytes,
            policy,
            spawn_background_prefetch,
            cap,
        )
    }

    /// Start a UFFD bridge with an explicit [`UffdCapability`] (enabling
    /// deterministic fail-closed fallback tests on hosts where kernel UFFD is
    /// otherwise available).
    pub fn start_with_capability(
        manifest: ChunkManifest,
        upstream: Arc<dyn ChunkSource>,
        max_mem_cache_bytes: usize,
        policy: UffdFallbackPolicy,
        spawn_background_prefetch: bool,
        capability: UffdCapability,
    ) -> Result<Self, WorkerError> {
        Self::start_with_capability_and_fault_handler(
            manifest,
            upstream,
            max_mem_cache_bytes,
            policy,
            spawn_background_prefetch,
            capability,
            None,
        )
    }

    /// Start a UFFD bridge with an explicit [`UffdCapability`] and an optional
    /// callback invoked when the kernel fault-loop encounters an unrecoverable
    /// demand-fault error (allowing a VM supervisor to terminate the guest).
    pub fn start_with_capability_and_fault_handler(
        manifest: ChunkManifest,
        upstream: Arc<dyn ChunkSource>,
        max_mem_cache_bytes: usize,
        policy: UffdFallbackPolicy,
        spawn_background_prefetch: bool,
        capability: UffdCapability,
        on_fatal_fault: Option<FatalFaultCallback>,
    ) -> Result<Self, WorkerError> {
        let cached = Arc::new(CachedChunkSource::new(upstream, max_mem_cache_bytes));
        Self::start_with_cached_source(
            manifest,
            cached,
            policy,
            spawn_background_prefetch,
            capability,
            on_fatal_fault,
        )
    }

    /// Start a UFFD bridge backed by an already-constructed (and optionally
    /// hot-chunk pre-warmed) [`CachedChunkSource`].
    pub fn start_with_cached_source(
        manifest: ChunkManifest,
        cached: Arc<CachedChunkSource>,
        policy: UffdFallbackPolicy,
        spawn_background_prefetch: bool,
        capability: UffdCapability,
        on_fatal_fault: Option<FatalFaultCallback>,
    ) -> Result<Self, WorkerError> {
        Self::start_with_cached_source_and_scheduler(
            manifest,
            cached,
            policy,
            spawn_background_prefetch,
            capability,
            on_fatal_fault,
            None,
        )
    }

    /// Start a UFFD bridge backed by `cached` and an optional host-wide
    /// `(vm_id, DownloadScheduler)` for fair-share concurrency and backpressure.
    pub fn start_with_cached_source_and_scheduler(
        manifest: ChunkManifest,
        cached: Arc<CachedChunkSource>,
        policy: UffdFallbackPolicy,
        spawn_background_prefetch: bool,
        capability: UffdCapability,
        on_fatal_fault: Option<FatalFaultCallback>,
        scheduler: Option<(String, Arc<DownloadScheduler>)>,
    ) -> Result<Self, WorkerError> {
        manifest.validate()?;
        let total_mem = usize::try_from(manifest.total_memory_bytes).map_err(|_| {
            WorkerError::Uffd("manifest total_memory_bytes exceeds host usize".into())
        })?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (stop_tx, _stop_rx) = tokio::sync::watch::channel(false);
        let fatal_error = Arc::new(Mutex::new(None));

        #[cfg(target_os = "linux")]
        if capability.supported {
            let mapping = Arc::new(kernel_bridge::AnonymousGuestMapping::allocate(total_mem)?);
            // SAFETY: `mapping` is a valid, page-aligned anonymous mapping of
            // `total_mem` bytes, and `UffdBridge` (and every fault task) keeps
            // `Arc<AnonymousGuestMapping>` alive until after `UFFDIO_UNREGISTER`.
            let session = Arc::new(unsafe {
                crate::uffd::linux_uffd::LinuxUffdSession::register_region(
                    mapping.base_addr(),
                    mapping.len(),
                )?
            });
            let mut pager = UffdPager::new(
                manifest,
                cached,
                Arc::clone(&session) as Arc<dyn PageResolver>,
            )?;
            if let Some((vm_id, sched)) = scheduler {
                pager = pager.with_scheduler(vm_id, sched);
            }
            let pager = Arc::new(pager);
            let rt_handle = tokio::runtime::Handle::current();
            let fault_loop = kernel_bridge::spawn_fault_loop(
                Arc::clone(&session),
                Arc::clone(&pager),
                Arc::clone(&stop_flag),
                stop_tx.clone(),
                Arc::clone(&fatal_error),
                on_fatal_fault,
                None,
                Some(Arc::clone(&mapping)),
                DEFAULT_UFFD_FAULT_CONCURRENCY,
                rt_handle,
            )?;
            let prefetch_task = if spawn_background_prefetch {
                let bg = Arc::clone(&pager);
                Some(tokio::spawn(
                    async move { bg.run_background_prefetch().await },
                ))
            } else {
                None
            };
            return Ok(Self {
                mode: UffdBridgeMode::KernelUffd,
                pager,
                stop_flag,
                stop_tx,
                fatal_error,
                prefetch_task: Mutex::new(prefetch_task),
                fault_loop: Mutex::new(Some(fault_loop)),
                _kernel_session: Some(session),
                _mapping: Some(mapping),
                in_memory_resolver: None,
            });
        }

        #[cfg(not(target_os = "linux"))]
        let _ = on_fatal_fault;

        match policy {
            UffdFallbackPolicy::FailClosed => Err(WorkerError::Uffd(format!(
                "kernel userfaultfd unavailable (fail-closed): {}",
                capability.reason
            ))),
            UffdFallbackPolicy::InMemoryFallback => {
                let resolver = Arc::new(InMemoryPageResolver::new(total_mem));
                let mut pager = UffdPager::new(
                    manifest,
                    cached,
                    Arc::clone(&resolver) as Arc<dyn PageResolver>,
                )?;
                if let Some((vm_id, sched)) = scheduler {
                    pager = pager.with_scheduler(vm_id, sched);
                }
                let pager = Arc::new(pager);
                let prefetch_task = if spawn_background_prefetch {
                    let bg = Arc::clone(&pager);
                    Some(tokio::spawn(
                        async move { bg.run_background_prefetch().await },
                    ))
                } else {
                    None
                };
                Ok(Self {
                    mode: UffdBridgeMode::InMemoryFallback,
                    pager,
                    stop_flag,
                    stop_tx,
                    fatal_error,
                    prefetch_task: Mutex::new(prefetch_task),
                    #[cfg(target_os = "linux")]
                    fault_loop: Mutex::new(None),
                    #[cfg(target_os = "linux")]
                    _kernel_session: None,
                    #[cfg(target_os = "linux")]
                    _mapping: None,
                    in_memory_resolver: Some(resolver),
                })
            }
        }
    }

    /// Attach a [`UffdBridge`] directly to an external Cloud Hypervisor VMM's
    /// `userfaultfd` descriptor and guest-RAM regions received during
    /// `PUT /api/v1/vm.restore` handover.
    ///
    /// Keeps all UFFD fault handling, AEAD decryption, SHA-256 verification,
    /// and background prefetch inside `cw-metal-worker`, invoking
    /// `on_fatal_fault` fail-closed on any unrecoverable error.
    #[cfg(target_os = "linux")]
    pub fn attach_external_uffd(
        manifest: ChunkManifest,
        cached: Arc<CachedChunkSource>,
        uffd_fd: std::os::fd::OwnedFd,
        regions: Vec<UffdRegionMapping>,
        on_fatal_fault: Option<FatalFaultCallback>,
        spawn_background_prefetch: bool,
    ) -> Result<Self, WorkerError> {
        Self::attach_external_uffd_with_scheduler(
            manifest,
            cached,
            uffd_fd,
            regions,
            on_fatal_fault,
            spawn_background_prefetch,
            None,
        )
    }

    /// Variant of [`Self::attach_external_uffd`] wired to a host-wide
    /// [`DownloadScheduler`].
    #[cfg(target_os = "linux")]
    pub fn attach_external_uffd_with_scheduler(
        manifest: ChunkManifest,
        cached: Arc<CachedChunkSource>,
        uffd_fd: std::os::fd::OwnedFd,
        regions: Vec<UffdRegionMapping>,
        on_fatal_fault: Option<FatalFaultCallback>,
        spawn_background_prefetch: bool,
        scheduler: Option<(String, Arc<DownloadScheduler>)>,
    ) -> Result<Self, WorkerError> {
        Self::attach_external_uffd_with_scheduler_and_vmm_pid(
            manifest,
            cached,
            uffd_fd,
            regions,
            on_fatal_fault,
            spawn_background_prefetch,
            scheduler,
            None,
        )
    }

    /// Variant of [`Self::attach_external_uffd_with_scheduler`] that pins
    /// `vmm_pid` for synchronous `SIGKILL` strictly before `UFFDIO_UNREGISTER`
    /// on any fatal UFFD fault.
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub fn attach_external_uffd_with_scheduler_and_vmm_pid(
        manifest: ChunkManifest,
        cached: Arc<CachedChunkSource>,
        uffd_fd: std::os::fd::OwnedFd,
        regions: Vec<UffdRegionMapping>,
        on_fatal_fault: Option<FatalFaultCallback>,
        spawn_background_prefetch: bool,
        scheduler: Option<(String, Arc<DownloadScheduler>)>,
        vmm_pid: Option<u32>,
    ) -> Result<Self, WorkerError> {
        manifest.validate()?;
        let session = Arc::new(crate::uffd::linux_uffd::LinuxUffdSession::attach_external(
            uffd_fd,
            regions,
            manifest.total_memory_bytes,
        )?);
        let mut pager = UffdPager::new(
            manifest,
            cached,
            Arc::clone(&session) as Arc<dyn PageResolver>,
        )?;
        if let Some((vm_id, sched)) = scheduler {
            pager = pager.with_scheduler(vm_id, sched);
        }
        let pager = Arc::new(pager);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (stop_tx, _stop_rx) = tokio::sync::watch::channel(false);
        let fatal_error = Arc::new(Mutex::new(None));
        let vmm_kill_target = vmm_pid
            .and_then(kernel_bridge::VmmKillTarget::from_pid)
            .map(Arc::new);
        let rt_handle = tokio::runtime::Handle::current();
        let fault_loop = kernel_bridge::spawn_fault_loop(
            Arc::clone(&session),
            Arc::clone(&pager),
            Arc::clone(&stop_flag),
            stop_tx.clone(),
            Arc::clone(&fatal_error),
            on_fatal_fault,
            vmm_kill_target,
            None,
            DEFAULT_UFFD_FAULT_CONCURRENCY,
            rt_handle,
        )?;
        let prefetch_task = if spawn_background_prefetch {
            let bg = Arc::clone(&pager);
            Some(tokio::spawn(
                async move { bg.run_background_prefetch().await },
            ))
        } else {
            None
        };
        Ok(Self {
            mode: UffdBridgeMode::ExternalKernelUffd,
            pager,
            stop_flag,
            stop_tx,
            fatal_error,
            prefetch_task: Mutex::new(prefetch_task),
            fault_loop: Mutex::new(Some(fault_loop)),
            _kernel_session: Some(session),
            _mapping: None,
            in_memory_resolver: None,
        })
    }

    pub fn mode(&self) -> UffdBridgeMode {
        self.mode
    }

    /// Return the fatal kernel fault-loop error if the bridge aborted.
    pub fn fatal_error(&self) -> Option<String> {
        self.fatal_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn pager(&self) -> &Arc<UffdPager> {
        &self.pager
    }

    pub fn stats(&self) -> UffdPagerStats {
        self.pager.stats()
    }

    /// Ordered non-zero chunk IDs demand-faulted during this session (REAP).
    pub fn recorded_hot_chunks(&self) -> Vec<u32> {
        self.pager.recorded_hot_chunks()
    }

    /// Resolve a demand fault directly (used by both HTTP fault triggers and
    /// fallback tests).
    pub async fn handle_demand_fault(
        &self,
        guest_offset: u64,
    ) -> Result<FaultResolution, WorkerError> {
        self.pager.handle_demand_fault(guest_offset).await
    }

    /// Run background prefetch to completion and return final stats.
    pub async fn finish_prefetch(&mut self) -> Result<UffdPagerStats, WorkerError> {
        let handle = self
            .prefetch_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            handle
                .await
                .map_err(|err| WorkerError::Uffd(format!("prefetch task join failed: {err}")))?
        } else {
            self.pager.run_background_prefetch().await
        }
    }

    /// Read guest-RAM bytes from the bridge's backing memory.
    ///
    /// On [`UffdBridgeMode::KernelUffd`], reading an unresolved offset triggers
    /// a real Linux kernel page fault handled asynchronously by the UFFD fault
    /// loop thread.
    pub fn read_guest_bytes(&self, offset: usize, len: usize) -> Result<Vec<u8>, WorkerError> {
        if let Some(reason) = self.fatal_error() {
            return Err(WorkerError::Uffd(format!(
                "UFFD bridge aborted on fatal fault: {reason}"
            )));
        }
        #[cfg(target_os = "linux")]
        if let Some(mapping) = &self._mapping {
            let end = offset
                .checked_add(len)
                .ok_or_else(|| WorkerError::Uffd("guest read range overflow".into()))?;
            if end > mapping.len() {
                return Err(WorkerError::Uffd(format!(
                    "guest read {offset}..{end} exceeds mapping length {}",
                    mapping.len()
                )));
            }
            let mut out = vec![0u8; len];
            // SAFETY: `offset..end` is bounds-checked within `mapping.len()`.
            // Reading unresolved pages faults into the kernel UFFD loop thread,
            // which populates them via `UFFDIO_COPY` / `UFFDIO_ZEROPAGE`.
            unsafe {
                std::ptr::copy_nonoverlapping(mapping.as_ptr().add(offset), out.as_mut_ptr(), len);
            }
            if let Some(reason) = self.fatal_error() {
                return Err(WorkerError::Uffd(format!(
                    "UFFD bridge aborted during guest read: {reason}"
                )));
            }
            return Ok(out);
        }
        if let Some(resolver) = &self.in_memory_resolver {
            return resolver
                .read_slice(offset, len)
                .ok_or_else(|| WorkerError::Uffd("guest read out of bounds".into()));
        }
        Err(WorkerError::Uffd(
            "UFFD bridge has no backing memory".into(),
        ))
    }

    /// Signal cancellation, abort background prefetch, and unregister any
    /// kernel UFFD region without requiring `&mut self`.
    pub fn cancel_and_abort(&self) {
        self.stop_flag.store(true, Ordering::Release);
        let _ = self.stop_tx.send_replace(true);
        self.pager.cancel();
        if let Some(handle) = self
            .prefetch_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            handle.abort();
        }
        #[cfg(target_os = "linux")]
        {
            let guard = self
                .fault_loop
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(kernel_bridge::FaultLoopHandle::Task(task)) = guard.as_ref() {
                task.abort();
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(session) = &self._kernel_session {
            session.unregister();
        }
    }

    /// Stop background prefetch and the kernel fault-loop cleanly.
    pub fn shutdown(&mut self) {
        self.cancel_and_abort();
        #[cfg(target_os = "linux")]
        if let Some(handle) = self
            .fault_loop
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            match handle {
                kernel_bridge::FaultLoopHandle::Task(task) => task.abort(),
                kernel_bridge::FaultLoopHandle::Thread(thread) => {
                    // Join errors indicate the fault thread panicked; nothing
                    // further to recover during teardown because the UFFD
                    // region is unregistered.
                    let _ = thread.join();
                }
            }
        }
    }
}

impl Drop for UffdBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Per-VM Unix domain socket listener performing the external UFFD `SCM_RIGHTS`
/// handover with a confined Cloud Hypervisor process during `PUT /api/v1/vm.restore`.
///
/// Protocol:
/// 1. `cw-metal-worker` binds `<vm_state_dir>/uffd.sock` (`0o600`, owned by the
///    VM's `uid_slot`) and verifies `SO_PEERCRED` UID when running as root.
/// 2. `cw-metal-worker` sends [`UffdHandoverRequest::create_uffd`] alongside an
///    optional `/dev/userfaultfd` fd (`SCM_RIGHTS`) so the VMM can call
///    `USERFAULTFD_IOC_NEW` while `SYS_userfaultfd` stays denied in seccomp.
/// 3. The VMM sends back its `userfaultfd` fd (`SCM_RIGHTS`) and
///    [`UffdHandoverMessage`] listing every guest-RAM virtual region.
/// 4. `cw-metal-worker` runs `UFFDIO_API` + `UFFDIO_REGISTER`, starts the
///    `UffdBridge` fault loop and background prefetch, and replies with
///    [`UffdHandoverAck::ready`] so the VMM can resume guest vCPUs.
#[cfg(target_os = "linux")]
pub struct UffdHandoverListener {
    listener: tokio::net::UnixListener,
    socket_path: std::path::PathBuf,
    expected_peer_uid: Option<u32>,
}

#[cfg(target_os = "linux")]
impl UffdHandoverListener {
    /// Maximum JSON payload accepted during UFFD handover (64 KiB).
    const MAX_HANDOVER_PAYLOAD_BYTES: usize = 64 * 1024;

    /// Bind a per-VM handover socket at `socket_path` (`0o600`, owned by
    /// `(uid, gid)` when running as root).
    ///
    /// When `expected_peer_uid` is `Some(uid)` and the worker runs as root,
    /// `accept_and_attach` strictly verifies `SO_PEERCRED` UID equality before
    /// sending `/dev/userfaultfd` or accepting guest RAM mappings.
    pub fn bind(
        socket_path: &std::path::Path,
        uid: u32,
        gid: u32,
        expected_peer_uid: Option<u32>,
    ) -> Result<Self, WorkerError> {
        use std::os::unix::fs::PermissionsExt as _;

        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent).map_err(WorkerError::Io)?;
        }
        // Remove any stale socket left by an earlier crashed attempt.
        if socket_path.exists() {
            let _ = std::fs::remove_file(socket_path);
        }
        let listener = tokio::net::UnixListener::bind(socket_path).map_err(|err| {
            WorkerError::Uffd(format!(
                "bind UFFD handover socket {}: {err}",
                socket_path.display()
            ))
        })?;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
            .map_err(WorkerError::Io)?;
        crate::credentials::chown_if_root(socket_path, uid, gid)?;
        Ok(Self {
            listener,
            socket_path: socket_path.to_path_buf(),
            expected_peer_uid,
        })
    }

    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket_path
    }

    /// Accept one confined VMM connection, complete the `SCM_RIGHTS` UFFD
    /// handover, and return an active [`UffdBridge`] in
    /// [`UffdBridgeMode::ExternalKernelUffd`] mode.
    pub async fn accept_and_attach(
        self,
        manifest: ChunkManifest,
        cached: Arc<CachedChunkSource>,
        on_fatal_fault: Option<FatalFaultCallback>,
        spawn_background_prefetch: bool,
        timeout: Duration,
    ) -> Result<UffdBridge, WorkerError> {
        self.accept_and_attach_with_scheduler(
            manifest,
            cached,
            on_fatal_fault,
            spawn_background_prefetch,
            timeout,
            None,
        )
        .await
    }

    /// Variant of [`Self::accept_and_attach`] wired to a host-wide
    /// [`DownloadScheduler`].
    pub async fn accept_and_attach_with_scheduler(
        self,
        manifest: ChunkManifest,
        cached: Arc<CachedChunkSource>,
        on_fatal_fault: Option<FatalFaultCallback>,
        spawn_background_prefetch: bool,
        timeout: Duration,
        scheduler: Option<(String, Arc<DownloadScheduler>)>,
    ) -> Result<UffdBridge, WorkerError> {
        self.accept_and_attach_with_scheduler_and_vmm_pid(
            manifest,
            cached,
            on_fatal_fault,
            spawn_background_prefetch,
            timeout,
            scheduler,
            None,
        )
        .await
    }

    /// Variant of [`Self::accept_and_attach_with_scheduler`] that pins
    /// `vmm_pid` for synchronous `SIGKILL` before `UFFDIO_UNREGISTER` on fatal
    /// UFFD faults.
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_and_attach_with_scheduler_and_vmm_pid(
        self,
        manifest: ChunkManifest,
        cached: Arc<CachedChunkSource>,
        on_fatal_fault: Option<FatalFaultCallback>,
        spawn_background_prefetch: bool,
        timeout: Duration,
        scheduler: Option<(String, Arc<DownloadScheduler>)>,
        vmm_pid: Option<u32>,
    ) -> Result<UffdBridge, WorkerError> {
        let (stream, _) = tokio::time::timeout(timeout, self.listener.accept())
            .await
            .map_err(|_| {
                WorkerError::Uffd(format!(
                    "timed out after {}s waiting for VMM UFFD handover on {}",
                    timeout.as_secs(),
                    self.socket_path.display()
                ))
            })?
            .map_err(|err| WorkerError::Uffd(format!("accept UFFD handover: {err}")))?;

        if crate::fs_guard::is_effective_root()
            && let Some(expected_uid) = self.expected_peer_uid
        {
            let cred = stream
                .peer_cred()
                .map_err(|err| WorkerError::Uffd(format!("read UFFD peer_cred: {err}")))?;
            if cred.uid() != expected_uid {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "UFFD handover peer uid {} does not match expected VM uid {expected_uid}",
                    cred.uid()
                )));
            }
        }

        let std_stream = stream
            .into_std()
            .map_err(|err| WorkerError::Uffd(format!("convert UFFD handover stream: {err}")))?;
        std_stream
            .set_nonblocking(false)
            .map_err(|err| WorkerError::Uffd(format!("set UFFD handover blocking: {err}")))?;
        std_stream
            .set_read_timeout(Some(timeout))
            .map_err(|err| WorkerError::Uffd(format!("set UFFD read timeout: {err}")))?;
        std_stream
            .set_write_timeout(Some(timeout))
            .map_err(|err| WorkerError::Uffd(format!("set UFFD write timeout: {err}")))?;

        let (uffd_fd, msg, std_stream) = tokio::task::spawn_blocking(move || {
            use std::os::fd::AsRawFd as _;

            let req_bytes = serde_json::to_vec(&UffdHandoverRequest::create_uffd())
                .map_err(|err| WorkerError::Uffd(format!("encode UFFD handover request: {err}")))?;
            let dev_uffd = crate::uffd::linux_uffd::open_dev_userfaultfd().ok();
            send_msg_with_optional_fd(
                std_stream.as_raw_fd(),
                &req_bytes,
                dev_uffd.as_ref().map(|fd| fd.as_raw_fd()),
            )?;
            drop(dev_uffd);

            let (payload, maybe_fd) = recv_msg_with_optional_fd(
                std_stream.as_raw_fd(),
                Self::MAX_HANDOVER_PAYLOAD_BYTES,
            )?;
            let uffd_fd = maybe_fd.ok_or_else(|| {
                WorkerError::Uffd(
                    "VMM UFFD handover message did not attach a userfaultfd descriptor".into(),
                )
            })?;
            let msg: UffdHandoverMessage = serde_json::from_slice(&payload).map_err(|err| {
                WorkerError::Uffd(format!("decode VMM UFFD handover regions: {err}"))
            })?;
            Ok::<_, WorkerError>((uffd_fd, msg, std_stream))
        })
        .await
        .map_err(|err| WorkerError::Uffd(format!("UFFD handover task join failed: {err}")))??;

        let bridge = UffdBridge::attach_external_uffd_with_scheduler_and_vmm_pid(
            manifest,
            cached,
            uffd_fd,
            msg.regions,
            on_fatal_fault,
            spawn_background_prefetch,
            scheduler,
            vmm_pid,
        )?;

        let ack_bytes = serde_json::to_vec(&UffdHandoverAck::ready())
            .map_err(|err| WorkerError::Uffd(format!("encode UFFD handover ack: {err}")))?;
        tokio::task::spawn_blocking(move || {
            use std::os::fd::AsRawFd as _;
            send_msg_with_optional_fd(std_stream.as_raw_fd(), &ack_bytes, None)
        })
        .await
        .map_err(|err| WorkerError::Uffd(format!("UFFD handover ack join failed: {err}")))??;

        Ok(bridge)
    }
}

#[cfg(target_os = "linux")]
impl Drop for UffdHandoverListener {
    fn drop(&mut self) {
        // Best-effort removal of the per-VM handover socket once complete or aborted.
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Send a single datagram-like frame over a connected Unix stream socket with
/// an optional file descriptor attached via `SCM_RIGHTS`.
#[cfg(target_os = "linux")]
pub fn send_msg_with_optional_fd(
    sock_fd: libc::c_int,
    payload: &[u8],
    fd: Option<libc::c_int>,
) -> Result<(), WorkerError> {
    if payload.is_empty() {
        return Err(WorkerError::Uffd(
            "SCM_RIGHTS handover payload must be non-empty".into(),
        ));
    }
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast::<libc::c_void>(),
        iov_len: payload.len(),
    };
    // Aligned control buffer sized for one `c_int` file descriptor.
    let mut cmsg_storage = [0usize; 8];
    let mut msg: libc::msghdr = {
        // SAFETY: Zero-initialized `msghdr` has all optional pointers null.
        unsafe { std::mem::zeroed() }
    };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;

    if let Some(raw_fd) = fd {
        // SAFETY: `CMSG_SPACE` is a pure size calculation on `sizeof(c_int)`.
        let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;
        if space > std::mem::size_of_val(&cmsg_storage) {
            return Err(WorkerError::Uffd(
                "SCM_RIGHTS control buffer too small".into(),
            ));
        }
        msg.msg_control = cmsg_storage.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = space;
        // SAFETY: `msg_control` is properly aligned and sized for one `cmsghdr` + `c_int`.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as usize;
            std::ptr::copy_nonoverlapping(
                (&raw const raw_fd).cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<libc::c_int>(),
            );
        }
    }

    // SAFETY: `sock_fd` is a valid connected Unix socket and `msg` points to
    // live stack buffers for the duration of `sendmsg`.
    let n = unsafe { libc::sendmsg(sock_fd, &raw const msg, libc::MSG_NOSIGNAL) };
    if n < 0 {
        return Err(WorkerError::Uffd(format!(
            "UFFD handover sendmsg failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if n as usize != payload.len() {
        return Err(WorkerError::Uffd(format!(
            "short UFFD handover sendmsg: wrote {n} of {} bytes",
            payload.len()
        )));
    }
    Ok(())
}

/// Receive a single frame and optional `SCM_RIGHTS` file descriptor from a
/// connected Unix socket (`MSG_CMSG_CLOEXEC`).
#[cfg(target_os = "linux")]
pub fn recv_msg_with_optional_fd(
    sock_fd: libc::c_int,
    max_bytes: usize,
) -> Result<(Vec<u8>, Option<std::os::fd::OwnedFd>), WorkerError> {
    use std::os::fd::{FromRawFd as _, OwnedFd};

    let mut buf = vec![0u8; max_bytes];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let mut cmsg_storage = [0usize; 8];
    let mut msg: libc::msghdr = {
        // SAFETY: Zero-initialized `msghdr` has all optional pointers null.
        unsafe { std::mem::zeroed() }
    };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_storage.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = std::mem::size_of_val(&cmsg_storage);

    // SAFETY: `sock_fd` is a valid connected Unix socket and `buf`/`cmsg_storage`
    // are live writable buffers for the duration of `recvmsg`.
    let n = unsafe { libc::recvmsg(sock_fd, &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n < 0 {
        return Err(WorkerError::Uffd(format!(
            "UFFD handover recvmsg failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if n == 0 {
        return Err(WorkerError::Uffd(
            "UFFD handover socket closed before message arrived".into(),
        ));
    }
    buf.truncate(n as usize);

    let mut received_fd: Option<OwnedFd> = None;
    // SAFETY: Iterating kernel-populated control messages within `msg_control`.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let mut raw_fd: libc::c_int = -1;
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    (&raw mut raw_fd).cast::<u8>(),
                    std::mem::size_of::<libc::c_int>(),
                );
                if raw_fd >= 0 && received_fd.is_none() {
                    received_fd = Some(OwnedFd::from_raw_fd(raw_fd));
                } else if raw_fd >= 0 {
                    // Close any unexpected extra descriptors to prevent leaks.
                    let _ = libc::close(raw_fd);
                }
            }
            cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
        }
    }

    Ok((buf, received_fd))
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_uffd_msg_matches_kernel_abi_size() {
        assert_eq!(std::mem::size_of::<crate::uffd::linux_uffd::UffdMsg>(), 32);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn abort_fatal_sigkills_vmm_synchronously_before_unregister() {
        use std::os::unix::process::ExitStatusExt as _;
        use std::process::{Command, Stdio};
        use std::sync::{Arc, Mutex};
        use std::time::{Duration, Instant};

        use super::FatalFaultCallback;
        use super::kernel_bridge::{VmmKillTarget, run_fatal_abort_sequence};

        let child = Command::new("sh")
            .arg("-c")
            .arg("exec sleep 60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn child process");
        let target = VmmKillTarget::from_pid(child.id()).expect("valid child pid");

        let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let events_cb = Arc::clone(&events);
        let on_fatal: FatalFaultCallback = Arc::new(move |_reason: &str| {
            events_cb.lock().unwrap().push("on_fatal_fault");
        });

        let child_slot = Arc::new(Mutex::new(child));
        let child_for_unregister = Arc::clone(&child_slot);
        let events_unreg = Arc::clone(&events);
        run_fatal_abort_sequence(
            true,
            Some(&target),
            Some(&on_fatal),
            "injected fatal fault",
            || {
                // By the time `unregister()` runs, SIGKILL must already have been
                // delivered synchronously to the child process.
                let mut guard = child_for_unregister.lock().unwrap();
                let deadline = Instant::now() + Duration::from_secs(2);
                let status = loop {
                    if let Some(status) = guard.try_wait().expect("try_wait") {
                        break status;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "VMM child was not terminated by SIGKILL before unregister()"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                };
                assert_eq!(
                    status.signal(),
                    Some(libc::SIGKILL),
                    "expected child killed by SIGKILL before unregister(), got {status:?}"
                );
                events_unreg
                    .lock()
                    .unwrap()
                    .push("unregister_after_sigkill");
            },
        );

        assert_eq!(
            *events.lock().unwrap(),
            vec!["on_fatal_fault", "unregister_after_sigkill"]
        );
    }
}
