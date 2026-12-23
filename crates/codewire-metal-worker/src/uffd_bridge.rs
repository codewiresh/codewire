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
    use std::ptr::NonNull;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};

    use super::FatalFaultCallback;
    use crate::error::WorkerError;
    use crate::uffd::linux_uffd::LinuxUffdSession;
    use crate::uffd::{HOST_PAGE_SIZE, UffdPager};

    /// RAII anonymous `MAP_PRIVATE | MAP_ANONYMOUS` guest-RAM mapping.
    ///
    /// Note: any [`LinuxUffdSession`] registered over this mapping MUST be
    /// dropped before [`AnonymousGuestMapping`] is unmapped.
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

    fn abort_on_fatal_fault(
        session: &LinuxUffdSession,
        pager: &UffdPager,
        stop_flag: &AtomicBool,
        fatal_error: &Mutex<Option<String>>,
        on_fatal_fault: Option<&FatalFaultCallback>,
        reason: String,
    ) {
        {
            let mut slot = fatal_error.lock().unwrap_or_else(PoisonError::into_inner);
            if slot.is_none() {
                *slot = Some(reason.clone());
            }
        }
        stop_flag.store(true, Ordering::Release);
        pager.cancel();
        // Unregister immediately so the kernel wakes any vCPU/thread blocked in
        // `handle_userfault()` instead of leaving it permanently deadlocked.
        session.unregister();
        if let Some(cb) = on_fatal_fault {
            cb(&reason);
        }
    }

    /// Spawn a dedicated OS fault-loop thread polling `session` and dispatching
    /// each `UFFD_EVENT_PAGEFAULT` into `pager.handle_demand_fault(...)` on
    /// `rt_handle`.
    pub fn spawn_fault_loop(
        session: Arc<LinuxUffdSession>,
        pager: Arc<UffdPager>,
        stop_flag: Arc<AtomicBool>,
        fatal_error: Arc<Mutex<Option<String>>>,
        on_fatal_fault: Option<FatalFaultCallback>,
        rt_handle: tokio::runtime::Handle,
    ) -> Result<std::thread::JoinHandle<()>, WorkerError> {
        std::thread::Builder::new()
            .name(format!("uffd-fault-{}", pager.manifest().snapshot_id))
            .spawn(move || {
                while !stop_flag.load(Ordering::Acquire) && !pager.is_cancelled() {
                    match session.poll_readable(25) {
                        Ok(false) => continue,
                        Ok(true) => loop {
                            if stop_flag.load(Ordering::Acquire) || pager.is_cancelled() {
                                break;
                            }
                            match session.try_read_pagefault_offset() {
                                Ok(Some(guest_offset)) => {
                                    if let Err(err) =
                                        rt_handle.block_on(pager.handle_demand_fault(guest_offset))
                                    {
                                        let reason = format!(
                                            "kernel UFFD demand fault resolution failed at offset {guest_offset}: {err}"
                                        );
                                        tracing::warn!(
                                            snapshot_id = %pager.manifest().snapshot_id,
                                            guest_offset,
                                            error = %err,
                                            "kernel UFFD demand fault resolution failed; unregistering UFFD region"
                                        );
                                        abort_on_fatal_fault(
                                            &session,
                                            &pager,
                                            &stop_flag,
                                            &fatal_error,
                                            on_fatal_fault.as_ref(),
                                            reason,
                                        );
                                        return;
                                    }
                                }
                                Ok(None) => break,
                                Err(err) => {
                                    let reason = format!("kernel UFFD fault loop read error: {err}");
                                    tracing::warn!(
                                        snapshot_id = %pager.manifest().snapshot_id,
                                        error = %err,
                                        "kernel UFFD fault loop read error; unregistering UFFD region"
                                    );
                                    abort_on_fatal_fault(
                                        &session,
                                        &pager,
                                        &stop_flag,
                                        &fatal_error,
                                        on_fatal_fault.as_ref(),
                                        reason,
                                    );
                                    return;
                                }
                            }
                        },
                        Err(err) => {
                            let reason = format!("kernel UFFD poll error: {err}");
                            tracing::warn!(
                                snapshot_id = %pager.manifest().snapshot_id,
                                error = %err,
                                "kernel UFFD poll error; unregistering UFFD region"
                            );
                            abort_on_fatal_fault(
                                &session,
                                &pager,
                                &stop_flag,
                                &fatal_error,
                                on_fatal_fault.as_ref(),
                                reason,
                            );
                            return;
                        }
                    }
                }
            })
            .map_err(|err| WorkerError::Uffd(format!("spawn UFFD fault-loop thread: {err}")))
    }
}

/// Active UFFD lazy-paging bridge pairing a [`UffdPager`] with either a real
/// Linux kernel `userfaultfd` fault-loop or an explicit test-only in-memory
/// fallback.
pub struct UffdBridge {
    mode: UffdBridgeMode,
    pager: Arc<UffdPager>,
    stop_flag: Arc<AtomicBool>,
    fatal_error: Arc<Mutex<Option<String>>>,
    prefetch_task: Mutex<Option<JoinHandle<Result<UffdPagerStats, WorkerError>>>>,
    #[cfg(target_os = "linux")]
    fault_thread: Option<std::thread::JoinHandle<()>>,
    #[cfg(target_os = "linux")]
    _kernel_session: Option<Arc<crate::uffd::linux_uffd::LinuxUffdSession>>,
    // Field drop order: `_kernel_session` MUST be declared before `_mapping` so
    // `UFFDIO_UNREGISTER` runs before `munmap`.
    #[cfg(target_os = "linux")]
    _mapping: Option<kernel_bridge::AnonymousGuestMapping>,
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
        let fatal_error = Arc::new(Mutex::new(None));

        #[cfg(target_os = "linux")]
        if capability.supported {
            let mapping = kernel_bridge::AnonymousGuestMapping::allocate(total_mem)?;
            // SAFETY: `mapping` is a valid, page-aligned anonymous mapping of
            // `total_mem` bytes, and `UffdBridge` drops `_kernel_session`
            // (and joins `fault_thread`) before dropping `_mapping`.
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
            let fault_thread = kernel_bridge::spawn_fault_loop(
                Arc::clone(&session),
                Arc::clone(&pager),
                Arc::clone(&stop_flag),
                Arc::clone(&fatal_error),
                on_fatal_fault,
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
                fatal_error,
                prefetch_task: Mutex::new(prefetch_task),
                fault_thread: Some(fault_thread),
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
                    fatal_error,
                    prefetch_task: Mutex::new(prefetch_task),
                    #[cfg(target_os = "linux")]
                    fault_thread: None,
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
        let fatal_error = Arc::new(Mutex::new(None));
        let rt_handle = tokio::runtime::Handle::current();
        let fault_thread = kernel_bridge::spawn_fault_loop(
            Arc::clone(&session),
            Arc::clone(&pager),
            Arc::clone(&stop_flag),
            Arc::clone(&fatal_error),
            on_fatal_fault,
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
            fatal_error,
            prefetch_task: Mutex::new(prefetch_task),
            fault_thread: Some(fault_thread),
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
        if let Some(session) = &self._kernel_session {
            session.unregister();
        }
    }

    /// Stop background prefetch and the kernel fault-loop thread cleanly.
    pub fn shutdown(&mut self) {
        self.cancel_and_abort();
        #[cfg(target_os = "linux")]
        if let Some(thread) = self.fault_thread.take() {
            // Join errors indicate the fault thread panicked; nothing further to
            // recover during teardown because the UFFD region is unregistered.
            let _ = thread.join();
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

        let bridge = UffdBridge::attach_external_uffd_with_scheduler(
            manifest,
            cached,
            uffd_fd,
            msg.regions,
            on_fatal_fault,
            spawn_background_prefetch,
            scheduler,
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
}
