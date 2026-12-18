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

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::task::JoinHandle;

use crate::error::WorkerError;
use crate::uffd::{
    CachedChunkSource, ChunkManifest, ChunkSource, FaultResolution, InMemoryPageResolver,
    PageResolver, UffdCapability, UffdPager, UffdPagerStats, probe_uffd_capability,
};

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

/// Active backing mode selected by [`UffdBridge::start`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UffdBridgeMode {
    KernelUffd,
    InMemoryFallback,
}

#[cfg(target_os = "linux")]
mod kernel_bridge {
    use std::io;
    use std::ptr::NonNull;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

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

    /// Spawn a dedicated OS fault-loop thread polling `session` and dispatching
    /// each `UFFD_EVENT_PAGEFAULT` into `pager.handle_demand_fault(...)` on
    /// `rt_handle`.
    pub fn spawn_fault_loop(
        session: Arc<LinuxUffdSession>,
        pager: Arc<UffdPager>,
        stop_flag: Arc<AtomicBool>,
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
                                        tracing::warn!(
                                            snapshot_id = %pager.manifest().snapshot_id,
                                            guest_offset,
                                            error = %err,
                                            "kernel UFFD demand fault resolution failed"
                                        );
                                        stop_flag.store(true, Ordering::Release);
                                        break;
                                    }
                                }
                                Ok(None) => break,
                                Err(err) => {
                                    tracing::warn!(
                                        snapshot_id = %pager.manifest().snapshot_id,
                                        error = %err,
                                        "kernel UFFD fault loop read error"
                                    );
                                    stop_flag.store(true, Ordering::Release);
                                    break;
                                }
                            }
                        },
                        Err(err) => {
                            tracing::warn!(
                                snapshot_id = %pager.manifest().snapshot_id,
                                error = %err,
                                "kernel UFFD poll error"
                            );
                            std::thread::sleep(Duration::from_millis(5));
                            break;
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
    prefetch_task: Option<JoinHandle<Result<UffdPagerStats, WorkerError>>>,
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
        manifest.validate()?;
        let total_mem = usize::try_from(manifest.total_memory_bytes).map_err(|_| {
            WorkerError::Uffd("manifest total_memory_bytes exceeds host usize".into())
        })?;
        let cached = Arc::new(CachedChunkSource::new(upstream, max_mem_cache_bytes));
        let stop_flag = Arc::new(AtomicBool::new(false));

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
            let pager = Arc::new(UffdPager::new(
                manifest,
                cached,
                Arc::clone(&session) as Arc<dyn PageResolver>,
            )?);
            let rt_handle = tokio::runtime::Handle::current();
            let fault_thread = kernel_bridge::spawn_fault_loop(
                Arc::clone(&session),
                Arc::clone(&pager),
                Arc::clone(&stop_flag),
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
                prefetch_task,
                fault_thread: Some(fault_thread),
                _kernel_session: Some(session),
                _mapping: Some(mapping),
                in_memory_resolver: None,
            });
        }

        match policy {
            UffdFallbackPolicy::FailClosed => Err(WorkerError::Uffd(format!(
                "kernel userfaultfd unavailable (fail-closed): {}",
                capability.reason
            ))),
            UffdFallbackPolicy::InMemoryFallback => {
                let resolver = Arc::new(InMemoryPageResolver::new(total_mem));
                let pager = Arc::new(UffdPager::new(
                    manifest,
                    cached,
                    Arc::clone(&resolver) as Arc<dyn PageResolver>,
                )?);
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
                    prefetch_task,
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

    pub fn mode(&self) -> UffdBridgeMode {
        self.mode
    }

    pub fn pager(&self) -> &Arc<UffdPager> {
        &self.pager
    }

    pub fn stats(&self) -> UffdPagerStats {
        self.pager.stats()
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
        if let Some(handle) = self.prefetch_task.take() {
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

    /// Stop background prefetch and the kernel fault-loop thread cleanly.
    pub fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        self.pager.cancel();
        if let Some(handle) = self.prefetch_task.take() {
            handle.abort();
        }
        #[cfg(target_os = "linux")]
        if let Some(thread) = self.fault_thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for UffdBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_uffd_msg_matches_kernel_abi_size() {
        assert_eq!(std::mem::size_of::<crate::uffd::linux_uffd::UffdMsg>(), 32);
    }
}
