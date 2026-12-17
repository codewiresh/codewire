//! Process confinement primitives for Codewire's single-purpose host workers.
//!
//! On Linux: the single-thread check, the capability and privilege locks,
//! Landlock filesystem domains and seccomp deny lists. On macOS: Seatbelt
//! profiles and the single-thread check. The local runtime's workers and
//! cw-egress's confined worker and broker share them (#4000). `spawn` holds
//! the parent's pre-exec isolation of a child it starts; `syscall_floor` the
//! calls every confined process that serves an environment denies.

#[cfg(target_os = "macos")]
pub mod darwin;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
pub mod metal_vmm;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod spawn;
#[cfg(target_os = "linux")]
pub mod syscall_floor;
