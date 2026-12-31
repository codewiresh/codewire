//! Shared VM memory footprint constants and pure calculations (#8109).

use crate::cgroup::VMM_MEMORY_OVERHEAD_MIB;

/// Base per-VM VMM and supervisor memory overhead (MiB) for proportional
/// scaling (`32 MiB + guest_memory_mib / 128`).
pub const VMM_OVERHEAD_BASE_MIB: u32 = 32;

/// Divisor applied to `guest_memory_mib` when scaling per-VM VMM overhead
/// proportionally (`32 MiB + guest_memory_mib / 128`).
pub const VMM_OVERHEAD_GUEST_DIVISOR: u32 = 128;

/// Legacy fixed per-VM VMM memory overhead (MiB) matching
/// `cgroup::VMM_MEMORY_OVERHEAD_MIB`.
pub const PER_VM_MEMORY_OVERHEAD_MIB: u32 = 128;

const _: () = assert!(VMM_MEMORY_OVERHEAD_MIB == 128);

/// Proportional per-VM VMM/supervisor memory overhead (MiB) for a guest of
/// `guest_memory_mib`: `32 MiB + guest_memory_mib / 128`.
pub const fn proportional_vmm_overhead_mib(guest_memory_mib: u32) -> u32 {
    VMM_OVERHEAD_BASE_MIB.saturating_add(guest_memory_mib / VMM_OVERHEAD_GUEST_DIVISOR)
}

/// Total memory footprint (MiB) reserved for a single active VM of
/// `guest_memory_mib` using proportional VMM overhead
/// (`guest_memory_mib + proportional_vmm_overhead_mib(guest_memory_mib)`).
pub const fn vm_proportional_memory_footprint_mib(guest_memory_mib: u32) -> u32 {
    vm_memory_footprint_mib(
        guest_memory_mib,
        proportional_vmm_overhead_mib(guest_memory_mib),
    )
}

/// Total memory footprint (MiB) reserved for a single active VM of
/// `guest_memory_mib`, including its VMM/supervisor overhead (100% nominal).
pub const fn vm_memory_footprint_mib(guest_memory_mib: u32, per_vm_overhead_mib: u32) -> u32 {
    guest_memory_mib.saturating_add(per_vm_overhead_mib)
}
