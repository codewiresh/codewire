//! Single source of truth for hosted Sandbox compute defaults and hard platform
//! ceilings.
//!
//! Mutable commercial plan caps and metered rates live in PostgreSQL
//! (`billing_plan_definitions` and `billing_rate_cards`); this module owns only
//! the static VM/warm-pool defaults and hard hosted ceilings shared across
//! orchestration, billing validation, CLI, and dashboard.

/// Default hosted Sandbox CPU allocation (`2 vCPU`), matching the warm pool.
pub const CLOUD_DEFAULT_CPU_MILLICORES: u32 = 2_000;
/// Default hosted Sandbox memory allocation (`8 GiB`), matching the warm pool.
pub const CLOUD_DEFAULT_MEMORY_MIB: u64 = 8_192;
/// Default hosted Sandbox disk allocation (`120 GiB`), matching the warm pool.
pub const CLOUD_DEFAULT_DISK_GIB: u64 = 120;

/// Confidential guests unpack images into RAM-backed storage and require
/// `16 GiB` of memory by default.
pub const CONFIDENTIAL_DEFAULT_MEMORY_MIB: u64 = 16_384;
/// Confidential guest-encrypted persistent volumes support at most `50 GiB`.
pub const CONFIDENTIAL_MAX_DISK_GIB: u64 = 50;

/// Hard hosted platform ceilings for one Sandbox. Commercial plan caps in
/// `billing_plan_definitions` must stay within `[default, hosted_max]`.
pub const HOSTED_MAX_VCPU: u32 = 16;
pub const HOSTED_MAX_CPU_MILLICORES: u32 = HOSTED_MAX_VCPU * 1_000;
pub const HOSTED_MAX_MEMORY_GIB: u32 = 32;
pub const HOSTED_MAX_MEMORY_MIB: u64 = HOSTED_MAX_MEMORY_GIB as u64 * 1_024;
pub const HOSTED_MAX_DISK_GIB: u64 = 200;

/// Default memory (`MiB`) for a hosted create of `isolation_tier`.
pub fn cloud_default_memory_mib(isolation_tier: &str) -> u64 {
    if isolation_tier == "confidential" {
        CONFIDENTIAL_DEFAULT_MEMORY_MIB
    } else {
        CLOUD_DEFAULT_MEMORY_MIB
    }
}

/// Default disk (`GiB`) for a hosted create of `isolation_tier`.
pub fn cloud_default_disk_gib(isolation_tier: &str) -> u64 {
    if isolation_tier == "confidential" {
        CONFIDENTIAL_MAX_DISK_GIB.min(CLOUD_DEFAULT_DISK_GIB)
    } else {
        CLOUD_DEFAULT_DISK_GIB
    }
}

/// Default `(cpu_millicores, memory_mib, disk_gib)` for a hosted create of
/// `isolation_tier`.
pub fn cloud_default_resources(isolation_tier: &str) -> (u32, u64, u64) {
    (
        CLOUD_DEFAULT_CPU_MILLICORES,
        cloud_default_memory_mib(isolation_tier),
        cloud_default_disk_gib(isolation_tier),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_never_exceed_hosted_ceilings() {
        for tier in ["standard", "gvisor", "confidential"] {
            let (cpu, mem, disk) = cloud_default_resources(tier);
            assert!(cpu <= HOSTED_MAX_CPU_MILLICORES, "{tier} cpu {cpu}");
            assert!(mem <= HOSTED_MAX_MEMORY_MIB, "{tier} mem {mem}");
            assert!(disk <= HOSTED_MAX_DISK_GIB, "{tier} disk {disk}");
        }
        assert_eq!(cloud_default_resources("standard"), (2_000, 8_192, 120));
        assert_eq!(cloud_default_resources("gvisor"), (2_000, 8_192, 120));
        assert_eq!(cloud_default_resources("confidential"), (2_000, 16_384, 50));
    }
}
