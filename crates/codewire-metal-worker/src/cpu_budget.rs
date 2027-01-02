//! Fail-closed CPU overcommit ratio for shared-CPU VMs on `cw-metal-worker`.
//!
//! Shared-CPU VMs may oversubscribe physical cores up to
//! `floor(total_vcpus * cpu_overcommit_ratio)` (default `1.0x`, bounded to
//! `1.0..=8.0`). Reserved-CPU (`dedicated_cpu`) and AMD SEV-SNP confidential
//! VMs are unconditionally clamped to `1.0x` physical cores so they never
//! oversubscribe physical CPU capacity.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

/// Optional environment variable configuring fail-closed shared-CPU overcommit
/// ratio (default `1.0`, valid range `1.0..=8.0`; strictly clamped to `1.0` for
/// reserved-CPU and AMD SEV-SNP confidential VMs).
pub const CW_METAL_CPU_OVERCOMMIT_RATIO_ENV: &str = "CW_METAL_CPU_OVERCOMMIT_RATIO";

/// Basis-point scale for [`CpuOvercommitRatio`] (`10_000 = 1.00x`).
pub const CPU_OVERCOMMIT_RATIO_BPS_SCALE: u32 = 10_000;

/// Minimum valid CPU overcommit ratio in basis points (`1.00x`).
pub const MIN_CPU_OVERCOMMIT_RATIO_BPS: u32 = 10_000;

/// Maximum valid CPU overcommit ratio in basis points (`8.00x`).
pub const MAX_CPU_OVERCOMMIT_RATIO_BPS: u32 = 80_000;

/// Validated fail-closed CPU overcommit ratio for shared-CPU VMs
/// (`1.00x..=8.00x`, stored in basis points where `10_000 = 1.00x`).
///
/// Reserved-CPU (`dedicated_cpu`) and AMD SEV-SNP confidential VMs are
/// unconditionally clamped to [`Self::ONE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CpuOvercommitRatio {
    bps: u32,
}

impl Default for CpuOvercommitRatio {
    fn default() -> Self {
        Self::ONE
    }
}

impl fmt::Display for CpuOvercommitRatio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.2}x", self.as_f64())
    }
}

impl CpuOvercommitRatio {
    /// Strict 1.00x (no overcommit).
    pub const ONE: Self = Self {
        bps: MIN_CPU_OVERCOMMIT_RATIO_BPS,
    };

    /// Parse `CW_METAL_CPU_OVERCOMMIT_RATIO` fail-closed. Empty/whitespace
    /// defaults to `1.0x`; values outside `1.0..=8.0` or non-finite inputs
    /// return `Err`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::ONE);
        }
        let val: f64 = trimmed
            .parse()
            .map_err(|err| format!("invalid CPU overcommit ratio {trimmed:?}: {err}"))?;
        Self::from_f64(val)
    }

    /// Construct from an `f64` ratio, rejecting non-finite or out-of-range
    /// values fail-closed (`1.0..=8.0`).
    pub fn from_f64(val: f64) -> Result<Self, String> {
        if !val.is_finite() || !(1.0..=8.0).contains(&val) {
            return Err(format!(
                "CPU overcommit ratio {val} must be finite and within 1.0..=8.0"
            ));
        }
        let scaled = (val * f64::from(CPU_OVERCOMMIT_RATIO_BPS_SCALE)).round();
        // SAFETY-INVARIANT: `val` is finite and in `1.0..=8.0`, so `scaled` is
        // in `10_000.0..=80_000.0`, which fits losslessly in `u32`.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let bps = (scaled as u32).clamp(MIN_CPU_OVERCOMMIT_RATIO_BPS, MAX_CPU_OVERCOMMIT_RATIO_BPS);
        Ok(Self { bps })
    }

    /// Parse `CW_METAL_CPU_OVERCOMMIT_RATIO` from an env lookup closure
    /// (defaults to `1.0x` when unset; fails closed on invalid or non-UTF-8
    /// values).
    pub fn from_env_lookup(
        lookup: impl FnOnce(&str) -> Result<String, std::env::VarError>,
    ) -> Result<Self, String> {
        match lookup(CW_METAL_CPU_OVERCOMMIT_RATIO_ENV) {
            Ok(raw) => Self::parse(&raw)
                .map_err(|msg| format!("{CW_METAL_CPU_OVERCOMMIT_RATIO_ENV}: {msg}")),
            Err(std::env::VarError::NotPresent) => Ok(Self::ONE),
            Err(err) => Err(format!("read {CW_METAL_CPU_OVERCOMMIT_RATIO_ENV}: {err}")),
        }
    }

    pub const fn as_bps(self) -> u32 {
        self.bps
    }

    pub fn as_f64(self) -> f64 {
        f64::from(self.bps) / f64::from(CPU_OVERCOMMIT_RATIO_BPS_SCALE)
    }

    pub const fn is_overcommitted(self) -> bool {
        self.bps > MIN_CPU_OVERCOMMIT_RATIO_BPS
    }

    /// Clamp strictly to `1.0x` for reserved-CPU (`dedicated_cpu`) and AMD
    /// SEV-SNP confidential VMs.
    pub const fn effective_for_workload(self, dedicated_cpu: bool, is_confidential: bool) -> Self {
        if dedicated_cpu || is_confidential {
            Self::ONE
        } else {
            self
        }
    }

    /// Compute `floor(total_vcpus * ratio)` using exact integer basis-point
    /// arithmetic.
    pub const fn scale_vcpus(self, total_vcpus: u32) -> u32 {
        let scaled = (total_vcpus as u64).saturating_mul(self.bps as u64)
            / (CPU_OVERCOMMIT_RATIO_BPS_SCALE as u64);
        if scaled > u32::MAX as u64 {
            u32::MAX
        } else {
            scaled as u32
        }
    }
}

/// Snapshot of active vCPU reservations split by isolation class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VcpuUsage {
    /// vCPUs pinned 1:1 to physical cores (`dedicated_cpu` or SEV-SNP confidential).
    pub reserved: u32,
    /// vCPUs allocated from the shared burstable overcommit pool.
    pub shared: u32,
}

impl VcpuUsage {
    pub const fn total(self) -> u32 {
        self.reserved.saturating_add(self.shared)
    }
}

/// Lock-free atomic tracker for `(reserved_vcpus, shared_vcpus)` packed into a
/// single `AtomicU64` so concurrent reserved-CPU and shared-CPU admissions check
/// and update both pools atomically without TOCTOU races.
///
/// Invariants maintained on every admission:
/// - Single VM request never exceeds `total_vcpus`.
/// - Reserved (`dedicated_cpu || confidential`) VMs require
///   `reserved + shared + vcpus <= total_vcpus` (1.0x physical clamp, which also
///   preserves `shared <= floor((total_vcpus - (reserved + vcpus)) * ratio)`
///   because `ratio >= 1.0`).
/// - Shared VMs require
///   `shared + vcpus <= floor((total_vcpus - reserved) * ratio)` so shared
///   burstable VMs never oversubscribe cores already pinned 1:1 by reserved VMs.
#[derive(Debug, Default)]
pub struct CpuVcpuAccounting {
    packed: AtomicU64,
}

impl CpuVcpuAccounting {
    pub const fn new() -> Self {
        Self {
            packed: AtomicU64::new(0),
        }
    }

    const fn pack(usage: VcpuUsage) -> u64 {
        ((usage.reserved as u64) << 32) | (usage.shared as u64)
    }

    #[allow(clippy::cast_possible_truncation)]
    const fn unpack(bits: u64) -> VcpuUsage {
        VcpuUsage {
            reserved: (bits >> 32) as u32,
            shared: bits as u32,
        }
    }

    pub fn snapshot(&self) -> VcpuUsage {
        Self::unpack(self.packed.load(Ordering::Acquire))
    }

    pub fn total_used(&self) -> u32 {
        self.snapshot().total()
    }

    pub fn reserved_used(&self) -> u32 {
        self.snapshot().reserved
    }

    /// Compute the shared-CPU pool ceiling `floor((total_vcpus - reserved) * ratio)`
    /// for a given reserved vCPU count.
    pub const fn shared_pool_ceiling_for(
        total_vcpus: u32,
        reserved_vcpus: u32,
        ratio: CpuOvercommitRatio,
    ) -> u32 {
        ratio.scale_vcpus(total_vcpus.saturating_sub(reserved_vcpus))
    }

    /// Pure admission check against a `VcpuUsage` snapshot.
    pub const fn fits_usage(
        usage: VcpuUsage,
        vcpus: u32,
        total_vcpus: u32,
        ratio: CpuOvercommitRatio,
        is_reserved: bool,
    ) -> Option<VcpuUsage> {
        if vcpus > total_vcpus {
            return None;
        }
        if is_reserved {
            let Some(next_reserved) = usage.reserved.checked_add(vcpus) else {
                return None;
            };
            let Some(next_total) = next_reserved.checked_add(usage.shared) else {
                return None;
            };
            if next_total <= total_vcpus {
                Some(VcpuUsage {
                    reserved: next_reserved,
                    shared: usage.shared,
                })
            } else {
                None
            }
        } else {
            let Some(next_shared) = usage.shared.checked_add(vcpus) else {
                return None;
            };
            let shared_ceiling = Self::shared_pool_ceiling_for(total_vcpus, usage.reserved, ratio);
            if next_shared <= shared_ceiling {
                Some(VcpuUsage {
                    reserved: usage.reserved,
                    shared: next_shared,
                })
            } else {
                None
            }
        }
    }

    /// Non-mutating check whether `vcpus` currently fits under the mixed-node
    /// CPU admission rules.
    pub fn can_fit(
        &self,
        vcpus: u32,
        total_vcpus: u32,
        ratio: CpuOvercommitRatio,
        is_reserved: bool,
    ) -> bool {
        Self::fits_usage(self.snapshot(), vcpus, total_vcpus, ratio, is_reserved).is_some()
    }

    /// Atomically reserve `vcpus` in either the reserved (1:1 physical) or
    /// shared (overcommit pool) bucket. On failure, returns the observed
    /// `VcpuUsage` snapshot for diagnostics.
    pub fn try_reserve(
        &self,
        vcpus: u32,
        total_vcpus: u32,
        ratio: CpuOvercommitRatio,
        is_reserved: bool,
    ) -> Result<VcpuUsage, VcpuUsage> {
        let mut next_usage = VcpuUsage::default();
        self.packed
            .try_update(Ordering::AcqRel, Ordering::Acquire, |bits| {
                let usage = Self::unpack(bits);
                let next = Self::fits_usage(usage, vcpus, total_vcpus, ratio, is_reserved)?;
                next_usage = next;
                Some(Self::pack(next))
            })
            .map(|_| next_usage)
            .map_err(Self::unpack)
    }

    /// Record vCPUs of an already-running VM adopted across worker restart.
    pub fn record_adopted(&self, vcpus: u32, is_reserved: bool) {
        let _ = self
            .packed
            .try_update(Ordering::AcqRel, Ordering::Acquire, |bits| {
                let mut usage = Self::unpack(bits);
                if is_reserved {
                    usage.reserved = usage.reserved.saturating_add(vcpus);
                } else {
                    usage.shared = usage.shared.saturating_add(vcpus);
                }
                Some(Self::pack(usage))
            });
    }

    /// Release `vcpus` from the reserved or shared bucket without underflow.
    pub fn release(&self, vcpus: u32, is_reserved: bool) {
        let _ = self
            .packed
            .try_update(Ordering::AcqRel, Ordering::Acquire, |bits| {
                let mut usage = Self::unpack(bits);
                if is_reserved {
                    usage.reserved = usage.reserved.saturating_sub(vcpus);
                } else {
                    usage.shared = usage.shared.saturating_sub(vcpus);
                }
                Some(Self::pack(usage))
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_overcommit_ratio_parser_enforces_fail_closed_bounds() {
        assert_eq!(
            CpuOvercommitRatio::parse("").unwrap(),
            CpuOvercommitRatio::ONE
        );
        assert_eq!(
            CpuOvercommitRatio::parse("   ").unwrap(),
            CpuOvercommitRatio::ONE
        );
        assert_eq!(CpuOvercommitRatio::parse("1.0").unwrap().as_bps(), 10_000);
        assert_eq!(CpuOvercommitRatio::parse("4.0").unwrap().as_bps(), 40_000);
        assert_eq!(CpuOvercommitRatio::parse("8.0").unwrap().as_bps(), 80_000);

        for bad in [
            "0", "0.99", "-1.5", "8.01", "16", "NaN", "inf", "-inf", "abc",
        ] {
            assert!(
                CpuOvercommitRatio::parse(bad).is_err(),
                "expected {bad:?} to be rejected fail-closed"
            );
        }
    }

    #[test]
    fn cpu_overcommit_ratio_from_env_lookup_defaults_and_rejects_invalid() {
        let unset = CpuOvercommitRatio::from_env_lookup(|_| Err(std::env::VarError::NotPresent))
            .expect("unset env must default to 1.0x");
        assert_eq!(unset, CpuOvercommitRatio::ONE);

        let valid = CpuOvercommitRatio::from_env_lookup(|_| Ok("4.0".into()))
            .expect("valid 4.0 ratio must parse");
        assert_eq!(valid.as_bps(), 40_000);

        for bad in ["0.5", "NaN", "inf", "9.0", "nope"] {
            let err = CpuOvercommitRatio::from_env_lookup(|_| Ok(bad.into()))
                .expect_err("invalid env must fail closed");
            assert!(
                err.contains(CW_METAL_CPU_OVERCOMMIT_RATIO_ENV),
                "error should name env var: {err}"
            );
        }
    }

    #[test]
    fn cpu_overcommit_ratio_clamps_reserved_and_confidential_and_floors() {
        let ratio = CpuOvercommitRatio::parse("4.0").unwrap();
        assert_eq!(ratio.effective_for_workload(false, false), ratio);
        assert_eq!(
            ratio.effective_for_workload(true, false),
            CpuOvercommitRatio::ONE
        );
        assert_eq!(
            ratio.effective_for_workload(false, true),
            CpuOvercommitRatio::ONE
        );
        assert_eq!(
            ratio.effective_for_workload(true, true),
            CpuOvercommitRatio::ONE
        );

        assert_eq!(ratio.scale_vcpus(116), 464);
        assert_eq!(CpuOvercommitRatio::ONE.scale_vcpus(116), 116);

        // Floor behavior on fractional products: floor(3 * 1.5) = 4, floor(116 * 1.25) = 145.
        let one_and_half = CpuOvercommitRatio::parse("1.5").unwrap();
        assert_eq!(one_and_half.scale_vcpus(3), 4);
        let one_point_two_five = CpuOvercommitRatio::parse("1.25").unwrap();
        assert_eq!(one_point_two_five.scale_vcpus(116), 145);
    }

    #[test]
    fn cpu_vcpu_accounting_isolates_reserved_and_shared_pools() {
        let ratio = CpuOvercommitRatio::parse("4.0").unwrap();
        let acct = CpuVcpuAccounting::new();

        // Reserve 2 dedicated vCPUs on a 4-vCPU physical node.
        // Remaining physical cores for shared pool = 2 -> shared ceiling = floor(2 * 4.0) = 8.
        let usage = acct.try_reserve(2, 4, ratio, true).unwrap();
        assert_eq!(
            usage,
            VcpuUsage {
                reserved: 2,
                shared: 0
            }
        );
        assert_eq!(CpuVcpuAccounting::shared_pool_ceiling_for(4, 2, ratio), 8);

        // Shared VMs can consume up to 8 vCPUs (not 14).
        assert!(acct.try_reserve(4, 4, ratio, false).is_ok());
        assert!(acct.try_reserve(4, 4, ratio, false).is_ok());
        assert_eq!(
            acct.snapshot(),
            VcpuUsage {
                reserved: 2,
                shared: 8
            }
        );
        assert!(
            !acct.can_fit(1, 4, ratio, false),
            "9th shared vCPU must not oversubscribe the 2 reserved physical cores"
        );
        assert!(acct.try_reserve(1, 4, ratio, false).is_err());

        // Single VM wider than physical total_vcpus is rejected even when shared ceiling > 4.
        let wide_acct = CpuVcpuAccounting::new();
        assert!(!wide_acct.can_fit(5, 4, ratio, false));
        assert!(wide_acct.try_reserve(5, 4, ratio, false).is_err());

        // Releasing the reserved VM restores the full 16-vCPU shared pool.
        acct.release(2, true);
        assert_eq!(
            acct.snapshot(),
            VcpuUsage {
                reserved: 0,
                shared: 8
            }
        );
        assert!(acct.can_fit(4, 4, ratio, false));
        assert!(acct.try_reserve(4, 4, ratio, false).is_ok());

        // Fully reserved node (4/4 physical cores reserved) rejects even 1 shared vCPU.
        let full_res = CpuVcpuAccounting::new();
        full_res.record_adopted(4, true);
        assert_eq!(full_res.reserved_used(), 4);
        assert!(!full_res.can_fit(1, 4, ratio, false));
        assert!(full_res.try_reserve(1, 4, ratio, false).is_err());
    }
}
