//! Fail-closed CPU overcommit ratio for shared-CPU VMs on `cw-metal-worker`.
//!
//! Shared-CPU VMs may oversubscribe physical cores up to
//! `floor(total_vcpus * cpu_overcommit_ratio)` (default `1.0x`, bounded to
//! `1.0..=8.0`). Reserved-CPU (`dedicated_cpu`) and AMD SEV-SNP confidential
//! VMs are unconditionally clamped to `1.0x` physical cores so they never
//! oversubscribe physical CPU capacity.

use std::fmt;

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
}
