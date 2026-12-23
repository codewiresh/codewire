//! Per-organization metered usage discount arithmetic.
//!
//! Discounts are stored on `organizations.usage_discount_bps` in basis points
//! (`0..=10_000`, where `3_000` is `30%` off). Every rate read site applies
//! [`apply_usage_discount_bps`] to unit-hour rates so credit metering, cache
//! storage metering, Billing page displays, and runway estimates never drift.

/// Basis-point denominator (`100.00%`).
pub const USAGE_DISCOUNT_BPS_MAX: i32 = 10_000;

/// Applies a basis-point discount (`0..=10_000`) to a unit-hour rate in
/// nano-units, rounding down in integer arithmetic.
#[must_use]
pub fn apply_usage_discount_bps(rate_nano: i64, discount_bps: i32) -> i64 {
    let clamped_rate = rate_nano.max(0);
    let clamped_discount = discount_bps.clamp(0, USAGE_DISCOUNT_BPS_MAX);
    let keep_bps = i128::from(USAGE_DISCOUNT_BPS_MAX - clamped_discount);
    let discounted = (i128::from(clamped_rate) * keep_bps) / i128::from(USAGE_DISCOUNT_BPS_MAX);
    i64::try_from(discounted).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_discount_bps_exactly_on_standard_rates() {
        assert_eq!(apply_usage_discount_bps(10_000_000, 0), 10_000_000);
        assert_eq!(apply_usage_discount_bps(10_000_000, 3_000), 7_000_000);
        assert_eq!(apply_usage_discount_bps(5_000_000, 3_000), 3_500_000);
        assert_eq!(apply_usage_discount_bps(100_000, 3_000), 70_000);
        assert_eq!(apply_usage_discount_bps(55_000_000, 5_000), 27_500_000);
        assert_eq!(apply_usage_discount_bps(10_000_000, 10_000), 0);
    }

    #[test]
    fn clamps_out_of_range_inputs() {
        assert_eq!(apply_usage_discount_bps(10_000_000, -500), 10_000_000);
        assert_eq!(apply_usage_discount_bps(10_000_000, 15_000), 0);
        assert_eq!(apply_usage_discount_bps(-100, 3_000), 0);
    }
}
