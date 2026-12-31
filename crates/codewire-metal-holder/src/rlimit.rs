//! Process file-descriptor limit (`RLIMIT_NOFILE`) startup helpers shared by
//! `cw-metal-holder` and `cw-metal-worker` (#8109).

use std::io;

/// Minimum soft `RLIMIT_NOFILE` target so 500+ concurrent VMs (~3,000 FDs)
/// never exhaust descriptors with `EMFILE`.
pub const MIN_NOFILE_SOFT_LIMIT: u64 = 65_536;

/// Compute the target soft limit given the current `(soft, hard)` `RLIMIT_NOFILE`
/// values (where `None` represents `RLIM_INFINITY`).
///
/// Returns `Some(target)` when `soft` should be raised to `target`, or `None`
/// when `soft` is already at or above `min_soft` (or already at `hard`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn compute_raised_nofile_soft(
    current: Option<u64>,
    maximum: Option<u64>,
    min_soft: u64,
) -> Option<u64> {
    let cur = current?;
    let target = match maximum {
        Some(max) => min_soft.min(max),
        None => min_soft,
    };
    (cur < target).then_some(target)
}

/// Raise `RLIMIT_NOFILE` soft limit to at least `min_soft`, clamped to
/// `rlim_max`, returning the resulting `(soft, hard)` limits (`u64::MAX` for
/// `RLIM_INFINITY`).
#[cfg(target_os = "linux")]
pub fn raise_nofile_rlimit(min_soft: u64) -> io::Result<(u64, u64)> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    let current_limits = getrlimit(Resource::Nofile);
    let Some(target) =
        compute_raised_nofile_soft(current_limits.current, current_limits.maximum, min_soft)
    else {
        return Ok((
            current_limits.current.unwrap_or(u64::MAX),
            current_limits.maximum.unwrap_or(u64::MAX),
        ));
    };

    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(target),
            maximum: current_limits.maximum,
        },
    )
    .map_err(io::Error::from)?;
    Ok((target, current_limits.maximum.unwrap_or(u64::MAX)))
}

#[cfg(not(target_os = "linux"))]
pub fn raise_nofile_rlimit(_min_soft: u64) -> io::Result<(u64, u64)> {
    Ok((0, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_raised_nofile_soft_clamps_to_hard_limit_and_skips_when_sufficient() {
        assert_eq!(
            compute_raised_nofile_soft(Some(1_024), Some(1_048_576), MIN_NOFILE_SOFT_LIMIT),
            Some(65_536)
        );
        assert_eq!(
            compute_raised_nofile_soft(Some(1_024), Some(4_096), MIN_NOFILE_SOFT_LIMIT),
            Some(4_096)
        );
        assert_eq!(
            compute_raised_nofile_soft(Some(1_024), None, MIN_NOFILE_SOFT_LIMIT),
            Some(65_536)
        );
        assert_eq!(
            compute_raised_nofile_soft(Some(65_536), Some(1_048_576), MIN_NOFILE_SOFT_LIMIT),
            None
        );
        assert_eq!(
            compute_raised_nofile_soft(Some(4_096), Some(4_096), MIN_NOFILE_SOFT_LIMIT),
            None
        );
        assert_eq!(
            compute_raised_nofile_soft(None, None, MIN_NOFILE_SOFT_LIMIT),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn raise_nofile_rlimit_succeeds_and_meets_clamped_target() {
        let (soft, hard) = raise_nofile_rlimit(MIN_NOFILE_SOFT_LIMIT).expect("raise_nofile_rlimit");
        let expected_floor = MIN_NOFILE_SOFT_LIMIT.min(hard);
        assert!(
            soft >= expected_floor,
            "expected soft limit ({soft}) >= clamped floor ({expected_floor}, hard={hard})"
        );
    }
}
