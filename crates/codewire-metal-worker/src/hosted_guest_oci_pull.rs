//! Warm single-use Phase 1 OCI pull VM pool (Wave 1B 4a, #8109).
//!
//! Parks at most 1 pre-booted, zero-secret Phase 1 pull VM with a pre-assigned
//! sparse staging `image.raw` disk (running under a dedicated non-tenant pull
//! UID). Claiming it consumes the parked handle (enforcing single-use) and
//! immediately triggers an asynchronous replacement boot in the background.

use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::io::BufReader;
use tokio::sync::Notify;

use crate::hosted_guest_launcher::SupervisorChild;

/// Env opt-out for parking 1 pre-booted zero-secret Phase 1 Pull VM (enabled
/// by default; set to `0`, `false`, `no`, or `off` to disable).
pub const CW_METAL_WARM_PULL_VM_ENABLED_ENV: &str = "CW_METAL_WARM_PULL_VM_ENABLED";

pub(crate) const WARM_PULL_VM_VCPUS: u32 = 2;
pub(crate) const WARM_PULL_VM_MEMORY_MIB: u32 = 1024;
pub(crate) const WARM_PULL_VM_RETRY_BACKOFF: Duration = Duration::from_secs(5);

pub(crate) fn parse_warm_pull_vm_enabled(raw: Option<&str>) -> bool {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => true,
        Some(v) => !matches!(
            v.to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
    }
}

/// A parked, zero-secret, single-use Phase 1 pull supervisor child ready to
/// accept one `HostedSupervisorPullActivate` command on stdin.
pub(crate) struct ParkedPullVm {
    pub(crate) child: SupervisorChild,
    pub(crate) stdout: BufReader<tokio::process::ChildStdout>,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) seq: u64,
    pub(crate) engine_root: PathBuf,
    pub(crate) helper_cgroup: Option<crate::fs_guard::EphemeralHelperCgroup>,
    pub(crate) pid: u32,
}

/// Single-slot warm pool for a pre-booted Phase 1 OCI pull VM.
pub(crate) struct WarmPullVmState {
    enabled: bool,
    parked: Mutex<Option<ParkedPullVm>>,
    refill_notify: Notify,
}

impl WarmPullVmState {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            parked: Mutex::new(None),
            refill_notify: Notify::new(),
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub(crate) fn has_parked(&self) -> bool {
        self.parked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Claim the parked single-use pull VM if one is ready, immediately
    /// signalling the background refiller to boot an async replacement.
    pub(crate) fn take_parked(&self) -> Option<ParkedPullVm> {
        let taken = self
            .parked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if self.enabled {
            self.refill_notify.notify_one();
        }
        taken
    }

    /// Install a freshly pre-booted pull VM into the single slot, returning
    /// any displaced entry so the caller can stop it cleanly.
    pub(crate) fn install_parked(&self, vm: ParkedPullVm) -> Option<ParkedPullVm> {
        self.parked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(vm)
    }

    pub(crate) async fn wait_for_refill_signal(&self) {
        self.refill_notify.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warm_pull_vm_defaults_enabled_and_honors_opt_out() {
        assert!(parse_warm_pull_vm_enabled(None));
        assert!(parse_warm_pull_vm_enabled(Some("")));
        assert!(parse_warm_pull_vm_enabled(Some("1")));
        assert!(parse_warm_pull_vm_enabled(Some("true")));
        assert!(!parse_warm_pull_vm_enabled(Some("0")));
        assert!(!parse_warm_pull_vm_enabled(Some("false")));
        assert!(!parse_warm_pull_vm_enabled(Some("NO")));
        assert!(!parse_warm_pull_vm_enabled(Some("off")));
    }

    #[test]
    fn empty_warm_pull_state_returns_none_and_reports_enabled_flag() {
        let enabled = WarmPullVmState::new(true);
        assert!(enabled.is_enabled());
        assert!(!enabled.has_parked());
        assert!(enabled.take_parked().is_none());

        let disabled = WarmPullVmState::new(false);
        assert!(!disabled.is_enabled());
        assert!(!disabled.has_parked());
        assert!(disabled.take_parked().is_none());
    }
}
