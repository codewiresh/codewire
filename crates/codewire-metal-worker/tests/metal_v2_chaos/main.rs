//! Automated 60-second Metal V2 chaos & fault-injection verification suite
//! (#9227, For #8109).
//!
//! Exercises real failure paths deterministically in PR CI and Dev:
//! 1. Real OS `SIGKILL` of a live worker subprocess mid-create, mid-resize, and
//!    mid-adopt while `cw-metal-holder` keeps multi-tenant VMs and holder-owned
//!    `vsock.sock_7785` listeners alive.
//! 2. Valkey disconnect and cold restart (wiping overlay state) mid-burst with
//!    orchestration pull fallback and cryptographic epoch/VNI fencing.
//! 3. Simulated NVMe >85% filesystem pressure refusal with cache eviction,
//!    concurrent burst fail-closed admission, and recovery below 75%.
//! 4. Injected R2 HTTP 500 mid-UFFD snapshot upload and mid-multipart CWDS02
//!    periodic incremental backup without partial commits.
//! 5. Persistent volume detach/reattach churn across worker restarts and
//!    unclean VM death with cross-tenant single-writer isolation.

#![cfg(target_os = "linux")]

mod common;
mod nvme_r2_volume_chaos;
mod sigkill_holder;
mod valkey_chaos;

/// Real OS subprocess entrypoint used by `sigkill_holder` tests to run a live
/// `MetalVmManager` + `HolderBridge` + Axum control server in an independent
/// child PID so the parent can deliver a real `SIGKILL`.
///
/// When invoked directly by `cargo test` or `cargo nextest` without
/// `CW_CHAOS_SUBPROCESS=1`, returns immediately.
#[test]
fn chaos_worker_subprocess_entrypoint() {
    if std::env::var_os(sigkill_holder::SUBPROCESS_ENV_SENTINEL).is_none() {
        return;
    }
    sigkill_holder::run_worker_subprocess();
}
