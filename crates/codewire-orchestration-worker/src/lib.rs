//! Orchestration worker, lifecycle, Temporal, and daemon-RPC modules split
//! from `codewire-orchestration-core` so domain/sandbox/runtime/egress and
//! worker layers compile in parallel (infra#1534, #6989).

// Predates this workspace lint; #4125 tracks removing the allow.
#![allow(clippy::unwrap_used)]

pub mod daemon_rpc;
pub mod lifecycle;
pub mod temporal;
pub mod worker;

pub use codewire_orchestration_core::{
    audit, confidential_storage, credential_relay_client, credentials, drain, egress, env_data,
    environment_auth, environment_mesh, errors, front_door, hibernate_records, host_operations,
    identity, lease_owner, log_notifications, network_policies, openbao, pause_records, quota,
    repository_mount, resize_metrics, resize_model, runtime, runtime_transport, sandbox,
    sleep_lock, snapshot_records, start_metrics, tailscale_connections, worker_config,
    workspace_binding,
};

/// Isolated-database fixtures shared by the crate's ignored database tests.
#[cfg(test)]
#[allow(dead_code)]
#[path = "../../codewire-platform-credentials/tests/support/mod.rs"]
pub(crate) mod test_database_support;

/// The sandbox rendering goldens shared with `codewire-orchestration-core`.
#[cfg(test)]
pub(crate) use codewire_orchestration_core::test_golden;
