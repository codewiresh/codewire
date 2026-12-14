//! Codewire orchestration service (#36).
//!
//! This crate owns environment APIs, Connect RPC services, access profiles,
//! audit reports, and the orchestration binary, building on the base domain
//! and worker crate [`codewire_orchestration_core`].

// Predates this workspace lint; #4125 tracks removing the allow.
#![allow(clippy::unwrap_used)]

pub mod access_profiles;
pub mod api;
pub mod audit_reports;
pub mod connect;

pub(crate) use codewire_orchestration_core::repository_mount;
pub use codewire_orchestration_core::{
    audit, cell_control, confidential_storage, create_failure_metrics, credential_relay_client,
    credentials, drain, egress, env_data, environment_auth, environment_mesh, errors, front_door,
    hibernate_records, host_operations, identity, lease_owner, log_notifications, network_policies,
    pause_records, quota, resize_metrics, resize_model, runtime, runtime_transport, sandbox,
    sleep_lock, start_metrics, tailscale_connections, terminal_session_metrics, worker_config,
    workspace_binding,
};
pub use codewire_orchestration_worker::{daemon_rpc, lifecycle, temporal, worker};

/// Isolated-database fixtures shared by the crate's ignored database tests.
#[cfg(test)]
#[allow(dead_code)]
#[path = "../../codewire-platform-credentials/tests/support/mod.rs"]
pub(crate) mod test_database_support;
