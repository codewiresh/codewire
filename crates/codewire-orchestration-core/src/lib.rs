//! Core orchestration domain, worker, lifecycle, sandbox, runtime, and egress
//! modules split from `codewire-orchestration` so the API/Connect top layer
//! compiles independently (infra#1534).

// Predates this workspace lint; #4125 tracks removing the allow.
#![allow(clippy::unwrap_used)]

pub mod audit;
pub mod cell_control;
pub mod confidential_attestation;
pub mod confidential_storage;
pub mod create_failure_metrics;
pub mod credential_relay_client;
pub mod credentials;
pub mod drain;
pub mod egress;
pub mod env_data;
pub mod environment_auth;
pub mod environment_mesh;
pub mod errors;
pub mod front_door;
pub mod hibernate_records;
pub mod host_operations;
pub mod identity;
pub mod lease_owner;
pub mod log_notifications;
pub mod network_policies;
pub mod openbao;
pub mod pause_records;
pub mod quota;
pub mod ram_blob;
pub mod repository_mount;
pub mod resize_metrics;
pub mod resize_model;
pub mod runtime;
pub mod runtime_transport;
pub mod sandbox;
pub mod sleep_lock;
pub mod snapshot_records;
pub mod start_metrics;
pub mod tailscale_connections;
pub mod terminal_session_metrics;
/// Isolated-database fixtures shared by the crate's ignored database tests.
#[cfg(test)]
#[allow(dead_code)]
#[path = "../../codewire-platform-credentials/tests/support/mod.rs"]
pub(crate) mod test_database_support;
/// The sandbox rendering goldens and their bless mode.
#[cfg(any(test, feature = "test-support"))]
pub mod test_golden;
pub mod time_util;
pub mod volumes;
pub mod worker_config;
pub mod workspace_binding;
