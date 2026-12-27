// Predates these workspace lints; #4125 tracks removing the allow.
#![allow(clippy::undocumented_unsafe_blocks, clippy::unwrap_used)]

pub mod access;
pub mod activity;
#[cfg(target_os = "linux")]
mod agent_login;
#[cfg(target_os = "linux")]
pub mod antigravity_home;
pub mod app_ports;
#[cfg(unix)]
pub(crate) mod assistant_channels;
pub mod auth_rotation;
mod browser;
#[cfg(all(unix, feature = "cache-proxy"))]
pub mod cache_proxy;
#[cfg(target_os = "linux")]
pub mod claude_home;
pub mod client;
#[cfg(unix)]
pub mod codex_home;
pub mod config;
mod confirm;
mod credential_bridge;
pub mod delivered_logins;
mod desktop;
#[cfg(target_os = "linux")]
pub mod docker_config;
mod durable_session;
pub mod env;
#[cfg(target_os = "linux")]
pub(crate) mod env_sync;
pub mod execution;
pub mod files;
mod forward;
#[cfg(target_os = "linux")]
pub mod gh_config;
pub mod hibernate;
#[cfg(target_os = "linux")]
pub mod host_control;
#[cfg(unix)]
mod host_process;
#[cfg(unix)]
pub mod hosted_state;
#[cfg(unix)]
pub mod identity_bridge;
pub mod identity_files;
#[cfg(unix)]
pub mod identity_socket;
#[cfg(unix)]
pub mod import_hydrate;
pub mod java_trust;
mod launch;
mod lifecycle;
pub mod local_transport;
#[cfg(target_os = "linux")]
pub mod login_cleanup;
#[cfg(target_os = "linux")]
mod login_hotsync;
pub mod login_readiness;
#[cfg(unix)]
pub(crate) mod loopback_peer;
pub mod mesh_mailbox;
pub mod metrics;
#[cfg(target_os = "linux")]
pub mod nss_trust;
#[cfg(target_os = "linux")]
pub mod platform_managed;
pub mod platform_refusal;
#[cfg(unix)]
pub mod platform_sockets;
#[cfg(unix)]
mod private_files;
pub mod recent_log;
pub mod server;
pub mod service;
pub mod session;
#[cfg(unix)]
pub mod shared_repositories;
#[cfg(target_os = "linux")]
pub mod snapshot_clearing;
#[cfg(target_os = "linux")]
pub mod ssh_known_hosts;
pub mod stop_evidence;
pub mod suspend;
#[cfg(unix)]
pub mod tailscale;
#[cfg(target_os = "linux")]
pub(crate) mod trust_bundle;
#[cfg(unix)]
pub mod unix_forward;
#[cfg(unix)]
pub mod workspace_defaults;

pub use browser::PrewarmedBrowser;
pub use codewire_daemon_proto::{DaemonAuthToken, HOSTED_EXEC_AMBIGUOUS_EXIT_CODE};
pub use config::{
    BindResponseFields, BrokerPlatform, CODEX_LOGIN_CHECK_PERIOD, CODEX_LOGIN_CHECK_PERIOD_ENV,
    CODEX_LOGIN_CHECK_PERIOD_MIN, Config, ConfigError, CredentialBridgeConfig,
    CredentialBridgeTransport, DEFAULT_HOME_ROOT, DEFAULT_HOSTED_FILE_ROOTS, DEFAULT_LISTEN_ADDR,
    DEFAULT_WORKSPACE_ROOT, DeclaredMount, DerpAddress, FILE_ROOTS_ENV, HOME_ROOT_ENV, HostConfig,
    HostedDaemonMode, InvalidWorkspaceBinding, LaunchProjectionConfig, MeasuredAnchors,
    NativeLaunchProjectionConfig, SHIM_ADDR_ENV, WORKSPACE_ROOT_ENV, WorkspaceBinding,
    WorkspaceBindingConfig, codex_login_check_period,
};
pub use durable_session::NeverRestarts;
#[cfg(unix)]
pub use identity_bridge::LocalIdentityConfig;
pub use server::{confine_hosted_daemon_capabilities, serve_grpc_with_incoming};
#[cfg(target_os = "linux")]
pub use server::{
    serve_bound_hosted_grpc_with_incoming, serve_hosted_grpc_with_incoming,
    serve_native_grpc_with_incoming,
};
#[cfg(target_os = "linux")]
pub use server::{
    serve_host_control_grpc_replying_within, serve_host_control_grpc_with_incoming,
    serve_host_control_grpc_within,
};
