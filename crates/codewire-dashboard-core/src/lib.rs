//! Core state, Connect clients, view models, and auth/security primitives
//! shared by the Codewire dashboard adapter.

// Internal dashboard helpers promoted from `pub(crate)` for the crate split
// keep their existing `Result<_, ()>` signatures for `codewire-dashboard-web`.
#![allow(clippy::result_unit_err)]

pub mod account_home;
pub mod account_native_sign_ins;
pub mod account_sessions;
pub mod account_sign_in_methods;
pub mod account_two_factor;
pub mod account_user_tokens;
pub mod admin_account_deletion;
pub mod admin_connect;
pub mod admin_organization_deletion;
pub mod admin_sandbox_counts;
pub mod analytics_state;
pub mod api_key_permissions;
pub mod artifacts_connect;
pub mod assistant_channels_connect;
pub mod audit_connect;
pub mod auth;
pub mod automations_connect;
pub mod billing_banner;
pub mod billing_connect;
pub mod checkpoint_connect;
pub mod config;
pub mod connect;
pub mod credentials_connect;
pub mod dependency;
pub mod environment_connect;
pub mod environment_drafts;
pub mod environment_source_forms;
pub mod environment_sources;
pub mod error;
pub mod github_check;
pub mod google_ads;
pub mod hosts_connect;
pub mod i18n;
pub mod live_connect;
pub mod mailto;
pub mod mesh_connect;
pub mod network_policies_connect;
pub mod org_cache_connect;
pub mod org_otel_connect;
pub mod organization_connect;
pub mod personal_api_keys_connect;
pub mod public_rates;
pub mod raw_auth;
pub mod sandbox_identity_connect;
pub mod secret_binding;
pub mod secrets_presets_connect;
pub mod security;
pub mod singleflight;
pub mod skills_display;
pub mod snapshot_connect;
pub mod sse_heartbeat;
pub mod state;
pub mod tailscale_connect;
pub mod test_support;
pub mod time_display;
pub mod transport;
pub mod updates_connect;
pub mod usage_scale;
pub mod view;

pub use config::{Config, RuntimeMode};

/// The targets the dashboard writes logs for, each at its level and above,
/// for `codewire_server_core::obs::init_traces_with_logs_from`. Nothing else
/// in the dashboard, or in a library it uses, writes a log line.
pub const LOG_TARGETS: &[(&str, tracing::Level)] = &[
    updates_connect::LOG_TARGET,
    config::LOG_TARGET,
    google_ads::LOG_TARGET,
];
