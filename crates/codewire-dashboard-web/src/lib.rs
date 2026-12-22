//! Production server-rendered dashboard adapter.
//!
//! The adapter owns presentation and progressive enhancement. Identity stays
//! on the raw IdP session contract and product data stays on generated Connect
//! services. Only the canonical browser session cookie crosses those bounds.

mod agentic;
mod analytics;
mod assets;
#[cfg(test)]
mod billing_connect_tests;
mod compression;
mod docs;
#[cfg(test)]
mod environment_sources_tests;
mod playground;
#[cfg(test)]
mod public_rates_tests;
mod response;
mod routes;
mod server_timing;
mod templates;

pub(crate) use codewire_dashboard_core::{
    account_home, account_native_sign_ins, account_sessions, account_sign_in_methods,
    account_two_factor, account_user_tokens, admin_account_deletion, admin_connect,
    admin_organization_deletion, api_key_permissions, artifacts_connect,
    assistant_channels_connect, audit_connect, auth, automations_connect, billing_banner,
    billing_connect, checkpoint_connect, connect, credentials_connect, dependency,
    environment_connect, environment_drafts, environment_source_forms, environment_sources, error,
    github_check, google_ads, hosts_connect, i18n, live_connect, mesh_connect,
    network_policies_connect, org_cache_connect, org_otel_connect, organization_connect,
    personal_api_keys_connect, public_rates, raw_auth, sandbox_identity_connect, secret_binding,
    secrets_presets_connect, security, snapshot_connect, sse_heartbeat, state, tailscale_connect,
    time_display, transport, updates_connect, view,
};
#[cfg(test)]
pub(crate) use codewire_dashboard_core::{admin_sandbox_counts, test_support};

use axum::Router;

pub use codewire_dashboard_core::{Config, LOG_TARGETS, RuntimeMode};
use state::AppState;

/// Build the dashboard router without starting a listener.
///
/// Keeping construction side-effect free lets route lanes compose and test
/// their own routers while the final runtime remains one Axum application.
pub fn app(config: Config) -> Router {
    let state = AppState::new(config);
    Router::new()
        .merge(
            routes::router()
                .layer(axum::middleware::from_fn_with_state(
                    state.clone(),
                    security::ensure_page_csrf_cookie,
                ))
                .layer(axum::middleware::from_fn_with_state(
                    state.clone(),
                    routes::remember_organization,
                ))
                .layer(axum::middleware::from_fn(security::keep_responses_private))
                .layer(axum::middleware::from_fn(
                    server_timing::total_for_signed_in_pages,
                )),
        )
        .merge(assets::router())
        .merge(docs::router())
        .merge(agentic::router())
        .fallback(agentic::not_found)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            analytics::tag_pages,
        ))
        .merge(playground::router())
        .with_state(state)
        .layer(axum::middleware::from_fn(i18n::resolve_locale))
        .layer(axum::middleware::map_response(
            security::mark_unmarked_responses_private,
        ))
        .layer(axum::middleware::from_fn(compression::gzip_html))
        .layer(codewire_server_core::http::request_trace_layer())
}

#[cfg(test)]
mod tests;
