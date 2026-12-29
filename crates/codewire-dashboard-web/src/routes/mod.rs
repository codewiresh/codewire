//! Route registry and naming conventions.
//!
//! Each product lane owns a route module. Browser mutations live below that
//! route's `/_actions/` namespace, partial HTML below `/_fragments/`, and
//! server-sent event streams below `/_events/`. Public page URLs stay clean,
//! and later lanes add their route constants here only when integrating.

mod ad_conversions;
pub(crate) mod admin;
pub(crate) use admin::notices::AdminNoticesPageView;
mod admin_credit;
mod agent_attachments;
mod agent_sessions;
mod agent_sessions_pi;
mod artifacts;
mod authentication;
pub(crate) mod automations;
mod billing;
#[cfg(test)]
mod cache_policy_tests;
mod credentials;
mod dashboard;
mod desktop;
mod device;
mod email_preferences;
mod environment_drafts;
mod environments;
mod github_notice;
mod github_repositories;
mod hosts;
mod identity_audit;
mod invitations;
mod live_events;
pub(crate) mod mesh_messages;
mod mesh_networks;
mod my_invitations;
mod native_sign_ins;
#[cfg(test)]
mod native_sign_ins_tests;
pub(crate) mod network_policies;
pub(crate) mod onboarding;
pub(crate) mod org_cache;
pub(crate) mod org_nested_kvm;
pub(crate) mod org_otel;
mod organization_context;
mod organization_governance;
mod organizations;
mod personal_api_keys;
mod personal_secrets;
pub(crate) mod preferences;
mod presets;
pub(crate) mod project_yaml_import;
mod public;
pub(crate) mod sandbox_audit;
mod sandbox_checkpoints;
mod sandbox_lifecycle;
mod sandbox_metrics;
mod sandbox_resize;
mod sandbox_rows;
mod sandbox_settings;
mod secret_project_environments;
mod secrets_presets;
mod secrets_presets_envs;
mod settings;
mod setup_progress;
mod setup_retry;
mod sidebar_sessions;
mod sign_in_methods;
pub(crate) mod snapshots;
pub(crate) mod tailscale;
mod terminal;
mod terminal_readiness;
mod terminal_sessions;
mod user_tokens;

use axum::{
    Router,
    extract::{DefaultBodyLimit, OriginalUri, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};

use crate::state::AppState;

pub(crate) const DASHBOARD_PATH: &str = "/dashboard/";
pub(crate) const ORGANIZATIONS_FRAGMENT_PATH: &str = "/dashboard/_fragments/organizations";
pub(crate) const ACCOUNT_OVERVIEW_FRAGMENT_PATH: &str = "/dashboard/_fragments/overview";
pub(crate) const NEW_ORGANIZATION_PATH: &str = "/organizations/new/";
pub(crate) const CREATE_ORGANIZATION_ACTION_PATH: &str = "/organizations/_actions/create";
pub(crate) const ONBOARDING_WORKSPACE_PATH: &str = "/onboarding/workspace";

use organization_context::remember as remember_organization_choice;
pub(crate) use organization_context::remember_organization;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .merge(public_routes())
        .merge(ad_conversions::router())
        .merge(preferences::router())
        .merge(account_routes())
        .merge(onboarding_routes())
        .merge(admin_routes())
        .merge(settings_routes())
        .merge(credentials_routes())
        .merge(organization_governance_routes())
        .merge(organization_resource_routes())
        .merge(sandbox_list_routes())
        .merge(sandbox_routes())
}

/// Anyone's pages and actions, and the retired URLs that answer 404.
fn public_routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/", get(public::home))
        .route("/pricing", get(public::pricing))
        .route("/about", get(public::about))
        .route("/contact", get(public::contact))
        .route("/clusters", get(public::clusters))
        .route("/privacy", get(public::privacy))
        .route("/terms", get(public::terms))
        .route("/updates", get(public::updates))
        .route("/verify-email", get(public::verify_email))
        .route("/login", get(authentication::login))
        .route(
            "/login/_actions/sign-in",
            post(authentication::login_action),
        )
        .route("/signup", get(authentication::signup))
        .route("/signup/invited", post(authentication::signup_invited))
        .route(
            "/signup/_actions/sign-up",
            post(authentication::signup_action),
        )
        .route("/login/link", get(authentication::link_confirm))
        .route(
            "/login/link/_actions/confirm",
            post(authentication::link_confirm_action),
        )
        .route("/signup/complete", get(authentication::signup_complete))
        .route(
            "/signup/complete/_actions/complete",
            post(authentication::signup_complete_action),
        )
        .route(
            "/login/_actions/resend-verification",
            post(authentication::resend_verification_action),
        )
        .route("/forgot-password", get(authentication::forgot_password))
        .route(
            "/forgot-password/_actions/request",
            post(authentication::forgot_password_action),
        )
        .route("/reset-password", get(authentication::reset_password))
        .route(
            "/reset-password/_actions/reset",
            post(authentication::reset_password_action),
        )
        .route("/two-factor", get(authentication::two_factor))
        .route(
            "/two-factor/_actions/validate",
            post(authentication::two_factor_action),
        )
        .route("/setup-2fa", get(authentication::setup_two_factor))
        .route(
            "/setup-2fa/_actions/verify",
            post(authentication::setup_two_factor_action),
        )
        .route(
            "/setup-2fa/_actions/skip",
            post(authentication::skip_two_factor_setup_action),
        )
        .route("/device", get(device::device))
        .route("/device/_actions/approve", post(device::approve))
        .route("/accept-invite", get(invitations::invitation_page))
        .route("/accept-invite/out-of-date", get(invitations::out_of_date))
        .route(
            "/accept-invite/_actions/open",
            post(invitations::open).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/accept-invite/_actions/accept",
            post(invitations::accept).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/accept-invite/_actions/switch",
            post(invitations::switch_account).layer(DefaultBodyLimit::max(2048)),
        )
        .route("/dashboard/settings", get(legacy_not_found))
        .route("/dashboard/orgs/{*rest}", get(legacy_not_found))
        .route("/terminal/{*rest}", get(legacy_not_found))
}

fn account_routes() -> Router<AppState> {
    Router::new()
        .route("/dashboard", get(slash_redirect))
        .route(DASHBOARD_PATH, get(dashboard::dashboard))
        .route(
            ACCOUNT_OVERVIEW_FRAGMENT_PATH,
            get(dashboard::overview_fragment),
        )
        .route(
            ORGANIZATIONS_FRAGMENT_PATH,
            get(organizations::organization_fragment),
        )
        .route("/organizations/new", get(slash_redirect))
        .route(NEW_ORGANIZATION_PATH, get(organizations::new_organization))
        .route(
            CREATE_ORGANIZATION_ACTION_PATH,
            post(organizations::create_organization),
        )
        .route("/_events/live", get(live_events::events))
}

fn onboarding_routes() -> Router<AppState> {
    Router::new()
        .route("/onboarding", get(onboarding::entry_page))
        .route("/onboarding/", get(onboarding::entry_page))
        .route("/onboarding/welcome", get(onboarding::welcome_page))
        .route("/onboarding/workspace", get(onboarding::workspace_page))
        .route(
            "/onboarding/workspace/_actions/create",
            post(onboarding::create_workspace_action).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/onboarding/_actions/dismiss",
            post(onboarding::dismiss_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route("/{slug}/onboarding/plan", get(onboarding::plan_page))
        .route(
            "/{slug}/onboarding/plan/_actions/choose",
            post(onboarding::choose_plan_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/onboarding/plan/_actions/skip",
            post(onboarding::skip_plan_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/onboarding/plan/_actions/payg-card-begin",
            post(onboarding::payg_card_begin_action).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/onboarding/plan/_actions/payg-card-finish",
            post(onboarding::payg_card_finish_action).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/onboarding/plan/return",
            get(onboarding::plan_return),
        )
        .route("/{slug}/onboarding/2fa", get(onboarding::two_factor_page))
        .route("/{slug}/onboarding/code", get(onboarding::code_page))
        .route(
            "/{slug}/onboarding/code/_actions/github/authorize",
            post(onboarding::github_authorize_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/onboarding/code/_actions/github/install",
            post(onboarding::github_install_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route("/{slug}/onboarding/ai", get(onboarding::ai_page))
        .route("/{slug}/onboarding/cli", get(onboarding::cli_page))
        .route(
            "/{slug}/onboarding/cli/_status",
            get(onboarding::cli_status),
        )
        .route("/{slug}/onboarding/waiting", get(onboarding::waiting_page))
        .route(
            "/{slug}/onboarding/_actions/complete",
            post(onboarding::complete_action).layer(DefaultBodyLimit::max(2048)),
        )
}

fn admin_routes() -> Router<AppState> {
    Router::new()
        .route("/admin", get(slash_redirect))
        .route("/admin/", get(admin::overview))
        .route("/admin/fleet", get(slash_redirect))
        .route("/admin/fleet/", get(admin::fleet::page))
        .route("/admin/accounts", get(slash_redirect))
        .route("/admin/accounts/", get(admin::account_list::list))
        .route(
            "/admin/accounts/_actions/enabled",
            post(admin::set_account_enabled),
        )
        .route(
            "/admin/accounts/_actions/activate",
            post(admin::activate_account),
        )
        .route(
            "/admin/accounts/_actions/resend-verification",
            post(admin::resend_account_verification),
        )
        .route(
            "/admin/accounts/{user_id}/delete",
            get(admin::account_delete::page),
        )
        .route(
            "/admin/accounts/_actions/delete",
            post(admin::account_delete::delete).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/admin/accounts/{user_id}/sign-ins",
            get(admin::account_sign_ins::page),
        )
        .route(
            "/admin/accounts/_actions/sign-ins/revoke",
            post(admin::account_sign_ins::revoke).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/admin/accounts/_actions/suspend",
            post(admin::suspend_account),
        )
        .route(
            "/admin/accounts/_actions/unsuspend",
            post(admin::unsuspend_account),
        )
        .route(
            "/admin/accounts/_actions/rate-limit/clear",
            post(admin::rate_limits::clear_user_override_from_accounts),
        )
        .route("/admin/organizations", get(slash_redirect))
        .route("/admin/organizations/", get(admin::organizations))
        .route(
            "/admin/organizations/_actions/quota/set",
            post(admin::set_organization_quota),
        )
        .route(
            "/admin/organizations/_actions/quota/clear",
            post(admin::clear_organization_quota),
        )
        .route(
            "/admin/organizations/_actions/features/set",
            post(admin::organization_features::set_organization_features),
        )
        .route(
            "/admin/organizations/_actions/rate-card/set",
            post(admin::set_organization_rate_card),
        )
        .route(
            "/admin/organizations/_actions/usage-discount/set",
            post(admin::set_organization_usage_discount),
        )
        .route(
            "/admin/organizations/_actions/billing-plan/set",
            post(admin::set_organization_billing_plan),
        )
        .route(
            "/admin/organizations/_actions/credit/adjust",
            post(admin_credit::adjust_organization_credit),
        )
        .route(
            "/admin/organizations/_actions/defaults/set",
            post(admin::set_default_quota),
        )
        .route(
            "/admin/organizations/_actions/delete",
            post(admin::organization_delete::delete).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/admin/organizations/_actions/suspend",
            post(admin::organization_suspension::suspend_organization),
        )
        .route(
            "/admin/organizations/_actions/unsuspend",
            post(admin::organization_suspension::unsuspend_organization),
        )
        .route(
            "/admin/organizations/_actions/rate-limits/set",
            post(admin::rate_limits::set_org_override_from_organization),
        )
        .route(
            "/admin/organizations/_actions/rate-limits/clear",
            post(admin::rate_limits::clear_org_override_from_organization),
        )
        .route(
            "/admin/organizations/{organization_id}",
            get(slash_redirect),
        )
        .route(
            "/admin/organizations/{organization_id}/",
            get(admin::organization),
        )
        .route(
            "/admin/organizations/{organization_id}/delete",
            get(admin::organization_delete::page),
        )
        .route("/admin/audit", get(slash_redirect))
        .route("/admin/audit/", get(admin::audit))
        .route("/admin/feedback", get(slash_redirect))
        .route("/admin/feedback/", get(admin::feedback::list))
        .route("/admin/nested-kvm", get(slash_redirect))
        .route("/admin/nested-kvm/", get(admin::nested_kvm::page))
        .route(
            "/admin/nested-kvm/_actions/approve",
            post(admin::nested_kvm::approve).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/admin/nested-kvm/_actions/deny",
            post(admin::nested_kvm::deny).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/admin/nested-kvm/_actions/revoke",
            post(admin::nested_kvm::revoke).layer(DefaultBodyLimit::max(8192)),
        )
        .route("/admin/notices", get(slash_redirect))
        .route("/admin/notices/", get(admin::notices::page))
        .route(
            "/admin/notices/_actions/preview",
            post(admin::notices::preview),
        )
        .route(
            "/admin/notices/_actions/test-send",
            post(admin::notices::test_send),
        )
        .route("/admin/notices/_actions/send", post(admin::notices::send))
        .route("/admin/pricing", get(slash_redirect))
        .route("/admin/pricing/", get(admin::pricing::page))
        .route(
            "/admin/pricing/_actions/review",
            post(admin::pricing::review),
        )
        .route(
            "/admin/pricing/_actions/update",
            post(admin::pricing::update),
        )
        .route(
            "/admin/pricing/_actions/update-plan",
            post(admin::pricing::update_plan),
        )
        .route("/admin/rate-limits", get(slash_redirect))
        .route("/admin/rate-limits/", get(admin::rate_limits::page))
        .route(
            "/admin/rate-limits/_actions/global/set",
            post(admin::rate_limits::set_global),
        )
        .route(
            "/admin/rate-limits/_actions/global/clear",
            post(admin::rate_limits::clear_global),
        )
        .route(
            "/admin/rate-limits/_actions/override/set",
            post(admin::rate_limits::set_user_override),
        )
        .route(
            "/admin/rate-limits/_actions/override/clear",
            post(admin::rate_limits::clear_user_override),
        )
        .route(
            "/admin/rate-limits/_actions/org-override/set",
            post(admin::rate_limits::set_org_override),
        )
        .route(
            "/admin/rate-limits/_actions/org-override/clear",
            post(admin::rate_limits::clear_org_override),
        )
        .route(
            "/admin/rate-limits/_actions/plan/update",
            post(admin::rate_limits::update_plan),
        )
        .route("/admin/billing", get(slash_redirect))
        .route("/admin/billing/", get(admin::billing))
        .route(
            "/admin/billing/_actions/plans/create",
            post(admin::create_plan),
        )
        .route(
            "/admin/billing/_actions/plans/update",
            post(admin::update_plan),
        )
        .route(
            "/admin/billing/_actions/plans/archive",
            post(admin::archive_plan),
        )
        .route(
            "/admin/billing/_actions/prices/create",
            post(admin::create_price),
        )
        .route(
            "/admin/billing/_actions/prices/update",
            post(admin::update_price),
        )
        .route(
            "/admin/billing/_actions/prices/archive",
            post(admin::archive_price),
        )
        .route(
            "/admin/billing/_actions/settings/update",
            post(admin::update_setting),
        )
        .route(
            "/admin/billing/_actions/migrations/preview",
            post(admin::preview_migration),
        )
        .route(
            "/admin/billing/_actions/migrations/run",
            post(admin::run_migration),
        )
}

fn settings_routes() -> Router<AppState> {
    Router::new()
        .route("/settings/api-keys", get(slash_redirect))
        .route("/settings/api-keys/", get(personal_api_keys::page))
        .route(
            "/settings/api-keys/_actions/create",
            post(personal_api_keys::create_action).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/settings/api-keys/_actions/toggle",
            post(personal_api_keys::toggle_action).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/settings/api-keys/_actions/delete",
            post(personal_api_keys::delete_action).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/settings/api-keys/_actions/user-tokens/revoke",
            post(user_tokens::revoke_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route("/settings", get(slash_redirect))
        .route("/settings/", get(settings::settings))
        .route("/settings/invitations", get(slash_redirect))
        .route(my_invitations::PATH, get(my_invitations::page))
        .route(
            my_invitations::ACCEPT_PATH,
            post(my_invitations::accept).layer(DefaultBodyLimit::max(2048)),
        )
        .route("/settings/secrets", get(slash_redirect))
        .route("/settings/secrets/", get(personal_secrets::page))
        .route(
            "/settings/secrets/_actions/set",
            post(personal_secrets::set_action).layer(DefaultBodyLimit::max(256 * 1024)),
        )
        .route(
            "/settings/secrets/_actions/rename",
            post(personal_secrets::rename_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/secrets/_actions/delete",
            post(personal_secrets::delete_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/_actions/organizations/leave",
            post(settings::leave_organization_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/settings/_actions/sessions/revoke",
            post(settings::revoke_session_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/settings/_actions/sign-ins/revoke",
            post(native_sign_ins::revoke_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/settings/_actions/two-factor/replace/start",
            post(settings::replace_authenticator_start_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/settings/_actions/two-factor/replace/confirm",
            post(settings::replace_authenticator_confirm_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/settings/_actions/two-factor/recovery-codes/regenerate",
            post(settings::regenerate_recovery_codes_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/settings/_actions/send-verification",
            post(settings::send_verification_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/settings/_actions/email-preferences",
            post(email_preferences::update_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/settings/_actions/sign-in-methods/connect",
            post(sign_in_methods::connect_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/settings/_actions/sign-in-methods/disconnect",
            post(sign_in_methods::disconnect_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/settings/_actions/sign-in-methods/add-password",
            post(sign_in_methods::add_password_action).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/settings/_actions/sign-out",
            post(authentication::sign_out_action),
        )
        .route("/settings/delete-account", get(slash_redirect))
        .route(
            "/settings/delete-account/",
            get(settings::delete_account_page),
        )
        .route(
            "/settings/_actions/delete-account",
            post(settings::delete_account_action).layer(DefaultBodyLimit::max(2048)),
        )
        .route("/settings/security", get(slash_redirect))
        .route("/settings/security/", get(settings::security))
        .route("/settings/sessions", get(slash_redirect))
        .route("/settings/sessions/", get(settings::sessions))
}

fn credentials_routes() -> Router<AppState> {
    Router::new()
        .route("/settings/credentials", get(slash_redirect))
        .route("/settings/credentials/", get(credentials::page))
        .route(
            "/settings/credentials/_fragments/github-permissions",
            get(github_notice::fragment),
        )
        .route(
            "/settings/credentials/_actions/credentials/api-key/add",
            post(credentials::add_api_key_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/registry/add",
            post(credentials::registry::add_registry_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/bound/add",
            post(credentials::bound::add_bound_action).layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/bound/edit",
            post(credentials::bound::edit_bound_action).layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/api-key/rotate",
            post(credentials::rotate_api_key_action).layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/claude-subscription-token/add",
            post(credentials::add_claude_subscription_token_action)
                .layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/claude-sign-in/start",
            post(credentials::claude_sign_in::start_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/claude-sign-in/complete",
            post(credentials::claude_sign_in::complete_action)
                .layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/antigravity-sign-in/start",
            post(credentials::antigravity_sign_in::start_action)
                .layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/antigravity-sign-in/complete",
            post(credentials::antigravity_sign_in::complete_action)
                .layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/messaging/add",
            post(credentials::assistant_channels::add_messaging_credential_action)
                .layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/gmail/start",
            post(credentials::assistant_channels::start_gmail_sign_in_action)
                .layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/gmail/callback",
            get(credentials::assistant_channels::gmail_callback_action),
        )
        .route(
            "/settings/credentials/_actions/slack/start",
            post(credentials::assistant_channels::start_slack_sign_in_action)
                .layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/slack/callback",
            get(credentials::assistant_channels::slack_callback_action),
        )
        .route(
            "/settings/credentials/_actions/notion/start",
            post(credentials::assistant_channels::start_notion_sign_in_action)
                .layer(axum::extract::DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/notion/callback",
            get(credentials::assistant_channels::notion_callback_action),
        )
        .route(
            "/settings/credentials/_actions/sendblue/start",
            post(credentials::assistant_channels::start_sendblue_pairing_action)
                .layer(axum::extract::DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/sendblue/complete",
            post(credentials::assistant_channels::complete_sendblue_pairing_action)
                .layer(axum::extract::DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/sendblue/cancel",
            post(credentials::assistant_channels::cancel_sendblue_pairing_action)
                .layer(axum::extract::DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/ssh/generate",
            post(credentials::generate_ssh_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/ssh/import",
            post(credentials::import_ssh_action).layer(DefaultBodyLimit::max(256 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/rename",
            post(credentials::rename_credential_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/revoke",
            post(credentials::revoke_credential_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/delete",
            post(credentials::delete_credential_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/credentials/oauth/enroll",
            post(credentials::enroll_oauth_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/github/authorize",
            post(credentials::github_app_authorize_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/github/install",
            post(credentials::github_install::install_action)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            credentials::GITHUB_APP_CALLBACK_PATH,
            get(credentials::github_app_callback),
        )
        .route(
            "/settings/credentials/_actions/profiles/create",
            post(credentials::create_profile_action),
        )
        .route(
            "/settings/credentials/_actions/profiles/update",
            post(credentials::update_profile_action),
        )
        .route(
            "/settings/credentials/_actions/profiles/rename",
            post(credentials::rename_profile_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/profiles/default",
            post(credentials::set_default_profile_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/settings/credentials/_actions/profiles/delete",
            post(credentials::delete_profile_action),
        )
        .route(
            "/settings/_actions/git-identity",
            post(credentials::update_identity_action),
        )
        .route(
            "/settings/credentials/_actions/git-identity",
            post(credentials::update_identity_action),
        )
}

fn organization_governance_routes() -> Router<AppState> {
    Router::new()
        .route("/{slug}/members", get(slash_redirect))
        .route(
            "/{slug}/members/",
            get(organization_governance::members_page),
        )
        .route("/{slug}/identity-audit", get(slash_redirect))
        .route("/{slug}/identity-audit/", get(identity_audit::page))
        .route(
            "/{slug}/members/_actions/invite",
            post(organization_governance::invite_member),
        )
        .route(
            "/{slug}/members/_actions/role",
            post(organization_governance::update_role),
        )
        .route(
            "/{slug}/members/_actions/assignments",
            post(organization_governance::update_assignments),
        )
        .route(
            "/{slug}/members/_actions/remove",
            post(organization_governance::remove_member),
        )
        .route(
            "/{slug}/members/_actions/revoke-invitation",
            post(organization_governance::revoke_invitation),
        )
        .route("/{slug}/api-keys", get(slash_redirect))
        .route(
            "/{slug}/api-keys/",
            get(organization_governance::api_keys_page),
        )
        .route(
            "/{slug}/api-keys/_actions/create",
            post(organization_governance::create_api_key),
        )
        .route(
            "/{slug}/api-keys/_actions/toggle",
            post(organization_governance::toggle_api_key),
        )
        .route(
            "/{slug}/api-keys/_actions/delete",
            post(organization_governance::delete_api_key),
        )
        .route("/{slug}/billing", get(slash_redirect))
        .route("/{slug}/billing/", get(billing::page))
        .route(
            "/{slug}/billing/_actions/card-setup",
            post(billing::begin_card_setup),
        )
        .route(
            "/{slug}/billing/_actions/card-setup/finish",
            post(billing::finish_card_setup),
        )
        .route(
            "/{slug}/billing/_actions/cards/default",
            post(billing::make_default_card),
        )
        .route(
            "/{slug}/billing/_actions/cards/remove",
            post(billing::remove_card),
        )
        .route(
            "/{slug}/billing/_actions/auto-top-up",
            post(billing::auto_top_up),
        )
        .route(
            "/{slug}/billing/_actions/add-credit",
            post(billing::add_credit),
        )
        .route(
            "/{slug}/billing/_actions/switch-plan",
            post(billing::switch_plan).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/billing/_actions/portal",
            post(billing::portal_session).layer(DefaultBodyLimit::max(2048)),
        )
        .route("/{slug}/_fragments/billing", get(billing::stack_fragment))
        .route(
            "/{slug}/_fragments/billing-banner",
            get(billing::banner_fragment),
        )
        .route(
            "/{slug}/_fragments/payg-prompt",
            get(billing::payg_prompt_fragment),
        )
}

fn organization_resource_routes() -> Router<AppState> {
    Router::new()
        .route("/{slug}/secrets", get(slash_redirect))
        .route("/{slug}/secrets/", get(secrets_presets::secrets_page))
        // Legacy personal URLs keep no organization authority. Static user
        // aliases use the exact same typed, bounded handlers as Settings.
        .route("/{slug}/secrets/user/", get(personal_secrets::legacy_page))
        .route(
            "/{slug}/secrets/user/_actions/set",
            post(personal_secrets::set_action).layer(DefaultBodyLimit::max(256 * 1024)),
        )
        .route(
            "/{slug}/secrets/user/_actions/rename",
            post(personal_secrets::rename_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/{slug}/secrets/user/_actions/delete",
            post(personal_secrets::delete_action).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/{slug}/secrets/_actions/projects/create",
            post(secrets_presets::create_secret_project),
        )
        .route(
            "/{slug}/secrets/_actions/projects/delete",
            post(secrets_presets::delete_secret_project),
        )
        .route("/{slug}/secrets/{bucket}", get(slash_redirect))
        .route(
            "/{slug}/secrets/{bucket}/",
            get(secrets_presets::secret_bucket_page),
        )
        .route(
            "/{slug}/secrets/{bucket}/_actions/set",
            post(secrets_presets::set_secret),
        )
        .route(
            "/{slug}/secrets/{bucket}/_actions/rename",
            post(secrets_presets::rename_secret),
        )
        .route(
            "/{slug}/secrets/{bucket}/_actions/delete",
            post(secrets_presets::delete_secret),
        )
        .route(
            "/{slug}/secrets/{bucket}/_actions/environments/create",
            post(secrets_presets_envs::create_project_environment),
        )
        .route(
            "/{slug}/secrets/{bucket}/_actions/environments/rename",
            post(secrets_presets_envs::rename_project_environment),
        )
        .route(
            "/{slug}/secrets/{bucket}/_actions/environments/delete",
            post(secrets_presets_envs::delete_project_environment),
        )
        .route("/{slug}/presets", get(slash_redirect))
        .route("/{slug}/presets/", get(presets::presets_page))
        .route(
            "/{slug}/presets/_actions/create",
            post(presets::create_preset),
        )
        .route(
            "/{slug}/presets/_actions/update",
            post(presets::update_preset),
        )
        .route(
            "/{slug}/presets/_actions/delete",
            post(presets::delete_preset),
        )
        .route("/{slug}/network-policies", get(slash_redirect))
        .route(
            "/{slug}/network-policies/",
            get(network_policies::list_page),
        )
        .route(
            "/{slug}/_fragments/network-policies",
            get(network_policies::list_fragment),
        )
        .route(
            "/{slug}/network-policies/_actions/create",
            post(network_policies::create),
        )
        .route(
            "/{slug}/network-policies/{name}/",
            get(network_policies::policy_page),
        )
        .route(
            "/{slug}/network-policies/{name}/_actions/allow",
            post(network_policies::allow),
        )
        .route(
            "/{slug}/network-policies/{name}/_actions/remove",
            post(network_policies::remove),
        )
        .route(
            "/{slug}/network-policies/{name}/_actions/delete",
            post(network_policies::delete),
        )
        .route("/a/{artifact_id}", get(artifacts::redirect_latest))
        .route("/a/{artifact_id}/{version}", get(artifacts::view_version))
        .route(
            "/a/{artifact_id}/{version}/content",
            get(artifacts::inline_content),
        )
        .route(
            "/a/{artifact_id}/{version}/download",
            get(artifacts::download_version),
        )
        .route(
            "/a/{artifact_id}/{version}/share",
            post(artifacts::share_action).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/a/{artifact_id}/{version}/send",
            post(artifacts::send_action).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/a/{artifact_id}/delete",
            post(artifacts::delete_action).layer(DefaultBodyLimit::max(4096)),
        )
        .route("/{slug}/artifacts", get(slash_redirect))
        .route("/{slug}/artifacts/", get(artifacts::list_page))
        .route("/{slug}/tailscale", get(slash_redirect))
        .route("/{slug}/tailscale/", get(tailscale::list_page))
        .route(
            "/{slug}/tailscale/_actions/create",
            post(tailscale::create).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/{slug}/tailscale/_actions/delete",
            post(tailscale::delete).layer(DefaultBodyLimit::max(2048)),
        )
        .route("/{slug}/opentelemetry", get(slash_redirect))
        .route("/{slug}/opentelemetry/", get(org_otel::page))
        .route(
            "/{slug}/opentelemetry/_actions/save",
            post(org_otel::save).layer(DefaultBodyLimit::max(16384)),
        )
        .route(
            "/{slug}/opentelemetry/_actions/set-header",
            post(org_otel::set_header).layer(DefaultBodyLimit::max(16384)),
        )
        .route(
            "/{slug}/opentelemetry/_actions/remove-header",
            post(org_otel::remove_header).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/opentelemetry/_actions/test",
            post(org_otel::test_connection).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/opentelemetry/_actions/delete",
            post(org_otel::delete).layer(DefaultBodyLimit::max(2048)),
        )
        .route("/{slug}/cache", get(slash_redirect))
        .route("/{slug}/cache/", get(org_cache::page))
        .route("/{slug}/nested-kvm", get(slash_redirect))
        .route("/{slug}/nested-kvm/", get(org_nested_kvm::page))
        .route(
            "/{slug}/nested-kvm/_actions/request",
            post(org_nested_kvm::request_access).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/{slug}/cache/_actions/save",
            post(org_cache::save).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/cache/_actions/purge",
            post(org_cache::purge).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/cache/_actions/oidc/create",
            post(org_cache::create_oidc_rule).layer(DefaultBodyLimit::max(16384)),
        )
        .route(
            "/{slug}/cache/_actions/oidc/delete",
            post(org_cache::delete_oidc_rule).layer(DefaultBodyLimit::max(2048)),
        )
        .route("/{slug}/hosts", get(slash_redirect))
        .route("/{slug}/hosts/", get(hosts::page))
        .route("/{slug}/networks", get(slash_redirect))
        .route("/{slug}/networks/", get(mesh_networks::list_page))
        .route("/{slug}/messages", get(slash_redirect))
        .route("/{slug}/messages/", get(mesh_messages::page))
        .route(
            "/{slug}/_fragments/mesh-messages",
            get(mesh_messages::fragment),
        )
        .route(
            "/{slug}/messages/_actions/send",
            post(mesh_messages::send_action).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/{slug}/messages/_actions/ack",
            post(mesh_messages::ack_action).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/networks/_actions/policy",
            post(mesh_networks::register_policy).layer(DefaultBodyLimit::max(4096)),
        )
        .route("/{slug}/networks/{network_id}", get(slash_redirect))
        .route(
            "/{slug}/networks/{network_id}/",
            get(mesh_networks::detail_page),
        )
        .route(
            "/{slug}/networks/{network_id}/_actions/policy",
            post(mesh_networks::update_policy).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/networks/{network_id}/_actions/rex-hub",
            post(mesh_networks::update_rex_hub).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/networks/{network_id}/_actions/delete",
            post(mesh_networks::delete_network).layer(DefaultBodyLimit::max(4096)),
        )
        .route("/{slug}/snapshots", get(slash_redirect))
        .route("/{slug}/snapshots/", get(snapshots::page))
        .route(
            "/{slug}/snapshots/_fragments/list",
            get(snapshots::list_fragment),
        )
        .route(
            "/{slug}/snapshots/_actions/create",
            post(snapshots::create).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/snapshots/_actions/rename",
            post(snapshots::rename).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/snapshots/_actions/delete",
            post(snapshots::delete).layer(DefaultBodyLimit::max(4096)),
        )
        .route("/{slug}/automations", get(slash_redirect))
        .route("/{slug}/automations/", get(automations::list_page))
        .route(
            "/{slug}/automations/_actions/create",
            post(automations::create).layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route("/{slug}/automations/{automation_id}", get(slash_redirect))
        .route(
            "/{slug}/automations/{automation_id}/",
            get(automations::detail_page),
        )
        .route(
            "/{slug}/automations/{automation_id}/_actions/update",
            post(automations::update).layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/{slug}/automations/{automation_id}/_actions/delete",
            post(automations::delete).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/automations/{automation_id}/_actions/run",
            post(automations::run_now).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/automations/{automation_id}/runs/{run_id}",
            get(slash_redirect),
        )
        .route(
            "/{slug}/automations/{automation_id}/runs/{run_id}/",
            get(automations::run_detail_page),
        )
}

fn sandbox_list_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/{slug}/_fragments/sandboxes",
            get(environments::list_fragment),
        )
        .route(
            "/{slug}/_fragments/sandboxes/{environment_id}",
            get(sandbox_rows::row_fragment),
        )
        .route(
            "/{slug}/_fragments/sandbox-rail",
            get(environments::rail_fragment),
        )
        .route("/{slug}/new", get(organization_slash_redirect))
        .route("/{slug}/new/", get(environments::new_page))
        .route(
            "/{slug}/_fragments/github-repositories",
            post(github_repositories::repositories),
        )
        .route(
            "/{slug}/_fragments/repository-project-yaml",
            post(project_yaml_import::preview)
                .layer(axum::extract::DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/{slug}/_fragments/create-draft",
            post(environment_drafts::restore)
                .layer(axum::extract::DefaultBodyLimit::max(32 * 1024)),
        )
        .route(
            "/{slug}/_fragments/create-options",
            post(environments::create_options_fragment)
                .layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route(
            "/{slug}/_fragments/secret-project-environments",
            post(secret_project_environments::fragment)
                .layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route(
            "/{slug}/_actions/sandboxes/create",
            post(environments::create),
        )
        .route(
            "/{slug}/_actions/sandboxes/start",
            post(environments::start),
        )
        .route("/{slug}/_actions/sandboxes/stop", post(environments::stop))
        .route(
            "/{slug}/_actions/sandboxes/restart",
            post(sandbox_lifecycle::restart),
        )
        .route(
            "/{slug}/_actions/sandboxes/suspend",
            post(sandbox_lifecycle::suspend),
        )
        .route(
            "/{slug}/_actions/sandboxes/resume",
            post(sandbox_lifecycle::resume),
        )
        .route(
            "/{slug}/_actions/sandboxes/hibernate",
            post(sandbox_lifecycle::hibernate),
        )
        .route(
            "/{slug}/_actions/sandboxes/snapshot",
            post(sandbox_lifecycle::create_snapshot),
        )
        .route(
            "/{slug}/_actions/sandboxes/snapshot/rename",
            post(sandbox_lifecycle::rename_snapshot),
        )
        .route(
            "/{slug}/_actions/sandboxes/snapshot/delete",
            post(sandbox_lifecycle::delete_snapshot),
        )
        .route(
            "/{slug}/_actions/sandboxes/fork",
            post(sandbox_lifecycle::fork),
        )
        .route(
            "/{slug}/_actions/sandboxes/live-fork",
            post(sandbox_checkpoints::live_fork).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/_actions/sandboxes/checkpoint",
            post(sandbox_checkpoints::create_checkpoint).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/_actions/sandboxes/checkpoint/restore",
            post(sandbox_checkpoints::restore_checkpoint).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/_actions/sandboxes/checkpoint/delete",
            post(sandbox_checkpoints::delete_checkpoint).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/_actions/sandboxes/retry-setup",
            post(setup_retry::retry_setup),
        )
        .route(
            "/{slug}/_actions/sandboxes/sources",
            post(environments::update_sources),
        )
        .route(
            "/{slug}/_actions/sandboxes/delete",
            post(environments::delete),
        )
        .route(
            "/{slug}/_actions/sandboxes/resize/plan",
            post(environments::resize_plan),
        )
        .route(
            "/{slug}/_actions/sandboxes/resize/apply",
            post(environments::resize_apply),
        )
        .route(
            "/{slug}/_fragments/sandbox-resize",
            get(environments::resize_operation_fragment),
        )
        .route(
            "/{slug}/_actions/sandboxes/ports/create",
            post(environments::create_port),
        )
        .route(
            "/{slug}/_actions/sandboxes/ports/delete",
            post(environments::delete_port),
        )
        .route("/{slug}", get(organization_slash_redirect))
        .route("/{slug}/", get(environments::page))
}

fn sandbox_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/{slug}/{environment_id}",
            get(sandbox_detail_slash_redirect),
        )
        .route("/{slug}/{environment_id}/", get(terminal::page))
        .route("/{slug}/{environment_id}/audit", get(slash_redirect))
        .route("/{slug}/{environment_id}/audit/", get(sandbox_audit::page))
        .route(
            "/{slug}/{environment_id}/audit/_actions/allow",
            post(sandbox_audit::allow),
        )
        .route(
            "/{slug}/{environment_id}/_actions/resize/plan",
            post(sandbox_resize::plan).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/{environment_id}/_actions/resize/apply",
            post(sandbox_resize::apply).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/{environment_id}/_fragments/resize-operation",
            get(sandbox_resize::operation),
        )
        .route(
            "/{slug}/{environment_id}/_fragments/sandbox-snapshots",
            get(sandbox_lifecycle::snapshots_fragment),
        )
        .route(
            "/{slug}/{environment_id}/_fragments/sandbox-checkpoints",
            get(sandbox_checkpoints::checkpoints_fragment),
        )
        .route(
            "/{slug}/{environment_id}/_fragments/terminal-readiness",
            get(terminal_readiness::get),
        )
        .route(
            "/{slug}/{environment_id}/_events/setup-progress",
            get(setup_progress::events),
        )
        .route(
            "/{slug}/{environment_id}/_events/metrics",
            get(sandbox_metrics::events),
        )
        // The page's one live stream, for every organization the viewer is in
        // (#4762); a static path, so no organization slug can shadow it.
        .route(
            "/{slug}/{environment_id}/_fragments/terminal-sessions",
            get(terminal_sessions::list),
        )
        .route(
            "/{slug}/{environment_id}/_fragments/sidebar-sessions",
            get(sidebar_sessions::list),
        )
        .route(
            "/{slug}/{environment_id}/_actions/terminal-sessions/launch",
            post(terminal_sessions::launch).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/{environment_id}/_actions/terminal-sessions/stop",
            post(terminal_sessions::stop).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/{environment_id}/_fragments/agents",
            get(agent_sessions::list),
        )
        .route(
            "/{slug}/{environment_id}/_actions/agents/launch",
            post(agent_sessions::launch).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/{slug}/{environment_id}/_actions/agents/control",
            post(agent_sessions::control).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/{slug}/{environment_id}/_actions/agents/attachments",
            post(agent_attachments::upload).layer(DefaultBodyLimit::max(
                agent_attachments::MAX_UPLOAD_BODY_BYTES,
            )),
        )
        .route(
            "/{slug}/{environment_id}/_fragments/agents/attachments/{name}",
            get(agent_attachments::preview),
        )
        .route(
            "/{slug}/{environment_id}/_fragments/agents/{session_id}",
            get(agent_sessions::read),
        )
        .route(
            "/{slug}/{environment_id}/_events/agents/{session_id}",
            get(agent_sessions::events),
        )
        .route(
            "/{slug}/{environment_id}/_fragments/desktop",
            get(desktop::get),
        )
        .route(
            "/{slug}/{environment_id}/_actions/desktop/start",
            post(desktop::start).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/{environment_id}/_actions/desktop/stop",
            post(desktop::stop).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/{environment_id}/ports/",
            get(environments::port_fragment),
        )
        .route(
            "/{slug}/{environment_id}/_fragments/trust-report",
            get(environments::trust_report_fragment),
        )
        .route(
            "/{slug}/{environment_id}/_fragments/sandbox-settings",
            get(sandbox_settings::fragment),
        )
        .route(
            "/{slug}/{environment_id}/_actions/network-policy",
            post(sandbox_settings::update_network_policy).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/{environment_id}/_fragments/network-refusals",
            get(sandbox_settings::network_refusals_fragment),
        )
        .route(
            "/{slug}/{environment_id}/_actions/network-refusals/allow",
            post(sandbox_settings::allow_network_refusal).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/{environment_id}/_fragments/tailscale-indicator",
            get(tailscale::workspace_indicator_fragment),
        )
        .route(
            "/{slug}/{environment_id}/_actions/tailscale",
            post(tailscale::update_sandbox).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/{slug}/{environment_id}/_fragments/inbound-channels",
            get(sandbox_settings::inbound_channels_fragment),
        )
        .route(
            "/{slug}/{environment_id}/_actions/inbound-channels",
            post(sandbox_settings::update_inbound_channels).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/{slug}/{environment_id}/_actions/visibility",
            post(sandbox_settings::update_visibility).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/{environment_id}/_actions/desktop-wallpaper",
            post(sandbox_settings::update_desktop_wallpaper).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/{environment_id}/_actions/identity-groups/grant",
            post(sandbox_settings::grant_identity_group).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/{slug}/{environment_id}/_actions/identity-groups/revoke",
            post(sandbox_settings::revoke_identity_group).layer(DefaultBodyLimit::max(2048)),
        )
}

async fn slash_redirect(OriginalUri(uri): OriginalUri) -> Response {
    let mut target = format!("{}/", uri.path().trim_end_matches('/'));
    if let Some(query) = uri.query() {
        target.push('?');
        target.push_str(query);
    }
    Redirect::permanent(&target).into_response()
}

async fn sandbox_detail_slash_redirect(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug)
        || !terminal::canonical_environment_id(&environment_id)
    {
        return crate::agentic::not_found_response(&state.public_origin, uri.path(), &headers);
    }
    slash_redirect(OriginalUri(uri)).await
}

async fn organization_slash_redirect(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug)
        || ((crate::agentic::prefers_markdown(&headers) || crate::agentic::prefers_json(&headers))
            && crate::security::cookie_value(
                &headers,
                codewire_server_core::auth::SESSION_COOKIE_NAME,
            )
            .is_none())
    {
        return crate::agentic::not_found_response(&state.public_origin, uri.path(), &headers);
    }
    slash_redirect(OriginalUri(uri)).await
}

async fn legacy_not_found() -> StatusCode {
    StatusCode::NOT_FOUND
}

async fn healthz() -> StatusCode {
    StatusCode::NO_CONTENT
}

#[cfg(test)]
mod tests {
    use axum::http::{Uri, header};

    use super::*;

    #[test]
    fn route_registry_accepts_clean_static_and_root_slug_routes() {
        let _ = router();
    }

    #[tokio::test]
    async fn slash_redirect_is_permanent_and_preserves_query() {
        let response =
            slash_redirect(OriginalUri(Uri::from_static("/dashboard?org=route-safe"))).await;
        assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            response.headers().get(header::LOCATION).unwrap(),
            "/dashboard/?org=route-safe"
        );
    }

    #[tokio::test]
    async fn organization_redirect_rejects_non_slug_browser_paths() {
        let state = AppState::new(crate::test_support::unreachable_config());
        let response = organization_slash_redirect(
            State(state.clone()),
            Path("favicon.ico".to_owned()),
            OriginalUri(Uri::from_static("/favicon.ico")),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let response = organization_slash_redirect(
            State(state),
            Path("route-safe".to_owned()),
            OriginalUri(Uri::from_static("/route-safe?panel=create")),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            response.headers().get(header::LOCATION).unwrap(),
            "/route-safe/?panel=create"
        );
    }

    #[tokio::test]
    async fn detail_redirect_requires_canonical_slug_and_uuid() {
        let state = AppState::new(crate::test_support::unreachable_config());
        let uuid = "5d1db799-4300-4ab3-b957-efb980760542";
        let response = sandbox_detail_slash_redirect(
            State(state.clone()),
            Path(("route-safe".to_owned(), uuid.to_owned())),
            OriginalUri(format!("/route-safe/{uuid}?panel=ports").parse().unwrap()),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            response
                .headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
            format!("/route-safe/{uuid}/?panel=ports")
        );

        for (slug, id) in [
            ("admin", uuid),
            ("route-safe", "5D1DB799-4300-4AB3-B957-EFB980760542"),
            ("route-safe", "environment-id"),
        ] {
            let response = sandbox_detail_slash_redirect(
                State(state.clone()),
                Path((slug.to_owned(), id.to_owned())),
                OriginalUri(format!("/{slug}/{id}").parse().unwrap()),
                HeaderMap::new(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    async fn legacy_handler_fails_closed() {
        assert_eq!(legacy_not_found().await, StatusCode::NOT_FOUND);
    }
}
