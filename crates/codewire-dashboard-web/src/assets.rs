use std::{
    collections::{HashMap, hash_map::DefaultHasher},
    hash::{Hash, Hasher},
    sync::LazyLock,
};

use axum::{
    Router,
    body::{Body, Bytes},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::get,
};
use sha2::{Digest as _, Sha256};

use crate::state::AppState;

pub(crate) const HTMX_PATH: &str = "/assets/codewire/htmx-2.0.10.min.js";
pub(crate) const STYLE_PATH: &str = "/assets/codewire/design-v1.css";
pub(crate) const DASHBOARD_STYLE_PATH: &str = "/assets/codewire/routes/dashboard-v1.css";
pub(crate) const AUTH_STYLE_PATH: &str = "/assets/codewire/routes/auth-v2.css";
pub(crate) const ONBOARDING_STYLE_PATH: &str = "/assets/codewire/routes/onboarding-v1.css";
pub(crate) const ONBOARDING_SCRIPT_PATH: &str = "/assets/codewire/onboarding-v1.js";
pub(crate) const PUBLIC_STYLE_PATH: &str = "/assets/codewire/routes/public-v2.css";
pub(crate) const DEVICE_SCRIPT_PATH: &str = "/assets/codewire/device-v1.js";
pub(crate) const LIVE_SCRIPT_PATH: &str = "/assets/codewire/live-v1.js";
pub(crate) const ACCEPT_INVITE_SCRIPT_PATH: &str = "/assets/codewire/accept-invite-v1.js";
pub(crate) const SIGNUP_SCRIPT_PATH: &str = "/assets/codewire/signup-v1.js";
pub(crate) const RECOVERY_CODES_SCRIPT_PATH: &str = "/assets/codewire/recovery-codes-v1.js";
pub(crate) const SETTINGS_STYLE_PATH: &str = "/assets/codewire/routes/settings-v1.css";
pub(crate) const ORGANIZATIONS_STYLE_PATH: &str = "/assets/codewire/routes/organizations-v1.css";
pub(crate) const HOSTS_STYLE_PATH: &str = "/assets/codewire/routes/hosts-v1.css";
pub(crate) const NETWORK_POLICIES_STYLE_PATH: &str =
    "/assets/codewire/routes/network-policies-v1.css";
pub(crate) const NETWORK_POLICIES_SCRIPT_PATH: &str = "/assets/codewire/network-policies-v1.js";
pub(crate) const TAILSCALE_STYLE_PATH: &str = "/assets/codewire/routes/tailscale-v1.css";
pub(crate) const ARTIFACTS_STYLE_PATH: &str = "/assets/codewire/routes/artifacts-v1.css";
pub(crate) const MESSAGES_STYLE_PATH: &str = "/assets/codewire/routes/messages-v1.css";
pub(crate) const MESSAGES_ORBIT_SCRIPT_PATH: &str = "/assets/codewire/messages-orbit-v1.js";
pub(crate) const TAILSCALE_SCRIPT_PATH: &str = "/assets/codewire/tailscale-v1.js";
pub(crate) const SANDBOX_AUDIT_STYLE_PATH: &str = "/assets/codewire/routes/sandbox-audit-v1.css";
pub(crate) const SANDBOX_AUDIT_SCRIPT_PATH: &str = "/assets/codewire/sandbox-audit-v1.js";
pub(crate) const SECRET_MANAGEMENT_STYLE_PATH: &str =
    "/assets/codewire/routes/secret-management-v1.css";
pub(crate) const ENVIRONMENTS_STYLE_PATH: &str = "/assets/codewire/routes/environments-v3.css";
pub(crate) const TERMINAL_STYLE_PATH: &str = "/assets/codewire/routes/terminal-v8.css";
pub(crate) const BILLING_ADMIN_STYLE_PATH: &str = "/assets/codewire/routes/billing-admin-v1.css";
pub(crate) const ADMIN_FLEET_STYLE_PATH: &str = "/assets/codewire/routes/admin-fleet-v1.css";
pub(crate) const OVERVIEW_STYLE_PATH: &str = "/assets/codewire/routes/overview-v1.css";
pub(crate) const UPDATES_STYLE_PATH: &str = "/assets/codewire/routes/updates-v1.css";
pub(crate) const XTERM_STYLE_PATH: &str = "/assets/codewire/xterm-6.0.0.css";
pub(crate) const SCRIPT_PATH: &str = "/assets/codewire/dashboard-v1.js";
pub(crate) const PUBLIC_SCRIPT_PATH: &str = "/assets/codewire/public-v2.js";
pub(crate) const PRICING_SCRIPT_PATH: &str = "/assets/codewire/pricing-v1.js";
pub(crate) const CLUSTERS_SCRIPT_PATH: &str = "/assets/codewire/clusters-v1.js";
pub(crate) const HARDWARE_PROCESSOR_PATH: &str = "/assets/codewire/hardware/processor-v1.webp";
pub(crate) const HARDWARE_DOLLY_PATH: &str = "/assets/codewire/hardware/dolly-v1.mp4";
pub(crate) const HARDWARE_COMPACT_PATH: &str = "/assets/codewire/hardware/compact-v1.mp4";
pub(crate) const DEMO_MODAL_SCRIPT_PATH: &str = "/assets/codewire/demo-modal-v1.js";
/// The public pages' analytics tag: Codewire's own before-send hook, then
/// Umami's tracker, copied from the Umami image Production runs (infra#2677).
pub(crate) const ANALYTICS_SCRIPT_PATH: &str = "/assets/codewire/analytics-v1.js";
pub(crate) const UMAMI_TRACKER_SCRIPT_PATH: &str = "/assets/codewire/umami-tracker-3.5.0.js";
pub(crate) const THEME_SCRIPT_PATH: &str = "/assets/codewire/theme-v1.js";
pub(crate) const ORGANIZATIONS_SCRIPT_PATH: &str = "/assets/codewire/organizations-v1.js";
pub(crate) const ENVIRONMENTS_SCRIPT_PATH: &str = "/assets/codewire/environments-v2.js";
pub(crate) const SANDBOX_SETTINGS_SCRIPT_PATH: &str = "/assets/codewire/sandbox-settings-v2.js";
pub(crate) const TERMINAL_SCRIPT_PATH: &str = "/assets/codewire/terminal-v1.js";
pub(crate) const DURABLE_TERMINAL_SCRIPT_PATH: &str = "/assets/codewire/durable-terminal-v3.js";
pub(crate) const TERMINAL_PROTOCOL_SCRIPT_PATH: &str = "/assets/codewire/terminal-protocol-v1.js";
pub(crate) const TERMINAL_LOCAL_ECHO_SCRIPT_PATH: &str =
    "/assets/codewire/terminal-local-echo-v1.js";
pub(crate) const TERMINAL_READINESS_SCRIPT_PATH: &str = "/assets/codewire/terminal-readiness-v8.js";
pub(crate) const SUSPEND_SCREEN_SCRIPT_PATH: &str = "/assets/codewire/suspend-screen-v2.js";
pub(crate) const SANDBOX_METRICS_SCRIPT_PATH: &str = "/assets/codewire/sandbox-metrics-v1.js";
pub(crate) const SETUP_PROGRESS_SCRIPT_PATH: &str = "/assets/codewire/setup-progress-v10.js";
pub(crate) const SANDBOX_RESIZE_SCRIPT_PATH: &str = "/assets/codewire/sandbox-resize-v3.js";
/// The Billing page's card form, over Stripe's Payment Element (#4750).
pub(crate) const BILLING_CARDS_SCRIPT_PATH: &str = "/assets/codewire/billing-cards-v1.js";
pub(crate) const ADMIN_TABLE_SCRIPT_PATH: &str = "/assets/codewire/admin-table-v1.js";
pub(crate) const TERMINAL_RENDERER_SCRIPT_PATH: &str = "/assets/codewire/terminal-renderer-v1.js";
pub(crate) const TERMINAL_PRESENTATION_SCRIPT_PATH: &str =
    "/assets/codewire/terminal-presentation-v2.js";
pub(crate) const XTERM_SCRIPT_PATH: &str = "/assets/codewire/xterm-6.0.0.js";
pub(crate) const XTERM_FIT_SCRIPT_PATH: &str = "/assets/codewire/addon-fit-0.11.0.js";
pub(crate) const XTERM_WEB_LINKS_SCRIPT_PATH: &str = "/assets/codewire/addon-web-links-0.12.0.js";
/// The vendored noVNC, one self-contained module (#3223).
pub(crate) const NOVNC_SCRIPT_PATH: &str = "/assets/codewire/novnc-1.7.0.js";
/// The Sandbox page's Desktop panel (#3223).
pub(crate) const DESKTOP_VIEWER_SCRIPT_PATH: &str = "/assets/codewire/desktop-viewer-v1.js";
pub(crate) const LOGO_PATH: &str = "/assets/codewire/logo-v1.svg";
pub(crate) const BRAND_WORDMARK_PATH: &str = "/assets/codewire/brand-wordmark-v1.svg";
pub(crate) const BRAND_ICON_PATH: &str = "/assets/codewire/brand-icon-v1.svg";
/// The image a link to a public page shows when it is shared: pure-black
/// 1200×630 card with white wordmark and headline, rendered with
/// `node apps/docs/zola/generate_og.mjs --site`. Emit only one `og:image`
/// tag per page; multiple tags cause Apple's LinkPresentation (iMessage) to
/// render a split 2-up gallery collage.
pub(crate) const SHARE_IMAGE_PATH: &str = "/assets/codewire/share-1200x630-v4.png";
/// 180×180 PNG touch icon rendered from `logo/avatar.svg` with `rsvg-convert`
/// for iOS/macOS LinkPresentation and Safari.
pub(crate) const APPLE_TOUCH_ICON_PATH: &str = "/assets/codewire/apple-touch-icon-v1.png";
const REX_ICON_PATH: &str = "/assets/codewire/tools/rex-v1.png";
const DESKTOP_DEMO_VIDEO_PATH: &str = "/assets/codewire/desktop-demo-v1.mp4";
const DESKTOP_DEMO_POSTER_PATH: &str = "/assets/codewire/desktop-demo-poster-v1.jpg";
pub(crate) const CONSOLE_LOGO_PATH: &str = "/assets/codewire/console-logo-v1.svg";
pub(crate) const ICONS_PATH: &str = "/assets/codewire/icons-v2.svg";
pub(crate) const SCHIBSTED_GROTESK_LATIN_PATH: &str =
    "/assets/codewire/fonts/schibsted-grotesk-latin-5.3.0.woff2";
pub(crate) const SCHIBSTED_GROTESK_LATIN_EXT_PATH: &str =
    "/assets/codewire/fonts/schibsted-grotesk-latin-ext-5.3.0.woff2";
pub(crate) const GEIST_MONO_PATH: &str = "/assets/codewire/fonts/geist-mono-1.9.0.woff2";
/// Browser-native Speculation Ruleset (moderate-eagerness HTML prefetch only,
/// zero inline script) for instant hard-nav CSP boundary transitions (#7903).
pub(crate) const SPECULATION_RULES_PATH: &str = "/assets/codewire/speculation-v1.json";

const HTMX: &str = include_str!("../assets/htmx-2.0.10.min.js");
const UMAMI_TRACKER: &str = include_str!("../assets/umami-tracker-3.5.0.js");
const STYLES: &str = concat!(
    include_str!("../../../packages/codewire-design/styles.css"),
    "\n",
    include_str!("../../../packages/codewire-design/components.css"),
);
const DASHBOARD_STYLES: &str =
    include_str!("../../../packages/codewire-design/routes/dashboard.css");
const AUTH_STYLES: &str = include_str!("../../../packages/codewire-design/routes/auth.css");
const ONBOARDING_STYLES: &str =
    include_str!("../../../packages/codewire-design/routes/onboarding.css");
const ONBOARDING_SCRIPT: &str = include_str!("../../../packages/codewire-design/onboarding.js");
const PUBLIC_STYLES: &str = include_str!("../../../packages/codewire-design/routes/public.css");
const DEVICE_SCRIPT: &str = include_str!("../../../packages/codewire-design/device.js");
const LIVE_SCRIPT: &str = include_str!("../../../packages/codewire-design/live.js");
const ACCEPT_INVITE_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/accept-invite.js");
const SIGNUP_SCRIPT: &str = include_str!("../../../packages/codewire-design/signup.js");
const RECOVERY_CODES_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/recovery-codes.js");
const SETTINGS_STYLES: &str = include_str!("../../../packages/codewire-design/routes/settings.css");
const ORGANIZATIONS_STYLES: &str =
    include_str!("../../../packages/codewire-design/routes/organizations.css");
const HOSTS_STYLES: &str = include_str!("../../../packages/codewire-design/routes/hosts.css");
const NETWORK_POLICIES_STYLES: &str =
    include_str!("../../../packages/codewire-design/routes/network-policies.css");
const NETWORK_POLICIES_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/network-policies.js");
const TAILSCALE_STYLES: &str =
    include_str!("../../../packages/codewire-design/routes/tailscale.css");
const ARTIFACTS_STYLES: &str =
    include_str!("../../../packages/codewire-design/routes/artifacts.css");
const MESSAGES_STYLES: &str = include_str!("../../../packages/codewire-design/routes/messages.css");
const MESSAGES_ORBIT_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/messages-orbit.js");
const TAILSCALE_SCRIPT: &str = include_str!("../../../packages/codewire-design/tailscale.js");
const SANDBOX_AUDIT_STYLES: &str =
    include_str!("../../../packages/codewire-design/routes/sandbox-audit.css");
const SANDBOX_AUDIT_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/sandbox-audit.js");
const SECRET_MANAGEMENT_STYLES: &str =
    include_str!("../../../packages/codewire-design/routes/secret-management.css");
const ENVIRONMENTS_STYLES: &str =
    include_str!("../../../packages/codewire-design/routes/environments.css");
const TERMINAL_STYLES: &str = include_str!("../../../packages/codewire-design/routes/terminal.css");
const BILLING_ADMIN_STYLES: &str =
    include_str!("../../../packages/codewire-design/routes/billing-admin.css");
const ADMIN_FLEET_STYLES: &str =
    include_str!("../../../packages/codewire-design/routes/admin-fleet.css");
const OVERVIEW_STYLES: &str = include_str!("../../../packages/codewire-design/routes/overview.css");
const UPDATES_STYLES: &str = include_str!("../../../packages/codewire-design/routes/updates.css");
const XTERM_STYLES: &str = include_str!("../assets/xterm/xterm-6.0.0.css");
const DASHBOARD_SCRIPT: &str = concat!(
    include_str!("../../../packages/codewire-design/dashboard.js"),
    "\n",
    include_str!("../../../packages/codewire-design/preview-ports.js"),
    "\n",
    include_str!("../../../packages/codewire-design/morph.js"),
    "\n",
    include_str!("../../../packages/codewire-design/shell-nav.js"),
    "\n",
    include_str!("../../../packages/codewire-design/workspace-stack.js"),
);
const PUBLIC_SCRIPT: &str = include_str!("../../../packages/codewire-design/public.js");
const PRICING_SCRIPT: &str = include_str!("../../../packages/codewire-design/pricing.js");
const CLUSTERS_SCRIPT: &str = include_str!("../../../packages/codewire-design/clusters.js");
const HARDWARE_PROCESSOR: &[u8] =
    include_bytes!("../../../packages/codewire-design/assets/hardware/processor.webp");
const HARDWARE_DOLLY: &[u8] =
    include_bytes!("../../../packages/codewire-design/assets/hardware/dolly.mp4");
const HARDWARE_COMPACT: &[u8] =
    include_bytes!("../../../packages/codewire-design/assets/hardware/compact.mp4");
const DEMO_MODAL_SCRIPT: &str = include_str!("../../../packages/codewire-design/demo-modal.js");
const ANALYTICS_SCRIPT: &str = include_str!("../../../packages/codewire-design/analytics.js");
const THEME_SCRIPT: &str = include_str!("../../../packages/codewire-design/theme.js");
const ORGANIZATIONS_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/organizations.js");
const ENVIRONMENTS_SCRIPT: &str = include_str!("../../../packages/codewire-design/environments.js");
const SANDBOX_SETTINGS_SCRIPT: &str = concat!(
    include_str!("../../../packages/codewire-design/bash-editor.js"),
    "\n",
    include_str!("../../../packages/codewire-design/sandbox-settings.js"),
);
const TERMINAL_SCRIPT: &str = include_str!("../../../packages/codewire-design/terminal.js");
const DURABLE_TERMINAL_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/durable-terminal.js");
const TERMINAL_PROTOCOL_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/terminal-protocol.js");
const TERMINAL_LOCAL_ECHO_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/terminal-local-echo.js");
const TERMINAL_READINESS_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/terminal-readiness.js");
const SUSPEND_SCREEN_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/suspend-screen.js");
const SANDBOX_METRICS_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/sandbox-metrics.js");
const SETUP_PROGRESS_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/setup-progress.js");
const SANDBOX_RESIZE_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/sandbox-resize.js");
const BILLING_CARDS_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/billing-cards.js");
const ADMIN_TABLE_SCRIPT: &str = include_str!("../../../packages/codewire-design/admin-table.js");
const TERMINAL_RENDERER_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/terminal-renderer.js");
const TERMINAL_PRESENTATION_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/terminal-presentation.js");
const XTERM_SCRIPT: &str = include_str!("../assets/xterm/xterm-6.0.0.js");
const XTERM_FIT_SCRIPT: &str = include_str!("../assets/xterm/addon-fit-0.11.0.js");
const XTERM_WEB_LINKS_SCRIPT: &str = include_str!("../assets/xterm/addon-web-links-0.12.0.js");
const NOVNC_SCRIPT: &str = include_str!("../assets/novnc/novnc-1.7.0.js");
const DESKTOP_VIEWER_SCRIPT: &str =
    include_str!("../../../packages/codewire-design/desktop-viewer.js");
const LOGO: &str = include_str!("../../../packages/codewire-design/assets/logo.svg");
const BRAND_WORDMARK: &str =
    include_str!("../../../packages/codewire-design/assets/brand-wordmark.svg");
const BRAND_ICON: &str = include_str!("../../../packages/codewire-design/assets/brand-icon.svg");
const CONSOLE_LOGO: &str =
    include_str!("../../../packages/codewire-design/assets/console-logo.svg");
const ICONS: &str = include_str!("../../../packages/codewire-design/assets/icons.svg");
const REX_ICON: &[u8] = include_bytes!("../../../packages/codewire-design/assets/tools/rex.png");
const DESKTOP_DEMO_VIDEO: &[u8] =
    include_bytes!("../../../packages/codewire-design/assets/desktop-demo.mp4");
const DESKTOP_DEMO_POSTER: &[u8] =
    include_bytes!("../../../packages/codewire-design/assets/desktop-demo-poster.jpg");
const SHARE_IMAGE: &[u8] =
    include_bytes!("../../../packages/codewire-design/assets/share-1200x630.png");
const APPLE_TOUCH_ICON: &[u8] =
    include_bytes!("../../../packages/codewire-design/assets/apple-touch-icon.png");
const SCHIBSTED_GROTESK_LATIN: &[u8] =
    include_bytes!("../assets/fonts/SchibstedGrotesk-latin-5.3.0.woff2");
const SCHIBSTED_GROTESK_LATIN_EXT: &[u8] =
    include_bytes!("../assets/fonts/SchibstedGrotesk-latin-ext-5.3.0.woff2");
const GEIST_MONO: &[u8] = include_bytes!("../assets/fonts/GeistMono-Variable-1.9.0.woff2");
const SPECULATION_RULES: &str = include_str!("speculation.json");

const JS: &str = "application/javascript; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";
const SVG: &str = "image/svg+xml";
const WOFF2: &str = "font/woff2";
const SPECULATION_JSON: &str = "application/speculationrules+json; charset=utf-8";

/// Every embedded asset at its stable path. Pages link each one with its
/// content hash (`?h=`), so browsers and the CDN keep those bytes for a year
/// and a deploy refreshes exactly the files that changed.
const ASSETS: &[(&str, &str, &[u8])] = &[
    (SCHIBSTED_GROTESK_LATIN_PATH, WOFF2, SCHIBSTED_GROTESK_LATIN),
    (
        SCHIBSTED_GROTESK_LATIN_EXT_PATH,
        WOFF2,
        SCHIBSTED_GROTESK_LATIN_EXT,
    ),
    (GEIST_MONO_PATH, WOFF2, GEIST_MONO),
    (HTMX_PATH, JS, HTMX.as_bytes()),
    (STYLE_PATH, CSS, STYLES.as_bytes()),
    (DEVICE_SCRIPT_PATH, JS, DEVICE_SCRIPT.as_bytes()),
    (LIVE_SCRIPT_PATH, JS, LIVE_SCRIPT.as_bytes()),
    (
        ACCEPT_INVITE_SCRIPT_PATH,
        JS,
        ACCEPT_INVITE_SCRIPT.as_bytes(),
    ),
    (SIGNUP_SCRIPT_PATH, JS, SIGNUP_SCRIPT.as_bytes()),
    (
        RECOVERY_CODES_SCRIPT_PATH,
        JS,
        RECOVERY_CODES_SCRIPT.as_bytes(),
    ),
    (DASHBOARD_STYLE_PATH, CSS, DASHBOARD_STYLES.as_bytes()),
    (AUTH_STYLE_PATH, CSS, AUTH_STYLES.as_bytes()),
    (ONBOARDING_STYLE_PATH, CSS, ONBOARDING_STYLES.as_bytes()),
    (ONBOARDING_SCRIPT_PATH, JS, ONBOARDING_SCRIPT.as_bytes()),
    (PUBLIC_STYLE_PATH, CSS, PUBLIC_STYLES.as_bytes()),
    (SETTINGS_STYLE_PATH, CSS, SETTINGS_STYLES.as_bytes()),
    (
        ORGANIZATIONS_STYLE_PATH,
        CSS,
        ORGANIZATIONS_STYLES.as_bytes(),
    ),
    (HOSTS_STYLE_PATH, CSS, HOSTS_STYLES.as_bytes()),
    (
        NETWORK_POLICIES_STYLE_PATH,
        CSS,
        NETWORK_POLICIES_STYLES.as_bytes(),
    ),
    (
        NETWORK_POLICIES_SCRIPT_PATH,
        JS,
        NETWORK_POLICIES_SCRIPT.as_bytes(),
    ),
    (TAILSCALE_STYLE_PATH, CSS, TAILSCALE_STYLES.as_bytes()),
    (ARTIFACTS_STYLE_PATH, CSS, ARTIFACTS_STYLES.as_bytes()),
    (MESSAGES_STYLE_PATH, CSS, MESSAGES_STYLES.as_bytes()),
    (
        MESSAGES_ORBIT_SCRIPT_PATH,
        JS,
        MESSAGES_ORBIT_SCRIPT.as_bytes(),
    ),
    (TAILSCALE_SCRIPT_PATH, JS, TAILSCALE_SCRIPT.as_bytes()),
    (
        SANDBOX_AUDIT_STYLE_PATH,
        CSS,
        SANDBOX_AUDIT_STYLES.as_bytes(),
    ),
    (
        SANDBOX_AUDIT_SCRIPT_PATH,
        JS,
        SANDBOX_AUDIT_SCRIPT.as_bytes(),
    ),
    (
        SECRET_MANAGEMENT_STYLE_PATH,
        CSS,
        SECRET_MANAGEMENT_STYLES.as_bytes(),
    ),
    (ENVIRONMENTS_STYLE_PATH, CSS, ENVIRONMENTS_STYLES.as_bytes()),
    (TERMINAL_STYLE_PATH, CSS, TERMINAL_STYLES.as_bytes()),
    (
        BILLING_ADMIN_STYLE_PATH,
        CSS,
        BILLING_ADMIN_STYLES.as_bytes(),
    ),
    (ADMIN_FLEET_STYLE_PATH, CSS, ADMIN_FLEET_STYLES.as_bytes()),
    (OVERVIEW_STYLE_PATH, CSS, OVERVIEW_STYLES.as_bytes()),
    (UPDATES_STYLE_PATH, CSS, UPDATES_STYLES.as_bytes()),
    (XTERM_STYLE_PATH, CSS, XTERM_STYLES.as_bytes()),
    (SCRIPT_PATH, JS, DASHBOARD_SCRIPT.as_bytes()),
    (PUBLIC_SCRIPT_PATH, JS, PUBLIC_SCRIPT.as_bytes()),
    (PRICING_SCRIPT_PATH, JS, PRICING_SCRIPT.as_bytes()),
    (CLUSTERS_SCRIPT_PATH, JS, CLUSTERS_SCRIPT.as_bytes()),
    (HARDWARE_PROCESSOR_PATH, "image/webp", HARDWARE_PROCESSOR),
    (HARDWARE_DOLLY_PATH, "video/mp4", HARDWARE_DOLLY),
    (HARDWARE_COMPACT_PATH, "video/mp4", HARDWARE_COMPACT),
    (DEMO_MODAL_SCRIPT_PATH, JS, DEMO_MODAL_SCRIPT.as_bytes()),
    (ANALYTICS_SCRIPT_PATH, JS, ANALYTICS_SCRIPT.as_bytes()),
    (UMAMI_TRACKER_SCRIPT_PATH, JS, UMAMI_TRACKER.as_bytes()),
    (THEME_SCRIPT_PATH, JS, THEME_SCRIPT.as_bytes()),
    (
        ORGANIZATIONS_SCRIPT_PATH,
        JS,
        ORGANIZATIONS_SCRIPT.as_bytes(),
    ),
    (ENVIRONMENTS_SCRIPT_PATH, JS, ENVIRONMENTS_SCRIPT.as_bytes()),
    (
        SANDBOX_SETTINGS_SCRIPT_PATH,
        JS,
        SANDBOX_SETTINGS_SCRIPT.as_bytes(),
    ),
    (TERMINAL_SCRIPT_PATH, JS, TERMINAL_SCRIPT.as_bytes()),
    (
        DURABLE_TERMINAL_SCRIPT_PATH,
        JS,
        DURABLE_TERMINAL_SCRIPT.as_bytes(),
    ),
    (
        TERMINAL_PROTOCOL_SCRIPT_PATH,
        JS,
        TERMINAL_PROTOCOL_SCRIPT.as_bytes(),
    ),
    (
        TERMINAL_LOCAL_ECHO_SCRIPT_PATH,
        JS,
        TERMINAL_LOCAL_ECHO_SCRIPT.as_bytes(),
    ),
    (
        SANDBOX_RESIZE_SCRIPT_PATH,
        JS,
        SANDBOX_RESIZE_SCRIPT.as_bytes(),
    ),
    (
        BILLING_CARDS_SCRIPT_PATH,
        JS,
        BILLING_CARDS_SCRIPT.as_bytes(),
    ),
    (ADMIN_TABLE_SCRIPT_PATH, JS, ADMIN_TABLE_SCRIPT.as_bytes()),
    (
        TERMINAL_READINESS_SCRIPT_PATH,
        JS,
        TERMINAL_READINESS_SCRIPT.as_bytes(),
    ),
    (
        SUSPEND_SCREEN_SCRIPT_PATH,
        JS,
        SUSPEND_SCREEN_SCRIPT.as_bytes(),
    ),
    (
        SANDBOX_METRICS_SCRIPT_PATH,
        JS,
        SANDBOX_METRICS_SCRIPT.as_bytes(),
    ),
    (
        SETUP_PROGRESS_SCRIPT_PATH,
        JS,
        SETUP_PROGRESS_SCRIPT.as_bytes(),
    ),
    (
        TERMINAL_RENDERER_SCRIPT_PATH,
        JS,
        TERMINAL_RENDERER_SCRIPT.as_bytes(),
    ),
    (
        TERMINAL_PRESENTATION_SCRIPT_PATH,
        JS,
        TERMINAL_PRESENTATION_SCRIPT.as_bytes(),
    ),
    (XTERM_SCRIPT_PATH, JS, XTERM_SCRIPT.as_bytes()),
    (XTERM_FIT_SCRIPT_PATH, JS, XTERM_FIT_SCRIPT.as_bytes()),
    (
        XTERM_WEB_LINKS_SCRIPT_PATH,
        JS,
        XTERM_WEB_LINKS_SCRIPT.as_bytes(),
    ),
    (NOVNC_SCRIPT_PATH, JS, NOVNC_SCRIPT.as_bytes()),
    (
        DESKTOP_VIEWER_SCRIPT_PATH,
        JS,
        DESKTOP_VIEWER_SCRIPT.as_bytes(),
    ),
    (LOGO_PATH, SVG, LOGO.as_bytes()),
    (BRAND_WORDMARK_PATH, SVG, BRAND_WORDMARK.as_bytes()),
    (BRAND_ICON_PATH, SVG, BRAND_ICON.as_bytes()),
    (CONSOLE_LOGO_PATH, SVG, CONSOLE_LOGO.as_bytes()),
    (ICONS_PATH, SVG, ICONS.as_bytes()),
    (REX_ICON_PATH, "image/png", REX_ICON),
    (DESKTOP_DEMO_VIDEO_PATH, "video/mp4", DESKTOP_DEMO_VIDEO),
    (DESKTOP_DEMO_POSTER_PATH, "image/jpeg", DESKTOP_DEMO_POSTER),
    (SHARE_IMAGE_PATH, "image/png", SHARE_IMAGE),
    (APPLE_TOUCH_ICON_PATH, "image/png", APPLE_TOUCH_ICON),
    (
        SPECULATION_RULES_PATH,
        SPECULATION_JSON,
        SPECULATION_RULES.as_bytes(),
    ),
];

const ASSET_PREFIX: &str = "/assets/codewire/";
const IMMUTABLE: &str = "public, max-age=31536000, immutable";

struct ServedAsset {
    content_type: &'static str,
    body: Bytes,
    etag: String,
    gzip_body: Option<Bytes>,
    gzip_etag: Option<String>,
    version: String,
}

fn is_compressible_asset(content_type: &str) -> bool {
    matches!(content_type, JS | CSS | SVG)
}

/// The bytes served at each stable path. A stylesheet or script that names
/// another asset names it by its versioned URL. The fonts and icons it can
/// name name nothing themselves, so their raw hashes are already final.
static SERVED: LazyLock<HashMap<&'static str, ServedAsset>> = LazyLock::new(|| {
    let raw: HashMap<&str, String> = ASSETS
        .iter()
        .map(|&(path, _, body)| (path, content_version(body)))
        .collect();
    ASSETS
        .iter()
        .map(|&(path, content_type, body)| {
            let linked = std::str::from_utf8(body)
                .ok()
                .and_then(|text| link(text, |name| raw.get(name).map(String::as_str)));
            let body = linked.map_or(Bytes::from_static(body), Bytes::from);
            let etag = content_etag(&body);
            let gzip_body = is_compressible_asset(content_type)
                .then(|| crate::compression::gzip_bytes(&body, flate2::Compression::best()))
                .flatten();
            let gzip_etag = gzip_body
                .as_ref()
                .map(|_| format!("{}-gz\"", etag.trim_end_matches('"')));
            let served = ServedAsset {
                content_type,
                etag,
                gzip_body,
                gzip_etag,
                version: content_version(&body),
                body,
            };
            (path, served)
        })
        .collect()
});

pub(crate) fn router() -> Router<AppState> {
    ASSETS.iter().fold(Router::new(), |router, &(path, _, _)| {
        router.route(
            path,
            get(move |headers: HeaderMap, uri: Uri| async move {
                asset_response(&headers, path, uri.query())
            }),
        )
    })
}

/// `html` with each known asset path linked by its content hash, or `None`
/// when it links no asset.
pub(crate) fn versioned(html: &str) -> Option<String> {
    link(html, |name| {
        SERVED.get(name).map(|asset| asset.version.as_str())
    })
}

fn link<'a>(text: &str, version_of: impl Fn(&str) -> Option<&'a str>) -> Option<String> {
    let mut linked = String::new();
    let mut rest = text;
    let mut changed = false;
    while let Some(start) = rest.find(ASSET_PREFIX) {
        let end = rest[start..]
            .find(|c: char| {
                matches!(c, '"' | '\'' | '`' | ')' | '#' | '?' | '<') || c.is_whitespace()
            })
            .map_or(rest.len(), |length| start + length);
        linked.push_str(&rest[..end]);
        if !rest[end..].starts_with('?')
            && let Some(version) = version_of(&rest[start..end])
        {
            linked.push_str("?h=");
            linked.push_str(version);
            changed = true;
        }
        rest = &rest[end..];
    }
    changed.then(|| linked + rest)
}

fn asset_response(headers: &HeaderMap, path: &str, query: Option<&str>) -> Response {
    let asset = &SERVED[path];
    // Only the bytes a URL's hash names may be kept for good. A stale or
    // missing hash, such as a page rendered before a deploy, gets the current
    // bytes revalidated by ETag, so no cache pins the wrong ones.
    let current = query.is_some_and(|query| {
        query
            .split('&')
            .any(|pair| pair.strip_prefix("h=") == Some(asset.version.as_str()))
    });
    let range_header = headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok());
    let serve_gzip = range_header.is_none()
        && asset.gzip_body.is_some()
        && crate::compression::accepts_gzip(headers);
    let active_etag = if serve_gzip {
        asset.gzip_etag.as_deref().unwrap_or(&asset.etag)
    } else {
        asset.etag.as_str()
    };
    let not_modified = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|candidate| matches!(candidate.trim(), "*") || candidate.trim() == active_etag)
        });
    let mut response = if not_modified {
        StatusCode::NOT_MODIFIED.into_response()
    } else if let Some(range_header) = range_header {
        match parse_byte_range(range_header, asset.body.len()) {
            Some((start, end)) => {
                let slice = asset.body.slice(start..=end);
                let mut partial = Response::new(Body::from(slice));
                *partial.status_mut() = StatusCode::PARTIAL_CONTENT;
                let total = asset.body.len();
                partial.headers_mut().insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&format!("bytes {start}-{end}/{total}"))
                        .expect("content-range header is valid"),
                );
                partial.headers_mut().insert(
                    header::CONTENT_LENGTH,
                    HeaderValue::from_str(&(end - start + 1).to_string())
                        .expect("content-length header is valid"),
                );
                partial
            }
            None => {
                let mut invalid = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                let total = asset.body.len();
                invalid.headers_mut().insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&format!("bytes */{total}"))
                        .expect("content-range header is valid"),
                );
                invalid
            }
        }
    } else if let Some(gzip) = asset.gzip_body.as_ref().filter(|_| serve_gzip) {
        Response::new(Body::from(gzip.clone()))
    } else {
        let mut full = Response::new(Body::from(asset.body.clone()));
        full.headers_mut().insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&asset.body.len().to_string())
                .expect("content-length header is valid"),
        );
        full
    };
    let response_headers = response.headers_mut();
    response_headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(asset.content_type),
    );
    response_headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if current {
            IMMUTABLE
        } else {
            "public, no-cache"
        }),
    );
    response_headers.insert(
        header::ETAG,
        HeaderValue::from_str(active_etag).expect("asset ETag is valid"),
    );
    response_headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if asset.gzip_body.is_some() {
        crate::compression::ensure_vary_accept_encoding(response_headers);
        if serve_gzip {
            response_headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        }
    }
    response
}

fn parse_byte_range(header: &str, total: usize) -> Option<(usize, usize)> {
    if total == 0 {
        return None;
    }
    let spec = header.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start_str, end_str) = spec.split_once('-')?;
    if start_str.is_empty() {
        let suffix: usize = end_str.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        return Some((start, total - 1));
    }
    let start: usize = start_str.parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if end_str.is_empty() {
        total - 1
    } else {
        end_str.parse::<usize>().ok()?.min(total - 1)
    };
    (start <= end).then_some((start, end))
}

fn content_version(body: &[u8]) -> String {
    Sha256::digest(body)[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn content_etag(body: &[u8]) -> String {
    // This is a cache validator, not a security digest. Including the length
    // and a deterministic content hash makes an embedded asset change its
    // validator automatically without another build dependency or manifest.
    let mut hasher = DefaultHasher::new();
    body.hash(&mut hasher);
    format!("\"{:x}-{:016x}\"", body.len(), hasher.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn homepage_fixtures_and_docs_share_production_assets() {
        use askama::Template;

        for (fixture, html) in [
            (
                include_str!("../../../packages/codewire-design/reference/fixtures/home.html"),
                crate::templates::HomeTemplate {
                    public_origin: "https://codewire.sh".into(),
                    i18n: Default::default(),
                    csrf_token: Default::default(),
                }
                .render()
                .unwrap(),
            ),
            (
                include_str!("../../../packages/codewire-design/reference/fixtures/pricing.html"),
                crate::templates::PricingTemplate {
                    public_origin: "https://codewire.sh".into(),
                    signup_credit: None,
                    rates: Some(crate::public_rates::fixture_rates()),
                    i18n: Default::default(),
                    csrf_token: Default::default(),
                }
                .render()
                .unwrap(),
            ),
            (
                include_str!(
                    "../../../packages/codewire-design/reference/fixtures/pricing-unavailable.html"
                ),
                crate::templates::PricingTemplate {
                    public_origin: "https://codewire.sh".into(),
                    signup_credit: None,
                    rates: None,
                    i18n: Default::default(),
                    csrf_token: Default::default(),
                }
                .render()
                .unwrap(),
            ),
            (
                include_str!("../../../packages/codewire-design/reference/fixtures/clusters.html"),
                crate::templates::ClustersTemplate {
                    public_origin: "https://codewire.sh".into(),
                    i18n: Default::default(),
                    csrf_token: Default::default(),
                }
                .render()
                .unwrap(),
            ),
            (
                include_str!("../../../packages/codewire-design/reference/fixtures/privacy.html"),
                crate::templates::PrivacyTemplate {
                    public_origin: "https://codewire.sh".into(),
                    i18n: Default::default(),
                    csrf_token: Default::default(),
                }
                .render()
                .unwrap(),
            ),
            (
                include_str!("../../../packages/codewire-design/reference/fixtures/terms.html"),
                crate::templates::TermsTemplate {
                    public_origin: "https://codewire.sh".into(),
                    i18n: Default::default(),
                    csrf_token: Default::default(),
                }
                .render()
                .unwrap(),
            ),
            (
                include_str!("../../../packages/codewire-design/reference/fixtures/updates.html"),
                crate::templates::UpdatesTemplate {
                    public_origin: "https://codewire.sh".into(),
                    posts: Some(std::sync::Arc::new(crate::updates_connect::fixture_posts())),
                    i18n: Default::default(),
                }
                .render()
                .unwrap(),
            ),
            (
                include_str!(
                    "../../../packages/codewire-design/reference/fixtures/updates-unavailable.html"
                ),
                crate::templates::UpdatesTemplate {
                    public_origin: "https://codewire.sh".into(),
                    posts: None,
                    i18n: Default::default(),
                }
                .render()
                .unwrap(),
            ),
        ] {
            let prefix = "../../";
            let mut normalized = fixture.to_owned();
            for (local, public) in [
                ("routes/public.css", PUBLIC_STYLE_PATH),
                ("public.js", PUBLIC_SCRIPT_PATH),
                ("pricing.js", PRICING_SCRIPT_PATH),
                ("clusters.js", CLUSTERS_SCRIPT_PATH),
                ("assets/hardware/processor.webp", HARDWARE_PROCESSOR_PATH),
                ("assets/hardware/dolly.mp4", HARDWARE_DOLLY_PATH),
                ("assets/hardware/compact.mp4", HARDWARE_COMPACT_PATH),
                ("demo-modal.js", DEMO_MODAL_SCRIPT_PATH),
                ("theme.js", THEME_SCRIPT_PATH),
                ("assets/brand-icon.svg", BRAND_ICON_PATH),
                ("assets/apple-touch-icon.png", APPLE_TOUCH_ICON_PATH),
                ("assets/brand-wordmark.svg", BRAND_WORDMARK_PATH),
                ("assets/tools/rex.png", REX_ICON_PATH),
                ("assets/desktop-demo.mp4", DESKTOP_DEMO_VIDEO_PATH),
                ("assets/desktop-demo-poster.jpg", DESKTOP_DEMO_POSTER_PATH),
            ] {
                normalized = normalized.replace(&format!("{prefix}{local}"), public);
            }
            normalized = normalized.replace(
                "© 2026 Codewire",
                &format!("© {} Codewire", crate::templates::copyright_year()),
            );
            assert_eq!(
                normalized.trim_end(),
                html,
                "public page fixture drifted from production"
            );
        }
        assert_eq!(
            BRAND_WORDMARK,
            include_str!("../../../apps/docs/zola/static/codewire-wordmark.svg")
        );
        assert_eq!(
            BRAND_ICON,
            include_str!("../../../apps/docs/zola/static/favicon.svg")
        );
        assert_eq!(
            REX_ICON,
            include_bytes!("../../../apps/docs/zola/static/tools/rex.png")
        );
        assert_eq!(
            APPLE_TOUCH_ICON,
            include_bytes!("../../../apps/docs/zola/static/apple-touch-icon.png")
        );
        // A PNG's IHDR holds its width and height, big-endian, at bytes 16..24.
        for (image, width, height) in [(SHARE_IMAGE, 1200, 630), (APPLE_TOUCH_ICON, 180, 180)] {
            assert_eq!(&image[..8], b"\x89PNG\r\n\x1a\n");
            assert_eq!(u32::from_be_bytes(image[16..20].try_into().unwrap()), width);
            assert_eq!(
                u32::from_be_bytes(image[20..24].try_into().unwrap()),
                height
            );
        }
        assert_eq!(
            include_str!("../../../packages/codewire-design/assets/tools/orca.svg"),
            include_str!("../../../apps/docs/zola/static/tools/orca.svg")
        );
    }

    #[test]
    fn homepage_safety_panels_keep_the_markup_their_script_reads() {
        let home = include_str!("../templates/home.html");
        // public.js pairs the example agent's names, by position, with the
        // marks in the get-started box.
        let marks = home
            .split("<ul class=\"cw-handoff-marks\"")
            .nth(1)
            .and_then(|rest| rest.split("</ul>").next())
            .unwrap();
        let names = home
            .split("data-proxy-agents=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap();
        assert_eq!(marks.matches("<li>").count(), names.split(',').count());
        // It times the egress steps by position: these four, in this order.
        let kinds: Vec<_> = home
            .split("class=\"cw-proxy-event\" data-kind=\"")
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap())
            .collect();
        assert_eq!(kinds, ["ask", "check", "open", "relay"]);
        // Each request is drawn in both halves of the VM boundary.
        assert_eq!(home.matches("class=\"cw-cross-req\"").count(), 2);
    }

    #[test]
    fn homepage_speed_and_preview_panels_keep_the_markup_their_script_reads() {
        let home = include_str!("../templates/home.html");
        // public.js counts the warm starts up by their data-at values, in
        // order, and reveals each drawing by widening its clip rect to the
        // cursor beside it.
        let rungs: Vec<_> = home
            .split("<ol class=\"cw-start-stages\"")
            .nth(1)
            .and_then(|rest| rest.split("</ol>").next())
            .unwrap()
            .split("data-at=\"")
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap())
            .collect();
        assert_eq!(rungs, ["1.4", "5.6", "13.5"]);
        assert_eq!(home.matches("data-start-clock").count(), 1);
        assert_eq!(home.matches("data-reveal-clip").count(), 2);
        assert_eq!(home.matches("data-reveal-cursor").count(), 2);
        assert_eq!(home.matches("data-reveal-ms=\"").count(), 2);
        // Every event beside the sleep plot has a tick time, and the markup
        // holds the finished state the script falls back to.
        let events = home
            .split("<ol class=\"cw-sleep-events\"")
            .nth(1)
            .and_then(|rest| rest.split("</ol>").next())
            .unwrap();
        assert_eq!(events.matches("<li ").count(), 4);
        assert_eq!(events.matches("data-at=\"").count(), 4);
        assert_eq!(events.matches("data-state=\"done\"").count(), 4);
        // The preview section is a still picture: the script reads nothing in it.
        assert!(!home.contains("data-preview-"));
    }

    #[test]
    fn device_template_and_fixture_share_the_slot_contract() {
        let production = include_str!("../templates/device.html");
        let fixture =
            include_str!("../../../packages/codewire-design/reference/fixtures/device.html");
        for html in [production, fixture] {
            assert_eq!(html.matches("name=\"user_code_").count(), 8);
            assert_eq!(html.matches("Character ").count(), 8);
            assert!(html.contains("data-device-code-slots"));
            assert!(html.contains("data-device-code-help"));
            assert!(html.contains("aria-live=\"polite\""));
            assert!(!html.contains("data-device-code-copy"));
            assert!(!html.contains("cw-device-code-copy"));
            assert!(!html.contains("Copy code"));
            assert!(html.contains("cw-device-code-separator\" aria-hidden=\"true\">-"));
            assert!(!html.contains("name=\"user_code\""));
        }
        assert!(production.contains(DEVICE_SCRIPT_PATH));
        // Old auth-v1.css has no slot grid. A fresh URL keeps warm browser/CDN
        // caches from pairing those pre-eight-input bytes with new markup.
        assert_eq!(AUTH_STYLE_PATH, "/assets/codewire/routes/auth-v2.css");
        assert!(production.contains(AUTH_STYLE_PATH));
        for template in [
            production,
            include_str!("../templates/auth-form.html"),
            include_str!("../templates/auth-status.html"),
            include_str!("../templates/invitation.html"),
            include_str!("../templates/two-factor-recovery.html"),
        ] {
            assert!(template.contains(AUTH_STYLE_PATH));
            assert!(!template.contains("/assets/codewire/routes/auth-v1.css"));
        }
        assert!(fixture.contains("../../device.js"));
    }

    #[test]
    fn every_signed_in_page_opens_the_live_stream() {
        // A signed-in page loads the dashboard script; each one also loads
        // live.js, or its billing banner and lists never update (#5874).
        let templates = concat!(env!("CARGO_MANIFEST_DIR"), "/templates");
        let mut pages = 0;
        for entry in std::fs::read_dir(templates).unwrap() {
            let path = entry.unwrap().path();
            let html = std::fs::read_to_string(&path).unwrap();
            if html.contains(SCRIPT_PATH) {
                pages += 1;
                assert!(html.contains(LIVE_SCRIPT_PATH), "{}", path.display());
            }
        }
        assert!(pages > 20, "{pages} signed-in pages");
    }

    #[test]
    fn static_assets_revalidate_by_content_etag_and_are_nosniff() {
        assert_eq!(
            ENVIRONMENTS_SCRIPT_PATH,
            "/assets/codewire/environments-v2.js"
        );
        assert_eq!(
            ENVIRONMENTS_STYLE_PATH,
            "/assets/codewire/routes/environments-v3.css"
        );
        assert_eq!(DEVICE_SCRIPT_PATH, "/assets/codewire/device-v1.js");
        assert_eq!(SIGNUP_SCRIPT_PATH, "/assets/codewire/signup-v1.js");
        let signup = include_str!("../templates/auth-form.html");
        assert!(signup.contains(SIGNUP_SCRIPT_PATH));
        assert_eq!(ICONS_PATH, "/assets/codewire/icons-v2.svg");
        let response = asset_response(&HeaderMap::new(), STYLE_PATH, None);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/css; charset=utf-8"
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, no-cache"
        );
        assert_eq!(
            response.headers()[header::X_CONTENT_TYPE_OPTIONS],
            "nosniff"
        );
        let etag = response.headers()[header::ETAG].clone();

        let mut conditional = HeaderMap::new();
        conditional.insert(header::IF_NONE_MATCH, etag.clone());
        let unchanged = asset_response(&conditional, STYLE_PATH, None);
        assert_eq!(unchanged.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(unchanged.headers()[header::ETAG], etag);

        assert_ne!(content_etag(b"body{}"), content_etag(b"body{color:red}"));
    }

    #[test]
    fn only_the_current_content_hash_is_cached_for_good() {
        let version = &SERVED[PUBLIC_SCRIPT_PATH].version;
        assert_eq!(version.len(), 16);
        assert_ne!(version, &SERVED[PRICING_SCRIPT_PATH].version);
        for (query, cache_control) in [
            (Some(format!("h={version}")), IMMUTABLE),
            (Some(format!("x=1&h={version}")), IMMUTABLE),
            // A page from before a deploy names the old bytes: serve today's
            // without letting any cache keep them under that URL.
            (Some("h=0123456789abcdef".to_owned()), "public, no-cache"),
            (Some(format!("h={version}0")), "public, no-cache"),
            (None, "public, no-cache"),
        ] {
            let response = asset_response(&HeaderMap::new(), PUBLIC_SCRIPT_PATH, query.as_deref());
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()[header::CACHE_CONTROL],
                cache_control,
                "{query:?}"
            );
        }
    }

    #[test]
    fn pages_link_each_asset_by_its_content_hash() {
        use askama::Template;

        let style = &SERVED[STYLE_PATH].version;
        let icons = &SERVED[ICONS_PATH].version;
        assert_eq!(
            versioned(&format!(
                "<link rel=\"stylesheet\" href=\"{STYLE_PATH}\"><svg><use href=\"{ICONS_PATH}#icon-github\"></use></svg>"
            ))
            .unwrap(),
            format!(
                "<link rel=\"stylesheet\" href=\"{STYLE_PATH}?h={style}\"><svg><use href=\"{ICONS_PATH}?h={icons}#icon-github\"></use></svg>"
            )
        );
        // Unknown assets, URLs that already carry a query, and pages without
        // assets are left alone.
        assert_eq!(
            versioned("<a href=\"/assets/codewire/unknown.css\">x</a>"),
            None
        );
        assert_eq!(
            versioned(&format!("<link href=\"{STYLE_PATH}?h=1\">")),
            None
        );
        assert_eq!(versioned("<p>No assets here.</p>"), None);
        let home = versioned(
            &crate::templates::HomeTemplate {
                public_origin: "https://codewire.sh".into(),
                i18n: Default::default(),
                csrf_token: Default::default(),
            }
            .render()
            .unwrap(),
        )
        .unwrap();
        for path in [PUBLIC_STYLE_PATH, PUBLIC_SCRIPT_PATH, THEME_SCRIPT_PATH] {
            assert!(home.contains(&format!("{path}?h={}", SERVED[path].version)));
        }
    }

    #[test]
    fn every_page_names_the_brand_icon() {
        // A page that names no icon makes the browser ask for /favicon.ico,
        // which the dashboard does not serve.
        let icon = format!("<link rel=\"icon\" href=\"{BRAND_ICON_PATH}\" type=\"image/svg+xml\">");
        let templates = concat!(env!("CARGO_MANIFEST_DIR"), "/templates");
        let mut pages = 0;
        for entry in std::fs::read_dir(templates).unwrap() {
            let path = entry.unwrap().path();
            let html = std::fs::read_to_string(&path).unwrap();
            if html.contains("<head>") {
                pages += 1;
                assert!(html.contains(&icon), "{}", path.display());
            }
        }
        assert!(pages > 40, "{pages} pages");
    }

    #[test]
    fn assets_name_the_assets_they_use_by_final_content_hash() {
        let mut references = 0;
        for &(path, _, _) in ASSETS {
            let Ok(text) = std::str::from_utf8(&SERVED[path].body) else {
                continue;
            };
            for (at, _) in text.match_indices(ASSET_PREFIX) {
                let rest = &text[at..];
                let Some((name, after)) = rest.split_once("?h=") else {
                    continue;
                };
                let Some(asset) = SERVED.get(name) else {
                    continue;
                };
                assert!(
                    after.starts_with(&asset.version),
                    "{path} names {name} by a stale hash"
                );
                references += 1;
            }
        }
        // The fonts in both stylesheets and the icon sprite in the dashboard.
        assert!(references >= 4, "{references}");
        assert!(
            std::str::from_utf8(&SERVED[PUBLIC_STYLE_PATH].body)
                .unwrap()
                .contains(&format!(
                    "{GEIST_MONO_PATH}?h={}",
                    SERVED[GEIST_MONO_PATH].version
                ))
        );
    }

    #[test]
    fn codex_provider_mark_matches_download_and_both_credential_surfaces() {
        let original = include_str!("../../../packages/codewire-design/assets/codex.svg");
        let path = original
            .split("<path ")
            .nth(1)
            .unwrap()
            .split("</path>")
            .next()
            .unwrap();
        let symbol = ICONS
            .split("id=\"icon-codex\"")
            .nth(1)
            .unwrap()
            .split("</symbol>")
            .next()
            .unwrap();
        assert!(symbol.contains(path));
        assert!(symbol.contains("viewBox=\"0 0 24 24\""));
        assert!(symbol.contains("fill=\"currentColor\""));
        assert!(symbol.contains("stroke=\"none\""));
        assert!(symbol.contains("fill-rule=\"evenodd\""));
        let template = concat!(
            include_str!("../templates/settings-credentials.html"),
            include_str!("../templates/credential-add-grid.html"),
            include_str!("../templates/credential-row-item.html"),
        );
        let fixture = include_str!(
            "../../../packages/codewire-design/reference/fixtures/settings-credentials.html"
        );
        for html in [template, fixture] {
            assert!(html.contains("#icon-codex"));
            assert!(html.contains("#icon-claude"));
            assert!(html.contains("#icon-openai"));
            assert!(html.contains("#icon-gemini"));
            assert!(html.contains("#icon-antigravity"));
            assert!(html.contains("aria-hidden=\"true\"><use href="));
            assert!(html.contains("id=\"connect-codex-choice-name\">Codex</strong>"));
        }
        // Fixture carries both the saved Codex row and the chooser choice.
        assert_eq!(fixture.matches("#icon-codex").count(), 2);
        // Template resolves each saved row's brand icon through CredentialRowView::icon_id().
        assert!(template.contains("icons-v2.svg#{{ credential.icon_id() }}"));
    }

    #[test]
    fn preview_copy_is_in_the_shared_asset_loaded_by_both_ports_hosts() {
        let controller = include_str!("../../../packages/codewire-design/preview-ports.js");
        assert!(DASHBOARD_SCRIPT.contains(controller));
        assert!(!ENVIRONMENTS_SCRIPT.contains("data-copy-preview"));
        for html in [
            include_str!("../templates/terminal.html"),
            include_str!("../templates/organization-environments.html"),
        ] {
            assert!(html.contains(SCRIPT_PATH));
        }
        assert!(include_str!("../templates/environment-ports.html").contains("data-copy-preview"));
        assert!(
            include_str!("../../../packages/codewire-design/reference/fixtures/terminal.html")
                .contains("../../preview-ports.js")
        );
    }

    #[test]
    fn manual_repository_entry_preserves_its_mount_contract() {
        assert!(ENVIRONMENTS_STYLES.contains(".cw-manual-repositories"));
        assert!(ENVIRONMENTS_STYLES.contains(".cw-repository-row"));
        assert!(ENVIRONMENTS_STYLES.contains(".cw-workspace-mount"));
        assert!(!ENVIRONMENTS_STYLES.contains(".cw-repository-picker"));
        assert!(!ENVIRONMENTS_STYLES.contains(".cw-github-banner"));
    }

    #[test]
    fn field_rows_put_their_action_on_the_control_line_in_templates_and_fixtures() {
        assert!(STYLES.contains(
            ".cw-field-row > .cw-field { grid-row: span 2; grid-template-rows: subgrid; }"
        ));
        for html in [
            include_str!("../templates/environment-create-form.html"),
            include_str!(
                "../../../packages/codewire-design/reference/fixtures/create-sandbox.html"
            ),
        ] {
            assert!(html.contains("class=\"cw-field-row cw-repository-row\" data-repository-row"));
            assert!(html.contains("class=\"cw-field-row cw-app-port-row\" data-app-port-row"));
            assert!(!html.contains("class=\"cw-repository-row\""));
            assert!(!html.contains("class=\"cw-app-port-row\""));
        }
        for html in [
            include_str!("../templates/environment-ports.html"),
            include_str!(
                "../../../packages/codewire-design/reference/fixtures/terminal-ports.html"
            ),
        ] {
            assert!(html.contains("<form class=\"cw-field-row cw-port-form\""));
        }
    }

    #[test]
    fn locked_create_sandbox_template_and_fixture_share_presentation() {
        let production = include_str!("../templates/environment-create-form.html");
        let fixture = include_str!(
            "../../../packages/codewire-design/reference/fixtures/create-sandbox-locked.html"
        );
        for html in [production, fixture] {
            for marker in [
                "class=\"cw-create-locked\"",
                "class=\"cw-create-locked-icon\"",
                "#icon-lock",
                "class=\"cw-create-locked-title\"",
                "class=\"cw-create-locked-copy\"",
                "class=\"cw-create-locked-hint\"",
            ] {
                assert!(html.contains(marker), "missing {marker}");
            }
        }
        assert!(ENVIRONMENTS_STYLES.contains(".cw-create-locked"));
        assert!(ENVIRONMENTS_STYLES.contains(".cw-create-locked-icon"));
    }

    #[test]
    fn durable_terminal_template_and_fixture_share_controls_and_presentation() {
        let production = include_str!("../templates/terminal.html");
        let fixture =
            include_str!("../../../packages/codewire-design/reference/fixtures/terminal-tabs.html");
        for html in [production, fixture] {
            for marker in [
                "data-durable-terminal-page",
                "data-terminal-readiness",
                "data-terminal-new",
                "data-terminal-existing-form",
                "data-terminal-tabs",
                "data-terminal-panels",
                "data-terminal-history-gap",
                "data-terminal-close-dialog",
                "data-desktop-close-dialog",
                "data-home-tab-template",
                "data-desktop-tab-template",
                "data-agent-tab-template",
                "data-suspend-fx",
                "data-suspend-fx-canvas",
                "data-suspend-overlay",
                "data-suspend-resume",
                "data-suspend-meta",
                "data-suspend-error",
                "Resume Sandbox",
                "#icon-play",
                // The empty state's text, loading spinner, and the Retry beside a failure.
                "<div class=\"cw-terminal-empty\" data-terminal-empty-state",
                "<p role=\"status\" data-terminal-empty>",
                "data-terminal-loading-spinner",
                "<button class=\"cw-button cw-button--outline cw-button--small\" type=\"button\" data-terminal-retry hidden>Retry</button>",
            ] {
                assert!(html.contains(marker), "missing {marker}");
            }
            assert_eq!(
                crate::i18n::I18n::default().t("sandbox.resize.setup_note"),
                "Resize is available when setup finishes."
            );
            assert!(html.contains("role=\"tablist\" aria-label=\"Sandbox tabs\""));
            assert!(!html.contains("data-workspace-views"));
            assert!(html.contains("role=\"tabpanel\""));
            assert!(
                html.contains("Loading workspace…")
                    || html.contains(
                        "Leaving this page disconnects the browser; the shell keeps running"
                    )
            );
        }
        // Every tab template stays byte-identical (barring icon sprite path)
        // between production and the design fixture.
        for attr in [
            "data-terminal-tab-template",
            "data-home-tab-template",
            "data-desktop-tab-template",
            "data-agent-tab-template",
        ] {
            let parts = |html: &'static str| {
                html.split(&format!("<template {attr}>"))
                    .nth(1)
                    .unwrap()
                    .split("</template>")
                    .next()
                    .unwrap()
                    .replace("../../assets/icons.svg", ICONS_PATH)
            };
            assert_eq!(parts(production), parts(fixture), "{attr} drifted");
        }
        let tab_parts = |html: &'static str| {
            html.split("<template data-terminal-tab-template>")
                .nth(1)
                .unwrap()
                .split("</template>")
                .next()
                .unwrap()
                .replace("../../assets/icons.svg", ICONS_PATH)
        };
        for marker in [
            "data-terminal-tab-item",
            "role=\"tab\"",
            "data-terminal-close-session",
            "data-terminal-remove-tab",
            "data-terminal-session-status",
            "data-terminal-connection role=\"status\"",
            "data-terminal-tab-action-group",
        ] {
            assert!(tab_parts(production).contains(marker), "missing {marker}");
        }
        for html in [production, fixture] {
            for marker in [
                "data-terminal-statuses",
                "data-terminal-tab-actions",
                "data-terminal-menu",
                "data-sandbox-menu",
                "sandbox-details-card",
                "cw-workspace-title-trigger",
                "data-sandbox-last-event",
                "data-sandbox-lifetime",
            ] {
                assert!(html.contains(marker), "missing {marker}");
            }
        }
        for path in [
            TERMINAL_PROTOCOL_SCRIPT_PATH,
            TERMINAL_LOCAL_ECHO_SCRIPT_PATH,
            DURABLE_TERMINAL_SCRIPT_PATH,
            TERMINAL_READINESS_SCRIPT_PATH,
        ] {
            assert!(production.contains(path));
        }
        assert!(
            production.find(TERMINAL_PROTOCOL_SCRIPT_PATH)
                < production.find(TERMINAL_LOCAL_ECHO_SCRIPT_PATH)
        );
        assert!(
            production.find(TERMINAL_LOCAL_ECHO_SCRIPT_PATH)
                < production.find(DURABLE_TERMINAL_SCRIPT_PATH)
        );
        assert!(
            production.find(DURABLE_TERMINAL_SCRIPT_PATH)
                < production.find(TERMINAL_READINESS_SCRIPT_PATH)
        );
    }

    #[test]
    fn reference_fixture_sidebars_match_live_askama_sidebar() {
        use askama::Template;

        fn normalize_nav(html: &str) -> String {
            html.lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .collect::<Vec<_>>()
                .join("\n")
        }

        fn extract_sidebar_slot(document: &str) -> &str {
            let after_open = document
                .split("<aside class=\"cw-sidebar-slot\">")
                .nth(1)
                .expect("missing cw-sidebar-slot");
            after_open
                .split("</aside>")
                .next()
                .expect("unclosed cw-sidebar-slot")
        }

        fn org_row(name: &str, slug: &str, role: &'static str) -> crate::view::OrganizationRow {
            crate::view::OrganizationRow {
                id: format!("org-{slug}"),
                name: name.into(),
                slug: slug.into(),
                role,
                can_admin: role.eq_ignore_ascii_case("owner"),
                billing_plan: String::new(),
                url: format!("/{slug}/"),
                joined: String::new(),
                only_owner: false,
                agent_chat: true,
                automations: false,
                gvisor_environments: false,
                tailscale: false,
                cloud_activation_pending: false,
                assistant_channels: false,
                artifacts: false,
                mesh_inbox: false,
                otel_export: false,
            }
        }

        fn sandbox_row(
            id: &str,
            name: &str,
            state: &'static str,
            state_tone: &'static str,
            can_start: bool,
            can_stop: bool,
        ) -> crate::view::EnvironmentRow {
            crate::view::EnvironmentRow {
                id: id.into(),
                created_by: "user-fixture".into(),
                visibility: "private",
                desktop_wallpaper: "anime",
                lifecycle_only: false,
                name: name.into(),
                state,
                state_tone,
                state_symbol: "",
                stop_reason: "",
                idle_stop_seconds: 0,
                idle_stop_at: None,
                suspended: false,
                suspended_at: String::new(),
                hibernated: false,
                hibernate_reason: "",
                hibernated_at: String::new(),
                idle_hibernate_seconds: 0,
                hibernate_fallback_reason: String::new(),
                preset_name: String::new(),
                image: String::new(),
                region: String::new(),
                isolation_tier: "standard",
                dedicated_cpu: false,
                last_event: String::new(),
                created: String::new(),
                deletion_state: "none",
                shutdown_at: None,
                shutdown_at_label: String::new(),
                ttl_label: String::new(),
                cost: String::new(),
                running_seconds: 0,
                running_time: String::new(),
                resources: String::new(),
                cpu_millicores: 2000,
                memory_mb: 4096,
                disk_gb: 20,
                hourly_rate: String::new(),
                can_start,
                can_stop,
                can_destroy: true,
                setup_running: false,
                setup_failure: String::new(),
                status_message: String::new(),
                status_tone: "neutral",
                status_code: String::new(),
                desired_state: state,
                confidential_actions_allowed: true,
                vscode_url: String::new(),
                ports: Vec::new(),
                sources: None,
                network_policy: String::new(),
                egress_enforcement: "",
                egress_failure: String::new(),
                mesh_network: None,
                tailscale: None,
                credential_attention: Vec::new(),
            }
        }

        fn adapt_prod_sidebar_to_fixture(
            view: &crate::view::DashboardView,
            replacements: &[(&str, &str)],
        ) -> String {
            let rendered = crate::templates::DashboardTemplate { view }
                .render()
                .expect("render DashboardTemplate");
            let mut nav = extract_sidebar_slot(&rendered)
                .replace(CONSOLE_LOGO_PATH, "../../assets/console-logo.svg")
                .replace(ICONS_PATH, "../../assets/icons.svg")
                .replace(
                    r#"<a class="cw-brand cw-console-brand" href="/dashboard/">"#,
                    r#"<a class="cw-brand cw-console-brand" href="index.html">"#,
                )
                .replace(
                    r#"<input type="hidden" name="csrf_token" value="">"#,
                    r#"<input type="hidden" name="csrf_token" value="fixture-csrf">"#,
                )
                .replace(
                    r#"<form method="post" action="/settings/_actions/sign-out" data-sign-out><input type="hidden" name="_csrf" value="">"#,
                    r#"<form data-sign-out><input type="hidden" name="_csrf" value="fixture-csrf">"#,
                )
                .replace(
                    r#"<button class="cw-menu-item" type="submit"><svg class="cw-icon" aria-hidden="true"><use href="../../assets/icons.svg#icon-log-out"/></svg>"#,
                    r#"<button class="cw-menu-item" type="button"><svg class="cw-icon" aria-hidden="true"><use href="../../assets/icons.svg#icon-log-out"/></svg>"#,
                )
                .replace(r#"href="/docs/quickstart""#, r##"href="#docs-getting-started""##)
                .replace(r#"href="/updates""#, r#"href="dashboard-updates.html""#)
                .replace(r#"href="/docs""#, r##"href="#docs""##)
                .replace(r#"href="/dashboard/""#, r#"href="index.html""#)
                .replace(r#"href="/settings/""#, r#"href="settings-account.html""#)
                .replace(
                    r#"href="/settings/credentials/""#,
                    r#"href="settings-credentials.html""#,
                )
                .replace(
                    r#"href="/settings/secrets/""#,
                    r#"href="settings-secrets.html""#,
                )
                .replace(r#"href="/admin/""#, r#"href="admin-overview.html""#)
                .replace(r#"href="/admin/accounts/""#, r#"href="admin-accounts.html""#)
                .replace(
                    r#"href="/admin/organizations/""#,
                    r#"href="admin-organizations.html""#,
                )
                .replace(r#"href="/admin/audit/""#, r##"href="#admin-audit""##)
                .replace(r#"href="/admin/feedback/""#, r##"href="#admin-feedback""##)
                .replace(r#"href="/admin/billing/""#, r##"href="#admin-billing""##)
                .replace(r#"href="/admin/pricing/""#, r#"href="admin-pricing.html""#)
                .replace(
                    r#"href="/admin/rate-limits/""#,
                    r#"href="admin-rate-limits.html""#,
                );
            for (from, to) in replacements {
                nav = nav.replace(from, to);
            }
            normalize_nav(&nav)
        }

        // 1. Populated organization + Sandboxes + Admin section (terminal-tabs.html).
        let terminal_view = crate::view::DashboardView {
            user_name: "Example user".into(),
            is_admin: true,
            organizations: vec![org_row("Personal", "personal", "owner")],
            has_organizations: true,
            new_organization_url: "#new-organization".into(),
            settings_url: "settings-account.html".into(),
            has_selected_organization: true,
            selected_organization_name: "Personal".into(),
            selected_organization_slug: "personal".into(),
            selected_organization_url: "#sandbox-inventory".into(),
            selected_organization_automations: true,
            selected_organization_artifacts: true,
            selected_organization_mesh_inbox: true,
            selected_organization_otel_export: false,
            sandboxes: vec![
                sandbox_row(
                    "00000000-0000-0000-0000-000000000001",
                    "quiet-mesa",
                    "running",
                    "success",
                    false,
                    true,
                ),
                sandbox_row(
                    "00000000-0000-0000-0000-000000000002",
                    "amber-loop",
                    "running",
                    "success",
                    false,
                    true,
                ),
                sandbox_row(
                    "00000000-0000-0000-0000-000000000003",
                    "dry-harbor",
                    "stopped",
                    "neutral",
                    true,
                    false,
                ),
            ],
            sandbox_rail_available: true,
            updates_enabled: true,
            ..crate::view::DashboardView::default()
        };
        let expected_terminal = adapt_prod_sidebar_to_fixture(
            &terminal_view,
            &[
                (
                    r##"href="#sandbox-inventorynew/" aria-label="Create Machine" data-drawer-trigger"##,
                    r#"href="create-sandbox-repository-picker.html" aria-label="Create Machine""#,
                ),
                (
                    r#"hx-get="/personal/_fragments/sandbox-rail" hx-trigger="sandbox-rail-refresh" hx-ext="cw-morph" hx-swap="morph:innerHTML" data-sandbox-rail data-rail-loading="false""#,
                    r#"data-sandbox-rail data-rail-loading="false" data-rail-static-sessions="true""#,
                ),
                (r#"href="?org=personal""#, r##"href="#personal""##),
                (r#"href="/personal/""#, r##"href="#personal""##),
                (r#"href="/personal/snapshots/""#, r#"href="snapshots.html""#),
                (r#"href="/personal/hosts/""#, r#"href="hosts.html""#),
                (
                    r#"href="/personal/messages/""#,
                    r#"href="mesh-messages.html""#,
                ),
                (
                    r#"href="/personal/networks/""#,
                    r#"href="mesh-networks.html""#,
                ),
                (
                    r#"href="/personal/automations/""#,
                    r#"href="automations.html""#,
                ),
                (
                    r#"href="/personal/artifacts/""#,
                    r#"href="organization-artifacts.html""#,
                ),
                (
                    r#"href="/personal/secrets/""#,
                    r#"href="application-secrets.html""#,
                ),
                (
                    r#"href="/personal/secrets/organization/""#,
                    r#"href="application-secrets.html#organization-secrets""#,
                ),
                (
                    r#"href="/personal/00000000-0000-0000-0000-000000000001/""#,
                    r##"href="#quiet-mesa""##,
                ),
                (
                    r#"href="/personal/00000000-0000-0000-0000-000000000002/""#,
                    r##"href="#amber-loop""##,
                ),
                (
                    r#"href="/personal/00000000-0000-0000-0000-000000000003/""#,
                    r##"href="#dry-harbor""##,
                ),
            ],
        );
        let terminal_fixture =
            include_str!("../../../packages/codewire-design/reference/fixtures/terminal-tabs.html");
        assert_eq!(
            normalize_nav(extract_sidebar_slot(terminal_fixture)),
            expected_terminal,
            "terminal-tabs.html sidebar drifted from live Askama sidebar.html"
        );

        // 2. Empty Sandbox rail (account-overview.html).
        let empty_rail_view = crate::view::DashboardView {
            user_name: "Example user".into(),
            organizations: vec![org_row("example-org", "example-org", "Owner")],
            has_organizations: true,
            new_organization_url: "#new-organization".into(),
            settings_url: "settings-account.html".into(),
            has_selected_organization: true,
            selected_organization_name: "example-org".into(),
            selected_organization_slug: "example-org".into(),
            selected_organization_url: "sandboxes-empty.html".into(),
            selected_organization_automations: true,
            selected_organization_artifacts: true,
            selected_organization_mesh_inbox: true,
            selected_organization_otel_export: false,
            sandbox_rail_available: true,
            updates_enabled: true,
            ..crate::view::DashboardView::default()
        };
        let expected_empty_rail = adapt_prod_sidebar_to_fixture(
            &empty_rail_view,
            &[
                (
                    r#"href="sandboxes-empty.htmlnew/" aria-label="Create Machine" data-drawer-trigger"#,
                    r#"href="create-sandbox-repository-picker.html" aria-label="Create Machine""#,
                ),
                (
                    r#"hx-get="/example-org/_fragments/sandbox-rail" hx-trigger="sandbox-rail-refresh" hx-ext="cw-morph" hx-swap="morph:innerHTML" data-sandbox-rail data-rail-loading="false""#,
                    r#"data-sandbox-rail data-rail-loading="false" data-rail-static-sessions="true""#,
                ),
                (r#"href="?org=example-org""#, r##"href="#example-org""##),
                (r#"href="/example-org/""#, r##"href="#example-org""##),
                (
                    r#"href="/example-org/snapshots/""#,
                    r#"href="snapshots.html""#,
                ),
                (r#"href="/example-org/hosts/""#, r#"href="hosts.html""#),
                (
                    r#"href="/example-org/messages/""#,
                    r#"href="mesh-messages.html""#,
                ),
                (
                    r#"href="/example-org/networks/""#,
                    r#"href="mesh-networks.html""#,
                ),
                (
                    r#"href="/example-org/automations/""#,
                    r#"href="automations.html""#,
                ),
                (
                    r#"href="/example-org/artifacts/""#,
                    r#"href="organization-artifacts.html""#,
                ),
                (
                    r#"href="/example-org/secrets/""#,
                    r#"href="application-secrets.html""#,
                ),
                (
                    r#"href="/example-org/secrets/organization/""#,
                    r#"href="application-secrets.html#organization-secrets""#,
                ),
            ],
        );
        let overview_fixture = include_str!(
            "../../../packages/codewire-design/reference/fixtures/account-overview.html"
        );
        assert_eq!(
            normalize_nav(extract_sidebar_slot(overview_fixture)),
            expected_empty_rail,
            "account-overview.html sidebar drifted from live Askama sidebar.html"
        );

        // 3. No selected organization (settings-secrets-empty.html).
        let no_org_view = crate::view::DashboardView {
            user_name: "Example user".into(),
            organizations: vec![org_row("Example organization", "example-org", "member")],
            has_organizations: true,
            new_organization_url: "create-organization.html".into(),
            settings_url: "settings-account.html".into(),
            has_selected_organization: false,
            sandbox_rail_available: true,
            updates_enabled: true,
            ..crate::view::DashboardView::default()
        };
        let expected_no_org = adapt_prod_sidebar_to_fixture(
            &no_org_view,
            &[
                (r#"href="?org=example-org""#, r#"href="sandboxes.html""#),
                (r#"href="/example-org/""#, r#"href="sandboxes.html""#),
            ],
        );
        let no_org_fixture = include_str!(
            "../../../packages/codewire-design/reference/fixtures/settings-secrets-empty.html"
        );
        assert_eq!(
            normalize_nav(extract_sidebar_slot(no_org_fixture)),
            expected_no_org,
            "settings-secrets-empty.html sidebar drifted from live Askama sidebar.html"
        );
    }

    #[test]
    fn suspend_screen_script_uses_bumped_asset_path_and_full_viewport_webgl_sync() {
        let terminal_html = include_str!("../templates/terminal.html");
        assert_eq!(
            SUSPEND_SCREEN_SCRIPT_PATH,
            "/assets/codewire/suspend-screen-v2.js"
        );
        assert!(
            terminal_html.contains(&format!(r#"src="{SUSPEND_SCREEN_SCRIPT_PATH}""#)),
            "terminal.html must reference SUSPEND_SCREEN_SCRIPT_PATH"
        );
        assert!(
            !terminal_html.contains("/assets/codewire/suspend-screen-v1.js"),
            "terminal.html must not reference stale immutable suspend-screen-v1.js"
        );
        // Keep the full-viewport WebGL buffer sync and pre-context sizing
        // invariants intact so immutable browsers never clip to 300x150 (#7512).
        for marker in [
            "fxCanvas.width = initialSize.width;",
            "fxCanvas.height = initialSize.height;",
            "gl.viewport(0, 0, gl.drawingBufferWidth, gl.drawingBufferHeight);",
            "new ResizeObserver(",
        ] {
            assert!(
                SUSPEND_SCREEN_SCRIPT.contains(marker),
                "suspend-screen.js missing {marker}"
            );
        }
    }

    #[test]
    fn sandbox_settings_script_uses_bumped_asset_path_and_waits_for_htmx_init() {
        let terminal_html = include_str!("../templates/terminal.html");
        let environments_html = include_str!("../templates/organization-environments.html");
        assert_eq!(
            SANDBOX_SETTINGS_SCRIPT_PATH,
            "/assets/codewire/sandbox-settings-v2.js"
        );
        for (name, html) in [
            ("terminal.html", terminal_html),
            ("organization-environments.html", environments_html),
        ] {
            assert!(
                html.contains(&format!(r#"src="{SANDBOX_SETTINGS_SCRIPT_PATH}""#)),
                "{name} must reference SANDBOX_SETTINGS_SCRIPT_PATH"
            );
            assert!(
                !html.contains("/assets/codewire/sandbox-settings-v1.js"),
                "{name} must not reference stale immutable sandbox-settings-v1.js"
            );
        }
        assert!(
            SANDBOX_SETTINGS_SCRIPT.contains("document.addEventListener(\"DOMContentLoaded\""),
            "sandbox-settings.js must wait for DOMContentLoaded before opening ?edit=1"
        );
        assert!(
            SANDBOX_SETTINGS_SCRIPT.contains("window.htmx?.process(dialog);"),
            "sandbox-settings.js must ensure htmx processed #sandbox-ports before opening"
        );
    }

    #[test]
    fn text_assets_serve_precompressed_gzip_while_fonts_stay_uncompressed() {
        let mut gzip_headers = HeaderMap::new();
        gzip_headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br, gzip"),
        );

        for path in [STYLE_PATH, SCRIPT_PATH, XTERM_SCRIPT_PATH] {
            let asset = &SERVED[path];
            let gz_body = asset
                .gzip_body
                .as_ref()
                .expect("text asset must be precompressed");
            assert!(
                gz_body.len() * 3 < asset.body.len(),
                "{path} gzip payload should be < 1/3 raw ({} vs {})",
                gz_body.len(),
                asset.body.len()
            );
            let res = asset_response(&gzip_headers, path, Some(&format!("h={}", asset.version)));
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(res.headers().get(header::CONTENT_ENCODING).unwrap(), "gzip");
            assert_eq!(res.headers().get(header::VARY).unwrap(), "Accept-Encoding");
            let etag = res.headers().get(header::ETAG).unwrap().clone();
            let mut conditional = gzip_headers.clone();
            conditional.insert(header::IF_NONE_MATCH, etag);
            let not_mod = asset_response(&conditional, path, Some(&format!("h={}", asset.version)));
            assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);
        }

        // Fonts are already WOFF2-compressed and must never be re-compressed.
        let font_res = asset_response(&gzip_headers, SCHIBSTED_GROTESK_LATIN_PATH, None);
        assert!(font_res.headers().get(header::CONTENT_ENCODING).is_none());
    }

    #[test]
    fn terminal_template_lazy_loads_novnc_and_preloads_fonts() {
        let terminal_html = include_str!("../templates/terminal.html");
        assert!(
            !terminal_html
                .contains(r#"<script type="module" src="/assets/codewire/novnc-1.7.0.js""#),
            "terminal.html must not eagerly load 381 KB novnc-1.7.0.js on every sandbox page load"
        );
        assert!(
            terminal_html.contains(r#"data-desktop-novnc-src="/assets/codewire/novnc-1.7.0.js""#),
            "terminal.html must pass versionable novnc asset path to desktop-viewer.js"
        );
        assert!(
            terminal_html.contains(
                r#"rel="preload" href="/assets/codewire/fonts/schibsted-grotesk-latin-5.3.0.woff2""#
            ) && terminal_html
                .contains(r#"rel="preload" href="/assets/codewire/fonts/geist-mono-1.9.0.woff2""#),
            "terminal.html must preload primary sans and mono fonts"
        );
    }

    #[test]
    fn speculation_rules_asset_is_valid_prefetch_only_json() {
        let parsed: serde_json::Value =
            serde_json::from_str(SPECULATION_RULES).expect("speculation.json must be valid JSON");
        assert!(parsed.get("prefetch").is_some());
        assert!(
            parsed.get("prerender").is_none(),
            "speculation rules must only prefetch HTML, never prerender with side effects"
        );
        let res = asset_response(&HeaderMap::new(), SPECULATION_RULES_PATH, None);
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers().get(header::CONTENT_TYPE).unwrap(),
            SPECULATION_JSON
        );
    }

    #[test]
    fn morph_extension_is_bundled_and_wired_into_live_regions() {
        assert!(
            DASHBOARD_SCRIPT.contains(r#"defineExtension("cw-morph""#),
            "dashboard-v1.js must bundle the cw-morph HTMX extension"
        );
        for (name, html) in [
            (
                "organization-environments-content.html",
                include_str!("../templates/organization-environments-content.html"),
            ),
            (
                "snapshots.html",
                include_str!("../templates/snapshots.html"),
            ),
            ("sidebar.html", include_str!("../templates/sidebar.html")),
        ] {
            assert!(
                html.contains(r#"hx-ext="cw-morph" hx-swap="morph:innerHTML""#),
                "{name} must opt into cw-morph for live fragment swaps"
            );
        }
        for marker in [
            r#""data-rail-new-session""#,
            r#""data-rail-more""#,
            r#""data-rail-toggle""#,
            "isMorphPreserved(scan) === isMorphPreserved(inc)",
        ] {
            assert!(
                DASHBOARD_SCRIPT.contains(marker),
                "dashboard-v1.js cw-morph must guard rail action/preserved matching with {marker}"
            );
        }
    }
}
