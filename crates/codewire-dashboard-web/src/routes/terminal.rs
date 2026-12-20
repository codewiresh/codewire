use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use serde::Deserialize;
use url::Url;

use crate::{
    environment_connect,
    error::WebError,
    response::{TerminalStyleNonce, error_page, render_terminal_page},
    routes::organization_governance::{connect_page_error, get_context_without_rail},
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::TerminalTemplate,
    view::{SandboxListContext, TerminalPageView},
};

#[derive(Default, Deserialize)]
pub(super) struct TerminalQuery {
    #[serde(flatten)]
    list_context: SandboxListContext,
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
    /// `reclone` after a Retry setup that must confirm its reclone (#4767).
    #[serde(default)]
    confirm: String,
    /// When a Retry setup that started was asked for (#4767).
    #[serde(default)]
    setup_retry: String,
}

pub(super) async fn page(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    Query(query): Query<TerminalQuery>,
    headers: HeaderMap,
) -> Response {
    let list_context = query.list_context.normalized();
    let continuation = list_context.detail_url(&slug, &environment_id);
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug)
        || !canonical_environment_id(&environment_id)
    {
        return error_page(WebError::NotFound);
    }
    // The sidebar rail loads asynchronously via HTMX so opening a Sandbox page
    // never blocks on listing every Sandbox in the organization.
    // `get_context_without_rail` already authenticates the session and enforces
    // two-factor auth, populating `dashboard.account_id` from the server-side
    // identity check.
    let mut timing = crate::server_timing::ServerTiming::start();
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    timing.mark("shell");
    let (environment, credit, (image, skills)) = tokio::join!(
        environment_connect::environment(&state, cookie.clone(), &organization.id, &environment_id),
        crate::billing_connect::credit_facts(&state, cookie.clone(), &organization.id),
        environment_connect::environment_image_and_skills(
            &state,
            cookie.clone(),
            &organization.id,
            &environment_id
        ),
    );
    timing.mark("reads");
    let mut environment = match environment {
        Ok(environment) => environment,
        Err(error) => return connect_page_error(error, &continuation, &headers),
    };
    environment.image = image;
    // Its rate at the organization's rate card (#5186).
    if let Some(facts) = &credit {
        crate::billing_banner::price_sandbox(facts, &mut environment);
    }
    super::environments::apply_confidential_visibility(&state, &mut environment);
    super::environments::apply_sandbox_visibility_presentation(
        &dashboard.account_id,
        organization.can_admin,
        &mut environment,
    );
    environment_connect::hydrate_bound_sources(&state, cookie, &organization.id, &mut environment)
        .await;
    timing.mark("sources");
    let websocket_origin =
        match browser_websocket_origin(&state.public_origin, &state.browser_api_origin) {
            Some(origin) => origin,
            None => {
                return error_page(WebError::BrowserConfigurationUnavailable);
            }
        };
    let (message_code, message) =
        detail_action_message_for_environment(&query.message, &environment);
    let view = TerminalPageView {
        account_id: dashboard.account_id.clone(),
        organization_id: organization.id.clone(),
        environment,
        skills,
        websocket_origin,
        list_url: list_context.list_url(&slug),
        list_context,
        message,
        error: super::environments::page_error(&query.error).into(),
    };
    let token = page_csrf_token(&headers);
    let style_nonce = TerminalStyleNonce::new();
    let mut response = with_csrf_cookie(
        render_terminal_page(
            TerminalTemplate {
                confirm_reclone: query.confirm == "reclone"
                    && !view.environment.setup_failure.is_empty(),
                setup_retry_since: query.setup_retry_since(&view.environment),
                message_code,
                ..TerminalTemplate::new(
                    &dashboard,
                    &organization,
                    &view,
                    &token,
                    style_nonce.as_str(),
                )
            },
            &view.websocket_origin,
            &style_nonce,
        ),
        csrf_cookie(&state.public_origin, &token),
    );
    timing.apply(&mut response);
    response
}

impl TerminalQuery {
    /// A page returning from a Retry setup follows it in the step list from
    /// when it was asked for, whether or not the failure still shows: the
    /// retry clears it only when its setup starts, and a quick retry can
    /// finish before this page renders, so the render time is no boundary
    /// (#4767). A Sandbox no longer running renders as it is.
    pub(super) fn setup_retry_since(&self, environment: &crate::view::EnvironmentRow) -> String {
        retry_since(&self.setup_retry, environment)
    }
}

fn retry_since(asked_at: &str, environment: &crate::view::EnvironmentRow) -> String {
    match chrono::DateTime::parse_from_rfc3339(asked_at) {
        Ok(asked_at) if environment.state == "running" && !environment.deletion_started() => {
            asked_at
                .with_timezone(&chrono::Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        }
        _ => String::new(),
    }
}

pub(super) fn canonical_environment_id(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|parsed| parsed.to_string() == value)
}

pub(crate) fn browser_websocket_origin(public_origin: &str, api_origin: &str) -> Option<String> {
    let public = Url::parse(public_origin).ok()?;
    let mut api = Url::parse(api_origin).ok()?;
    if public.host_str()? != api.host_str()? {
        return None;
    }
    let websocket_scheme = match api.scheme() {
        "http" => "ws",
        "https" => "wss",
        _ => return None,
    };
    api.set_scheme(websocket_scheme).ok()?;
    Some(api.as_str().trim_end_matches('/').to_owned())
}

/// The detail page's feedback. Transitional lifecycle actions narrate
/// themselves directly through the header pill and viewport (#3772, #7010), so
/// they never add a duplicate alert banner. Alerts stay for non-lifecycle
/// outcomes the viewport cannot show (such as saved sources or disk snapshots).
fn detail_action_message(message: &str) -> (&'static str, &'static str) {
    match message {
        "environment-created"
        | "environment-started"
        | "environment-forked"
        | "environment-sources-restarting"
        | "environment-stopping"
        | "environment-restarting"
        | "environment-hibernating"
        | "environment-suspended"
        | "environment-resumed" => ("", ""),
        other => ("", super::environments::page_message(other)),
    }
}

fn detail_action_message_for_environment(
    message: &str,
    environment: &crate::view::EnvironmentRow,
) -> (&'static str, String) {
    let (code, text) = detail_action_message(message);
    if text.is_empty() || environment.deletion_started() {
        return ("", String::new());
    }
    (code, text.to_owned())
}

#[cfg(test)]
fn detail_message(message: &str) -> String {
    detail_action_message(message).1.to_owned()
}

pub(super) fn terminal_path(slug: &str, environment_id: &str) -> String {
    let mut url = Url::parse("https://codewire.invalid").expect("static base URL");
    url.path_segments_mut()
        .expect("base URL can have path segments")
        .extend([slug, environment_id, ""]);
    url.path().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_query_decodes_list_context_without_changing_feedback() {
        let uri = "/my-org/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb/?list_search=a%26state%3Ddestroyed&list_state=running&message=environment-started".parse().unwrap();
        let Query(query) = Query::<TerminalQuery>::try_from_uri(&uri).unwrap();
        assert_eq!(query.list_context.list_search, "a&state=destroyed");
        assert_eq!(query.list_context.list_state, "running");
        assert_eq!(query.message, "environment-started");
        let Query(legacy) = Query::<TerminalQuery>::try_from_uri(
            &"/my-org/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb/"
                .parse()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(legacy.list_context.normalized().list_state, "all");
        assert_eq!(legacy.list_context.list_search, "");
    }

    #[test]
    fn actions_that_lead_into_the_step_list_add_no_alert() {
        for message in [
            "environment-created",
            "environment-started",
            "environment-forked",
            "environment-sources-restarting",
            "environment-stopping",
            "environment-restarting",
            "environment-hibernating",
            "environment-suspended",
            "environment-resumed",
        ] {
            assert_eq!(detail_message(message), "", "{message}");
        }
        // Non-lifecycle outcomes the viewport cannot show keep their alert.
        assert_eq!(
            detail_message("environment-sources-stored"),
            "Sandbox sources saved. The Sandbox remains stopped."
        );
        assert_eq!(
            detail_message("snapshot-capturing"),
            "Snapshot capture started. Open Snapshots to check progress or create a Sandbox once it is ready."
        );
        let template = include_str!("../../templates/terminal.html");
        assert!(!template.contains("data-sandbox-creation-notice"));
        assert!(template.contains("data-sandbox-action-message=\"{{ message_code }}\""));
    }

    #[test]
    fn transitional_lifecycle_banner_is_never_rendered_on_detail_page() {
        let row = |state: &'static str,
                   desired_state: &'static str,
                   suspended: bool,
                   hibernated: bool| {
            crate::view::EnvironmentRow {
                id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb".into(),
                created_by: "synthetic-account".into(),
                visibility: "private",
                desktop_wallpaper: "anime",
                lifecycle_only: false,
                name: "demo".into(),
                state,
                state_tone: "neutral",
                state_symbol: "",
                stop_reason: "",
                idle_stop_seconds: 0,
                idle_stop_at: None,
                suspended,
                suspended_at: String::new(),
                hibernated,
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
                deletion_state: "unscheduled",
                shutdown_at: None,
                shutdown_at_label: String::new(),
                ttl_label: "—".into(),
                cost: String::new(),
                running_seconds: 0,
                running_time: String::new(),
                resources: String::new(),
                cpu_millicores: 1000,
                memory_mb: 2048,
                disk_gb: 10,
                hourly_rate: String::new(),
                can_start: false,
                can_stop: false,
                can_destroy: true,
                setup_running: false,
                setup_failure: String::new(),
                status_message: String::new(),
                status_tone: "info",
                status_code: String::new(),
                desired_state,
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
        };

        for (code, env) in [
            (
                "environment-stopping",
                row("stopping", "stopped", false, false),
            ),
            (
                "environment-stopping",
                row("running", "stopped", false, false),
            ),
            (
                "environment-hibernating",
                row("stopping", "stopped", false, false),
            ),
            (
                "environment-hibernating",
                row("stopped", "stopped", false, true),
            ),
            (
                "environment-suspended",
                row("running", "started", true, false),
            ),
            (
                "environment-resumed",
                row("running", "started", false, false),
            ),
        ] {
            assert_eq!(
                detail_action_message_for_environment(code, &env),
                ("", String::new()),
                "detail page must not duplicate {code} as a top banner"
            );
        }
        assert_eq!(
            detail_action_message_for_environment(
                "environment-sources-stored",
                &row("stopped", "stopped", false, false)
            )
            .1,
            "Sandbox sources saved. The Sandbox remains stopped."
        );
        assert_eq!(
            detail_action_message_for_environment(
                "environment-sources-stored",
                &row("destroying", "destroyed", false, false)
            ),
            ("", String::new())
        );
    }

    #[test]
    fn disruptive_controls_use_native_dialogs_and_keep_the_detail_context() {
        let template = include_str!("../../templates/terminal.html");
        for name in [
            "stop",
            "delete",
            "hibernate",
            "checkpoint",
            "checkpoints",
            "live-fork",
            "fork",
        ] {
            assert!(template.contains(&format!("data-dialog-open=\"sandbox-{name}\"")));
            assert!(template.contains(&format!("data-dialog id=\"sandbox-{name}\"")));
        }
        // Retry setup's reclone confirmation opens itself after the server
        // asks for it (#4767).
        assert!(template.contains("data-dialog id=\"setup-reclone\""));
        assert_eq!(
            template
                .matches("data-dialog-close autofocus>Cancel")
                .count()
                + template
                    .matches("data-dialog-close autofocus>{{ view.i18n.t(\"common.cancel\") }}")
                    .count(),
            6
        );
        assert_eq!(
            template
                .matches("name=\"return_to\" value=\"detail\"")
                .count(),
            9
        );
        // Start, the status panel's Start, Stop, Delete, Suspend, Resume,
        // Hibernate, Checkpoint, Live Fork, Retry setup, and its reclone
        // confirmation.
        for name in ["list_search", "list_state"] {
            assert_eq!(template.matches(&format!("name=\"{name}\"")).count(), 11);
        }
        assert!(
            template
                .contains("href=\"{{ page.list_url }}\" aria-label=\"Back to Sandboxes\"><svg class=\"cw-icon\" aria-hidden=\"true\"><use href=\"/assets/codewire/icons-v2.svg#icon-arrow-left\"/></svg></a>")
        );
        assert!(template.contains("href=\"{{ page.list_context.detail_url(organization.slug, page.environment.id) }}\" data-sandbox-observation-reload"));
        assert!(!template.contains("cw-action-menu--danger"));
        assert!(
            template.contains("{% if page.environment.interactive_actions_allowed() %}<noscript>")
        );
        assert!(template.contains("href=\"{{ organization.environments_url }}?ports={{ page.environment.id }}\">Manage Ports</a>"));
        assert_eq!(template.matches("data-terminal-root ").count(), 1);
    }

    #[test]
    fn terminal_htmx_uses_external_indicator_styles_under_strict_csp() {
        let template = include_str!("../../templates/terminal.html");
        let config = template
            .split("name=\"htmx-config\" content='")
            .nth(1)
            .unwrap()
            .split('\'')
            .next()
            .unwrap();
        let config: serde_json::Value = serde_json::from_str(config).unwrap();
        assert_eq!(config["includeIndicatorStyles"], false);
        assert_eq!(config["allowEval"], false);
        assert_eq!(config["allowScriptTags"], false);
    }

    #[test]
    fn agent_composer_exposes_image_attachments_and_omits_dead_controls() {
        let template = include_str!("../../templates/terminal.html");
        assert!(template.contains("data-agent-attach"));
        assert!(template.contains("data-agent-file-input"));
        assert!(template.contains("data-agent-attachments"));
        assert!(!template.contains("data-agent-project"));
        assert!(!template.contains("Sandbox credentials"));
        assert!(!template.contains("#icon-lock"));
    }

    #[test]
    fn browser_websocket_origin_is_same_host_and_protocol_bounded() {
        assert_eq!(
            browser_websocket_origin("http://127.0.0.1:5173", "http://127.0.0.1:8080").as_deref(),
            Some("ws://127.0.0.1:8080")
        );
        assert_eq!(
            browser_websocket_origin("https://codewire.test", "https://codewire.test"),
            Some("wss://codewire.test".to_owned())
        );
        assert!(
            browser_websocket_origin("https://codewire.test", "https://internal-api.test")
                .is_none()
        );
        assert!(browser_websocket_origin("https://codewire.test", "file:///tmp/api").is_none());
    }

    #[test]
    fn sandbox_continuation_encodes_path_segments() {
        assert_eq!(
            terminal_path("org/unsafe", "env?unsafe"),
            "/org%2Funsafe/env%3Funsafe/"
        );
    }

    #[test]
    fn detail_route_requires_a_full_lowercase_uuid() {
        assert!(canonical_environment_id(
            "5d1db799-4300-4ab3-b957-efb980760542"
        ));
        assert!(!canonical_environment_id(
            "5D1DB799-4300-4AB3-B957-EFB980760542"
        ));
        assert!(!canonical_environment_id(
            "5d1db79943004ab3b957efb980760542"
        ));
        assert!(!canonical_environment_id("environment-id"));
    }
}
