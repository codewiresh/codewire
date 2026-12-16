//! Codewire HTML error pages for top-level browser navigations to a preview
//! that cannot be reached, with plain-text fallbacks for non-browser clients.

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::Response;

use super::{PREVIEW_SERVICE_HEADER, PREVIEW_SERVICE_NAME, authorization, browser, preview_error};

/// User-facing preview failure states that render a Codewire page for top-level
/// browser navigations and a short plain-text body for non-browser clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PreviewFailure {
    /// The Sandbox is running, but nothing in it listens on `port`.
    NothingListens { port: u16 },
    /// The proxy could not reach or relay a response from the Sandbox backend.
    BackendUnreachable,
    /// The Sandbox is stopped (and not hibernated).
    SandboxNotRunning,
    /// The Sandbox is hibernated and the visitor is not signed in to wake it.
    SandboxHibernated,
    /// The Sandbox is waking from hibernate; the client should retry shortly.
    SandboxRestoring,
    /// Starting a hibernated Sandbox failed.
    SandboxRestoreFailed,
    /// The Sandbox is marked running, but its Pod address is not ready yet.
    BackendUnavailable,
}

impl PreviewFailure {
    /// Every preview failure uses 503 Service Unavailable rather than 502 Bad
    /// Gateway because Cloudflare intercepts origin 502 responses and replaces
    /// both HTML and plain-text bodies with its own generic `error code: 502`,
    /// whereas 503 passes through verbatim with the origin's headers and body.
    pub(super) fn status(self) -> StatusCode {
        match self {
            Self::NothingListens { .. }
            | Self::BackendUnreachable
            | Self::SandboxNotRunning
            | Self::SandboxHibernated
            | Self::SandboxRestoring
            | Self::SandboxRestoreFailed
            | Self::BackendUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    pub(super) fn plain_message(self) -> &'static str {
        match self {
            Self::NothingListens { .. } => {
                "preview backend unreachable: nothing in the sandbox listens on this port"
            }
            Self::BackendUnreachable => "preview backend unreachable",
            Self::SandboxNotRunning => "environment is not running",
            Self::SandboxHibernated => "environment is hibernated",
            Self::SandboxRestoring => "environment is restoring from hibernate; retry shortly",
            Self::SandboxRestoreFailed => "failed to restore hibernated environment",
            Self::BackendUnavailable => "sandbox backend unavailable",
        }
    }

    fn words(self) -> (String, String, Option<&'static str>) {
        match self {
            Self::NothingListens { port } => (
                format!("Nothing is listening on port {port}"),
                format!(
                    "Start your server on port {port} in this Sandbox, then reload this page."
                ),
                Some(
                    "Check running processes and published ports with <code>cw shell</code> or <code>cw ports</code>.",
                ),
            ),
            Self::BackendUnreachable => (
                "Preview unreachable".into(),
                "Codewire couldn't reach the server in this Sandbox. Reload this page in a moment, or check that your server is still running.".into(),
                Some(
                    "Check your Sandbox from the CLI with <code>cw shell</code> or <code>cw ports</code>.",
                ),
            ),
            Self::SandboxNotRunning => (
                "Sandbox is not running".into(),
                "Start this Sandbox in Codewire, then reload this page.".into(),
                Some("Or start it from the CLI with <code>cw start</code>."),
            ),
            Self::SandboxHibernated => (
                "Sandbox is hibernated".into(),
                "This Sandbox is hibernated. Start it in Codewire, then reload this page.".into(),
                Some("Or start it from the CLI with <code>cw start</code>."),
            ),
            Self::SandboxRestoring => (
                "Sandbox is starting".into(),
                "This Sandbox is waking up from hibernate. Reload this page in a few seconds."
                    .into(),
                None,
            ),
            Self::SandboxRestoreFailed => (
                "Sandbox couldn't start".into(),
                "Codewire couldn't wake this Sandbox right now. Open Codewire to check its status, then reload this page.".into(),
                Some("Or check it from the CLI with <code>cw list</code>."),
            ),
            Self::BackendUnavailable => (
                "Sandbox is still starting".into(),
                "This Sandbox isn't ready to serve previews yet. Reload this page in a moment."
                    .into(),
                None,
            ),
        }
    }
}

pub(super) fn render_html(frontend: &str, failure: PreviewFailure) -> String {
    let (title, copy, hint) = failure.words();
    let hint_html = hint
        .map(|text| format!("\n        <p class=\"cw-auth-secondary\">{text}</p>"))
        .unwrap_or_default();
    format!(
        include_str!("error.html"),
        frontend = html_escape(frontend),
        title = html_escape(&title),
        copy = html_escape(&copy),
        hint = hint_html,
    )
}

/// Returns a Codewire HTML page for top-level browser navigations (when the
/// dashboard frontend origin is configured outside the preview domain) and a
/// short plain-text response with the same HTTP status otherwise.
pub(super) fn response(
    frontend_url: &str,
    preview_base_domain: &str,
    is_browser: bool,
    failure: PreviewFailure,
) -> Response {
    let mut response = if is_browser
        && let Ok(frontend) = browser::preview_frontend_origin(frontend_url, preview_base_domain)
    {
        let html = render_html(&frontend, failure);
        let mut response = authorization::no_store(
            Response::builder()
                .status(failure.status())
                .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                .header(
                    header::CONTENT_SECURITY_POLICY,
                    format!(
                        "default-src 'none'; style-src {frontend}; font-src {frontend}; img-src {frontend}; script-src {frontend}; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
                    ),
                )
                .body(Body::from(html))
                .expect("fixed HTML headers"),
        );
        response.headers_mut().insert(
            HeaderName::from_static(PREVIEW_SERVICE_HEADER),
            HeaderValue::from_static(PREVIEW_SERVICE_NAME),
        );
        response
    } else {
        preview_error(failure.status(), failure.plain_message())
    };

    if failure == PreviewFailure::SandboxRestoring {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    }
    response
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_listening_page_and_fixture_share_the_auth_shell() {
        let product = render_html(
            "https://codewire.example",
            PreviewFailure::NothingListens { port: 3000 },
        );
        let fixture = include_str!(
            "../../../../../packages/codewire-design/reference/fixtures/preview-nothing-listening.html"
        );
        for fragment in [
            "<body class=\"cw-body cw-auth-body\" data-route=\"preview-unavailable\">",
            "<main class=\"cw-auth-shell\">",
            "<section class=\"cw-auth-panel\" aria-labelledby=\"preview-error-title\">",
            "<h1 id=\"preview-error-title\" class=\"cw-page-title\">Nothing is listening on port 3000</h1>",
            "<p class=\"cw-auth-copy\">Start your server on port 3000 in this Sandbox, then reload this page.</p>",
            "<p class=\"cw-auth-secondary\">Check running processes and published ports with <code>cw shell</code> or <code>cw ports</code>.</p>",
        ] {
            assert!(product.contains(fragment), "product missing {fragment}");
            assert!(fixture.contains(fragment), "fixture missing {fragment}");
        }
    }

    #[tokio::test]
    async fn browser_navigation_gets_html_and_non_browser_gets_plain_text_with_same_status() {
        for failure in [
            PreviewFailure::NothingListens { port: 8080 },
            PreviewFailure::BackendUnreachable,
            PreviewFailure::SandboxNotRunning,
            PreviewFailure::SandboxHibernated,
            PreviewFailure::SandboxRestoring,
            PreviewFailure::SandboxRestoreFailed,
            PreviewFailure::BackendUnavailable,
        ] {
            let browser = response("https://codewire.example", "preview.example", true, failure);
            let plain = response(
                "https://codewire.example",
                "preview.example",
                false,
                failure,
            );
            assert_eq!(browser.status(), failure.status(), "{failure:?}");
            assert_eq!(plain.status(), failure.status(), "{failure:?}");
            assert_eq!(
                browser.headers()[header::CONTENT_TYPE],
                "text/html; charset=utf-8"
            );
            assert_eq!(browser.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(
                browser.headers()[PREVIEW_SERVICE_HEADER],
                PREVIEW_SERVICE_NAME
            );
            assert!(
                browser.headers()[header::CONTENT_SECURITY_POLICY]
                    .to_str()
                    .unwrap()
                    .contains("https://codewire.example")
            );
            assert_eq!(
                plain.headers()[header::CONTENT_TYPE],
                "text/plain; charset=utf-8"
            );
            assert_eq!(
                plain.headers()[PREVIEW_SERVICE_HEADER],
                PREVIEW_SERVICE_NAME
            );
            if failure == PreviewFailure::SandboxRestoring {
                assert_eq!(browser.headers()[header::RETRY_AFTER], "5");
                assert_eq!(plain.headers()[header::RETRY_AFTER], "5");
            }
            let browser_body = axum::body::to_bytes(browser.into_body(), 16 * 1024)
                .await
                .unwrap();
            let browser_body = std::str::from_utf8(&browser_body).unwrap();
            assert!(browser_body.contains("<!doctype html>"), "{failure:?}");
            assert!(browser_body.contains("Go to Codewire"), "{failure:?}");

            let plain_body = axum::body::to_bytes(plain.into_body(), 1024).await.unwrap();
            assert_eq!(
                std::str::from_utf8(&plain_body).unwrap().trim_end(),
                failure.plain_message()
            );
        }
    }

    #[tokio::test]
    async fn invalid_frontend_origin_falls_back_to_plain_text_with_same_status() {
        let resp = response(
            "https://preview.example",
            "preview.example",
            true,
            PreviewFailure::NothingListens { port: 3000 },
        );
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()[header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap().trim_end(),
            "preview backend unreachable: nothing in the sandbox listens on this port"
        );
    }
}
