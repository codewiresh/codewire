use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse as _, Response},
};
use serde::Deserialize;

use crate::{
    response::{
        render_page, render_public_home_page, render_public_page, render_public_updates_page,
        render_template, render_updates_page,
    },
    state::AppState,
    templates::{
        AboutTemplate, AuthStatusTemplate, ClustersTemplate, ContactTemplate,
        DashboardUpdatesTemplate, HomeTemplate, PricingTemplate, PrivacyTemplate, TermsTemplate,
        UpdatesTemplate,
    },
    view::AuthQuery,
};

#[derive(Debug, Default, Deserialize)]
pub(super) struct UpdatesQuery {
    /// The remembered organization, added by `remember_organization`.
    #[serde(default)]
    org: String,
}

#[derive(Deserialize)]
struct VerifyEmailResponse {
    #[serde(default, rename = "accessPending")]
    access_pending: bool,
}

/// The homepage is localized per visitor (`codewire_locale` cookie,
/// `Accept-Language`, `CF-IPCountry`), so it stays `no-store, private` rather
/// than letting a shared CDN cache serve one visitor's language to another.
/// Supports `Accept: text/markdown` content negotiation with `Vary: Accept`.
pub(super) async fn home(
    State(state): State<AppState>,
    headers: HeaderMap,
    i18n: crate::i18n::I18n,
) -> Response {
    if crate::agentic::prefers_markdown(&headers) {
        return crate::agentic::markdown_response(
            StatusCode::OK,
            crate::agentic::home_markdown(&state.public_origin),
        );
    }
    crate::agentic::ensure_vary_accept(render_public_home_page(HomeTemplate {
        public_origin: state.public_origin.clone(),
        i18n,
        csrf_token: crate::view::PageCsrfToken::from_headers(&headers),
    }))
}

/// About Codewire: public trust-anchor page, the same signed in or out.
pub(super) async fn about(
    State(state): State<AppState>,
    headers: HeaderMap,
    i18n: crate::i18n::I18n,
) -> Response {
    if crate::agentic::prefers_markdown(&headers) {
        return crate::agentic::markdown_response(
            StatusCode::OK,
            crate::agentic::about_markdown(&state.public_origin),
        );
    }
    crate::agentic::ensure_vary_accept(render_public_page(AboutTemplate {
        public_origin: state.public_origin.clone(),
        i18n,
        csrf_token: crate::view::PageCsrfToken::from_headers(&headers),
    }))
}

/// Contact Codewire: public trust-anchor page, the same signed in or out.
pub(super) async fn contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    i18n: crate::i18n::I18n,
) -> Response {
    if crate::agentic::prefers_markdown(&headers) {
        return crate::agentic::markdown_response(
            StatusCode::OK,
            crate::agentic::contact_markdown(&state.public_origin),
        );
    }
    crate::agentic::ensure_vary_accept(render_public_page(ContactTemplate {
        public_origin: state.public_origin.clone(),
        i18n,
        csrf_token: crate::view::PageCsrfToken::from_headers(&headers),
    }))
}

pub(super) async fn pricing(
    State(state): State<AppState>,
    headers: HeaderMap,
    i18n: crate::i18n::I18n,
) -> Response {
    if crate::agentic::prefers_markdown(&headers) {
        return crate::agentic::markdown_response(
            StatusCode::OK,
            crate::agentic::pricing_markdown(&state.public_origin),
        );
    }
    let credit = crate::billing_connect::signup_credit_nano_eur(&state).await;
    crate::agentic::ensure_vary_accept(render_public_page(PricingTemplate {
        public_origin: state.public_origin.clone(),
        signup_credit: crate::billing_connect::signup_credit_text(credit),
        rates: crate::public_rates::public_rates(&state).await,
        i18n,
        csrf_token: crate::view::PageCsrfToken::from_headers(&headers),
    }))
}

pub(super) async fn clusters(
    State(state): State<AppState>,
    headers: HeaderMap,
    i18n: crate::i18n::I18n,
) -> Response {
    render_public_page(ClustersTemplate {
        public_origin: state.public_origin.clone(),
        i18n,
        csrf_token: crate::view::PageCsrfToken::from_headers(&headers),
    })
}

/// The privacy policy: public, the same signed in or out.
pub(super) async fn privacy(
    State(state): State<AppState>,
    headers: HeaderMap,
    i18n: crate::i18n::I18n,
) -> Response {
    render_public_page(PrivacyTemplate {
        public_origin: state.public_origin.clone(),
        i18n,
        csrf_token: crate::view::PageCsrfToken::from_headers(&headers),
    })
}

/// The terms of service: public, the same signed in or out.
pub(super) async fn terms(
    State(state): State<AppState>,
    headers: HeaderMap,
    i18n: crate::i18n::I18n,
) -> Response {
    render_public_page(TermsTemplate {
        public_origin: state.public_origin.clone(),
        i18n,
        csrf_token: crate::view::PageCsrfToken::from_headers(&headers),
    })
}

/// What's new: the configured Liminal site's posts. Signed-in browsers with a
/// valid session see the feed inside the dashboard shell (with sidebar and
/// active Updates nav state); signed-out visitors see the standalone public
/// page. Not found where no site is configured; unavailable while Liminal has
/// never answered. Like every page but the homepage it is never shared by a
/// cache (#5054); `updates_connect` keeps the posts for five minutes instead.
pub(super) async fn updates(
    State(state): State<AppState>,
    Query(query): Query<UpdatesQuery>,
    headers: HeaderMap,
    i18n: crate::i18n::I18n,
) -> Response {
    let Some(updates) = state.updates.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (posts, dashboard_view) = tokio::join!(
        crate::updates_connect::posts(&state),
        super::dashboard::optional_updates_shell_view(&state, &headers, &query.org),
    );
    let status = if posts.is_some() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    if let Some(view) = dashboard_view {
        return render_updates_page(
            status,
            DashboardUpdatesTemplate { view: &view, posts },
            updates.site().media_origin(),
        );
    }
    render_public_updates_page(
        status,
        UpdatesTemplate {
            public_origin: state.public_origin.clone(),
            posts,
            i18n,
        },
        updates.site().media_origin(),
    )
}

pub(super) async fn verify_email(
    State(state): State<AppState>,
    Query(query): Query<AuthQuery>,
) -> Response {
    if query.token.is_empty()
        || query.token.len() > 512
        || query.token.bytes().any(|byte| byte.is_ascii_control())
    {
        return invalid_verification();
    }
    let url = format!(
        "{}/api/auth/verify-email?{}",
        state.identity_origin_string,
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", &query.token)
            .finish()
    );
    match state
        .http
        .get(url)
        .headers(crate::transport::trace_context())
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => {
            match response.json::<VerifyEmailResponse>().await {
                Ok(body) => render_page(verified_view(body.access_pending)),
                Err(_) => verification_unavailable(),
            }
        }
        Ok(_) => invalid_verification(),
        Err(_) => verification_unavailable(),
    }
}

fn verified_view(access_pending: bool) -> AuthStatusTemplate<'static> {
    if access_pending {
        AuthStatusTemplate {
            title: super::authentication::ON_THE_LIST_TITLE,
            description: super::authentication::ON_THE_LIST_DETAIL,
            primary_label: "Back to Codewire",
            primary_url: "/",
        }
    } else {
        AuthStatusTemplate {
            title: "Email verified",
            description: "Your email address is verified. Sign in with the password you chose.",
            primary_label: "Sign in",
            primary_url: "/login",
        }
    }
}

fn verification_unavailable() -> Response {
    render_template(
        StatusCode::BAD_GATEWAY,
        AuthStatusTemplate {
            title: "Verification unavailable",
            description: "The identity service is temporarily unavailable. Try the link again shortly.",
            primary_label: "Back to sign in",
            primary_url: "/login",
        },
    )
}

fn invalid_verification() -> Response {
    render_template(
        StatusCode::BAD_REQUEST,
        AuthStatusTemplate {
            title: "Invalid or expired link",
            description: "This email verification link is invalid or has expired.",
            primary_label: "Back to sign in",
            primary_url: "/login",
        },
    )
}

#[cfg(test)]
mod tests {
    use axum::http::{StatusCode, header};
    use codewire_server_core::auth::SESSION_COOKIE_NAME;

    use super::{
        AboutTemplate, ClustersTemplate, ContactTemplate, HomeTemplate, PricingTemplate,
        PrivacyTemplate, TermsTemplate, UpdatesTemplate, verified_view,
    };

    fn config() -> crate::Config {
        let unused = "http://127.0.0.1:9";
        crate::Config {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            runtime_mode: crate::RuntimeMode::CurrentThread,
            public_origin: "https://codewire.test".into(),
            api_origin: unused.parse().unwrap(),
            credential_origin: unused.parse().unwrap(),
            identity_origin_string: unused.into(),
            browser_api_origin: "https://codewire.test".into(),
            billing_origin: unused.parse().unwrap(),
            docs_root: std::path::PathBuf::new(),
            confidential_storage_enabled: false,
            turnstile_site_key: String::new(),
            github_app_slug: String::new(),
            github_app_client_id: String::new(),
            support_email: None,
            updates_site: None,
            analytics: None,
        }
    }

    #[tokio::test]
    async fn only_the_anonymous_homepage_may_be_kept_by_a_shared_cache() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server =
            tokio::spawn(async move { axum::serve(listener, crate::app(config())).await.unwrap() });
        let client = reqwest::Client::new();

        let anonymous = client.get(format!("{origin}/")).send().await.unwrap();
        assert_eq!(anonymous.status(), StatusCode::OK);
        assert!(
            anonymous.headers()[header::CACHE_CONTROL]
                .to_str()
                .unwrap()
                .contains("no-store")
        );
        assert!(!anonymous.headers().contains_key(header::SET_COOKIE));

        // Explicit locale cookie switches the rendered language on `/`.
        let japanese = client
            .get(format!("{origin}/"))
            .header(header::COOKIE, "codewire_locale=ja")
            .send()
            .await
            .unwrap();
        assert_eq!(japanese.status(), StatusCode::OK);
        assert!(
            japanese.headers()[header::CACHE_CONTROL]
                .to_str()
                .unwrap()
                .contains("no-store")
        );
        let ja_body = japanese.text().await.unwrap();
        assert!(ja_body.contains(r#"<html lang="ja">"#));

        // A signed-in visitor without a CSRF cookie is handed one with the
        // page, so that page must never be shared.
        let signed_in = client
            .get(format!("{origin}/"))
            .header(header::COOKIE, format!("{SESSION_COOKIE_NAME}=synthetic"))
            .send()
            .await
            .unwrap();
        assert_eq!(signed_in.status(), StatusCode::OK);
        assert!(signed_in.headers().contains_key(header::SET_COOKIE));
        assert!(
            signed_in.headers()[header::CACHE_CONTROL]
                .to_str()
                .unwrap()
                .contains("no-store")
        );

        // Other pages stay private.
        let login = client.get(format!("{origin}/login")).send().await.unwrap();
        assert!(
            login.headers()[header::CACHE_CONTROL]
                .to_str()
                .unwrap()
                .contains("no-store")
        );
        server.abort();
    }

    #[test]
    fn pending_verification_waits_for_access_review() {
        let pending = verified_view(true);
        assert_eq!(pending.title, "You're on the list");
        assert_eq!(pending.primary_url, "/");

        let enabled = verified_view(false);
        assert_eq!(enabled.title, "Email verified");
        assert_eq!(enabled.primary_label, "Sign in");
        assert_eq!(enabled.primary_url, "/login");
    }

    /// A link to any public page, pasted into LinkedIn, X or Slack, shows
    /// that page's own title, description and the wordmark, not the first
    /// heading the crawler finds. Every template on the public sheet is
    /// checked, so a new public page can't ship without its share tags.
    #[test]
    fn every_public_page_names_itself_when_shared() {
        use askama::Template as _;

        let origin = || "https://app.example.test".to_owned();
        let pages = [
            (
                "home.html",
                "/",
                HomeTemplate {
                    public_origin: origin(),
                    i18n: Default::default(),
                    csrf_token: Default::default(),
                }
                .render(),
            ),
            (
                "pricing.html",
                "/pricing",
                PricingTemplate {
                    public_origin: origin(),
                    signup_credit: None,
                    rates: None,
                    i18n: Default::default(),
                    csrf_token: Default::default(),
                }
                .render(),
            ),
            (
                "clusters.html",
                "/clusters",
                ClustersTemplate {
                    public_origin: origin(),
                    i18n: Default::default(),
                    csrf_token: Default::default(),
                }
                .render(),
            ),
            (
                "privacy.html",
                "/privacy",
                PrivacyTemplate {
                    public_origin: origin(),
                    i18n: Default::default(),
                    csrf_token: Default::default(),
                }
                .render(),
            ),
            (
                "terms.html",
                "/terms",
                TermsTemplate {
                    public_origin: origin(),
                    i18n: Default::default(),
                    csrf_token: Default::default(),
                }
                .render(),
            ),
            (
                "about.html",
                "/about",
                AboutTemplate {
                    public_origin: origin(),
                    i18n: Default::default(),
                    csrf_token: Default::default(),
                }
                .render(),
            ),
            (
                "contact.html",
                "/contact",
                ContactTemplate {
                    public_origin: origin(),
                    i18n: Default::default(),
                    csrf_token: Default::default(),
                }
                .render(),
            ),
            (
                "updates.html",
                "/updates",
                UpdatesTemplate {
                    public_origin: origin(),
                    posts: None,
                    i18n: Default::default(),
                }
                .render(),
            ),
        ];

        let templates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
        let mut public: Vec<String> = std::fs::read_dir(&templates)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                std::fs::read_to_string(path)
                    .is_ok_and(|text| text.contains(crate::assets::PUBLIC_STYLE_PATH))
            })
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        public.sort();
        let mut checked: Vec<String> = pages.iter().map(|(name, ..)| (*name).to_owned()).collect();
        checked.sort();
        assert_eq!(public, checked, "a public page is missing from this test");

        let content = |html: &str, attribute: &str| {
            let tag = format!("{attribute} content=\"");
            let start = html.find(&tag).unwrap_or_else(|| panic!("no {attribute}")) + tag.len();
            html[start..][..html[start..].find('"').unwrap()].to_owned()
        };
        for (name, path, html) in pages {
            let html = html.unwrap();
            let title = &html[html.find("<title>").unwrap() + 7..html.find("</title>").unwrap()];
            assert_eq!(content(&html, "property=\"og:title\""), title, "{name}");
            assert_eq!(
                content(&html, "property=\"og:description\""),
                content(&html, "name=\"description\""),
                "{name}"
            );
            assert_eq!(
                content(&html, "property=\"og:url\""),
                format!("{}{path}", origin()),
                "{name}"
            );
            let expected_image = format!("{}{}", origin(), crate::assets::SHARE_IMAGE_PATH);
            let images: Vec<&str> = html
                .split("<meta property=\"og:image\" content=\"")
                .skip(1)
                .map(|rest| &rest[..rest.find('"').unwrap()])
                .collect();
            assert_eq!(images, [expected_image.as_str()], "{name}");
            assert_eq!(
                content(&html, "property=\"og:image:type\""),
                "image/png",
                "{name}"
            );
            assert_eq!(
                content(&html, "property=\"og:image:width\""),
                "1200",
                "{name}"
            );
            assert_eq!(
                content(&html, "property=\"og:image:height\""),
                "630",
                "{name}"
            );
            assert_eq!(
                content(&html, "property=\"og:image:alt\""),
                "Codewire",
                "{name}"
            );
            assert_eq!(content(&html, "property=\"og:type\""), "website", "{name}");
            assert_eq!(
                content(&html, "property=\"og:site_name\""),
                "Codewire",
                "{name}"
            );
            assert_eq!(
                content(&html, "name=\"twitter:card\""),
                "summary_large_image",
                "{name}"
            );
            assert_eq!(
                content(&html, "name=\"twitter:image\""),
                expected_image,
                "{name}"
            );
            assert_eq!(
                content(&html, "name=\"twitter:image:alt\""),
                "Codewire",
                "{name}"
            );
            assert!(
                html.contains(&format!(
                    "<link rel=\"apple-touch-icon\" sizes=\"180x180\" href=\"{}\">",
                    crate::assets::APPLE_TOUCH_ICON_PATH
                )),
                "{name} missing apple-touch-icon"
            );
        }
    }

    /// `/privacy` and `/terms` are whole public pages, the same for a visitor
    /// and for a browser with a session. Before these routes the organization
    /// catch-all `/{slug}` sent both to sign-in. They read no upstream, so the
    /// application runs here with its upstreams pointing nowhere.
    #[tokio::test]
    async fn privacy_and_terms_render_publicly_signed_in_and_out() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let nowhere = "http://upstream.invalid";
        let app = crate::app(crate::Config {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            runtime_mode: crate::RuntimeMode::CurrentThread,
            public_origin: "https://app.example.test".into(),
            api_origin: nowhere.parse().unwrap(),
            credential_origin: nowhere.parse().unwrap(),
            identity_origin_string: nowhere.into(),
            browser_api_origin: nowhere.into(),
            billing_origin: nowhere.parse().unwrap(),
            docs_root: Default::default(),
            confidential_storage_enabled: false,
            turnstile_site_key: String::new(),
            github_app_slug: String::new(),
            github_app_client_id: String::new(),
            support_email: None,
            updates_site: None,
            analytics: None,
        });
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        for (path, heading) in [
            ("/privacy", "Privacy policy"),
            ("/terms", "Terms of service"),
        ] {
            for session in [None, Some("codewire.session_token=synthetic")] {
                let mut request = client.get(format!("{origin}{path}"));
                if let Some(cookie) = session {
                    request = request.header(header::COOKIE, cookie);
                }
                let response = request.send().await.unwrap();
                let signed_in = session.is_some();
                assert_eq!(
                    response.status(),
                    StatusCode::OK,
                    "{path}, signed in: {signed_in}"
                );
                assert!(response.headers().get(header::LOCATION).is_none());
                assert!(
                    response.headers()[header::CONTENT_TYPE]
                        .to_str()
                        .unwrap()
                        .starts_with("text/html")
                );
                let body = response.text().await.unwrap();
                let id = &path[1..];
                assert!(body.contains(&format!("<h1 id=\"{id}-title\">{heading}</h1>")));
                assert!(body.contains("Product Engineering BV"));
                assert!(body.contains("mailto:hello@codewire.sh"));
                assert!(body.contains("John M. Keynesplein 4, 1066 EP Amsterdam, the Netherlands"));
                assert!(!body.contains("[OWNER"));
                // The footer links both pages and marks this one.
                assert!(body.contains(&format!("<a href=\"{path}\" aria-current=\"page\">")));
                assert!(body.contains("<nav aria-label=\"Legal\">"));
            }
        }

        let _ = stop.send(());
        server.await.unwrap();
    }
}

#[cfg(test)]
#[path = "updates_tests.rs"]
mod updates_tests;

#[cfg(test)]
#[path = "analytics_tests.rs"]
mod analytics_tests;
