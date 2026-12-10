//! The analytics tag (infra#2677): Umami's tracker, served from the
//! dashboard's own assets, counting page views and CTA clicks without
//! analytics cookies on every page, signed in or not. A deployment turns it on
//! with `CODEWIRE_ANALYTICS_ORIGIN` and `CODEWIRE_ANALYTICS_WEBSITE_ID`; with
//! neither, no page carries it, so a self-hosted deployment reports to no one.
//!
//! Signed-out public pages stay 100% cookie-free and anonymous. On uncached
//! signed-in pages, `authenticated_identity` records the account's immutable
//! user identifier for the request and the hook calls `umami.identify(user_id)`
//! (with no data object, and never an email or name) so signed-in product
//! analytics are associated with the account.
//!
//! A public page sends its path and title; every other page sends only its
//! route pattern, such as `/:slug/:environment_id/`, and a fixed title, so no
//! organization or Sandbox name or ID reaches analytics. No page sends its
//! query or fragment, and same-site referrers are dropped. Every secret a URL
//! carries (an invitation, a reset or verification token, a device code) is
//! in the query or the fragment, so no path holds one either;
//! `routes::analytics_tests` keeps every path parameter to names and IDs.

use std::sync::{Mutex, PoisonError};

use anyhow::{Context as _, bail};
use askama::Template as _;
use axum::{
    body::{Body, HttpBody as _},
    extract::{MatchedPath, Request, State},
    http::header,
    middleware::Next,
    response::Response,
};
use url::Url;

use crate::{
    response::{extend_analytics_csp, with_analytics_policy},
    state::AppState,
};

/// What the Umami tag needs: where it sends, the website it counts for, and the
/// one host it may send from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Umami {
    pub(crate) origin: String,
    pub(crate) website_id: String,
    pub(crate) domain: String,
}

/// Active web analytics tags: optional self-hosted Umami (all pages) and
/// optional Google Tag Manager container ID (public pages and `/docs` only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Analytics {
    pub(crate) umami: Option<Umami>,
    pub(crate) gtm_id: Option<String>,
}

#[derive(askama::Template)]
#[template(path = "analytics.html")]
struct AnalyticsTag<'a> {
    umami: Option<&'a Umami>,
    gtm_id: Option<&'a str>,
    /// The route pattern a page outside the public site sends in place of
    /// its address and title.
    route: Option<String>,
    /// The authenticated account's immutable identifier on uncached signed-in
    /// pages, passed to `umami.identify` by `analytics.js`.
    user_id: Option<String>,
}

tokio::task_local! {
    static AUTHENTICATED_USER: Mutex<Option<String>>;
}

/// Records the authenticated account's immutable identifier for the active
/// request so `tag_pages` can pass it to `umami.identify` on uncached
/// signed-in pages.
pub(crate) fn record_authenticated_user(user_id: &str) {
    if user_id.is_empty() {
        return;
    }
    // Outside `tag_pages` (for example unit tests or unconfigured deployments),
    // no task-local slot is bound and discarding the AccessError is expected.
    let _ = AUTHENTICATED_USER.try_with(|slot| {
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(user_id.to_owned());
    });
}

/// The public site's pages, whose path and title say nothing about an
/// account; the docs and the Go module page are under these prefixes.
const PUBLIC_PAGES: [&str; 5] = ["/", "/pricing", "/privacy", "/terms", "/updates"];
const PUBLIC_PREFIXES: [&str; 2] = ["/docs", "/sdk-go"];

/// What a page outside the public site sends for its address: its route
/// pattern with each parameter named, never filled in. A page no route
/// matched, such as a missing one, sends `/:unmatched`.
fn route_pattern(matched: Option<&str>) -> Option<String> {
    let Some(matched) = matched else {
        return Some("/:unmatched".to_owned());
    };
    if PUBLIC_PAGES.contains(&matched)
        || PUBLIC_PREFIXES
            .iter()
            .any(|prefix| matched.starts_with(prefix))
    {
        return None;
    }
    Some(
        matched
            .replace("{*", "*")
            .replace('{', ":")
            .replace('}', ""),
    )
}

const SELF_CONNECT: &str = "connect-src 'self'";
const SELF_SCRIPT: &str = "script-src 'self'";

/// Whether the matched route is a public marketing page or documentation page
/// eligible for Google Tag Manager. Sign-in, dashboard, settings, terminal and
/// admin routes stay strictly `script-src 'self'`.
fn is_gtm_page(matched: Option<&str>) -> bool {
    matched.is_some_and(|matched| {
        PUBLIC_PAGES.contains(&matched) || matched == "/docs" || matched.starts_with("/docs/")
    })
}

/// Tags every whole HTML page the dashboard serves, the docs included, where
/// analytics are configured. Umami tags every eligible page and extends only
/// `connect-src`; GTM tags only public marketing pages and `/docs` and extends
/// `script-src`, `connect-src` and `img-src` (without `'unsafe-inline'`). An
/// htmx fragment, a response that isn't HTML, a page whose policy doesn't
/// already allow its own scripts and connections, and a page streamed as it
/// is made (its size isn't known), which reading whole would hold back, are
/// served as they are.
pub(crate) async fn tag_pages(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let fragment = request.headers().contains_key("hx-request");
    let matched = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str);
    let route = route_pattern(matched);
    let gtm_eligible = is_gtm_page(matched);
    let track_umami = state
        .analytics
        .as_ref()
        .is_some_and(|analytics| analytics.umami.is_some())
        && !fragment;
    let (response, user_id) = if track_umami && route.is_some() {
        AUTHENTICATED_USER
            .scope(Mutex::new(None), async {
                let response = next.run(request).await;
                let user_id = AUTHENTICATED_USER
                    .with(|slot| slot.lock().unwrap_or_else(PoisonError::into_inner).take());
                (response, user_id)
            })
            .await
    } else {
        (next.run(request).await, None)
    };
    let Some(analytics) = state.analytics.as_ref().filter(|_| !fragment) else {
        return response;
    };
    let umami = analytics.umami.as_ref();
    let gtm_id = analytics.gtm_id.as_deref().filter(|_| gtm_eligible);
    if umami.is_none() && gtm_id.is_none() {
        return response;
    }
    if !taggable(&response) || response.body().size_hint().exact().is_none() {
        return response;
    }
    // Never embed a user identifier in a publicly cacheable response.
    let user_id = user_id.filter(|_| umami.is_some() && !is_publicly_cacheable(&response));
    let (mut parts, body) = response.into_parts();
    // Every HTML page is rendered whole in memory before it is sent, so
    // reading it back holds nothing new.
    let Ok(body) = axum::body::to_bytes(body, usize::MAX).await else {
        return axum::response::IntoResponse::into_response(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        );
    };
    match tag_page(&body, umami, gtm_id, route, user_id) {
        Some(page) => {
            parts.headers.remove(header::CONTENT_LENGTH);
            let status = parts.status;
            with_analytics_policy(
                Response::from_parts(parts, Body::from(page)),
                status,
                umami.map(|umami| umami.origin.as_str()),
                gtm_id.is_some(),
            )
        }
        None => Response::from_parts(parts, Body::from(body)),
    }
}

fn is_publicly_cacheable(response: &Response) -> bool {
    response
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|directive| directive.trim().eq_ignore_ascii_case("public"))
        })
}

/// Whether `response` is HTML under a policy that already allows the page's
/// own scripts and connections.
fn taggable(response: &Response) -> bool {
    let header = |name| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
    };
    let policy = header(header::CONTENT_SECURITY_POLICY);
    header(header::CONTENT_TYPE).starts_with("text/html")
        && policy.contains(SELF_CONNECT)
        && policy.contains("script-src 'self'")
}

/// `body` with the active analytics tags at the end of its head. A page that
/// also states its policy in a meta tag, as each docs page does, has that
/// policy enforced beside the header, so it gains the same origins; one whose
/// meta policy doesn't hold the expected `'self'` directives, such as a docs
/// redirect, is served as built.
fn tag_page(
    body: &[u8],
    umami: Option<&Umami>,
    gtm_id: Option<&str>,
    route: Option<String>,
    user_id: Option<String>,
) -> Option<String> {
    let page = std::str::from_utf8(body).ok()?;
    let (head, rest) = page.split_once("</head>")?;
    let head = if head.contains(r#"http-equiv="Content-Security-Policy""#) {
        if head.matches(SELF_CONNECT).count() != 1
            || (gtm_id.is_some() && head.matches(SELF_SCRIPT).count() != 1)
        {
            return None;
        }
        extend_analytics_csp(head, umami.map(|u| u.origin.as_str()), gtm_id.is_some())
    } else {
        head.to_owned()
    };
    let tag = AnalyticsTag {
        umami,
        gtm_id,
        route,
        user_id,
    }
    .render()
    .ok()?;
    let tag = crate::assets::versioned(&tag).unwrap_or(tag);
    Some(format!("{head}{tag}\n</head>{rest}"))
}

/// Parses Umami (`CODEWIRE_ANALYTICS_ORIGIN` + `CODEWIRE_ANALYTICS_WEBSITE_ID`,
/// set together or not at all) and optional Google Tag Manager
/// (`CODEWIRE_GTM_ID`). When none are set, returns `Ok(None)`.
pub(crate) fn parse(
    origin: Option<String>,
    website_id: Option<String>,
    gtm_id: Option<String>,
    public_origin: &str,
) -> anyhow::Result<Option<Analytics>> {
    let umami = match (origin, website_id) {
        (None, None) => None,
        (Some(origin), Some(website_id)) => {
            let (_, origin) = crate::config::parse_origin("CODEWIRE_ANALYTICS_ORIGIN", origin)?;
            if !origin.starts_with("https://") {
                bail!("CODEWIRE_ANALYTICS_ORIGIN must be an https:// origin");
            }
            let website_id = website_id.trim().to_ascii_lowercase();
            if !is_uuid(&website_id) {
                bail!("CODEWIRE_ANALYTICS_WEBSITE_ID must be an Umami website ID, a UUID");
            }
            let domain = Url::parse(public_origin)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned))
                .context("CODEWIRE_PUBLIC_ORIGIN has no host for the analytics tag")?;
            Some(Umami {
                origin,
                website_id,
                domain,
            })
        }
        _ => bail!(
            "CODEWIRE_ANALYTICS_ORIGIN and CODEWIRE_ANALYTICS_WEBSITE_ID are set together or not at all"
        ),
    };
    let gtm_id = match gtm_id {
        None => None,
        Some(value) => {
            let value = value.trim().to_owned();
            if !is_gtm_id(&value) {
                bail!("CODEWIRE_GTM_ID must be a Google Tag Manager container ID (GTM-...)");
            }
            Some(value)
        }
    };
    if umami.is_none() && gtm_id.is_none() {
        return Ok(None);
    }
    Ok(Some(Analytics { umami, gtm_id }))
}

fn is_gtm_id(value: &str) -> bool {
    value.strip_prefix("GTM-").is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix.len() <= 32
            && suffix
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    })
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.char_indices().all(|(index, c)| match index {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "00000000-0000-4000-8000-0000000000aa";

    #[test]
    fn both_values_or_neither() {
        assert_eq!(
            parse(None, None, None, "https://codewire.test").unwrap(),
            None
        );
        assert!(
            parse(
                Some("https://umami.test".into()),
                None,
                None,
                "https://codewire.test"
            )
            .is_err()
        );
        assert!(parse(None, Some(ID.into()), None, "https://codewire.test").is_err());
        assert_eq!(
            parse(
                Some("https://umami.test/".into()),
                Some(ID.to_ascii_uppercase()),
                None,
                "https://codewire.test"
            )
            .unwrap(),
            Some(Analytics {
                umami: Some(Umami {
                    origin: "https://umami.test".into(),
                    website_id: ID.into(),
                    domain: "codewire.test".into(),
                }),
                gtm_id: None,
            })
        );
    }

    #[test]
    fn gtm_container_id_validation() {
        assert_eq!(
            parse(
                None,
                None,
                Some(" GTM-P9D3X6XG ".into()),
                "https://codewire.test"
            )
            .unwrap(),
            Some(Analytics {
                umami: None,
                gtm_id: Some("GTM-P9D3X6XG".into()),
            })
        );
        for invalid in [
            "",
            "GTM-",
            "gtm-p9d3x6xg",
            "G-P9D3X6XG",
            "GTM-P9D3X6XG&x=1",
            "GTM-\"><script>",
            "GTM-123456789012345678901234567890123",
        ] {
            assert!(
                parse(None, None, Some(invalid.into()), "https://codewire.test").is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn gtm_applies_only_to_public_pages_and_docs() {
        for allowed in [
            "/",
            "/pricing",
            "/privacy",
            "/terms",
            "/updates",
            "/docs",
            "/docs/{*path}",
        ] {
            assert!(is_gtm_page(Some(allowed)), "{allowed}");
        }
        for denied in [
            "/sdk-go/{*package}",
            "/login",
            "/signup",
            "/settings/",
            "/dashboard/",
            "/{slug}/{environment_id}/",
            "/admin/",
        ] {
            assert!(!is_gtm_page(Some(denied)), "{denied}");
        }
        assert!(!is_gtm_page(None));
    }

    /// A public page keeps its address; every other page names only its
    /// kind, with each parameter named and never filled in.
    #[test]
    fn a_page_outside_the_public_site_sends_only_its_route_pattern() {
        for public in [
            "/",
            "/pricing",
            "/privacy",
            "/terms",
            "/updates",
            "/docs",
            "/docs/{*path}",
            "/sdk-go/{*package}",
        ] {
            assert_eq!(route_pattern(Some(public)), None, "{public}");
        }
        for (matched, sent) in [
            ("/login", "/login"),
            ("/settings/", "/settings/"),
            ("/{slug}", "/:slug"),
            ("/{slug}/{environment_id}/", "/:slug/:environment_id/"),
            ("/{slug}/secrets/{bucket}/", "/:slug/secrets/:bucket/"),
            ("/terminal/{*rest}", "/terminal/*rest"),
        ] {
            assert_eq!(route_pattern(Some(matched)).as_deref(), Some(sent));
        }
        assert_eq!(route_pattern(None).as_deref(), Some("/:unmatched"));
    }

    #[test]
    fn only_an_https_origin_and_a_uuid() {
        for origin in ["http://umami.test", "https://umami.test/path", "umami.test"] {
            assert!(
                parse(
                    Some(origin.into()),
                    Some(ID.into()),
                    None,
                    "https://codewire.test"
                )
                .is_err(),
                "{origin}"
            );
        }
        for id in [
            "",
            "00000000",
            "00000000-0000-4000-8000-0000000000ag",
            "\"><script>",
        ] {
            assert!(
                parse(
                    Some("https://umami.test".into()),
                    Some(id.into()),
                    None,
                    "https://codewire.test"
                )
                .is_err(),
                "{id}"
            );
        }
    }
}
