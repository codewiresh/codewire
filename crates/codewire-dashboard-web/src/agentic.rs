//! Machine-readable web discovery, Markdown content negotiation, XML sitemap,
//! robots.txt, and agent-friendly 404 responses for `codewire.sh`.

mod mcp_card;
mod openapi;

use std::path::Path;

use axum::{
    Router,
    extract::{OriginalUri, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use serde_json::json;

use crate::state::AppState;

const STATIC_LASTMOD: &str = "2026-12-21";
const NOT_FOUND_HTML_CSP: &str = "default-src 'self'; base-uri 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; object-src 'none'; script-src 'self'; style-src 'self'";

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/openapi.json", get(openapi_json))
        .route("/.well-known/api-catalog", get(api_catalog))
        .route("/.well-known/mcp/server-card.json", get(mcp_server_card))
        .route(
            "/cli",
            get(|| async { Redirect::permanent("/docs/reference/cli") }),
        )
        .route(
            "/sdk",
            get(|| async { Redirect::permanent("/docs/reference/sdks") }),
        )
        .route(
            "/sdks",
            get(|| async { Redirect::permanent("/docs/reference/sdks") }),
        )
        .route("/sitemap.xml", get(sitemap_xml))
        .route("/robots.txt", get(robots_txt))
}

async fn openapi_json(State(state): State<AppState>) -> Response {
    let body = serde_json::to_vec_pretty(&openapi::document(&state.public_origin))
        .expect("static OpenAPI document serializes");
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                codewire_server_core::http::API_VERSION_HEADER,
                codewire_server_core::http::CURRENT_API_VERSION,
            ),
            (
                codewire_server_core::rate_limit::RATELIMIT_POLICY_HEADER,
                codewire_server_core::rate_limit::DEFAULT_API_RATELIMIT_POLICY,
            ),
            (
                codewire_server_core::rate_limit::RATELIMIT_HEADER,
                codewire_server_core::rate_limit::DEFAULT_API_RATELIMIT,
            ),
        ],
        body,
    )
        .into_response()
}

async fn mcp_server_card(State(state): State<AppState>) -> Response {
    let body = serde_json::to_vec_pretty(&mcp_card::document(&state.public_origin))
        .expect("static MCP server card serializes");
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                codewire_server_core::http::API_VERSION_HEADER,
                codewire_server_core::http::CURRENT_API_VERSION,
            ),
            (
                codewire_server_core::rate_limit::RATELIMIT_POLICY_HEADER,
                codewire_server_core::rate_limit::DEFAULT_API_RATELIMIT_POLICY,
            ),
            (
                codewire_server_core::rate_limit::RATELIMIT_HEADER,
                codewire_server_core::rate_limit::DEFAULT_API_RATELIMIT,
            ),
        ],
        body,
    )
        .into_response()
}

async fn api_catalog(State(state): State<AppState>) -> Response {
    let origin = state.public_origin.trim_end_matches('/');
    let catalog = json!({
        "linkset": [
            {
                "anchor": origin,
                "service-desc": [
                    {
                        "href": format!("{origin}/openapi.json"),
                        "type": "application/json"
                    },
                    {
                        "href": format!("{origin}/.well-known/mcp/server-card.json"),
                        "type": "application/json"
                    }
                ],
                "service-doc": [
                    {
                        "href": format!("{origin}/docs"),
                        "type": "text/html"
                    },
                    {
                        "href": format!("{origin}/llms.txt"),
                        "type": "text/plain"
                    },
                    {
                        "href": format!("{origin}/docs/reference/mcp"),
                        "type": "text/html"
                    },
                    {
                        "href": format!("{origin}/docs/reference/cli"),
                        "type": "text/html"
                    },
                    {
                        "href": format!("{origin}/docs/reference/sdks"),
                        "type": "text/html"
                    }
                ],
                "status": [
                    {
                        "href": format!("{origin}/healthz"),
                        "type": "text/plain"
                    }
                ]
            }
        ]
    });
    let body = serde_json::to_vec_pretty(&catalog).expect("static API catalog serializes");
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/linkset+json; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                codewire_server_core::http::API_VERSION_HEADER,
                codewire_server_core::http::CURRENT_API_VERSION,
            ),
            (
                codewire_server_core::rate_limit::RATELIMIT_POLICY_HEADER,
                codewire_server_core::rate_limit::DEFAULT_API_RATELIMIT_POLICY,
            ),
            (
                codewire_server_core::rate_limit::RATELIMIT_HEADER,
                codewire_server_core::rate_limit::DEFAULT_API_RATELIMIT,
            ),
        ],
        body,
    )
        .into_response()
}

async fn sitemap_xml(State(state): State<AppState>) -> Response {
    let origin = state.public_origin.trim_end_matches('/');
    let docs_sitemap = load_docs_sitemap(&state).await;
    let body = build_sitemap_xml(origin, docs_sitemap.as_deref());
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/xml; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        body,
    )
        .into_response()
}

async fn robots_txt(State(state): State<AppState>) -> Response {
    let origin = state.public_origin.trim_end_matches('/');
    let body = format!(
        "User-agent: *\nAllow: /\nDisallow: /admin/\nDisallow: /dashboard/\nDisallow: /onboarding/\n\nSitemap: {origin}/sitemap.xml\n"
    );
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=3600"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        body,
    )
        .into_response()
}

async fn load_docs_sitemap(state: &AppState) -> Option<String> {
    if state.docs_root.as_os_str().is_empty() {
        return None;
    }
    let path = state.docs_root.join("sitemap.xml");
    if state.inline_docs_io {
        read_sitemap_inline(&state.docs_root, &path)
    } else {
        read_sitemap_async(&state.docs_root, &path).await
    }
}

fn read_sitemap_inline(root: &Path, path: &Path) -> Option<String> {
    let root = std::fs::canonicalize(root).ok()?;
    let target = std::fs::canonicalize(path).ok()?;
    if !target.starts_with(&root) {
        return None;
    }
    std::fs::read_to_string(target).ok()
}

async fn read_sitemap_async(root: &Path, path: &Path) -> Option<String> {
    let root = tokio::fs::canonicalize(root).await.ok()?;
    let target = tokio::fs::canonicalize(path).await.ok()?;
    if !target.starts_with(&root) {
        return None;
    }
    tokio::fs::read_to_string(target).await.ok()
}

fn build_sitemap_xml(origin: &str, docs_sitemap: Option<&str>) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
    );
    let root_paths = [
        "/", "/pricing", "/about", "/contact", "/privacy", "/terms", "/updates",
    ];
    for path in root_paths {
        let loc = if path == "/" {
            format!("{origin}/")
        } else {
            format!("{origin}{path}")
        };
        xml.push_str("  <url>\n    <loc>");
        xml.push_str(&escape_xml(&loc));
        xml.push_str("</loc>\n    <lastmod>");
        xml.push_str(STATIC_LASTMOD);
        xml.push_str("</lastmod>\n  </url>\n");
    }

    if let Some(docs_xml) = docs_sitemap {
        for (loc, lastmod) in parse_docs_sitemap_entries(docs_xml) {
            let normalized_loc = if let Some(rest) = loc.strip_prefix("https://codewire.sh") {
                format!("{origin}{rest}")
            } else {
                loc
            };
            xml.push_str("  <url>\n    <loc>");
            xml.push_str(&escape_xml(&normalized_loc));
            xml.push_str("</loc>\n    <lastmod>");
            xml.push_str(&escape_xml(lastmod.as_deref().unwrap_or(STATIC_LASTMOD)));
            xml.push_str("</lastmod>\n  </url>\n");
        }
    } else {
        // Fallback when docs are not mounted on disk (e.g. unit tests): still
        // include key documentation entry points with valid lastmod dates.
        for path in [
            "/docs",
            "/docs/quickstart",
            "/docs/install",
            "/docs/reference/cli",
            "/docs/reference/sdks",
            "/docs/reference/mcp",
            "/docs/reference/for-agents",
        ] {
            xml.push_str("  <url>\n    <loc>");
            xml.push_str(&escape_xml(&format!("{origin}{path}")));
            xml.push_str("</loc>\n    <lastmod>");
            xml.push_str(STATIC_LASTMOD);
            xml.push_str("</lastmod>\n  </url>\n");
        }
    }

    xml.push_str("</urlset>\n");
    xml
}

fn parse_docs_sitemap_entries(xml: &str) -> Vec<(String, Option<String>)> {
    let mut entries = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<url>") {
        rest = &rest[start + 5..];
        let Some(end) = rest.find("</url>") else {
            break;
        };
        let block = &rest[..end];
        rest = &rest[end + 6..];
        if let Some(loc) = extract_xml_tag(block, "loc") {
            let lastmod = extract_xml_tag(block, "lastmod");
            entries.push((loc, lastmod));
        }
    }
    entries
}

fn extract_xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    let value = block[start..end].trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn escape_xml(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Returns `true` when the client's `Accept` header explicitly prefers
/// `text/markdown` over `text/html` (per RFC 9110 quality weights).
pub(crate) fn prefers_markdown(headers: &HeaderMap) -> bool {
    let md_q = accept_quality(headers, "text/markdown");
    if md_q <= 0.0 {
        return false;
    }
    let html_q = accept_quality(headers, "text/html");
    md_q > html_q
}

/// Returns `true` when the client's `Accept` header explicitly prefers
/// `application/json` over `text/html` and `text/markdown`.
pub(crate) fn prefers_json(headers: &HeaderMap) -> bool {
    let json_q = accept_quality(headers, "application/json");
    if json_q <= 0.0 {
        return false;
    }
    let html_q = accept_quality(headers, "text/html");
    let md_q = accept_quality(headers, "text/markdown");
    json_q > html_q && json_q >= md_q
}

fn accept_quality(headers: &HeaderMap, media_type: &str) -> f32 {
    let mut best = 0.0_f32;
    for value in headers.get_all(header::ACCEPT) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for item in raw.split(',') {
            let mut parts = item.split(';');
            let Some(range) = parts.next() else {
                continue;
            };
            if !range.trim().eq_ignore_ascii_case(media_type) {
                continue;
            }
            let mut weight = 1.0_f32;
            for param in parts {
                if let Some(q) = param.trim().strip_prefix("q=")
                    && let Ok(parsed) = q.trim().parse::<f32>()
                {
                    weight = parsed.clamp(0.0, 1.0);
                }
            }
            if weight > best {
                best = weight;
            }
        }
    }
    best
}

/// Appends `Accept` to the response `Vary` header without clobbering existing
/// `Vary` values (such as `Accept-Encoding`).
pub(crate) fn ensure_vary_accept(mut response: Response) -> Response {
    let already = response
        .headers()
        .get_all(header::VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("accept"));
    if !already {
        response
            .headers_mut()
            .append(header::VARY, HeaderValue::from_static("Accept"));
    }
    response
}

pub(crate) fn markdown_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/markdown; charset=utf-8"),
            ),
            (header::VARY, HeaderValue::from_static("Accept")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, private"),
            ),
        ],
        body,
    )
        .into_response()
}

pub(crate) fn home_markdown(public_origin: &str) -> String {
    let origin = public_origin.trim_end_matches('/');
    format!(
        "# Codewire\n\n\
> Fast, secure sandboxes for AI agents. Run any coding agent in an isolated microVM — locally on your machine or in the cloud — using the same CLI, SDKs, and hosted MCP server.\n\n\
## Quickstart\n\n\
Install the `cw` CLI (Linux, macOS, Windows):\n\n\
```sh\n\
curl -fsSL https://get.codewire.sh | sh\n\
```\n\n\
Or via Homebrew:\n\n\
```sh\n\
brew trust codewiresh/codewire\n\
brew install codewiresh/codewire/codewire\n\
```\n\n\
Create an isolated sandbox and run an agent:\n\n\
```sh\n\
cw create --name api --repo github.com/acme/api\n\
cw run claude --in api -- \"add idempotency keys & run docker tests\"\n\
cw ports api --publish 3000 --label web\n\
```\n\n\
## Core Capabilities\n\n\
- **Isolated Linux VMs:** Every sandbox runs its own Linux kernel with systemd, Docker, sub-second creation, 2 ms memory resume, and live VM forking.\n\
- **Built-in 1080p desktop:** Open a 1920x1080 Linux desktop with Chromium and DevTools in your browser or via `cw desktop`.\n\
- **Local, your own servers, or cloud:** Run free local VMs (`cw create --local`), connect your own Linux servers or Macs (`cw host enroll`), or run in Codewire Cloud with the same CLI and `codewire.yaml`.\n\
- **Credential proxy:** Provider tokens and API keys stay outside sandboxes; Codewire injects them at the proxy boundary.\n\
- **Egress policies:** Allowlist-based outbound network rules enforced per sandbox.\n\
- **Agent Mesh:** Private encrypted messaging between sandboxes on your laptop, servers, and cloud.\n\
- **Supported agents & Amp Orbs:** Claude Code, Codex, Cursor, Kimi, Pi (`pi-durable`), Gemini CLI, and self-hosted Amp Orbs.\n\
- **Open source:** Licensed under AGPL-3.0 / MIT.\n\n\
## Self-Serve Free Tier & Cloud Credit\n\n\
- **Local VMs ($0 forever, no account):** Run isolated microVMs locally on Linux or Apple Silicon macOS with `cw create --local`.\n\
- **Cloud free credit (no card required up front):** Self-serve sign-up at {origin}/signup includes **$3 free compute credit** and active Pay-as-you-go billing immediately, plus **$20 bonus compute credit** when adding a payment card. Stopped sandboxes cost $0.\n\
- **Self-serve API keys:** Create scoped `cw_...` API keys via `cw api-keys create`, the dashboard, or `POST /codewire.v1.ApiKeyService/CreateApiKey`.\n\n\
## Developer & Agent Resources\n\n\
- [Documentation & API]({origin}/docs)\n\
- [LLM Documentation Index (llms.txt)]({origin}/llms.txt)\n\
- [Full Documentation Markdown (llms-full.txt)]({origin}/llms-full.txt)\n\
- [OpenAPI 3.1 Specification]({origin}/openapi.json)\n\
- [RFC 9727 API Catalog]({origin}/.well-known/api-catalog)\n\
- [Hosted MCP Server Guide]({origin}/docs/reference/mcp) (endpoint: `{origin}/mcp`, server card: `{origin}/.well-known/mcp/server-card.json`)\n\
- [Codewire CLI Reference]({origin}/docs/reference/cli) (also `{origin}/cli`; Homebrew tap `codewiresh/codewire`, Nix `github:codewiresh/codewire`, shell installer `https://get.codewire.sh`, [GitHub Releases](https://github.com/codewiresh/codewire/releases))\n\
- [Codewire SDKs]({origin}/docs/reference/sdks) (also `{origin}/sdk`; npm `@codewire/sdk`, PyPI `codewire`, Go `codewire.sh/sdk-go`, Rust `codewire`)\n\
- [XML Sitemap]({origin}/sitemap.xml)\n\
- [GitHub Organization](https://github.com/codewiresh)\n\
- [Source Repository](https://github.com/codewiresh/codewire)\n\n\
## Company & Trust\n\n\
- [Pricing]({origin}/pricing)\n\
- [About Codewire]({origin}/about)\n\
- [Contact]({origin}/contact)\n\
- [Privacy Policy]({origin}/privacy)\n\
- [Terms of Service]({origin}/terms)\n\
- [Product Updates]({origin}/updates)\n"
    )
}

pub(crate) fn about_markdown(public_origin: &str) -> String {
    let origin = public_origin.trim_end_matches('/');
    format!(
        "# About Codewire\n\n\
Codewire builds fast, hardware-isolated microVM sandboxes for AI coding agents and software teams. Every sandbox runs inside its own KVM virtual machine with a dedicated Linux kernel, keeping untrusted agent execution separate from your laptop, your CI runners, and your production credentials.\n\n\
## Open-source foundation\n\n\
Codewire is built as a lasting open-source project under the GNU Affero General Public License v3.0 (AGPL-3.0-only) for the platform and MIT / Apache-2.0 for client libraries. The source code is mirrored publicly at [github.com/codewiresh/codewire](https://github.com/codewiresh/codewire) under the [codewiresh](https://github.com/codewiresh) GitHub organization.\n\n\
## Architecture & security\n\n\
- **Local and cloud parity:** Run the same `cw` CLI and `codewire.yaml` locally on Linux or macOS (`cw create --local`) or in Codewire's hosted cloud.\n\
- **Credential boundary:** Provider credentials stay outside the sandbox and are mediated by Codewire's credential proxy rather than placed in guest environment variables.\n\
- **Egress controls:** Per-sandbox allowlist policies govern outbound connections.\n\n\
## Operator\n\n\
Codewire is operated by **Product Engineering BV**, John M. Keynesplein 4, 1066 EP Amsterdam, the Netherlands.\n\n\
- Website: {origin}/\n\
- Documentation: {origin}/docs\n\
- Contact: {origin}/contact (`hello@codewire.sh`)\n\
- Privacy Policy: {origin}/privacy\n\
- Terms of Service: {origin}/terms\n"
    )
}

pub(crate) fn contact_markdown(public_origin: &str) -> String {
    let origin = public_origin.trim_end_matches('/');
    format!(
        "# Contact Codewire\n\n\
Get in touch with the Codewire team for product questions, enterprise deployments, security reports, or privacy requests.\n\n\
## Support & general inquiries\n\n\
- **Email:** [hello@codewire.sh](mailto:hello@codewire.sh)\n\
- **Book a demo:** [Schedule a live walkthrough](https://cal.com/noel-jackson-m0boi4/codewire-demo)\n\
- **CLI feedback:** Run `cw feedback` from any terminal where `cw` is installed.\n\n\
## Open source & issue tracking\n\n\
- **GitHub organization:** [github.com/codewiresh](https://github.com/codewiresh)\n\
- **Repository & issues:** [github.com/codewiresh/codewire](https://github.com/codewiresh/codewire)\n\n\
## Security disclosures\n\n\
Report suspected security vulnerabilities privately to [hello@codewire.sh](mailto:hello@codewire.sh) or through [GitHub Security Advisories](https://github.com/codewiresh/codewire/security). See [Security documentation]({origin}/docs/reference/security) for details.\n\n\
## Legal entity & mailing address\n\n\
Product Engineering BV  \n\
John M. Keynesplein 4  \n\
1066 EP Amsterdam  \n\
The Netherlands\n\n\
- [About]({origin}/about) · [Documentation]({origin}/docs) · [Privacy]({origin}/privacy) · [Terms]({origin}/terms)\n"
    )
}

pub(crate) fn pricing_markdown(public_origin: &str) -> String {
    let origin = public_origin.trim_end_matches('/');
    format!(
        "# Codewire Pricing\n\n\
Run isolated Linux microVMs for AI coding agents locally for free or in Codewire Cloud with self-serve per-second billing.\n\n\
## Free Local VMs ($0 forever)\n\n\
- No account or credit card required.\n\
- Run isolated KVM microVMs on Linux or Apple Silicon macOS with `cw create --local`.\n\
- Includes credential proxy, egress allowlists, live folder mounts, and all supported coding agents.\n\n\
## Cloud Pay-as-you-go (Self-Serve)\n\n\
- **$3 free signup credit** with no credit card required up front — new organizations start on active Pay-as-you-go immediately after sign-up at {origin}/signup.\n\
- **$20 bonus compute credit** when you add a payment card.\n\
- **Per-second billing while running, $0 while stopped/idle.**\n\
- **Self-serve API keys:** Create scoped `cw_...` API keys via `cw api-keys create`, the dashboard, or `POST /codewire.v1.ApiKeyService/CreateApiKey`.\n\n\
## Links\n\n\
- [Sign up]({origin}/signup)\n\
- [Usage & billing documentation]({origin}/docs/organizations/usage)\n\
- [API keys documentation]({origin}/docs/organizations/api-keys)\n\
- [OpenAPI 3.1 Specification]({origin}/openapi.json)\n"
    )
}

/// Returns `true` when `path` targets an API namespace that must always return
/// structured JSON errors rather than HTML pages.
fn is_api_path(path: &str) -> bool {
    path == "/api"
        || path.starts_with("/api/")
        || path == "/v1"
        || path.starts_with("/v1/")
        || path == "/v2"
        || path.starts_with("/v2/")
        || path.starts_with("/codewire.")
}

/// Fallback 404 handler for unmatched routes. Preserves HTTP 404 while
/// negotiating `text/markdown`, `application/json`, or `text/html` with
/// `Vary: Accept`.
pub(crate) async fn not_found(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    not_found_response(&state.public_origin, uri.path(), &headers)
}

pub(crate) fn not_found_response(public_origin: &str, path: &str, headers: &HeaderMap) -> Response {
    let origin = public_origin.trim_end_matches('/');
    let safe_path: String = path
        .chars()
        .filter(|ch| !ch.is_control() && *ch != '`')
        .take(200)
        .collect();

    if is_api_path(path) || prefers_json(headers) {
        let body = serde_json::to_vec(&json!({
            "code": "not_found",
            "message": format!("No resource was found at {safe_path}."),
            "hint": format!("See {origin}/openapi.json, {origin}/docs, or {origin}/llms.txt for available endpoints and documentation.")
        }))
        .expect("static JSON error serializes");
        return (
            StatusCode::NOT_FOUND,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                ),
                (header::VARY, HeaderValue::from_static("Accept")),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                ),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("no-store, private"),
                ),
                (
                    codewire_server_core::http::API_VERSION_HEADER,
                    codewire_server_core::http::CURRENT_API_VERSION,
                ),
                (
                    codewire_server_core::rate_limit::RATELIMIT_POLICY_HEADER,
                    codewire_server_core::rate_limit::DEFAULT_API_RATELIMIT_POLICY,
                ),
                (
                    codewire_server_core::rate_limit::RATELIMIT_HEADER,
                    codewire_server_core::rate_limit::DEFAULT_API_RATELIMIT,
                ),
            ],
            body,
        )
            .into_response();
    }

    if prefers_markdown(headers) {
        let body = format!(
            "# 404 Not Found\n\n\
The requested path `{safe_path}` does not exist on Codewire.\n\n\
## Helpful links\n\n\
- [Codewire Home]({origin}/)\n\
- [Documentation]({origin}/docs)\n\
- [LLM Documentation Index (llms.txt)]({origin}/llms.txt)\n\
- [XML Sitemap]({origin}/sitemap.xml)\n\
- [OpenAPI Specification]({origin}/openapi.json)\n\
- [API Catalog]({origin}/.well-known/api-catalog)\n"
        );
        return markdown_response(StatusCode::NOT_FOUND, body);
    }

    let escaped_path = escape_xml(&safe_path);
    let escaped_origin = escape_xml(origin);
    let html = format!(
        "<!doctype html>\n\
<html lang=\"en\">\n\
<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<title>404 Not Found — Codewire</title>\n\
<link rel=\"icon\" href=\"/assets/codewire/brand-icon-v1.svg\" type=\"image/svg+xml\">\n\
</head>\n\
<body>\n\
<main>\n\
<h1>Page not found</h1>\n\
<p>No page exists at <code>{escaped_path}</code>.</p>\n\
<ul>\n\
<li><a href=\"{escaped_origin}/\">Codewire home</a></li>\n\
<li><a href=\"{escaped_origin}/docs\">Documentation</a></li>\n\
<li><a href=\"{escaped_origin}/llms.txt\">LLM documentation index (llms.txt)</a></li>\n\
<li><a href=\"{escaped_origin}/sitemap.xml\">XML Sitemap</a></li>\n\
<li><a href=\"{escaped_origin}/openapi.json\">OpenAPI specification</a></li>\n\
</ul>\n\
</main>\n\
</body>\n\
</html>\n"
    );
    (
        StatusCode::NOT_FOUND,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::VARY, HeaderValue::from_static("Accept")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(NOT_FOUND_HTML_CSP),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, private"),
            ),
        ],
        html,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accept(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, HeaderValue::from_str(value).unwrap());
        headers
    }

    #[test]
    fn accept_header_negotiation_respects_q_values() {
        assert!(prefers_markdown(&accept("text/markdown")));
        assert!(prefers_markdown(&accept("text/markdown, */*;q=0.8")));
        assert!(prefers_markdown(&accept("text/markdown, text/html;q=0.9")));
        assert!(!prefers_markdown(&accept("text/html, text/markdown")));
        assert!(!prefers_markdown(&accept(
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        )));
        assert!(!prefers_markdown(&accept("*/*")));
        assert!(!prefers_markdown(&HeaderMap::new()));
        assert!(!prefers_markdown(&accept("text/markdown;q=0")));

        assert!(prefers_json(&accept("application/json")));
        assert!(prefers_json(&accept("application/json, text/html;q=0.5")));
        assert!(!prefers_json(&accept("text/html, application/json")));
        assert!(!prefers_json(&accept("text/markdown")));
    }

    #[test]
    fn openapi_spec_has_unique_operation_ids_and_typed_schemas() {
        let doc = openapi::document("https://codewire.sh");
        assert_eq!(doc["openapi"], "3.1.0");
        assert_eq!(doc["servers"][0]["url"], "https://codewire.sh");
        let paths = doc["paths"].as_object().unwrap();
        assert!(paths.len() >= 15);
        let mut seen = std::collections::HashSet::new();
        for (path, item) in paths {
            for (method, op) in item.as_object().unwrap() {
                let op_id = op["operationId"]
                    .as_str()
                    .unwrap_or_else(|| panic!("missing operationId on {method} {path}"));
                assert!(
                    seen.insert(op_id.to_owned()),
                    "duplicate operationId {op_id}"
                );
                assert!(
                    op["description"].as_str().is_some_and(|d| d.len() >= 20),
                    "missing description on {op_id}"
                );
            }
        }
        let err = &doc["components"]["schemas"]["ErrorResponse"]["properties"];
        assert!(err.get("code").is_some());
        assert!(err.get("message").is_some());
        assert!(err.get("hint").is_some());
    }

    #[test]
    fn sitemap_merges_docs_entries_with_lastmod() {
        let docs_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://codewire.sh/docs</loc>
    <lastmod>2026-12-10</lastmod>
  </url>
  <url>
    <loc>https://codewire.sh/docs/reference/mcp</loc>
    <lastmod>2026-12-17</lastmod>
  </url>
</urlset>"#;
        let xml = build_sitemap_xml("https://codewire.sh", Some(docs_xml));
        assert!(xml.contains("<loc>https://codewire.sh/</loc>"));
        assert!(xml.contains("<loc>https://codewire.sh/about</loc>"));
        assert!(xml.contains("<loc>https://codewire.sh/contact</loc>"));
        assert!(xml.contains("<loc>https://codewire.sh/docs</loc>"));
        assert!(xml.contains("<lastmod>2026-12-10</lastmod>"));
        assert!(xml.contains("<loc>https://codewire.sh/docs/reference/mcp</loc>"));
    }

    async fn spawn_test_app() -> (String, tokio::task::JoinHandle<()>) {
        let app = crate::app(crate::test_support::unreachable_config());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (origin, server)
    }

    fn test_client() -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn homepage_negotiates_markdown_and_preserves_html_with_vary_accept() {
        let (origin, server) = spawn_test_app().await;
        let client = test_client();

        let md = client
            .get(format!("{origin}/"))
            .header(header::ACCEPT, "text/markdown")
            .send()
            .await
            .unwrap();
        assert_eq!(md.status(), StatusCode::OK);
        assert!(
            md.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/markdown")
        );
        assert!(
            md.headers().get_all(header::VARY).iter().any(|v| v
                .to_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("accept"))
        );
        let md_body = md.text().await.unwrap();
        assert!(md_body.contains("# Codewire"));
        assert!(md_body.contains("/openapi.json"));
        assert!(md_body.contains("/.well-known/api-catalog"));
        assert!(md_body.contains("/docs/reference/mcp"));

        let html = client
            .get(format!("{origin}/"))
            .header(header::ACCEPT, "text/html,application/xhtml+xml,*/*;q=0.8")
            .send()
            .await
            .unwrap();
        assert_eq!(html.status(), StatusCode::OK);
        assert!(
            html.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        assert!(
            html.headers().get_all(header::VARY).iter().any(|v| v
                .to_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("accept"))
        );
        let html_body = html.text().await.unwrap();
        assert!(html_body.contains("<!doctype html>"));
        assert!(html_body.contains(r#"<link rel="canonical" href="https://codewire.test/">"#));
        assert!(html_body.contains(r#""@type": "Organization""#));
        assert!(html_body.contains(r#""@type": "SoftwareApplication""#));
        assert!(html_body.contains(r#"href="/about""#));
        assert!(html_body.contains(r#"href="/contact""#));
        assert!(html_body.contains(r#"href="/docs/reference/cli""#));
        assert!(html_body.contains(r#"href="/docs/reference/sdks""#));
        assert!(html_body.contains(r#"href="/docs/reference/mcp""#));
        assert!(html_body.contains(r#"href="/openapi.json""#));
        assert!(html_body.contains(r#"href="https://github.com/codewiresh""#));

        // Verify both JSON-LD blocks parse as valid JSON.
        let mut ld_blocks = Vec::new();
        let mut rest = html_body.as_str();
        let marker = r#"<script type="application/ld+json">"#;
        while let Some(start) = rest.find(marker) {
            rest = &rest[start + marker.len()..];
            let end = rest.find("</script>").unwrap();
            let parsed: serde_json::Value = serde_json::from_str(rest[..end].trim()).unwrap();
            ld_blocks.push(parsed);
            rest = &rest[end + 9..];
        }
        assert_eq!(ld_blocks.len(), 2);
        assert_eq!(ld_blocks[0]["@type"], "Organization");
        assert_eq!(ld_blocks[1]["@type"], "SoftwareApplication");

        // Verify sequential heading hierarchy on homepage (no H2 -> H4 skips).
        let mut prev_level: u8 = 0;
        let bytes = html_body.as_bytes();
        let mut i = 0;
        while i + 3 < bytes.len() {
            if bytes[i] == b'<'
                && (bytes[i + 1] == b'h' || bytes[i + 1] == b'H')
                && (b'1'..=b'6').contains(&bytes[i + 2])
                && matches!(bytes[i + 3], b'>' | b' ' | b'\t' | b'\n' | b'\r')
            {
                let level = bytes[i + 2] - b'0';
                if prev_level > 0 {
                    assert!(
                        level <= prev_level + 1,
                        "heading level skipped from h{prev_level} to h{level}"
                    );
                }
                prev_level = level;
            }
            i += 1;
        }
        assert!(prev_level >= 2, "expected multiple headings on homepage");

        server.abort();
    }

    #[tokio::test]
    async fn agent_friendly_404s_negotiate_markdown_json_and_html() {
        let (origin, server) = spawn_test_app().await;
        let client = test_client();

        let md_404 = client
            .get(format!("{origin}/this-route-does-not-exist"))
            .header(header::ACCEPT, "text/markdown")
            .send()
            .await
            .unwrap();
        assert_eq!(md_404.status(), StatusCode::NOT_FOUND);
        assert!(
            md_404.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/markdown")
        );
        assert!(
            md_404.headers().get_all(header::VARY).iter().any(|v| v
                .to_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("accept"))
        );
        let md_text = md_404.text().await.unwrap();
        assert!(md_text.len() >= 20);
        assert!(md_text.contains("/docs"));
        assert!(md_text.contains("/llms.txt"));
        assert!(md_text.contains("/sitemap.xml"));

        let api_404 = client
            .get(format!("{origin}/api/v1/does-not-exist"))
            .send()
            .await
            .unwrap();
        assert_eq!(api_404.status(), StatusCode::NOT_FOUND);
        assert!(
            api_404.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("application/json")
        );
        assert_eq!(api_404.headers()["codewire-api-version"], "v1");
        assert!(api_404.headers().contains_key("ratelimit-policy"));
        assert!(api_404.headers().contains_key("ratelimit"));
        let json_err: serde_json::Value = api_404.json().await.unwrap();
        assert_eq!(json_err["code"], "not_found");
        assert!(json_err["message"].as_str().is_some_and(|m| !m.is_empty()));
        assert!(json_err["hint"].as_str().is_some_and(|h| !h.is_empty()));

        // /v1/* paths must return structured JSON errors even without Accept: application/json.
        let v1_404 = client
            .get(format!("{origin}/v1/does-not-exist"))
            .send()
            .await
            .unwrap();
        assert_eq!(v1_404.status(), StatusCode::NOT_FOUND);
        assert!(
            v1_404.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("application/json")
        );
        let v1_err: serde_json::Value = v1_404.json().await.unwrap();
        assert_eq!(v1_err["code"], "not_found");

        // Unauthenticated single-segment unknown paths with Accept: application/json
        // return 404 JSON instead of redirecting to /login.
        let no_redirect_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();
        let json_single_404 = no_redirect_client
            .get(format!("{origin}/this-route-does-not-exist"))
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .unwrap();
        assert_eq!(json_single_404.status(), StatusCode::NOT_FOUND);
        assert!(
            json_single_404.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("application/json")
        );

        let html_404 = client
            .get(format!("{origin}/nonexistent/this-route-does-not-exist"))
            .header(header::ACCEPT, "text/html")
            .send()
            .await
            .unwrap();
        assert_eq!(html_404.status(), StatusCode::NOT_FOUND);
        assert!(
            html_404.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        assert!(
            html_404.headers().get_all(header::VARY).iter().any(|v| v
                .to_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("accept"))
        );

        server.abort();
    }

    #[tokio::test]
    async fn markdown_404_strips_backticks_to_prevent_link_injection() {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, HeaderValue::from_static("text/markdown"));
        let response = not_found_response(
            "https://codewire.test",
            "/bad` [evil](https://evil.test) `path\n[injected](https://evil.test)",
            &headers,
        );
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let bytes = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .unwrap();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        let path_line = body
            .lines()
            .find(|line| line.starts_with("The requested path "))
            .unwrap();
        assert_eq!(path_line.matches('`').count(), 2);
        assert!(path_line.starts_with("The requested path `"));
        assert!(path_line.ends_with("` does not exist on Codewire."));
    }

    #[tokio::test]
    async fn machine_readable_endpoints_and_trust_anchor_pages_are_served() {
        let (origin, server) = spawn_test_app().await;
        let client = test_client();

        let openapi = client
            .get(format!("{origin}/openapi.json"))
            .send()
            .await
            .unwrap();
        assert_eq!(openapi.status(), StatusCode::OK);
        assert!(
            openapi.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("application/json")
        );
        let spec: serde_json::Value = openapi.json().await.unwrap();
        assert_eq!(spec["openapi"], "3.1.0");
        assert!(spec["paths"]["/mcp"]["post"]["operationId"].is_string());
        assert!(
            spec["paths"]["/codewire.v1.ApiKeyService/CreateApiKey"]["post"]["operationId"]
                .is_string()
        );
        assert!(
            spec["paths"]["/.well-known/mcp/server-card.json"]["get"]["operationId"].is_string()
        );
        assert!(spec["components"]["parameters"]["ApiVersionHeader"].is_object());
        assert!(spec["components"]["headers"]["RateLimit"].is_object());
        assert!(spec["components"]["headers"]["RateLimitPolicy"].is_object());
        assert!(spec["components"]["headers"]["Deprecation"].is_object());
        assert!(spec["components"]["headers"]["Sunset"].is_object());

        let mcp_card = client
            .get(format!("{origin}/.well-known/mcp/server-card.json"))
            .send()
            .await
            .unwrap();
        assert_eq!(mcp_card.status(), StatusCode::OK);
        assert_eq!(mcp_card.headers()["codewire-api-version"], "v1");
        assert!(mcp_card.headers().contains_key("ratelimit-policy"));
        assert!(mcp_card.headers().contains_key("ratelimit"));
        let card: serde_json::Value = mcp_card.json().await.unwrap();
        assert_eq!(card["authentication"]["required"], true);
        assert_eq!(card["transport"]["endpoint"], "https://codewire.test/mcp");
        assert_eq!(card["tools"].as_array().unwrap().len(), 19);

        let no_redirect_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();
        for (short, target) in [
            ("/cli", "/docs/reference/cli"),
            ("/sdk", "/docs/reference/sdks"),
            ("/sdks", "/docs/reference/sdks"),
        ] {
            let redir = no_redirect_client
                .get(format!("{origin}{short}"))
                .send()
                .await
                .unwrap();
            assert_eq!(redir.status(), StatusCode::PERMANENT_REDIRECT, "{short}");
            assert_eq!(redir.headers()[header::LOCATION], target, "{short}");
        }

        let pricing_md = client
            .get(format!("{origin}/pricing"))
            .header(header::ACCEPT, "text/markdown")
            .send()
            .await
            .unwrap();
        assert_eq!(pricing_md.status(), StatusCode::OK);
        assert!(
            pricing_md.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/markdown")
        );
        let pricing_md_body = pricing_md.text().await.unwrap();
        assert!(pricing_md_body.contains("$3 free signup credit"));
        assert!(pricing_md_body.contains("no credit card required"));

        let catalog = client
            .get(format!("{origin}/.well-known/api-catalog"))
            .send()
            .await
            .unwrap();
        assert_eq!(catalog.status(), StatusCode::OK);
        assert!(
            catalog.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("application/linkset+json")
        );
        let linkset: serde_json::Value = catalog.json().await.unwrap();
        assert_eq!(
            linkset["linkset"][0]["service-desc"][0]["href"],
            "https://codewire.test/openapi.json"
        );

        let sitemap = client
            .get(format!("{origin}/sitemap.xml"))
            .send()
            .await
            .unwrap();
        assert_eq!(sitemap.status(), StatusCode::OK);
        assert!(
            sitemap.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("application/xml")
        );
        let sitemap_body = sitemap.text().await.unwrap();
        assert!(
            sitemap_body.contains("<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">")
        );
        assert!(sitemap_body.contains("<loc>https://codewire.test/</loc>"));
        assert!(sitemap_body.contains("<loc>https://codewire.test/about</loc>"));
        assert!(sitemap_body.contains("<loc>https://codewire.test/contact</loc>"));
        assert!(sitemap_body.contains("<lastmod>"));

        let robots = client
            .get(format!("{origin}/robots.txt"))
            .send()
            .await
            .unwrap();
        assert_eq!(robots.status(), StatusCode::OK);
        let robots_body = robots.text().await.unwrap();
        assert!(robots_body.contains("Sitemap: https://codewire.test/sitemap.xml"));

        for (path, expected_canonical) in [
            ("/about", "https://codewire.test/about"),
            ("/contact", "https://codewire.test/contact"),
            ("/privacy", "https://codewire.test/privacy"),
            ("/terms", "https://codewire.test/terms"),
            ("/pricing", "https://codewire.test/pricing"),
        ] {
            let page = client
                .get(format!("{origin}{path}"))
                .header(header::ACCEPT, "text/html")
                .send()
                .await
                .unwrap();
            assert_eq!(page.status(), StatusCode::OK, "{path}");
            let body = page.text().await.unwrap();
            assert!(
                body.contains(&format!(
                    r#"<link rel="canonical" href="{expected_canonical}">"#
                )),
                "{path} missing canonical link"
            );
            if matches!(path, "/about" | "/contact") {
                assert!(body.len() >= 1000, "{path} body too short");
                let md = client
                    .get(format!("{origin}{path}"))
                    .header(header::ACCEPT, "text/markdown")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(md.status(), StatusCode::OK, "{path} markdown");
                assert!(
                    md.headers()[header::CONTENT_TYPE]
                        .to_str()
                        .unwrap()
                        .starts_with("text/markdown")
                );
                let md_body = md.text().await.unwrap();
                assert!(md_body.len() >= 500, "{path} markdown too short");
            }
        }

        server.abort();
    }
}
