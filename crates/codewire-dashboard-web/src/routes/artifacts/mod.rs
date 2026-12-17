//! Dashboard routes for Codewire Artifacts (`docs/dev/ARTIFACTS.md`, #8074):
//! - `GET /a/{artifact_id}` (redirects to latest committed version or `?v=N`)
//! - `GET /a/{artifact_id}/{version}` (focused reading view)
//! - `GET /a/{artifact_id}/{version}/content` (verified inline raster images)
//! - `GET /a/{artifact_id}/{version}/download` (attachment byte stream)
//! - `POST /a/{artifact_id}/{version}/share` (creator/admin visibility toggle)
//! - `POST /a/{artifact_id}/{version}/send` (Send to Sandbox handoff)
//! - `GET /{slug}/artifacts/` (organization library, hidden when org gate off)

pub(crate) mod markdown;

use askama::Template;
use axum::{
    Form,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use codewire_proto::codewire::v1::{ArtifactRenderKind, ArtifactVisibility};
use connectrpc::ErrorCode;
use serde::Deserialize;

use crate::{
    artifacts_connect, environment_connect,
    error::WebError,
    response::{error_page, login_redirect, redirect, render_page},
    routes::organization_governance::get_context_without_rail,
    security::{
        canonical_cookie, csrf_cookie, page_csrf_token, valid_csrf_token, with_csrf_cookie,
    },
    state::AppState,
    view::{DashboardView, OrganizationContext},
};

#[derive(Debug, Default, Deserialize)]
pub(in crate::routes) struct ArtifactRedirectQuery {
    #[serde(default)]
    v: Option<i32>,
}

#[derive(Debug, Default, Deserialize)]
pub(in crate::routes) struct ArtifactViewerQuery {
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
}

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct ShareSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    visibility: String,
}

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct SendToSandboxSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    target_environment_id: String,
    #[serde(default)]
    destination_path: String,
}

pub(crate) struct ArtifactVersionOption {
    pub(crate) version_number: i32,
}

pub(crate) struct TargetSandboxOption {
    pub(crate) id: String,
    pub(crate) name: String,
}

pub(crate) struct ArtifactListItem {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) latest_version: i32,
    pub(crate) shared_with_org: bool,
    pub(crate) size_display: String,
    pub(crate) source_environment_name: String,
}

#[derive(Template)]
#[template(path = "artifact-viewer.html")]
struct ArtifactViewerTemplate {
    artifact_id: String,
    version_number: i32,
    title: String,
    filename: String,
    content_type: String,
    render_kind: &'static str,
    rendered_markdown_html: String,
    size_display: String,
    sha256: String,
    publisher_display: String,
    byline: String,
    source_environment_name: String,
    source_session_id: String,
    org_name: String,
    org_slug: String,
    shared_with_org: bool,
    can_share: bool,
    versions: Vec<ArtifactVersionOption>,
    target_sandboxes: Vec<TargetSandboxOption>,
    csrf_token: String,
    flash_message: String,
    flash_error: String,
}

#[derive(Template)]
#[template(path = "artifact-unavailable.html")]
struct ArtifactUnavailableTemplate {}

#[derive(Template)]
#[template(path = "organization-artifacts.html")]
struct OrganizationArtifactsTemplate<'a> {
    view: &'a DashboardView,
    organization: &'a OrganizationContext,
    artifacts: Vec<ArtifactListItem>,
}

fn valid_artifact_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn format_bytes(bytes: i64) -> String {
    let bytes = bytes.max(0) as u64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn apply_private_artifact_headers(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::VARY,
        HeaderValue::from_static("Cookie, Authorization"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

fn unavailable_response() -> Response {
    let mut response = render_page(ArtifactUnavailableTemplate {});
    *response.status_mut() = StatusCode::NOT_FOUND;
    apply_private_artifact_headers(&mut response);
    response
}

fn sanitized_content_disposition(filename: &str) -> HeaderValue {
    let safe: String = filename
        .chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != '\\' && *c != '/' && *c != ';')
        .take(180)
        .collect();
    let fallback = if safe.is_empty() { "artifact" } else { &safe };
    HeaderValue::from_str(&format!("attachment; filename=\"{fallback}\""))
        .unwrap_or_else(|_| HeaderValue::from_static("attachment; filename=\"artifact\""))
}

fn sniff_inline_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.len() >= 3 && bytes.starts_with(b"\xff\xd8\xff") {
        return Some("image/jpeg");
    }
    if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

fn flash_message_text(code: &str) -> String {
    match code {
        "shared" => "Sharing updated.".to_owned(),
        "sent" => "File sent to Sandbox.".to_owned(),
        _ => String::new(),
    }
}

fn flash_error_text(code: &str) -> String {
    match code {
        "invalid-csrf" => "Your session form expired. Reload and try again.".to_owned(),
        "share-failed" => "Could not update sharing settings.".to_owned(),
        "send-failed" => {
            "Could not send artifact to that Sandbox. Confirm it is running and try again."
                .to_owned()
        }
        _ => String::new(),
    }
}

/// `GET /a/{artifact_id}` — redirects to the requested `?v=N` or latest
/// committed version after sign-in and authorization.
pub(in crate::routes) async fn redirect_latest(
    State(state): State<AppState>,
    Path(artifact_id): Path<String>,
    Query(query): Query<ArtifactRedirectQuery>,
    headers: HeaderMap,
) -> Response {
    if !valid_artifact_id(&artifact_id) {
        return unavailable_response();
    }
    if let Some(v) = query.v
        && v > 0
    {
        return redirect(format!("/a/{artifact_id}/{v}"), &headers);
    }
    let path = format!("/a/{artifact_id}");
    let Ok(cookie) = canonical_cookie(&headers) else {
        return login_redirect(&path, &headers);
    };
    match artifacts_connect::get_artifact_version(&state, cookie, &artifact_id, 0).await {
        Ok(resp) => {
            let latest = resp
                .version
                .as_option()
                .map(|v| v.version_number)
                .unwrap_or(1);
            redirect(format!("/a/{artifact_id}/{latest}"), &headers)
        }
        Err(err) if err.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(_) => unavailable_response(),
    }
}

/// `GET /a/{artifact_id}/{version}` — dedicated protected reading view.
pub(in crate::routes) async fn view_version(
    State(state): State<AppState>,
    Path((artifact_id, version)): Path<(String, i32)>,
    Query(query): Query<ArtifactViewerQuery>,
    headers: HeaderMap,
) -> Response {
    if !valid_artifact_id(&artifact_id) || version <= 0 {
        return unavailable_response();
    }
    let path = format!("/a/{artifact_id}/{version}");
    let Ok(cookie) = canonical_cookie(&headers) else {
        return login_redirect(&path, &headers);
    };

    let meta = match artifacts_connect::get_artifact_version(
        &state,
        cookie.clone(),
        &artifact_id,
        version,
    )
    .await
    {
        Ok(resp) => resp,
        Err(err) if err.code == ErrorCode::Unauthenticated => {
            return login_redirect(&path, &headers);
        }
        Err(_) => return unavailable_response(),
    };

    let Some(artifact) = meta.artifact.into_option() else {
        return unavailable_response();
    };
    let Some(ver) = meta.version.into_option() else {
        return unavailable_response();
    };

    let (render_kind, rendered_markdown_html) = match ver.render_kind.as_known() {
        Some(ArtifactRenderKind::ARTIFACT_RENDER_KIND_MARKDOWN) => {
            match artifacts_connect::download_artifact_version(
                &state,
                cookie.clone(),
                &artifact_id,
                version,
            )
            .await
            {
                Ok((_, bytes)) => match std::str::from_utf8(&bytes) {
                    Ok(text) => ("markdown", markdown::render_sanitized_markdown(text)),
                    Err(_) => ("download", String::new()),
                },
                Err(err) if err.code == ErrorCode::Unauthenticated => {
                    return login_redirect(&path, &headers);
                }
                Err(_) => return unavailable_response(),
            }
        }
        Some(ArtifactRenderKind::ARTIFACT_RENDER_KIND_IMAGE) => ("image", String::new()),
        _ => ("download", String::new()),
    };

    // Load running Sandboxes in the owning org for the Send to Sandbox picker.
    let target_sandboxes =
        match environment_connect::environments(&state, cookie, &artifact.org_id, false).await {
            Ok(envs) => envs
                .into_iter()
                .filter(|e| e.state.eq_ignore_ascii_case("running"))
                .map(|e| TargetSandboxOption {
                    id: e.id,
                    name: e.name,
                })
                .collect(),
            Err(_) => Vec::new(),
        };

    let publisher_display = if !ver.publisher_label.is_empty() {
        ver.publisher_label.clone()
    } else if !ver.created_by_display_name.is_empty() {
        ver.created_by_display_name.clone()
    } else {
        "Codewire".to_owned()
    };
    let byline = format!("{publisher_display} · {}", format_bytes(ver.size_bytes));
    let csrf_token = page_csrf_token(&headers);
    let set_csrf = csrf_cookie(&state.public_origin, &csrf_token);

    let template = ArtifactViewerTemplate {
        artifact_id,
        version_number: ver.version_number,
        title: artifact.title,
        filename: ver.filename,
        content_type: ver.content_type,
        render_kind,
        rendered_markdown_html,
        size_display: format_bytes(ver.size_bytes),
        sha256: ver.sha256,
        publisher_display,
        byline,
        source_environment_name: ver.source_environment_name,
        source_session_id: ver.source_session_id,
        org_name: meta.org_name,
        org_slug: meta.org_slug,
        shared_with_org: artifacts_connect::is_org_shared(artifact.visibility.as_known()),
        can_share: meta.can_share,
        versions: meta
            .versions
            .into_iter()
            .map(|v| ArtifactVersionOption {
                version_number: v.version_number,
            })
            .collect(),
        target_sandboxes,
        csrf_token,
        flash_message: flash_message_text(&query.message),
        flash_error: flash_error_text(&query.error),
    };

    let mut response = render_page(template);
    apply_private_artifact_headers(&mut response);
    with_csrf_cookie(response, set_csrf)
}

/// `GET /a/{artifact_id}/{version}/content` — serves verified inline raster
/// images only (PNG, JPEG, WebP, GIF) with sandboxed CSP and `nosniff`.
pub(in crate::routes) async fn inline_content(
    State(state): State<AppState>,
    Path((artifact_id, version)): Path<(String, i32)>,
    headers: HeaderMap,
) -> Response {
    if !valid_artifact_id(&artifact_id) || version <= 0 {
        return unavailable_response();
    }
    let path = format!("/a/{artifact_id}/{version}/content");
    let Ok(cookie) = canonical_cookie(&headers) else {
        return login_redirect(&path, &headers);
    };
    let (info, bytes) =
        match artifacts_connect::download_artifact_version(&state, cookie, &artifact_id, version)
            .await
        {
            Ok(data) => data,
            Err(err) if err.code == ErrorCode::Unauthenticated => {
                return login_redirect(&path, &headers);
            }
            Err(_) => return unavailable_response(),
        };
    if info.render_kind.as_known() != Some(ArtifactRenderKind::ARTIFACT_RENDER_KIND_IMAGE) {
        return unavailable_response();
    }
    let Some(mime) = sniff_inline_image_mime(&bytes) else {
        return unavailable_response();
    };
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, HeaderValue::from_static(mime))
        .header(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; sandbox"),
        )
        .body(Body::from(bytes))
        .unwrap_or_else(|_| unavailable_response());
    apply_private_artifact_headers(&mut response);
    response
}

/// `GET /a/{artifact_id}/{version}/download` — streams committed artifact bytes
/// as an attachment download.
pub(in crate::routes) async fn download_version(
    State(state): State<AppState>,
    Path((artifact_id, version)): Path<(String, i32)>,
    headers: HeaderMap,
) -> Response {
    if !valid_artifact_id(&artifact_id) || version <= 0 {
        return unavailable_response();
    }
    let path = format!("/a/{artifact_id}/{version}/download");
    let Ok(cookie) = canonical_cookie(&headers) else {
        return login_redirect(&path, &headers);
    };
    let (info, bytes) =
        match artifacts_connect::download_artifact_version(&state, cookie, &artifact_id, version)
            .await
        {
            Ok(data) => data,
            Err(err) if err.code == ErrorCode::Unauthenticated => {
                return login_redirect(&path, &headers);
            }
            Err(_) => return unavailable_response(),
        };
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        )
        .header(
            header::CONTENT_DISPOSITION,
            sanitized_content_disposition(&info.filename),
        )
        .body(Body::from(bytes))
        .unwrap_or_else(|_| unavailable_response());
    apply_private_artifact_headers(&mut response);
    response
}

/// `POST /a/{artifact_id}/{version}/share` — updates artifact visibility.
pub(in crate::routes) async fn share_action(
    State(state): State<AppState>,
    Path((artifact_id, version)): Path<(String, i32)>,
    headers: HeaderMap,
    Form(form): Form<ShareSubmission>,
) -> Response {
    if !valid_artifact_id(&artifact_id) || version <= 0 {
        return unavailable_response();
    }
    let viewer_path = format!("/a/{artifact_id}/{version}");
    let Ok(cookie) = canonical_cookie(&headers) else {
        return login_redirect(&viewer_path, &headers);
    };
    if !valid_csrf_token(&headers, &form.csrf) {
        return redirect(format!("{viewer_path}?error=invalid-csrf"), &headers);
    }
    let visibility = match form.visibility.as_str() {
        "private" => ArtifactVisibility::ARTIFACT_VISIBILITY_PRIVATE,
        "org_members" => ArtifactVisibility::ARTIFACT_VISIBILITY_ORG_MEMBERS,
        _ => return redirect(format!("{viewer_path}?error=share-failed"), &headers),
    };
    match artifacts_connect::update_artifact_visibility(&state, cookie, &artifact_id, visibility)
        .await
    {
        Ok(_) => redirect(format!("{viewer_path}?message=shared"), &headers),
        Err(err) if err.code == ErrorCode::Unauthenticated => {
            login_redirect(&viewer_path, &headers)
        }
        Err(_) => redirect(format!("{viewer_path}?error=share-failed"), &headers),
    }
}

/// `POST /a/{artifact_id}/{version}/send` — hands off the selected version to a
/// running Sandbox via `ArtifactService/SendArtifactToSandbox`.
pub(in crate::routes) async fn send_action(
    State(state): State<AppState>,
    Path((artifact_id, version)): Path<(String, i32)>,
    headers: HeaderMap,
    Form(form): Form<SendToSandboxSubmission>,
) -> Response {
    if !valid_artifact_id(&artifact_id) || version <= 0 {
        return unavailable_response();
    }
    let viewer_path = format!("/a/{artifact_id}/{version}");
    let Ok(cookie) = canonical_cookie(&headers) else {
        return login_redirect(&viewer_path, &headers);
    };
    if !valid_csrf_token(&headers, &form.csrf) {
        return redirect(format!("{viewer_path}?error=invalid-csrf"), &headers);
    }
    match artifacts_connect::send_artifact_to_sandbox(
        &state,
        cookie,
        &artifact_id,
        version,
        &form.target_environment_id,
        &form.destination_path,
    )
    .await
    {
        Ok(_) => redirect(format!("{viewer_path}?message=sent"), &headers),
        Err(err) if err.code == ErrorCode::Unauthenticated => {
            login_redirect(&viewer_path, &headers)
        }
        Err(_) => redirect(format!("{viewer_path}?error=send-failed"), &headers),
    }
}

/// `GET /{slug}/artifacts/` — organization Artifacts library. Refuses access
/// with `404` when `organizations.artifacts_enabled = false`.
pub(in crate::routes) async fn list_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/{slug}/artifacts/");
    let (view, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &path).await {
            Ok(ctx) => ctx,
            Err(response) => return response,
        };
    if !organization.artifacts {
        return error_page(WebError::NotFound);
    }
    let artifacts =
        match artifacts_connect::list_artifacts(&state, cookie, &organization.id, "", 100).await {
            Ok(items) => items
                .into_iter()
                .map(|a| ArtifactListItem {
                    id: a.id,
                    title: a.title,
                    latest_version: a.latest_version,
                    shared_with_org: artifacts_connect::is_org_shared(a.visibility.as_known()),
                    size_display: format_bytes(a.latest_size_bytes),
                    source_environment_name: a.source_environment_name,
                })
                .collect(),
            Err(err) if err.code == ErrorCode::Unauthenticated => {
                return login_redirect(&path, &headers);
            }
            Err(_) => return error_page(WebError::NotFound),
        };

    let template = OrganizationArtifactsTemplate {
        view: &view,
        organization: &organization,
        artifacts,
    };
    let mut response = render_page(template);
    apply_private_artifact_headers(&mut response);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_response_is_404_and_private_no_store() {
        let resp = unavailable_response();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "private, no-store"
        );
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers().get(header::REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
    }

    #[test]
    fn viewer_template_renders_controls_without_inline_handlers() {
        let tpl = ArtifactViewerTemplate {
            artifact_id: "art-123".into(),
            version_number: 1,
            title: "Release Report".into(),
            filename: "report.md".into(),
            content_type: "text/markdown; charset=utf-8".into(),
            render_kind: "markdown",
            rendered_markdown_html: markdown::render_sanitized_markdown("# Report\n\nAll good."),
            size_display: "1.2 KiB".into(),
            sha256: "a".repeat(64),
            publisher_display: "Claude Code".into(),
            byline: "Claude Code · 1.2 KiB".into(),
            source_environment_name: "dev-box".into(),
            source_session_id: "sess-1".into(),
            org_name: "Fieldwork".into(),
            org_slug: "fieldwork".into(),
            shared_with_org: false,
            can_share: true,
            versions: vec![
                ArtifactVersionOption { version_number: 2 },
                ArtifactVersionOption { version_number: 1 },
            ],
            target_sandboxes: vec![TargetSandboxOption {
                id: "env-2".into(),
                name: "codex-box".into(),
            }],
            csrf_token: "csrf-tok".into(),
            flash_message: String::new(),
            flash_error: String::new(),
        };
        let html = tpl.render().expect("render artifact viewer");
        assert!(html.contains("Release Report"));
        assert!(html.contains("Send to Sandbox"));
        assert!(html.contains("Download"));
        assert!(html.contains("Share"));
        assert!(html.contains("Details"));
        assert!(html.contains("Only me"));
        assert!(html.contains("codex-box"));
        assert!(!html.contains("onclick="));
        assert!(!html.contains("onchange="));
    }
}
