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
    artifacts_connect,
    auth::{authenticated_identity, enforce_two_factor},
    environment_connect,
    error::WebError,
    response::{error_page, login_redirect, redirect, render_page, two_factor_redirect},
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
    csrf_token: String,
}

#[derive(Deserialize)]
pub(in crate::routes) struct DeleteArtifactSubmission {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    org_slug: String,
    #[serde(default)]
    version: i32,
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

#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
async fn require_authenticated_session(
    state: &AppState,
    headers: &HeaderMap,
    continuation: &str,
) -> Result<HeaderValue, Response> {
    let cookie = canonical_cookie(headers).map_err(|()| {
        let mut response = login_redirect(continuation, headers);
        apply_private_artifact_headers(&mut response);
        response
    })?;
    let identity = match authenticated_identity(state, headers).await {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => {
            let mut response = login_redirect(continuation, headers);
            apply_private_artifact_headers(&mut response);
            return Err(response);
        }
        Err(WebError::TwoFactorRequired) => {
            let mut response = two_factor_redirect(continuation, headers);
            apply_private_artifact_headers(&mut response);
            return Err(response);
        }
        Err(error) => {
            let mut response = error_page(error);
            apply_private_artifact_headers(&mut response);
            return Err(response);
        }
    };
    if enforce_two_factor(&identity).is_err() {
        let mut response = two_factor_redirect(continuation, headers);
        apply_private_artifact_headers(&mut response);
        return Err(response);
    }
    Ok(cookie)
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
    let cookie = match require_authenticated_session(&state, &headers, &path).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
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
    let cookie = match require_authenticated_session(&state, &headers, &path).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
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
    let cookie = match require_authenticated_session(&state, &headers, &path).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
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
    let cookie = match require_authenticated_session(&state, &headers, &path).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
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
    let cookie = match require_authenticated_session(&state, &headers, &viewer_path).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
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
    let cookie = match require_authenticated_session(&state, &headers, &viewer_path).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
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

/// `POST /a/{artifact_id}/delete` — permanently deletes an artifact and all its
/// versions via `ArtifactService/DeleteArtifact`.
pub(in crate::routes) async fn delete_action(
    State(state): State<AppState>,
    Path(artifact_id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<DeleteArtifactSubmission>,
) -> Response {
    if !valid_artifact_id(&artifact_id) {
        return unavailable_response();
    }
    let slug = form.org_slug.trim();
    let list_path = if !slug.is_empty()
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        format!("/{slug}/artifacts/")
    } else {
        "/dashboard/".to_owned()
    };
    let return_path = if form.version > 0 {
        format!("/a/{artifact_id}/{}", form.version)
    } else {
        list_path.clone()
    };
    let cookie = match require_authenticated_session(&state, &headers, &return_path).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    if !valid_csrf_token(&headers, &form.csrf) {
        return redirect(format!("{return_path}?error=invalid-csrf"), &headers);
    }
    match artifacts_connect::delete_artifact(&state, cookie, &artifact_id).await {
        Ok(()) => redirect(list_path, &headers),
        Err(err) if err.code == ErrorCode::Unauthenticated => {
            login_redirect(&return_path, &headers)
        }
        Err(_) => redirect(format!("{return_path}?error=delete-failed"), &headers),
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

    let token = page_csrf_token(&headers);
    let template = OrganizationArtifactsTemplate {
        view: &view,
        organization: &organization,
        artifacts,
        csrf_token: token.clone(),
    };
    let mut response = with_csrf_cookie(
        render_page(template),
        csrf_cookie(&state.public_origin, &token),
    );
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
        assert!(html.contains("Private"));
        assert!(html.contains("codex-box"));
        assert!(!html.contains("onclick="));
        assert!(!html.contains("onchange="));
    }

    mod two_factor_enforcement_tests {
        use std::sync::{Arc, Mutex};

        use axum::{
            Json, Router,
            http::{StatusCode, header},
            response::IntoResponse as _,
            routing::any,
        };

        const ARTIFACT_ID: &str = "00000000-0000-0000-0000-000000000001";
        const ORIGIN: &str = "https://dashboard.synthetic.invalid";

        struct TestServer {
            origin: String,
            task: tokio::task::JoinHandle<()>,
        }

        impl Drop for TestServer {
            fn drop(&mut self) {
                self.task.abort();
            }
        }

        async fn serve(router: Router) -> TestServer {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            TestServer { origin, task }
        }

        async fn start_upstream(
            session_mode: &'static str,
        ) -> (TestServer, Arc<Mutex<Vec<String>>>) {
            let calls = Arc::new(Mutex::new(Vec::<String>::new()));
            let recorded = calls.clone();
            let router = Router::new().fallback(any(move |request: axum::extract::Request| {
                let calls = recorded.clone();
                async move {
                    let path = request.uri().path().to_owned();
                    calls.lock().unwrap().push(path.clone());
                    if path == "/api/auth/get-session" {
                        return match session_mode {
                            "revoked" => Json(serde_json::Value::Null).into_response(),
                            "no-2fa" => Json(serde_json::json!({
                                "user": {
                                    "id": "synthetic-user-no-2fa",
                                    "email": "no2fa@example.test",
                                    "two_factor_enabled": false,
                                    "email_verified": true,
                                },
                                "skip_2fa_setup": false,
                            }))
                            .into_response(),
                            "with-2fa" => Json(serde_json::json!({
                                "user": {
                                    "id": "synthetic-user-2fa",
                                    "email": "with2fa@example.test",
                                    "two_factor_enabled": true,
                                    "email_verified": true,
                                },
                                "skip_2fa_setup": false,
                            }))
                            .into_response(),
                            _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        };
                    }
                    (
                        StatusCode::NOT_FOUND,
                        Json(serde_json::json!({
                            "code": "not_found",
                            "message": "artifact not found"
                        })),
                    )
                        .into_response()
                }
            }));
            (serve(router).await, calls)
        }

        async fn start_app(upstream: &str) -> TestServer {
            serve(crate::app(crate::Config {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                runtime_mode: crate::RuntimeMode::CurrentThread,
                public_origin: ORIGIN.into(),
                api_origin: upstream.parse().unwrap(),
                credential_origin: upstream.parse().unwrap(),
                identity_origin_string: upstream.into(),
                browser_api_origin: ORIGIN.into(),
                billing_origin: upstream.parse().unwrap(),
                docs_root: std::path::PathBuf::new(),
                confidential_storage_enabled: false,
                turnstile_site_key: String::new(),
                github_app_slug: String::new(),
                github_app_client_id: String::new(),
                support_email: None,
                updates_site: None,
                analytics: None,
            }))
            .await
        }

        fn no_redirect_client() -> reqwest::Client {
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap()
        }

        fn assert_private_headers(headers: &reqwest::header::HeaderMap) {
            assert_eq!(headers[header::CACHE_CONTROL], "private, no-store");
            assert_eq!(headers[header::PRAGMA], "no-cache");
            assert_eq!(headers[header::VARY], "Cookie, Authorization");
            assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        }

        #[tokio::test]
        async fn non_2fa_session_redirects_to_setup_2fa_on_all_artifact_routes() {
            let (upstream, calls) = start_upstream("no-2fa").await;
            let web = start_app(&upstream.origin).await;
            let client = no_redirect_client();

            let get_cases = [
                (
                    format!("/a/{ARTIFACT_ID}"),
                    format!("/setup-2fa?return_to=%2Fa%2F{ARTIFACT_ID}"),
                ),
                (
                    format!("/a/{ARTIFACT_ID}/1"),
                    format!("/setup-2fa?return_to=%2Fa%2F{ARTIFACT_ID}%2F1"),
                ),
                (
                    format!("/a/{ARTIFACT_ID}/1/content"),
                    format!("/setup-2fa?return_to=%2Fa%2F{ARTIFACT_ID}%2F1%2Fcontent"),
                ),
                (
                    format!("/a/{ARTIFACT_ID}/1/download"),
                    format!("/setup-2fa?return_to=%2Fa%2F{ARTIFACT_ID}%2F1%2Fdownload"),
                ),
            ];

            for (path, expected_location) in get_cases {
                let resp = client
                    .get(format!("{}{path}", web.origin))
                    .header(header::COOKIE, "codewire.session_token=synthetic")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::SEE_OTHER, "path={path}");
                assert_eq!(
                    resp.headers()[header::LOCATION],
                    expected_location,
                    "path={path}"
                );
                assert_private_headers(resp.headers());
            }

            let post_cases = [
                (
                    format!("/a/{ARTIFACT_ID}/1/share"),
                    "_csrf=tok&visibility=org_members",
                ),
                (
                    format!("/a/{ARTIFACT_ID}/1/send"),
                    "_csrf=tok&target_environment_id=env-1&destination_path=/workspace/a.md",
                ),
                (
                    format!("/a/{ARTIFACT_ID}/delete"),
                    "_csrf=tok&org_slug=personal&version=1",
                ),
            ];
            let expected_viewer_redirect = format!("/setup-2fa?return_to=%2Fa%2F{ARTIFACT_ID}%2F1");

            for (path, form_body) in post_cases {
                let resp = client
                    .post(format!("{}{path}", web.origin))
                    .header(header::COOKIE, "codewire.session_token=synthetic")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(form_body)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::SEE_OTHER, "path={path}");
                assert_eq!(
                    resp.headers()[header::LOCATION],
                    expected_viewer_redirect,
                    "path={path}"
                );
                assert_private_headers(resp.headers());
            }

            let recorded = calls.lock().unwrap();
            assert!(
                recorded
                    .iter()
                    .all(|path| !path.contains("ArtifactService")),
                "non-2FA session must never reach ArtifactService, saw: {recorded:?}"
            );
        }

        #[tokio::test]
        async fn revoked_session_redirects_to_login_before_reaching_artifacts() {
            let (upstream, calls) = start_upstream("revoked").await;
            let web = start_app(&upstream.origin).await;
            let client = no_redirect_client();

            let resp = client
                .get(format!("{}/a/{ARTIFACT_ID}/1", web.origin))
                .header(header::COOKIE, "codewire.session_token=synthetic")
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                resp.headers()[header::LOCATION],
                format!("/login?return_to=%2Fa%2F{ARTIFACT_ID}%2F1")
            );
            assert_private_headers(resp.headers());

            let recorded = calls.lock().unwrap();
            assert!(
                recorded
                    .iter()
                    .all(|path| !path.contains("ArtifactService")),
                "revoked session must never reach ArtifactService, saw: {recorded:?}"
            );
        }

        #[tokio::test]
        async fn verified_2fa_session_proceeds_to_artifact_service() {
            let (upstream, calls) = start_upstream("with-2fa").await;
            let web = start_app(&upstream.origin).await;
            let client = no_redirect_client();

            let resp = client
                .get(format!("{}/a/{ARTIFACT_ID}/1", web.origin))
                .header(header::COOKIE, "codewire.session_token=synthetic")
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
            assert_private_headers(resp.headers());

            let recorded = calls.lock().unwrap();
            assert!(
                recorded
                    .iter()
                    .any(|path| path.ends_with("/GetArtifactVersion")),
                "verified 2FA session should reach GetArtifactVersion, saw: {recorded:?}"
            );
        }

        #[test]
        fn artifact_viewer_renders_overflow_delete_menu_only_when_authorized() {
            use super::super::{ArtifactVersionOption, ArtifactViewerTemplate};
            use askama::Template;
            let mut tmpl = ArtifactViewerTemplate {
                artifact_id: ARTIFACT_ID.to_owned(),
                org_slug: "personal".to_owned(),
                title: "Benchmark Report".to_owned(),
                filename: "report.md".to_owned(),
                version_number: 2,
                versions: vec![
                    ArtifactVersionOption { version_number: 2 },
                    ArtifactVersionOption { version_number: 1 },
                ],
                content_type: "text/markdown".to_owned(),
                size_display: "4.2 KB".to_owned(),
                sha256: "abc123".to_owned(),
                shared_with_org: false,
                can_share: true,
                byline: "Today".to_owned(),
                publisher_display: "Noel".to_owned(),
                source_environment_name: "worker-api".to_owned(),
                source_session_id: "sess-1".to_owned(),
                render_kind: "markdown",
                rendered_markdown_html: "<h1>Report</h1>".to_owned(),
                target_sandboxes: vec![],
                csrf_token: "csrf-tok".to_owned(),
                flash_message: String::new(),
                flash_error: String::new(),
            };
            let with_delete = tmpl.render().unwrap();
            assert!(with_delete.contains("#icon-more"));
            assert!(with_delete.contains("data-dialog-open=\"artifact-delete-dialog\""));
            assert!(with_delete.contains(&format!("action=\"/a/{ARTIFACT_ID}/delete\"")));

            tmpl.can_share = false;
            let without_delete = tmpl.render().unwrap();
            assert!(!without_delete.contains("artifact-delete-dialog"));
        }
    }
}
