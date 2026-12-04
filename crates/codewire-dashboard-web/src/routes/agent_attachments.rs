//! Image attachment staging and preview routes for Sandbox Agent Chat
//! (`docs/journeys/sandbox-tabs.md`, `sandbox-tabs-agent-attachments`).
//!
//! Security boundary:
//! - Both routes require an authenticated session with 2FA enforced,
//!   organization membership, and `organization.agent_chat == true` (`403
//!   agent-chat-disabled` when off).
//! - Uploads require exact same-origin `Origin`, valid CSRF token, matching
//!   `account_id`, `#[serde(deny_unknown_fields)]`, bounded payloads (<= 5 MiB
//!   decoded), and server-side magic-byte sniffing (PNG, JPEG, WebP, GIF only).
//! - Files are staged exclusively under
//!   `/home/codewire/.cache/codewire/agent-attachments/<uuid>.<ext>` via
//!   `FileService::WriteFiles`, never under `/workspace`.
//! - Previews accept only canonical `<uuid>.<ext>` filenames, re-verify image
//!   magic bytes, and respond with `nosniff`, `Cache-Control: no-store`, and a
//!   sandboxed `Content-Security-Policy`.

use std::time::Duration;

use axum::{
    Json,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use codewire_proto::codewire::v1::{
    DownloadFileRequest, DownloadFileResponse, EnvironmentAgentAttachment, FileServiceClient,
    WriteFile, WriteFilesRequest, download_file_response,
};
use connectrpc::client::ClientConfig;
use serde::{Deserialize, Serialize};

use crate::{
    routes::{
        agent_sessions::{connect_failure, context},
        terminal::canonical_environment_id,
        terminal_sessions::{failure, json as json_response, valid_action},
    },
    state::AppState,
    transport::BrowserTransport,
};

pub(super) const ATTACHMENT_DIR: &str = "/home/codewire/.cache/codewire/agent-attachments";
pub(super) const MAX_ATTACHMENTS_PER_MESSAGE: usize = 4;
pub(super) const MAX_ATTACHMENT_BYTES: usize = 5 * 1024 * 1024;
pub(super) const MAX_UPLOAD_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_ATTACHMENT_NAME_BYTES: usize = 128;

// No Debug: CSRF and user-uploaded bytes are private content.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UploadAttachmentBody {
    #[serde(rename = "_csrf")]
    csrf: String,
    account_id: String,
    #[serde(default)]
    name: String,
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AttachmentInput {
    pub(super) path: String,
    pub(super) media_type: String,
    #[serde(default)]
    pub(super) name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UploadedAttachmentView {
    path: String,
    filename: String,
    media_type: &'static str,
    name: String,
    size: usize,
    preview_url: String,
}

fn extension_for_media_type(media_type: &str) -> Option<&'static str> {
    match media_type {
        "image/png" => Some("png"),
        "image/jpeg" => Some("jpg"),
        "image/webp" => Some("webp"),
        "image/gif" => Some("gif"),
        _ => None,
    }
}

fn media_type_for_extension(ext: &str) -> Option<&'static str> {
    match ext {
        "png" => Some("image/png"),
        "jpg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        _ => None,
    }
}

pub(super) fn sniff_image_media_type(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        return Some(("image/png", "png"));
    }
    if bytes.len() >= 3 && bytes[0] == 0xff && bytes[1] == 0xd8 && bytes[2] == 0xff {
        return Some(("image/jpeg", "jpg"));
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some(("image/gif", "gif"));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(("image/webp", "webp"));
    }
    None
}

pub(super) fn valid_canonical_filename(filename: &str) -> Option<&'static str> {
    let (stem, ext) = filename.rsplit_once('.')?;
    let mime = media_type_for_extension(ext)?;
    canonical_environment_id(stem).then_some(mime)
}

fn valid_attachment_name(name: &str) -> bool {
    name.len() <= MAX_ATTACHMENT_NAME_BYTES
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && !name.chars().any(char::is_control)
}

fn sanitize_display_name(raw: &str, ext: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or_default().trim();
    let mut cleaned = String::with_capacity(base.len().min(MAX_ATTACHMENT_NAME_BYTES));
    for ch in base.chars() {
        if ch.is_control() || ch == '\0' {
            continue;
        }
        if cleaned.len() + ch.len_utf8() > MAX_ATTACHMENT_NAME_BYTES {
            break;
        }
        cleaned.push(ch);
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        format!("image.{ext}")
    } else {
        trimmed.to_owned()
    }
}

pub(super) fn validate_and_convert_attachments(
    items: &[AttachmentInput],
) -> Result<Vec<EnvironmentAgentAttachment>, ()> {
    if items.len() > MAX_ATTACHMENTS_PER_MESSAGE {
        return Err(());
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(expected_ext) = extension_for_media_type(&item.media_type) else {
            return Err(());
        };
        let Some(filename) = item
            .path
            .strip_prefix(ATTACHMENT_DIR)
            .and_then(|rest| rest.strip_prefix('/'))
        else {
            return Err(());
        };
        let Some((stem, ext)) = filename.rsplit_once('.') else {
            return Err(());
        };
        if ext != expected_ext
            || !canonical_environment_id(stem)
            || !valid_attachment_name(&item.name)
        {
            return Err(());
        }
        out.push(EnvironmentAgentAttachment {
            path: item.path.clone(),
            media_type: item.media_type.clone(),
            name: item.name.clone(),
            ..Default::default()
        });
    }
    Ok(out)
}

fn file_client(state: &AppState, cookie: HeaderValue) -> FileServiceClient<BrowserTransport> {
    FileServiceClient::new(
        BrowserTransport {
            http: state.session_http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone())
            .with_default_timeout(Duration::from_secs(30))
            .with_default_max_message_size(10 * 1024 * 1024),
    )
}

pub(super) async fn upload(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<UploadAttachmentBody>,
) -> Response {
    if !valid_action(&state.public_origin, &headers, &body.csrf) {
        return failure(StatusCode::FORBIDDEN, "request-rejected");
    }
    let encoded = body.data.trim();
    if encoded.is_empty() {
        return failure(StatusCode::BAD_REQUEST, "invalid-request");
    }
    if encoded.len() > MAX_ATTACHMENT_BYTES.div_ceil(3) * 4 + 16 {
        return failure(StatusCode::PAYLOAD_TOO_LARGE, "attachment-too-large");
    }
    let Ok(bytes) = BASE64.decode(encoded) else {
        return failure(StatusCode::BAD_REQUEST, "invalid-request");
    };
    if bytes.is_empty() {
        return failure(StatusCode::BAD_REQUEST, "invalid-request");
    }
    if bytes.len() > MAX_ATTACHMENT_BYTES {
        return failure(StatusCode::PAYLOAD_TOO_LARGE, "attachment-too-large");
    }
    let Some((media_type, ext)) = sniff_image_media_type(&bytes) else {
        return failure(StatusCode::BAD_REQUEST, "unsupported-image-type");
    };
    let ctx = match context(&state, &headers, &slug, &environment_id).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    if ctx.account_id != body.account_id {
        return failure(StatusCode::CONFLICT, "account-changed");
    }

    let id = uuid::Uuid::new_v4();
    let filename = format!("{id}.{ext}");
    let path = format!("{ATTACHMENT_DIR}/{filename}");
    let display_name = sanitize_display_name(&body.name, ext);
    let size = bytes.len();

    let rpc = file_client(&state, ctx.cookie);
    let write_request = WriteFilesRequest {
        org_id: ctx.org_id,
        environment_id: environment_id.clone(),
        files: vec![WriteFile {
            path: path.clone(),
            content: bytes,
            ..Default::default()
        }],
        ..Default::default()
    };
    if let Err(error) = rpc.write_files(write_request).await {
        return connect_failure(error, true);
    }

    let preview_url = format!("/{slug}/{environment_id}/_fragments/agents/attachments/{filename}");
    json_response(
        StatusCode::OK,
        UploadedAttachmentView {
            path,
            filename,
            media_type,
            name: display_name,
            size,
            preview_url,
        },
    )
}

pub(super) async fn preview(
    State(state): State<AppState>,
    Path((slug, environment_id, filename)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let Some(expected_mime) = valid_canonical_filename(&filename) else {
        return failure(StatusCode::BAD_REQUEST, "invalid-request");
    };
    let ctx = match context(&state, &headers, &slug, &environment_id).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let rpc = file_client(&state, ctx.cookie);
    let mut stream = match rpc
        .download_file(DownloadFileRequest {
            org_id: ctx.org_id,
            environment_id,
            path: format!("{ATTACHMENT_DIR}/{filename}"),
            ..Default::default()
        })
        .await
    {
        Ok(stream) => stream,
        Err(error) => return connect_failure(error, false),
    };

    let mut bytes = Vec::new();
    loop {
        match stream.message::<DownloadFileResponse>().await {
            Ok(Some(frame)) => {
                if let Some(download_file_response::Payload::Chunk(chunk)) =
                    frame.to_owned_message().payload
                {
                    if bytes.len().saturating_add(chunk.len()) > MAX_ATTACHMENT_BYTES {
                        return failure(StatusCode::BAD_GATEWAY, "attachment-too-large");
                    }
                    bytes.extend_from_slice(&chunk);
                }
            }
            Ok(None) => break,
            Err(error) => return connect_failure(error, false),
        }
    }
    let Some((sniffed_mime, _)) = sniff_image_media_type(&bytes) else {
        return failure(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported-image-type");
    };
    if sniffed_mime != expected_mime {
        return failure(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported-image-type");
    }

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, HeaderValue::from_static(sniffed_mime))
        .header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .header(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        )
        .header(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; sandbox"),
        )
        .header(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        )
        .body(Body::from(bytes))
        .unwrap_or_else(|_| failure(StatusCode::INTERNAL_SERVER_ERROR, "agents-unavailable"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffer_accepts_only_supported_raster_images() {
        assert_eq!(
            sniff_image_media_type(b"\x89PNG\r\n\x1a\nrest"),
            Some(("image/png", "png"))
        );
        assert_eq!(
            sniff_image_media_type(b"\xff\xd8\xff\xe1rest"),
            Some(("image/jpeg", "jpg"))
        );
        assert_eq!(
            sniff_image_media_type(b"GIF87a..."),
            Some(("image/gif", "gif"))
        );
        assert_eq!(
            sniff_image_media_type(b"GIF89a..."),
            Some(("image/gif", "gif"))
        );
        assert_eq!(
            sniff_image_media_type(b"RIFF1234WEBPVP8 "),
            Some(("image/webp", "webp"))
        );
        assert_eq!(sniff_image_media_type(b"<svg></svg>"), None);
        assert_eq!(sniff_image_media_type(b"%PDF-1.7"), None);
        assert_eq!(sniff_image_media_type(b""), None);
    }

    #[test]
    fn validators_confine_attachment_paths_and_sanitize_display_names() {
        let id = "11111111-1111-4111-8111-111111111111";
        assert_eq!(
            valid_canonical_filename(&format!("{id}.png")),
            Some("image/png")
        );
        assert_eq!(valid_canonical_filename("../secret.png"), None);
        assert_eq!(valid_canonical_filename(&format!("{id}.svg")), None);

        let valid = AttachmentInput {
            path: format!("{ATTACHMENT_DIR}/{id}.png"),
            media_type: "image/png".into(),
            name: "screen.png".into(),
        };
        assert_eq!(validate_and_convert_attachments(&[valid]).unwrap().len(), 1);

        for bad in [
            AttachmentInput {
                path: format!("/workspace/{id}.png"),
                media_type: "image/png".into(),
                name: "a.png".into(),
            },
            AttachmentInput {
                path: format!("{ATTACHMENT_DIR}/{id}.jpg"),
                media_type: "image/png".into(),
                name: "a.png".into(),
            },
            AttachmentInput {
                path: format!("{ATTACHMENT_DIR}/{id}.png"),
                media_type: "image/png".into(),
                name: "../bad.png".into(),
            },
        ] {
            assert!(validate_and_convert_attachments(&[bad]).is_err());
        }

        assert_eq!(
            sanitize_display_name("/tmp/dir/shot.png", "png"),
            "shot.png"
        );
        assert_eq!(sanitize_display_name("C:\\Users\\a\\x.jpg", "jpg"), "x.jpg");
        assert_eq!(sanitize_display_name("\r\n", "webp"), "image.webp");
    }
}
