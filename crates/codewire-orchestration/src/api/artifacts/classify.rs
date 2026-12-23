//! Filename sanitization, destination path validation, and server-side content
//! classification for Codewire Artifacts (`docs/dev/ARTIFACTS.md`, #8074).

use codewire_server_core::AppError;

pub const MAX_ARTIFACT_BYTES: i64 = 50 * 1024 * 1024;
pub const MAX_INLINE_MARKDOWN_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_INLINE_IMAGE_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_CHUNK_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_ORG_QUOTA_BYTES: i64 = 5 * 1024 * 1024 * 1024;
pub const MAX_CONCURRENT_ORG_UPLOADS: i64 = 32;
pub const DEFAULT_COMPLETION_MEMORY_BUDGET_BYTES: usize = 128 * 1024 * 1024;
const MAX_FILENAME_BYTES: usize = 255;
const MAX_TITLE_BYTES: usize = 255;
const MAX_PUBLISHER_LABEL_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactVisibility {
    Private,
    OrgMembers,
}

impl ArtifactVisibility {
    pub fn as_db(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::OrgMembers => "org_members",
        }
    }

    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "private" => Some(Self::Private),
            "org_members" => Some(Self::OrgMembers),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactRenderKind {
    Markdown,
    Image,
    Download,
}

impl ArtifactRenderKind {
    pub fn as_db(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Image => "image",
            Self::Download => "download",
        }
    }

    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "markdown" => Some(Self::Markdown),
            "image" => Some(Self::Image),
            "download" => Some(Self::Download),
            _ => None,
        }
    }
}

/// Validates and normalizes an artifact basename. Rejects path separators,
/// traversal components, control characters, and oversized names.
pub fn sanitize_filename(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("filename is required".into()));
    }
    if trimmed.len() > MAX_FILENAME_BYTES {
        return Err(AppError::BadRequest("filename exceeds 255 bytes".into()));
    }
    if trimmed == "." || trimmed == ".." {
        return Err(AppError::BadRequest(
            "filename must not be '.' or '..'".into(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
    {
        return Err(AppError::BadRequest(
            "filename must be a plain basename without path separators or control characters"
                .into(),
        ));
    }
    Ok(trimmed.to_owned())
}

pub fn sanitize_title(raw: &str, fallback_filename: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    let value = if trimmed.is_empty() {
        fallback_filename
    } else {
        trimmed
    };
    if value.len() > MAX_TITLE_BYTES {
        return Err(AppError::BadRequest("title exceeds 255 bytes".into()));
    }
    if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(AppError::BadRequest(
            "title must not contain control characters".into(),
        ));
    }
    Ok(value.to_owned())
}

pub fn sanitize_publisher_label(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_PUBLISHER_LABEL_BYTES {
        return Err(AppError::BadRequest(
            "publisher_label exceeds 64 bytes".into(),
        ));
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(AppError::BadRequest(
            "publisher_label must not contain control characters".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates a Send to Sandbox destination path (defaults to
/// `/workspace/<filename>`). Rejects relative paths, NUL/control bytes, and
/// `..` traversal components.
pub fn validate_destination_path(raw: &str, filename: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    let candidate = if trimmed.is_empty() {
        format!("/workspace/{filename}")
    } else {
        trimmed.to_owned()
    };
    if !candidate.starts_with('/') {
        return Err(AppError::BadRequest(
            "destination_path must be an absolute path".into(),
        ));
    }
    if candidate.len() > 1024 {
        return Err(AppError::BadRequest(
            "destination_path exceeds 1024 bytes".into(),
        ));
    }
    if candidate.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(AppError::BadRequest(
            "destination_path must not contain control characters".into(),
        ));
    }
    if candidate.ends_with('/') {
        return Err(AppError::BadRequest(
            "destination_path must name a file, not a directory".into(),
        ));
    }
    for segment in candidate.split('/') {
        if segment == ".." {
            return Err(AppError::BadRequest(
                "destination_path must not contain '..' segments".into(),
            ));
        }
    }
    Ok(candidate)
}

/// Server-side content classification from actual file bytes and extension.
///
/// Never trusts client-supplied MIME types. Only verified raster images (PNG,
/// JPEG, WebP, GIF <= 10 MiB) and valid UTF-8 Markdown (<= 2 MiB) render
/// inline; HTML, SVG, PDF, binaries, and oversized files are always
/// `ArtifactRenderKind::Download`.
pub fn classify_content(filename: &str, bytes: &[u8]) -> (&'static str, ArtifactRenderKind) {
    if let Some(mime) = sniff_raster_image(bytes) {
        let kind = if bytes.len() <= MAX_INLINE_IMAGE_BYTES {
            ArtifactRenderKind::Image
        } else {
            ArtifactRenderKind::Download
        };
        return (mime, kind);
    }

    let ext = filename
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();

    if matches!(ext.as_str(), "md" | "markdown") && std::str::from_utf8(bytes).is_ok() {
        let kind = if bytes.len() <= MAX_INLINE_MARKDOWN_BYTES {
            ArtifactRenderKind::Markdown
        } else {
            ArtifactRenderKind::Download
        };
        return ("text/markdown; charset=utf-8", kind);
    }

    if bytes.starts_with(b"%PDF-") {
        return ("application/pdf", ArtifactRenderKind::Download);
    }

    if std::str::from_utf8(bytes).is_ok() {
        match ext.as_str() {
            "json" => {
                return (
                    "application/json; charset=utf-8",
                    ArtifactRenderKind::Download,
                );
            }
            "csv" => return ("text/csv; charset=utf-8", ArtifactRenderKind::Download),
            "txt" | "log" | "yaml" | "yml" | "toml" => {
                return ("text/plain; charset=utf-8", ArtifactRenderKind::Download);
            }
            _ => {}
        }
    }

    ("application/octet-stream", ArtifactRenderKind::Download)
}

fn sniff_raster_image(bytes: &[u8]) -> Option<&'static str> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_markdown_and_raster_images_inline() {
        assert_eq!(
            classify_content("report.md", b"# Hello\n\nWorld"),
            ("text/markdown; charset=utf-8", ArtifactRenderKind::Markdown)
        );
        assert_eq!(
            classify_content("chart.png", b"\x89PNG\r\n\x1a\n\x00\x00"),
            ("image/png", ArtifactRenderKind::Image)
        );
        assert_eq!(
            classify_content("photo.jpg", b"\xff\xd8\xff\xe0rest"),
            ("image/jpeg", ArtifactRenderKind::Image)
        );
        assert_eq!(
            classify_content("pic.webp", b"RIFF1234WEBPdata"),
            ("image/webp", ArtifactRenderKind::Image)
        );
    }

    #[test]
    fn html_and_svg_are_never_rendered_inline() {
        assert_eq!(
            classify_content("page.html", b"<!doctype html><script>alert(1)</script>"),
            ("application/octet-stream", ArtifactRenderKind::Download)
        );
        assert_eq!(
            classify_content(
                "icon.svg",
                b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"
            ),
            ("application/octet-stream", ArtifactRenderKind::Download)
        );
    }

    #[test]
    fn oversized_markdown_falls_back_to_download() {
        let big = vec![b'a'; MAX_INLINE_MARKDOWN_BYTES + 1];
        assert_eq!(
            classify_content("huge.md", &big),
            ("text/markdown; charset=utf-8", ArtifactRenderKind::Download)
        );
    }

    #[test]
    fn filename_and_destination_reject_traversal() {
        assert!(sanitize_filename("../secret.md").is_err());
        assert!(sanitize_filename("dir/report.md").is_err());
        assert!(sanitize_filename("report.md").is_ok());

        assert_eq!(
            validate_destination_path("", "report.md").unwrap(),
            "/workspace/report.md"
        );
        assert!(validate_destination_path("relative/report.md", "report.md").is_err());
        assert!(validate_destination_path("/workspace/../etc/passwd", "report.md").is_err());
        assert!(validate_destination_path("/workspace/", "report.md").is_err());
    }
}
