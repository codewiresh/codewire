//! Scope validation, PR scope extraction, WebDAV/CAS key normalization, and
//! deterministic R2/S3 object key generation (docs/dev/BUILD-CACHE.md).

use sha2::{Digest, Sha256};
use thiserror::Error;

const PROTECTED_SCOPES: &[&str] = &["main", "release"];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScopeError {
    #[error("invalid scope name: {0}")]
    InvalidScope(&'static str),
    #[error("write scope template cannot resolve to a protected scope")]
    ProtectedScopeForbidden,
    #[error("could not extract pull request number from ref")]
    InvalidPullRequestRef,
    #[error("invalid cache object path")]
    InvalidPath,
    #[error("invalid sha256 digest")]
    InvalidDigest,
}

/// Validates a concrete cache scope name (`^[a-z0-9][a-z0-9._/-]{0,63}$`, no
/// `..`, leading/trailing `/`, or `//`).
pub fn validate_scope(scope: &str) -> Result<(), ScopeError> {
    if scope.is_empty() || scope.len() > 64 {
        return Err(ScopeError::InvalidScope("must be 1 to 64 characters"));
    }
    if scope.starts_with('/')
        || scope.ends_with('/')
        || scope.contains("//")
        || scope.contains("..")
    {
        return Err(ScopeError::InvalidScope(
            "invalid slash or traversal sequence",
        ));
    }
    let mut chars = scope.chars();
    let first = chars.next().unwrap_or_default();
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(ScopeError::InvalidScope(
            "must start with a lowercase letter or digit",
        ));
    }
    if !chars
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-' | '/'))
    {
        return Err(ScopeError::InvalidScope("contains unsupported characters"));
    }
    Ok(())
}

pub fn is_protected_scope(scope: &str) -> bool {
    PROTECTED_SCOPES.contains(&scope)
}

/// Validates an opt-in sandbox `cache_scope` value (`user`, `shared`, or
/// `shared/<slug>` where `<slug>` is a lowercase alphanumeric/hyphen slug and
/// total length is at most 64 characters). Strictly forbids protected scopes
/// (`main`, `release`), explicit `user/<other>`, `sandbox/<id>`, and path
/// traversal.
pub fn validate_opt_in_cache_scope(scope: &str) -> Result<(), ScopeError> {
    if is_protected_scope(scope) {
        return Err(ScopeError::ProtectedScopeForbidden);
    }
    if scope == "user" || scope == "shared" {
        return Ok(());
    }
    let Some(slug) = scope.strip_prefix("shared/") else {
        return Err(ScopeError::InvalidScope(
            "must be 'user', 'shared', or 'shared/<slug>'",
        ));
    };
    if slug.is_empty() || scope.len() > 64 {
        return Err(ScopeError::InvalidScope(
            "shared scope slug must be 1 to 57 characters",
        ));
    }
    let mut chars = slug.chars();
    let first = chars.next().unwrap_or_default();
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(ScopeError::InvalidScope(
            "shared scope slug must start with a lowercase letter or digit",
        ));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        return Err(ScopeError::InvalidScope(
            "shared scope slug may contain only lowercase letters, digits, and hyphens",
        ));
    }
    validate_scope(scope)?;
    Ok(())
}

/// Extracts a pull request number from `refs/pull/<n>/head` or
/// `refs/pull/<n>/merge`.
pub fn extract_pr_number(git_ref: &str) -> Option<&str> {
    let rest = git_ref.strip_prefix("refs/pull/")?;
    let (num, suffix) = rest.split_once('/')?;
    if !matches!(suffix, "head" | "merge") {
        return None;
    }
    if num.is_empty() || num.len() > 12 || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(num)
}

/// Resolves a `write_scope_template` (e.g. `main`, `pr/${pr}`) against a CI
/// JWT's `ref` claim.
pub fn resolve_write_scope_template(
    template: &str,
    git_ref: Option<&str>,
) -> Result<String, ScopeError> {
    let trimmed = template.trim();
    if trimmed.contains("${pr}") {
        let pr_num = git_ref
            .and_then(extract_pr_number)
            .ok_or(ScopeError::InvalidPullRequestRef)?;
        let resolved = trimmed.replace("${pr}", pr_num);
        validate_scope(&resolved)?;
        if is_protected_scope(&resolved) {
            return Err(ScopeError::ProtectedScopeForbidden);
        }
        Ok(resolved)
    } else {
        validate_scope(trimmed)?;
        Ok(trimmed.to_owned())
    }
}

/// Normalizes a WebDAV object path, rejecting empty paths, NUL bytes,
/// backslashes, and `..` / `.` traversal segments.
pub fn normalize_webdav_path(raw: &str) -> Result<String, ScopeError> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed.contains('\0')
        || trimmed.contains('\\')
    {
        return Err(ScopeError::InvalidPath);
    }
    let mut parts = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ScopeError::InvalidPath);
        }
        parts.push(segment);
    }
    Ok(parts.join("/"))
}

/// Validates a lowercase 64-character hexadecimal SHA-256 digest.
pub fn validate_sha256_hex(digest: &str) -> Result<&str, ScopeError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ScopeError::InvalidDigest);
    }
    Ok(digest)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Deterministic Slice 1 R2/S3 object key:
/// `orgs/<org_id>/scopes/<scope_hash>/<protocol>/<key_hash>`
pub fn deterministic_object_key(org_id: &str, scope: &str, protocol: &str, key: &str) -> String {
    let scope_hash = sha256_hex(scope.as_bytes());
    let key_hash = sha256_hex(key.as_bytes());
    format!("orgs/{org_id}/scopes/{scope_hash}/{protocol}/{key_hash}")
}

/// Deterministic prefix for purging one scope in an organization.
pub fn scope_prefix(org_id: &str, scope: &str) -> String {
    let scope_hash = sha256_hex(scope.as_bytes());
    format!("orgs/{org_id}/scopes/{scope_hash}/")
}
