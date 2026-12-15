//! OCI image reference validation shared by the API, orchestration, CLI, and
//! web dashboard.
//!
//! Enforces bounded, injection-safe OCI reference syntax compatible with both
//! admission CEL checks and `pod-runtime`'s OCI puller, while refusing private,
//! loopback, IP-literal, and internal registry hosts to prevent registry SSRF.

use std::net::Ipv4Addr;

use thiserror::Error;

/// Maximum length in bytes of an OCI image reference.
pub const MAX_OCI_IMAGE_REF_BYTES: usize = 512;

/// Suffixes that never name a public OCI registry.
const INTERNAL_REGISTRY_SUFFIXES: [&str; 8] = [
    "localhost",
    "local",
    "internal",
    "arpa",
    "cluster.local",
    "svc",
    "localdomain",
    "lan",
];

/// Why an OCI image reference was refused.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum OciImageRefError {
    #[error("Enter a workspace image reference.")]
    Empty,
    #[error("Workspace image reference must be at most {MAX_OCI_IMAGE_REF_BYTES} characters.")]
    TooLong,
    #[error(
        "Enter a valid OCI image reference (for example, python:3.12-slim or ghcr.io/org/image:tag)."
    )]
    InvalidSyntax,
    #[error("Private, loopback, IP-address, or internal registry hosts are not allowed.")]
    PrivateOrInternalRegistry,
}

/// Validates that `image` is a bounded, safe public OCI image reference.
pub fn validate_oci_image_ref(image: &str) -> Result<(), OciImageRefError> {
    let raw = image.trim();
    if raw.is_empty() {
        return Err(OciImageRefError::Empty);
    }
    if raw.len() > MAX_OCI_IMAGE_REF_BYTES {
        return Err(OciImageRefError::TooLong);
    }
    if raw.contains("://")
        || raw.contains("..")
        || raw.contains("//")
        || raw.starts_with('/')
        || raw.ends_with('/')
        || !raw.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'@' | b'-')
        })
    {
        return Err(OciImageRefError::InvalidSyntax);
    }

    let before_digest = match raw.split_once('@') {
        Some((prefix, digest)) => {
            if prefix.is_empty() || digest.contains('@') {
                return Err(OciImageRefError::InvalidSyntax);
            }
            let Some(hex) = digest.strip_prefix("sha256:") else {
                return Err(OciImageRefError::InvalidSyntax);
            };
            if !lowercase_hex(hex, 64) {
                return Err(OciImageRefError::InvalidSyntax);
            }
            prefix
        }
        None => raw,
    };

    let last_slash = before_digest.rfind('/');
    let (repo_part, tag) = match before_digest.rfind(':') {
        Some(colon) if last_slash.is_none_or(|slash| colon > slash) => {
            (&before_digest[..colon], Some(&before_digest[colon + 1..]))
        }
        _ => (before_digest, None),
    };
    if let Some(tag) = tag
        && (tag.is_empty()
            || tag.len() > 128
            || tag.starts_with('.')
            || tag.starts_with('-')
            || !tag
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')))
    {
        return Err(OciImageRefError::InvalidSyntax);
    }

    if repo_part.is_empty() || repo_part.starts_with('/') || repo_part.ends_with('/') {
        return Err(OciImageRefError::InvalidSyntax);
    }

    let segments: Vec<&str> = repo_part.split('/').collect();
    let path_segments = if has_explicit_registry(&segments) {
        validate_public_registry_host(segments[0])?;
        &segments[1..]
    } else {
        &segments[..]
    };

    if path_segments.is_empty()
        || !path_segments.iter().all(|segment| {
            !segment.is_empty()
                && segment.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'.' | b'_' | b'-')
                })
        })
    {
        return Err(OciImageRefError::InvalidSyntax);
    }

    Ok(())
}

/// Convenience boolean wrapper around [`validate_oci_image_ref`].
pub fn is_valid_oci_image_ref(image: &str) -> bool {
    validate_oci_image_ref(image).is_ok()
}

/// Returns the explicit registry host (without port) if `image` names one
/// (for example, `Some("ghcr.io")` for `ghcr.io/org/app:1`), or `None` for
/// unqualified Docker Hub references such as `python:3.12-slim`.
pub fn registry_host_of(image: &str) -> Option<&str> {
    let raw = image.trim();
    if raw.is_empty() {
        return None;
    }
    let before_digest = raw.split_once('@').map_or(raw, |(prefix, _)| prefix);
    let last_slash = before_digest.rfind('/');
    let repo_part = match before_digest.rfind(':') {
        Some(colon) if last_slash.is_none_or(|slash| colon > slash) => &before_digest[..colon],
        _ => before_digest,
    };
    let segments: Vec<&str> = repo_part.split('/').collect();
    if !has_explicit_registry(&segments) {
        return None;
    }
    let host = segments[0];
    Some(host.split_once(':').map_or(host, |(name, _)| name))
}

fn has_explicit_registry(segments: &[&str]) -> bool {
    segments.len() >= 2
        && (segments[0].contains('.')
            || segments[0].contains(':')
            || segments[0].eq_ignore_ascii_case("localhost"))
}

fn validate_public_registry_host(host: &str) -> Result<(), OciImageRefError> {
    let (name, port) = match host.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    if let Some(port) = port {
        let Ok(parsed) = port.parse::<u16>() else {
            return Err(OciImageRefError::InvalidSyntax);
        };
        if parsed == 0 {
            return Err(OciImageRefError::InvalidSyntax);
        }
    }
    if name.is_empty()
        || name.starts_with('.')
        || name.ends_with('.')
        || name.starts_with('-')
        || name.ends_with('-')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return Err(OciImageRefError::InvalidSyntax);
    }

    let lower = name.to_ascii_lowercase();
    if lower.parse::<Ipv4Addr>().is_ok()
        || lower
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.starts_with(|c: char| c.is_ascii_digit()))
    {
        return Err(OciImageRefError::PrivateOrInternalRegistry);
    }
    if !lower.contains('.')
        || INTERNAL_REGISTRY_SUFFIXES
            .iter()
            .any(|suffix| lower == *suffix || lower.ends_with(&format!(".{suffix}")))
    {
        return Err(OciImageRefError::PrivateOrInternalRegistry);
    }

    Ok(())
}

fn lowercase_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_public_oci_image_references() {
        let digest = "a".repeat(64);
        for valid in [
            "ubuntu:24.04",
            "alpine:3.21",
            "python:3.12-slim",
            "debian",
            "org/app:v1.2.3",
            "ghcr.io/example/workspace:latest",
            "registry.example.invalid:5000/team/app:1.0",
            &format!("ghcr.io/example/app@sha256:{digest}"),
            &format!("registry.example.invalid/app:24.04@sha256:{digest}"),
        ] {
            assert_eq!(
                validate_oci_image_ref(valid),
                Ok(()),
                "expected valid: {valid}"
            );
        }
    }

    #[test]
    fn rejects_malformed_oci_image_references() {
        assert_eq!(validate_oci_image_ref(""), Err(OciImageRefError::Empty));
        assert_eq!(validate_oci_image_ref("   "), Err(OciImageRefError::Empty));
        assert_eq!(
            validate_oci_image_ref(&"a".repeat(513)),
            Err(OciImageRefError::TooLong)
        );
        for invalid in [
            "http://docker.io/library/ubuntu:24.04",
            "https://ghcr.io/org/app:latest",
            "user:pass@ghcr.io/org/app:latest",
            "ubuntu:24.04; id",
            "ubuntu 24.04",
            "ghcr.io/org/../escape:latest",
            "ghcr.io/org//app:latest",
            "/ubuntu:24.04",
            "ubuntu:24.04/",
            "ghcr.io/org/app@sha256:short",
            "ghcr.io/org/app@md5:1234",
            "ghcr.io/Org/App:latest",
            "ubuntu:-badtag",
            "ubuntu:.badtag",
            "registry.example.invalid:0/org/app:latest",
            "[::1]:5000/org/app:latest",
        ] {
            assert_eq!(
                validate_oci_image_ref(invalid),
                Err(OciImageRefError::InvalidSyntax),
                "expected syntax error: {invalid}"
            );
        }
    }

    #[test]
    fn rejects_private_loopback_ip_and_internal_registry_hosts() {
        for private in [
            "localhost/app:latest",
            "localhost:5000/app:latest",
            "LOCALHOST:5000/app:latest",
            "sub.localhost/app:latest",
            "127.0.0.1/app:latest",
            "127.0.0.1:5000/app:latest",
            "169.254.169.254/latest/meta-data:1",
            "10.0.0.1:5000/org/app:latest",
            "192.168.1.5/org/app:latest",
            "172.16.0.10:5000/org/app:latest",
            "registry.local/org/app:latest",
            "registry.internal/org/app:latest",
            "registry.svc.cluster.local/org/app:latest",
            "registry.default.svc/org/app:latest",
            "metadata:80/org/app:latest",
            "1.2.3.0x4/org/app:latest",
        ] {
            assert_eq!(
                validate_oci_image_ref(private),
                Err(OciImageRefError::PrivateOrInternalRegistry),
                "expected private/internal refusal: {private}"
            );
        }
    }

    #[test]
    fn extracts_explicit_registry_host() {
        assert_eq!(registry_host_of("python:3.12-slim"), None);
        assert_eq!(registry_host_of("org/app:latest"), None);
        assert_eq!(registry_host_of("ghcr.io/org/app:latest"), Some("ghcr.io"));
        assert_eq!(
            registry_host_of("registry.example.com:5000/org/app@sha256:abc"),
            Some("registry.example.com")
        );
    }
}
