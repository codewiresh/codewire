//! Shared structured status, bounded metadata, and fingerprint validation for
//! multi-agent orchestration primitives (`cw report`, `cw inbox`, `cw wait`).

use std::collections::BTreeMap;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{ReportArgs, trimmed_str};

/// Parsed target peer and text for `cw report [PEER] --status ... TEXT`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ReportTarget<'a> {
    pub(crate) environment: Option<&'a str>,
    pub(crate) text: String,
}

impl ReportArgs {
    pub(crate) fn target(&self) -> ReportTarget<'_> {
        let (environment, words) = match (
            self.in_environment.as_deref().and_then(trimmed_str),
            self.positionals.as_slice(),
        ) {
            (Some(env), words) => (Some(env), words),
            (None, [env, words @ ..]) if !words.is_empty() => (Some(env.as_str()), words),
            (None, words) => (None, words),
        };
        ReportTarget {
            environment,
            text: words.join(" "),
        }
    }
}

pub(crate) const MAX_META_KEYS: usize = 16;
pub(crate) const MAX_META_KEY_BYTES: usize = 64;
pub(crate) const MAX_META_VALUE_BYTES: usize = 512;
pub(crate) const MAX_META_TOTAL_BYTES: usize = 4096;
pub(crate) const MAX_REPORT_TEXT_BYTES: usize = 64 * 1024;
pub(crate) const MAX_WAIT_ANY_MESSAGES: usize = 32;

/// Closed status enum for passive worker-to-coordinator reports (`cw report --status`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReportStatus {
    /// Deliverable is complete and ready for coordinator action.
    Done,
    /// Worker cannot proceed without intervention or an external prerequisite.
    Blocked,
    /// Worker is parked waiting on a downstream dependency or external check.
    Waiting,
    /// Non-terminal checkpoint update while work continues.
    Progress,
    /// Work terminated with an unrecoverable failure.
    Failed,
}

impl ReportStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Blocked => "blocked",
            Self::Waiting => "waiting",
            Self::Progress => "progress",
            Self::Failed => "failed",
        }
    }
}

impl std::fmt::Display for ReportStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ReportValidationError {
    #[error("report text must not be empty")]
    EmptyText,
    #[error("report text exceeds the 64 KiB limit ({actual} bytes)")]
    TextTooLong { actual: usize },
    #[error("invalid --meta entry {raw:?}: expected KEY=VALUE")]
    MissingEquals { raw: String },
    #[error("duplicate --meta key {key:?}")]
    DuplicateKey { key: String },
    #[error(
        "invalid --meta key {key:?}: must be 1–{MAX_META_KEY_BYTES} ASCII bytes matching [a-z0-9_.-]"
    )]
    InvalidKey { key: String },
    #[error("--meta value for {key:?} must not contain NUL bytes")]
    ValueContainsNul { key: String },
    #[error("--meta value for {key:?} exceeds {MAX_META_VALUE_BYTES} bytes ({actual} bytes)")]
    ValueTooLong { key: String, actual: usize },
    #[error("too many --meta entries ({actual}); maximum is {MAX_META_KEYS}")]
    TooManyKeys { actual: usize },
    #[error("combined --meta size exceeds {MAX_META_TOTAL_BYTES} bytes ({actual} bytes)")]
    TotalTooLarge { actual: usize },
}

pub(crate) fn validate_report_text(text: &str) -> Result<&str, ReportValidationError> {
    if text.trim().is_empty() {
        return Err(ReportValidationError::EmptyText);
    }
    if text.len() > MAX_REPORT_TEXT_BYTES {
        return Err(ReportValidationError::TextTooLong { actual: text.len() });
    }
    Ok(text)
}

fn is_valid_meta_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_META_KEY_BYTES
        && key.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

/// Parses repeatable `--meta KEY=VALUE` flags once at the CLI boundary into a
/// validated, bounded map.
pub(crate) fn parse_meta_pairs(
    raw_pairs: &[String],
) -> Result<BTreeMap<String, String>, ReportValidationError> {
    let mut map = BTreeMap::new();
    for raw in raw_pairs {
        let Some((key, value)) = raw.split_once('=') else {
            return Err(ReportValidationError::MissingEquals { raw: raw.clone() });
        };
        if !is_valid_meta_key(key) {
            return Err(ReportValidationError::InvalidKey {
                key: key.to_owned(),
            });
        }
        if map.contains_key(key) {
            return Err(ReportValidationError::DuplicateKey {
                key: key.to_owned(),
            });
        }
        map.insert(key.to_owned(), value.to_owned());
    }
    validate_metadata(&map)?;
    Ok(map)
}

/// Enforces all metadata bounds (count, key syntax, value length, total size).
pub(crate) fn validate_metadata(
    meta: &BTreeMap<String, String>,
) -> Result<(), ReportValidationError> {
    if meta.len() > MAX_META_KEYS {
        return Err(ReportValidationError::TooManyKeys { actual: meta.len() });
    }
    let mut total_bytes: usize = 0;
    for (key, value) in meta {
        if !is_valid_meta_key(key) {
            return Err(ReportValidationError::InvalidKey { key: key.clone() });
        }
        if value.as_bytes().contains(&0) {
            return Err(ReportValidationError::ValueContainsNul { key: key.clone() });
        }
        if value.len() > MAX_META_VALUE_BYTES {
            return Err(ReportValidationError::ValueTooLong {
                key: key.clone(),
                actual: value.len(),
            });
        }
        total_bytes = total_bytes
            .saturating_add(key.len())
            .saturating_add(value.len());
    }
    if total_bytes > MAX_META_TOTAL_BYTES {
        return Err(ReportValidationError::TotalTooLarge {
            actual: total_bytes,
        });
    }
    Ok(())
}

/// Computes a deterministic SHA-256 hex digest over status, text, and sorted
/// metadata pairs (length-prefixed so distinct boundaries cannot collide).
pub(crate) fn compute_report_fingerprint(
    status: ReportStatus,
    text: &str,
    metadata: &BTreeMap<String, String>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"cw-report-v1\0");
    let len_le = |n: usize| u64::try_from(n).unwrap_or(u64::MAX).to_le_bytes();
    let status_bytes = status.as_str().as_bytes();
    hasher.update(len_le(status_bytes.len()));
    hasher.update(status_bytes);
    hasher.update(len_le(text.len()));
    hasher.update(text.as_bytes());
    hasher.update(len_le(metadata.len()));
    for (k, v) in metadata {
        hasher.update(len_le(k.len()));
        hasher.update(k.as_bytes());
        hasher.update(len_le(v.len()));
        hasher.update(v.as_bytes());
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        // Writing to an in-memory String cannot fail.
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_metadata_and_rejects_every_bound_violation() {
        let ok = parse_meta_pairs(&[
            "pr=7712".into(),
            "wait_for=ci.green-1".into(),
            "empty=".into(),
        ])
        .unwrap();
        assert_eq!(ok.get("pr").map(String::as_str), Some("7712"));
        assert_eq!(ok.get("wait_for").map(String::as_str), Some("ci.green-1"));
        assert_eq!(ok.get("empty").map(String::as_str), Some(""));

        assert!(matches!(
            parse_meta_pairs(&["noequals".into()]),
            Err(ReportValidationError::MissingEquals { .. })
        ));
        assert!(matches!(
            parse_meta_pairs(&["Upper=1".into()]),
            Err(ReportValidationError::InvalidKey { .. })
        ));
        assert!(matches!(
            parse_meta_pairs(&["=val".into()]),
            Err(ReportValidationError::InvalidKey { .. })
        ));
        assert!(matches!(
            parse_meta_pairs(&[format!("{}=1", "a".repeat(MAX_META_KEY_BYTES + 1))]),
            Err(ReportValidationError::InvalidKey { .. })
        ));
        assert!(matches!(
            parse_meta_pairs(&["k=1".into(), "k=2".into()]),
            Err(ReportValidationError::DuplicateKey { .. })
        ));
        assert!(matches!(
            parse_meta_pairs(&["k=a\0b".into()]),
            Err(ReportValidationError::ValueContainsNul { .. })
        ));
        assert!(matches!(
            parse_meta_pairs(&[format!("k={}", "x".repeat(MAX_META_VALUE_BYTES + 1))]),
            Err(ReportValidationError::ValueTooLong { .. })
        ));

        let seventeen: Vec<String> = (0..=MAX_META_KEYS).map(|i| format!("k{i}=v")).collect();
        assert!(matches!(
            parse_meta_pairs(&seventeen),
            Err(ReportValidationError::TooManyKeys { .. })
        ));

        // 9 keys * 500 bytes = 4500 > 4096 total cap
        let oversized_total: Vec<String> = (0..9)
            .map(|i| format!("k{i}={}", "v".repeat(500)))
            .collect();
        assert!(matches!(
            parse_meta_pairs(&oversized_total),
            Err(ReportValidationError::TotalTooLarge { .. })
        ));
    }

    #[test]
    fn validates_text_and_hashes_canonical_boundaries() {
        assert!(matches!(
            validate_report_text("   \n\t "),
            Err(ReportValidationError::EmptyText)
        ));
        assert!(matches!(
            validate_report_text(&"a".repeat(MAX_REPORT_TEXT_BYTES + 1)),
            Err(ReportValidationError::TextTooLong { .. })
        ));
        assert!(validate_report_text(&"a".repeat(MAX_REPORT_TEXT_BYTES)).is_ok());

        let m1 = parse_meta_pairs(&["a=bc".into()]).unwrap();
        let m2 = parse_meta_pairs(&["ab=c".into()]).unwrap();
        let h1 = compute_report_fingerprint(ReportStatus::Done, "hi", &m1);
        let h2 = compute_report_fingerprint(ReportStatus::Done, "hi", &m2);
        let h3 = compute_report_fingerprint(ReportStatus::Blocked, "hi", &m1);
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, h2);
        assert_ne!(h1, h3);
    }
}
