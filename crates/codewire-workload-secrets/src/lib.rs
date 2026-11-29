#![forbid(unsafe_code)]

//! Bounded workload-secret metadata resolution and input validation.
//!
//! Storage inventory is metadata-only. A selected source can additionally
//! supply a bounded, transient environment projection to an authenticated
//! launcher. Provider credentials do not use this delivery format; the listed
//! direct delivery exceptions, the Sandbox creator's personal Codex login and
//! Claude sign-in, have their own sealed formats in [`seal_codex_login`] and
//! [`seal_claude_login`].

// Predates this workspace lint; #4125 tracks removing the allow.
#![allow(clippy::unwrap_used)]

mod antigravity_login;
mod claude_login;
mod codex_login;
mod composition_plan;
mod launch;
#[cfg(unix)]
pub mod launcher;

pub use antigravity_login::{
    AntigravityLogin, AntigravityLoginError, MAX_ANTIGRAVITY_ACCOUNT_HINT_BYTES,
    MAX_SEALED_ANTIGRAVITY_LOGIN_BYTES, OpenedAntigravityLogin, seal_antigravity_login,
};
pub use claude_login::{
    ClaudeLogin, ClaudeLoginError, MAX_CLAUDE_LOGIN_SCOPE_BYTES, MAX_CLAUDE_LOGIN_SCOPES,
    MAX_CLAUDE_LOGIN_TIER_BYTES, MAX_CLAUDE_LOGIN_TOKEN_BYTES, MAX_SEALED_CLAUDE_LOGIN_BYTES,
    OpenedClaudeLogin, seal_claude_login,
};
pub use codex_login::{
    CodexLogin, CodexLoginBinding, CodexLoginContext, CodexLoginError,
    MAX_CODEX_LOGIN_ACCOUNT_ID_BYTES, MAX_CODEX_LOGIN_CREDENTIAL_ID_BYTES,
    MAX_CODEX_LOGIN_LIFETIME_MS, MAX_CODEX_LOGIN_TOKEN_BYTES, MAX_SEALED_CODEX_LOGIN_BYTES,
    OpenedCodexLogin, seal_codex_login,
};
pub use composition_plan::{ProjectionCompositionPlan, ProjectionSourceInventory};

pub use launch::{
    EnvironmentProjection, MAX_ENVIRONMENT_PROJECTION_BYTES, MAX_PROJECTION_LIFETIME_MS,
    MAX_SEALED_ENVIRONMENT_PROJECTION_BYTES, PROJECTION_REQUEST_LIFETIME_MS, ProjectionContext,
    ProjectionContributor, ProjectionError, ProjectionRecipient, compose_environment_projection,
    seal_environment_projection, seal_environment_projection_fragment,
    validate_projection_recipient,
};

use std::collections::BTreeMap;

use thiserror::Error;

pub const MAX_WORKLOAD_SECRETS: usize = 256;
pub const MAX_WORKLOAD_SECRET_KEY_BYTES: usize = 255;
pub const MAX_WORKLOAD_SECRET_VALUE_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum WorkloadSecretSource {
    Organization,
    Project,
    ProjectEnvironment,
    User,
    ExplicitEnvironment,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedWorkloadSecretMetadata {
    pub key: String,
    pub source: WorkloadSecretSource,
    pub overridden_sources: Vec<WorkloadSecretSource>,
}

/// Resolves key-only source metadata supplied from lowest to highest precedence.
pub fn resolve_workload_secret_metadata<'a>(
    source_keys: impl IntoIterator<Item = (WorkloadSecretSource, &'a str)>,
) -> Result<Vec<ResolvedWorkloadSecretMetadata>, WorkloadSecretCodecError> {
    let mut sources = BTreeMap::<String, Vec<WorkloadSecretSource>>::new();
    let mut previous_source = None;
    for (source, key) in source_keys {
        if previous_source.is_some_and(|previous| source < previous) {
            return Err(WorkloadSecretCodecError::NonCanonicalOrdering);
        }
        previous_source = Some(source);
        validate_workload_secret_key(key)?;
        let entry = sources.entry(key.to_owned()).or_default();
        if entry.last() == Some(&source) {
            return Err(WorkloadSecretCodecError::NonCanonicalOrdering);
        }
        entry.push(source);
        if sources.len() > MAX_WORKLOAD_SECRETS {
            return Err(WorkloadSecretCodecError::InvalidEntryCount);
        }
    }
    sources
        .into_iter()
        .map(|(key, mut ordered)| {
            let source = ordered
                .pop()
                .ok_or(WorkloadSecretCodecError::InvalidEntryCount)?;
            Ok(ResolvedWorkloadSecretMetadata {
                key,
                source,
                overridden_sources: ordered,
            })
        })
        .collect()
}

/// Validates one canonical environment-style workload-secret key.
pub fn validate_workload_secret_key(key: &str) -> Result<(), WorkloadSecretCodecError> {
    let mut bytes = key.bytes();
    if key.is_empty()
        || key.len() > MAX_WORKLOAD_SECRET_KEY_BYTES
        || !bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(WorkloadSecretCodecError::InvalidKey);
    }
    Ok(())
}

/// The longest secret project name.
pub const MAX_SECRET_PROJECT_NAME_BYTES: usize = 64;

/// A secret project name outside the one grammar both stores keep.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error(
    "a secret project name starts with a letter or digit and has only letters, digits, '-', '_' and '.', at most 64 characters"
)]
pub struct InvalidSecretProjectName;

/// Validates a secret project name: the grammar the local store has always
/// kept, which `cw` checks before either store and the platform enforces too
/// (docs/dev/CLI-PARITY.md, S4).
pub fn validate_secret_project_name(name: &str) -> Result<(), InvalidSecretProjectName> {
    let mut bytes = name.bytes();
    if name.len() > MAX_SECRET_PROJECT_NAME_BYTES
        || !bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(InvalidSecretProjectName);
    }
    Ok(())
}

/// A secret project environment name outside the one grammar both stores keep
/// (#6314; docs/dev/SECRETS-AND-CREDENTIALS.md, "Project environments").
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error(
    "an environment name starts with a letter or digit and has only letters, digits, -, _ and ., up to 64"
)]
pub struct InvalidSecretProjectEnvironmentName;

/// Validates a secret project environment name: the same grammar as a secret
/// project name (#6314).
pub fn validate_secret_project_environment_name(
    name: &str,
) -> Result<(), InvalidSecretProjectEnvironmentName> {
    validate_secret_project_name(name).map_err(|_| InvalidSecretProjectEnvironmentName)
}

/// Validates one workload-secret value without rendering or retaining it.
pub fn validate_workload_secret_value(value: &[u8]) -> Result<(), WorkloadSecretCodecError> {
    if value.is_empty()
        || value.len() > MAX_WORKLOAD_SECRET_VALUE_BYTES
        || value.contains(&0)
        || std::str::from_utf8(value).is_err()
    {
        return Err(WorkloadSecretCodecError::InvalidValue);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum WorkloadSecretCodecError {
    #[error("workload-secret entry count is invalid")]
    InvalidEntryCount,
    #[error("workload-secret key is invalid")]
    InvalidKey,
    #[error("workload-secret value is invalid")]
    InvalidValue,
    #[error("workload-secret entries are not canonically ordered")]
    NonCanonicalOrdering,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_project_names_use_the_local_grammar() {
        for valid in ["web", "Web-2", "app_1.prod", "9lives", &"a".repeat(64)] {
            assert_eq!(validate_secret_project_name(valid), Ok(()), "{valid}");
        }
        for invalid in [
            "",
            "bad name",
            "-web",
            ".web",
            "_web",
            "web/prod",
            "web:prod",
            "café",
            &"a".repeat(65),
        ] {
            assert_eq!(
                validate_secret_project_name(invalid),
                Err(InvalidSecretProjectName),
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn workload_secret_key_validation_uses_one_canonical_grammar() {
        let below_maximum = format!("A{}", "_".repeat(MAX_WORKLOAD_SECRET_KEY_BYTES - 2));
        let maximum = format!("A{}", "_".repeat(MAX_WORKLOAD_SECRET_KEY_BYTES - 1));
        let too_long = format!("A{}", "_".repeat(MAX_WORKLOAD_SECRET_KEY_BYTES));

        assert_eq!(below_maximum.len(), 254);
        assert_eq!(maximum.len(), 255);
        assert_eq!(too_long.len(), 256);
        for valid in [&below_maximum, &maximum] {
            assert!(validate_workload_secret_key(valid).is_ok());
        }
        assert!(validate_workload_secret_key(&too_long).is_err());
        assert!(validate_workload_secret_key("_UNDERSCORE_FIRST").is_ok());
        assert!(validate_workload_secret_key("1DIGIT_FIRST").is_err());
    }

    #[test]
    fn shared_value_validation_is_bounded_and_content_preserving() {
        assert!(validate_workload_secret_value(b" leading and trailing \n").is_ok());
        assert!(validate_workload_secret_value(b"").is_err());
        assert!(validate_workload_secret_value(b"contains\0nul").is_err());
        assert!(validate_workload_secret_value(&[0xff]).is_err());
        assert!(
            validate_workload_secret_value(&vec![b'x'; MAX_WORKLOAD_SECRET_VALUE_BYTES]).is_ok()
        );
        assert!(
            validate_workload_secret_value(&vec![b'x'; MAX_WORKLOAD_SECRET_VALUE_BYTES + 1])
                .is_err()
        );
    }

    #[test]
    fn metadata_resolution_is_sorted_bounded_and_uses_last_source_as_winner() {
        let inputs = [
            (WorkloadSecretSource::Organization, "SHARED"),
            (WorkloadSecretSource::Project, "PROJECT_ONLY"),
            (WorkloadSecretSource::Project, "SHARED"),
            (WorkloadSecretSource::User, "SHARED"),
            (WorkloadSecretSource::ExplicitEnvironment, "EXPLICIT"),
            (WorkloadSecretSource::ExplicitEnvironment, "SHARED"),
        ];
        assert_eq!(
            resolve_workload_secret_metadata(inputs).unwrap(),
            vec![
                ResolvedWorkloadSecretMetadata {
                    key: "EXPLICIT".into(),
                    source: WorkloadSecretSource::ExplicitEnvironment,
                    overridden_sources: vec![],
                },
                ResolvedWorkloadSecretMetadata {
                    key: "PROJECT_ONLY".into(),
                    source: WorkloadSecretSource::Project,
                    overridden_sources: vec![],
                },
                ResolvedWorkloadSecretMetadata {
                    key: "SHARED".into(),
                    source: WorkloadSecretSource::ExplicitEnvironment,
                    overridden_sources: vec![
                        WorkloadSecretSource::Organization,
                        WorkloadSecretSource::Project,
                        WorkloadSecretSource::User,
                    ],
                },
            ]
        );
        assert!(
            resolve_workload_secret_metadata([
                (WorkloadSecretSource::User, "SHARED"),
                (WorkloadSecretSource::Project, "SHARED"),
            ])
            .is_err()
        );
        assert!(
            resolve_workload_secret_metadata([
                (WorkloadSecretSource::User, "SHARED"),
                (WorkloadSecretSource::User, "SHARED"),
            ])
            .is_err()
        );
        assert!(
            resolve_workload_secret_metadata([(
                WorkloadSecretSource::Organization,
                "1DIGIT_FIRST",
            )])
            .is_err()
        );
        assert!(
            resolve_workload_secret_metadata([(WorkloadSecretSource::Organization, "unsafe/key",)])
                .is_err()
        );
    }

    #[test]
    fn project_environment_overrides_project_and_yields_to_user() {
        let inputs = [
            (WorkloadSecretSource::Organization, "SHARED"),
            (WorkloadSecretSource::Project, "SHARED"),
            (WorkloadSecretSource::Project, "INHERITED"),
            (WorkloadSecretSource::ProjectEnvironment, "SHARED"),
            (WorkloadSecretSource::ProjectEnvironment, "ENV_ONLY"),
            (WorkloadSecretSource::User, "USER_WINS"),
            (WorkloadSecretSource::ExplicitEnvironment, "EXPLICIT"),
        ];
        let resolved = resolve_workload_secret_metadata(inputs).unwrap();
        let by_key: BTreeMap<_, _> = resolved
            .into_iter()
            .map(|entry| (entry.key.clone(), entry))
            .collect();
        assert_eq!(
            by_key["SHARED"].source,
            WorkloadSecretSource::ProjectEnvironment
        );
        assert_eq!(
            by_key["SHARED"].overridden_sources,
            vec![
                WorkloadSecretSource::Organization,
                WorkloadSecretSource::Project
            ]
        );
        assert_eq!(by_key["INHERITED"].source, WorkloadSecretSource::Project);
        assert_eq!(
            by_key["ENV_ONLY"].source,
            WorkloadSecretSource::ProjectEnvironment
        );
        assert!(
            resolve_workload_secret_metadata([
                (WorkloadSecretSource::ProjectEnvironment, "SHARED"),
                (WorkloadSecretSource::Project, "SHARED"),
            ])
            .is_err()
        );
        assert!(
            resolve_workload_secret_metadata([
                (WorkloadSecretSource::User, "SHARED"),
                (WorkloadSecretSource::ProjectEnvironment, "SHARED"),
            ])
            .is_err()
        );
        assert_eq!(validate_secret_project_environment_name("prod"), Ok(()));
        assert_eq!(
            validate_secret_project_environment_name("-bad"),
            Err(InvalidSecretProjectEnvironmentName)
        );
    }
}
