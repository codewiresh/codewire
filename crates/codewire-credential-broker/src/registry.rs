//! Placement-facing types for host-bound Docker/OCI registry credentials
//! (#5967; docs/dev/SECRETS-AND-CREDENTIALS.md, "Registry (Docker/OCI)
//! credentials (#5967)").
//!
//! Mirrors [`crate::bound_secret`]: the epoch's registry credential grants
//! (metadata + static placeholder, never the real secret), lease failures, and
//! closed audit lines.

use codewire_access::{CredentialId, EnvironmentId, RegistryBinding, RegistryPlaceholder};

/// One of an epoch's registry credential grants: the credential ID, owning
/// environment, validated binding, and static per-environment placeholder.
/// Never carries the real registry password/token.
#[derive(Clone, Debug)]
pub struct EpochRegistryCredential {
    pub credential_id: CredentialId,
    pub environment_id: EnvironmentId,
    pub binding: RegistryBinding,
    pub placeholder: RegistryPlaceholder,
}

/// Why a registry credential's lease or liveness recheck was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RegistryCredentialLeaseError {
    /// The credential no longer binds the requested host.
    #[error("the registry credential is not bound to this host")]
    NotBoundToHost,
    #[error("the registry credential was revoked")]
    Revoked,
    #[error("the registry credential expired")]
    Expired,
    #[error("the registry credential was deleted")]
    Deleted,
    #[error("the Sandbox's creator is no longer in its organization")]
    OwnerDeparted,
    #[error("the Sandbox's creator's account is disabled")]
    OwnerDisabled,
    #[error("the registry credential lease was denied")]
    Denied,
    #[error("the registry credential authority is unavailable")]
    Unavailable,
}

/// One closed audit line for a registry credential swap, token issue, or
/// refusal (cw-security condition 4, #5967). Never carries a secret, issued
/// token, placeholder, raw query string, or header value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryCredentialSwap<'a> {
    pub credential_id: &'a str,
    pub host: &'a str,
    /// Always `"registry"`.
    pub presentation: &'static str,
    /// Optional sanitized repository name extracted from `scope=repository:<repo>:...`.
    pub repository: Option<&'a str>,
    /// `"token_issued"`, `"token_swapped"`, `"basic_swapped"`, `"token_expired"`,
    /// `"token_unknown"`, `"token_wrong_host"`, or a stable refusal code.
    pub outcome: &'static str,
}
