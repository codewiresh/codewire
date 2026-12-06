//! Placement-facing types for host-bound generic `header` and `basic`
//! credentials (#5043; docs/dev/SECRETS-AND-CREDENTIALS.md, "Host-bound
//! credentials: generic bearer and basic (#5043)").
//!
//! Mirrors [`crate::registry`] and [`crate::bound_secret`]: epoch grants carry
//! metadata and the per-environment `cwp1_` placeholder only, never the real
//! token.

use codewire_access::{
    BoundCredentialBinding, BoundCredentialPlaceholder, CredentialId, EnvironmentId,
};

/// One of an epoch's generic host-bound credential grants: the credential ID,
/// owning environment, validated binding, and per-environment placeholder.
/// Never carries the real token value.
#[derive(Clone, Debug)]
pub struct EpochBoundCredential {
    pub credential_id: CredentialId,
    pub environment_id: EnvironmentId,
    pub binding: BoundCredentialBinding,
    pub placeholder: BoundCredentialPlaceholder,
}

/// Why a generic host-bound credential lease was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BoundCredentialLeaseError {
    /// The credential does not bind the requested host.
    #[error("the credential is not bound to this host")]
    NotBoundToHost,
    #[error("the credential was revoked or deleted")]
    Revoked,
    #[error("the credential expired")]
    Expired,
    #[error("the profile no longer selects this credential")]
    NotSelected,
    #[error("the Sandbox's creator is no longer in its organization")]
    OwnerDeparted,
    #[error("the Sandbox's creator's account is disabled")]
    OwnerDisabled,
    #[error("the credential lease was denied")]
    Denied,
    #[error("the credential authority is unavailable")]
    Unavailable,
}

/// One closed audit line for a generic host-bound credential swap or refusal
/// (#5043, cw-security condition 4). Never carries a token value, placeholder,
/// request path, query string, or header value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundCredentialSwap<'a> {
    pub credential_id: &'a str,
    pub host: &'a str,
    /// `"header"` or `"basic"`.
    pub presentation: &'static str,
    /// `"swapped"`, `"upstream_failed"`, or a stable refusal code.
    pub outcome: &'static str,
}
