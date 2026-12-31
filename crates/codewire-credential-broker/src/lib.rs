#![forbid(unsafe_code)]

//! Credential-bearing provider request preparation for the isolated Codewire
//! broker process.
//!
//! The crate owns the authenticated guest stream plus provider-specific DNS,
//! socket, TLS, mutation, and streaming-redaction code used inside the isolated
//! broker process. It has no public listener or persistent state. Secret-bearing
//! values must remain inside that process.

// Predates this workspace lint; #4125 tracks removing the allow.
#![allow(clippy::unwrap_used)]

pub mod amp;
pub mod anthropic;
pub mod antigravity;
mod antigravity_oauth;
pub mod bedrock;
pub mod bedrock_sts;
pub mod bound_credential;
pub mod bound_secret;
mod bridge;
mod claude_oauth;
mod codex_oauth;
mod commit_failure;
pub mod credential_uses;
pub mod gemini;
pub mod github;
pub mod github_app;
pub mod gmail;
#[cfg(all(feature = "host-agent-synthetic-smoke", target_os = "linux"))]
pub mod host_agent_smoke;
#[cfg(test)]
mod http_test_support;
pub mod kimi;
#[cfg(test)]
mod lease_tests;
pub mod messaging;
mod network;
mod network_policy;
pub mod notion;
mod openai;
#[cfg(feature = "platform")]
pub mod platform;
#[cfg(all(test, feature = "ssh-agent", target_os = "linux"))]
mod process_test_support;
#[cfg(feature = "ssh-agent")]
pub mod provider_enrollment;
pub mod provider_oauth;
mod reconnect;
mod refresh_failure;
pub mod registry;
mod runtime;
pub mod slack;
#[cfg(all(feature = "ssh-agent", any(target_os = "linux", target_os = "macos")))]
pub mod ssh_agent;
pub mod timing;
mod transparent;
pub mod zai;

pub use antigravity_oauth::{
    AntigravityIssuedTokens, AntigravityOAuthImport, AntigravityOAuthMaterialError,
    CanonicalAntigravityOAuthBundle, import_antigravity_tokens,
};
pub use claude_oauth::{
    CanonicalClaudeOAuthBundle, ClaudeIssuedTokens, ClaudeOAuthImport, ClaudeOAuthMaterialError,
    ClaudeProfile, ClaudeSubscriptionType, import_claude_tokens,
};
pub use codewire_access::{CODEX_CONFIG_FILE_NAME, CodexProviderProjection};
pub use codex_oauth::{
    CanonicalCodexOAuthBundle, CodexOAuthImport, CodexOAuthMaterialError, import_codex_tokens,
};
pub use commit_failure::CommitFailure;
pub use github_app::{
    GitHubAccountKind, GitHubAppAuthorizationConfig, GitHubAppAuthorizationError,
    GitHubAppAuthorizationImport, GitHubAppAuthorizationOwner, GitHubAppInstallationReach,
    GitHubAppPendingPermissions, GitHubAppRefreshError, GitHubAppStatusError,
    GitHubAppUserOAuthBundle, github_access_token,
};
pub use network::{LookedUpHosts, ProviderHttpsTransport};
pub use openai::{
    OpenAiApiKeyAdapter, OpenAiStreamingResponse, PreparedOpenAiRequest, PreparedOpenAiResponse,
    ValidatedOpenAiRequest,
};
pub use runtime::{
    BrokerCredentialRefreshKind, BrokerCredentialRefreshRequest, BrokerHttpResponse,
    BrokerLeaseError, BrokerLeaseProvider, BrokerRefreshAdmission, BrokerRefreshError,
    BrokerRequestBodyStream, BrokerRequestError, BrokerResponseBody, BrokerUpgradedIo,
    BrokerUpgradedStream, BrokerUpstreamError, BrokerUpstreamRequest, BrokerUpstreamResponse,
    BrokerUpstreamTransport, BrokerUpstreamUpgrade, OpenAiBroker, RateLimitClose,
};
#[cfg(feature = "local-broker-synthetic-smoke")]
pub use runtime::{SyntheticOpenAiSmokeTransport, SyntheticProviderHost};

use codewire_access::{CredentialMetadata, CredentialPlaceholder, DerivedGrant, GrantPermission};
use thiserror::Error;

/// One authority-admitted credential operation consumed inside a placement's
/// isolated broker process.
///
/// Local and platform authorities implement this interface for their own
/// non-serializable lease types. The shared provider adapters consequently do
/// not depend on a placement's vault or metadata implementation.
pub trait BrokerCredentialLease: Sized {
    /// Return non-secret metadata for the selected credential.
    fn credential_metadata(&self) -> &CredentialMetadata;
    /// Return the material-free environment grant rederived for this lease.
    fn grant(&self) -> &DerivedGrant;
    /// Return the exact provider operation and route admitted by the authority.
    fn permission(&self) -> &GrantPermission;
    /// Return the exact protected-value generation admitted by the authority.
    fn material_generation(&self) -> u64;
    /// Consume the lease while the provider adapter prepares one request.
    fn with_material<T>(self, operation: impl FnOnce(&[u8]) -> T) -> T;
    /// The admitting authority's placeholder for this lease's credential in
    /// this environment, for the binding's profile revision, when it has one
    /// (#3999). Only the local authority derives them yet, once it has loaded
    /// its placeholder key. The front door's swap rule compares a request's
    /// placeholder against it (`runtime/swap.rs`).
    fn placeholder(&self) -> Option<&CredentialPlaceholder> {
        None
    }
    /// Whether this lease was due a placeholder and its environment's key
    /// could not be read (#4001 step C3). The swap rule cannot then tell this
    /// environment's placeholder from a foreign value, so it refuses the
    /// request rather than forward a placeholder untouched.
    fn placeholder_failed(&self) -> bool {
        false
    }
    /// Runtime `(environment_id, generation)` coordinates for sealing AEAD
    /// login envelopes when the guest VM's coordinates differ from the platform
    /// grant context (#3609).
    fn wire_coordinates(&self) -> Option<(uuid::Uuid, u64)> {
        None
    }
}

#[cfg(any(test, feature = "local"))]
impl BrokerCredentialLease for codewire_local_credentials::CredentialOperationLease {
    fn credential_metadata(&self) -> &CredentialMetadata {
        &self.credential.metadata
    }

    fn grant(&self) -> &DerivedGrant {
        &self.grant
    }

    fn permission(&self) -> &GrantPermission {
        &self.permission
    }

    fn material_generation(&self) -> u64 {
        self.material_generation()
    }

    fn with_material<T>(self, operation: impl FnOnce(&[u8]) -> T) -> T {
        codewire_local_credentials::CredentialOperationLease::with_material(self, operation)
    }

    fn placeholder(&self) -> Option<&CredentialPlaceholder> {
        codewire_local_credentials::CredentialOperationLease::placeholder(self)
    }
}

/// Stable failures safe to return across the credential-free broker control
/// boundary. Provider material and policy-engine diagnostics are deliberately
/// not retained as error sources.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum CredentialBrokerError {
    /// The broker's compiled provider policy failed its startup validation.
    #[error("credential broker provider policy is invalid")]
    InvalidProviderPolicy,
    /// The authority lease does not belong to this provider adapter.
    #[error("credential operation lease is not supported by this provider route")]
    UnsupportedLease,
    /// The guest request is outside the provider route policy.
    #[error("credential broker request is not permitted")]
    RequestDenied,
    /// The upstream response is outside the provider route policy.
    #[error("credential broker upstream response is not permitted")]
    ResponseDenied,
    /// The upstream response exceeded the provider route byte ceiling.
    #[error("credential broker upstream response is too large")]
    ResponseTooLarge,
    /// The protected provider value cannot be used by this adapter.
    #[error("protected credential material is invalid for this provider")]
    InvalidCredentialMaterial,
}
pub use bridge::delegated_front_door::{
    DelegatedFrontDoorEnd, DelegatedFrontDoorJoiner, DelegatedFrontDoorUpstream, JOIN_TIMEOUT,
    OPEN_HOLD, serve_delegated_front_door,
};
pub use bridge::{
    AdmittedCredentialBridge, BrokerBridgeError, CredentialBridgeRelayInput,
    CredentialBridgeRelayOutput, CredentialBridgeResponseSink, CredentialBridgeTransport,
    FrontDoorResponseSink, FrontDoorTransport, RelayNetworkPolicy, admit_credential_bridge,
    run_admitted_credential_bridge, run_admitted_credential_bridge_with_front_doors,
    run_admitted_credential_bridges, run_admitted_front_door_bridge, run_credential_bridge,
    run_credential_bridge_relay,
};
/// The environment and generation a front-door session serves.
pub use codewire_credential_bridge::BridgeIdentity;
/// Written before a front-door session's Open (#3999).
pub use codewire_credential_bridge::FRONT_DOOR_SESSION_ROLE_TAG;
