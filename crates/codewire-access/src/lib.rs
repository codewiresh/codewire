#![forbid(unsafe_code)]

//! Provider-neutral credential and environment-access policy.
//!
//! This crate is deliberately I/O-free and contains no protected values. It
//! validates placement-local credential metadata, revisioned access profiles,
//! and the derived grants consumed by a placement credential broker.

mod bedrock;
mod binding;
mod bound_credential;
mod catalog;
mod credential_name;
mod credential_types;
mod first_bind;
mod front_door;
mod grant;
mod id;
mod managed_refresh;
mod model;
mod placeholder;
mod platform_boot_record;
mod presets;
mod projected_placeholders;
mod projection;
mod refusal;
mod registry;
mod secret_slot;

pub use bedrock::{
    BEDROCK_AUTH_HEADER, BEDROCK_OIDC_AUDIENCE, BEDROCK_OIDC_DEFAULT_SESSION_DURATION_SECONDS,
    BEDROCK_OIDC_MAX_SESSION_DURATION_SECONDS, BEDROCK_OIDC_MIN_SESSION_DURATION_SECONDS,
    BEDROCK_PROVIDER_HOSTS, BEDROCK_REGIONS, BEDROCK_RUNTIME_HOSTS, BEDROCK_STS_HOSTS,
    aws_role_arn_account_id, bedrock_iam_trust_policy_json, bedrock_oidc_subject,
    bedrock_region_from_host, bedrock_region_from_sts_host, bedrock_role_session_name,
    bedrock_runtime_host, bedrock_sts_host, is_bedrock_runtime_host, is_bedrock_sts_host,
    validate_aws_access_key_id, validate_aws_role_arn, validate_aws_secret_access_key,
    validate_bedrock_region, validate_bedrock_session_duration,
};
pub use binding::{
    BindingError, BindingWrite, BoundHeader, BoundHost, DEFAULT_BASIC_USERNAME,
    DEFAULT_BOUND_HEADER, DEFAULT_BOUND_SCHEME, HOST_BOUND_SECRETS, HostBinding, MAX_BOUND_HEADERS,
    MAX_BOUND_HOSTS, MAX_BOUND_HOSTS_PER_ENVIRONMENT, MAX_BOUND_VALUE_BYTES,
    MAX_PLACEHOLDER_PREFIX_LENGTH, PlaceholderPrefix, Presentation, ReservedHosts, Scheme,
    StoredBinding, StoredPresentation, change_moves_generation, change_needs_value,
    is_provider_host,
};
pub use bound_credential::{
    BoundCredentialBinding, BoundCredentialBindingError, BoundCredentialEnvVar,
    BoundCredentialPlaceholder, BoundHostConflict, BoundHostTable, EpochBoundCredential,
    MAX_BOUND_ENV_VAR_LENGTH, StoredBoundCredentialBinding,
};
pub use catalog::{
    ANTIGRAVITY_LOGIN_OPERATION, ANTIGRAVITY_LOGIN_ROUTE, CLAUDE_LOGIN_OPERATION,
    CLAUDE_LOGIN_ROUTE, CODEX_LOGIN_OPERATION, CODEX_LOGIN_ROUTE, antigravity_login_permission,
    builtin_provider_catalog, claude_login_permission, codex_login_permission,
};
pub use credential_name::{
    CREDENTIAL_NAME_PROVIDERS, credential_name_provider_prefixes, is_credential_name_provider,
    reserves_provider_prefix,
};
pub use credential_types::{
    AgentHolds, CREDENTIAL_TYPES, CredentialFlow, CredentialType, CredentialVerb, credential_type,
    credential_type_of, credential_types_docs_table, credential_types_for,
};
pub use first_bind::{EpochBoundSecret, FirstBindSecret};
pub use front_door::{
    AMP_API_HOST, ANTHROPIC_API_HOST, ANTIGRAVITY_API_HOSTS, ANTIGRAVITY_DAILY_HOST,
    ANTIGRAVITY_HOSTS, ANTIGRAVITY_OAUTH_HOST, ANTIGRAVITY_PROD_HOST, ANTIGRAVITY_USERINFO_HOST,
    BIGMODEL_API_HOST, BLOOIO_API_HOST, CHATGPT_HOST, CHATGPT_WILDCARD, CLAUDE_TOKEN_HOST,
    CODEX_TOKEN_HOST, FRONT_DOOR_HOSTS, FrontDoorHost, GEMINI_API_HOST, GITHUB_HOSTS,
    GITHUB_INTERCEPTED, GMAIL_API_HOST, GMAIL_CALENDAR_HOST, GMAIL_HOSTS, GOOGLE_DOCS_API_HOST,
    GOOGLE_SHEETS_API_HOST, INTERCEPT_PORT, KIMI_API_HOST, KIMI_CN_API_HOST, KIMI_CODING_HOST,
    KIMI_HOSTS, LINQ_API_HOST, MESSAGING_HOSTS, NOTION_API_HOST, OPENAI_API_HOST, ROUTED_SUFFIXES,
    SENDBLUE_API_HOST, SLACK_API_HOST, ZAI_API_HOST, ZAI_HOSTS, binds_amp, binds_antigravity,
    binds_gemini, binds_github, binds_gmail, binds_kimi, binds_messaging, binds_notion,
    binds_slack, binds_zai, front_door_hosts, front_door_hosts_with_bedrock_region,
    one_label_under, routed_suffix,
};
pub use grant::{
    AvailableBoundCredentialGrants, AvailableGrants, AvailableRegistryGrants,
    DerivedBoundCredentialGrant, DerivedGrant, DerivedRegistryGrant, GrantContext, GrantPlacement,
    GrantProfile, UngrantedGitHub, Withheld, WithheldBoundCredential, WithheldReason,
    derive_account_github_grant, derive_available_grants, derive_bound_credential_grants,
    derive_grants, derive_registry_grants, ungranted_github, validate_profile_entries,
};
pub use id::{
    AccessProfileId, AccessProfileName, AccessProfileReference, AccessProfileScope,
    BrokerOperationId, BrokerRouteId, CapabilitySlot, CredentialId, EnvironmentId, OwnerId,
    ProviderId,
};
pub use managed_refresh::{
    ANTIGRAVITY_MANAGED_REFRESH_TOKEN, CLAUDE_MANAGED_REFRESH_NONCE_BYTES,
    CLAUDE_MANAGED_REFRESH_NONCE_LENGTH, CLAUDE_MANAGED_REFRESH_TOKEN_PREFIX,
    CODEX_MANAGED_REFRESH_TOKEN, is_managed_claude_refresh_token, managed_claude_refresh_token,
};
pub use model::{
    AccessProfile, CLAUDE_SUBSCRIPTION_TOKEN_LIFETIME_SECONDS, CapabilityPolicy,
    CredentialAuthKind, CredentialMetadata, CredentialStatus, EnvironmentAccessBinding,
    GrantPermission, HttpProvider, Owner, Placement, ProviderCatalog, ProviderDefinition,
    SshPublicKeyMetadata, is_claude_subscription_token_shape,
};
pub use placeholder::{
    ANTHROPIC_API_KEY_PLACEHOLDER_PREFIX, ANTHROPIC_OAUTH_PLACEHOLDER_PREFIX,
    AnthropicPlaceholderPrefix, ApplicationSecretKey, CREDENTIAL_PLACEHOLDER_LENGTH,
    CREDENTIAL_PLACEHOLDER_TAG, CredentialPlaceholder, PLACEHOLDER_KEY_BYTES, PlaceholderKey,
    SecretPlaceholder, known_answer,
};
pub use platform_boot_record::{PlatformBootBinding, PlatformBootRecord, PlatformBootSecret};
pub use presets::{BINDING_PRESETS, BindingPreset, binding_preset, nearest_binding_preset};
pub use projected_placeholders::{PROJECTED_PLACEHOLDER_SLOTS, ProjectedPlaceholders};
pub use projection::{
    BoundCredentialEnvEntry, BoundCredentialGitEntry, CODEX_CONFIG_FILE_NAME,
    CODEX_MANAGED_CONFIG_HEADER, CODEX_NATIVE_HOME, CODEX_PLATFORM_HOME, CODEX_PLATFORM_TOKEN_FILE,
    CodexProviderProjection, GH_CONFIG_FILE_NAME, GH_NATIVE_CONFIG_DIR, GH_PLATFORM_CONFIG_DIR,
    GH_TOKEN_PLACEHOLDER, GITHUB_GIT_URL, GITHUB_HTTPS_URL, GITHUB_SCP_URL, GITHUB_SSH_KNOWN_HOSTS,
    GITHUB_SSH_URL, GhConfigProjection, Interception, MANAGED_ANTHROPIC_API_PREFIX,
    MANAGED_ANTHROPIC_OAUTH_PREFIX, MANAGED_CREDENTIAL_CLIENTS_ENV, MANAGED_GITHUB_GIT_PREFIX,
    MANAGED_HTTP_NATIVE_SOCKET, MANAGED_HTTP_PLATFORM_SOCKET, MANAGED_HTTP_PORT, MANAGED_NO_PROXY,
    MANAGED_OPENAI_API_PREFIX, ManagedAgent, ManagedCredentialClient,
    ManagedCredentialClientPlacement, ManagedCredentialClientProjection, ManagedCredentialClients,
    NO_PROXY_NAMES, OPENAI_API_KEY_STAND_IN, ProjectionError, SSH_NATIVE_AUTH_SOCK,
    SSH_PLATFORM_AUTH_SOCK, WorkspaceBindingClients, github_known_hosts_additions,
};
pub use refusal::{
    BoundCredentialRefusal, BoundSecretRefusal, OutsideBinding, REFUSAL_HEADER, Refusal,
    RefusalCode, RefusalProvider, Unforwarded, UpstreamFailure,
};
pub use registry::{
    BoundCredentialSlot, DEFAULT_REGISTRY_TOKEN_TTL_SECONDS, DOCKER_CREDENTIAL_HELPER_NAME,
    DOCKER_HUB_AUTH_HOST, DOCKER_HUB_CONFIG_KEY, DOCKER_HUB_REGISTRY_HOST,
    DOCKER_HUB_TOKEN_ENDPOINT, GHCR_REGISTRY_HOST, GHCR_TOKEN_ENDPOINT,
    MAX_REGISTRY_TOKEN_TTL_SECONDS, REGISTRY_PRESETS, RegistryBinding, RegistryBindingError,
    RegistryPlaceholder, RegistryPreset, RegistryTokenEndpoint, RegistryTokenEpochKey,
    RegistryTokenPlaceholder, StoredRegistryBinding, docker_config_key_for_host,
    extract_audit_repository, nearest_registry_preset, normalize_docker_server_url,
    registry_preset,
};
pub use secret_slot::{
    InvalidSecretSlot, SecretKind, SecretSlot, local_project_environment_path, local_project_path,
    local_user_path,
};

use thiserror::Error;

/// Maximum duration of a provider refresh exchange, including its response body.
pub const PROVIDER_REFRESH_TIMEOUT_SECONDS: u64 = 30;

/// Durable fence on a started refresh owner's ability to stage a result.
///
/// Expiry permits failing an unstaged attempt closed, never resending the old
/// refresh token. Already staged results remain recoverable. Local authorities
/// also retain ownership until active protected-store writes have drained.
pub const CREDENTIAL_REFRESH_EXECUTION_DEADLINE_SECONDS: u64 = 90;

/// Stable policy failures safe to return through local or platform adapters.
///
/// Error variants contain identifiers and metadata only. Provider responses,
/// protected-store references, and credential material never enter this type.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum AccessError {
    #[error("invalid {field}")]
    InvalidIdentifier { field: &'static str },
    #[error("invalid {field}")]
    InvalidField { field: &'static str },
    #[error("invalid access profile reference")]
    InvalidProfileReference,
    #[error("{field} must be greater than zero")]
    ZeroGeneration { field: &'static str },
    #[error("{field} must not be empty")]
    EmptyCollection { field: &'static str },
    #[error("provider {provider} is declared more than once")]
    DuplicateProvider { provider: ProviderId },
    #[error("environment access binding does not match the selected profile revision")]
    BindingMismatch,
    #[error("{subject} belongs to a different placement")]
    PlacementMismatch { subject: &'static str },
    #[error("organization credential access is not supported by local placement")]
    LocalOrganizationUnsupported,
    #[error("organizations cannot hold OAuth credentials; OAuth logins are personal")]
    OrganizationOAuthUnsupported,
    #[error("personal credentials require an explicitly confirmed shared-environment policy")]
    PersonalCredentialsForbidden,
    #[error("access profile owner is incompatible with the environment organization")]
    ProfileOwnerMismatch,
    #[error("credential {credential} is not authorized for this environment")]
    CredentialNotAuthorized { credential: CredentialId },
    #[error("credential {credential} has an incompatible owner")]
    CredentialOwnerMismatch { credential: CredentialId },
    #[error("credential {credential} does not exist")]
    CredentialMissing { credential: CredentialId },
    #[error("credential metadata identity does not match profile entry {credential}")]
    CredentialIdentityMismatch { credential: CredentialId },
    #[error("credential {credential} is not active")]
    CredentialInactive { credential: CredentialId },
    #[error("credential {credential} is expired")]
    CredentialExpired { credential: CredentialId },
    #[error("provider {provider} is not enabled")]
    ProviderUnavailable { provider: ProviderId },
    #[error("provider {provider} does not support authentication kind {kind:?}")]
    UnsupportedAuthenticationKind {
        provider: ProviderId,
        kind: CredentialAuthKind,
    },
    #[error("provider {provider} does not support slot {slot} with this authentication kind")]
    UnsupportedCapability {
        provider: ProviderId,
        slot: CapabilitySlot,
    },
}

#[cfg(test)]
mod tests;
