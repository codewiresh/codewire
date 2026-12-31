use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    AccessError, AccessProfileId, AccessProfileName, BoundCredentialSlot, BrokerOperationId,
    BrokerRouteId, CapabilitySlot, CredentialId, EnvironmentId, OwnerId, ProviderId, ReservedHosts,
    StoredBoundCredentialBinding, StoredRegistryBinding,
};

const MAX_LABEL_BYTES: usize = 256;

fn validate_label(value: &str, field: &'static str) -> Result<(), AccessError> {
    if value.is_empty()
        || value.len() > MAX_LABEL_BYTES
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(AccessError::InvalidField { field });
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Placement {
    Local,
    Platform,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Owner {
    User(OwnerId),
    Organization(OwnerId),
}

impl Owner {
    pub fn id(&self) -> &OwnerId {
        match self {
            Self::User(id) | Self::Organization(id) => id,
        }
    }

    pub fn is_organization(&self) -> bool {
        matches!(self, Self::Organization(_))
    }

    /// OAuth logins (Codex ChatGPT, GitHub, the Claude subscription token and
    /// the Claude sign-in) are personal: an organization may hold API keys and
    /// SSH keys, but never an OAuth credential.
    pub fn may_hold(&self, kind: CredentialAuthKind) -> bool {
        !(self.is_organization() && kind.is_personal_login())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum CredentialAuthKind {
    OAuth,
    ApiKey,
    AccessToken,
    GitHubApp,
    SshKey,
    /// Claude Code's own claude.ai sign-in for the Anthropic provider: an
    /// OAuth access token with a rotating refresh token, enrolled by
    /// Codewire. It is its own kind, not a form sniffed from material, so it
    /// is never confused with the pasted Claude subscription token, which is
    /// the provider's `OAuth` kind and has no refresh.
    ClaudeSignIn,
    /// Static AWS IAM access key pair (`access_key_id`, `secret_access_key`)
    /// with a validated commercial AWS Bedrock region, signed with SigV4 at
    /// the credential broker.
    AwsAccessKey,
    /// Keyless federated AWS Bedrock role (`role_arn`, validated commercial
    /// region, optional STS session duration) exchanged via proxy-only
    /// SPIFFE/OIDC JWTs and AWS STS `AssumeRoleWithWebIdentity`.
    AwsWebIdentity,
}

impl CredentialAuthKind {
    /// A person's own provider login, which only that person may hold.
    pub fn is_personal_login(self) -> bool {
        matches!(self, Self::OAuth | Self::ClaudeSignIn)
    }

    /// Whether this authentication kind is an AWS Bedrock credential
    /// (static IAM access keys or keyless SPIFFE/OIDC web identity).
    pub fn is_aws_bedrock(self) -> bool {
        matches!(self, Self::AwsAccessKey | Self::AwsWebIdentity)
    }
}

/// Public registration information, derived from validated private material by
/// the credential authority. This type performs bounded shape checks only;
/// it neither parses private keys nor establishes a matching signing identity.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SshPublicKeyMetadata {
    pub openssh: String,
    pub fingerprint: String,
}

impl SshPublicKeyMetadata {
    pub fn validate(&self) -> Result<(), AccessError> {
        let invalid = || AccessError::InvalidField {
            field: "SSH public key metadata",
        };
        let encoded = self
            .openssh
            .strip_prefix("ssh-ed25519 ")
            .or_else(|| self.openssh.strip_prefix("ssh-rsa "))
            .ok_or_else(invalid)?;
        let base64 = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/');
        let unpadded = encoded.trim_end_matches('=');
        if self.openssh.len() > 4096
            || encoded.len() < 20
            || !encoded.len().is_multiple_of(4)
            || encoded.len() - unpadded.len() > 2
            || !unpadded.bytes().all(base64)
        {
            return Err(invalid());
        }
        let digest = self
            .fingerprint
            .strip_prefix("SHA256:")
            .ok_or_else(invalid)?;
        if digest.len() != 43 || !digest.bytes().all(base64) {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStatus {
    Active,
    Expired,
    RefreshFailed,
    Revoked,
}

/// Non-secret credential metadata. The corresponding protected-store entry is
/// intentionally absent and belongs to placement persistence.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CredentialMetadata {
    pub id: CredentialId,
    pub placement: Placement,
    pub owner: Owner,
    pub provider: ProviderId,
    pub authentication_kind: CredentialAuthKind,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_public_key: Option<SshPublicKeyMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_binding: Option<StoredRegistryBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_binding: Option<StoredBoundCredentialBinding>,
    pub status: CredentialStatus,
    /// Hard deadline for credential use, including refresh. OAuth access-token
    /// expiry is a separate provider detail inside the protected material.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
    pub revocation_generation: u64,
}

/// `claude setup-token` prints a token valid for one year and does not say
/// when it was issued, so every store records a pasted token's hard expiry one
/// year after it is added. An earlier provider expiry shows when the provider
/// refuses it.
pub const CLAUDE_SUBSCRIPTION_TOKEN_LIFETIME_SECONDS: u64 = 365 * 24 * 60 * 60;

/// A pasted `claude setup-token` value as every store accepts it: 16 to 1024
/// bytes of printable ASCII without whitespace. Only its shape is checked; no
/// provider call is made when it is added.
pub fn is_claude_subscription_token_shape(material: &[u8]) -> bool {
    (16..=1024).contains(&material.len()) && material.iter().all(u8::is_ascii_graphic)
}

impl CredentialMetadata {
    pub fn validate(&self) -> Result<(), AccessError> {
        validate_label(&self.display_name, "credential display name")?;
        if let Some(hint) = &self.account_hint {
            validate_label(hint, "credential account hint")?;
        }
        if self.provider.as_str() == "ssh"
            || self.authentication_kind == CredentialAuthKind::SshKey
            || self.ssh_public_key.is_some()
        {
            if self.provider.as_str() != "ssh"
                || self.authentication_kind != CredentialAuthKind::SshKey
                || self.account_hint.is_some()
            {
                return Err(AccessError::InvalidField {
                    field: "SSH credential metadata",
                });
            }
            self.ssh_public_key
                .as_ref()
                .ok_or(AccessError::InvalidField {
                    field: "SSH public key metadata",
                })?
                .validate()?;
        }
        if self.provider.as_str() == "registry" || self.registry_binding.is_some() {
            if self.provider.as_str() != "registry"
                || self.authentication_kind != CredentialAuthKind::AccessToken
                || self.bound_binding.is_some()
            {
                return Err(AccessError::InvalidField {
                    field: "registry credential metadata",
                });
            }
            self.registry_binding
                .as_ref()
                .ok_or(AccessError::InvalidField {
                    field: "registry binding metadata",
                })?
                .parse(&ReservedHosts::default())
                .map_err(|_| AccessError::InvalidField {
                    field: "registry binding metadata",
                })?;
        }
        if self.provider.as_str() == "bound" || self.bound_binding.is_some() {
            if self.provider.as_str() != "bound"
                || self.authentication_kind != CredentialAuthKind::AccessToken
                || self.registry_binding.is_some()
            {
                return Err(AccessError::InvalidField {
                    field: "bound credential metadata",
                });
            }
            self.bound_binding
                .as_ref()
                .ok_or(AccessError::InvalidField {
                    field: "bound credential metadata",
                })?
                .parse(&ReservedHosts::default())
                .map_err(|_| AccessError::InvalidField {
                    field: "bound credential metadata",
                })?;
        }
        if self.authentication_kind.is_aws_bedrock() {
            if self.provider.as_str() != "anthropic"
                || self.ssh_public_key.is_some()
                || self.registry_binding.is_some()
                || self.bound_binding.is_some()
            {
                return Err(AccessError::InvalidField {
                    field: "AWS Bedrock credential metadata",
                });
            }
            let region = self
                .account_hint
                .as_deref()
                .ok_or(AccessError::InvalidField {
                    field: "AWS Bedrock region",
                })?;
            crate::validate_bedrock_region(region)?;
        }
        if self.revocation_generation == 0 {
            return Err(AccessError::ZeroGeneration {
                field: "credential revocation generation",
            });
        }
        Ok(())
    }

    /// A Claude subscription token (`claude setup-token`): the Anthropic
    /// provider's OAuth kind, pasted by its owner and never refreshed.
    pub fn is_claude_subscription_token(&self) -> bool {
        self.provider.as_str() == "anthropic"
            && self.authentication_kind == CredentialAuthKind::OAuth
    }

    /// The canonical AWS region when this credential is an AWS Bedrock
    /// credential (`anthropic` provider with [`CredentialAuthKind::AwsAccessKey`]
    /// or [`CredentialAuthKind::AwsWebIdentity`]).
    pub fn bedrock_region(&self) -> Option<&'static str> {
        (self.provider.as_str() == "anthropic" && self.authentication_kind.is_aws_bedrock())
            .then(|| {
                self.account_hint
                    .as_deref()
                    .and_then(|region| crate::validate_bedrock_region(region).ok())
            })
            .flatten()
    }

    /// A provider login whose material rotates through a refresh: an OAuth
    /// login other than a Claude subscription token, or a Claude sign-in.
    /// Every store refreshes exactly these.
    pub fn is_refreshable_login(&self) -> bool {
        match self.authentication_kind {
            CredentialAuthKind::OAuth => !self.is_claude_subscription_token(),
            CredentialAuthKind::ClaudeSignIn => self.provider.as_str() == "anthropic",
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AccessProfile {
    pub id: AccessProfileId,
    pub placement: Placement,
    pub owner: Owner,
    pub name: AccessProfileName,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entries: BTreeMap<CapabilitySlot, CredentialId>,
    /// Host-bound credential entries keyed by `bound/<credential_id>` (#5967).
    /// Disjoint from built-in capability slots so a profile can attach multiple
    /// Docker/OCI registries with non-overlapping hosts.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bound_entries: BTreeMap<BoundCredentialSlot, CredentialId>,
}

impl AccessProfile {
    pub fn validate(&self) -> Result<(), AccessError> {
        if self.revision == 0 {
            return Err(AccessError::ZeroGeneration {
                field: "access profile revision",
            });
        }
        // GitHub is the account's one connection. Every personal profile
        // includes it, so a profile never pins a GitHub credential ID.
        if self.entries.contains_key(&CapabilitySlot::github()) {
            return Err(AccessError::InvalidField {
                field: "access profile GitHub entry",
            });
        }
        for (slot, credential_id) in &self.bound_entries {
            if slot.credential_id() != credential_id {
                return Err(AccessError::CredentialIdentityMismatch {
                    credential: credential_id.clone(),
                });
            }
        }
        Ok(())
    }

    /// Every personal profile includes the owner's one GitHub connection.
    /// Organizations cannot hold one.
    pub fn includes_github(&self) -> bool {
        matches!(self.owner, Owner::User(_))
    }

    /// Every credential ID selected by this profile across both fixed
    /// capability slots and host-bound (`bound/<id>`) slots.
    pub fn all_credential_ids(&self) -> impl Iterator<Item = &CredentialId> {
        self.entries.values().chain(self.bound_entries.values())
    }

    /// Every capability slot whose environment names this profile reserves:
    /// the credential entries and, for a personal profile, GitHub, connected
    /// or not. A platform selection digest binds these names for the life of
    /// an environment operation, so they never follow the mutable connection.
    pub fn reserved_slots(&self) -> impl Iterator<Item = &str> {
        self.launch_slots(true)
    }

    /// The capability slots a launch selects: the credential entries and, for
    /// a personal profile whose owner has an active GitHub connection at
    /// launch, GitHub. A missing connection is omitted, never fabricated, so a
    /// profile without one launches without the managed GitHub client.
    pub fn launch_slots(&self, github_connected: bool) -> impl Iterator<Item = &str> {
        self.entries
            .keys()
            .map(CapabilitySlot::as_str)
            .chain((github_connected && self.includes_github()).then_some("github"))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentAccessBinding {
    pub environment_id: EnvironmentId,
    pub profile_id: AccessProfileId,
    pub profile_revision: u64,
}

impl EnvironmentAccessBinding {
    pub fn validate(&self) -> Result<(), AccessError> {
        if self.profile_revision == 0 {
            return Err(AccessError::ZeroGeneration {
                field: "bound access profile revision",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(deny_unknown_fields)]
pub struct GrantPermission {
    pub operation: BrokerOperationId,
    pub route: BrokerRouteId,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CapabilityPolicy {
    pub authentication_kinds: BTreeSet<CredentialAuthKind>,
    pub permissions: BTreeSet<GrantPermission>,
}

/// Closed HTTP destination families selected from an authenticated profile.
/// This is routing metadata, not a credential lease or authorization proof.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum HttpProvider {
    OpenAiApiKey,
    CodexOAuth,
    AnthropicApiKey,
    /// The Anthropic slot's OAuth form: a Claude subscription token from
    /// `claude setup-token`, pasted by its owner. It has no refresh; the broker
    /// injects it as a bearer and never delivers it to a Sandbox.
    AnthropicSubscriptionToken,
    /// The Anthropic slot's Claude sign-in: Claude Code's own claude.ai OAuth
    /// login. The broker injects its access token as a bearer and refreshes it
    /// at Claude's token endpoint; the refresh token never leaves Codewire.
    AnthropicClaudeSignIn,
    /// The Anthropic slot's AWS Bedrock form: static AWS IAM access keys
    /// bound to an allowlisted commercial AWS region, signed with SigV4 at
    /// the broker behind the TLS front door on
    /// `bedrock-runtime.<region>.amazonaws.com`.
    AnthropicBedrock,
    /// The Gemini slot's API key: injected as `x-goog-api-key` on
    /// `generativelanguage.googleapis.com` behind the front door only (#6555).
    GeminiApiKey,
    /// Google OAuth sign-in for Antigravity (`agy`): front-door-only swap on
    /// pinned `/v1internal:` paths and managed refresh on `oauth2.googleapis.com`
    /// (#6555). Never directly delivers real Google tokens.
    AntigravityOAuth,
    /// Google OAuth sign-in for Gmail & Calendar assistant channels (#6875):
    /// front-door-only swap on `gmail.googleapis.com` (with Read/Draft path
    /// enforcement) and optionally `www.googleapis.com/calendar/v3/...`.
    GmailOAuth,
    /// Slack OAuth v2 sign-in for assistant channels (#6875): front-door-only
    /// swap on `slack.com/api/...`.
    SlackOAuth,
    /// BYO Linq API key for iMessage/SMS assistant channels (#6875):
    /// front-door-only swap on `api.linqapp.com` with E.164 recipient allowlist.
    LinqApiKey,
    /// BYO Blooio API key for iMessage/SMS assistant channels (#6875):
    /// front-door-only swap on `api.blooio.com` with E.164 recipient allowlist.
    BlooioApiKey,
    /// Sendblue API key (1-click platform-managed or BYO) for iMessage/SMS
    /// assistant channels (#6875): front-door-only swap on `api.sendblue.com`
    /// with E.164 recipient allowlist.
    SendblueApiKey,
    /// Notion OAuth 2.0 sign-in for assistant channels (#6875): front-door-only
    /// swap on `api.notion.com/v1/...`.
    NotionOAuth,
    /// Sourcegraph Amp API key: front-door-only swap on `ampcode.com`.
    AmpApiKey,
    /// Moonshot AI (Kimi) API key: front-door-only swap on `api.moonshot.ai`,
    /// `api.kimi.com`, and `api.moonshot.cn`.
    KimiApiKey,
    /// Z.ai / Zhipu AI (GLM) API key: front-door-only swap on `api.z.ai` and
    /// `open.bigmodel.cn`.
    ZaiApiKey,
    GitHubOAuth,
    /// Isolated GitHub App user-to-server authorization only. This is never
    /// selected by a Sandbox profile or exposed as a managed client route.
    #[serde(skip)]
    GitHubAppAuthorization,
    /// Codewire's own Codex (ChatGPT) device login: the enrollment endpoints
    /// only. Like `GitHubAppAuthorization`, never profile-selected and never
    /// a Sandbox route; the Codex bridge keeps `CodexOAuth`.
    #[serde(skip)]
    CodexDeviceEnrollment,
    /// Codewire's Claude sign-in enrollment: Claude's token endpoint and the
    /// OAuth profile read only. Never profile-selected and never a Sandbox
    /// route; the Anthropic route keeps `AnthropicClaudeSignIn`.
    #[serde(skip)]
    ClaudeSignInEnrollment,
    /// Revoking a Codex refresh token at OpenAI's RFC 7009 endpoint when its
    /// credential is deleted (#4717 C6): that one request only. Never
    /// profile-selected and never a Sandbox route.
    #[serde(skip)]
    CodexTokenRevocation,
    /// Revoking a user's token for the Codewire GitHub App with the App's
    /// secret, when its credential is deleted (#4717 C6): that one request
    /// only, and only where the secret is held. Never profile-selected and
    /// never a Sandbox route.
    #[serde(skip)]
    GitHubAppTokenRevocation,
    /// Codewire's Antigravity sign-in enrollment: `POST https://oauth2.googleapis.com/token`
    /// only. Never profile-selected and never a Sandbox route (#6555).
    #[serde(skip)]
    AntigravitySignInEnrollment,
    /// Revoking an Antigravity Google OAuth token at `POST https://oauth2.googleapis.com/revoke`
    /// (RFC 7009, body-only `token`, no `client_secret`) on revoke/delete (#6555).
    /// Never profile-selected and never a Sandbox route.
    #[serde(skip)]
    AntigravityTokenRevocation,
    /// Gmail OAuth code exchange and profile read during enrollment (#6875).
    /// Never profile-selected and never a Sandbox route.
    #[serde(skip)]
    GmailSignInEnrollment,
    /// Revoking a Gmail Google OAuth token at `POST https://oauth2.googleapis.com/revoke`
    /// on revoke/delete (#6875). Never profile-selected and never a Sandbox route.
    #[serde(skip)]
    GmailTokenRevocation,
    /// Slack OAuth v2 code exchange during enrollment (#6875).
    /// Never profile-selected and never a Sandbox route.
    #[serde(skip)]
    SlackSignInEnrollment,
    /// Revoking a Slack OAuth token at `POST https://slack.com/api/auth.revoke`
    /// on revoke/delete (#6875). Never profile-selected and never a Sandbox route.
    #[serde(skip)]
    SlackTokenRevocation,
    /// Notion OAuth 2.0 code exchange during enrollment (#6875).
    /// Never profile-selected and never a Sandbox route.
    #[serde(skip)]
    NotionSignInEnrollment,
}

impl HttpProvider {
    /// Environment names owned by the selected provider's workload adapter.
    /// These are collision guards, not inference of a value's secret type.
    pub fn reserved_environment_keys(self) -> &'static [&'static str] {
        match self {
            Self::OpenAiApiKey | Self::CodexOAuth => {
                &["CODEX_HOME", "OPENAI_BASE_URL", "OPENAI_API_KEY"]
            }
            Self::AnthropicApiKey
            | Self::AnthropicSubscriptionToken
            | Self::AnthropicClaudeSignIn => &[
                "ANTHROPIC_BASE_URL",
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_AUTH_TOKEN",
                "CLAUDE_CODE_OAUTH_TOKEN",
            ],
            Self::AnthropicBedrock => &[
                "CLAUDE_CODE_USE_BEDROCK",
                "AWS_REGION",
                "CLAUDE_CODE_SKIP_BEDROCK_AUTH",
                "ANTHROPIC_CUSTOM_HEADERS",
                "ANTHROPIC_BEDROCK_BASE_URL",
                "ANTHROPIC_BASE_URL",
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_AUTH_TOKEN",
                "CLAUDE_CODE_OAUTH_TOKEN",
            ],
            Self::GeminiApiKey => &["GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GEMINI_BASE_URL"],
            Self::AntigravityOAuth => &[],
            Self::GmailOAuth => &["CODEWIRE_GMAIL_TOKEN"],
            Self::SlackOAuth => &["CODEWIRE_SLACK_TOKEN"],
            Self::LinqApiKey | Self::BlooioApiKey | Self::SendblueApiKey => {
                &["CODEWIRE_MESSAGING_TOKEN"]
            }
            Self::NotionOAuth => &["CODEWIRE_NOTION_TOKEN"],
            Self::AmpApiKey => &["AMP_API_KEY"],
            Self::KimiApiKey => &["MOONSHOT_API_KEY", "KIMI_API_KEY"],
            Self::ZaiApiKey => &["ZAI_API_KEY", "ZHIPU_API_KEY"],
            Self::GitHubOAuth => &[
                "GH_HOST",
                "GH_TOKEN",
                "GITHUB_TOKEN",
                "GH_ENTERPRISE_TOKEN",
                "GITHUB_ENTERPRISE_TOKEN",
            ],
            Self::GitHubAppAuthorization
            | Self::CodexDeviceEnrollment
            | Self::ClaudeSignInEnrollment
            | Self::CodexTokenRevocation
            | Self::GitHubAppTokenRevocation
            | Self::AntigravitySignInEnrollment
            | Self::AntigravityTokenRevocation
            | Self::GmailSignInEnrollment
            | Self::GmailTokenRevocation
            | Self::SlackSignInEnrollment
            | Self::SlackTokenRevocation
            | Self::NotionSignInEnrollment => &[],
        }
    }

    /// Fixed token for the private broker launch contract, never a hostname.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiApiKey => "openai-api-key",
            Self::CodexOAuth => "codex-oauth",
            Self::AnthropicApiKey => "anthropic-api-key",
            Self::AnthropicSubscriptionToken => "anthropic-subscription-token",
            Self::AnthropicClaudeSignIn => "anthropic-claude-sign-in",
            Self::AnthropicBedrock => "anthropic-bedrock",
            Self::GeminiApiKey => "gemini-api-key",
            Self::AntigravityOAuth => "antigravity-oauth",
            Self::GmailOAuth => "gmail-oauth",
            Self::SlackOAuth => "slack-oauth",
            Self::LinqApiKey => "linq-api-key",
            Self::BlooioApiKey => "blooio-api-key",
            Self::SendblueApiKey => "sendblue-api-key",
            Self::NotionOAuth => "notion-oauth",
            Self::AmpApiKey => "amp-api-key",
            Self::KimiApiKey => "kimi-api-key",
            Self::ZaiApiKey => "zai-api-key",
            Self::GitHubOAuth => "github-oauth",
            Self::GitHubAppAuthorization => "github-app-authorization",
            Self::CodexDeviceEnrollment => "codex-device-enrollment",
            Self::ClaudeSignInEnrollment => "claude-sign-in-enrollment",
            Self::CodexTokenRevocation => "codex-token-revocation",
            Self::GitHubAppTokenRevocation => "github-app-token-revocation",
            Self::AntigravitySignInEnrollment => "antigravity-sign-in-enrollment",
            Self::AntigravityTokenRevocation => "antigravity-token-revocation",
            Self::GmailSignInEnrollment => "gmail-sign-in-enrollment",
            Self::GmailTokenRevocation => "gmail-token-revocation",
            Self::SlackSignInEnrollment => "slack-sign-in-enrollment",
            Self::SlackTokenRevocation => "slack-token-revocation",
            Self::NotionSignInEnrollment => "notion-sign-in-enrollment",
        }
    }

    /// Decode only a supported profile-selected private launch token. The
    /// GitHub App callback transport is constructed directly by the isolated
    /// credential-service and is intentionally not an externally selectable
    /// broker destination.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "openai-api-key" => Some(Self::OpenAiApiKey),
            "codex-oauth" => Some(Self::CodexOAuth),
            "anthropic-api-key" => Some(Self::AnthropicApiKey),
            "anthropic-subscription-token" => Some(Self::AnthropicSubscriptionToken),
            "anthropic-claude-sign-in" => Some(Self::AnthropicClaudeSignIn),
            "anthropic-bedrock" => Some(Self::AnthropicBedrock),
            "gemini-api-key" => Some(Self::GeminiApiKey),
            "antigravity-oauth" => Some(Self::AntigravityOAuth),
            "gmail-oauth" => Some(Self::GmailOAuth),
            "slack-oauth" => Some(Self::SlackOAuth),
            "linq-api-key" => Some(Self::LinqApiKey),
            "blooio-api-key" => Some(Self::BlooioApiKey),
            "sendblue-api-key" => Some(Self::SendblueApiKey),
            "notion-oauth" => Some(Self::NotionOAuth),
            "amp-api-key" => Some(Self::AmpApiKey),
            "kimi-api-key" => Some(Self::KimiApiKey),
            "zai-api-key" => Some(Self::ZaiApiKey),
            "github-oauth" => Some(Self::GitHubOAuth),
            _ => None,
        }
    }

    /// Resolve only the named, supported slot/provider/form combinations.
    /// Callers separately validate owner, placement, status, revisions and expiry.
    pub fn for_credential(slot: &CapabilitySlot, credential: &CredentialMetadata) -> Option<Self> {
        match (
            slot.as_str(),
            credential.provider.as_str(),
            credential.authentication_kind,
        ) {
            ("codex" | "openai", "openai", CredentialAuthKind::ApiKey) => Some(Self::OpenAiApiKey),
            ("codex", "openai", CredentialAuthKind::OAuth) => Some(Self::CodexOAuth),
            ("anthropic", "anthropic", CredentialAuthKind::ApiKey) => Some(Self::AnthropicApiKey),
            ("anthropic", "anthropic", CredentialAuthKind::OAuth) => {
                Some(Self::AnthropicSubscriptionToken)
            }
            ("anthropic", "anthropic", CredentialAuthKind::ClaudeSignIn) => {
                Some(Self::AnthropicClaudeSignIn)
            }
            (
                "anthropic",
                "anthropic",
                CredentialAuthKind::AwsAccessKey | CredentialAuthKind::AwsWebIdentity,
            ) => Some(Self::AnthropicBedrock),
            ("gemini", "google", CredentialAuthKind::ApiKey) => Some(Self::GeminiApiKey),
            ("antigravity", "google", CredentialAuthKind::OAuth) => Some(Self::AntigravityOAuth),
            ("gmail", "gmail", CredentialAuthKind::OAuth) => Some(Self::GmailOAuth),
            ("slack", "slack", CredentialAuthKind::OAuth) => Some(Self::SlackOAuth),
            ("messaging", "linq", CredentialAuthKind::ApiKey) => Some(Self::LinqApiKey),
            ("messaging", "blooio", CredentialAuthKind::ApiKey) => Some(Self::BlooioApiKey),
            ("messaging", "sendblue", CredentialAuthKind::ApiKey) => Some(Self::SendblueApiKey),
            ("notion", "notion", CredentialAuthKind::OAuth) => Some(Self::NotionOAuth),
            ("amp", "amp", CredentialAuthKind::ApiKey) => Some(Self::AmpApiKey),
            ("kimi", "kimi", CredentialAuthKind::ApiKey) => Some(Self::KimiApiKey),
            ("zai", "zai", CredentialAuthKind::ApiKey) => Some(Self::ZaiApiKey),
            ("github", "github", CredentialAuthKind::OAuth) => Some(Self::GitHubOAuth),
            _ => None,
        }
    }
}

impl CapabilityPolicy {
    fn validate(&self) -> Result<(), AccessError> {
        if self.authentication_kinds.is_empty() {
            return Err(AccessError::EmptyCollection {
                field: "capability authentication kinds",
            });
        }
        if self.permissions.is_empty() {
            return Err(AccessError::EmptyCollection {
                field: "capability permissions",
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProviderDefinition {
    pub id: ProviderId,
    /// Credential forms that may be persisted for this provider even when no
    /// runtime adapter for one of its capability slots has landed yet.
    pub authentication_kinds: BTreeSet<CredentialAuthKind>,
    pub capabilities: BTreeMap<CapabilitySlot, CapabilityPolicy>,
}

impl ProviderDefinition {
    fn validate(&self) -> Result<(), AccessError> {
        if self.authentication_kinds.is_empty() {
            return Err(AccessError::EmptyCollection {
                field: "provider authentication kinds",
            });
        }
        for policy in self.capabilities.values() {
            policy.validate()?;
            if let Some(kind) = policy
                .authentication_kinds
                .iter()
                .find(|kind| !self.authentication_kinds.contains(kind))
            {
                return Err(AccessError::UnsupportedAuthenticationKind {
                    provider: self.id.clone(),
                    kind: *kind,
                });
            }
        }
        Ok(())
    }

    pub fn supports_authentication_kind(&self, kind: CredentialAuthKind) -> bool {
        self.authentication_kinds.contains(&kind)
    }
}

/// Explicit provider capability matrix. A provider or authentication kind is
/// unsupported unless it appears here; adapters cannot infer support from an
/// ambient file or executable.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct ProviderCatalog(BTreeMap<ProviderId, ProviderDefinition>);

impl ProviderCatalog {
    pub fn from_definitions(
        definitions: impl IntoIterator<Item = ProviderDefinition>,
    ) -> Result<Self, AccessError> {
        let mut catalog = BTreeMap::new();
        for definition in definitions {
            definition.validate()?;
            let provider = definition.id.clone();
            if catalog.insert(provider.clone(), definition).is_some() {
                return Err(AccessError::DuplicateProvider { provider });
            }
        }
        Ok(Self(catalog))
    }

    pub fn get(&self, provider: &ProviderId) -> Option<&ProviderDefinition> {
        self.0.get(provider)
    }
}
