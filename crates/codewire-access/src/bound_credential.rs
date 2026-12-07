//! Host-bound generic bearer (`header`) and HTTP Basic (`basic`) credentials
//! (#5043; docs/dev/SECRETS-AND-CREDENTIALS.md, "Host-bound credentials:
//! generic bearer and basic (#5043)").
//!
//! A `bound` credential holds a static vendor API token or self-hosted forge
//! token bound to 1..=16 exact HTTPS hosts and one fixed presentation
//! (`header` or `basic`). It reuses [`HostBinding`], [`BoundHost`],
//! [`BoundHeader`], [`Scheme`], [`Presentation`], [`PlaceholderPrefix`],
//! [`ReservedHosts`], and [`BoundCredentialSlot`] (`bound/<credential_id>`).
//!
//! This module is I/O-free and holds no protected values.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use thiserror::Error;

use crate::{
    AccessError, BindingError, BoundCredentialSlot, BoundHost, CREDENTIAL_PLACEHOLDER_TAG,
    CredentialId, CredentialPlaceholder, EnvironmentId, HostBinding,
    MAX_BOUND_HOSTS_PER_ENVIRONMENT, PlaceholderKey, PlaceholderPrefix, Presentation,
    RegistryBinding, ReservedHosts, Scheme, StoredBinding, StoredPresentation,
};

/// Maximum length of a projected `header` credential environment variable name.
pub const MAX_BOUND_ENV_VAR_LENGTH: usize = 128;

/// HMAC domain for per-environment `bound` credential placeholders (#5043).
/// Kept distinct from built-in provider placeholders, host-bound application
/// secret placeholders, and Docker/OCI registry placeholders.
const BOUND_CREDENTIAL_PLACEHOLDER_DOMAIN: &[u8] = b"codewire.bound-credential-placeholder/v1\0";

/// Exact OS, Codewire, and built-in provider environment variable names that a
/// `bound` credential may never project into.
const RESERVED_ENV_VARS: [&str; 12] = [
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "LANG",
    "TMPDIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "GH_TOKEN",
];

/// Environment variable prefixes reserved by the OS, runtime trust, Git/SSH,
/// Codewire, or built-in providers.
const RESERVED_ENV_VAR_PREFIXES: [&str; 14] = [
    "LD_",
    "DYLD_",
    "LC_",
    "XDG_",
    "SSL_CERT_",
    "GIT_",
    "SSH_",
    "ANTHROPIC_",
    "CLAUDE_",
    "OPENAI_",
    "CODEX_",
    "GITHUB_",
    "GEMINI_",
    "GOOGLE_",
];

const CODEWIRE_ENV_PREFIXES: [&str; 2] = ["CODEWIRE_", "CW_"];

/// Why a generic host-bound credential binding is refused.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BoundCredentialBindingError {
    #[error(transparent)]
    Binding(#[from] BindingError),
    #[error("a host-bound credential supports only header or basic presentation")]
    UnsupportedPresentation,
    #[error("a basic host-bound credential cannot set an environment variable name")]
    BasicEnvVarUnsupported,
    #[error("a basic host-bound credential cannot set a placeholder prefix")]
    BasicPrefixUnsupported,
    #[error("{0} is not a valid environment variable name")]
    InvalidEnvVar(String),
    #[error("{0} is a reserved environment variable name")]
    ReservedEnvVar(String),
}

impl BoundCredentialBindingError {
    /// Stable wire refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Binding(error) => error.code(),
            Self::UnsupportedPresentation
            | Self::BasicEnvVarUnsupported
            | Self::BasicPrefixUnsupported
            | Self::InvalidEnvVar(_)
            | Self::ReservedEnvVar(_) => "bound_credential_invalid",
        }
    }
}

/// Validated environment variable name projected inside an environment for a
/// `header` host-bound credential (`[A-Z_][A-Z0-9_]*`, non-reserved).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundCredentialEnvVar(String);

impl BoundCredentialEnvVar {
    /// Parse an explicit environment variable name.
    pub fn parse(input: &str) -> Result<Self, BoundCredentialBindingError> {
        let bytes = input.as_bytes();
        let valid = !bytes.is_empty()
            && bytes.len() <= MAX_BOUND_ENV_VAR_LENGTH
            && (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
            && bytes
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_');
        if !valid {
            return Err(BoundCredentialBindingError::InvalidEnvVar(input.to_owned()));
        }
        if is_reserved_env_var(input) {
            return Err(BoundCredentialBindingError::ReservedEnvVar(
                input.to_owned(),
            ));
        }
        Ok(Self(input.to_owned()))
    }

    /// Derive a default upper-snake-case variable name from a credential's
    /// display name (for example `forge-api` -> `FORGE_API`).
    pub fn from_credential_name(name: &str) -> Result<Self, BoundCredentialBindingError> {
        let mut derived = String::with_capacity(name.len().min(MAX_BOUND_ENV_VAR_LENGTH));
        let mut last_was_sep = true;
        for ch in name.chars() {
            if ch.is_ascii_alphanumeric() {
                derived.push(ch.to_ascii_uppercase());
                last_was_sep = false;
            } else if !last_was_sep {
                derived.push('_');
                last_was_sep = true;
            }
        }
        while derived.ends_with('_') {
            derived.pop();
        }
        Self::parse(&derived)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BoundCredentialEnvVar {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

fn is_reserved_env_var(name: &str) -> bool {
    RESERVED_ENV_VARS.contains(&name)
        || RESERVED_ENV_VAR_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
        || CODEWIRE_ENV_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// Validated binding for a generic host-bound credential (`header` or `basic`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundCredentialBinding {
    binding: HostBinding,
    env_var: Option<BoundCredentialEnvVar>,
}

impl BoundCredentialBinding {
    /// Construct a validated `bound` credential binding.
    pub fn new(
        binding: HostBinding,
        env_var: Option<BoundCredentialEnvVar>,
    ) -> Result<Self, BoundCredentialBindingError> {
        match binding.presentation() {
            Presentation::Header { .. } => Ok(Self { binding, env_var }),
            Presentation::Basic { .. } => {
                if env_var.is_some() {
                    return Err(BoundCredentialBindingError::BasicEnvVarUnsupported);
                }
                if binding.prefix().is_some() {
                    return Err(BoundCredentialBindingError::BasicPrefixUnsupported);
                }
                Ok(Self {
                    binding,
                    env_var: None,
                })
            }
            Presentation::BasicUser => Err(BoundCredentialBindingError::UnsupportedPresentation),
        }
    }

    pub fn host_binding(&self) -> &HostBinding {
        &self.binding
    }

    pub fn hosts(&self) -> impl ExactSizeIterator<Item = &BoundHost> {
        self.binding.hosts()
    }

    pub fn names(&self, host: &str) -> bool {
        self.binding.names(host)
    }

    pub fn presentation(&self) -> &Presentation {
        self.binding.presentation()
    }

    pub fn prefix(&self) -> Option<&PlaceholderPrefix> {
        self.binding.prefix()
    }

    pub fn env_var(&self) -> Option<&BoundCredentialEnvVar> {
        self.env_var.as_ref()
    }

    pub fn is_header(&self) -> bool {
        matches!(self.binding.presentation(), Presentation::Header { .. })
    }

    pub fn is_basic(&self) -> bool {
        matches!(self.binding.presentation(), Presentation::Basic { .. })
    }

    /// Whether this `header` binding sends `Authorization: Basic <value>`,
    /// which would collide with a `basic` credential on the same host.
    pub fn is_authorization_basic_header(&self) -> bool {
        match self.binding.presentation() {
            Presentation::Header {
                headers,
                scheme: Scheme::Word(word),
            } => {
                word.eq_ignore_ascii_case("basic")
                    && headers.iter().any(|header| header.matches("Authorization"))
            }
            _ => false,
        }
    }

    /// Validate a secret token for this binding before storing it.
    pub fn validate_value(&self, value: &[u8]) -> Result<(), BindingError> {
        self.binding.validate_value(value)
    }

    /// Fixed presentation name for audit records.
    pub fn presentation_name(&self) -> &'static str {
        if self.is_basic() { "basic" } else { "header" }
    }
}

/// Unvalidated storage/wire form of a [`BoundCredentialBinding`]. Always
/// re-parsed through [`StoredBoundCredentialBinding::parse`] on read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredBoundCredentialBinding {
    pub hosts: Vec<String>,
    pub presentation: StoredPresentation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
}

impl StoredBoundCredentialBinding {
    pub fn parse(
        &self,
        reserved: &ReservedHosts,
    ) -> Result<BoundCredentialBinding, BoundCredentialBindingError> {
        let stored = StoredBinding {
            hosts: self.hosts.clone(),
            presentation: self.presentation.clone(),
            prefix: self.prefix.clone(),
            preset: None,
        };
        let host_binding = stored.parse(reserved)?;
        let env_var = self
            .env_var
            .as_deref()
            .map(BoundCredentialEnvVar::parse)
            .transpose()?;
        BoundCredentialBinding::new(host_binding, env_var)
    }
}

impl From<&BoundCredentialBinding> for StoredBoundCredentialBinding {
    fn from(binding: &BoundCredentialBinding) -> Self {
        let stored = StoredBinding::from(&binding.binding);
        Self {
            hosts: stored.hosts,
            presentation: stored.presentation,
            prefix: stored.prefix,
            env_var: binding.env_var.as_ref().map(|var| var.as_str().to_owned()),
        }
    }
}

/// Per-environment placeholder for a `bound` credential: `<prefix>cwp1_` and
/// 43 base64url characters, derived from the environment's [`PlaceholderKey`],
/// environment ID, and `bound/<credential_id>` slot under its own HMAC domain.
/// Never stored and never printed in `Debug`.
#[derive(Clone)]
pub struct BoundCredentialPlaceholder(String);

impl BoundCredentialPlaceholder {
    /// Derive the environment's placeholder for `credential_id`.
    pub fn derive(
        key: &PlaceholderKey,
        environment_id: &EnvironmentId,
        credential_id: &CredentialId,
        prefix: Option<&PlaceholderPrefix>,
    ) -> Self {
        let slot = BoundCredentialSlot::new(credential_id.clone());
        let mut mac =
            Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length");
        mac.update(BOUND_CREDENTIAL_PLACEHOLDER_DOMAIN);
        mac.update(environment_id.as_str().as_bytes());
        mac.update(&[0]);
        mac.update(slot.to_string().as_bytes());
        let encoded = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        let prefix = prefix.map_or("", PlaceholderPrefix::as_str);
        Self(format!("{prefix}{CREDENTIAL_PLACEHOLDER_TAG}{encoded}"))
    }

    /// Parse a wire placeholder that carries `prefix` (if any) followed by a
    /// canonical `cwp1_` placeholder.
    pub fn parse(value: &str, prefix: Option<&PlaceholderPrefix>) -> Result<Self, AccessError> {
        let invalid = AccessError::InvalidField {
            field: "bound credential placeholder",
        };
        let rest = match prefix {
            Some(prefix) => value.strip_prefix(prefix.as_str()).ok_or(invalid.clone())?,
            None => value,
        };
        CredentialPlaceholder::parse(rest).map_err(|_| invalid)?;
        Ok(Self(value.to_owned()))
    }

    /// Parse a projected wire placeholder whose optional prefix is embedded
    /// before the `cwp1_` tag (for example `vt_cwp1_...` or `cwp1_...`).
    pub fn parse_projected(value: &str) -> Result<Self, AccessError> {
        let invalid = AccessError::InvalidField {
            field: "bound credential placeholder",
        };
        let tag_pos = value
            .find(CREDENTIAL_PLACEHOLDER_TAG)
            .ok_or(invalid.clone())?;
        let prefix = if tag_pos == 0 {
            None
        } else {
            Some(PlaceholderPrefix::parse(&value[..tag_pos]).map_err(|_| invalid.clone())?)
        };
        Self::parse(value, prefix.as_ref())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Constant-time comparison against a presented byte slice.
    pub fn ct_eq(&self, presented: &[u8]) -> bool {
        self.0.as_bytes().ct_eq(presented).into()
    }
}

impl fmt::Debug for BoundCredentialPlaceholder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "BoundCredentialPlaceholder({CREDENTIAL_PLACEHOLDER_TAG}[REDACTED])"
        )
    }
}

/// Why combining host-bound credentials or secrets in one profile or
/// environment is refused.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BoundHostConflict {
    #[error("host {host} is already bound by another credential or secret")]
    OverlappingHost { host: String },
    #[error("selection binds more than {MAX_BOUND_HOSTS_PER_ENVIRONMENT} distinct hosts")]
    TooManyHosts,
}

impl BoundHostConflict {
    /// Stable wire refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::OverlappingHost { .. } => "bound_host_conflict",
            Self::TooManyHosts => "too_many_bound_hosts",
        }
    }
}

/// What owns a bound host inside one profile or environment.
///
/// The one allowed same-host pair is a single non-`Authorization: Basic`
/// `header` bound credential alongside a single `basic` bound credential (for
/// a self-hosted forge serving both its API and Git over HTTPS). Every other
/// overlap is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostClaim {
    /// One `header` credential that does not use `Authorization: Basic` (may
    /// coexist with [`Self::BasicOnly`]).
    HeaderNonBasic,
    /// One `header` credential using `Authorization: Basic` (exclusive).
    HeaderAuthBasic,
    /// One `basic` credential (may coexist with [`Self::HeaderNonBasic`]).
    BasicOnly,
    /// Both a non-Basic `header` credential and a `basic` credential on one
    /// forge host (now full; no third binding may join).
    ForgeHeaderAndBasic,
    /// A registry credential or host-bound application secret (exclusive).
    Exclusive,
}

/// Enforces the `#5043` / `#5967` / `#4003` same-host conflict rule and
/// environment bound-host cap (`MAX_BOUND_HOSTS_PER_ENVIRONMENT`) across bound
/// credentials, registry credentials, and host-bound application secrets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BoundHostTable {
    claims: BTreeMap<BoundHost, HostClaim>,
}

impl BoundHostTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Admit a generic host-bound credential (`header` or `basic`).
    pub fn insert_bound_credential(
        &mut self,
        binding: &BoundCredentialBinding,
    ) -> Result<(), BoundHostConflict> {
        let incoming = if binding.is_basic() {
            HostClaim::BasicOnly
        } else if binding.is_authorization_basic_header() {
            HostClaim::HeaderAuthBasic
        } else {
            HostClaim::HeaderNonBasic
        };
        let mut next_claims = self.claims.clone();
        for host in binding.hosts() {
            let merged = match (next_claims.get(host).copied(), incoming) {
                (None, claim) => claim,
                (Some(HostClaim::HeaderNonBasic), HostClaim::BasicOnly)
                | (Some(HostClaim::BasicOnly), HostClaim::HeaderNonBasic) => {
                    HostClaim::ForgeHeaderAndBasic
                }
                _ => {
                    return Err(BoundHostConflict::OverlappingHost {
                        host: host.as_str().to_owned(),
                    });
                }
            };
            next_claims.insert(host.clone(), merged);
        }
        if next_claims.len() > MAX_BOUND_HOSTS_PER_ENVIRONMENT {
            return Err(BoundHostConflict::TooManyHosts);
        }
        self.claims = next_claims;
        Ok(())
    }

    /// Admit a Docker/OCI registry credential (exclusive on all its hosts).
    pub fn insert_registry(&mut self, binding: &RegistryBinding) -> Result<(), BoundHostConflict> {
        self.insert_exclusive(binding.all_bound_hosts().into_iter().cloned())
    }

    /// Admit a host-bound application secret (exclusive on all its hosts).
    pub fn insert_bound_secret(&mut self, binding: &HostBinding) -> Result<(), BoundHostConflict> {
        self.insert_exclusive(binding.hosts().cloned())
    }

    fn insert_exclusive(
        &mut self,
        hosts: impl IntoIterator<Item = BoundHost>,
    ) -> Result<(), BoundHostConflict> {
        let mut next_claims = self.claims.clone();
        for host in hosts {
            if next_claims.contains_key(&host) {
                return Err(BoundHostConflict::OverlappingHost {
                    host: host.as_str().to_owned(),
                });
            }
            next_claims.insert(host, HostClaim::Exclusive);
        }
        if next_claims.len() > MAX_BOUND_HOSTS_PER_ENVIRONMENT {
            return Err(BoundHostConflict::TooManyHosts);
        }
        self.claims = next_claims;
        Ok(())
    }

    /// Canonical deduplicated set of all admitted bound hosts.
    pub fn hosts(&self) -> BTreeSet<BoundHost> {
        self.claims.keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.claims.len()
    }

    pub fn is_empty(&self) -> bool {
        self.claims.is_empty()
    }
}

/// One of an epoch's generic host-bound credential grants (#5043): the
/// credential ID, owning environment, validated binding, and per-environment
/// placeholder. Never carries the real token value.
#[derive(Clone, Debug)]
pub struct EpochBoundCredential {
    pub credential_id: CredentialId,
    pub environment_id: EnvironmentId,
    pub binding: BoundCredentialBinding,
    pub placeholder: BoundCredentialPlaceholder,
}

#[cfg(test)]
mod tests;
