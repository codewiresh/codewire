//! Registry (Docker/OCI) credentials as host-bound Codewire credentials
//! (#5967; docs/dev/SECRETS-AND-CREDENTIALS.md, "Registry (Docker/OCI)
//! credentials (#5967)").
//!
//! A registry credential binds exact registry hosts serving OCI Distribution
//! v2 (`/v2/...`), a non-secret fixed username, and an optional exact HTTPS
//! token endpoint whose host is also validated under the same `BoundHost` and
//! `ReservedHosts` rules. The front door never follows a `realm` from a
//! `WWW-Authenticate` challenge.
//!
//! This module is I/O-free and holds no protected values.

use std::collections::BTreeSet;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    AccessError, BindingError, BoundHost, CREDENTIAL_PLACEHOLDER_TAG, CredentialId,
    CredentialPlaceholder, EnvironmentId, MAX_BOUND_HOSTS, MAX_BOUND_VALUE_BYTES,
    PLACEHOLDER_KEY_BYTES, PlaceholderKey, Presentation, ReservedHosts,
};

/// Upper bound on how long the front door may hold an issued registry bearer
/// token in epoch memory (cw-security condition 1, #5967).
pub const MAX_REGISTRY_TOKEN_TTL_SECONDS: u64 = 300;
/// Default TTL when an upstream token server omits `expires_in` (OCI/Docker
/// Distribution v2 default is 60 seconds, well within the 300 s cap).
pub const DEFAULT_REGISTRY_TOKEN_TTL_SECONDS: u64 = 60;
/// Docker Hub's OCI registry host.
pub const DOCKER_HUB_REGISTRY_HOST: &str = "registry-1.docker.io";
/// Docker Hub's OAuth/Bearer token host.
pub const DOCKER_HUB_AUTH_HOST: &str = "auth.docker.io";
/// Docker Hub's exact token endpoint URL.
pub const DOCKER_HUB_TOKEN_ENDPOINT: &str = "https://auth.docker.io/token";
/// Docker Hub's key in `~/.docker/config.json` `credHelpers`.
pub const DOCKER_HUB_CONFIG_KEY: &str = "https://index.docker.io/v1/";
/// GitHub Container Registry host.
pub const GHCR_REGISTRY_HOST: &str = "ghcr.io";
/// GitHub Container Registry exact token endpoint URL.
pub const GHCR_TOKEN_ENDPOINT: &str = "https://ghcr.io/token";
/// The `credHelpers` value naming `docker-credential-codewire`.
pub const DOCKER_CREDENTIAL_HELPER_NAME: &str = "codewire";

const BOUND_SLOT_NAMESPACE: &str = "bound";
const MAX_TOKEN_ENDPOINT_PATH_BYTES: usize = 256;
const MAX_AUDIT_REPOSITORY_BYTES: usize = 128;
const MAX_PRESET_LENGTH: usize = 32;

/// HMAC domain for static per-environment registry credential placeholders.
const REGISTRY_PLACEHOLDER_DOMAIN: &[u8] = b"codewire.registry-placeholder/v1\0";
/// HMAC domain for per-epoch held registry bearer-token placeholders.
const REGISTRY_TOKEN_PLACEHOLDER_DOMAIN: &[u8] = b"codewire.registry-token-placeholder/v1\0";

/// Why a registry credential binding or endpoint is refused.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum RegistryBindingError {
    #[error(transparent)]
    Binding(#[from] BindingError),
    #[error("a registry token endpoint must be an https:// URL with an exact host and path")]
    InvalidTokenEndpoint,
    #[error("a registry binding can name at most {MAX_BOUND_HOSTS} hosts including its token host")]
    TooManyTotalHosts,
}

impl RegistryBindingError {
    /// Stable refusal code for wire errors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Binding(error) => error.code(),
            Self::InvalidTokenEndpoint | Self::TooManyTotalHosts => "registry_binding_invalid",
        }
    }
}

/// Exact `https://<host><path>` token endpoint for an OCI Distribution v2
/// Bearer token exchange. Parsed once at the edge; the proxy never follows
/// a `realm` from a `WWW-Authenticate` challenge.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegistryTokenEndpoint {
    host: BoundHost,
    path: String,
}

impl RegistryTokenEndpoint {
    /// Parse an exact `https://<host><path>` endpoint with no userinfo, query,
    /// fragment, non-443 port, percent-encoding, or dot segments.
    pub fn parse(input: &str, reserved: &ReservedHosts) -> Result<Self, RegistryBindingError> {
        let rest = input
            .strip_prefix("https://")
            .ok_or(RegistryBindingError::InvalidTokenEndpoint)?;
        if rest.is_empty()
            || rest.contains('@')
            || rest.contains('?')
            || rest.contains('#')
            || rest.contains('\\')
            || rest.contains('%')
            || rest
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b' ')
        {
            return Err(RegistryBindingError::InvalidTokenEndpoint);
        }
        let Some((authority, path_rest)) = rest.split_once('/') else {
            return Err(RegistryBindingError::InvalidTokenEndpoint);
        };
        let host = BoundHost::parse(authority, reserved)?;
        let path = format!("/{path_rest}");
        if !is_safe_endpoint_path(&path) {
            return Err(RegistryBindingError::InvalidTokenEndpoint);
        }
        Ok(Self { host, path })
    }

    pub fn host(&self) -> &BoundHost {
        &self.host
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// Canonical `https://<host><path>` representation.
    pub fn as_url(&self) -> String {
        format!("https://{}{}", self.host.as_str(), self.path)
    }

    /// Exact host and path match against an intercepted request.
    pub fn matches(&self, host: &str, path: &str) -> bool {
        self.host.as_str() == host && self.path == path
    }
}

impl fmt::Display for RegistryTokenEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "https://{}{}", self.host.as_str(), self.path)
    }
}

/// Safe normalized non-root absolute path: no empty segments (`//`), no `.` or
/// `..`, no percent-encoding, and bounded length.
fn is_safe_endpoint_path(path: &str) -> bool {
    if path.len() < 2 || path.len() > MAX_TOKEN_ENDPOINT_PATH_BYTES || !path.starts_with('/') {
        return false;
    }
    path[1..].split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(
                        byte,
                        b'-' | b'.'
                            | b'_'
                            | b'~'
                            | b'!'
                            | b'$'
                            | b'&'
                            | b'\''
                            | b'('
                            | b')'
                            | b'*'
                            | b'+'
                            | b','
                            | b';'
                            | b'='
                            | b':'
                            | b'@'
                    )
            })
    })
}

/// Validated binding of a Docker/OCI registry credential: exact registry hosts
/// serving `/v2/...`, a non-secret fixed username, and an optional exact HTTPS
/// token endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryBinding {
    registry_hosts: BTreeSet<BoundHost>,
    username: String,
    token_endpoint: Option<RegistryTokenEndpoint>,
}

impl RegistryBinding {
    /// Construct a validated registry binding.
    pub fn new(
        registry_hosts: Vec<BoundHost>,
        username: &str,
        token_endpoint: Option<RegistryTokenEndpoint>,
    ) -> Result<Self, RegistryBindingError> {
        if registry_hosts.is_empty() {
            return Err(BindingError::NoHosts.into());
        }
        if registry_hosts.len() > MAX_BOUND_HOSTS {
            return Err(BindingError::TooManyHosts.into());
        }
        let mut hosts = BTreeSet::new();
        for host in registry_hosts {
            if let Some(duplicate) = hosts.replace(host) {
                return Err(BindingError::DuplicateHost(duplicate.as_str().to_owned()).into());
            }
        }
        // Reuse the exact `Presentation::basic` username grammar.
        let Presentation::Basic { username } = Presentation::basic(Some(username))? else {
            return Err(BindingError::InvalidUsername.into());
        };
        let extra_token_host = token_endpoint
            .as_ref()
            .is_some_and(|endpoint| !hosts.contains(endpoint.host()));
        if hosts.len() + usize::from(extra_token_host) > MAX_BOUND_HOSTS {
            return Err(RegistryBindingError::TooManyTotalHosts);
        }
        Ok(Self {
            registry_hosts: hosts,
            username,
            token_endpoint,
        })
    }

    /// Registry hosts that serve OCI Distribution v2 (`/v2/...`).
    pub fn registry_hosts(&self) -> impl ExactSizeIterator<Item = &BoundHost> {
        self.registry_hosts.iter()
    }

    /// Union of `registry_hosts` and the token endpoint's host (if any): the
    /// exact set of hosts the front door intercepts and `certs.d` trusts.
    pub fn all_bound_hosts(&self) -> BTreeSet<&BoundHost> {
        let mut all: BTreeSet<&BoundHost> = self.registry_hosts.iter().collect();
        if let Some(endpoint) = &self.token_endpoint {
            all.insert(endpoint.host());
        }
        all
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn token_endpoint(&self) -> Option<&RegistryTokenEndpoint> {
        self.token_endpoint.as_ref()
    }

    /// Whether `host` is one of this credential's bound OCI registry hosts
    /// (never a token-only host like `auth.docker.io`).
    pub fn allows_registry_host(&self, host: &str) -> bool {
        self.registry_hosts
            .iter()
            .any(|bound| bound.as_str() == host)
    }

    /// Whether `host` is either a bound registry host or the bound token
    /// endpoint's host.
    pub fn names_any_host(&self, host: &str) -> bool {
        self.allows_registry_host(host)
            || self
                .token_endpoint
                .as_ref()
                .is_some_and(|endpoint| endpoint.host().as_str() == host)
    }

    /// Whether `(host, path)` is the exact bound token endpoint.
    pub fn is_token_endpoint(&self, host: &str, path: &str) -> bool {
        self.token_endpoint
            .as_ref()
            .is_some_and(|endpoint| endpoint.matches(host, path))
    }

    /// The exact `~/.docker/config.json` `credHelpers` server keys for this
    /// binding (`https://index.docker.io/v1/` for Docker Hub, canonical host
    /// name for every other registry host).
    pub fn docker_config_keys(&self) -> Vec<String> {
        self.registry_hosts
            .iter()
            .map(|host| docker_config_key_for_host(host.as_str()).to_owned())
            .collect()
    }

    /// Validate a secret password/token for this registry binding before
    /// storing it (printable ASCII, non-empty, at most 8 KiB).
    pub fn validate_value(value: &[u8]) -> Result<(), BindingError> {
        if value.is_empty()
            || value.len() > MAX_BOUND_VALUE_BYTES
            || !value.iter().all(|b| (0x20..=0x7e).contains(b))
        {
            return Err(BindingError::InvalidValue);
        }
        Ok(())
    }

    /// Clamp an upstream token's `expires_in` to the security bound
    /// (`min(expires_in, 300)` seconds; defaults to 60 s when omitted; `Some(0)`
    /// stays 0 so Codewire never extends past upstream expiry).
    pub fn effective_token_ttl_seconds(upstream_expires_in: Option<u64>) -> u64 {
        match upstream_expires_in {
            Some(seconds) => seconds.min(MAX_REGISTRY_TOKEN_TTL_SECONDS),
            None => DEFAULT_REGISTRY_TOKEN_TTL_SECONDS,
        }
    }
}

/// Unvalidated storage/wire form of a [`RegistryBinding`]. Always re-parsed
/// through [`StoredRegistryBinding::parse`] on read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredRegistryBinding {
    pub registry_hosts: Vec<String>,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    /// Display-only preset label; never used for routing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
}

impl StoredRegistryBinding {
    pub fn parse(&self, reserved: &ReservedHosts) -> Result<RegistryBinding, RegistryBindingError> {
        let hosts = self
            .registry_hosts
            .iter()
            .map(|host| BoundHost::parse(host, reserved))
            .collect::<Result<Vec<_>, _>>()?;
        let token_endpoint = self
            .token_endpoint
            .as_deref()
            .map(|endpoint| RegistryTokenEndpoint::parse(endpoint, reserved))
            .transpose()?;
        if let Some(preset) = &self.preset {
            let valid = !preset.is_empty()
                && preset.len() <= MAX_PRESET_LENGTH
                && preset
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !valid {
                return Err(BindingError::InvalidPreset.into());
            }
        }
        RegistryBinding::new(hosts, &self.username, token_endpoint)
    }
}

impl From<&RegistryBinding> for StoredRegistryBinding {
    fn from(binding: &RegistryBinding) -> Self {
        Self {
            registry_hosts: binding
                .registry_hosts
                .iter()
                .map(|host| host.as_str().to_owned())
                .collect(),
            username: binding.username.clone(),
            token_endpoint: binding
                .token_endpoint
                .as_ref()
                .map(RegistryTokenEndpoint::as_url),
            preset: None,
        }
    }
}

/// One well-known OCI registry preset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryPreset {
    pub name: &'static str,
    pub registry_hosts: &'static [&'static str],
    pub token_endpoint: Option<&'static str>,
}

impl RegistryPreset {
    /// Build a [`StoredRegistryBinding`] from this preset and `username`.
    pub fn binding(&self, username: impl Into<String>) -> StoredRegistryBinding {
        StoredRegistryBinding {
            registry_hosts: self
                .registry_hosts
                .iter()
                .map(|host| (*host).to_owned())
                .collect(),
            username: username.into(),
            token_endpoint: self.token_endpoint.map(str::to_owned),
            preset: Some(self.name.to_owned()),
        }
    }
}

/// Well-known OCI registry presets.
pub const REGISTRY_PRESETS: [RegistryPreset; 2] = [
    RegistryPreset {
        name: "docker-hub",
        registry_hosts: &[DOCKER_HUB_REGISTRY_HOST],
        token_endpoint: Some(DOCKER_HUB_TOKEN_ENDPOINT),
    },
    RegistryPreset {
        name: "ghcr",
        registry_hosts: &[GHCR_REGISTRY_HOST],
        token_endpoint: Some(GHCR_TOKEN_ENDPOINT),
    },
];

/// Exact lookup in [`REGISTRY_PRESETS`].
pub fn registry_preset(name: &str) -> Option<&'static RegistryPreset> {
    REGISTRY_PRESETS.iter().find(|preset| preset.name == name)
}

/// Closest preset within two edits, ignoring case.
pub fn nearest_registry_preset(name: &str) -> Option<&'static RegistryPreset> {
    let name = name.to_ascii_lowercase();
    REGISTRY_PRESETS
        .iter()
        .map(|preset| (edit_distance(&name, preset.name), preset))
        .filter(|(distance, _)| *distance <= 2)
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, preset)| preset)
}

/// Map a canonical registry host to its `~/.docker/config.json` `credHelpers`
/// key. Docker CLI looks up Docker Hub under `https://index.docker.io/v1/`.
pub fn docker_config_key_for_host(host: &str) -> &str {
    if host == DOCKER_HUB_REGISTRY_HOST {
        DOCKER_HUB_CONFIG_KEY
    } else {
        host
    }
}

/// Normalize a Docker credential helper `ServerURL` input (as passed on stdin
/// to `docker-credential-codewire get`) to a canonical lowercase registry host.
/// Maps Docker Hub's `https://index.docker.io/v1/`, `index.docker.io`,
/// `registry-1.docker.io`, and `docker.io` to `registry-1.docker.io`.
/// Refuses non-443 ports, non-HTTPS schemes, userinfo, queries, fragments, or
/// arbitrary paths.
pub fn normalize_docker_server_url(server_url: &str) -> Option<String> {
    let trimmed = server_url.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    let without_scheme = if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else if trimmed.contains("://") {
        return None;
    } else {
        trimmed
    };
    if without_scheme.contains('@')
        || without_scheme.contains('?')
        || without_scheme.contains('#')
        || without_scheme.contains('\\')
    {
        return None;
    }
    let (authority, path) = match without_scheme.split_once('/') {
        Some((authority, rest)) => (authority, Some(rest.trim_end_matches('/'))),
        None => (without_scheme, None),
    };
    let host = BoundHost::parse(authority, &ReservedHosts::default()).ok()?;
    let host_str = host.as_str();
    match (host_str, path) {
        ("index.docker.io" | "registry-1.docker.io" | "docker.io", None | Some("" | "v1")) => {
            Some(DOCKER_HUB_REGISTRY_HOST.to_owned())
        }
        (_, None | Some("")) => Some(host_str.to_owned()),
        _ => None,
    }
}

/// Profile slot for a host-bound credential (`bound/<credential_id>`),
/// disjoint from built-in [`crate::CapabilitySlot`]s (no `/`) and
/// [`crate::SecretSlot`]s (`secret/...`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundCredentialSlot {
    credential_id: CredentialId,
}

impl BoundCredentialSlot {
    pub fn new(credential_id: CredentialId) -> Self {
        Self { credential_id }
    }

    pub fn parse(value: &str) -> Result<Self, AccessError> {
        let rest = value
            .strip_prefix(&format!("{BOUND_SLOT_NAMESPACE}/"))
            .ok_or(AccessError::InvalidIdentifier {
                field: "bound credential slot",
            })?;
        if rest.contains('/') {
            return Err(AccessError::InvalidIdentifier {
                field: "bound credential slot",
            });
        }
        let credential_id =
            CredentialId::parse(rest).map_err(|_| AccessError::InvalidIdentifier {
                field: "bound credential slot",
            })?;
        Ok(Self { credential_id })
    }

    pub fn credential_id(&self) -> &CredentialId {
        &self.credential_id
    }
}

impl fmt::Display for BoundCredentialSlot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{BOUND_SLOT_NAMESPACE}/{}", self.credential_id)
    }
}

impl Serialize for BoundCredentialSlot {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for BoundCredentialSlot {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// Static per-environment placeholder for a registry credential: `cwp1_` and
/// 43 base64url characters, derived from the environment's [`PlaceholderKey`],
/// environment ID, and credential ID under its own HMAC domain. Never stored
/// and never printed in `Debug`.
#[derive(Clone)]
pub struct RegistryPlaceholder(String);

impl RegistryPlaceholder {
    /// Derive the environment's static Basic-auth placeholder for
    /// `credential_id`.
    pub fn derive(
        key: &PlaceholderKey,
        environment_id: &EnvironmentId,
        credential_id: &CredentialId,
    ) -> Self {
        let slot = BoundCredentialSlot::new(credential_id.clone());
        let mut mac =
            Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length");
        mac.update(REGISTRY_PLACEHOLDER_DOMAIN);
        mac.update(environment_id.as_str().as_bytes());
        mac.update(&[0]);
        mac.update(slot.to_string().as_bytes());
        Self(format!(
            "{CREDENTIAL_PLACEHOLDER_TAG}{}",
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        ))
    }

    pub fn parse(value: &str) -> Result<Self, AccessError> {
        let parsed = CredentialPlaceholder::parse(value)?;
        Ok(Self(parsed.as_str().to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn ct_eq(&self, presented: &[u8]) -> bool {
        self.0.as_bytes().ct_eq(presented).into()
    }
}

impl fmt::Debug for RegistryPlaceholder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "RegistryPlaceholder({CREDENTIAL_PLACEHOLDER_TAG}[REDACTED])"
        )
    }
}

/// Ephemeral per-epoch HMAC key used to mint [`RegistryTokenPlaceholder`]s for
/// issued OCI registry bearer tokens. Not `Clone`, zeroized on drop, and dies
/// with its epoch.
pub struct RegistryTokenEpochKey(Zeroizing<[u8; PLACEHOLDER_KEY_BYTES]>);

impl RegistryTokenEpochKey {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, AccessError> {
        let mut key = Zeroizing::new([0_u8; PLACEHOLDER_KEY_BYTES]);
        if bytes.len() != PLACEHOLDER_KEY_BYTES {
            return Err(AccessError::InvalidField {
                field: "registry token epoch key",
            });
        }
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }
}

impl fmt::Debug for RegistryTokenEpochKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RegistryTokenEpochKey([REDACTED])")
    }
}

/// Per-epoch placeholder handed to the guest in place of a real issued OCI
/// bearer token (`cwp1_` + 43 base64url characters). Valid only in its issuing
/// epoch, for its issuing environment, and only on its binding's registry hosts.
#[derive(Clone)]
pub struct RegistryTokenPlaceholder(String);

impl RegistryTokenPlaceholder {
    pub fn derive(
        key: &RegistryTokenEpochKey,
        environment_id: &EnvironmentId,
        credential_id: &CredentialId,
        scope: &str,
        issue_counter: u64,
    ) -> Self {
        let mut mac = Hmac::<Sha256>::new_from_slice(&*key.0).expect("HMAC accepts any key length");
        mac.update(REGISTRY_TOKEN_PLACEHOLDER_DOMAIN);
        mac.update(environment_id.as_str().as_bytes());
        mac.update(&[0]);
        mac.update(credential_id.as_str().as_bytes());
        mac.update(&[0]);
        mac.update(scope.as_bytes());
        mac.update(&[0]);
        mac.update(&issue_counter.to_be_bytes());
        Self(format!(
            "{CREDENTIAL_PLACEHOLDER_TAG}{}",
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        ))
    }

    pub fn parse(value: &str) -> Result<Self, AccessError> {
        let parsed = CredentialPlaceholder::parse(value)?;
        Ok(Self(parsed.as_str().to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn ct_eq(&self, presented: &[u8]) -> bool {
        self.0.as_bytes().ct_eq(presented).into()
    }
}

impl fmt::Debug for RegistryTokenPlaceholder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "RegistryTokenPlaceholder({CREDENTIAL_PLACEHOLDER_TAG}[REDACTED])"
        )
    }
}

/// Extract a bounded, sanitized repository name from an OCI token endpoint's
/// `scope=repository:<repo>:<actions>` query parameter for closed audit lines.
/// Returns `None` if absent, malformed, or unsafe; never returns raw query
/// strings or tokens.
pub fn extract_audit_repository(query: Option<&str>) -> Option<String> {
    let query = query?;
    for pair in query.split('&') {
        let Some((name, raw_value)) = pair.split_once('=') else {
            continue;
        };
        if name != "scope" {
            continue;
        }
        let decoded = percent_decode_ascii(raw_value)?;
        let Some(rest) = decoded.strip_prefix("repository:") else {
            continue;
        };
        let (repo, _actions) = rest.split_once(':').unwrap_or((rest, ""));
        if is_safe_repository_name(repo) {
            return Some(repo.to_owned());
        }
    }
    None
}

fn percent_decode_ascii(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' => {
                let high = hex_nibble(*bytes.get(index + 1)?)?;
                let low = hex_nibble(*bytes.get(index + 2)?)?;
                let decoded = (high << 4) | low;
                if !decoded.is_ascii() || decoded.is_ascii_control() {
                    return None;
                }
                out.push(decoded);
                index += 3;
            }
            byte if byte.is_ascii() && !byte.is_ascii_control() => {
                out.push(byte);
                index += 1;
            }
            _ => return None,
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn is_safe_repository_name(repo: &str) -> bool {
    !repo.is_empty()
        && repo.len() <= MAX_AUDIT_REPOSITORY_BYTES
        && !repo.starts_with('/')
        && !repo.ends_with('/')
        && repo.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

fn edit_distance(a: &str, b: &str) -> usize {
    let b = b.as_bytes();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    for (i, a_byte) in a.bytes().enumerate() {
        let mut current = vec![i + 1];
        for (j, b_byte) in b.iter().enumerate() {
            let substitution = previous[j] + usize::from(a_byte != *b_byte);
            current.push(substitution.min(previous[j + 1] + 1).min(current[j] + 1));
        }
        previous = current;
    }
    previous[b.len()]
}

#[cfg(test)]
mod tests;
