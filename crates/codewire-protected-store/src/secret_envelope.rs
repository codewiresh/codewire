//! Authenticated envelopes and KEK providers for tenant secrets.
//!
//! Secret values are encrypted locally under one 256-bit DEK per tenant
//! scope. OpenBao Transit wraps each DEK. Provider responses carry the
//! observed key version beside the wrapped DEK, so callers never race a
//! separate "active version" query.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures_util::StreamExt;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

use crate::openbao_workload_identity::OpenBaoWorkloadIdentity;

mod aws_kms;
mod transit_hmac;
pub use aws_kms::{
    AWS_KMS_ENDPOINT_ENV, AWS_KMS_KEY_ARN_ENV, AwsCredentials, AwsCredentialsProvider,
    AwsKmsConfig, AwsKmsProvider, DefaultAwsCredentialsProvider, StaticAwsCredentialsProvider,
};
#[cfg(any(test, feature = "platform-test-support"))]
pub use transit_hmac::TestTransitHmac;
pub use transit_hmac::{OpenBaoTransitHmac, TransitHmac, TransitHmacError};

pub const SECRET_FORMAT_V1: i16 = 1;
pub const WRAPPED_DEK_FORMAT_V1: i16 = 1;
pub const DEK_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const SECRET_AAD_DOMAIN_V1: &[u8] = b"codewire/tenant-secret/v1\0";
const DEK_CONTEXT_DOMAIN_V1: &[u8] = b"codewire/tenant-dek-context/v1\0";
const LOCAL_KEYRING_AAD_DOMAIN_V1: &[u8] = b"codewire/tenant-dek-local-keyring/v1\0";
const LOCAL_KEYRING_AUTHORITY_ID: &str = "local-keyring";
const LOCAL_KEYRING_WRAPPED_BYTES: usize = NONCE_BYTES + DEK_BYTES + TAG_BYTES;
const DEFAULT_AUTH_MOUNT: &str = "kubernetes-codewire";
const DEFAULT_TRANSIT_MOUNT: &str = "transit";
const DEFAULT_TRANSIT_KEY: &str = "tenant-dek";
const MAX_BAO_RESPONSE_BYTES: usize = 64 * 1024;

/// A value-blind error. It deliberately retains no path, tenant identifier,
/// secret key, plaintext, ciphertext, token, endpoint, or response body.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SecretEnvelopeError {
    class: &'static str,
    scope: Option<TenantSecretScope>,
    provider: Option<KekProviderKind>,
    key_version: Option<u32>,
    format: Option<i16>,
}

impl SecretEnvelopeError {
    fn envelope(class: &'static str, context: &DekContext, format: i16) -> Self {
        Self {
            class,
            scope: Some(context.scope),
            provider: None,
            key_version: None,
            format: Some(format),
        }
    }

    pub(crate) fn provider(
        class: &'static str,
        provider: KekProviderKind,
        key_version: Option<u32>,
        format: Option<i16>,
    ) -> Self {
        Self {
            class,
            scope: None,
            provider: Some(provider),
            key_version,
            format,
        }
    }

    fn configuration(class: &'static str, provider: KekProviderKind) -> Self {
        Self::provider(class, provider, None, None)
    }

    pub fn failure_class(&self) -> &'static str {
        self.class
    }
}

impl fmt::Display for SecretEnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tenant-secret-envelope failure_class={}", self.class)?;
        if let Some(scope) = self.scope {
            write!(f, " scope={}", scope.as_str())?;
        }
        if let Some(provider) = self.provider {
            write!(f, " provider={}", provider.as_str())?;
        }
        if let Some(key_version) = self.key_version {
            write!(f, " key_version={key_version}")?;
        }
        if let Some(format) = self.format {
            write!(f, " format={format}")?;
        }
        Ok(())
    }
}

impl std::error::Error for SecretEnvelopeError {}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum TenantSecretScope {
    Organization,
    User,
    Canary,
    /// One hosted Pod's interception CA key (#5030), and nothing else.
    Platform,
}

impl TenantSecretScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Organization => "org",
            Self::User => "user",
            Self::Canary => "canary",
            Self::Platform => "platform",
        }
    }
}

/// The DEK scope derived from one exact product secret path.
#[derive(Clone, Eq, PartialEq)]
pub struct DekContext {
    pub scope: TenantSecretScope,
    pub scope_id: String,
}

impl fmt::Debug for DekContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DekContext")
            .field("scope", &self.scope)
            .field("scope_id", &"[redacted]")
            .finish()
    }
}

impl DekContext {
    /// Fixed provider context for the persisted KEK readiness canary. It is
    /// not derivable from a product secret path and cannot collide with an
    /// organization or user DEK scope.
    pub fn canary() -> Self {
        Self {
            scope: TenantSecretScope::Canary,
            scope_id: "tenant-secret".to_owned(),
        }
    }

    /// The context of one hosted Pod's interception CA key (#5030): the
    /// `platform` scope, for that Pod UID alone, so each Pod's key is wrapped
    /// under its own derived KEK. Like the canary, it is not derivable from a
    /// product secret path, and nothing else uses the `platform` scope.
    pub fn interception_ca(pod_uid: &str) -> Result<Self, SecretEnvelopeError> {
        if !valid_scope_id(pod_uid) {
            return Err(SecretEnvelopeError {
                class: "invalid-scope",
                scope: Some(TenantSecretScope::Platform),
                provider: None,
                key_version: None,
                format: None,
            });
        }
        Ok(Self {
            scope: TenantSecretScope::Platform,
            scope_id: pod_uid.to_owned(),
        })
    }

    pub fn from_secret_path(path: &str) -> Result<Self, SecretEnvelopeError> {
        let invalid = || SecretEnvelopeError {
            class: "unrecognized-secret-path",
            scope: None,
            provider: None,
            key_version: None,
            format: None,
        };
        if path.len() > 1024 || !path.starts_with('/') || path.ends_with('/') {
            return Err(invalid());
        }
        let segments: Vec<_> = path[1..].split('/').collect();
        let (scope, scope_id) = match segments.as_slice() {
            ["org-secrets", org_id] if valid_scope_id(org_id) => {
                (TenantSecretScope::Organization, *org_id)
            }
            ["org-otel-headers", org_id] if valid_scope_id(org_id) => {
                (TenantSecretScope::Organization, *org_id)
            }
            ["projects", org_id, project_id]
                if valid_scope_id(org_id) && valid_scope_id(project_id) =>
            {
                (TenantSecretScope::Organization, *org_id)
            }
            [
                "projects",
                org_id,
                project_id,
                "environments",
                environment_id,
            ] if valid_scope_id(org_id)
                && valid_scope_id(project_id)
                && valid_scope_id(environment_id) =>
            {
                (TenantSecretScope::Organization, *org_id)
            }
            ["users", user_id] if valid_scope_id(user_id) => (TenantSecretScope::User, *user_id),
            _ => return Err(invalid()),
        };
        Ok(Self {
            scope,
            scope_id: scope_id.to_owned(),
        })
    }

    fn transit_context(&self) -> String {
        STANDARD.encode(length_prefixed(
            DEK_CONTEXT_DOMAIN_V1,
            &[self.scope.as_str().as_bytes(), self.scope_id.as_bytes()],
        ))
    }
}

fn valid_scope_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub struct SecretCoordinates<'a> {
    pub context: &'a DekContext,
    pub path: &'a str,
    pub key: &'a str,
}

/// One persisted tenant-secret envelope. Debug output is intentionally
/// metadata-only.
#[derive(Clone, Eq, PartialEq)]
pub struct EncryptedTenantSecret {
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub format: i16,
}

impl fmt::Debug for EncryptedTenantSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedTenantSecret")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("nonce_len", &self.nonce.len())
            .field("format", &self.format)
            .finish()
    }
}

pub fn encrypt_secret(
    dek: &[u8; DEK_BYTES],
    coordinates: &SecretCoordinates<'_>,
    plaintext: &[u8],
) -> Result<EncryptedTenantSecret, SecretEnvelopeError> {
    let format = SECRET_FORMAT_V1;
    let error = |class| SecretEnvelopeError::envelope(class, coordinates.context, format);
    let cipher = Aes256Gcm::new_from_slice(dek).map_err(|_| error("invalid-dek-length"))?;
    let mut nonce = [0_u8; NONCE_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let aad = secret_aad_v1(coordinates);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| error("encryption-failed"))?;
    Ok(EncryptedTenantSecret {
        ciphertext,
        nonce: nonce.to_vec(),
        format,
    })
}

pub fn decrypt_secret(
    dek: &[u8; DEK_BYTES],
    coordinates: &SecretCoordinates<'_>,
    envelope: &EncryptedTenantSecret,
) -> Result<Zeroizing<Vec<u8>>, SecretEnvelopeError> {
    let error = |class| SecretEnvelopeError::envelope(class, coordinates.context, envelope.format);
    if envelope.format != SECRET_FORMAT_V1 {
        return Err(error("unknown-secret-format"));
    }
    let nonce: [u8; NONCE_BYTES] = envelope
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| error("invalid-secret-nonce-length"))?;
    if envelope.ciphertext.len() < TAG_BYTES {
        return Err(error("invalid-secret-ciphertext-length"));
    }
    let cipher = Aes256Gcm::new_from_slice(dek).map_err(|_| error("invalid-dek-length"))?;
    let aad = secret_aad_v1(coordinates);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &envelope.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| error("authentication-failed"))?;
    Ok(Zeroizing::new(plaintext))
}

fn secret_aad_v1(coordinates: &SecretCoordinates<'_>) -> Vec<u8> {
    length_prefixed(
        SECRET_AAD_DOMAIN_V1,
        &[
            coordinates.context.scope.as_str().as_bytes(),
            coordinates.context.scope_id.as_bytes(),
            coordinates.path.as_bytes(),
            coordinates.key.as_bytes(),
        ],
    )
}

fn length_prefixed(domain: &[u8], values: &[&[u8]]) -> Vec<u8> {
    let capacity = domain.len()
        + values
            .iter()
            .map(|value| 8_usize.saturating_add(value.len()))
            .sum::<usize>();
    let mut encoded = Vec::with_capacity(capacity);
    encoded.extend_from_slice(domain);
    for value in values {
        encoded.extend_from_slice(&(value.len() as u64).to_be_bytes());
        encoded.extend_from_slice(value);
    }
    encoded
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum KekProviderKind {
    OpenBaoTransit,
    LocalKeyring,
    AwsKms,
}

impl KekProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenBaoTransit => "openbao-transit",
            Self::LocalKeyring => "local-keyring",
            Self::AwsKms => "aws-kms",
        }
    }

    pub fn from_persisted(value: &str) -> Option<Self> {
        match value {
            "openbao-transit" => Some(Self::OpenBaoTransit),
            "local-keyring" => Some(Self::LocalKeyring),
            "aws-kms" => Some(Self::AwsKms),
            _ => None,
        }
    }
}

/// Provider-owned persisted DEK envelope. Debug output never includes the
/// wrapped bytes or nonce.
#[derive(Clone, Eq, PartialEq)]
pub struct WrappedDek {
    pub provider: KekProviderKind,
    pub key_name: String,
    pub key_version: u32,
    pub ciphertext: Vec<u8>,
    pub nonce: Option<Vec<u8>>,
    pub format: i16,
}

impl fmt::Debug for WrappedDek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedDek")
            .field("provider", &self.provider)
            .field("key_name", &self.key_name)
            .field("key_version", &self.key_version)
            .field("ciphertext_len", &self.ciphertext.len())
            .field("nonce_len", &self.nonce.as_ref().map(Vec::len))
            .field("format", &self.format)
            .finish()
    }
}

pub struct GeneratedDek {
    pub plaintext: Zeroizing<[u8; DEK_BYTES]>,
    pub wrapped: WrappedDek,
}

#[async_trait]
pub trait KekProvider: Send + Sync {
    fn kind(&self) -> KekProviderKind;

    async fn generate(&self, context: &DekContext) -> Result<GeneratedDek, SecretEnvelopeError>;

    async fn unwrap(
        &self,
        context: &DekContext,
        wrapped: &WrappedDek,
    ) -> Result<Zeroizing<[u8; DEK_BYTES]>, SecretEnvelopeError>;

    async fn rewrap(
        &self,
        context: &DekContext,
        wrapped: &WrappedDek,
    ) -> Result<WrappedDek, SecretEnvelopeError>;

    /// Return the validated OpenBao cluster identity. The synthetic test
    /// provider has no external authority and returns `None`.
    async fn authority_id(&self) -> Result<Option<String>, SecretEnvelopeError>;
}

/// In-memory provider used only by tests which need the encrypted PostgreSQL
/// store without a live OpenBao service. It persists the same OpenBao-shaped
/// envelope fields so schema tests exercise the production contract.
#[cfg(any(test, feature = "platform-test-support"))]
pub struct TestKekProvider;

#[cfg(any(test, feature = "platform-test-support"))]
#[async_trait]
impl KekProvider for TestKekProvider {
    fn kind(&self) -> KekProviderKind {
        KekProviderKind::OpenBaoTransit
    }

    async fn generate(&self, _context: &DekContext) -> Result<GeneratedDek, SecretEnvelopeError> {
        let mut plaintext = Zeroizing::new([0_u8; DEK_BYTES]);
        rand::rngs::OsRng.fill_bytes(&mut *plaintext);
        let ciphertext = format!("vault:v1:{}", STANDARD.encode(*plaintext)).into_bytes();
        Ok(GeneratedDek {
            plaintext,
            wrapped: WrappedDek {
                provider: KekProviderKind::OpenBaoTransit,
                key_name: DEFAULT_TRANSIT_KEY.into(),
                key_version: 1,
                ciphertext,
                nonce: None,
                format: WRAPPED_DEK_FORMAT_V1,
            },
        })
    }

    async fn unwrap(
        &self,
        _context: &DekContext,
        wrapped: &WrappedDek,
    ) -> Result<Zeroizing<[u8; DEK_BYTES]>, SecretEnvelopeError> {
        let error = || {
            SecretEnvelopeError::provider(
                "test-provider-envelope-invalid",
                KekProviderKind::OpenBaoTransit,
                Some(wrapped.key_version),
                Some(wrapped.format),
            )
        };
        let encoded = std::str::from_utf8(&wrapped.ciphertext)
            .ok()
            .and_then(|value| value.strip_prefix("vault:v1:"))
            .ok_or_else(error)?;
        let decoded = STANDARD.decode(encoded).map_err(|_| error())?;
        let dek = decoded.as_slice().try_into().map_err(|_| error())?;
        Ok(Zeroizing::new(dek))
    }

    async fn rewrap(
        &self,
        _context: &DekContext,
        wrapped: &WrappedDek,
    ) -> Result<WrappedDek, SecretEnvelopeError> {
        Ok(wrapped.clone())
    }

    async fn authority_id(&self) -> Result<Option<String>, SecretEnvelopeError> {
        Ok(Some("test-openbao".into()))
    }
}

fn parse_version(value: &str) -> Option<u32> {
    let version = value.strip_prefix('v')?;
    if !matches!(version.as_bytes().first(), Some(b'1'..=b'9'))
        || !version.as_bytes()[1..].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    version.parse().ok()
}

#[derive(Clone)]
pub struct OpenBaoTransitConfig {
    address: Url,
    auth_mount: String,
    role: String,
    transit_mount: String,
    key_name: String,
    expected_cluster_id: String,
}

impl OpenBaoTransitConfig {
    pub fn from_env() -> Result<Self, SecretEnvelopeError> {
        let provider = KekProviderKind::OpenBaoTransit;
        let required = |name| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    SecretEnvelopeError::configuration("missing-openbao-configuration", provider)
                })
        };
        let address = required("BAO_ADDR")?
            .parse()
            .map_err(|_| SecretEnvelopeError::configuration("invalid-openbao-origin", provider))?;
        Self::new(
            address,
            std::env::var("TENANT_SECRET_BAO_AUTH_MOUNT")
                .unwrap_or_else(|_| DEFAULT_AUTH_MOUNT.to_owned()),
            required("TENANT_SECRET_BAO_ROLE")?,
            std::env::var("TENANT_SECRET_BAO_TRANSIT_MOUNT")
                .unwrap_or_else(|_| DEFAULT_TRANSIT_MOUNT.to_owned()),
            std::env::var("TENANT_SECRET_BAO_TRANSIT_KEY")
                .unwrap_or_else(|_| DEFAULT_TRANSIT_KEY.to_owned()),
            required("TENANT_SECRET_BAO_EXPECTED_CLUSTER_ID")?,
        )
    }

    pub fn new(
        mut address: Url,
        auth_mount: String,
        role: String,
        transit_mount: String,
        key_name: String,
        expected_cluster_id: String,
    ) -> Result<Self, SecretEnvelopeError> {
        let provider = KekProviderKind::OpenBaoTransit;
        let internal_http = address.scheme() == "http"
            && address
                .host_str()
                .is_some_and(|host| host == "127.0.0.1" || host.ends_with(".svc.cluster.local"));
        if address.host_str().is_none()
            || (address.scheme() != "https" && !internal_http)
            || !address.username().is_empty()
            || address.password().is_some()
            || address.path() != "/"
            || address.query().is_some()
            || address.fragment().is_some()
        {
            return Err(SecretEnvelopeError::configuration(
                "invalid-openbao-origin",
                provider,
            ));
        }
        if !valid_bao_segment(&auth_mount)
            || !valid_bao_segment(&transit_mount)
            || key_name != DEFAULT_TRANSIT_KEY
            || !valid_bao_role(&role)
            || !valid_authority_id(&expected_cluster_id)
        {
            return Err(SecretEnvelopeError::configuration(
                "invalid-openbao-configuration",
                provider,
            ));
        }
        address.set_query(None);
        address.set_fragment(None);
        Ok(Self {
            address,
            auth_mount,
            role,
            transit_mount,
            key_name,
            expected_cluster_id,
        })
    }
}

fn valid_bao_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_bao_role(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value
            .bytes()
            .all(|byte| !byte.is_ascii_control() && !byte.is_ascii_whitespace())
}

fn valid_authority_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

const MAX_CACHED_TOKEN_TTL_SECS: u64 = 60 * 60;

struct CachedBaoToken {
    value: Zeroizing<String>,
    /// Earliest instant at which a proactive refresh should be attempted.
    refresh_at: Instant,
    /// Hard upper bound after which the token must not be reused even if
    /// OpenBao login is transiently unavailable.
    hard_expires_at: Instant,
}

/// Compute `(refresh_after, hard_ttl)` for an OpenBao token lease.
///
/// Leaves a small clock-skew safety margin before `hard_ttl`, schedules
/// proactive refresh earlier so transient login blips can reuse the still-valid
/// token within bounded grace, and applies bounded jitter (`jitter_unit` in
/// `[0.0, 1.0]`) so replicas do not synchronize `/login` bursts.
fn compute_token_lifetimes(lease_duration: u64, jitter_unit: f64) -> (Duration, Duration) {
    let effective_lease = lease_duration.min(MAX_CACHED_TOKEN_TTL_SECS);
    if effective_lease <= 1 {
        return (Duration::ZERO, Duration::ZERO);
    }
    let hard_margin = (effective_lease / 10).clamp(1, 10);
    let hard_ttl = effective_lease.saturating_sub(hard_margin);
    let grace = (hard_ttl / 5).min(120);
    let base_refresh = hard_ttl.saturating_sub(grace);
    let jitter_window = grace / 4;
    let jitter = ((jitter_window as f64) * jitter_unit.clamp(0.0, 1.0)) as u64;
    let refresh_after = base_refresh.saturating_sub(jitter);
    (
        Duration::from_secs(refresh_after),
        Duration::from_secs(hard_ttl),
    )
}

fn random_unit_f64() -> f64 {
    let mut bytes = [0_u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let raw = u64::from_le_bytes(bytes);
    // Map top 53 bits uniformly into [0.0, 1.0).
    ((raw >> 11) as f64) / ((1_u64 << 53) as f64)
}

fn is_transient_auth_error(error: &SecretEnvelopeError) -> bool {
    matches!(
        error.failure_class(),
        "openbao-workload-identity-unavailable" | "openbao-auth-unavailable"
    )
}

pub struct OpenBaoTransitProvider {
    config: OpenBaoTransitConfig,
    identity: Arc<dyn OpenBaoWorkloadIdentity>,
    http: reqwest::Client,
    token: Mutex<Option<CachedBaoToken>>,
}

#[derive(Serialize)]
struct BaoAuthRequest<'a> {
    role: &'a str,
    jwt: &'a str,
}

#[derive(Deserialize)]
struct BaoAuthResponse {
    auth: BaoAuth,
}

#[derive(Deserialize)]
struct BaoAuth {
    client_token: Zeroizing<String>,
    #[serde(default)]
    lease_duration: u64,
}

#[derive(Serialize)]
struct BaoContextRequest<'a> {
    context: &'a str,
}

#[derive(Serialize)]
struct BaoCiphertextRequest<'a> {
    ciphertext: &'a str,
    context: &'a str,
}

#[derive(Deserialize)]
struct BaoDataResponse<T> {
    data: T,
}

#[derive(Deserialize)]
struct BaoDatakeyData {
    plaintext: Zeroizing<String>,
    ciphertext: String,
}

#[derive(Deserialize)]
struct BaoPlaintextData {
    plaintext: Zeroizing<String>,
}

#[derive(Deserialize)]
struct BaoCiphertextData {
    ciphertext: String,
}

#[derive(Deserialize)]
struct BaoHealthResponse {
    cluster_id: String,
}

const OPENBAO_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Strictly below `SecretReadinessPolicy::default().timeout` (20 s) so a hung
/// OpenBao call (such as `/login` blocked on `TokenReview`) surfaces its exact
/// `failure_class` instead of being masked as an opaque readiness timeout (#7481).
const OPENBAO_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const OPENBAO_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
const OPENBAO_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(5);

impl OpenBaoTransitProvider {
    pub fn new(
        config: OpenBaoTransitConfig,
        identity: Arc<dyn OpenBaoWorkloadIdentity>,
    ) -> Result<Self, SecretEnvelopeError> {
        Self::new_with_request_timeout(config, identity, OPENBAO_REQUEST_TIMEOUT)
    }

    fn new_with_request_timeout(
        config: OpenBaoTransitConfig,
        identity: Arc<dyn OpenBaoWorkloadIdentity>,
        request_timeout: Duration,
    ) -> Result<Self, SecretEnvelopeError> {
        let https_only = config.address.scheme() == "https";
        let http = reqwest::Client::builder()
            .https_only(https_only)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(OPENBAO_CONNECT_TIMEOUT.min(request_timeout))
            .timeout(request_timeout)
            // Detect a blackholed HTTP/2 peer within 15 s (interval + timeout),
            // under the 20 s readiness deadline (#7481).
            .http2_keep_alive_interval(OPENBAO_HTTP2_KEEP_ALIVE_INTERVAL)
            .http2_keep_alive_timeout(OPENBAO_HTTP2_KEEP_ALIVE_TIMEOUT)
            .http2_keep_alive_while_idle(true)
            .build()
            .map_err(|_| {
                SecretEnvelopeError::configuration(
                    "openbao-client-construction-failed",
                    KekProviderKind::OpenBaoTransit,
                )
            })?;
        Ok(Self {
            config,
            identity,
            http,
            token: Mutex::new(None),
        })
    }

    fn endpoint(&self, segments: &[&str]) -> Result<Url, SecretEnvelopeError> {
        let mut url = self.config.address.clone();
        let mut path = url.path_segments_mut().map_err(|_| {
            SecretEnvelopeError::configuration(
                "openbao-url-construction-failed",
                KekProviderKind::OpenBaoTransit,
            )
        })?;
        path.pop_if_empty().extend(segments);
        drop(path);
        Ok(url)
    }

    async fn invalidate_token(&self, rejected: &str) {
        let mut cached = self.token.lock().await;
        if cached
            .as_ref()
            .is_some_and(|token| token.value.as_str() == rejected)
        {
            *cached = None;
        }
    }

    async fn login(&self) -> Result<(Zeroizing<String>, u64), SecretEnvelopeError> {
        let provider = KekProviderKind::OpenBaoTransit;
        let jwt = self.identity.token().await.map_err(|error| {
            tracing::warn!(
                failure_class = error.failure_class(),
                error = %error,
                "OpenBao workload identity request failed"
            );
            SecretEnvelopeError::provider(
                "openbao-workload-identity-unavailable",
                provider,
                None,
                None,
            )
        })?;
        let url = self.endpoint(&["v1", "auth", &self.config.auth_mount, "login"])?;
        let response = self
            .http
            .post(url)
            .json(&BaoAuthRequest {
                role: &self.config.role,
                jwt: jwt.as_str(),
            })
            .send()
            .await
            .map_err(|error| {
                tracing::warn!(
                    failure_class = "openbao-auth-unavailable",
                    timed_out = error.is_timeout(),
                    connect = error.is_connect(),
                    "OpenBao authentication request failed"
                );
                SecretEnvelopeError::provider("openbao-auth-unavailable", provider, None, None)
            })?;
        if !response.status().is_success() {
            tracing::warn!(
                failure_class = "openbao-auth-rejected",
                status = response.status().as_u16(),
                "OpenBao authentication request was rejected"
            );
            return Err(SecretEnvelopeError::provider(
                "openbao-auth-rejected",
                provider,
                None,
                None,
            ));
        }
        let response: BaoAuthResponse =
            decode_bao_response(response, "openbao-auth-response-invalid").await?;
        if response.auth.client_token.is_empty() {
            return Err(SecretEnvelopeError::provider(
                "openbao-auth-response-invalid",
                provider,
                None,
                None,
            ));
        }
        Ok((response.auth.client_token, response.auth.lease_duration))
    }

    async fn authenticate(&self) -> Result<Zeroizing<String>, SecretEnvelopeError> {
        let mut cached = self.token.lock().await;
        let now = Instant::now();
        if let Some(token) = cached.as_ref()
            && now < token.refresh_at
        {
            return Ok(Zeroizing::new(token.value.to_string()));
        }
        match self.login().await {
            Ok((client_token, lease_duration)) => {
                let (refresh_after, hard_ttl) =
                    compute_token_lifetimes(lease_duration, random_unit_f64());
                let result = Zeroizing::new(client_token.to_string());
                if !hard_ttl.is_zero() {
                    let issued_at = Instant::now();
                    *cached = Some(CachedBaoToken {
                        value: client_token,
                        refresh_at: issued_at + refresh_after,
                        hard_expires_at: issued_at + hard_ttl,
                    });
                } else {
                    *cached = None;
                }
                Ok(result)
            }
            Err(error) => {
                if is_transient_auth_error(&error)
                    && let Some(token) = cached.as_ref()
                    && Instant::now() < token.hard_expires_at
                {
                    let remaining_secs = token
                        .hard_expires_at
                        .saturating_duration_since(Instant::now())
                        .as_secs();
                    tracing::warn!(
                        failure_class = error.failure_class(),
                        remaining_secs,
                        "OpenBao token refresh failed; reusing cached token within lease grace"
                    );
                    return Ok(Zeroizing::new(token.value.to_string()));
                }
                // Non-transient rejection or expired lease must fail closed and
                // drop any stale cached token.
                *cached = None;
                Err(error)
            }
        }
    }

    async fn post<T: for<'de> Deserialize<'de>>(
        &self,
        segments: &[&str],
        body: &impl Serialize,
        class: &'static str,
    ) -> Result<T, SecretEnvelopeError> {
        let provider = KekProviderKind::OpenBaoTransit;
        let token = self.authenticate().await?;
        let response = self
            .http
            .post(self.endpoint(segments)?)
            .header("X-Vault-Token", token.as_str())
            .json(body)
            .send()
            .await
            .map_err(|error| {
                tracing::warn!(
                    failure_class = class,
                    timed_out = error.is_timeout(),
                    connect = error.is_connect(),
                    "OpenBao transit request failed"
                );
                SecretEnvelopeError::provider(class, provider, None, None)
            })?;
        if matches!(
            response.status(),
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
        ) {
            self.invalidate_token(token.as_str()).await;
        }
        if !response.status().is_success() {
            return Err(SecretEnvelopeError::provider(class, provider, None, None));
        }
        decode_bao_response(response, class).await
    }

    fn validate_transit_wrapped<'a>(
        &self,
        wrapped: &'a WrappedDek,
    ) -> Result<&'a str, SecretEnvelopeError> {
        let error = |class| {
            SecretEnvelopeError::provider(
                class,
                KekProviderKind::OpenBaoTransit,
                Some(wrapped.key_version),
                Some(wrapped.format),
            )
        };
        if wrapped.provider != KekProviderKind::OpenBaoTransit
            || wrapped.key_name != self.config.key_name
            || wrapped.key_version == 0
            || wrapped.format != WRAPPED_DEK_FORMAT_V1
            || wrapped.nonce.is_some()
        {
            return Err(error("invalid-openbao-envelope"));
        }
        let ciphertext = std::str::from_utf8(&wrapped.ciphertext)
            .map_err(|_| error("invalid-openbao-envelope"))?;
        let observed =
            parse_transit_version(ciphertext).ok_or_else(|| error("invalid-openbao-envelope"))?;
        if observed != wrapped.key_version {
            return Err(error("openbao-version-mismatch"));
        }
        Ok(ciphertext)
    }

    fn wrapped_from_transit_ciphertext(
        &self,
        ciphertext: String,
    ) -> Result<WrappedDek, SecretEnvelopeError> {
        let version = parse_transit_version(&ciphertext).ok_or_else(|| {
            SecretEnvelopeError::provider(
                "invalid-openbao-ciphertext",
                KekProviderKind::OpenBaoTransit,
                None,
                Some(WRAPPED_DEK_FORMAT_V1),
            )
        })?;
        Ok(WrappedDek {
            provider: KekProviderKind::OpenBaoTransit,
            key_name: self.config.key_name.clone(),
            key_version: version,
            ciphertext: ciphertext.into_bytes(),
            nonce: None,
            format: WRAPPED_DEK_FORMAT_V1,
        })
    }
}

#[async_trait]
impl KekProvider for OpenBaoTransitProvider {
    fn kind(&self) -> KekProviderKind {
        KekProviderKind::OpenBaoTransit
    }

    async fn generate(&self, context: &DekContext) -> Result<GeneratedDek, SecretEnvelopeError> {
        let context = context.transit_context();
        let response: BaoDataResponse<BaoDatakeyData> = self
            .post(
                &[
                    "v1",
                    &self.config.transit_mount,
                    "datakey",
                    "plaintext",
                    &self.config.key_name,
                ],
                &BaoContextRequest { context: &context },
                "openbao-datakey-failed",
            )
            .await?;
        let plaintext = decode_dek(&response.data.plaintext, "openbao-datakey-invalid")?;
        let wrapped = self.wrapped_from_transit_ciphertext(response.data.ciphertext)?;
        Ok(GeneratedDek { plaintext, wrapped })
    }

    async fn unwrap(
        &self,
        context: &DekContext,
        wrapped: &WrappedDek,
    ) -> Result<Zeroizing<[u8; DEK_BYTES]>, SecretEnvelopeError> {
        let ciphertext = self.validate_transit_wrapped(wrapped)?;
        let context = context.transit_context();
        let response: BaoDataResponse<BaoPlaintextData> = self
            .post(
                &[
                    "v1",
                    &self.config.transit_mount,
                    "decrypt",
                    &self.config.key_name,
                ],
                &BaoCiphertextRequest {
                    ciphertext,
                    context: &context,
                },
                "openbao-decrypt-failed",
            )
            .await?;
        decode_dek(&response.data.plaintext, "openbao-decrypt-invalid")
    }

    async fn rewrap(
        &self,
        context: &DekContext,
        wrapped: &WrappedDek,
    ) -> Result<WrappedDek, SecretEnvelopeError> {
        let ciphertext = self.validate_transit_wrapped(wrapped)?;
        let context = context.transit_context();
        let response: BaoDataResponse<BaoCiphertextData> = self
            .post(
                &[
                    "v1",
                    &self.config.transit_mount,
                    "rewrap",
                    &self.config.key_name,
                ],
                &BaoCiphertextRequest {
                    ciphertext,
                    context: &context,
                },
                "openbao-rewrap-failed",
            )
            .await?;
        self.wrapped_from_transit_ciphertext(response.data.ciphertext)
    }

    async fn authority_id(&self) -> Result<Option<String>, SecretEnvelopeError> {
        let provider = KekProviderKind::OpenBaoTransit;
        let mut health_url = self.endpoint(&["v1", "sys", "health"])?;
        health_url
            .query_pairs_mut()
            .append_pair("standbyok", "true")
            .append_pair("perfstandbyok", "true");
        let response = self.http.get(health_url).send().await.map_err(|error| {
            tracing::warn!(
                failure_class = "openbao-authority-unavailable",
                timed_out = error.is_timeout(),
                connect = error.is_connect(),
                "OpenBao health request failed"
            );
            SecretEnvelopeError::provider("openbao-authority-unavailable", provider, None, None)
        })?;
        if !response.status().is_success() {
            return Err(SecretEnvelopeError::provider(
                "openbao-authority-unavailable",
                provider,
                None,
                None,
            ));
        }
        let response: BaoHealthResponse =
            decode_bao_response(response, "openbao-authority-response-invalid").await?;
        if response.cluster_id != self.config.expected_cluster_id {
            return Err(SecretEnvelopeError::provider(
                "openbao-authority-mismatch",
                provider,
                None,
                None,
            ));
        }
        Ok(Some(response.cluster_id))
    }
}

async fn decode_bao_response<T: for<'de> Deserialize<'de>>(
    response: reqwest::Response,
    class: &'static str,
) -> Result<T, SecretEnvelopeError> {
    let provider = KekProviderKind::OpenBaoTransit;
    let mut body = Zeroizing::new(Vec::new());
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk =
            chunk.map_err(|_| SecretEnvelopeError::provider(class, provider, None, None))?;
        if chunk.len() > MAX_BAO_RESPONSE_BYTES.saturating_sub(body.len()) {
            return Err(SecretEnvelopeError::provider(class, provider, None, None));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body)
        .map_err(|_| SecretEnvelopeError::provider(class, provider, None, None))
}

fn decode_dek(
    encoded: &str,
    class: &'static str,
) -> Result<Zeroizing<[u8; DEK_BYTES]>, SecretEnvelopeError> {
    let decoded = Zeroizing::new(STANDARD.decode(encoded).map_err(|_| {
        SecretEnvelopeError::provider(class, KekProviderKind::OpenBaoTransit, None, None)
    })?);
    let dek: [u8; DEK_BYTES] = decoded.as_slice().try_into().map_err(|_| {
        SecretEnvelopeError::provider(class, KekProviderKind::OpenBaoTransit, None, None)
    })?;
    Ok(Zeroizing::new(dek))
}

fn parse_transit_version(ciphertext: &str) -> Option<u32> {
    let mut fields = ciphertext.splitn(3, ':');
    if fields.next()? != "vault" {
        return None;
    }
    let version = parse_version(fields.next()?)?;
    if fields.next()?.is_empty() {
        return None;
    }
    Some(version)
}

fn parse_local_wrapped(ciphertext: &str) -> Option<(u32, &str)> {
    let mut fields = ciphertext.splitn(3, ':');
    if fields.next()? != "local" {
        return None;
    }
    let version = parse_version(fields.next()?)?;
    let payload = fields.next()?;
    if payload.is_empty() {
        return None;
    }
    Some((version, payload))
}

fn local_keyring_aad_v1(key_name: &str, key_version: u32, context: &DekContext) -> Vec<u8> {
    let version_bytes = key_version.to_be_bytes();
    length_prefixed(
        LOCAL_KEYRING_AAD_DOMAIN_V1,
        &[
            key_name.as_bytes(),
            &version_bytes,
            context.scope.as_str().as_bytes(),
            context.scope_id.as_bytes(),
        ],
    )
}

/// Explicit self-hosted KEK provider backed by a versioned in-memory 256-bit
/// keyring (loaded by the caller from a hardened keyring directory).
///
/// Each DEK is wrapped with AES-256-GCM under the active KEK using a fresh
/// random 96-bit nonce and AAD bound to the key name, key version, and DEK
/// context. Ciphertexts are persisted as `local:v<N>:<base64(nonce || ct)>` so
/// they cannot be confused with OpenBao Transit envelopes.
pub struct LocalKeyringProvider {
    active_version: u32,
    keys: HashMap<u32, Zeroizing<[u8; DEK_BYTES]>>,
}

impl LocalKeyringProvider {
    pub fn new(
        active_version: u32,
        keys: HashMap<u32, Zeroizing<[u8; DEK_BYTES]>>,
    ) -> Result<Self, SecretEnvelopeError> {
        let provider = KekProviderKind::LocalKeyring;
        if active_version == 0 || keys.contains_key(&0) {
            return Err(SecretEnvelopeError::configuration(
                "invalid-local-keyring-version",
                provider,
            ));
        }
        if !keys.contains_key(&active_version) {
            return Err(SecretEnvelopeError::configuration(
                "missing-active-local-keyring-key",
                provider,
            ));
        }
        Ok(Self {
            active_version,
            keys,
        })
    }

    pub fn active_version(&self) -> u32 {
        self.active_version
    }

    fn wrap_with_active(
        &self,
        context: &DekContext,
        dek: &[u8; DEK_BYTES],
    ) -> Result<WrappedDek, SecretEnvelopeError> {
        let provider = KekProviderKind::LocalKeyring;
        let key = self.keys.get(&self.active_version).ok_or_else(|| {
            SecretEnvelopeError::provider(
                "local-keyring-unknown-key-version",
                provider,
                Some(self.active_version),
                Some(WRAPPED_DEK_FORMAT_V1),
            )
        })?;
        let cipher = Aes256Gcm::new_from_slice(&**key).map_err(|_| {
            SecretEnvelopeError::provider(
                "local-keyring-invalid-kek-length",
                provider,
                Some(self.active_version),
                Some(WRAPPED_DEK_FORMAT_V1),
            )
        })?;
        let mut nonce = [0_u8; NONCE_BYTES];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let aad = local_keyring_aad_v1(DEFAULT_TRANSIT_KEY, self.active_version, context);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: dek.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| {
                SecretEnvelopeError::provider(
                    "local-keyring-encrypt-failed",
                    provider,
                    Some(self.active_version),
                    Some(WRAPPED_DEK_FORMAT_V1),
                )
            })?;
        let mut payload = Vec::with_capacity(LOCAL_KEYRING_WRAPPED_BYTES);
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&ciphertext);
        let encoded = format!(
            "local:v{}:{}",
            self.active_version,
            STANDARD.encode(payload)
        );
        Ok(WrappedDek {
            provider,
            key_name: DEFAULT_TRANSIT_KEY.into(),
            key_version: self.active_version,
            ciphertext: encoded.into_bytes(),
            nonce: None,
            format: WRAPPED_DEK_FORMAT_V1,
        })
    }

    fn validate_local_wrapped<'a>(
        &self,
        wrapped: &'a WrappedDek,
    ) -> Result<&'a str, SecretEnvelopeError> {
        let error = |class| {
            SecretEnvelopeError::provider(
                class,
                KekProviderKind::LocalKeyring,
                Some(wrapped.key_version),
                Some(wrapped.format),
            )
        };
        if wrapped.provider != KekProviderKind::LocalKeyring
            || wrapped.key_name != DEFAULT_TRANSIT_KEY
            || wrapped.key_version == 0
            || wrapped.format != WRAPPED_DEK_FORMAT_V1
            || wrapped.nonce.is_some()
        {
            return Err(error("invalid-local-keyring-envelope"));
        }
        let ciphertext = std::str::from_utf8(&wrapped.ciphertext)
            .map_err(|_| error("invalid-local-keyring-envelope"))?;
        let (observed, payload) = parse_local_wrapped(ciphertext)
            .ok_or_else(|| error("invalid-local-keyring-envelope"))?;
        if observed != wrapped.key_version {
            return Err(error("local-keyring-version-mismatch"));
        }
        Ok(payload)
    }
}

#[async_trait]
impl KekProvider for LocalKeyringProvider {
    fn kind(&self) -> KekProviderKind {
        KekProviderKind::LocalKeyring
    }

    async fn generate(&self, context: &DekContext) -> Result<GeneratedDek, SecretEnvelopeError> {
        let mut plaintext = Zeroizing::new([0_u8; DEK_BYTES]);
        rand::rngs::OsRng.fill_bytes(&mut *plaintext);
        let wrapped = self.wrap_with_active(context, &plaintext)?;
        Ok(GeneratedDek { plaintext, wrapped })
    }

    async fn unwrap(
        &self,
        context: &DekContext,
        wrapped: &WrappedDek,
    ) -> Result<Zeroizing<[u8; DEK_BYTES]>, SecretEnvelopeError> {
        let provider = KekProviderKind::LocalKeyring;
        let error = |class| {
            SecretEnvelopeError::provider(
                class,
                provider,
                Some(wrapped.key_version),
                Some(wrapped.format),
            )
        };
        let encoded_payload = self.validate_local_wrapped(wrapped)?;
        let key = self
            .keys
            .get(&wrapped.key_version)
            .ok_or_else(|| error("local-keyring-unknown-key-version"))?;
        let decoded = STANDARD
            .decode(encoded_payload)
            .map_err(|_| error("invalid-local-keyring-envelope"))?;
        if decoded.len() != LOCAL_KEYRING_WRAPPED_BYTES {
            return Err(error("invalid-local-keyring-envelope"));
        }
        let (nonce, ciphertext) = decoded.split_at(NONCE_BYTES);
        let cipher = Aes256Gcm::new_from_slice(&**key)
            .map_err(|_| error("local-keyring-invalid-kek-length"))?;
        let aad = local_keyring_aad_v1(&wrapped.key_name, wrapped.key_version, context);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| error("local-keyring-decrypt-failed"))?,
        );
        let dek: [u8; DEK_BYTES] = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| error("local-keyring-decrypt-invalid"))?;
        Ok(Zeroizing::new(dek))
    }

    async fn rewrap(
        &self,
        context: &DekContext,
        wrapped: &WrappedDek,
    ) -> Result<WrappedDek, SecretEnvelopeError> {
        let dek = self.unwrap(context, wrapped).await?;
        self.wrap_with_active(context, &dek)
    }

    async fn authority_id(&self) -> Result<Option<String>, SecretEnvelopeError> {
        Ok(Some(LOCAL_KEYRING_AUTHORITY_ID.to_owned()))
    }
}

pub fn dek_fingerprint(dek: &[u8; DEK_BYTES]) -> [u8; 32] {
    Sha256::digest(dek).into()
}

pub fn verify_dek_fingerprint(
    dek: &[u8; DEK_BYTES],
    expected: &[u8],
    provider: KekProviderKind,
) -> Result<(), SecretEnvelopeError> {
    let actual = dek_fingerprint(dek);
    if expected.len() != actual.len() || actual.as_slice() != expected {
        return Err(SecretEnvelopeError::provider(
            "canary-fingerprint-mismatch",
            provider,
            None,
            None,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use axum::Router;
    use axum::extract::{Json, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use serde_json::Value;

    use super::*;

    fn context(path: &str) -> DekContext {
        DekContext::from_secret_path(path).unwrap()
    }

    #[test]
    fn derives_only_exact_product_scopes() {
        let canary = DekContext::canary();
        assert_eq!(canary.scope, TenantSecretScope::Canary);
        assert_eq!(canary.scope_id, "tenant-secret");
        assert_eq!(
            context("/org-secrets/org_1").scope,
            TenantSecretScope::Organization
        );
        let project = context("/projects/org_1/project_1");
        assert_eq!(project.scope, TenantSecretScope::Organization);
        assert_eq!(project.scope_id, "org_1");
        let project_env = context("/projects/org_1/project_1/environments/env_1");
        assert_eq!(project_env.scope, TenantSecretScope::Organization);
        assert_eq!(project_env.scope_id, "org_1");
        assert_eq!(context("/users/user_1").scope, TenantSecretScope::User);
        for invalid in [
            "/",
            "users/user_1",
            "/users/user_1/",
            "/projects/org_1",
            "/projects/org_1/project_1/extra",
            "/other/org_1",
            "/users/not allowed",
            // The interception CA's own path is never a product secret path.
            "/platform-interception-cas/v1/7c9e6679-7425-40de-944b-e07fc1f90ae7",
            "/platform/7c9e6679-7425-40de-944b-e07fc1f90ae7",
        ] {
            assert!(DekContext::from_secret_path(invalid).is_err(), "{invalid}");
        }
    }

    /// The `platform` scope has one constructor, for one Pod's CA key; a
    /// value that could name a path or another scope is refused (#5030).
    #[test]
    fn the_platform_scope_is_only_one_pods_interception_ca() {
        let pod = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
        let context = DekContext::interception_ca(pod).unwrap();
        assert_eq!(context.scope, TenantSecretScope::Platform);
        assert_eq!(context.scope_id, pod);
        assert_ne!(
            context.transit_context(),
            DekContext::interception_ca("0f8fad5b-d9cb-469f-a165-70867728950e")
                .unwrap()
                .transit_context()
        );
        for invalid in [
            "",
            "a/b",
            "../org-secrets/org_1",
            "pod uid",
            &"a".repeat(256),
        ] {
            assert!(DekContext::interception_ca(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn secret_envelope_binds_scope_path_and_key_without_rendering_them() {
        let dek = [0x42; DEK_BYTES];
        let original_context = context("/projects/org_private/project_private");
        let coordinates = SecretCoordinates {
            context: &original_context,
            path: "/projects/org_private/project_private",
            key: "PRIVATE_KEY_NAME",
        };
        let plaintext = b"private-value-must-never-render";
        let envelope = encrypt_secret(&dek, &coordinates, plaintext).unwrap();
        assert_eq!(
            decrypt_secret(&dek, &coordinates, &envelope)
                .unwrap()
                .as_slice(),
            plaintext
        );

        let moved_path = SecretCoordinates {
            context: &original_context,
            path: "/projects/org_private/other_project",
            key: coordinates.key,
        };
        let moved_key = SecretCoordinates {
            context: &original_context,
            path: coordinates.path,
            key: "OTHER_KEY",
        };
        let other_context = context("/projects/other_org/project_private");
        let moved_scope = SecretCoordinates {
            context: &other_context,
            path: coordinates.path,
            key: coordinates.key,
        };
        for rejected in [&moved_path, &moved_key, &moved_scope] {
            let error = decrypt_secret(&dek, rejected, &envelope).unwrap_err();
            let rendered = error.to_string();
            assert!(rendered.contains("failure_class=authentication-failed"));
            for forbidden in [
                "org_private",
                "project_private",
                "PRIVATE_KEY_NAME",
                "private-value-must-never-render",
            ] {
                assert!(!rendered.contains(forbidden));
            }
        }

        let mut truncated = envelope;
        truncated.ciphertext.truncate(TAG_BYTES - 1);
        assert!(
            decrypt_secret(&dek, &coordinates, &truncated)
                .unwrap_err()
                .to_string()
                .contains("failure_class=invalid-secret-ciphertext-length")
        );
    }

    #[derive(Default)]
    struct FakeBaoState {
        contexts: Mutex<Vec<String>>,
        oversized_next_datakey: AtomicBool,
    }

    #[derive(Deserialize)]
    struct FakeAuthRequest {
        role: String,
        jwt: String,
    }

    #[derive(Deserialize)]
    struct FakeDatakeyRequest {
        context: String,
    }

    #[derive(Deserialize)]
    struct FakeCiphertextRequest {
        context: String,
        ciphertext: String,
    }

    async fn fake_auth(Json(body): Json<FakeAuthRequest>) -> (StatusCode, Json<Value>) {
        if body.role != "tenant-role" || body.jwt != "projected-jwt" {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({})));
        }
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "auth": {"client_token": "bao-token", "lease_duration": 300}
            })),
        )
    }

    fn authenticated(headers: &HeaderMap) -> bool {
        headers
            .get("X-Vault-Token")
            .is_some_and(|value| value == "bao-token")
    }

    async fn fake_datakey(
        State(state): State<Arc<FakeBaoState>>,
        headers: HeaderMap,
        Json(body): Json<FakeDatakeyRequest>,
    ) -> (StatusCode, Json<Value>) {
        if !authenticated(&headers) {
            return (StatusCode::FORBIDDEN, Json(serde_json::json!({})));
        }
        if state.oversized_next_datakey.swap(false, Ordering::SeqCst) {
            return (
                StatusCode::OK,
                Json(serde_json::json!({
                    "data": {"plaintext": "x".repeat(MAX_BAO_RESPONSE_BYTES + 1)}
                })),
            );
        }
        state.contexts.lock().await.push(body.context);
        (
            StatusCode::OK,
            Json(serde_json::json!({"data": {
                "plaintext": STANDARD.encode([0x5a; DEK_BYTES]),
                "ciphertext": "vault:v3:generated"
            }})),
        )
    }

    async fn fake_decrypt(
        State(state): State<Arc<FakeBaoState>>,
        headers: HeaderMap,
        Json(body): Json<FakeCiphertextRequest>,
    ) -> (StatusCode, Json<Value>) {
        let expected = state.contexts.lock().await.first().cloned();
        if !authenticated(&headers)
            || body.ciphertext != "vault:v3:generated"
            || expected.as_deref() != Some(body.context.as_str())
        {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({})));
        }
        (
            StatusCode::OK,
            Json(serde_json::json!({"data": {
                "plaintext": STANDARD.encode([0x5a; DEK_BYTES])
            }})),
        )
    }

    async fn fake_rewrap(
        headers: HeaderMap,
        Json(body): Json<FakeCiphertextRequest>,
    ) -> (StatusCode, Json<Value>) {
        if !authenticated(&headers)
            || body.ciphertext != "vault:v3:generated"
            || body.context.is_empty()
        {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({})));
        }
        (
            StatusCode::OK,
            Json(serde_json::json!({"data": {
                "ciphertext": "vault:v4:rewrapped"
            }})),
        )
    }

    async fn fake_health() -> Json<Value> {
        Json(serde_json::json!({"cluster_id": "cluster-test-1"}))
    }

    async fn fake_bao() -> (Url, Arc<FakeBaoState>, tokio::task::JoinHandle<()>) {
        let state = Arc::new(FakeBaoState::default());
        let app = Router::new()
            .route("/v1/auth/kubernetes/login", post(fake_auth))
            .route(
                "/v1/transit/datakey/plaintext/tenant-dek",
                post(fake_datakey),
            )
            .route("/v1/transit/decrypt/tenant-dek", post(fake_decrypt))
            .route("/v1/transit/rewrap/tenant-dek", post(fake_rewrap))
            .route("/v1/sys/health", get(fake_health))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}").parse().unwrap(), state, task)
    }

    #[tokio::test]
    async fn openbao_provider_uses_atomic_response_versions_and_expected_authority() {
        let (address, state, server) = fake_bao().await;
        let config = OpenBaoTransitConfig::new(
            address,
            "kubernetes".into(),
            "tenant-role".into(),
            "transit".into(),
            "tenant-dek".into(),
            "cluster-test-1".into(),
        )
        .unwrap();
        let provider = OpenBaoTransitProvider::new(
            config,
            crate::openbao_workload_identity::static_workload_identity("projected-jwt"),
        )
        .unwrap();
        let original_context = context("/users/user_1");
        let other_context = context("/users/user_2");

        assert_eq!(
            provider.authority_id().await.unwrap().as_deref(),
            Some("cluster-test-1")
        );
        let generated = provider.generate(&original_context).await.unwrap();
        assert_eq!(generated.wrapped.key_version, 3);
        assert_eq!(generated.plaintext.as_ref(), &[0x5a; DEK_BYTES]);
        assert_eq!(
            provider
                .unwrap(&original_context, &generated.wrapped)
                .await
                .unwrap()
                .as_ref(),
            &[0x5a; DEK_BYTES]
        );
        assert!(
            provider
                .unwrap(&other_context, &generated.wrapped)
                .await
                .unwrap_err()
                .to_string()
                .contains("failure_class=openbao-decrypt-failed")
        );
        let rewrapped = provider
            .rewrap(&original_context, &generated.wrapped)
            .await
            .unwrap();
        assert_eq!(rewrapped.key_version, 4);
        assert_eq!(rewrapped.ciphertext, b"vault:v4:rewrapped");
        state.oversized_next_datakey.store(true, Ordering::SeqCst);
        let oversized = match provider.generate(&original_context).await {
            Ok(_) => panic!("oversized OpenBao response was accepted"),
            Err(error) => error,
        };
        assert_eq!(oversized.failure_class(), "openbao-datakey-failed");

        server.abort();
    }

    #[tokio::test]
    async fn openbao_hung_login_fails_with_auth_unavailable_before_readiness_timeout() {
        assert!(
            OPENBAO_REQUEST_TIMEOUT < Duration::from_secs(20),
            "OpenBao request timeout must stay below the 20 s readiness deadline"
        );
        let app = Router::new().route(
            "/v1/auth/kubernetes/login",
            post(|| async {
                std::future::pending::<()>().await;
                StatusCode::OK
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let config = OpenBaoTransitConfig::new(
            format!("http://{address}").parse().unwrap(),
            "kubernetes".into(),
            "tenant-role".into(),
            "transit".into(),
            "tenant-dek".into(),
            "cluster-test-1".into(),
        )
        .unwrap();
        let provider = OpenBaoTransitProvider::new_with_request_timeout(
            config,
            crate::openbao_workload_identity::static_workload_identity("projected-jwt"),
            Duration::from_millis(100),
        )
        .unwrap();

        let error = match tokio::time::timeout(
            Duration::from_secs(30),
            provider.generate(&context("/users/user_1")),
        )
        .await
        .expect("hung login must time out rather than wedge")
        {
            Ok(_) => panic!("hung OpenBao login must not succeed"),
            Err(error) => error,
        };
        assert_eq!(error.failure_class(), "openbao-auth-unavailable");

        server.abort();
    }

    #[test]
    fn openbao_token_lifetimes_bound_grace_and_jitter() {
        assert_eq!(
            compute_token_lifetimes(0, 0.5),
            (Duration::ZERO, Duration::ZERO)
        );
        assert_eq!(
            compute_token_lifetimes(1, 0.5),
            (Duration::ZERO, Duration::ZERO)
        );

        let (refresh_min_jitter, hard_ttl) = compute_token_lifetimes(600, 0.0);
        let (refresh_max_jitter, hard_ttl_2) = compute_token_lifetimes(600, 1.0);
        assert_eq!(hard_ttl, Duration::from_secs(590));
        assert_eq!(hard_ttl, hard_ttl_2);
        assert!(refresh_max_jitter <= refresh_min_jitter);
        assert!(refresh_min_jitter < hard_ttl);
        assert!(hard_ttl - refresh_min_jitter >= Duration::from_secs(60));

        // Leases longer than one hour are capped at one hour.
        let (capped_refresh, capped_hard) = compute_token_lifetimes(86_400, 0.0);
        assert_eq!(capped_hard, Duration::from_secs(3590));
        assert!(capped_refresh < capped_hard);
    }

    #[tokio::test]
    async fn openbao_reuses_cached_token_on_transient_refresh_timeout_and_fails_closed_after_expiry()
     {
        use std::sync::atomic::AtomicUsize;

        let login_mode = Arc::new(AtomicUsize::new(0)); // 0=ok, 1=hang, 2=reject
        let login_calls = Arc::new(AtomicUsize::new(0));
        let transit_forbidden = Arc::new(AtomicBool::new(false));

        let app = Router::new()
            .route(
                "/v1/auth/kubernetes/login",
                post({
                    let login_mode = login_mode.clone();
                    let login_calls = login_calls.clone();
                    move || {
                        let login_mode = login_mode.clone();
                        let login_calls = login_calls.clone();
                        async move {
                            let call = login_calls.fetch_add(1, Ordering::SeqCst);
                            match login_mode.load(Ordering::SeqCst) {
                                0 => (
                                    StatusCode::OK,
                                    Json(serde_json::json!({
                                        "auth": {
                                            "client_token": format!("bao-token-{call}"),
                                            "lease_duration": 600
                                        }
                                    })),
                                ),
                                1 => {
                                    std::future::pending::<()>().await;
                                    (StatusCode::OK, Json(serde_json::json!({})))
                                }
                                _ => (StatusCode::FORBIDDEN, Json(serde_json::json!({}))),
                            }
                        }
                    }
                }),
            )
            .route(
                "/v1/transit/datakey/plaintext/tenant-dek",
                post({
                    let transit_forbidden = transit_forbidden.clone();
                    move |headers: HeaderMap| {
                        let transit_forbidden = transit_forbidden.clone();
                        async move {
                            if transit_forbidden.swap(false, Ordering::SeqCst) {
                                return (StatusCode::FORBIDDEN, Json(serde_json::json!({})));
                            }
                            let valid = headers
                                .get("x-vault-token")
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|v| v.starts_with("bao-token-"));
                            if !valid {
                                return (StatusCode::FORBIDDEN, Json(serde_json::json!({})));
                            }
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "data": {
                                        "plaintext": STANDARD.encode([0x5a; DEK_BYTES]),
                                        "ciphertext": "vault:v3:generated"
                                    }
                                })),
                            )
                        }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let config = OpenBaoTransitConfig::new(
            format!("http://{address}").parse().unwrap(),
            "kubernetes".into(),
            "tenant-role".into(),
            "transit".into(),
            "tenant-dek".into(),
            "cluster-test-1".into(),
        )
        .unwrap();
        let provider = OpenBaoTransitProvider::new_with_request_timeout(
            config,
            crate::openbao_workload_identity::static_workload_identity("projected-jwt"),
            Duration::from_millis(80),
        )
        .unwrap();

        // Initial login succeeds and caches a token.
        let ctx = context("/users/user_1");
        provider.generate(&ctx).await.unwrap();
        assert_eq!(login_calls.load(Ordering::SeqCst), 1);

        // Move refresh_at into the past while hard_expires_at is still in the future.
        {
            let mut guard = provider.token.lock().await;
            let cached = guard.as_mut().unwrap();
            cached.refresh_at = Instant::now() - Duration::from_secs(1);
            cached.hard_expires_at = Instant::now() + Duration::from_secs(60);
        }

        // Transient login timeout falls back to the still-valid cached token.
        login_mode.store(1, Ordering::SeqCst);
        provider.generate(&ctx).await.unwrap();
        assert_eq!(login_calls.load(Ordering::SeqCst), 2);

        // Explicit 403 rejection on login fails closed and drops the cached token.
        login_mode.store(2, Ordering::SeqCst);
        let rejected = provider.generate(&ctx).await.err().unwrap();
        assert_eq!(rejected.failure_class(), "openbao-auth-rejected");
        assert!(provider.token.lock().await.is_none());

        // Re-authenticate cleanly, then expire hard_expires_at: transient login
        // timeout must now fail closed.
        login_mode.store(0, Ordering::SeqCst);
        provider.generate(&ctx).await.unwrap();
        {
            let mut guard = provider.token.lock().await;
            let cached = guard.as_mut().unwrap();
            cached.refresh_at = Instant::now() - Duration::from_secs(2);
            cached.hard_expires_at = Instant::now() - Duration::from_secs(1);
        }
        login_mode.store(1, Ordering::SeqCst);
        let expired = provider.generate(&ctx).await.err().unwrap();
        assert_eq!(expired.failure_class(), "openbao-auth-unavailable");

        // A 403 from Transit invalidates the cached token so the next call re-logins.
        login_mode.store(0, Ordering::SeqCst);
        provider.generate(&ctx).await.unwrap();
        let calls_before_403 = login_calls.load(Ordering::SeqCst);
        transit_forbidden.store(true, Ordering::SeqCst);
        let err = provider.generate(&ctx).await.err().unwrap();
        assert_eq!(err.failure_class(), "openbao-datakey-failed");
        assert!(provider.token.lock().await.is_none());
        provider.generate(&ctx).await.unwrap();
        assert_eq!(login_calls.load(Ordering::SeqCst), calls_before_403 + 1);

        server.abort();
    }

    #[test]
    fn transit_ciphertext_and_debug_surfaces_are_redacted() {
        for invalid in ["", "vault", "vault:v0:value", "vault:v1:", "other:v1:x"] {
            assert_eq!(parse_transit_version(invalid), None, "{invalid}");
        }
        assert_eq!(parse_transit_version("vault:v27:value"), Some(27));
        let wrapped = WrappedDek {
            provider: KekProviderKind::OpenBaoTransit,
            key_name: "tenant-dek".into(),
            key_version: 27,
            ciphertext: b"vault:v27:private-ciphertext".to_vec(),
            nonce: None,
            format: WRAPPED_DEK_FORMAT_V1,
        };
        let rendered = format!("{wrapped:?}");
        assert!(!rendered.contains("private-ciphertext"));
        assert!(rendered.contains("ciphertext_len"));
    }

    fn local_keyring_provider(active_version: u32, versions: &[(u32, u8)]) -> LocalKeyringProvider {
        let keys = versions
            .iter()
            .map(|(version, byte)| (*version, Zeroizing::new([*byte; DEK_BYTES])))
            .collect();
        LocalKeyringProvider::new(active_version, keys).unwrap()
    }

    #[test]
    fn local_keyring_rejects_invalid_configuration() {
        assert_eq!(
            LocalKeyringProvider::new(0, HashMap::new())
                .err()
                .map(|e| e.failure_class()),
            Some("invalid-local-keyring-version")
        );
        let with_zero = HashMap::from([
            (0, Zeroizing::new([0x11; DEK_BYTES])),
            (1, Zeroizing::new([0x22; DEK_BYTES])),
        ]);
        assert_eq!(
            LocalKeyringProvider::new(1, with_zero)
                .err()
                .map(|e| e.failure_class()),
            Some("invalid-local-keyring-version")
        );
        let missing_active = HashMap::from([(1, Zeroizing::new([0x22; DEK_BYTES]))]);
        assert_eq!(
            LocalKeyringProvider::new(2, missing_active)
                .err()
                .map(|e| e.failure_class()),
            Some("missing-active-local-keyring-key")
        );
    }

    #[tokio::test]
    async fn local_keyring_round_trips_rotates_and_binds_context() {
        let v1 = local_keyring_provider(1, &[(1, 0x11)]);
        let ctx_a = context("/users/user_a");
        let ctx_b = context("/users/user_b");

        assert_eq!(v1.kind(), KekProviderKind::LocalKeyring);
        assert_eq!(
            v1.authority_id().await.unwrap().as_deref(),
            Some("local-keyring")
        );

        let first = v1.generate(&ctx_a).await.unwrap();
        let second = v1.generate(&ctx_a).await.unwrap();
        assert_eq!(first.wrapped.provider, KekProviderKind::LocalKeyring);
        assert_eq!(first.wrapped.key_name, "tenant-dek");
        assert_eq!(first.wrapped.key_version, 1);
        assert_eq!(first.wrapped.format, WRAPPED_DEK_FORMAT_V1);
        assert!(first.wrapped.nonce.is_none());
        assert_ne!(first.wrapped.ciphertext, second.wrapped.ciphertext);
        assert!(
            std::str::from_utf8(&first.wrapped.ciphertext)
                .unwrap()
                .starts_with("local:v1:")
        );

        let unwrapped = v1.unwrap(&ctx_a, &first.wrapped).await.unwrap();
        assert_eq!(unwrapped.as_ref(), first.plaintext.as_ref());

        // Cross-context swap must fail authentication with a value-blind error.
        let cross_err = v1.unwrap(&ctx_b, &first.wrapped).await.unwrap_err();
        assert_eq!(cross_err.failure_class(), "local-keyring-decrypt-failed");
        assert!(!cross_err.to_string().contains("user_a"));
        assert!(!cross_err.to_string().contains("user_b"));

        // Rotate v1 -> v2: dual keyring unwraps v1 and rewraps under v2.
        let dual = local_keyring_provider(2, &[(1, 0x11), (2, 0x22)]);
        assert_eq!(
            dual.unwrap(&ctx_a, &first.wrapped).await.unwrap().as_ref(),
            first.plaintext.as_ref()
        );
        let rewrapped = dual.rewrap(&ctx_a, &first.wrapped).await.unwrap();
        assert_eq!(rewrapped.key_version, 2);
        assert!(
            std::str::from_utf8(&rewrapped.ciphertext)
                .unwrap()
                .starts_with("local:v2:")
        );

        // v2-only keyring unwraps rewrapped DEK and refuses retired v1 DEK.
        let v2_only = local_keyring_provider(2, &[(2, 0x22)]);
        assert_eq!(
            v2_only.unwrap(&ctx_a, &rewrapped).await.unwrap().as_ref(),
            first.plaintext.as_ref()
        );
        let missing_v1 = v2_only.unwrap(&ctx_a, &first.wrapped).await.unwrap_err();
        assert_eq!(
            missing_v1.failure_class(),
            "local-keyring-unknown-key-version"
        );
    }

    #[tokio::test]
    async fn local_keyring_rejects_provider_mixing_and_envelope_tampering() {
        let local = local_keyring_provider(1, &[(1, 0x33)]);
        let ctx = context("/org-secrets/org_1");
        let generated = local.generate(&ctx).await.unwrap();

        // Mixing OpenBaoTransit envelope into LocalKeyring fails closed.
        let bao_wrapped = TestKekProvider.generate(&ctx).await.unwrap().wrapped;
        assert_eq!(
            local
                .unwrap(&ctx, &bao_wrapped)
                .await
                .unwrap_err()
                .failure_class(),
            "invalid-local-keyring-envelope"
        );

        // Relabeling provider while keeping vault: prefix also fails closed.
        let mut relabeled = bao_wrapped.clone();
        relabeled.provider = KekProviderKind::LocalKeyring;
        assert_eq!(
            local
                .unwrap(&ctx, &relabeled)
                .await
                .unwrap_err()
                .failure_class(),
            "invalid-local-keyring-envelope"
        );

        // Version mismatch between column and ciphertext prefix fails closed.
        let mut wrong_version = generated.wrapped.clone();
        wrong_version.key_version = 2;
        assert_eq!(
            local
                .unwrap(&ctx, &wrong_version)
                .await
                .unwrap_err()
                .failure_class(),
            "local-keyring-version-mismatch"
        );

        // Non-empty nonce field, wrong format, wrong key name fail closed.
        let mut with_nonce = generated.wrapped.clone();
        with_nonce.nonce = Some(vec![0; NONCE_BYTES]);
        assert_eq!(
            local
                .unwrap(&ctx, &with_nonce)
                .await
                .unwrap_err()
                .failure_class(),
            "invalid-local-keyring-envelope"
        );

        let mut wrong_format = generated.wrapped.clone();
        wrong_format.format = 2;
        assert_eq!(
            local
                .unwrap(&ctx, &wrong_format)
                .await
                .unwrap_err()
                .failure_class(),
            "invalid-local-keyring-envelope"
        );

        let mut wrong_key = generated.wrapped.clone();
        wrong_key.key_name = "other-key".into();
        assert_eq!(
            local
                .unwrap(&ctx, &wrong_key)
                .await
                .unwrap_err()
                .failure_class(),
            "invalid-local-keyring-envelope"
        );

        // Tampered payload byte fails AEAD authentication.
        let mut tampered = generated.wrapped.clone();
        let text = std::str::from_utf8(&tampered.ciphertext).unwrap();
        let (prefix, b64) = text.rsplit_once(':').unwrap();
        let mut raw = STANDARD.decode(b64).unwrap();
        raw[NONCE_BYTES] ^= 0x01;
        tampered.ciphertext = format!("{prefix}:{}", STANDARD.encode(raw)).into_bytes();
        assert_eq!(
            local
                .unwrap(&ctx, &tampered)
                .await
                .unwrap_err()
                .failure_class(),
            "local-keyring-decrypt-failed"
        );

        // Truncated payload fails length check.
        let mut truncated = generated.wrapped.clone();
        truncated.ciphertext = format!("local:v1:{}", STANDARD.encode([0_u8; 16])).into_bytes();
        assert_eq!(
            local
                .unwrap(&ctx, &truncated)
                .await
                .unwrap_err()
                .failure_class(),
            "invalid-local-keyring-envelope"
        );
    }
}
