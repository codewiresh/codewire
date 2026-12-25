//! OpenBao Transit client for IdP Ed25519 signing-seed envelopes.
//!
//! Each environment uses a dedicated non-exportable, derived AES-256-GCM96
//! Transit key bound to the `codewire-idp` workload identity via short-lived
//! batch tokens.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use codewire_protected_store::openbao_workload_identity::OpenBaoWorkloadIdentity;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

use super::EnvelopeError;

/// Transit-backed database envelope format.
pub const FORMAT_V2: i16 = 2;
/// Default OpenBao Transit key name for IdP signing KEK wrapping.
pub const DEFAULT_TRANSIT_KEY: &str = "idp-signing-kek";

const AAD_DOMAIN_V2: &[u8] = b"codewire/idp/ed25519-seed-envelope/v2\0";
const MAX_BAO_RESPONSE_BYTES: usize = 64 * 1024;
const OPENBAO_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const OPENBAO_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const OPENBAO_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
const OPENBAO_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Encode the per-row Transit derivation context binding `(kid, public_key)`.
pub(crate) fn transit_context_b64(kid: &str, public_key: &[u8; 32]) -> String {
    let mut context = Vec::with_capacity(AAD_DOMAIN_V2.len() + 8 + kid.len() + public_key.len());
    context.extend_from_slice(AAD_DOMAIN_V2);
    context.extend_from_slice(&(kid.len() as u64).to_be_bytes());
    context.extend_from_slice(kid.as_bytes());
    context.extend_from_slice(public_key);
    STANDARD.encode(context)
}

/// Extract the positive key version from a `vault:v<N>:<ciphertext>` string.
pub(crate) fn parse_transit_version(ciphertext: &str) -> Option<u32> {
    let rest = ciphertext.strip_prefix("vault:v")?;
    let (version, payload) = rest.split_once(':')?;
    if payload.is_empty()
        || !matches!(version.as_bytes().first(), Some(b'1'..=b'9'))
        || !version.as_bytes()[1..].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    version.parse().ok()
}

pub(crate) fn transit_kek_id(version: u32) -> String {
    format!("transit:v{version}")
}

/// Abstract Transit wrapping backend so unit tests can exercise caching,
/// blip tolerance, rotation, and dual-read without a live OpenBao server.
#[async_trait]
pub trait TransitEnvelopeClient: Send + Sync {
    async fn verify_authority(&self) -> Result<(), EnvelopeError>;
    async fn encrypt(
        &self,
        plaintext: &[u8; 32],
        context_b64: &str,
    ) -> Result<String, EnvelopeError>;
    async fn decrypt(
        &self,
        ciphertext: &str,
        context_b64: &str,
    ) -> Result<Zeroizing<[u8; 32]>, EnvelopeError>;
    async fn rewrap(&self, ciphertext: &str, context_b64: &str) -> Result<String, EnvelopeError>;
}

/// Configuration for the OpenBao Transit signing-KEK client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenBaoTransitSigningConfig {
    address: Url,
    auth_mount: String,
    role: String,
    transit_mount: String,
    key_name: String,
    expected_cluster_id: String,
}

impl OpenBaoTransitSigningConfig {
    /// Returns `true` if any Transit signing env var is set, indicating that
    /// Transit mode was requested (and must fail closed if incomplete).
    pub fn env_requested() -> bool {
        [
            "IDP_SIGNING_BAO_ADDR",
            "IDP_SIGNING_BAO_AUTH_MOUNT",
            "IDP_SIGNING_BAO_ROLE",
            "IDP_SIGNING_BAO_TRANSIT_MOUNT",
            "IDP_SIGNING_BAO_EXPECTED_CLUSTER_ID",
            "IDP_SIGNING_BAO_AUDIENCE",
        ]
        .iter()
        .any(|name| {
            std::env::var(name)
                .ok()
                .is_some_and(|value| !value.trim().is_empty())
        })
    }

    pub fn from_env() -> Result<Self, EnvelopeError> {
        let required = |name| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| EnvelopeError::keyring("missing-openbao-configuration", None))
        };
        let address_raw = std::env::var("IDP_SIGNING_BAO_ADDR")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| {
                std::env::var("BAO_ADDR")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
            })
            .ok_or_else(|| EnvelopeError::keyring("missing-openbao-configuration", None))?;
        let address = address_raw
            .parse()
            .map_err(|_| EnvelopeError::keyring("invalid-openbao-origin", None))?;
        let key_name = std::env::var("IDP_SIGNING_BAO_TRANSIT_KEY")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_TRANSIT_KEY.to_owned());
        Self::new(
            address,
            required("IDP_SIGNING_BAO_AUTH_MOUNT")?,
            required("IDP_SIGNING_BAO_ROLE")?,
            required("IDP_SIGNING_BAO_TRANSIT_MOUNT")?,
            key_name,
            required("IDP_SIGNING_BAO_EXPECTED_CLUSTER_ID")?,
        )
    }

    pub fn new(
        mut address: Url,
        auth_mount: String,
        role: String,
        transit_mount: String,
        key_name: String,
        expected_cluster_id: String,
    ) -> Result<Self, EnvelopeError> {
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
            return Err(EnvelopeError::keyring("invalid-openbao-origin", None));
        }
        if !valid_bao_segment(&auth_mount)
            || !valid_bao_segment(&transit_mount)
            || !valid_bao_segment(&key_name)
            || !valid_bao_role(&role)
            || !valid_authority_id(&expected_cluster_id)
        {
            return Err(EnvelopeError::keyring(
                "invalid-openbao-configuration",
                None,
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

struct CachedBaoToken {
    value: Zeroizing<String>,
    expires_at: Instant,
}

/// Live OpenBao Transit client authenticating via Kubernetes workload identity.
pub struct OpenBaoTransitSigningClient {
    config: OpenBaoTransitSigningConfig,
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
struct BaoEncryptRequest<'a> {
    plaintext: &'a str,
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
struct BaoCiphertextData {
    ciphertext: String,
}

#[derive(Deserialize)]
struct BaoPlaintextData {
    plaintext: Zeroizing<String>,
}

#[derive(Deserialize)]
struct BaoHealthResponse {
    cluster_id: String,
}

impl OpenBaoTransitSigningClient {
    pub fn new(
        config: OpenBaoTransitSigningConfig,
        identity: Arc<dyn OpenBaoWorkloadIdentity>,
    ) -> Result<Self, EnvelopeError> {
        let https_only = config.address.scheme() == "https";
        let http = reqwest::Client::builder()
            .https_only(https_only)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(OPENBAO_CONNECT_TIMEOUT)
            .timeout(OPENBAO_REQUEST_TIMEOUT)
            .http2_keep_alive_interval(OPENBAO_HTTP2_KEEP_ALIVE_INTERVAL)
            .http2_keep_alive_timeout(OPENBAO_HTTP2_KEEP_ALIVE_TIMEOUT)
            .http2_keep_alive_while_idle(true)
            .build()
            .map_err(|_| EnvelopeError::keyring("openbao-client-construction-failed", None))?;
        Ok(Self {
            config,
            identity,
            http,
            token: Mutex::new(None),
        })
    }

    fn endpoint(&self, segments: &[&str]) -> Result<Url, EnvelopeError> {
        let mut url = self.config.address.clone();
        let mut path = url
            .path_segments_mut()
            .map_err(|_| EnvelopeError::keyring("openbao-url-construction-failed", None))?;
        path.pop_if_empty().extend(segments);
        drop(path);
        Ok(url)
    }

    async fn authenticate(&self) -> Result<Zeroizing<String>, EnvelopeError> {
        let mut cached = self.token.lock().await;
        if let Some(token) = cached.as_ref()
            && token.expires_at > Instant::now()
        {
            return Ok(Zeroizing::new(token.value.to_string()));
        }
        let jwt = self.identity.token().await.map_err(|error| {
            tracing::warn!(
                failure_class = error.failure_class(),
                error = %error,
                "OpenBao IdP signing workload identity request failed"
            );
            EnvelopeError::keyring("openbao-workload-identity-unavailable", None)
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
                EnvelopeError::keyring("openbao-auth-unavailable", None)
            })?;
        if !response.status().is_success() {
            tracing::warn!(
                failure_class = "openbao-auth-rejected",
                status = response.status().as_u16(),
                "OpenBao authentication request was rejected"
            );
            return Err(EnvelopeError::keyring("openbao-auth-rejected", None));
        }
        let response: BaoAuthResponse =
            decode_bao_response(response, "openbao-auth-response-invalid").await?;
        if response.auth.client_token.is_empty() {
            return Err(EnvelopeError::keyring(
                "openbao-auth-response-invalid",
                None,
            ));
        }
        let refresh_after = response.auth.lease_duration.saturating_sub(60).min(60 * 60);
        let expires_at = Instant::now() + Duration::from_secs(refresh_after);
        let result = Zeroizing::new(response.auth.client_token.to_string());
        *cached = Some(CachedBaoToken {
            value: response.auth.client_token,
            expires_at,
        });
        Ok(result)
    }

    async fn post<T: for<'de> Deserialize<'de>>(
        &self,
        segments: &[&str],
        body: &impl Serialize,
        unavailable_class: &'static str,
        rejected_class: &'static str,
        invalid_class: &'static str,
    ) -> Result<T, EnvelopeError> {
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
                    failure_class = unavailable_class,
                    timed_out = error.is_timeout(),
                    connect = error.is_connect(),
                    "OpenBao Transit request failed"
                );
                EnvelopeError::keyring(unavailable_class, None)
            })?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            if status == 403 {
                // Evict cached token in case it was revoked or expired early.
                *self.token.lock().await = None;
            }
            tracing::warn!(
                failure_class = rejected_class,
                status,
                "OpenBao Transit request was rejected"
            );
            return Err(EnvelopeError::keyring(rejected_class, None));
        }
        decode_bao_response(response, invalid_class).await
    }
}

#[async_trait]
impl TransitEnvelopeClient for OpenBaoTransitSigningClient {
    async fn verify_authority(&self) -> Result<(), EnvelopeError> {
        let url = self.endpoint(&["v1", "sys", "health"])?;
        let response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|_| EnvelopeError::keyring("openbao-health-unavailable", None))?;
        let status = response.status().as_u16();
        // OpenBao /v1/sys/health returns 200 (active) or 429 (standby).
        if status != 200 && status != 429 {
            return Err(EnvelopeError::keyring("openbao-health-unhealthy", None));
        }
        let health: BaoHealthResponse =
            decode_bao_response(response, "openbao-health-response-invalid").await?;
        if health.cluster_id != self.config.expected_cluster_id {
            return Err(EnvelopeError::keyring("openbao-cluster-id-mismatch", None));
        }
        Ok(())
    }

    async fn encrypt(
        &self,
        plaintext: &[u8; 32],
        context_b64: &str,
    ) -> Result<String, EnvelopeError> {
        let encoded = Zeroizing::new(STANDARD.encode(plaintext));
        let response: BaoDataResponse<BaoCiphertextData> = self
            .post(
                &[
                    "v1",
                    &self.config.transit_mount,
                    "encrypt",
                    &self.config.key_name,
                ],
                &BaoEncryptRequest {
                    plaintext: encoded.as_str(),
                    context: context_b64,
                },
                "openbao-encrypt-unavailable",
                "openbao-encrypt-rejected",
                "openbao-encrypt-response-invalid",
            )
            .await?;
        parse_transit_version(&response.data.ciphertext)
            .ok_or_else(|| EnvelopeError::keyring("invalid-openbao-ciphertext", None))?;
        Ok(response.data.ciphertext)
    }

    async fn decrypt(
        &self,
        ciphertext: &str,
        context_b64: &str,
    ) -> Result<Zeroizing<[u8; 32]>, EnvelopeError> {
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
                    context: context_b64,
                },
                "openbao-decrypt-unavailable",
                "openbao-decrypt-rejected",
                "openbao-decrypt-response-invalid",
            )
            .await?;
        let decoded = Zeroizing::new(
            STANDARD
                .decode(response.data.plaintext.as_str())
                .map_err(|_| EnvelopeError::keyring("openbao-decrypt-response-invalid", None))?,
        );
        let seed: [u8; 32] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| EnvelopeError::keyring("invalid-plaintext-length", None))?;
        Ok(Zeroizing::new(seed))
    }

    async fn rewrap(&self, ciphertext: &str, context_b64: &str) -> Result<String, EnvelopeError> {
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
                    context: context_b64,
                },
                "openbao-rewrap-unavailable",
                "openbao-rewrap-rejected",
                "openbao-rewrap-response-invalid",
            )
            .await?;
        parse_transit_version(&response.data.ciphertext)
            .ok_or_else(|| EnvelopeError::keyring("invalid-openbao-ciphertext", None))?;
        Ok(response.data.ciphertext)
    }
}

async fn decode_bao_response<T: for<'de> Deserialize<'de>>(
    mut response: reqwest::Response,
    class: &'static str,
) -> Result<T, EnvelopeError> {
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| EnvelopeError::keyring(class, None))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_BAO_RESPONSE_BYTES {
            return Err(EnvelopeError::keyring(class, None));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| EnvelopeError::keyring(class, None))
}
