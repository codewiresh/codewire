//! SSRF-safe OIDC discovery, bounded JWKS caching, and `ring`-based JWS
//! signature verification (`RS256`, `ES256`, `EdDSA`) without `jsonwebtoken`
//! (docs/dev/BUILD-CACHE.md).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::lookup_host;
use url::{Host, Url};

const MAX_JWKS_RESPONSE_BYTES: usize = 256 * 1024;
const JWKS_TIMEOUT: Duration = Duration::from_secs(5);
const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);
const UNKNOWN_KID_REFETCH_COOLDOWN: Duration = Duration::from_secs(15);
/// Maximum number of distinct OIDC issuers kept in the in-memory JWKS cache.
const MAX_CACHED_ISSUERS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtAlg {
    Rs256,
    Es256,
    EdDsa,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwkKey {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwkDocument {
    pub keys: Vec<JwkKey>,
}

impl JwkKey {
    /// Verifies a compact JWS signature over `signing_input` using `alg`.
    pub fn verify(&self, alg: JwtAlg, signing_input: &[u8], signature: &[u8]) -> bool {
        match alg {
            JwtAlg::EdDsa => {
                if self.kty != "OKP" || self.crv.as_deref() != Some("Ed25519") {
                    return false;
                }
                let Some(x_b64) = self.x.as_deref() else {
                    return false;
                };
                let Ok(pk) = URL_SAFE_NO_PAD.decode(x_b64) else {
                    return false;
                };
                UnparsedPublicKey::new(&ED25519, &pk)
                    .verify(signing_input, signature)
                    .is_ok()
            }
            JwtAlg::Es256 => {
                if self.kty != "EC" || self.crv.as_deref() != Some("P-256") {
                    return false;
                }
                let (Some(x_b64), Some(y_b64)) = (self.x.as_deref(), self.y.as_deref()) else {
                    return false;
                };
                let (Ok(x), Ok(y)) = (URL_SAFE_NO_PAD.decode(x_b64), URL_SAFE_NO_PAD.decode(y_b64))
                else {
                    return false;
                };
                if x.len() != 32 || y.len() != 32 {
                    return false;
                }
                let mut uncompressed = Vec::with_capacity(65);
                uncompressed.push(0x04);
                uncompressed.extend_from_slice(&x);
                uncompressed.extend_from_slice(&y);
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &uncompressed)
                    .verify(signing_input, signature)
                    .is_ok()
            }
            JwtAlg::Rs256 => {
                if self.kty != "RSA" {
                    return false;
                }
                let (Some(n_b64), Some(e_b64)) = (self.n.as_deref(), self.e.as_deref()) else {
                    return false;
                };
                let (Ok(n), Ok(e)) = (URL_SAFE_NO_PAD.decode(n_b64), URL_SAFE_NO_PAD.decode(e_b64))
                else {
                    return false;
                };
                RsaPublicKeyComponents { n, e }
                    .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input, signature)
                    .is_ok()
            }
        }
    }
}

#[derive(Debug, Error)]
pub enum JwksError {
    #[error("invalid issuer or jwks url: {0}")]
    InvalidUrl(&'static str),
    #[error("ssrf policy blocked address for host {0}")]
    BlockedAddress(String),
    #[error("failed to fetch jwks: {0}")]
    FetchFailed(String),
    #[error("jwks response exceeded 256 KiB limit")]
    ResponseTooLarge,
    #[error("signing key id not found in jwks")]
    KeyNotFound,
}

#[async_trait]
pub trait JwksProvider: Send + Sync {
    async fn resolve_key(&self, issuer: &str, kid: Option<&str>) -> Result<JwkKey, JwksError>;
}

struct CachedJwks {
    jwks: JwkDocument,
    fetched_at: Instant,
    last_refetch_attempt: Instant,
}

#[derive(Deserialize)]
struct OidcDiscoveryDoc {
    jwks_uri: String,
}

pub struct HttpJwksProvider {
    allowlisted_issuers: HashSet<String>,
    max_entries: usize,
    cache: RwLock<HashMap<String, CachedJwks>>,
}

impl HttpJwksProvider {
    pub fn new(allowlisted_issuers: HashSet<String>) -> Self {
        Self {
            allowlisted_issuers,
            max_entries: MAX_CACHED_ISSUERS,
            cache: RwLock::new(HashMap::new()),
        }
    }

    fn is_allowlisted(&self, issuer: &str) -> bool {
        let normalized = issuer.trim_end_matches('/');
        self.allowlisted_issuers.contains(normalized)
    }

    async fn fetch_bounded_json(
        &self,
        raw_url: &str,
        allow_private: bool,
    ) -> Result<Vec<u8>, JwksError> {
        let url = Url::parse(raw_url).map_err(|_| JwksError::InvalidUrl("malformed url"))?;
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return Err(JwksError::InvalidUrl("must be https without credentials"));
        }
        let host = match url.host() {
            Some(Host::Domain(domain)) => domain.to_owned(),
            _ => return Err(JwksError::InvalidUrl("host must be a DNS name")),
        };
        let port = url.port_or_known_default().unwrap_or(443);

        // Dial-time IP validation: resolve once, validate every IP against
        // `codewire_egress_policy::classify_address`, and pin the validated
        // SocketAddrs on the reqwest Client so DNS rebinding cannot occur.
        let resolved: Vec<SocketAddr> = lookup_host((host.as_str(), port))
            .await
            .map_err(|e| JwksError::FetchFailed(e.to_string()))?
            .collect();
        if resolved.is_empty() {
            return Err(JwksError::FetchFailed(
                "dns returned no addresses".to_owned(),
            ));
        }
        if !allow_private {
            for addr in &resolved {
                if codewire_egress_policy::classify_address(addr.ip()).is_some() {
                    return Err(JwksError::BlockedAddress(host));
                }
            }
        }

        let tls = codewire_tls::pq_client_config(false)
            .map_err(|e| JwksError::FetchFailed(e.to_string()))?;
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(JWKS_TIMEOUT)
            .resolve_to_addrs(&host, &resolved)
            .build()
            .map_err(|e| JwksError::FetchFailed(e.to_string()))?;

        let mut response = client
            .get(url)
            .send()
            .await
            .map_err(|e| JwksError::FetchFailed(e.to_string()))?;
        if !response.status().is_success() {
            return Err(JwksError::FetchFailed(format!(
                "unexpected status {}",
                response.status()
            )));
        }
        if let Some(len) = response.content_length()
            && len > MAX_JWKS_RESPONSE_BYTES as u64
        {
            return Err(JwksError::ResponseTooLarge);
        }

        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| JwksError::FetchFailed(e.to_string()))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_JWKS_RESPONSE_BYTES {
                return Err(JwksError::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn fetch_jwks(&self, issuer: &str) -> Result<JwkDocument, JwksError> {
        let allow_private = self.is_allowlisted(issuer);
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let discovery_bytes = self
            .fetch_bounded_json(&discovery_url, allow_private)
            .await?;
        let discovery: OidcDiscoveryDoc = serde_json::from_slice(&discovery_bytes)
            .map_err(|e| JwksError::FetchFailed(format!("invalid discovery doc: {e}")))?;
        let jwks_bytes = self
            .fetch_bounded_json(&discovery.jwks_uri, allow_private)
            .await?;
        serde_json::from_slice(&jwks_bytes)
            .map_err(|e| JwksError::FetchFailed(format!("invalid jwks: {e}")))
    }
}

fn find_jwk(jwks: &JwkDocument, kid: Option<&str>) -> Option<JwkKey> {
    if let Some(kid) = kid {
        jwks.keys
            .iter()
            .find(|k| k.kid.as_deref() == Some(kid))
            .cloned()
    } else if jwks.keys.len() == 1 {
        jwks.keys.first().cloned()
    } else {
        None
    }
}

#[async_trait]
impl JwksProvider for HttpJwksProvider {
    async fn resolve_key(&self, issuer: &str, kid: Option<&str>) -> Result<JwkKey, JwksError> {
        let normalized = issuer.trim_end_matches('/').to_owned();
        let now = Instant::now();
        let mut can_refetch = true;
        {
            let guard = self
                .cache
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = guard.get(&normalized) {
                if now.duration_since(entry.fetched_at) < JWKS_CACHE_TTL
                    && let Some(jwk) = find_jwk(&entry.jwks, kid)
                {
                    return Ok(jwk);
                }
                if now.duration_since(entry.last_refetch_attempt) < UNKNOWN_KID_REFETCH_COOLDOWN {
                    can_refetch = false;
                }
            }
        }

        if !can_refetch {
            return Err(JwksError::KeyNotFound);
        }

        let fetched = self.fetch_jwks(&normalized).await?;
        let found = find_jwk(&fetched, kid);
        {
            let mut guard = self
                .cache
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let insert_now = Instant::now();
            if guard.len() >= self.max_entries && !guard.contains_key(&normalized) {
                guard.retain(|_, entry| {
                    insert_now.duration_since(entry.fetched_at) < JWKS_CACHE_TTL
                });
                if guard.len() >= self.max_entries
                    && let Some(oldest_key) = guard
                        .iter()
                        .min_by_key(|(_, entry)| entry.fetched_at)
                        .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                }
            }
            guard.insert(
                normalized,
                CachedJwks {
                    jwks: fetched,
                    fetched_at: insert_now,
                    last_refetch_attempt: insert_now,
                },
            );
        }
        found.ok_or(JwksError::KeyNotFound)
    }
}
