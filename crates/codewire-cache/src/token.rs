//! Short-lived, non-refreshable Cache Token signing and verification with
//! `kid`-based key rotation (docs/dev/BUILD-CACHE.md).

use std::collections::HashMap;

use anyhow::{Context, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use time::OffsetDateTime;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_TOKEN_TTL_SECS: i64 = 1800;
pub const MAX_TOKEN_TTL_SECS: i64 = 3600;
/// 256-bit minimum symmetric key length for HMAC-SHA256 (128-bit post-quantum
/// security margin under Grover's algorithm).
pub const MIN_SIGNING_KEY_BYTES: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheTokenClaims {
    pub org_id: String,
    pub policy_version: i64,
    pub write_scope: Option<String>,
    pub read_scopes: Vec<String>,
    pub protocols: Vec<String>,
    pub rule_id: String,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GhaUrlPurpose {
    Upload,
    Download,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GhaUrlClaims {
    pub purpose: GhaUrlPurpose,
    pub org_id: String,
    pub session_id: Option<String>,
    pub blob_key: Option<String>,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenHeader {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("malformed cache token")]
    Malformed,
    #[error("unsupported token algorithm or type")]
    UnsupportedHeader,
    #[error("unknown signing key id")]
    UnknownKid,
    #[error("invalid token signature")]
    InvalidSignature,
    #[error("cache token expired")]
    Expired,
}

#[derive(Clone)]
pub struct SigningKeyRing {
    active_kid: String,
    keys: HashMap<String, Vec<u8>>,
}

impl std::fmt::Debug for SigningKeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKeyRing")
            .field("active_kid", &self.active_kid)
            .field("key_count", &self.keys.len())
            .finish()
    }
}

#[derive(Deserialize)]
struct KeyRingJson {
    active_kid: String,
    keys: HashMap<String, String>,
}

impl SigningKeyRing {
    pub fn single(kid: String, secret: &[u8]) -> anyhow::Result<Self> {
        if kid.trim().is_empty() {
            bail!("signing key id must not be empty");
        }
        if secret.len() < MIN_SIGNING_KEY_BYTES {
            bail!("signing key must be at least {MIN_SIGNING_KEY_BYTES} bytes");
        }
        let mut keys = HashMap::new();
        keys.insert(kid.clone(), secret.to_vec());
        Ok(Self {
            active_kid: kid,
            keys,
        })
    }

    pub fn from_json(raw: &str) -> anyhow::Result<Self> {
        let parsed: KeyRingJson = serde_json::from_str(raw).context("decode keyring json")?;
        if !parsed.keys.contains_key(&parsed.active_kid) {
            bail!("active_kid is missing from keyring keys");
        }
        let mut keys = HashMap::with_capacity(parsed.keys.len());
        for (kid, b64) in parsed.keys {
            let bytes = URL_SAFE_NO_PAD
                .decode(b64.trim())
                .or_else(|_| base64::engine::general_purpose::STANDARD.decode(b64.trim()))
                .with_context(|| format!("decode signing key {kid}"))?;
            if bytes.len() < MIN_SIGNING_KEY_BYTES {
                bail!("signing key {kid} must be at least {MIN_SIGNING_KEY_BYTES} bytes");
            }
            keys.insert(kid, bytes);
        }
        Ok(Self {
            active_kid: parsed.active_kid,
            keys,
        })
    }

    pub fn mint(&self, claims: &CacheTokenClaims) -> anyhow::Result<String> {
        self.mint_typed("cw-cache+jwt", claims)
    }

    pub fn mint_gha_url(&self, claims: &GhaUrlClaims) -> anyhow::Result<String> {
        self.mint_typed("cw-cache-gha-url+jwt", claims)
    }

    fn mint_typed<T: Serialize>(&self, typ: &str, claims: &T) -> anyhow::Result<String> {
        let secret = self
            .keys
            .get(&self.active_kid)
            .context("active signing key missing")?;
        let header = TokenHeader {
            alg: "HS256".to_owned(),
            typ: typ.to_owned(),
            kid: self.active_kid.clone(),
        };
        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
        let signing_input = format!("{h_b64}.{p_b64}");
        let mut mac = HmacSha256::new_from_slice(secret).context("init hmac")?;
        mac.update(signing_input.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        Ok(format!("{signing_input}.{sig}"))
    }

    pub fn verify(&self, token: &str, now: OffsetDateTime) -> Result<CacheTokenClaims, TokenError> {
        let claims: CacheTokenClaims = self.verify_typed("cw-cache+jwt", token)?;
        if claims.exp <= now.unix_timestamp() {
            return Err(TokenError::Expired);
        }
        Ok(claims)
    }

    pub fn verify_gha_url(
        &self,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<GhaUrlClaims, TokenError> {
        let claims: GhaUrlClaims = self.verify_typed("cw-cache-gha-url+jwt", token)?;
        if claims.exp <= now.unix_timestamp() {
            return Err(TokenError::Expired);
        }
        Ok(claims)
    }

    fn verify_typed<T: serde::de::DeserializeOwned>(
        &self,
        expected_typ: &str,
        token: &str,
    ) -> Result<T, TokenError> {
        let mut parts = token.split('.');
        let (Some(h_b64), Some(p_b64), Some(s_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(TokenError::Malformed);
        };
        let header_bytes = URL_SAFE_NO_PAD
            .decode(h_b64)
            .map_err(|_| TokenError::Malformed)?;
        let header: TokenHeader =
            serde_json::from_slice(&header_bytes).map_err(|_| TokenError::Malformed)?;
        if header.alg != "HS256" || header.typ != expected_typ {
            return Err(TokenError::UnsupportedHeader);
        }
        let secret = self.keys.get(&header.kid).ok_or(TokenError::UnknownKid)?;
        let provided_sig = URL_SAFE_NO_PAD
            .decode(s_b64)
            .map_err(|_| TokenError::Malformed)?;
        let signing_input = format!("{h_b64}.{p_b64}");
        let mut mac =
            HmacSha256::new_from_slice(secret).map_err(|_| TokenError::InvalidSignature)?;
        mac.update(signing_input.as_bytes());
        let expected_sig = mac.finalize().into_bytes();
        if provided_sig.len() != expected_sig.len()
            || !bool::from(provided_sig.ct_eq(expected_sig.as_slice()))
        {
            return Err(TokenError::InvalidSignature);
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(p_b64)
            .map_err(|_| TokenError::Malformed)?;
        serde_json::from_slice(&payload_bytes).map_err(|_| TokenError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_keyring_enforces_256_bit_minimum() {
        assert!(SigningKeyRing::single("k1".to_owned(), &[0u8; 16]).is_err());
        assert!(SigningKeyRing::single("k1".to_owned(), &[0u8; 31]).is_err());
        assert!(SigningKeyRing::single("k1".to_owned(), &[0u8; 32]).is_ok());

        let short_b64 = URL_SAFE_NO_PAD.encode([7u8; 16]);
        let short_json = format!(r#"{{"active_kid":"k1","keys":{{"k1":"{short_b64}"}}}}"#);
        assert!(SigningKeyRing::from_json(&short_json).is_err());

        let good_b64 = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let good_json = format!(r#"{{"active_kid":"k1","keys":{{"k1":"{good_b64}"}}}}"#);
        assert!(SigningKeyRing::from_json(&good_json).is_ok());
    }
}
