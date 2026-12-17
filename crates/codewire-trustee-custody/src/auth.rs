//! Short-lived, least-privilege Ed25519 JWT authentication for orchestration
//! calls to Trustee (retiring the 10-year static admin JWT).
//!
//! Every token is bound to a single least-privilege [`AuthScope`], carries a
//! unique `jti` for replay rejection, and is strictly capped to
//! [`MAX_TOKEN_TTL_SECS`] (600 seconds). Orchestration has NO scope that can
//! read raw workspace DEKs.

use std::collections::BTreeMap;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Default token lifetime minted by `codewire-orchestration` (5 minutes).
pub const DEFAULT_TOKEN_TTL_SECS: i64 = 300;
/// Hard upper bound enforced by Trustee verifier (10 minutes). Any longer-lived
/// token (such as the retired 10-year static admin JWT) is unconditionally
/// rejected.
pub const MAX_TOKEN_TTL_SECS: i64 = 600;
/// Allowed clock skew on `iat` (seconds).
pub const CLOCK_SKEW_SECS: i64 = 30;
/// Bounded size of the in-RAM `jti` replay cache.
const MAX_REPLAY_CACHE_ENTRIES: usize = 16_384;

/// Least-privilege Trustee orchestration scopes.
///
/// Deliberately omits any `dek:read` or `tmwk:*` scope: orchestration can ask
/// Trustee to generate an AEAD-wrapped DEK, write public manifests, authorize
/// or revoke RVPS init-data records, and delete resources, but can never read
/// plaintext workspace LUKS keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthScope {
    #[serde(rename = "dek:generate")]
    DekGenerate,
    #[serde(rename = "manifest:write")]
    ManifestWrite,
    #[serde(rename = "rvps:authorize")]
    RvpsAuthorize,
    #[serde(rename = "rvps:revoke")]
    RvpsRevoke,
    #[serde(rename = "resource:delete")]
    ResourceDelete,
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("token TTL {0}s exceeds maximum {MAX_TOKEN_TTL_SECS}s")]
    TtlTooLong(i64),
    #[error("token format is invalid")]
    MalformedToken,
    #[error("JWT header algorithm or type is unsupported")]
    UnsupportedHeader,
    #[error("JWT Ed25519 signature verification failed")]
    InvalidSignature,
    #[error("JWT issuer or audience mismatch")]
    InvalidIssuerOrAudience,
    #[error("JWT expired or not yet valid")]
    ExpiredOrFuture,
    #[error("JWT missing required scope")]
    InsufficientScope,
    #[error("JWT jti replay detected")]
    ReplayDetected,
    #[error("JWT replay cache capacity exhausted; refusing token fail-closed")]
    ReplayCacheFull,
}

#[derive(Debug, Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    typ: String,
}

/// Verified short-lived orchestration JWT claims.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedJwtClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Vec<String>,
    pub scope: AuthScope,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

/// Mints short-lived, single-scope Ed25519 JWTs for `codewire-orchestration`.
pub struct ScopedJwtSigner {
    signing_key: SigningKey,
    issuer: String,
    subject: String,
    audience: String,
    ttl_secs: i64,
}

impl ScopedJwtSigner {
    pub fn new(
        signing_key_bytes: [u8; 32],
        issuer: impl Into<String>,
        subject: impl Into<String>,
        audience: impl Into<String>,
        ttl_secs: i64,
    ) -> Result<Self, AuthError> {
        let seed = Zeroizing::new(signing_key_bytes);
        Self::from_seed(&seed, issuer, subject, audience, ttl_secs)
    }

    /// Constructs a signer directly from a borrowed 32-byte seed (e.g. a
    /// [`Zeroizing`] buffer) without making an unzeroized stack copy.
    pub fn from_seed(
        signing_key_bytes: &[u8; 32],
        issuer: impl Into<String>,
        subject: impl Into<String>,
        audience: impl Into<String>,
        ttl_secs: i64,
    ) -> Result<Self, AuthError> {
        if ttl_secs <= 0 || ttl_secs > MAX_TOKEN_TTL_SECS {
            return Err(AuthError::TtlTooLong(ttl_secs));
        }
        Ok(Self {
            signing_key: SigningKey::from_bytes(signing_key_bytes),
            issuer: issuer.into(),
            subject: subject.into(),
            audience: audience.into(),
            ttl_secs,
        })
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Mints a short-lived JWT scoped strictly to `scope` at timestamp `now_unix`.
    pub fn mint(&self, scope: AuthScope, now_unix: i64) -> Result<Zeroizing<String>, AuthError> {
        let header = JwtHeader {
            alg: "EdDSA".to_owned(),
            typ: "JWT".to_owned(),
        };
        let claims = ScopedJwtClaims {
            iss: self.issuer.clone(),
            sub: self.subject.clone(),
            aud: vec![self.audience.clone()],
            scope,
            jti: Uuid::new_v4().to_string(),
            iat: now_unix,
            exp: now_unix + self.ttl_secs,
        };
        let header_json = serde_json::to_vec(&header).map_err(|_| AuthError::MalformedToken)?;
        let claims_json = serde_json::to_vec(&claims).map_err(|_| AuthError::MalformedToken)?;
        let header_b64 = URL_SAFE_NO_PAD.encode(header_json);
        let claims_b64 = URL_SAFE_NO_PAD.encode(claims_json);
        let signing_input = format!("{header_b64}.{claims_b64}");
        let signature = self.signing_key.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        Ok(Zeroizing::new(format!("{signing_input}.{sig_b64}")))
    }
}

/// Verifies short-lived scoped Ed25519 JWTs inside Trustee with fail-closed
/// replay protection.
pub struct ScopedJwtVerifier {
    verifying_key: VerifyingKey,
    expected_issuer: String,
    expected_audience: String,
    max_replay_entries: usize,
    seen_jtis: Mutex<BTreeMap<String, i64>>,
}

impl ScopedJwtVerifier {
    pub fn new(
        verifying_key_bytes: [u8; 32],
        expected_issuer: impl Into<String>,
        expected_audience: impl Into<String>,
    ) -> Result<Self, AuthError> {
        Self::with_replay_capacity(
            verifying_key_bytes,
            expected_issuer,
            expected_audience,
            MAX_REPLAY_CACHE_ENTRIES,
        )
    }

    /// Creates a verifier with an explicit replay cache bound (fail-closed when
    /// full of unexpired `jti` entries).
    pub fn with_replay_capacity(
        verifying_key_bytes: [u8; 32],
        expected_issuer: impl Into<String>,
        expected_audience: impl Into<String>,
        max_replay_entries: usize,
    ) -> Result<Self, AuthError> {
        let verifying_key = VerifyingKey::from_bytes(&verifying_key_bytes)
            .map_err(|_| AuthError::InvalidSignature)?;
        Ok(Self {
            verifying_key,
            expected_issuer: expected_issuer.into(),
            expected_audience: expected_audience.into(),
            max_replay_entries,
            seen_jtis: Mutex::new(BTreeMap::new()),
        })
    }

    /// Verifies signature, TTL ceiling, issuer/audience, scope, and single-use `jti`.
    pub fn verify(
        &self,
        token: &str,
        required_scope: AuthScope,
        now_unix: i64,
    ) -> Result<ScopedJwtClaims, AuthError> {
        let mut parts = token.split('.');
        let (Some(h64), Some(p64), Some(s64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AuthError::MalformedToken);
        };

        let header_bytes = URL_SAFE_NO_PAD
            .decode(h64)
            .map_err(|_| AuthError::MalformedToken)?;
        let header: JwtHeader =
            serde_json::from_slice(&header_bytes).map_err(|_| AuthError::MalformedToken)?;
        if header.alg != "EdDSA" || header.typ != "JWT" {
            return Err(AuthError::UnsupportedHeader);
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(s64)
            .map_err(|_| AuthError::MalformedToken)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| AuthError::InvalidSignature)?;
        let signature = Signature::from_bytes(&sig_arr);
        let signing_input = format!("{h64}.{p64}");
        self.verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| AuthError::InvalidSignature)?;

        let claims_bytes = URL_SAFE_NO_PAD
            .decode(p64)
            .map_err(|_| AuthError::MalformedToken)?;
        let claims: ScopedJwtClaims =
            serde_json::from_slice(&claims_bytes).map_err(|_| AuthError::MalformedToken)?;

        if claims.iss != self.expected_issuer
            || !claims.aud.iter().any(|aud| aud == &self.expected_audience)
        {
            return Err(AuthError::InvalidIssuerOrAudience);
        }

        let lifetime = claims.exp.saturating_sub(claims.iat);
        if lifetime <= 0 || lifetime > MAX_TOKEN_TTL_SECS {
            return Err(AuthError::TtlTooLong(lifetime));
        }
        if now_unix + CLOCK_SKEW_SECS < claims.iat || now_unix >= claims.exp {
            return Err(AuthError::ExpiredOrFuture);
        }
        if claims.scope != required_scope {
            return Err(AuthError::InsufficientScope);
        }
        if Uuid::parse_str(&claims.jti).is_err() {
            return Err(AuthError::MalformedToken);
        }

        let mut seen = self
            .seen_jtis
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        seen.retain(|_, exp| *exp > now_unix);
        if seen.contains_key(&claims.jti) {
            return Err(AuthError::ReplayDetected);
        }
        if seen.len() >= self.max_replay_entries {
            return Err(AuthError::ReplayCacheFull);
        }
        seen.insert(claims.jti.clone(), claims.exp);
        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mint_verify_rejects_wrong_scope_replay_expiry_and_long_ttl() {
        let signer = ScopedJwtSigner::new(
            [0x42; 32],
            "CodewireOrchestration",
            "codewire-orchestration",
            "KBS",
            DEFAULT_TOKEN_TTL_SECS,
        )
        .unwrap();
        let verifier =
            ScopedJwtVerifier::new(signer.verifying_key_bytes(), "CodewireOrchestration", "KBS")
                .unwrap();

        let now = 1_700_000_000;
        let token = signer.mint(AuthScope::DekGenerate, now).unwrap();

        // Wrong scope refused.
        assert!(matches!(
            verifier.verify(&token, AuthScope::ResourceDelete, now),
            Err(AuthError::InsufficientScope)
        ));

        // Exact scope accepted once.
        let claims = verifier
            .verify(&token, AuthScope::DekGenerate, now)
            .unwrap();
        assert_eq!(claims.scope, AuthScope::DekGenerate);

        // Replay of the same jti is rejected.
        assert!(matches!(
            verifier.verify(&token, AuthScope::DekGenerate, now + 1),
            Err(AuthError::ReplayDetected)
        ));

        // Expired token rejected.
        let token2 = signer.mint(AuthScope::RvpsAuthorize, now).unwrap();
        assert!(matches!(
            verifier.verify(
                &token2,
                AuthScope::RvpsAuthorize,
                now + DEFAULT_TOKEN_TTL_SECS + 1
            ),
            Err(AuthError::ExpiredOrFuture)
        ));

        // 10-year static token (315360000s) is rejected at signer and verifier.
        assert!(matches!(
            ScopedJwtSigner::new([0x42; 32], "iss", "sub", "aud", 315_360_000),
            Err(AuthError::TtlTooLong(_))
        ));
    }

    #[test]
    fn replay_cache_fails_closed_when_full_and_recovers_after_expiry() {
        let signer = ScopedJwtSigner::new(
            [0x42; 32],
            "CodewireOrchestration",
            "codewire-orchestration",
            "KBS",
            DEFAULT_TOKEN_TTL_SECS,
        )
        .unwrap();
        let verifier = ScopedJwtVerifier::with_replay_capacity(
            signer.verifying_key_bytes(),
            "CodewireOrchestration",
            "KBS",
            2,
        )
        .unwrap();

        let now = 1_700_000_000;
        let t1 = signer.mint(AuthScope::DekGenerate, now).unwrap();
        let t2 = signer.mint(AuthScope::DekGenerate, now).unwrap();
        let t3 = signer.mint(AuthScope::DekGenerate, now).unwrap();

        verifier.verify(&t1, AuthScope::DekGenerate, now).unwrap();
        verifier.verify(&t2, AuthScope::DekGenerate, now).unwrap();

        // Cache is full of unexpired JTIs: never evict unexpired JTIs (fail closed).
        assert!(matches!(
            verifier.verify(&t3, AuthScope::DekGenerate, now),
            Err(AuthError::ReplayCacheFull)
        ));
        // Existing unexpired JTIs remain protected against replay.
        assert!(matches!(
            verifier.verify(&t1, AuthScope::DekGenerate, now),
            Err(AuthError::ReplayDetected)
        ));

        // Once t1 and t2 expire, pruning frees capacity for fresh tokens.
        let later = now + DEFAULT_TOKEN_TTL_SECS + 1;
        let t4 = signer.mint(AuthScope::DekGenerate, later).unwrap();
        verifier.verify(&t4, AuthScope::DekGenerate, later).unwrap();
    }
}
