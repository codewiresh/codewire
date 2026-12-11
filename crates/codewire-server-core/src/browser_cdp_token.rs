//! Short-lived CDP WebSocket connect tickets (`cwb_`, #7566,
//! `docs/dev/SANDBOX-BROWSER.md`).
//!
//! Format mirrors `cwsb_` (`sandbox_api_token.rs`):
//! `cwb_` || `base64url(claims)` || `.` || `base64url(HMAC-SHA256(key, base64url(claims)))`
//! with `key = HMAC-SHA256(session_secret, b"codewire/browser-cdp-token/v1")`.
//!
//! `exp` bounds the WebSocket upgrade handshake window only (at most 15
//! minutes); once admitted, the live CDP stream is governed by environment
//! lifetime and `Revocation::Fence` on the parent credential, user,
//! organization, and environment visibility.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::auth::{CredentialContext, OAuthBearerAuthority};

pub const BROWSER_CDP_TOKEN_PREFIX: &str = "cwb_";
pub const BROWSER_CDP_TOKEN_LIFETIME_SECS: i64 = 15 * 60;
const BROWSER_CDP_TOKEN_VERSION: u8 = 1;
const BROWSER_CDP_TOKEN_KEY_LABEL: &[u8] = b"codewire/browser-cdp-token/v1";
const MAX_BROWSER_CDP_TOKEN_BYTES: usize = 1536;

/// Which Codewire product credential minted a `cwb_` connect ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserCdpCredentialKind {
    ApiKey,
    Session,
    Oidc,
    UserToken,
}

/// Verified claims inside a `cwb_` connect ticket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserCdpTokenClaims {
    pub v: u8,
    pub org: String,
    pub env: String,
    pub pod: String,
    #[serde(rename = "gen")]
    pub generation: i64,
    pub usr: String,
    pub ck: BrowserCdpCredentialKind,
    pub cid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cl: Option<String>,
    pub iat: i64,
    pub exp: i64,
}

/// Why a `cwb_` connect ticket failed verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BrowserCdpTokenError {
    #[error("browser connect token is malformed")]
    Malformed,
    #[error("browser connect token signature is invalid")]
    InvalidSignature,
    #[error("browser connect token has expired")]
    Expired,
}

/// Extracts `(ck, cid, cl)` from an authenticated Connect/HTTP request's
/// credential context for embedding in a `cwb_` connect ticket.
pub fn credential_ref_from_context(
    credential: &CredentialContext,
    bearer: Option<&OAuthBearerAuthority>,
) -> Option<(BrowserCdpCredentialKind, String, Option<String>)> {
    match credential {
        CredentialContext::ApiKey { key_id, .. } => {
            Some((BrowserCdpCredentialKind::ApiKey, key_id.clone(), None))
        }
        CredentialContext::SessionCookie { session_id } => {
            Some((BrowserCdpCredentialKind::Session, session_id.clone(), None))
        }
        CredentialContext::OidcAccessToken { .. } => {
            let bearer = bearer?;
            Some((
                BrowserCdpCredentialKind::Oidc,
                bearer.digest().to_owned(),
                Some(bearer.client_id().to_owned()),
            ))
        }
        CredentialContext::UserToken {
            token_id,
            client_id,
            ..
        } => Some((
            BrowserCdpCredentialKind::UserToken,
            token_id.clone(),
            Some(client_id.clone()),
        )),
    }
}

/// Mints a signed `cwb_` connect ticket.
pub fn mint_browser_cdp_token(
    session_secret: &str,
    claims: &BrowserCdpTokenClaims,
) -> Result<String, BrowserCdpTokenError> {
    validate_claims_shape(claims)?;
    let json = serde_json::to_vec(claims).map_err(|_| BrowserCdpTokenError::Malformed)?;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json);
    let mac = sign_payload(session_secret, payload.as_bytes());
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac);
    Ok(format!("{BROWSER_CDP_TOKEN_PREFIX}{payload}.{sig}"))
}

/// Verifies a `cwb_` connect ticket at the current wall-clock time.
pub fn verify_browser_cdp_token(
    session_secret: &str,
    token: &str,
) -> Result<BrowserCdpTokenClaims, BrowserCdpTokenError> {
    let now = unix_now_secs();
    verify_browser_cdp_token_at(session_secret, token, now)
}

/// Verifies a `cwb_` connect ticket at an explicit Unix timestamp `now`.
pub fn verify_browser_cdp_token_at(
    session_secret: &str,
    token: &str,
    now: i64,
) -> Result<BrowserCdpTokenClaims, BrowserCdpTokenError> {
    if token.len() > MAX_BROWSER_CDP_TOKEN_BYTES {
        return Err(BrowserCdpTokenError::Malformed);
    }
    let body = token
        .strip_prefix(BROWSER_CDP_TOKEN_PREFIX)
        .ok_or(BrowserCdpTokenError::Malformed)?;
    let (payload, sig_b64) = body
        .split_once('.')
        .ok_or(BrowserCdpTokenError::Malformed)?;
    if payload.is_empty() || sig_b64.is_empty() || sig_b64.contains('.') {
        return Err(BrowserCdpTokenError::Malformed);
    }
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| BrowserCdpTokenError::InvalidSignature)?;
    let mut mac = derive_mac(session_secret);
    mac.update(payload.as_bytes());
    mac.verify_slice(&sig)
        .map_err(|_| BrowserCdpTokenError::InvalidSignature)?;

    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| BrowserCdpTokenError::Malformed)?;
    let claims: BrowserCdpTokenClaims =
        serde_json::from_slice(&raw).map_err(|_| BrowserCdpTokenError::Malformed)?;
    validate_claims_shape(&claims)?;
    if now >= claims.exp {
        return Err(BrowserCdpTokenError::Expired);
    }
    Ok(claims)
}

/// Computes `exp = iat + clamp(lifetime, 1..=BROWSER_CDP_TOKEN_LIFETIME_SECS)`
/// bounded by an optional environment `shutdown_at` Unix timestamp.
pub fn clamped_expiry(now: i64, shutdown_at_unix: Option<i64>) -> i64 {
    let default_exp = now.saturating_add(BROWSER_CDP_TOKEN_LIFETIME_SECS);
    match shutdown_at_unix {
        Some(end) if end > now => default_exp.min(end),
        _ => default_exp,
    }
}

pub fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn validate_claims_shape(claims: &BrowserCdpTokenClaims) -> Result<(), BrowserCdpTokenError> {
    if claims.v != BROWSER_CDP_TOKEN_VERSION
        || claims.org.is_empty()
        || claims.env.is_empty()
        || claims.pod.is_empty()
        || claims.usr.is_empty()
        || claims.cid.is_empty()
        || claims.exp <= claims.iat
        || claims.exp - claims.iat > BROWSER_CDP_TOKEN_LIFETIME_SECS
    {
        return Err(BrowserCdpTokenError::Malformed);
    }
    let needs_client = matches!(
        claims.ck,
        BrowserCdpCredentialKind::Oidc | BrowserCdpCredentialKind::UserToken
    );
    match (&claims.cl, needs_client) {
        (Some(cl), true) if !cl.is_empty() => Ok(()),
        (None, false) => Ok(()),
        _ => Err(BrowserCdpTokenError::Malformed),
    }
}

fn derive_mac(session_secret: &str) -> Hmac<Sha256> {
    let mut kdf = Hmac::<Sha256>::new_from_slice(session_secret.as_bytes())
        .expect("HMAC-SHA256 accepts any key size");
    kdf.update(BROWSER_CDP_TOKEN_KEY_LABEL);
    let derived = kdf.finalize().into_bytes();
    Hmac::<Sha256>::new_from_slice(&derived).expect("HMAC-SHA256 accepts 32-byte derived key")
}

fn sign_payload(session_secret: &str, payload: &[u8]) -> [u8; 32] {
    let mut mac = derive_mac(session_secret);
    mac.update(payload);
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "test-session-secret-0123456789abcdef";

    fn sample_claims(kind: BrowserCdpCredentialKind) -> BrowserCdpTokenClaims {
        let cl = matches!(
            kind,
            BrowserCdpCredentialKind::Oidc | BrowserCdpCredentialKind::UserToken
        )
        .then(|| "client-1".to_owned());
        BrowserCdpTokenClaims {
            v: 1,
            org: "org-1".into(),
            env: "env-1".into(),
            pod: "pod-uid-1".into(),
            generation: 7,
            usr: "usr-1".into(),
            ck: kind,
            cid: "cred-1".into(),
            cl,
            iat: 1_000,
            exp: 1_900,
        }
    }

    #[test]
    fn round_trip_works_for_all_four_credential_kinds() {
        for kind in [
            BrowserCdpCredentialKind::ApiKey,
            BrowserCdpCredentialKind::Session,
            BrowserCdpCredentialKind::Oidc,
            BrowserCdpCredentialKind::UserToken,
        ] {
            let claims = sample_claims(kind);
            let token = mint_browser_cdp_token(SECRET, &claims).unwrap();
            assert!(token.starts_with(BROWSER_CDP_TOKEN_PREFIX));
            let decoded = verify_browser_cdp_token_at(SECRET, &token, 1_500).unwrap();
            assert_eq!(decoded, claims);
        }
    }

    #[test]
    fn rejects_expired_wrong_secret_tampered_and_missing_client_id() {
        let claims = sample_claims(BrowserCdpCredentialKind::ApiKey);
        let token = mint_browser_cdp_token(SECRET, &claims).unwrap();

        assert_eq!(
            verify_browser_cdp_token_at(SECRET, &token, 1_900).unwrap_err(),
            BrowserCdpTokenError::Expired
        );
        assert_eq!(
            verify_browser_cdp_token_at("other-secret", &token, 1_500).unwrap_err(),
            BrowserCdpTokenError::InvalidSignature
        );
        let mut tampered = token.clone();
        tampered.replace_range(5..6, if &token[5..6] == "A" { "B" } else { "A" });
        assert_eq!(
            verify_browser_cdp_token_at(SECRET, &tampered, 1_500).unwrap_err(),
            BrowserCdpTokenError::InvalidSignature
        );

        let mut bad_oidc = sample_claims(BrowserCdpCredentialKind::Oidc);
        bad_oidc.cl = None;
        assert_eq!(
            mint_browser_cdp_token(SECRET, &bad_oidc).unwrap_err(),
            BrowserCdpTokenError::Malformed
        );
    }

    #[test]
    fn clamped_expiry_respects_environment_shutdown_at() {
        assert_eq!(clamped_expiry(1_000, None), 1_900);
        assert_eq!(clamped_expiry(1_000, Some(1_200)), 1_200);
        assert_eq!(clamped_expiry(1_000, Some(5_000)), 1_900);
    }
}
