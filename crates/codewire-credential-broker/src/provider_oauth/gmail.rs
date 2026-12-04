//! Gmail & Calendar Google OAuth sign-in (PKCE S256) and token revocation (#6875).
//!
//! Uses a configured Google OAuth Web App (`CREDENTIAL_GMAIL_OAUTH_CLIENT_ID` +
//! `CREDENTIAL_GMAIL_OAUTH_CLIENT_SECRET`). Tokens are exchanged directly over
//! the broker's allowlisted HTTPS transport and never leave Codewire into a VM.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

use super::{ProviderRevocation, RevocationFailure, call, decode_json, revoke_request};
use crate::BrokerUpstreamTransport;
use crate::gmail::{GmailAccessMode, GmailOAuthTokens};
use crate::provider_oauth::antigravity::{GOOGLE_REVOKE_URL, GOOGLE_TOKEN_URL};

pub const GMAIL_AUTHORIZE_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const GMAIL_SIGN_IN_LIFETIME: Duration = Duration::from_secs(15 * 60);
const MAX_HANDLE_CLOCK_SKEW_SECONDS: u64 = 60;
const RANDOM_BYTES: usize = 32;
const MAX_CODE_BYTES: usize = 1024;
const MAX_PASTE_BYTES: usize = 4096;

/// Server-configured Google OAuth Web App credentials for Gmail & Calendar.
#[derive(Clone)]
pub struct GmailOAuthAppConfig {
    pub client_id: String,
    pub client_secret: Zeroizing<String>,
    pub redirect_uri: String,
}

impl std::fmt::Debug for GmailOAuthAppConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GmailOAuthAppConfig")
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum GmailSignInError {
    #[error("the pasted URL or code is not from this Gmail sign-in")]
    InvalidCode,
    #[error("the Gmail sign-in expired before it was completed")]
    Expired,
    #[error("Google refused the Gmail sign-in code")]
    Denied,
    #[error("Google is unavailable")]
    Unavailable,
    #[error("Google's response is invalid")]
    InvalidResponse,
}

pub struct StartedGmailSignIn {
    authorize_url: String,
    handle: Zeroizing<String>,
    expires_at_unix: u64,
}

impl StartedGmailSignIn {
    pub fn authorize_url(&self) -> &str {
        &self.authorize_url
    }

    pub fn handle(&self) -> &str {
        &self.handle
    }

    pub fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }
}

pub struct GmailOAuthImport {
    pub tokens: GmailOAuthTokens,
    pub account_hint: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct HandlePayload {
    verifier: String,
    state: String,
    issued_at: u64,
    access_mode: GmailAccessMode,
    calendar_enabled: bool,
    #[serde(default)]
    drive_enabled: bool,
}

pub struct GmailSignIn {
    config: GmailOAuthAppConfig,
    upstream: Arc<dyn BrokerUpstreamTransport>,
}

impl GmailSignIn {
    pub fn new(config: GmailOAuthAppConfig, upstream: Arc<dyn BrokerUpstreamTransport>) -> Self {
        Self { config, upstream }
    }

    pub fn start(
        &self,
        access_mode: GmailAccessMode,
        calendar_enabled: bool,
        drive_enabled: bool,
    ) -> Result<StartedGmailSignIn, GmailSignInError> {
        let now = now_unix()?;
        let verifier = random_base64url();
        let state = random_base64url();
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(verifier.as_bytes()));

        let mut scopes = vec![
            "openid",
            "email",
            "https://www.googleapis.com/auth/gmail.readonly",
            "https://www.googleapis.com/auth/gmail.compose",
        ];
        if access_mode == GmailAccessMode::ReadDraftSend {
            scopes.push("https://www.googleapis.com/auth/gmail.send");
        }
        if calendar_enabled {
            scopes.push("https://www.googleapis.com/auth/calendar.events");
        }
        if drive_enabled {
            scopes.push("https://www.googleapis.com/auth/drive");
            scopes.push("https://www.googleapis.com/auth/documents");
            scopes.push("https://www.googleapis.com/auth/spreadsheets");
        }

        let mut url = Url::parse(GMAIL_AUTHORIZE_URL).map_err(|_| GmailSignInError::Unavailable)?;
        url.query_pairs_mut()
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &self.config.redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent")
            .append_pair("scope", &scopes.join(" "))
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &state);

        let payload = HandlePayload {
            verifier,
            state,
            issued_at: now,
            access_mode,
            calendar_enabled,
            drive_enabled,
        };
        let handle = Zeroizing::new(
            serde_json::to_string(&payload).map_err(|_| GmailSignInError::Unavailable)?,
        );
        Ok(StartedGmailSignIn {
            authorize_url: url.into(),
            handle,
            expires_at_unix: now + GMAIL_SIGN_IN_LIFETIME.as_secs(),
        })
    }

    pub async fn complete(
        &self,
        handle: &str,
        pasted: &str,
    ) -> Result<GmailOAuthImport, GmailSignInError> {
        let payload: HandlePayload =
            serde_json::from_str(handle).map_err(|_| GmailSignInError::InvalidCode)?;
        let now = now_unix()?;
        if payload.issued_at > now + MAX_HANDLE_CLOCK_SKEW_SECONDS
            || now.saturating_sub(payload.issued_at) > GMAIL_SIGN_IN_LIFETIME.as_secs()
        {
            return Err(GmailSignInError::Expired);
        }
        let (code, pasted_state) =
            parse_pasted_code(pasted).ok_or(GmailSignInError::InvalidCode)?;
        let Some(state) = pasted_state else {
            return Err(GmailSignInError::InvalidCode);
        };
        if !constant_time_eq(state.as_bytes(), payload.state.as_bytes()) {
            return Err(GmailSignInError::InvalidCode);
        }

        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &code)
            .append_pair("client_id", &self.config.client_id)
            .append_pair("client_secret", &self.config.client_secret)
            .append_pair("redirect_uri", &self.config.redirect_uri)
            .append_pair("code_verifier", &payload.verifier)
            .finish();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));

        let (status, body) = call(
            &self.upstream,
            Method::POST,
            GOOGLE_TOKEN_URL,
            headers,
            Zeroizing::new(form.into_bytes()),
        )
        .await
        .map_err(|_| GmailSignInError::Unavailable)?;
        if status == StatusCode::BAD_REQUEST || status == StatusCode::UNAUTHORIZED {
            return Err(GmailSignInError::Denied);
        }
        if !status.is_success() {
            return Err(GmailSignInError::Unavailable);
        }

        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
            #[serde(default)]
            refresh_token: Option<String>,
            #[serde(default)]
            expires_in: Option<u64>,
            #[serde(default)]
            id_token: Option<String>,
        }
        let parsed: TokenResponse =
            decode_json(&body).map_err(|_| GmailSignInError::InvalidResponse)?;
        let refresh_token = parsed
            .refresh_token
            .filter(|t| !t.is_empty())
            .ok_or(GmailSignInError::InvalidResponse)?;
        if parsed.access_token.is_empty() {
            return Err(GmailSignInError::InvalidResponse);
        }
        let expires_in = parsed.expires_in.unwrap_or(3600).clamp(60, 86_400);
        let account_email = parsed
            .id_token
            .as_deref()
            .and_then(extract_unverified_id_token_email);
        Ok(GmailOAuthImport {
            tokens: GmailOAuthTokens {
                access_token: parsed.access_token,
                refresh_token,
                expires_at_unix: now + expires_in,
                account_email: account_email.clone(),
                access_mode: payload.access_mode,
                calendar_enabled: payload.calendar_enabled,
                drive_enabled: payload.drive_enabled,
            },
            account_hint: account_email,
        })
    }
}

/// Best-effort RFC 7009 revocation at `POST https://oauth2.googleapis.com/revoke`.
pub async fn revoke_gmail_token(
    upstream: &Arc<dyn BrokerUpstreamTransport>,
    token: &str,
) -> ProviderRevocation {
    if token.is_empty() {
        return ProviderRevocation::Failed(RevocationFailure::Refused(400));
    }
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", token)
        .finish();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    revoke_request(
        upstream,
        Method::POST,
        GOOGLE_REVOKE_URL,
        headers,
        Zeroizing::new(form.into_bytes()),
        StatusCode::OK,
    )
    .await
}

fn parse_pasted_code(pasted: &str) -> Option<(String, Option<String>)> {
    let trimmed = pasted.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PASTE_BYTES {
        return None;
    }
    if let Ok(url) = Url::parse(trimmed) {
        let mut code = None;
        let mut state = None;
        for (k, v) in url.query_pairs() {
            if k == "code" {
                code = Some(v.into_owned());
            } else if k == "state" {
                state = Some(v.into_owned());
            }
        }
        let code = code.filter(|c| !c.is_empty() && c.len() <= MAX_CODE_BYTES)?;
        return Some((code, state));
    }
    if let Some((code, state)) = trimmed.split_once('#') {
        if code.is_empty() || code.len() > MAX_CODE_BYTES {
            return None;
        }
        return Some((code.to_owned(), Some(state.to_owned())));
    }
    if trimmed.len() > MAX_CODE_BYTES {
        return None;
    }
    Some((trimmed.to_owned(), None))
}

fn extract_unverified_id_token_email(jwt: &str) -> Option<String> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    let value: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    value
        .get("email")
        .and_then(|e| e.as_str())
        .filter(|e| e.contains('@') && e.len() <= 254)
        .map(str::to_owned)
}

fn random_base64url() -> String {
    let mut bytes = [0_u8; RANDOM_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn now_unix() -> Result<u64, GmailSignInError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| GmailSignInError::Unavailable)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BrokerUpstreamError, BrokerUpstreamRequest, BrokerUpstreamResponse};

    struct PanicTransport;

    #[async_trait::async_trait]
    impl BrokerUpstreamTransport for PanicTransport {
        async fn execute(
            &self,
            _request: BrokerUpstreamRequest,
        ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
            panic!("upstream transport must not be called when state is missing or wrong")
        }
    }

    #[tokio::test]
    async fn complete_rejects_missing_or_mismatched_state() {
        let sign_in = GmailSignIn::new(
            GmailOAuthAppConfig {
                client_id: "test-client".into(),
                client_secret: Zeroizing::new("test-secret".into()),
                redirect_uri: "https://example.test/callback".into(),
            },
            Arc::new(PanicTransport),
        );
        let started = sign_in
            .start(GmailAccessMode::ReadDraft, false, false)
            .expect("start gmail sign-in");

        assert!(matches!(
            sign_in
                .complete(&started.handle, "bare-code-without-state")
                .await,
            Err(GmailSignInError::InvalidCode)
        ));
        assert!(matches!(
            sign_in
                .complete(&started.handle, "code-with-wrong-state#wrong-state")
                .await,
            Err(GmailSignInError::InvalidCode)
        ));
    }
}
