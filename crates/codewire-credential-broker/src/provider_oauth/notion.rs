//! Notion OAuth 2.0 sign-in enrollment (#6875).
//!
//! Uses Notion's public OAuth 2.0 flow (`api.notion.com/v1/oauth/authorize`
//! and `POST https://api.notion.com/v1/oauth/token` with HTTP Basic auth) over
//! the broker's allowlisted HTTPS transport.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

use super::{call, decode_json};
use crate::BrokerUpstreamTransport;
use crate::notion::NotionOAuthTokens;

pub const NOTION_AUTHORIZE_URL: &str = "https://api.notion.com/v1/oauth/authorize";
pub(crate) const NOTION_OAUTH_TOKEN_PATH: &str = "/v1/oauth/token";
pub(crate) const NOTION_OAUTH_TOKEN_URL: &str = "https://api.notion.com/v1/oauth/token";
pub const NOTION_SIGN_IN_LIFETIME: Duration = Duration::from_secs(15 * 60);
const MAX_HANDLE_CLOCK_SKEW_SECONDS: u64 = 60;
const RANDOM_BYTES: usize = 32;
const MAX_CODE_BYTES: usize = 1024;
const MAX_PASTE_BYTES: usize = 4096;

/// Server-configured Notion public OAuth 2.0 integration credentials.
#[derive(Clone)]
pub struct NotionOAuthAppConfig {
    pub client_id: String,
    pub client_secret: Zeroizing<String>,
    pub redirect_uri: String,
}

impl std::fmt::Debug for NotionOAuthAppConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotionOAuthAppConfig")
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum NotionSignInError {
    #[error("the pasted URL or code is not from this Notion sign-in")]
    InvalidCode,
    #[error("the Notion sign-in expired before it was completed")]
    Expired,
    #[error("Notion refused the sign-in code")]
    Denied,
    #[error("Notion is unavailable")]
    Unavailable,
    #[error("Notion's response is invalid")]
    InvalidResponse,
}

pub struct StartedNotionSignIn {
    authorize_url: String,
    handle: Zeroizing<String>,
    expires_at_unix: u64,
}

impl StartedNotionSignIn {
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

pub struct NotionOAuthImport {
    pub tokens: NotionOAuthTokens,
    pub account_hint: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct HandlePayload {
    state: String,
    issued_at: u64,
}

pub struct NotionSignIn {
    config: NotionOAuthAppConfig,
    upstream: Arc<dyn BrokerUpstreamTransport>,
}

impl NotionSignIn {
    pub fn new(config: NotionOAuthAppConfig, upstream: Arc<dyn BrokerUpstreamTransport>) -> Self {
        Self { config, upstream }
    }

    pub fn start(&self) -> Result<StartedNotionSignIn, NotionSignInError> {
        let now = now_unix()?;
        let state = random_base64url();
        let mut url =
            Url::parse(NOTION_AUTHORIZE_URL).map_err(|_| NotionSignInError::Unavailable)?;
        url.query_pairs_mut()
            .append_pair("client_id", &self.config.client_id)
            .append_pair("response_type", "code")
            .append_pair("owner", "user")
            .append_pair("redirect_uri", &self.config.redirect_uri)
            .append_pair("state", &state);
        let payload = HandlePayload {
            state,
            issued_at: now,
        };
        let handle = Zeroizing::new(
            serde_json::to_string(&payload).map_err(|_| NotionSignInError::Unavailable)?,
        );
        Ok(StartedNotionSignIn {
            authorize_url: url.into(),
            handle,
            expires_at_unix: now + NOTION_SIGN_IN_LIFETIME.as_secs(),
        })
    }

    pub async fn complete(
        &self,
        handle: &str,
        pasted: &str,
    ) -> Result<NotionOAuthImport, NotionSignInError> {
        let payload: HandlePayload =
            serde_json::from_str(handle).map_err(|_| NotionSignInError::InvalidCode)?;
        let now = now_unix()?;
        if payload.issued_at > now + MAX_HANDLE_CLOCK_SKEW_SECONDS
            || now.saturating_sub(payload.issued_at) > NOTION_SIGN_IN_LIFETIME.as_secs()
        {
            return Err(NotionSignInError::Expired);
        }
        let (code, pasted_state) =
            parse_pasted_code(pasted).ok_or(NotionSignInError::InvalidCode)?;
        let Some(pasted_state) = pasted_state else {
            return Err(NotionSignInError::InvalidCode);
        };
        if !constant_time_eq(pasted_state.as_bytes(), payload.state.as_bytes()) {
            return Err(NotionSignInError::InvalidCode);
        }

        let basic_raw = Zeroizing::new(format!(
            "{}:{}",
            self.config.client_id,
            self.config.client_secret.as_str()
        ));
        let basic_encoded = base64::engine::general_purpose::STANDARD.encode(basic_raw.as_bytes());
        let auth_header = HeaderValue::from_str(&format!("Basic {basic_encoded}"))
            .map_err(|_| NotionSignInError::Unavailable)?;

        let body = Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.config.redirect_uri,
            }))
            .map_err(|_| NotionSignInError::Unavailable)?,
        );

        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, auth_header);
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(
            header::HeaderName::from_static("notion-version"),
            HeaderValue::from_static("2022-06-28"),
        );

        let (status, response_body) = call(
            &self.upstream,
            Method::POST,
            NOTION_OAUTH_TOKEN_URL,
            headers,
            body,
        )
        .await
        .map_err(|_| NotionSignInError::Unavailable)?;
        if status == StatusCode::BAD_REQUEST || status == StatusCode::UNAUTHORIZED {
            return Err(NotionSignInError::Denied);
        }
        if !status.is_success() {
            return Err(NotionSignInError::Unavailable);
        }

        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
            #[serde(default)]
            bot_id: Option<String>,
            #[serde(default)]
            workspace_id: Option<String>,
            #[serde(default)]
            workspace_name: Option<String>,
        }
        let parsed: TokenResponse =
            decode_json(&response_body).map_err(|_| NotionSignInError::InvalidResponse)?;
        if parsed.access_token.is_empty() {
            return Err(NotionSignInError::InvalidResponse);
        }
        let account_hint = parsed.workspace_name.clone();
        Ok(NotionOAuthImport {
            tokens: NotionOAuthTokens {
                access_token: parsed.access_token,
                bot_id: parsed.bot_id,
                workspace_id: parsed.workspace_id,
                workspace_name: parsed.workspace_name,
            },
            account_hint,
        })
    }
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
            if k == "code" && !v.is_empty() && v.len() <= MAX_CODE_BYTES {
                code = Some(v.into_owned());
            } else if k == "state" && !v.is_empty() && v.len() <= MAX_CODE_BYTES {
                state = Some(v.into_owned());
            }
        }
        return code.map(|c| (c, state));
    }
    if trimmed.len() <= MAX_CODE_BYTES && trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Some((trimmed.to_owned(), None));
    }
    None
}

fn random_base64url() -> String {
    let mut bytes = [0u8; RANDOM_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn now_unix() -> Result<u64, NotionSignInError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| NotionSignInError::Unavailable)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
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
        let sign_in = NotionSignIn::new(
            NotionOAuthAppConfig {
                client_id: "test-client".into(),
                client_secret: Zeroizing::new("test-secret".into()),
                redirect_uri: "https://example.test/callback".into(),
            },
            Arc::new(PanicTransport),
        );
        let started = sign_in.start().expect("start notion sign-in");

        assert!(matches!(
            sign_in
                .complete(&started.handle, "bare-code-without-state")
                .await,
            Err(NotionSignInError::InvalidCode)
        ));
        assert!(matches!(
            sign_in
                .complete(
                    &started.handle,
                    "https://localhost/callback?code=abc&state=wrong-state"
                )
                .await,
            Err(NotionSignInError::InvalidCode)
        ));
    }
}
