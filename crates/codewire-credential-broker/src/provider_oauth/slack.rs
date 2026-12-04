//! Slack OAuth v2 sign-in and token revocation (#6875).
//!
//! Supports both `@Codewire` app bot (`identity_mode = bot`, default) and
//! personal user (`identity_mode = user`) flows over the broker's allowlisted
//! HTTPS transport (`slack.com`).

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

use super::{ProviderRevocation, RevocationFailure, call, decode_json, revoke_request};
use crate::BrokerUpstreamTransport;
use crate::slack::{SlackIdentityMode, SlackOAuthTokens};

pub const SLACK_AUTHORIZE_URL: &str = "https://slack.com/oauth/v2/authorize";
pub(crate) const SLACK_OAUTH_ACCESS_PATH: &str = "/api/oauth.v2.access";
pub(crate) const SLACK_AUTH_REVOKE_PATH: &str = "/api/auth.revoke";
pub(crate) const SLACK_OAUTH_ACCESS_URL: &str = "https://slack.com/api/oauth.v2.access";
pub(crate) const SLACK_AUTH_REVOKE_URL: &str = "https://slack.com/api/auth.revoke";
pub const SLACK_SIGN_IN_LIFETIME: Duration = Duration::from_secs(15 * 60);
const MAX_HANDLE_CLOCK_SKEW_SECONDS: u64 = 60;
const RANDOM_BYTES: usize = 32;
const MAX_CODE_BYTES: usize = 1024;
const MAX_PASTE_BYTES: usize = 4096;

const SLACK_BOT_SCOPES: &str = "channels:history,channels:read,chat:write,im:history,im:read,im:write,reactions:write,users:read";
const SLACK_USER_SCOPES: &str =
    "channels:history,channels:read,chat:write,im:history,im:read,im:write,search:read,users:read";

/// Server-configured Slack App OAuth v2 credentials.
#[derive(Clone)]
pub struct SlackOAuthAppConfig {
    pub client_id: String,
    pub client_secret: Zeroizing<String>,
    pub redirect_uri: String,
}

impl std::fmt::Debug for SlackOAuthAppConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlackOAuthAppConfig")
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum SlackSignInError {
    #[error("the pasted URL or code is not from this Slack sign-in")]
    InvalidCode,
    #[error("the Slack sign-in expired before it was completed")]
    Expired,
    #[error("Slack refused the sign-in code")]
    Denied,
    #[error("Slack is unavailable")]
    Unavailable,
    #[error("Slack's response is invalid")]
    InvalidResponse,
}

pub struct StartedSlackSignIn {
    authorize_url: String,
    handle: Zeroizing<String>,
    expires_at_unix: u64,
}

impl StartedSlackSignIn {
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

pub struct SlackOAuthImport {
    pub tokens: SlackOAuthTokens,
    pub account_hint: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct HandlePayload {
    state: String,
    issued_at: u64,
    identity_mode: SlackIdentityMode,
}

pub struct SlackSignIn {
    config: SlackOAuthAppConfig,
    upstream: Arc<dyn BrokerUpstreamTransport>,
}

impl SlackSignIn {
    pub fn new(config: SlackOAuthAppConfig, upstream: Arc<dyn BrokerUpstreamTransport>) -> Self {
        Self { config, upstream }
    }

    pub fn start(
        &self,
        identity_mode: SlackIdentityMode,
    ) -> Result<StartedSlackSignIn, SlackSignInError> {
        let now = now_unix()?;
        let state = random_base64url();
        let mut url = Url::parse(SLACK_AUTHORIZE_URL).map_err(|_| SlackSignInError::Unavailable)?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs
                .append_pair("client_id", &self.config.client_id)
                .append_pair("redirect_uri", &self.config.redirect_uri)
                .append_pair("state", &state);
            match identity_mode {
                SlackIdentityMode::Bot => {
                    pairs.append_pair("scope", SLACK_BOT_SCOPES);
                }
                SlackIdentityMode::User => {
                    pairs.append_pair("user_scope", SLACK_USER_SCOPES);
                }
            }
        }
        let payload = HandlePayload {
            state,
            issued_at: now,
            identity_mode,
        };
        let handle = Zeroizing::new(
            serde_json::to_string(&payload).map_err(|_| SlackSignInError::Unavailable)?,
        );
        Ok(StartedSlackSignIn {
            authorize_url: url.into(),
            handle,
            expires_at_unix: now + SLACK_SIGN_IN_LIFETIME.as_secs(),
        })
    }

    pub async fn complete(
        &self,
        handle: &str,
        pasted: &str,
    ) -> Result<SlackOAuthImport, SlackSignInError> {
        let payload: HandlePayload =
            serde_json::from_str(handle).map_err(|_| SlackSignInError::InvalidCode)?;
        let now = now_unix()?;
        if payload.issued_at > now + MAX_HANDLE_CLOCK_SKEW_SECONDS
            || now.saturating_sub(payload.issued_at) > SLACK_SIGN_IN_LIFETIME.as_secs()
        {
            return Err(SlackSignInError::Expired);
        }
        let (code, pasted_state) =
            parse_pasted_code(pasted).ok_or(SlackSignInError::InvalidCode)?;
        let Some(state) = pasted_state else {
            return Err(SlackSignInError::InvalidCode);
        };
        if !constant_time_eq(state.as_bytes(), payload.state.as_bytes()) {
            return Err(SlackSignInError::InvalidCode);
        }

        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &self.config.client_id)
            .append_pair("client_secret", &self.config.client_secret)
            .append_pair("code", &code)
            .append_pair("redirect_uri", &self.config.redirect_uri)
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
            SLACK_OAUTH_ACCESS_URL,
            headers,
            Zeroizing::new(form.into_bytes()),
        )
        .await
        .map_err(|_| SlackSignInError::Unavailable)?;
        if status == StatusCode::BAD_REQUEST || status == StatusCode::UNAUTHORIZED {
            return Err(SlackSignInError::Denied);
        }
        if !status.is_success() {
            return Err(SlackSignInError::Unavailable);
        }

        #[derive(Deserialize)]
        struct Team {
            #[serde(default)]
            id: Option<String>,
            #[serde(default)]
            name: Option<String>,
        }
        #[derive(Deserialize)]
        struct AuthedUser {
            #[serde(default)]
            access_token: Option<String>,
            #[serde(default)]
            refresh_token: Option<String>,
            #[serde(default)]
            expires_in: Option<u64>,
        }
        #[derive(Deserialize)]
        struct TokenResponse {
            ok: bool,
            #[serde(default)]
            access_token: Option<String>,
            #[serde(default)]
            refresh_token: Option<String>,
            #[serde(default)]
            expires_in: Option<u64>,
            #[serde(default)]
            team: Option<Team>,
            #[serde(default)]
            authed_user: Option<AuthedUser>,
        }

        let parsed: TokenResponse =
            decode_json(&body).map_err(|_| SlackSignInError::InvalidResponse)?;
        if !parsed.ok {
            return Err(SlackSignInError::Denied);
        }
        let (access_token, refresh_token, expires_in) = match payload.identity_mode {
            SlackIdentityMode::Bot => {
                (parsed.access_token, parsed.refresh_token, parsed.expires_in)
            }
            SlackIdentityMode::User => {
                let user = parsed
                    .authed_user
                    .ok_or(SlackSignInError::InvalidResponse)?;
                (user.access_token, user.refresh_token, user.expires_in)
            }
        };
        let access_token = access_token
            .filter(|t| !t.is_empty())
            .ok_or(SlackSignInError::InvalidResponse)?;
        let expires_at_unix = expires_in.map(|secs| now + secs.clamp(60, 86_400 * 30));
        let team_id = parsed.team.as_ref().and_then(|t| t.id.clone());
        let team_name = parsed.team.as_ref().and_then(|t| t.name.clone());
        let account_hint = team_name.clone().or_else(|| team_id.clone());
        Ok(SlackOAuthImport {
            tokens: SlackOAuthTokens {
                access_token,
                refresh_token: refresh_token.filter(|t| !t.is_empty()),
                expires_at_unix,
                identity_mode: payload.identity_mode,
                team_id,
                team_name,
            },
            account_hint,
        })
    }
}

/// Best-effort revocation at `POST https://slack.com/api/auth.revoke`.
pub async fn revoke_slack_token(
    upstream: &Arc<dyn BrokerUpstreamTransport>,
    token: &str,
) -> ProviderRevocation {
    if token.is_empty() {
        return ProviderRevocation::Failed(RevocationFailure::Refused(400));
    }
    let mut headers = HeaderMap::new();
    let Ok(bearer) = HeaderValue::from_str(&format!("Bearer {token}")) else {
        return ProviderRevocation::Failed(RevocationFailure::Unavailable);
    };
    headers.insert(header::AUTHORIZATION, bearer);
    revoke_request(
        upstream,
        Method::POST,
        SLACK_AUTH_REVOKE_URL,
        headers,
        Zeroizing::new(Vec::new()),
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

fn random_base64url() -> String {
    let mut bytes = [0_u8; RANDOM_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn now_unix() -> Result<u64, SlackSignInError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| SlackSignInError::Unavailable)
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
        let sign_in = SlackSignIn::new(
            SlackOAuthAppConfig {
                client_id: "test-client".into(),
                client_secret: Zeroizing::new("test-secret".into()),
                redirect_uri: "https://example.test/callback".into(),
            },
            Arc::new(PanicTransport),
        );
        let started = sign_in
            .start(SlackIdentityMode::Bot)
            .expect("start slack sign-in");

        assert!(matches!(
            sign_in
                .complete(&started.handle, "bare-code-without-state")
                .await,
            Err(SlackSignInError::InvalidCode)
        ));
        assert!(matches!(
            sign_in
                .complete(&started.handle, "code-with-wrong-state#wrong-state")
                .await,
            Err(SlackSignInError::InvalidCode)
        ));
    }
}
