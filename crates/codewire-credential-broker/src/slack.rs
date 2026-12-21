//! Slack Web API adapter: a front-door-only route to `slack.com/api/...` (#6875).
//!
//! Swaps the environment's `CODEWIRE_SLACK_TOKEN` (`cwp1_...`) placeholder for
//! the leased Slack OAuth v2 access token (`@Codewire` bot or personal user)
//! and refuses token-management endpoints (`auth.revoke`, `oauth.v2.access`,
//! `apps.uninstall`) from inside the VM.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use av_credential_proxy::{
    CredentialSource, ProxyInjectionConfig, ProxyResponseMode, ProxyRouteConfig,
    prepare_credentials, validate_proxy_route,
};
use codewire_access::{CredentialAuthKind, CredentialStatus};
use http::{HeaderMap, Method};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::transparent::TransparentRequest;
use crate::{BrokerCredentialLease, CredentialBrokerError};

const PROVIDER: &str = "slack";
const SLOT: &str = "slack";
pub(crate) const ROUTE: &str = "slack-api";
pub(crate) const OPERATION: &str = "api";
pub(crate) const BASE_URL: &str = "https://slack.com";
const CREDENTIAL_KEY: &str = "CODEWIRE_SLACK_TOKEN";
const MAX_TOKEN_BYTES: usize = 4096;
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Slack OAuth identity mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlackIdentityMode {
    /// App bot (`@Codewire`): sees only channels it is invited to and DMs.
    #[default]
    Bot,
    /// Personal user token (`xoxp-...`).
    User,
}

impl SlackIdentityMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bot => "bot",
            Self::User => "user",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "bot" => Some(Self::Bot),
            "user" => Some(Self::User),
            _ => None,
        }
    }
}

/// Protected material stored for a Slack OAuth v2 credential.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SlackOAuthTokens {
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
    #[zeroize(skip)]
    #[serde(default)]
    pub identity_mode: SlackIdentityMode,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_name: Option<String>,
}

impl SlackOAuthTokens {
    pub fn parse(bytes: &[u8]) -> Result<Self, CredentialBrokerError> {
        let tokens: Self = serde_json::from_slice(bytes)
            .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
        if tokens.access_token.is_empty()
            || tokens.access_token.len() > MAX_TOKEN_BYTES
            || !tokens
                .access_token
                .bytes()
                .all(|byte| byte.is_ascii_graphic())
        {
            return Err(CredentialBrokerError::InvalidCredentialMaterial);
        }
        Ok(tokens)
    }
}

/// Immutable Slack Web API front-door adapter.
pub struct SlackOAuthAdapter {
    route: ProxyRouteConfig,
}

impl SlackOAuthAdapter {
    pub fn new() -> Result<Self, CredentialBrokerError> {
        let route = route();
        validate_proxy_route(ROUTE, &route, false, false)
            .map_err(|_| CredentialBrokerError::InvalidProviderPolicy)?;
        Ok(Self { route })
    }

    pub fn validate_request(
        &self,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<ValidatedSlackRequest, CredentialBrokerError> {
        if !is_slack_api_path_allowed(method, path) {
            return Err(CredentialBrokerError::RequestDenied);
        }
        Ok(ValidatedSlackRequest(TransparentRequest::admit(
            method,
            path,
            query,
            headers,
            body,
            MAX_REQUEST_BYTES,
        )?))
    }

    pub fn prepare_validated<L: BrokerCredentialLease>(
        &self,
        lease: L,
        request: ValidatedSlackRequest,
    ) -> Result<PreparedSlackRequest, CredentialBrokerError> {
        validate_lease(&lease)?;
        let target = request.0.target(BASE_URL)?;
        let mut headers = request.0.outbound_headers(&[]);
        lease.with_material(|material| {
            let tokens = SlackOAuthTokens::parse(material)?;
            let prepared = prepare_credentials(
                &self.route,
                &Material {
                    key: CREDENTIAL_KEY,
                    value: &tokens.access_token,
                },
                &request.0.body,
            )
            .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
            headers.insert(
                prepared.injection_name().clone(),
                prepared.injection_value().clone(),
            );
            let (body, redaction) = prepared.into_body_and_redaction();
            Ok(PreparedSlackRequest {
                method: request.0.method,
                target,
                headers,
                body,
                response: crate::gemini::PreparedGeminiResponse::new(redaction, MAX_RESPONSE_BYTES),
            })
        })
    }
}

impl Default for SlackOAuthAdapter {
    fn default() -> Self {
        Self::new().expect("built-in Slack policy must be valid")
    }
}

pub struct ValidatedSlackRequest(TransparentRequest);

pub struct PreparedSlackRequest {
    pub method: Method,
    pub target: Url,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub response: crate::gemini::PreparedGeminiResponse,
}

/// Only Slack Web API calls under `/api/` are admitted; token-management
/// endpoints are refused from inside the VM.
pub fn is_slack_api_path_allowed(method: &Method, path: &str) -> bool {
    if !matches!(*method, Method::GET | Method::HEAD | Method::POST) {
        return false;
    }
    let Some(api_method) = path.strip_prefix("/api/") else {
        return false;
    };
    if api_method.is_empty()
        || matches!(api_method, "." | "..")
        || !api_method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    let lower = api_method.to_ascii_lowercase();
    !matches!(
        lower.as_str(),
        "auth.revoke" | "oauth.v2.access" | "oauth.access" | "apps.uninstall"
    )
}

fn validate_lease(lease: &impl BrokerCredentialLease) -> Result<(), CredentialBrokerError> {
    let metadata = lease.credential_metadata();
    let grant = lease.grant();
    let permission = lease.permission();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CredentialBrokerError::UnsupportedLease)?
        .as_secs();
    if metadata.provider.as_str() != PROVIDER
        || metadata.authentication_kind != CredentialAuthKind::OAuth
        || metadata.status != CredentialStatus::Active
        || metadata.revocation_generation == 0
        || metadata.revocation_generation != grant.credential_revocation_generation
        || metadata.expires_at_unix.is_some_and(|expiry| expiry <= now)
        || grant.expires_at_unix.is_some_and(|expiry| expiry <= now)
        || grant.capability_slot.as_str() != SLOT
        || grant.credential_id != metadata.id
        || grant.environment_generation == 0
        || grant
            .profile
            .as_ref()
            .is_none_or(|profile| profile.revision == 0)
        || lease.material_generation() == 0
        || permission.operation.as_str() != OPERATION
        || permission.route.as_str() != ROUTE
        || !grant.permissions.contains(permission)
    {
        return Err(CredentialBrokerError::UnsupportedLease);
    }
    Ok(())
}

fn route() -> ProxyRouteConfig {
    ProxyRouteConfig {
        profile: "codewire-slack-oauth".into(),
        base_url: BASE_URL.into(),
        secret_key: String::new(),
        header: String::new(),
        header_prefix: String::new(),
        injection: Some(ProxyInjectionConfig::Header {
            secret_key: CREDENTIAL_KEY.into(),
            header: "authorization".into(),
            prefix: "Bearer ".into(),
        }),
        body_substitutions: BTreeMap::new(),
        allowed_methods: ["GET", "HEAD", "POST"].map(String::from).into(),
        allowed_exact_paths: Vec::new(),
        allowed_path_prefixes: vec!["/api/".into()],
        allowed_request_headers: Vec::new(),
        allowed_response_headers: Vec::new(),
        allowed_query_parameters: Vec::new(),
        allowed_content_types: Vec::new(),
        max_body_bytes: MAX_REQUEST_BYTES,
        response_mode: ProxyResponseMode::Streaming,
        max_response_bytes: MAX_RESPONSE_BYTES,
        websocket: None,
    }
}

struct Material<'a> {
    key: &'static str,
    value: &'a str,
}

impl CredentialSource for Material<'_> {
    fn credential(&self, key: &str) -> Option<&str> {
        (key == self.key).then_some(self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slack_allows_web_api_and_refuses_token_management_endpoints() {
        assert!(is_slack_api_path_allowed(
            &Method::POST,
            "/api/chat.postMessage"
        ));
        assert!(is_slack_api_path_allowed(
            &Method::GET,
            "/api/conversations.history"
        ));
        assert!(!is_slack_api_path_allowed(
            &Method::POST,
            "/api/auth.revoke"
        ));
        assert!(!is_slack_api_path_allowed(
            &Method::POST,
            "/api/oauth.v2.access"
        ));
        assert!(!is_slack_api_path_allowed(
            &Method::POST,
            "/api/apps.uninstall"
        ));
        assert!(!is_slack_api_path_allowed(
            &Method::DELETE,
            "/api/chat.delete"
        ));
        assert!(!is_slack_api_path_allowed(
            &Method::GET,
            "/oauth/v2/authorize"
        ));
        for bypass in [
            "/api/%61uth.revoke",
            "/api/AUTH.REVOKE",
            "/api/%61pps.uninstall",
            "/api/oauth.v2.%61ccess",
            "/api/..",
        ] {
            assert!(
                !is_slack_api_path_allowed(&Method::POST, bypass),
                "Slack must refuse {bypass}"
            );
        }
    }
}
