//! Notion REST API adapter: a front-door-only route to `api.notion.com/v1/...` (#6875).
//!
//! Swaps the environment's `CODEWIRE_NOTION_TOKEN` (`cwp1_...`) placeholder for
//! the leased Notion OAuth 2.0 access token and refuses `/v1/oauth/...`
//! endpoints from inside the VM.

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

const PROVIDER: &str = "notion";
const SLOT: &str = "notion";
pub(crate) const ROUTE: &str = "notion-api";
pub(crate) const OPERATION: &str = "api";
pub(crate) const BASE_URL: &str = "https://api.notion.com";
const CREDENTIAL_KEY: &str = "CODEWIRE_NOTION_TOKEN";
const MAX_TOKEN_BYTES: usize = 4096;
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Protected material stored for a Notion OAuth 2.0 credential.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct NotionOAuthTokens {
    pub access_token: String,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_id: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_name: Option<String>,
}

impl NotionOAuthTokens {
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

/// Immutable Notion REST API front-door adapter.
pub struct NotionOAuthAdapter {
    route: ProxyRouteConfig,
}

impl NotionOAuthAdapter {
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
    ) -> Result<ValidatedNotionRequest, CredentialBrokerError> {
        if !is_notion_api_path_allowed(method, path) {
            return Err(CredentialBrokerError::RequestDenied);
        }
        Ok(ValidatedNotionRequest(TransparentRequest::admit(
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
        request: ValidatedNotionRequest,
    ) -> Result<PreparedNotionRequest, CredentialBrokerError> {
        validate_lease(&lease)?;
        let target = request.0.target(BASE_URL)?;
        let mut headers = request.0.outbound_headers(&[]);
        lease.with_material(|material| {
            let tokens = NotionOAuthTokens::parse(material)?;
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
            Ok(PreparedNotionRequest {
                method: request.0.method,
                target,
                headers,
                body,
                response: crate::gemini::PreparedGeminiResponse::new(redaction, MAX_RESPONSE_BYTES),
            })
        })
    }
}

impl Default for NotionOAuthAdapter {
    fn default() -> Self {
        Self::new().expect("built-in Notion policy must be valid")
    }
}

pub struct ValidatedNotionRequest(TransparentRequest);

pub struct PreparedNotionRequest {
    pub method: Method,
    pub target: Url,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub response: crate::gemini::PreparedGeminiResponse,
}

/// Notion REST API path guard: admits `/v1/...` and refuses `/v1/oauth/...`
/// and path traversal.
pub fn is_notion_api_path_allowed(method: &Method, path: &str) -> bool {
    if !matches!(
        *method,
        Method::GET | Method::POST | Method::PATCH | Method::DELETE
    ) {
        return false;
    }
    let Some(rest) = path.strip_prefix("/v1/") else {
        return false;
    };
    let Some(segments) = crate::transparent::decode_policy_path_segments(rest) else {
        return false;
    };
    !segments[0].eq_ignore_ascii_case("oauth")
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

struct Material<'a> {
    key: &'static str,
    value: &'a str,
}

impl CredentialSource for Material<'_> {
    fn credential(&self, key: &str) -> Option<&str> {
        (key == self.key).then_some(self.value)
    }
}

fn route() -> ProxyRouteConfig {
    ProxyRouteConfig {
        profile: "codewire-notion-oauth".into(),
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
        allowed_methods: ["GET", "POST", "PATCH", "DELETE"].map(String::from).into(),
        allowed_exact_paths: Vec::new(),
        allowed_path_prefixes: vec!["/v1/".into()],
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notion_adapter_builds_with_valid_proxy_route() {
        assert!(NotionOAuthAdapter::new().is_ok());
    }

    #[test]
    fn notion_path_guard_allows_v1_api_and_refuses_oauth_endpoints() {
        assert!(is_notion_api_path_allowed(&Method::POST, "/v1/search"));
        assert!(is_notion_api_path_allowed(
            &Method::GET,
            "/v1/pages/page-123"
        ));
        assert!(is_notion_api_path_allowed(
            &Method::POST,
            "/v1/databases/db-123/query"
        ));
        assert!(is_notion_api_path_allowed(
            &Method::PATCH,
            "/v1/blocks/block-123/children"
        ));
        assert!(!is_notion_api_path_allowed(
            &Method::POST,
            "/v1/oauth/token"
        ));
        assert!(!is_notion_api_path_allowed(
            &Method::POST,
            "/v1/oauth/revoke"
        ));
        assert!(!is_notion_api_path_allowed(&Method::GET, "/v1/oauth"));
        assert!(!is_notion_api_path_allowed(&Method::GET, "/v1/"));
        assert!(!is_notion_api_path_allowed(&Method::GET, "/v2/pages"));
        assert!(!is_notion_api_path_allowed(
            &Method::GET,
            "/v1/../v1/oauth/token"
        ));
        for bypass in [
            "/v1/%6fauth/revoke",
            "/v1/OAuth/revoke",
            "/v1/OAUTH/token",
            "/v1/pages/%2e%2e/oauth/revoke",
            "/v1/oauth%2frevoke",
        ] {
            assert!(
                !is_notion_api_path_allowed(&Method::POST, bypass),
                "Notion must refuse {bypass}"
            );
        }
    }
}
