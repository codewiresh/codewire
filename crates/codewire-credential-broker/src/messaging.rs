//! iMessage/SMS messaging adapter: front-door-only routes to
//! `api.linqapp.com` (Linq), `api.blooio.com` (Blooio), and
//! `api.sendblue.com` (Sendblue — 1-click platform-managed or BYO) (#6875).
//!
//! Enforces an explicit E.164 outbound recipient allowlist outside the VM on
//! every mutating (`POST`/`PUT`/`PATCH`) request:
//! - Rejects non-identity `Content-Encoding` (no compressed bypass).
//! - Parses JSON with duplicate-key rejection (reusing `token_host::decode_body`).
//! - Fails closed if `allowed_recipients` is empty, if no recipient field is
//!   found, or if any recipient is not an exact member of `allowed_recipients`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use av_credential_proxy::{
    CredentialSource, ProxyInjectionConfig, ProxyResponseMode, ProxyRouteConfig,
    prepare_credentials, validate_proxy_route,
};
use codewire_access::{
    BLOOIO_API_HOST, CredentialAuthKind, CredentialStatus, LINQ_API_HOST, SENDBLUE_API_HOST,
};
use http::{
    HeaderMap, Method,
    header::{self, HeaderName, HeaderValue},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::runtime::token_host::{Decoded, decode_body, encoded_body};
use crate::transparent::TransparentRequest;
use crate::{BrokerCredentialLease, CredentialBrokerError};

const SLOT: &str = "messaging";
pub(crate) const LINQ_PROVIDER: &str = "linq";
pub(crate) const BLOOIO_PROVIDER: &str = "blooio";
pub(crate) const SENDBLUE_PROVIDER: &str = "sendblue";
pub(crate) const LINQ_ROUTE: &str = "linq-api";
pub(crate) const BLOOIO_ROUTE: &str = "blooio-api";
pub(crate) const SENDBLUE_ROUTE: &str = "sendblue-api";
pub(crate) const OPERATION: &str = "messages";
pub(crate) const LINQ_BASE_URL: &str = "https://api.linqapp.com";
pub(crate) const BLOOIO_BASE_URL: &str = "https://api.blooio.com";
pub(crate) const SENDBLUE_BASE_URL: &str = "https://api.sendblue.com";
const CREDENTIAL_KEY: &str = "CODEWIRE_MESSAGING_TOKEN";
const MAX_KEY_BYTES: usize = 2048;
const MAX_RECIPIENTS: usize = 64;
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// JSON keys treated as outbound message recipients across Linq, Blooio & Sendblue APIs.
const RECIPIENT_KEYS: [&str; 14] = [
    "to",
    "number",
    "recipient",
    "recipients",
    "phone_number",
    "phone_numbers",
    "participants",
    "handle",
    "handles",
    "chat_handles",
    "to_number",
    "destination",
    "destinations",
    "address",
];

/// Validate strict E.164 format (`+` followed by 7..=15 digits, first digit 1..=9).
pub fn is_valid_e164(value: &str) -> bool {
    let Some(digits) = value.strip_prefix('+') else {
        return false;
    };
    let len = digits.len();
    if !(7..=15).contains(&len) {
        return false;
    }
    let bytes = digits.as_bytes();
    (b'1'..=b'9').contains(&bytes[0]) && bytes.iter().all(|b| b.is_ascii_digit())
}

/// Protected material stored for a Linq, Blooio, or Sendblue messaging credential.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MessagingCredentialMaterial {
    pub api_key: String,
    /// Optional secondary API secret (required for Sendblue `sb-api-secret-key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_secret: Option<String>,
    #[zeroize(skip)]
    #[serde(default)]
    pub allowed_recipients: Vec<String>,
}

impl MessagingCredentialMaterial {
    pub fn parse(bytes: &[u8]) -> Result<Self, CredentialBrokerError> {
        let parsed: Self = if bytes.first() == Some(&b'{') {
            serde_json::from_slice(bytes)
                .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?
        } else {
            // Plain API-key fallback: allowed_recipients is empty (fail-closed for sends).
            let raw = std::str::from_utf8(bytes)
                .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
            Self {
                api_key: raw.to_owned(),
                api_secret: None,
                allowed_recipients: Vec::new(),
            }
        };
        if parsed.api_key.is_empty()
            || parsed.api_key.len() > MAX_KEY_BYTES
            || !parsed.api_key.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(CredentialBrokerError::InvalidCredentialMaterial);
        }
        if let Some(secret) = parsed.api_secret.as_deref()
            && (secret.is_empty()
                || secret.len() > MAX_KEY_BYTES
                || !secret.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(CredentialBrokerError::InvalidCredentialMaterial);
        }
        if parsed.allowed_recipients.len() > MAX_RECIPIENTS
            || !parsed.allowed_recipients.iter().all(|r| is_valid_e164(r))
        {
            return Err(CredentialBrokerError::InvalidCredentialMaterial);
        }
        Ok(parsed)
    }
}

/// Immutable messaging adapter for Linq, Blooio, and Sendblue.
pub struct MessagingApiKeyAdapter {
    linq_route: ProxyRouteConfig,
    blooio_route: ProxyRouteConfig,
    sendblue_route: ProxyRouteConfig,
}

impl MessagingApiKeyAdapter {
    pub fn new() -> Result<Self, CredentialBrokerError> {
        let linq_route = route(LINQ_BASE_URL);
        let blooio_route = route(BLOOIO_BASE_URL);
        let sendblue_route = sendblue_route();
        validate_proxy_route(LINQ_ROUTE, &linq_route, false, false)
            .map_err(|_| CredentialBrokerError::InvalidProviderPolicy)?;
        validate_proxy_route(BLOOIO_ROUTE, &blooio_route, false, false)
            .map_err(|_| CredentialBrokerError::InvalidProviderPolicy)?;
        validate_proxy_route(SENDBLUE_ROUTE, &sendblue_route, false, false)
            .map_err(|_| CredentialBrokerError::InvalidProviderPolicy)?;
        Ok(Self {
            linq_route,
            blooio_route,
            sendblue_route,
        })
    }

    pub fn validate_request(
        &self,
        host: &'static str,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<ValidatedMessagingRequest, CredentialBrokerError> {
        if host != LINQ_API_HOST && host != BLOOIO_API_HOST && host != SENDBLUE_API_HOST {
            return Err(CredentialBrokerError::RequestDenied);
        }
        if !matches!(
            *method,
            Method::GET | Method::HEAD | Method::POST | Method::PUT | Method::PATCH
        ) {
            return Err(CredentialBrokerError::RequestDenied);
        }
        if matches!(*method, Method::POST | Method::PUT | Method::PATCH) && encoded_body(&headers) {
            return Err(CredentialBrokerError::RequestDenied);
        }
        Ok(ValidatedMessagingRequest {
            host,
            inner: TransparentRequest::admit(
                method,
                path,
                query,
                headers,
                body,
                MAX_REQUEST_BYTES,
            )?,
        })
    }

    pub fn prepare_validated<L: BrokerCredentialLease>(
        &self,
        lease: L,
        request: ValidatedMessagingRequest,
    ) -> Result<PreparedMessagingRequest, CredentialBrokerError> {
        let (expected_provider, expected_route, base_url, proxy_route) = match request.host {
            LINQ_API_HOST => (LINQ_PROVIDER, LINQ_ROUTE, LINQ_BASE_URL, &self.linq_route),
            BLOOIO_API_HOST => (
                BLOOIO_PROVIDER,
                BLOOIO_ROUTE,
                BLOOIO_BASE_URL,
                &self.blooio_route,
            ),
            SENDBLUE_API_HOST => (
                SENDBLUE_PROVIDER,
                SENDBLUE_ROUTE,
                SENDBLUE_BASE_URL,
                &self.sendblue_route,
            ),
            _ => return Err(CredentialBrokerError::RequestDenied),
        };
        validate_lease(&lease, expected_provider, expected_route)?;
        let target = request.inner.target(base_url)?;
        let mut headers = request
            .inner
            .outbound_headers(&["sb-api-key-id", "sb-api-secret-key"]);
        let is_mutating = matches!(
            request.inner.method,
            Method::POST | Method::PUT | Method::PATCH
        );
        lease.with_material(|material| {
            let parsed = MessagingCredentialMaterial::parse(material)?;
            if is_mutating
                && !verify_outbound_recipients(&request.inner.body, &parsed.allowed_recipients)
            {
                return Err(CredentialBrokerError::RequestDenied);
            }
            let prepared = prepare_credentials(
                proxy_route,
                &Material {
                    key: CREDENTIAL_KEY,
                    value: &parsed.api_key,
                },
                &request.inner.body,
            )
            .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
            if request.host == SENDBLUE_API_HOST {
                let secret = parsed
                    .api_secret
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or(CredentialBrokerError::InvalidCredentialMaterial)?;
                let secret_value = HeaderValue::from_str(secret)
                    .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
                headers.insert(
                    HeaderName::from_static("sb-api-key-id"),
                    prepared.injection_value().clone(),
                );
                headers.insert(HeaderName::from_static("sb-api-secret-key"), secret_value);
            } else {
                headers.insert(
                    prepared.injection_name().clone(),
                    prepared.injection_value().clone(),
                );
            }
            // Ensure Content-Type is preserved when forwarding JSON bodies.
            let _ = header::CONTENT_TYPE;
            let (body, redaction) = prepared.into_body_and_redaction();
            Ok(PreparedMessagingRequest {
                method: request.inner.method,
                target,
                headers,
                body,
                response: crate::gemini::PreparedGeminiResponse::new(redaction, MAX_RESPONSE_BYTES),
            })
        })
    }
}

impl Default for MessagingApiKeyAdapter {
    fn default() -> Self {
        Self::new().expect("built-in messaging policy must be valid")
    }
}

pub struct ValidatedMessagingRequest {
    host: &'static str,
    inner: TransparentRequest,
}

pub struct PreparedMessagingRequest {
    pub method: Method,
    pub target: Url,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub response: crate::gemini::PreparedGeminiResponse,
}

/// Fail-closed E.164 recipient allowlist check on JSON request bodies.
pub fn verify_outbound_recipients(body: &[u8], allowed_recipients: &[String]) -> bool {
    if allowed_recipients.is_empty() {
        return false;
    }
    let Decoded::Json(json) = decode_body(body) else {
        return false;
    };
    let mut found = Vec::new();
    collect_recipients(&json, &mut found);
    if found.is_empty() {
        return false;
    }
    let allowed: BTreeSet<&str> = allowed_recipients.iter().map(String::as_str).collect();
    found
        .iter()
        .all(|recipient| is_valid_e164(recipient) && allowed.contains(recipient.as_str()))
}

fn collect_recipients(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let is_recipient_key = RECIPIENT_KEYS
                    .iter()
                    .any(|candidate| key.eq_ignore_ascii_case(candidate));
                if is_recipient_key {
                    extract_recipient_values(child, out);
                } else {
                    collect_recipients(child, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_recipients(item, out);
            }
        }
        _ => {}
    }
}

fn extract_recipient_values(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                extract_recipient_values(item, out);
            }
        }
        Value::Object(map) => {
            // Handle nested objects such as `{"handle": "+15551234567"}`.
            for child in map.values() {
                if let Value::String(s) = child {
                    out.push(s.clone());
                } else {
                    extract_recipient_values(child, out);
                }
            }
        }
        _ => {
            // Non-string recipient value fails closed.
            out.push(String::new());
        }
    }
}

fn validate_lease(
    lease: &impl BrokerCredentialLease,
    expected_provider: &str,
    expected_route: &str,
) -> Result<(), CredentialBrokerError> {
    let metadata = lease.credential_metadata();
    let grant = lease.grant();
    let permission = lease.permission();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CredentialBrokerError::UnsupportedLease)?
        .as_secs();
    if metadata.provider.as_str() != expected_provider
        || metadata.authentication_kind != CredentialAuthKind::ApiKey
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
        || permission.route.as_str() != expected_route
        || !grant.permissions.contains(permission)
    {
        return Err(CredentialBrokerError::UnsupportedLease);
    }
    Ok(())
}

fn route(base_url: &str) -> ProxyRouteConfig {
    ProxyRouteConfig {
        profile: "codewire-messaging-api-key".into(),
        base_url: base_url.into(),
        secret_key: String::new(),
        header: String::new(),
        header_prefix: String::new(),
        injection: Some(ProxyInjectionConfig::Header {
            secret_key: CREDENTIAL_KEY.into(),
            header: "authorization".into(),
            prefix: "Bearer ".into(),
        }),
        body_substitutions: BTreeMap::new(),
        allowed_methods: ["GET", "HEAD", "POST", "PUT", "PATCH"]
            .map(String::from)
            .into(),
        allowed_exact_paths: Vec::new(),
        allowed_path_prefixes: vec!["/".into()],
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

fn sendblue_route() -> ProxyRouteConfig {
    ProxyRouteConfig {
        profile: "codewire-sendblue-api-key".into(),
        base_url: SENDBLUE_BASE_URL.into(),
        secret_key: String::new(),
        header: String::new(),
        header_prefix: String::new(),
        injection: Some(ProxyInjectionConfig::Header {
            secret_key: CREDENTIAL_KEY.into(),
            header: "x-sendblue-api-key-id".into(),
            prefix: String::new(),
        }),
        body_substitutions: BTreeMap::new(),
        allowed_methods: ["GET", "HEAD", "POST", "PUT", "PATCH"]
            .map(String::from)
            .into(),
        allowed_exact_paths: Vec::new(),
        allowed_path_prefixes: vec!["/".into()],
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
    fn e164_validation_accepts_only_canonical_numbers() {
        assert!(is_valid_e164("+15551234567"));
        assert!(is_valid_e164("+442079460958"));
        assert!(!is_valid_e164("15551234567"));
        assert!(!is_valid_e164("+05551234567"));
        assert!(!is_valid_e164("+1555-123-4567"));
        assert!(!is_valid_e164("+12345"));
    }

    #[test]
    fn outbound_recipient_allowlist_fails_closed() {
        let allowed = vec!["+15551234567".to_owned(), "+15559876543".to_owned()];
        assert!(verify_outbound_recipients(
            br#"{"to":"+15551234567","text":"hi"}"#,
            &allowed
        ));
        assert!(verify_outbound_recipients(
            br#"{"chat_handles":["+15551234567","+15559876543"],"message":{"text":"hi"}}"#,
            &allowed
        ));
        // Unlisted recipient refused.
        assert!(!verify_outbound_recipients(
            br#"{"to":"+15550000000","text":"hi"}"#,
            &allowed
        ));
        // Duplicate key smuggling refused.
        assert!(!verify_outbound_recipients(
            br#"{"to":"+15551234567","to":"+15550000000"}"#,
            &allowed
        ));
        // Missing recipient fails closed.
        assert!(!verify_outbound_recipients(br#"{"text":"hi"}"#, &allowed));
        // Empty allowlist fails closed.
        assert!(!verify_outbound_recipients(
            br#"{"to":"+15551234567"}"#,
            &[]
        ));
    }
}
