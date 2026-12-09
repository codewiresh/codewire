//! Dynamic Client Registration (RFC 7591) and Client ID Metadata Documents
//! (CIMD) validation for public PKCE OAuth 2.1 clients (e.g. MCP clients).
//!
//! Both flows intentionally permit only public PKCE-only clients
//! (`token_endpoint_auth_method = "none"`, `authorization_code` + optional
//! `refresh_token`, `response_type = "code"`). Redirect URIs are restricted to
//! `https://` or loopback `http://` (`127.0.0.1`, `localhost`, `[::1]`) with
//! no fragments or embedded credentials.

use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::error::{ErrorCode, OAuthError};
use crate::types::{ApplicationType, AuthMethod, Client, GrantType, ResponseType, Scopes};

/// Maximum number of redirect URIs accepted in a single DCR or CIMD document.
pub const MAX_REDIRECT_URIS: usize = 10;

/// Maximum length of a `client_name`.
pub const MAX_CLIENT_NAME_LEN: usize = 128;

/// Maximum length of a single redirect URI.
pub const MAX_REDIRECT_URI_LEN: usize = 2048;

/// Maximum byte size of a fetched CIMD metadata document.
pub const MAX_CIMD_DOCUMENT_BYTES: usize = 64 * 1024;

/// Raw RFC 7591 dynamic client registration request payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DynamicClientRegistrationRequest {
    /// Human-readable client name.
    pub client_name: Option<String>,
    /// Allowed redirect URIs (required, non-empty).
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    /// Requested grant types (defaults to `authorization_code` + `refresh_token`).
    pub grant_types: Option<Vec<String>>,
    /// Requested response types (defaults to `["code"]`).
    pub response_types: Option<Vec<String>>,
    /// Token endpoint authentication method (must be `"none"` or omitted).
    pub token_endpoint_auth_method: Option<String>,
    /// Optional space-delimited scope list (informational; bounded by provider policy).
    pub scope: Option<String>,
}

/// Validated public PKCE client registration ready for host persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedClientRegistration {
    /// Sanitized display name.
    pub client_name: String,
    /// Validated exact-match redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Validated grant types (subset of `authorization_code`, `refresh_token`).
    pub grant_types: Vec<GrantType>,
    /// Validated response types (`code` only).
    pub response_types: Vec<ResponseType>,
}

/// Result returned by [`crate::store::ClientRegistrar::register_public_client`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredClient {
    /// Assigned `client_id`.
    pub client_id: String,
    /// Display name.
    pub client_name: String,
    /// Registered redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Registered grant types.
    pub grant_types: Vec<GrantType>,
    /// Registered response types.
    pub response_types: Vec<ResponseType>,
    /// Unix timestamp (seconds) when the `client_id` was issued.
    pub client_id_issued_at: i64,
}

/// RFC 7591 dynamic client registration response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicClientRegistrationResponse {
    /// Assigned `client_id`.
    pub client_id: String,
    /// Display name.
    pub client_name: String,
    /// Registered redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Registered grant types.
    pub grant_types: Vec<String>,
    /// Registered response types.
    pub response_types: Vec<String>,
    /// Always `"none"` for public PKCE clients.
    pub token_endpoint_auth_method: String,
    /// Unix timestamp (seconds) when `client_id` was issued.
    pub client_id_issued_at: i64,
}

impl From<RegisteredClient> for DynamicClientRegistrationResponse {
    fn from(r: RegisteredClient) -> Self {
        Self {
            client_id: r.client_id,
            client_name: r.client_name,
            redirect_uris: r.redirect_uris,
            grant_types: r
                .grant_types
                .into_iter()
                .map(|g| match g {
                    GrantType::AuthorizationCode => "authorization_code".into(),
                    GrantType::RefreshToken => "refresh_token".into(),
                    GrantType::DeviceCode => "urn:ietf:params:oauth:grant-type:device_code".into(),
                    GrantType::TokenExchange => {
                        "urn:ietf:params:oauth:grant-type:token-exchange".into()
                    }
                })
                .collect(),
            response_types: r
                .response_types
                .into_iter()
                .map(|ResponseType::Code| "code".into())
                .collect(),
            token_endpoint_auth_method: "none".into(),
            client_id_issued_at: r.client_id_issued_at,
        }
    }
}

/// Raw JSON shape of a Client ID Metadata Document (CIMD).
#[derive(Debug, Clone, Deserialize)]
pub struct CimdDocument {
    /// Must exactly match the HTTPS URL used as `client_id`.
    pub client_id: String,
    /// Optional display name.
    pub client_name: Option<String>,
    /// Allowed redirect URIs.
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    /// Optional grant types.
    pub grant_types: Option<Vec<String>>,
    /// Optional response types.
    pub response_types: Option<Vec<String>>,
    /// Must be `"none"` or omitted.
    pub token_endpoint_auth_method: Option<String>,
}

/// Validate a redirect URI for a public OAuth 2.1 client.
///
/// Permits `https://` URIs (excluding private/link-local IPs unless loopback)
/// and loopback `http://` URIs (`localhost`, `127.0.0.1`, `[::1]`). Rejects
/// fragments, userinfo, and overly long URIs.
pub fn validate_redirect_uri(raw: &str) -> Result<(), OAuthError> {
    if raw.is_empty() || raw.len() > MAX_REDIRECT_URI_LEN {
        return Err(OAuthError::new(
            ErrorCode::InvalidRedirectUri,
            "redirect_uri must be non-empty and under 2048 bytes",
        ));
    }
    let parsed = Url::parse(raw).map_err(|_| {
        OAuthError::new(
            ErrorCode::InvalidRedirectUri,
            "redirect_uri is not a valid URL",
        )
    })?;
    if parsed.fragment().is_some() {
        return Err(OAuthError::new(
            ErrorCode::InvalidRedirectUri,
            "redirect_uri must not contain a fragment",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OAuthError::new(
            ErrorCode::InvalidRedirectUri,
            "redirect_uri must not contain userinfo",
        ));
    }
    match parsed.scheme() {
        "https" => {
            if parsed.host_str().is_none() {
                return Err(OAuthError::new(
                    ErrorCode::InvalidRedirectUri,
                    "https redirect_uri requires a host",
                ));
            }
            Ok(())
        }
        "http" => {
            let is_loopback = match parsed.host() {
                Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                Some(Host::Ipv4(ip)) => ip.is_loopback(),
                Some(Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            if is_loopback {
                Ok(())
            } else {
                Err(OAuthError::new(
                    ErrorCode::InvalidRedirectUri,
                    "http redirect_uri is only allowed for loopback addresses",
                ))
            }
        }
        _ => Err(OAuthError::new(
            ErrorCode::InvalidRedirectUri,
            "redirect_uri must use https or loopback http",
        )),
    }
}

/// Validate a dynamic client registration payload for a public PKCE client.
pub fn validate_public_registration(
    req: &DynamicClientRegistrationRequest,
) -> Result<ValidatedClientRegistration, OAuthError> {
    if let Some(method) = req.token_endpoint_auth_method.as_deref()
        && method != "none"
    {
        return Err(OAuthError::new(
            ErrorCode::InvalidClientMetadata,
            "only public PKCE clients (token_endpoint_auth_method=none) are supported",
        ));
    }

    if req.redirect_uris.is_empty() || req.redirect_uris.len() > MAX_REDIRECT_URIS {
        return Err(OAuthError::new(
            ErrorCode::InvalidRedirectUri,
            "redirect_uris must contain between 1 and 10 URIs",
        ));
    }
    for uri in &req.redirect_uris {
        validate_redirect_uri(uri)?;
    }

    let grant_types = match &req.grant_types {
        None => vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
        Some(raw) if raw.is_empty() => {
            return Err(OAuthError::new(
                ErrorCode::InvalidClientMetadata,
                "grant_types must not be empty",
            ));
        }
        Some(raw) => {
            let mut out = Vec::with_capacity(raw.len());
            for g in raw {
                match g.as_str() {
                    "authorization_code" => out.push(GrantType::AuthorizationCode),
                    "refresh_token" => out.push(GrantType::RefreshToken),
                    _ => {
                        return Err(OAuthError::new(
                            ErrorCode::InvalidClientMetadata,
                            format!("unsupported grant_type for dynamic registration: {g}"),
                        ));
                    }
                }
            }
            if !out.contains(&GrantType::AuthorizationCode) {
                return Err(OAuthError::new(
                    ErrorCode::InvalidClientMetadata,
                    "grant_types must include authorization_code",
                ));
            }
            out
        }
    };

    let response_types = match &req.response_types {
        None => vec![ResponseType::Code],
        Some(raw) if raw.len() == 1 && raw[0] == "code" => vec![ResponseType::Code],
        Some(_) => {
            return Err(OAuthError::new(
                ErrorCode::InvalidClientMetadata,
                "only response_types=[\"code\"] is supported",
            ));
        }
    };

    let client_name = req
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("MCP Client");
    if client_name.len() > MAX_CLIENT_NAME_LEN {
        return Err(OAuthError::new(
            ErrorCode::InvalidClientMetadata,
            "client_name must be 128 bytes or fewer",
        ));
    }

    Ok(ValidatedClientRegistration {
        client_name: client_name.to_string(),
        redirect_uris: req.redirect_uris.clone(),
        grant_types,
        response_types,
    })
}

/// Validate that `client_id` is a well-formed HTTPS Client ID Metadata
/// Document URL (not a plain static ID, no userinfo/fragment, non-root path,
/// and not an IP literal).
///
/// The caller must still verify that resolved DNS addresses are globally
/// routable before issuing an outbound HTTP request (SSRF protection).
pub fn validate_cimd_client_id_url(client_id: &str) -> Result<Url, OAuthError> {
    if client_id.len() > MAX_REDIRECT_URI_LEN {
        return Err(OAuthError::invalid_client("client_id URL too long"));
    }
    let parsed = Url::parse(client_id)
        .map_err(|_| OAuthError::invalid_client("client_id is not a valid URL"))?;
    if parsed.scheme() != "https" {
        return Err(OAuthError::invalid_client(
            "CIMD client_id must use the https scheme",
        ));
    }
    if let Some(port) = parsed.port()
        && port != 443
    {
        return Err(OAuthError::invalid_client(
            "CIMD client_id must use standard HTTPS port 443",
        ));
    }
    if parsed.fragment().is_some() || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OAuthError::invalid_client(
            "CIMD client_id must not contain fragments or userinfo",
        ));
    }
    if parsed.path().is_empty() || parsed.path() == "/" {
        return Err(OAuthError::invalid_client(
            "CIMD client_id must contain a non-root path",
        ));
    }
    match parsed.host() {
        Some(Host::Domain(domain)) => {
            let lower = domain.to_ascii_lowercase();
            if lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
                || !lower.contains('.')
            {
                return Err(OAuthError::invalid_client(
                    "CIMD client_id host is not a public domain",
                ));
            }
        }
        _ => {
            return Err(OAuthError::invalid_client(
                "CIMD client_id must use a public domain name",
            ));
        }
    }
    Ok(parsed)
}

/// Parse and validate a fetched CIMD JSON document against its `client_id` URL,
/// returning a public PKCE [`Client`] bounded to `allowed_scopes`.
pub fn parse_cimd_document(
    client_id: &str,
    body: &[u8],
    allowed_scopes: Vec<String>,
) -> Result<Client, OAuthError> {
    if body.len() > MAX_CIMD_DOCUMENT_BYTES {
        return Err(OAuthError::new(
            ErrorCode::InvalidClientMetadata,
            "client metadata document exceeds maximum size",
        ));
    }
    let doc: CimdDocument = serde_json::from_slice(body).map_err(|_| {
        OAuthError::new(
            ErrorCode::InvalidClientMetadata,
            "client metadata document is not valid JSON",
        )
    })?;
    if doc.client_id != client_id {
        return Err(OAuthError::new(
            ErrorCode::InvalidClientMetadata,
            "client metadata document client_id does not match URL",
        ));
    }
    let validated = validate_public_registration(&DynamicClientRegistrationRequest {
        client_name: doc.client_name,
        redirect_uris: doc.redirect_uris,
        grant_types: doc.grant_types,
        response_types: doc.response_types,
        token_endpoint_auth_method: doc.token_endpoint_auth_method,
        scope: None,
    })?;
    Ok(Client {
        id: client_id.to_string(),
        name: validated.client_name,
        application_type: ApplicationType::Native,
        auth_method: AuthMethod::None,
        redirect_uris: validated.redirect_uris,
        post_logout_redirect_uris: Vec::new(),
        grant_types: validated.grant_types,
        response_types: validated.response_types,
        scopes: Scopes(allowed_scopes),
        skip_consent: false,
        access_token_lifetime_secs: 3600,
        id_token_lifetime_secs: 3600,
        refresh_token_lifetime_secs: Some(30 * 24 * 3600),
        clock_skew_secs: 0,
        disabled: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_https_and_loopback_http_redirects() {
        assert!(validate_redirect_uri("https://claude.ai/api/mcp/auth_callback").is_ok());
        assert!(validate_redirect_uri("http://127.0.0.1:41234/callback").is_ok());
        assert!(validate_redirect_uri("http://localhost:8080/cb").is_ok());
        assert!(validate_redirect_uri("http://[::1]:9000/cb").is_ok());
    }

    #[test]
    fn rejects_insecure_or_malformed_redirects() {
        assert!(validate_redirect_uri("http://example.com/cb").is_err());
        assert!(validate_redirect_uri("https://example.com/cb#frag").is_err());
        assert!(validate_redirect_uri("https://user:pass@example.com/cb").is_err());
        assert!(validate_redirect_uri("javascript:alert(1)").is_err());
    }

    #[test]
    fn rejects_confidential_dcr_clients() {
        let req = DynamicClientRegistrationRequest {
            client_name: Some("Test".into()),
            redirect_uris: vec!["http://127.0.0.1:8080/cb".into()],
            token_endpoint_auth_method: Some("client_secret_basic".into()),
            ..Default::default()
        };
        let err = validate_public_registration(&req).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidClientMetadata);
    }

    #[test]
    fn validates_cimd_urls_and_documents() {
        assert!(validate_cimd_client_id_url("https://app.example.com/oauth/client.json").is_ok());
        assert!(
            validate_cimd_client_id_url("https://app.example.com:443/oauth/client.json").is_ok()
        );
        assert!(
            validate_cimd_client_id_url("https://app.example.com:8443/oauth/client.json").is_err()
        );
        assert!(validate_cimd_client_id_url("https://127.0.0.1/client.json").is_err());
        assert!(validate_cimd_client_id_url("https://localhost/client.json").is_err());
        assert!(validate_cimd_client_id_url("https://app.example.com/").is_err());
        assert!(validate_cimd_client_id_url("http://app.example.com/client.json").is_err());

        let doc = serde_json::json!({
            "client_id": "https://app.example.com/oauth/client.json",
            "client_name": "Example Agent",
            "redirect_uris": ["http://127.0.0.1:4567/callback"],
            "token_endpoint_auth_method": "none"
        });
        let client = parse_cimd_document(
            "https://app.example.com/oauth/client.json",
            doc.to_string().as_bytes(),
            vec!["openid".into(), "codewire.api".into()],
        )
        .expect("valid cimd document");
        assert!(client.is_public());
        assert_eq!(client.name, "Example Agent");
    }
}
