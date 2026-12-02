//! Pure OCI Distribution v2 token-exchange and HTTP header helpers (#5967).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use codewire_access::{RegistryBinding, RegistryTokenPlaceholder};
use http::{HeaderMap, Method};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::super::swap::CREDENTIAL_HEADERS;

/// Maximum token-endpoint JSON response body size (matching `oci/registry.rs`).
pub(crate) const MAX_REGISTRY_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
/// Maximum raw issued bearer token length accepted from an upstream token server.
const MAX_ISSUED_TOKEN_BYTES: usize = 32 * 1024;
/// Maximum length of an allowlisted `issued_at` RFC 3339 timestamp string.
const MAX_ISSUED_AT_BYTES: usize = 64;
/// Allowlisted query parameters on an OCI Distribution v2 `GET <token_endpoint>`
/// request. `offline_token` and every other parameter are refused so a guest
/// cannot request a long-lived refresh token.
const ALLOWED_TOKEN_QUERY_KEYS: [&str; 4] = ["service", "scope", "account", "client_id"];

/// Parsed upstream token JSON document containing ONLY the allowlisted fields
/// needed to construct a fresh response for the guest.
pub(crate) struct ExtractedRegistryToken {
    pub(crate) real_token: Zeroizing<Vec<u8>>,
    pub(crate) ttl_seconds: u64,
    /// Any additional secret-bearing fields (such as `refresh_token` or
    /// `id_token`) found in the upstream response, dropped from the JSON body
    /// and added to header redaction as defense in depth.
    pub(crate) extra_secrets: Vec<Zeroizing<Vec<u8>>>,
    has_token: bool,
    has_access_token: bool,
    has_expires_in: bool,
    issued_at: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TokenResponseError {
    InvalidJson,
    MissingToken,
    InvalidTokenShape,
    MismatchedTokenFields,
}

impl ExtractedRegistryToken {
    /// Parse an OCI Distribution v2 JSON token response (`{"token": "...",
    /// "access_token": "...", "expires_in": N, "issued_at": "..."}`). Refuses
    /// mismatched `token` and `access_token` values and never retains arbitrary
    /// upstream fields (such as `refresh_token` or `id_token`).
    pub(crate) fn parse(body: &[u8]) -> Result<Self, TokenResponseError> {
        let Value::Object(document) =
            serde_json::from_slice::<Value>(body).map_err(|_| TokenResponseError::InvalidJson)?
        else {
            return Err(TokenResponseError::InvalidJson);
        };
        let token_str = match document.get("token") {
            Some(Value::String(s)) if !s.is_empty() => Some(s.as_str()),
            Some(_) => return Err(TokenResponseError::InvalidTokenShape),
            None => None,
        };
        let access_token_str = match document.get("access_token") {
            Some(Value::String(s)) if !s.is_empty() => Some(s.as_str()),
            Some(_) => return Err(TokenResponseError::InvalidTokenShape),
            None => None,
        };
        let raw = match (token_str, access_token_str) {
            (Some(t), Some(a)) if t != a => return Err(TokenResponseError::MismatchedTokenFields),
            (Some(t), _) => t,
            (None, Some(a)) => a,
            (None, None) => return Err(TokenResponseError::MissingToken),
        };
        if raw.len() > MAX_ISSUED_TOKEN_BYTES
            || !raw.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        {
            return Err(TokenResponseError::InvalidTokenShape);
        }
        let (has_expires_in, expires_in) = match document.get("expires_in") {
            None | Some(Value::Null) => (false, None),
            Some(Value::Number(n)) => (
                true,
                Some(n.as_u64().ok_or(TokenResponseError::InvalidJson)?),
            ),
            Some(_) => return Err(TokenResponseError::InvalidJson),
        };
        let ttl_seconds = RegistryBinding::effective_token_ttl_seconds(expires_in);
        let issued_at = match document.get("issued_at") {
            Some(Value::String(s))
                if !s.is_empty()
                    && s.len() <= MAX_ISSUED_AT_BYTES
                    && s.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) =>
            {
                Some(s.clone())
            }
            _ => None,
        };
        let mut extra_secrets = Vec::new();
        for key in ["refresh_token", "id_token"] {
            if let Some(Value::String(val)) = document.get(key)
                && !val.is_empty()
            {
                extra_secrets.push(Zeroizing::new(val.as_bytes().to_vec()));
            }
        }
        Ok(Self {
            real_token: Zeroizing::new(raw.as_bytes().to_vec()),
            ttl_seconds,
            extra_secrets,
            has_token: token_str.is_some(),
            has_access_token: access_token_str.is_some(),
            has_expires_in,
            issued_at,
        })
    }

    /// Construct a fresh allowlisted OCI Distribution v2 JSON response
    /// containing ONLY `token` (if present), `access_token` (if present),
    /// capped `expires_in`, and bounded `issued_at` (if valid). Never forwards
    /// `refresh_token`, `id_token`, or any other upstream field.
    pub(crate) fn rewrite_body(self, placeholder: &RegistryTokenPlaceholder) -> Vec<u8> {
        let mut out = Map::new();
        if self.has_token {
            out.insert(
                "token".to_owned(),
                Value::String(placeholder.as_str().to_owned()),
            );
        }
        if self.has_access_token {
            out.insert(
                "access_token".to_owned(),
                Value::String(placeholder.as_str().to_owned()),
            );
        }
        if self.has_expires_in {
            out.insert("expires_in".to_owned(), Value::from(self.ttl_seconds));
        }
        if let Some(issued_at) = self.issued_at {
            out.insert("issued_at".to_owned(), Value::String(issued_at));
        }
        serde_json::to_vec(&Value::Object(out)).expect("serializing JSON map succeeds")
    }
}

/// Validate that a Basic-authenticated token-endpoint exchange is `GET`,
/// carries no body, and uses only allowlisted OCI Distribution v2 query
/// parameters (`service`, `scope`, `account`, `client_id`), rejecting
/// `offline_token` and every other parameter.
pub(crate) fn is_valid_token_endpoint_request(
    method: &Method,
    query: Option<&str>,
    body: &[u8],
) -> bool {
    if *method != Method::GET || !body.is_empty() {
        return false;
    }
    let Some(query) = query else {
        return true;
    };
    if query.is_empty() {
        return true;
    }
    url::form_urlencoded::parse(query.as_bytes())
        .all(|(key, _)| ALLOWED_TOKEN_QUERY_KEYS.contains(&key.as_ref()))
}

/// Whether an unauthenticated request (carrying ZERO credential headers) is a
/// standard OCI Distribution v2 probe or anonymous pull that should reach the
/// bound registry/token host so `dockerd` receives `401 WWW-Authenticate` or
/// public manifests.
pub(crate) fn is_unauthenticated_oci_probe(
    binding: &RegistryBinding,
    host: &str,
    method: &Method,
    path: &str,
) -> bool {
    (binding.allows_registry_host(host) && (path == "/v2" || path.starts_with("/v2/")))
        || (*method == Method::GET && binding.is_token_endpoint(host, path))
}

/// Whether `headers` contains any header in [`CREDENTIAL_HEADERS`].
pub(crate) fn has_any_credential_header(headers: &HeaderMap) -> bool {
    CREDENTIAL_HEADERS
        .iter()
        .any(|name| headers.contains_key(name))
}

/// Extract the raw token bytes from `Authorization: Bearer <token>` (case-insensitive
/// scheme, no whitespace inside token).
pub(crate) fn extract_bearer_token(value: &[u8]) -> Option<&[u8]> {
    let split = value.split_at_checked(7)?;
    if !split.0.eq_ignore_ascii_case(b"bearer ") {
        return None;
    }
    let token = split.1;
    if token.is_empty() || token.iter().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some(token)
}

/// Decode `Authorization: Basic <base64>` and return the password portion after
/// the first `:`.
pub(crate) fn extract_basic_password(value: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(value).ok()?;
    let (scheme, encoded) = text.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = Zeroizing::new(STANDARD.decode(encoded).ok()?);
    let colon = decoded.iter().position(|byte| *byte == b':')?;
    Some(Zeroizing::new(decoded[colon + 1..].to_vec()))
}
