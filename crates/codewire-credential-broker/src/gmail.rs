//! Gmail & Calendar API adapter: a front-door-only route to
//! `gmail.googleapis.com` and (when Calendar is enabled) `www.googleapis.com`
//! (#6875).
//!
//! Enforces the credential's access mode outside the VM before leasing or
//! injecting the real OAuth bearer token:
//! - `read_draft` (default): allows `GET`/`HEAD` on `/gmail/v1/users/...` and
//!   `POST`/`PUT`/`PATCH` on `/gmail/v1/users/{user}/drafts` (and
//!   `/drafts/{id}` where `{id} != "send"`). Refuses `messages/send`,
//!   `drafts/send`, `messages/import`, `messages/insert`, and all `DELETE`s.
//! - `read_draft_send`: additionally allows `POST` on
//!   `/gmail/v1/users/{user}/messages/send` and `/drafts/send`, while still
//!   refusing `DELETE`, `batchDelete`, `import`, and `insert`.
//! - On `www.googleapis.com`: permitted only when `calendar_enabled` is true
//!   and only for `GET`/`HEAD`/`POST`/`PUT`/`PATCH` under `/calendar/v3/`.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use av_credential_proxy::{
    CredentialSource, ProxyInjectionConfig, ProxyResponseMode, ProxyRouteConfig,
    prepare_credentials, validate_proxy_route,
};
use codewire_access::{
    CredentialAuthKind, CredentialStatus, GMAIL_API_HOST, GMAIL_CALENDAR_HOST,
    GOOGLE_DOCS_API_HOST, GOOGLE_SHEETS_API_HOST,
};
use http::{HeaderMap, Method};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::transparent::TransparentRequest;
use crate::{BrokerCredentialLease, CredentialBrokerError};

const PROVIDER: &str = "gmail";
const SLOT: &str = "gmail";
pub(crate) const ROUTE: &str = "gmail-api";
pub(crate) const OPERATION: &str = "api";
const GMAIL_BASE_URL: &str = "https://gmail.googleapis.com";
const CALENDAR_BASE_URL: &str = "https://www.googleapis.com";
const DOCS_BASE_URL: &str = "https://docs.googleapis.com";
const SHEETS_BASE_URL: &str = "https://sheets.googleapis.com";
const CREDENTIAL_KEY: &str = "CODEWIRE_GMAIL_TOKEN";
const MAX_TOKEN_BYTES: usize = 4096;
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Front-door access policy for a Gmail OAuth credential.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GmailAccessMode {
    /// Read messages/threads and create/update drafts; refuse sending and deleting.
    #[default]
    ReadDraft,
    /// Read, draft, and send messages; still refuse deleting.
    ReadDraftSend,
}

impl GmailAccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadDraft => "read_draft",
            Self::ReadDraftSend => "read_draft_send",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "read_draft" => Some(Self::ReadDraft),
            "read_draft_send" => Some(Self::ReadDraftSend),
            _ => None,
        }
    }
}

/// Protected material stored for a Gmail OAuth credential.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct GmailOAuthTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at_unix: u64,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_email: Option<String>,
    #[zeroize(skip)]
    #[serde(default)]
    pub access_mode: GmailAccessMode,
    #[zeroize(skip)]
    #[serde(default)]
    pub calendar_enabled: bool,
    #[zeroize(skip)]
    #[serde(default)]
    pub drive_enabled: bool,
}

impl GmailOAuthTokens {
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

/// Immutable Gmail & Calendar front-door adapter.
pub struct GmailOAuthAdapter {
    route: ProxyRouteConfig,
}

impl GmailOAuthAdapter {
    pub fn new() -> Result<Self, CredentialBrokerError> {
        let route = route();
        validate_proxy_route(ROUTE, &route, false, false)
            .map_err(|_| CredentialBrokerError::InvalidProviderPolicy)?;
        Ok(Self { route })
    }

    /// Validate HTTP shape before requesting a lease.
    pub fn validate_request(
        &self,
        host: &'static str,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<ValidatedGmailRequest, CredentialBrokerError> {
        if host != GMAIL_API_HOST
            && host != GMAIL_CALENDAR_HOST
            && host != GOOGLE_DOCS_API_HOST
            && host != GOOGLE_SHEETS_API_HOST
        {
            return Err(CredentialBrokerError::RequestDenied);
        }
        // Reject methods/paths that are forbidden under every access mode
        // before leasing any credential material.
        if !is_path_ever_admitted(host, method, path) {
            return Err(CredentialBrokerError::RequestDenied);
        }
        Ok(ValidatedGmailRequest {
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

    /// Consume one exact lease, enforce the credential's `access_mode` and
    /// `calendar_enabled` policy, and inject `Authorization: Bearer <token>`.
    pub fn prepare_validated<L: BrokerCredentialLease>(
        &self,
        lease: L,
        request: ValidatedGmailRequest,
    ) -> Result<PreparedGmailRequest, CredentialBrokerError> {
        validate_lease(&lease)?;
        let base_url = match request.host {
            GMAIL_API_HOST => GMAIL_BASE_URL,
            GMAIL_CALENDAR_HOST => CALENDAR_BASE_URL,
            GOOGLE_DOCS_API_HOST => DOCS_BASE_URL,
            GOOGLE_SHEETS_API_HOST => SHEETS_BASE_URL,
            _ => return Err(CredentialBrokerError::RequestDenied),
        };
        let target = request.inner.target(base_url)?;
        let mut headers = request.inner.outbound_headers(&[]);
        lease.with_material(|material| {
            let tokens = GmailOAuthTokens::parse(material)?;
            if !is_policy_allowed(
                request.host,
                &request.inner.method,
                &request.inner.path,
                tokens.access_mode,
                tokens.calendar_enabled,
                tokens.drive_enabled,
            ) {
                return Err(CredentialBrokerError::RequestDenied);
            }
            let prepared = prepare_credentials(
                &self.route,
                &Material {
                    key: CREDENTIAL_KEY,
                    value: &tokens.access_token,
                },
                &request.inner.body,
            )
            .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
            headers.insert(
                prepared.injection_name().clone(),
                prepared.injection_value().clone(),
            );
            let (body, redaction) = prepared.into_body_and_redaction();
            Ok(PreparedGmailRequest {
                method: request.inner.method,
                target,
                headers,
                body,
                response: crate::gemini::PreparedGeminiResponse::new(redaction, MAX_RESPONSE_BYTES),
            })
        })
    }
}

impl Default for GmailOAuthAdapter {
    fn default() -> Self {
        Self::new().expect("built-in Gmail policy must be valid")
    }
}

/// Credential-free validated request for Gmail/Calendar.
pub struct ValidatedGmailRequest {
    host: &'static str,
    inner: TransparentRequest,
}

pub struct PreparedGmailRequest {
    pub method: Method,
    pub target: Url,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub response: crate::gemini::PreparedGeminiResponse,
}

/// Whether `(host, method, path)` is permitted under at least one Google
/// Workspace policy (used before leasing material).
pub fn is_path_ever_admitted(host: &str, method: &Method, path: &str) -> bool {
    is_policy_allowed(
        host,
        method,
        path,
        GmailAccessMode::ReadDraftSend,
        true,
        true,
    )
}

/// Enforce Gmail, Calendar, Drive, Docs, and Sheets front-door policy for the
/// credential's settings.
pub fn is_policy_allowed(
    host: &str,
    method: &Method,
    path: &str,
    access_mode: GmailAccessMode,
    calendar_enabled: bool,
    drive_enabled: bool,
) -> bool {
    let Some(without_leading_slash) = path.strip_prefix('/') else {
        return false;
    };
    let Some(decoded_segments) =
        crate::transparent::decode_policy_path_segments(without_leading_slash)
    else {
        return false;
    };
    let lower_segments: Vec<String> = decoded_segments
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let lower_refs: Vec<&str> = lower_segments.iter().map(String::as_str).collect();

    if host == GMAIL_CALENDAR_HOST {
        if matches!(lower_refs.as_slice(), ["calendar", "v3", ..]) {
            if !calendar_enabled {
                return false;
            }
            return matches!(
                *method,
                Method::GET | Method::HEAD | Method::POST | Method::PUT | Method::PATCH
            );
        }
        if matches!(
            lower_refs.as_slice(),
            ["drive", "v3", ..] | ["upload", "drive", "v3", ..]
        ) {
            if !drive_enabled {
                return false;
            }
            return matches!(
                *method,
                Method::GET | Method::HEAD | Method::POST | Method::PUT | Method::PATCH
            );
        }
        return false;
    }
    if host == GOOGLE_DOCS_API_HOST {
        return drive_enabled
            && matches!(lower_refs.as_slice(), ["v1", "documents", ..])
            && matches!(
                *method,
                Method::GET | Method::HEAD | Method::POST | Method::PUT | Method::PATCH
            );
    }
    if host == GOOGLE_SHEETS_API_HOST {
        return drive_enabled
            && matches!(lower_refs.as_slice(), ["v4", "spreadsheets", ..])
            && matches!(
                *method,
                Method::GET | Method::HEAD | Method::POST | Method::PUT | Method::PATCH
            );
    }
    if host != GMAIL_API_HOST {
        return false;
    }
    // Need `/gmail/v1/users/{user}/{resource}...` with at least one resource segment.
    let ["gmail", "v1", "users", _user, tail @ ..] = lower_refs.as_slice() else {
        return false;
    };
    if tail.is_empty() {
        return false;
    }
    // Never allow DELETE or destructive/import message endpoints.
    if *method == Method::DELETE {
        return false;
    }
    if matches!(
        tail,
        ["messages", "batchdelete" | "import" | "insert"]
            | ["messages", _, "trash"]
            | ["threads", _, "trash"]
    ) {
        return false;
    }
    if matches!(*method, Method::GET | Method::HEAD) {
        return true;
    }
    // Draft creation and updates are allowed in both ReadDraft and ReadDraftSend.
    if matches!(*method, Method::POST | Method::PUT | Method::PATCH) {
        match tail {
            ["drafts"] => return true,
            ["drafts", id] if *id != "send" => return true,
            ["messages", "send"] | ["drafts", "send"] if *method == Method::POST => {
                return access_mode == GmailAccessMode::ReadDraftSend;
            }
            _ => return false,
        }
    }
    false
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
        profile: "codewire-gmail-oauth".into(),
        base_url: GMAIL_BASE_URL.into(),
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
    fn read_draft_allows_reads_and_drafts_but_refuses_send_and_delete() {
        assert!(is_policy_allowed(
            GMAIL_API_HOST,
            &Method::GET,
            "/gmail/v1/users/me/messages",
            GmailAccessMode::ReadDraft,
            false,
            false
        ));
        assert!(is_policy_allowed(
            GMAIL_API_HOST,
            &Method::POST,
            "/gmail/v1/users/me/drafts",
            GmailAccessMode::ReadDraft,
            false,
            false
        ));
        assert!(is_policy_allowed(
            GMAIL_API_HOST,
            &Method::PUT,
            "/gmail/v1/users/me/drafts/r123",
            GmailAccessMode::ReadDraft,
            false,
            false
        ));
        assert!(!is_policy_allowed(
            GMAIL_API_HOST,
            &Method::POST,
            "/gmail/v1/users/me/messages/send",
            GmailAccessMode::ReadDraft,
            false,
            false
        ));
        assert!(!is_policy_allowed(
            GMAIL_API_HOST,
            &Method::POST,
            "/gmail/v1/users/me/drafts/send",
            GmailAccessMode::ReadDraft,
            false,
            false
        ));
        assert!(!is_policy_allowed(
            GMAIL_API_HOST,
            &Method::DELETE,
            "/gmail/v1/users/me/messages/123",
            GmailAccessMode::ReadDraft,
            false,
            false
        ));
    }

    #[test]
    fn read_draft_send_allows_send_and_still_refuses_delete() {
        assert!(is_policy_allowed(
            GMAIL_API_HOST,
            &Method::POST,
            "/gmail/v1/users/me/messages/send",
            GmailAccessMode::ReadDraftSend,
            false,
            false
        ));
        assert!(is_policy_allowed(
            GMAIL_API_HOST,
            &Method::POST,
            "/gmail/v1/users/me/drafts/send",
            GmailAccessMode::ReadDraftSend,
            false,
            false
        ));
        assert!(!is_policy_allowed(
            GMAIL_API_HOST,
            &Method::DELETE,
            "/gmail/v1/users/me/messages/123",
            GmailAccessMode::ReadDraftSend,
            false,
            false
        ));
    }

    #[test]
    fn calendar_and_drive_hosts_require_opt_in_and_exact_prefixes() {
        assert!(!is_policy_allowed(
            GMAIL_CALENDAR_HOST,
            &Method::GET,
            "/calendar/v3/calendars/primary/events",
            GmailAccessMode::ReadDraft,
            false,
            false
        ));
        assert!(is_policy_allowed(
            GMAIL_CALENDAR_HOST,
            &Method::GET,
            "/calendar/v3/calendars/primary/events",
            GmailAccessMode::ReadDraft,
            true,
            false
        ));
        assert!(!is_policy_allowed(
            GMAIL_CALENDAR_HOST,
            &Method::GET,
            "/drive/v3/files",
            GmailAccessMode::ReadDraft,
            true,
            false
        ));
        assert!(is_policy_allowed(
            GMAIL_CALENDAR_HOST,
            &Method::GET,
            "/drive/v3/files",
            GmailAccessMode::ReadDraft,
            false,
            true
        ));
        assert!(!is_policy_allowed(
            GOOGLE_DOCS_API_HOST,
            &Method::GET,
            "/v1/documents/doc-123",
            GmailAccessMode::ReadDraft,
            false,
            false
        ));
        assert!(is_policy_allowed(
            GOOGLE_DOCS_API_HOST,
            &Method::POST,
            "/v1/documents/doc-123:batchUpdate",
            GmailAccessMode::ReadDraft,
            false,
            true
        ));
        assert!(is_policy_allowed(
            GOOGLE_SHEETS_API_HOST,
            &Method::GET,
            "/v4/spreadsheets/sheet-123/values/A1:B2",
            GmailAccessMode::ReadDraft,
            false,
            true
        ));
        assert!(!is_policy_allowed(
            GOOGLE_SHEETS_API_HOST,
            &Method::DELETE,
            "/v4/spreadsheets/sheet-123",
            GmailAccessMode::ReadDraft,
            false,
            true
        ));
        assert!(!is_policy_allowed(
            GMAIL_CALENDAR_HOST,
            &Method::GET,
            "/oauth2/v2/userinfo",
            GmailAccessMode::ReadDraft,
            true,
            true
        ));
    }

    #[test]
    fn gmail_refuses_percent_encoded_and_case_bypass_attempts() {
        for blocked in [
            "/gmail/v1/users/me/drafts/%73end",
            "/gmail/v1/users/me/drafts/SEND",
            "/gmail/v1/users/me/drafts/id%2fsend",
            "/gmail/v1/users/me/drafts/%2e%2e/messages/send",
            "/gmail/v1/users/me/messages/%62atchDelete",
            "/gmail/v1/users/me/messages/BATCHDELETE",
            "/gmail/v1/users/me/messages/%69mport",
            "/gmail/v1/users/me/messages/%69nsert",
            "/gmail/v1/users/me/messages/123/%74rash",
            "/gmail/v1/users/me/threads/123/TRASH",
        ] {
            assert!(
                !is_policy_allowed(
                    GMAIL_API_HOST,
                    &Method::POST,
                    blocked,
                    GmailAccessMode::ReadDraft,
                    false,
                    false
                ),
                "ReadDraft must refuse {blocked}"
            );
        }
        // Legitimate percent-encoded Calendar email IDs and Sheets A1 ranges remain allowed.
        assert!(is_policy_allowed(
            GMAIL_CALENDAR_HOST,
            &Method::GET,
            "/calendar/v3/calendars/user%40example.com/events",
            GmailAccessMode::ReadDraft,
            true,
            false
        ));
        assert!(is_policy_allowed(
            GOOGLE_SHEETS_API_HOST,
            &Method::GET,
            "/v4/spreadsheets/sheet-123/values/Sheet%201!A1:B2",
            GmailAccessMode::ReadDraft,
            false,
            true
        ));
    }

    #[test]
    fn google_workspace_strips_http_method_override_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-http-method-override",
            http::HeaderValue::from_static("DELETE"),
        );
        headers.insert(
            "x-method-override",
            http::HeaderValue::from_static("DELETE"),
        );
        headers.insert("x-http-method", http::HeaderValue::from_static("DELETE"));
        headers.insert("x-custom", http::HeaderValue::from_static("keep"));
        let req = TransparentRequest::admit(
            &Method::POST,
            "/gmail/v1/users/me/drafts/d1",
            None,
            headers,
            Vec::new(),
            1024,
        )
        .unwrap();
        let outbound = req.outbound_headers(&[]);
        assert!(!outbound.contains_key("x-http-method-override"));
        assert!(!outbound.contains_key("x-method-override"));
        assert!(!outbound.contains_key("x-http-method"));
        assert_eq!(outbound.get("x-custom").unwrap(), "keep");
    }
}
