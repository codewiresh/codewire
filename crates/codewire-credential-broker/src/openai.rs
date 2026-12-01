use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use av_credential_proxy::{
    CredentialSource, ProxyInjectionConfig, ProxyResponseMode, ProxyRouteConfig, RedactionSet,
    StreamingRedactor, prepare_credentials, validate_proxy_route,
};
use codewire_access::{CapabilitySlot, CredentialAuthKind, CredentialStatus};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use url::Url;

use crate::codex_oauth::CodexOAuthCredential;
use crate::transparent::TransparentRequest;
use crate::{BrokerCredentialLease, CredentialBrokerError};

const ROUTE_NAME: &str = "openai-api";
const OPERATION_NAME: &str = "responses";
const PROVIDER_NAME: &str = "openai";
const CREDENTIAL_KEY: &str = "OPENAI_API_KEY";
const CODEX_OAUTH_ACCESS_TOKEN_KEY: &str = "CODEX_OAUTH_ACCESS_TOKEN";
const OPENAI_API_BASE_URL: &str = "https://api.openai.com/v1";
const CHATGPT_CODEX_BASE_URL: &str = "https://chatgpt.com/backend-api/codex";
/// A front-door request's path is the whole path it was sent to (#3999).
const CHATGPT_ORIGIN: &str = "https://chatgpt.com";
const MAX_OPENAI_API_KEY_BYTES: usize = 1024;
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_RESPONSE_BYTES: usize = 256 * 1024 * 1024;

/// Headers the Codex OAuth form derives from its credential; a guest value is
/// never forwarded.
const CREDENTIAL_DERIVED_HEADERS: &[&str] = &["chatgpt-account-id", "x-openai-fedramp"];

/// Immutable OpenAI API-key policy: a transparent route to the OpenAI API
/// (#2536). Any CRUD request under the managed base reaches
/// `https://api.openai.com/v1` unchanged except for its credential.
pub struct OpenAiApiKeyAdapter {
    route: ProxyRouteConfig,
}

impl OpenAiApiKeyAdapter {
    /// Build and validate the compiled OpenAI route before accepting requests.
    pub fn new() -> Result<Self, CredentialBrokerError> {
        let route = openai_responses_route();
        validate_proxy_route(ROUTE_NAME, &route, false, false)
            .map_err(|_| CredentialBrokerError::InvalidProviderPolicy)?;
        Ok(Self { route })
    }

    /// Prepare exactly one credential-bearing upstream request. `path` is
    /// relative to the provider base, for example `/responses`.
    pub fn prepare<L: BrokerCredentialLease>(
        &self,
        lease: L,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<PreparedOpenAiRequest, CredentialBrokerError> {
        let request = self.validate_request(method, path, query, headers.clone(), body.to_vec())?;
        self.prepare_validated(lease, request)
    }

    /// Validate every guest-controlled field before asking a placement for a
    /// credential lease or reading protected storage.
    pub fn validate_request(
        &self,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<ValidatedOpenAiRequest, CredentialBrokerError> {
        Ok(ValidatedOpenAiRequest {
            request: TransparentRequest::admit(
                method,
                path,
                query,
                headers,
                body,
                MAX_REQUEST_BYTES,
            )?,
            chatgpt_base: ChatGptBase::Codex,
            pinned: None,
        })
    }

    /// Consume one already validated request and one exact authority lease.
    /// Protected material is borrowed only inside this method.
    pub fn prepare_validated<L: BrokerCredentialLease>(
        &self,
        lease: L,
        request: ValidatedOpenAiRequest,
    ) -> Result<PreparedOpenAiRequest, CredentialBrokerError> {
        validate_lease(&lease)?;
        let ValidatedOpenAiRequest {
            request,
            chatgpt_base,
            ..
        } = request;
        // A path on chatgpt.com never reaches the API with a key.
        if chatgpt_base != ChatGptBase::Codex {
            return Err(CredentialBrokerError::RequestDenied);
        }
        let target = request.target(OPENAI_API_BASE_URL)?;
        let mut headers = request.outbound_headers(CREDENTIAL_DERIVED_HEADERS);
        lease.with_material(|material| {
            if !valid_openai_api_key(material) {
                return Err(CredentialBrokerError::InvalidCredentialMaterial);
            }
            let material = std::str::from_utf8(material)
                .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
            let source = OpenAiApiKey { material };
            let prepared = prepare_credentials(&self.route, &source, &request.body)
                .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
            headers.insert(
                prepared.injection_name().clone(),
                prepared.injection_value().clone(),
            );
            let (body, redaction) = prepared.into_body_and_redaction();
            Ok(PreparedOpenAiRequest {
                method: request.method,
                target,
                headers,
                body,
                pinned: None,
                response: PreparedOpenAiResponse::transparent(
                    redaction,
                    self.route.max_response_bytes,
                ),
            })
        })
    }
}

/// Immutable ChatGPT-backed Codex OAuth route used by the broker process.
///
/// The guest remains credential-free. Only the isolated broker parses the
/// protected OAuth bundle and constructs provider authorization headers.
pub(crate) struct OpenAiChatGptOAuthAdapter {
    route: ProxyRouteConfig,
}

impl OpenAiChatGptOAuthAdapter {
    pub(crate) fn new() -> Result<Self, CredentialBrokerError> {
        let route = chatgpt_codex_responses_route();
        validate_proxy_route(ROUTE_NAME, &route, false, false)
            .map_err(|_| CredentialBrokerError::InvalidProviderPolicy)?;
        Ok(Self { route })
    }

    /// Validate the authority lease before protected material is parsed.
    pub(crate) fn credential_from_lease<L: BrokerCredentialLease>(
        &self,
        lease: L,
    ) -> Result<CodexOAuthCredential, CredentialBrokerError> {
        validate_oauth_lease(&lease, OPERATION_NAME, ROUTE_NAME)?;
        lease.with_material(|material| {
            CodexOAuthCredential::parse(material)
                .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)
        })
    }

    /// Parse the selected login for sealed delivery, a listed direct
    /// delivery exception. The lease must carry the dedicated Codex login
    /// permission; a proxied Responses lease never qualifies, nor the reverse.
    pub(crate) fn login_credential_from_lease<L: BrokerCredentialLease>(
        &self,
        lease: L,
    ) -> Result<CodexOAuthCredential, CredentialBrokerError> {
        validate_oauth_lease(
            &lease,
            codewire_access::CODEX_LOGIN_OPERATION,
            codewire_access::CODEX_LOGIN_ROUTE,
        )?;
        lease.with_material(|material| {
            CodexOAuthCredential::parse(material)
                .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)
        })
    }

    /// Admit a front-door request to `chatgpt.com`: its path is the whole
    /// path it was sent to, and must be one the pinned Codex sends its
    /// credential to (#3999). The path checked is the path sent: one that
    /// resolving dot segments (`%2e%2e` among them) or re-encoding would
    /// change is refused, and so is an encoded slash or backslash, which a
    /// server may decode into another path. All before any lease.
    pub(crate) fn validate_front_door(
        &self,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<ValidatedOpenAiRequest, CredentialBrokerError> {
        if encoded_separator(path) {
            return Err(CredentialBrokerError::RequestDenied);
        }
        let request =
            TransparentRequest::admit(method, path, query, headers, body, MAX_REQUEST_BYTES)?;
        let target = request
            .target(CHATGPT_ORIGIN)
            .map_err(|_| CredentialBrokerError::RequestDenied)?;
        if target.path() != path || !crate::network::chatgpt_path(target.path()) {
            return Err(CredentialBrokerError::RequestDenied);
        }
        Ok(ValidatedOpenAiRequest {
            request,
            chatgpt_base: ChatGptBase::Origin,
            pinned: None,
        })
    }

    /// Admit a front-door request to `host`, an origin Codex's account
    /// routing named and this session recorded (#3999), dialled at `pinned`,
    /// the address the egress broker admitted for it. Only Codex's model
    /// path is served there, and the path is checked as
    /// [`Self::validate_front_door`] checks it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn validate_routed(
        &self,
        host: &str,
        pinned: SocketAddr,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<ValidatedOpenAiRequest, CredentialBrokerError> {
        if encoded_separator(path) {
            return Err(CredentialBrokerError::RequestDenied);
        }
        let request =
            TransparentRequest::admit(method, path, query, headers, body, MAX_REQUEST_BYTES)?;
        let base = ChatGptBase::Routed(format!("https://{host}"));
        let target = request
            .target(&base.url())
            .map_err(|_| CredentialBrokerError::RequestDenied)?;
        if target.path() != path || !crate::network::routed_path(target.path()) {
            return Err(CredentialBrokerError::RequestDenied);
        }
        Ok(ValidatedOpenAiRequest {
            request,
            chatgpt_base: base,
            pinned: Some(pinned),
        })
    }

    pub(crate) fn prepare_credential(
        &self,
        credential: CodexOAuthCredential,
        request: ValidatedOpenAiRequest,
    ) -> Result<PreparedOpenAiRequest, CredentialBrokerError> {
        let ValidatedOpenAiRequest {
            request,
            chatgpt_base,
            pinned,
        } = request;
        let target = request.target(&chatgpt_base.url())?;
        let source = CodexOAuthAccessToken {
            material: credential.access_token(),
        };
        let prepared = prepare_credentials(&self.route, &source, &request.body)
            .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
        let mut headers = request.outbound_headers(CREDENTIAL_DERIVED_HEADERS);
        headers.insert(
            prepared.injection_name().clone(),
            prepared.injection_value().clone(),
        );
        let mut account_id = HeaderValue::from_str(credential.account_id())
            .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
        account_id.set_sensitive(true);
        headers.insert("chatgpt-account-id", account_id);
        if credential.is_fedramp() {
            headers.insert("x-openai-fedramp", HeaderValue::from_static("true"));
        }
        let (body, prepared_redaction) = prepared.into_body_and_redaction();
        drop(prepared_redaction);
        let authorization = headers
            .get(http::header::AUTHORIZATION)
            .ok_or(CredentialBrokerError::InvalidProviderPolicy)?;
        // This bearer-only route has no body substitutions. Retain both AV
        // injection inputs, including encodings of the complete outbound
        // header, while adding the separately injected account identifier.
        // A front-door request's environment already holds the account id
        // in its own login file, and Codex finds its workspace in
        // `accounts/check` by that id, so there it is not redacted (#3999).
        let account_id = credential.account_id().as_bytes();
        let redaction = match chatgpt_base {
            ChatGptBase::Codex => RedactionSet::new([
                credential.access_token().as_bytes(),
                authorization.as_bytes(),
                account_id,
            ]),
            ChatGptBase::Origin | ChatGptBase::Routed(_) => RedactionSet::new([
                credential.access_token().as_bytes(),
                authorization.as_bytes(),
            ]),
        };
        Ok(PreparedOpenAiRequest {
            method: request.method,
            target,
            headers,
            body,
            pinned,
            response: PreparedOpenAiResponse::transparent(redaction, self.route.max_response_bytes),
        })
    }
}

/// Credential-free request admitted by the transparent OpenAI route. It
/// deliberately carries no authority lease or prepared authorization.
#[derive(Clone)]
pub struct ValidatedOpenAiRequest {
    request: TransparentRequest,
    chatgpt_base: ChatGptBase,
    /// The address to dial instead of resolving the target's name: set only
    /// by [`OpenAiChatGptOAuthAdapter::validate_routed`].
    pinned: Option<SocketAddr>,
}

impl ValidatedOpenAiRequest {
    /// The request as the environment sent it, every header kept, aimed at
    /// its `chatgpt.com` path: for a front-door request that carries no
    /// placeholder, which is forwarded without a lease (#3999).
    pub(crate) fn into_forwarded(self) -> Result<ForwardedOpenAiRequest, CredentialBrokerError> {
        let target = self.request.target(&self.chatgpt_base.url())?;
        let TransparentRequest {
            method,
            headers,
            body,
            ..
        } = self.request;
        Ok(ForwardedOpenAiRequest {
            method,
            target,
            headers,
            body,
            pinned: self.pinned,
        })
    }
}

impl ValidatedOpenAiRequest {
    /// The request as the environment sent it, every header kept, aimed at
    /// the OpenAI API: a front-door request to `api.openai.com` that carries
    /// no Codewire value, forwarded without a lease where the local network
    /// policy allows it (#5215).
    pub(crate) fn into_forwarded_api(
        self,
    ) -> Result<ForwardedOpenAiRequest, CredentialBrokerError> {
        let target = self.request.target(OPENAI_API_BASE_URL)?;
        let TransparentRequest {
            method,
            headers,
            body,
            ..
        } = self.request;
        Ok(ForwardedOpenAiRequest {
            method,
            target,
            headers,
            body,
            pinned: None,
        })
    }
}

/// A front-door request forwarded as the environment sent it.
pub(crate) struct ForwardedOpenAiRequest {
    pub(crate) method: Method,
    pub(crate) target: Url,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Vec<u8>,
    pub(crate) pinned: Option<SocketAddr>,
}

/// Whether `path` holds an encoded slash or backslash, in any case, which
/// survives URL resolution and a server may decode into another path.
fn encoded_separator(path: &str) -> bool {
    let lowered = path.to_ascii_lowercase();
    lowered.contains("%2f") || lowered.contains("%5c")
}

/// What a ChatGPT-login request's path is relative to.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ChatGptBase {
    /// The loopback route: under Codex's base, `/backend-api/codex`.
    Codex,
    /// A front-door request: the origin, its path already checked against
    /// the paths Codex sends its credential to.
    Origin,
    /// A front-door request to the origin Codex's account routing named:
    /// `https://` and that recorded host, its path Codex's model path.
    Routed(String),
}

impl ChatGptBase {
    fn url(&self) -> String {
        match self {
            Self::Codex => CHATGPT_CODEX_BASE_URL.to_owned(),
            Self::Origin => CHATGPT_ORIGIN.to_owned(),
            Self::Routed(origin) => origin.clone(),
        }
    }
}

impl Default for OpenAiApiKeyAdapter {
    fn default() -> Self {
        Self::new().expect("built-in OpenAI broker policy must be valid")
    }
}

/// A secret-bearing request plan that may exist only inside the broker
/// process. This type intentionally implements neither `Debug`, `Clone`, nor
/// serialization.
pub struct PreparedOpenAiRequest {
    method: Method,
    target: Url,
    headers: HeaderMap,
    body: Vec<u8>,
    pinned: Option<SocketAddr>,
    response: PreparedOpenAiResponse,
}

impl PreparedOpenAiRequest {
    /// The address the transport must dial for a routed origin (#3999).
    pub(crate) fn pinned(&self) -> Option<SocketAddr> {
        self.pinned
    }

    /// The account id this plan sends with a Codex sign-in: the credential's
    /// own, which the environment's request never sets (#3999).
    pub(crate) fn account_id(&self) -> Option<String> {
        self.headers
            .get("chatgpt-account-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    }

    /// Consume the plan into the fields required by the broker-owned upstream
    /// HTTP transport and its response redactor.
    pub fn into_parts(self) -> (Method, Url, HeaderMap, Vec<u8>, PreparedOpenAiResponse) {
        (
            self.method,
            self.target,
            self.headers,
            self.body,
            self.response,
        )
    }
}

/// Response-header policy, byte ceiling, and credential redaction state for
/// one prepared request. OpenAI routes are transparent; GitHub reuses this
/// with its closed header allowlist. This type is non-cloneable and
/// deliberately has no `Debug` implementation.
pub struct PreparedOpenAiResponse {
    /// `None` returns every header except framing and cookies.
    allowed_headers: Option<Vec<HeaderName>>,
    max_body_bytes: usize,
    redaction: RedactionSet,
}

impl PreparedOpenAiResponse {
    pub(crate) fn transparent(redaction: RedactionSet, max_body_bytes: usize) -> Self {
        Self {
            allowed_headers: None,
            max_body_bytes,
            redaction,
        }
    }

    /// Reuse the reviewed AV/F0 header and stream boundary for another fixed
    /// provider policy. Provider-specific media admission remains its adapter's job.
    pub(crate) fn from_route_redaction(
        route: &ProxyRouteConfig,
        redaction: RedactionSet,
    ) -> Result<Self, CredentialBrokerError> {
        Ok(Self {
            allowed_headers: Some(response_header_names(route)?),
            max_body_bytes: route.max_response_bytes,
            redaction,
        })
    }

    /// The same policy with no response size limit: a streamed GitHub Git
    /// request's response (#4280), bounded by time instead.
    pub(crate) fn without_body_limit(mut self) -> Self {
        self.max_body_bytes = usize::MAX;
        self
    }

    /// Filter and redact the upstream headers, then consume this policy into a
    /// bounded streaming body redactor.
    pub fn begin(
        self,
        upstream_headers: &HeaderMap,
    ) -> Result<(HeaderMap, OpenAiStreamingResponse), CredentialBrokerError> {
        let headers = match &self.allowed_headers {
            None => crate::transparent::response_headers(upstream_headers, &self.redaction)?,
            Some(allowed) => {
                validate_response_encoding(upstream_headers)?;
                let mut headers = HeaderMap::new();
                for name in allowed {
                    let values = upstream_headers.get_all(name).iter().collect::<Vec<_>>();
                    if values.len() > 1 {
                        return Err(CredentialBrokerError::ResponseDenied);
                    }
                    for value in values {
                        let value = self
                            .redaction
                            .redact_header(value)
                            .ok_or(CredentialBrokerError::ResponseDenied)?;
                        headers.append(name.clone(), value);
                    }
                }
                headers
            }
        };
        Ok((
            headers,
            OpenAiStreamingResponse {
                redactor: self.redaction.into_streaming(),
                max_body_bytes: self.max_body_bytes,
                received_body_bytes: 0,
                terminal_error: None,
            },
        ))
    }
}

/// The broker redacts identity bytes; it does not decode content codings.
/// Admit encoding before filtering headers or polling a provider body, so a
/// removed Content-Encoding header cannot disguise opaque encoded bytes.
pub(crate) fn validate_response_encoding(headers: &HeaderMap) -> Result<(), CredentialBrokerError> {
    let mut values = headers.get_all(http::header::CONTENT_ENCODING).iter();
    let Some(value) = values.next() else {
        return Ok(());
    };
    if values.next().is_some() {
        return Err(CredentialBrokerError::ResponseDenied);
    }
    let mut value = value.as_bytes();
    while value.starts_with(b" ") || value.starts_with(b"\t") {
        value = &value[1..];
    }
    while value.ends_with(b" ") || value.ends_with(b"\t") {
        value = &value[..value.len() - 1];
    }
    if !value.eq_ignore_ascii_case(b"identity") {
        return Err(CredentialBrokerError::ResponseDenied);
    }
    Ok(())
}

/// Bounded streaming response redactor for one prepared provider operation.
/// Pending secret-pattern overlap is zeroized by the AV redactor on drop.
pub struct OpenAiStreamingResponse {
    redactor: StreamingRedactor,
    max_body_bytes: usize,
    received_body_bytes: usize,
    terminal_error: Option<CredentialBrokerError>,
}

impl OpenAiStreamingResponse {
    /// Admit and redact the next upstream body chunk.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<u8>, CredentialBrokerError> {
        if let Some(error) = self.terminal_error {
            return Err(error);
        }
        let Some(received_body_bytes) = self
            .received_body_bytes
            .checked_add(chunk.len())
            .filter(|received| *received <= self.max_body_bytes)
        else {
            self.terminal_error = Some(CredentialBrokerError::ResponseTooLarge);
            return Err(CredentialBrokerError::ResponseTooLarge);
        };
        self.received_body_bytes = received_body_bytes;
        Ok(self.redactor.push(chunk))
    }

    /// Finish redaction after the upstream body reaches EOF. Consuming the
    /// response prevents callers from appending bytes after a declared EOF.
    pub fn finish(mut self) -> Result<Vec<u8>, CredentialBrokerError> {
        if let Some(error) = self.terminal_error {
            return Err(error);
        }
        Ok(self.redactor.finish())
    }
}

struct OpenAiApiKey<'a> {
    material: &'a str,
}

struct CodexOAuthAccessToken<'a> {
    material: &'a str,
}

impl CredentialSource for CodexOAuthAccessToken<'_> {
    fn credential(&self, key: &str) -> Option<&str> {
        (key == CODEX_OAUTH_ACCESS_TOKEN_KEY).then_some(self.material)
    }
}

impl CredentialSource for OpenAiApiKey<'_> {
    fn credential(&self, key: &str) -> Option<&str> {
        (key == CREDENTIAL_KEY).then_some(self.material)
    }
}

fn validate_lease(lease: &impl BrokerCredentialLease) -> Result<(), CredentialBrokerError> {
    validate_current_lease(lease)?;
    let metadata = lease.credential_metadata();
    let grant = lease.grant();
    let permission = lease.permission();
    if metadata.provider.as_str() != PROVIDER_NAME
        || metadata.authentication_kind != CredentialAuthKind::ApiKey
        || !matches!(grant.capability_slot.as_str(), "codex" | "openai")
        || grant.credential_id != metadata.id
        || permission.operation.as_str() != OPERATION_NAME
        || permission.route.as_str() != ROUTE_NAME
        || !grant.permissions.contains(permission)
    {
        return Err(CredentialBrokerError::UnsupportedLease);
    }
    Ok(())
}

fn validate_oauth_lease(
    lease: &impl BrokerCredentialLease,
    operation: &str,
    route: &str,
) -> Result<(), CredentialBrokerError> {
    validate_current_lease(lease)?;
    let metadata = lease.credential_metadata();
    let grant = lease.grant();
    let permission = lease.permission();
    if metadata.provider.as_str() != PROVIDER_NAME
        || metadata.authentication_kind != CredentialAuthKind::OAuth
        || grant.capability_slot != CapabilitySlot::codex()
        || grant.credential_id != metadata.id
        || permission.operation.as_str() != operation
        || permission.route.as_str() != route
        || !grant.permissions.contains(permission)
    {
        return Err(CredentialBrokerError::UnsupportedLease);
    }
    Ok(())
}

/// Placement reads may block after authority admission. Enforce both hard
/// deadlines when consuming the returned lease, before borrowing material.
fn validate_current_lease(lease: &impl BrokerCredentialLease) -> Result<(), CredentialBrokerError> {
    let metadata = lease.credential_metadata();
    let grant = lease.grant();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CredentialBrokerError::UnsupportedLease)?
        .as_secs();
    if metadata.status != CredentialStatus::Active
        || metadata.revocation_generation == 0
        || metadata.revocation_generation != grant.credential_revocation_generation
        || metadata.expires_at_unix.is_some_and(|expiry| expiry <= now)
        || grant.expires_at_unix.is_some_and(|expiry| expiry <= now)
    {
        return Err(CredentialBrokerError::UnsupportedLease);
    }
    Ok(())
}

fn response_header_names(
    route: &ProxyRouteConfig,
) -> Result<Vec<HeaderName>, CredentialBrokerError> {
    route
        .allowed_response_headers
        .iter()
        .map(|name| HeaderName::from_bytes(name.as_bytes()))
        .collect::<Result<_, _>>()
        .map_err(|_| CredentialBrokerError::InvalidProviderPolicy)
}

fn valid_openai_api_key(material: &[u8]) -> bool {
    if material.is_empty() || material.len() > MAX_OPENAI_API_KEY_BYTES {
        return false;
    }
    let token_bytes = material
        .iter()
        .position(|byte| *byte == b'=')
        .unwrap_or(material.len());
    token_bytes > 0
        && material[..token_bytes].iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
        && material[token_bytes..].iter().all(|byte| *byte == b'=')
}

/// AV's injection policy for the API-key form. Paths, headers and queries are
/// the transparent layer's, not this config's.
pub(crate) fn openai_responses_route() -> ProxyRouteConfig {
    ProxyRouteConfig {
        profile: "codewire-openai-api-key".to_owned(),
        base_url: OPENAI_API_BASE_URL.to_owned(),
        secret_key: String::new(),
        header: String::new(),
        header_prefix: String::new(),
        injection: Some(ProxyInjectionConfig::Bearer {
            secret_key: CREDENTIAL_KEY.to_owned(),
        }),
        body_substitutions: BTreeMap::new(),
        allowed_methods: ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
            .map(String::from)
            .into(),
        allowed_exact_paths: Vec::new(),
        allowed_path_prefixes: vec!["/".to_owned()],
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

fn chatgpt_codex_responses_route() -> ProxyRouteConfig {
    let mut route = openai_responses_route();
    route.profile = "codewire-codex-chatgpt-oauth".to_owned();
    route.base_url = CHATGPT_CODEX_BASE_URL.to_owned();
    route.injection = Some(ProxyInjectionConfig::Bearer {
        secret_key: CODEX_OAUTH_ACCESS_TOKEN_KEY.to_owned(),
    });
    route
}

#[cfg(test)]
pub(crate) mod response_admission_test_cases {
    use http::{HeaderMap, HeaderName, HeaderValue};

    pub(crate) fn encoding_headers(values: &[&[u8]]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (index, value) in values.iter().enumerate() {
            let name = if index % 2 == 0 {
                "Content-Encoding"
            } else {
                "content-encoding"
            };
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_bytes(value).unwrap(),
            );
        }
        headers
    }

    pub(crate) fn accepted_encodings() -> Vec<HeaderMap> {
        [
            vec![],
            vec![b"identity".as_slice()],
            vec![b"IDENTITY".as_slice()],
            vec![b"Identity".as_slice()],
            vec![b" \tidentity\t ".as_slice()],
        ]
        .iter()
        .map(|values| encoding_headers(values))
        .collect()
    }

    pub(crate) fn denied_encodings() -> Vec<HeaderMap> {
        let mut cases = [
            b"gzip".as_slice(),
            b"br",
            b"deflate",
            b"zstd",
            b"compress",
            b"x-gzip",
            b"*",
            b"",
            b" \t ",
            b"identity, identity",
            b"gzip, identity",
            b"identity, gzip",
            b"identity,",
            b"\"identity\"",
            b"identity;q=1",
            b"ident ity",
            b"ident\tity",
            b"identity\xff",
        ]
        .iter()
        .map(|value| encoding_headers(&[value]))
        .collect::<Vec<_>>();
        for values in [
            [b"identity".as_slice(), b"identity".as_slice()],
            [b"identity", b"gzip"],
            [b"gzip", b"identity"],
            [b"gzip", b"gzip"],
        ] {
            cases.push(encoding_headers(&values));
        }
        cases
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        collections::{BTreeMap, BTreeSet},
        rc::Rc,
    };

    use codewire_access::{
        AccessProfileName, BrokerOperationId, BrokerRouteId, CapabilityPolicy, CredentialAuthKind,
        EnvironmentAccessBinding, EnvironmentId, GrantPermission, ProviderCatalog,
        ProviderDefinition, ProviderId,
    };
    use codewire_local_credentials::{
        CredentialOperationLease, CredentialOperationLeaseRequest, LocalCredentialAuthority,
        NewCredential,
    };
    use codewire_protected_store::{EphemeralProtectedStore, ProtectedValue};
    use http::{HeaderValue, header};
    use serde_json::json;
    use tempfile::TempDir;

    use super::response_admission_test_cases::{accepted_encodings, denied_encodings};
    use super::*;

    #[test]
    fn explicit_openai_slot_accepts_api_key_but_never_codex_oauth() {
        let api = crate::http_test_support::Lease::new(
            "openai",
            CredentialAuthKind::ApiKey,
            "openai",
            "responses",
            "openai-api",
        );
        assert_eq!(validate_lease(&api), Ok(()));
        let oauth = crate::http_test_support::Lease::new(
            "openai",
            CredentialAuthKind::OAuth,
            "openai",
            "responses",
            "openai-api",
        );
        assert_eq!(
            validate_oauth_lease(&oauth, OPERATION_NAME, ROUTE_NAME),
            Err(CredentialBrokerError::UnsupportedLease)
        );
        let codex = crate::http_test_support::Lease::new(
            "openai",
            CredentialAuthKind::OAuth,
            "codex",
            "responses",
            "openai-api",
        );
        assert_eq!(
            validate_oauth_lease(&codex, OPERATION_NAME, ROUTE_NAME),
            Ok(())
        );
    }

    #[test]
    fn proxied_and_login_leases_never_substitute_for_each_other() {
        let adapter = OpenAiChatGptOAuthAdapter::new().unwrap();
        let login = || {
            crate::http_test_support::Lease::new(
                "openai",
                CredentialAuthKind::OAuth,
                "codex",
                codewire_access::CODEX_LOGIN_OPERATION,
                codewire_access::CODEX_LOGIN_ROUTE,
            )
        };
        let proxied = || {
            crate::http_test_support::Lease::new(
                "openai",
                CredentialAuthKind::OAuth,
                "codex",
                "responses",
                "openai-api",
            )
        };
        // The synthetic material is not an OAuth bundle: reaching the parser
        // proves the lease itself was accepted.
        assert!(matches!(
            adapter.login_credential_from_lease(login()),
            Err(CredentialBrokerError::InvalidCredentialMaterial)
        ));
        assert!(matches!(
            adapter.credential_from_lease(proxied()),
            Err(CredentialBrokerError::InvalidCredentialMaterial)
        ));
        let rejected = proxied();
        let reads = rejected.reads.clone();
        assert!(matches!(
            adapter.login_credential_from_lease(rejected),
            Err(CredentialBrokerError::UnsupportedLease)
        ));
        let rejected = login();
        let login_reads = rejected.reads.clone();
        assert!(matches!(
            adapter.credential_from_lease(rejected),
            Err(CredentialBrokerError::UnsupportedLease)
        ));
        let api_key = crate::http_test_support::Lease::new(
            "openai",
            CredentialAuthKind::ApiKey,
            "codex",
            codewire_access::CODEX_LOGIN_OPERATION,
            codewire_access::CODEX_LOGIN_ROUTE,
        );
        let api_key_reads = api_key.reads.clone();
        assert!(matches!(
            adapter.login_credential_from_lease(api_key),
            Err(CredentialBrokerError::UnsupportedLease)
        ));
        for reads in [reads, login_reads, api_key_reads] {
            assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 0);
        }
    }
    use crate::CanonicalCodexOAuthBundle;

    const SYNTHETIC_KEY: &str = "CW_TEST_OPENAI_VALUE_123";

    fn jwt(payload: serde_json::Value) -> String {
        use base64::Engine as _;

        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&payload).expect("JWT payload"));
        format!("{header}.{payload}.synthetic-signature")
    }

    fn oauth_bundle(fedramp: bool) -> CanonicalCodexOAuthBundle {
        crate::import_codex_tokens(
            zeroize::Zeroizing::new(jwt(json!({
                "email": "developer@example.test",
                "https://api.openai.com/auth": {
                    "chatgpt_account_id": "account-work",
                    "chatgpt_account_is_fedramp": fedramp
                }
            }))),
            zeroize::Zeroizing::new("synthetic.oauth.access-token".to_owned()),
            zeroize::Zeroizing::new("synthetic-oauth-refresh-token".to_owned()),
        )
        .expect("Codex OAuth import")
        .into_parts()
        .0
    }

    fn provider(value: &str) -> ProviderId {
        ProviderId::parse(value).expect("provider ID")
    }

    fn catalog(provider_id: &str, authentication_kind: CredentialAuthKind) -> ProviderCatalog {
        ProviderCatalog::from_definitions([ProviderDefinition {
            id: provider(provider_id),
            authentication_kinds: BTreeSet::from([authentication_kind]),
            capabilities: BTreeMap::from([(
                CapabilitySlot::codex(),
                CapabilityPolicy {
                    authentication_kinds: BTreeSet::from([authentication_kind]),
                    permissions: BTreeSet::from([GrantPermission {
                        operation: BrokerOperationId::parse(OPERATION_NAME).expect("operation"),
                        route: BrokerRouteId::parse(ROUTE_NAME).expect("route"),
                    }]),
                },
            )]),
        }])
        .expect("provider catalog")
    }

    fn lease(
        provider_id: &str,
        authentication_kind: CredentialAuthKind,
        material: &[u8],
    ) -> CredentialOperationLease {
        let temp = TempDir::new().expect("authority root");
        let authority = LocalCredentialAuthority::open(
            &temp.path().join("authority"),
            EphemeralProtectedStore::default(),
            catalog(provider_id, authentication_kind),
        )
        .expect("open authority");
        let credential = authority
            .add_credential(
                NewCredential {
                    provider: provider(provider_id),
                    authentication_kind,
                    display_name: "synthetic".to_owned(),
                    account_hint: None,
                    expires_at_unix: None,
                },
                ProtectedValue::from_slice(material).expect("synthetic material"),
            )
            .expect("add credential");
        let profile = authority
            .create_profile(
                AccessProfileName::parse("test").expect("profile name"),
                BTreeMap::from([(CapabilitySlot::codex(), credential.metadata.id)]),
            )
            .expect("create profile");
        let environment_id = EnvironmentId::parse("environment-test").expect("environment ID");
        authority
            .create_environment_access_binding(EnvironmentAccessBinding {
                environment_id: environment_id.clone(),
                profile_id: profile.profile.id,
                profile_revision: profile.profile.revision,
            })
            .expect("bind profile");
        authority
            .lease_environment_credential_operation(&CredentialOperationLeaseRequest {
                environment_id,
                environment_generation: 7,
                capability_slot: CapabilitySlot::codex(),
                operation: BrokerOperationId::parse(OPERATION_NAME).expect("operation"),
                route: BrokerRouteId::parse(ROUTE_NAME).expect("route"),
            })
            .expect("operation lease")
    }

    fn request_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCEPT,
            HeaderValue::from_static("text/event-stream"),
        );
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert(
            "x-codex-turn-metadata",
            HeaderValue::from_static("synthetic-metadata"),
        );
        headers.insert(
            "x-codex-beta-features",
            HeaderValue::from_static("synthetic-feature"),
        );
        headers.insert(
            "x-client-request-id",
            HeaderValue::from_static("synthetic-request"),
        );
        headers.insert("session-id", HeaderValue::from_static("synthetic-session"));
        headers.insert("thread-id", HeaderValue::from_static("synthetic-thread"));
        headers.insert(
            "x-codex-turn-state",
            HeaderValue::from_static("synthetic-turn-state"),
        );
        headers.insert(
            "x-codex-routing-hint",
            HeaderValue::from_static("synthetic-routing-hint"),
        );
        headers.insert(
            "x-openai-internal-codex-responses-lite",
            HeaderValue::from_static("true"),
        );
        headers.insert("x-openai-memgen-request", HeaderValue::from_static("true"));
        headers
    }

    struct TrackingLease {
        inner: CredentialOperationLease,
        material_accessed: Rc<Cell<bool>>,
    }

    impl BrokerCredentialLease for TrackingLease {
        fn credential_metadata(&self) -> &codewire_access::CredentialMetadata {
            &self.inner.credential.metadata
        }

        fn grant(&self) -> &codewire_access::DerivedGrant {
            &self.inner.grant
        }

        fn permission(&self) -> &GrantPermission {
            &self.inner.permission
        }

        fn material_generation(&self) -> u64 {
            self.inner.material_generation()
        }

        fn with_material<T>(self, operation: impl FnOnce(&[u8]) -> T) -> T {
            self.material_accessed.set(true);
            self.inner.with_material(operation)
        }
    }

    #[test]
    fn rejects_stale_or_expired_leases_before_borrowing_material() {
        for kind in [CredentialAuthKind::ApiKey, CredentialAuthKind::OAuth] {
            for case in [
                "credential expiry",
                "grant expiry",
                "revocation",
                "generation",
            ] {
                let mut inner = lease("openai", kind, SYNTHETIC_KEY.as_bytes());
                match case {
                    "credential expiry" => inner.credential.metadata.expires_at_unix = Some(0),
                    "grant expiry" => inner.grant.expires_at_unix = Some(0),
                    "revocation" => inner.credential.metadata.status = CredentialStatus::Revoked,
                    "generation" => inner.grant.credential_revocation_generation += 1,
                    _ => unreachable!(),
                }
                let material_accessed = Rc::new(Cell::new(false));
                let lease = TrackingLease {
                    inner,
                    material_accessed: Rc::clone(&material_accessed),
                };
                let error = match kind {
                    CredentialAuthKind::ApiKey => OpenAiApiKeyAdapter::new()
                        .expect("adapter")
                        .prepare(
                            lease,
                            &Method::POST,
                            "/responses",
                            None,
                            &request_headers(),
                            br#"{"model":"synthetic-model","input":"hello"}"#,
                        )
                        .err(),
                    CredentialAuthKind::OAuth => OpenAiChatGptOAuthAdapter::new()
                        .expect("adapter")
                        .credential_from_lease(lease)
                        .err(),
                    _ => unreachable!(),
                };
                assert_eq!(
                    error,
                    Some(CredentialBrokerError::UnsupportedLease),
                    "{case}"
                );
                assert!(
                    !material_accessed.get(),
                    "{case} borrowed protected material"
                );
            }
        }
    }

    #[test]
    fn prepares_one_transparent_openai_request() {
        let mut headers = request_headers();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer guest-controlled"),
        );
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("guest-cookie=blocked"),
        );
        headers.insert(
            header::PROXY_AUTHORIZATION,
            HeaderValue::from_static("Basic guest-controlled"),
        );
        headers.insert(header::HOST, HeaderValue::from_static("guest.invalid"));
        headers.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("999999"));
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static("synthetic-codex/1.0"),
        );
        let body = br#"{"model":"synthetic-model","input":"hello"}"#;
        let prepared = OpenAiApiKeyAdapter::new()
            .expect("adapter")
            .prepare(
                lease(
                    "openai",
                    CredentialAuthKind::ApiKey,
                    SYNTHETIC_KEY.as_bytes(),
                ),
                &Method::POST,
                "/responses",
                None,
                &headers,
                body,
            )
            .expect("prepare request");
        let (method, target, headers, prepared_body, response) = prepared.into_parts();

        assert_eq!(method, Method::POST);
        assert_eq!(target.as_str(), "https://api.openai.com/v1/responses");
        assert_eq!(prepared_body, body);
        let authorization = headers
            .get(header::AUTHORIZATION)
            .expect("injected authorization");
        assert_eq!(
            authorization,
            HeaderValue::from_static("Bearer CW_TEST_OPENAI_VALUE_123")
        );
        assert!(authorization.is_sensitive());
        for blocked in [
            header::COOKIE,
            header::PROXY_AUTHORIZATION,
            header::HOST,
            header::CONNECTION,
            header::TRANSFER_ENCODING,
            header::CONTENT_LENGTH,
        ] {
            assert!(!headers.contains_key(blocked));
        }
        assert_eq!(
            headers.get(header::USER_AGENT),
            Some(&HeaderValue::from_static("synthetic-codex/1.0"))
        );
        assert_eq!(headers[header::ACCEPT_ENCODING], "identity");
        assert_eq!(
            headers.get("x-codex-turn-metadata"),
            Some(&HeaderValue::from_static("synthetic-metadata"))
        );
        for (name, value) in [
            ("x-codex-beta-features", "synthetic-feature"),
            ("x-client-request-id", "synthetic-request"),
            ("session-id", "synthetic-session"),
            ("thread-id", "synthetic-thread"),
            ("x-codex-turn-state", "synthetic-turn-state"),
            ("x-codex-routing-hint", "synthetic-routing-hint"),
            ("x-openai-internal-codex-responses-lite", "true"),
            ("x-openai-memgen-request", "true"),
        ] {
            assert_eq!(
                headers.get(name).and_then(|value| value.to_str().ok()),
                Some(value)
            );
        }
        let mut upstream_headers = HeaderMap::new();
        upstream_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        upstream_headers.insert(
            "x-request-id",
            HeaderValue::from_static("CW_TEST_OPENAI_VALUE_123"),
        );
        upstream_headers.insert(
            header::SET_COOKIE,
            HeaderValue::from_static("value=CW_TEST_OPENAI_VALUE_123"),
        );
        let (response_headers, mut response) =
            response.begin(&upstream_headers).expect("begin response");
        assert_eq!(
            response_headers.get("x-request-id"),
            Some(&HeaderValue::from_static("[REDACTED]"))
        );
        assert!(!response_headers.contains_key(header::SET_COOKIE));

        let mut output = response
            .push(b"upstream reflected CW_TEST_OPENAI_")
            .expect("first response chunk");
        output.extend(
            response
                .push(b"VALUE_123 and Bearer CW_TEST_OPENAI_VALUE_123")
                .expect("second response chunk"),
        );
        output.extend(response.finish().expect("finish response"));
        assert_eq!(output, b"upstream reflected [REDACTED] and [REDACTED]");
    }

    #[test]
    fn prepares_chatgpt_codex_oauth_without_trusting_guest_auth_headers() {
        let bundle = oauth_bundle(true);
        let mut headers = request_headers();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer guest-controlled"),
        );
        headers.insert(
            "chatgpt-account-id",
            HeaderValue::from_static("guest-account"),
        );
        headers.insert("x-openai-fedramp", HeaderValue::from_static("false"));
        let request = OpenAiApiKeyAdapter::new()
            .expect("request validator")
            .validate_request(
                &Method::POST,
                "/responses",
                None,
                headers,
                br#"{"input":"hello"}"#.to_vec(),
            )
            .expect("validated request");
        let adapter = OpenAiChatGptOAuthAdapter::new().expect("OAuth adapter");
        let credential = adapter
            .credential_from_lease(lease(
                "openai",
                CredentialAuthKind::OAuth,
                bundle.as_bytes(),
            ))
            .expect("OAuth lease");
        let prepared = adapter
            .prepare_credential(credential, request)
            .expect("prepared OAuth request");
        let (method, target, headers, body, response) = prepared.into_parts();

        assert_eq!(method, Method::POST);
        assert_eq!(
            target.as_str(),
            "https://chatgpt.com/backend-api/codex/responses"
        );
        assert_eq!(body, br#"{"input":"hello"}"#);
        let authorization = headers
            .get(header::AUTHORIZATION)
            .expect("broker authorization");
        assert_eq!(
            authorization,
            HeaderValue::from_static("Bearer synthetic.oauth.access-token")
        );
        assert!(authorization.is_sensitive());
        let account = headers
            .get("chatgpt-account-id")
            .expect("broker account header");
        assert_eq!(account, HeaderValue::from_static("account-work"));
        assert!(account.is_sensitive());
        assert_eq!(
            headers.get("x-openai-fedramp"),
            Some(&HeaderValue::from_static("true"))
        );

        let mut upstream_headers = HeaderMap::new();
        upstream_headers.insert(
            "x-request-id",
            HeaderValue::from_static("synthetic.oauth.access-token"),
        );
        upstream_headers.insert(
            "x-codex-turn-state",
            HeaderValue::from_static("state-for-account-work"),
        );
        upstream_headers.insert(
            "x-openai-authorization-error",
            HeaderValue::from_static("token_expired"),
        );
        upstream_headers.insert(
            "x-oai-request-id",
            HeaderValue::from_static("request-for-account-work"),
        );
        upstream_headers.insert("cf-ray", HeaderValue::from_static("ray-for-account-work"));
        upstream_headers.insert(
            "x-error-json",
            HeaderValue::from_static("ZXJyb3ItZm9yLWFjY291bnQtd29yaw=="),
        );
        upstream_headers.insert("x-codex-active-limit", HeaderValue::from_static("codex"));
        let (headers, mut response) = response.begin(&upstream_headers).expect("OAuth response");
        assert_eq!(
            headers.get("x-request-id"),
            Some(&HeaderValue::from_static("[REDACTED]"))
        );
        assert_eq!(
            headers.get("x-codex-turn-state"),
            Some(&HeaderValue::from_static("state-for-[REDACTED]"))
        );
        for (name, value) in [
            ("x-openai-authorization-error", "token_expired"),
            ("x-oai-request-id", "request-for-[REDACTED]"),
            ("cf-ray", "ray-for-[REDACTED]"),
            ("x-codex-active-limit", "codex"),
        ] {
            assert_eq!(
                headers.get(name).and_then(|value| value.to_str().ok()),
                Some(value)
            );
        }
        // Transparent: every provider header returns. Redaction matches the
        // credential's own raw and encoded forms, not arbitrary opaque
        // encodings of a larger value.
        assert_eq!(
            headers.get("x-error-json"),
            Some(&HeaderValue::from_static(
                "ZXJyb3ItZm9yLWFjY291bnQtd29yaw=="
            ))
        );
        let mut output = response
            .push(b"reflected account-work and synthetic.oauth.")
            .expect("first chunk");
        output.extend(response.push(b"access-token").expect("second chunk"));
        output.extend(response.finish().expect("finish response"));
        assert_eq!(output, b"reflected [REDACTED] and [REDACTED]");
    }

    #[test]
    fn rejects_wrong_provider_or_authentication_kind() {
        let adapter = OpenAiApiKeyAdapter::new().expect("adapter");
        let headers = request_headers();
        let body = br#"{"input":"hello"}"#;

        for lease in [
            lease(
                "other",
                CredentialAuthKind::ApiKey,
                SYNTHETIC_KEY.as_bytes(),
            ),
            lease(
                "openai",
                CredentialAuthKind::AccessToken,
                SYNTHETIC_KEY.as_bytes(),
            ),
        ] {
            assert!(matches!(
                adapter.prepare(lease, &Method::POST, "/responses", None, &headers, body,),
                Err(CredentialBrokerError::UnsupportedLease)
            ));
        }
    }

    #[test]
    fn rechecks_the_authority_lease_scope_before_material_access() {
        let adapter = OpenAiApiKeyAdapter::new().expect("adapter");
        let headers = request_headers();
        let body = br#"{"input":"hello"}"#;

        let mut wrong_route = lease(
            "openai",
            CredentialAuthKind::ApiKey,
            SYNTHETIC_KEY.as_bytes(),
        );
        wrong_route.permission.route = BrokerRouteId::parse("other-route").expect("route");
        let material_accessed = Rc::new(Cell::new(false));
        assert!(matches!(
            adapter.prepare(
                TrackingLease {
                    inner: wrong_route,
                    material_accessed: Rc::clone(&material_accessed),
                },
                &Method::POST,
                "/responses",
                None,
                &headers,
                body,
            ),
            Err(CredentialBrokerError::UnsupportedLease)
        ));
        assert!(!material_accessed.get());

        let mut wrong_slot = lease(
            "openai",
            CredentialAuthKind::ApiKey,
            SYNTHETIC_KEY.as_bytes(),
        );
        wrong_slot.grant.capability_slot = CapabilitySlot::github();
        assert!(matches!(
            adapter.prepare(
                wrong_slot,
                &Method::POST,
                "/responses",
                None,
                &headers,
                body,
            ),
            Err(CredentialBrokerError::UnsupportedLease)
        ));

        let mut wrong_operation = lease(
            "openai",
            CredentialAuthKind::ApiKey,
            SYNTHETIC_KEY.as_bytes(),
        );
        wrong_operation.permission.operation =
            BrokerOperationId::parse("other-operation").expect("operation");
        assert!(matches!(
            adapter.prepare(
                wrong_operation,
                &Method::POST,
                "/responses",
                None,
                &headers,
                body,
            ),
            Err(CredentialBrokerError::UnsupportedLease)
        ));

        let mut missing_permission = lease(
            "openai",
            CredentialAuthKind::ApiKey,
            SYNTHETIC_KEY.as_bytes(),
        );
        missing_permission.grant.permissions.clear();
        assert!(matches!(
            adapter.prepare(
                missing_permission,
                &Method::POST,
                "/responses",
                None,
                &headers,
                body,
            ),
            Err(CredentialBrokerError::UnsupportedLease)
        ));

        let mut wrong_credential = lease(
            "openai",
            CredentialAuthKind::ApiKey,
            SYNTHETIC_KEY.as_bytes(),
        );
        wrong_credential.grant.credential_id =
            codewire_access::CredentialId::parse("different-credential").expect("credential ID");
        assert!(matches!(
            adapter.prepare(
                wrong_credential,
                &Method::POST,
                "/responses",
                None,
                &headers,
                body,
            ),
            Err(CredentialBrokerError::UnsupportedLease)
        ));
    }

    #[test]
    fn admits_any_crud_path_query_and_media_but_refuses_upgrades_and_oversize() {
        let adapter = OpenAiApiKeyAdapter::new().expect("adapter");
        let body = br#"{"input":"hello"}"#;
        let mut plain = request_headers();
        plain.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        for (method, path, query, headers, expected) in [
            (
                Method::GET,
                "/responses",
                None,
                request_headers(),
                "https://api.openai.com/v1/responses",
            ),
            (
                Method::POST,
                "/models",
                None,
                request_headers(),
                "https://api.openai.com/v1/models",
            ),
            (
                Method::POST,
                "/responses",
                Some("api-version=2"),
                request_headers(),
                "https://api.openai.com/v1/responses?api-version=2",
            ),
            (
                Method::POST,
                "/responses",
                None,
                plain,
                "https://api.openai.com/v1/responses",
            ),
        ] {
            let (sent, target, ..) = adapter
                .prepare(
                    lease(
                        "openai",
                        CredentialAuthKind::ApiKey,
                        SYNTHETIC_KEY.as_bytes(),
                    ),
                    &method,
                    path,
                    query,
                    &headers,
                    body,
                )
                .expect("transparent request")
                .into_parts();
            assert_eq!(sent, method);
            assert_eq!(target.as_str(), expected);
        }

        let mut websocket = request_headers();
        websocket.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        assert!(matches!(
            adapter.prepare(
                lease(
                    "openai",
                    CredentialAuthKind::ApiKey,
                    SYNTHETIC_KEY.as_bytes()
                ),
                &Method::POST,
                "/responses",
                None,
                &websocket,
                body,
            ),
            Err(CredentialBrokerError::RequestDenied)
        ));

        let oversized = vec![b'x'; MAX_REQUEST_BYTES + 1];
        assert!(matches!(
            adapter.prepare(
                lease(
                    "openai",
                    CredentialAuthKind::ApiKey,
                    SYNTHETIC_KEY.as_bytes()
                ),
                &Method::POST,
                "/responses",
                None,
                &request_headers(),
                &oversized,
            ),
            Err(CredentialBrokerError::RequestDenied)
        ));
    }

    #[test]
    fn invalid_material_fails_with_a_fixed_redacted_error() {
        let result = OpenAiApiKeyAdapter::new().expect("adapter").prepare(
            lease("openai", CredentialAuthKind::ApiKey, b"invalid\nkey"),
            &Method::POST,
            "/responses",
            None,
            &request_headers(),
            br#"{"input":"hello"}"#,
        );
        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("invalid header material must fail"),
        };
        assert_eq!(error, CredentialBrokerError::InvalidCredentialMaterial);
        let rendered = format!("{error:?} {error}");
        assert!(!rendered.contains("invalid\nkey"));
        assert!(!rendered.contains("Bearer"));

        let valid_bearer_grammar = "CW.TEST~OPENAI+VALUE/123==";
        assert!(
            OpenAiApiKeyAdapter::new()
                .expect("adapter")
                .prepare(
                    lease(
                        "openai",
                        CredentialAuthKind::ApiKey,
                        valid_bearer_grammar.as_bytes(),
                    ),
                    &Method::POST,
                    "/responses",
                    None,
                    &request_headers(),
                    br#"{"input":"hello"}"#,
                )
                .is_ok()
        );
    }

    #[test]
    fn response_byte_ceiling_fails_closed() {
        let prepared = OpenAiApiKeyAdapter::new()
            .expect("adapter")
            .prepare(
                lease(
                    "openai",
                    CredentialAuthKind::ApiKey,
                    SYNTHETIC_KEY.as_bytes(),
                ),
                &Method::POST,
                "/responses",
                None,
                &request_headers(),
                br#"{"input":"hello"}"#,
            )
            .expect("prepare request");
        let (_, _, _, _, mut response) = prepared.into_parts();
        response.max_body_bytes = 4;
        let (_, mut response) = response.begin(&HeaderMap::new()).expect("begin response");
        assert_eq!(
            response.push(b"1234").expect("bounded chunk"),
            Vec::<u8>::new()
        );
        assert_eq!(
            response.push(b"5"),
            Err(CredentialBrokerError::ResponseTooLarge)
        );
        assert_eq!(
            response.push(b"1"),
            Err(CredentialBrokerError::ResponseTooLarge)
        );
        assert_eq!(
            response.finish(),
            Err(CredentialBrokerError::ResponseTooLarge)
        );
    }

    #[test]
    fn transparent_responses_keep_repeated_headers_and_allowlists_still_refuse_them() {
        let prepared = OpenAiApiKeyAdapter::new()
            .expect("adapter")
            .prepare(
                lease(
                    "openai",
                    CredentialAuthKind::ApiKey,
                    SYNTHETIC_KEY.as_bytes(),
                ),
                &Method::POST,
                "/responses",
                None,
                &request_headers(),
                br#"{"input":"hello"}"#,
            )
            .expect("prepare request");
        let (_, _, _, _, response) = prepared.into_parts();
        let mut upstream_headers = HeaderMap::new();
        upstream_headers.append("x-repeated", HeaderValue::from_static("one"));
        upstream_headers.append("x-repeated", HeaderValue::from_static("two"));
        let (headers, _) = response.begin(&upstream_headers).expect("transparent");
        assert_eq!(headers.get_all("x-repeated").iter().count(), 2);

        // GitHub's closed policy reuses this type with an allowlist.
        let mut route = openai_responses_route();
        route.allowed_response_headers = vec!["x-repeated".to_owned()];
        let allowlisted =
            PreparedOpenAiResponse::from_route_redaction(&route, RedactionSet::new(["unused"]))
                .unwrap();
        assert!(matches!(
            allowlisted.begin(&upstream_headers),
            Err(CredentialBrokerError::ResponseDenied)
        ));
    }

    fn response_admission_prepared(
        kind: CredentialAuthKind,
        token: &str,
    ) -> (HeaderMap, PreparedOpenAiResponse) {
        let validator = OpenAiApiKeyAdapter::new().unwrap();
        let request = validator
            .validate_request(
                &Method::POST,
                "/responses",
                None,
                request_headers(),
                br#"{"input":"hello"}"#.to_vec(),
            )
            .unwrap();
        let prepared = match kind {
            CredentialAuthKind::ApiKey => validator
                .prepare_validated(lease("openai", kind, token.as_bytes()), request)
                .unwrap(),
            CredentialAuthKind::OAuth => {
                let bundle = oauth_bundle(false);
                let mut material: serde_json::Value =
                    serde_json::from_slice(bundle.as_bytes()).unwrap();
                material["access_token"] = json!(token);
                let adapter = OpenAiChatGptOAuthAdapter::new().unwrap();
                let credential = adapter
                    .credential_from_lease(lease(
                        "openai",
                        kind,
                        &serde_json::to_vec(&material).unwrap(),
                    ))
                    .unwrap();
                adapter.prepare_credential(credential, request).unwrap()
            }
            _ => unreachable!(),
        };
        let (_, _, headers, _, response) = prepared.into_parts();
        (headers, response)
    }

    fn assert_full_authorization_reflections(kind: CredentialAuthKind, in_headers: bool) {
        use base64::Engine as _;
        use base64::engine::general_purpose::{
            STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
        };

        for suffix in ["", "a", "ab"] {
            let token = format!("cw-f0-~~~~~~{suffix}");
            for engine in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
                let (outbound_headers, response) = response_admission_prepared(kind, &token);
                let authorization = outbound_headers.get(header::AUTHORIZATION).unwrap();
                assert!(authorization.is_sensitive());
                let encoded = engine.encode(authorization.as_bytes());
                // This regression must exercise a full-header encoding, not
                // accidentally match the existing raw-token encoding pattern.
                assert!(!encoded.contains(&engine.encode(token.as_bytes())));
                let mut upstream_headers = HeaderMap::new();
                if in_headers {
                    upstream_headers.insert(
                        "x-request-id",
                        HeaderValue::from_str(&format!("before:{encoded}:after")).unwrap(),
                    );
                }
                let (headers, mut response) = response.begin(&upstream_headers).unwrap();
                if in_headers {
                    assert_eq!(
                        headers.get("x-request-id").unwrap(),
                        "before:[REDACTED]:after"
                    );
                    continue;
                }

                let mut output = Vec::new();
                let mut expected = Vec::new();
                // Reuse one prepared response, separating each split case
                // with benign framing, rather than reopening an authority
                // for every possible chunk boundary.
                for split in 0..=encoded.len() {
                    output.extend(response.push(b"before:").unwrap());
                    output.extend(response.push(&encoded.as_bytes()[..split]).unwrap());
                    output.extend(response.push(b"").unwrap());
                    output.extend(response.push(&encoded.as_bytes()[split..]).unwrap());
                    output.extend(response.push(b":after\n").unwrap());
                    expected.extend_from_slice(b"before:[REDACTED]:after\n");
                }
                for byte in encoded.as_bytes() {
                    output.extend(response.push(std::slice::from_ref(byte)).unwrap());
                }
                expected.extend_from_slice(b"[REDACTED]");
                output.extend(response.finish().unwrap());
                assert_eq!(output, expected);
            }
        }
    }

    #[test]
    fn response_admission_oauth_redacts_full_authorization_header_encodings() {
        assert_full_authorization_reflections(CredentialAuthKind::OAuth, true);
    }

    #[test]
    fn response_admission_oauth_redacts_full_authorization_at_every_chunk_boundary() {
        assert_full_authorization_reflections(CredentialAuthKind::OAuth, false);
    }

    #[test]
    fn response_admission_api_key_retains_full_authorization_redaction() {
        assert_full_authorization_reflections(CredentialAuthKind::ApiKey, true);
        assert_full_authorization_reflections(CredentialAuthKind::ApiKey, false);
    }

    #[test]
    fn response_admission_rejects_nonidentity_or_ambiguous_encoding_before_headers() {
        for kind in [CredentialAuthKind::ApiKey, CredentialAuthKind::OAuth] {
            for mut upstream_headers in denied_encodings() {
                upstream_headers.insert("x-request-id", HeaderValue::from_static("benign"));
                let (_, response) = response_admission_prepared(kind, SYNTHETIC_KEY);
                assert!(
                    matches!(
                        response.begin(&upstream_headers),
                        Err(CredentialBrokerError::ResponseDenied)
                    ),
                    "{kind:?}: {upstream_headers:?}"
                );
            }
        }
    }

    #[test]
    fn response_admission_accepts_absent_or_single_identity_encoding() {
        for kind in [CredentialAuthKind::ApiKey, CredentialAuthKind::OAuth] {
            for mut upstream_headers in accepted_encodings() {
                upstream_headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/event-stream"),
                );
                let (_, response) = response_admission_prepared(kind, SYNTHETIC_KEY);
                let (headers, mut response) = response.begin(&upstream_headers).unwrap();
                assert!(headers.get(header::CONTENT_ENCODING).is_none_or(|value| {
                    value
                        .as_bytes()
                        .trim_ascii()
                        .eq_ignore_ascii_case(b"identity")
                }));
                assert_eq!(
                    headers.get(header::CONTENT_TYPE).unwrap(),
                    "text/event-stream"
                );
                let mut output = response.push(b"before:CW_TEST_OPENAI_").unwrap();
                output.extend(response.push(b"VALUE_123:after").unwrap());
                output.extend(response.finish().unwrap());
                assert_eq!(output, b"before:[REDACTED]:after");
            }
        }
    }
}
