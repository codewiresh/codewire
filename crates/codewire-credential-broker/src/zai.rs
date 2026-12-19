//! Z.ai / Zhipu AI (GLM) API adapter: a front-door-only transparent route to
//! `api.z.ai` and `open.bigmodel.cn`.
//!
//! Any CRUD request sent to an official Z.ai / BigModel host with this
//! environment's `cwp1_` placeholder in `Authorization: Bearer ...` or
//! `x-api-key: ...` reaches that exact host with the leased Z.ai / GLM API key
//! injected in the matching header (`Authorization: Bearer ...` for standard
//! and Coding Plan PaaS routes, `x-api-key: ...` when the guest presented
//! `x-api-key` for Anthropic-compatible routes) and responses redacted through
//! AV `RedactionSet`. No loopback route and no WebSockets.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use av_credential_proxy::{
    CredentialSource, ProxyInjectionConfig, ProxyResponseMode, ProxyRouteConfig, RedactionSet,
    StreamingRedactor, prepare_credentials, validate_proxy_route,
};
use codewire_access::{BIGMODEL_API_HOST, CredentialAuthKind, CredentialStatus, ZAI_API_HOST};
use http::{HeaderMap, Method};
use url::Url;

use crate::transparent::TransparentRequest;
use crate::{BrokerCredentialLease, CredentialBrokerError};

const PROVIDER: &str = "zai";
const SLOT: &str = "zai";
pub(crate) const ROUTE: &str = "zai-api";
pub(crate) const OPERATION: &str = "api";
const BASE_URL_GLOBAL: &str = "https://api.z.ai";
const BASE_URL_CN: &str = "https://open.bigmodel.cn";
const CREDENTIAL_KEY: &str = "ZAI_API_KEY";
const MAX_KEY_BYTES: usize = 1024;
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_RESPONSE_BYTES: usize = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InjectionMode {
    Bearer,
    XApiKey,
}

fn base_url_for_host(host: &str) -> Result<&'static str, CredentialBrokerError> {
    match host {
        ZAI_API_HOST => Ok(BASE_URL_GLOBAL),
        BIGMODEL_API_HOST => Ok(BASE_URL_CN),
        _ => Err(CredentialBrokerError::InvalidProviderPolicy),
    }
}

/// Immutable Z.ai / GLM API-key policy; it never accepts a caller-selected
/// destination outside the exact official Z.ai / BigModel API hosts.
pub struct ZaiApiKeyAdapter {
    bearer_route: ProxyRouteConfig,
    x_api_key_route: ProxyRouteConfig,
}

impl ZaiApiKeyAdapter {
    pub fn new() -> Result<Self, CredentialBrokerError> {
        let bearer_route = bearer_route();
        validate_proxy_route(ROUTE, &bearer_route, false, false)
            .map_err(|_| CredentialBrokerError::InvalidProviderPolicy)?;
        let x_api_key_route = x_api_key_route();
        validate_proxy_route(ROUTE, &x_api_key_route, false, false)
            .map_err(|_| CredentialBrokerError::InvalidProviderPolicy)?;
        Ok(Self {
            bearer_route,
            x_api_key_route,
        })
    }

    /// Run before requesting a lease or reading protected storage.
    pub fn validate_request(
        &self,
        host: &str,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<ValidatedZaiRequest, CredentialBrokerError> {
        let base_url = base_url_for_host(host)?;
        let injection = if headers.contains_key("x-api-key") {
            InjectionMode::XApiKey
        } else {
            InjectionMode::Bearer
        };
        Ok(ValidatedZaiRequest {
            base_url,
            injection,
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

    /// Consume one exact operation lease and inject the API key in the
    /// header shape matching the guest request (`Authorization: Bearer <key>`
    /// or `x-api-key: <key>`).
    pub fn prepare_validated<L: BrokerCredentialLease>(
        &self,
        lease: L,
        request: ValidatedZaiRequest,
    ) -> Result<PreparedZaiRequest, CredentialBrokerError> {
        validate_lease(&lease)?;
        let target = request.inner.target(request.base_url)?;
        let mut headers = request.inner.outbound_headers(&[]);
        let route = match request.injection {
            InjectionMode::Bearer => &self.bearer_route,
            InjectionMode::XApiKey => &self.x_api_key_route,
        };
        lease.with_material(|material| {
            let value = std::str::from_utf8(material)
                .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
            if value.is_empty()
                || value.len() > MAX_KEY_BYTES
                || !value.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(CredentialBrokerError::InvalidCredentialMaterial);
            }
            let prepared = prepare_credentials(
                route,
                &Material {
                    key: CREDENTIAL_KEY,
                    value,
                },
                &request.inner.body,
            )
            .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
            headers.insert(
                prepared.injection_name().clone(),
                prepared.injection_value().clone(),
            );
            let (body, redaction) = prepared.into_body_and_redaction();
            Ok(PreparedZaiRequest {
                method: request.inner.method,
                target,
                headers,
                body,
                response: PreparedZaiResponse {
                    redaction,
                    max_body_bytes: MAX_RESPONSE_BYTES,
                },
            })
        })
    }
}

impl Default for ZaiApiKeyAdapter {
    fn default() -> Self {
        Self::new().expect("built-in Z.ai policy must be valid")
    }
}

/// Credential-free validated request; its private fields prevent route
/// changes between validation and lease consumption.
#[derive(Clone)]
pub struct ValidatedZaiRequest {
    base_url: &'static str,
    injection: InjectionMode,
    inner: TransparentRequest,
}

impl ValidatedZaiRequest {
    /// The request as the environment sent it, aimed at the pinned origin:
    /// for a front-door request carrying no placeholder, forwarded only when
    /// the untouched-forward rule admits it.
    pub(crate) fn into_forwarded(
        self,
    ) -> Result<(Method, Url, HeaderMap, Vec<u8>), CredentialBrokerError> {
        let target = self.inner.target(self.base_url)?;
        let TransparentRequest {
            method,
            headers,
            body,
            ..
        } = self.inner;
        Ok((method, target, headers, body))
    }
}

/// Secret-bearing broker-only plan. No Debug, Clone, or serialization.
pub struct PreparedZaiRequest {
    method: Method,
    target: Url,
    headers: HeaderMap,
    body: Vec<u8>,
    response: PreparedZaiResponse,
}

impl PreparedZaiRequest {
    pub fn into_parts(self) -> (Method, Url, HeaderMap, Vec<u8>, PreparedZaiResponse) {
        (
            self.method,
            self.target,
            self.headers,
            self.body,
            self.response,
        )
    }
}

/// One response's AV redaction state. Call `begin` before any child-visible
/// headers or body bytes; content-coding rejection comes first.
pub struct PreparedZaiResponse {
    redaction: RedactionSet,
    max_body_bytes: usize,
}

impl PreparedZaiResponse {
    pub fn begin(
        self,
        upstream: &HeaderMap,
    ) -> Result<(HeaderMap, ZaiStreamingResponse), CredentialBrokerError> {
        let headers = crate::transparent::response_headers(upstream, &self.redaction)?;
        Ok((
            headers,
            ZaiStreamingResponse {
                redactor: self.redaction.into_streaming(),
                max_body_bytes: self.max_body_bytes,
                received_body_bytes: 0,
                terminal_error: None,
            },
        ))
    }
}

/// Byte-bounded redaction without parsing or rewriting SSE event framing.
pub struct ZaiStreamingResponse {
    redactor: StreamingRedactor,
    max_body_bytes: usize,
    received_body_bytes: usize,
    terminal_error: Option<CredentialBrokerError>,
}

impl ZaiStreamingResponse {
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<u8>, CredentialBrokerError> {
        if let Some(error) = self.terminal_error {
            return Err(error);
        }
        let Some(total) = self
            .received_body_bytes
            .checked_add(chunk.len())
            .filter(|total| *total <= self.max_body_bytes)
        else {
            self.terminal_error = Some(CredentialBrokerError::ResponseTooLarge);
            return Err(CredentialBrokerError::ResponseTooLarge);
        };
        self.received_body_bytes = total;
        Ok(self.redactor.push(chunk))
    }

    pub fn finish(mut self) -> Result<Vec<u8>, CredentialBrokerError> {
        if let Some(error) = self.terminal_error {
            return Err(error);
        }
        Ok(self.redactor.finish())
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

fn validate_lease(lease: &impl BrokerCredentialLease) -> Result<(), CredentialBrokerError> {
    let metadata = lease.credential_metadata();
    let grant = lease.grant();
    let permission = lease.permission();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CredentialBrokerError::UnsupportedLease)?
        .as_secs();
    if metadata.provider.as_str() != PROVIDER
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
        || permission.route.as_str() != ROUTE
        || !grant.permissions.contains(permission)
    {
        return Err(CredentialBrokerError::UnsupportedLease);
    }
    Ok(())
}

fn route_with_injection(profile: &str, header: &str, prefix: &str) -> ProxyRouteConfig {
    ProxyRouteConfig {
        profile: profile.into(),
        base_url: BASE_URL_GLOBAL.into(),
        secret_key: String::new(),
        header: String::new(),
        header_prefix: String::new(),
        injection: Some(ProxyInjectionConfig::Header {
            secret_key: CREDENTIAL_KEY.into(),
            header: header.into(),
            prefix: prefix.into(),
        }),
        body_substitutions: BTreeMap::new(),
        allowed_methods: ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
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

pub(crate) fn bearer_route() -> ProxyRouteConfig {
    route_with_injection("codewire-zai-api-key", "authorization", "Bearer ")
}

fn x_api_key_route() -> ProxyRouteConfig {
    route_with_injection("codewire-zai-x-api-key", "x-api-key", "")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use codewire_access::{
        AccessProfileId, BrokerOperationId, BrokerRouteId, CapabilitySlot, CredentialId,
        CredentialMetadata, DerivedGrant, EnvironmentId, GrantPermission, GrantProfile, Owner,
        OwnerId, Placement, ProviderId,
    };

    use super::*;

    struct TestLease {
        metadata: CredentialMetadata,
        grant: DerivedGrant,
        permission: GrantPermission,
        material: Vec<u8>,
    }

    impl BrokerCredentialLease for TestLease {
        fn credential_metadata(&self) -> &CredentialMetadata {
            &self.metadata
        }
        fn grant(&self) -> &DerivedGrant {
            &self.grant
        }
        fn permission(&self) -> &GrantPermission {
            &self.permission
        }
        fn material_generation(&self) -> u64 {
            1
        }
        fn with_material<T>(self, f: impl FnOnce(&[u8]) -> T) -> T {
            f(&self.material)
        }
    }

    fn zai_lease(material: &[u8]) -> TestLease {
        let id = CredentialId::parse("cred-zai-synthetic").unwrap();
        let permission = GrantPermission {
            operation: BrokerOperationId::parse(OPERATION).unwrap(),
            route: BrokerRouteId::parse(ROUTE).unwrap(),
        };
        TestLease {
            metadata: CredentialMetadata {
                id: id.clone(),
                placement: Placement::Platform,
                owner: Owner::User(OwnerId::parse("user-synthetic").unwrap()),
                provider: ProviderId::parse(PROVIDER).unwrap(),
                authentication_kind: CredentialAuthKind::ApiKey,
                display_name: "zai-synthetic".into(),
                account_hint: None,
                ssh_public_key: None,
                registry_binding: None,
                bound_binding: None,
                status: CredentialStatus::Active,
                expires_at_unix: None,
                revocation_generation: 1,
            },
            grant: DerivedGrant {
                environment_id: EnvironmentId::parse("env-synthetic").unwrap(),
                environment_generation: 1,
                profile: Some(GrantProfile {
                    id: AccessProfileId::parse("prof-synthetic").unwrap(),
                    revision: 1,
                }),
                capability_slot: CapabilitySlot::zai(),
                credential_id: id,
                credential_revocation_generation: 1,
                expires_at_unix: None,
                permissions: BTreeSet::from([permission.clone()]),
            },
            permission,
            material: material.to_vec(),
        }
    }

    #[test]
    fn injects_bearer_authorization_across_official_hosts_and_redacts_response() {
        let adapter = ZaiApiKeyAdapter::new().unwrap();
        let secret = b"0123456789abcdef0123456789abcdef.SyntheticSecret";
        for (host, path, expected_url) in [
            (
                ZAI_API_HOST,
                "/api/paas/v4/chat/completions",
                "https://api.z.ai/api/paas/v4/chat/completions",
            ),
            (
                ZAI_API_HOST,
                "/api/coding/paas/v4/chat/completions",
                "https://api.z.ai/api/coding/paas/v4/chat/completions",
            ),
            (
                BIGMODEL_API_HOST,
                "/api/paas/v4/chat/completions",
                "https://open.bigmodel.cn/api/paas/v4/chat/completions",
            ),
        ] {
            let mut guest_headers = HeaderMap::new();
            guest_headers.insert("authorization", "Bearer cwp1_placeholder".parse().unwrap());
            let validated = adapter
                .validate_request(host, &Method::POST, path, None, guest_headers, Vec::new())
                .unwrap();
            let prepared = adapter
                .prepare_validated(zai_lease(secret), validated)
                .unwrap();
            let (method, target, headers, _body, response_policy) = prepared.into_parts();
            assert_eq!(method, Method::POST);
            assert_eq!(target.as_str(), expected_url);
            assert_eq!(
                headers.get("authorization").unwrap().to_str().unwrap(),
                format!("Bearer {}", std::str::from_utf8(secret).unwrap())
            );
            assert!(headers.get("x-api-key").is_none());

            let (_resp_headers, mut stream) = response_policy.begin(&HeaderMap::new()).unwrap();
            let mut out = stream
                .push(b"echoed 0123456789abcdef0123456789abcdef.SyntheticSecret here")
                .unwrap();
            out.extend(stream.finish().unwrap());
            let text = String::from_utf8(out).unwrap();
            assert!(!text.contains("0123456789abcdef0123456789abcdef.SyntheticSecret"));
        }
    }

    #[test]
    fn injects_x_api_key_when_guest_presents_x_api_key_for_anthropic_endpoint() {
        let adapter = ZaiApiKeyAdapter::new().unwrap();
        let secret = b"0123456789abcdef0123456789abcdef.AnthropicSecret";
        let mut guest_headers = HeaderMap::new();
        guest_headers.insert("x-api-key", "cwp1_placeholder".parse().unwrap());
        let validated = adapter
            .validate_request(
                ZAI_API_HOST,
                &Method::POST,
                "/api/anthropic/v1/messages",
                None,
                guest_headers,
                Vec::new(),
            )
            .unwrap();
        let prepared = adapter
            .prepare_validated(zai_lease(secret), validated)
            .unwrap();
        let (_method, target, headers, _body, _response) = prepared.into_parts();
        assert_eq!(
            target.as_str(),
            "https://api.z.ai/api/anthropic/v1/messages"
        );
        assert_eq!(
            headers.get("x-api-key").unwrap().to_str().unwrap(),
            std::str::from_utf8(secret).unwrap()
        );
        assert!(headers.get("authorization").is_none());
    }

    #[test]
    fn rejects_non_official_hosts_and_bad_material() {
        let adapter = ZaiApiKeyAdapter::new().unwrap();
        for host in ["evil.example.com", "z.ai", "bigmodel.cn"] {
            assert!(matches!(
                adapter.validate_request(
                    host,
                    &Method::GET,
                    "/api/paas/v4/models",
                    None,
                    HeaderMap::new(),
                    Vec::new()
                ),
                Err(CredentialBrokerError::InvalidProviderPolicy)
            ));
        }
        for bad in [&b""[..], &b"zai has space"[..], &b"zai\nnewline"[..]] {
            let validated = adapter
                .validate_request(
                    ZAI_API_HOST,
                    &Method::GET,
                    "/api/paas/v4/models",
                    None,
                    HeaderMap::new(),
                    Vec::new(),
                )
                .unwrap();
            assert!(matches!(
                adapter.prepare_validated(zai_lease(bad), validated),
                Err(CredentialBrokerError::InvalidCredentialMaterial)
            ));
        }
    }
}
