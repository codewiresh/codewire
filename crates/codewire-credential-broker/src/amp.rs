//! Amp API adapter: a front-door-only transparent route to `ampcode.com`.
//!
//! Any CRUD request `amp` sends to `ampcode.com` with this environment's
//! `cwp1_` placeholder in `Authorization: Bearer ...` reaches `ampcode.com`
//! with the leased `AMP_API_KEY` injected in `Authorization: Bearer ...` and
//! responses redacted through AV `RedactionSet`. No loopback route and no
//! WebSockets.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use av_credential_proxy::{
    CredentialSource, ProxyInjectionConfig, ProxyResponseMode, ProxyRouteConfig, RedactionSet,
    StreamingRedactor, prepare_credentials, validate_proxy_route,
};
use codewire_access::{CredentialAuthKind, CredentialStatus};
use http::{HeaderMap, Method};
use url::Url;

use crate::transparent::TransparentRequest;
use crate::{BrokerCredentialLease, CredentialBrokerError};

const PROVIDER: &str = "amp";
const SLOT: &str = "amp";
pub(crate) const ROUTE: &str = "amp-api";
pub(crate) const OPERATION: &str = "api";
pub(crate) const BASE_URL: &str = "https://ampcode.com";
const CREDENTIAL_KEY: &str = "AMP_API_KEY";
const MAX_KEY_BYTES: usize = 1024;
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_RESPONSE_BYTES: usize = 256 * 1024 * 1024;

/// Immutable Amp API-key policy; it never accepts a caller-selected destination.
pub struct AmpApiKeyAdapter {
    route: ProxyRouteConfig,
}

impl AmpApiKeyAdapter {
    pub fn new() -> Result<Self, CredentialBrokerError> {
        let route = route();
        validate_proxy_route(ROUTE, &route, false, false)
            .map_err(|_| CredentialBrokerError::InvalidProviderPolicy)?;
        Ok(Self { route })
    }

    /// Run before requesting a lease or reading protected storage.
    pub fn validate_request(
        &self,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<ValidatedAmpRequest, CredentialBrokerError> {
        Ok(ValidatedAmpRequest(TransparentRequest::admit(
            method,
            path,
            query,
            headers,
            body,
            MAX_REQUEST_BYTES,
        )?))
    }

    /// Consume one exact operation lease and inject the API key in
    /// `Authorization: Bearer <AMP_API_KEY>`.
    pub fn prepare_validated<L: BrokerCredentialLease>(
        &self,
        lease: L,
        request: ValidatedAmpRequest,
    ) -> Result<PreparedAmpRequest, CredentialBrokerError> {
        validate_lease(&lease)?;
        let target = request.0.target(BASE_URL)?;
        let mut headers = request.0.outbound_headers(&[]);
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
                &self.route,
                &Material {
                    key: CREDENTIAL_KEY,
                    value,
                },
                &request.0.body,
            )
            .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
            headers.insert(
                prepared.injection_name().clone(),
                prepared.injection_value().clone(),
            );
            let (body, redaction) = prepared.into_body_and_redaction();
            Ok(PreparedAmpRequest {
                method: request.0.method,
                target,
                headers,
                body,
                response: PreparedAmpResponse {
                    redaction,
                    max_body_bytes: MAX_RESPONSE_BYTES,
                },
            })
        })
    }
}

impl Default for AmpApiKeyAdapter {
    fn default() -> Self {
        Self::new().expect("built-in Amp policy must be valid")
    }
}

/// Credential-free validated request; its private field prevents route
/// changes between validation and lease consumption.
#[derive(Clone)]
pub struct ValidatedAmpRequest(TransparentRequest);

impl ValidatedAmpRequest {
    /// The request as the environment sent it, aimed at the pinned origin:
    /// for a front-door request carrying no placeholder, forwarded only when
    /// the untouched-forward rule admits it.
    pub(crate) fn into_forwarded(
        self,
    ) -> Result<(Method, Url, HeaderMap, Vec<u8>), CredentialBrokerError> {
        let target = self.0.target(BASE_URL)?;
        let TransparentRequest {
            method,
            headers,
            body,
            ..
        } = self.0;
        Ok((method, target, headers, body))
    }
}

/// Secret-bearing broker-only plan. No Debug, Clone, or serialization.
pub struct PreparedAmpRequest {
    method: Method,
    target: Url,
    headers: HeaderMap,
    body: Vec<u8>,
    response: PreparedAmpResponse,
}

impl PreparedAmpRequest {
    pub fn into_parts(self) -> (Method, Url, HeaderMap, Vec<u8>, PreparedAmpResponse) {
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
pub struct PreparedAmpResponse {
    redaction: RedactionSet,
    max_body_bytes: usize,
}

impl PreparedAmpResponse {
    pub fn begin(
        self,
        upstream: &HeaderMap,
    ) -> Result<(HeaderMap, AmpStreamingResponse), CredentialBrokerError> {
        let headers = crate::transparent::response_headers(upstream, &self.redaction)?;
        Ok((
            headers,
            AmpStreamingResponse {
                redactor: self.redaction.into_streaming(),
                max_body_bytes: self.max_body_bytes,
                received_body_bytes: 0,
                terminal_error: None,
            },
        ))
    }
}

/// Byte-bounded redaction without parsing or rewriting SSE event framing.
pub struct AmpStreamingResponse {
    redactor: StreamingRedactor,
    max_body_bytes: usize,
    received_body_bytes: usize,
    terminal_error: Option<CredentialBrokerError>,
}

impl AmpStreamingResponse {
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

pub(crate) fn route() -> ProxyRouteConfig {
    ProxyRouteConfig {
        profile: "codewire-amp-api-key".into(),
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

    fn amp_lease(material: &[u8]) -> TestLease {
        let id = CredentialId::parse("cred-amp-synthetic").unwrap();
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
                display_name: "amp-synthetic".into(),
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
                capability_slot: CapabilitySlot::amp(),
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
    fn injects_bearer_authorization_and_redacts_key_in_response() {
        let adapter = AmpApiKeyAdapter::new().unwrap();
        let secret = b"sgamp_synthetic_test_key_0123456789abcdef";
        let mut guest_headers = HeaderMap::new();
        guest_headers.insert("authorization", "Bearer cwp1_placeholder".parse().unwrap());
        let validated = adapter
            .validate_request(
                &Method::GET,
                "/api/v2/workspace/threads",
                Some("limit=10"),
                guest_headers,
                Vec::new(),
            )
            .unwrap();
        let prepared = adapter
            .prepare_validated(amp_lease(secret), validated)
            .unwrap();
        let (method, target, headers, _body, response_policy) = prepared.into_parts();
        assert_eq!(method, Method::GET);
        assert_eq!(
            target.as_str(),
            "https://ampcode.com/api/v2/workspace/threads?limit=10"
        );
        assert_eq!(
            headers.get("authorization").unwrap().to_str().unwrap(),
            format!("Bearer {}", std::str::from_utf8(secret).unwrap())
        );

        let (_resp_headers, mut stream) = response_policy.begin(&HeaderMap::new()).unwrap();
        let mut out = stream
            .push(b"echoed sgamp_synthetic_test_key_0123456789abcdef here")
            .unwrap();
        out.extend(stream.finish().unwrap());
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("sgamp_synthetic_test_key_0123456789abcdef"));
    }

    #[test]
    fn rejects_empty_or_non_graphic_material() {
        let adapter = AmpApiKeyAdapter::new().unwrap();
        for bad in [
            &b""[..],
            &b"sgamp_has space"[..],
            &b"sgamp_has\nnewline"[..],
        ] {
            let validated = adapter
                .validate_request(
                    &Method::GET,
                    "/api/test",
                    None,
                    HeaderMap::new(),
                    Vec::new(),
                )
                .unwrap();
            assert!(matches!(
                adapter.prepare_validated(amp_lease(bad), validated),
                Err(CredentialBrokerError::InvalidCredentialMaterial)
            ));
        }
    }
}
