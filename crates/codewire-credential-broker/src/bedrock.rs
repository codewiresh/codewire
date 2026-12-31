//! AWS Bedrock runtime adapter: a front-door-only SigV4 route to
//! `bedrock-runtime.<region>.amazonaws.com`.
//!
//! Claude Code (and stock Bedrock clients) send inference requests carrying
//! this environment's placeholder in `x-codewire-bedrock-auth`. The broker
//! strips all guest auth and `x-amz-*` headers, computes an AWS Signature V4
//! signature (`service = "bedrock"`, real SHA-256 payload hash via
//! `SignableBody::Bytes`, double-encoded `{modelId}`) using the leased AWS
//! IAM access keys, and streams responses (including binary
//! `application/vnd.amazon.eventstream`) through `av-credential-proxy`'s
//! `StreamingRedactor`.

use std::time::{SystemTime, UNIX_EPOCH};

use av_credential_proxy::{RedactionSet, StreamingRedactor};
use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningParams,
    SigningSettings, sign,
};
use aws_sigv4::sign::v4;
use aws_smithy_runtime_api::client::identity::Identity;
use codewire_access::{
    BEDROCK_AUTH_HEADER, CredentialStatus, bedrock_region_from_host, bedrock_runtime_host,
    validate_aws_access_key_id, validate_aws_secret_access_key, validate_bedrock_region,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::transparent::TransparentRequest;
use crate::{BrokerCredentialLease, CredentialBrokerError};

const PROVIDER: &str = "anthropic";
const SLOT: &str = "anthropic";
pub(crate) const ROUTE: &str = "bedrock-api";
pub(crate) const OPERATION: &str = "invoke";
const SIGV4_SERVICE: &str = "bedrock";
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_RESPONSE_BYTES: usize = 256 * 1024 * 1024;
const MAX_MODEL_ID_BYTES: usize = 512;
const STREAMING_SESSION_TOKEN_SLICE_BYTES: usize = 48;

const ALLOWED_ACTIONS: [&str; 5] = [
    "invoke",
    "invoke-with-response-stream",
    "converse",
    "converse-stream",
    "count-tokens",
];

/// Protected material stored for an AWS Bedrock credential.
///
/// Zeroized on drop. Never logged, cloned, or serialized to non-protected
/// destinations.
#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct BedrockMaterial {
    pub access_key_id: String,
    pub secret_access_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
}

impl BedrockMaterial {
    pub fn validate(&self) -> Result<(), CredentialBrokerError> {
        validate_aws_access_key_id(&self.access_key_id)
            .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
        validate_aws_secret_access_key(&self.secret_access_key)
            .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
        if let Some(token) = &self.session_token
            && (token.is_empty()
                || token.len() > 4096
                || !token.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(CredentialBrokerError::InvalidCredentialMaterial);
        }
        Ok(())
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, CredentialBrokerError> {
        let material: Self = serde_json::from_slice(bytes)
            .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
        material.validate()?;
        Ok(material)
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>, CredentialBrokerError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)
    }

    pub(crate) fn clone_for_signing(&self) -> Self {
        Self {
            access_key_id: self.access_key_id.clone(),
            secret_access_key: self.secret_access_key.clone(),
            session_token: self.session_token.clone(),
        }
    }
}

/// Immutable AWS Bedrock SigV4 adapter.
#[derive(Default)]
pub struct BedrockAdapter;

impl BedrockAdapter {
    pub fn new() -> Self {
        Self
    }

    /// Validate method, region host, inference-only path, query, headers, and
    /// body bounds before requesting a lease or touching protected storage.
    pub fn validate_request(
        &self,
        intercepted_host: &str,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<ValidatedBedrockRequest, CredentialBrokerError> {
        let region = bedrock_region_from_host(intercepted_host)
            .ok_or(CredentialBrokerError::RequestDenied)?;
        let request =
            TransparentRequest::admit(method, path, query, headers, body, MAX_REQUEST_BYTES)?;
        Ok(ValidatedBedrockRequest { request, region })
    }

    /// Consume one exact Bedrock operation lease and sign the request with
    /// AWS Signature V4 (`service = "bedrock"`).
    pub fn prepare_validated<L: BrokerCredentialLease>(
        &self,
        lease: L,
        validated: ValidatedBedrockRequest,
    ) -> Result<PreparedBedrockRequest, CredentialBrokerError> {
        self.prepare_validated_at(lease, validated, SystemTime::now())
    }

    /// [`Self::prepare_validated`] with an explicit signing timestamp for
    /// deterministic SigV4 golden tests.
    pub fn prepare_validated_at<L: BrokerCredentialLease>(
        &self,
        lease: L,
        validated: ValidatedBedrockRequest,
        signing_time: SystemTime,
    ) -> Result<PreparedBedrockRequest, CredentialBrokerError> {
        let credential_region = validate_lease(&lease)?;
        if credential_region != validated.region {
            return Err(CredentialBrokerError::RequestDenied);
        }
        // Only POST inference paths without query strings may be signed with
        // the leased AWS credentials. Foreign (user-owned) requests are
        // forwarded untouched without reaching here.
        if validated.request.method != Method::POST || validated.request.query.is_some() {
            return Err(CredentialBrokerError::RequestDenied);
        }
        validate_bedrock_inference_path(&validated.request.path)?;

        let pinned_host = bedrock_runtime_host(credential_region)
            .ok_or(CredentialBrokerError::InvalidProviderPolicy)?;
        let base_url = format!("https://{pinned_host}");
        let target = validated.request.target(&base_url)?;
        let headers = strip_bedrock_request_headers(&validated.request);
        let body = validated.request.body;

        lease.with_material(|raw| {
            let material = BedrockMaterial::from_json_bytes(raw)?;
            prepare_with_material(
                validated.request.method,
                target,
                headers,
                body,
                &material,
                credential_region,
                signing_time,
            )
        })
    }

    /// Sign a validated Bedrock request using already-exchanged short-lived
    /// AWS STS credentials (`CredentialAuthKind::AwsWebIdentity`), after the
    /// caller has already validated and consumed the lease.
    pub fn prepare_validated_web_identity(
        &self,
        credential_region: &'static str,
        validated: ValidatedBedrockRequest,
        material: &BedrockMaterial,
    ) -> Result<PreparedBedrockRequest, CredentialBrokerError> {
        self.prepare_validated_web_identity_at(
            credential_region,
            validated,
            material,
            SystemTime::now(),
        )
    }

    /// [`Self::prepare_validated_web_identity`] with an explicit signing
    /// timestamp for deterministic SigV4 golden tests.
    pub fn prepare_validated_web_identity_at(
        &self,
        credential_region: &'static str,
        validated: ValidatedBedrockRequest,
        material: &BedrockMaterial,
        signing_time: SystemTime,
    ) -> Result<PreparedBedrockRequest, CredentialBrokerError> {
        if credential_region != validated.region {
            return Err(CredentialBrokerError::RequestDenied);
        }
        if validated.request.method != Method::POST || validated.request.query.is_some() {
            return Err(CredentialBrokerError::RequestDenied);
        }
        validate_bedrock_inference_path(&validated.request.path)?;
        material.validate()?;

        let pinned_host = bedrock_runtime_host(credential_region)
            .ok_or(CredentialBrokerError::InvalidProviderPolicy)?;
        let base_url = format!("https://{pinned_host}");
        let target = validated.request.target(&base_url)?;
        let headers = strip_bedrock_request_headers(&validated.request);
        let body = validated.request.body;

        prepare_with_material(
            validated.request.method,
            target,
            headers,
            body,
            material,
            credential_region,
            signing_time,
        )
    }
}

fn prepare_with_material(
    method: Method,
    target: Url,
    mut headers: HeaderMap,
    body: Vec<u8>,
    material: &BedrockMaterial,
    credential_region: &'static str,
    signing_time: SystemTime,
) -> Result<PreparedBedrockRequest, CredentialBrokerError> {
    let credentials = Credentials::new(
        material.access_key_id.clone(),
        material.secret_access_key.clone(),
        material.session_token.clone(),
        None,
        "codewire-bedrock-broker",
    );
    sign_bedrock_request(
        &method,
        &target,
        &mut headers,
        &body,
        &credentials,
        credential_region,
        signing_time,
    )?;

    let header_redaction = build_header_redaction(material);
    let body_redaction = build_streaming_redaction(material);
    Ok(PreparedBedrockRequest {
        method,
        target,
        headers,
        body,
        response: PreparedBedrockResponse {
            header_redaction,
            body_redaction,
            max_body_bytes: MAX_RESPONSE_BYTES,
        },
    })
}

/// Credential-free validated Bedrock request bound to its intercepted region.
#[derive(Clone)]
pub struct ValidatedBedrockRequest {
    request: TransparentRequest,
    region: &'static str,
}

impl ValidatedBedrockRequest {
    pub fn region(&self) -> &'static str {
        self.region
    }

    /// The request as the environment sent it, aimed at the pinned regional
    /// Bedrock runtime origin: for a front-door request carrying no
    /// placeholder, forwarded untouched according to network policy.
    pub(crate) fn into_forwarded(
        self,
    ) -> Result<(Method, Url, HeaderMap, Vec<u8>), CredentialBrokerError> {
        let host = bedrock_runtime_host(self.region)
            .ok_or(CredentialBrokerError::InvalidProviderPolicy)?;
        let target = self.request.target(&format!("https://{host}"))?;
        let TransparentRequest {
            method,
            headers,
            body,
            ..
        } = self.request;
        Ok((method, target, headers, body))
    }
}

/// Secret-bearing broker-only plan. No Debug, Clone, or serialization.
pub struct PreparedBedrockRequest {
    method: Method,
    target: Url,
    headers: HeaderMap,
    body: Vec<u8>,
    response: PreparedBedrockResponse,
}

impl PreparedBedrockRequest {
    pub fn into_parts(self) -> (Method, Url, HeaderMap, Vec<u8>, PreparedBedrockResponse) {
        (
            self.method,
            self.target,
            self.headers,
            self.body,
            self.response,
        )
    }
}

/// One Bedrock response's redaction state. Uses full token patterns on headers
/// and bounded-length patterns on streaming bodies so binary EventStream
/// frames stream without buffering jitter.
pub struct PreparedBedrockResponse {
    header_redaction: RedactionSet,
    body_redaction: RedactionSet,
    max_body_bytes: usize,
}

impl PreparedBedrockResponse {
    pub fn begin(
        self,
        upstream: &HeaderMap,
    ) -> Result<(HeaderMap, BedrockStreamingResponse), CredentialBrokerError> {
        let headers = crate::transparent::response_headers(upstream, &self.header_redaction)?;
        Ok((
            headers,
            BedrockStreamingResponse {
                redactor: self.body_redaction.into_streaming(),
                max_body_bytes: self.max_body_bytes,
                received_body_bytes: 0,
                terminal_error: None,
            },
        ))
    }
}

/// Byte-bounded streaming redactor for JSON and binary EventStream responses.
/// Passes raw bytes untouched when no secret is reflected, preserving
/// `application/vnd.amazon.eventstream` framing and CRC32 checksums.
pub struct BedrockStreamingResponse {
    redactor: StreamingRedactor,
    max_body_bytes: usize,
    received_body_bytes: usize,
    terminal_error: Option<CredentialBrokerError>,
}

impl BedrockStreamingResponse {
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

fn build_header_redaction(material: &BedrockMaterial) -> RedactionSet {
    let mut patterns: Vec<&[u8]> = vec![
        material.access_key_id.as_bytes(),
        material.secret_access_key.as_bytes(),
    ];
    if let Some(token) = &material.session_token {
        patterns.push(token.as_bytes());
    }
    RedactionSet::new(patterns)
}

fn build_streaming_redaction(material: &BedrockMaterial) -> RedactionSet {
    let mut patterns: Vec<&[u8]> = vec![
        material.access_key_id.as_bytes(),
        material.secret_access_key.as_bytes(),
    ];
    if let Some(token) = &material.session_token {
        let bytes = token.as_bytes();
        let slice_len = bytes.len().min(STREAMING_SESSION_TOKEN_SLICE_BYTES);
        patterns.push(&bytes[..slice_len]);
    }
    RedactionSet::new(patterns)
}

/// Strip framing, guest auth, placeholder, and all `x-amz-*` headers before
/// SigV4 signing. Preserves `x-amzn-bedrock-*` headers.
fn strip_bedrock_request_headers(request: &TransparentRequest) -> HeaderMap {
    let mut outbound = request.outbound_headers(&[BEDROCK_AUTH_HEADER]);
    let amz_names: Vec<HeaderName> = outbound
        .keys()
        .filter(|name| name.as_str().starts_with("x-amz-"))
        .cloned()
        .collect();
    for name in amz_names {
        outbound.remove(&name);
    }
    outbound
}

/// Sign `target` + `headers` + `body` with AWS Signature V4 (`service="bedrock"`,
/// real SHA-256 payload hash, double URI-encoding of `{modelId}`).
fn sign_bedrock_request(
    method: &Method,
    target: &Url,
    headers: &mut HeaderMap,
    body: &[u8],
    credentials: &Credentials,
    region: &str,
    signing_time: SystemTime,
) -> Result<(), CredentialBrokerError> {
    let header_pairs: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| {
            let text = value
                .to_str()
                .map_err(|_| CredentialBrokerError::RequestDenied)?;
            Ok((name.as_str().to_owned(), text.to_owned()))
        })
        .collect::<Result<_, _>>()?;
    let signable_request = SignableRequest::new(
        method.as_str(),
        target.as_str(),
        header_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        SignableBody::Bytes(body),
    )
    .map_err(|_| CredentialBrokerError::RequestDenied)?;

    let identity: Identity = credentials.clone().into();
    let mut settings = SigningSettings::default();
    settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
    settings.percent_encoding_mode = PercentEncodingMode::Double;

    let signing_params: SigningParams<'_> = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name(SIGV4_SERVICE)
        .time(signing_time)
        .settings(settings)
        .build()
        .map_err(|_| CredentialBrokerError::InvalidProviderPolicy)?
        .into();

    let (instructions, _) = sign(signable_request, &signing_params)
        .map_err(|_| CredentialBrokerError::InvalidProviderPolicy)?
        .into_parts();
    let (signed_headers, query_params) = instructions.into_parts();
    if !query_params.is_empty() {
        return Err(CredentialBrokerError::InvalidProviderPolicy);
    }
    for header in signed_headers {
        let mut value = HeaderValue::from_str(header.value())
            .map_err(|_| CredentialBrokerError::InvalidProviderPolicy)?;
        value.set_sensitive(
            header.sensitive() || matches!(header.name(), "authorization" | "x-amz-security-token"),
        );
        headers.insert(HeaderName::from_static(header.name()), value);
    }
    Ok(())
}

/// Admit only `/model/{modelId}/{action}` where `{action}` is one of the five
/// Bedrock runtime inference endpoints and `{modelId}` is a safe single path
/// segment (allowing percent-encoded `:` and `/` for cross-region inference
/// profile IDs and ARNs, while refusing dot segments, control chars,
/// backslashes, and malformed escapes).
pub(crate) fn validate_bedrock_inference_path(path: &str) -> Result<(), CredentialBrokerError> {
    let denied = CredentialBrokerError::RequestDenied;
    let rest = path.strip_prefix("/model/").ok_or(denied)?;
    let (raw_model_id, action) = rest.split_once('/').ok_or(denied)?;
    if action.contains('/') || !ALLOWED_ACTIONS.contains(&action) {
        return Err(denied);
    }
    if raw_model_id.is_empty() || raw_model_id.len() > MAX_MODEL_ID_BYTES {
        return Err(denied);
    }
    let decoded = decode_model_id_segment(raw_model_id).ok_or(denied)?;
    if decoded.is_empty()
        || matches!(decoded.as_str(), "." | "..")
        || decoded
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
        || !decoded
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '_' | '-' | '/'))
    {
        return Err(denied);
    }
    Ok(())
}

fn decode_model_id_segment(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = char::from(bytes[i + 1]).to_digit(16)?;
            let lo = char::from(bytes[i + 2]).to_digit(16)?;
            out.push(u8::try_from(hi * 16 + lo).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

pub(crate) fn validate_lease(
    lease: &impl BrokerCredentialLease,
) -> Result<&'static str, CredentialBrokerError> {
    let metadata = lease.credential_metadata();
    let grant = lease.grant();
    let permission = lease.permission();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CredentialBrokerError::UnsupportedLease)?
        .as_secs();
    if metadata.provider.as_str() != PROVIDER
        || !metadata.authentication_kind.is_aws_bedrock()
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
    let region = metadata
        .account_hint
        .as_deref()
        .and_then(|r| validate_bedrock_region(r).ok())
        .ok_or(CredentialBrokerError::UnsupportedLease)?;
    Ok(region)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use codewire_access::{
        BrokerOperationId, BrokerRouteId, CapabilitySlot, CredentialAuthKind, CredentialId,
        CredentialMetadata, DerivedGrant, EnvironmentId, GrantPermission, GrantProfile, Owner,
        OwnerId, Placement, ProviderId,
    };
    use sha2::{Digest, Sha256};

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

        fn with_material<T>(self, operation: impl FnOnce(&[u8]) -> T) -> T {
            operation(&self.material)
        }
    }

    fn bedrock_lease(region: &str, material: &BedrockMaterial) -> TestLease {
        let cred_id = CredentialId::parse("cred-bedrock-1").unwrap();
        let permission = GrantPermission {
            operation: BrokerOperationId::parse(OPERATION).unwrap(),
            route: BrokerRouteId::parse(ROUTE).unwrap(),
        };
        TestLease {
            metadata: CredentialMetadata {
                id: cred_id.clone(),
                placement: Placement::Local,
                owner: Owner::User(OwnerId::parse("user-1").unwrap()),
                provider: ProviderId::parse(PROVIDER).unwrap(),
                authentication_kind: CredentialAuthKind::AwsAccessKey,
                display_name: "work-bedrock".into(),
                account_hint: Some(region.to_owned()),
                ssh_public_key: None,
                registry_binding: None,
                bound_binding: None,
                status: CredentialStatus::Active,
                expires_at_unix: None,
                revocation_generation: 1,
            },
            grant: DerivedGrant {
                environment_id: EnvironmentId::parse("env-1").unwrap(),
                environment_generation: 1,
                profile: Some(GrantProfile {
                    id: codewire_access::AccessProfileId::parse("prof-1").unwrap(),
                    revision: 1,
                }),
                capability_slot: CapabilitySlot::anthropic(),
                credential_id: cred_id,
                credential_revocation_generation: 1,
                expires_at_unix: None,
                permissions: BTreeSet::from([permission.clone()]),
            },
            permission,
            material: material.to_json_bytes().unwrap(),
        }
    }

    fn sample_material() -> BedrockMaterial {
        BedrockMaterial {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
        }
    }

    #[test]
    fn signs_bedrock_request_with_service_bedrock_and_real_sha256() {
        let adapter = BedrockAdapter::new();
        let body = br#"{"anthropic_version":"bedrock-2023-05-31","max_tokens":16}"#.to_vec();
        let mut guest_headers = HeaderMap::new();
        guest_headers.insert("content-type", HeaderValue::from_static("application/json"));
        guest_headers.insert(
            BEDROCK_AUTH_HEADER,
            HeaderValue::from_static("cwp1_placeholder"),
        );
        guest_headers.insert("x-amz-date", HeaderValue::from_static("19990101T000000Z"));
        guest_headers.insert(
            "x-amz-security-token",
            HeaderValue::from_static("spoofed-token"),
        );
        guest_headers.insert(
            "x-amz-content-sha256",
            HeaderValue::from_static("UNSIGNED-PAYLOAD"),
        );
        guest_headers.insert(
            "x-amzn-bedrock-guardrailidentifier",
            HeaderValue::from_static("guard-1"),
        );
        guest_headers.insert(
            "authorization",
            HeaderValue::from_static("AWS4-HMAC-SHA256 Credential=SPOOFED"),
        );

        let validated = adapter
            .validate_request(
                "bedrock-runtime.us-east-1.amazonaws.com",
                &Method::POST,
                "/model/us.anthropic.claude-sonnet-4-20250514-v1%3A0/invoke-with-response-stream",
                None,
                guest_headers,
                body.clone(),
            )
            .unwrap();
        let fixed_time = UNIX_EPOCH + Duration::from_secs(1_735_500_000);
        let prepared = adapter
            .prepare_validated_at(
                bedrock_lease("us-east-1", &sample_material()),
                validated,
                fixed_time,
            )
            .unwrap();

        let (method, target, headers, out_body, _response) = prepared.into_parts();
        assert_eq!(method, Method::POST);
        assert_eq!(
            target.as_str(),
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/us.anthropic.claude-sonnet-4-20250514-v1%3A0/invoke-with-response-stream"
        );
        assert_eq!(out_body, body);

        // Placeholder and spoofed x-amz-security-token stripped; x-amzn-bedrock-* preserved.
        assert!(!headers.contains_key(BEDROCK_AUTH_HEADER));
        assert!(!headers.contains_key("x-amz-security-token"));
        assert_eq!(
            headers
                .get("x-amzn-bedrock-guardrailidentifier")
                .and_then(|v| v.to_str().ok()),
            Some("guard-1")
        );
        assert_eq!(
            headers.get("accept-encoding").and_then(|v| v.to_str().ok()),
            Some("identity")
        );

        // Real SHA-256 payload hash (never UNSIGNED-PAYLOAD).
        let expected_sha = format!("{:x}", Sha256::digest(&body));
        assert_eq!(
            headers
                .get("x-amz-content-sha256")
                .and_then(|v| v.to_str().ok()),
            Some(expected_sha.as_str())
        );

        // SigV4 Authorization header uses service="bedrock" (not "bedrock-runtime").
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .expect("authorization header");
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/"));
        assert!(auth.contains("/us-east-1/bedrock/aws4_request,"));
        assert!(!auth.contains("bedrock-runtime/aws4_request"));
        assert!(auth.contains("SignedHeaders="));
        assert!(auth.contains("Signature="));
        assert_ne!(
            headers.get("x-amz-date").and_then(|v| v.to_str().ok()),
            Some("19990101T000000Z")
        );
    }

    #[test]
    fn signs_arn_model_id_with_percent_encoded_colon_and_slash() {
        let adapter = BedrockAdapter::new();
        let path = "/model/arn%3Aaws%3Abedrock%3Aus-west-2%3A123456789012%3Ainference-profile%2Fus.anthropic.claude-sonnet-4-20250514-v1%3A0/converse-stream";
        let validated = adapter
            .validate_request(
                "bedrock-runtime.us-west-2.amazonaws.com",
                &Method::POST,
                path,
                None,
                HeaderMap::new(),
                b"{}".to_vec(),
            )
            .unwrap();
        let prepared = adapter
            .prepare_validated_at(
                bedrock_lease("us-west-2", &sample_material()),
                validated,
                UNIX_EPOCH + Duration::from_secs(1_735_500_000),
            )
            .unwrap();
        let (_, target, headers, _, _) = prepared.into_parts();
        assert_eq!(
            target.host_str(),
            Some("bedrock-runtime.us-west-2.amazonaws.com")
        );
        let auth = headers.get("authorization").unwrap().to_str().unwrap();
        assert!(auth.contains("/us-west-2/bedrock/aws4_request,"));
    }

    #[test]
    fn refuses_non_inference_paths_non_post_query_and_region_mismatch() {
        let adapter = BedrockAdapter::new();
        // Unlisted region host refused at validate_request.
        assert_eq!(
            adapter
                .validate_request(
                    "bedrock-runtime.us-gov-west-1.amazonaws.com",
                    &Method::POST,
                    "/model/anthropic.claude-v2/invoke",
                    None,
                    HeaderMap::new(),
                    b"{}".to_vec(),
                )
                .err(),
            Some(CredentialBrokerError::RequestDenied)
        );
        // Control plane host refused.
        assert_eq!(
            adapter
                .validate_request(
                    "bedrock.us-east-1.amazonaws.com",
                    &Method::POST,
                    "/model/anthropic.claude-v2/invoke",
                    None,
                    HeaderMap::new(),
                    b"{}".to_vec(),
                )
                .err(),
            Some(CredentialBrokerError::RequestDenied)
        );

        // Region mismatch between intercepted host and credential metadata refused.
        let validated = adapter
            .validate_request(
                "bedrock-runtime.eu-west-1.amazonaws.com",
                &Method::POST,
                "/model/anthropic.claude-v2/invoke",
                None,
                HeaderMap::new(),
                b"{}".to_vec(),
            )
            .unwrap();
        assert_eq!(
            adapter
                .prepare_validated(bedrock_lease("us-east-1", &sample_material()), validated)
                .err(),
            Some(CredentialBrokerError::RequestDenied)
        );

        // Non-POST refused on leased signing.
        let validated = adapter
            .validate_request(
                "bedrock-runtime.us-east-1.amazonaws.com",
                &Method::GET,
                "/model/anthropic.claude-v2/invoke",
                None,
                HeaderMap::new(),
                Vec::new(),
            )
            .unwrap();
        assert_eq!(
            adapter
                .prepare_validated(bedrock_lease("us-east-1", &sample_material()), validated)
                .err(),
            Some(CredentialBrokerError::RequestDenied)
        );

        // Query string refused on leased signing.
        let validated = adapter
            .validate_request(
                "bedrock-runtime.us-east-1.amazonaws.com",
                &Method::POST,
                "/model/anthropic.claude-v2/invoke",
                Some("foo=bar"),
                HeaderMap::new(),
                b"{}".to_vec(),
            )
            .unwrap();
        assert_eq!(
            adapter
                .prepare_validated(bedrock_lease("us-east-1", &sample_material()), validated)
                .err(),
            Some(CredentialBrokerError::RequestDenied)
        );

        // Control-plane / unknown action / traversal paths refused.
        for bad_path in [
            "/foundation-models",
            "/model/anthropic.claude-v2/delete",
            "/model/anthropic.claude-v2/invoke/extra",
            "/model/%2e%2e/invoke",
            "/model/foo%2f..%2fbar/invoke",
            "/model//invoke",
        ] {
            assert!(
                validate_bedrock_inference_path(bad_path).is_err(),
                "expected refusal for {bad_path}"
            );
        }
        // All five inference actions admitted.
        for action in ALLOWED_ACTIONS {
            let ok_path = format!("/model/us.anthropic.claude-sonnet-4-20250514-v1:0/{action}");
            assert!(
                validate_bedrock_inference_path(&ok_path).is_ok(),
                "{ok_path}"
            );
        }
    }

    #[test]
    fn eventstream_binary_passthrough_preserves_bytes_and_redacts_leaks() {
        let adapter = BedrockAdapter::new();
        let material = sample_material();
        let validated = adapter
            .validate_request(
                "bedrock-runtime.us-east-1.amazonaws.com",
                &Method::POST,
                "/model/anthropic.claude-v2/invoke-with-response-stream",
                None,
                HeaderMap::new(),
                b"{}".to_vec(),
            )
            .unwrap();
        let (_, _, _, _, prepared_resp) = adapter
            .prepare_validated(bedrock_lease("us-east-1", &material), validated)
            .unwrap()
            .into_parts();

        let mut upstream_headers = HeaderMap::new();
        upstream_headers.insert(
            "content-type",
            HeaderValue::from_static("application/vnd.amazon.eventstream"),
        );
        upstream_headers.insert(
            "x-amzn-errormessage",
            HeaderValue::from_str(&format!("leaked {}", material.secret_access_key)).unwrap(),
        );
        let (safe_headers, mut stream) = prepared_resp.begin(&upstream_headers).unwrap();
        assert_eq!(
            safe_headers.get("content-type").unwrap(),
            "application/vnd.amazon.eventstream"
        );
        let err_hdr = safe_headers
            .get("x-amzn-errormessage")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(!err_hdr.contains(&material.secret_access_key));

        // 1. Clean binary EventStream frame (12-byte prelude + payload + 4-byte CRC).
        let clean_frame: Vec<u8> = vec![
            0x00, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef, b'{', b'"',
            b't', b'"', b':', b'"', b'h', b'i', b'"', b'}', 0xca, 0xfe, 0xba, 0xbe,
        ];
        let mut out = stream.push(&clean_frame[..10]).unwrap();
        out.extend(stream.push(&clean_frame[10..]).unwrap());

        // 2. Reflected secret split across two chunks must be redacted.
        let secret = material.secret_access_key.as_bytes();
        let mut leaked_chunk1 = b"prefix-".to_vec();
        leaked_chunk1.extend_from_slice(&secret[..15]);
        let mut leaked_chunk2 = secret[15..].to_vec();
        leaked_chunk2.extend_from_slice(b"-suffix");
        out.extend(stream.push(&leaked_chunk1).unwrap());
        out.extend(stream.push(&leaked_chunk2).unwrap());
        out.extend(stream.finish().unwrap());

        // Clean frame prefix bytes remained intact; secret never appears.
        assert!(out.starts_with(&clean_frame));
        assert!(
            !out.windows(secret.len()).any(|w| w == secret),
            "secret_access_key leaked in EventStream output"
        );
    }
}
