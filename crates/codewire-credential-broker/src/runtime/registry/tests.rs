use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use codewire_access::{
    BoundHost, BrokerOperationId, BrokerRouteId, CapabilitySlot, CredentialId, EnvironmentId,
    PLACEHOLDER_KEY_BYTES, PlaceholderKey, RegistryBinding, RegistryPlaceholder, ReservedHosts,
    registry_preset,
};
use codewire_daemon_proto::codewire::bridge::v1;
use futures::StreamExt as _;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use uuid::Uuid;

use super::*;
use crate::bound_secret::{BOUND_SECRET_ROUTE, BOUND_SECRET_SLOT};
use crate::http_test_support::Lease;
use crate::registry::{
    EpochRegistryCredential, RegistryCredentialLeaseError, RegistryCredentialSwap,
};
use crate::{
    BrokerLeaseError, BrokerRefreshAdmission, BrokerRefreshError, BrokerUpstreamError,
    BrokerUpstreamRequest, BrokerUpstreamResponse, CanonicalCodexOAuthBundle, CommitFailure,
};

const DESTINATION: &str = "203.0.113.42";
/// Synthetic canary static password with characters that differ across raw,
/// JSON-escaped, percent-encoded, and base64 forms.
const REAL_SECRET: &[u8] = b"syn\"reg\\pass+/=99";
/// Synthetic canary upstream issued JWT-like bearer token.
const REAL_TOKEN: &[u8] = b"eyJhbGciOiJSUzI1NiJ9.c3ludGhldGljX3Rva2Vu.sig_canary_777";

fn environment() -> EnvironmentId {
    EnvironmentId::parse("a94ef1b4-bbbc-45dd-aa7f-143b8d1f8417").unwrap()
}

fn cred_id(suffix: &str) -> CredentialId {
    CredentialId::parse(format!("0f8a4c1e-3b2d-4e5f-8a9b-1c2d3e4f{suffix}")).unwrap()
}

fn placeholder_key() -> PlaceholderKey {
    PlaceholderKey::from_slice(&[11; PLACEHOLDER_KEY_BYTES]).unwrap()
}

fn docker_hub_grant() -> EpochRegistryCredential {
    let id = cred_id("0001");
    let env = environment();
    let binding = registry_preset("docker-hub")
        .unwrap()
        .binding("octocat")
        .parse(&ReservedHosts::default())
        .unwrap();
    let placeholder = RegistryPlaceholder::derive(&placeholder_key(), &env, &id);
    EpochRegistryCredential {
        credential_id: id,
        environment_id: env,
        binding,
        placeholder,
    }
}

fn ghcr_grant() -> EpochRegistryCredential {
    let id = cred_id("0002");
    let env = environment();
    let binding = registry_preset("ghcr")
        .unwrap()
        .binding("ci-user")
        .parse(&ReservedHosts::default())
        .unwrap();
    let placeholder = RegistryPlaceholder::derive(&placeholder_key(), &env, &id);
    EpochRegistryCredential {
        credential_id: id,
        environment_id: env,
        binding,
        placeholder,
    }
}

fn basic_only_grant() -> EpochRegistryCredential {
    let id = cred_id("0003");
    let env = environment();
    let host = BoundHost::parse("registry.corp.com", &ReservedHosts::default()).unwrap();
    let binding = RegistryBinding::new(vec![host], "corp-bot", None).unwrap();
    let placeholder = RegistryPlaceholder::derive(&placeholder_key(), &env, &id);
    EpochRegistryCredential {
        credential_id: id,
        environment_id: env,
        binding,
        placeholder,
    }
}

type AuditRecord = (String, String, &'static str, Option<String>, &'static str);

struct FakeLeases {
    grants: Vec<EpochRegistryCredential>,
    value: Mutex<Result<Vec<u8>, RegistryCredentialLeaseError>>,
    active: Mutex<Result<(), RegistryCredentialLeaseError>>,
    value_calls: AtomicUsize,
    active_calls: AtomicUsize,
    audits: Mutex<Vec<AuditRecord>>,
}

impl FakeLeases {
    fn new(grants: Vec<EpochRegistryCredential>) -> Self {
        Self {
            grants,
            value: Mutex::new(Ok(REAL_SECRET.to_vec())),
            active: Mutex::new(Ok(())),
            value_calls: AtomicUsize::new(0),
            active_calls: AtomicUsize::new(0),
            audits: Mutex::new(Vec::new()),
        }
    }

    fn audits(&self) -> Vec<AuditRecord> {
        self.audits.lock().unwrap().clone()
    }
}

#[async_trait]
impl BrokerLeaseProvider for Arc<FakeLeases> {
    type Lease = Lease;
    type RefreshReservation = ();
    type StartedRefresh = ();

    async fn lease_operation(
        &self,
        _request_id: Uuid,
        _capability_slot: CapabilitySlot,
        _operation: BrokerOperationId,
        _route: BrokerRouteId,
    ) -> Result<Self::Lease, BrokerLeaseError> {
        Err(BrokerLeaseError::Denied)
    }

    async fn begin_credential_refresh(
        &self,
        _request: crate::BrokerCredentialRefreshRequest,
    ) -> Result<BrokerRefreshAdmission<Self::RefreshReservation>, BrokerRefreshError> {
        Err(BrokerRefreshError::Denied)
    }

    async fn start_credential_refresh(
        &self,
        _reservation: Self::RefreshReservation,
    ) -> Result<Self::StartedRefresh, BrokerRefreshError> {
        Err(BrokerRefreshError::Denied)
    }

    async fn commit_credential_refresh(
        &self,
        permit: Self::StartedRefresh,
        _material: CanonicalCodexOAuthBundle,
    ) -> Result<(), CommitFailure<Self::StartedRefresh>> {
        Err(CommitFailure::returned(permit, BrokerRefreshError::Denied))
    }

    async fn abort_credential_refresh(&self, _: ()) -> Result<(), BrokerRefreshError> {
        Ok(())
    }

    async fn fail_credential_refresh(&self, _: ()) -> Result<(), BrokerRefreshError> {
        Ok(())
    }

    async fn wait_for_active_operations(&self) -> Result<(), BrokerRefreshError> {
        Ok(())
    }

    fn registry_credentials(
        &self,
    ) -> Result<&[EpochRegistryCredential], RegistryCredentialLeaseError> {
        Ok(&self.grants)
    }

    async fn lease_registry_credential_value(
        &self,
        _credential_id: &CredentialId,
        _host: &str,
    ) -> Result<Zeroizing<Vec<u8>>, RegistryCredentialLeaseError> {
        self.value_calls.fetch_add(1, Ordering::SeqCst);
        self.value.lock().unwrap().clone().map(Zeroizing::new)
    }

    async fn lease_registry_credential_active(
        &self,
        _credential_id: &CredentialId,
        _host: &str,
    ) -> Result<(), RegistryCredentialLeaseError> {
        self.active_calls.fetch_add(1, Ordering::SeqCst);
        *self.active.lock().unwrap()
    }

    fn audit_registry_swap(&self, swap: RegistryCredentialSwap<'_>) {
        self.audits.lock().unwrap().push((
            swap.credential_id.to_owned(),
            swap.host.to_owned(),
            swap.presentation,
            swap.repository.map(str::to_owned),
            swap.outcome,
        ));
    }
}

struct RecordedRequest {
    url: String,
    headers: HeaderMap,
}

type UpstreamResponder =
    Box<dyn Fn(&BrokerUpstreamRequest) -> (StatusCode, HeaderMap, Vec<u8>) + Send + Sync>;

struct FakeUpstream {
    recorded: Mutex<Vec<RecordedRequest>>,
    responder: UpstreamResponder,
}

impl FakeUpstream {
    fn new(responder: UpstreamResponder) -> Self {
        Self {
            recorded: Mutex::new(Vec::new()),
            responder,
        }
    }

    fn call_count(&self) -> usize {
        self.recorded.lock().unwrap().len()
    }

    fn last_auth(&self) -> Option<String> {
        self.recorded
            .lock()
            .unwrap()
            .last()
            .and_then(|req| req.headers.get(header::AUTHORIZATION))
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }

    fn last_url(&self) -> Option<String> {
        self.recorded
            .lock()
            .unwrap()
            .last()
            .map(|req| req.url.clone())
    }
}

#[async_trait]
impl BrokerUpstreamTransport for Arc<FakeUpstream> {
    async fn execute(
        &self,
        _request: BrokerUpstreamRequest,
    ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
        panic!("registry credential requests use send_bound_secret, never provider execute")
    }

    async fn send_bound_secret(
        &self,
        request: BrokerUpstreamRequest,
    ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
        self.recorded.lock().unwrap().push(RecordedRequest {
            url: request.target.to_string(),
            headers: request.headers.clone(),
        });
        let (status, headers, body) = (self.responder)(&request);
        let bytes = Bytes::from(body);
        Ok(BrokerUpstreamResponse::new(
            status,
            headers,
            Box::pin(stream::once(async move { Ok(bytes) })),
        ))
    }
}

fn bridge_request(
    host: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> v1::CredentialBridgeRequest {
    v1::CredentialBridgeRequest {
        request_id: Uuid::new_v4().to_string(),
        capability_slot: BOUND_SECRET_SLOT.into(),
        route: BOUND_SECRET_ROUTE.into(),
        method: method.into(),
        path: path.into(),
        query: query.into(),
        headers: headers
            .iter()
            .map(|(name, value)| v1::CredentialHttpHeader {
                name: (*name).into(),
                value: value.as_bytes().to_vec(),
            })
            .collect(),
        body: body.to_vec(),
        streamed_body: false,
        intercepted_host: host.into(),
        destination_ip: DESTINATION.into(),
        ..Default::default()
    }
}

async fn read_body(response: BrokerHttpResponse) -> Vec<u8> {
    let mut body = response.into_parts().2;
    let mut out = Vec::new();
    while let Some(chunk) = body.next().await {
        out.extend_from_slice(&chunk.unwrap());
    }
    out
}

fn basic_header_str(user: &str, pass: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{user}:{pass}")))
}

#[tokio::test]
async fn docker_hub_full_token_exchange_and_bearer_swap_never_leaks_secrets() {
    let grant = docker_hub_grant();
    let static_ph = grant.placeholder.as_str().to_owned();
    let cred = grant.credential_id.as_str().to_owned();
    let leases = Arc::new(FakeLeases::new(vec![grant]));

    let expected_basic = format!(
        "Basic {}",
        STANDARD.encode([b"octocat:".as_slice(), REAL_SECRET].concat())
    );
    let real_token_str = std::str::from_utf8(REAL_TOKEN).unwrap().to_owned();
    let real_secret_str = std::str::from_utf8(REAL_SECRET).unwrap().to_owned();

    let upstream = Arc::new(FakeUpstream::new(Box::new(move |req| {
        let mut headers = HeaderMap::new();
        if req.target.host_str() == Some("auth.docker.io") {
            assert_eq!(
                req.headers
                    .get(header::ACCEPT_ENCODING)
                    .and_then(|v| v.to_str().ok()),
                Some("identity")
            );
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            // Echo real token in an extra header to verify redaction catches it.
            headers.insert(
                "x-debug-token",
                HeaderValue::from_str(&real_token_str).unwrap(),
            );
            let body = serde_json::json!({
                "token": real_token_str,
                "access_token": real_token_str,
                "expires_in": 3600,
                "echo_secret": real_secret_str,
            })
            .to_string()
            .into_bytes();
            (StatusCode::OK, headers, body)
        } else if req.headers.get(header::AUTHORIZATION).is_none() {
            headers.insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(
                    r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:myorg/app:pull""#,
                ),
            );
            (StatusCode::UNAUTHORIZED, headers, b"unauthorized".to_vec())
        } else {
            headers.insert(
                "x-echo-bearer",
                HeaderValue::from_str(&real_token_str).unwrap(),
            );
            let body = format!(r#"{{"schemaVersion":2,"leaked":"{real_token_str}"}}"#).into_bytes();
            (StatusCode::OK, headers, body)
        }
    })));

    let broker = OpenAiBroker::new(leases.clone(), upstream.clone())
        .unwrap()
        .with_untouched_forwards_refused();
    let session = Arc::new(FrontDoorSession::default());

    // Step 1: Unauthenticated OCI /v2 probe passes through in hosted mode to get 401 challenge.
    let probe_resp = broker
        .execute_front_door_in(
            bridge_request(
                "registry-1.docker.io",
                "GET",
                "/v2/myorg/app/manifests/v1",
                "",
                &[],
                &[],
            ),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(probe_resp.status(), StatusCode::UNAUTHORIZED);
    assert!(probe_resp.headers.contains_key(header::WWW_AUTHENTICATE));

    // Step 2: Token exchange at auth.docker.io/token with Basic static placeholder.
    let auth = basic_header_str("anything", &static_ph);
    let token_resp = broker
        .execute_front_door_in(
            bridge_request(
                "auth.docker.io",
                "GET",
                "/token",
                "service=registry.docker.io&scope=repository%3Amyorg%2Fapp%3Apull",
                &[("authorization", &auth)],
                &[],
            ),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    assert_eq!(
        upstream.last_auth().as_deref(),
        Some(expected_basic.as_str())
    );
    assert_eq!(
        upstream.last_url().as_deref(),
        Some(
            "https://auth.docker.io/token?service=registry.docker.io&scope=repository%3Amyorg%2Fapp%3Apull"
        )
    );
    // Echoed real token header must be redacted.
    let debug_hdr = token_resp
        .headers
        .get("x-debug-token")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(!debug_hdr.contains(std::str::from_utf8(REAL_TOKEN).unwrap()));

    let token_body = read_body(token_resp).await;
    let token_body_str = std::str::from_utf8(&token_body).unwrap();
    assert!(!token_body_str.contains(std::str::from_utf8(REAL_TOKEN).unwrap()));
    assert!(!token_body_str.contains(std::str::from_utf8(REAL_SECRET).unwrap()));

    let parsed: serde_json::Value = serde_json::from_slice(&token_body).unwrap();
    let token_ph = parsed["token"].as_str().unwrap().to_owned();
    assert_eq!(parsed["access_token"].as_str(), Some(token_ph.as_str()));
    assert_eq!(parsed["expires_in"].as_u64(), Some(300));
    assert!(CredentialPlaceholder::looks_like(&token_ph));
    assert_ne!(token_ph, static_ph);

    // Step 3: Registry manifest fetch using Bearer <token_placeholder>.
    let bearer = format!("Bearer {token_ph}");
    let manifest_resp = broker
        .execute_front_door_in(
            bridge_request(
                "registry-1.docker.io",
                "GET",
                "/v2/myorg/app/manifests/v1",
                "",
                &[("authorization", &bearer)],
                &[],
            ),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(manifest_resp.status(), StatusCode::OK);
    assert_eq!(
        upstream.last_auth().as_deref(),
        Some(format!("Bearer {}", std::str::from_utf8(REAL_TOKEN).unwrap()).as_str())
    );
    let echo_hdr = manifest_resp
        .headers
        .get("x-echo-bearer")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(!echo_hdr.contains(std::str::from_utf8(REAL_TOKEN).unwrap()));
    let manifest_body = read_body(manifest_resp).await;
    assert!(
        !std::str::from_utf8(&manifest_body)
            .unwrap()
            .contains(std::str::from_utf8(REAL_TOKEN).unwrap())
    );

    // Verify closed audit lines with repository scope and zero secret material.
    let audits = leases.audits();
    assert_eq!(
        audits,
        vec![
            (
                cred.clone(),
                "auth.docker.io".into(),
                "registry",
                Some("myorg/app".into()),
                "token_issued",
            ),
            (
                cred,
                "registry-1.docker.io".into(),
                "registry",
                Some("myorg/app".into()),
                "token_swapped",
            ),
        ]
    );
}

#[tokio::test]
async fn token_placeholder_is_refused_on_wrong_host_and_after_ttl_or_epoch_change() {
    tokio::time::pause();

    let docker_grant = docker_hub_grant();
    let ghcr = ghcr_grant();
    let static_ph = docker_grant.placeholder.as_str().to_owned();
    let leases = Arc::new(FakeLeases::new(vec![docker_grant, ghcr]));

    let upstream = Arc::new(FakeUpstream::new(Box::new(|req| {
        if req.target.host_str() == Some("auth.docker.io") {
            (
                StatusCode::OK,
                HeaderMap::new(),
                format!(
                    r#"{{"token":"{}","expires_in":9999}}"#,
                    std::str::from_utf8(REAL_TOKEN).unwrap()
                )
                .into_bytes(),
            )
        } else {
            (StatusCode::OK, HeaderMap::new(), b"ok".to_vec())
        }
    })));
    let broker = OpenAiBroker::new(leases.clone(), upstream.clone())
        .unwrap()
        .with_untouched_forwards_refused();
    let session_a = Arc::new(FrontDoorSession::default());

    let auth = basic_header_str("user", &static_ph);
    let token_resp = broker
        .execute_front_door_in(
            bridge_request(
                "auth.docker.io",
                "GET",
                "/token",
                "scope=repository:org/img:pull",
                &[("authorization", &auth)],
                &[],
            ),
            &session_a,
        )
        .await
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&read_body(token_resp).await).unwrap();
    let token_ph = parsed["token"].as_str().unwrap().to_owned();
    let bearer = format!("Bearer {token_ph}");
    let calls_before = upstream.call_count();

    // 1. Replay token placeholder on a different bound registry host (ghcr.io) -> 403, never forwarded.
    let wrong_host = broker
        .execute_front_door_in(
            bridge_request(
                "ghcr.io",
                "GET",
                "/v2/org/img/manifests/v1",
                "",
                &[("authorization", &bearer)],
                &[],
            ),
            &session_a,
        )
        .await
        .unwrap();
    assert_eq!(wrong_host.status(), StatusCode::FORBIDDEN);
    assert_eq!(upstream.call_count(), calls_before);

    // 2. Replay token placeholder on token-only host (auth.docker.io) -> 403, never forwarded.
    let token_host_replay = broker
        .execute_front_door_in(
            bridge_request(
                "auth.docker.io",
                "GET",
                "/v2/",
                "",
                &[("authorization", &bearer)],
                &[],
            ),
            &session_a,
        )
        .await
        .unwrap();
    assert_eq!(token_host_replay.status(), StatusCode::FORBIDDEN);
    assert_eq!(upstream.call_count(), calls_before);

    // 3. Replay token placeholder in a DIFFERENT epoch (session_b) -> 401 reauth, never forwarded.
    let session_b = Arc::new(FrontDoorSession::default());
    let cross_epoch = broker
        .execute_front_door_in(
            bridge_request(
                "registry-1.docker.io",
                "GET",
                "/v2/org/img/manifests/v1",
                "",
                &[("authorization", &bearer)],
                &[],
            ),
            &session_b,
        )
        .await
        .unwrap();
    assert_eq!(cross_epoch.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(upstream.call_count(), calls_before);

    // 4. At t = 299s, token still works in session_a.
    tokio::time::advance(Duration::from_secs(299)).await;
    let still_valid = broker
        .execute_front_door_in(
            bridge_request(
                "registry-1.docker.io",
                "GET",
                "/v2/org/img/manifests/v1",
                "",
                &[("authorization", &bearer)],
                &[],
            ),
            &session_a,
        )
        .await
        .unwrap();
    assert_eq!(still_valid.status(), StatusCode::OK);
    assert_eq!(upstream.call_count(), calls_before + 1);

    // 5. At t = 301s (> 300s cap even though upstream sent 9999), token expires -> 401, never forwarded.
    tokio::time::advance(Duration::from_secs(2)).await;
    let expired = broker
        .execute_front_door_in(
            bridge_request(
                "registry-1.docker.io",
                "GET",
                "/v2/org/img/manifests/v1",
                "",
                &[("authorization", &bearer)],
                &[],
            ),
            &session_a,
        )
        .await
        .unwrap();
    assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
    assert!(expired.headers.contains_key(header::WWW_AUTHENTICATE));
    assert_eq!(upstream.call_count(), calls_before + 1);
    assert_eq!(session_a.registry_tokens.len(), 0);
}

#[tokio::test]
async fn revocation_immediately_purges_held_tokens_and_refuses_reuse() {
    let grant = ghcr_grant();
    let static_ph = grant.placeholder.as_str().to_owned();
    let leases = Arc::new(FakeLeases::new(vec![grant]));
    let upstream = Arc::new(FakeUpstream::new(Box::new(|req| {
        if req.target.path() == "/token" {
            (
                StatusCode::OK,
                HeaderMap::new(),
                format!(
                    r#"{{"token":"{}","expires_in":300}}"#,
                    std::str::from_utf8(REAL_TOKEN).unwrap()
                )
                .into_bytes(),
            )
        } else {
            (StatusCode::OK, HeaderMap::new(), b"manifest".to_vec())
        }
    })));
    let broker = OpenAiBroker::new(leases.clone(), upstream.clone())
        .unwrap()
        .with_untouched_forwards_refused();
    let session = Arc::new(FrontDoorSession::default());

    // Issue a token.
    let auth = basic_header_str("ci-user", &static_ph);
    let resp = broker
        .execute_front_door_in(
            bridge_request(
                "ghcr.io",
                "GET",
                "/token",
                "",
                &[("authorization", &auth)],
                &[],
            ),
            &session,
        )
        .await
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&read_body(resp).await).unwrap();
    let bearer = format!("Bearer {}", parsed["token"].as_str().unwrap());
    assert_eq!(session.registry_tokens.len(), 1);

    // Revoke the credential.
    *leases.active.lock().unwrap() = Err(RegistryCredentialLeaseError::Revoked);
    let calls_before = upstream.call_count();

    let revoked = broker
        .execute_front_door_in(
            bridge_request(
                "ghcr.io",
                "GET",
                "/v2/org/repo/manifests/latest",
                "",
                &[("authorization", &bearer)],
                &[],
            ),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        revoked.headers.get(REFUSAL_HEADER).unwrap(),
        RefusalCode::CredentialRevoked.as_str()
    );
    assert_eq!(upstream.call_count(), calls_before);
    assert_eq!(session.registry_tokens.len(), 0);
}

#[tokio::test]
async fn basic_only_private_registry_swaps_and_redacts_echoed_secret() {
    let grant = basic_only_grant();
    let static_ph = grant.placeholder.as_str().to_owned();
    let leases = Arc::new(FakeLeases::new(vec![grant]));
    let expected_basic = format!(
        "Basic {}",
        STANDARD.encode([b"corp-bot:".as_slice(), REAL_SECRET].concat())
    );
    let echoed = std::str::from_utf8(REAL_SECRET).unwrap().to_owned();

    let upstream = Arc::new(FakeUpstream::new(Box::new(move |_| {
        let mut headers = HeaderMap::new();
        headers.insert("x-echo", HeaderValue::from_str(&echoed).unwrap());
        (
            StatusCode::OK,
            headers,
            format!("body:{echoed}").into_bytes(),
        )
    })));
    let broker = OpenAiBroker::new(leases.clone(), upstream.clone())
        .unwrap()
        .with_untouched_forwards_refused();
    let session = Arc::new(FrontDoorSession::default());

    let auth = basic_header_str("ignored", &static_ph);
    let resp = broker
        .execute_front_door_in(
            bridge_request(
                "registry.corp.com",
                "GET",
                "/v2/team/app/manifests/v1",
                "",
                &[("authorization", &auth)],
                &[],
            ),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        upstream.last_auth().as_deref(),
        Some(expected_basic.as_str())
    );
    assert!(
        !resp
            .headers
            .get("x-echo")
            .unwrap()
            .to_str()
            .unwrap()
            .contains(std::str::from_utf8(REAL_SECRET).unwrap())
    );
    let body = read_body(resp).await;
    assert!(
        !std::str::from_utf8(&body)
            .unwrap()
            .contains(std::str::from_utf8(REAL_SECRET).unwrap())
    );
}

#[tokio::test]
async fn static_placeholder_outside_token_endpoint_or_with_conflicts_is_refused() {
    let grant = ghcr_grant();
    let static_ph = grant.placeholder.as_str().to_owned();
    let leases = Arc::new(FakeLeases::new(vec![grant]));
    let upstream = Arc::new(FakeUpstream::new(Box::new(|_| {
        (
            StatusCode::OK,
            HeaderMap::new(),
            b"should never run".to_vec(),
        )
    })));
    let broker = OpenAiBroker::new(leases, upstream.clone())
        .unwrap()
        .with_untouched_forwards_refused();
    let session = Arc::new(FrontDoorSession::default());

    let basic = basic_header_str("u", &static_ph);
    let bearer = format!("Bearer {static_ph}");

    // Basic static placeholder sent to /v2/ instead of /token -> 403.
    let on_v2 = broker
        .execute_front_door_in(
            bridge_request(
                "ghcr.io",
                "GET",
                "/v2/",
                "",
                &[("authorization", &basic)],
                &[],
            ),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(on_v2.status(), StatusCode::FORBIDDEN);

    // Static placeholder sent as Bearer -> 403.
    let as_bearer = broker
        .execute_front_door_in(
            bridge_request(
                "ghcr.io",
                "GET",
                "/token",
                "",
                &[("authorization", &bearer)],
                &[],
            ),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(as_bearer.status(), StatusCode::FORBIDDEN);

    // Static placeholder in query string -> 403.
    let in_query = broker
        .execute_front_door_in(
            bridge_request(
                "ghcr.io",
                "GET",
                "/token",
                &format!("k={static_ph}"),
                &[],
                &[],
            ),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(in_query.status(), StatusCode::FORBIDDEN);

    // Static placeholder in body -> 403.
    let in_body = broker
        .execute_front_door_in(
            bridge_request("ghcr.io", "POST", "/token", "", &[], static_ph.as_bytes()),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(in_body.status(), StatusCode::FORBIDDEN);

    // Static placeholder in another header -> 403.
    let in_other_header = broker
        .execute_front_door_in(
            bridge_request(
                "ghcr.io",
                "GET",
                "/token",
                "",
                &[("x-custom", &static_ph)],
                &[],
            ),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(in_other_header.status(), StatusCode::FORBIDDEN);

    // Static placeholder beside a second credential header (Cookie) -> 400 credential_conflict.
    let conflict = broker
        .execute_front_door_in(
            bridge_request(
                "ghcr.io",
                "GET",
                "/token",
                "",
                &[("authorization", &basic), ("cookie", "sid=1")],
                &[],
            ),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        conflict.headers.get(REFUSAL_HEADER).unwrap(),
        RefusalCode::CredentialConflict.as_str()
    );

    assert_eq!(upstream.call_count(), 0);
}

#[tokio::test]
async fn hosted_mode_refuses_guest_own_docker_login_and_non_oci_paths() {
    let grant = ghcr_grant();
    let leases = Arc::new(FakeLeases::new(vec![grant]));
    let upstream = Arc::new(FakeUpstream::new(Box::new(|_| {
        (StatusCode::OK, HeaderMap::new(), b"ok".to_vec())
    })));
    let broker = OpenAiBroker::new(leases, upstream.clone())
        .unwrap()
        .with_untouched_forwards_refused();
    let session = Arc::new(FrontDoorSession::default());

    // Own `docker login` Basic header on bound registry host -> SelectedCredentialOnly.
    let own_login = basic_header_str("personal", "ghp_guest_own_token");
    let refused = broker
        .execute_front_door_in(
            bridge_request(
                "ghcr.io",
                "GET",
                "/v2/",
                "",
                &[("authorization", &own_login)],
                &[],
            ),
            &session,
        )
        .await;
    assert!(matches!(
        refused,
        Err(BrokerRequestError::SelectedCredentialOnly)
    ));

    // Non-OCI path without auth on bound registry host -> SelectedCredentialOnly.
    let non_oci = broker
        .execute_front_door_in(
            bridge_request("ghcr.io", "GET", "/some/web/page", "", &[], &[]),
            &session,
        )
        .await;
    assert!(matches!(
        non_oci,
        Err(BrokerRequestError::SelectedCredentialOnly)
    ));
    assert_eq!(upstream.call_count(), 0);

    // Unauthenticated POST /v2/<repo>/blobs/uploads/ (Docker push challenge probe) -> allowed.
    let push_probe = broker
        .execute_front_door_in(
            bridge_request(
                "ghcr.io",
                "POST",
                "/v2/org/app/blobs/uploads/",
                "",
                &[],
                &[],
            ),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(push_probe.status(), StatusCode::OK);
    assert_eq!(upstream.call_count(), 1);
}

#[tokio::test]
async fn mismatched_or_compressed_token_response_fails_closed() {
    let grant = ghcr_grant();
    let static_ph = grant.placeholder.as_str().to_owned();
    let auth = basic_header_str("u", &static_ph);

    // 1. Mismatched `token` and `access_token` must be rejected.
    let leases = Arc::new(FakeLeases::new(vec![grant.clone()]));
    let mismatched = Arc::new(FakeUpstream::new(Box::new(|_| {
        (
            StatusCode::OK,
            HeaderMap::new(),
            br#"{"token":"tok_one","access_token":"tok_two","expires_in":60}"#.to_vec(),
        )
    })));
    let broker = OpenAiBroker::new(leases, mismatched)
        .unwrap()
        .with_untouched_forwards_refused();
    let session = Arc::new(FrontDoorSession::default());
    let err = broker
        .execute_front_door_in(
            bridge_request(
                "ghcr.io",
                "GET",
                "/token",
                "",
                &[("authorization", &auth)],
                &[],
            ),
            &session,
        )
        .await;
    assert!(matches!(err, Err(BrokerRequestError::UpstreamFailed)));
    assert_eq!(session.registry_tokens.len(), 0);

    // 2. Compressed token response must be rejected before reading.
    let leases2 = Arc::new(FakeLeases::new(vec![grant]));
    let compressed = Arc::new(FakeUpstream::new(Box::new(|_| {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        (
            StatusCode::OK,
            headers,
            br#"{"token":"tok_one","expires_in":60}"#.to_vec(),
        )
    })));
    let broker2 = OpenAiBroker::new(leases2, compressed)
        .unwrap()
        .with_untouched_forwards_refused();
    let err2 = broker2
        .execute_front_door_in(
            bridge_request(
                "ghcr.io",
                "GET",
                "/token",
                "",
                &[("authorization", &auth)],
                &[],
            ),
            &session,
        )
        .await;
    assert!(matches!(err2, Err(BrokerRequestError::UpstreamFailed)));
}

#[test]
fn token_store_caps_capacity_and_redacts_debug() {
    let store = EpochRegistryTokenStore::new();
    let env = environment();
    let id = cred_id("0009");
    let now = Instant::now();
    let hosts: BTreeSet<String> = ["ghcr.io".into()].into_iter().collect();

    for i in 0..(token_store::MAX_EPOCH_REGISTRY_TOKENS + 10) {
        let _ = store.issue(
            &env,
            &id,
            hosts.clone(),
            Some(format!("org/repo-{i}")),
            Zeroizing::new(format!("secret-token-value-{i}").into_bytes()),
            Duration::from_secs(60),
            now,
        );
    }
    assert_eq!(store.len(), token_store::MAX_EPOCH_REGISTRY_TOKENS);
    assert_eq!(store.environments(), [env].into_iter().collect());
    let debug = format!("{store:?}");
    assert!(!debug.contains("secret-token-value"));
}

#[tokio::test]
async fn token_endpoint_allowlists_response_fields_and_strips_refresh_token_and_extra_fields() {
    let grant = ghcr_grant();
    let static_ph = grant.placeholder.as_str().to_owned();
    let leases = Arc::new(FakeLeases::new(vec![grant]));

    let mut refresh_canary = String::from("synthetic-offline");
    refresh_canary.push_str("-canary-value");
    let mut id_canary = String::from("synthetic-identity");
    id_canary.push_str("-canary-value");
    let refresh_for_upstream = refresh_canary.clone();
    let id_for_upstream = id_canary.clone();
    let real_token_str = std::str::from_utf8(REAL_TOKEN).unwrap().to_owned();

    let upstream = Arc::new(FakeUpstream::new(Box::new(move |_| {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert(
            "x-debug-refresh",
            HeaderValue::from_str(&refresh_for_upstream).unwrap(),
        );
        let body = serde_json::json!({
            "token": real_token_str,
            "access_token": real_token_str,
            "expires_in": 3600,
            "issued_at": "2026-12-02T10:00:00Z",
            "refresh_token": refresh_for_upstream,
            "id_token": id_for_upstream,
            "extra_upstream_field": "must_not_pass",
        })
        .to_string()
        .into_bytes();
        (StatusCode::OK, headers, body)
    })));

    let broker = OpenAiBroker::new(leases, upstream)
        .unwrap()
        .with_untouched_forwards_refused();
    let session = Arc::new(FrontDoorSession::default());
    let auth = basic_header_str("ci-user", &static_ph);

    let resp = broker
        .execute_front_door_in(
            bridge_request(
                "ghcr.io",
                "GET",
                "/token",
                "service=ghcr.io&scope=repository%3Aorg%2Fapp%3Apull&account=ci-user&client_id=docker",
                &[("authorization", &auth)],
                &[],
            ),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let debug_refresh_hdr = resp
        .headers
        .get("x-debug-refresh")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(!debug_refresh_hdr.contains(&refresh_canary));

    let body = read_body(resp).await;
    let body_str = std::str::from_utf8(&body).unwrap();
    assert!(!body_str.contains(&refresh_canary));
    assert!(!body_str.contains(&id_canary));
    assert!(!body_str.contains("refresh_token"));
    assert!(!body_str.contains("id_token"));
    assert!(!body_str.contains("extra_upstream_field"));
    assert!(!body_str.contains("must_not_pass"));
    assert!(!body_str.contains(std::str::from_utf8(REAL_TOKEN).unwrap()));

    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let obj = parsed.as_object().unwrap();
    assert_eq!(obj.len(), 4);
    assert_eq!(obj["expires_in"].as_u64(), Some(300));
    assert_eq!(obj["issued_at"].as_str(), Some("2026-12-02T10:00:00Z"));
    let token_ph = obj["token"].as_str().unwrap();
    assert_eq!(obj["access_token"].as_str(), Some(token_ph));
    assert!(CredentialPlaceholder::looks_like(token_ph));

    // Oversized or invalid `issued_at` is dropped rather than forwarded.
    let oversized_issued_at = "2".repeat(128);
    let extracted = ExtractedRegistryToken::parse(
        serde_json::json!({
            "token": "tok_only_valid",
            "issued_at": oversized_issued_at,
            "refresh_token": "rt_should_drop",
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let ph = codewire_access::RegistryTokenPlaceholder::parse(token_ph).unwrap();
    let rewritten: serde_json::Value =
        serde_json::from_slice(&extracted.rewrite_body(&ph)).unwrap();
    let rewritten_obj = rewritten.as_object().unwrap();
    assert_eq!(rewritten_obj.len(), 1);
    assert_eq!(rewritten_obj["token"].as_str(), Some(token_ph));
}

#[tokio::test]
async fn token_endpoint_rejects_non_get_and_offline_token_or_unknown_query_params() {
    let grant = ghcr_grant();
    let static_ph = grant.placeholder.as_str().to_owned();
    let leases = Arc::new(FakeLeases::new(vec![grant]));
    let upstream = Arc::new(FakeUpstream::new(Box::new(|_| {
        (
            StatusCode::OK,
            HeaderMap::new(),
            format!(
                r#"{{"token":"{}","expires_in":60}}"#,
                std::str::from_utf8(REAL_TOKEN).unwrap()
            )
            .into_bytes(),
        )
    })));
    let broker = OpenAiBroker::new(leases.clone(), upstream.clone())
        .unwrap()
        .with_untouched_forwards_refused();
    let session = Arc::new(FrontDoorSession::default());
    let auth = basic_header_str("ci-user", &static_ph);

    let refused_cases: &[(&str, &str, &[u8])] = &[
        ("POST", "service=ghcr.io", &[]),
        ("PUT", "service=ghcr.io", &[]),
        ("GET", "service=ghcr.io", b"unexpected-body"),
        (
            "GET",
            "service=ghcr.io&offline_token=true&client_id=docker",
            &[],
        ),
        ("GET", "service=ghcr.io&%6fffline_token=1", &[]),
        ("GET", "service=ghcr.io&grant_type=refresh_token", &[]),
        ("GET", "service=ghcr.io&extra=1", &[]),
    ];
    for (method, query, body) in refused_cases {
        let resp = broker
            .execute_front_door_in(
                bridge_request(
                    "ghcr.io",
                    method,
                    "/token",
                    query,
                    &[("authorization", &auth)],
                    body,
                ),
                &session,
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{method} ?{query}");
        assert_eq!(
            resp.headers.get(REFUSAL_HEADER).unwrap(),
            RefusalCode::PlaceholderOutsideBinding.as_str(),
            "{method} ?{query}"
        );
    }
    assert_eq!(leases.value_calls.load(Ordering::SeqCst), 0);
    assert_eq!(upstream.call_count(), 0);

    // Allowlisted repeatable `scope`, `service`, `account`, `client_id` on GET succeeds.
    let ok = broker
        .execute_front_door_in(
            bridge_request(
                "ghcr.io",
                "GET",
                "/token",
                "service=ghcr.io&scope=repository%3Aorg%2Fa%3Apull&scope=repository%3Aorg%2Fb%3Apush&account=ci-user&client_id=docker",
                &[("authorization", &auth)],
                &[],
            ),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(leases.value_calls.load(Ordering::SeqCst), 1);
    assert_eq!(upstream.call_count(), 1);
}

/// A departed or disabled Sandbox creator refuses host-bound registry swaps
/// (token exchange, direct Basic, and held Bearer token reuse) by name, evicts
/// any held Bearer token, and never contacts upstream.
#[tokio::test]
async fn departed_or_disabled_creator_refuses_registry_by_name_and_evicts_tokens() {
    for (error, expected_error, expected_code) in [
        (
            RegistryCredentialLeaseError::OwnerDeparted,
            BrokerRequestError::CreatorDeparted,
            "credential_owner_departed",
        ),
        (
            RegistryCredentialLeaseError::OwnerDisabled,
            BrokerRequestError::CreatorDisabled,
            "credential_owner_disabled",
        ),
    ] {
        let grant = ghcr_grant();
        let static_ph = grant.placeholder.as_str().to_owned();
        let leases = Arc::new(FakeLeases::new(vec![grant]));
        let upstream = Arc::new(FakeUpstream::new(Box::new(|_| {
            (
                StatusCode::OK,
                HeaderMap::new(),
                format!(
                    r#"{{"token":"{}","expires_in":60}}"#,
                    std::str::from_utf8(REAL_TOKEN).unwrap()
                )
                .into_bytes(),
            )
        })));
        let broker = OpenAiBroker::new(leases.clone(), upstream.clone())
            .unwrap()
            .with_untouched_forwards_refused();
        let session = Arc::new(FrontDoorSession::default());
        let auth = basic_header_str("ci-user", &static_ph);

        // Issue a held bearer token while the creator is still active.
        let issued = broker
            .execute_front_door_in(
                bridge_request(
                    "ghcr.io",
                    "GET",
                    "/token",
                    "service=ghcr.io&scope=repository:org/repo:pull",
                    &[("authorization", &auth)],
                    &[],
                ),
                &session,
            )
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&read_body(issued).await).unwrap();
        let bearer = format!("Bearer {}", parsed["token"].as_str().unwrap());
        assert_eq!(session.registry_tokens.len(), 1);

        // Creator departs or is disabled: held Bearer token reuse fails by name
        // and immediately evicts the held token without calling upstream.
        *leases.active.lock().unwrap() = Err(error);
        *leases.value.lock().unwrap() = Err(error);
        let calls_before = upstream.call_count();

        let bearer_err = broker
            .execute_front_door_in(
                bridge_request(
                    "ghcr.io",
                    "GET",
                    "/v2/org/repo/manifests/latest",
                    "",
                    &[("authorization", &bearer)],
                    &[],
                ),
                &session,
            )
            .await
            .err();
        assert_eq!(bearer_err, Some(expected_error));
        assert_eq!(upstream.call_count(), calls_before);
        assert_eq!(session.registry_tokens.len(), 0);

        // New token-endpoint Basic exchange also fails by name without calling upstream.
        let exchange_err = broker
            .execute_front_door_in(
                bridge_request(
                    "ghcr.io",
                    "GET",
                    "/token",
                    "service=ghcr.io&scope=repository:org/repo:pull",
                    &[("authorization", &auth)],
                    &[],
                ),
                &session,
            )
            .await
            .err();
        assert_eq!(exchange_err, Some(expected_error));
        assert_eq!(upstream.call_count(), calls_before);

        let audits = leases.audits.lock().unwrap();
        assert_eq!(audits[audits.len() - 2].4, expected_code);
        assert_eq!(audits[audits.len() - 1].4, expected_code);
    }
}
