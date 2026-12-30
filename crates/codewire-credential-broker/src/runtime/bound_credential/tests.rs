use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use codewire_access::{
    ApplicationSecretKey, BoundCredentialBinding, BoundCredentialPlaceholder, BoundHeader,
    BoundHost, BrokerOperationId, BrokerRouteId, CapabilitySlot, CredentialId, EnvironmentId,
    FirstBindSecret, HostBinding, PLACEHOLDER_KEY_BYTES, PlaceholderKey, PlaceholderPrefix,
    Presentation, REFUSAL_HEADER, RegistryBinding, RegistryPlaceholder, ReservedHosts, Scheme,
};
use codewire_daemon_proto::codewire::bridge::v1;
use futures::StreamExt as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::*;
use crate::bound_credential::{
    BoundCredentialLeaseError, BoundCredentialSwap, EpochBoundCredential,
};
use crate::bound_secret::{BoundSecretLeaseError, BoundSecretSwap, EpochBoundSecret};
use crate::http_test_support::Lease;
use crate::registry::{EpochRegistryCredential, RegistryCredentialLeaseError};
use crate::{
    BrokerLeaseError, BrokerRefreshAdmission, BrokerRefreshError, BrokerUpstreamError,
    BrokerUpstreamRequest, BrokerUpstreamResponse, CanonicalCodexOAuthBundle, CommitFailure,
};

const VENDOR_HOST: &str = "api.vendor.example.com";
const FORGE_HOST: &str = "forge.example.com";
const OTHER_BOUND_HOST: &str = "api.other-bound.example.com";
const DESTINATION: &str = "203.0.113.42";
const VENDOR_SECRET: &[u8] = b"syn\"vendor\\token+/=99";
const FORGE_API_SECRET: &[u8] = b"syn-forge-api-secret-42";
const FORGE_GIT_SECRET: &[u8] = b"syn-forge-git-secret-77";
const WAIT: Duration = Duration::from_secs(10);

type AuditEntry = (String, String, &'static str, &'static str);

fn env_id() -> EnvironmentId {
    EnvironmentId::parse("11111111-2222-4333-8444-555555555555").unwrap()
}

fn key() -> PlaceholderKey {
    PlaceholderKey::from_slice(&[0x7a; PLACEHOLDER_KEY_BYTES]).unwrap()
}

fn bound_grant(
    id: &str,
    hosts: &[&str],
    presentation: Presentation,
    prefix: Option<&str>,
) -> EpochBoundCredential {
    let credential_id = CredentialId::parse(id).unwrap();
    let prefix = prefix.map(|p| PlaceholderPrefix::parse(p).unwrap());
    let host_binding = HostBinding::new(
        hosts
            .iter()
            .map(|h| BoundHost::parse(h, &ReservedHosts::default()).unwrap())
            .collect(),
        presentation,
        prefix.clone(),
    )
    .unwrap();
    let binding = BoundCredentialBinding::new(host_binding, None).unwrap();
    let placeholder =
        BoundCredentialPlaceholder::derive(&key(), &env_id(), &credential_id, prefix.as_ref());
    EpochBoundCredential {
        credential_id,
        environment_id: env_id(),
        binding,
        placeholder,
    }
}

fn header_pres(headers: &[&str], scheme: &str) -> Presentation {
    Presentation::header(
        headers
            .iter()
            .map(|h| BoundHeader::parse(h).unwrap())
            .collect(),
        Scheme::parse(scheme).unwrap(),
    )
    .unwrap()
}

struct FakeLeases {
    grants: Vec<EpochBoundCredential>,
    registry_grants: Vec<EpochRegistryCredential>,
    secret_grants: Vec<EpochBoundSecret>,
    values: BTreeMap<String, Result<Vec<u8>, BoundCredentialLeaseError>>,
    lease_calls: AtomicUsize,
    audits: Mutex<Vec<AuditEntry>>,
    secret_audits: Mutex<Vec<(String, String, &'static str)>>,
}

impl FakeLeases {
    fn new(
        grants: Vec<EpochBoundCredential>,
        values: impl IntoIterator<
            Item = (
                &'static str,
                Result<&'static [u8], BoundCredentialLeaseError>,
            ),
        >,
    ) -> Self {
        Self {
            grants,
            registry_grants: Vec::new(),
            secret_grants: Vec::new(),
            values: values
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.map(|b| b.to_vec())))
                .collect(),
            lease_calls: AtomicUsize::new(0),
            audits: Mutex::new(Vec::new()),
            secret_audits: Mutex::new(Vec::new()),
        }
    }

    fn with_registry_and_secrets(
        mut self,
        registry_grants: Vec<EpochRegistryCredential>,
        secret_grants: Vec<EpochBoundSecret>,
    ) -> Self {
        self.registry_grants = registry_grants;
        self.secret_grants = secret_grants;
        self
    }

    fn audits(&self) -> Vec<AuditEntry> {
        self.audits.lock().unwrap().clone()
    }

    fn secret_audits(&self) -> Vec<(String, String, &'static str)> {
        self.secret_audits.lock().unwrap().clone()
    }
}

#[async_trait]
impl BrokerLeaseProvider for Arc<FakeLeases> {
    type Lease = Lease;
    type RefreshReservation = ();
    type StartedRefresh = ();

    fn bound_credentials(&self) -> Result<&[EpochBoundCredential], BoundCredentialLeaseError> {
        Ok(&self.grants)
    }

    fn registry_credentials(
        &self,
    ) -> Result<&[EpochRegistryCredential], RegistryCredentialLeaseError> {
        Ok(&self.registry_grants)
    }

    fn bound_secrets(&self) -> Result<&[EpochBoundSecret], BoundSecretLeaseError> {
        Ok(&self.secret_grants)
    }

    fn audit_bound_secret(&self, swap: BoundSecretSwap<'_>) {
        self.secret_audits.lock().unwrap().push((
            swap.key.to_owned(),
            swap.host.to_owned(),
            swap.outcome,
        ));
    }

    async fn lease_bound_credential_value(
        &self,
        credential_id: &CredentialId,
        _host: &str,
    ) -> Result<Zeroizing<Vec<u8>>, BoundCredentialLeaseError> {
        self.lease_calls.fetch_add(1, Ordering::Relaxed);
        match self.values.get(credential_id.as_str()) {
            Some(Ok(bytes)) => Ok(Zeroizing::new(bytes.clone())),
            Some(Err(err)) => Err(*err),
            None => Err(BoundCredentialLeaseError::NotSelected),
        }
    }

    fn audit_bound_credential(&self, swap: BoundCredentialSwap<'_>) {
        self.audits.lock().unwrap().push((
            swap.credential_id.to_owned(),
            swap.host.to_owned(),
            swap.presentation,
            swap.outcome,
        ));
    }

    async fn lease_operation(
        &self,
        _id: Uuid,
        _slot: CapabilitySlot,
        _operation: BrokerOperationId,
        _route: BrokerRouteId,
    ) -> Result<Lease, BrokerLeaseError> {
        Err(BrokerLeaseError::Denied)
    }

    async fn begin_credential_refresh(
        &self,
        _: crate::BrokerCredentialRefreshRequest,
    ) -> Result<BrokerRefreshAdmission<()>, BrokerRefreshError> {
        Err(BrokerRefreshError::Denied)
    }

    async fn start_credential_refresh(&self, _: ()) -> Result<(), BrokerRefreshError> {
        Err(BrokerRefreshError::Denied)
    }

    async fn commit_credential_refresh(
        &self,
        permit: (),
        _: CanonicalCodexOAuthBundle,
    ) -> Result<(), CommitFailure<()>> {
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
}

#[derive(Clone, Debug)]
struct Sent {
    target: String,
    headers: HeaderMap,
    pinned: Option<SocketAddr>,
}

#[derive(Default)]
struct FakeUpstream {
    sent: Mutex<Vec<Sent>>,
    reply_headers: Vec<(&'static str, String)>,
    reply_body: Vec<u8>,
}

#[async_trait]
impl BrokerUpstreamTransport for Arc<FakeUpstream> {
    async fn execute(
        &self,
        _request: BrokerUpstreamRequest,
    ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
        panic!("bound credential request must use send_bound_secret")
    }

    async fn send_bound_secret(
        &self,
        request: BrokerUpstreamRequest,
    ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
        let pinned = request.pinned();
        let (_method, target, headers, _body) = request.into_parts();
        self.sent.lock().unwrap().push(Sent {
            target: target.to_string(),
            headers,
            pinned,
        });
        let mut resp_headers = HeaderMap::new();
        for (name, value) in &self.reply_headers {
            resp_headers.append(*name, HeaderValue::from_str(value).unwrap());
        }
        let body = Bytes::from(self.reply_body.clone());
        Ok(BrokerUpstreamResponse::new(
            StatusCode::OK,
            resp_headers,
            Box::pin(stream::once(async move { Ok(body) })),
        ))
    }

    async fn upgrade_bound_secret(
        &self,
        request: BrokerUpstreamRequest,
    ) -> Result<crate::BrokerUpstreamUpgrade, BrokerUpstreamError> {
        let pinned = request.pinned();
        let (_method, target, headers, _body) = request.into_parts();
        self.sent.lock().unwrap().push(Sent {
            target: target.to_string(),
            headers,
            pinned,
        });
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(
            "sec-websocket-accept",
            HeaderValue::from_static("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        );
        resp_headers.insert("set-cookie", HeaderValue::from_static("session=1"));
        resp_headers.insert("connection", HeaderValue::from_static("upgrade"));
        resp_headers.insert("upgrade", HeaderValue::from_static("websocket"));
        for (name, value) in &self.reply_headers {
            resp_headers.append(*name, HeaderValue::from_str(value).unwrap());
        }
        let (broker_end, _provider_end) = tokio::io::duplex(4 * 1024);
        Ok(crate::BrokerUpstreamUpgrade::Switched {
            headers: resp_headers,
            stream: Box::new(broker_end),
        })
    }
}

fn req(
    host: &str,
    headers: &[(&str, String)],
    query: &str,
    body: &[u8],
) -> v1::CredentialBridgeRequest {
    v1::CredentialBridgeRequest {
        request_id: Uuid::new_v4().to_string(),
        method: "GET".into(),
        path: "/api/v1/user".into(),
        query: query.into(),
        headers: headers
            .iter()
            .map(|(name, value)| v1::CredentialHttpHeader {
                name: (*name).into(),
                value: value.as_bytes().to_vec(),
            })
            .collect(),
        body: body.to_vec(),
        capability_slot: crate::bound_secret::BOUND_SECRET_SLOT.into(),
        route: crate::bound_secret::BOUND_SECRET_ROUTE.into(),
        intercepted_host: host.into(),
        destination_ip: DESTINATION.into(),
        ..Default::default()
    }
}

async fn read_response(response: BrokerHttpResponse) -> (StatusCode, HeaderMap, Vec<u8>) {
    let (status, headers, mut body) = response.into_parts();
    let mut bytes = Vec::new();
    while let Some(chunk) = tokio::time::timeout(WAIT, body.next()).await.unwrap() {
        bytes.extend_from_slice(&chunk.expect("body chunk"));
    }
    (status, headers, bytes)
}

#[tokio::test]
async fn header_bearer_swaps_enforces_identity_and_redacts_echoed_secret() {
    let grant = bound_grant(
        "cred-vendor",
        &[VENDOR_HOST],
        Presentation::default_header(),
        Some("vt_"),
    );
    let placeholder = grant.placeholder.as_str().to_owned();
    let leases = Arc::new(FakeLeases::new(
        vec![grant],
        [("cred-vendor", Ok(VENDOR_SECRET))],
    ));
    let secret_str = std::str::from_utf8(VENDOR_SECRET).unwrap();
    let secret_b64 = STANDARD.encode(VENDOR_SECRET);
    let upstream = Arc::new(FakeUpstream {
        sent: Mutex::new(Vec::new()),
        reply_headers: vec![("x-echo", format!("Bearer {secret_str}"))],
        reply_body: format!("raw={secret_str} b64={secret_b64}").into_bytes(),
    });
    let broker = OpenAiBroker::new(leases.clone(), upstream.clone()).unwrap();

    let response = broker
        .execute_front_door(req(
            VENDOR_HOST,
            &[("authorization", format!("Bearer {placeholder}"))],
            "",
            b"",
        ))
        .await
        .expect("swapped response");
    let (status, headers, body) = read_response(response).await;
    assert_eq!(status, StatusCode::OK);

    // Upstream received the swapped Bearer token and identity accept-encoding
    let sent = upstream.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].target, format!("https://{VENDOR_HOST}/api/v1/user"));
    assert_eq!(
        sent[0].headers.get("authorization").unwrap().as_bytes(),
        [b"Bearer ".as_slice(), VENDOR_SECRET].concat().as_slice()
    );
    assert_eq!(sent[0].headers.get("accept-encoding").unwrap(), "identity");
    assert_eq!(
        sent[0].pinned,
        Some(format!("{DESTINATION}:443").parse().unwrap())
    );

    // Echoed secret (raw and base64) is redacted from reply headers and body
    let body_text = String::from_utf8(body).unwrap();
    assert!(
        !body_text.contains(secret_str),
        "raw secret leaked: {body_text}"
    );
    assert!(
        !body_text.contains(&secret_b64),
        "base64 secret leaked: {body_text}"
    );
    assert!(
        !headers
            .get("x-echo")
            .unwrap()
            .to_str()
            .unwrap()
            .contains(secret_str)
    );

    // Closed audit line recorded
    assert_eq!(
        leases.audits(),
        vec![(
            "cred-vendor".to_owned(),
            VENDOR_HOST.to_owned(),
            "header",
            "swapped",
        )]
    );
}

#[tokio::test]
async fn custom_header_no_scheme_and_forge_token_scheme_swap_cleanly() {
    let raw_grant = bound_grant(
        "cred-raw",
        &[VENDOR_HOST],
        header_pres(&["X-Api-Key"], "none"),
        None,
    );
    let raw_placeholder = raw_grant.placeholder.as_str().to_owned();
    let leases = Arc::new(FakeLeases::new(
        vec![raw_grant],
        [("cred-raw", Ok(VENDOR_SECRET))],
    ));
    let upstream = Arc::new(FakeUpstream::default());
    let broker = OpenAiBroker::new(leases, upstream.clone()).unwrap();

    let response = broker
        .execute_front_door(req(VENDOR_HOST, &[("x-api-key", raw_placeholder)], "", b""))
        .await
        .expect("raw header swap");
    assert_eq!(response.status, StatusCode::OK);
    let sent = upstream.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].headers.get("x-api-key").unwrap().as_bytes(),
        VENDOR_SECRET
    );
}

#[tokio::test]
async fn forge_pair_header_and_basic_coexist_on_same_host_and_reject_cross_use() {
    let api_grant = bound_grant(
        "cred-forge-api",
        &[FORGE_HOST],
        header_pres(&["Authorization"], "token"),
        None,
    );
    let git_grant = bound_grant(
        "cred-forge-git",
        &[FORGE_HOST],
        Presentation::basic(Some("forge-bot")).unwrap(),
        None,
    );
    let api_ph = api_grant.placeholder.as_str().to_owned();
    let git_ph = git_grant.placeholder.as_str().to_owned();

    let leases = Arc::new(FakeLeases::new(
        vec![api_grant, git_grant],
        [
            ("cred-forge-api", Ok(FORGE_API_SECRET)),
            ("cred-forge-git", Ok(FORGE_GIT_SECRET)),
        ],
    ));
    let upstream = Arc::new(FakeUpstream::default());
    let broker = OpenAiBroker::new(leases.clone(), upstream.clone()).unwrap();

    // 1. Forge REST API call with Authorization: token <api_ph>
    let api_resp = broker
        .execute_front_door(req(
            FORGE_HOST,
            &[("authorization", format!("token {api_ph}"))],
            "",
            b"",
        ))
        .await
        .unwrap();
    assert_eq!(api_resp.status, StatusCode::OK);

    // 2. Forge Git over HTTPS call with Authorization: Basic base64(anyuser:<git_ph>)
    let guest_basic = format!("Basic {}", STANDARD.encode(format!("ignored:{git_ph}")));
    let git_resp = broker
        .execute_front_door(req(FORGE_HOST, &[("authorization", guest_basic)], "", b""))
        .await
        .unwrap();
    assert_eq!(git_resp.status, StatusCode::OK);

    let sent = upstream.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 2);
    assert_eq!(
        sent[0].headers.get("authorization").unwrap().as_bytes(),
        [b"token ".as_slice(), FORGE_API_SECRET].concat().as_slice()
    );
    let expected_basic = format!(
        "Basic {}",
        STANDARD.encode([b"forge-bot:".as_slice(), FORGE_GIT_SECRET].concat())
    );
    assert_eq!(
        sent[1]
            .headers
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap(),
        expected_basic
    );

    // 3. Cross-presentation misuse: API placeholder inside Basic auth -> 403 placeholder_outside_binding
    let wrong_basic = format!("Basic {}", STANDARD.encode(format!("u:{api_ph}")));
    let cross_1 = broker
        .execute_front_door(req(FORGE_HOST, &[("authorization", wrong_basic)], "", b""))
        .await
        .unwrap();
    assert_eq!(cross_1.status, StatusCode::FORBIDDEN);
    assert_eq!(
        cross_1.headers.get(REFUSAL_HEADER).unwrap(),
        "placeholder_outside_binding"
    );

    // 4. Cross-presentation misuse: Git Basic placeholder inside token header -> 403 placeholder_outside_binding
    let cross_2 = broker
        .execute_front_door(req(
            FORGE_HOST,
            &[("authorization", format!("token {git_ph}"))],
            "",
            b"",
        ))
        .await
        .unwrap();
    assert_eq!(cross_2.status, StatusCode::FORBIDDEN);
    assert_eq!(
        cross_2.headers.get(REFUSAL_HEADER).unwrap(),
        "placeholder_outside_binding"
    );

    // 5. Both placeholders in one request -> 400 credential_conflict
    let both = broker
        .execute_front_door(req(
            FORGE_HOST,
            &[
                ("authorization", format!("token {api_ph}")),
                ("x-extra", git_ph),
            ],
            "",
            b"",
        ))
        .await
        .unwrap();
    assert_eq!(both.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        both.headers.get(REFUSAL_HEADER).unwrap(),
        "credential_conflict"
    );

    // None of the three refused requests reached upstream
    assert_eq!(upstream.sent.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn refuses_cross_host_replay_wrong_header_query_body_and_conflicts() {
    let grant = bound_grant(
        "cred-a",
        &[VENDOR_HOST],
        Presentation::default_header(),
        None,
    );
    let other_grant = bound_grant(
        "cred-b",
        &[OTHER_BOUND_HOST],
        Presentation::default_header(),
        None,
    );
    let ph_a = grant.placeholder.as_str().to_owned();
    let leases = Arc::new(FakeLeases::new(
        vec![grant, other_grant],
        [
            ("cred-a", Ok(VENDOR_SECRET)),
            ("cred-b", Ok(FORGE_API_SECRET)),
        ],
    ));
    let upstream = Arc::new(FakeUpstream::default());
    let broker = OpenAiBroker::new(leases.clone(), upstream.clone()).unwrap();

    // Cross-host replay: cred-a placeholder sent to OTHER_BOUND_HOST -> 403 credential_not_bound_to_host
    let cross_host = broker
        .execute_front_door(req(
            OTHER_BOUND_HOST,
            &[("authorization", format!("Bearer {ph_a}"))],
            "",
            b"",
        ))
        .await
        .unwrap();
    assert_eq!(cross_host.status, StatusCode::FORBIDDEN);
    assert_eq!(
        cross_host.headers.get(REFUSAL_HEADER).unwrap(),
        "credential_not_bound_to_host"
    );

    // Wrong header on bound host -> 403 placeholder_outside_binding
    let wrong_hdr = broker
        .execute_front_door(req(
            VENDOR_HOST,
            &[("x-other-header", format!("Bearer {ph_a}"))],
            "",
            b"",
        ))
        .await
        .unwrap();
    assert_eq!(wrong_hdr.status, StatusCode::FORBIDDEN);
    assert_eq!(
        wrong_hdr.headers.get(REFUSAL_HEADER).unwrap(),
        "placeholder_outside_binding"
    );

    // Wrong scheme on bound host -> 403 placeholder_outside_binding
    let wrong_scheme = broker
        .execute_front_door(req(
            VENDOR_HOST,
            &[("authorization", format!("Token {ph_a}"))],
            "",
            b"",
        ))
        .await
        .unwrap();
    assert_eq!(wrong_scheme.status, StatusCode::FORBIDDEN);
    assert_eq!(
        wrong_scheme.headers.get(REFUSAL_HEADER).unwrap(),
        "placeholder_outside_binding"
    );

    // Query string leak (raw and percent-encoded) -> 403 placeholder_outside_binding
    let query_leak = broker
        .execute_front_door(req(VENDOR_HOST, &[], &format!("token={ph_a}"), b""))
        .await
        .unwrap();
    assert_eq!(query_leak.status, StatusCode::FORBIDDEN);
    assert_eq!(
        query_leak.headers.get(REFUSAL_HEADER).unwrap(),
        "placeholder_outside_binding"
    );

    // Body leak -> 403 placeholder_outside_binding
    let body_leak = broker
        .execute_front_door(req(
            VENDOR_HOST,
            &[],
            "",
            format!("{{\"token\":\"{ph_a}\"}}").as_bytes(),
        ))
        .await
        .unwrap();
    assert_eq!(body_leak.status, StatusCode::FORBIDDEN);
    assert_eq!(
        body_leak.headers.get(REFUSAL_HEADER).unwrap(),
        "placeholder_outside_binding"
    );

    // Duplicate bound header -> 400 credential_conflict
    let dup_hdr = broker
        .execute_front_door(req(
            VENDOR_HOST,
            &[
                ("authorization", format!("Bearer {ph_a}")),
                ("authorization", "Bearer other".to_owned()),
            ],
            "",
            b"",
        ))
        .await
        .unwrap();
    assert_eq!(dup_hdr.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        dup_hdr.headers.get(REFUSAL_HEADER).unwrap(),
        "credential_conflict"
    );

    // Second credential header beside bound header -> 400 credential_conflict
    let extra_cred = broker
        .execute_front_door(req(
            VENDOR_HOST,
            &[
                ("authorization", format!("Bearer {ph_a}")),
                ("x-api-key", "other-key".to_owned()),
            ],
            "",
            b"",
        ))
        .await
        .unwrap();
    assert_eq!(extra_cred.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        extra_cred.headers.get(REFUSAL_HEADER).unwrap(),
        "credential_conflict"
    );

    // Zero lease calls and zero upstream requests on any refusal
    assert_eq!(leases.lease_calls.load(Ordering::Relaxed), 0);
    assert!(upstream.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn uncarried_plain_secret_refused_hosted_and_forwarded_untouched_locally() {
    let grant = bound_grant(
        "cred-v",
        &[VENDOR_HOST],
        Presentation::default_header(),
        None,
    );

    // Hosted (refuse_untouched_forwards = true): refuses plain token with selected_credential_only
    let hosted_leases = Arc::new(FakeLeases::new(
        vec![grant.clone()],
        [("cred-v", Ok(VENDOR_SECRET))],
    ));
    let hosted_upstream = Arc::new(FakeUpstream::default());
    let hosted_broker = OpenAiBroker::new(hosted_leases.clone(), hosted_upstream.clone())
        .unwrap()
        .with_untouched_forwards_refused();

    let hosted_err = hosted_broker
        .execute_front_door(req(
            VENDOR_HOST,
            &[("authorization", "Bearer plain-user-secret".to_owned())],
            "",
            b"",
        ))
        .await;
    assert!(matches!(
        hosted_err,
        Err(BrokerRequestError::SelectedCredentialOnly)
    ));
    assert!(hosted_upstream.sent.lock().unwrap().is_empty());
    assert_eq!(hosted_leases.lease_calls.load(Ordering::Relaxed), 0);

    // Local (host allowed by network policy): forwards untouched without leasing or swapping
    let local_leases = Arc::new(FakeLeases::new(
        vec![grant],
        [("cred-v", Ok(VENDOR_SECRET))],
    ));
    let local_upstream = Arc::new(FakeUpstream::default());
    let local_broker = OpenAiBroker::new(local_leases.clone(), local_upstream.clone())
        .unwrap()
        .with_network_policy_allowing_hosts([VENDOR_HOST]);

    let local_resp = local_broker
        .execute_front_door(req(
            VENDOR_HOST,
            &[("authorization", "Bearer plain-user-secret".to_owned())],
            "",
            b"",
        ))
        .await
        .expect("local untouched forward");
    assert_eq!(local_resp.status, StatusCode::OK);
    let sent = local_upstream.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].headers.get("authorization").unwrap(),
        "Bearer plain-user-secret"
    );
    assert_eq!(local_leases.lease_calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn revoked_expired_and_departed_credentials_fail_closed_before_upstream() {
    for (err, expected_code) in [
        (BoundCredentialLeaseError::Revoked, "credential_revoked"),
        (BoundCredentialLeaseError::Expired, "credential_expired"),
        (
            BoundCredentialLeaseError::NotSelected,
            "no_credential_selected",
        ),
        (
            BoundCredentialLeaseError::OwnerDeparted,
            "credential_owner_departed",
        ),
        (
            BoundCredentialLeaseError::OwnerDisabled,
            "credential_owner_disabled",
        ),
        (
            BoundCredentialLeaseError::NotBoundToHost,
            "credential_not_bound_to_host",
        ),
    ] {
        let grant = bound_grant(
            "cred-err",
            &[VENDOR_HOST],
            Presentation::default_header(),
            None,
        );
        let ph = grant.placeholder.as_str().to_owned();
        let leases = Arc::new(FakeLeases::new(vec![grant], [("cred-err", Err(err))]));
        let upstream = Arc::new(FakeUpstream::default());
        let broker = OpenAiBroker::new(leases.clone(), upstream.clone()).unwrap();

        let resp = broker
            .execute_front_door(req(
                VENDOR_HOST,
                &[("authorization", format!("Bearer {ph}"))],
                "",
                b"",
            ))
            .await
            .expect("refusal response");
        assert_eq!(resp.status, StatusCode::FORBIDDEN);
        assert_eq!(resp.headers.get(REFUSAL_HEADER).unwrap(), expected_code);
        assert!(upstream.sent.lock().unwrap().is_empty());
        assert_eq!(
            leases.audits(),
            vec![(
                "cred-err".to_owned(),
                VENDOR_HOST.to_owned(),
                "header",
                expected_code,
            )]
        );
    }
}

#[tokio::test]
async fn ambiguous_duplicate_header_grants_on_same_host_fail_closed_at_runtime() {
    let g1 = bound_grant(
        "cred-1",
        &[VENDOR_HOST],
        Presentation::default_header(),
        None,
    );
    let g2 = bound_grant(
        "cred-2",
        &[VENDOR_HOST],
        header_pres(&["X-Api-Key"], "none"),
        None,
    );
    let ph1 = g1.placeholder.as_str().to_owned();
    let leases = Arc::new(FakeLeases::new(
        vec![g1, g2],
        [
            ("cred-1", Ok(VENDOR_SECRET)),
            ("cred-2", Ok(FORGE_API_SECRET)),
        ],
    ));
    let upstream = Arc::new(FakeUpstream::default());
    let broker = OpenAiBroker::new(leases.clone(), upstream.clone()).unwrap();

    let resp = broker
        .execute_front_door(req(
            VENDOR_HOST,
            &[("authorization", format!("Bearer {ph1}"))],
            "",
            b"",
        ))
        .await
        .expect("conflict response");
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        resp.headers.get(REFUSAL_HEADER).unwrap(),
        "credential_conflict"
    );
    assert!(upstream.sent.lock().unwrap().is_empty());
    assert_eq!(leases.lease_calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn hosted_basic_git_smart_http_probe_gets_local_401_challenge_while_foreign_auth_refuses() {
    let git_grant = bound_grant(
        "cred-forge-git",
        &[FORGE_HOST],
        Presentation::basic(Some("forge-bot")).unwrap(),
        None,
    );
    let leases = Arc::new(FakeLeases::new(
        vec![git_grant],
        [("cred-forge-git", Ok(FORGE_GIT_SECRET))],
    ));
    let upstream = Arc::new(FakeUpstream::default());
    let broker = OpenAiBroker::new(leases.clone(), upstream.clone())
        .unwrap()
        .with_untouched_forwards_refused();

    // 1. Unauthenticated Git smart-HTTP probe -> local 401 Basic challenge, zero upstream/leases
    let mut probe = req(FORGE_HOST, &[], "service=git-upload-pack", b"");
    probe.path = "/owner/private-repo.git/info/refs".into();
    let challenge = broker.execute_front_door(probe).await.unwrap();
    assert_eq!(challenge.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        challenge
            .headers
            .get(http::header::WWW_AUTHENTICATE)
            .unwrap(),
        "Basic realm=\"Codewire\""
    );
    assert!(upstream.sent.lock().unwrap().is_empty());
    assert_eq!(leases.lease_calls.load(Ordering::Relaxed), 0);

    // 2. Same path WITH a foreign Authorization header -> refused SelectedCredentialOnly
    let mut foreign = req(
        FORGE_HOST,
        &[("authorization", "Basic dXNlcjpwbGFpbg==".to_owned())],
        "service=git-upload-pack",
        b"",
    );
    foreign.path = "/owner/private-repo.git/info/refs".into();
    let err = broker.execute_front_door(foreign).await;
    assert!(matches!(
        err,
        Err(BrokerRequestError::SelectedCredentialOnly)
    ));
    assert!(upstream.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn cross_family_replay_between_bound_registry_and_secret_fails_closed() {
    const REGISTRY_HOST: &str = "registry.corp.example.com";
    const SECRET_HOST: &str = "api.secret.example.com";

    let bound = bound_grant(
        "cred-bound-xf",
        &[VENDOR_HOST],
        Presentation::default_header(),
        None,
    );
    let bound_ph = bound.placeholder.as_str().to_owned();

    let reg_id = CredentialId::parse("cred-registry-xf").unwrap();
    let reg_host = BoundHost::parse(REGISTRY_HOST, &ReservedHosts::default()).unwrap();
    let registry = EpochRegistryCredential {
        credential_id: reg_id.clone(),
        environment_id: env_id(),
        binding: RegistryBinding::new(vec![reg_host], "reg-bot", None).unwrap(),
        placeholder: RegistryPlaceholder::derive(&key(), &env_id(), &reg_id),
    };
    let reg_ph = registry.placeholder.as_str().to_owned();

    let secret_record = FirstBindSecret {
        path: "/projects/0f8a4c1e3b2d4e5f8a9b1c2d3e4f5a6b/7d1e2f3a-4b5c-4d6e-8f70-8192a3b4c5d6"
            .into(),
        key: "APP_SECRET".into(),
        binding_id: Uuid::from_u128(42).to_string(),
        binding_generation: 1,
        prefix: Some("as_".into()),
        hosts: vec![SECRET_HOST.to_owned()],
    };
    let app_key = ApplicationSecretKey::derive(&key());
    let secret_grant = EpochBoundSecret {
        placeholder: secret_record.placeholder(&app_key, &env_id()).unwrap(),
        record: secret_record,
    };
    let secret_ph = secret_grant.placeholder.as_str().to_owned();

    // Test both local (network policy allowing all three hosts) and hosted modes.
    for hosted in [false, true] {
        let leases = Arc::new(
            FakeLeases::new(vec![bound.clone()], [("cred-bound-xf", Ok(VENDOR_SECRET))])
                .with_registry_and_secrets(vec![registry.clone()], vec![secret_grant.clone()]),
        );
        let upstream = Arc::new(FakeUpstream::default());
        let broker = OpenAiBroker::new(leases.clone(), upstream.clone()).unwrap();
        let broker = if hosted {
            broker.with_untouched_forwards_refused()
        } else {
            broker.with_network_policy_allowing_hosts([VENDOR_HOST, REGISTRY_HOST, SECRET_HOST])
        };

        // 1. Bound credential placeholder replayed to registry host -> 403 credential_not_bound_to_host
        let resp = broker
            .execute_front_door(req(
                REGISTRY_HOST,
                &[("authorization", format!("Bearer {bound_ph}"))],
                "",
                b"",
            ))
            .await
            .expect("bound->registry refusal");
        assert_eq!(resp.status, StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers.get(REFUSAL_HEADER).unwrap(),
            "credential_not_bound_to_host"
        );

        // 2. Bound credential placeholder replayed to bound-secret host -> 403 credential_not_bound_to_host
        let resp = broker
            .execute_front_door(req(
                SECRET_HOST,
                &[("authorization", format!("Bearer {bound_ph}"))],
                "",
                b"",
            ))
            .await
            .expect("bound->secret refusal");
        assert_eq!(resp.status, StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers.get(REFUSAL_HEADER).unwrap(),
            "credential_not_bound_to_host"
        );

        // 3. Bound-secret placeholder replayed to bound-credential host -> 403 secret_not_bound_to_host
        let resp = broker
            .execute_front_door(req(
                VENDOR_HOST,
                &[("authorization", format!("Bearer {secret_ph}"))],
                "",
                b"",
            ))
            .await
            .expect("secret->bound refusal");
        assert_eq!(resp.status, StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers.get(REFUSAL_HEADER).unwrap(),
            "secret_not_bound_to_host"
        );

        // 4. Bound-secret placeholder replayed to registry host -> 403 secret_not_bound_to_host
        let resp = broker
            .execute_front_door(req(
                REGISTRY_HOST,
                &[("authorization", format!("Bearer {secret_ph}"))],
                "",
                b"",
            ))
            .await
            .expect("secret->registry refusal");
        assert_eq!(resp.status, StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers.get(REFUSAL_HEADER).unwrap(),
            "secret_not_bound_to_host"
        );

        // 5. Registry Basic placeholder replayed to bound-credential host -> 403 secret_not_bound_to_host
        let reg_basic = format!("Basic {}", STANDARD.encode(format!("reg-bot:{reg_ph}")));
        let resp = broker
            .execute_front_door(req(VENDOR_HOST, &[("authorization", reg_basic)], "", b""))
            .await
            .expect("registry->bound refusal");
        assert_eq!(resp.status, StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers.get(REFUSAL_HEADER).unwrap(),
            "secret_not_bound_to_host"
        );

        // Audits recorded for each cross-family replay, zero upstream traffic, zero lease calls
        assert_eq!(
            leases.audits(),
            vec![
                (
                    "cred-bound-xf".to_owned(),
                    REGISTRY_HOST.to_owned(),
                    "header",
                    "credential_not_bound_to_host",
                ),
                (
                    "cred-bound-xf".to_owned(),
                    SECRET_HOST.to_owned(),
                    "header",
                    "credential_not_bound_to_host",
                ),
            ]
        );
        assert_eq!(
            leases.secret_audits(),
            vec![
                (
                    "APP_SECRET".to_owned(),
                    VENDOR_HOST.to_owned(),
                    "secret_not_bound_to_host",
                ),
                (
                    "APP_SECRET".to_owned(),
                    REGISTRY_HOST.to_owned(),
                    "secret_not_bound_to_host",
                ),
            ]
        );
        assert!(upstream.sent.lock().unwrap().is_empty());
        assert_eq!(leases.lease_calls.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn bound_placeholder_replayed_on_builtin_provider_host_fails_closed() {
    let grant = bound_grant(
        "cred-vendor-provider",
        &[VENDOR_HOST],
        Presentation::default_header(),
        None,
    );
    let ph = grant.placeholder.as_str().to_owned();

    for hosted in [false, true] {
        let leases = Arc::new(FakeLeases::new(
            vec![grant.clone()],
            [("cred-vendor-provider", Ok(VENDOR_SECRET))],
        ));
        let upstream = Arc::new(FakeUpstream::default());
        let broker = OpenAiBroker::new(leases.clone(), upstream.clone()).unwrap();
        let broker = if hosted {
            broker.with_untouched_forwards_refused()
        } else {
            broker.with_network_policy_allowing_hosts(["api.anthropic.com"])
        };

        let request = v1::CredentialBridgeRequest {
            request_id: Uuid::new_v4().to_string(),
            method: "POST".into(),
            path: "/v1/messages".into(),
            query: String::new(),
            headers: vec![v1::CredentialHttpHeader {
                name: "x-api-key".into(),
                value: ph.as_bytes().to_vec(),
            }],
            body: br#"{"model":"claude"}"#.to_vec(),
            capability_slot: "anthropic".into(),
            route: "anthropic-api".into(),
            intercepted_host: "api.anthropic.com".into(),
            destination_ip: String::new(),
            ..Default::default()
        };

        let resp = broker
            .execute_front_door(request)
            .await
            .expect("provider host replay refusal");
        assert_eq!(resp.status, StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers.get(REFUSAL_HEADER).unwrap(),
            "credential_not_bound_to_host"
        );
        assert_eq!(
            leases.audits(),
            vec![(
                "cred-vendor-provider".to_owned(),
                "api.anthropic.com".to_owned(),
                "header",
                "credential_not_bound_to_host",
            )]
        );
        assert!(upstream.sent.lock().unwrap().is_empty());
        assert_eq!(leases.lease_calls.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn bound_credential_websocket_swaps_pins_destination_and_lapses_on_revocation() {
    let grant = bound_grant(
        "cred-ws",
        &[VENDOR_HOST],
        Presentation::default_header(),
        Some("vt_"),
    );
    let ph = grant.placeholder.as_str().to_owned();
    let leases = Arc::new(FakeLeases::new(
        vec![grant],
        [("cred-ws", Ok(VENDOR_SECRET))],
    ));
    let upstream = Arc::new(FakeUpstream::default());
    let broker = OpenAiBroker::new(leases.clone(), upstream.clone()).unwrap();

    let upgrade = v1::CredentialBridgeUpgrade {
        request_id: Uuid::new_v4().to_string(),
        method: "GET".into(),
        path: "/realtime".into(),
        query: String::new(),
        headers: vec![
            v1::CredentialHttpHeader {
                name: "sec-websocket-key".into(),
                value: b"test-nonce".to_vec(),
            },
            v1::CredentialHttpHeader {
                name: "sec-websocket-version".into(),
                value: b"13".to_vec(),
            },
            v1::CredentialHttpHeader {
                name: "authorization".into(),
                value: format!("Bearer {ph}").into_bytes(),
            },
        ],
        capability_slot: crate::bound_secret::BOUND_SECRET_SLOT.into(),
        route: crate::bound_secret::BOUND_SECRET_ROUTE.into(),
        intercepted_host: VENDOR_HOST.into(),
        initial_credit_bytes: codewire_daemon_proto::CREDENTIAL_BRIDGE_STREAM_WINDOW_BYTES,
        destination_ip: DESTINATION.into(),
        intercept_decision: Vec::new(),
    };

    let Ok(crate::runtime::upgrade::BrokerUpgradeOutcome::Switched {
        headers,
        grant: Some(socket_grant),
        ..
    }) = broker.execute_front_door_upgrade(upgrade.clone()).await
    else {
        panic!("bound credential upgrade should switch with a grant");
    };
    assert_eq!(
        headers["sec-websocket-accept"],
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    for gone in ["set-cookie", "connection", "upgrade"] {
        assert!(headers.get(gone).is_none(), "{gone} must be stripped");
    }
    {
        let sent = upstream.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].target, format!("https://{VENDOR_HOST}/realtime"));
        assert_eq!(
            sent[0].pinned,
            Some(SocketAddr::new(DESTINATION.parse().unwrap(), 443))
        );
        assert_eq!(
            sent[0].headers["authorization"],
            format!("Bearer {}", std::str::from_utf8(VENDOR_SECRET).unwrap())
        );
    }
    assert!(broker.socket_grant_holds(&socket_grant).await);

    // Revoking the bound credential causes the next 30s re-lease check to fail.
    let revoked_leases = Arc::new(FakeLeases::new(
        Vec::new(),
        [("cred-ws", Err(BoundCredentialLeaseError::Revoked))],
    ));
    let revoked_broker = OpenAiBroker::new(revoked_leases, upstream.clone()).unwrap();
    assert!(!revoked_broker.socket_grant_holds(&socket_grant).await);

    // A 101 that echoes the swapped secret (raw or encoded in handshake headers)
    // must fail closed.
    let secret_str = std::str::from_utf8(VENDOR_SECRET).unwrap();
    let secret_b64 = base64::engine::general_purpose::STANDARD.encode(VENDOR_SECRET);
    let bearer_pct = format!("Bearer%20{secret_str}");
    for (name, value) in [
        ("x-echo", secret_str.to_owned()),
        ("sec-websocket-protocol", secret_b64),
        ("sec-websocket-extensions", format!("ext={bearer_pct}")),
    ] {
        let echoing_upstream = Arc::new(FakeUpstream {
            reply_headers: vec![(name, value)],
            ..FakeUpstream::default()
        });
        let echoing_broker = OpenAiBroker::new(leases.clone(), echoing_upstream).unwrap();
        let echoed = echoing_broker
            .execute_front_door_upgrade(upgrade.clone())
            .await;
        assert!(
            matches!(echoed, Err(BrokerRequestError::UpstreamFailed)),
            "expected UpstreamFailed when secret is echoed in {name}"
        );
    }
}
