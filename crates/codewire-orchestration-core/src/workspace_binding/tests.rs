//! `WorkspaceBindingService` decisions through the production verifier and
//! kube client. Kubernetes is an in-process HTTP service (TokenReview, Pod,
//! Sandbox, Service and Node reads), not a replacement authenticator, and the
//! binding store is a fake with the same contract as the SQL lookup.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header::AUTHORIZATION};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use codewire_daemon_proto::{SANDBOX_SERVICE_ACCOUNT, WORKSPACE_BINDING_TOKEN_AUDIENCE};
use codewire_server_core::bounded_http1::PeerAddr;
use http_body_util::BodyExt as _;
use k8s_openapi::api::authentication::v1::{TokenReview, TokenReviewStatus, UserInfo};
use k8s_openapi::api::core::v1::{Pod, PodSpec, PodStatus};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference, Time};
use serde_json::{Value, json};
use tower::{ServiceExt, service_fn};

use super::access::{
    AccessSettings, RelayAllocation, RelayAllocationRequest, RelayAllocator, RelayEndpoint,
    RelayError,
};
use super::disco_admission::{AdmissionUnavailable, DiscoKeyAdmission, DiscoKeySeen};
use super::limits::RequestLimits;
use super::service::{BindError, WorkspaceBindingState};
use super::store::{
    BindDefaults, BindingNotifications, BindingStore, BindingStoreUnavailable, FrontDoorReport,
    HostKeyRecord, IdentityFileRow, LiveBinding, MeshAttachment, MeshAttachmentReport,
    MeshIssueOutcome,
};
use super::{app, workspace_binding_router};
use crate::environment_auth::{
    SCOPE_DAEMON, WorkspaceCredentialScope, issue_token, issue_workspace_daemon_credential,
};
use crate::runtime_transport::{PeerRelayTransport, RuntimeTransportZone, TRANSPORT_ZONE_LABEL};
use crate::sandbox::{LABEL_ENV_ID, LABEL_TYPE};

const NAMESPACE: &str = "sandboxes";
const POD_NAME: &str = "sandbox-workspace-1";
const POD_UID: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb52";
const OTHER_POD_UID: &str = "a1560db3-8899-40c9-b521-500f223b04fb";
const SANDBOX_NAME: &str = "sandbox-workspace-1";
const SANDBOX_UID: &str = "5a4db0c5-6d1e-4b0f-9b3c-2f0e7c1d9a11";
const CLAIM_UID: &str = "c0ffee00-1d2e-4f3a-8b4c-5d6e7f8a9b0c";
pub(super) const ENVIRONMENT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
const SECRET: &str = "synthetic-session-secret";
pub(super) const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 244, 0, 9));
/// Another tenant workload holding the same projected token.
pub(super) const OTHER_PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 244, 0, 10));
const ENVIRONMENT_GENERATION: i64 = 9;
const NODE_NAME: &str = "runtime-node-1";
const ZONE: &str = "dev-hel1";
const COORDINATOR_URL: &str = "https://dev.codewire.sh";
const MESH_URL: &str = "https://mesh.example.test";
const ALLOCATOR_URL: &str = "https://codewire-udp-relay:8097/internal/udp-relay/allocations";
const HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
const OTHER_HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHoVDsBGpvXjHq1Mc3BJ6ANWjUtpnGxFp1yfCaeHRu3T";

// ---------------------------------------------------------------- fixtures

pub(super) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub(super) fn token_expiring_at(exp: u64) -> String {
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#),
        URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp}}}"#)),
        URL_SAFE_NO_PAD.encode(b"synthetic-signature")
    )
}

pub(super) fn bearer(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    headers
}

pub(super) fn valid_bearer() -> HeaderMap {
    bearer(&token_expiring_at(unix_now() + 600))
}

fn review(namespace: &str, service_account: &str, audience: &str) -> TokenReviewStatus {
    TokenReviewStatus {
        authenticated: Some(true),
        audiences: Some(vec![audience.into()]),
        user: Some(UserInfo {
            username: Some(format!(
                "system:serviceaccount:{namespace}:{service_account}"
            )),
            extra: Some(BTreeMap::from([
                (
                    "authentication.kubernetes.io/pod-name".into(),
                    vec![POD_NAME.into()],
                ),
                (
                    "authentication.kubernetes.io/pod-uid".into(),
                    vec![POD_UID.into()],
                ),
            ])),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn valid_review() -> TokenReviewStatus {
    review(
        NAMESPACE,
        SANDBOX_SERVICE_ACCOUNT,
        WORKSPACE_BINDING_TOKEN_AUDIENCE,
    )
}

fn controller(api_version: &str, kind: &str, name: &str, uid: &str) -> OwnerReference {
    OwnerReference {
        api_version: api_version.into(),
        kind: kind.into(),
        name: name.into(),
        uid: uid.into(),
        controller: Some(true),
        ..Default::default()
    }
}

fn workspace_pod() -> Pod {
    Pod {
        metadata: ObjectMeta {
            name: Some(POD_NAME.into()),
            namespace: Some(NAMESPACE.into()),
            uid: Some(POD_UID.into()),
            labels: Some(BTreeMap::from([
                (LABEL_TYPE.into(), "workspace".into()),
                (LABEL_ENV_ID.into(), ENVIRONMENT_ID.into()),
            ])),
            owner_references: Some(vec![controller(
                "agents.x-k8s.io/v1beta1",
                "Sandbox",
                SANDBOX_NAME,
                SANDBOX_UID,
            )]),
            ..Default::default()
        },
        spec: Some(PodSpec {
            service_account_name: Some(SANDBOX_SERVICE_ACCOUNT.into()),
            containers: Vec::new(),
            ..Default::default()
        }),
        status: Some(PodStatus {
            phase: Some("Running".into()),
            pod_ip: Some(PEER.to_string()),
            ..Default::default()
        }),
    }
}

fn scheduled_pod() -> Pod {
    let mut pod = workspace_pod();
    pod.spec.as_mut().unwrap().node_name = Some(NODE_NAME.into());
    pod
}

fn direct_udp_service() -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": crate::sandbox::template::direct_udp_service_name(ENVIRONMENT_ID),
            "namespace": NAMESPACE,
        },
        "spec": {"type": "LoadBalancer", "ports": [{"port": 41700, "protocol": "UDP"}]},
        "status": {"loadBalancer": {"ingress": [{"ip": "203.0.113.7"}]}},
    })
}

fn zoned_node() -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": NODE_NAME, "labels": {TRANSPORT_ZONE_LABEL: ZONE}},
    })
}

fn zone() -> RuntimeTransportZone {
    RuntimeTransportZone {
        name: ZONE.into(),
        runtime_region: "hel1".into(),
        peer_relay: Some(PeerRelayTransport {
            public_endpoints: vec!["198.51.100.4:41641".into()],
            dns: None,
            allocator_url: ALLOCATOR_URL.into(),
            bind_addrs: vec!["10.0.0.4:41641".into()],
        }),
        enabled: true,
        ..Default::default()
    }
}

fn disco(byte: u8) -> String {
    format!("discokey:{}", format!("{byte:02x}").repeat(32))
}

fn sandbox() -> Value {
    json!({
        "apiVersion": "agents.x-k8s.io/v1beta1",
        "kind": "Sandbox",
        "metadata": {
            "name": SANDBOX_NAME,
            "namespace": NAMESPACE,
            "uid": SANDBOX_UID,
            "ownerReferences": [{
                "apiVersion": "extensions.agents.x-k8s.io/v1beta1",
                "kind": "SandboxClaim",
                "name": "sandbox-claim",
                "uid": CLAIM_UID,
                "controller": true,
            }],
        },
    })
}

fn binding(scope: WorkspaceCredentialScope) -> LiveBinding {
    LiveBinding {
        environment_id: ENVIRONMENT_ID.into(),
        pod_uid: POD_UID.into(),
        namespace: NAMESPACE.into(),
        pod_name: POD_NAME.into(),
        claim_uid: CLAIM_UID.into(),
        sandbox_uid: SANDBOX_UID.into(),
        operation_generation: 7,
        projection_selection_sha256: Some("ab".repeat(32)),
        managed_credential_clients: "v2:10".into(),
        credential_scope: scope,
        environment_generation: ENVIRONMENT_GENERATION,
        isolation_tier: "standard".into(),
        working_directory: "/workspace/app".into(),
        defaults: None,
        interception: None,
        bound_hosts: Vec::new(),
        has_access_profile_binding: true,
        has_network_policy_assignment: true,
        has_lockdown_refusal: true,
    }
}

// ------------------------------------------------------- fake Kubernetes

/// Sticky sequences: each read pops the next value and keeps the last.
struct Sequence<T>(Mutex<VecDeque<T>>);

impl<T: Clone> Sequence<T> {
    fn of(values: impl IntoIterator<Item = T>) -> Self {
        Self(Mutex::new(values.into_iter().collect()))
    }

    fn next(&self) -> T {
        let mut values = self.0.lock().unwrap();
        if values.len() > 1 {
            values.pop_front().unwrap()
        } else {
            values.front().cloned().expect("sequence has a value")
        }
    }
}

pub(super) struct FakeCluster {
    review: TokenReviewStatus,
    reviews: AtomicUsize,
    pods: Sequence<Option<Pod>>,
    sandboxes: Sequence<Option<Value>>,
    service: Mutex<Option<Value>>,
    node: Mutex<Option<Value>>,
    /// Every request, as (method, path), in order.
    requests: Mutex<Vec<(String, String)>>,
    /// Every Sandbox patch's body, and how the next one is answered.
    sandbox_patches: Mutex<Vec<Value>>,
    sandbox_patch_status: Mutex<StatusCode>,
    /// Optional delay before answering `GET Service` (used to test slow `access_grant`).
    service_delay: Mutex<Duration>,
}

impl FakeCluster {
    fn new(
        review: TokenReviewStatus,
        pods: Vec<Option<Pod>>,
        sandboxes: Vec<Option<Value>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            review,
            reviews: AtomicUsize::new(0),
            pods: Sequence::of(pods),
            sandboxes: Sequence::of(sandboxes),
            service: Mutex::new(None),
            node: Mutex::new(None),
            requests: Mutex::new(Vec::new()),
            sandbox_patches: Mutex::new(Vec::new()),
            sandbox_patch_status: Mutex::new(StatusCode::OK),
            service_delay: Mutex::new(Duration::ZERO),
        })
    }

    /// How many requests of each kind it served: reviews, Pods, Sandboxes,
    /// Nodes and Services.
    pub(super) fn served(&self) -> [usize; 5] {
        let mut counts = [0; 5];
        for (method, path) in self.requests.lock().unwrap().iter() {
            let kind = if method == "POST" && path.ends_with("/tokenreviews") {
                0
            } else if path.contains("/pods/") {
                1
            } else if path.starts_with("/apis/agents.x-k8s.io/") {
                2
            } else if path.starts_with("/api/v1/nodes/") {
                3
            } else {
                4
            };
            counts[kind] += 1;
        }
        counts
    }

    /// A scheduled Pod on a zoned node, with a provisioned direct-UDP
    /// LoadBalancer.
    fn placed() -> Arc<Self> {
        let cluster = Self::new(
            valid_review(),
            vec![Some(scheduled_pod())],
            vec![Some(sandbox())],
        );
        *cluster.service.lock().unwrap() = Some(direct_udp_service());
        *cluster.node.lock().unwrap() = Some(zoned_node());
        cluster
    }

    pub(super) fn valid() -> Arc<Self> {
        Self::new(
            valid_review(),
            vec![Some(workspace_pod())],
            vec![Some(sandbox())],
        )
    }

    fn client(self: &Arc<Self>) -> kube::Client {
        let cluster = self.clone();
        let service = service_fn(move |request: Request<kube::client::Body>| {
            let cluster = cluster.clone();
            async move {
                let path = request.uri().path().to_owned();
                let method = request.method().clone();
                cluster
                    .requests
                    .lock()
                    .unwrap()
                    .push((method.to_string(), path.clone()));
                let response = if method == "POST"
                    && path == "/apis/authentication.k8s.io/v1/tokenreviews"
                {
                    cluster.reviews.fetch_add(1, Ordering::SeqCst);
                    json_response(
                        StatusCode::CREATED,
                        serde_json::to_value(TokenReview {
                            status: Some(cluster.review.clone()),
                            ..Default::default()
                        })
                        .unwrap(),
                    )
                } else if method == "GET"
                    && path == format!("/api/v1/namespaces/{NAMESPACE}/pods/{POD_NAME}")
                {
                    match cluster.pods.next() {
                        Some(pod) => {
                            json_response(StatusCode::OK, serde_json::to_value(pod).unwrap())
                        }
                        None => not_found(),
                    }
                } else if method == "GET"
                    && path
                        == format!(
                            "/apis/agents.x-k8s.io/v1beta1/namespaces/{NAMESPACE}/sandboxes/{SANDBOX_NAME}"
                        )
                {
                    match cluster.sandboxes.next() {
                        Some(sandbox) => json_response(StatusCode::OK, sandbox),
                        None => not_found(),
                    }
                } else if method == "PATCH"
                    && path
                        == format!(
                            "/apis/agents.x-k8s.io/v1beta1/namespaces/{NAMESPACE}/sandboxes/{SANDBOX_NAME}"
                        )
                {
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    cluster
                        .sandbox_patches
                        .lock()
                        .unwrap()
                        .push(serde_json::from_slice(&body).unwrap());
                    let status = *cluster.sandbox_patch_status.lock().unwrap();
                    if status == StatusCode::OK {
                        json_response(status, sandbox())
                    } else {
                        json_response(
                            status,
                            json!({"apiVersion":"v1","kind":"Status","status":"Failure","message":"the test failed","reason":"Invalid","code":status.as_u16()}),
                        )
                    }
                } else if method == "GET"
                    && path
                        == format!(
                            "/api/v1/namespaces/{NAMESPACE}/services/{}",
                            crate::sandbox::template::direct_udp_service_name(ENVIRONMENT_ID)
                        )
                {
                    let delay = *cluster.service_delay.lock().unwrap();
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    match cluster.service.lock().unwrap().clone() {
                        Some(service) => json_response(StatusCode::OK, service),
                        None => not_found(),
                    }
                } else if method == "GET" && path == format!("/api/v1/nodes/{NODE_NAME}") {
                    match cluster.node.lock().unwrap().clone() {
                        Some(node) => json_response(StatusCode::OK, node),
                        None => not_found(),
                    }
                } else {
                    panic!("unexpected Kubernetes request {method} {path}");
                };
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        kube::Client::new(service, NAMESPACE)
    }
}

fn json_response(status: StatusCode, body: Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

fn not_found() -> Response<Body> {
    json_response(
        StatusCode::NOT_FOUND,
        json!({"apiVersion":"v1","kind":"Status","status":"Failure","message":"not found","reason":"NotFound","code":404}),
    )
}

// ------------------------------------------------------------ fake store

pub(super) struct FakeStore {
    results: Sequence<Result<Option<LiveBinding>, BindingStoreUnavailable>>,
    available_after: Option<tokio::time::Instant>,
    queries: AtomicUsize,
    /// Host keys by (environment, generation), and who recorded them.
    host_keys: Mutex<HashMap<(String, i64), (String, String)>>,
    zones: Mutex<HashMap<String, RuntimeTransportZone>>,
    /// The environment's exposed application ports; `None` models an
    /// unavailable lookup.
    app_ports: Mutex<Option<Vec<i32>>>,
    /// The organization's file audiences; `None` models an unavailable
    /// lookup.
    pub(super) identity_files: Mutex<Option<Vec<IdentityFileRow>>>,
    /// The environment's Mesh attachment; `Err` models an unavailable lookup.
    mesh: Mutex<Result<Option<MeshAttachment>, BindingStoreUnavailable>>,
    /// Issued enrollment digests: (environment, Pod, generation, digest).
    issued: Mutex<Vec<(String, String, i64, String)>>,
    /// What issuing answers once the attachment is found.
    issue_outcome: Mutex<MeshIssueOutcome>,
    reports: Mutex<Vec<(String, String, MeshAttachmentReport)>>,
    /// The interception each Pod's first bind stored, set once.
    interception: Mutex<HashMap<String, bool>>,
    /// Each Pod's interception trust, recorded once (#6200).
    trust: Mutex<HashMap<String, bool>>,
    /// What the Pod's front door last reported (#6290, #4003); `None`
    /// before any admission reported. By default, every built-in name and no
    /// bound-secret routes.
    front_door_hosts: Mutex<Option<FrontDoorReport>>,
    /// The names a refused first bind recorded for the Pod (#6290).
    unserved: Mutex<Option<Vec<String>>>,
    /// Environments whose suspended mark a wake report cleared (#5529).
    woken: Mutex<Vec<String>>,
    /// Environments whose in-place daemon restart was recorded (#6096).
    daemon_restarted: Mutex<Vec<String>>,
    /// When true, `record_daemon_restarted` returns `BindingStoreUnavailable`.
    fail_daemon_restarted: std::sync::atomic::AtomicBool,
    /// The bound secrets the binding's selection holds (#4003), or a read
    /// that fails.
    first_bind_secrets:
        Mutex<Result<Vec<codewire_access::FirstBindSecret>, BindingStoreUnavailable>>,
    /// The bound secrets each Pod's first decision stored with it, set once.
    bound_secrets: Mutex<HashMap<String, Vec<codewire_access::FirstBindSecret>>>,
    /// The code and sentence a first bind refused for its bound secrets kept.
    refusal: Mutex<Option<(String, String)>>,
    /// Per-boot Trustee-released attested binding secret digest for
    /// confidential SEV-SNP Pods (`(environment_id, secret_sha256,
    /// binding_recorded)`).
    attested_confidential_secret: Mutex<Option<(String, String, bool)>>,
}

impl FakeStore {
    fn returning(results: Vec<Result<Option<LiveBinding>, BindingStoreUnavailable>>) -> Arc<Self> {
        Arc::new(Self {
            results: Sequence::of(results),
            available_after: None,
            queries: AtomicUsize::new(0),
            host_keys: Mutex::new(HashMap::new()),
            zones: Mutex::new(HashMap::from([(ZONE.into(), zone())])),
            app_ports: Mutex::new(Some(vec![3000, 5173])),
            identity_files: Mutex::new(Some(Vec::new())),
            mesh: Mutex::new(Ok(None)),
            issued: Mutex::new(Vec::new()),
            issue_outcome: Mutex::new(MeshIssueOutcome::Issued),
            reports: Mutex::new(Vec::new()),
            interception: Mutex::new(HashMap::new()),
            trust: Mutex::new(HashMap::new()),
            front_door_hosts: Mutex::new(Some(every_front_door_name())),
            unserved: Mutex::new(None),
            woken: Mutex::new(Vec::new()),
            daemon_restarted: Mutex::new(Vec::new()),
            fail_daemon_restarted: std::sync::atomic::AtomicBool::new(false),
            first_bind_secrets: Mutex::new(Ok(Vec::new())),
            bound_secrets: Mutex::new(HashMap::new()),
            refusal: Mutex::new(None),
            attested_confidential_secret: Mutex::new(None),
        })
    }

    fn with_attested_confidential_secret(
        self: Arc<Self>,
        secret: &[u8; codewire_daemon_proto::CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES],
        binding_recorded: bool,
    ) -> Arc<Self> {
        let sha = codewire_daemon_proto::confidential_attested_binding_secret_sha256_hex(secret);
        *self.attested_confidential_secret.lock().unwrap() =
            Some((ENVIRONMENT_ID.to_owned(), sha, binding_recorded));
        self
    }

    fn attached(self: Arc<Self>) -> Arc<Self> {
        *self.mesh.lock().unwrap() = Ok(Some(MeshAttachment {
            org_id: "org-alpha".into(),
            network_id: "work".into(),
            node_name: "app-1".into(),
        }));
        self
    }

    pub(super) fn bound(scope: WorkspaceCredentialScope) -> Arc<Self> {
        Self::returning(vec![Ok(Some(binding(scope)))])
    }

    fn queries(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }
}

/// Every name a current cw-egress's front door reports: what the widest
/// selection binds, with no bound-secret routes.
fn every_front_door_name() -> FrontDoorReport {
    let widest = codewire_access::ManagedCredentialClients::from_profile_slots([
        "codex",
        "openai",
        "anthropic",
        "ssh",
        "github",
    ])
    .and_then(codewire_access::ManagedCredentialClients::with_anthropic_sign_in)
    .unwrap();
    FrontDoorReport {
        hosts: crate::egress::front_door_hosts::needed(
            &crate::egress::assignment::interception_bindings(true, widest).unwrap(),
        ),
        bound_routes: false,
    }
}

#[async_trait]
impl BindingStore for FakeStore {
    async fn record_front_door_unserved(
        &self,
        _pod_uid: &str,
        missing: &[String],
    ) -> Result<(), BindingStoreUnavailable> {
        *self.unserved.lock().unwrap() = Some(missing.to_vec());
        Ok(())
    }

    async fn front_door_hosts(
        &self,
        _pod_uid: &str,
    ) -> Result<Option<FrontDoorReport>, BindingStoreUnavailable> {
        Ok(self.front_door_hosts.lock().unwrap().clone())
    }

    async fn record_bound_secrets_refusal(
        &self,
        _pod_uid: &str,
        code: &str,
        reason: &str,
    ) -> Result<(), BindingStoreUnavailable> {
        *self.refusal.lock().unwrap() = Some((code.to_owned(), reason.to_owned()));
        Ok(())
    }

    async fn first_bind_secrets(
        &self,
        _binding: &LiveBinding,
    ) -> Result<Vec<codewire_access::FirstBindSecret>, BindingStoreUnavailable> {
        self.first_bind_secrets.lock().unwrap().clone()
    }

    async fn record_trust(
        &self,
        pod_uid: &str,
        ca_given: bool,
    ) -> Result<bool, BindingStoreUnavailable> {
        Ok(*self
            .trust
            .lock()
            .unwrap()
            .entry(pod_uid.to_owned())
            .or_insert(ca_given))
    }

    async fn record_interception(
        &self,
        pod_uid: &str,
        decided: bool,
        bound_secrets: &[codewire_access::FirstBindSecret],
    ) -> Result<bool, BindingStoreUnavailable> {
        let mut interception = self.interception.lock().unwrap();
        if !interception.contains_key(pod_uid) {
            self.bound_secrets
                .lock()
                .unwrap()
                .insert(pod_uid.to_owned(), bound_secrets.to_vec());
        }
        Ok(*interception.entry(pod_uid.to_owned()).or_insert(decided))
    }

    async fn record_daemon_restarted(
        &self,
        environment_id: &str,
    ) -> Result<bool, BindingStoreUnavailable> {
        if self.fail_daemon_restarted.load(Ordering::SeqCst) {
            return Err(BindingStoreUnavailable);
        }
        self.daemon_restarted
            .lock()
            .unwrap()
            .push(environment_id.to_owned());
        Ok(true)
    }

    async fn live_binding(
        &self,
        pod_uid: &str,
        namespace: &str,
        pod_name: &str,
    ) -> Result<Option<LiveBinding>, BindingStoreUnavailable> {
        assert_eq!(
            (pod_uid, namespace, pod_name),
            (POD_UID, NAMESPACE, POD_NAME)
        );
        self.queries.fetch_add(1, Ordering::SeqCst);
        if self
            .available_after
            .is_some_and(|after| tokio::time::Instant::now() < after)
        {
            return Ok(None);
        }
        self.results.next()
    }

    async fn record_host_key(
        &self,
        environment_id: &str,
        generation: i64,
        pod_uid: &str,
        public_key: &str,
    ) -> Result<HostKeyRecord, BindingStoreUnavailable> {
        let mut keys = self.host_keys.lock().unwrap();
        match keys.get(&(environment_id.to_owned(), generation)) {
            Some((existing, _)) if existing == public_key => Ok(HostKeyRecord::Unchanged),
            Some(_) => Ok(HostKeyRecord::Conflict),
            None => {
                keys.insert(
                    (environment_id.to_owned(), generation),
                    (public_key.to_owned(), pod_uid.to_owned()),
                );
                Ok(HostKeyRecord::Recorded)
            }
        }
    }

    async fn transport_zone(
        &self,
        name: &str,
    ) -> Result<Option<RuntimeTransportZone>, BindingStoreUnavailable> {
        Ok(self.zones.lock().unwrap().get(name).cloned())
    }

    async fn identity_files(
        &self,
        environment_id: &str,
    ) -> Result<Vec<IdentityFileRow>, BindingStoreUnavailable> {
        assert_eq!(environment_id, ENVIRONMENT_ID);
        self.identity_files
            .lock()
            .unwrap()
            .clone()
            .ok_or(BindingStoreUnavailable)
    }

    async fn app_ports(&self, environment_id: &str) -> Result<Vec<i32>, BindingStoreUnavailable> {
        assert_eq!(environment_id, ENVIRONMENT_ID);
        self.app_ports
            .lock()
            .unwrap()
            .clone()
            .ok_or(BindingStoreUnavailable)
    }

    async fn mesh_attachment(
        &self,
        environment_id: &str,
    ) -> Result<Option<MeshAttachment>, BindingStoreUnavailable> {
        assert_eq!(environment_id, ENVIRONMENT_ID);
        self.mesh.lock().unwrap().clone()
    }

    async fn issue_mesh_enrollment(
        &self,
        environment_id: &str,
        pod_uid: &str,
        generation: i64,
        code_sha256: &str,
    ) -> Result<MeshIssueOutcome, BindingStoreUnavailable> {
        let outcome = *self.issue_outcome.lock().unwrap();
        if outcome == MeshIssueOutcome::Issued {
            self.issued.lock().unwrap().push((
                environment_id.to_owned(),
                pod_uid.to_owned(),
                generation,
                code_sha256.to_owned(),
            ));
        }
        Ok(outcome)
    }

    async fn clear_suspended(&self, environment_id: &str) -> Result<(), BindingStoreUnavailable> {
        self.woken.lock().unwrap().push(environment_id.to_owned());
        Ok(())
    }

    async fn report_mesh_attachment(
        &self,
        environment_id: &str,
        pod_uid: &str,
        report: MeshAttachmentReport,
    ) -> Result<bool, BindingStoreUnavailable> {
        let attached = matches!(*self.mesh.lock().unwrap(), Ok(Some(_)));
        if attached {
            self.reports.lock().unwrap().push((
                environment_id.to_owned(),
                pod_uid.to_owned(),
                report,
            ));
        }
        Ok(attached)
    }

    async fn verify_confidential_binding_secret(
        &self,
        environment_id: &str,
        secret_sha256: &str,
    ) -> Result<super::store::ConfidentialBindingAuth, BindingStoreUnavailable> {
        let guard = self.attested_confidential_secret.lock().unwrap();
        let Some((expected_env, expected_sha, binding_recorded)) = guard.as_ref() else {
            return Ok(super::store::ConfidentialBindingAuth::Unauthenticated);
        };
        if expected_env != environment_id || expected_sha != secret_sha256 {
            return Ok(super::store::ConfidentialBindingAuth::Unauthenticated);
        }
        if *binding_recorded {
            Ok(super::store::ConfidentialBindingAuth::Verified {
                namespace: NAMESPACE.to_owned(),
                pod_name: POD_NAME.to_owned(),
                pod_uid: POD_UID.to_owned(),
            })
        } else {
            Ok(super::store::ConfidentialBindingAuth::NotRecordedYet)
        }
    }

    async fn lookup_sandbox_api_subject(
        &self,
        environment_id: &str,
    ) -> Result<Option<super::store::SandboxApiSubject>, BindingStoreUnavailable> {
        if environment_id != ENVIRONMENT_ID {
            return Ok(None);
        }
        Ok(Some(super::store::SandboxApiSubject {
            environment_id: ENVIRONMENT_ID.to_owned(),
            org_id: "org-test-1".to_owned(),
            creator_user_id: "user-test-1".to_owned(),
            operation_generation: ENVIRONMENT_GENERATION,
            mesh_peer_access: None,
            can_spawn: false,
        }))
    }
}

/// The coordinator's disco key lookup: `disco(1)` is the environment's own
/// daemon's, any other key is bound elsewhere, unless `answers` says
/// otherwise (#5962).
#[derive(Default)]
struct FakeAdmission {
    answers: HashMap<String, Result<DiscoKeySeen, AdmissionUnavailable>>,
    calls: Mutex<Vec<(String, String)>>,
}

impl FakeAdmission {
    fn answering(answers: &[(String, Result<DiscoKeySeen, AdmissionUnavailable>)]) -> Self {
        Self {
            answers: answers.iter().cloned().collect(),
            ..Self::default()
        }
    }
}

#[async_trait]
impl DiscoKeyAdmission for FakeAdmission {
    async fn check(
        &self,
        disco_key: &str,
        environment_id: &str,
    ) -> Result<DiscoKeySeen, AdmissionUnavailable> {
        self.calls
            .lock()
            .unwrap()
            .push((disco_key.to_owned(), environment_id.to_owned()));
        match self.answers.get(disco_key) {
            Some(answer) => *answer,
            None if disco_key == disco(1) => Ok(DiscoKeySeen::Here),
            None => Ok(DiscoKeySeen::Elsewhere),
        }
    }
}

/// Records allocator calls and answers like the UDP relay allocator.
#[derive(Default)]
struct FakeAllocator {
    calls: Mutex<Vec<(String, RelayAllocationRequest)>>,
    refuse: Option<RelayError>,
}

#[async_trait]
impl RelayAllocator for FakeAllocator {
    async fn allocate(
        &self,
        allocator_url: &str,
        request: &RelayAllocationRequest,
    ) -> Result<RelayAllocation, RelayError> {
        self.calls
            .lock()
            .unwrap()
            .push((allocator_url.to_owned(), request.clone()));
        if let Some(error) = self.refuse {
            return Err(error);
        }
        Ok(RelayAllocation {
            generation: request.generation,
            endpoint: RelayEndpoint {
                server_disco: disco(0xee),
                client_disco: request.client_disco.clone(),
                lamport_id: 3,
                vni: 17,
                bind_lifetime_ns: 5_000_000_000,
                steady_state_lifetime_ns: 300_000_000_000,
                addr_ports: vec!["198.51.100.4:41641".into()],
            },
        })
    }
}

pub(super) struct Fixture {
    cluster: Arc<FakeCluster>,
    store: Arc<FakeStore>,
    notifications: Arc<BindingNotifications>,
    allocator: Arc<FakeAllocator>,
    pub(super) state: Arc<WorkspaceBindingState>,
}

fn fixture(cluster: Arc<FakeCluster>, store: Arc<FakeStore>) -> Fixture {
    fixture_with(cluster, store, |state| state)
}

pub(super) fn fixture_with(
    cluster: Arc<FakeCluster>,
    store: Arc<FakeStore>,
    configure: impl FnOnce(WorkspaceBindingState) -> WorkspaceBindingState,
) -> Fixture {
    fixture_allocating(
        cluster,
        store,
        Arc::new(FakeAllocator::default()),
        configure,
    )
}

fn fixture_allocating(
    cluster: Arc<FakeCluster>,
    store: Arc<FakeStore>,
    allocator: Arc<FakeAllocator>,
    configure: impl FnOnce(WorkspaceBindingState) -> WorkspaceBindingState,
) -> Fixture {
    let notifications = Arc::new(BindingNotifications::default());
    let state = Arc::new(configure(
        WorkspaceBindingState::new(
            Some(crate::runtime::kubernetes::KubernetesDriver::shared(
                cluster.client(),
                Default::default(),
            )),
            store.clone(),
            notifications.clone(),
            NAMESPACE,
            SECRET,
        )
        .with_access(
            AccessSettings {
                coordinator_url: COORDINATOR_URL.into(),
                mesh_url: MESH_URL.into(),
            },
            allocator.clone(),
        )
        .with_disco_admission(Arc::new(FakeAdmission::default()))
        .with_timing(Duration::from_millis(300), Duration::from_millis(50)),
    ));
    Fixture {
        cluster,
        store,
        notifications,
        allocator,
        state,
    }
}

impl Fixture {
    async fn bind(
        &self,
        wait_seconds: u32,
    ) -> Result<codewire_proto::codewire::internal::v1::BindWorkspaceResponse, BindError> {
        self.state
            .bind(&valid_bearer(), Some(PEER), wait_seconds, None)
            .await
    }

    pub(super) fn reviews(&self) -> usize {
        self.cluster.reviews.load(Ordering::SeqCst)
    }
}

// ----------------------------------------------------------------- tests

#[tokio::test]
async fn a_bound_pod_gets_its_binding_and_a_pod_scoped_credential() {
    let fixture = fixture(
        FakeCluster::valid(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    let response = fixture.bind(20).await.unwrap();
    assert_eq!(response.environment_id, ENVIRONMENT_ID);
    assert_eq!(response.pod_uid, POD_UID);
    assert_eq!(response.operation_generation, 7);
    assert_eq!(response.projection_selection_sha256, "ab".repeat(32));
    assert_eq!(response.managed_credential_clients, "v2:10");
    assert_eq!(response.working_directory, "/workspace/app");
    assert_eq!(
        response.daemon_credential,
        issue_workspace_daemon_credential(SECRET, ENVIRONMENT_ID, POD_UID).unwrap()
    );
    // Never the environment-wide daemon token.
    assert_ne!(
        response.daemon_credential,
        issue_token(SECRET, ENVIRONMENT_ID, SCOPE_DAEMON).unwrap()
    );
    let debug = format!("{response:?}");
    assert!(!debug.contains(&response.daemon_credential));
    assert_eq!(fixture.reviews(), 1);
    // The lookup, then the re-check after the live re-reads.
    assert_eq!(fixture.store.queries(), 2);
}

#[tokio::test]
async fn live_unset_pod_binding_emits_pure_active_clients_to_daemon() {
    let mut live = binding(WorkspaceCredentialScope::Pod);
    live.managed_credential_clients = "v1:none;intercepted=v1:anthropic".into();
    let store = FakeStore::returning(vec![Ok(Some(live))]);
    let fixture = fixture(FakeCluster::valid(), store);
    let response = fixture.bind(20).await.unwrap();
    // cw-daemon receives only the pure active token, never `;intercepted=...`.
    assert_eq!(response.managed_credential_clients, "v1:none");
}

/// A fork from a hosted snapshot (#3046 H2) is a new environment that binds
/// its own Pod, so its daemon serves only the credential issued for that
/// binding. The source's credential never travels with the disk (the daemon
/// keeps it under the Pod's `/codewire/run`), and presented to the fork's
/// daemon it is refused. The fixture's bound Pod is the fork.
#[tokio::test]
async fn a_forks_daemon_refuses_the_credential_its_source_was_bound_with() {
    use std::ffi::OsString;

    use codewire_daemon::config::{
        BindResponseFields, HOME_ROOT_ENV, HostedDaemonMode, WORKSPACE_ROOT_ENV,
    };
    use codewire_daemon_proto::daemon::v1;
    use codewire_daemon_proto::{
        DAEMON_AUTH_TOKEN_HEADER, WORKSPACE_BINDING_URL_ENV, WORKSPACE_POD_UID_ENV,
    };

    const SOURCE_ENVIRONMENT_ID: &str = "3d0b2c7e-58a1-4c2f-9e6d-1f4b8a7c6e50";
    // A binding as the store holds it: an exact private client encoding the
    // daemon accepts, not the shorthand the other fixtures carry.
    let mut fork_binding = binding(WorkspaceCredentialScope::Pod);
    fork_binding.managed_credential_clients = "v1:none".into();
    let fixture = fixture(
        FakeCluster::valid(),
        FakeStore::returning(vec![Ok(Some(fork_binding))]),
    );
    let fork = fixture.bind(20).await.unwrap();
    // What the source's daemon was bound with: its own environment and Pod.
    let source_credential =
        issue_workspace_daemon_credential(SECRET, SOURCE_ENVIRONMENT_ID, OTHER_POD_UID).unwrap();
    assert_ne!(source_credential, fork.daemon_credential);

    let roots = tempfile::tempdir().unwrap();
    let lookup = |name: &str| -> Option<OsString> {
        match name {
            WORKSPACE_BINDING_URL_ENV => Some("https://codewire-orchestration.dev:8087".into()),
            WORKSPACE_POD_UID_ENV => Some(POD_UID.into()),
            WORKSPACE_ROOT_ENV | HOME_ROOT_ENV => Some(roots.path().into()),
            _ => None,
        }
    };
    let HostedDaemonMode::Binding(config) = HostedDaemonMode::from_lookup(lookup).unwrap() else {
        panic!("an identity-free Pod binds");
    };
    // The source's own bind response is refused by the fork's Pod outright.
    assert!(
        config
            .validate(&BindResponseFields {
                environment_id: SOURCE_ENVIRONMENT_ID,
                pod_uid: OTHER_POD_UID,
                operation_generation: 7,
                daemon_credential: &source_credential,
                projection_selection_sha256: "",
                managed_credential_clients: "",
                working_directory: "",
                server_url: "",
            })
            .is_err()
    );
    let binding = config
        .validate(&BindResponseFields {
            environment_id: &fork.environment_id,
            pod_uid: &fork.pod_uid,
            operation_generation: fork.operation_generation,
            daemon_credential: &fork.daemon_credential,
            projection_selection_sha256: &fork.projection_selection_sha256,
            managed_credential_clients: &fork.managed_credential_clients,
            working_directory: &fork.working_directory,
            server_url: "",
        })
        .unwrap();

    // The fork's daemon, served exactly as the bound entrypoint configures it.
    let daemon = codewire_daemon::service::DaemonServiceImpl::new(config.into_config(&binding));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(v1::daemon_service_server::DaemonServiceServer::new(daemon))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let capabilities = |credential: String| {
        let mut client = v1::daemon_service_client::DaemonServiceClient::new(channel.clone());
        async move {
            let mut request = tonic::Request::new(v1::GetCapabilitiesRequest::default());
            request
                .metadata_mut()
                .insert(DAEMON_AUTH_TOKEN_HEADER, credential.parse().unwrap());
            client.get_capabilities(request).await
        }
    };
    let refused = capabilities(source_credential).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unauthenticated);
    // The control: the fork's own credential works.
    capabilities(fork.daemon_credential.clone()).await.unwrap();
}

#[tokio::test]
async fn a_bound_pod_gets_its_saved_project_defaults_and_git_author() {
    let mut live = binding(WorkspaceCredentialScope::Pod);
    live.defaults = Some(BindDefaults {
        environment: [("REGION".to_owned(), "synthetic-region".to_owned())]
            .into_iter()
            .collect(),
        git: Some(("dev@example.test".into(), "Synthetic Dev".into())),
    });
    let with_defaults = fixture(
        FakeCluster::valid(),
        FakeStore::returning(vec![Ok(Some(live))]),
    );
    let response = with_defaults.bind(20).await.unwrap();
    let defaults = response.defaults.as_option().expect("defaults");
    assert_eq!(defaults.environment["REGION"], "synthetic-region");
    let git = defaults.git.as_option().expect("a Git author");
    assert_eq!(git.email, "dev@example.test");
    assert_eq!(git.name, "Synthetic Dev");
    // Unreadable defaults send nothing, and setup writes them as before.
    let without = fixture(
        FakeCluster::valid(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    let response = without.bind(20).await.unwrap();
    assert!(response.defaults.as_option().is_none());
}

// Hosted interception (#4001, #4002) is always on for a broker-mode sandbox
// and never for a direct sandbox: interception runs in cw-egress's front door.
#[tokio::test]
async fn interception_is_sent_for_every_broker_mode_sandbox_and_never_direct() {
    let broker_pod = || {
        let mut pod = workspace_pod();
        pod.metadata.labels.as_mut().unwrap().insert(
            crate::egress::admission::EGRESS_MODE_LABEL.into(),
            crate::egress::admission::EGRESS_MODE_BROKER.into(),
        );
        pod
    };
    let cluster = |pod| FakeCluster::new(valid_review(), vec![Some(pod)], vec![Some(sandbox())]);
    let bound = || FakeStore::bound(WorkspaceCredentialScope::Pod);
    let broker = fixture(cluster(broker_pod()), bound());
    assert!(broker.bind(20).await.unwrap().interception);
    let direct = fixture(cluster(workspace_pod()), bound());
    assert!(!direct.bind(20).await.unwrap().interception);
}

// Confidential broker-mode sandboxes default to egress TLS interception OFF
// (passthrough) so outbound HTTPS is not terminated at egress-node unless
// explicitly opted in via `CODEWIRE_CONFIDENTIAL_EGRESS_INTERCEPTION_ENABLED`.
#[tokio::test]
async fn confidential_broker_mode_interception_defaults_off_and_supports_opt_in() {
    let broker_pod = |confidential_label: bool| {
        let mut pod = workspace_pod();
        let labels = pod.metadata.labels.as_mut().unwrap();
        labels.insert(
            crate::egress::admission::EGRESS_MODE_LABEL.into(),
            crate::egress::admission::EGRESS_MODE_BROKER.into(),
        );
        if confidential_label {
            labels.insert(
                crate::sandbox::direct_pool::ISOLATION_TIER_LABEL.into(),
                crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL.into(),
            );
        }
        pod
    };
    let cluster = |pod| FakeCluster::new(valid_review(), vec![Some(pod)], vec![Some(sandbox())]);
    let conf_secret = [0x42u8; codewire_daemon_proto::CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES];
    let attested_headers = bearer(
        &codewire_daemon_proto::format_confidential_attested_binding_token(
            ENVIRONMENT_ID,
            &conf_secret,
        ),
    );

    // Default OFF: confidential Pod (by Pod label) authenticates with its
    // Trustee-released attested secret, gets interception=false, records
    // false, and does not require front_door_hosts.
    let store_label_off = FakeStore::bound(WorkspaceCredentialScope::Pod)
        .with_attested_confidential_secret(&conf_secret, true);
    let state_label_off = fixture_with(cluster(broker_pod(true)), store_label_off.clone(), |s| {
        s.with_egress(crate::egress::settings::EgressSettings {
            enabled: true,
            confidential_interception: false,
        })
    });
    assert!(
        !state_label_off
            .state
            .bind(&attested_headers, Some(PEER), 20, None)
            .await
            .unwrap()
            .interception
    );
    assert_eq!(
        store_label_off
            .interception
            .lock()
            .unwrap()
            .get(POD_UID)
            .copied(),
        Some(false)
    );

    // Default OFF: confidential isolation_tier on the binding also fails closed
    // to interception=false even without the Pod label.
    let mut conf_binding = binding(WorkspaceCredentialScope::Pod);
    conf_binding.isolation_tier = crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL.into();
    let store_tier_off = FakeStore::returning(vec![Ok(Some(conf_binding.clone()))]);
    let state_tier_off = fixture(cluster(broker_pod(false)), store_tier_off.clone());
    assert!(!state_tier_off.bind(20).await.unwrap().interception);
    assert_eq!(
        store_tier_off
            .interception
            .lock()
            .unwrap()
            .get(POD_UID)
            .copied(),
        Some(false)
    );

    // Explicit opt-in: confidential broker-mode sandbox intercepts when
    // `confidential_interception` is enabled.
    let store_opt_in = FakeStore::returning(vec![Ok(Some(conf_binding.clone()))])
        .with_attested_confidential_secret(&conf_secret, true);
    let state_opt_in = fixture_with(cluster(broker_pod(true)), store_opt_in.clone(), |s| {
        s.with_egress(crate::egress::settings::EgressSettings {
            enabled: true,
            confidential_interception: true,
        })
    });
    assert!(
        state_opt_in
            .state
            .bind(&attested_headers, Some(PEER), 20, None)
            .await
            .unwrap()
            .interception
    );
    assert_eq!(
        store_opt_in
            .interception
            .lock()
            .unwrap()
            .get(POD_UID)
            .copied(),
        Some(true)
    );

    // Rebind of an already-bound confidential Pod preserves its stored decision
    // even if the deployment toggle changes afterward.
    let mut stored_off = conf_binding;
    stored_off.interception = Some(false);
    let store_rebind = FakeStore::returning(vec![Ok(Some(stored_off))])
        .with_attested_confidential_secret(&conf_secret, true);
    store_rebind
        .interception
        .lock()
        .unwrap()
        .insert(POD_UID.into(), false);
    let state_rebind = fixture_with(cluster(broker_pod(true)), store_rebind, |s| {
        s.with_confidential_interception(true)
    });
    assert!(
        !state_rebind
            .state
            .bind(&attested_headers, Some(PEER), 20, None)
            .await
            .unwrap()
            .interception
    );
}

#[tokio::test]
async fn confidential_pod_requires_attested_binding_secret_and_refuses_token_review() {
    let mut conf_pod = workspace_pod();
    conf_pod.metadata.labels.as_mut().unwrap().insert(
        crate::sandbox::direct_pool::ISOLATION_TIER_LABEL.into(),
        crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL.into(),
    );
    let secret = [0x77u8; codewire_daemon_proto::CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES];
    let wrong_secret = [0x88u8; codewire_daemon_proto::CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES];
    let valid_attested = bearer(
        &codewire_daemon_proto::format_confidential_attested_binding_token(ENVIRONMENT_ID, &secret),
    );
    let wrong_attested = bearer(
        &codewire_daemon_proto::format_confidential_attested_binding_token(
            ENVIRONMENT_ID,
            &wrong_secret,
        ),
    );

    // 1. Valid Trustee-released attested secret authenticates confidential Pod
    //    WITHOUT invoking Kubernetes TokenReview.
    let cluster = FakeCluster::new(
        valid_review(),
        vec![Some(conf_pod.clone())],
        vec![Some(sandbox())],
    );
    let store = FakeStore::bound(WorkspaceCredentialScope::Pod)
        .with_attested_confidential_secret(&secret, true);
    let state = fixture(cluster.clone(), store);
    let bound = state
        .state
        .bind(&valid_attested, Some(PEER), 20, None)
        .await
        .unwrap();
    assert_eq!(bound.environment_id, ENVIRONMENT_ID);
    assert_eq!(
        cluster.reviews.load(Ordering::SeqCst),
        0,
        "attested confidential binding must not call TokenReview"
    );

    // 2. Kubernetes TokenReview JWT is REFUSED for confidential Pods.
    let cluster_tr = FakeCluster::new(
        valid_review(),
        vec![Some(conf_pod.clone())],
        vec![Some(sandbox())],
    );
    let store_tr = FakeStore::bound(WorkspaceCredentialScope::Pod)
        .with_attested_confidential_secret(&secret, true);
    let state_tr = fixture(cluster_tr, store_tr);
    assert_eq!(
        state_tr.bind(20).await.unwrap_err(),
        BindError::PermissionDenied
    );

    // 3. Wrong attested secret is REFUSED with Unauthenticated.
    let cluster_bad = FakeCluster::new(
        valid_review(),
        vec![Some(conf_pod.clone())],
        vec![Some(sandbox())],
    );
    let store_bad = FakeStore::bound(WorkspaceCredentialScope::Pod)
        .with_attested_confidential_secret(&secret, true);
    let state_bad = fixture(cluster_bad, store_bad);
    assert_eq!(
        state_bad
            .state
            .bind(&wrong_attested, Some(PEER), 20, None)
            .await
            .unwrap_err(),
        BindError::Unauthenticated
    );

    // 4. Valid attested secret before sandbox_workspace_bindings row is
    //    committed returns NotFound so the guest retries cleanly.
    let cluster_early =
        FakeCluster::new(valid_review(), vec![Some(conf_pod)], vec![Some(sandbox())]);
    let store_early = FakeStore::bound(WorkspaceCredentialScope::Pod)
        .with_attested_confidential_secret(&secret, false);
    let state_early = fixture(cluster_early, store_early);
    assert_eq!(
        state_early
            .state
            .bind(&valid_attested, Some(PEER), 20, None)
            .await
            .unwrap_err(),
        BindError::NotFound
    );

    // 5. Non-confidential Pod cannot use an attested confidential token.
    let cluster_std = FakeCluster::new(
        valid_review(),
        vec![Some(workspace_pod())],
        vec![Some(sandbox())],
    );
    let store_std = FakeStore::bound(WorkspaceCredentialScope::Pod)
        .with_attested_confidential_secret(&secret, true);
    let state_std = fixture(cluster_std, store_std);
    assert_eq!(
        state_std
            .state
            .bind(&valid_attested, Some(PEER), 20, None)
            .await
            .unwrap_err(),
        BindError::PermissionDenied
    );
}

// With hosted egress on (#4000), a Pod on a VM runtime without broker mode
// was built from a Sandbox made before the switch: its bind is refused, so it
// never serves with its egress direct. Broker mode is the whole shape, so the
// label alone is refused too (#6019). A runc Pod is never broker-mode, and
// with the switch off nothing changes.
#[tokio::test]
async fn with_hosted_egress_on_a_direct_vm_pod_is_refused_its_bind() {
    let pod = |class: &str, label: bool, rest: bool| {
        let mut pod = workspace_pod();
        pod.spec.as_mut().unwrap().runtime_class_name = Some(class.into());
        if label {
            pod.metadata.labels.as_mut().unwrap().insert(
                crate::egress::admission::EGRESS_MODE_LABEL.into(),
                crate::egress::admission::EGRESS_MODE_BROKER.into(),
            );
        }
        if rest {
            pod.metadata.annotations.get_or_insert_default().insert(
                crate::sandbox::template::HOSTED_EGRESS_FENCE_REVISION_ANNOTATION.into(),
                "4".into(),
            );
            pod.spec
                .as_mut()
                .unwrap()
                .init_containers
                .get_or_insert_default()
                .push(k8s_openapi::api::core::v1::Container {
                    name: crate::sandbox::template::HOSTED_EGRESS_TUN_CONTAINER.into(),
                    ..Default::default()
                });
        }
        pod
    };
    let bind = |pod, hosted_egress: bool| async move {
        fixture_with(
            FakeCluster::new(valid_review(), vec![Some(pod)], vec![Some(sandbox())]),
            FakeStore::bound(WorkspaceCredentialScope::Pod),
            |state| state.with_hosted_egress(hosted_egress),
        )
        .bind(20)
        .await
        .map(|_| ())
    };
    assert_eq!(
        bind(pod("commodity", false, false), true).await,
        Err(BindError::FailedPrecondition)
    );
    assert_eq!(bind(pod("commodity", true, true), true).await, Ok(()));
    assert_eq!(
        bind(pod("commodity", true, false), true).await,
        Err(BindError::FailedPrecondition),
        "the label alone"
    );
    assert_eq!(
        bind(pod("commodity", false, true), true).await,
        Err(BindError::FailedPrecondition),
        "the shape without the label"
    );
    assert_eq!(bind(pod("commodity", false, false), false).await, Ok(()));
    assert_eq!(bind(pod("runc", false, false), true).await, Ok(()));
}

/// A rebind keeps the interception decision already stored for the Pod
/// (#4001, #4002, cw-security 2026-11-19): a pre-cutover broker Pod stored as
/// `false` stays `false` until it is replaced, and one stored as `true` stays
/// `true`.
#[tokio::test]
async fn a_rebind_keeps_the_interception_its_first_bind_stored() {
    let broker_pod = || {
        let mut pod = workspace_pod();
        pod.metadata.labels.as_mut().unwrap().insert(
            crate::egress::admission::EGRESS_MODE_LABEL.into(),
            crate::egress::admission::EGRESS_MODE_BROKER.into(),
        );
        pod
    };
    let cluster = || {
        FakeCluster::new(
            valid_review(),
            vec![Some(broker_pod())],
            vec![Some(sandbox())],
        )
    };
    for stored in [true, false] {
        let mut live = binding(WorkspaceCredentialScope::Pod);
        live.interception = Some(stored);
        let store = FakeStore::returning(vec![Ok(Some(live))]);
        store
            .interception
            .lock()
            .unwrap()
            .insert(POD_UID.into(), stored);
        let rebind = fixture(cluster(), store);
        assert_eq!(
            rebind.bind(20).await.unwrap().interception,
            stored,
            "stored {stored}"
        );
    }
}

/// The first bind follows the trust the Pod's first admission recorded
/// (#6200): a warm member admitted with no CA before the cutover is stored as
/// not intercepted when it is claimed after, and one admitted with a CA stays
/// so.
#[tokio::test]
async fn the_first_bind_follows_the_trust_its_first_admission_recorded() {
    let broker_pod = || {
        let mut pod = workspace_pod();
        pod.metadata.labels.as_mut().unwrap().insert(
            crate::egress::admission::EGRESS_MODE_LABEL.into(),
            crate::egress::admission::EGRESS_MODE_BROKER.into(),
        );
        pod
    };
    let cluster = || {
        FakeCluster::new(
            valid_review(),
            vec![Some(broker_pod())],
            vec![Some(sandbox())],
        )
    };
    for admitted_with_ca in [false, true] {
        let store = FakeStore::bound(WorkspaceCredentialScope::Pod);
        store
            .trust
            .lock()
            .unwrap()
            .insert(POD_UID.into(), admitted_with_ca);
        let bound = fixture(cluster(), store.clone());
        assert_eq!(
            bound.bind(20).await.unwrap().interception,
            admitted_with_ca,
            "admitted with a CA: {admitted_with_ca}"
        );
        assert_eq!(store.trust.lock().unwrap()[POD_UID], admitted_with_ca);
    }
}

// #6290: an intercepted first bind is refused unless the Pod's own front door
// reported every name its selection binds, and waits until one reported. A
// refused bind stores no decision, so no epoch, placeholder or login follows.
#[tokio::test]
async fn an_intercepted_first_bind_needs_every_name_from_the_pods_own_front_door() {
    let broker_pod = || {
        let mut pod = workspace_pod();
        pod.metadata.labels.as_mut().unwrap().insert(
            crate::egress::admission::EGRESS_MODE_LABEL.into(),
            crate::egress::admission::EGRESS_MODE_BROKER.into(),
        );
        pod
    };
    let bind = |pod, store: Arc<FakeStore>| async move {
        let cluster = FakeCluster::new(valid_review(), vec![Some(pod)], vec![Some(sandbox())]);
        fixture(cluster, store)
            .bind(20)
            .await
            .map(|response| response.interception)
    };
    // The binding selects GitHub: a front door without GitHub's routes, as
    // one built before them, refuses it.
    let without_github = FakeStore::bound(WorkspaceCredentialScope::Pod);
    without_github
        .front_door_hosts
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .hosts
        .retain(|name| !name.contains("github.com"));
    assert_eq!(
        bind(broker_pod(), without_github.clone()).await,
        Err(BindError::FailedPrecondition)
    );
    assert!(
        without_github.interception.lock().unwrap().is_empty(),
        "no decision is stored"
    );
    assert_eq!(
        *without_github.unserved.lock().unwrap(),
        Some(vec!["api.github.com".to_owned(), "github.com".to_owned()]),
        "exactly the missing hosts are kept for the waiting create"
    );
    // Before any admission reported, the bind waits briefly and fails closed
    // with Unavailable if no report arrives in time.
    let unreported = FakeStore::bound(WorkspaceCredentialScope::Pod);
    *unreported.front_door_hosts.lock().unwrap() = None;
    assert_eq!(
        bind(broker_pod(), unreported.clone()).await,
        Err(BindError::Unavailable)
    );
    assert!(unreported.interception.lock().unwrap().is_empty());
    assert_eq!(*unreported.unserved.lock().unwrap(), None);
    // When Admit records front-door hosts shortly after BindWorkspace starts,
    // the bind waits for the report and succeeds without returning 503.
    let delayed = FakeStore::bound(WorkspaceCredentialScope::Pod);
    *delayed.front_door_hosts.lock().unwrap() = None;
    let delayed_writer = delayed.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        *delayed_writer.front_door_hosts.lock().unwrap() = Some(every_front_door_name());
    });
    assert_eq!(bind(broker_pod(), delayed).await, Ok(true));
    // A non-broker Pod is not intercepted, so no front-door report is required.
    let direct = FakeStore::bound(WorkspaceCredentialScope::Pod);
    *direct.front_door_hosts.lock().unwrap() = None;
    assert_eq!(bind(workspace_pod(), direct).await, Ok(false));
    // Every name served: intercepted.
    assert_eq!(
        bind(
            broker_pod(),
            FakeStore::bound(WorkspaceCredentialScope::Pod)
        )
        .await,
        Ok(true)
    );
}

/// A bound secret as the selection's store reads it at the first bind.
fn first_bind_secret(key: &str, hosts: &[&str]) -> codewire_access::FirstBindSecret {
    codewire_access::FirstBindSecret {
        path: "/org-secrets/0f8a4c1e3b2d4e5f8a9b1c2d3e4f5a6b".into(),
        key: key.into(),
        binding_id: "7d1e2f3a-4b5c-4d6e-8f70-8192a3b4c5d6".into(),
        binding_generation: 1,
        prefix: None,
        hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
    }
}

// #4003: an intercepted first bind whose selection holds bound secrets is
// refused by name when their hosts don't hold together (one the deployment
// now reserves, one named twice, too many) or the Pod's front door doesn't
// serve bound-secret routes; a refused bind stores no decision and no bound
// secrets. Otherwise the bound secrets are stored with the decision,
// intercepted or not. The tests below share these helpers.

/// A store whose binding's selection holds `secrets`, read as the first
/// bind reads them, behind a front door that serves every built-in name and,
/// by `bound_routes`, bound-secret routes.
fn store_with(
    secrets: Result<Vec<codewire_access::FirstBindSecret>, BindingStoreUnavailable>,
    bound_routes: bool,
) -> Arc<FakeStore> {
    let store = FakeStore::bound(WorkspaceCredentialScope::Pod);
    *store.first_bind_secrets.lock().unwrap() = secrets;
    store
        .front_door_hosts
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .bound_routes = bound_routes;
    store
}

/// The first bind of a Pod (broker-mode when `broker` is true, direct
/// otherwise) over `store`, under a deployment that reserves
/// `api.reserved.example`.
async fn first_bind(store: Arc<FakeStore>, broker: bool) -> Result<bool, BindError> {
    let mut pod = workspace_pod();
    if broker {
        pod.metadata.labels.as_mut().unwrap().insert(
            crate::egress::admission::EGRESS_MODE_LABEL.into(),
            crate::egress::admission::EGRESS_MODE_BROKER.into(),
        );
    }
    let cluster = FakeCluster::new(valid_review(), vec![Some(pod)], vec![Some(sandbox())]);
    fixture_with(cluster, store, |state| {
        state.with_reserved_hosts(
            codewire_access::ReservedHosts::new(["api.reserved.example"]).unwrap(),
        )
    })
    .bind(20)
    .await
    .map(|response| response.interception)
}

/// The bind was refused and stored neither a decision nor bound secrets.
fn refused_without_a_decision(store: &FakeStore) -> bool {
    store.interception.lock().unwrap().is_empty() && store.bound_secrets.lock().unwrap().is_empty()
}

/// Refused FAILED_PRECONDITION, storing nothing, with this kept refusal.
async fn assert_refused(store: Arc<FakeStore>, code: &str, reason: Option<&str>) {
    assert_eq!(
        first_bind(store.clone(), true).await,
        Err(BindError::FailedPrecondition)
    );
    assert!(refused_without_a_decision(&store));
    let kept = store.refusal.lock().unwrap().clone().unwrap();
    assert_eq!(kept.0, code);
    if let Some(reason) = reason {
        assert_eq!(kept.1, reason);
    }
}

/// A front door without bound-secret routes, as every cw-egress before the
/// swap, refuses the bind, naming the host.
#[tokio::test]
async fn a_first_bind_whose_front_door_serves_no_bound_routes_is_refused_unserved() {
    let store = store_with(
        Ok(vec![first_bind_secret(
            "FANCY_TOKEN",
            &["api.fancy.example"],
        )]),
        false,
    );
    assert_eq!(
        first_bind(store.clone(), true).await,
        Err(BindError::FailedPrecondition)
    );
    assert!(refused_without_a_decision(&store));
    assert_eq!(
        *store.unserved.lock().unwrap(),
        Some(vec!["api.fancy.example".to_owned()])
    );
}

/// A host the deployment has reserved since the secret was bound.
#[tokio::test]
async fn a_first_bind_on_a_host_the_deployment_now_reserves_is_refused() {
    let store = store_with(
        Ok(vec![first_bind_secret(
            "FANCY_TOKEN",
            &["api.reserved.example"],
        )]),
        true,
    );
    assert_refused(
        store,
        "bound_host_reserved",
        Some(
            "api.reserved.example, which FANCY_TOKEN is sent to, is one of this \
             deployment's own names",
        ),
    )
    .await;
}

/// Two bound secrets on one host, or a bound secret on a host the
/// selection's credentials bind.
#[tokio::test]
async fn a_first_bind_whose_values_share_a_host_is_refused_as_a_conflict() {
    let two = store_with(
        Ok(vec![
            first_bind_secret("FANCY_TOKEN", &["api.fancy.example"]),
            first_bind_secret("OTHER_TOKEN", &["api.fancy.example"]),
        ]),
        true,
    );
    assert_refused(
        two,
        "bound_host_conflict",
        Some(
            "api.fancy.example is named by both FANCY_TOKEN and OTHER_TOKEN; \
             one host carries only one of them",
        ),
    )
    .await;
    // The binding selects GitHub.
    let credential = store_with(
        Ok(vec![first_bind_secret("FANCY_TOKEN", &["github.com"])]),
        true,
    );
    assert_refused(credential, "bound_host_conflict", None).await;
}

/// Seventeen bound-secret hosts.
#[tokio::test]
async fn a_first_bind_with_more_than_sixteen_bound_hosts_is_refused() {
    let hosts: Vec<String> = (0..17)
        .map(|index| format!("h{index}.fancy.example"))
        .collect();
    let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
    assert_refused(
        store_with(Ok(vec![first_bind_secret("FANCY_TOKEN", &hosts)]), true),
        "too_many_bound_hosts",
        Some("the bound secrets FANCY_TOKEN name 17 hosts; an environment carries at most 16"),
    )
    .await;
}

/// A selection whose bound secrets can't be read waits, UNAVAILABLE, and
/// stores nothing: it never records an empty set in their place.
#[tokio::test]
async fn a_first_bind_whose_bound_secrets_cant_be_read_stores_nothing() {
    for interception in [true, false] {
        let store = store_with(Err(BindingStoreUnavailable), true);
        assert_eq!(
            first_bind(store.clone(), interception).await,
            Err(BindError::Unavailable),
            "interception {interception}"
        );
        assert!(refused_without_a_decision(&store));
    }
}

/// Served and holding together: intercepted, and recorded with the
/// decision. Not intercepted, nothing is refused and the record is still
/// kept, so the Pod's projection knows what was bound at its first bind.
#[tokio::test]
async fn a_first_bind_records_its_bound_secrets_with_the_decision() {
    let secrets = vec![
        first_bind_secret("FANCY_TOKEN", &["api.fancy.example"]),
        first_bind_secret("OTHER_TOKEN", &["api.other.example"]),
    ];
    let served = store_with(Ok(secrets.clone()), true);
    assert_eq!(first_bind(served.clone(), true).await, Ok(true));
    assert_eq!(served.bound_secrets.lock().unwrap()[POD_UID], secrets);
    assert_eq!(*served.refusal.lock().unwrap(), None);
    assert_eq!(*served.unserved.lock().unwrap(), None);

    let off = store_with(Ok(secrets.clone()), false);
    assert_eq!(first_bind(off.clone(), false).await, Ok(false));
    assert_eq!(off.bound_secrets.lock().unwrap()[POD_UID], secrets);
}

#[tokio::test]
async fn garbage_and_expired_bearers_never_reach_token_review() {
    let fixture = fixture(
        FakeCluster::valid(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    for headers in [
        HeaderMap::new(),
        bearer("opaque-codewire-oauth-bearer"),
        bearer(&issue_token(SECRET, ENVIRONMENT_ID, SCOPE_DAEMON).unwrap()),
        bearer(&token_expiring_at(unix_now().saturating_sub(1))),
    ] {
        // Each attempt spends a peer token; stay inside the burst.
        assert_eq!(
            fixture.state.bind(&headers, Some(PEER), 0, None).await,
            Err(BindError::Unauthenticated)
        );
    }
    assert_eq!(fixture.reviews(), 0);
    assert_eq!(fixture.store.queries(), 0);
}

#[tokio::test]
async fn a_peer_flood_is_refused_before_any_review() {
    let fixture = fixture(
        FakeCluster::valid(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    for _ in 0..5 {
        assert_eq!(
            fixture
                .state
                .bind(&HeaderMap::new(), Some(PEER), 0, None)
                .await,
            Err(BindError::Unauthenticated)
        );
    }
    assert_eq!(fixture.bind(0).await, Err(BindError::ResourceExhausted));
    assert_eq!(fixture.reviews(), 0);
    // Another peer is not rate limited, and is reviewed, but it is not the
    // reviewed Pod's address (S1).
    assert_eq!(
        fixture
            .state
            .bind(&valid_bearer(), Some(OTHER_PEER), 0, None)
            .await,
        Err(BindError::PermissionDenied)
    );
    assert_eq!(fixture.reviews(), 1);
    // No peer address means the listener could not attribute the request.
    assert_eq!(
        fixture.state.bind(&valid_bearer(), None, 0, None).await,
        Err(BindError::Unavailable)
    );
}

#[tokio::test]
async fn issue_sandbox_api_token_rejects_guest_workspace_binding_token_and_accepts_host_proxy_token()
 {
    // 1. A guest-mounted workspace-binding token (`codewire.internal.workspace-binding.v1`)
    // must be rejected by `IssueSandboxApiToken` even when it is valid for `BindWorkspace`.
    let guest_fixture = fixture_with(
        FakeCluster::new(
            review(
                NAMESPACE,
                SANDBOX_SERVICE_ACCOUNT,
                WORKSPACE_BINDING_TOKEN_AUDIENCE,
            ),
            vec![Some(workspace_pod())],
            vec![Some(sandbox())],
        ),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
        |state| {
            state
                .with_sandbox_api_auth(true)
                .with_server_url(COORDINATOR_URL)
        },
    );
    assert_eq!(
        guest_fixture
            .state
            .issue_sandbox_api_token(&valid_bearer(), Some(PEER))
            .await,
        Err(BindError::Unauthenticated),
        "guest-mounted workspace-binding token must never mint a raw cwsb_ token"
    );
    assert_eq!(guest_fixture.store.queries(), 0);

    // 2. The host-only projected token (`codewire.internal.sandbox-api-proxy.v1`)
    // is accepted by `IssueSandboxApiToken` and mints a valid `cwsb_` token.
    let host_fixture = fixture_with(
        FakeCluster::new(
            review(
                NAMESPACE,
                SANDBOX_SERVICE_ACCOUNT,
                codewire_daemon_proto::SANDBOX_API_PROXY_TOKEN_AUDIENCE,
            ),
            vec![Some(workspace_pod()), Some(workspace_pod())],
            vec![Some(sandbox()), Some(sandbox())],
        ),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
        |state| {
            state
                .with_sandbox_api_auth(true)
                .with_server_url(COORDINATOR_URL)
        },
    );
    let minted = host_fixture
        .state
        .issue_sandbox_api_token(&valid_bearer(), Some(PEER))
        .await
        .expect("host-only sandbox-api-proxy token must mint cwsb_ token");
    assert!(minted.token.starts_with("cwsb_"));
    assert_eq!(minted.environment_id, ENVIRONMENT_ID);
    assert_eq!(minted.org_id, "org-test-1");
    assert_eq!(minted.server_url, COORDINATOR_URL);

    // 3. Conversely, the host-only sandbox-api-proxy token must not authenticate
    // `BindWorkspace`.
    assert_eq!(
        host_fixture.bind(0).await,
        Err(BindError::Unauthenticated),
        "host-only sandbox-api-proxy token must be rejected on BindWorkspace"
    );
}

#[tokio::test]
async fn only_the_exact_workspace_binding_audience_authenticates() {
    for audience in [
        codewire_daemon_proto::CREDENTIAL_RELAY_TOKEN_AUDIENCE,
        codewire_daemon_proto::CREDENTIAL_WORKSPACE_TOKEN_AUDIENCE,
        "https://kubernetes.default.svc",
    ] {
        let fixture = fixture(
            FakeCluster::new(
                review(NAMESPACE, SANDBOX_SERVICE_ACCOUNT, audience),
                vec![Some(workspace_pod())],
                vec![Some(sandbox())],
            ),
            FakeStore::bound(WorkspaceCredentialScope::Pod),
        );
        assert_eq!(fixture.bind(0).await, Err(BindError::Unauthenticated));
        assert_eq!(fixture.reviews(), 1);
        assert_eq!(fixture.store.queries(), 0);
    }
}

#[tokio::test]
async fn reviewed_namespace_and_service_account_are_enforced() {
    for (namespace, service_account) in [
        ("other-sandboxes", SANDBOX_SERVICE_ACCOUNT),
        (NAMESPACE, "default"),
    ] {
        let fixture = fixture(
            FakeCluster::new(
                review(namespace, service_account, WORKSPACE_BINDING_TOKEN_AUDIENCE),
                vec![Some(workspace_pod())],
                vec![Some(sandbox())],
            ),
            FakeStore::bound(WorkspaceCredentialScope::Pod),
        );
        assert_eq!(fixture.bind(0).await, Err(BindError::PermissionDenied));
        assert_eq!(fixture.store.queries(), 0);
    }
}

#[tokio::test]
async fn the_live_pod_must_be_the_reviewed_running_sandbox_workspace() {
    type PodMutation = (&'static str, fn(&mut Pod));
    let mutations: Vec<PodMutation> = vec![
        ("replaced UID", |pod| {
            pod.metadata.uid = Some(OTHER_POD_UID.into())
        }),
        ("terminating", |pod| {
            pod.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::now()))
        }),
        ("service account", |pod| {
            pod.spec.as_mut().unwrap().service_account_name = Some("default".into())
        }),
        ("gateway role", |pod| {
            pod.metadata
                .labels
                .as_mut()
                .unwrap()
                .insert(LABEL_TYPE.into(), "gateway".into());
        }),
        ("no role", |pod| {
            pod.metadata.labels.as_mut().unwrap().remove(LABEL_TYPE);
        }),
        ("no controller", |pod| pod.metadata.owner_references = None),
        ("two controllers", |pod| {
            pod.metadata
                .owner_references
                .as_mut()
                .unwrap()
                .push(controller("apps/v1", "ReplicaSet", "rs", OTHER_POD_UID))
        }),
        ("ReplicaSet controller", |pod| {
            pod.metadata.owner_references =
                Some(vec![controller("apps/v1", "ReplicaSet", "rs", SANDBOX_UID)])
        }),
        ("pending", |pod| {
            pod.status.as_mut().unwrap().phase = Some("Pending".into())
        }),
    ];
    for (label, mutate) in mutations {
        let mut pod = workspace_pod();
        mutate(&mut pod);
        let fixture = fixture(
            FakeCluster::new(valid_review(), vec![Some(pod)], vec![Some(sandbox())]),
            FakeStore::bound(WorkspaceCredentialScope::Pod),
        );
        assert_eq!(
            fixture.bind(0).await,
            Err(BindError::PermissionDenied),
            "{label}"
        );
        assert_eq!(fixture.store.queries(), 0, "{label}");
    }

    let missing = fixture(
        FakeCluster::new(valid_review(), vec![None], vec![Some(sandbox())]),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    assert_eq!(missing.bind(0).await, Err(BindError::NotFound));
}

#[tokio::test]
async fn an_unbound_pod_waits_then_gets_not_found() {
    let fixture = fixture(FakeCluster::valid(), FakeStore::returning(vec![Ok(None)]));
    let started = tokio::time::Instant::now();
    assert_eq!(fixture.bind(20).await, Err(BindError::NotFound));
    // The fixture caps the wait at 300ms and re-queries every 50ms.
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert!(fixture.store.queries() >= 3);
    assert_eq!(fixture.reviews(), 1, "one review covers the whole wait");
    assert_eq!(fixture.notifications.waiting(), 0);

    // wait_seconds = 0 looks once and answers at once.
    let once = self::fixture(FakeCluster::valid(), FakeStore::returning(vec![Ok(None)]));
    assert_eq!(once.bind(0).await, Err(BindError::NotFound));
    assert_eq!(once.store.queries(), 1);
}

#[tokio::test]
async fn a_recorded_binding_wakes_the_waiter_before_the_requery() {
    let fixture = fixture_with(
        FakeCluster::valid(),
        FakeStore::returning(vec![
            Ok(None),
            Ok(Some(binding(WorkspaceCredentialScope::Pod))),
        ]),
        |state| state.with_timing(Duration::from_secs(10), Duration::from_secs(10)),
    );
    let notifications = fixture.notifications.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        notifications.notify(POD_UID);
    });
    let started = tokio::time::Instant::now();
    assert!(fixture.bind(20).await.is_ok());
    assert!(started.elapsed() < Duration::from_secs(5));
    // None, then the binding, then the re-check after the live re-reads.
    assert_eq!(fixture.store.queries(), 3);
}

#[tokio::test]
async fn a_binding_released_or_moved_during_the_re_reads_is_not_served() {
    let mut moved = binding(WorkspaceCredentialScope::Pod);
    moved.operation_generation += 1;
    for (after, expected) in [
        (Ok(None), BindError::NotFound),
        (Ok(Some(moved)), BindError::PermissionDenied),
        (Err(BindingStoreUnavailable), BindError::Unavailable),
    ] {
        let fixture = fixture(
            FakeCluster::valid(),
            FakeStore::returning(vec![
                Ok(Some(binding(WorkspaceCredentialScope::Pod))),
                after,
            ]),
        );
        assert_eq!(fixture.bind(0).await, Err(expected));
        assert_eq!(fixture.store.queries(), 2);
    }
}

#[tokio::test]
async fn a_pod_replaced_or_relabelled_during_the_wait_is_denied() {
    let mut replaced = workspace_pod();
    replaced.metadata.uid = Some(OTHER_POD_UID.into());
    let mut relabelled = workspace_pod();
    relabelled.metadata.labels.as_mut().unwrap().insert(
        LABEL_ENV_ID.into(),
        "6ba7b810-9dad-11d1-80b4-00c04fd430c8".into(),
    );
    let mut reowned = workspace_pod();
    reowned.metadata.owner_references = Some(vec![controller(
        "agents.x-k8s.io/v1beta1",
        "Sandbox",
        SANDBOX_NAME,
        OTHER_POD_UID,
    )]);
    let mut terminating = workspace_pod();
    terminating.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::now()));
    // The caller's address is checked again on the Pod read after the wait
    // (S1): a Pod that now has another address is no longer the caller.
    let mut readdressed = workspace_pod();
    readdressed.status.as_mut().unwrap().pod_ip = Some(OTHER_PEER.to_string());
    for after in [replaced, relabelled, reowned, terminating, readdressed] {
        let fixture = fixture(
            FakeCluster::new(
                valid_review(),
                vec![Some(workspace_pod()), Some(after)],
                vec![Some(sandbox())],
            ),
            FakeStore::bound(WorkspaceCredentialScope::Pod),
        );
        assert_eq!(fixture.bind(0).await, Err(BindError::PermissionDenied));
    }
    let deleted = fixture(
        FakeCluster::new(
            valid_review(),
            vec![Some(workspace_pod()), None],
            vec![Some(sandbox())],
        ),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    assert_eq!(deleted.bind(0).await, Err(BindError::NotFound));
}

#[tokio::test]
async fn a_sandbox_reowned_or_replaced_during_the_wait_is_denied() {
    let mut other_claim = sandbox();
    other_claim["metadata"]["ownerReferences"][0]["uid"] = json!(OTHER_POD_UID);
    let mut other_uid = sandbox();
    other_uid["metadata"]["uid"] = json!(OTHER_POD_UID);
    let mut terminating = sandbox();
    terminating["metadata"]["deletionTimestamp"] = json!("2026-10-01T00:00:00Z");
    let mut not_a_claim = sandbox();
    not_a_claim["metadata"]["ownerReferences"][0]["kind"] = json!("SandboxWarmPool");
    let mut two_controllers = sandbox();
    two_controllers["metadata"]["ownerReferences"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "apiVersion": "extensions.agents.x-k8s.io/v1beta1",
            "kind": "SandboxClaim",
            "name": "another",
            "uid": OTHER_POD_UID,
            "controller": true,
        }));
    for sandbox in [
        Some(other_claim),
        Some(other_uid),
        Some(terminating),
        Some(not_a_claim),
        Some(two_controllers),
        None,
    ] {
        let fixture = fixture(
            FakeCluster::new(valid_review(), vec![Some(workspace_pod())], vec![sandbox]),
            FakeStore::bound(WorkspaceCredentialScope::Pod),
        );
        assert_eq!(fixture.bind(0).await, Err(BindError::PermissionDenied));
    }
}

#[tokio::test]
async fn a_binding_that_does_not_match_the_live_chain_is_denied() {
    let mut other_sandbox = binding(WorkspaceCredentialScope::Pod);
    other_sandbox.sandbox_uid = OTHER_POD_UID.into();
    let mut other_claim = binding(WorkspaceCredentialScope::Pod);
    other_claim.claim_uid = OTHER_POD_UID.into();
    let mut other_environment = binding(WorkspaceCredentialScope::Pod);
    other_environment.environment_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8".into();
    for recorded in [
        other_sandbox,
        other_claim,
        other_environment,
        binding(WorkspaceCredentialScope::Environment),
    ] {
        let fixture = fixture(
            FakeCluster::valid(),
            FakeStore::returning(vec![Ok(Some(recorded))]),
        );
        assert_eq!(fixture.bind(0).await, Err(BindError::PermissionDenied));
    }
}

#[tokio::test]
async fn dependencies_that_fail_close_as_unavailable() {
    let store = fixture(
        FakeCluster::valid(),
        FakeStore::returning(vec![Err(BindingStoreUnavailable)]),
    );
    assert_eq!(store.bind(0).await, Err(BindError::Unavailable));

    let notifications = Arc::new(BindingNotifications::default());
    let no_cluster = WorkspaceBindingState::new(
        None,
        FakeStore::bound(WorkspaceCredentialScope::Pod),
        notifications,
        NAMESPACE,
        SECRET,
    );
    assert_eq!(
        no_cluster.bind(&valid_bearer(), Some(PEER), 0, None).await,
        Err(BindError::Unavailable)
    );

    let full = fixture_with(
        FakeCluster::valid(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
        |state| state.with_limits(RequestLimits::with_review_slots(0)),
    );
    assert_eq!(full.bind(0).await, Err(BindError::Unavailable));
    assert_eq!(full.reviews(), 0);
}

#[tokio::test]
async fn one_request_in_flight_per_reviewed_pod() {
    let fixture = fixture_with(
        FakeCluster::valid(),
        FakeStore::returning(vec![Ok(None)]),
        |state| state.with_timing(Duration::from_secs(1), Duration::from_millis(50)),
    );
    let state = fixture.state.clone();
    let waiting =
        tokio::spawn(async move { state.bind(&valid_bearer(), Some(PEER), 20, None).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        fixture
            .state
            .bind(
                &valid_bearer(),
                Some(IpAddr::V4(Ipv4Addr::new(10, 244, 0, 11))),
                0,
                None,
            )
            .await,
        Err(BindError::ResourceExhausted)
    );
    assert_eq!(waiting.await.unwrap(), Err(BindError::NotFound));
}

#[tokio::test]
async fn a_token_that_expires_during_the_wait_gets_no_binding() {
    let store = Arc::new(FakeStore {
        results: Sequence::of(vec![Ok(Some(binding(WorkspaceCredentialScope::Pod)))]),
        available_after: Some(tokio::time::Instant::now() + Duration::from_millis(2_200)),
        queries: AtomicUsize::new(0),
        host_keys: Mutex::new(HashMap::new()),
        zones: Mutex::new(HashMap::new()),
        app_ports: Mutex::new(Some(Vec::new())),
        identity_files: Mutex::new(Some(Vec::new())),
        mesh: Mutex::new(Ok(None)),
        issued: Mutex::new(Vec::new()),
        issue_outcome: Mutex::new(MeshIssueOutcome::Issued),
        reports: Mutex::new(Vec::new()),
        interception: Mutex::new(HashMap::new()),
        trust: Mutex::new(HashMap::new()),
        front_door_hosts: Mutex::new(Some(every_front_door_name())),
        unserved: Mutex::new(None),
        woken: Mutex::new(Vec::new()),
        daemon_restarted: Mutex::new(Vec::new()),
        fail_daemon_restarted: std::sync::atomic::AtomicBool::new(false),
        first_bind_secrets: Mutex::new(Ok(Vec::new())),
        bound_secrets: Mutex::new(HashMap::new()),
        refusal: Mutex::new(None),
        attested_confidential_secret: Mutex::new(None),
    });
    let fixture = fixture_with(FakeCluster::valid(), store, |state| {
        state.with_timing(Duration::from_secs(5), Duration::from_millis(100))
    });
    let headers = bearer(&token_expiring_at(unix_now() + 2));
    assert_eq!(
        fixture.state.bind(&headers, Some(PEER), 20, None).await,
        Err(BindError::Unauthenticated)
    );
}

#[tokio::test]
async fn the_listener_app_serves_only_bind_workspace() {
    let fixture = fixture(
        FakeCluster::valid(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    let app = app(workspace_binding_router(fixture.state.clone()));
    let token = token_expiring_at(unix_now() + 600);
    let request = |path: &str| {
        let mut request = Request::post(path)
            .header("content-type", "application/json")
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(r#"{"waitSeconds":0}"#))
            .unwrap();
        request
            .extensions_mut()
            .insert(PeerAddr(std::net::SocketAddr::new(PEER, 40_000)));
        request
    };

    let response = app
        .clone()
        .oneshot(request(
            "/codewire.internal.v1.WorkspaceBindingService/BindWorkspace",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["environmentId"], ENVIRONMENT_ID);
    assert_eq!(body["podUid"], POD_UID);

    for path in [
        "/codewire.internal.v1.MeshAuthorizationService/ResolveMeshAuthorization",
        "/codewire.v1.EnvironmentService/ListEnvironments",
        "/metrics",
        "/healthz",
        "/readyz",
    ] {
        let response = app.clone().oneshot(request(path)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

#[test]
fn error_codes_are_value_blind() {
    for (error, code) in [
        (
            BindError::Unauthenticated,
            connectrpc::ErrorCode::Unauthenticated,
        ),
        (
            BindError::PermissionDenied,
            connectrpc::ErrorCode::PermissionDenied,
        ),
        (BindError::NotFound, connectrpc::ErrorCode::NotFound),
        (
            BindError::ResourceExhausted,
            connectrpc::ErrorCode::ResourceExhausted,
        ),
        (BindError::Unavailable, connectrpc::ErrorCode::Unavailable),
        (
            BindError::InvalidArgument,
            connectrpc::ErrorCode::InvalidArgument,
        ),
        (
            BindError::FailedPrecondition,
            connectrpc::ErrorCode::FailedPrecondition,
        ),
    ] {
        let rendered = error.connect();
        assert_eq!(rendered.code, code);
        let message = rendered.message.unwrap_or_default();
        for value in [POD_UID, POD_NAME, ENVIRONMENT_ID, NAMESPACE, SECRET] {
            assert!(!message.contains(value));
        }
    }
}

// ------------------------------------------- daemon-hosted access (S1–S5)

fn validated_peer_token(
    access: &codewire_proto::codewire::internal::v1::WorkspaceAccess,
) -> codewire_server_core::peer_token::PeerClaims {
    codewire_server_core::peer_token::validate(SECRET, &access.peer_token, unix_now() as i64)
        .expect("a valid peer token")
}

#[tokio::test]
async fn a_bound_pod_gets_a_generation_bound_peer_token_and_its_public_endpoints() {
    let fixture = fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    let response = fixture.bind(0).await.unwrap();
    let access = response.access.as_option().expect("an access grant");
    let claims = validated_peer_token(access);
    assert_eq!(claims.environment_id, ENVIRONMENT_ID);
    // The environment's current generation, not the binding's.
    assert_eq!(claims.generation, ENVIRONMENT_GENERATION);
    assert_eq!(access.operation_generation, ENVIRONMENT_GENERATION);
    assert_eq!(response.operation_generation, 7);
    assert_eq!(access.peer_token_expires_at, claims.expires_at);
    let lifetime = claims.expires_at - unix_now() as i64;
    assert!((595..=600).contains(&lifetime), "{lifetime}");
    assert_eq!(access.coordinator_url, COORDINATOR_URL);
    assert_eq!(access.direct_udp_endpoints, vec!["203.0.113.7:41700"]);
    assert_eq!(access.peer_relay_endpoints, vec!["198.51.100.4:41641"]);
    // The exposed application ports the daemon serves on its tailnet.
    assert_eq!(access.app_ports, vec![3000, 5173]);
    // Never the allocator or its token, and the token never prints.
    let debug = format!("{response:?}");
    assert!(!debug.contains(&access.peer_token));
    assert!(!debug.contains(ALLOCATOR_URL));
    assert!(fixture.allocator.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_bound_pod_is_told_its_server_only_when_it_is_an_https_origin() {
    for (frontend_url, sent) in [
        ("https://codewire.example/", "https://codewire.example"),
        ("http://127.0.0.1:8080", ""),
        ("https://user@codewire.example", ""),
        ("https://codewire.example/app", ""),
    ] {
        let fixture = fixture_with(
            FakeCluster::placed(),
            FakeStore::bound(WorkspaceCredentialScope::Pod),
            |state| state.with_server_url(frontend_url),
        );
        let response = fixture.bind(0).await.unwrap();
        assert_eq!(response.server_url, sent, "{frontend_url}");
    }
    // Unconfigured, nothing is sent.
    let fixture = fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    assert_eq!(fixture.bind(0).await.unwrap().server_url, "");
}

#[tokio::test]
async fn a_fresh_cilium_lb_ipam_direct_udp_service_populates_endpoints_before_status_reconciles() {
    let cluster = FakeCluster::placed();
    *cluster.service.lock().unwrap() = Some(json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": crate::sandbox::template::direct_udp_service_name(ENVIRONMENT_ID),
            "namespace": NAMESPACE,
            "annotations": {
                "lbipam.cilium.io/ips": "203.0.113.7",
            },
        },
        "spec": {"type": "LoadBalancer", "ports": [{"port": 41700, "protocol": "UDP"}]},
    }));
    let fixture = fixture(cluster, FakeStore::bound(WorkspaceCredentialScope::Pod));
    let response = fixture.bind(0).await.unwrap();
    let access = response.access.as_option().expect("an access grant");
    assert_eq!(access.direct_udp_endpoints, vec!["203.0.113.7:41700"]);
}

#[test]
fn missing_direct_udp_endpoints_warning_targets_expected_direct_udp_profiles() {
    use super::service::should_warn_missing_direct_udp_endpoints;
    use crate::runtime::MemberFacts;
    use crate::runtime_transport::DirectUdpTransport;

    let mut zone_with_direct = zone();
    zone_with_direct.direct_udp = Some(DirectUdpTransport {
        vip: Some("203.0.113.7".into()),
        ..Default::default()
    });
    let zone_without_direct = zone();

    let member_with_runtime_class = |class: &str| MemberFacts {
        name: None,
        namespace: None,
        uid: None,
        terminating: false,
        service_account: None,
        controllers: Vec::new(),
        labels: Default::default(),
        annotations: Default::default(),
        has_spec: true,
        volumes: Vec::new(),
        containers: Vec::new(),
        init_containers: Vec::new(),
        image_ids: Vec::new(),
        ip: String::new(),
        ips: Vec::new(),
        phase: None,
        node_name: None,
        spec_json: json!({"runtimeClassName": class}),
    };
    let standard_member =
        member_with_runtime_class(crate::sandbox::template::RUNTIME_CLASS_STANDARD);
    let commodity_member = member_with_runtime_class("kata-clh");

    // Standard Pod in broker mode on a direct-UDP zone: must warn when empty.
    assert!(should_warn_missing_direct_udp_endpoints(
        &[],
        Some(&zone_with_direct),
        true,
        &standard_member,
    ));
    // Populated endpoints: never warn.
    assert!(!should_warn_missing_direct_udp_endpoints(
        &["203.0.113.7:41700".into()],
        Some(&zone_with_direct),
        true,
        &standard_member,
    ));
    // Non-standard Pod in broker mode: direct UDP is intentionally closed (#5002).
    assert!(!should_warn_missing_direct_udp_endpoints(
        &[],
        Some(&zone_with_direct),
        true,
        &commodity_member,
    ));
    // Non-broker mode on a direct-UDP zone: warn for any profile when empty.
    assert!(should_warn_missing_direct_udp_endpoints(
        &[],
        Some(&zone_with_direct),
        false,
        &commodity_member,
    ));
    // Zone without direct_udp capability: never warn.
    assert!(!should_warn_missing_direct_udp_endpoints(
        &[],
        Some(&zone_without_direct),
        true,
        &standard_member,
    ));
    assert!(!should_warn_missing_direct_udp_endpoints(
        &[],
        None,
        true,
        &standard_member,
    ));

    // When DirectUdpDeferred is still pending, downgrade WARN to DEBUG.
    use super::service::{MissingDirectUdpLogLevel, missing_direct_udp_log_level};
    assert_eq!(
        missing_direct_udp_log_level(&[], Some(&zone_with_direct), true, &standard_member, true),
        MissingDirectUdpLogLevel::Debug,
    );
    assert_eq!(
        missing_direct_udp_log_level(&[], Some(&zone_with_direct), true, &standard_member, false),
        MissingDirectUdpLogLevel::Warn,
    );
    assert_eq!(
        missing_direct_udp_log_level(
            &["203.0.113.7:41700".into()],
            Some(&zone_with_direct),
            true,
            &standard_member,
            true,
        ),
        MissingDirectUdpLogLevel::None,
    );
}

#[tokio::test]
async fn missing_endpoints_only_narrow_the_grant() {
    // No direct-UDP Service, no node: the grant still carries the token.
    let fixture = fixture(
        FakeCluster::valid(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    let response = fixture.bind(0).await.unwrap();
    let access = response.access.as_option().unwrap();
    validated_peer_token(access);
    assert!(access.direct_udp_endpoints.is_empty());
    assert!(access.peer_relay_endpoints.is_empty());
}

#[tokio::test]
async fn an_unknown_app_port_set_fails_the_grant_instead_of_clearing_it() {
    // The daemon replaces its served ports with each grant's set, so a
    // lookup failure must not send an empty one.
    let store = FakeStore::bound(WorkspaceCredentialScope::Pod);
    *store.app_ports.lock().unwrap() = None;
    let fixture = fixture(FakeCluster::placed(), store);
    assert!(fixture.bind(0).await.is_err());
}

#[tokio::test]
async fn every_method_refuses_a_token_presented_from_another_workload() {
    let fixture = fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    let headers = valid_bearer();
    let state = &fixture.state;
    let request = codewire_proto::codewire::internal::v1::AllocatePeerRelayRequest {
        disco_keys: vec![disco(1), disco(2)],
        relay_generation: 1,
        ..Default::default()
    };
    assert_eq!(
        state.bind(&headers, Some(OTHER_PEER), 0, None).await,
        Err(BindError::PermissionDenied)
    );
    assert_eq!(
        state.refresh_access(&headers, Some(OTHER_PEER)).await,
        Err(BindError::PermissionDenied)
    );
    assert_eq!(
        state
            .record_host_key(&headers, Some(OTHER_PEER), HOST_KEY, None)
            .await,
        Err(BindError::PermissionDenied)
    );
    assert_eq!(
        state
            .allocate_peer_relay(&headers, Some(OTHER_PEER), &request)
            .await,
        Err(BindError::PermissionDenied)
    );
    // Refused at the live Pod, before any binding, record or allocation.
    assert_eq!(fixture.reviews(), 4);
    assert_eq!(fixture.store.queries(), 0);
    assert!(fixture.store.host_keys.lock().unwrap().is_empty());
    assert!(fixture.allocator.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_pod_without_an_address_serves_no_one() {
    let mut pod = workspace_pod();
    pod.status.as_mut().unwrap().pod_ip = None;
    let fixture = fixture(
        FakeCluster::new(valid_review(), vec![Some(pod)], vec![Some(sandbox())]),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    assert_eq!(fixture.bind(0).await, Err(BindError::PermissionDenied));
    assert_eq!(fixture.store.queries(), 0);
}

#[tokio::test]
async fn refresh_issues_a_fresh_grant_only_while_bound() {
    let fixture = fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    let response = fixture
        .state
        .refresh_access(&valid_bearer(), Some(PEER))
        .await
        .unwrap();
    let access = response.access.as_option().unwrap();
    assert_eq!(
        validated_peer_token(access).generation,
        ENVIRONMENT_GENERATION
    );
    assert_eq!(access.peer_relay_endpoints, vec!["198.51.100.4:41641"]);
    // The lookup, then the re-check after the live re-reads.
    assert_eq!(fixture.store.queries(), 2);

    // Released or never bound: not found at once, without a wait.
    let unbound = self::fixture(FakeCluster::valid(), FakeStore::returning(vec![Ok(None)]));
    let started = tokio::time::Instant::now();
    assert_eq!(
        unbound
            .state
            .refresh_access(&valid_bearer(), Some(PEER))
            .await,
        Err(BindError::NotFound)
    );
    assert!(started.elapsed() < Duration::from_millis(250));
    assert_eq!(unbound.store.queries(), 1);

    // A binding that no longer matches the live chain refreshes nothing.
    let mut moved = binding(WorkspaceCredentialScope::Pod);
    moved.sandbox_uid = OTHER_POD_UID.into();
    let mismatched = self::fixture(
        FakeCluster::valid(),
        FakeStore::returning(vec![Ok(Some(moved))]),
    );
    assert_eq!(
        mismatched
            .state
            .refresh_access(&valid_bearer(), Some(PEER))
            .await,
        Err(BindError::PermissionDenied)
    );
}

#[tokio::test]
async fn host_keys_are_write_once_per_environment_generation() {
    let fixture = fixture(
        FakeCluster::valid(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    let record = |key: &'static str| {
        let state = fixture.state.clone();
        async move {
            state
                .record_host_key(&valid_bearer(), Some(PEER), key, None)
                .await
        }
    };
    assert!(record(HOST_KEY).await.is_ok());
    // Repeating the same key is idempotent; another key is refused.
    assert!(record(HOST_KEY).await.is_ok());
    assert_eq!(
        record(OTHER_HOST_KEY).await,
        Err(BindError::FailedPrecondition)
    );
    let keys = fixture.store.host_keys.lock().unwrap().clone();
    assert_eq!(
        keys,
        HashMap::from([(
            (ENVIRONMENT_ID.to_owned(), ENVIRONMENT_GENERATION),
            (HOST_KEY.to_owned(), POD_UID.to_owned())
        )])
    );

    // The next generation records its own key.
    let mut next = binding(WorkspaceCredentialScope::Pod);
    next.environment_generation += 1;
    let rotated = self::fixture(
        FakeCluster::valid(),
        FakeStore::returning(vec![Ok(Some(next))]),
    );
    *rotated.store.host_keys.lock().unwrap() = keys;
    assert!(
        rotated
            .state
            .record_host_key(&valid_bearer(), Some(PEER), OTHER_HOST_KEY, None)
            .await
            .is_ok()
    );
    assert_eq!(rotated.store.host_keys.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn malformed_host_keys_are_refused_before_review() {
    let fixture = fixture(
        FakeCluster::valid(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    for key in [
        "",
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC0",
        &format!("{HOST_KEY} user@host"),
        &format!("{HOST_KEY}\n"),
    ] {
        assert_eq!(
            fixture
                .state
                .record_host_key(&valid_bearer(), Some(PEER), key, None)
                .await,
            Err(BindError::InvalidArgument),
            "{key:?}"
        );
    }
    assert_eq!(fixture.reviews(), 0);
    assert!(fixture.store.host_keys.lock().unwrap().is_empty());
}

fn relay_request(
    keys: &[String],
) -> codewire_proto::codewire::internal::v1::AllocatePeerRelayRequest {
    codewire_proto::codewire::internal::v1::AllocatePeerRelayRequest {
        disco_keys: keys.to_vec(),
        relay_generation: 4,
        ..Default::default()
    }
}

#[tokio::test]
async fn relay_slots_are_allocated_on_the_pods_zone_with_orchestrations_allocator() {
    let fixture = fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    let response = fixture
        .state
        .allocate_peer_relay(
            &valid_bearer(),
            Some(PEER),
            &relay_request(&[disco(1), disco(2)]),
        )
        .await
        .unwrap();
    assert_eq!(response.relay_generation, 4);
    assert_eq!(response.server_disco_key, disco(0xee));
    assert_eq!(response.disco_keys, vec![disco(1), disco(2)]);
    assert_eq!((response.lamport_id, response.vni), (3, 17));
    assert_eq!(response.bind_lifetime_ns, 5_000_000_000);
    assert_eq!(response.steady_state_lifetime_ns, 300_000_000_000);
    assert_eq!(response.addr_ports, vec!["198.51.100.4:41641"]);
    assert_eq!(
        *fixture.allocator.calls.lock().unwrap(),
        vec![(
            ALLOCATOR_URL.to_owned(),
            RelayAllocationRequest {
                client_disco: [disco(1), disco(2)],
                generation: 4,
            }
        )]
    );
}

#[tokio::test]
async fn relay_requests_are_validated_before_review() {
    let fixture = fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    for keys in [
        vec![],
        vec![disco(1)],
        vec![disco(1), disco(1)],
        vec![disco(1), disco(2), disco(3)],
        vec![disco(1), disco(0xab).to_uppercase()],
    ] {
        assert_eq!(
            fixture
                .state
                .allocate_peer_relay(&valid_bearer(), Some(PEER), &relay_request(&keys))
                .await,
            Err(BindError::InvalidArgument),
            "{keys:?}"
        );
    }
    assert_eq!(fixture.reviews(), 0);
    assert!(fixture.allocator.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn relay_allocation_fails_closed_without_a_relay_or_allocator() {
    let keys = [disco(1), disco(2)];
    // An unscheduled Pod, or a node without a zone, has no relay.
    let unplaced = fixture(
        FakeCluster::valid(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    assert_eq!(
        unplaced
            .state
            .allocate_peer_relay(&valid_bearer(), Some(PEER), &relay_request(&keys))
            .await,
        Err(BindError::FailedPrecondition)
    );
    assert!(unplaced.allocator.calls.lock().unwrap().is_empty());

    for (refusal, expected) in [
        (RelayError::Refused, BindError::FailedPrecondition),
        (RelayError::Unavailable, BindError::Unavailable),
    ] {
        let fixture = fixture_allocating(
            FakeCluster::placed(),
            FakeStore::bound(WorkspaceCredentialScope::Pod),
            Arc::new(FakeAllocator {
                refuse: Some(refusal),
                ..Default::default()
            }),
            |state| state,
        );
        assert_eq!(
            fixture
                .state
                .allocate_peer_relay(&valid_bearer(), Some(PEER), &relay_request(&keys))
                .await,
            Err(expected)
        );
    }
}

/// #5962: an environment holds relay slots for at most 32 distinct pairs.
/// The 33rd is refused before the allocator is called; a pair it already
/// holds is not counted again.
#[tokio::test]
async fn an_environment_holds_relay_slots_for_at_most_32_pairs() {
    let fixture = fixture_allocating(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
        Arc::new(FakeAllocator::default()),
        |state| state.with_limits(RequestLimits::with_peer_burst(64.0)),
    );
    let allocate = |peer: u8| {
        let state = fixture.state.clone();
        async move {
            state
                .allocate_peer_relay(
                    &valid_bearer(),
                    Some(PEER),
                    &relay_request(&[disco(1), disco(peer)]),
                )
                .await
        }
    };
    for peer in 2..=33 {
        assert!(allocate(peer).await.is_ok(), "pair {peer}");
    }
    assert_eq!(allocate(34).await, Err(BindError::ResourceExhausted));
    assert!(allocate(2).await.is_ok());
    assert_eq!(fixture.allocator.calls.lock().unwrap().len(), 33);
}

/// #5962: the coordinator decides each key. The first must be the calling
/// environment's own daemon's, the second bound to someone; anything else is
/// refused before the allocator or the cap, and a lookup the coordinator
/// can't answer is unavailable. Both are asked as the binding's environment.
#[tokio::test]
async fn a_relay_names_only_the_callers_own_key_and_a_bound_peer() {
    let keys = [disco(1), disco(2)];
    for (answers, expected) in [
        (
            vec![(disco(1), Ok(DiscoKeySeen::Elsewhere))],
            Err(BindError::PermissionDenied),
        ),
        (
            vec![(disco(1), Ok(DiscoKeySeen::Unbound))],
            Err(BindError::PermissionDenied),
        ),
        (
            vec![(disco(2), Ok(DiscoKeySeen::Unbound))],
            Err(BindError::PermissionDenied),
        ),
        (
            vec![(disco(1), Err(AdmissionUnavailable))],
            Err(BindError::Unavailable),
        ),
        (
            vec![(disco(2), Err(AdmissionUnavailable))],
            Err(BindError::Unavailable),
        ),
        (vec![(disco(2), Ok(DiscoKeySeen::Here))], Ok(())),
        (vec![], Ok(())),
    ] {
        let admission = Arc::new(FakeAdmission::answering(&answers));
        let fixture = fixture_allocating(
            FakeCluster::placed(),
            FakeStore::bound(WorkspaceCredentialScope::Pod),
            Arc::new(FakeAllocator::default()),
            |state| {
                state
                    .with_disco_admission(admission.clone())
                    .with_limits(RequestLimits::with_peer_burst(64.0))
            },
        );
        let result = fixture
            .state
            .allocate_peer_relay(&valid_bearer(), Some(PEER), &relay_request(&keys))
            .await
            .map(|_| ());
        assert_eq!(result, expected, "{answers:?}");
        let calls = fixture.allocator.calls.lock().unwrap().len();
        assert_eq!(calls, usize::from(expected.is_ok()), "{answers:?}");
        let mut asked = admission.calls.lock().unwrap().clone();
        asked.sort();
        assert_eq!(
            asked,
            vec![
                (disco(1), ENVIRONMENT_ID.to_owned()),
                (disco(2), ENVIRONMENT_ID.to_owned()),
            ]
        );
    }
}

/// #5962: a refused pair takes nothing from the environment's cap.
#[tokio::test]
async fn a_refused_pair_takes_nothing_from_the_cap() {
    let admission = Arc::new(FakeAdmission::answering(&[(
        disco(99),
        Ok(DiscoKeySeen::Unbound),
    )]));
    let fixture = fixture_allocating(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
        Arc::new(FakeAllocator::default()),
        |state| {
            state
                .with_disco_admission(admission)
                .with_limits(RequestLimits::with_peer_burst(128.0))
        },
    );
    let allocate = |peer: u8| {
        let state = fixture.state.clone();
        async move {
            state
                .allocate_peer_relay(
                    &valid_bearer(),
                    Some(PEER),
                    &relay_request(&[disco(1), disco(peer)]),
                )
                .await
                .map(|_| ())
        }
    };
    for _ in 0..40 {
        assert_eq!(allocate(99).await, Err(BindError::PermissionDenied));
    }
    for peer in 2..=33 {
        assert_eq!(allocate(peer).await, Ok(()), "pair {peer}");
    }
}

#[tokio::test]
async fn each_method_has_the_smallest_body_limit_that_fits_it() {
    let fixture = fixture(
        FakeCluster::valid(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    let app = app(workspace_binding_router(fixture.state.clone()));
    let token = token_expiring_at(unix_now() + 600);
    let call = |method: &str, body: String| {
        let mut request = Request::post(format!(
            "/codewire.internal.v1.WorkspaceBindingService/{method}"
        ))
        .header("content-type", "application/json")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body))
        .unwrap();
        request
            .extensions_mut()
            .insert(PeerAddr(std::net::SocketAddr::new(PEER, 40_000)));
        app.clone().oneshot(request)
    };
    let host_key = serde_json::to_string(&json!({"publicKeyOpenssh": HOST_KEY})).unwrap();
    assert!(host_key.len() > super::DEFAULT_BODY_BYTES);
    assert_eq!(
        call("RecordHostKey", host_key).await.unwrap().status(),
        StatusCode::OK
    );
    // #5602: the largest request the host-key bounds admit, padded to the
    // limit, passes it and fails later (this Pod is refused a check, or is
    // past its request rate); a byte more does not pass it.
    let largest = serde_json::to_string(&json!({
        "publicKeyOpenssh": HOST_KEY,
        "guestCarriedSelfCheck": {"probes": (0..super::self_check::MAX_PROBES)
            .map(|_| json!({
                "name": "n".repeat(super::self_check::MAX_NAME_BYTES),
                "target": "255.255.255.255:65535",
                "refused": true,
            }))
            .collect::<Vec<_>>()},
    }))
    .unwrap();
    assert!(largest.len() <= super::RECORD_HOST_KEY_BODY_BYTES);
    let at_limit = format!(
        "{largest:<width$}",
        width = super::RECORD_HOST_KEY_BODY_BYTES
    );
    assert_eq!(at_limit.len(), super::RECORD_HOST_KEY_BODY_BYTES);
    assert_ne!(
        call("RecordHostKey", at_limit.clone())
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        call("RecordHostKey", format!("{at_limit} "))
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let relay = serde_json::to_string(
        &json!({"discoKeys": [disco(1), disco(2)], "relayGeneration": u32::MAX}),
    )
    .unwrap();
    assert!(relay.len() <= super::ALLOCATE_PEER_RELAY_BODY_BYTES);
    // The relay call passes the limit and fails later: this Pod has no zone.
    assert_ne!(
        call("AllocatePeerRelay", relay).await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    // A connected Tailscale status report carrying tailnet metadata passes the
    // per-method body limit rather than falling through to DEFAULT_BODY_BYTES.
    let ts_connected = serde_json::to_string(&json!({
        "generation": 1,
        "status": "connected",
        "tailnetName": "headscale.example.com",
        "tailscaleIp": "100.64.0.3",
        "magicDns": "headscale-wif-walk.tail.example.com",
        "transport": "DERP (hs)",
    }))
    .unwrap();
    assert!(ts_connected.len() > super::DEFAULT_BODY_BYTES);
    assert!(ts_connected.len() <= super::REPORT_TAILSCALE_STATUS_BODY_BYTES);
    assert_ne!(
        call("ReportTailscaleStatus", ts_connected)
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let ts_login = serde_json::to_string(&json!({
        "generation": 2,
        "status": "needs_login",
        "tailnetName": "headscale.example.com",
        "authUrl": format!("https://login.tailscale.com/a/{}", "x".repeat(994)),
    }))
    .unwrap();
    assert!(ts_login.len() <= super::REPORT_TAILSCALE_STATUS_BODY_BYTES);
    assert_ne!(
        call("ReportTailscaleStatus", ts_login)
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let attestation_receipt = serde_json::to_string(&json!({
        "earToken": "e".repeat(8192),
    }))
    .unwrap();
    assert!(attestation_receipt.len() > super::DEFAULT_BODY_BYTES);
    assert!(attestation_receipt.len() <= super::RECORD_CONFIDENTIAL_ATTESTATION_BODY_BYTES);
    assert_ne!(
        call("RecordConfidentialAttestation", attestation_receipt)
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    for (method, limit) in [
        ("BindWorkspace", super::RECORD_HOST_KEY_BODY_BYTES),
        ("RefreshAccess", super::DEFAULT_BODY_BYTES),
        ("RecordHostKey", super::RECORD_HOST_KEY_BODY_BYTES),
        ("AllocatePeerRelay", super::ALLOCATE_PEER_RELAY_BODY_BYTES),
        ("IssueIdentityToken", super::ISSUE_IDENTITY_TOKEN_BODY_BYTES),
        (
            "ReportTailscaleStatus",
            super::REPORT_TAILSCALE_STATUS_BODY_BYTES,
        ),
        (
            "RecordConfidentialAttestation",
            super::RECORD_CONFIDENTIAL_ATTESTATION_BODY_BYTES,
        ),
    ] {
        let oversized = format!(r#"{{"x":"{}"}}"#, "a".repeat(limit));
        assert_eq!(
            call(method, oversized).await.unwrap().status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "{method}"
        );
    }
}

#[tokio::test]
async fn the_listener_serves_http1_over_the_internal_tls_identity_only() {
    use codewire_server_core::bounded_http1::serve_bounded_http1_upgraded_until;
    let host = crate::worker_config::workspace_binding_tls_host("dev");
    let pki = codewire_tls::test_support::SyntheticPki::new(&host);
    let fixture = fixture(
        FakeCluster::valid(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve_bounded_http1_upgraded_until(
        app(workspace_binding_router(fixture.state.clone())),
        listener,
        super::LISTENER_LIMITS,
        super::WorkspaceBindingTls(pki.files.clone()),
        async {
            let _ = stopped.await;
        },
    ));
    let client = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .http1_only()
        .tls_built_in_root_certs(false)
        .add_root_certificate(
            reqwest::Certificate::from_pem(&std::fs::read(&pki.roots).unwrap()).unwrap(),
        )
        .resolve(&host, address)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    // Verified for the binding Service name; no bearer is refused by the
    // service itself, so the request crossed TLS and HTTP/1.1.
    let response = client
        .post(format!(
            "https://{host}:{}/codewire.internal.v1.WorkspaceBindingService/BindWorkspace",
            address.port()
        ))
        .header("content-type", "application/json")
        .body(r#"{"waitSeconds":0}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.version(), reqwest::Version::HTTP_11);

    // Plaintext HTTP gets no response.
    let mut plain = tokio::net::TcpStream::connect(address).await.unwrap();
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    plain
        .write_all(b"POST /codewire.internal.v1.WorkspaceBindingService/BindWorkspace HTTP/1.1\r\nhost: b\r\ncontent-length: 2\r\n\r\n{}")
        .await
        .unwrap();
    let mut received = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(6), plain.read_to_end(&mut received)).await;
    assert!(!String::from_utf8_lossy(&received).contains("HTTP/1.1"));

    let _ = stop.send(());
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

// ------------------------------------------------- Mesh enrollment (#3350)

#[tokio::test]
async fn an_environment_without_a_network_gets_no_mesh_and_no_enrollment() {
    let fixture = fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    let response = fixture.bind(0).await.unwrap();
    assert!(
        response
            .access
            .as_option()
            .unwrap()
            .mesh
            .as_option()
            .is_none()
    );
    assert_eq!(
        fixture
            .state
            .issue_mesh_enrollment(&valid_bearer(), Some(PEER))
            .await,
        Err(BindError::FailedPrecondition)
    );
    assert!(fixture.store.issued.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_platform_without_hosted_mesh_names_no_network_and_issues_nothing() {
    let fixture = fixture_with(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod).attached(),
        |state| {
            state.with_access(
                AccessSettings {
                    coordinator_url: COORDINATOR_URL.into(),
                    mesh_url: String::new(),
                },
                Arc::new(FakeAllocator::default()),
            )
        },
    );
    let response = fixture.bind(0).await.unwrap();
    assert!(
        response
            .access
            .as_option()
            .unwrap()
            .mesh
            .as_option()
            .is_none()
    );
    assert_eq!(
        fixture
            .state
            .issue_mesh_enrollment(&valid_bearer(), Some(PEER))
            .await,
        Err(BindError::FailedPrecondition)
    );
    assert!(fixture.store.issued.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_attached_environment_names_its_network_and_gets_one_use_codes_for_its_pod() {
    let fixture = fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod).attached(),
    );
    // The grant names the network, never a credential for it.
    let response = fixture.bind(0).await.unwrap();
    let mesh = response
        .access
        .as_option()
        .unwrap()
        .mesh
        .as_option()
        .expect("the attached network")
        .clone();
    assert_eq!(
        (
            mesh.mesh_url.as_str(),
            mesh.org_id.as_str(),
            mesh.network_id.as_str(),
            mesh.node_name.as_str()
        ),
        (MESH_URL, "org-alpha", "work", "app-1")
    );

    let first = fixture
        .state
        .issue_mesh_enrollment(&valid_bearer(), Some(PEER))
        .await
        .unwrap();
    let second = fixture
        .state
        .issue_mesh_enrollment(&valid_bearer(), Some(PEER))
        .await
        .unwrap();
    assert_ne!(first.enrollment_code, second.enrollment_code);
    assert!(crate::environment_mesh::well_formed_enrollment_code(
        &first.enrollment_code
    ));
    let lifetime = first.expires_at - unix_now() as i64;
    assert!((59..=60).contains(&lifetime), "{lifetime}");
    assert_eq!(first.attachment.as_option(), Some(&mesh));
    assert!(!format!("{first:?}").contains(&first.enrollment_code));
    // Only digests are stored, bound to the reviewed Pod and the
    // environment's current generation.
    let issued = fixture.store.issued.lock().unwrap().clone();
    assert_eq!(
        issued,
        vec![
            (
                ENVIRONMENT_ID.to_owned(),
                POD_UID.to_owned(),
                ENVIRONMENT_GENERATION,
                crate::environment_mesh::enrollment_code_sha256(&first.enrollment_code),
            ),
            (
                ENVIRONMENT_ID.to_owned(),
                POD_UID.to_owned(),
                ENVIRONMENT_GENERATION,
                crate::environment_mesh::enrollment_code_sha256(&second.enrollment_code),
            ),
        ]
    );
}

#[tokio::test]
async fn enrollment_fails_closed_for_another_workload_a_full_table_or_an_unknown_attachment() {
    let fixture = fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod).attached(),
    );
    assert_eq!(
        fixture
            .state
            .issue_mesh_enrollment(&valid_bearer(), Some(OTHER_PEER))
            .await,
        Err(BindError::PermissionDenied)
    );
    *fixture.store.issue_outcome.lock().unwrap() = MeshIssueOutcome::Exhausted;
    assert_eq!(
        fixture
            .state
            .issue_mesh_enrollment(&valid_bearer(), Some(PEER))
            .await,
        Err(BindError::ResourceExhausted)
    );
    assert!(fixture.store.issued.lock().unwrap().is_empty());

    // An unreadable attachment fails the grant rather than detaching the
    // daemon from its network.
    *fixture.store.mesh.lock().unwrap() = Err(BindingStoreUnavailable);
    assert_eq!(
        fixture
            .state
            .refresh_access(&valid_bearer(), Some(PEER))
            .await
            .map(|_| ()),
        Err(BindError::Unavailable)
    );
    assert_eq!(
        fixture
            .state
            .issue_mesh_enrollment(&valid_bearer(), Some(PEER))
            .await,
        Err(BindError::Unavailable)
    );
    // A released binding gets nothing.
    let unbound = self::fixture(
        FakeCluster::valid(),
        FakeStore::returning(vec![Ok(None)]).attached(),
    );
    assert_eq!(
        unbound
            .state
            .issue_mesh_enrollment(&valid_bearer(), Some(PEER))
            .await,
        Err(BindError::NotFound)
    );
}

#[tokio::test]
async fn reports_are_recorded_for_the_bound_pod_only() {
    use codewire_proto::codewire::internal::v1::MeshAttachmentReport as Report;

    let fixture = fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod).attached(),
    );
    let state = &fixture.state;
    // An unknown report is refused, after authentication like every request.
    assert_eq!(
        state
            .report_mesh_attachment(&valid_bearer(), Some(PEER), Report::Unspecified)
            .await,
        Err(BindError::InvalidArgument)
    );
    assert_eq!(fixture.reviews(), 1);
    assert!(fixture.store.reports.lock().unwrap().is_empty());
    for report in [Report::NotAMember, Report::Attached, Report::Revoked] {
        state
            .report_mesh_attachment(&valid_bearer(), Some(PEER), report)
            .await
            .unwrap();
    }
    assert_eq!(
        state
            .report_mesh_attachment(&valid_bearer(), Some(OTHER_PEER), Report::Attached)
            .await,
        Err(BindError::PermissionDenied)
    );
    let reports: Vec<_> = fixture
        .store
        .reports
        .lock()
        .unwrap()
        .iter()
        .map(|(environment, pod, report)| {
            assert_eq!(
                (environment.as_str(), pod.as_str()),
                (ENVIRONMENT_ID, POD_UID)
            );
            *report
        })
        .collect();
    assert_eq!(
        reports,
        vec![
            MeshAttachmentReport::Failed("not_a_member"),
            MeshAttachmentReport::Attached,
            MeshAttachmentReport::Revoked,
        ]
    );

    // An environment that joins no network has nothing to report.
    let detached = self::fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    assert_eq!(
        detached
            .state
            .report_mesh_attachment(&valid_bearer(), Some(PEER), Report::Attached)
            .await,
        Err(BindError::FailedPrecondition)
    );
}

/// A wake report (#5529) clears the bound environment's suspended mark, and
/// only the bound Pod's: another address, or no credential, clears nothing.
#[tokio::test]
async fn a_wake_report_clears_only_the_bound_environments_mark() {
    let fixture = fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    let state = &fixture.state;
    assert_eq!(
        state.report_wake(&valid_bearer(), Some(OTHER_PEER)).await,
        Err(BindError::PermissionDenied)
    );
    assert_eq!(
        state.report_wake(&HeaderMap::new(), Some(PEER)).await,
        Err(BindError::Unauthenticated)
    );
    assert!(fixture.store.woken.lock().unwrap().is_empty());
    state
        .report_wake(&valid_bearer(), Some(PEER))
        .await
        .unwrap();
    assert_eq!(*fixture.store.woken.lock().unwrap(), [ENVIRONMENT_ID]);
}

/// #3628 PR 5b, design §4 (cw-confidential's C2): each gate refuses before
/// the reads it guards. Garbage reaches nothing; another namespace or a
/// non-canonical Pod UID is refused after the review and before any Pod
/// read; a missing Pod is `NotFound`, apart from a Pod that may not bind.
#[tokio::test]
async fn each_gate_refuses_before_the_reads_it_guards() {
    let garbage = fixture(
        FakeCluster::valid(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    assert_eq!(
        garbage
            .state
            .bind(&bearer("opaque-codewire-oauth-bearer"), Some(PEER), 0, None)
            .await,
        Err(BindError::Unauthenticated)
    );
    assert_eq!(garbage.cluster.served(), [0, 0, 0, 0, 0]);

    let elsewhere = fixture(
        FakeCluster::new(
            review(
                "other-sandboxes",
                SANDBOX_SERVICE_ACCOUNT,
                WORKSPACE_BINDING_TOKEN_AUDIENCE,
            ),
            vec![Some(workspace_pod())],
            vec![Some(sandbox())],
        ),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    assert_eq!(elsewhere.bind(0).await, Err(BindError::PermissionDenied));
    assert_eq!(elsewhere.cluster.served(), [1, 0, 0, 0, 0]);

    let mut uppercase = valid_review();
    uppercase
        .user
        .as_mut()
        .unwrap()
        .extra
        .as_mut()
        .unwrap()
        .insert(
            "authentication.kubernetes.io/pod-uid".into(),
            vec![POD_UID.to_uppercase()],
        );
    let noncanonical = fixture(
        FakeCluster::new(
            uppercase,
            vec![Some(workspace_pod())],
            vec![Some(sandbox())],
        ),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    assert!(noncanonical.bind(0).await.is_err());
    assert_eq!(noncanonical.cluster.served(), [1, 0, 0, 0, 0]);

    let missing = fixture(
        FakeCluster::new(valid_review(), vec![None], vec![Some(sandbox())]),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    assert_eq!(missing.bind(0).await, Err(BindError::NotFound));
    assert_eq!(missing.cluster.served(), [1, 1, 0, 0, 0]);

    let mut terminating = workspace_pod();
    terminating.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::now()));
    let unbindable = fixture(
        FakeCluster::new(
            valid_review(),
            vec![Some(terminating)],
            vec![Some(sandbox())],
        ),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    assert_eq!(unbindable.bind(0).await, Err(BindError::PermissionDenied));
    assert_eq!(unbindable.cluster.served(), [1, 1, 0, 0, 0]);
}

/// #3628 PR 5b: each method makes exactly the reads it made before the
/// driver. Every one reviews once and reads the Pod once; `BindWorkspace`
/// reads the Pod again after its wait, then the Sandbox, and the grant reads
/// the Node and the direct-UDP Service; a bound-only method reads the Sandbox.
#[tokio::test]
async fn each_method_makes_the_reads_it_made_before() {
    let bind = fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    assert!(bind.bind(0).await.is_ok());
    assert_eq!(bind.cluster.served(), [1, 2, 1, 1, 1]);

    let refresh = fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    assert!(
        refresh
            .state
            .refresh_access(&valid_bearer(), Some(PEER))
            .await
            .is_ok()
    );
    assert_eq!(refresh.cluster.served(), [1, 1, 1, 1, 1]);

    let host_key = fixture(
        FakeCluster::placed(),
        FakeStore::bound(WorkspaceCredentialScope::Pod),
    );
    assert!(
        host_key
            .state
            .record_host_key(&valid_bearer(), Some(PEER), HOST_KEY, None)
            .await
            .is_ok()
    );
    assert_eq!(host_key.cluster.served(), [1, 1, 1, 0, 0]);
    assert!(
        [&bind, &refresh, &host_key].iter().all(|fixture| fixture
            .cluster
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|(method, path)| method == "GET" || path.ends_with("/tokenreviews"))),
        "a review is the only write"
    );
}

/// #6790: a `BindWorkspace` carrying a pre-generated SSH host public key
/// records it in the same RPC (`host_key_recorded = true`) and wakes
/// `HostKeyNotifications`, rejects malformed keys before TokenReview, and
/// leaves `host_key_recorded = false` on write-once conflict or when a
/// `standard` Pod omits its passed guest self-check.
#[tokio::test]
async fn bind_workspace_records_valid_host_key_inline_and_enforces_invariants() {
    use super::service::BindHostKey;
    use super::store::HostKeyNotifications;

    let store = FakeStore::bound(WorkspaceCredentialScope::Pod);
    let host_key_notifications = Arc::new(HostKeyNotifications::default());
    let wait_notify = host_key_notifications.subscribe(ENVIRONMENT_ID);
    let f = fixture_with(FakeCluster::placed(), store.clone(), |state| {
        state.with_host_key_notifications(host_key_notifications.clone())
    });

    // Malformed key is refused with InvalidArgument before any K8s call.
    let invalid = f
        .state
        .bind(
            &valid_bearer(),
            Some(PEER),
            0,
            Some(BindHostKey {
                public_key: "not-a-host-key",
                self_check: None,
            }),
        )
        .await;
    assert_eq!(invalid, Err(BindError::InvalidArgument));
    assert_eq!(f.cluster.served(), [0, 0, 0, 0, 0]);

    // Valid key records inline, returns host_key_recorded = true, and notifies.
    let response = f
        .state
        .bind(
            &valid_bearer(),
            Some(PEER),
            0,
            Some(BindHostKey {
                public_key: HOST_KEY,
                self_check: None,
            }),
        )
        .await
        .expect("bind with valid inline host key succeeds");
    assert!(response.host_key_recorded);
    tokio::time::timeout(Duration::from_millis(100), wait_notify.notified())
        .await
        .expect("HostKeyNotifications woke on inline bind host key");

    // A conflicting key on rebind is not overwritten (write-once invariant).
    let conflict = f
        .state
        .bind(
            &valid_bearer(),
            Some(PEER),
            0,
            Some(BindHostKey {
                public_key: OTHER_HOST_KEY,
                self_check: None,
            }),
        )
        .await
        .expect("rebind with conflicting inline key still answers bind");
    assert!(!conflict.host_key_recorded);
    assert_eq!(
        store
            .host_keys
            .lock()
            .unwrap()
            .get(&(ENVIRONMENT_ID.into(), ENVIRONMENT_GENERATION))
            .map(|(k, _)| k.as_str()),
        Some(HOST_KEY),
    );

    // A `standard` Pod without a passed guest self-check must not record inline.
    let mut standard_pod = workspace_pod();
    standard_pod.spec.as_mut().unwrap().runtime_class_name = Some("standard".into());
    let standard_store = FakeStore::bound(WorkspaceCredentialScope::Pod);
    let standard = fixture(
        FakeCluster::new(
            valid_review(),
            vec![Some(standard_pod)],
            vec![Some(sandbox())],
        ),
        standard_store.clone(),
    );
    let unverified = standard
        .state
        .bind(
            &valid_bearer(),
            Some(PEER),
            0,
            Some(BindHostKey {
                public_key: HOST_KEY,
                self_check: None,
            }),
        )
        .await
        .expect("standard bind without self-check succeeds but defers host key");
    assert!(!unverified.host_key_recorded);
    assert!(standard_store.host_keys.lock().unwrap().is_empty());
}

/// Parallel §4.6 live Pod + Sandbox re-read must still refuse and record no
/// host key when the controlling Sandbox was replaced or deleted during the
/// bind wait (#2034).
#[tokio::test]
async fn bind_workspace_parallel_section_4_6_refuses_missing_or_replaced_sandbox() {
    use super::service::BindHostKey;

    let store = FakeStore::bound(WorkspaceCredentialScope::Pod);
    let missing = fixture(
        FakeCluster::new(
            valid_review(),
            vec![Some(workspace_pod()), Some(workspace_pod())],
            vec![None],
        ),
        store.clone(),
    );
    let err = missing
        .state
        .bind(
            &valid_bearer(),
            Some(PEER),
            0,
            Some(BindHostKey {
                public_key: HOST_KEY,
                self_check: None,
            }),
        )
        .await
        .expect_err("deleted Sandbox must be refused");
    assert_eq!(err, BindError::PermissionDenied);
    assert!(store.host_keys.lock().unwrap().is_empty());

    let mut foreign_sandbox = sandbox();
    foreign_sandbox["metadata"]["uid"] = serde_json::json!(OTHER_POD_UID);
    let replaced = fixture(
        FakeCluster::new(
            valid_review(),
            vec![Some(workspace_pod()), Some(workspace_pod())],
            vec![Some(foreign_sandbox)],
        ),
        store.clone(),
    );
    let err = replaced
        .state
        .bind(
            &valid_bearer(),
            Some(PEER),
            0,
            Some(BindHostKey {
                public_key: HOST_KEY,
                self_check: None,
            }),
        )
        .await
        .expect_err("replaced Sandbox UID must be refused");
    assert_eq!(err, BindError::PermissionDenied);
    assert!(store.host_keys.lock().unwrap().is_empty());
}

/// Regression test (#7140): `BindWorkspace` must finish `access_grant` and
/// release its per-Pod slot BEFORE notifying `host_key_notifications`.
/// Otherwise `prove_access_fast` dials `:2222` and wakes `HostTailnetGuard`
/// while the guest's bind still holds `pod_slot`, causing 429
/// `ResourceExhausted`.
#[tokio::test]
async fn bind_workspace_releases_pod_slot_before_notifying_host_key_recorded() {
    use super::HostKeyNotifications;
    use super::limits::RequestLimits;
    use super::service::BindHostKey;
    use crate::runtime::kubernetes::KubernetesDriver;

    let cluster = FakeCluster::new(
        valid_review(),
        vec![Some(workspace_pod())],
        vec![Some(sandbox())],
    );
    *cluster.service.lock().unwrap() = Some(direct_udp_service());
    *cluster.service_delay.lock().unwrap() = Duration::from_millis(60);

    let store = FakeStore::bound(WorkspaceCredentialScope::Pod);
    let host_keys = Arc::new(HostKeyNotifications::default());
    let state = Arc::new(
        WorkspaceBindingState::new(
            Some(KubernetesDriver::shared(
                cluster.client(),
                Default::default(),
            )),
            store,
            Arc::new(BindingNotifications::default()),
            NAMESPACE,
            SECRET,
        )
        .with_limits(RequestLimits::with_pod_slot_config(
            Duration::from_millis(10),
            16,
        ))
        .with_host_key_notifications(Arc::clone(&host_keys)),
    );

    let notified = host_keys.subscribe(ENVIRONMENT_ID);
    let started = tokio::time::Instant::now();
    let tailnet_state = Arc::clone(&state);
    let host_tailnet_bind = tokio::spawn(async move {
        notified.notified().await;
        let woken_after = started.elapsed();
        let response = tailnet_state
            .bind(&valid_bearer(), Some(PEER), 0, None)
            .await;
        (woken_after, response)
    });

    let guest_response = state
        .bind(
            &valid_bearer(),
            Some(PEER),
            0,
            Some(BindHostKey {
                public_key: HOST_KEY,
                self_check: None,
            }),
        )
        .await
        .expect("guest bind must succeed");
    assert!(guest_response.host_key_recorded);

    let (woken_after, tailnet_result) = host_tailnet_bind.await.unwrap();
    assert!(
        woken_after >= Duration::from_millis(55),
        "host_key_recorded must not wake prove_access_fast/HostTailnetGuard before slow access_grant completes (woke after {woken_after:?})"
    );
    let tailnet_response = tailnet_result
        .expect("HostTailnetGuard bind triggered by host_key_recorded must not hit pod_slot 429");
    assert_eq!(tailnet_response.environment_id, ENVIRONMENT_ID);
}

#[tokio::test]
async fn bind_records_daemon_restarted_only_on_rebind_with_flag() {
    // 1. Initial bind (`interception: None`) never records `daemon_restarted`,
    //    even if the flag were set.
    let first_store = FakeStore::bound(WorkspaceCredentialScope::Pod);
    let first = fixture(FakeCluster::valid(), first_store.clone());
    first
        .state
        .bind_with_restart(&valid_bearer(), Some(PEER), 0, None, false)
        .await
        .expect("initial bind succeeds");
    assert!(first_store.daemon_restarted.lock().unwrap().is_empty());

    let spoofed_first_store = FakeStore::bound(WorkspaceCredentialScope::Pod);
    let spoofed_first = fixture(FakeCluster::valid(), spoofed_first_store.clone());
    spoofed_first
        .state
        .bind_with_restart(&valid_bearer(), Some(PEER), 0, None, true)
        .await
        .expect("first bind with flag still succeeds");
    assert!(
        spoofed_first_store
            .daemon_restarted
            .lock()
            .unwrap()
            .is_empty(),
        "initial bind must never record daemon_restarted"
    );

    // 2. Rebind (`interception: Some(_)`) with `daemon_restarted = false`
    //    (e.g. pod-runtime's fetch_bound_access) must not record a restart.
    let mut already_bound = binding(WorkspaceCredentialScope::Pod);
    already_bound.interception = Some(false);
    let rebind_store = FakeStore::returning(vec![Ok(Some(already_bound.clone()))]);
    let rebind = fixture(FakeCluster::valid(), rebind_store.clone());
    rebind
        .state
        .bind_with_restart(&valid_bearer(), Some(PEER), 0, None, false)
        .await
        .expect("rebind without flag succeeds");
    assert!(rebind_store.daemon_restarted.lock().unwrap().is_empty());

    // 3. Rebind with `daemon_restarted = true` records the restart.
    rebind
        .state
        .bind_with_restart(&valid_bearer(), Some(PEER), 0, None, true)
        .await
        .expect("rebind with daemon_restarted succeeds");
    assert_eq!(
        *rebind_store.daemon_restarted.lock().unwrap(),
        vec![ENVIRONMENT_ID.to_owned()]
    );

    // 4. A store failure while recording the restart must not fail the bind.
    rebind_store
        .fail_daemon_restarted
        .store(true, Ordering::SeqCst);
    rebind
        .state
        .bind_with_restart(&valid_bearer(), Some(PEER), 0, None, true)
        .await
        .expect("bind must still succeed when recording daemon_restarted fails");
}

#[cfg(unix)]
#[tokio::test]
async fn custom_supervisor_daemon_kill_records_daemon_restarted() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Stdio;

    let first = binding(WorkspaceCredentialScope::Pod);
    let mut rebound = first.clone();
    rebound.interception = Some(false);
    // First bind reads `live_binding` twice (wait + §4.6 confirm); the
    // restarted daemon's rebind sees the stored interception decision.
    let store = FakeStore::returning(vec![
        Ok(Some(first.clone())),
        Ok(Some(first)),
        Ok(Some(rebound)),
    ]);
    let fixture = fixture(FakeCluster::valid(), store.clone());
    let router =
        app(workspace_binding_router(fixture.state.clone())).layer(axum::middleware::from_fn(
            |mut req: axum::http::Request<Body>, next: axum::middleware::Next| async move {
                req.extensions_mut()
                    .insert(PeerAddr(std::net::SocketAddr::new(PEER, 40_000)));
                next.run(req).await
            },
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("daemon-state");
    let count_file = dir.path().join("count");
    let pid_file = dir.path().join("daemon.pid");
    let bound_count_file = dir.path().join("bound_count");
    let daemon_err_file = dir.path().join("daemon.err");
    let workload_alive = dir.path().join("workload.alive");
    let daemon_script = dir.path().join("fake-daemon.sh");
    let workload_script = dir.path().join("fake-workload.sh");
    let token = token_expiring_at(unix_now() + 600);

    // Mirror HostedStatePaths::has_installed_binding(): if the credential file
    // already exists in the Pod's state directory, send daemonRestarted=true
    // on BindWorkspace; then install the credential and sleep until killed.
    std::fs::write(
        &daemon_script,
        format!(
            "#!/bin/sh\n\
             set -eu\n\
             mkdir -p '{state_dir}'\n\
             n=0\n\
             if [ -f '{count}' ]; then n=$(cat '{count}'); fi\n\
             n=$((n + 1))\n\
             printf '%s' \"$n\" > '{count}'\n\
             printf '%s' \"$$\" > '{pid}'\n\
             restarted=false\n\
             if [ -f '{state_dir}/credential' ]; then\n\
               restarted=true\n\
             fi\n\
             python3 -c '\n\
import urllib.request, json, sys\n\
req = urllib.request.Request(\n\
    \"http://{addr}/codewire.internal.v1.WorkspaceBindingService/BindWorkspace\",\n\
    data=json.dumps({{\"waitSeconds\": 0, \"daemonRestarted\": sys.argv[1] == \"true\"}}).encode(),\n\
    headers={{\"Content-Type\": \"application/json\", \"Authorization\": \"Bearer {token}\"}},\n\
    method=\"POST\",\n\
)\n\
with urllib.request.urlopen(req, timeout=10) as resp: assert resp.status == 200, resp.status\n\
' \"$restarted\"\n\
             printf 'synthetic-credential' > '{state_dir}/credential'\n\
             printf '%s' \"$n\" > '{bound_count}'\n\
             trap 'exit 0' TERM INT\n\
             while true; do sleep 0.2; done\n",
            state_dir = state_dir.display(),
            count = count_file.display(),
            pid = pid_file.display(),
            bound_count = bound_count_file.display(),
        ),
    )
    .unwrap();
    std::fs::write(
        &workload_script,
        format!(
            "#!/bin/sh\n\
             printf 'alive' > '{workload_alive}'\n\
             trap 'exit 0' TERM INT\n\
             while true; do sleep 0.2; done\n",
            workload_alive = workload_alive.display(),
        ),
    )
    .unwrap();
    for path in [&daemon_script, &workload_script] {
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    let command = crate::sandbox::template::custom_workspace_supervisor_command(
        "",
        "",
        &format!(
            "sh {} 2>>{}",
            daemon_script.display(),
            daemon_err_file.display()
        ),
        &format!("sh {}", workload_script.display()),
    );
    let mut supervisor = tokio::process::Command::new("sh")
        .arg("-c")
        .arg(command)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let wait_file = |path: std::path::PathBuf, expected: &'static str| {
        let daemon_err_file = daemon_err_file.clone();
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            while tokio::time::Instant::now() < deadline {
                if std::fs::read_to_string(&path)
                    .ok()
                    .is_some_and(|v| v.trim() == expected)
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let err_log = std::fs::read_to_string(&daemon_err_file).unwrap_or_default();
            panic!(
                "timed out waiting for {} to equal {expected}; daemon stderr:\n{err_log}",
                path.display()
            );
        }
    };

    wait_file(bound_count_file.clone(), "1").await;
    wait_file(workload_alive.clone(), "alive").await;
    assert!(
        store.daemon_restarted.lock().unwrap().is_empty(),
        "initial daemon start under custom supervisor must not record daemon_restarted"
    );

    // Kill the daemon in place; the supervisor restarts it while the workload stays up.
    let first_daemon_pid = std::fs::read_to_string(&pid_file).unwrap();
    assert!(
        tokio::process::Command::new("kill")
            .args(["-KILL", first_daemon_pid.trim()])
            .status()
            .await
            .unwrap()
            .success()
    );

    wait_file(bound_count_file.clone(), "2").await;
    assert_eq!(
        *store.daemon_restarted.lock().unwrap(),
        vec![ENVIRONMENT_ID.to_owned()],
        "killing the daemon under the custom supervisor must record daemon_restarted"
    );

    let supervisor_pid = supervisor.id().unwrap().to_string();
    let _ = tokio::process::Command::new("kill")
        .args(["-TERM", &supervisor_pid])
        .status()
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(15), supervisor.wait()).await;
    server.abort();
}

#[path = "authorize_tests.rs"]
mod authorize_tests;
#[path = "self_check_tests.rs"]
mod self_check_tests;
#[path = "vm_state_tests.rs"]
mod vm_state_tests;
