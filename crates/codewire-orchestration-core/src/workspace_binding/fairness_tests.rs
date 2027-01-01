//! Fairness of the 8087 request limits for two workspace Pods on one node
//! (B1 review L6). Each Pod has its own Pod IP, so one Pod's flood or
//! long-poll never spends the other's peer bucket, per-Pod slot or wait. A
//! CNI that masquerades Pods behind the node IP is unsupported: every method
//! requires the TCP peer to be the bound Pod's own address (daemon-hosted
//! access S1), so such calls fail closed. Both behaviours are pinned here.

use std::collections::HashMap;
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
use k8s_openapi::api::authentication::v1::{TokenReview, TokenReviewStatus, UserInfo};
use serde_json::{Value, json};
use tower::service_fn;

use super::service::{BindError, WorkspaceBindingState};
use super::store::{BindingNotifications, BindingStore, BindingStoreUnavailable, LiveBinding};
use crate::environment_auth::WorkspaceCredentialScope;

const NAMESPACE: &str = "sandboxes";
const SECRET: &str = "synthetic-session-secret";
/// Two Pods scheduled on one node, each with its own Pod IP.
const POD_IP_A: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 244, 3, 11));
const POD_IP_B: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 244, 3, 12));
/// The node IP a masquerading CNI would present for both.
const NODE_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 3));

struct WorkspacePod {
    name: &'static str,
    ip: IpAddr,
    uid: &'static str,
    sandbox: &'static str,
    sandbox_uid: &'static str,
    claim_uid: &'static str,
    environment: &'static str,
}

const POD_A: WorkspacePod = WorkspacePod {
    name: "sandbox-a",
    ip: POD_IP_A,
    uid: "7e7b20f6-0bd2-4f11-8b16-9c239851eb52",
    sandbox: "sandbox-a",
    sandbox_uid: "5a4db0c5-6d1e-4b0f-9b3c-2f0e7c1d9a11",
    claim_uid: "c0ffee00-1d2e-4f3a-8b4c-5d6e7f8a9b0c",
    environment: "550e8400-e29b-41d4-a716-446655440000",
};

const POD_B: WorkspacePod = WorkspacePod {
    name: "sandbox-b",
    ip: POD_IP_B,
    uid: "a1560db3-8899-40c9-b521-500f223b04fb",
    sandbox: "sandbox-b",
    sandbox_uid: "3f2b1c0d-1111-4a2b-8c3d-4e5f6a7b8c9d",
    claim_uid: "9d8c7b6a-2222-4f5e-8d4c-3b2a1f0e9d8c",
    environment: "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
};

fn token(pod: &WorkspacePod) -> String {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#),
        URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp},"sub":"{}"}}"#, pod.name)),
        URL_SAFE_NO_PAD.encode(b"synthetic-signature")
    )
}

fn bearer(pod: &WorkspacePod) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", token(pod))).unwrap(),
    );
    headers
}

fn json_response(status: StatusCode, body: Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

/// TokenReview answers for whichever Pod's token was presented; Pods and
/// Sandboxes are served by name.
static PODS: [WorkspacePod; 2] = [POD_A, POD_B];

fn cluster(reviews: Arc<AtomicUsize>) -> kube::Client {
    let pods: &'static [WorkspacePod] = &PODS;
    let service = service_fn(move |request: Request<kube::client::Body>| {
        let reviews = reviews.clone();
        async move {
            let path = request.uri().path().to_owned();
            let method = request.method().clone();
            let body = axum::body::to_bytes(Body::new(request.into_body()), 64 * 1024)
                .await
                .unwrap();
            let response = if method == "POST" && path.ends_with("/tokenreviews") {
                reviews.fetch_add(1, Ordering::SeqCst);
                let review: TokenReview = serde_json::from_slice(&body).unwrap();
                let presented = review.spec.token;
                let pod = pods
                    .iter()
                    .find(|pod| token_subject(&presented) == Some(pod.name))
                    .expect("a known Pod's token");
                json_response(
                    StatusCode::CREATED,
                    serde_json::to_value(TokenReview {
                        status: Some(TokenReviewStatus {
                            authenticated: Some(true),
                            audiences: Some(vec![WORKSPACE_BINDING_TOKEN_AUDIENCE.into()]),
                            user: Some(UserInfo {
                                username: Some(format!(
                                    "system:serviceaccount:{NAMESPACE}:{SANDBOX_SERVICE_ACCOUNT}"
                                )),
                                extra: Some(std::collections::BTreeMap::from([
                                    (
                                        "authentication.kubernetes.io/pod-name".into(),
                                        vec![pod.name.into()],
                                    ),
                                    (
                                        "authentication.kubernetes.io/pod-uid".into(),
                                        vec![pod.uid.into()],
                                    ),
                                ])),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }),
                        ..Default::default()
                    })
                    .unwrap(),
                )
            } else if let Some(pod) = pods
                .iter()
                .find(|pod| path == format!("/api/v1/namespaces/{NAMESPACE}/pods/{}", pod.name))
            {
                json_response(
                    StatusCode::OK,
                    json!({
                        "apiVersion": "v1", "kind": "Pod",
                        "metadata": {"name": pod.name, "namespace": NAMESPACE, "uid": pod.uid,
                            "labels": {"codewire.sh/type": "workspace",
                                "codewire.sh/environment-id": pod.environment},
                            "ownerReferences": [{"apiVersion": "agents.x-k8s.io/v1beta1",
                                "kind": "Sandbox", "name": pod.sandbox, "uid": pod.sandbox_uid,
                                "controller": true}]},
                        "spec": {"serviceAccountName": SANDBOX_SERVICE_ACCOUNT, "containers": []},
                        "status": {"phase": "Running", "podIP": pod.ip.to_string()},
                    }),
                )
            } else if let Some(pod) = pods.iter().find(|pod| {
                path == format!(
                    "/apis/agents.x-k8s.io/v1beta1/namespaces/{NAMESPACE}/sandboxes/{}",
                    pod.sandbox
                )
            }) {
                json_response(
                    StatusCode::OK,
                    json!({
                        "apiVersion": "agents.x-k8s.io/v1beta1", "kind": "Sandbox",
                        "metadata": {"name": pod.sandbox, "namespace": NAMESPACE,
                            "uid": pod.sandbox_uid,
                            "ownerReferences": [{"apiVersion": "extensions.agents.x-k8s.io/v1beta1",
                                "kind": "SandboxClaim", "name": "claim", "uid": pod.claim_uid,
                                "controller": true}]},
                    }),
                )
            } else if path.starts_with(&format!("/api/v1/namespaces/{NAMESPACE}/services/")) {
                // No direct-UDP LoadBalancer is provisioned.
                json_response(
                    StatusCode::NOT_FOUND,
                    json!({"apiVersion": "v1", "kind": "Status", "status": "Failure",
                        "reason": "NotFound", "code": 404}),
                )
            } else {
                panic!("unexpected Kubernetes request {method} {path}");
            };
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    kube::Client::new(service, NAMESPACE)
}

fn token_subject(token: &str) -> Option<&'static str> {
    let payload = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    let payload: Value = serde_json::from_slice(&payload).ok()?;
    let subject = payload.get("sub")?.as_str()?;
    [POD_A.name, POD_B.name]
        .into_iter()
        .find(|name| *name == subject)
}

/// Only Pod B is bound; Pod A waits for its binding.
#[derive(Default)]
struct TwoPodStore {
    bound: Mutex<HashMap<&'static str, LiveBinding>>,
    queries: AtomicUsize,
}

impl TwoPodStore {
    fn bind(&self, pod: &WorkspacePod) {
        self.bound.lock().unwrap().insert(
            pod.uid,
            LiveBinding {
                environment_id: pod.environment.into(),
                pod_uid: pod.uid.into(),
                namespace: NAMESPACE.into(),
                pod_name: pod.name.into(),
                claim_uid: pod.claim_uid.into(),
                sandbox_uid: pod.sandbox_uid.into(),
                operation_generation: 3,
                projection_selection_sha256: None,
                managed_credential_clients: String::new(),
                credential_scope: WorkspaceCredentialScope::Pod,
                environment_generation: 3,
                isolation_tier: "standard".into(),
                working_directory: String::new(),
                defaults: None,
                interception: Some(false),
                bound_hosts: Vec::new(),
                has_access_profile_binding: true,
                has_network_policy_assignment: true,
                has_lockdown_refusal: true,
            },
        );
    }
}

#[async_trait]
impl BindingStore for TwoPodStore {
    async fn live_binding(
        &self,
        pod_uid: &str,
        _namespace: &str,
        _pod_name: &str,
    ) -> Result<Option<LiveBinding>, BindingStoreUnavailable> {
        self.queries.fetch_add(1, Ordering::SeqCst);
        Ok(self.bound.lock().unwrap().get(pod_uid).cloned())
    }

    async fn record_interception(
        &self,
        _pod_uid: &str,
        decided: bool,
        _bound_secrets: &[codewire_access::FirstBindSecret],
    ) -> Result<bool, BindingStoreUnavailable> {
        Ok(decided)
    }

    /// Neither binding's selection holds a bound secret.
    async fn first_bind_secrets(
        &self,
        _binding: &LiveBinding,
    ) -> Result<Vec<codewire_access::FirstBindSecret>, BindingStoreUnavailable> {
        Ok(Vec::new())
    }

    async fn record_trust(
        &self,
        _pod_uid: &str,
        ca_given: bool,
    ) -> Result<bool, BindingStoreUnavailable> {
        Ok(ca_given)
    }
}

fn state(store: Arc<TwoPodStore>, reviews: Arc<AtomicUsize>) -> Arc<WorkspaceBindingState> {
    Arc::new(
        WorkspaceBindingState::new(
            Some(crate::runtime::kubernetes::KubernetesDriver::shared(
                cluster(reviews),
                Default::default(),
            )),
            store,
            Arc::new(BindingNotifications::default()),
            NAMESPACE,
            SECRET,
        )
        .with_timing(Duration::from_secs(2), Duration::from_millis(50)),
    )
}

/// Distinct Pod IPs on one node: Pod A's long-poll and Pod A's flood leave
/// Pod B's bucket, slot and wait untouched, and B binds at once. The clock
/// is paused, so the peer buckets refill only when the test waits, never
/// because a loaded runner is slow (#4323).
#[tokio::test(start_paused = true)]
async fn two_pods_on_one_node_do_not_starve_each_other() {
    let store = Arc::new(TwoPodStore::default());
    store.bind(&POD_B);
    let reviews = Arc::new(AtomicUsize::new(0));
    let state = state(store.clone(), reviews.clone());

    // A long-polls for a binding that is not recorded yet.
    let waiting = {
        let state = state.clone();
        tokio::spawn(async move { state.bind(&bearer(&POD_A), Some(POD_IP_A), 20, None).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    // While waiting, A floods concurrently: the 4 remaining burst tokens are
    // consumed at once and wait on A's per-Pod slot, so the 5th is refused by
    // A's empty peer bucket before any TokenReview, and the 4 queued requests
    // time out on the per-Pod slot with ResourceExhausted.
    let mut flood = Vec::new();
    for _ in 0..4 {
        let state = state.clone();
        flood.push(tokio::spawn(async move {
            state.bind(&bearer(&POD_A), Some(POD_IP_A), 0, None).await
        }));
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
    let reviewed = reviews.load(Ordering::SeqCst);
    assert_eq!(
        state.bind(&bearer(&POD_A), Some(POD_IP_A), 0, None).await,
        Err(BindError::ResourceExhausted)
    );
    assert_eq!(
        reviews.load(Ordering::SeqCst),
        reviewed,
        "a flood spent a review"
    );
    for req in flood {
        assert_eq!(req.await.unwrap(), Err(BindError::ResourceExhausted));
    }

    // B, on the same node, binds promptly and is unaffected.
    let started = tokio::time::Instant::now();
    let response = state
        .bind(&bearer(&POD_B), Some(POD_IP_B), 20, None)
        .await
        .unwrap();
    assert_eq!(response.pod_uid, POD_B.uid);
    assert!(started.elapsed() < Duration::from_secs(2));

    // A's long-poll ends with not_found after its own wait, as the daemon
    // expects, and its next call can bind once recorded.
    assert_eq!(waiting.await.unwrap(), Err(BindError::NotFound));
    store.bind(&POD_A);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        state
            .bind(&bearer(&POD_A), Some(POD_IP_A), 20, None)
            .await
            .unwrap()
            .pod_uid,
        POD_A.uid
    );
}

/// Behind a masquerading node IP neither Pod is served: the peer is not
/// the reviewed Pod's address (S1). The refusal comes before any binding
/// lookup or wait, so it holds no Pod's slot.
#[tokio::test]
async fn behind_a_masquerading_node_ip_no_pod_is_served() {
    let store = Arc::new(TwoPodStore::default());
    store.bind(&POD_A);
    store.bind(&POD_B);
    let reviews = Arc::new(AtomicUsize::new(0));
    let state = state(store.clone(), reviews.clone());
    for pod in [&POD_A, &POD_B] {
        assert_eq!(
            state.bind(&bearer(pod), Some(NODE_IP), 20, None).await,
            Err(BindError::PermissionDenied)
        );
    }
    assert_eq!(reviews.load(Ordering::SeqCst), 2);
    assert_eq!(store.queries.load(Ordering::SeqCst), 0);
    // Each Pod still binds from its own address.
    for pod in [&POD_A, &POD_B] {
        assert_eq!(
            state
                .bind(&bearer(pod), Some(pod.ip), 0, None)
                .await
                .unwrap()
                .pod_uid,
            pod.uid
        );
    }
}

/// Shared `cw-metal-worker` Pod IP presented by all Metal V2 VMs on one node.
const METAL_WORKER_IP: Ipv4Addr = Ipv4Addr::new(10, 244, 9, 50);
const METAL_ATTACKER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 244, 9, 99));
const METAL_TEST_AUTH_TOKEN: &str = "synthetic-metal-worker-token";

#[derive(Default)]
struct MetalStore {
    bound: Mutex<HashMap<String, LiveBinding>>,
}

impl MetalStore {
    fn insert(&self, pod_uid: &str, vm_id: &str, env_id: &str) {
        self.bound.lock().unwrap().insert(
            pod_uid.to_owned(),
            LiveBinding {
                environment_id: env_id.to_owned(),
                pod_uid: pod_uid.to_owned(),
                namespace: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned(),
                pod_name: vm_id.to_owned(),
                claim_uid: pod_uid.to_owned(),
                sandbox_uid: pod_uid.to_owned(),
                operation_generation: 1,
                projection_selection_sha256: None,
                managed_credential_clients: String::new(),
                credential_scope: WorkspaceCredentialScope::Pod,
                environment_generation: 1,
                isolation_tier: "standard".to_owned(),
                working_directory: String::new(),
                defaults: None,
                interception: Some(false),
                bound_hosts: Vec::new(),
                has_access_profile_binding: true,
                has_network_policy_assignment: true,
                has_lockdown_refusal: true,
            },
        );
    }
}

#[async_trait]
impl BindingStore for MetalStore {
    async fn live_binding(
        &self,
        pod_uid: &str,
        _namespace: &str,
        _pod_name: &str,
    ) -> Result<Option<LiveBinding>, BindingStoreUnavailable> {
        Ok(self.bound.lock().unwrap().get(pod_uid).cloned())
    }

    async fn record_interception(
        &self,
        _pod_uid: &str,
        decided: bool,
        _bound_secrets: &[codewire_access::FirstBindSecret],
    ) -> Result<bool, BindingStoreUnavailable> {
        Ok(decided)
    }

    async fn first_bind_secrets(
        &self,
        _binding: &LiveBinding,
    ) -> Result<Vec<codewire_access::FirstBindSecret>, BindingStoreUnavailable> {
        Ok(Vec::new())
    }

    async fn record_trust(
        &self,
        _pod_uid: &str,
        ca_given: bool,
    ) -> Result<bool, BindingStoreUnavailable> {
        Ok(ca_given)
    }
}

struct MetalFairnessHarness {
    _dir: tempfile::TempDir,
    state: Arc<WorkspaceBindingState>,
    store: Arc<MetalStore>,
    manager: Arc<codewire_metal_worker::manager::MetalVmManager>,
    attests: Arc<AtomicUsize>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for MetalFairnessHarness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl MetalFairnessHarness {
    async fn start(max_vms: u32) -> Self {
        use axum::extract::Request as AxumRequest;
        use axum::middleware::{self, Next};
        use codewire_metal_worker::cgroup::InMemoryCgroupManager;
        use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
        use codewire_metal_worker::netns::InMemoryNetnsManager;
        use codewire_metal_worker::server::{ServerState, build_router};
        use codewire_metal_worker::vmm::InProcessVmmBackend;
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = WorkerConfig {
            node_name: "metal-node-0".to_owned(),
            state_root: dir.path().to_path_buf(),
            kernel_path: dir.path().join("vmlinux"),
            snapshot_root: dir.path().join("snapshots"),
            total_vcpus: 64,
            total_memory_mib: 65_536,
            max_vms,
            uid_base: 230_000,
        };
        let manager = Arc::new(
            MetalVmManager::new(
                cfg,
                Arc::new(InMemoryCgroupManager::default()),
                Arc::new(InMemoryNetnsManager::default()),
                Arc::new(InProcessVmmBackend::new()),
            )
            .expect("MetalVmManager")
            .with_worker_ip(METAL_WORKER_IP),
        );
        let attests = Arc::new(AtomicUsize::new(0));
        let attests_mw = Arc::clone(&attests);
        let router = build_router(ServerState {
            manager: Arc::clone(&manager),
            auth_token: Arc::new(METAL_TEST_AUTH_TOKEN.to_owned()),
        })
        .layer(middleware::from_fn(move |req: AxumRequest, next: Next| {
            let attests = Arc::clone(&attests_mw);
            async move {
                let is_attest =
                    req.method() == axum::http::Method::POST && req.uri().path() == "/v1/attest";
                let is_vm_lookup = req.method() == axum::http::Method::GET
                    && req.uri().path().starts_with("/v1/vms/");
                if is_attest || is_vm_lookup {
                    attests.fetch_add(1, Ordering::SeqCst);
                }
                next.run(req).await
            }
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let driver = Arc::new(
            crate::runtime::metal::MetalDriver::new(crate::runtime::metal::MetalDriverConfig {
                endpoints: vec![crate::runtime::metal::MetalWorkerEndpoint {
                    node_name: "metal-node-0".to_owned(),
                    base_url: format!("http://{addr}"),
                }],
                discovery: None,
                auth_token: METAL_TEST_AUTH_TOKEN.to_owned(),
                default_golden_snapshot_id: None,
                org_gate: crate::sandbox::template::MetalV2OrgGate::parse("org-metal")
                    .expect("org gate"),
                request_timeout: Duration::from_secs(10),
                tls: None,
                epoch_authority: None,
                default_igvm_path: None,
                confidential_render: None,
                r2_gateway_url: None,
            })
            .expect("MetalDriver"),
        );
        let store = Arc::new(MetalStore::default());
        let state = Arc::new(
            WorkspaceBindingState::new(
                Some(driver),
                store.clone(),
                Arc::new(BindingNotifications::default()),
                NAMESPACE,
                SECRET,
            )
            .with_timing(Duration::from_secs(2), Duration::from_millis(50)),
        );
        Self {
            _dir: dir,
            state,
            store,
            manager,
            attests,
            server,
        }
    }

    async fn spawn_vm(&self, idx: u8) -> (String, String, HeaderMap) {
        use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmResources};

        let env_id = uuid::Uuid::new_v4().to_string();
        let pod_uid = uuid::Uuid::new_v4().to_string();
        let vm_id = format!("sandbox-metal-{idx:02}");
        let daemon_token = format!("cwmv2.daemon.{vm_id}.secret{idx:02}abcdef0123456789abcdef01");
        let egress_token = format!("cwmv2.egress.{vm_id}.secret{idx:02}abcdef0123456789abcdef01");
        self.manager
            .create_vm(CreateVmRequest {
                vm_id: vm_id.clone(),
                environment_id: env_id.clone(),
                organization_id: "org-metal".to_owned(),
                claim_uid: pod_uid.clone(),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 512,
                    disk_gib: 10,
                },
                tenant_vni: Some(100),
                virtual_ip: Some(Ipv4Addr::new(100, 96, 1, idx.saturating_add(1))),
                launch_mode: LaunchMode::ColdBoot,
                image_ref: None,
                image_digest: None,
                daemon_token: daemon_token.clone(),
                egress_token,
                sandbox_api_token: None,
                inline_binding: None,
                confidential: None,
                nested_kvm: false,
                migration_epoch: None,
                dedicated_cpu: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
            })
            .await
            .expect("create metal vm");
        self.store.insert(&pod_uid, &vm_id, &env_id);
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {daemon_token}")).unwrap(),
        );
        (vm_id, pod_uid, headers)
    }
}

/// 20 concurrent Metal V2 sandboxes sharing one `cw-metal-worker` Pod IP all
/// bind concurrently with zero `ResourceExhausted` (429) responses.
#[tokio::test]
async fn metal_v2_concurrent_binds_sharing_worker_ip_succeed_without_429() {
    let harness = MetalFairnessHarness::start(32).await;
    let worker_peer = IpAddr::V4(METAL_WORKER_IP);

    let mut vms = Vec::new();
    for idx in 0..20u8 {
        vms.push(harness.spawn_vm(idx).await);
    }

    let mut tasks = Vec::new();
    for (_vm_id, pod_uid, headers) in vms {
        let state = Arc::clone(&harness.state);
        tasks.push(tokio::spawn(async move {
            let resp = state.bind(&headers, Some(worker_peer), 0, None).await;
            (pod_uid, resp)
        }));
    }

    for task in tasks {
        let (expected_uid, result) = task.await.expect("bind task");
        let resp = result.expect("concurrent metal-v2 bind must not hit 429");
        assert_eq!(resp.pod_uid, expected_uid);
    }
}

/// A single authenticated Metal V2 sandbox flooding from the shared worker IP
/// is rate-limited with `ResourceExhausted` on request #6+ at zero extra
/// attestation cost, while sibling sandboxes on the same worker IP bind
/// cleanly with zero 429s.
#[tokio::test]
async fn metal_v2_single_sandbox_flood_is_rate_limited_without_starving_siblings() {
    let harness = MetalFairnessHarness::start(32).await;
    let worker_peer = IpAddr::V4(METAL_WORKER_IP);

    let (_, flood_uid, flood_headers) = harness.spawn_vm(0).await;
    let mut siblings = Vec::new();
    for idx in 1..=16u8 {
        siblings.push(harness.spawn_vm(idx).await);
    }

    // Spend the flooding sandbox's 5-token identity burst.
    for _ in 0..5 {
        let resp = harness
            .state
            .bind(&flood_headers, Some(worker_peer), 0, None)
            .await
            .expect("within per-VM burst");
        assert_eq!(resp.pod_uid, flood_uid);
    }
    let attests_before = harness.attests.load(Ordering::SeqCst);
    for _ in 0..5 {
        assert_eq!(
            harness
                .state
                .bind(&flood_headers, Some(worker_peer), 0, None)
                .await,
            Err(BindError::ResourceExhausted)
        );
    }
    assert_eq!(
        harness.attests.load(Ordering::SeqCst),
        attests_before,
        "already-throttled VM must be rejected before worker attestation"
    );

    // All 16 sibling sandboxes on the exact same worker IP still bind cleanly.
    let mut tasks = Vec::new();
    for (_vm_id, pod_uid, headers) in siblings {
        let state = Arc::clone(&harness.state);
        tasks.push(tokio::spawn(async move {
            (
                pod_uid,
                state.bind(&headers, Some(worker_peer), 0, None).await,
            )
        }));
    }
    for task in tasks {
        let (expected_uid, result) = task.await.expect("sibling bind");
        assert_eq!(
            result.expect("sibling must not be starved").pod_uid,
            expected_uid
        );
    }
}

/// Unauthenticated floods (missing/garbage bearer AND forged `cwmv2.` tokens
/// with distinct fake `vm_id`s) remain rate-limited after 5 attempts at zero
/// further attestation cost.
#[tokio::test]
async fn metal_v2_unauthenticated_and_forged_token_floods_are_rate_limited() {
    let harness = MetalFairnessHarness::start(8).await;

    // 1. Missing/garbage bearer tokens hit the standard 5-token peer-IP bucket.
    let garbage_peer = IpAddr::V4(Ipv4Addr::new(10, 244, 9, 98));
    let mut garbage_headers = HeaderMap::new();
    garbage_headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer not-a-token"),
    );
    for _ in 0..5 {
        assert_eq!(
            harness
                .state
                .bind(&garbage_headers, Some(garbage_peer), 0, None)
                .await,
            Err(BindError::Unauthenticated)
        );
    }
    assert_eq!(
        harness
            .state
            .bind(&garbage_headers, Some(garbage_peer), 0, None)
            .await,
        Err(BindError::ResourceExhausted)
    );
    assert_eq!(harness.attests.load(Ordering::SeqCst), 0);

    // 2. Forged `cwmv2.daemon.<fake-N>.bad` tokens with varying VM IDs are
    // capped after 5 failed attestations on the peer's failure bucket.
    for idx in 0..5 {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "Bearer cwmv2.daemon.forged-vm-{idx}.badsecret000000000000000000000000"
            ))
            .unwrap(),
        );
        assert_eq!(
            harness
                .state
                .bind(&headers, Some(METAL_ATTACKER_IP), 0, None)
                .await,
            Err(BindError::Unauthenticated)
        );
    }
    let attests_after_burst = harness.attests.load(Ordering::SeqCst);
    assert_eq!(attests_after_burst, 5);

    for idx in 5..10 {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "Bearer cwmv2.daemon.forged-vm-{idx}.badsecret000000000000000000000000"
            ))
            .unwrap(),
        );
        assert_eq!(
            harness
                .state
                .bind(&headers, Some(METAL_ATTACKER_IP), 0, None)
                .await,
            Err(BindError::ResourceExhausted)
        );
    }
    assert_eq!(
        harness.attests.load(Ordering::SeqCst),
        attests_after_burst,
        "forged cwmv2 flood past failure burst must not spend attestation calls"
    );
}

/// High-churn stale/destroyed Metal V2 VM denials from a shared
/// `cw-metal-worker` Pod IP must not lock out healthy or newly created VMs
/// into `ResourceExhausted` (429), while a single destroyed VM spamming
/// retries and stolen-token replays from another IP remain strictly limited.
#[tokio::test]
async fn metal_v2_stale_vm_churn_never_locks_out_shared_worker_ip() {
    let harness = MetalFairnessHarness::start(64).await;
    let worker_peer = IpAddr::V4(METAL_WORKER_IP);

    // Spawn and bind 20 VMs on the shared worker IP.
    let mut vms = Vec::new();
    for idx in 0..20u8 {
        let vm = harness.spawn_vm(idx).await;
        let resp = harness
            .state
            .bind(&vm.2, Some(worker_peer), 0, None)
            .await
            .expect("initial bind succeeds");
        assert_eq!(resp.pod_uid, vm.1);
        vms.push(vm);
    }

    // Destroy 15 of those VMs and simulate teardown retries (15+ auth failures,
    // well above the 5-token unauthenticated failure burst).
    for (vm_id, _pod_uid, headers) in &vms[..15] {
        harness
            .manager
            .destroy_vm(vm_id)
            .await
            .expect("destroy metal vm");
        assert_eq!(
            harness
                .state
                .bind(headers, Some(worker_peer), 0, None)
                .await,
            Err(BindError::Unauthenticated)
        );
    }

    // Also simulate 10 VMs destroyed mid-boot before their first bind.
    for idx in 0..10usize {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "Bearer cwmv2.daemon.midboot-destroyed-{idx}.secret000000000000000000000000"
            ))
            .unwrap(),
        );
        assert_eq!(
            harness
                .state
                .bind(&headers, Some(worker_peer), 0, None)
                .await,
            Err(BindError::Unauthenticated)
        );
    }

    // Remaining healthy VMs AND newly created VMs on the exact same worker IP
    // still bind cleanly with zero 429s.
    for (_vm_id, pod_uid, headers) in &vms[15..] {
        let resp = harness
            .state
            .bind(headers, Some(worker_peer), 0, None)
            .await
            .expect("healthy sibling VM must not hit 429 after stale churn");
        assert_eq!(resp.pod_uid, *pod_uid);
    }
    for idx in 20..30u8 {
        let (_vm_id, pod_uid, headers) = harness.spawn_vm(idx).await;
        let resp = harness
            .state
            .bind(&headers, Some(worker_peer), 0, None)
            .await
            .expect("newly created VM must not hit 429 after stale churn");
        assert_eq!(resp.pod_uid, pod_uid);
    }

    // A single destroyed VM spamming retries past its 5-token identity burst
    // is still rate-limited with ResourceExhausted at zero extra attest cost.
    // Earlier churn steps may take >1s on a loaded runner and refill vm 0's
    // 1/s identity bucket up to its 5-token burst, so drain the remaining
    // burst deterministically (at most 5 unauthenticated retries) before
    // asserting the zero-attest ResourceExhausted rejection.
    let spam_headers = &vms[0].2;
    let mut unauth_retries = 0usize;
    let mut throttled = false;
    for _ in 0..6 {
        match harness
            .state
            .bind(spam_headers, Some(worker_peer), 0, None)
            .await
        {
            Err(BindError::Unauthenticated) => unauth_retries += 1,
            Err(BindError::ResourceExhausted) => {
                throttled = true;
                break;
            }
            other => {
                panic!("unexpected bind result while draining destroyed VM burst: {other:?}")
            }
        }
    }
    assert!(
        throttled && (1..=5).contains(&unauth_retries),
        "destroyed VM must throttle within its 5-token identity burst \
         (throttled={throttled}, unauth_retries={unauth_retries})"
    );
    let attests_before = harness.attests.load(Ordering::SeqCst);
    assert_eq!(
        harness
            .state
            .bind(spam_headers, Some(worker_peer), 0, None)
            .await,
        Err(BindError::ResourceExhausted)
    );
    assert_eq!(
        harness.attests.load(Ordering::SeqCst),
        attests_before,
        "throttled destroyed VM must be rejected before worker attestation"
    );

    // Replaying a previously-verified token from a different IP still hits the
    // strict 5-attempt unauthenticated peer failure limit.
    let stolen_headers = &vms[15].2;
    for _ in 0..5 {
        assert_eq!(
            harness
                .state
                .bind(stolen_headers, Some(METAL_ATTACKER_IP), 0, None)
                .await,
            Err(BindError::PermissionDenied)
        );
    }
    assert_eq!(
        harness
            .state
            .bind(stolen_headers, Some(METAL_ATTACKER_IP), 0, None)
            .await,
        Err(BindError::ResourceExhausted)
    );
}
