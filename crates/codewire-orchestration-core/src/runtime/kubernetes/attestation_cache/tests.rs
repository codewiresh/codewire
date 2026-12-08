use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use codewire_server_core::pod_identity::{
    PodIdentityError, PodIdentityPurpose, VerifiedPodIdentity, bearer_token_digest,
    exact_token_digest,
};
use k8s_openapi::api::authentication::v1::{TokenReview, TokenReviewStatus, UserInfo};
use serde_json::{Value, json};

use super::*;
use crate::runtime::kubernetes::KubernetesDriver;
use crate::runtime::{Placement, RuntimeAccess as _, RuntimeAttestation as _};

const NS: &str = "dev-sandboxes";
const SERVER_NS: &str = "dev";
const ENV_ID: &str = "1d214e0a-9808-49f9-9a69-9615faf820f7";
const POD_NAME: &str = "cw-dpool-1000m-1024mi-120gi-abcd-1111";
const POD_UID: &str = "a1b2c3d4-0000-4000-8000-000000000001";
const EGRESS_POD_NAME: &str = "cw-egress-node1";
const EGRESS_POD_UID: &str = "e1e2e3e4-0000-4000-8000-000000000002";

fn jwt_with_exp(exp: u64, tag: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp},"jti":"{tag}"}}"#));
    let sig = URL_SAFE_NO_PAD.encode(format!("sig-{tag}"));
    format!("{header}.{payload}.{sig}")
}

fn bearer_headers(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    headers
}

fn bound_workspace_facts(env_id: &str, pod_uid: &str) -> MemberFacts {
    MemberFacts {
        name: Some(POD_NAME.to_owned()),
        namespace: Some(NS.to_owned()),
        uid: Some(pod_uid.to_owned()),
        terminating: false,
        service_account: Some(codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT.to_owned()),
        controllers: Vec::new(),
        labels: BTreeMap::from([
            ("codewire.sh/type".to_owned(), "workspace".to_owned()),
            (crate::sandbox::LABEL_ENV_ID.to_owned(), env_id.to_owned()),
            ("codewire.sh/egress-mode".to_owned(), "broker".to_owned()),
        ]),
        annotations: BTreeMap::new(),
        has_spec: true,
        volumes: Vec::new(),
        containers: Vec::new(),
        init_containers: Vec::new(),
        image_ids: Vec::new(),
        ip: "10.92.0.15".to_owned(),
        ips: vec!["10.92.0.15".to_owned()],
        phase: Some("Running".to_owned()),
        node_name: Some("runtime-a".to_owned()),
        spec_json: json!({"runtimeClassName": "codewire-standard"}),
    }
}

fn egress_pod_facts(pod_uid: &str) -> MemberFacts {
    MemberFacts {
        name: Some(EGRESS_POD_NAME.to_owned()),
        namespace: Some(SERVER_NS.to_owned()),
        uid: Some(pod_uid.to_owned()),
        terminating: false,
        service_account: Some(codewire_daemon_proto::EGRESS_NODE_SERVICE_ACCOUNT.to_owned()),
        controllers: Vec::new(),
        labels: BTreeMap::from([
            ("app.kubernetes.io/name".to_owned(), "codewire".to_owned()),
            (
                "app.kubernetes.io/component".to_owned(),
                "egress".to_owned(),
            ),
        ]),
        annotations: BTreeMap::new(),
        has_spec: true,
        volumes: Vec::new(),
        containers: Vec::new(),
        init_containers: Vec::new(),
        image_ids: Vec::new(),
        ip: "10.90.0.5".to_owned(),
        ips: vec!["10.90.0.5".to_owned()],
        phase: Some("Running".to_owned()),
        node_name: Some("runtime-a".to_owned()),
        spec_json: json!({}),
    }
}

async fn make_verified_identity(
    purpose: PodIdentityPurpose,
    namespace: &str,
    pod_name: &str,
    pod_uid: &str,
    token: &str,
) -> VerifiedPodIdentity {
    let audience = purpose.audience().to_owned();
    let sa = purpose.service_account().to_owned();
    let ns = namespace.to_owned();
    let name = pod_name.to_owned();
    let uid = pod_uid.to_owned();
    let service = Router::new().fallback(move |_req: Request<Body>| {
        let audience = audience.clone();
        let sa = sa.clone();
        let ns = ns.clone();
        let name = name.clone();
        let uid = uid.clone();
        async move {
            let review = TokenReview {
                status: Some(TokenReviewStatus {
                    authenticated: Some(true),
                    audiences: Some(vec![audience]),
                    user: Some(UserInfo {
                        username: Some(format!("system:serviceaccount:{ns}:{sa}")),
                        extra: Some(BTreeMap::from([
                            (
                                "authentication.kubernetes.io/pod-name".to_owned(),
                                vec![name],
                            ),
                            ("authentication.kubernetes.io/pod-uid".to_owned(), vec![uid]),
                        ])),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            };
            Response::builder()
                .status(StatusCode::CREATED)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&review).unwrap()))
                .unwrap()
        }
    });
    let verifier = codewire_server_core::pod_identity::KubernetesPodIdentityVerifier::new(
        Some(kube::Client::new(service, "default")),
        purpose,
    );
    verifier.authenticate_token(token).await.unwrap()
}

#[tokio::test]
async fn token_review_cache_enforces_ttl_exp_cap_and_audience_isolation() {
    let cache = PodAttestationCache::default();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = Instant::now();

    // Token with 60s lifetime is capped at TOKEN_REVIEW_CACHE_TTL (12s).
    let long_token = jwt_with_exp(now_unix + 60, "long");
    let long_id = make_verified_identity(
        PodIdentityPurpose::WorkspaceBinding,
        NS,
        POD_NAME,
        POD_UID,
        &long_token,
    )
    .await;
    let binding_digest =
        exact_token_digest(&long_token, PodIdentityPurpose::WorkspaceBinding).unwrap();
    let egress_digest = exact_token_digest(&long_token, PodIdentityPurpose::Egress).unwrap();
    assert_ne!(
        binding_digest, egress_digest,
        "digests must be domain-separated by expected audience"
    );

    cache.put_token_review_at(
        PodIdentityPurpose::WorkspaceBinding,
        binding_digest,
        long_id.clone(),
        now,
        now_unix,
    );
    assert_eq!(
        cache.get_token_review_at(
            PodIdentityPurpose::WorkspaceBinding,
            binding_digest,
            now + Duration::from_secs(11),
            now_unix + 11,
        ),
        Some(long_id.clone())
    );
    assert_eq!(
        cache.get_token_review_at(
            PodIdentityPurpose::Egress,
            egress_digest,
            now + Duration::from_secs(1),
            now_unix + 1,
        ),
        None,
        "wrong audience must never hit cached TokenReview"
    );
    assert_eq!(
        cache.get_token_review_at(
            PodIdentityPurpose::WorkspaceBinding,
            binding_digest,
            now + TOKEN_REVIEW_CACHE_TTL,
            now_unix + TOKEN_REVIEW_CACHE_TTL.as_secs(),
        ),
        None,
        "TokenReview entry must expire after TOKEN_REVIEW_CACHE_TTL"
    );

    // Token with 3s remaining lifetime is strictly capped by its own `exp`
    // (shorter than TOKEN_REVIEW_CACHE_TTL) and fails closed on wall-clock exp.
    let short_token = jwt_with_exp(now_unix + 3, "short");
    let short_id = make_verified_identity(
        PodIdentityPurpose::Egress,
        NS,
        POD_NAME,
        POD_UID,
        &short_token,
    )
    .await;
    let short_digest = exact_token_digest(&short_token, PodIdentityPurpose::Egress).unwrap();
    cache.put_token_review_at(
        PodIdentityPurpose::Egress,
        short_digest,
        short_id.clone(),
        now,
        now_unix,
    );
    assert_eq!(
        cache.get_token_review_at(
            PodIdentityPurpose::Egress,
            short_digest,
            now + Duration::from_secs(2),
            now_unix + 2,
        ),
        Some(short_id)
    );
    // Wall-clock reached exp even if monotonic clock barely moved -> fail closed.
    assert_eq!(
        cache.get_token_review_at(
            PodIdentityPurpose::Egress,
            short_digest,
            now + Duration::from_millis(100),
            now_unix + 3,
        ),
        None,
        "expired token exp must never be served from cache"
    );
}

#[tokio::test]
async fn token_review_cache_is_strictly_bounded_in_size() {
    let cache = PodAttestationCache::default();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = Instant::now();
    let sample_token = jwt_with_exp(now_unix + 300, "bound");
    let sample_id = make_verified_identity(
        PodIdentityPurpose::WorkspaceBinding,
        NS,
        POD_NAME,
        POD_UID,
        &sample_token,
    )
    .await;

    for i in 0..(MAX_TOKEN_REVIEW_ENTRIES + 64) {
        let mut digest = [0u8; 32];
        digest[..8].copy_from_slice(&(i as u64).to_le_bytes());
        cache.put_token_review_at(
            PodIdentityPurpose::WorkspaceBinding,
            digest,
            sample_id.clone(),
            now + Duration::from_millis(i as u64),
            now_unix,
        );
    }

    let len = cache.inner.lock().unwrap().token_reviews.len();
    assert!(
        len <= MAX_TOKEN_REVIEW_ENTRIES,
        "cache size {len} exceeded bound {MAX_TOKEN_REVIEW_ENTRIES}"
    );
}

#[tokio::test]
async fn pod_metadata_cache_caches_only_settled_pods_and_evicts_on_termination_or_invalidation() {
    let cache = PodAttestationCache::default();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = Instant::now();

    // Unbound warm-pool workspace Pod (missing environment-id) must NOT be cached.
    let mut unbound = bound_workspace_facts(ENV_ID, POD_UID);
    unbound.labels.remove(crate::sandbox::LABEL_ENV_ID);
    cache.observe_live_pod_at(NS, POD_NAME, Some(&unbound), now);
    assert!(
        cache.get_pod_at(NS, POD_NAME, now).is_none(),
        "unbound workspace Pod must never be cached"
    );

    // Bound workspace Pod with pod_ip is cached.
    let bound = bound_workspace_facts(ENV_ID, POD_UID);
    cache.observe_live_pod_at(NS, POD_NAME, Some(&bound), now);
    assert_eq!(cache.get_pod_at(NS, POD_NAME, now), Some(bound.clone()));

    // Running cw-egress Pod is cached.
    let egress = egress_pod_facts(EGRESS_POD_UID);
    cache.observe_live_pod_at(SERVER_NS, EGRESS_POD_NAME, Some(&egress), now);
    assert_eq!(
        cache.get_pod_at(SERVER_NS, EGRESS_POD_NAME, now),
        Some(egress)
    );

    // Seed TokenReview for the bound Pod under both audiences.
    let tok_bind = jwt_with_exp(now_unix + 120, "bind-pod");
    let tok_egress = jwt_with_exp(now_unix + 120, "egress-pod");
    let id_bind = make_verified_identity(
        PodIdentityPurpose::WorkspaceBinding,
        NS,
        POD_NAME,
        POD_UID,
        &tok_bind,
    )
    .await;
    let id_egress = make_verified_identity(
        PodIdentityPurpose::Egress,
        NS,
        POD_NAME,
        POD_UID,
        &tok_egress,
    )
    .await;
    let dig_bind = exact_token_digest(&tok_bind, PodIdentityPurpose::WorkspaceBinding).unwrap();
    let dig_egress = exact_token_digest(&tok_egress, PodIdentityPurpose::Egress).unwrap();
    cache.put_token_review_at(
        PodIdentityPurpose::WorkspaceBinding,
        dig_bind,
        id_bind.clone(),
        now,
        now_unix,
    );
    cache.put_token_review_at(
        PodIdentityPurpose::Egress,
        dig_egress,
        id_egress.clone(),
        now,
        now_unix,
    );

    // Observing a terminating Pod evicts both Pod metadata AND TokenReviews immediately.
    let mut terminating = bound.clone();
    terminating.terminating = true;
    cache.observe_live_pod_at(NS, POD_NAME, Some(&terminating), now);
    assert!(cache.get_pod_at(NS, POD_NAME, now).is_none());
    assert!(
        cache
            .get_token_review_at(
                PodIdentityPurpose::WorkspaceBinding,
                dig_bind,
                now,
                now_unix
            )
            .is_none()
    );
    assert!(
        cache
            .get_token_review_at(PodIdentityPurpose::Egress, dig_egress, now, now_unix)
            .is_none()
    );

    // Re-populate and verify `invalidate_environment` evicts both Pod metadata
    // and TokenReviews even if Pod metadata already expired.
    cache.observe_live_pod_at(NS, POD_NAME, Some(&bound), now);
    cache.put_token_review_at(
        PodIdentityPurpose::WorkspaceBinding,
        dig_bind,
        id_bind,
        now,
        now_unix,
    );
    cache.put_token_review_at(
        PodIdentityPurpose::Egress,
        dig_egress,
        id_egress,
        now,
        now_unix,
    );
    // Simulate Pod metadata evicted ahead of TokenReview.
    cache
        .inner
        .lock()
        .unwrap()
        .pods
        .remove(&(NS.to_owned(), POD_NAME.to_owned()));
    cache.invalidate_environment(Some(NS), ENV_ID);
    assert!(
        cache
            .get_token_review_at(
                PodIdentityPurpose::WorkspaceBinding,
                dig_bind,
                now,
                now_unix
            )
            .is_none(),
        "invalidate_environment must evict WorkspaceBinding TokenReview via env_pods index"
    );
    assert!(
        cache
            .get_token_review_at(PodIdentityPurpose::Egress, dig_egress, now, now_unix)
            .is_none(),
        "invalidate_environment must evict Egress TokenReview via env_pods index"
    );
    // Unrelated cw-egress Pod stays cached.
    assert!(cache.get_pod_at(SERVER_NS, EGRESS_POD_NAME, now).is_some());
}

#[tokio::test]
async fn get_member_for_identity_fails_closed_and_evicts_on_uid_mismatch() {
    let cache = PodAttestationCache::default();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = Instant::now();

    let bound = bound_workspace_facts(ENV_ID, POD_UID);
    cache.observe_live_pod_at(NS, POD_NAME, Some(&bound), now);

    let other_uid = "b2c3d4e5-0000-4000-8000-000000000099";
    let tok = jwt_with_exp(now_unix + 60, "uid-mismatch");
    let other_id = make_verified_identity(
        PodIdentityPurpose::WorkspaceBinding,
        NS,
        POD_NAME,
        other_uid,
        &tok,
    )
    .await;

    assert!(
        cache.get_member_for_identity(&other_id).is_none(),
        "UID mismatch must fail closed and force a live Pod read"
    );
    assert!(
        cache.get_pod_at(NS, POD_NAME, now).is_none(),
        "UID mismatch must evict the stale cached Pod entry"
    );
}

#[tokio::test]
async fn kubernetes_driver_shares_attestation_cache_and_invalidates_on_delete_access() {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let guest_bind_token = jwt_with_exp(now_unix + 300, "guest-bind");
    let guest_egress_token = jwt_with_exp(now_unix + 300, "guest-egress");
    let egress_node_token = jwt_with_exp(now_unix + 300, "egress-node");
    let bad_token = jwt_with_exp(now_unix + 300, "bad-token");

    let token_reviews = Arc::new(AtomicUsize::new(0));
    let pod_gets = Arc::new(AtomicUsize::new(0));
    let guest_deleted = Arc::new(AtomicBool::new(false));
    let guest_revoked = Arc::new(AtomicBool::new(false));

    let tr_srv = Arc::clone(&token_reviews);
    let pg_srv = Arc::clone(&pod_gets);
    let del_srv = Arc::clone(&guest_deleted);
    let rev_srv = Arc::clone(&guest_revoked);
    let gbt = guest_bind_token.clone();
    let get = guest_egress_token.clone();
    let ent = egress_node_token.clone();

    let service = Router::new().fallback(move |request: Request<Body>| {
        let tr = Arc::clone(&tr_srv);
        let pg = Arc::clone(&pg_srv);
        let del = Arc::clone(&del_srv);
        let rev = Arc::clone(&rev_srv);
        let gbt = gbt.clone();
        let get = get.clone();
        let ent = ent.clone();
        async move {
            let method = request.method().clone();
            let path = request.uri().path().to_owned();
            if method == Method::POST && path.ends_with("/tokenreviews") {
                tr.fetch_add(1, Ordering::SeqCst);
                let body = axum::body::to_bytes(request.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let asked: TokenReview = serde_json::from_slice(&body).unwrap();
                let token = asked.spec.token.as_str();
                let audience = asked
                    .spec
                    .audiences
                    .as_deref()
                    .and_then(|a| a.first())
                    .map(String::as_str)
                    .unwrap_or("");
                let guest_match = !rev.load(Ordering::SeqCst)
                    && ((token == gbt
                        && audience == PodIdentityPurpose::WorkspaceBinding.audience())
                        || (token == get && audience == PodIdentityPurpose::Egress.audience()));
                let status = if guest_match {
                    TokenReviewStatus {
                        authenticated: Some(true),
                        audiences: Some(vec![audience.to_owned()]),
                        user: Some(UserInfo {
                            username: Some(format!(
                                "system:serviceaccount:{NS}:{}",
                                codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT
                            )),
                            extra: Some(BTreeMap::from([
                                (
                                    "authentication.kubernetes.io/pod-name".to_owned(),
                                    vec![POD_NAME.to_owned()],
                                ),
                                (
                                    "authentication.kubernetes.io/pod-uid".to_owned(),
                                    vec![POD_UID.to_owned()],
                                ),
                            ])),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }
                } else if token == ent && audience == PodIdentityPurpose::EgressNode.audience() {
                    TokenReviewStatus {
                        authenticated: Some(true),
                        audiences: Some(vec![audience.to_owned()]),
                        user: Some(UserInfo {
                            username: Some(format!(
                                "system:serviceaccount:{SERVER_NS}:{}",
                                codewire_daemon_proto::EGRESS_NODE_SERVICE_ACCOUNT
                            )),
                            extra: Some(BTreeMap::from([
                                (
                                    "authentication.kubernetes.io/pod-name".to_owned(),
                                    vec![EGRESS_POD_NAME.to_owned()],
                                ),
                                (
                                    "authentication.kubernetes.io/pod-uid".to_owned(),
                                    vec![EGRESS_POD_UID.to_owned()],
                                ),
                            ])),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }
                } else {
                    TokenReviewStatus {
                        authenticated: Some(false),
                        ..Default::default()
                    }
                };
                let review = TokenReview {
                    status: Some(status),
                    ..Default::default()
                };
                return Response::builder()
                    .status(StatusCode::CREATED)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_string(&review).unwrap()))
                    .unwrap();
            }
            if method == Method::GET && path == format!("/api/v1/namespaces/{NS}/pods/{POD_NAME}") {
                pg.fetch_add(1, Ordering::SeqCst);
                if del.load(Ordering::SeqCst) {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"NotFound","code":404})
                                .to_string(),
                        ))
                        .unwrap();
                }
                let pod: Value = json!({
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": POD_NAME,
                        "namespace": NS,
                        "uid": POD_UID,
                        "labels": {
                            "codewire.sh/type": "workspace",
                            "codewire.sh/environment-id": ENV_ID,
                            "codewire.sh/egress-mode": "broker"
                        }
                    },
                    "spec": {
                        "nodeName": "runtime-a",
                        "serviceAccountName": codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT,
                        "runtimeClassName": "codewire-standard"
                    },
                    "status": {
                        "phase": "Running",
                        "podIP": "10.92.0.15"
                    }
                });
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(pod.to_string()))
                    .unwrap();
            }
            if method == Method::GET
                && path == format!("/api/v1/namespaces/{SERVER_NS}/pods/{EGRESS_POD_NAME}")
            {
                pg.fetch_add(1, Ordering::SeqCst);
                let pod: Value = json!({
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": EGRESS_POD_NAME,
                        "namespace": SERVER_NS,
                        "uid": EGRESS_POD_UID,
                        "labels": {
                            "app.kubernetes.io/name": "codewire",
                            "app.kubernetes.io/component": "egress"
                        }
                    },
                    "spec": {
                        "nodeName": "runtime-a",
                        "serviceAccountName": codewire_daemon_proto::EGRESS_NODE_SERVICE_ACCOUNT
                    },
                    "status": {
                        "phase": "Running",
                        "podIP": "10.90.0.5"
                    }
                });
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(pod.to_string()))
                    .unwrap();
            }
            if method == Method::DELETE {
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"apiVersion":"v1","kind":"Status","status":"Success"}).to_string(),
                    ))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::empty())
                .unwrap()
        }
    });

    let driver = KubernetesDriver::new(kube::Client::new(service, "default"), Default::default());
    let bind_headers = bearer_headers(&guest_bind_token);
    let egress_node_headers = bearer_headers(&egress_node_token);

    // 1. First BindWorkspace populates WorkspaceBinding TokenReview + guest Pod metadata.
    let id1 = driver
        .review_member_credential(&bind_headers)
        .await
        .unwrap();
    let pod1 = driver.attested_member(&id1).await.unwrap().unwrap();
    assert_eq!(pod1.uid.as_deref(), Some(POD_UID));
    assert_eq!(token_reviews.load(Ordering::SeqCst), 1);
    assert_eq!(pod_gets.load(Ordering::SeqCst), 1);

    // 2. Second BindWorkspace (HostTailnetGuard) hits BOTH caches (0 TokenReview, 0 GET Pod).
    let id2 = driver
        .review_member_credential(&bind_headers)
        .await
        .unwrap();
    assert_eq!(id2, id1);
    let pod2 = driver.attested_member(&id2).await.unwrap().unwrap();
    assert_eq!(pod2.uid.as_deref(), Some(POD_UID));
    assert_eq!(token_reviews.load(Ordering::SeqCst), 1);
    assert_eq!(pod_gets.load(Ordering::SeqCst), 1);

    // 3. EgressService/Admit shares the guest Pod cache from BindWorkspace and caches cw-egress!
    let node_id = driver
        .review_egress_node(&egress_node_headers, SERVER_NS)
        .await
        .unwrap();
    assert_eq!(node_id.pod_uid(), EGRESS_POD_UID);
    let _node_pod = driver
        .attested_pod(SERVER_NS, EGRESS_POD_NAME)
        .await
        .unwrap()
        .unwrap();
    let guest_id = driver
        .review_egress_guest(&guest_egress_token, NS)
        .await
        .unwrap();
    assert_eq!(guest_id.pod_uid(), POD_UID);
    let _guest_pod = driver.attested_pod(NS, POD_NAME).await.unwrap().unwrap();
    assert_eq!(
        token_reviews.load(Ordering::SeqCst),
        3,
        "1 WorkspaceBinding + 1 EgressNode + 1 Egress guest"
    );
    assert_eq!(
        pod_gets.load(Ordering::SeqCst),
        2,
        "1 guest Pod (shared!) + 1 cw-egress Pod"
    );

    // 4. Subsequent burst EgressService/Admit calls hit ALL caches (0 TokenReviews, 0 GET Pods).
    for _ in 0..10 {
        assert!(
            driver
                .review_egress_node(&egress_node_headers, SERVER_NS)
                .await
                .is_ok()
        );
        assert!(
            driver
                .attested_pod(SERVER_NS, EGRESS_POD_NAME)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            driver
                .review_egress_guest(&guest_egress_token, NS)
                .await
                .is_ok()
        );
        assert!(driver.attested_pod(NS, POD_NAME).await.unwrap().is_some());
    }
    assert_eq!(token_reviews.load(Ordering::SeqCst), 3);
    assert_eq!(pod_gets.load(Ordering::SeqCst), 2);

    // 5. Wrong namespace on cached TokenReview still fails closed (PermissionDenied).
    assert_eq!(
        driver
            .review_egress_node(&egress_node_headers, "other-ns")
            .await,
        Err(PodIdentityError::PermissionDenied)
    );
    assert_eq!(
        driver
            .review_egress_guest(&guest_egress_token, "other-ns")
            .await,
        Err(PodIdentityError::PermissionDenied)
    );

    // 6. Negative TokenReview is NEVER cached.
    let bad_headers = bearer_headers(&bad_token);
    assert_eq!(
        driver.review_member_credential(&bad_headers).await,
        Err(PodIdentityError::Unauthenticated)
    );
    assert_eq!(
        driver.review_member_credential(&bad_headers).await,
        Err(PodIdentityError::Unauthenticated)
    );
    assert_eq!(token_reviews.load(Ordering::SeqCst), 5);

    // 7. Environment delete_access immediately invalidates guest TokenReviews + Pod metadata
    // so revoked/deleted Pods fail closed with zero TTL wait.
    guest_revoked.store(true, Ordering::SeqCst);
    guest_deleted.store(true, Ordering::SeqCst);
    driver
        .delete_access(&Placement::new(NS), ENV_ID)
        .await
        .unwrap();
    assert_eq!(
        driver.review_member_credential(&bind_headers).await,
        Err(PodIdentityError::Unauthenticated),
        "revoked WorkspaceBinding token must fail closed immediately after delete_access"
    );
    assert_eq!(
        driver.review_egress_guest(&guest_egress_token, NS).await,
        Err(PodIdentityError::Unauthenticated),
        "revoked Egress guest token must fail closed immediately after delete_access"
    );
    assert!(
        driver.attested_pod(NS, POD_NAME).await.unwrap().is_none(),
        "deleted guest Pod must fail closed immediately after delete_access"
    );
    // Sanity-check bearer_token_digest never returns plaintext token bytes.
    let digest = bearer_token_digest(&bind_headers, PodIdentityPurpose::WorkspaceBinding).unwrap();
    assert_ne!(digest.as_slice(), guest_bind_token.as_bytes());
}

#[tokio::test]
async fn observe_patched_direct_pod_prepopulates_and_fails_closed_on_every_mismatch() {
    use crate::runtime::DirectPodAttestationExpectation;

    let cache = PodAttestationCache::default();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = jwt_with_exp(now_unix + 600, "patched-pod");
    let expected = DirectPodAttestationExpectation {
        namespace: NS,
        pod_name: POD_NAME,
        pod_uid: POD_UID,
        pod_ip: "10.92.0.15",
        environment_id: ENV_ID,
        organization_id: "org-1",
        operation_generation: 1,
    };

    let mut valid = bound_workspace_facts(ENV_ID, POD_UID);
    valid
        .labels
        .insert(crate::sandbox::LABEL_ORG_ID.into(), "org-1".into());
    valid.labels.insert(
        crate::sandbox::LABEL_OPERATION_GENERATION.into(),
        "1".into(),
    );

    assert!(cache.observe_patched_direct_pod(&expected, &valid));
    let id = make_verified_identity(
        PodIdentityPurpose::WorkspaceBinding,
        NS,
        POD_NAME,
        POD_UID,
        &token,
    )
    .await;
    assert_eq!(
        cache.get_member_for_identity(&id).and_then(|f| f.uid),
        Some(POD_UID.to_owned())
    );
    assert_eq!(
        cache.get_pod(NS, POD_NAME).and_then(|f| f.uid),
        Some(POD_UID.to_owned())
    );

    // Every mismatch must return false AND fail-closed by evicting the cached entry.
    let mismatches: Vec<(&str, MemberFacts)> = vec![
        ("uid mismatch", {
            let mut f = valid.clone();
            f.uid = Some("99999999-9999-4999-8999-999999999999".into());
            f
        }),
        ("namespace mismatch", {
            let mut f = valid.clone();
            f.namespace = Some("other-ns".into());
            f
        }),
        ("pod name mismatch", {
            let mut f = valid.clone();
            f.name = Some("other-pod".into());
            f
        }),
        ("pod ip mismatch", {
            let mut f = valid.clone();
            f.ip = "10.42.0.99".into();
            f
        }),
        ("env label mismatch", {
            let mut f = valid.clone();
            f.labels
                .insert(crate::sandbox::LABEL_ENV_ID.into(), "env-other".into());
            f
        }),
        ("org label mismatch", {
            let mut f = valid.clone();
            f.labels
                .insert(crate::sandbox::LABEL_ORG_ID.into(), "org-other".into());
            f
        }),
        ("generation label mismatch", {
            let mut f = valid.clone();
            f.labels.insert(
                crate::sandbox::LABEL_OPERATION_GENERATION.into(),
                "2".into(),
            );
            f
        }),
        ("terminating pod", {
            let mut f = valid.clone();
            f.terminating = true;
            f
        }),
        ("non-running pod", {
            let mut f = valid.clone();
            f.phase = Some("Pending".into());
            f
        }),
        ("missing spec", {
            let mut f = valid.clone();
            f.has_spec = false;
            f
        }),
    ];

    for (case, bad) in mismatches {
        // Re-seed valid entry first to verify mismatch actively evicts it.
        assert!(cache.observe_patched_direct_pod(&expected, &valid));
        assert!(
            !cache.observe_patched_direct_pod(&expected, &bad),
            "expected fail-closed rejection for {case}"
        );
        assert!(
            cache.get_pod(NS, POD_NAME).is_none(),
            "stale pod metadata must be evicted on {case}"
        );
        assert!(
            cache.get_member_for_identity(&id).is_none(),
            "stale member lookup must be evicted on {case}"
        );
    }

    // Re-seed and verify invalidate_environment evicts pre-populated Pod immediately.
    assert!(cache.observe_patched_direct_pod(&expected, &valid));
    cache.invalidate_environment(Some(NS), ENV_ID);
    assert!(cache.get_pod(NS, POD_NAME).is_none());
}

#[tokio::test]
async fn singleflight_coalesces_cold_token_review_and_pod_get_without_caching_failures() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    let cache = Arc::new(PodAttestationCache::default());
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = jwt_with_exp(now_unix + 600, "singleflight");
    let verified_id = make_verified_identity(
        PodIdentityPurpose::WorkspaceBinding,
        NS,
        POD_NAME,
        POD_UID,
        &token,
    )
    .await;
    let digest = [7_u8; 32];
    let token_calls = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());
    let leader_entered = Arc::new(Notify::new());

    // 1. 12 concurrent cold TokenReview calls coalesce into exactly 1 upstream fetch.
    let mut handles = Vec::new();
    for _ in 0..12 {
        let cache = Arc::clone(&cache);
        let calls = Arc::clone(&token_calls);
        let release = Arc::clone(&release);
        let entered = Arc::clone(&leader_entered);
        let verified_id = verified_id.clone();
        handles.push(tokio::spawn(async move {
            cache
                .coalesce_token_review(
                    PodIdentityPurpose::WorkspaceBinding,
                    Some(digest),
                    None,
                    || async move {
                        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                            entered.notify_one();
                            release.notified().await;
                        }
                        Ok(verified_id)
                    },
                )
                .await
        }));
    }
    leader_entered.notified().await;
    tokio::task::yield_now().await;
    release.notify_waiters();
    for handle in handles {
        let id = handle.await.unwrap().unwrap();
        assert_eq!(id.pod_uid(), POD_UID);
    }
    assert_eq!(token_calls.load(Ordering::SeqCst), 1);
    assert_eq!(cache.token_review_flights.tracked_key_count(), 0);

    // 2. Concurrent cold attested_member + attested_pod coalesce into 1 GET Pod.
    let pod_calls = Arc::new(AtomicUsize::new(0));
    let pod_release = Arc::new(Notify::new());
    let pod_entered = Arc::new(Notify::new());
    let member_id = verified_id.clone();
    let mut pod_handles = Vec::new();
    for i in 0..12 {
        let cache = Arc::clone(&cache);
        let calls = Arc::clone(&pod_calls);
        let release = Arc::clone(&pod_release);
        let entered = Arc::clone(&pod_entered);
        let member_id = member_id.clone();
        pod_handles.push(tokio::spawn(async move {
            if i % 2 == 0 {
                cache
                    .coalesce_member_lookup(&member_id, || async move {
                        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                            entered.notify_one();
                            release.notified().await;
                        }
                        Ok(Some(bound_workspace_facts(ENV_ID, POD_UID)))
                    })
                    .await
            } else {
                cache
                    .coalesce_pod_lookup(NS, POD_NAME, || async move {
                        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                            entered.notify_one();
                            release.notified().await;
                        }
                        Ok(Some(bound_workspace_facts(ENV_ID, POD_UID)))
                    })
                    .await
            }
        }));
    }
    pod_entered.notified().await;
    tokio::task::yield_now().await;
    pod_release.notify_waiters();
    for handle in pod_handles {
        let facts = handle.await.unwrap().unwrap().unwrap();
        assert_eq!(facts.uid.as_deref(), Some(POD_UID));
    }
    assert_eq!(pod_calls.load(Ordering::SeqCst), 1);
    assert_eq!(cache.pod_flights.tracked_key_count(), 0);

    // 3. Negative / failed TokenReview and Pod lookups are NEVER cached.
    let bad_digest = [9_u8; 32];
    let bad_calls = Arc::new(AtomicUsize::new(0));
    for _ in 0..2 {
        let calls = Arc::clone(&bad_calls);
        let res = cache
            .coalesce_token_review(
                PodIdentityPurpose::Egress,
                Some(bad_digest),
                Some(NS),
                || async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(PodIdentityError::Unauthenticated)
                },
            )
            .await;
        assert_eq!(res, Err(PodIdentityError::Unauthenticated));
    }
    assert_eq!(bad_calls.load(Ordering::SeqCst), 2);
    assert!(
        cache
            .get_token_review(PodIdentityPurpose::Egress, bad_digest)
            .is_none()
    );

    // 4. Invalidation racing with an in-flight cold lookup prevents caching stale state.
    let race_digest = [11_u8; 32];
    let race_entered = Arc::new(Notify::new());
    let race_release = Arc::new(Notify::new());
    let cache_race = Arc::clone(&cache);
    let entered_task = Arc::clone(&race_entered);
    let release_task = Arc::clone(&race_release);
    let race_id = verified_id.clone();
    let task = tokio::spawn(async move {
        cache_race
            .coalesce_token_review(
                PodIdentityPurpose::WorkspaceBinding,
                Some(race_digest),
                None,
                || async move {
                    entered_task.notify_one();
                    release_task.notified().await;
                    Ok(race_id)
                },
            )
            .await
    });
    race_entered.notified().await;
    cache.invalidate_pod_uid(POD_UID);
    race_release.notify_one();
    assert!(task.await.unwrap().is_ok());
    assert!(
        cache
            .get_token_review(PodIdentityPurpose::WorkspaceBinding, race_digest)
            .is_none(),
        "invalidation during in-flight cold lookup must prevent resurrecting stale token"
    );
}

#[tokio::test]
async fn unrelated_pod_and_env_invalidations_do_not_drop_inflight_cold_cache_inserts() {
    use tokio::sync::Notify;

    const OTHER_ENV_ID: &str = "22222222-2222-4222-8222-222222222222";
    const OTHER_POD_NAME: &str = "cw-dpool-1000m-1024mi-120gi-other-2222";
    const OTHER_POD_UID: &str = "b2b2b2b2-0000-4000-8000-000000000002";

    let cache = Arc::new(PodAttestationCache::default());
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token_a = jwt_with_exp(now_unix + 600, "pod-a");
    let id_a = make_verified_identity(
        PodIdentityPurpose::WorkspaceBinding,
        NS,
        POD_NAME,
        POD_UID,
        &token_a,
    )
    .await;
    let digest_a = [21_u8; 32];

    // Pre-populate unrelated Pod B so invalidate_environment exercises the
    // full env_pods + pods + token_reviews invalidation path for Pod B.
    let mut facts_b = bound_workspace_facts(OTHER_ENV_ID, OTHER_POD_UID);
    facts_b.name = Some(OTHER_POD_NAME.to_owned());
    cache.observe_live_pod(NS, OTHER_POD_NAME, Some(&facts_b));

    let token_entered = Arc::new(Notify::new());
    let token_release = Arc::new(Notify::new());
    let pod_entered = Arc::new(Notify::new());
    let pod_release = Arc::new(Notify::new());

    let token_task = {
        let cache = Arc::clone(&cache);
        let entered = Arc::clone(&token_entered);
        let release = Arc::clone(&token_release);
        let id_a = id_a.clone();
        tokio::spawn(async move {
            cache
                .coalesce_token_review(
                    PodIdentityPurpose::WorkspaceBinding,
                    Some(digest_a),
                    None,
                    || async move {
                        entered.notify_one();
                        release.notified().await;
                        Ok(id_a)
                    },
                )
                .await
        })
    };
    let pod_task = {
        let cache = Arc::clone(&cache);
        let entered = Arc::clone(&pod_entered);
        let release = Arc::clone(&pod_release);
        tokio::spawn(async move {
            cache
                .coalesce_pod_lookup(NS, POD_NAME, || async move {
                    entered.notify_one();
                    release.notified().await;
                    Ok(Some(bound_workspace_facts(ENV_ID, POD_UID)))
                })
                .await
        })
    };

    token_entered.notified().await;
    pod_entered.notified().await;

    // Concurrent deletes of unrelated Pod B / Env B hit all three invalidation
    // entry points while Pod A's cold TokenReview and GET Pod are in flight.
    cache.invalidate_environment(Some(NS), OTHER_ENV_ID);
    cache.invalidate_pod(NS, OTHER_POD_NAME);
    cache.invalidate_pod_uid(OTHER_POD_UID);

    token_release.notify_one();
    pod_release.notify_one();

    assert_eq!(token_task.await.unwrap().unwrap().pod_uid(), POD_UID);
    assert_eq!(
        pod_task.await.unwrap().unwrap().and_then(|f| f.uid),
        Some(POD_UID.to_owned())
    );

    // Unrelated invalidations must NOT drop Pod A's fresh cache inserts.
    assert_eq!(
        cache.get_token_review(PodIdentityPurpose::WorkspaceBinding, digest_a),
        Some(id_a),
        "unrelated Pod/env invalidations must not drop Pod A's TokenReview insert"
    );
    assert_eq!(
        cache.get_pod(NS, POD_NAME).and_then(|f| f.uid),
        Some(POD_UID.to_owned()),
        "unrelated Pod/env invalidations must not drop Pod A's Pod metadata insert"
    );
    // And Pod B itself remains evicted.
    assert!(cache.get_pod(NS, OTHER_POD_NAME).is_none());
}

#[tokio::test]
async fn matching_pod_and_env_invalidations_still_reject_inflight_cold_inserts() {
    use tokio::sync::Notify;

    let cache = Arc::new(PodAttestationCache::default());
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token_a = jwt_with_exp(now_unix + 600, "pod-a-race");
    let id_a = make_verified_identity(
        PodIdentityPurpose::WorkspaceBinding,
        NS,
        POD_NAME,
        POD_UID,
        &token_a,
    )
    .await;

    // 1. invalidate_pod(NS, POD_NAME) rejects both in-flight TokenReview and GET Pod.
    let digest_1 = [31_u8; 32];
    let entered_1 = Arc::new(Notify::new());
    let release_1 = Arc::new(Notify::new());
    let t1 = {
        let cache = Arc::clone(&cache);
        let entered = Arc::clone(&entered_1);
        let release = Arc::clone(&release_1);
        let id_a = id_a.clone();
        tokio::spawn(async move {
            cache
                .coalesce_token_review(
                    PodIdentityPurpose::WorkspaceBinding,
                    Some(digest_1),
                    None,
                    || async move {
                        entered.notify_one();
                        release.notified().await;
                        Ok(id_a)
                    },
                )
                .await
        })
    };
    entered_1.notified().await;
    cache.invalidate_pod(NS, POD_NAME);
    release_1.notify_one();
    assert!(t1.await.unwrap().is_ok());
    assert!(
        cache
            .get_token_review(PodIdentityPurpose::WorkspaceBinding, digest_1)
            .is_none(),
        "invalidate_pod for the same Pod must reject in-flight TokenReview insert"
    );

    // 2. invalidate_environment(Some(NS), ENV_ID) rejects in-flight GET Pod for ENV_ID
    // even before ENV_ID has ever been cached, AND rejects in-flight TokenReview once
    // ENV_ID -> PodCoord is known.
    let entered_2 = Arc::new(Notify::new());
    let release_2 = Arc::new(Notify::new());
    let t2 = {
        let cache = Arc::clone(&cache);
        let entered = Arc::clone(&entered_2);
        let release = Arc::clone(&release_2);
        tokio::spawn(async move {
            cache
                .coalesce_pod_lookup(NS, POD_NAME, || async move {
                    entered.notify_one();
                    release.notified().await;
                    Ok(Some(bound_workspace_facts(ENV_ID, POD_UID)))
                })
                .await
        })
    };
    entered_2.notified().await;
    cache.invalidate_environment(Some(NS), ENV_ID);
    release_2.notify_one();
    assert!(t2.await.unwrap().unwrap().is_some());
    assert!(
        cache.get_pod(NS, POD_NAME).is_none(),
        "invalidate_environment for ENV_ID must reject in-flight GET Pod insert"
    );

    // Seed ENV_ID -> PodCoord, then race invalidate_environment with TokenReview.
    cache.observe_live_pod(NS, POD_NAME, Some(&bound_workspace_facts(ENV_ID, POD_UID)));
    let digest_3 = [32_u8; 32];
    let entered_3 = Arc::new(Notify::new());
    let release_3 = Arc::new(Notify::new());
    let t3 = {
        let cache = Arc::clone(&cache);
        let entered = Arc::clone(&entered_3);
        let release = Arc::clone(&release_3);
        let id_a = id_a.clone();
        tokio::spawn(async move {
            cache
                .coalesce_token_review(
                    PodIdentityPurpose::WorkspaceBinding,
                    Some(digest_3),
                    None,
                    || async move {
                        entered.notify_one();
                        release.notified().await;
                        Ok(id_a)
                    },
                )
                .await
        })
    };
    entered_3.notified().await;
    cache.invalidate_environment(Some(NS), ENV_ID);
    release_3.notify_one();
    assert!(t3.await.unwrap().is_ok());
    assert!(
        cache
            .get_token_review(PodIdentityPurpose::WorkspaceBinding, digest_3)
            .is_none(),
        "invalidate_environment for known bound Pod must reject in-flight TokenReview insert"
    );
}

#[tokio::test]
async fn invalidation_watermark_eviction_stays_bounded_and_fails_closed() {
    let cache = PodAttestationCache::default();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = jwt_with_exp(now_unix + 600, "overflow");
    let id = make_verified_identity(
        PodIdentityPurpose::WorkspaceBinding,
        NS,
        POD_NAME,
        POD_UID,
        &token,
    )
    .await;

    // Capture a start_seq before overflowing MAX_INVALIDATION_WATERMARKS.
    let stale_start_seq = cache.invalidation_epoch();
    for i in 0..(MAX_INVALIDATION_WATERMARKS + 32) {
        cache.invalidate_pod_uid(&format!("00000000-0000-4000-8000-{i:012}"));
    }

    let (uid_len, evicted_floor) = {
        let inner = cache.inner.lock().unwrap();
        (
            inner.invalidations.by_pod_uid.len(),
            inner.invalidations.evicted_floor,
        )
    };
    assert!(uid_len <= MAX_INVALIDATION_WATERMARKS);
    assert!(evicted_floor > stale_start_seq);

    // An ancient in-flight fetch predating evicted_floor fails closed.
    let old_digest = [41_u8; 32];
    cache.put_token_review_if_epoch(
        PodIdentityPurpose::WorkspaceBinding,
        old_digest,
        id.clone(),
        stale_start_seq,
    );
    assert!(
        cache
            .get_token_review(PodIdentityPurpose::WorkspaceBinding, old_digest)
            .is_none(),
        "in-flight fetch older than evicted_floor must fail closed"
    );

    // A fresh fetch started after the evictions caches normally.
    let fresh_start_seq = cache.invalidation_epoch();
    let fresh_digest = [42_u8; 32];
    cache.put_token_review_if_epoch(
        PodIdentityPurpose::WorkspaceBinding,
        fresh_digest,
        id.clone(),
        fresh_start_seq,
    );
    assert_eq!(
        cache.get_token_review(PodIdentityPurpose::WorkspaceBinding, fresh_digest),
        Some(id)
    );
}
