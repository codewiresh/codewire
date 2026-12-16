use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::any;
use buffa::Message as _;
use codewire_proto::codewire::v1::{
    ListMeshNetworksRequest, ListMeshNetworksResponse, MeshNetwork,
};
use codewire_server_core::AppError;
use codewire_server_core::auth::SESSION_COOKIE_NAME;
use codewire_tls::test_support::SyntheticPki;
use tokio::sync::Mutex;

use super::{
    MeshAdmissionConfigError, MeshNetworkAdmissionClient, PresentedMeshCredential,
    admit_mesh_network, extract_presented_credential,
};

#[derive(Debug, Clone)]
pub(super) struct RecordedMeshCall {
    pub(super) path: String,
    pub(super) authorization: Option<String>,
    pub(super) cookie: Option<String>,
    pub(super) org_id: String,
}

#[derive(Clone)]
pub(super) enum FakeMeshBehavior {
    Networks(Vec<String>),
    Status(StatusCode, &'static str),
    Redirect(String),
    Delay(Duration),
}

pub(super) struct FakeMeshServer {
    _pki: SyntheticPki,
    pub(super) client: MeshNetworkAdmissionClient,
    pub(super) calls: Arc<Mutex<Vec<RecordedMeshCall>>>,
    pub(super) behavior: Arc<Mutex<FakeMeshBehavior>>,
}

impl FakeMeshServer {
    pub(super) async fn start(behavior: FakeMeshBehavior) -> Self {
        Self::start_with_timeout(behavior, Duration::from_secs(5)).await
    }

    pub(super) async fn start_with_timeout(behavior: FakeMeshBehavior, timeout: Duration) -> Self {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let behavior = Arc::new(Mutex::new(behavior));
        let calls_for_app = Arc::clone(&calls);
        let behavior_for_app = Arc::clone(&behavior);

        let app = Router::new().fallback(any(move |uri: Uri, headers: HeaderMap, body: Bytes| {
            let calls = Arc::clone(&calls_for_app);
            let behavior = Arc::clone(&behavior_for_app);
            async move {
                let org_id = ListMeshNetworksRequest::decode_from_slice(&body)
                    .map(|req| req.org_id)
                    .unwrap_or_default();
                calls.lock().await.push(RecordedMeshCall {
                    path: uri.path().to_owned(),
                    authorization: headers
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned),
                    cookie: headers
                        .get(COOKIE)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned),
                    org_id,
                });

                let current = behavior.lock().await.clone();
                match current {
                    FakeMeshBehavior::Networks(ids) => {
                        let response = ListMeshNetworksResponse {
                            networks: ids
                                .into_iter()
                                .map(|id| MeshNetwork {
                                    id,
                                    ..Default::default()
                                })
                                .collect(),
                            ..Default::default()
                        };
                        (
                            StatusCode::OK,
                            [(CONTENT_TYPE, "application/proto")],
                            response.encode_to_vec(),
                        )
                            .into_response()
                    }
                    FakeMeshBehavior::Status(status, connect_code) => {
                        let payload = serde_json::json!({
                            "code": connect_code,
                            "message": "synthetic mesh error"
                        })
                        .to_string();
                        (status, [(CONTENT_TYPE, "application/json")], payload).into_response()
                    }
                    FakeMeshBehavior::Redirect(target) => {
                        (StatusCode::FOUND, [(LOCATION, target)], Bytes::new()).into_response()
                    }
                    FakeMeshBehavior::Delay(duration) => {
                        tokio::time::sleep(duration).await;
                        StatusCode::OK.into_response()
                    }
                }
            }
        }));

        let pki = SyntheticPki::new("localhost");
        let addr = pki.serve(app).await;
        let url = format!("https://localhost:{}", addr.port());
        let client = MeshNetworkAdmissionClient::for_test_with_timeout(&url, &pki.roots, timeout);
        Self {
            _pki: pki,
            client,
            calls,
            behavior,
        }
    }
}

fn coded_parts(result: Result<(), AppError>) -> (StatusCode, &'static str) {
    match result.expect_err("expected coded error") {
        AppError::Coded { status, code, .. } => (status, code),
        other => panic!("expected AppError::Coded, got {other:?}"),
    }
}

#[test]
fn config_unset_disables_admission_and_partial_or_plaintext_fails_closed() {
    assert!(
        MeshNetworkAdmissionClient::from_values(None, None)
            .unwrap()
            .is_none()
    );
    assert!(
        MeshNetworkAdmissionClient::from_values(Some("  "), Some(""))
            .unwrap()
            .is_none()
    );

    let roots = "/etc/codewire/mesh-ca.crt";
    let https = "https://codewire-mesh.dev.svc.cluster.local:8443";
    assert_eq!(
        MeshNetworkAdmissionClient::from_values(Some(https), None).unwrap_err(),
        MeshAdmissionConfigError::IncompleteTlsConfig
    );
    assert_eq!(
        MeshNetworkAdmissionClient::from_values(None, Some(roots)).unwrap_err(),
        MeshAdmissionConfigError::IncompleteTlsConfig
    );
    for bad_url in [
        "http://codewire-mesh.dev.svc.cluster.local:8080",
        "https://codewire-mesh.dev.svc.cluster.local:8443/path",
        "https://user:pass@codewire-mesh.dev.svc.cluster.local:8443",
    ] {
        assert_eq!(
            MeshNetworkAdmissionClient::from_values(Some(bad_url), Some(roots)).unwrap_err(),
            MeshAdmissionConfigError::InvalidTlsOrigin,
            "must reject {bad_url}"
        );
    }
    assert_eq!(
        MeshNetworkAdmissionClient::from_values(Some(https), Some("relative/ca.crt")).unwrap_err(),
        MeshAdmissionConfigError::InvalidTlsOrigin
    );

    assert!(
        MeshNetworkAdmissionClient::from_values(Some(https), Some(roots))
            .unwrap()
            .is_some()
    );
}

#[test]
fn credential_extraction_accepts_exactly_one_and_redacts_debug() {
    let mut bearer_headers = HeaderMap::new();
    bearer_headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer cw_secret_123"),
    );
    let bearer = extract_presented_credential(&bearer_headers).expect("bearer");
    assert_eq!(
        bearer,
        PresentedMeshCredential::Authorization("Bearer cw_secret_123".to_owned())
    );
    assert!(!format!("{bearer:?}").contains("cw_secret_123"));

    let mut cookie_headers = HeaderMap::new();
    cookie_headers.insert(
        COOKIE,
        HeaderValue::from_str(&format!(
            "unrelated=1; {SESSION_COOKIE_NAME}=sess_secret_456; theme=dark"
        ))
        .unwrap(),
    );
    let session = extract_presented_credential(&cookie_headers).expect("session");
    assert_eq!(
        session,
        PresentedMeshCredential::Session("sess_secret_456".to_owned())
    );
    assert!(!format!("{session:?}").contains("sess_secret_456"));

    // Ambiguous: both Cookie and Authorization.
    let mut both = HeaderMap::new();
    both.insert(AUTHORIZATION, HeaderValue::from_static("Bearer cw_a"));
    both.insert(
        COOKIE,
        HeaderValue::from_str(&format!("{SESSION_COOKIE_NAME}=sess_a")).unwrap(),
    );
    assert!(extract_presented_credential(&both).is_none());

    // Ambiguous: two session cookies.
    let mut two_sessions = HeaderMap::new();
    two_sessions.insert(
        COOKIE,
        HeaderValue::from_str(&format!(
            "{SESSION_COOKIE_NAME}=one; {SESSION_COOKIE_NAME}=two"
        ))
        .unwrap(),
    );
    assert!(extract_presented_credential(&two_sessions).is_none());

    // Missing: no credential.
    assert!(extract_presented_credential(&HeaderMap::new()).is_none());
}

#[tokio::test]
async fn forwards_exact_bearer_credential_once_to_list_mesh_networks_and_admits_member() {
    let mesh = FakeMeshServer::start(FakeMeshBehavior::Networks(vec![
        "other-net".to_owned(),
        "team-net".to_owned(),
    ]))
    .await;

    let result = admit_mesh_network(
        Some(&mesh.client),
        "org-123",
        Some("team-net"),
        Some(PresentedMeshCredential::Authorization(
            "Bearer cw_live_token_abc".to_owned(),
        )),
    )
    .await;
    assert!(
        result.is_ok(),
        "member network must be admitted: {result:?}"
    );

    let calls = mesh.calls.lock().await;
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].path,
        "/codewire.v1.MeshNetworkService/ListMeshNetworks"
    );
    assert_eq!(calls[0].org_id, "org-123");
    assert_eq!(
        calls[0].authorization.as_deref(),
        Some("Bearer cw_live_token_abc")
    );
    assert_eq!(calls[0].cookie, None);
}

#[tokio::test]
async fn forwards_only_session_cookie_and_refuses_nonexistent_or_non_member_with_same_404() {
    let mesh =
        FakeMeshServer::start(FakeMeshBehavior::Networks(vec!["allowed-net".to_owned()])).await;

    let nonexistent = admit_mesh_network(
        Some(&mesh.client),
        "org-123",
        Some("no-such-network"),
        Some(PresentedMeshCredential::Session("sess_xyz".to_owned())),
    )
    .await;
    assert_eq!(
        coded_parts(nonexistent),
        (StatusCode::NOT_FOUND, "network_not_found")
    );

    // Non-member: Mesh returns empty list (or PermissionDenied); caller gets
    // the exact same 404 network_not_found so existence is never leaked.
    *mesh.behavior.lock().await = FakeMeshBehavior::Networks(vec![]);
    let not_a_member_empty = admit_mesh_network(
        Some(&mesh.client),
        "org-123",
        Some("private-net"),
        Some(PresentedMeshCredential::Session("sess_xyz".to_owned())),
    )
    .await;
    assert_eq!(
        coded_parts(not_a_member_empty),
        (StatusCode::NOT_FOUND, "network_not_found")
    );

    *mesh.behavior.lock().await =
        FakeMeshBehavior::Status(StatusCode::FORBIDDEN, "permission_denied");
    let not_a_member_denied = admit_mesh_network(
        Some(&mesh.client),
        "org-123",
        Some("private-net"),
        Some(PresentedMeshCredential::Session("sess_xyz".to_owned())),
    )
    .await;
    assert_eq!(
        coded_parts(not_a_member_denied),
        (StatusCode::NOT_FOUND, "network_not_found")
    );

    let calls = mesh.calls.lock().await;
    assert_eq!(calls.len(), 3);
    for call in calls.iter() {
        assert_eq!(call.authorization, None);
        assert_eq!(
            call.cookie.as_deref(),
            Some(format!("{SESSION_COOKIE_NAME}=sess_xyz").as_str())
        );
    }
}

#[tokio::test]
async fn mesh_timeout_unreachable_and_redirect_fail_503_without_following_redirect() {
    // 1. Timeout -> 503 mesh_unavailable.
    let slow = FakeMeshServer::start_with_timeout(
        FakeMeshBehavior::Delay(Duration::from_secs(2)),
        Duration::from_millis(150),
    )
    .await;
    let timed_out = admit_mesh_network(
        Some(&slow.client),
        "org-123",
        Some("team-net"),
        Some(PresentedMeshCredential::Authorization(
            "Bearer cw_timeout_tok".to_owned(),
        )),
    )
    .await;
    assert_eq!(
        coded_parts(timed_out),
        (StatusCode::SERVICE_UNAVAILABLE, "mesh_unavailable")
    );

    // 2. Redirect -> 503 mesh_unavailable, and the redirect target is NEVER hit.
    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let redirect_hits_clone = Arc::clone(&redirect_hits);
    let sink_app = Router::new().fallback(any(move || {
        let hits = Arc::clone(&redirect_hits_clone);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }
    }));
    let sink_pki = SyntheticPki::new("localhost");
    let sink_addr = sink_pki.serve(sink_app).await;
    let redirect_target = format!("https://localhost:{}/steal", sink_addr.port());

    let redirecting = FakeMeshServer::start(FakeMeshBehavior::Redirect(redirect_target)).await;
    let redirected = admit_mesh_network(
        Some(&redirecting.client),
        "org-123",
        Some("team-net"),
        Some(PresentedMeshCredential::Authorization(
            "Bearer cw_never_redirect".to_owned(),
        )),
    )
    .await;
    assert_eq!(
        coded_parts(redirected),
        (StatusCode::SERVICE_UNAVAILABLE, "mesh_unavailable")
    );
    assert_eq!(
        redirect_hits.load(Ordering::SeqCst),
        0,
        "redirect target must never receive forwarded credentials"
    );

    // 3. Unreachable port -> 503 mesh_unavailable.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = listener.local_addr().unwrap().port();
    drop(listener);
    let unreachable_client = MeshNetworkAdmissionClient::for_test(
        &format!("https://localhost:{closed_port}"),
        &sink_pki.roots,
    );
    let unreachable = admit_mesh_network(
        Some(&unreachable_client),
        "org-123",
        Some("team-net"),
        Some(PresentedMeshCredential::Authorization(
            "Bearer cw_unreachable".to_owned(),
        )),
    )
    .await;
    assert_eq!(
        coded_parts(unreachable),
        (StatusCode::SERVICE_UNAVAILABLE, "mesh_unavailable")
    );
}

#[tokio::test]
async fn unset_network_or_unconfigured_client_makes_zero_mesh_calls() {
    let mesh = FakeMeshServer::start(FakeMeshBehavior::Networks(vec![])).await;

    // Network unset -> no Mesh call.
    assert!(
        admit_mesh_network(
            Some(&mesh.client),
            "org-123",
            None,
            Some(PresentedMeshCredential::Authorization(
                "Bearer cw_unused".to_owned()
            )),
        )
        .await
        .is_ok()
    );

    // Client unconfigured -> check is off.
    assert!(
        admit_mesh_network(None, "org-123", Some("no-such-network"), None)
            .await
            .is_ok()
    );

    // Configured client + network set + missing credential -> fails closed 503
    // without calling Mesh.
    let missing_cred =
        admit_mesh_network(Some(&mesh.client), "org-123", Some("team-net"), None).await;
    assert_eq!(
        coded_parts(missing_cred),
        (StatusCode::SERVICE_UNAVAILABLE, "mesh_unavailable")
    );

    assert_eq!(mesh.calls.lock().await.len(), 0);
}
