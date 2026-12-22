use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, Uri, header};
use axum::response::Response;
use codewire_proto::codewire::v1::{ListMeshNetworksRequest, MeshNetworkServiceClient};
use codewire_server_core::auth::hash_api_key;
use codewire_tls::test_support::SyntheticPki;
use codewire_tls::{ConnectOriginTransport, ServerTlsFiles, TlsListener};
use connectrpc::ErrorCode;
use connectrpc::client::{CallOptions, ClientConfig};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower::ServiceExt;

use super::{AppState, router_from_state, serve, serve_with_listeners};
use crate::Config;
use crate::config::{InternalTlsConfig, LocalMeshAuthorizationConfig};
use crate::store::{MemoryStore, MeshStore};

const ORG: &str = "org-mesh-no-store";
const API_KEY: &str = "cw_mesh-no-store";

fn config() -> Config {
    Config {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        internal_tls: None,
        base_url: "https://mesh.codewire.sh".to_string(),
        derp_url: None,
        derp_regions: Vec::new(),
        stun_servers: Vec::new(),
        database_url: None,
        mesh_authorization: None,
        derp_verify_addr: None,
        local_authorization: Some(LocalMeshAuthorizationConfig {
            organization_id: ORG.to_string(),
            api_key_hash: hash_api_key(API_KEY),
        }),
        nats: None,
    }
}

async fn get(path: &str, api_key: Option<&str>) -> Response {
    let mut request = Request::get(path);
    if let Some(api_key) = api_key {
        request = request.header(header::AUTHORIZATION, format!("Bearer {api_key}"));
    }
    router_from_state(AppState::new(config(), Arc::new(MemoryStore::new())))
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// `ListMeshNetworks` as a Connect GET (an idempotent method) for `org`.
fn list_networks_get(org: &str) -> String {
    format!(
        "/codewire.v1.MeshNetworkService/ListMeshNetworks?connect=v1&encoding=json&message=%7B%22orgId%22%3A%22{org}%22%7D"
    )
}

fn assert_never_shared_cached(response: &Response) {
    let headers = response.headers();
    assert_eq!(
        headers.get(header::CACHE_CONTROL).unwrap(),
        "no-store, private"
    );
    assert!(headers.get(header::ETAG).is_none());
    assert!(headers.get(header::LAST_MODIFIED).is_none());
}

#[tokio::test]
async fn connect_get_answers_are_never_shared_cached() {
    for (path, api_key, status) in [
        (list_networks_get(ORG), Some(API_KEY), StatusCode::OK),
        (list_networks_get(ORG), None, StatusCode::UNAUTHORIZED),
        (
            list_networks_get("foreign-org"),
            Some(API_KEY),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let response = get(&path, api_key).await;
        assert_eq!(response.status(), status, "{path} {api_key:?}");
        assert_never_shared_cached(&response);
    }
}

#[tokio::test]
async fn readiness_and_unknown_paths_are_never_shared_cached() {
    let ready = get("/readyz", None).await;
    assert_eq!(ready.status(), StatusCode::OK);
    assert_never_shared_cached(&ready);

    let missing = get("/no-such-route", None).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_never_shared_cached(&missing);
}

#[test]
fn hosted_mesh_without_nats_enables_store_recheck() {
    let local_state = AppState::new(config(), Arc::new(MemoryStore::new()));
    assert!(!super::should_run_store_recheck(&local_state));

    let pki = SyntheticPki::new("localhost");
    let hosted_config = Config {
        mesh_authorization: Some(crate::config::MeshAuthorizationConfig::for_test(
            "https://localhost:8088",
            "synthetic-secret",
            &pki.roots,
        )),
        local_authorization: None,
        ..config()
    };
    let hosted_state = AppState::new(hosted_config, Arc::new(MemoryStore::new()));
    assert!(
        super::should_run_store_recheck(&hosted_state),
        "single-replica / non-NATS hosted Mesh must run store_recheck for Dial member removal"
    );
}

async fn list_networks_over_tls(
    origin: &str,
    roots: &Path,
    org_id: &str,
    api_key: Option<&str>,
) -> Result<Vec<String>, connectrpc::ConnectError> {
    let transport = ConnectOriginTransport::for_origin(origin, roots).unwrap();
    let config = ClientConfig::new(origin.parse::<Uri>().unwrap())
        .with_default_timeout(Duration::from_secs(5));
    let client = MeshNetworkServiceClient::new(transport, config);
    let mut options = CallOptions::default();
    if let Some(api_key) = api_key {
        options = options
            .try_with_header(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {api_key}")).unwrap(),
            )
            .unwrap();
    }
    let response = client
        .list_mesh_networks_with_options(
            ListMeshNetworksRequest {
                org_id: org_id.to_owned(),
                ..Default::default()
            },
            options,
        )
        .await?;
    Ok(response
        .into_owned()
        .networks
        .into_iter()
        .map(|network| network.id)
        .collect())
}

#[tokio::test]
async fn internal_tls_listener_serves_list_networks_rejects_plaintext_and_reloads_rotated_cert() {
    let pki = SyntheticPki::new("localhost");
    let cert_file = pki.roots.with_file_name("tls.crt");
    let key_file = pki.roots.with_file_name("tls.key");

    let store = Arc::new(MemoryStore::new());
    store
        .network_create_with_owner(
            "existing-net",
            ORG,
            &format!("local-owner:{ORG}"),
            time::OffsetDateTime::now_utc(),
        )
        .await
        .unwrap();
    store
        .network_create_with_owner(
            "other-member-net",
            ORG,
            "different-network-owner",
            time::OffsetDateTime::now_utc(),
        )
        .await
        .unwrap();

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_tcp.local_addr().unwrap();
    let tls_files = ServerTlsFiles::new(cert_file.clone(), key_file.clone()).unwrap();
    let tls_listener = TlsListener::new(tls_tcp, tls_files).unwrap();

    let mut cfg = config();
    cfg.internal_tls = Some(InternalTlsConfig {
        bind_addr: tls_addr,
        cert_file: cert_file.clone(),
        key_file: key_file.clone(),
    });

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(serve_with_listeners(
        cfg,
        store,
        http_listener,
        Some(tls_listener),
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    let origin = format!("https://localhost:{}", tls_addr.port());

    // Verified HTTPS returns the caller's existing network and omits nonexistent ones.
    let networks = list_networks_over_tls(&origin, &pki.roots, ORG, Some(API_KEY))
        .await
        .unwrap();
    assert_eq!(networks, vec!["existing-net".to_owned()]);
    assert!(!networks.iter().any(|id| id == "nonexistent-net"));

    // Unauthenticated and cross-org calls fail closed over internal TLS.
    let unauth = list_networks_over_tls(&origin, &pki.roots, ORG, None)
        .await
        .unwrap_err();
    assert_eq!(unauth.code, ErrorCode::Unauthenticated);

    let foreign = list_networks_over_tls(&origin, &pki.roots, "foreign-org", Some(API_KEY))
        .await
        .unwrap_err();
    assert_eq!(foreign.code, ErrorCode::PermissionDenied);

    // Untrusted CA roots are rejected.
    let other_pki = SyntheticPki::new("localhost");
    assert!(
        list_networks_over_tls(&origin, &other_pki.roots, ORG, Some(API_KEY))
            .await
            .is_err(),
        "untrusted CA roots must be rejected"
    );

    // Plaintext HTTP against the internal TLS listener is rejected.
    let plaintext = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{}/healthz", tls_addr.port()))
        .timeout(Duration::from_secs(2))
        .send()
        .await;
    assert!(
        plaintext.is_err(),
        "plaintext HTTP to internal TLS listener must fail"
    );

    // Rotate the leaf certificate and key on disk; new handshakes reload
    // without restarting Mesh.
    std::fs::copy(other_pki.roots.with_file_name("tls.crt"), &cert_file).unwrap();
    std::fs::copy(other_pki.roots.with_file_name("tls.key"), &key_file).unwrap();

    let after_rotation_old_roots =
        list_networks_over_tls(&origin, &pki.roots, ORG, Some(API_KEY)).await;
    assert!(
        after_rotation_old_roots.is_err(),
        "old CA must no longer verify the rotated certificate"
    );

    let after_rotation_new_roots =
        list_networks_over_tls(&origin, &other_pki.roots, ORG, Some(API_KEY))
            .await
            .unwrap();
    assert_eq!(after_rotation_new_roots, vec!["existing-net".to_owned()]);

    let _ = shutdown_tx.send(());
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn serve_fails_fast_when_internal_tls_files_are_missing() {
    let dir = std::env::temp_dir().join(format!("cw-mesh-missing-tls-{}", uuid::Uuid::new_v4()));
    let mut cfg = config();
    cfg.internal_tls = Some(InternalTlsConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        cert_file: dir.join("missing.crt"),
        key_file: dir.join("missing.key"),
    });

    let err = serve(cfg, async {}).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("validate codewire-mesh internal TLS identity"),
        "unexpected startup error: {err:#}"
    );
}
