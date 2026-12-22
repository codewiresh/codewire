use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, header};
use codewire_daemon::client::SessionClient;
use codewire_daemon::execution::ProcessExecution;
use codewire_daemon::local_transport::{local_transport, with_local_connections};
use codewire_daemon::{Config, DaemonAuthToken, serve_grpc_with_incoming};
use futures_util::{SinkExt as _, StreamExt as _};
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tonic::transport::Endpoint;

use super::super::preview_error;
use super::*;
use crate::api::preview::PreviewUpstream;
use crate::api::test_state;

async fn test_api_state() -> ApiState {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(50))
        .connect_lazy("postgres://synthetic:synthetic@127.0.0.1:1/synthetic")
        .unwrap();
    test_state::offline(pool).await
}

const DAEMON_TOKEN: &str = "synthetic-preview-ws-daemon-token";
const HOST: &str = "web-abcde-acme.preview.test";
const NAMESPACE: &str = "sandboxes";
const ENV_ID: &str = "abcde-preview-ws";
const VALID_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

async fn in_process_daemon(temp: &Path) -> SessionClient {
    let workspace_root = temp.join("workspace");
    let home_root = temp.join("home");
    std::fs::create_dir_all(&workspace_root).unwrap();
    std::fs::create_dir_all(&home_root).unwrap();
    let config = Config {
        interception: None,
        listen_addr: "in-process".into(),
        workspace_root,
        home_root,
        mount_roots: Vec::new(),
        file_roots: Vec::new(),
        auth_token: DaemonAuthToken::new(DAEMON_TOKEN).unwrap(),
        process_execution: ProcessExecution::Native,
        credential_bridge: None,
        host: None,
        launch_projection: None,
        managed_credential_clients: Default::default(),
        session_working_dir: None,
        sandbox_server_url: None,
        cache_env: Vec::new(),
    };
    let (connector, local) = local_transport();
    let network = tokio_stream::empty::<std::io::Result<TcpStream>>();
    tokio::spawn(async move {
        let _ = serve_grpc_with_incoming(
            config,
            with_local_connections(network, local),
            std::future::pending(),
        )
        .await;
    });
    let channel = Endpoint::from_static("http://codewire-daemon.local")
        .connect_with_connector(tower::service_fn(move |_| {
            let connector = connector.clone();
            async move { connector.connect().await.map(TokioIo::new) }
        }))
        .await
        .unwrap();
    SessionClient::from_channel(channel, DAEMON_TOKEN).unwrap()
}

/// A real WebSocket echo server on `127.0.0.1:0` that records the upgrade
/// request headers it received and echoes every text and binary frame back.
async fn ws_echo_server() -> (u16, Arc<Mutex<Vec<HeaderMap>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let recorded = Arc::clone(&recorded);
            tokio::spawn(async move {
                #[expect(
                    clippy::result_large_err,
                    reason = "tungstenite accept_hdr_async callback error is fixed by the crate"
                )]
                let callback =
                    |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                     mut resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                        recorded.lock().unwrap().push(req.headers().clone());
                        if let Some(proto) = req.headers().get("sec-websocket-protocol") {
                            resp.headers_mut()
                                .insert("sec-websocket-protocol", proto.clone());
                        }
                        resp.headers_mut().insert(
                            HeaderName::from_static("clear-site-data"),
                            HeaderValue::from_static("\"cookies\""),
                        );
                        resp.headers_mut().append(
                            header::SET_COOKIE,
                            HeaderValue::from_static("app_ws=1; Path=/"),
                        );
                        resp.headers_mut().append(
                            header::SET_COOKIE,
                            HeaderValue::from_static("evil=1; Domain=.preview.test"),
                        );
                        Ok(resp)
                    };
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(stream, callback).await else {
                    return;
                };
                while let Some(Ok(message)) = ws.next().await {
                    match message {
                        Message::Text(text) => {
                            if ws
                                .send(Message::Text(format!("echo:{text}").into()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Message::Binary(data) => {
                            if ws.send(Message::Binary(data)).await.is_err() {
                                break;
                            }
                        }
                        Message::Ping(payload) => {
                            if ws.send(Message::Pong(payload)).await.is_err() {
                                break;
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            });
        }
    });
    (port, seen)
}

fn sample_target(port: u16, namespace: &str, access: &str) -> PreviewTarget {
    PreviewTarget {
        port_id: "port-ws-1".to_owned(),
        port: i32::from(port),
        env_id: ENV_ID.to_owned(),
        access: access.to_owned(),
        created_by: "user-1".to_owned(),
        state: "running".to_owned(),
        suspended: false,
        hibernated: false,
        pod_ip: "127.0.0.1".to_owned(),
        namespace: namespace.to_owned(),
        isolation_tier: "standard".to_owned(),
        org_admits_streams: true,
    }
}

fn sample_host_match() -> PreviewHostMatch {
    PreviewHostMatch {
        org_id: "org-1".to_owned(),
        label: "web".to_owned(),
        env_prefix: "abcde".to_owned(),
    }
}

async fn spawn_proxy_server(
    state: ApiState,
    target: PreviewTarget,
    monitor_config: MonitorConfig,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = Router::new().fallback(move |mut req: Request<Body>| {
        let state = state.clone();
        let target = target.clone();
        async move {
            let slot = state
                .preview_upstream
                .try_acquire_preview_slot(HOST)
                .expect("preview slot available");
            match inspect_upgrade(&mut req) {
                UpgradeRequest::WebSocket { key, on_upgrade } => {
                    let uri = req.uri().clone();
                    let headers = req.headers().clone();
                    proxy_websocket_with_config(
                        &state,
                        &uri,
                        &headers,
                        false,
                        HOST,
                        sample_host_match(),
                        target,
                        key,
                        on_upgrade,
                        slot,
                        RevalidationAuth::Public,
                        monitor_config,
                    )
                    .await
                }
                UpgradeRequest::Invalid(message) => preview_error(StatusCode::BAD_REQUEST, message),
                UpgradeRequest::None => preview_error(StatusCode::BAD_REQUEST, "expected upgrade"),
            }
        }
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

#[test]
fn inspect_upgrade_accepts_valid_rfc6455_handshake_and_rejects_malformed_requests() {
    let mut normal = Request::get("/index.html").body(Body::empty()).unwrap();
    assert!(matches!(inspect_upgrade(&mut normal), UpgradeRequest::None));

    let mut valid = Request::get("/hmr")
        .header(header::CONNECTION, "keep-alive, Upgrade")
        .header(header::UPGRADE, "WebSocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", VALID_KEY)
        .body(Body::empty())
        .unwrap();
    assert!(matches!(
        inspect_upgrade(&mut valid),
        UpgradeRequest::WebSocket { ref key, .. } if key == VALID_KEY
    ));

    let malformed_cases = [
        Request::post("/hmr")
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", VALID_KEY)
            .body(Body::empty())
            .unwrap(),
        Request::get("/hmr")
            .header(header::UPGRADE, "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", VALID_KEY)
            .body(Body::empty())
            .unwrap(),
        Request::get("/hmr")
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header("sec-websocket-version", "12")
            .header("sec-websocket-key", VALID_KEY)
            .body(Body::empty())
            .unwrap(),
        Request::get("/hmr")
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "not-16-bytes")
            .body(Body::empty())
            .unwrap(),
        Request::get("/hmr")
            .header(header::CONNECTION, "Upgrade, Sec-WebSocket-Key")
            .header(header::UPGRADE, "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", VALID_KEY)
            .body(Body::empty())
            .unwrap(),
    ];
    for mut request in malformed_cases {
        assert!(matches!(
            inspect_upgrade(&mut request),
            UpgradeRequest::Invalid(_)
        ));
    }
}

#[test]
fn valid_upstream_accept_requires_exact_rfc6455_accept_key_and_upgrade_headers() {
    let key = HeaderValue::from_static(VALID_KEY);
    let mut headers = HeaderMap::new();
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(
        SEC_WEBSOCKET_ACCEPT,
        HeaderValue::from_static("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
    );
    assert!(valid_upstream_accept(&headers, &key));

    let mut wrong_accept = headers.clone();
    wrong_accept.insert(
        SEC_WEBSOCKET_ACCEPT,
        HeaderValue::from_static("wrong-accept-value"),
    );
    assert!(!valid_upstream_accept(&wrong_accept, &key));

    let mut missing_upgrade = headers.clone();
    missing_upgrade.remove(header::UPGRADE);
    assert!(!valid_upstream_accept(&missing_upgrade, &key));

    let mut missing_connection = headers;
    missing_connection.remove(header::CONNECTION);
    assert!(!valid_upstream_accept(&missing_connection, &key));
}

#[tokio::test]
async fn forwarded_preview_websocket_carries_frames_bidirectionally_and_sanitizes_headers() {
    let temp = tempfile::tempdir().unwrap();
    let daemon = in_process_daemon(temp.path()).await;
    let (backend_port, seen) = ws_echo_server().await;

    let mut state = test_api_state().await;
    state.preview_upstream = PreviewUpstream::fixed(daemon);
    let proxy_addr = spawn_proxy_server(
        state,
        sample_target(backend_port, NAMESPACE, "public"),
        MonitorConfig::default(),
    )
    .await;

    let mut request = format!("ws://{proxy_addr}/ws/hmr?v=1")
        .into_client_request()
        .unwrap();
    let api_key = format!("Bearer cw_{}", "d".repeat(64));
    request.headers_mut().insert(
        header::CONNECTION,
        HeaderValue::from_static("Upgrade, X-Smuggled"),
    );
    request
        .headers_mut()
        .insert("x-smuggled", HeaderValue::from_static("never-forward"));
    request
        .headers_mut()
        .insert("x-codewire-user", HeaderValue::from_static("spoofed"));
    request.headers_mut().insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&api_key).unwrap(),
    );
    request.headers_mut().insert(
        header::COOKIE,
        HeaderValue::from_static("__Host-codewire-preview=secret-grant; app=ok"),
    );
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static("vite-hmr"),
    );

    let (mut ws, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        response.headers()[PREVIEW_SERVICE_HEADER],
        PREVIEW_SERVICE_NAME
    );
    assert_eq!(response.headers()["sec-websocket-protocol"], "vite-hmr");
    assert!(!response.headers().contains_key("clear-site-data"));
    assert_eq!(response.headers()[header::SET_COOKIE], "app_ws=1; Path=/");
    assert_eq!(
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .count(),
        1
    );

    // Exchange text and binary frames, keep open across a pause, then send again.
    ws.send(Message::Text("hello-preview".into()))
        .await
        .unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text("echo:hello-preview".into())
    );
    ws.send(Message::Binary(vec![1, 2, 3, 4].into()))
        .await
        .unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Binary(vec![1, 2, 3, 4].into())
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    ws.send(Message::Text("still-open".into())).await.unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text("echo:still-open".into())
    );

    let backend_headers = seen.lock().unwrap().first().cloned().unwrap();
    assert_eq!(backend_headers[header::HOST], HOST);
    assert_eq!(backend_headers["x-forwarded-host"], HOST);
    assert_eq!(backend_headers["x-forwarded-proto"], "https");
    assert_eq!(backend_headers[header::COOKIE], "app=ok");
    assert!(!backend_headers.contains_key(header::AUTHORIZATION));
    assert!(!backend_headers.contains_key("x-smuggled"));
    assert!(!backend_headers.contains_key("x-codewire-user"));

    let _ = ws.close(None).await;
}

#[tokio::test]
async fn pod_address_fallback_carries_preview_websockets() {
    let (backend_port, _) = ws_echo_server().await;
    let state = test_api_state().await;
    // Empty namespace forces the pod-address fallback path.
    let proxy_addr = spawn_proxy_server(
        state,
        sample_target(backend_port, "", "public"),
        MonitorConfig::default(),
    )
    .await;

    let (mut ws, response) = tokio_tungstenite::connect_async(format!("ws://{proxy_addr}/live"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    ws.send(Message::Text("via-pod-ip".into())).await.unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text("echo:via-pod-ip".into())
    );
    let _ = ws.close(None).await;
}

#[tokio::test]
async fn reserved_ports_and_idle_ports_refuse_websocket_upgrades() {
    let temp = tempfile::tempdir().unwrap();
    let daemon = in_process_daemon(temp.path()).await;
    let mut state = test_api_state().await;
    state.preview_upstream = PreviewUpstream::fixed(daemon);

    // Reserved debugging port 9222 must be refused with 403 before dialing.
    let reserved_addr = spawn_proxy_server(
        state.clone(),
        sample_target(9222, NAMESPACE, "public"),
        MonitorConfig::default(),
    )
    .await;
    let err = tokio_tungstenite::connect_async(format!("ws://{reserved_addr}/"))
        .await
        .unwrap_err();
    match err {
        tokio_tungstenite::tungstenite::Error::Http(response) => {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        other => panic!("expected HTTP 403 refusal, got {other:?}"),
    }

    // Closed port must return 503 plain text naming nothing listening.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    let idle_addr = spawn_proxy_server(
        state,
        sample_target(closed_port, NAMESPACE, "public"),
        MonitorConfig::default(),
    )
    .await;
    let err = tokio_tungstenite::connect_async(format!("ws://{idle_addr}/"))
        .await
        .unwrap_err();
    match err {
        tokio_tungstenite::tungstenite::Error::Http(response) => {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        other => panic!("expected HTTP 503 refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn open_preview_websocket_is_torn_down_on_replica_drain_and_idle_timeout() {
    let (backend_port, _) = ws_echo_server().await;

    // 1. Replica drain tears down an active WebSocket immediately.
    let state = test_api_state().await;
    let drain = state.drain.clone();
    let proxy_addr = spawn_proxy_server(
        state,
        sample_target(backend_port, "", "public"),
        MonitorConfig::default(),
    )
    .await;
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{proxy_addr}/drain"))
        .await
        .unwrap();
    ws.send(Message::Text("before-drain".into())).await.unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text("echo:before-drain".into())
    );
    drain.begin(Duration::from_millis(10));
    let ended = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("websocket must close on drain");
    assert!(
        matches!(ended, None | Some(Err(_)) | Some(Ok(Message::Close(_)))),
        "expected closed stream after drain, got {ended:?}"
    );

    // 2. Idle timeout tears down a silent WebSocket.
    let state = test_api_state().await;
    let proxy_addr = spawn_proxy_server(
        state,
        sample_target(backend_port, "", "public"),
        MonitorConfig {
            revalidate_interval: Duration::from_millis(60),
            idle_timeout: Duration::from_millis(50),
        },
    )
    .await;
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{proxy_addr}/idle"))
        .await
        .unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("silent websocket must close on idle timeout");
    assert!(
        matches!(ended, None | Some(Err(_)) | Some(Ok(Message::Close(_)))),
        "expected closed stream after idle timeout, got {ended:?}"
    );
}

#[tokio::test]
async fn upstream_non_101_and_invalid_101_fail_closed() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // Backend returning HTTP 403 instead of 101.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reject_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf).await;
        let _ = stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied")
            .await;
    });
    let state = test_api_state().await;
    let proxy_addr = spawn_proxy_server(
        state.clone(),
        sample_target(reject_port, "", "public"),
        MonitorConfig::default(),
    )
    .await;
    let err = tokio_tungstenite::connect_async(format!("ws://{proxy_addr}/"))
        .await
        .unwrap_err();
    match err {
        tokio_tungstenite::tungstenite::Error::Http(response) => {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        other => panic!("expected HTTP 403 passthrough, got {other:?}"),
    }

    // Backend returning 101 with a bogus Sec-WebSocket-Accept must fail closed with 503.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bogus_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: bogus\r\n\r\n",
            )
            .await;
    });
    let proxy_addr = spawn_proxy_server(
        state,
        sample_target(bogus_port, "", "public"),
        MonitorConfig::default(),
    )
    .await;
    let err = tokio_tungstenite::connect_async(format!("ws://{proxy_addr}/"))
        .await
        .unwrap_err();
    match err {
        tokio_tungstenite::tungstenite::Error::Http(response) => {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        other => panic!("expected HTTP 503 on bogus 101, got {other:?}"),
    }
}
