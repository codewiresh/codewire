//! Lifecycle tests for `browser.cdp.v1` against a fake Chromium executable and
//! an in-process loopback HTTP server emulating Chromium's `/json/version` and
//! `/json/list` CDP endpoints.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use codewire_daemon_proto::DaemonAuthToken;
use tokio::net::TcpListener;
use tonic::Code;

use super::*;
use crate::credential_bridge::CredentialBridge;

/// Fake Chromium binary: records its argv (and runtime dir path) into files
/// beside itself, then sleeps until signalled.
pub(super) const FAKE_CHROMIUM: &str = r#"#!/bin/sh
printf '%s\n' "$@" >"$0.args"
printf 'started\n' >>"$0.starts"
trap 'exit 0' TERM INT
while true; do sleep 0.05; done
"#;

/// Fake Chromium that exits immediately (simulating a port conflict or missing
/// user-namespace sandbox).
const EXITING_CHROMIUM: &str = r#"#!/bin/sh
echo 'chromium failed to start' >&2
exit 1
"#;

pub(super) struct MockCdpServer {
    pub(super) port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl MockCdpServer {
    pub(super) async fn start(valid_version: bool, page_target: bool) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = std::str::from_utf8(&buf[..n]).unwrap_or("");
                    let body = if req.starts_with("GET /json/version ") {
                        if valid_version {
                            format!(
                                r#"{{"Browser":"Chrome/156.0","webSocketDebuggerUrl":"ws://127.0.0.1:{port}/devtools/browser/11111111-2222-3333-4444-555555555555"}}"#
                            )
                        } else {
                            r#"{"webSocketDebuggerUrl":"ws://169.254.169.254:9222/devtools/browser/evil"}"#.into()
                        }
                    } else if req.starts_with("GET /json/list ") {
                        if page_target {
                            r#"[{"id":"page-1","type":"page","url":"about:blank"}]"#.into()
                        } else {
                            r#"[{"id":"bg-1","type":"background_page","url":""}]"#.into()
                        }
                    } else {
                        String::new()
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self { port, task }
    }
}

impl Drop for MockCdpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Creates a temp directory on an executable filesystem (target dir) so fake
/// Chromium test scripts run even on hosts where `/tmp` is mounted `noexec`.
pub(super) fn exec_tempdir() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp");
    std::fs::create_dir_all(&base).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

pub(super) fn config(home: &Path) -> Config {
    Config {
        interception: None,
        listen_addr: "unused:0".into(),
        workspace_root: home.to_path_buf(),
        home_root: home.to_path_buf(),
        mount_roots: Vec::new(),
        file_roots: Vec::new(),
        auth_token: DaemonAuthToken::new("browser-test-token").unwrap(),
        process_execution: crate::execution::ProcessExecution::Native,
        credential_bridge: None,
        managed_credential_clients: Default::default(),
        host: None,
        launch_projection: None,
        session_working_dir: None,
        sandbox_server_url: None,
    }
}

struct Fixture {
    _temp: tempfile::TempDir,
    engine: SessionEngine,
    browser: Browser,
    chromium: PathBuf,
    cdp: MockCdpServer,
}

impl Fixture {
    async fn build(
        script: Option<&str>,
        valid_version: bool,
        page_target: bool,
        start_timeout: Duration,
    ) -> Self {
        let temp = exec_tempdir();
        let chromium = temp.path().join("fake-chromium");
        if let Some(script) = script {
            std::fs::write(&chromium, script).unwrap();
            std::fs::set_permissions(&chromium, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let cdp = MockCdpServer::start(valid_version, page_target).await;
        let cfg = config(temp.path());
        let engine = SessionEngine::new(&cfg, CredentialBridge::new(None));
        let browser = Browser::new(
            &cfg,
            engine.clone(),
            WorkloadSockets::default(),
            Layout {
                chromium: chromium.to_string_lossy().into_owned(),
                port: cdp.port,
                start_timeout,
            },
        );
        Self {
            _temp: temp,
            engine,
            browser,
            chromium,
            cdp,
        }
    }

    fn recorded_args(&self) -> Vec<String> {
        let path = format!("{}.args", self.chromium.display());
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(String::from)
            .collect()
    }

    fn starts(&self) -> usize {
        let path = format!("{}.starts", self.chromium.display());
        std::fs::read_to_string(path)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }

    async fn finish(self) {
        let _ = self.browser.stop().await;
        self.engine.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn start_get_idempotent_stop_and_restart_with_new_options_and_cleanup() {
    let fixture = Fixture::build(Some(FAKE_CHROMIUM), true, true, START_TIMEOUT).await;

    let initial = fixture.browser.get().await.unwrap();
    assert_eq!(initial.state, v1::BrowserState::Stopped as i32);

    // Default StartBrowser is headless 1280x720 with no proxy.
    let started = fixture
        .browser
        .start(v1::StartBrowserRequest::default())
        .await
        .unwrap();
    assert_eq!(started.state, v1::BrowserState::Running as i32);
    let running = started.running.as_ref().unwrap();
    assert!(running.headless);
    assert_eq!(running.viewport_width, 1280);
    assert_eq!(running.viewport_height, 720);
    assert_eq!(running.port, u32::from(fixture.cdp.port));
    assert_eq!(fixture.starts(), 1);

    let args = fixture.recorded_args();
    assert!(args.iter().any(|arg| arg == "--headless=new"));
    assert!(args.iter().any(|arg| arg == "--window-size=1280,720"));
    assert!(args.iter().any(|arg| arg == "--disable-dev-shm-usage"));
    assert!(args.iter().any(|arg| arg == "--no-first-run"));
    assert!(
        args.iter()
            .any(|arg| arg == "--disable-renderer-backgrounding")
    );
    assert!(
        !args.iter().any(|arg| arg == "--no-sandbox"),
        "managed browser must never disable Chromium's kernel sandbox"
    );
    assert!(args.iter().any(|arg| arg == "about:blank"));
    assert!(!args.iter().any(|arg| arg.starts_with("--proxy-server=")));
    let user_data_dir = args
        .iter()
        .find_map(|arg| arg.strip_prefix("--user-data-dir="))
        .expect("user-data-dir flag")
        .to_owned();
    let runtime_dir = Path::new(&user_data_dir).parent().unwrap().to_path_buf();
    assert!(runtime_dir.exists(), "runtime dir exists while running");

    // Second start while running is idempotent (no restart).
    let second = fixture
        .browser
        .start(v1::StartBrowserRequest {
            headless: Some(true),
            viewport_width: 1920,
            viewport_height: 1080,
            proxy_server: String::new(),
        })
        .await
        .unwrap();
    assert_eq!(second.running.as_ref().unwrap().viewport_width, 1280);
    assert_eq!(fixture.starts(), 1);

    // Stop removes the runtime directory cleanly.
    let stopped = fixture.browser.stop().await.unwrap();
    assert_eq!(stopped.state, v1::BrowserState::Stopped as i32);
    for _ in 0..40 {
        if !runtime_dir.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !runtime_dir.exists(),
        "runtime dir {} must be removed on stop",
        runtime_dir.display()
    );

    // Restart with new viewport + proxy passes updated options over stdin.
    let restarted = fixture
        .browser
        .start(v1::StartBrowserRequest {
            headless: Some(true),
            viewport_width: 1920,
            viewport_height: 1080,
            proxy_server: "http://proxy.example.com:8080".into(),
        })
        .await
        .unwrap();
    assert_eq!(restarted.state, v1::BrowserState::Running as i32);
    let r = restarted.running.as_ref().unwrap();
    assert_eq!(r.viewport_width, 1920);
    assert_eq!(r.viewport_height, 1080);
    assert_eq!(fixture.starts(), 2);
    let new_args = fixture.recorded_args();
    assert!(new_args.iter().any(|arg| arg == "--window-size=1920,1080"));
    assert!(
        new_args
            .iter()
            .any(|arg| arg == "--proxy-server=http://proxy.example.com:8080")
    );

    fixture.finish().await;
}

#[tokio::test]
async fn headed_browser_requires_running_desktop() {
    let fixture = Fixture::build(Some(FAKE_CHROMIUM), true, true, START_TIMEOUT).await;

    let refused = fixture
        .browser
        .start(v1::StartBrowserRequest {
            headless: Some(false),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::FailedPrecondition);

    fixture.engine.display().set(true);
    let started = fixture
        .browser
        .start(v1::StartBrowserRequest {
            headless: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!started.running.as_ref().unwrap().headless);
    assert!(
        !fixture
            .recorded_args()
            .iter()
            .any(|arg| arg == "--headless=new")
    );

    fixture.finish().await;
}

#[tokio::test]
async fn missing_chromium_reports_unavailable_and_refuses_start() {
    let fixture = Fixture::build(None, true, true, START_TIMEOUT).await;

    let read = fixture.browser.get().await.unwrap();
    assert_eq!(read.state, v1::BrowserState::Unavailable as i32);
    let err = fixture
        .browser
        .start(v1::StartBrowserRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);

    fixture.finish().await;
}

#[tokio::test]
async fn early_chromium_exit_fails_immediately_even_if_port_answers() {
    let fixture = Fixture::build(Some(EXITING_CHROMIUM), true, true, START_TIMEOUT).await;

    let err = fixture
        .browser
        .start(v1::StartBrowserRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);

    fixture.finish().await;
}

#[tokio::test]
async fn invalid_cdp_version_url_or_missing_page_target_never_reads_as_ready() {
    let bad_version =
        Fixture::build(Some(FAKE_CHROMIUM), false, true, Duration::from_millis(600)).await;
    let err = bad_version
        .browser
        .start(v1::StartBrowserRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::DeadlineExceeded);
    bad_version.finish().await;

    let no_page =
        Fixture::build(Some(FAKE_CHROMIUM), true, false, Duration::from_millis(600)).await;
    let err = no_page
        .browser
        .start(v1::StartBrowserRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::DeadlineExceeded);
    no_page.finish().await;
}

#[tokio::test]
async fn invalid_options_are_refused_before_launching() {
    let fixture = Fixture::build(Some(FAKE_CHROMIUM), true, true, START_TIMEOUT).await;

    for req in [
        v1::StartBrowserRequest {
            viewport_width: 100,
            ..Default::default()
        },
        v1::StartBrowserRequest {
            proxy_server: "http://user:pass@proxy.example.com:8080".into(),
            ..Default::default()
        },
    ] {
        let err = fixture.browser.start(req).await.unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
    }
    assert_eq!(fixture.starts(), 0);

    fixture.finish().await;
}

#[test]
fn chunked_http_ok_body_is_decoded_and_oversize_rejected() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
    assert_eq!(
        parse_http_ok_body(raw, 64, false).unwrap().unwrap(),
        br#"{"a":1}"#
    );
    assert!(parse_http_ok_body(raw, 4, true).is_err());
    let not_found = b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}";
    assert!(parse_http_ok_body(not_found, 64, false).is_err());
}

#[tokio::test]
async fn read_http_ok_response_completes_without_eof_on_keep_alive_server() {
    let (mut client_io, mut server_io) = tokio::io::duplex(4096);
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        let _ = server_io.read(&mut buf).await.unwrap();
        let body = r#"{"webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/browser/test"}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length:{}\r\nContent-Type:application/json; charset=UTF-8\r\n\r\n{}",
            body.len(),
            body
        );
        server_io.write_all(response.as_bytes()).await.unwrap();
        server_io.flush().await.unwrap();
        // Hold the socket open like Chromium 156 ignoring Connection: close.
        let _ = done_rx.await;
    });

    let body = tokio::time::timeout(
        Duration::from_secs(2),
        read_http_ok_response(
            &mut client_io,
            b"GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:9222\r\nConnection: close\r\n\r\n",
            4096,
        ),
    )
    .await
    .expect("keep-alive HTTP/1.1 response must not wait for TCP EOF")
    .unwrap();
    assert!(
        std::str::from_utf8(&body)
            .unwrap()
            .contains("/devtools/browser/test")
    );
    let _ = done_tx.send(());
    server.await.unwrap();
}
