//! Browser and browser-session client tests against a synthetic Connect server.

use buffa::Message as _;
use buffa_types::Timestamp;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::{ClientConfig, StaticTokenProvider};

const SECRET_CDP_URL: &str = "wss://cdp.example.test/connect?token=cwb_secret_ticket";

fn running_browser() -> EnvironmentBrowser {
    EnvironmentBrowser {
        state: EnvironmentBrowserState::Running.into(),
        running: Some(EnvironmentBrowserRunning {
            port: 9222,
            headless: true,
            viewport_width: 1280,
            viewport_height: 720,
            started_at: Some(Timestamp::from_unix(1_795_000_000, 0)).into(),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}

fn stopped_browser() -> EnvironmentBrowser {
    EnvironmentBrowser {
        state: EnvironmentBrowserState::Stopped.into(),
        ..Default::default()
    }
}

fn sample_session(status: BrowserSessionStatus) -> BrowserSession {
    BrowserSession {
        session_id: "env_123".into(),
        org_id: "org_123".into(),
        status: status.into(),
        headless: true,
        viewport_width: 1280,
        viewport_height: 720,
        created_at: Some(Timestamp::from_unix(1_795_000_000, 0)).into(),
        expires_at: Some(Timestamp::from_unix(1_795_000_900, 0)).into(),
        ..Default::default()
    }
}

async fn serve(server: &MockServer, service: &str, rpc: &str, body: Vec<u8>) {
    Mock::given(method("POST"))
        .and(path(format!("/codewire.v1.{service}/{rpc}")))
        .and(header("authorization", "Bearer test-token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(body),
        )
        .expect(1)
        .mount(server)
        .await;
}

fn client(server: &MockServer) -> CodewireClient {
    CodewireClient::with_http(
        ClientConfig::new(server.uri()).expect("server URL"),
        StaticTokenProvider::new("test-token").expect("token"),
        reqwest::Client::new(),
    )
    .expect("client")
}

#[tokio::test]
async fn environment_browser_rpcs_route_cleanly_and_redact_connect_url_in_debug() {
    let server = MockServer::start().await;
    serve(
        &server,
        "EnvironmentBrowserService",
        "StartBrowser",
        StartBrowserResponse {
            browser: Some(running_browser()).into(),
            connect_url: SECRET_CDP_URL.into(),
            connect_url_expires_at: Some(Timestamp::from_unix(1_795_000_900, 0)).into(),
            ..Default::default()
        }
        .encode_to_vec(),
    )
    .await;
    serve(
        &server,
        "EnvironmentBrowserService",
        "GetBrowser",
        GetBrowserResponse {
            browser: Some(running_browser()).into(),
            ..Default::default()
        }
        .encode_to_vec(),
    )
    .await;
    serve(
        &server,
        "EnvironmentBrowserService",
        "MintBrowserConnectUrl",
        MintBrowserConnectUrlResponse {
            connect_url: SECRET_CDP_URL.into(),
            expires_at: Some(Timestamp::from_unix(1_795_000_900, 0)).into(),
            ..Default::default()
        }
        .encode_to_vec(),
    )
    .await;
    serve(
        &server,
        "EnvironmentBrowserService",
        "StopBrowser",
        StopBrowserResponse {
            browser: Some(stopped_browser()).into(),
            ..Default::default()
        }
        .encode_to_vec(),
    )
    .await;

    let client = client(&server);
    let started = client
        .start_browser(StartBrowserRequest {
            org_id: "org_123".into(),
            environment_id: "env_123".into(),
            headless: Some(true),
            viewport_width: 1280,
            viewport_height: 720,
            ..Default::default()
        })
        .await
        .expect("start_browser");
    assert_eq!(started.browser.as_option(), Some(&running_browser()));
    assert_eq!(started.connect_url, SECRET_CDP_URL);
    assert!(!format!("{started:?}").contains("cwb_secret_ticket"));

    let fetched = client
        .get_browser(GetBrowserRequest {
            org_id: "org_123".into(),
            environment_id: "env_123".into(),
            ..Default::default()
        })
        .await
        .expect("get_browser");
    assert_eq!(fetched.browser.as_option(), Some(&running_browser()));

    let minted = client
        .mint_browser_connect_url(MintBrowserConnectUrlRequest {
            org_id: "org_123".into(),
            environment_id: "env_123".into(),
            ..Default::default()
        })
        .await
        .expect("mint_browser_connect_url");
    assert_eq!(minted.connect_url, SECRET_CDP_URL);
    assert!(!format!("{minted:?}").contains("cwb_secret_ticket"));

    let stopped = client
        .stop_browser(StopBrowserRequest {
            org_id: "org_123".into(),
            environment_id: "env_123".into(),
            ..Default::default()
        })
        .await
        .expect("stop_browser");
    assert_eq!(stopped.browser.as_option(), Some(&stopped_browser()));
}

#[tokio::test]
async fn browser_session_rpcs_route_cleanly_and_redact_connect_url_in_debug() {
    let server = MockServer::start().await;
    serve(
        &server,
        "BrowserSessionService",
        "CreateBrowserSession",
        CreateBrowserSessionResponse {
            session: Some(sample_session(BrowserSessionStatus::Running)).into(),
            connect_url: SECRET_CDP_URL.into(),
            connect_url_expires_at: Some(Timestamp::from_unix(1_795_000_900, 0)).into(),
            ..Default::default()
        }
        .encode_to_vec(),
    )
    .await;
    serve(
        &server,
        "BrowserSessionService",
        "GetBrowserSession",
        GetBrowserSessionResponse {
            session: Some(sample_session(BrowserSessionStatus::Running)).into(),
            connect_url: SECRET_CDP_URL.into(),
            connect_url_expires_at: Some(Timestamp::from_unix(1_795_000_900, 0)).into(),
            ..Default::default()
        }
        .encode_to_vec(),
    )
    .await;
    serve(
        &server,
        "BrowserSessionService",
        "ListBrowserSessions",
        ListBrowserSessionsResponse {
            sessions: vec![sample_session(BrowserSessionStatus::Running)],
            ..Default::default()
        }
        .encode_to_vec(),
    )
    .await;
    serve(
        &server,
        "BrowserSessionService",
        "GetBrowserSessionConnectUrl",
        GetBrowserSessionConnectUrlResponse {
            connect_url: SECRET_CDP_URL.into(),
            expires_at: Some(Timestamp::from_unix(1_795_000_900, 0)).into(),
            ..Default::default()
        }
        .encode_to_vec(),
    )
    .await;
    serve(
        &server,
        "BrowserSessionService",
        "DestroyBrowserSession",
        DestroyBrowserSessionResponse {
            session: Some(sample_session(BrowserSessionStatus::Completed)).into(),
            ..Default::default()
        }
        .encode_to_vec(),
    )
    .await;

    let client = client(&server);
    let created = client
        .create_browser_session(CreateBrowserSessionRequest {
            org_id: "org_123".into(),
            headless: Some(true),
            timeout_seconds: 900,
            ..Default::default()
        })
        .await
        .expect("create_browser_session");
    assert_eq!(created.connect_url, SECRET_CDP_URL);
    assert!(!format!("{created:?}").contains("cwb_secret_ticket"));

    let fetched = client
        .get_browser_session(GetBrowserSessionRequest {
            org_id: "org_123".into(),
            session_id: "env_123".into(),
            include_connect_url: true,
            ..Default::default()
        })
        .await
        .expect("get_browser_session");
    assert_eq!(fetched.connect_url, SECRET_CDP_URL);
    assert!(!format!("{fetched:?}").contains("cwb_secret_ticket"));

    let listed = client
        .list_browser_sessions(ListBrowserSessionsRequest {
            org_id: "org_123".into(),
            include_ended: false,
            ..Default::default()
        })
        .await
        .expect("list_browser_sessions");
    assert_eq!(listed.sessions.len(), 1);

    let url = client
        .get_browser_session_connect_url(GetBrowserSessionConnectUrlRequest {
            org_id: "org_123".into(),
            session_id: "env_123".into(),
            ..Default::default()
        })
        .await
        .expect("get_browser_session_connect_url");
    assert_eq!(url.connect_url, SECRET_CDP_URL);
    assert!(!format!("{url:?}").contains("cwb_secret_ticket"));

    let destroyed = client
        .destroy_browser_session(DestroyBrowserSessionRequest {
            org_id: "org_123".into(),
            session_id: "env_123".into(),
            ..Default::default()
        })
        .await
        .expect("destroy_browser_session");
    assert_eq!(
        destroyed
            .session
            .as_option()
            .and_then(|s| s.status.as_known()),
        Some(BrowserSessionStatus::Completed)
    );
}
