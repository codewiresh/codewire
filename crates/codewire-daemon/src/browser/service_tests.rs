//! The managed browser through the daemon's gRPC service: auth, host-daemon
//! refusal, and reserved-session enforcement on `codewire-browser`.

use std::os::unix::fs::PermissionsExt as _;

use codewire_daemon_proto::DAEMON_AUTH_TOKEN_HEADER;
use codewire_daemon_proto::daemon::v1::daemon_service_server::DaemonService as _;
use tonic::{Code, Request};

use super::lifecycle_tests::{FAKE_CHROMIUM, MockCdpServer, config, exec_tempdir};
use super::*;
use crate::service::DaemonServiceImpl;

const TOKEN: &str = "browser-test-token";

fn authorized<T>(message: T) -> Request<T> {
    let mut request = Request::new(message);
    request
        .metadata_mut()
        .insert(DAEMON_AUTH_TOKEN_HEADER, TOKEN.parse().unwrap());
    request
}

async fn service(home: &std::path::Path) -> (DaemonServiceImpl, MockCdpServer) {
    let chromium = home.join("fake-chromium");
    std::fs::write(&chromium, FAKE_CHROMIUM).unwrap();
    std::fs::set_permissions(&chromium, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cdp = MockCdpServer::start(true, true).await;
    let layout = Layout {
        chromium: chromium.to_string_lossy().into_owned(),
        port: cdp.port,
        start_timeout: START_TIMEOUT,
    };
    (
        DaemonServiceImpl::new(config(home)).with_browser_layout(layout),
        cdp,
    )
}

#[tokio::test]
async fn browser_rpcs_require_daemon_token() {
    let temp = exec_tempdir();
    let (service, _cdp) = service(temp.path()).await;
    for refused in [
        service
            .start_browser(Request::new(v1::StartBrowserRequest::default()))
            .await
            .map(|_| ()),
        service
            .get_browser(Request::new(v1::GetBrowserRequest {}))
            .await
            .map(|_| ()),
        service
            .stop_browser(Request::new(v1::StopBrowserRequest {}))
            .await
            .map(|_| ()),
    ] {
        assert_eq!(refused.unwrap_err().code(), Code::Unauthenticated);
    }
    let read = service
        .get_browser(authorized(v1::GetBrowserRequest {}))
        .await
        .unwrap()
        .into_inner()
        .browser
        .unwrap();
    assert_eq!(read.state, v1::BrowserState::Stopped as i32);
}

#[tokio::test]
async fn generic_session_calls_respect_reserved_browser_session() {
    let temp = exec_tempdir();
    let (service, _cdp) = service(temp.path()).await;

    let taken = service
        .launch_session(authorized(v1::LaunchSessionRequest {
            command: vec!["true".into()],
            name: BROWSER_SESSION_NAME.into(),
            ..Default::default()
        }))
        .await
        .unwrap_err();
    assert_eq!(taken.code(), Code::InvalidArgument);

    service
        .start_browser(authorized(v1::StartBrowserRequest::default()))
        .await
        .unwrap();
    let sessions = service
        .list_sessions(authorized(v1::ListSessionsRequest {}))
        .await
        .unwrap()
        .into_inner()
        .sessions;
    let session = sessions
        .iter()
        .find(|session| Browser::owns(session))
        .unwrap();
    let session_id = session.session_id.clone();

    let input = service
        .send_session_input(authorized(v1::SendSessionInputRequest {
            session_id: session_id.clone(),
            data: b"0\t100\t100\t9222\t\n".to_vec(),
        }))
        .await
        .unwrap_err();
    assert_eq!(input.code(), Code::FailedPrecondition);

    let restart = service
        .restart_session(authorized(v1::RestartSessionRequest {
            session_id: session_id.clone(),
            expected_launch_generation: None,
        }))
        .await
        .unwrap_err();
    assert_eq!(restart.code(), Code::FailedPrecondition);

    let stopped = service
        .stop_session(authorized(v1::StopSessionRequest {
            session_id: session_id.clone(),
        }))
        .await
        .unwrap()
        .into_inner()
        .session
        .unwrap();
    assert_ne!(stopped.state, v1::SessionLifecycleState::Running as i32);

    let after = service
        .get_browser(authorized(v1::GetBrowserRequest {}))
        .await
        .unwrap()
        .into_inner()
        .browser
        .unwrap();
    assert_eq!(after.state, v1::BrowserState::Stopped as i32);
}
