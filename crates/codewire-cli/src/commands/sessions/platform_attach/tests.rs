use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use codewire_client::{
    AttachSessionRequest, AttachSessionResponse, ClientError, EnvironmentSession,
    EnvironmentSessionAttachment, EnvironmentSessionOutputChunk, EnvironmentSessionState,
    attach_session_response,
};
use codewire_proto::codewire::v1 as proto;
use connectrpc::{
    ConnectError, ErrorCode, InboundStream, RequestContext, ServiceRequest, ServiceResult,
    ServiceStream,
};
use futures::StreamExt as _;
use tokio::io::AsyncWriteExt as _;

use super::*;
use crate::terminal_attach::WindowSizeWatch;

fn output_event(offset: u64, data: &[u8]) -> Result<AttachSessionResponse, ClientError> {
    Ok(AttachSessionResponse {
        event: Some(attach_session_response::Event::Output(Box::new(
            EnvironmentSessionOutputChunk {
                offset,
                next_offset: offset + data.len() as u64,
                data: data.to_vec(),
                ..Default::default()
            },
        ))),
        ..Default::default()
    })
}

fn exited_status(
    exit_code: i32,
    output_end_offset: u64,
) -> Result<AttachSessionResponse, ClientError> {
    Ok(AttachSessionResponse {
        event: Some(attach_session_response::Event::Status(Box::new(
            codewire_client::AttachSessionStatus {
                session: Some(EnvironmentSession {
                    session_id: "session-11111111-1111-4111-8111-111111111111".into(),
                    name: "sh".into(),
                    state: EnvironmentSessionState::Exited.into(),
                    pty: true,
                    exit_code: Some(exit_code),
                    output_end_offset,
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            },
        ))),
        ..Default::default()
    })
}

fn test_attachment() -> (
    tokio::sync::mpsc::Sender<Result<AttachSessionResponse, ClientError>>,
    tokio::sync::mpsc::Receiver<AttachSessionRequest>,
    EnvironmentSessionAttachment,
) {
    let (input_tx, input_rx) = tokio::sync::mpsc::channel(8);
    let (_err_tx, err_rx) = tokio::sync::watch::channel(None);
    let (output_tx, output_rx) = tokio::sync::mpsc::channel(8);
    let driver = tokio::spawn(std::future::pending::<()>());
    let attachment = EnvironmentSessionAttachment::from_parts(input_tx, err_rx, output_rx, driver);
    (output_tx, input_rx, attachment)
}

/// #6371 (2): `cw attach` to an already-ended PTY session at a terminal replays
/// its output, prints the restart prompt, sends no resize or stdin, and stays
/// open until `Ctrl+B r` (restart).
#[tokio::test]
async fn attach_to_ended_session_replays_output_and_waits_for_ctrl_b_r() {
    let (output_tx, mut input_rx, attachment) = test_attachment();
    output_tx.send(output_event(0, b"hi\r\n")).await.unwrap();
    output_tx.send(exited_status(3, 4)).await.unwrap();
    drop(output_tx);

    let (mut stdin_writer, stdin_reader) = tokio::io::duplex(64);
    let handle = tokio::spawn(async move {
        let mut input_stream = InputStream::default();
        let mut screen = SessionScreen::new(false);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut lost = 0;
        let sizes = reattach::PtySizes::new(WindowSizeWatch::new(false), &screen);
        let result = drive_platform_attachment(
            attachment,
            0,
            &mut input_stream,
            TerminalMode::EndedAttach,
            AttachKind::Attach,
            true,
            &mut screen,
            sizes,
            stdin_reader,
            &mut stdout,
            &mut stderr,
            std::future::pending(),
            &mut lost,
        )
        .await;
        (result, stdout, stderr)
    });

    // Give the loop time to replay output, receive the terminal status and
    // observe EOF on the output stream: it must stay open, not return at once.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !handle.is_finished(),
        "cw attach to an ended session must stay open until Ctrl+B r or Ctrl+C"
    );
    assert!(
        input_rx.try_recv().is_err(),
        "ended attach must never send resize or stdin frames"
    );

    stdin_writer.write_all(b"\x02r").await.unwrap();
    let (result, stdout, stderr) = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("Ctrl+B r must end the wait")
        .unwrap();
    assert_eq!(result.expect("restart exit"), AttachExit::Restart);
    assert_eq!(stdout, b"hi\r\n");
    let stderr_text = String::from_utf8_lossy(&stderr);
    assert!(
        stderr_text.contains("[cw] session exited; Ctrl+B r restarts, Ctrl+C leaves"),
        "unexpected stderr: {stderr_text:?}"
    );
    assert!(input_rx.try_recv().is_err());
}

/// #6371 (2): while staying open on an ended session, regular keys are ignored
/// (never sent to the daemon) and `Ctrl+C` leaves cleanly.
#[tokio::test]
async fn attach_to_ended_session_ignores_regular_keys_and_leaves_on_ctrl_c() {
    let (output_tx, mut input_rx, attachment) = test_attachment();
    output_tx.send(output_event(0, b"hi\r\n")).await.unwrap();
    output_tx.send(exited_status(3, 4)).await.unwrap();
    drop(output_tx);

    let (mut stdin_writer, stdin_reader) = tokio::io::duplex(64);
    let handle = tokio::spawn(async move {
        let mut input_stream = InputStream::default();
        let mut screen = SessionScreen::new(false);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut lost = 0;
        let sizes = reattach::PtySizes::new(WindowSizeWatch::new(false), &screen);
        let result = drive_platform_attachment(
            attachment,
            0,
            &mut input_stream,
            TerminalMode::EndedAttach,
            AttachKind::Attach,
            true,
            &mut screen,
            sizes,
            stdin_reader,
            &mut stdout,
            &mut stderr,
            std::future::pending(),
            &mut lost,
        )
        .await;
        (result, stdout, stderr)
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    stdin_writer.write_all(b"ignored").await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !handle.is_finished(),
        "regular keys on an ended session must keep waiting"
    );
    assert!(
        input_rx.try_recv().is_err(),
        "regular keys on an ended session must never be forwarded"
    );

    stdin_writer.write_all(&[0x03]).await.unwrap();
    let (result, stdout, _) = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("Ctrl+C must leave")
        .unwrap();
    assert_eq!(result.expect("terminal exit"), AttachExit::Terminal);
    assert_eq!(stdout, b"hi\r\n");
}

struct MockSessionService {
    session_state: proto::EnvironmentSessionState,
    exit_code: Option<i32>,
    output: Vec<u8>,
    attach_calls: AtomicUsize,
    fail_first_attach_precondition: bool,
}

#[allow(refining_impl_trait)]
impl proto::EnvironmentSessionService for MockSessionService {
    async fn launch_session(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, proto::LaunchSessionRequest>,
    ) -> ServiceResult<proto::LaunchSessionResponse> {
        Err(ConnectError::unimplemented("unused"))
    }

    async fn list_sessions(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, proto::ListSessionsRequest>,
    ) -> ServiceResult<proto::ListSessionsResponse> {
        Err(ConnectError::unimplemented("unused"))
    }

    async fn get_session(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, proto::GetSessionRequest>,
    ) -> ServiceResult<proto::GetSessionResponse> {
        connectrpc::Response::ok(proto::GetSessionResponse {
            session: Some(proto::EnvironmentSession {
                session_id: request.view().session_id.to_owned(),
                name: "job".into(),
                state: self.session_state.into(),
                pty: true,
                exit_code: self.exit_code,
                output_end_offset: self.output.len() as u64,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        })
    }

    async fn stop_session(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, proto::StopSessionRequest>,
    ) -> ServiceResult<proto::StopSessionResponse> {
        Err(ConnectError::unimplemented("unused"))
    }

    async fn restart_session(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, proto::RestartSessionRequest>,
    ) -> ServiceResult<proto::RestartSessionResponse> {
        Err(ConnectError::unimplemented("unused"))
    }

    async fn send_session_input(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, proto::SendSessionInputRequest>,
    ) -> ServiceResult<proto::SendSessionInputResponse> {
        Err(ConnectError::unimplemented("unused"))
    }

    async fn read_session_output(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, proto::ReadSessionOutputRequest>,
    ) -> ServiceResult<proto::ReadSessionOutputResponse> {
        Err(ConnectError::unimplemented("unused"))
    }

    async fn attach_session(
        &self,
        _ctx: RequestContext,
        mut requests: InboundStream<proto::AttachSessionRequest>,
    ) -> ServiceResult<ServiceStream<proto::AttachSessionResponse>> {
        let _open = requests.next().await;
        let attempt = self.attach_calls.fetch_add(1, Ordering::SeqCst);
        let items: Vec<Result<proto::AttachSessionResponse, ConnectError>> =
            if self.fail_first_attach_precondition && attempt == 0 {
                vec![Err(ConnectError::failed_precondition(
                    "local environment session can't take this request now; it may have ended",
                ))]
            } else {
                vec![
                    Ok(proto::AttachSessionResponse {
                        event: Some(proto::attach_session_response::Event::Output(Box::new(
                            proto::EnvironmentSessionOutputChunk {
                                offset: 0,
                                next_offset: self.output.len() as u64,
                                data: self.output.clone(),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    }),
                    Ok(proto::AttachSessionResponse {
                        event: Some(proto::attach_session_response::Event::Status(Box::new(
                            proto::AttachSessionStatus {
                                session: Some(proto::EnvironmentSession {
                                    session_id: "session-11111111-1111-4111-8111-111111111111"
                                        .into(),
                                    name: "job".into(),
                                    state: self.session_state.into(),
                                    pty: true,
                                    exit_code: self.exit_code,
                                    output_end_offset: self.output.len() as u64,
                                    ..Default::default()
                                })
                                .into(),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    }),
                ]
            };
        connectrpc::Response::stream_ok(futures::stream::iter(items))
    }
}

async fn spawn_mock_target(
    service: Arc<MockSessionService>,
) -> (EnvironmentSessionTarget, tokio::task::JoinHandle<()>) {
    let router = connectrpc::Router::new()
        .add_service(service)
        .into_axum_router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let config = codewire_client::ClientConfig::new(format!("http://{addr}")).unwrap();
    let client = codewire_client::CodewireClient::with_http(
        config,
        codewire_client::StaticTokenProvider::new("synthetic-token").unwrap(),
        reqwest::Client::builder()
            .http2_prior_knowledge()
            .build()
            .unwrap(),
    )
    .unwrap();
    let target = EnvironmentSessionTarget::Platform {
        target: config::CurrentTargetConfig::default(),
        org_id: "org".into(),
        environment_id: "env".into(),
        host: None,
        hibernated: false,
        client: Box::new(client),
    };
    (target, server)
}

fn live_pty_session() -> EnvironmentSessionView {
    EnvironmentSessionView {
        session_id: "session-11111111-1111-4111-8111-111111111111".into(),
        name: "job".into(),
        parent_session_id: String::new(),
        cleanup_unknown: false,
        started_at: String::new(),
        launch_generation: 1,
        state: "Running".into(),
        command: vec!["sh".into()],
        working_dir: "/workspace".into(),
        pty: true,
        exit_code: None,
        output_end_offset: 0,
        output_start_offset: 0,
        status_message: String::new(),
    }
}

/// #6371 (1): when an older guest daemon refuses the initial resize on a fast
/// foreground `cw run` with `FailedPrecondition`, refreshing the session sees
/// that it has already ended, switches to an ended attachment without resizing,
/// replays its output and returns with its exit status.
#[tokio::test]
async fn foreground_run_recovers_from_failed_precondition_when_session_already_ended() {
    let service = Arc::new(MockSessionService {
        session_state: proto::EnvironmentSessionState::Exited,
        exit_code: Some(3),
        output: b"run-output-1\nrun-output-2\n".to_vec(),
        attach_calls: AtomicUsize::new(0),
        fail_first_attach_precondition: true,
    });
    let (target, server) = spawn_mock_target(Arc::clone(&service)).await;
    let mut session = live_pty_session();

    // First attempt: live PTY attachment receives FailedPrecondition before any output.
    let (output_tx, _input_rx, attachment) = test_attachment();
    output_tx
        .send(Err(ClientError::from(ConnectError::failed_precondition(
            "local environment session can't take this request now; it may have ended",
        ))))
        .await
        .unwrap();
    let mut input_stream = InputStream::default();
    let mut screen = SessionScreen::new(false);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut lost = 0;
    let (_stdin_w, stdin_r) = tokio::io::duplex(64);
    let sizes = reattach::PtySizes::new(WindowSizeWatch::new(false), &screen);
    let failure = drive_platform_attachment(
        attachment,
        0,
        &mut input_stream,
        TerminalMode::LivePty,
        AttachKind::Run,
        true,
        &mut screen,
        sizes,
        stdin_r,
        &mut stdout,
        &mut stderr,
        std::future::pending(),
        &mut lost,
    )
    .await
    .expect_err("first attempt should classify live PTY FailedPrecondition");
    let AttachFailure::LivePtyPrecondition {
        output_offset,
        error,
    } = failure
    else {
        panic!("expected LivePtyPrecondition, got {failure:?}");
    };
    assert_eq!(output_offset, 0);
    assert_eq!(error.code(), ErrorCode::FailedPrecondition);

    // Recovery checks `get_session`, sees Exited (3), and refreshes `session`.
    let mut next_offset = 0;
    recover_ended_precondition(
        &target,
        &mut session,
        &mut next_offset,
        AttachFailure::LivePtyPrecondition {
            output_offset,
            error,
        },
    )
    .await
    .expect("ended session should trigger recovery instead of surfacing FailedPrecondition");
    assert!(session_is_terminal(&session));
    assert_eq!(session.exit_code, Some(3));
    assert_eq!(next_offset, 0);
    assert_eq!(
        TerminalMode::for_session(&session, AttachKind::Run),
        TerminalMode::OutputOnly
    );

    // Second attempt: OutputOnly (no resize), replays output and returns Terminal.
    let EnvironmentSessionTarget::Platform {
        org_id,
        environment_id,
        client,
        ..
    } = &target
    else {
        unreachable!();
    };
    service.attach_calls.store(1, Ordering::SeqCst);
    let attachment = client
        .attach_session(codewire_client::AttachSessionOpen {
            org_id: org_id.clone(),
            environment_id: environment_id.clone(),
            session_id: session.session_id.clone(),
            output_offset: 0,
            ..Default::default()
        })
        .await
        .unwrap();
    let (_stdin_w2, stdin_r2) = tokio::io::duplex(64);
    let sizes2 = reattach::PtySizes::new(WindowSizeWatch::new(false), &screen);
    let exit = drive_platform_attachment(
        attachment,
        0,
        &mut input_stream,
        TerminalMode::OutputOnly,
        AttachKind::Run,
        true,
        &mut screen,
        sizes2,
        stdin_r2,
        &mut stdout,
        &mut stderr,
        std::future::pending(),
        &mut lost,
    )
    .await
    .expect("second attempt must replay and end cleanly");
    assert_eq!(exit, AttachExit::Terminal);
    assert_eq!(stdout, b"run-output-1\nrun-output-2\n");
    assert_eq!(session.exit_code, Some(3));
    server.abort();
}

/// Genuine `FailedPrecondition` errors on a still-running session must never be
/// hidden by ended-session recovery.
#[tokio::test]
async fn failed_precondition_on_live_session_still_errors() {
    let service = Arc::new(MockSessionService {
        session_state: proto::EnvironmentSessionState::Running,
        exit_code: None,
        output: Vec::new(),
        attach_calls: AtomicUsize::new(0),
        fail_first_attach_precondition: true,
    });
    let (target, server) = spawn_mock_target(service).await;
    let mut session = live_pty_session();
    let mut output_offset = 0;

    let result = recover_ended_precondition(
        &target,
        &mut session,
        &mut output_offset,
        AttachFailure::LivePtyPrecondition {
            output_offset: 0,
            error: ClientError::from(ConnectError::failed_precondition(
                "local environment daemon is not ready for sessions",
            )),
        },
    )
    .await;
    let err = result.expect_err("still-running session must surface FailedPrecondition");
    assert!(
        err.to_string().contains("daemon is not ready for sessions"),
        "unexpected error: {err:#}"
    );
    server.abort();
}
