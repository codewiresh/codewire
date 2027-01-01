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
            None,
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

    stdin_writer.write_all(b"\x1dr").await.unwrap();
    let (result, stdout, stderr) = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("Ctrl-] r must end the wait")
        .unwrap();
    assert_eq!(result.expect("restart exit"), AttachExit::Restart);
    assert_eq!(stdout, b"hi\r\n");
    let stderr_text = String::from_utf8_lossy(&stderr);
    assert!(
        stderr_text.contains("[cw] session exited; Ctrl-] r restarts, Ctrl+C leaves"),
        "unexpected stderr: {stderr_text:?}"
    );
    assert!(input_rx.try_recv().is_err());
}

/// #4601: a run that did not take over the terminal (such as `cw run --no-tty`
/// at a terminal) must emit no terminal-mode reset sequences when it exits.
#[tokio::test]
async fn output_only_run_at_a_terminal_writes_no_terminal_mode_reset_sequences() {
    let (output_tx, _input_rx, attachment) = test_attachment();
    output_tx
        .send(output_event(0, b"hi\r\nx86_64\r\n"))
        .await
        .unwrap();
    output_tx.send(exited_status(0, 12)).await.unwrap();
    drop(output_tx);

    let (_stdin_writer, stdin_reader) = tokio::io::duplex(64);
    let mut input_stream = InputStream::default();
    // Simulate stdout being a live terminal (`SessionScreen::new(true)`).
    let mut screen = SessionScreen::new(true);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut lost = 0;
    let sizes = reattach::PtySizes::new(WindowSizeWatch::new(false), &screen);
    let result = drive_platform_attachment(
        attachment,
        0,
        &mut input_stream,
        TerminalMode::OutputOnly,
        AttachKind::Run,
        true,
        &mut screen,
        None,
        sizes,
        stdin_reader,
        &mut stdout,
        &mut stderr,
        std::future::pending(),
        &mut lost,
    )
    .await;
    assert_eq!(result.expect("terminal exit"), AttachExit::Terminal);
    screen.release_to(&mut stdout);
    assert_eq!(
        stdout, b"hi\r\nx86_64\r\n",
        "non-TTY run must emit zero bytes after command output"
    );
    assert!(stderr.is_empty());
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
            None,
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
        setup: None,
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
        program_status: None,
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
        None,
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
        None,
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

fn non_pty_exited_status(
    exit_code: i32,
    output_end_offset: u64,
) -> Result<AttachSessionResponse, ClientError> {
    Ok(AttachSessionResponse {
        event: Some(attach_session_response::Event::Status(Box::new(
            codewire_client::AttachSessionStatus {
                session: Some(EnvironmentSession {
                    session_id: "session-11111111-1111-4111-8111-111111111111".into(),
                    name: "counter".into(),
                    state: EnvironmentSessionState::Exited.into(),
                    pty: false,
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

/// #5351: `cw attach` to a running non-PTY session reads navigation keys
/// without forwarding other keystrokes or resizing, and detaches cleanly on
/// `Ctrl+B d` while leaving the session running.
#[tokio::test]
async fn attach_to_running_non_pty_session_detaches_on_ctrl_b_d_without_forwarding_keys() {
    let (output_tx, mut input_rx, attachment) = test_attachment();
    output_tx
        .send(output_event(0, b"tick 0\ntick 1\n"))
        .await
        .unwrap();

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
            TerminalMode::NonPtyAttach,
            AttachKind::Attach,
            true,
            &mut screen,
            None,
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
    // Regular input, Ctrl-C, and unbound Ctrl-] sequences must neither end the
    // attachment nor reach the remote session.
    stdin_writer.write_all(b"ignored\x03\x1dx").await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !handle.is_finished(),
        "regular keys and Ctrl-C must not end a running non-PTY attach"
    );
    assert!(
        input_rx.try_recv().is_err(),
        "non-PTY attach must never forward keystrokes or resizes"
    );

    stdin_writer.write_all(b"\x1dd").await.unwrap();
    let (result, stdout, _) = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("Ctrl-] d must detach a non-PTY session")
        .unwrap();
    assert_eq!(result.expect("detach exit"), AttachExit::Detached);
    assert_eq!(stdout, b"tick 0\ntick 1\n");

    let detach = input_rx
        .try_recv()
        .expect("detaching a live non-PTY attachment sends Detach");
    assert!(
        matches!(
            detach.input,
            Some(codewire_client::attach_session_request::Input::Detach(_))
        ),
        "expected Detach frame, got {detach:?}"
    );
    assert!(
        input_rx.try_recv().is_err(),
        "no extra input frames should be sent on detach"
    );
    drop(output_tx);
}

/// #5351: `cw attach` to a running non-PTY session handles every `Ctrl+B`
/// navigation key just like a PTY session, without forwarding stdin.
#[tokio::test]
async fn attach_to_running_non_pty_session_supports_navigation_keys() {
    let cases = [
        (b"\x1dh".as_slice(), AttachExit::PreviousSession),
        (b"\x1dl".as_slice(), AttachExit::NextSession),
        (b"\x1dk".as_slice(), AttachExit::PreviousEnvironment),
        (b"\x1dj".as_slice(), AttachExit::NextEnvironment),
        (b"\x1dw".as_slice(), AttachExit::OpenWorkspaces),
        (b"\x1da".as_slice(), AttachExit::AttentionJump),
        (b"\x1dc".as_slice(), AttachExit::NewSession),
        (b"\x1dn".as_slice(), AttachExit::NewEnvironment),
        (b"\x1dr".as_slice(), AttachExit::Restart),
    ];
    for (keys, expected) in cases {
        let (_output_tx, mut input_rx, attachment) = test_attachment();
        let (mut stdin_writer, stdin_reader) = tokio::io::duplex(64);
        let handle = tokio::spawn(async move {
            let mut input_stream = InputStream::default();
            let mut screen = SessionScreen::new(false);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut lost = 0;
            let sizes = reattach::PtySizes::new(WindowSizeWatch::new(false), &screen);
            drive_platform_attachment(
                attachment,
                0,
                &mut input_stream,
                TerminalMode::NonPtyAttach,
                AttachKind::Attach,
                true,
                &mut screen,
                None,
                sizes,
                stdin_reader,
                &mut stdout,
                &mut stderr,
                std::future::pending(),
                &mut lost,
            )
            .await
        });

        stdin_writer.write_all(keys).await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("navigation key must exit attachment")
            .unwrap();
        assert_eq!(result.expect("navigation exit"), expected);
        assert!(
            input_rx.try_recv().is_err(),
            "navigation on non-PTY attach must not send stdin or resize frames"
        );
    }
}

/// #5351: once a non-PTY session exits while attached, `Ctrl+B d` leaves as
/// `Terminal` (not `Detached`) without claiming the session is still running.
#[tokio::test]
async fn attach_to_non_pty_session_leaves_as_terminal_after_session_exits() {
    let (output_tx, mut input_rx, attachment) = test_attachment();
    output_tx.send(output_event(0, b"done\n")).await.unwrap();
    output_tx.send(non_pty_exited_status(0, 5)).await.unwrap();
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
            TerminalMode::NonPtyAttach,
            AttachKind::Attach,
            true,
            &mut screen,
            None,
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
    assert!(
        !handle.is_finished(),
        "ended non-PTY attach must wait for Ctrl+B r or leave"
    );

    stdin_writer.write_all(b"\x1dd").await.unwrap();
    let (result, stdout, stderr) = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("Ctrl-] d after exit must leave")
        .unwrap();
    assert_eq!(result.expect("terminal exit"), AttachExit::Terminal);
    assert_eq!(stdout, b"done\n");
    assert!(
        String::from_utf8_lossy(&stderr)
            .contains("[cw] session exited; Ctrl-] r restarts, Ctrl+C leaves")
    );
    assert!(
        input_rx.try_recv().is_err(),
        "leaving an ended session must not send Detach or stdin"
    );
}

#[cfg(unix)]
const NON_PTY_ATTACH_PTY_CHILD_ENV: &str = "CW_NON_PTY_ATTACH_PTY_CHILD";

#[cfg(unix)]
#[test]
fn non_pty_attach_pty_child_process() {
    if std::env::var_os(NON_PTY_ATTACH_PTY_CHILD_ENV).is_none() {
        return;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let (exit, inputs) = runtime.block_on(async {
        let mut session = live_pty_session();
        session.pty = false;
        let mode = TerminalMode::for_session(&session, AttachKind::Attach);
        let (output_tx, mut input_rx, attachment) = test_attachment();
        output_tx
            .send(output_event(0, b"tick 0\ntick 1\n"))
            .await
            .unwrap();
        let mut input_stream = InputStream::default();
        let mut screen = SessionScreen::new(false);
        let mut raw_mode = None;
        let mut lost = 0;
        let exit = attach_platform_environment_session(
            attachment,
            0,
            &mut input_stream,
            mode,
            AttachKind::Attach,
            true,
            &mut screen,
            &mut raw_mode,
            None,
            std::future::pending(),
            &mut lost,
        )
        .await
        .expect("attach should detach cleanly");
        drop(raw_mode);
        drop(output_tx);
        let mut inputs = Vec::new();
        while let Ok(request) = input_rx.try_recv() {
            let label = match request.input {
                Some(codewire_client::attach_session_request::Input::Detach(_)) => "Detach",
                Some(codewire_client::attach_session_request::Input::Resize(_)) => "Resize",
                Some(
                    codewire_client::attach_session_request::Input::Stdin(_)
                    | codewire_client::attach_session_request::Input::StdinAt(_),
                ) => "Stdin",
                _ => "Other",
            };
            inputs.push(label);
        }
        (exit, inputs)
    });
    drop(runtime);
    println!("ATTACH_EXIT={exit:?}");
    println!("ATTACH_INPUTS={}", inputs.join(","));
}

/// #5351: on a real pseudo-terminal, attaching to a `pty=false` session puts
/// the local terminal in raw input mode (no `^Bd` caret echo), preserves line
/// breaks in non-PTY output, ignores non-navigation keys, and detaches on
/// `\x02d` (Ctrl-B d).
#[cfg(unix)]
#[test]
fn attach_to_non_pty_session_on_pty_detaches_on_ctrl_b_d_without_caret_echo() {
    use std::io::{Read as _, Write as _};
    use std::time::Instant;

    let pty = portable_pty::native_pty_system()
        .openpty(portable_pty::PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })
        .expect("open a pseudo-terminal");
    let mut command = portable_pty::CommandBuilder::new(std::env::current_exe().unwrap());
    command.args([
        "--exact",
        "commands::sessions::platform_attach::tests::non_pty_attach_pty_child_process",
        "--nocapture",
        "--test-threads=1",
        "--quiet",
    ]);
    command.cwd(std::env::current_dir().unwrap());
    command.env(NON_PTY_ATTACH_PTY_CHILD_ENV, "1");
    let mut child = pty.slave.spawn_command(command).expect("start the child");
    drop(pty.slave);

    let mut reader = pty.master.try_clone_reader().unwrap();
    let output = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&output);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (drained_tx, drained_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buffer = [0_u8; 4096];
        let mut notified = false;
        while let Ok(read @ 1..) = reader.read(&mut buffer) {
            let mut collected = sink.lock().unwrap();
            collected.extend_from_slice(&buffer[..read]);
            if !notified && collected.windows(b"tick 1".len()).any(|w| w == b"tick 1") {
                notified = true;
                let _ = ready_tx.send(());
            }
        }
        let _ = drained_tx.send(());
    });

    ready_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("child did not stream non-PTY output before timeout");

    let mut writer = pty.master.take_writer().unwrap();
    writer.write_all(b"unforwarded-keys\x1dd").unwrap();
    writer.flush().unwrap();

    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let Some(status) = status else {
        child.kill().unwrap();
        let text = String::from_utf8_lossy(&output.lock().unwrap()).into_owned();
        panic!("non-PTY attach did not detach on Ctrl-B d:\n{text}");
    };
    drained_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("PTY output did not drain after child exited");
    let text = String::from_utf8_lossy(&output.lock().unwrap()).into_owned();
    assert!(status.success(), "{status}:\n{text}");
    assert!(
        text.contains("tick 0\r\ntick 1\r\n"),
        "expected non-PTY newlines to render with CR+LF:\n{text:?}"
    );
    assert!(
        text.contains("ATTACH_EXIT=Detached"),
        "expected Detached exit:\n{text:?}"
    );
    assert!(
        text.contains("ATTACH_INPUTS=Detach"),
        "expected only Detach frame sent:\n{text:?}"
    );
    assert!(
        !text.contains("^B") && !text.contains("unforwarded-keys"),
        "raw input mode must not echo keys or caret form:\n{text:?}"
    );
}

#[cfg(unix)]
const RECONNECT_NO_ECHO_PTY_CHILD_ENV: &str = "CW_RECONNECT_NO_ECHO_PTY_CHILD";

#[cfg(unix)]
fn pty_stty_state() -> String {
    let output = crate::process::command("stty", &[])
        .arg("-g")
        .stdin(std::process::Stdio::inherit())
        .output()
        .expect("run stty -g");
    assert!(output.status.success(), "stty -g failed");
    let state = String::from_utf8(output.stdout).unwrap();
    let trimmed = state.trim();
    if !trimmed.starts_with("gfmt1:") {
        return trimmed.to_owned();
    }
    // Mask Darwin's transient PENDIN state bit (#3809).
    const DARWIN_PENDIN: u64 = 0x2000_0000;
    trimmed
        .split(':')
        .map(|field| match field.strip_prefix("lflag=") {
            Some(hex) => match u64::from_str_radix(hex, 16) {
                Ok(flags) => format!("lflag={:x}", flags & !DARWIN_PENDIN),
                Err(_) => field.to_owned(),
            },
            None => field.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(unix)]
fn extract_stdin_bytes(request: codewire_client::AttachSessionRequest) -> Vec<u8> {
    match request.input {
        Some(codewire_client::attach_session_request::Input::Stdin(data)) => data,
        Some(codewire_client::attach_session_request::Input::StdinAt(chunk)) => chunk.data,
        _ => Vec::new(),
    }
}

#[cfg(unix)]
#[test]
fn reconnect_no_echo_pty_child_process() {
    if std::env::var_os(RECONNECT_NO_ECHO_PTY_CHILD_ENV).is_none() {
        return;
    }
    let stty_before = pty_stty_state();
    let expected_keys = b"ihello\x1b";
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let (stty_during, received) = runtime.block_on(async {
        let session = live_pty_session();
        let mode = TerminalMode::for_session(&session, AttachKind::Attach);
        let mut input_stream = InputStream::default();
        let mut screen = SessionScreen::new(true);
        let mut raw_mode = None;
        let mut lost = 0;

        // First attachment: wait for the initial Resize frame (sent only after
        // raw mode is enabled), then drop the stream with a retryable error.
        let (output_tx1, mut input_rx1, attachment1) = test_attachment();
        let driver1 = tokio::spawn(async move {
            output_tx1
                .send(output_event(0, b"READY1\r\n"))
                .await
                .unwrap();
            let mut received = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while let Ok(Some(req)) = tokio::time::timeout_at(deadline, input_rx1.recv()).await {
                let is_resize = matches!(
                    req.input,
                    Some(codewire_client::attach_session_request::Input::Resize(_))
                );
                received.extend(extract_stdin_bytes(req));
                if is_resize {
                    break;
                }
            }
            output_tx1
                .send(Err(codewire_client::ClientError::new(
                    connectrpc::ErrorCode::Unavailable,
                    "connection dropped",
                )))
                .await
                .unwrap();
            received
        });
        let exit1 = attach_platform_environment_session(
            attachment1,
            0,
            &mut input_stream,
            mode,
            AttachKind::Attach,
            true,
            &mut screen,
            &mut raw_mode,
            None,
            std::future::pending(),
            &mut lost,
        )
        .await
        .expect("interrupted attachment returns StreamInterrupted");
        assert!(
            exit1.resumes_session(),
            "expected resumable exit, got {exit1:?}"
        );
        let mut received = driver1.await.unwrap();

        // Disconnected gap: raw_mode stays held while reconnect notice prints
        // and the parent types mouse reports + keys into the PTY.
        let stty_during = pty_stty_state();
        crate::terminal_attach::eprint_terminal_notice(
            "[cw] connection lost; reconnecting to the same session",
        );
        tokio::time::sleep(Duration::from_millis(400)).await;

        // Second attachment: reattach with the same raw_mode and input_stream.
        let (output_tx2, mut input_rx2, attachment2) = test_attachment();
        let driver2 = tokio::spawn(async move {
            output_tx2
                .send(Ok(codewire_client::AttachSessionResponse {
                    event: Some(codewire_client::attach_session_response::Event::Status(
                        Box::new(codewire_client::AttachSessionStatus {
                            session: Some(codewire_client::EnvironmentSession {
                                session_id: "session-11111111-1111-4111-8111-111111111111".into(),
                                state: EnvironmentSessionState::Running.into(),
                                pty: true,
                                input_end_offset: Some(0),
                                ..Default::default()
                            })
                            .into(),
                            ..Default::default()
                        }),
                    )),
                    ..Default::default()
                }))
                .await
                .unwrap();
            let mut got = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while !got.ends_with(expected_keys) {
                match tokio::time::timeout_at(deadline, input_rx2.recv()).await {
                    Ok(Some(req)) => got.extend(extract_stdin_bytes(req)),
                    _ => break,
                }
            }
            // Give a brief window to catch any duplicate delivery, then end the session.
            let _ = tokio::time::timeout(Duration::from_millis(100), async {
                while let Some(req) = input_rx2.recv().await {
                    got.extend(extract_stdin_bytes(req));
                }
            })
            .await;
            output_tx2
                .send(Ok(codewire_client::AttachSessionResponse {
                    event: Some(codewire_client::attach_session_response::Event::Status(
                        Box::new(codewire_client::AttachSessionStatus {
                            session: Some(codewire_client::EnvironmentSession {
                                session_id: "session-11111111-1111-4111-8111-111111111111".into(),
                                state: EnvironmentSessionState::Exited.into(),
                                pty: true,
                                exit_code: Some(0),
                                ..Default::default()
                            })
                            .into(),
                            ..Default::default()
                        }),
                    )),
                    ..Default::default()
                }))
                .await
                .unwrap();
            got
        });
        let exit2 = attach_platform_environment_session(
            attachment2,
            8,
            &mut input_stream,
            mode,
            AttachKind::Shell,
            true,
            &mut screen,
            &mut raw_mode,
            None,
            std::future::pending(),
            &mut lost,
        )
        .await
        .expect("reattached session ends cleanly");
        assert_eq!(exit2, AttachExit::Terminal);
        received.extend(driver2.await.unwrap());

        screen.release();
        drop(raw_mode);
        (stty_during, received)
    });
    drop(runtime);
    let stty_after = pty_stty_state();
    println!("STTY_STAYED_RAW={}", stty_during != stty_before);
    println!("STTY_RESTORED={}", stty_after == stty_before);
    println!(
        "RECEIVED_HEX={}",
        received
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
}

/// #5305: keeping raw mode across a reconnect prevents the local terminal from
/// echoing mouse reports and keystrokes in caret form during a drop while
/// still delivering every typed byte once after reattach, and restores the
/// terminal once on exit.
#[cfg(unix)]
#[test]
fn reconnect_on_pty_does_not_echo_disconnected_keys_and_delivers_them_once() {
    use std::io::{Read as _, Write as _};
    use std::time::Instant;

    let typed = b"\x1b[MC*#\x1b[MC/%ihello\x1b";
    let full_hex: String = typed.iter().map(|b| format!("{b:02x}")).collect();
    // If stdin is polled before the reattached stream's first Status frame,
    // InputStream intentionally drops held mouse reports (#5090) and keeps
    // the real keys.
    let keys_only_hex: String = b"ihello\x1b".iter().map(|b| format!("{b:02x}")).collect();

    let pty = portable_pty::native_pty_system()
        .openpty(portable_pty::PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })
        .expect("open a pseudo-terminal");
    let mut command = portable_pty::CommandBuilder::new(std::env::current_exe().unwrap());
    command.args([
        "--exact",
        "commands::sessions::platform_attach::tests::reconnect_no_echo_pty_child_process",
        "--nocapture",
        "--test-threads=1",
        "--quiet",
    ]);
    command.cwd(std::env::current_dir().unwrap());
    command.env(RECONNECT_NO_ECHO_PTY_CHILD_ENV, "1");
    let mut child = pty.slave.spawn_command(command).expect("start the child");
    drop(pty.slave);

    let mut reader = pty.master.try_clone_reader().unwrap();
    let output = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&output);
    let (disconnected_tx, disconnected_rx) = std::sync::mpsc::channel();
    let (drained_tx, drained_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buffer = [0_u8; 4096];
        let mut notified = false;
        let marker = b"connection lost; reconnecting";
        while let Ok(read @ 1..) = reader.read(&mut buffer) {
            let mut collected = sink.lock().unwrap();
            collected.extend_from_slice(&buffer[..read]);
            if !notified && collected.windows(marker.len()).any(|w| w == marker) {
                notified = true;
                let _ = disconnected_tx.send(());
            }
        }
        let _ = drained_tx.send(());
    });

    disconnected_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("child did not enter disconnected state before timeout");

    let mut writer = pty.master.take_writer().unwrap();
    writer.write_all(typed).unwrap();
    writer.flush().unwrap();

    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let Some(status) = status else {
        child.kill().unwrap();
        let text = String::from_utf8_lossy(&output.lock().unwrap()).into_owned();
        panic!("reconnect PTY child did not finish before timeout:\n{text}");
    };
    drained_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("PTY output did not drain after child exited");
    let text = String::from_utf8_lossy(&output.lock().unwrap()).into_owned();
    assert!(status.success(), "{status}:\n{text}");
    assert!(
        text.contains("STTY_STAYED_RAW=true"),
        "terminal must stay in raw mode during reconnect:\n{text:?}"
    );
    assert!(
        text.contains("STTY_RESTORED=true"),
        "terminal must be restored once on exit:\n{text:?}"
    );
    assert!(
        text.contains(&format!("RECEIVED_HEX={full_hex}"))
            || text.contains(&format!("RECEIVED_HEX={keys_only_hex}")),
        "bytes typed while disconnected must reach the session once:\n{text:?}"
    );
    assert!(
        !text.contains("^[[M") && !text.contains("ihello") && !text.contains("^["),
        "local terminal must not echo disconnected keys or mouse reports:\n{text:?}"
    );
}

/// Live `Event::Status` frames carrying OSC 7501 `program_status` bubble
/// directly to [`OscSessionBridge`] during an active platform attachment (#8026).
#[tokio::test]
async fn live_status_event_bubbles_program_status_to_osc_bridge() {
    let (output_tx, _input_rx, attachment) = test_attachment();
    output_tx
        .send(Ok(AttachSessionResponse {
            event: Some(attach_session_response::Event::Status(Box::new(
                codewire_client::AttachSessionStatus {
                    session: Some(EnvironmentSession {
                        session_id: "session-11111111-1111-4111-8111-111111111111".into(),
                        name: "codex".into(),
                        state: EnvironmentSessionState::Running.into(),
                        pty: true,
                        program_status: Some(proto::EnvironmentSessionProgramStatus {
                            state: proto::EnvironmentSessionProgramStatusState::Blocked.into(),
                            app: "codex".into(),
                            kind: "permission".into(),
                            title: "Run cargo test?".into(),
                            message: "Approve command".into(),
                            ..Default::default()
                        })
                        .into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        }))
        .await
        .unwrap();
    drop(output_tx);

    let (_stdin_writer, stdin_reader) = tokio::io::duplex(64);
    let mut input_stream = InputStream::default();
    let mut screen = SessionScreen::new(false);
    let mut bridge = OscSessionBridge::for_test("api-dev", "codex", true, true, false, None);
    bridge.report(BridgeState::Attached, "local VM");
    bridge.take_emitted();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut lost = 0;
    let sizes = reattach::PtySizes::new(WindowSizeWatch::new(false), &screen);

    let exit = drive_platform_attachment(
        attachment,
        0,
        &mut input_stream,
        TerminalMode::OutputOnly,
        AttachKind::Attach,
        true,
        &mut screen,
        Some(&mut bridge),
        sizes,
        stdin_reader,
        &mut stdout,
        &mut stderr,
        std::future::pending(),
        &mut lost,
    )
    .await
    .expect("stream ends cleanly");
    assert_eq!(exit, AttachExit::StreamEnded { output_offset: 0 });
    let emitted = bridge.emitted();
    assert!(
        emitted
            .iter()
            .any(|s| s.contains("state=blocked:kind=permission:app=cw:")),
        "expected blocked OSC 7501 record: {emitted:?}"
    );
    assert!(
        emitted
            .iter()
            .any(|s| s == "\x1b]0;◆ cw · api-dev/codex\x1b\\"),
        "expected blocked OSC 0 title: {emitted:?}"
    );
}
