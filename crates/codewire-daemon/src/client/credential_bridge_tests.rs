use std::time::{SystemTime, UNIX_EPOCH};

use codewire_daemon_proto::codewire::bridge::v1;
use codewire_daemon_proto::ssh::{self, SshOperation};

use super::*;

const REQUEST_ID: &str = "10000000-0000-0000-0000-000000000001";

fn future_deadline() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
        + 5_000
}

fn identities_request() -> v1::CredentialSshRequest {
    v1::CredentialSshRequest {
        request_id: REQUEST_ID.into(),
        deadline_unix_ms: future_deadline(),
        operation: Some(v1::credential_ssh_request::Operation::Identities(
            v1::CredentialSshIdentitiesRequest {},
        )),
    }
}

fn sign_request() -> v1::CredentialSshRequest {
    v1::CredentialSshRequest {
        request_id: REQUEST_ID.into(),
        deadline_unix_ms: future_deadline(),
        operation: Some(v1::credential_ssh_request::Operation::Sign(
            v1::CredentialSshSignRequest {
                public_key_blob: vec![1],
                data: vec![2],
                flags: 0,
            },
        )),
    }
}

#[test]
fn ssh_guest_validation_preserves_exact_request_and_rejects_bounds_not_deadlines() {
    for request in [identities_request(), sign_request()] {
        let message = v1::CredentialBridgeGuestMessage {
            payload: Some(v1::credential_bridge_guest_message::Payload::Ssh(request)),
        };
        let exact = message.clone();
        validate_credential_bridge_guest_message(&message).unwrap();
        assert_eq!(message, exact);
    }

    // #2763: a deadline outside the host's window (an expired one, or one a
    // guest clock ahead of the host's put past the maximum) is the request's
    // own failure. The handler refuses it; receipt must not end the epoch.
    // The skewed deadline sits an hour past the window, so it stays outside
    // it however long a loaded runner takes to reach the check; one just past
    // the maximum became valid again after a two-second stall (#3251 run 19543).
    let skewed_ahead = future_deadline() + 3_600_000;
    for deadline_unix_ms in [1, skewed_ahead] {
        let mut skewed = sign_request();
        skewed.deadline_unix_ms = deadline_unix_ms;
        assert!(ssh::validate_request(&skewed).is_err());
        let skewed = v1::CredentialBridgeGuestMessage {
            payload: Some(v1::credential_bridge_guest_message::Payload::Ssh(skewed)),
        };
        validate_credential_bridge_guest_message(&skewed).unwrap();
    }

    let mut oversized = sign_request();
    let Some(v1::credential_ssh_request::Operation::Sign(sign)) = oversized.operation.as_mut()
    else {
        unreachable!()
    };
    sign.data = vec![3; ssh::MAX_SIGNING_DATA_BYTES + 1];
    let oversized = v1::CredentialBridgeGuestMessage {
        payload: Some(v1::credential_bridge_guest_message::Payload::Ssh(oversized)),
    };
    assert!(matches!(
        validate_credential_bridge_guest_message(&oversized),
        Err(SessionClientError::Status(status)) if status.code() == tonic::Code::InvalidArgument
    ));

    let mut unnamed = identities_request();
    unnamed.request_id = "not-a-request-id".into();
    let unnamed = v1::CredentialBridgeGuestMessage {
        payload: Some(v1::credential_bridge_guest_message::Payload::Ssh(unnamed)),
    };
    assert!(validate_credential_bridge_guest_message(&unnamed).is_err());
}

#[test]
fn correlated_ssh_response_validation_rejects_mismatched_result_kind() {
    use v1::credential_ssh_response::Result;

    let identity = v1::CredentialSshResponse {
        request_id: REQUEST_ID.into(),
        result: Some(Result::Identity(v1::CredentialSshIdentity {
            public_key_blob: vec![1],
        })),
    };
    assert!(ssh::validate_response(&identity, SshOperation::Identities).is_ok());
    assert!(ssh::validate_response(&identity, SshOperation::Sign).is_err());

    let signature = v1::CredentialSshResponse {
        request_id: REQUEST_ID.into(),
        result: Some(Result::Signature(v1::CredentialSshSignature {
            signature_blob: vec![2],
        })),
    };
    assert!(ssh::validate_response(&signature, SshOperation::Sign).is_ok());
    assert!(ssh::validate_response(&signature, SshOperation::Identities).is_err());
}

#[tokio::test]
async fn ssh_response_uses_existing_bounded_sender_and_preserves_exact_frame() {
    use v1::credential_ssh_response::Result;

    let (input, mut output) = mpsc::channel(1);
    let sender = CredentialBridgeResponseSender {
        input,
        _hosted_lifetime: None,
    };
    let invalid = sender
        .send_ssh(v1::CredentialSshResponse {
            request_id: REQUEST_ID.into(),
            result: Some(Result::Signature(v1::CredentialSshSignature {
                signature_blob: Vec::new(),
            })),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        invalid,
        SessionClientError::Status(status) if status.code() == tonic::Code::InvalidArgument
    ));
    assert!(matches!(
        output.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    let response = v1::CredentialSshResponse {
        request_id: REQUEST_ID.into(),
        result: Some(Result::Signature(v1::CredentialSshSignature {
            signature_blob: vec![3, 4],
        })),
    };
    sender.send_ssh(response.clone()).await.unwrap();
    let queued_sender = sender.clone();
    let queued = tokio::spawn(async move {
        queued_sender
            .send_response_end(v1::CredentialBridgeResponseEnd {
                request_id: REQUEST_ID.into(),
            })
            .await
    });
    tokio::task::yield_now().await;
    assert!(
        !queued.is_finished(),
        "SSH and HTTP did not share one budget"
    );
    assert_eq!(
        output.recv().await.unwrap().payload,
        Some(v1::credential_bridge_host_message::Payload::Ssh(response))
    );
    queued.await.unwrap().unwrap();
    assert!(matches!(
        output.recv().await.unwrap().payload,
        Some(v1::credential_bridge_host_message::Payload::ResponseEnd(_))
    ));
    drop(output);
    let error = sender
        .send_ssh(v1::CredentialSshResponse {
            request_id: REQUEST_ID.into(),
            result: Some(Result::Failure(
                v1::CredentialBridgeFailureReason::Unavailable as i32,
            )),
        })
        .await
        .unwrap_err();
    assert!(matches!(error, SessionClientError::RequestClosed));
}

#[test]
fn non_ssh_guest_frames_keep_the_existing_cancel_path() {
    let cancel = v1::CredentialBridgeGuestMessage {
        payload: Some(v1::credential_bridge_guest_message::Payload::Cancel(
            v1::CredentialBridgeCancel {
                request_id: REQUEST_ID.into(),
            },
        )),
    };
    assert!(validate_credential_bridge_guest_message(&cancel).is_ok());
}

/// Receipt checks only an SSH frame's shape and decides nothing else: a
/// front-door frame passes it unchanged, exactly as an unknown frame (an
/// empty payload, which an older daemon's frame decodes as) does, and the
/// broker that reads it ends the epoch.
#[test]
fn front_door_guest_frames_pass_receipt_as_an_unknown_frame_does() {
    use v1::credential_bridge_guest_message::Payload;
    for payload in [
        None,
        Some(Payload::Upgrade(v1::CredentialBridgeUpgrade {
            request_id: REQUEST_ID.into(),
            method: "GET".into(),
            path: "/v1/responses".into(),
            intercepted_host: "chatgpt.com".into(),
            initial_credit_bytes: 65_536,
            ..Default::default()
        })),
        Some(Payload::StreamData(v1::CredentialBridgeStreamData {
            request_id: REQUEST_ID.into(),
            data: b"frame".to_vec(),
        })),
        Some(Payload::StreamCredit(v1::CredentialBridgeStreamCredit {
            request_id: REQUEST_ID.into(),
            credit_bytes: 1024,
        })),
        Some(Payload::StreamClose(v1::CredentialBridgeStreamClose {
            request_id: REQUEST_ID.into(),
            kind: v1::CredentialBridgeStreamCloseKind::Reset as i32,
        })),
    ] {
        let message = v1::CredentialBridgeGuestMessage { payload };
        let exact = message.clone();
        validate_credential_bridge_guest_message(&message).unwrap();
        assert_eq!(message, exact);
    }
}

/// An Open lists only the operations this build knows for a daemon's epoch,
/// once each and bounded. A front-door session's capabilities are dropped
/// wherever they come from, as an unknown name is.
#[test]
fn an_open_never_lists_a_front_door_capability() {
    let mut offered = vec![
        codewire_daemon_proto::CREDENTIAL_BRIDGE_CAPABILITY_CODEX_LOGIN,
        "future-op",
    ];
    offered.extend(codewire_daemon_proto::CREDENTIAL_BRIDGE_FRONT_DOOR_CAPABILITIES);
    offered.extend([
        codewire_daemon_proto::CREDENTIAL_BRIDGE_CAPABILITY_CODEX_LOGIN,
        codewire_daemon_proto::CREDENTIAL_BRIDGE_CAPABILITY_CLAUDE_LOGIN,
    ]);
    assert_eq!(
        known_credential_bridge_capabilities(offered),
        [
            codewire_daemon_proto::CREDENTIAL_BRIDGE_CAPABILITY_CODEX_LOGIN,
            codewire_daemon_proto::CREDENTIAL_BRIDGE_CAPABILITY_CLAUDE_LOGIN,
        ]
    );
    assert!(
        known_credential_bridge_capabilities(
            codewire_daemon_proto::CREDENTIAL_BRIDGE_FRONT_DOOR_CAPABILITIES
                .iter()
                .copied()
        )
        .is_empty()
    );
}

mod prepare_hosted_tests {
    use super::*;
    use codewire_daemon_proto::daemon::v1 as daemon_v1;
    use codewire_daemon_proto::daemon::v1::daemon_service_server::{
        DaemonService, DaemonServiceServer,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
    use tonic::{Request, Response, Status, Streaming};

    const AUTH_TOKEN: &str = "synthetic.daemon.capability";

    #[derive(Clone)]
    struct StubCredentialBridgeDaemon {
        environment_id: Uuid,
        generation: u64,
        /// When `Some`, echoes this `HOSTED_WORKSPACE_AUTHORIZATION` header
        /// even if the caller set `CREDENTIAL_BRIDGE_RELAY_ATTESTED_HEADER`
        /// (modelling a legacy pre-#8558 `pod-runtime` guest daemon).
        echoed_workspace_auth: Option<&'static [u8]>,
        saw_relay_attested: Arc<AtomicBool>,
    }

    macro_rules! stub_daemon_service {
        ($( $method:ident($input:ty) -> $output:ty ),* $(,)?) => {
            #[tonic::async_trait]
            impl DaemonService for StubCredentialBridgeDaemon {
                type ExecSessionStream = ReceiverStream<Result<daemon_v1::ExecMessage, Status>>;
                type PtySessionStream = ReceiverStream<Result<daemon_v1::PtyMessage, Status>>;
                type ForwardTcpStream = ReceiverStream<Result<daemon_v1::ForwardTcpMessage, Status>>;
                type ForwardUnixStream = ReceiverStream<Result<daemon_v1::ForwardTcpMessage, Status>>;
                type AttachSessionStream = ReceiverStream<Result<daemon_v1::SessionAttachMessage, Status>>;
                type CredentialBridgeStream = ReceiverStream<Result<v1::CredentialBridgeGuestMessage, Status>>;
                type IdentityBridgeStream = ReceiverStream<Result<daemon_v1::IdentityBridgeGuestMessage, Status>>;
                type StreamMetricsStream = ReceiverStream<Result<daemon_v1::StreamMetricsResponse, Status>>;
                type ReadStreamStream = ReceiverStream<Result<daemon_v1::ReadResponse, Status>>;

                async fn read_stream(
                    &self,
                    _request: Request<daemon_v1::ReadRequest>,
                ) -> Result<Response<Self::ReadStreamStream>, Status> {
                    Err(Status::unimplemented("fixture unused read stream RPC"))
                }

                async fn identity_bridge(
                    &self,
                    _request: Request<Streaming<daemon_v1::IdentityBridgeHostMessage>>,
                ) -> Result<Response<Self::IdentityBridgeStream>, Status> {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn credential_bridge(
                    &self,
                    request: Request<Streaming<v1::CredentialBridgeHostMessage>>,
                ) -> Result<Response<Self::CredentialBridgeStream>, Status> {
                    let relay_attested = request
                        .metadata()
                        .get(codewire_daemon_proto::CREDENTIAL_BRIDGE_RELAY_ATTESTED_HEADER)
                        .is_some_and(|value| value.as_bytes() == b"true");
                    self.saw_relay_attested.store(relay_attested, Ordering::SeqCst);
                    let (tx, rx) = mpsc::channel(2);
                    tx.send(Ok(v1::CredentialBridgeGuestMessage {
                        payload: Some(v1::credential_bridge_guest_message::Payload::Ready(
                            v1::CredentialBridgeReady {
                                protocol_version:
                                    codewire_daemon_proto::CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
                                environment_id: self.environment_id.to_string(),
                                environment_generation: self.generation,
                            },
                        )),
                    }))
                    .await
                    .unwrap();
                    let mut response = Response::new(ReceiverStream::new(rx));
                    if let Some(header) = self.echoed_workspace_auth {
                        let mut value = tonic::metadata::MetadataValue::from_bytes(header);
                        value.set_sensitive(true);
                        response
                            .metadata_mut()
                            .insert_bin(HOSTED_WORKSPACE_AUTHORIZATION, value);
                    }
                    Ok(response)
                }

                $(
                    async fn $method(&self, _request: Request<$input>) -> Result<Response<$output>, Status> {
                        Err(Status::unimplemented("unused in test"))
                    }
                )*
            }
        };
    }

    stub_daemon_service! {
        poweroff_guest(daemon_v1::PoweroffGuestRequest) -> daemon_v1::PoweroffGuestResponse,
        set_app_ports(daemon_v1::SetAppPortsRequest) -> daemon_v1::SetAppPortsResponse,
        refresh_workspace_access(daemon_v1::RefreshWorkspaceAccessRequest) -> daemon_v1::RefreshWorkspaceAccessResponse,
        get_activity(daemon_v1::GetActivityRequest) -> daemon_v1::GetActivityResponse,
        notify_idle_stop_warning(daemon_v1::NotifyIdleStopWarningRequest) -> daemon_v1::NotifyIdleStopWarningResponse,
        stream_metrics(daemon_v1::StreamMetricsRequest) -> Self::StreamMetricsStream,
        suspend(daemon_v1::SuspendRequest) -> daemon_v1::SuspendResponse,
        hibernate(daemon_v1::HibernateRequest) -> daemon_v1::HibernateResponse,
        get_capabilities(daemon_v1::GetCapabilitiesRequest) -> daemon_v1::GetCapabilitiesResponse,
        get_health(daemon_v1::GetHealthRequest) -> daemon_v1::GetHealthResponse,
        read_daemon_log(daemon_v1::ReadDaemonLogRequest) -> daemon_v1::ReadDaemonLogResponse,
        launch_session(daemon_v1::LaunchSessionRequest) -> daemon_v1::LaunchSessionResponse,
        list_sessions(daemon_v1::ListSessionsRequest) -> daemon_v1::ListSessionsResponse,
        get_session(daemon_v1::GetSessionRequest) -> daemon_v1::GetSessionResponse,
        stop_session(daemon_v1::StopSessionRequest) -> daemon_v1::StopSessionResponse,
        restart_session(daemon_v1::RestartSessionRequest) -> daemon_v1::RestartSessionResponse,
        send_session_input(daemon_v1::SendSessionInputRequest) -> daemon_v1::SendSessionInputResponse,
        read_session_output(daemon_v1::ReadSessionOutputRequest) -> daemon_v1::ReadSessionOutputResponse,
        attach_session(Streaming<daemon_v1::SessionAttachMessage>) -> Self::AttachSessionStream,
        exec_session(Streaming<daemon_v1::ExecMessage>) -> Self::ExecSessionStream,
        pty_session(Streaming<daemon_v1::PtyMessage>) -> Self::PtySessionStream,
        forward_tcp(Streaming<daemon_v1::ForwardTcpMessage>) -> Self::ForwardTcpStream,
        forward_unix(Streaming<daemon_v1::ForwardTcpMessage>) -> Self::ForwardUnixStream,
        start_desktop(daemon_v1::StartDesktopRequest) -> daemon_v1::StartDesktopResponse,
        get_desktop(daemon_v1::GetDesktopRequest) -> daemon_v1::GetDesktopResponse,
        stop_desktop(daemon_v1::StopDesktopRequest) -> daemon_v1::StopDesktopResponse,
        start_browser(daemon_v1::StartBrowserRequest) -> daemon_v1::StartBrowserResponse,
        get_browser(daemon_v1::GetBrowserRequest) -> daemon_v1::GetBrowserResponse,
        stop_browser(daemon_v1::StopBrowserRequest) -> daemon_v1::StopBrowserResponse,
        list(daemon_v1::ListRequest) -> daemon_v1::ListResponse,
        stat(daemon_v1::StatRequest) -> daemon_v1::StatResponse,
        open_file(daemon_v1::OpenFileRequest) -> daemon_v1::OperationStatus,
        read(daemon_v1::ReadRequest) -> daemon_v1::ReadResponse,
        write(daemon_v1::WriteRequest) -> daemon_v1::WriteResponse,
        mkdir(daemon_v1::MkdirRequest) -> daemon_v1::OperationStatus,
        remove(daemon_v1::RemoveRequest) -> daemon_v1::OperationStatus,
        rename(daemon_v1::RenameRequest) -> daemon_v1::OperationStatus,
        set_stat(daemon_v1::SetStatRequest) -> daemon_v1::OperationStatus,
        readlink(daemon_v1::ReadlinkRequest) -> daemon_v1::ReadlinkResponse,
        append_mesh_mailbox(daemon_v1::AppendMeshMailboxRequest) -> daemon_v1::AppendMeshMailboxResponse,
        read_mesh_mailbox(daemon_v1::ReadMeshMailboxRequest) -> daemon_v1::ReadMeshMailboxResponse,
    }

    async fn spawn_stub(
        daemon: StubCredentialBridgeDaemon,
    ) -> (
        SessionClient,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(DaemonServiceServer::new(daemon))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                    let _ = stop_rx.await;
                })
                .await
                .unwrap();
        });
        let client = SessionClient::connect(&endpoint, AUTH_TOKEN).await.unwrap();
        (client, stop_tx, task)
    }

    #[tokio::test]
    async fn relay_attested_prepare_accepts_modern_and_legacy_guest_daemons_and_discards_header() {
        let env_id = Uuid::new_v4();
        let generation = 3;

        for (case, echoed) in [
            ("modern daemon omits workspace header", None),
            (
                "legacy pre-#8558 daemon echoes seeded credential token header",
                Some(b"Bearer legacy.seeded.daemon.token".as_slice()),
            ),
        ] {
            let saw_relay_attested = Arc::new(AtomicBool::new(false));
            let (client, stop, task) = spawn_stub(StubCredentialBridgeDaemon {
                environment_id: env_id,
                generation,
                echoed_workspace_auth: echoed,
                saw_relay_attested: Arc::clone(&saw_relay_attested),
            })
            .await;

            let (drain, prep) = client
                .prepare_relay_attested_credential_bridge(env_id, generation)
                .unwrap();
            let (prepared, _output) = prep.await.unwrap_or_else(|err| panic!("{case}: {err:?}"));
            assert!(
                saw_relay_attested.load(Ordering::SeqCst),
                "{case}: relay-attested header must be sent"
            );
            assert!(
                prepared.workspace_authorization().is_empty(),
                "{case}: relay-attested mode must discard any echoed workspace header"
            );
            assert_eq!(prepared.ready().environment_id, env_id.to_string());
            assert_eq!(prepared.ready().environment_generation, generation);

            // Still fails closed on Ready identity mismatch.
            let (bad_drain, bad_prep) = client
                .prepare_relay_attested_credential_bridge(env_id, generation + 1)
                .unwrap();
            assert!(
                matches!(bad_prep.await, Err(SessionClientError::InvalidCredential)),
                "{case}: generation mismatch must still fail closed"
            );
            drop(prepared);
            let _ = drain.cancel_and_drain().await;
            let _ = bad_drain.cancel_and_drain().await;
            let _ = stop.send(());
            let _ = task.await;
        }
    }

    #[tokio::test]
    async fn k8s_hosted_prepare_still_requires_workspace_authorization_header() {
        let env_id = Uuid::new_v4();
        let generation = 2;
        let saw_relay_attested = Arc::new(AtomicBool::new(false));
        let (client, stop, task) = spawn_stub(StubCredentialBridgeDaemon {
            environment_id: env_id,
            generation,
            echoed_workspace_auth: None,
            saw_relay_attested: Arc::clone(&saw_relay_attested),
        })
        .await;

        let (drain, prep) = client
            .prepare_hosted_credential_bridge(env_id, generation)
            .unwrap();
        assert!(matches!(
            prep.await,
            Err(SessionClientError::InvalidCredential)
        ));
        assert!(!saw_relay_attested.load(Ordering::SeqCst));
        let _ = drain.cancel_and_drain().await;
        let _ = stop.send(());
        let _ = task.await;
    }
}
