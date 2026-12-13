use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use codewire_access::Refusal;
use codewire_daemon_proto::broker::v1::credential_broker_service_server::{
    CredentialBrokerService, CredentialBrokerServiceServer,
};
use codewire_daemon_proto::broker::v1::host_credential_tunnel_service_server::{
    HostCredentialTunnelService, HostCredentialTunnelServiceServer,
};
use codewire_daemon_proto::broker::v1::{
    EnsureInterceptionCaRequest, EnsureInterceptionCaResponse, SignInterceptionLeavesRequest,
    SignInterceptionLeavesResponse,
};
use codewire_daemon_proto::codewire::bridge::v1;
use codewire_daemon_proto::{
    CREDENTIAL_BRIDGE_CAPABILITIES_HEADER, CREDENTIAL_BRIDGE_CAPABILITY_CLAUDE_LOGIN,
    CREDENTIAL_BRIDGE_CAPABILITY_FRONT_DOOR, CREDENTIAL_BRIDGE_EPOCH_HANDLE_HEADER,
    CREDENTIAL_BRIDGE_EXPIRES_AT_HEADER, CREDENTIAL_BRIDGE_HOST_ENVIRONMENT_ID_HEADER,
    CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER, CREDENTIAL_BRIDGE_HOST_ID_HEADER,
    CREDENTIAL_BRIDGE_HOST_VM_ENVIRONMENT_ID_HEADER, CREDENTIAL_BRIDGE_HOST_VM_GENERATION_HEADER,
    CREDENTIAL_BRIDGE_INTERCEPTED_HEADER, CREDENTIAL_BRIDGE_MANAGED_CLIENTS_HEADER,
    CREDENTIAL_BRIDGE_PLACEHOLDERS_HEADER, CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
    CREDENTIAL_BRIDGE_REFUSAL_HEADER, CREDENTIAL_BRIDGE_SELECTION_SHA256_HEADER,
};
use codewire_proto::codewire::v1::HostTunnelKind;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::{Stream, StreamExt as _, wrappers::ReceiverStream};
use tokio_util::sync::CancellationToken;
use tonic::metadata::{BinaryMetadataValue, MetadataMap, MetadataValue};
use tonic::transport::{Channel, Endpoint, Server};
use tonic::{Request, Response, Status, Streaming};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::epoch::{HostEpochConfig, run_host_epoch_with_lifetime};
use super::tunnel::{
    SeverableDuplex, host_broker_metadata, host_front_door_metadata, tunnel_interception,
};
use super::{HostRelayTarget, plan};
use crate::api::host_tunnels::{HostTunnels, OpenedTunnel};
use crate::worker::credential_relay::{BrokerEndpoint, EnvironmentBudget, EpochStart, Limits};

const ENV_ID: &str = "11111111-1111-4111-8111-111111111111";
const HOST_ID: &str = "22222222-2222-4222-8222-222222222222";
const LOCAL_ID: &str = "33333333-3333-4333-8333-333333333333";
const RELAY_JWT: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c2ln";
const SELECTION_HEX: &str = "abababababababababababababababababababababababababababababababab";

fn target(env: Uuid, boot_gen: u64, op_gen: u64, sha: &str) -> HostRelayTarget {
    HostRelayTarget {
        host_id: Uuid::parse_str(HOST_ID).unwrap(),
        environment_id: env,
        local_environment_id: LOCAL_ID.to_owned(),
        host_boot_generation: boot_gen,
        operation_generation: op_gen,
        projection_selection_sha256: sha.to_owned(),
        managed_credential_clients: "anthropic".to_owned(),
    }
}

#[test]
fn host_broker_and_front_door_metadata_carry_sensitive_headers_and_reject_invalid_coordinates() {
    let env = Uuid::parse_str(ENV_ID).unwrap();
    let host = Uuid::parse_str(HOST_ID).unwrap();
    let local = Uuid::parse_str(LOCAL_ID).unwrap();
    let meta =
        host_broker_metadata(RELAY_JWT, env, host, 3, local, 5, true).expect("valid metadata");
    let auth = meta.get("authorization").expect("authorization");
    assert!(auth.is_sensitive());
    assert_eq!(auth.to_str().unwrap(), format!("Bearer {RELAY_JWT}"));
    assert_eq!(
        meta.get(CREDENTIAL_BRIDGE_HOST_ENVIRONMENT_ID_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        ENV_ID
    );
    assert_eq!(
        meta.get(CREDENTIAL_BRIDGE_HOST_ID_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        HOST_ID
    );
    assert_eq!(
        meta.get(CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        "3"
    );
    assert_eq!(
        meta.get(CREDENTIAL_BRIDGE_HOST_VM_ENVIRONMENT_ID_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        LOCAL_ID
    );
    assert_eq!(
        meta.get(CREDENTIAL_BRIDGE_HOST_VM_GENERATION_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        "5"
    );
    assert_eq!(
        meta.get(CREDENTIAL_BRIDGE_INTERCEPTED_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        "true"
    );
    assert!(
        meta.get_bin("x-codewire-workspace-authorization-bin")
            .is_none()
    );

    let handle = BinaryMetadataValue::from_bytes(&[7_u8; 32]);
    let fd_meta = host_front_door_metadata(RELAY_JWT, env, host, 3, local, 5, handle)
        .expect("valid front-door meta");
    let stored_handle = fd_meta
        .get_bin(CREDENTIAL_BRIDGE_EPOCH_HANDLE_HEADER)
        .expect("epoch handle");
    assert!(stored_handle.is_sensitive());
    assert_eq!(stored_handle.to_bytes().unwrap().as_ref(), &[7_u8; 32]);

    assert!(host_broker_metadata("", env, host, 3, local, 5, false).is_none());
    assert!(host_broker_metadata(RELAY_JWT, Uuid::nil(), host, 3, local, 5, false).is_none());
    assert!(host_broker_metadata(RELAY_JWT, env, Uuid::nil(), 3, local, 5, false).is_none());
    assert!(host_broker_metadata(RELAY_JWT, env, host, 0, local, 5, false).is_none());
    assert!(host_broker_metadata(RELAY_JWT, env, host, u64::MAX, local, 5, false).is_none());
    assert!(host_broker_metadata(RELAY_JWT, env, host, 3, Uuid::nil(), 5, false).is_none());
    assert!(host_broker_metadata(RELAY_JWT, env, host, 3, local, 0, false).is_none());
    assert!(host_broker_metadata(RELAY_JWT, env, host, 3, local, u64::MAX, false).is_none());
}

#[test]
fn tunnel_interception_requires_exact_single_boolean_header() {
    let mut empty = MetadataMap::new();
    assert_eq!(tunnel_interception(&empty), None);

    empty.insert(
        CREDENTIAL_BRIDGE_INTERCEPTED_HEADER,
        MetadataValue::from_static("true"),
    );
    assert_eq!(tunnel_interception(&empty), Some(true));

    let mut unintercepted = MetadataMap::new();
    unintercepted.insert(
        CREDENTIAL_BRIDGE_INTERCEPTED_HEADER,
        MetadataValue::from_static("false"),
    );
    assert_eq!(tunnel_interception(&unintercepted), Some(false));

    let mut invalid = MetadataMap::new();
    invalid.insert(
        CREDENTIAL_BRIDGE_INTERCEPTED_HEADER,
        MetadataValue::from_static("1"),
    );
    assert_eq!(tunnel_interception(&invalid), None);

    let mut repeated = MetadataMap::new();
    repeated.append(
        CREDENTIAL_BRIDGE_INTERCEPTED_HEADER,
        MetadataValue::from_static("true"),
    );
    repeated.append(
        CREDENTIAL_BRIDGE_INTERCEPTED_HEADER,
        MetadataValue::from_static("true"),
    );
    assert_eq!(tunnel_interception(&repeated), None);
}

#[tokio::test]
async fn severable_duplex_aborts_pending_read_at_once() {
    let (ours, mut peer) = tokio::io::duplex(64);
    let severed = CancellationToken::new();
    let mut stream = SeverableDuplex {
        stream: ours,
        severed: Box::pin(severed.clone().cancelled_owned()),
    };
    peer.write_all(b"a").await.unwrap();
    let mut buf = [0_u8; 1];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"a");

    let reader = tokio::spawn(async move {
        let mut next = [0_u8; 1];
        stream.read(&mut next).await
    });
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(!reader.is_finished());

    severed.cancel();
    let err = tokio::time::timeout(Duration::from_secs(30), reader)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
    drop(peer);
}

#[test]
fn reconcile_plan_starts_stops_and_replaces_changed_generations_and_selection_digests() {
    let env_a = Uuid::new_v4();
    let env_b = Uuid::new_v4();
    let env_c = Uuid::new_v4();

    let running = [target(env_a, 1, 1, "aaaa"), target(env_b, 1, 1, "bbbb")];
    let desired = [
        target(env_a, 1, 1, "aaaa"),
        target(env_b, 1, 1, "bbbb_edited"),
        target(env_c, 2, 3, "cccc"),
    ];
    let diff = plan(running.iter(), &desired);
    assert_eq!(diff.stop, vec![env_b]);
    let mut expected_starts = vec![
        target(env_b, 1, 1, "bbbb_edited"),
        target(env_c, 2, 3, "cccc"),
    ];
    expected_starts.sort_by_key(|item| item.environment_id);
    assert_eq!(diff.start, expected_starts);
}

type BoxMessageStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

#[derive(Clone)]
struct SyntheticHostTunnel {
    interception_header: Option<&'static str>,
    ready_env: String,
    ready_gen: u64,
    daemon_opened: Arc<Mutex<Option<v1::CredentialBridgeOpen>>>,
    daemon_refused: Arc<Mutex<Option<v1::CredentialBridgeEpochRefused>>>,
    front_door_opened: Arc<Mutex<Option<v1::CredentialBridgeOpen>>>,
    daemon_echoed: Arc<AtomicUsize>,
    front_door_echoed: Arc<AtomicUsize>,
}

#[tonic::async_trait]
impl HostCredentialTunnelService for SyntheticHostTunnel {
    type CredentialBridgeStream = BoxMessageStream<v1::CredentialBridgeGuestMessage>;
    type FrontDoorBridgeStream = BoxMessageStream<v1::CredentialBridgeGuestMessage>;

    async fn credential_bridge(
        &self,
        request: Request<Streaming<v1::CredentialBridgeHostMessage>>,
    ) -> Result<Response<Self::CredentialBridgeStream>, Status> {
        let mut incoming = request.into_inner();
        let (tx, rx) = mpsc::channel(16);
        let ready = v1::CredentialBridgeGuestMessage {
            payload: Some(v1::credential_bridge_guest_message::Payload::Ready(
                v1::CredentialBridgeReady {
                    protocol_version: CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
                    environment_id: self.ready_env.clone(),
                    environment_generation: self.ready_gen,
                },
            )),
        };
        tx.send(Ok(ready)).await.unwrap();

        let opened_slot = Arc::clone(&self.daemon_opened);
        let refused_slot = Arc::clone(&self.daemon_refused);
        let echoed = Arc::clone(&self.daemon_echoed);
        tokio::spawn(async move {
            let Some(Ok(first)) = incoming.next().await else {
                return;
            };
            match first.payload {
                Some(v1::credential_bridge_host_message::Payload::Open(open)) => {
                    *opened_slot.lock().unwrap() = Some(open);
                }
                Some(v1::credential_bridge_host_message::Payload::EpochRefused(refused)) => {
                    *refused_slot.lock().unwrap() = Some(refused);
                    return;
                }
                _ => return,
            }
            // Stream may already be closed when a test inspects handshake-only paths.
            let _ = tx
                .send(Ok(v1::CredentialBridgeGuestMessage {
                    payload: Some(
                        v1::credential_bridge_guest_message::Payload::EnvironmentProjection(
                            v1::EnvironmentProjectionRequest {
                                request_id: "proj-1".into(),
                                recipient_public_key: vec![1; 32],
                                deadline_unix_ms: 9_999_999_999_999,
                                ..Default::default()
                            },
                        ),
                    ),
                }))
                .await;
            if let Some(Ok(reply)) = incoming.next().await
                && matches!(
                    reply.payload,
                    Some(v1::credential_bridge_host_message::Payload::EnvironmentProjection(_))
                )
            {
                echoed.fetch_add(1, Ordering::SeqCst);
            }
            // Hold open until the epoch ends.
            while incoming.next().await.is_some() {}
        });

        let mut response =
            Response::new(Box::pin(ReceiverStream::new(rx)) as Self::CredentialBridgeStream);
        if let Some(header) = self.interception_header {
            response.metadata_mut().insert(
                CREDENTIAL_BRIDGE_INTERCEPTED_HEADER,
                MetadataValue::from_static(header),
            );
        }
        Ok(response)
    }

    async fn front_door_bridge(
        &self,
        request: Request<Streaming<v1::CredentialBridgeHostMessage>>,
    ) -> Result<Response<Self::FrontDoorBridgeStream>, Status> {
        let mut incoming = request.into_inner();
        let (tx, rx) = mpsc::channel(16);
        let ready = v1::CredentialBridgeGuestMessage {
            payload: Some(v1::credential_bridge_guest_message::Payload::Ready(
                v1::CredentialBridgeReady {
                    protocol_version: CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
                    environment_id: self.ready_env.clone(),
                    environment_generation: self.ready_gen,
                },
            )),
        };
        tx.send(Ok(ready)).await.unwrap();

        let opened_slot = Arc::clone(&self.front_door_opened);
        let echoed = Arc::clone(&self.front_door_echoed);
        tokio::spawn(async move {
            let Some(Ok(first)) = incoming.next().await else {
                return;
            };
            let Some(v1::credential_bridge_host_message::Payload::Open(open)) = first.payload
            else {
                return;
            };
            *opened_slot.lock().unwrap() = Some(open);
            // Stream may already be closed if the test tears down right after Open.
            let _ = tx
                .send(Ok(v1::CredentialBridgeGuestMessage {
                    payload: Some(v1::credential_bridge_guest_message::Payload::StreamClose(
                        v1::CredentialBridgeStreamClose {
                            request_id: "fd-1".into(),
                            ..Default::default()
                        },
                    )),
                }))
                .await;
            if let Some(Ok(reply)) = incoming.next().await
                && matches!(
                    reply.payload,
                    Some(v1::credential_bridge_host_message::Payload::StreamClose(_))
                )
            {
                echoed.fetch_add(1, Ordering::SeqCst);
            }
            // Hold open until the epoch ends.
            while incoming.next().await.is_some() {}
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

#[derive(Clone)]
enum BrokerBehavior {
    Admit { placeholder: String },
    Refuse(Refusal),
}

#[derive(Clone)]
struct SyntheticBroker {
    behavior: BrokerBehavior,
    calls: Arc<AtomicUsize>,
    seen_metadata: Arc<Mutex<Option<MetadataMap>>>,
    seen_fd_handle: Arc<Mutex<Option<Vec<u8>>>>,
}

#[tonic::async_trait]
impl CredentialBrokerService for SyntheticBroker {
    type CredentialBridgeStream = BoxMessageStream<v1::CredentialBridgeHostMessage>;
    type FrontDoorBridgeStream = BoxMessageStream<v1::CredentialBridgeHostMessage>;

    async fn ensure_interception_ca(
        &self,
        _request: Request<EnsureInterceptionCaRequest>,
    ) -> Result<Response<EnsureInterceptionCaResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn sign_interception_leaves(
        &self,
        _request: Request<SignInterceptionLeavesRequest>,
    ) -> Result<Response<SignInterceptionLeavesResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn credential_bridge(
        &self,
        request: Request<Streaming<v1::CredentialBridgeGuestMessage>>,
    ) -> Result<Response<Self::CredentialBridgeStream>, Status> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let (metadata, _, mut input) = request.into_parts();
        *self.seen_metadata.lock().unwrap() = Some(metadata);

        match &self.behavior {
            BrokerBehavior::Refuse(refusal) => {
                let mut status = Status::permission_denied("refused");
                let code =
                    i32::from(codewire_credential_bridge::wire_refusal(*refusal)).to_string();
                status.metadata_mut().insert(
                    CREDENTIAL_BRIDGE_REFUSAL_HEADER,
                    MetadataValue::try_from(code).unwrap(),
                );
                Err(status)
            }
            BrokerBehavior::Admit { placeholder } => {
                let Some(Ok(first)) = input.next().await else {
                    return Err(Status::invalid_argument("missing Ready"));
                };
                assert!(matches!(
                    first.payload,
                    Some(v1::credential_bridge_guest_message::Payload::Ready(_))
                ));

                let (tx, rx) = mpsc::channel(16);
                tokio::spawn(async move {
                    while let Some(Ok(frame)) = input.next().await {
                        if let Some(
                            v1::credential_bridge_guest_message::Payload::EnvironmentProjection(
                                req,
                            ),
                        ) = frame.payload
                        {
                            // Client leg may cancel while reply is queued.
                            let _ = tx
                                .send(Ok(v1::CredentialBridgeHostMessage {
                                    payload: Some(
                                        v1::credential_bridge_host_message::Payload::EnvironmentProjection(
                                            v1::EnvironmentProjectionResponse {
                                                request_id: req.request_id,
                                                ..Default::default()
                                            },
                                        ),
                                    ),
                                }))
                                .await;
                        }
                    }
                });

                let expires = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 300;
                let mut response = Response::new(
                    Box::pin(ReceiverStream::new(rx)) as Self::CredentialBridgeStream
                );
                response.metadata_mut().append(
                    CREDENTIAL_BRIDGE_CAPABILITIES_HEADER,
                    MetadataValue::from_static(CREDENTIAL_BRIDGE_CAPABILITY_CLAUDE_LOGIN),
                );
                response.metadata_mut().insert(
                    CREDENTIAL_BRIDGE_EXPIRES_AT_HEADER,
                    MetadataValue::from(expires),
                );
                response.metadata_mut().insert_bin(
                    CREDENTIAL_BRIDGE_EPOCH_HANDLE_HEADER,
                    BinaryMetadataValue::from_bytes(&[0x42; 32]),
                );
                response.metadata_mut().insert(
                    CREDENTIAL_BRIDGE_PLACEHOLDERS_HEADER,
                    MetadataValue::try_from(format!("anthropic={placeholder}")).unwrap(),
                );
                response.metadata_mut().insert(
                    CREDENTIAL_BRIDGE_MANAGED_CLIENTS_HEADER,
                    MetadataValue::from_static("v1:anthropic"),
                );
                response.metadata_mut().insert(
                    CREDENTIAL_BRIDGE_SELECTION_SHA256_HEADER,
                    MetadataValue::from_static(SELECTION_HEX),
                );
                Ok(response)
            }
        }
    }

    async fn front_door_bridge(
        &self,
        request: Request<Streaming<v1::CredentialBridgeGuestMessage>>,
    ) -> Result<Response<Self::FrontDoorBridgeStream>, Status> {
        let (metadata, _, mut input) = request.into_parts();
        if let Some(handle) = metadata.get_bin(CREDENTIAL_BRIDGE_EPOCH_HANDLE_HEADER) {
            *self.seen_fd_handle.lock().unwrap() = Some(handle.to_bytes().unwrap().to_vec());
        }
        let Some(Ok(first)) = input.next().await else {
            return Err(Status::invalid_argument("missing front-door Ready"));
        };
        assert!(matches!(
            first.payload,
            Some(v1::credential_bridge_guest_message::Payload::Ready(_))
        ));

        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            while let Some(Ok(frame)) = input.next().await {
                if let Some(v1::credential_bridge_guest_message::Payload::StreamClose(close)) =
                    frame.payload
                {
                    // Front-door leg may close before echo lands.
                    let _ = tx
                        .send(Ok(v1::CredentialBridgeHostMessage {
                            payload: Some(
                                v1::credential_bridge_host_message::Payload::StreamClose(close),
                            ),
                        }))
                        .await;
                }
            }
        });

        let mut response =
            Response::new(Box::pin(ReceiverStream::new(rx)) as Self::FrontDoorBridgeStream);
        response.metadata_mut().append(
            CREDENTIAL_BRIDGE_CAPABILITIES_HEADER,
            MetadataValue::from_static(CREDENTIAL_BRIDGE_CAPABILITY_FRONT_DOOR),
        );
        Ok(response)
    }
}

async fn in_memory_broker_channel(broker: SyntheticBroker) -> Channel {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let mut client_slot = Some(client_io);
    tokio::spawn(async move {
        let incoming = tokio_stream::once(Ok::<_, std::io::Error>(server_io));
        // Duplex closes when the test drops the client channel.
        let _ = Server::builder()
            .add_service(CredentialBrokerServiceServer::new(broker))
            .serve_with_incoming(incoming)
            .await;
    });
    Endpoint::from_static("http://synthetic-broker")
        .connect_with_connector(tower::service_fn(move |_| {
            let io = client_slot
                .take()
                .ok_or_else(|| std::io::Error::other("broker connector used twice"));
            async move { io.map(TokioIo::new) }
        }))
        .await
        .unwrap()
}

fn spawn_host_tunnel_responder(
    tunnels: Arc<HostTunnels>,
    mut registration: crate::api::host_tunnels::Registration,
    service: SyntheticHostTunnel,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(request) = registration.requests.recv().await {
            assert_eq!(
                request.kind.as_known(),
                Some(HostTunnelKind::HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE)
            );
            let Some(pending) = tunnels.take_pending(&request.tunnel_id) else {
                continue;
            };
            let (relay_end, host_end) = tokio::io::duplex(64 * 1024);
            // Caller may have timed out and dropped the pending receiver.
            let _ = pending.opened.send(Ok(OpenedTunnel {
                stream: relay_end,
                daemon_capability: Zeroizing::new(String::new()),
            }));
            let svc = service.clone();
            tokio::spawn(async move {
                let incoming = tokio_stream::once(Ok::<_, std::io::Error>(host_end));
                // Tunnel duplex closes on epoch teardown.
                let _ = Server::builder()
                    .add_service(HostCredentialTunnelServiceServer::new(svc))
                    .serve_with_incoming(incoming)
                    .await;
            });
        }
    })
}

#[tokio::test]
async fn intercepted_epoch_relays_daemon_and_front_door_bridges_end_to_end() {
    let placeholder = "cwp1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned();
    let broker_svc = SyntheticBroker {
        behavior: BrokerBehavior::Admit {
            placeholder: placeholder.clone(),
        },
        calls: Arc::new(AtomicUsize::new(0)),
        seen_metadata: Arc::new(Mutex::new(None)),
        seen_fd_handle: Arc::new(Mutex::new(None)),
    };
    let broker_channel = in_memory_broker_channel(broker_svc.clone()).await;

    let tunnels = HostTunnels::new();
    let registration = tunnels.register(HOST_ID, 1);
    let host_svc = SyntheticHostTunnel {
        interception_header: Some("true"),
        ready_env: LOCAL_ID.into(),
        ready_gen: 5,
        daemon_opened: Arc::new(Mutex::new(None)),
        daemon_refused: Arc::new(Mutex::new(None)),
        front_door_opened: Arc::new(Mutex::new(None)),
        daemon_echoed: Arc::new(AtomicUsize::new(0)),
        front_door_echoed: Arc::new(AtomicUsize::new(0)),
    };
    let responder =
        spawn_host_tunnel_responder(Arc::clone(&tunnels), registration, host_svc.clone());

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("relay-token");
    std::fs::write(&token_path, RELAY_JWT).unwrap();

    let config = HostEpochConfig {
        tunnels,
        host_id: Uuid::parse_str(HOST_ID).unwrap(),
        environment_id: Uuid::parse_str(ENV_ID).unwrap(),
        local_environment_id: LOCAL_ID.into(),
        host_boot_generation: 5,
        operation_generation: 2,
        relay_token: token_path,
        broker: BrokerEndpoint::Preconfigured(broker_channel),
        budget: EnvironmentBudget::new(Limits::DEFAULT),
        admitted_epochs: None,
    };

    let cancel = CancellationToken::new();
    let (admitted_tx, admitted_rx) = oneshot::channel();
    let epoch_task = tokio::spawn({
        let cancel = cancel.clone();
        async move {
            run_host_epoch_with_lifetime(
                &config,
                EpochStart {
                    cancellation: cancel,
                    admitted: admitted_tx,
                    succeeds: None,
                },
                Duration::from_secs(30),
            )
            .await
        }
    });

    let admitted = tokio::time::timeout(Duration::from_secs(30), admitted_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(admitted.expiry.is_some());

    tokio::time::timeout(Duration::from_secs(30), async {
        while host_svc.daemon_echoed.load(Ordering::SeqCst) == 0
            || host_svc.front_door_echoed.load(Ordering::SeqCst) == 0
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both daemon and front-door frames round-tripped");

    let daemon_open = host_svc
        .daemon_opened
        .lock()
        .unwrap()
        .clone()
        .expect("daemon Open");
    assert_eq!(daemon_open.environment_id, LOCAL_ID);
    assert_eq!(daemon_open.environment_generation, 5);
    assert_eq!(daemon_open.placeholders.len(), 1);
    assert_eq!(daemon_open.placeholders[0].capability_slot, "anthropic");
    assert_eq!(daemon_open.placeholders[0].placeholder, placeholder);
    assert_eq!(daemon_open.managed_credential_clients, "v1:anthropic");
    assert_eq!(daemon_open.projection_selection_sha256.len(), 32);

    let fd_open = host_svc
        .front_door_opened
        .lock()
        .unwrap()
        .clone()
        .expect("front-door Open");
    assert!(
        fd_open
            .capabilities
            .contains(&CREDENTIAL_BRIDGE_CAPABILITY_FRONT_DOOR.to_owned())
    );
    assert_eq!(
        broker_svc.seen_fd_handle.lock().unwrap().as_deref(),
        Some(&[0x42_u8; 32][..])
    );

    let meta = broker_svc.seen_metadata.lock().unwrap().clone().unwrap();
    assert_eq!(
        meta.get(CREDENTIAL_BRIDGE_HOST_ENVIRONMENT_ID_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        ENV_ID
    );
    assert_eq!(
        meta.get(CREDENTIAL_BRIDGE_HOST_ID_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        HOST_ID
    );
    assert_eq!(
        meta.get(CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        "2"
    );
    assert_eq!(
        meta.get(CREDENTIAL_BRIDGE_HOST_VM_ENVIRONMENT_ID_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        LOCAL_ID
    );
    assert_eq!(
        meta.get(CREDENTIAL_BRIDGE_HOST_VM_GENERATION_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        "5"
    );

    cancel.cancel();
    epoch_task.await.unwrap().unwrap();
    responder.abort();
}

#[tokio::test]
async fn broker_named_refusal_forwards_epoch_refused_to_host_tunnel() {
    let broker_svc = SyntheticBroker {
        behavior: BrokerBehavior::Refuse(Refusal::CredentialRevoked),
        calls: Arc::new(AtomicUsize::new(0)),
        seen_metadata: Arc::new(Mutex::new(None)),
        seen_fd_handle: Arc::new(Mutex::new(None)),
    };
    let broker_channel = in_memory_broker_channel(broker_svc).await;

    let tunnels = HostTunnels::new();
    let registration = tunnels.register(HOST_ID, 1);
    let host_svc = SyntheticHostTunnel {
        interception_header: Some("false"),
        ready_env: LOCAL_ID.into(),
        ready_gen: 1,
        daemon_opened: Arc::new(Mutex::new(None)),
        daemon_refused: Arc::new(Mutex::new(None)),
        front_door_opened: Arc::new(Mutex::new(None)),
        daemon_echoed: Arc::new(AtomicUsize::new(0)),
        front_door_echoed: Arc::new(AtomicUsize::new(0)),
    };
    let responder =
        spawn_host_tunnel_responder(Arc::clone(&tunnels), registration, host_svc.clone());

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("relay-token");
    std::fs::write(&token_path, RELAY_JWT).unwrap();

    let config = HostEpochConfig {
        tunnels,
        host_id: Uuid::parse_str(HOST_ID).unwrap(),
        environment_id: Uuid::parse_str(ENV_ID).unwrap(),
        local_environment_id: LOCAL_ID.into(),
        host_boot_generation: 1,
        operation_generation: 1,
        relay_token: token_path,
        broker: BrokerEndpoint::Preconfigured(broker_channel),
        budget: EnvironmentBudget::new(Limits::DEFAULT),
        admitted_epochs: None,
    };

    let (admitted_tx, _admitted_rx) = oneshot::channel();
    run_host_epoch_with_lifetime(
        &config,
        EpochStart {
            cancellation: CancellationToken::new(),
            admitted: admitted_tx,
            succeeds: None,
        },
        Duration::from_secs(10),
    )
    .await
    .unwrap();

    tokio::time::timeout(Duration::from_secs(30), async {
        while host_svc.daemon_refused.lock().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("EpochRefused forwarded to host");

    let refused = host_svc.daemon_refused.lock().unwrap().clone().unwrap();
    assert_eq!(refused.environment_id, LOCAL_ID);
    assert_eq!(refused.environment_generation, 1);
    assert_eq!(
        refused.refusal,
        i32::from(codewire_credential_bridge::wire_refusal(
            Refusal::CredentialRevoked
        ))
    );
    responder.abort();
}

#[tokio::test]
async fn wrong_ready_coordinates_or_missing_interception_header_fail_closed_before_broker() {
    for (interception_header, ready_gen) in [(None, 1_u64), (Some("true"), 99_u64)] {
        let broker_svc = SyntheticBroker {
            behavior: BrokerBehavior::Refuse(Refusal::CredentialRevoked),
            calls: Arc::new(AtomicUsize::new(0)),
            seen_metadata: Arc::new(Mutex::new(None)),
            seen_fd_handle: Arc::new(Mutex::new(None)),
        };
        let broker_channel = in_memory_broker_channel(broker_svc.clone()).await;

        let tunnels = HostTunnels::new();
        let registration = tunnels.register(HOST_ID, 1);
        let host_svc = SyntheticHostTunnel {
            interception_header,
            ready_env: LOCAL_ID.into(),
            ready_gen,
            daemon_opened: Arc::new(Mutex::new(None)),
            daemon_refused: Arc::new(Mutex::new(None)),
            front_door_opened: Arc::new(Mutex::new(None)),
            daemon_echoed: Arc::new(AtomicUsize::new(0)),
            front_door_echoed: Arc::new(AtomicUsize::new(0)),
        };
        let responder = spawn_host_tunnel_responder(Arc::clone(&tunnels), registration, host_svc);

        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("relay-token");
        std::fs::write(&token_path, RELAY_JWT).unwrap();

        let config = HostEpochConfig {
            tunnels,
            host_id: Uuid::parse_str(HOST_ID).unwrap(),
            environment_id: Uuid::parse_str(ENV_ID).unwrap(),
            local_environment_id: LOCAL_ID.into(),
            host_boot_generation: 1,
            operation_generation: 1,
            relay_token: token_path,
            broker: BrokerEndpoint::Preconfigured(broker_channel),
            budget: EnvironmentBudget::new(Limits::DEFAULT),
            admitted_epochs: None,
        };

        let (admitted_tx, mut admitted_rx) = oneshot::channel();
        run_host_epoch_with_lifetime(
            &config,
            EpochStart {
                cancellation: CancellationToken::new(),
                admitted: admitted_tx,
                succeeds: None,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        assert!(admitted_rx.try_recv().is_err());
        assert_eq!(broker_svc.calls.load(Ordering::SeqCst), 0);
        responder.abort();
    }
}
