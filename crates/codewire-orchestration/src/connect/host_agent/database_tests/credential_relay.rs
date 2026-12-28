//! End-to-end Postgres and Connect-RPC tests for the host session credential
//! bridge relay (#3609, slice 3b).

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, ensure};
use axum::http::{Request, Response};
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
    CREDENTIAL_BRIDGE_INTERCEPTED_HEADER, CREDENTIAL_BRIDGE_MANAGED_CLIENTS_HEADER,
    CREDENTIAL_BRIDGE_PLACEHOLDERS_HEADER, CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
};
use codewire_proto::codewire::v1::{
    AttachHostRequest, AttachHostResponse, AttachHostResponseView, HostAgentServiceClient,
    HostAttachOpen, HostAttachProof, HostEnvironmentObservation, HostEnvironmentState, HostHello,
    HostOpenTunnel, HostPlatform as ProtoHostPlatform, HostTunnelKind, HostTunnelOpen,
    HostTunnelReady, OpenHostTunnelRequest, OpenHostTunnelResponse, attach_host_request,
    attach_host_response, open_host_tunnel_request, open_host_tunnel_response,
};
use connectrpc::client::{BidiStream, BoxFuture, ClientBody, ClientTransport};
use connectrpc::{ConnectError, Protocol};
use ed25519_dalek::{Signer as _, SigningKey};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;
use tokio_stream::{Stream, StreamExt as _, wrappers::ReceiverStream};
use tokio_util::sync::CancellationToken;
use tonic::metadata::{BinaryMetadataValue, MetadataMap, MetadataValue};
use tonic::transport::{Channel, Endpoint, Server};
use tonic::{Request as TonicRequest, Response as TonicResponse, Status, Streaming};
use uuid::Uuid;

use crate::api::host_operation_signals::HostOperationSignals;
use crate::api::host_session::{attach_statement, tunnel_statement};
use crate::api::host_tunnels::HostTunnels;
use crate::connect::host_agent::{
    HostCredentialRelaySettings, MAX_HANDSHAKES, Timing, router_with_credential_relay,
};
use crate::drain::Drain;
use crate::test_database_support::TestDatabase;
use crate::worker::credential_relay::{BrokerEndpoint, Limits};

const BOUND: Duration = Duration::from_secs(30);
const ORG: &str = "11111111-1111-4111-8111-111111111111";
const OWNER: &str = "22222222-2222-4222-8222-222222222222";
const RELAY_JWT: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c2ln";

type HostStream = BidiStream<reqwest::Body, AttachHostRequest, AttachHostResponseView<'static>>;
type BoxMessageStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

#[derive(Clone)]
struct Transport(reqwest::Client);

impl ClientTransport for Transport {
    type ResponseBody = reqwest::Body;
    type Error = ConnectError;

    fn send(
        &self,
        request: Request<ClientBody>,
    ) -> BoxFuture<'static, Result<Response<Self::ResponseBody>, Self::Error>> {
        let client = self.0.clone();
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let response = client
                .request(parts.method, parts.uri.to_string())
                .headers(parts.headers)
                .body(reqwest::Body::wrap_stream(
                    axum::body::Body::new(body).into_data_stream(),
                ))
                .send()
                .await
                .map_err(|_| ConnectError::unavailable("synthetic HTTP/2 transport"))?;
            Ok(Response::from(response))
        })
    }
}

struct Served {
    url: String,
    client: reqwest::Client,
    stop: CancellationToken,
}

impl Drop for Served {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

async fn serve_with_relay(
    db: &TestDatabase,
    relay: Arc<HostCredentialRelaySettings>,
) -> Result<Served> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let signals = HostOperationSignals::new();
    let tunnels = HostTunnels::new();
    let router = super::connect_and_grpc_test_router(router_with_credential_relay(
        db.pool.clone(),
        Timing::DEFAULT,
        MAX_HANDSHAKES,
        Drain::default(),
        signals,
        tunnels,
        None,
        Some(relay),
    ));
    let stop = CancellationToken::new();
    let stopped = stop.clone();
    tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(stopped.cancelled_owned())
            .await
    });
    Ok(Served {
        url: format!("http://{address}"),
        client: reqwest::Client::builder()
            .no_proxy()
            .http2_prior_knowledge()
            .build()?,
        stop,
    })
}

async fn seed_org_and_providing_host(db: &TestDatabase) -> Result<(String, SigningKey)> {
    db.organization(ORG).await?;
    db.user(OWNER).await?;
    sqlx::query("INSERT INTO org_members (id, org_id, user_id, role) VALUES ($1, $2, $3, 'owner')")
        .bind(Uuid::new_v4().to_string())
        .bind(ORG)
        .bind(OWNER)
        .execute(&db.pool)
        .await?;

    let key = SigningKey::from_bytes(&[9_u8; 32]);
    let host_id: String = sqlx::query_scalar(
        "INSERT INTO hosts (org_id, owner_user_id, name, platform, capability_version, \
                            provide, max_vms, public_key)
         VALUES ($1, $2, 'byom-box', 'linux-x86_64-kvm', 1, TRUE, 4, $3)
         RETURNING id",
    )
    .bind(ORG)
    .bind(OWNER)
    .bind(key.verifying_key().to_bytes().to_vec())
    .fetch_one(&db.pool)
    .await?;
    Ok((host_id, key))
}

async fn seed_running_host_environment(db: &TestDatabase, host_id: &str) -> Result<String> {
    let mut project_spec = codewire_project::ProjectSpec::default();
    project_spec.secrets.organization = true;
    let spec = serde_json::to_value(project_spec)?;
    let env_id: String = sqlx::query_scalar(
        "INSERT INTO environments (org_id, created_by, type, name, state, desired_state, \
                                   runtime_backend, host_id, environment_operation_generation, \
                                   project_spec)
         VALUES ($1, $2, 'sandbox', 'host-cred-env', 'running', 'started', 'host', $3, 2, $4)
         RETURNING id",
    )
    .bind(ORG)
    .bind(OWNER)
    .bind(host_id)
    .bind(spec)
    .fetch_one(&db.pool)
    .await?;
    Ok(env_id)
}

async fn attach_host_with_capability(
    served: &Served,
    host_id: &str,
    key: &SigningKey,
    capability_version: u32,
) -> Result<HostStream> {
    let client = HostAgentServiceClient::new(
        Transport(served.client.clone()),
        connectrpc::client::ClientConfig::new(served.url.parse()?).with_protocol(Protocol::Grpc),
    );
    let mut stream = client.attach_host().await?;
    stream
        .send(AttachHostRequest {
            input: Some(attach_host_request::Input::Open(Box::new(HostAttachOpen {
                host_id: host_id.to_owned(),
                ..Default::default()
            }))),
            ..Default::default()
        })
        .await?;
    let challenge = next_output(&mut stream).await?;
    let attach_host_response::Output::Challenge(challenge) = challenge else {
        anyhow::bail!("expected challenge, got {challenge:?}");
    };
    let sig = key
        .sign(&attach_statement(host_id, &challenge.nonce))
        .to_bytes()
        .to_vec();
    stream
        .send(AttachHostRequest {
            input: Some(attach_host_request::Input::Proof(Box::new(
                HostAttachProof {
                    signature: sig,
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })
        .await?;
    let attached = next_output(&mut stream).await?;
    ensure!(matches!(
        attached,
        attach_host_response::Output::Attached(_)
    ));
    stream
        .send(AttachHostRequest {
            input: Some(attach_host_request::Input::Hello(Box::new(HostHello {
                capability_version,
                platform: ProtoHostPlatform::HOST_PLATFORM_LINUX_X86_64_KVM.into(),
                ..Default::default()
            }))),
            ..Default::default()
        })
        .await?;
    Ok(stream)
}

async fn next_output(stream: &mut HostStream) -> Result<attach_host_response::Output> {
    let msg = tokio::time::timeout(BOUND, stream.message::<AttachHostResponse>())
        .await
        .context("timed out waiting for AttachHostResponse")?
        .map_err(|err| anyhow::anyhow!("AttachHost stream error: {err:?}"))?
        .context("AttachHost stream closed")?;
    msg.to_owned_message().output.context("empty output")
}

#[derive(Clone)]
struct RecordingBroker {
    admitted: Arc<AtomicUsize>,
    front_doors: Arc<AtomicUsize>,
    broker_stream_closed: Arc<AtomicBool>,
    seen_metadata: Arc<Mutex<Option<MetadataMap>>>,
}

#[tonic::async_trait]
impl CredentialBrokerService for RecordingBroker {
    type CredentialBridgeStream = BoxMessageStream<v1::CredentialBridgeHostMessage>;
    type FrontDoorBridgeStream = BoxMessageStream<v1::CredentialBridgeHostMessage>;

    async fn ensure_interception_ca(
        &self,
        _req: TonicRequest<EnsureInterceptionCaRequest>,
    ) -> std::result::Result<TonicResponse<EnsureInterceptionCaResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn sign_interception_leaves(
        &self,
        _req: TonicRequest<SignInterceptionLeavesRequest>,
    ) -> std::result::Result<TonicResponse<SignInterceptionLeavesResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn credential_bridge(
        &self,
        request: TonicRequest<Streaming<v1::CredentialBridgeGuestMessage>>,
    ) -> std::result::Result<TonicResponse<Self::CredentialBridgeStream>, Status> {
        self.admitted.fetch_add(1, Ordering::SeqCst);
        let (metadata, _, mut input) = request.into_parts();
        *self.seen_metadata.lock().unwrap() = Some(metadata);
        // Consume the initial Ready frame sent by the relay before admission.
        let _ = input.next().await;

        let (tx, rx) = mpsc::channel(8);
        let closed_flag = Arc::clone(&self.broker_stream_closed);
        tokio::spawn(async move {
            while input.next().await.is_some() {}
            closed_flag.store(true, Ordering::SeqCst);
            drop(tx);
        });

        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300;
        let placeholder = "cwp1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let mut response =
            TonicResponse::new(Box::pin(ReceiverStream::new(rx)) as Self::CredentialBridgeStream);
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
            BinaryMetadataValue::from_bytes(&[0x55; 32]),
        );
        response.metadata_mut().insert(
            CREDENTIAL_BRIDGE_PLACEHOLDERS_HEADER,
            MetadataValue::try_from(format!("anthropic={placeholder}")).unwrap(),
        );
        response.metadata_mut().insert(
            CREDENTIAL_BRIDGE_MANAGED_CLIENTS_HEADER,
            MetadataValue::from_static("v1:anthropic"),
        );
        Ok(response)
    }

    async fn front_door_bridge(
        &self,
        request: TonicRequest<Streaming<v1::CredentialBridgeGuestMessage>>,
    ) -> std::result::Result<TonicResponse<Self::FrontDoorBridgeStream>, Status> {
        self.front_doors.fetch_add(1, Ordering::SeqCst);
        let mut input = request.into_inner();
        // Consume the initial Ready frame sent by the front-door relay.
        let _ = input.next().await;
        let (tx, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while input.next().await.is_some() {}
            drop(tx);
        });
        let mut response =
            TonicResponse::new(Box::pin(ReceiverStream::new(rx)) as Self::FrontDoorBridgeStream);
        response.metadata_mut().append(
            CREDENTIAL_BRIDGE_CAPABILITIES_HEADER,
            MetadataValue::from_static(CREDENTIAL_BRIDGE_CAPABILITY_FRONT_DOOR),
        );
        Ok(response)
    }
}

#[derive(Clone)]
struct SimulatedHostVmBridge {
    environment_id: String,
    operation_generation: u64,
    opened: Arc<AtomicUsize>,
    fd_opened: Arc<AtomicUsize>,
}

#[tonic::async_trait]
impl HostCredentialTunnelService for SimulatedHostVmBridge {
    type CredentialBridgeStream = BoxMessageStream<v1::CredentialBridgeGuestMessage>;
    type FrontDoorBridgeStream = BoxMessageStream<v1::CredentialBridgeGuestMessage>;

    async fn credential_bridge(
        &self,
        request: TonicRequest<Streaming<v1::CredentialBridgeHostMessage>>,
    ) -> std::result::Result<TonicResponse<Self::CredentialBridgeStream>, Status> {
        let mut incoming = request.into_inner();
        let (tx, rx) = mpsc::channel(8);
        tx.send(Ok(v1::CredentialBridgeGuestMessage {
            payload: Some(v1::credential_bridge_guest_message::Payload::Ready(
                v1::CredentialBridgeReady {
                    protocol_version: CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
                    environment_id: self.environment_id.clone(),
                    environment_generation: self.operation_generation,
                },
            )),
        }))
        .await
        .unwrap();

        let opened = Arc::clone(&self.opened);
        tokio::spawn(async move {
            if let Some(Ok(first)) = incoming.next().await
                && matches!(
                    first.payload,
                    Some(v1::credential_bridge_host_message::Payload::Open(_))
                )
            {
                opened.fetch_add(1, Ordering::SeqCst);
            }
            while incoming.next().await.is_some() {}
            drop(tx);
        });

        let mut response =
            TonicResponse::new(Box::pin(ReceiverStream::new(rx)) as Self::CredentialBridgeStream);
        response.metadata_mut().insert(
            CREDENTIAL_BRIDGE_INTERCEPTED_HEADER,
            MetadataValue::from_static("true"),
        );
        Ok(response)
    }

    async fn front_door_bridge(
        &self,
        request: TonicRequest<Streaming<v1::CredentialBridgeHostMessage>>,
    ) -> std::result::Result<TonicResponse<Self::FrontDoorBridgeStream>, Status> {
        let mut incoming = request.into_inner();
        let (tx, rx) = mpsc::channel(8);
        tx.send(Ok(v1::CredentialBridgeGuestMessage {
            payload: Some(v1::credential_bridge_guest_message::Payload::Ready(
                v1::CredentialBridgeReady {
                    protocol_version: CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
                    environment_id: self.environment_id.clone(),
                    environment_generation: self.operation_generation,
                },
            )),
        }))
        .await
        .unwrap();

        let fd_opened = Arc::clone(&self.fd_opened);
        tokio::spawn(async move {
            if let Some(Ok(first)) = incoming.next().await
                && matches!(
                    first.payload,
                    Some(v1::credential_bridge_host_message::Payload::Open(_))
                )
            {
                fd_opened.fetch_add(1, Ordering::SeqCst);
            }
            while incoming.next().await.is_some() {}
            drop(tx);
        });

        Ok(TonicResponse::new(Box::pin(ReceiverStream::new(rx))))
    }
}

async fn in_memory_broker(broker: RecordingBroker) -> Channel {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        // Test listener shuts down when the runtime exits.
        let _ = Server::builder()
            .add_service(CredentialBrokerServiceServer::new(broker))
            .serve_with_incoming(incoming)
            .await;
    });
    Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap()
}

async fn answer_credential_bridge_tunnel(
    served: &Served,
    host_id: &str,
    key: &SigningKey,
    request: &HostOpenTunnel,
    bridge: SimulatedHostVmBridge,
) -> Result<tokio::task::JoinHandle<()>> {
    let client = HostAgentServiceClient::new(
        Transport(served.client.clone()),
        connectrpc::client::ClientConfig::new(served.url.parse()?).with_protocol(Protocol::Grpc),
    );
    let mut tunnel = client.open_host_tunnel().await?;
    let signature = key
        .sign(&tunnel_statement(
            host_id,
            &request.tunnel_id,
            &request.nonce,
        ))
        .to_bytes()
        .to_vec();
    tunnel
        .send(OpenHostTunnelRequest {
            input: Some(open_host_tunnel_request::Input::Open(Box::new(
                HostTunnelOpen {
                    host_id: host_id.to_owned(),
                    tunnel_id: request.tunnel_id.clone(),
                    signature,
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })
        .await?;
    tunnel
        .send(OpenHostTunnelRequest {
            input: Some(open_host_tunnel_request::Input::Ready(Box::new(
                HostTunnelReady {
                    daemon_capability: String::new(),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })
        .await?;

    let (grpc_side, mut bridge_side) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let incoming = tokio_stream::once(Ok::<_, std::io::Error>(grpc_side));
        // Tunnel duplex closes when the host tunnel pump exits.
        let _ = Server::builder()
            .add_service(HostCredentialTunnelServiceServer::new(bridge))
            .serve_with_incoming(incoming)
            .await;
    });

    Ok(tokio::spawn(async move {
        let mut buf = vec![0_u8; 16 * 1024];
        loop {
            tokio::select! {
                read = bridge_side.read(&mut buf) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tunnel
                            .send(OpenHostTunnelRequest {
                                input: Some(open_host_tunnel_request::Input::Data(
                                    buf[..n].to_vec(),
                                )),
                                ..Default::default()
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                },
                incoming = tunnel.message::<OpenHostTunnelResponse>() => match incoming {
                    Ok(Some(view)) => {
                        if let Some(open_host_tunnel_response::Output::Data(bytes)) =
                            view.to_owned_message().output
                            && bridge_side.write_all(&bytes).await.is_err()
                        {
                            break;
                        }
                    }
                    _ => break,
                },
            }
        }
    }))
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_attached_capability_4_host_relays_credential_bridge_and_stops_on_revocation()
-> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let (host_id, key) = seed_org_and_providing_host(&db).await?;
        let env_id = seed_running_host_environment(&db, &host_id).await?;
        let local_id = Uuid::new_v4().to_string();

        let broker = RecordingBroker {
            admitted: Arc::new(AtomicUsize::new(0)),
            front_doors: Arc::new(AtomicUsize::new(0)),
            broker_stream_closed: Arc::new(AtomicBool::new(false)),
            seen_metadata: Arc::new(Mutex::new(None)),
        };
        let broker_channel = in_memory_broker(broker.clone()).await;

        let dir = tempfile::tempdir()?;
        let token_path = dir.path().join("relay-token");
        std::fs::write(&token_path, RELAY_JWT)?;

        let relay_settings = HostCredentialRelaySettings::with_endpoint(
            db.pool.clone(),
            token_path,
            BrokerEndpoint::Preconfigured(broker_channel),
            Limits::DEFAULT,
        );
        let served = serve_with_relay(&db, relay_settings).await?;

        let mut session = attach_host_with_capability(&served, &host_id, &key, 4).await?;
        session
            .send(AttachHostRequest {
                input: Some(attach_host_request::Input::EnvironmentObserved(Box::new(
                    HostEnvironmentObservation {
                        environment_id: env_id.clone(),
                        local_environment_id: local_id.clone(),
                        generation: 3,
                        state: HostEnvironmentState::HOST_ENVIRONMENT_STATE_RUNNING.into(),
                        vcpus: 2,
                        memory_mib: 2048,
                        disk_bytes: 10 << 30,
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })
            .await?;

        let open_tunnel = loop {
            match next_output(&mut session).await? {
                attach_host_response::Output::OpenTunnel(req) => break *req,
                attach_host_response::Output::Pong(_) => {}
                other => anyhow::bail!("expected OpenTunnel, got {other:?}"),
            }
        };
        ensure!(
            open_tunnel.kind.as_known() == Some(HostTunnelKind::HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE)
        );
        ensure!(open_tunnel.environment_id == env_id);
        ensure!(open_tunnel.local_environment_id == local_id);
        ensure!(open_tunnel.generation == 3);

        let vm_bridge = SimulatedHostVmBridge {
            environment_id: local_id.clone(),
            operation_generation: 3,
            opened: Arc::new(AtomicUsize::new(0)),
            fd_opened: Arc::new(AtomicUsize::new(0)),
        };
        let pump = answer_credential_bridge_tunnel(
            &served,
            &host_id,
            &key,
            &open_tunnel,
            vm_bridge.clone(),
        )
        .await?;

        tokio::time::timeout(BOUND, async {
            while vm_bridge.opened.load(Ordering::SeqCst) == 0
                || vm_bridge.fd_opened.load(Ordering::SeqCst) == 0
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("credential bridge and front-door bridge did not both open")?;

        ensure!(broker.admitted.load(Ordering::SeqCst) == 1);
        ensure!(broker.front_doors.load(Ordering::SeqCst) == 1);
        let meta = broker
            .seen_metadata
            .lock()
            .unwrap()
            .clone()
            .context("broker metadata recorded")?;
        ensure!(
            meta.get(CREDENTIAL_BRIDGE_HOST_ENVIRONMENT_ID_HEADER)
                .and_then(|v| v.to_str().ok())
                == Some(env_id.as_str())
        );
        ensure!(
            meta.get(CREDENTIAL_BRIDGE_HOST_ID_HEADER)
                .and_then(|v| v.to_str().ok())
                == Some(host_id.as_str())
        );
        ensure!(
            meta.get(CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER)
                .and_then(|v| v.to_str().ok())
                == Some("2")
        );

        // Revoking the host closes the session and tears down the broker stream
        // immediately.
        sqlx::query("UPDATE hosts SET revoked_at = now() WHERE id = $1")
            .bind(&host_id)
            .execute(&db.pool)
            .await?;
        session
            .send(AttachHostRequest {
                input: Some(attach_host_request::Input::Ping(Box::default())),
                ..Default::default()
            })
            .await?;

        tokio::time::timeout(BOUND, async {
            while !broker.broker_stream_closed.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("broker stream did not close promptly after host revocation")?;

        pump.abort();
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_capability_3_host_never_opens_credential_bridge_tunnel() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let (host_id, key) = seed_org_and_providing_host(&db).await?;
        let env_id = seed_running_host_environment(&db, &host_id).await?;

        let broker = RecordingBroker {
            admitted: Arc::new(AtomicUsize::new(0)),
            front_doors: Arc::new(AtomicUsize::new(0)),
            broker_stream_closed: Arc::new(AtomicBool::new(false)),
            seen_metadata: Arc::new(Mutex::new(None)),
        };
        let broker_channel = in_memory_broker(broker.clone()).await;

        let dir = tempfile::tempdir()?;
        let token_path = dir.path().join("relay-token");
        std::fs::write(&token_path, RELAY_JWT)?;

        let relay_settings = HostCredentialRelaySettings::with_endpoint(
            db.pool.clone(),
            token_path,
            BrokerEndpoint::Preconfigured(broker_channel),
            Limits::DEFAULT,
        );
        let served = serve_with_relay(&db, relay_settings).await?;

        let mut session = attach_host_with_capability(&served, &host_id, &key, 3).await?;
        session
            .send(AttachHostRequest {
                input: Some(attach_host_request::Input::EnvironmentObserved(Box::new(
                    HostEnvironmentObservation {
                        environment_id: env_id,
                        local_environment_id: Uuid::new_v4().to_string(),
                        generation: 1,
                        state: HostEnvironmentState::HOST_ENVIRONMENT_STATE_RUNNING.into(),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })
            .await?;
        session
            .send(AttachHostRequest {
                input: Some(attach_host_request::Input::Ping(Box::default())),
                ..Default::default()
            })
            .await?;
        ensure!(matches!(
            next_output(&mut session).await?,
            attach_host_response::Output::Pong(_)
        ));
        tokio::time::sleep(Duration::from_millis(300)).await;
        session
            .send(AttachHostRequest {
                input: Some(attach_host_request::Input::Ping(Box::default())),
                ..Default::default()
            })
            .await?;
        ensure!(
            matches!(
                next_output(&mut session).await?,
                attach_host_response::Output::Pong(_)
            ),
            "capability-3 host must not receive an OpenTunnel frame"
        );
        ensure!(broker.admitted.load(Ordering::SeqCst) == 0);
        Ok(())
    }
    .await;
    db.finish(result).await
}

type RecordedGuestCommands = Arc<Mutex<Vec<(String, Vec<String>)>>>;

#[derive(Clone)]
struct RecordingGuestDaemon {
    commands: RecordedGuestCommands,
}

macro_rules! stub_guest_daemon {
    ($( $method:ident($input:ty) -> $output:ty ),* $(,)?) => {
        #[tonic::async_trait]
        impl codewire_daemon_proto::daemon::v1::daemon_service_server::DaemonService
            for RecordingGuestDaemon
        {
            type ExecSessionStream =
                ReceiverStream<Result<codewire_daemon_proto::daemon::v1::ExecMessage, Status>>;
            type PtySessionStream =
                ReceiverStream<Result<codewire_daemon_proto::daemon::v1::PtyMessage, Status>>;
            type ForwardTcpStream =
                ReceiverStream<Result<codewire_daemon_proto::daemon::v1::ForwardTcpMessage, Status>>;
            type ForwardUnixStream =
                ReceiverStream<Result<codewire_daemon_proto::daemon::v1::ForwardTcpMessage, Status>>;
            type AttachSessionStream = ReceiverStream<
                Result<codewire_daemon_proto::daemon::v1::SessionAttachMessage, Status>,
            >;
            type CredentialBridgeStream =
                ReceiverStream<Result<v1::CredentialBridgeGuestMessage, Status>>;
            type IdentityBridgeStream = ReceiverStream<
                Result<codewire_daemon_proto::daemon::v1::IdentityBridgeGuestMessage, Status>,
            >;
            type StreamMetricsStream = ReceiverStream<
                Result<codewire_daemon_proto::daemon::v1::StreamMetricsResponse, Status>,
            >;
            type ReadStreamStream = ReceiverStream<
                Result<codewire_daemon_proto::daemon::v1::ReadResponse, Status>,
            >;

            async fn read_stream(
                &self,
                _request: TonicRequest<codewire_daemon_proto::daemon::v1::ReadRequest>,
            ) -> Result<TonicResponse<Self::ReadStreamStream>, Status> {
                Err(Status::unimplemented("fixture unused read stream RPC"))
            }

            async fn get_capabilities(
                &self,
                request: TonicRequest<codewire_daemon_proto::daemon::v1::GetCapabilitiesRequest>,
            ) -> Result<
                TonicResponse<codewire_daemon_proto::daemon::v1::GetCapabilitiesResponse>,
                Status,
            > {
                if request
                    .metadata()
                    .get(codewire_daemon_proto::DAEMON_AUTH_TOKEN_HEADER)
                    .and_then(|v| v.to_str().ok())
                    != Some("guest-daemon-cap")
                {
                    return Err(Status::unauthenticated("wrong daemon capability"));
                }
                Ok(TonicResponse::new(
                    codewire_daemon_proto::daemon::v1::GetCapabilitiesResponse {
                        protocol_version: codewire_daemon_proto::DAEMON_PROTOCOL_VERSION,
                        minimum_protocol_version: codewire_daemon_proto::DAEMON_PROTOCOL_VERSION,
                        state: codewire_daemon_proto::daemon::v1::DaemonState::Ready as i32,
                        daemon_version: "test".into(),
                        capabilities: vec![codewire_daemon_proto::DAEMON_CAPABILITY_EXEC.into()],
                        message: String::new(),
                        default_shell: String::new(),
                    },
                ))
            }

            async fn exec_session(
                &self,
                request: TonicRequest<Streaming<codewire_daemon_proto::daemon::v1::ExecMessage>>,
            ) -> Result<TonicResponse<Self::ExecSessionStream>, Status> {
                use codewire_daemon_proto::daemon::v1::{ExecMessage, ExitStatus, exec_message};

                if request
                    .metadata()
                    .get(codewire_daemon_proto::DAEMON_AUTH_TOKEN_HEADER)
                    .and_then(|v| v.to_str().ok())
                    != Some("guest-daemon-cap")
                {
                    return Err(Status::unauthenticated("wrong daemon capability"));
                }
                let mut stream = request.into_inner();
                let first = stream
                    .message()
                    .await?
                    .ok_or_else(|| Status::invalid_argument("missing start frame"))?;
                let Some(exec_message::Payload::Start(start)) = first.payload else {
                    return Err(Status::invalid_argument("expected start frame"));
                };
                self.commands
                    .lock()
                    .unwrap()
                    .push((start.working_dir, start.command));
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    // Receiver drops only if the test harness cancelled the stream.
                    let _ = tx
                        .send(Ok(ExecMessage {
                            payload: Some(exec_message::Payload::Exit(ExitStatus { code: 0 })),
                        }))
                        .await;
                });
                Ok(TonicResponse::new(ReceiverStream::new(rx)))
            }

            async fn pty_session(
                &self,
                _: TonicRequest<Streaming<codewire_daemon_proto::daemon::v1::PtyMessage>>,
            ) -> Result<TonicResponse<Self::PtySessionStream>, Status> {
                Err(Status::unimplemented("unused"))
            }

            async fn attach_session(
                &self,
                _: TonicRequest<
                    Streaming<codewire_daemon_proto::daemon::v1::SessionAttachMessage>,
                >,
            ) -> Result<TonicResponse<Self::AttachSessionStream>, Status> {
                Err(Status::unimplemented("unused"))
            }

            async fn credential_bridge(
                &self,
                _: TonicRequest<Streaming<v1::CredentialBridgeHostMessage>>,
            ) -> Result<TonicResponse<Self::CredentialBridgeStream>, Status> {
                Err(Status::unimplemented("unused"))
            }

            async fn identity_bridge(
                &self,
                _: TonicRequest<
                    Streaming<codewire_daemon_proto::daemon::v1::IdentityBridgeHostMessage>,
                >,
            ) -> Result<TonicResponse<Self::IdentityBridgeStream>, Status> {
                Err(Status::unimplemented("unused"))
            }

            async fn forward_tcp(
                &self,
                _: TonicRequest<Streaming<codewire_daemon_proto::daemon::v1::ForwardTcpMessage>>,
            ) -> Result<TonicResponse<Self::ForwardTcpStream>, Status> {
                Err(Status::unimplemented("unused"))
            }

            async fn forward_unix(
                &self,
                _: TonicRequest<Streaming<codewire_daemon_proto::daemon::v1::ForwardTcpMessage>>,
            ) -> Result<TonicResponse<Self::ForwardUnixStream>, Status> {
                Err(Status::unimplemented("unused"))
            }

            async fn stream_metrics(
                &self,
                _: TonicRequest<codewire_daemon_proto::daemon::v1::StreamMetricsRequest>,
            ) -> Result<TonicResponse<Self::StreamMetricsStream>, Status> {
                Err(Status::unimplemented("unused"))
            }

            $(
                async fn $method(
                    &self,
                    _: TonicRequest<$input>,
                ) -> Result<TonicResponse<$output>, Status> {
                    Err(Status::unimplemented("unused"))
                }
            )*
        }
    };
}

stub_guest_daemon!(
    get_health(codewire_daemon_proto::daemon::v1::GetHealthRequest)
        -> codewire_daemon_proto::daemon::v1::GetHealthResponse,
    read_daemon_log(codewire_daemon_proto::daemon::v1::ReadDaemonLogRequest)
        -> codewire_daemon_proto::daemon::v1::ReadDaemonLogResponse,
    poweroff_guest(codewire_daemon_proto::daemon::v1::PoweroffGuestRequest)
        -> codewire_daemon_proto::daemon::v1::PoweroffGuestResponse,
    set_app_ports(codewire_daemon_proto::daemon::v1::SetAppPortsRequest)
        -> codewire_daemon_proto::daemon::v1::SetAppPortsResponse,
    refresh_workspace_access(codewire_daemon_proto::daemon::v1::RefreshWorkspaceAccessRequest)
        -> codewire_daemon_proto::daemon::v1::RefreshWorkspaceAccessResponse,
    get_activity(codewire_daemon_proto::daemon::v1::GetActivityRequest)
        -> codewire_daemon_proto::daemon::v1::GetActivityResponse,
    notify_idle_stop_warning(codewire_daemon_proto::daemon::v1::NotifyIdleStopWarningRequest)
        -> codewire_daemon_proto::daemon::v1::NotifyIdleStopWarningResponse,
    suspend(codewire_daemon_proto::daemon::v1::SuspendRequest)
        -> codewire_daemon_proto::daemon::v1::SuspendResponse,
    hibernate(codewire_daemon_proto::daemon::v1::HibernateRequest)
        -> codewire_daemon_proto::daemon::v1::HibernateResponse,
    launch_session(codewire_daemon_proto::daemon::v1::LaunchSessionRequest)
        -> codewire_daemon_proto::daemon::v1::LaunchSessionResponse,
    list_sessions(codewire_daemon_proto::daemon::v1::ListSessionsRequest)
        -> codewire_daemon_proto::daemon::v1::ListSessionsResponse,
    get_session(codewire_daemon_proto::daemon::v1::GetSessionRequest)
        -> codewire_daemon_proto::daemon::v1::GetSessionResponse,
    stop_session(codewire_daemon_proto::daemon::v1::StopSessionRequest)
        -> codewire_daemon_proto::daemon::v1::StopSessionResponse,
    restart_session(codewire_daemon_proto::daemon::v1::RestartSessionRequest)
        -> codewire_daemon_proto::daemon::v1::RestartSessionResponse,
    send_session_input(codewire_daemon_proto::daemon::v1::SendSessionInputRequest)
        -> codewire_daemon_proto::daemon::v1::SendSessionInputResponse,
    read_session_output(codewire_daemon_proto::daemon::v1::ReadSessionOutputRequest)
        -> codewire_daemon_proto::daemon::v1::ReadSessionOutputResponse,
    start_desktop(codewire_daemon_proto::daemon::v1::StartDesktopRequest)
        -> codewire_daemon_proto::daemon::v1::StartDesktopResponse,
    get_desktop(codewire_daemon_proto::daemon::v1::GetDesktopRequest)
        -> codewire_daemon_proto::daemon::v1::GetDesktopResponse,
    stop_desktop(codewire_daemon_proto::daemon::v1::StopDesktopRequest)
        -> codewire_daemon_proto::daemon::v1::StopDesktopResponse,
    start_browser(codewire_daemon_proto::daemon::v1::StartBrowserRequest)
        -> codewire_daemon_proto::daemon::v1::StartBrowserResponse,
    get_browser(codewire_daemon_proto::daemon::v1::GetBrowserRequest)
        -> codewire_daemon_proto::daemon::v1::GetBrowserResponse,
    stop_browser(codewire_daemon_proto::daemon::v1::StopBrowserRequest)
        -> codewire_daemon_proto::daemon::v1::StopBrowserResponse,
    list(codewire_daemon_proto::daemon::v1::ListRequest)
        -> codewire_daemon_proto::daemon::v1::ListResponse,
    stat(codewire_daemon_proto::daemon::v1::StatRequest)
        -> codewire_daemon_proto::daemon::v1::StatResponse,
    open_file(codewire_daemon_proto::daemon::v1::OpenFileRequest)
        -> codewire_daemon_proto::daemon::v1::OperationStatus,
    read(codewire_daemon_proto::daemon::v1::ReadRequest)
        -> codewire_daemon_proto::daemon::v1::ReadResponse,
    write(codewire_daemon_proto::daemon::v1::WriteRequest)
        -> codewire_daemon_proto::daemon::v1::WriteResponse,
    mkdir(codewire_daemon_proto::daemon::v1::MkdirRequest)
        -> codewire_daemon_proto::daemon::v1::OperationStatus,
    remove(codewire_daemon_proto::daemon::v1::RemoveRequest)
        -> codewire_daemon_proto::daemon::v1::OperationStatus,
    rename(codewire_daemon_proto::daemon::v1::RenameRequest)
        -> codewire_daemon_proto::daemon::v1::OperationStatus,
    set_stat(codewire_daemon_proto::daemon::v1::SetStatRequest)
        -> codewire_daemon_proto::daemon::v1::OperationStatus,
    readlink(codewire_daemon_proto::daemon::v1::ReadlinkRequest)
        -> codewire_daemon_proto::daemon::v1::ReadlinkResponse,
    append_mesh_mailbox(codewire_daemon_proto::daemon::v1::AppendMeshMailboxRequest)
        -> codewire_daemon_proto::daemon::v1::AppendMeshMailboxResponse,
    read_mesh_mailbox(codewire_daemon_proto::daemon::v1::ReadMeshMailboxRequest)
        -> codewire_daemon_proto::daemon::v1::ReadMeshMailboxResponse,
);

async fn answer_daemon_grpc_tunnel(
    served: &Served,
    host_id: &str,
    key: &SigningKey,
    open: &HostOpenTunnel,
    daemon: RecordingGuestDaemon,
) -> Result<tokio::task::JoinHandle<()>> {
    use codewire_daemon_proto::daemon::v1::daemon_service_server::DaemonServiceServer;

    let client = HostAgentServiceClient::new(
        Transport(served.client.clone()),
        connectrpc::client::ClientConfig::new(served.url.parse()?).with_protocol(Protocol::Grpc),
    );
    let mut tunnel = client.open_host_tunnel().await?;
    let sig = key
        .sign(&tunnel_statement(host_id, &open.tunnel_id, &open.nonce))
        .to_bytes()
        .to_vec();
    tunnel
        .send(OpenHostTunnelRequest {
            input: Some(open_host_tunnel_request::Input::Open(Box::new(
                HostTunnelOpen {
                    host_id: host_id.to_owned(),
                    tunnel_id: open.tunnel_id.clone(),
                    signature: sig,
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })
        .await?;
    tunnel
        .send(OpenHostTunnelRequest {
            input: Some(open_host_tunnel_request::Input::Ready(Box::new(
                HostTunnelReady {
                    daemon_capability: "guest-daemon-cap".into(),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })
        .await?;

    let (grpc_side, mut host_side) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let incoming = tokio_stream::once(Ok::<_, std::io::Error>(grpc_side));
        // Tunnel duplex closes when the host tunnel pump exits.
        let _ = Server::builder()
            .add_service(DaemonServiceServer::new(daemon))
            .serve_with_incoming(incoming)
            .await;
    });

    Ok(tokio::spawn(async move {
        let mut buf = vec![0_u8; 16 * 1024];
        loop {
            tokio::select! {
                read = host_side.read(&mut buf) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tunnel
                            .send(OpenHostTunnelRequest {
                                input: Some(open_host_tunnel_request::Input::Data(
                                    buf[..n].to_vec(),
                                )),
                                ..Default::default()
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                },
                incoming = tunnel.message::<OpenHostTunnelResponse>() => match incoming {
                    Ok(Some(view)) => {
                        if let Some(open_host_tunnel_response::Output::Data(bytes)) =
                            view.to_owned_message().output
                            && host_side.write_all(&bytes).await.is_err()
                        {
                            break;
                        }
                    }
                    _ => break,
                },
            }
        }
    }))
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_capability_4_host_waits_for_credential_epoch_and_runs_in_guest_setup_over_daemon_tunnel()
-> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let (host_id, key) = seed_org_and_providing_host(&db).await?;
        let mut project_spec = codewire_project::ProjectSpec {
            working_directory: "/workspace/app".into(),
            repositories: vec![codewire_project::RepositorySpec {
                source: "https://example.com/team/app.git".into(),
                destination: "/workspace/app".into(),
                ..Default::default()
            }],
            install_command: "npm ci".into(),
            startup_script: "npm start".into(),
            ..Default::default()
        };
        project_spec.secrets.organization = true;
        let spec_val = serde_json::to_value(project_spec)?;
        let env_id: String = sqlx::query_scalar(
            "INSERT INTO environments (org_id, created_by, type, name, state, desired_state, \
                                       runtime_backend, host_id, environment_operation_generation, \
                                       project_spec) \
             VALUES ($1, $2, 'sandbox', 'host-setup-env', 'running', 'started', 'host', $3, 2, $4) \
             RETURNING id",
        )
        .bind(ORG)
        .bind(OWNER)
        .bind(&host_id)
        .bind(spec_val)
        .fetch_one(&db.pool)
        .await?;

        codewire_orchestration_worker::worker::env_log::emit_environment_log(
            &db.pool,
            &env_id,
            "host_setup",
            "pending",
            "Setting up workspace on its host",
            Some(serde_json::json!({
                "host_operation_id": "op-create-1",
                "operation_generation": 2,
                "mode": "create",
            })),
        )
        .await;

        let local_id = Uuid::new_v4().to_string();
        let broker = RecordingBroker {
            admitted: Arc::new(AtomicUsize::new(0)),
            front_doors: Arc::new(AtomicUsize::new(0)),
            broker_stream_closed: Arc::new(AtomicBool::new(false)),
            seen_metadata: Arc::new(Mutex::new(None)),
        };
        let broker_channel = in_memory_broker(broker.clone()).await;

        let dir = tempfile::tempdir()?;
        let token_path = dir.path().join("relay-token");
        std::fs::write(&token_path, RELAY_JWT)?;

        let relay_settings = HostCredentialRelaySettings::with_endpoint(
            db.pool.clone(),
            token_path,
            BrokerEndpoint::Preconfigured(broker_channel),
            Limits::DEFAULT,
        );
        let served = serve_with_relay(&db, relay_settings).await?;

        let mut session = attach_host_with_capability(&served, &host_id, &key, 4).await?;
        session
            .send(AttachHostRequest {
                input: Some(attach_host_request::Input::EnvironmentObserved(Box::new(
                    HostEnvironmentObservation {
                        environment_id: env_id.clone(),
                        local_environment_id: local_id.clone(),
                        generation: 3,
                        state: HostEnvironmentState::HOST_ENVIRONMENT_STATE_RUNNING.into(),
                        vcpus: 2,
                        memory_mib: 2048,
                        disk_bytes: 10 << 30,
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })
            .await?;

        let vm_bridge = SimulatedHostVmBridge {
            environment_id: local_id.clone(),
            operation_generation: 3,
            opened: Arc::new(AtomicUsize::new(0)),
            fd_opened: Arc::new(AtomicUsize::new(0)),
        };
        let commands = Arc::new(Mutex::new(Vec::new()));
        let guest_daemon = RecordingGuestDaemon {
            commands: Arc::clone(&commands),
        };
        let mut pumps = Vec::new();

        let drive_tunnels = async {
            loop {
                match next_output(&mut session).await? {
                    attach_host_response::Output::OpenTunnel(req) => match req.kind.as_known() {
                        Some(HostTunnelKind::HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE) => {
                            // Before answering the credential bridge tunnel, no
                            // daemon setup command may have executed yet.
                            ensure!(
                                commands.lock().unwrap().is_empty(),
                                "host_setup ran before CredentialBridgeOpen was admitted"
                            );
                            pumps.push(
                                answer_credential_bridge_tunnel(
                                    &served,
                                    &host_id,
                                    &key,
                                    &req,
                                    vm_bridge.clone(),
                                )
                                .await?,
                            );
                        }
                        Some(HostTunnelKind::HOST_TUNNEL_KIND_DAEMON_GRPC) => {
                            pumps.push(
                                answer_daemon_grpc_tunnel(
                                    &served,
                                    &host_id,
                                    &key,
                                    &req,
                                    guest_daemon.clone(),
                                )
                                .await?,
                            );
                        }
                        other => anyhow::bail!("unexpected tunnel kind {other:?}"),
                    },
                    attach_host_response::Output::Pong(_) => {}
                    other => anyhow::bail!("unexpected AttachHost output {other:?}"),
                }
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        };

        let wait_done = async {
            let deadline = tokio::time::Instant::now() + BOUND;
            loop {
                let status: Option<String> = sqlx::query_scalar(
                    "SELECT status FROM environment_logs \
                     WHERE environment_id = $1 AND phase = 'host_setup' \
                       AND metadata->>'host_operation_id' = 'op-create-1' \
                       AND status IN ('completed', 'failed')",
                )
                .bind(&env_id)
                .fetch_optional(&db.pool)
                .await?;
                if let Some(status) = status {
                    ensure!(status == "completed", "host_setup ended {status}");
                    return Ok::<_, anyhow::Error>(());
                }
                ensure!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for host_setup completion"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        };

        tokio::select! {
            res = drive_tunnels => res?,
            res = wait_done => res?,
        }

        for pump in pumps {
            pump.abort();
        }

        let executed = commands.lock().unwrap().clone();
        ensure!(
            executed.iter().any(|(_, argv)| argv
                .iter()
                .any(|arg| arg == "https://example.com/team/app.git")),
            "expected isolated git clone in guest commands: {executed:?}"
        );
        ensure!(
            executed.iter().any(|(cwd, argv)| cwd == "/workspace/app"
                && argv.last().map(String::as_str) == Some("npm ci")),
            "expected install_command in /workspace/app: {executed:?}"
        );
        ensure!(
            executed.iter().any(|(cwd, argv)| cwd == "/workspace/app"
                && argv.last().map(String::as_str) == Some("npm start")),
            "expected startup_script in /workspace/app: {executed:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_host_credential_relay_opens_during_early_boot_starting_and_persists_into_running()
-> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let (host_id, key) = seed_org_and_providing_host(&db).await?;
        let env_id = Uuid::new_v4().to_string();
        let local_id = Uuid::new_v4().to_string();

        // Environment starts in `creating` (as during `HostCreate` before the VM
        // finishes `StartVm` / `BootstrapPhase::Image`).
        sqlx::query(
            "INSERT INTO environments \
                (id, org_id, name, type, state, desired_state, created_by, runtime_backend, \
                 host_id, environment_operation_generation, project_spec) \
             VALUES ($1, $2, 'early-boot', 'sandbox', 'creating', 'started', $3, 'host', $4, 1, \
                     '{\"schema_version\":1,\"working_directory\":\"/workspace\",\"secrets\":{\"user\":\"platform\"}}'::jsonb)",
        )
        .bind(&env_id)
        .bind(ORG)
        .bind(OWNER)
        .bind(&host_id)
        .execute(&db.pool)
        .await?;

        let broker = RecordingBroker {
            admitted: Arc::new(AtomicUsize::new(0)),
            front_doors: Arc::new(AtomicUsize::new(0)),
            broker_stream_closed: Arc::new(AtomicBool::new(false)),
            seen_metadata: Arc::new(Mutex::new(None)),
        };
        let broker_channel = in_memory_broker(broker.clone()).await;
        let dir = tempfile::tempdir()?;
        let token_path = dir.path().join("relay-token");
        std::fs::write(&token_path, RELAY_JWT)?;

        let relay_settings = HostCredentialRelaySettings::with_endpoint(
            db.pool.clone(),
            token_path,
            BrokerEndpoint::Preconfigured(broker_channel),
            Limits::DEFAULT,
        );
        let served = serve_with_relay(&db, relay_settings).await?;
        let mut session = attach_host_with_capability(&served, &host_id, &key, 4).await?;

        // Host reports `Starting` once local VMM enters guest wait.
        session
            .send(AttachHostRequest {
                input: Some(attach_host_request::Input::EnvironmentObserved(Box::new(
                    HostEnvironmentObservation {
                        environment_id: env_id.clone(),
                        local_environment_id: local_id.clone(),
                        generation: 1,
                        state: HostEnvironmentState::HOST_ENVIRONMENT_STATE_STARTING.into(),
                        vcpus: 2,
                        memory_mib: 2048,
                        disk_bytes: 10 << 30,
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })
            .await?;

        let opened = Arc::new(AtomicUsize::new(0));
        let vm_bridge = SimulatedHostVmBridge {
            environment_id: local_id.clone(),
            operation_generation: 1,
            opened: Arc::clone(&opened),
            fd_opened: Arc::new(AtomicUsize::new(0)),
        };

        let tunnel_req = loop {
            match tokio::time::timeout(BOUND, next_output(&mut session)).await?? {
                attach_host_response::Output::OpenTunnel(req) => break req,
                attach_host_response::Output::Pong(_) => {}
                other => anyhow::bail!("unexpected AttachHost output {other:?}"),
            }
        };
        ensure!(
            tunnel_req.kind.as_known() == Some(HostTunnelKind::HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE)
        );
        let pump =
            answer_credential_bridge_tunnel(&served, &host_id, &key, &tunnel_req, vm_bridge)
                .await?;

        let deadline = tokio::time::Instant::now() + BOUND;
        while opened.load(Ordering::Acquire) == 0 {
            ensure!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for early-boot CredentialBridgeOpen"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        ensure!(opened.load(Ordering::Acquire) == 1);

        // Transitioning both rows to `running` at the same generation keeps the
        // existing relay alive without opening a second tunnel.
        sqlx::query("UPDATE environments SET state = 'running' WHERE id = $1")
            .bind(&env_id)
            .execute(&db.pool)
            .await?;
        session
            .send(AttachHostRequest {
                input: Some(attach_host_request::Input::EnvironmentObserved(Box::new(
                    HostEnvironmentObservation {
                        environment_id: env_id.clone(),
                        local_environment_id: local_id,
                        generation: 1,
                        state: HostEnvironmentState::HOST_ENVIRONMENT_STATE_RUNNING.into(),
                        vcpus: 2,
                        memory_mib: 2048,
                        disk_bytes: 10 << 30,
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })
            .await?;
        tokio::time::sleep(Duration::from_millis(250)).await;
        ensure!(
            opened.load(Ordering::Acquire) == 1,
            "transition to running should preserve the admitted epoch"
        );
        ensure!(!pump.is_finished(), "relay tunnel should remain active");

        // Fencing into `stopping` (as `cw env sources --allow-restart` does)
        // tears down the credential-bridge tunnel promptly.
        sqlx::query("UPDATE environments SET state = 'stopping' WHERE id = $1")
            .bind(&env_id)
            .execute(&db.pool)
            .await?;
        sqlx::query("SELECT pg_notify('codewire_environment_logs', $1)")
            .bind(&env_id)
            .execute(&db.pool)
            .await?;
        tokio::time::timeout(BOUND, pump).await??;
        Ok(())
    }
    .await;
    db.finish(result).await
}
