//! The host agent's `HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE` service (#3609,
//! slice 3b, capability 4).
//!
//! Serves `codewire.broker.v1.HostCredentialTunnelService` over an
//! authenticated `OpenHostTunnel` byte stream, bridging orchestration's
//! credential relay to the local VM's guest daemon (`CredentialBridge` over
//! hybrid vsock) and local TLS front door (`FrontDoorBridge` over the runner's
//! front-door pairing socket). No daemon capability, front-door pairing secret,
//! or local user credential ever leaves the host.

use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use codewire_credential_bridge::{
    BridgeIdentity, FRONT_DOOR_SESSION_ROLE_TAG, FrontDoorHostSession,
};
use codewire_daemon_proto::broker::v1::host_credential_tunnel_service_server::{
    HostCredentialTunnelService, HostCredentialTunnelServiceServer,
};
use codewire_daemon_proto::codewire::bridge::v1 as bridge_v1;
use codewire_daemon_proto::daemon::v1::daemon_service_client::DaemonServiceClient;
use codewire_daemon_proto::{
    CREDENTIAL_BRIDGE_INTERCEPTED_HEADER, CREDENTIAL_BRIDGE_MAX_CAPABILITIES,
    CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES, CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
    DAEMON_AUTH_TOKEN_HEADER, valid_credential_bridge_capability,
};
use codewire_local_vmm::control::v1 as local;
use codewire_local_vmm::hybrid_vsock::{HybridVsockError, HybridVsockTarget, connect_hybrid_vsock};
use hyper_util::rt::TokioIo;
use prost::Message as _;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf};
use tokio::net::UnixStream;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_stream::{Stream, wrappers::ReceiverStream};
use tokio_util::sync::CancellationToken;
use tonic::metadata::MetadataValue;
use tonic::transport::server::Connected;
use tonic::transport::{Channel, Endpoint, Server};
use tonic::{Request, Response, Status, Streaming};
use uuid::Uuid;
use zeroize::Zeroizing;

const STREAM_BUFFER: usize = 32;
const DAEMON_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DAEMON_RETRY_DELAY: Duration = Duration::from_millis(50);
const OPEN_TIMEOUT: Duration = Duration::from_secs(15);
const FRONT_DOOR_PAIR_TIMEOUT: Duration = Duration::from_secs(5);
const FRONT_DOOR_OPEN_HOLD: Duration = Duration::from_secs(8);
const READY_TIMEOUT: Duration = Duration::from_secs(10);
const FINISH_TIMEOUT: Duration = Duration::from_secs(2);

type BoxGuestStream =
    Pin<Box<dyn Stream<Item = Result<bridge_v1::CredentialBridgeGuestMessage, Status>> + Send>>;

struct FrontDoorTarget {
    socket: PathBuf,
    pairing: Zeroizing<Vec<u8>>,
}

/// Verified local VM coordinates and ephemeral generation secrets for one
/// `HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE` tunnel.
pub(super) struct PreparedCredentialBridge {
    local_environment_id: Uuid,
    generation: u64,
    hybrid_socket: PathBuf,
    guest_port: u32,
    generation_capability: Zeroizing<String>,
    front_door: Option<FrontDoorTarget>,
}

impl PreparedCredentialBridge {
    pub(super) fn from_access(
        local_environment_id: Uuid,
        generation: u64,
        access: local::CredentialBridgeAccess,
    ) -> Result<Self, &'static str> {
        if local_environment_id.is_nil() || generation == 0 {
            return Err("invalid environment identity");
        }
        let daemon = access.daemon.ok_or("daemon access is missing")?;
        let generation_capability = Zeroizing::new(daemon.generation_capability);
        if generation_capability.trim().is_empty() {
            return Err("daemon capability is missing");
        }
        let hybrid_socket = PathBuf::from(daemon.hybrid_socket);
        HybridVsockTarget::new(hybrid_socket.clone(), daemon.guest_port)
            .map_err(|_| "invalid hybrid-vsock endpoint")?;
        let front_door = if daemon.front_door_socket.is_empty() {
            None
        } else {
            let secret = access
                .front_door_pairing
                .ok_or("front-door pairing secret is missing")?;
            if secret.purpose != local::BootSecretPurpose::FrontDoorPairing as i32
                || secret.value.is_empty()
            {
                return Err("front-door pairing secret is invalid");
            }
            Some(FrontDoorTarget {
                socket: PathBuf::from(daemon.front_door_socket),
                pairing: Zeroizing::new(secret.value),
            })
        };
        Ok(Self {
            local_environment_id,
            generation,
            hybrid_socket,
            guest_port: daemon.guest_port,
            generation_capability,
            front_door,
        })
    }
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

#[derive(Clone)]
struct HostCredentialTunnel {
    shared: Arc<PreparedCredentialBridge>,
    daemon_claimed: Arc<AtomicBool>,
    shutdown: CancellationToken,
}

struct TrackedDuplex {
    inner: DuplexStream,
    _on_drop: CancelOnDrop,
}

impl Connected for TrackedDuplex {
    type ConnectInfo = ();

    fn connect_info(&self) -> Self::ConnectInfo {}
}

impl AsyncRead for TrackedDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrackedDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Serves `HostCredentialTunnelService` over `server_stream` until the peer
/// closes, an error occurs, or the caller drops this future (e.g. when the host
/// session ends or is revoked).
pub(super) async fn serve_stream(prepared: PreparedCredentialBridge, server_stream: DuplexStream) {
    let shutdown = CancellationToken::new();
    let _cancel_on_drop = CancelOnDrop(shutdown.clone());
    let service = HostCredentialTunnel {
        shared: Arc::new(prepared),
        daemon_claimed: Arc::new(AtomicBool::new(false)),
        shutdown: shutdown.clone(),
    };
    // Keep the incoming stream open (`_accept_guard`) while the single HTTP/2
    // connection is live: if `incoming` yielded `None` after the first item,
    // tonic would initiate graceful drain (`GOAWAY`) after the first RPC stream
    // and reject subsequent `FrontDoorBridge` sessions on the same tunnel.
    let (accept_tx, accept_rx) = mpsc::channel::<Result<TrackedDuplex, io::Error>>(1);
    let _ = accept_tx.try_send(Ok(TrackedDuplex {
        inner: server_stream,
        _on_drop: CancelOnDrop(shutdown.clone()),
    }));
    let _accept_guard = accept_tx;
    // Transport closure is expected when the epoch or host session ends.
    let _ = Server::builder()
        .add_service(
            HostCredentialTunnelServiceServer::new(service)
                .max_decoding_message_size(CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES),
        )
        .serve_with_incoming_shutdown(ReceiverStream::new(accept_rx), shutdown.cancelled_owned())
        .await;
}

#[tonic::async_trait]
impl HostCredentialTunnelService for HostCredentialTunnel {
    type CredentialBridgeStream = BoxGuestStream;
    type FrontDoorBridgeStream = BoxGuestStream;

    async fn credential_bridge(
        &self,
        request: Request<Streaming<bridge_v1::CredentialBridgeHostMessage>>,
    ) -> Result<Response<Self::CredentialBridgeStream>, Status> {
        if self.daemon_claimed.swap(true, Ordering::AcqRel) {
            return Err(Status::already_exists(
                "credential bridge already active on this tunnel",
            ));
        }
        let (daemon_client, auth_header) = connect_guest_daemon(
            &self.shared.hybrid_socket,
            self.shared.guest_port,
            &self.shared.generation_capability,
        )
        .await?;
        let intercepted = self.shared.front_door.is_some();
        let ready = expected_ready(self.shared.local_environment_id, self.shared.generation);
        let (guest_tx, guest_rx) = mpsc::channel(STREAM_BUFFER);
        guest_tx
            .try_send(Ok(bridge_v1::CredentialBridgeGuestMessage {
                payload: Some(bridge_v1::credential_bridge_guest_message::Payload::Ready(
                    ready.clone(),
                )),
            }))
            .map_err(|_| Status::internal("credential bridge stream unavailable"))?;

        let incoming = request.into_inner();
        let shared = Arc::clone(&self.shared);
        let cancel = self.shutdown.child_token();
        tokio::spawn(async move {
            run_daemon_leg(
                shared,
                daemon_client,
                auth_header,
                intercepted,
                ready,
                incoming,
                guest_tx,
                cancel,
            )
            .await;
        });

        let mut response =
            Response::new(Box::pin(ReceiverStream::new(guest_rx)) as Self::CredentialBridgeStream);
        response.metadata_mut().insert(
            CREDENTIAL_BRIDGE_INTERCEPTED_HEADER,
            MetadataValue::from_static(if intercepted { "true" } else { "false" }),
        );
        Ok(response)
    }

    async fn front_door_bridge(
        &self,
        request: Request<Streaming<bridge_v1::CredentialBridgeHostMessage>>,
    ) -> Result<Response<Self::FrontDoorBridgeStream>, Status> {
        let Some(front_door) = &self.shared.front_door else {
            return Err(Status::failed_precondition("environment has no front door"));
        };
        let paired = connect_front_door(&front_door.socket, &front_door.pairing).await?;
        let ready = expected_ready(self.shared.local_environment_id, self.shared.generation);
        let (guest_tx, guest_rx) = mpsc::channel(STREAM_BUFFER);
        guest_tx
            .try_send(Ok(bridge_v1::CredentialBridgeGuestMessage {
                payload: Some(bridge_v1::credential_bridge_guest_message::Payload::Ready(
                    ready.clone(),
                )),
            }))
            .map_err(|_| Status::internal("front-door bridge stream unavailable"))?;

        let incoming = request.into_inner();
        let identity = BridgeIdentity {
            environment_id: self.shared.local_environment_id,
            environment_generation: self.shared.generation,
        };
        let cancel = self.shutdown.child_token();
        tokio::spawn(async move {
            run_front_door_leg(paired, identity, ready, incoming, guest_tx, cancel).await;
        });

        Ok(Response::new(
            Box::pin(ReceiverStream::new(guest_rx)) as Self::FrontDoorBridgeStream
        ))
    }
}

fn expected_ready(environment_id: Uuid, generation: u64) -> bridge_v1::CredentialBridgeReady {
    bridge_v1::CredentialBridgeReady {
        protocol_version: CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
        environment_id: environment_id.to_string(),
        environment_generation: generation,
    }
}

async fn connect_guest_daemon(
    hybrid_socket: &Path,
    guest_port: u32,
    capability: &str,
) -> Result<
    (
        DaemonServiceClient<Channel>,
        MetadataValue<tonic::metadata::Ascii>,
    ),
    Status,
> {
    let token = capability.trim();
    if token.is_empty() {
        return Err(Status::failed_precondition("daemon capability is missing"));
    }
    let mut auth_header = MetadataValue::try_from(token)
        .map_err(|_| Status::failed_precondition("daemon capability is invalid"))?;
    auth_header.set_sensitive(true);

    let stream = tokio::time::timeout(DAEMON_CONNECT_TIMEOUT, async {
        loop {
            match connect_hybrid_vsock(hybrid_socket, guest_port).await {
                Ok(stream) => break Ok(stream),
                Err(HybridVsockError::Connect(_) | HybridVsockError::Channel) => {
                    tokio::time::sleep(DAEMON_RETRY_DELAY).await;
                }
                Err(error) => break Err(error),
            }
        }
    })
    .await
    .map_err(|_| Status::unavailable("guest daemon transport timed out"))?
    .map_err(|_| Status::unavailable("guest daemon is unreachable"))?;

    let slot = Arc::new(AsyncMutex::new(Some(stream)));
    let channel =
        Endpoint::from_static("http://codewire-local-daemon")
            .connect_timeout(DAEMON_CONNECT_TIMEOUT)
            .connect_with_connector(tower::service_fn(move |_| {
                let slot = Arc::clone(&slot);
                async move {
                    slot.lock().await.take().map(TokioIo::new).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotConnected, "stream consumed")
                    })
                }
            }))
            .await
            .map_err(|_| Status::unavailable("guest daemon channel failed"))?;

    let client = DaemonServiceClient::new(channel)
        .max_decoding_message_size(CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES);
    Ok((client, auth_header))
}

#[allow(clippy::too_many_arguments)]
async fn run_daemon_leg(
    shared: Arc<PreparedCredentialBridge>,
    mut daemon_client: DaemonServiceClient<Channel>,
    auth_header: MetadataValue<tonic::metadata::Ascii>,
    intercepted: bool,
    ready: bridge_v1::CredentialBridgeReady,
    mut incoming: Streaming<bridge_v1::CredentialBridgeHostMessage>,
    guest_tx: mpsc::Sender<Result<bridge_v1::CredentialBridgeGuestMessage, Status>>,
    cancel: CancellationToken,
) {
    let first = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        msg = tokio::time::timeout(OPEN_TIMEOUT, incoming.message()) => match msg {
            Ok(Ok(Some(frame))) => frame,
            _ => return,
        },
    };
    let mut open = match first.payload {
        Some(bridge_v1::credential_bridge_host_message::Payload::Open(open)) => open,
        Some(bridge_v1::credential_bridge_host_message::Payload::EpochRefused(refused)) => {
            // A local VM daemon expects an eager Open and has no EpochRefused
            // opening state (#5957): closing before Open leaves its prior epoch
            // undisturbed.
            let _ = valid_refused(&refused, &ready);
            return;
        }
        _ => return,
    };
    if !valid_daemon_open(&open, &ready, intercepted) {
        return;
    }
    // Forward active slot placeholders (`anthropic`, `openai`, `gemini`, etc.)
    // derived dynamically by `codewire-credential-service`. Omit any `"github"`
    // entry until local VM `apply_epoch_interception` maps GitHub's `sslCAInfo`
    // to `/run/codewire-host/ca-certificates.crt` across all pinned guest VMs.
    open.placeholders
        .retain(|entry| entry.capability_slot != "github");

    let (daemon_tx, daemon_rx) = mpsc::channel(STREAM_BUFFER);
    if daemon_tx
        .send(bridge_v1::CredentialBridgeHostMessage {
            payload: Some(bridge_v1::credential_bridge_host_message::Payload::Open(
                open,
            )),
        })
        .await
        .is_err()
    {
        return;
    }
    let mut daemon_req = Request::new(ReceiverStream::new(daemon_rx));
    daemon_req
        .metadata_mut()
        .insert(DAEMON_AUTH_TOKEN_HEADER, auth_header);

    let mut daemon_stream = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        res = tokio::time::timeout(READY_TIMEOUT, daemon_client.credential_bridge(daemon_req)) => match res {
            Ok(Ok(response)) => response.into_inner(),
            _ => return,
        },
    };
    let daemon_first = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        msg = tokio::time::timeout(READY_TIMEOUT, daemon_stream.message()) => match msg {
            Ok(Ok(Some(frame))) => frame,
            _ => return,
        },
    };
    if !matches_ready(
        &daemon_first,
        shared.local_environment_id,
        shared.generation,
    ) {
        return;
    }
    pump_daemon_frames(
        &mut incoming,
        &daemon_tx,
        &mut daemon_stream,
        &guest_tx,
        &cancel,
    )
    .await;
}

async fn pump_daemon_frames(
    incoming: &mut Streaming<bridge_v1::CredentialBridgeHostMessage>,
    daemon_tx: &mpsc::Sender<bridge_v1::CredentialBridgeHostMessage>,
    daemon_stream: &mut Streaming<bridge_v1::CredentialBridgeGuestMessage>,
    guest_tx: &mpsc::Sender<Result<bridge_v1::CredentialBridgeGuestMessage, Status>>,
    cancel: &CancellationToken,
) {
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            host_msg = incoming.message() => match host_msg {
                Ok(Some(frame)) if valid_daemon_host_frame(&frame) => {
                    if daemon_tx.send(frame).await.is_err() {
                        break;
                    }
                }
                _ => break,
            },
            guest_msg = daemon_stream.message() => match guest_msg {
                Ok(Some(frame)) if valid_daemon_guest_frame(&frame) => {
                    if guest_tx.send(Ok(frame)).await.is_err() {
                        break;
                    }
                }
                _ => break,
            },
        }
    }
}

async fn connect_front_door(socket: &Path, capability: &[u8]) -> Result<UnixStream, Status> {
    let connected = tokio::time::timeout(FRONT_DOOR_PAIR_TIMEOUT, UnixStream::connect(socket))
        .await
        .map_err(|_| Status::unavailable("front-door pairing timed out"))?;
    let mut stream = match connected {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Err(Status::not_found("environment front door is not listening"));
        }
        Err(_) => return Err(Status::unavailable("front-door pairing failed")),
    };
    let length = u16::try_from(capability.len())
        .map_err(|_| Status::failed_precondition("front-door pairing secret is too long"))?;
    stream
        .write_u16(length)
        .await
        .map_err(|_| Status::unavailable("front-door pairing write failed"))?;
    stream
        .write_all(capability)
        .await
        .map_err(|_| Status::unavailable("front-door pairing write failed"))?;
    stream
        .write_all(&[FRONT_DOOR_SESSION_ROLE_TAG])
        .await
        .map_err(|_| Status::unavailable("front-door role tag write failed"))?;
    Ok(stream)
}

async fn run_front_door_leg(
    paired: UnixStream,
    identity: BridgeIdentity,
    ready: bridge_v1::CredentialBridgeReady,
    mut incoming: Streaming<bridge_v1::CredentialBridgeHostMessage>,
    guest_tx: mpsc::Sender<Result<bridge_v1::CredentialBridgeGuestMessage, Status>>,
    cancel: CancellationToken,
) {
    let first = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        msg = tokio::time::timeout(FRONT_DOOR_OPEN_HOLD, incoming.message()) => match msg {
            Ok(Ok(Some(frame))) => frame,
            _ => return,
        },
    };
    let open = match first.payload {
        Some(bridge_v1::credential_bridge_host_message::Payload::Open(open)) => open,
        Some(bridge_v1::credential_bridge_host_message::Payload::EpochRefused(refused)) => {
            if valid_refused(&refused, &ready) {
                // Forward the named refusal so `serve_front_door_session` answers
                // intercepted requests immediately instead of waiting (#6406).
                let _ = write_front_door_refusal(paired, refused).await;
            }
            return;
        }
        _ => return,
    };
    if open.protocol_version != ready.protocol_version
        || open.environment_id != ready.environment_id
        || open.environment_generation != ready.environment_generation
    {
        return;
    }
    let capability_refs: Vec<&str> = open.capabilities.iter().map(String::as_str).collect();
    let Ok(mut session) = FrontDoorHostSession::open(paired, identity, &capability_refs).await
    else {
        return;
    };
    let fd_first = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        msg = tokio::time::timeout(READY_TIMEOUT, session.receive()) => match msg {
            Ok(Ok(Some(frame))) => frame,
            _ => return,
        },
    };
    if !matches_ready(
        &fd_first,
        identity.environment_id,
        identity.environment_generation,
    ) {
        return;
    }

    let sender = session.sender();
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            host_msg = incoming.message() => match host_msg {
                Ok(Some(frame)) if valid_front_door_host_frame(&frame) => {
                    if sender.send(frame).await.is_err() {
                        break;
                    }
                }
                _ => break,
            },
            guest_msg = session.receive() => match guest_msg {
                Ok(Some(frame)) if valid_front_door_guest_frame(&frame) => {
                    if guest_tx.send(Ok(frame)).await.is_err() {
                        break;
                    }
                }
                _ => break,
            },
        }
    }
    drop(sender);
    // Bounded flush of already-queued responses before tearing down the socket.
    let _ = tokio::time::timeout(FINISH_TIMEOUT, session.finish()).await;
}

async fn write_front_door_refusal(
    mut paired: UnixStream,
    refused: bridge_v1::CredentialBridgeEpochRefused,
) -> io::Result<()> {
    let message = bridge_v1::CredentialBridgeHostMessage {
        payload: Some(bridge_v1::credential_bridge_host_message::Payload::EpochRefused(refused)),
    };
    let encoded = message.encode_to_vec();
    if encoded.len() > CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized refusal frame",
        ));
    }
    let length = u32::try_from(encoded.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "oversized refusal frame"))?;
    paired.write_u32(length).await?;
    paired.write_all(&encoded).await?;
    paired.flush().await
}

fn valid_refused(
    refused: &bridge_v1::CredentialBridgeEpochRefused,
    ready: &bridge_v1::CredentialBridgeReady,
) -> bool {
    refused.protocol_version == ready.protocol_version
        && refused.environment_id == ready.environment_id
        && refused.environment_generation == ready.environment_generation
}

fn valid_daemon_open(
    open: &bridge_v1::CredentialBridgeOpen,
    ready: &bridge_v1::CredentialBridgeReady,
    intercepted: bool,
) -> bool {
    open.protocol_version == ready.protocol_version
        && open.environment_id == ready.environment_id
        && open.environment_generation == ready.environment_generation
        && open.capabilities.len() <= CREDENTIAL_BRIDGE_MAX_CAPABILITIES
        && open
            .capabilities
            .iter()
            .all(|cap| valid_credential_bridge_capability(cap))
        && (intercepted
            || (open.placeholders.is_empty()
                && open.registry_credentials.is_empty()
                && open.bound_credentials.is_empty()))
}

fn matches_ready(
    frame: &bridge_v1::CredentialBridgeGuestMessage,
    environment_id: Uuid,
    generation: u64,
) -> bool {
    frame.encoded_len() <= CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES
        && matches!(
            &frame.payload,
            Some(bridge_v1::credential_bridge_guest_message::Payload::Ready(ready))
                if ready.protocol_version == CREDENTIAL_BRIDGE_PROTOCOL_VERSION
                    && ready.environment_id == environment_id.to_string()
                    && ready.environment_generation == generation
        )
}

fn valid_daemon_host_frame(frame: &bridge_v1::CredentialBridgeHostMessage) -> bool {
    use bridge_v1::credential_bridge_host_message::Payload;
    frame.encoded_len() <= CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES
        && match &frame.payload {
            Some(
                Payload::ResponseStart(_)
                | Payload::ResponseBody(_)
                | Payload::ResponseEnd(_)
                | Payload::ResponseFailure(_)
                | Payload::RequestCredit(_)
                | Payload::Ssh(_)
                | Payload::EnvironmentProjection(_)
                | Payload::CodexLogin(_)
                | Payload::ClaudeLogin(_)
                | Payload::AntigravityLogin(_),
            ) => true,
            Some(Payload::Open(_) | Payload::EpochRefused(_)) | None => false,
            Some(other) => !other.is_front_door(),
        }
}

fn valid_daemon_guest_frame(frame: &bridge_v1::CredentialBridgeGuestMessage) -> bool {
    use bridge_v1::credential_bridge_guest_message::Payload;
    frame.encoded_len() <= CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES
        && matches!(
            &frame.payload,
            Some(
                Payload::Request(_)
                    | Payload::RequestBody(_)
                    | Payload::RequestEnd(_)
                    | Payload::Cancel(_)
                    | Payload::EnvironmentProjection(_)
                    | Payload::Ssh(_)
                    | Payload::CodexLogin(_)
                    | Payload::ClaudeLogin(_)
                    | Payload::AntigravityLogin(_)
            )
        )
}

fn valid_front_door_host_frame(frame: &bridge_v1::CredentialBridgeHostMessage) -> bool {
    use bridge_v1::credential_bridge_host_message::Payload;
    frame.encoded_len() <= CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES
        && !matches!(
            &frame.payload,
            None | Some(Payload::Open(_) | Payload::EpochRefused(_))
        )
}

fn valid_front_door_guest_frame(frame: &bridge_v1::CredentialBridgeGuestMessage) -> bool {
    use bridge_v1::credential_bridge_guest_message::Payload;
    frame.encoded_len() <= CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES
        && !matches!(&frame.payload, None | Some(Payload::Ready(_)))
}

#[cfg(test)]
mod tests;
