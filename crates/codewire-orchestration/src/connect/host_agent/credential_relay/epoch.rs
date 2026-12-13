//! One host-placed environment's credential-relay epochs over
//! `HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE` (#3609, slice 3b).
//!
//! Reuses the shared epoch renewal state machine, byte budgets, queue sealing,
//! and broker header validation from `worker::credential_relay`, substituting
//! the enrolled host's authenticated tunnel and `CREDENTIAL_BRIDGE_HOST_*`
//! broker headers for Kubernetes Pod tokens.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use codewire_access::ProjectedPlaceholders;
use codewire_daemon_proto::broker::v1::credential_broker_service_client::CredentialBrokerServiceClient;
use codewire_daemon_proto::broker::v1::host_credential_tunnel_service_client::HostCredentialTunnelServiceClient;
use codewire_daemon_proto::codewire::bridge::v1;
use codewire_daemon_proto::{
    CREDENTIAL_BRIDGE_CAPABILITY_FRONT_DOOR, CREDENTIAL_BRIDGE_EPOCH_HANDLE_HEADER,
    CREDENTIAL_BRIDGE_MAX_CAPABILITIES, CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES,
    CREDENTIAL_BRIDGE_PROTOCOL_VERSION, valid_credential_bridge_capability,
};
use prost::Message as _;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_stream::{Stream, wrappers::ReceiverStream};
use tokio_util::sync::CancellationToken;
use tonic::metadata::BinaryMetadataValue;
use tonic::transport::Channel;
use tonic::{Status, Streaming};
use uuid::Uuid;

use super::tunnel::{
    connect_host_tunnel, host_broker_metadata, host_front_door_metadata, tunnel_interception,
};
use crate::api::host_tunnels::{HostTunnels, TunnelTarget};
use crate::credential_relay_client::{inject_broker_trace_metadata, read_relay_token};
use crate::worker::credential_relay::{
    Admitted, BROKER_ADMISSION_TIMEOUT, BrokerEndpoint, DrainFailure, EPOCH_MAX_LIFETIME, Ended,
    EnvironmentBudget, EpochStart, FRAME_BUFFER, OutgoingQueue, Oversized, PREPARE_TIMEOUT, Queued,
    RelayOutput, StreamBudget, broker_bound_credentials, broker_capabilities, broker_expiry,
    broker_managed_clients, broker_placeholders, broker_registry_credentials,
    broker_selection_sha256, extends, forward_guest, named_refusal, relay_epochs,
};

const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const FRONT_DOOR_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Configuration for one host-placed environment's credential-bridge relay.
#[derive(Clone)]
pub(super) struct HostEpochConfig {
    pub(super) tunnels: Arc<HostTunnels>,
    pub(super) host_id: Uuid,
    pub(super) environment_id: Uuid,
    pub(super) local_environment_id: String,
    pub(super) host_boot_generation: u64,
    pub(super) operation_generation: u64,
    pub(super) relay_token: PathBuf,
    pub(super) broker: BrokerEndpoint,
    pub(super) budget: EnvironmentBudget,
    pub(super) admitted_epochs: Option<Arc<super::AdmittedHostEpochs>>,
}

impl HostEpochConfig {
    fn tunnel_target(&self) -> TunnelTarget {
        TunnelTarget {
            host_id: self.host_id.to_string(),
            environment_id: self.environment_id.to_string(),
            local_environment_id: self.local_environment_id.clone(),
            generation: self.host_boot_generation,
        }
    }

    fn vm_environment_id(&self) -> Option<Uuid> {
        Uuid::parse_str(&self.local_environment_id)
            .ok()
            .filter(|id| !id.is_nil())
    }
}

/// Runs one host-placed environment's credential bridge until `shutdown`
/// completes, renewing epochs ahead of `CredentialRelay` token expiry.
pub(super) async fn run(
    config: &HostEpochConfig,
    admissible: watch::Receiver<bool>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), DrainFailure> {
    relay_epochs(
        config.environment_id,
        admissible,
        move |start| {
            Box::pin(async move {
                run_host_epoch_with_lifetime(config, start, EPOCH_MAX_LIFETIME).await
            })
        },
        shutdown,
    )
    .await
}

pub(super) async fn run_host_epoch_with_lifetime(
    config: &HostEpochConfig,
    start: EpochStart,
    lifetime: Duration,
) -> Result<(), DrainFailure> {
    let EpochStart {
        cancellation,
        admitted,
        succeeds,
    } = start;
    let severed = CancellationToken::new();
    let Ok(mut tunnel_client) = connect_host_tunnel(
        Arc::clone(&config.tunnels),
        config.tunnel_target(),
        severed.clone(),
    )
    .await
    else {
        log_unadmitted(config.environment_id, succeeds, "tunnel", "tunnel_open");
        return Ok(());
    };

    let (host_sender, host_body, host_drain) = host_request_channel();
    let result = run_prepared_epoch(
        config,
        &mut tunnel_client,
        host_sender,
        host_body,
        &cancellation,
        admitted,
        succeeds,
        lifetime,
    )
    .await;

    cancellation.cancel();
    if host_drain.cancel_and_drain().await.is_err() {
        severed.cancel();
        tracing::warn!(
            event = "host_credential_bridge_drain_severed",
            environment_id = %config.environment_id,
            "host credential relay severed a tunnel that did not drain"
        );
    }
    result
}

struct PreparedHostTunnel {
    interception: bool,
    ready: v1::CredentialBridgeReady,
    output: Streaming<v1::CredentialBridgeGuestMessage>,
    relay_token: zeroize::Zeroizing<String>,
    metadata: tonic::metadata::MetadataMap,
    broker_channel: Channel,
}

async fn prepare_host_tunnel(
    config: &HostEpochConfig,
    tunnel_client: &mut HostCredentialTunnelServiceClient<Channel>,
    host_body: HostRequestBody,
) -> Result<PreparedHostTunnel, (&'static str, &'static str)> {
    let response = tunnel_client
        .credential_bridge(host_body)
        .await
        .map_err(|_| ("tunnel", "tunnel_rpc"))?;
    let interception =
        tunnel_interception(response.metadata()).ok_or(("tunnel", "interception_header"))?;
    let mut output = response.into_inner();
    let first = output
        .message()
        .await
        .map_err(|_| ("tunnel", "tunnel_ready_read"))?;
    let vm_environment_id = config.vm_environment_id().ok_or(("relay", "vm_identity"))?;
    let ready = validate_ready(first, vm_environment_id, config.host_boot_generation)
        .ok_or(("tunnel", "ready_mismatch"))?;
    let relay_token = read_relay_token(&config.relay_token)
        .await
        .map_err(|_| ("relay", "relay_token"))?;
    let metadata = host_broker_metadata(
        &relay_token,
        config.environment_id,
        config.host_id,
        config.operation_generation,
        vm_environment_id,
        config.host_boot_generation,
        interception,
    )
    .ok_or(("relay", "relay_metadata"))?;
    let broker_channel = connect_broker(&config.broker)
        .await
        .ok_or(("broker", "broker_connect"))?;
    Ok(PreparedHostTunnel {
        interception,
        ready,
        output,
        relay_token,
        metadata,
        broker_channel,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_prepared_epoch(
    config: &HostEpochConfig,
    tunnel_client: &mut HostCredentialTunnelServiceClient<Channel>,
    host_sender: mpsc::Sender<v1::CredentialBridgeHostMessage>,
    host_body: HostRequestBody,
    cancellation: &CancellationToken,
    admitted: oneshot::Sender<Admitted>,
    succeeds: Option<u64>,
    lifetime: Duration,
) -> Result<(), DrainFailure> {
    let prepared = tokio::select! {
        biased;
        () = cancellation.cancelled() => return Ok(()),
        outcome = tokio::time::timeout(
            PREPARE_TIMEOUT,
            prepare_host_tunnel(config, tunnel_client, host_body),
        ) => match outcome {
            Ok(Ok(prepared)) => prepared,
            Ok(Err((hop, reason))) => {
                log_unadmitted(config.environment_id, succeeds, hop, reason);
                return Ok(());
            }
            Err(_) => {
                log_unadmitted(config.environment_id, succeeds, "relay", "prepare_timeout");
                return Ok(());
            }
        },
    };

    let (guest_tx, guest_rx) = mpsc::channel(FRAME_BUFFER);
    let queue = OutgoingQueue::new(guest_rx);
    guest_tx
        .try_send(Queued {
            frame: v1::CredentialBridgeGuestMessage {
                payload: Some(v1::credential_bridge_guest_message::Payload::Ready(
                    prepared.ready.clone(),
                )),
            },
            charge: None,
        })
        .map_err(|_| DrainFailure)?;

    let mut request = tonic::Request::new(RelayOutput {
        queue: queue.clone(),
        cancelled: Box::pin(cancellation.clone().cancelled_owned()),
    });
    *request.metadata_mut() = prepared.metadata;

    let mut broker = CredentialBrokerServiceClient::new(prepared.broker_channel.clone())
        .max_decoding_message_size(CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES);

    let pump_cancel = cancellation.clone();
    let environment_id = config.environment_id;
    let stream_budget = config.budget.stream();
    let stall = config.budget.stall();
    let output = prepared.output;
    let pump = tokio::spawn(async move {
        if let Err(ended) =
            forward_guest(output, guest_tx, &stream_budget, stall, &pump_cancel).await
        {
            ended.log(environment_id);
        }
        pump_cancel.cancel();
    });

    let lifetime_ends = Instant::now() + lifetime;
    let front_door_tunnel = tunnel_client.clone();
    let exchange = admit_and_pump(
        config,
        &mut broker,
        request,
        &prepared.ready,
        prepared.interception,
        &prepared.relay_token,
        prepared.broker_channel,
        front_door_tunnel,
        &host_sender,
        admitted,
        succeeds,
        lifetime_ends,
        cancellation,
    );

    tokio::select! {
        biased;
        () = cancellation.cancelled() => {}
        () = tokio::time::sleep_until(lifetime_ends) => {}
        outcome = exchange => {
            if let Err((hop, reason)) = outcome {
                log_unadmitted(config.environment_id, succeeds, hop, reason);
            }
        }
    }

    cancellation.cancel();
    queue.seal();
    pump.await.map_err(|_| DrainFailure)
}

#[allow(clippy::too_many_arguments)]
async fn admit_and_pump(
    config: &HostEpochConfig,
    broker: &mut CredentialBrokerServiceClient<Channel>,
    mut request: tonic::Request<RelayOutput>,
    ready: &v1::CredentialBridgeReady,
    interception: bool,
    relay_token: &str,
    broker_channel: Channel,
    front_door_tunnel: HostCredentialTunnelServiceClient<Channel>,
    host_sender: &mpsc::Sender<v1::CredentialBridgeHostMessage>,
    admitted: oneshot::Sender<Admitted>,
    succeeds: Option<u64>,
    lifetime_ends: Instant,
    cancellation: &CancellationToken,
) -> Result<(), (&'static str, &'static str)> {
    use tracing::Instrument as _;

    let admit_span = tracing::debug_span!(
        "credential_relay.admit_epoch",
        otel.name = "credential_relay.admit_epoch",
        otel.kind = "producer",
        environment_id = %config.environment_id,
        host_id = %config.host_id,
        intercepted = interception,
    );
    admit_span.in_scope(|| {
        inject_broker_trace_metadata(request.metadata_mut());
    });
    let response = tokio::time::timeout(
        BROKER_ADMISSION_TIMEOUT,
        broker.credential_bridge(request).instrument(admit_span),
    )
    .await
    .map_err(|_| ("broker", "broker_timeout"))?;
    let response = match response {
        Ok(response) => response,
        Err(status) => {
            if let Some(refusal) = named_refusal(&status) {
                // Best effort: the host may have closed its side already.
                let _ = host_sender
                    .send(build_refused_message(ready, refusal))
                    .await;
            }
            return Err(("broker", "broker_refused"));
        }
    };

    let open = parse_broker_open(response.metadata(), ready, interception)?;
    let handle = response
        .metadata()
        .get_bin(CREDENTIAL_BRIDGE_EPOCH_HANDLE_HEADER)
        .cloned();
    let expiry = broker_expiry(response.metadata()).ok();
    if let Some(current) = succeeds
        && !extends(expiry, current)
    {
        return Ok(());
    }

    host_sender
        .send(open)
        .await
        .map_err(|_| ("tunnel", "tunnel_activation"))?;
    if let Some(epochs) = &config.admitted_epochs {
        epochs.mark_admitted(config.environment_id, config.operation_generation);
    }
    // The renewal state machine drops the receiver only on shutdown.
    let _ = admitted.send(Admitted {
        expiry,
        lifetime_ends,
    });

    let stall = config.budget.stall();
    let mut responses = response.into_inner();
    let daemon_loop = async {
        while let Ok(Some(frame)) = responses.message().await {
            match tokio::time::timeout(stall, forward_host_daemon_frame(host_sender, frame)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => break,
                Err(_) => {
                    Ended::Stalled.log(config.environment_id);
                    break;
                }
            }
        }
    };

    let front_door_loop = async {
        if let (true, Some(handle)) = (interception, handle) {
            serve_front_door_leg(
                config,
                front_door_tunnel,
                broker_channel,
                relay_token,
                handle,
                cancellation,
            )
            .await;
        }
        std::future::pending::<()>().await;
    };

    tokio::select! {
        () = daemon_loop => {}
        () = front_door_loop => {}
    }
    Ok(())
}

fn parse_broker_open(
    metadata: &tonic::metadata::MetadataMap,
    ready: &v1::CredentialBridgeReady,
    interception: bool,
) -> Result<v1::CredentialBridgeHostMessage, (&'static str, &'static str)> {
    let capabilities = known_capabilities(&broker_capabilities(metadata));
    let placeholders: ProjectedPlaceholders = broker_placeholders(metadata, interception)
        .ok_or(("broker", "broker_placeholders_invalid"))?;
    let registry_credentials = broker_registry_credentials(metadata, interception)
        .ok_or(("broker", "broker_placeholders_invalid"))?;
    let bound_credentials = broker_bound_credentials(metadata, interception)
        .ok_or(("broker", "broker_placeholders_invalid"))?;
    let managed_clients =
        broker_managed_clients(metadata).ok_or(("broker", "broker_projection_config_invalid"))?;
    let selection_sha256 =
        broker_selection_sha256(metadata).ok_or(("broker", "broker_projection_config_invalid"))?;

    Ok(v1::CredentialBridgeHostMessage {
        payload: Some(v1::credential_bridge_host_message::Payload::Open(
            v1::CredentialBridgeOpen {
                protocol_version: ready.protocol_version,
                environment_id: ready.environment_id.clone(),
                environment_generation: ready.environment_generation,
                capabilities,
                placeholders: placeholders
                    .entries()
                    .map(|(slot, placeholder)| v1::CredentialBridgePlaceholder {
                        capability_slot: slot.to_owned(),
                        placeholder: placeholder.as_str().to_owned(),
                    })
                    .collect(),
                managed_credential_clients: managed_clients
                    .map(|clients| clients.encode().to_owned())
                    .unwrap_or_default(),
                projection_selection_sha256: selection_sha256
                    .map(|digest| digest.to_vec())
                    .unwrap_or_default(),
                registry_credentials,
                bound_credentials,
            },
        )),
    })
}

fn build_refused_message(
    ready: &v1::CredentialBridgeReady,
    refusal: codewire_access::Refusal,
) -> v1::CredentialBridgeHostMessage {
    v1::CredentialBridgeHostMessage {
        payload: Some(v1::credential_bridge_host_message::Payload::EpochRefused(
            v1::CredentialBridgeEpochRefused {
                protocol_version: ready.protocol_version,
                environment_id: ready.environment_id.clone(),
                environment_generation: ready.environment_generation,
                refusal: i32::from(codewire_credential_bridge::wire_refusal(refusal)),
            },
        )),
    }
}

fn known_capabilities(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for cap in raw {
        if valid_credential_bridge_capability(cap) && !out.contains(cap) {
            out.push(cap.clone());
            if out.len() >= CREDENTIAL_BRIDGE_MAX_CAPABILITIES {
                break;
            }
        }
    }
    out
}

pub(super) fn validate_ready(
    frame: Option<v1::CredentialBridgeGuestMessage>,
    environment_id: Uuid,
    operation_generation: u64,
) -> Option<v1::CredentialBridgeReady> {
    let frame = frame?;
    if frame.encoded_len() > CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES {
        return None;
    }
    let Some(v1::credential_bridge_guest_message::Payload::Ready(ready)) = frame.payload else {
        return None;
    };
    (ready.protocol_version == CREDENTIAL_BRIDGE_PROTOCOL_VERSION
        && ready.environment_id == environment_id.to_string()
        && ready.environment_generation == operation_generation)
        .then_some(ready)
}

async fn forward_host_daemon_frame(
    sender: &mpsc::Sender<v1::CredentialBridgeHostMessage>,
    frame: v1::CredentialBridgeHostMessage,
) -> Result<(), Status> {
    use v1::credential_bridge_host_message::Payload;
    if frame.encoded_len() > CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES {
        return Err(Status::unavailable("credential relay frame is oversized"));
    }
    match &frame.payload {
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
        ) => sender
            .send(frame)
            .await
            .map_err(|_| Status::unavailable("host tunnel closed")),
        Some(Payload::Open(_) | Payload::EpochRefused(_)) => {
            Err(Status::unavailable("unexpected control frame from broker"))
        }
        Some(other) if other.is_front_door() => Err(Status::unavailable(
            "unexpected front-door frame on daemon stream",
        )),
        Some(_) | None => Err(Status::unavailable("credential relay frame is invalid")),
    }
}

async fn serve_front_door_leg(
    config: &HostEpochConfig,
    mut tunnel_client: HostCredentialTunnelServiceClient<Channel>,
    broker_channel: Channel,
    relay_token: &str,
    handle: BinaryMetadataValue,
    epoch_cancel: &CancellationToken,
) {
    while !epoch_cancel.is_cancelled() {
        let keep_retrying = run_single_front_door_session(
            config,
            &mut tunnel_client,
            broker_channel.clone(),
            relay_token,
            handle.clone(),
            epoch_cancel,
        )
        .await;
        if !keep_retrying {
            return;
        }
        tokio::select! {
            biased;
            () = epoch_cancel.cancelled() => return,
            () = tokio::time::sleep(FRONT_DOOR_RETRY_DELAY) => {}
        }
    }
}

struct AdmittedFrontDoor {
    fd_host_tx: mpsc::Sender<v1::CredentialBridgeHostMessage>,
    fd_drain: HostStreamDrain,
    fd_guest_stream: Streaming<v1::CredentialBridgeGuestMessage>,
    guest_tx: mpsc::Sender<Queued>,
    queue: OutgoingQueue,
    broker_stream: Streaming<v1::CredentialBridgeHostMessage>,
}

async fn admit_front_door_session(
    config: &HostEpochConfig,
    tunnel_client: &mut HostCredentialTunnelServiceClient<Channel>,
    broker_channel: Channel,
    relay_token: &str,
    handle: BinaryMetadataValue,
    session_cancel: &CancellationToken,
) -> Result<AdmittedFrontDoor, bool> {
    use tracing::Instrument as _;

    let (fd_host_tx, fd_host_body, fd_drain) = host_request_channel();
    let tunnel_response = tokio::select! {
        biased;
        () = session_cancel.cancelled() => return Err(false),
        res = tokio::time::timeout(PREPARE_TIMEOUT, tunnel_client.front_door_bridge(fd_host_body)) => res,
    };
    let mut fd_guest_stream = match tunnel_response {
        Ok(Ok(response)) => response.into_inner(),
        Ok(Err(status))
            if matches!(
                status.code(),
                tonic::Code::Unimplemented
                    | tonic::Code::FailedPrecondition
                    | tonic::Code::NotFound
            ) =>
        {
            return Err(false);
        }
        Ok(Err(_)) | Err(_) => return Err(true),
    };

    let first = tokio::select! {
        biased;
        () = session_cancel.cancelled() => return Err(false),
        msg = tokio::time::timeout(PREPARE_TIMEOUT, fd_guest_stream.message()) => match msg {
            Ok(Ok(frame)) => frame,
            _ => return Err(true),
        },
    };
    let vm_environment_id = config.vm_environment_id().ok_or(false)?;
    let ready =
        validate_ready(first, vm_environment_id, config.host_boot_generation).ok_or(false)?;
    let metadata = host_front_door_metadata(
        relay_token,
        config.environment_id,
        config.host_id,
        config.operation_generation,
        vm_environment_id,
        config.host_boot_generation,
        handle,
    )
    .ok_or(false)?;

    let (guest_tx, guest_rx) = mpsc::channel(FRAME_BUFFER);
    let queue = OutgoingQueue::new(guest_rx);
    guest_tx
        .try_send(Queued {
            frame: v1::CredentialBridgeGuestMessage {
                payload: Some(v1::credential_bridge_guest_message::Payload::Ready(
                    ready.clone(),
                )),
            },
            charge: None,
        })
        .map_err(|_| false)?;

    let mut request = tonic::Request::new(RelayOutput {
        queue: queue.clone(),
        cancelled: Box::pin(session_cancel.clone().cancelled_owned()),
    });
    *request.metadata_mut() = metadata;
    let join_span = tracing::debug_span!(
        "credential_relay.join_front_door",
        otel.name = "credential_relay.join_front_door",
        environment_id = %config.environment_id,
        host_id = %config.host_id,
    );
    join_span.in_scope(|| {
        inject_broker_trace_metadata(request.metadata_mut());
    });

    let mut broker = CredentialBrokerServiceClient::new(broker_channel)
        .max_decoding_message_size(CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES);

    let broker_response = tokio::select! {
        biased;
        () = session_cancel.cancelled() => {
            queue.seal();
            return Err(false);
        }
        res = tokio::time::timeout(
            BROKER_ADMISSION_TIMEOUT,
            broker.front_door_bridge(request).instrument(join_span),
        ) => res,
    };

    let broker_stream =
        finalize_front_door_broker_admission(broker_response, ready, &fd_host_tx, &queue).await?;

    Ok(AdmittedFrontDoor {
        fd_host_tx,
        fd_drain,
        fd_guest_stream,
        guest_tx,
        queue,
        broker_stream,
    })
}

async fn finalize_front_door_broker_admission(
    broker_response: Result<
        Result<tonic::Response<Streaming<v1::CredentialBridgeHostMessage>>, Status>,
        tokio::time::error::Elapsed,
    >,
    ready: v1::CredentialBridgeReady,
    fd_host_tx: &mpsc::Sender<v1::CredentialBridgeHostMessage>,
    queue: &OutgoingQueue,
) -> Result<Streaming<v1::CredentialBridgeHostMessage>, bool> {
    match broker_response {
        Ok(Ok(response)) => {
            let capabilities = known_capabilities(&broker_capabilities(response.metadata()));
            if !capabilities
                .iter()
                .any(|cap| cap == CREDENTIAL_BRIDGE_CAPABILITY_FRONT_DOOR)
            {
                queue.seal();
                return Err(false);
            }
            let open = v1::CredentialBridgeHostMessage {
                payload: Some(v1::credential_bridge_host_message::Payload::Open(
                    v1::CredentialBridgeOpen {
                        protocol_version: ready.protocol_version,
                        environment_id: ready.environment_id,
                        environment_generation: ready.environment_generation,
                        capabilities,
                        ..Default::default()
                    },
                )),
            };
            if fd_host_tx.send(open).await.is_err() {
                queue.seal();
                return Err(true);
            }
            Ok(response.into_inner())
        }
        Ok(Err(status)) => {
            if let Some(refusal) = named_refusal(&status) {
                // Best effort: the host may have closed its front-door leg already.
                let _ = fd_host_tx
                    .send(build_refused_message(&ready, refusal))
                    .await;
            }
            queue.seal();
            Err(status.code() != tonic::Code::PermissionDenied)
        }
        Err(_) => {
            queue.seal();
            Err(true)
        }
    }
}

async fn run_single_front_door_session(
    config: &HostEpochConfig,
    tunnel_client: &mut HostCredentialTunnelServiceClient<Channel>,
    broker_channel: Channel,
    relay_token: &str,
    handle: BinaryMetadataValue,
    epoch_cancel: &CancellationToken,
) -> bool {
    let session_cancel = epoch_cancel.child_token();
    let AdmittedFrontDoor {
        fd_host_tx,
        fd_drain,
        fd_guest_stream,
        guest_tx,
        queue,
        mut broker_stream,
    } = match admit_front_door_session(
        config,
        tunnel_client,
        broker_channel,
        relay_token,
        handle,
        &session_cancel,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(keep_retrying) => return keep_retrying,
    };

    let stall = config.budget.stall();
    let stream_budget = config.budget.stream();
    let pump_cancel = session_cancel.clone();
    let env_id = config.environment_id;
    let pump = tokio::spawn(async move {
        if let Err(ended) = forward_front_door_guest(
            fd_guest_stream,
            guest_tx,
            &stream_budget,
            stall,
            &pump_cancel,
        )
        .await
        {
            ended.log(env_id);
        }
        pump_cancel.cancel();
    });

    loop {
        let frame = tokio::select! {
            biased;
            () = session_cancel.cancelled() => break,
            msg = broker_stream.message() => match msg {
                Ok(Some(frame)) => frame,
                _ => break,
            },
        };
        match tokio::time::timeout(stall, forward_front_door_host(&fd_host_tx, frame)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => break,
            Err(_) => {
                Ended::Stalled.log(config.environment_id);
                break;
            }
        }
    }

    session_cancel.cancel();
    queue.seal();
    // Both tasks observe `session_cancel` and exit cleanly.
    let _ = pump.await;
    let _ = fd_drain.cancel_and_drain().await;
    true
}

async fn forward_front_door_guest(
    mut output: Streaming<v1::CredentialBridgeGuestMessage>,
    sender: mpsc::Sender<Queued>,
    budget: &StreamBudget,
    stall: Duration,
    cancellation: &CancellationToken,
) -> Result<(), Ended> {
    loop {
        let frame = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Ok(()),
            msg = output.message() => match msg {
                Ok(Some(frame)) => frame,
                _ => return Ok(()),
            },
        };
        if matches!(
            frame.payload,
            None | Some(v1::credential_bridge_guest_message::Payload::Ready(_))
        ) {
            return Ok(());
        }
        let bytes = frame.encoded_len();
        if bytes > CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES {
            return Err(Ended::Oversized);
        }
        let queue = async {
            let charge = budget
                .charge(bytes)
                .await
                .map_err(|Oversized| Ended::Oversized)?;
            Ok::<_, Ended>(
                sender
                    .send(Queued {
                        frame,
                        charge: Some(charge),
                    })
                    .await
                    .is_ok(),
            )
        };
        let queued = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Ok(()),
            res = tokio::time::timeout(stall, queue) => res.unwrap_or(Err(Ended::Stalled))?,
        };
        if !queued {
            return Ok(());
        }
    }
}

async fn forward_front_door_host(
    sender: &mpsc::Sender<v1::CredentialBridgeHostMessage>,
    frame: v1::CredentialBridgeHostMessage,
) -> Result<(), Status> {
    use v1::credential_bridge_host_message::Payload;
    if frame.encoded_len() > CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES {
        return Err(Status::unavailable("front-door relay frame is oversized"));
    }
    match &frame.payload {
        None | Some(Payload::Open(_) | Payload::EpochRefused(_)) => Err(Status::unavailable(
            "unexpected control frame on front-door stream",
        )),
        Some(_) => sender
            .send(frame)
            .await
            .map_err(|_| Status::unavailable("host front-door stream closed")),
    }
}

async fn connect_broker(broker: &BrokerEndpoint) -> Option<Channel> {
    match broker {
        BrokerEndpoint::Tls(endpoint) => endpoint.connect().await.ok(),
        BrokerEndpoint::Preconfigured(channel) => Some(channel.clone()),
    }
}

fn log_unadmitted(
    environment_id: Uuid,
    succeeds: Option<u64>,
    hop: &'static str,
    reason: &'static str,
) {
    if succeeds.is_some() {
        return;
    }
    tracing::info!(
        event = "host_credential_bridge_epoch_unadmitted",
        %environment_id,
        hop,
        reason,
        "host credential relay epoch ended before the broker admitted it"
    );
}

struct HostStreamDrain {
    cancellation: CancellationToken,
    closed: Option<oneshot::Receiver<()>>,
}

impl HostStreamDrain {
    async fn cancel_and_drain(mut self) -> Result<(), ()> {
        self.cancellation.cancel();
        let closed = self.closed.take().ok_or(())?;
        tokio::time::timeout(DRAIN_TIMEOUT, closed)
            .await
            .map_err(|_| ())?
            .map_err(|_| ())
    }
}

impl Drop for HostStreamDrain {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

struct HostRequestBody {
    frames: ReceiverStream<v1::CredentialBridgeHostMessage>,
    cancelled: Pin<Box<dyn Future<Output = ()> + Send>>,
    closed: Option<oneshot::Sender<()>>,
}

impl HostRequestBody {
    fn finish(&mut self) {
        if let Some(closed) = self.closed.take() {
            // Receiver may already be gone after a drain timeout.
            let _ = closed.send(());
        }
    }
}

impl Stream for HostRequestBody {
    type Item = v1::CredentialBridgeHostMessage;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.closed.is_none() {
            return Poll::Ready(None);
        }
        if self.cancelled.as_mut().poll(context).is_ready() {
            self.finish();
            return Poll::Ready(None);
        }
        let result = Pin::new(&mut self.frames).poll_next(context);
        if matches!(result, Poll::Ready(None)) {
            self.finish();
        }
        result
    }
}

impl Drop for HostRequestBody {
    fn drop(&mut self) {
        self.finish();
    }
}

fn host_request_channel() -> (
    mpsc::Sender<v1::CredentialBridgeHostMessage>,
    HostRequestBody,
    HostStreamDrain,
) {
    let (tx, rx) = mpsc::channel(FRAME_BUFFER);
    let cancellation = CancellationToken::new();
    let (closed_tx, closed_rx) = oneshot::channel();
    (
        tx,
        HostRequestBody {
            frames: ReceiverStream::new(rx),
            cancelled: Box::pin(cancellation.clone().cancelled_owned()),
            closed: Some(closed_tx),
        },
        HostStreamDrain {
            cancellation,
            closed: Some(closed_rx),
        },
    )
}
