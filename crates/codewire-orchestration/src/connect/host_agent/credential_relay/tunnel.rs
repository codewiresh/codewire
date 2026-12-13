//! Host credential-bridge tunnel transport and broker authentication metadata
//! (#3609, slice 3b).
//!
//! Each epoch opens its own `HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE` tunnel to the
//! enrolled host over the host's authenticated session on this replica. The
//! tunnel carries only typed `HostCredentialTunnelService` gRPC streams, never
//! `DaemonService` or a daemon capability, and can be severed immediately when
//! an ending epoch does not drain.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use codewire_daemon_proto::CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES;
use codewire_daemon_proto::broker::v1::host_credential_tunnel_service_client::HostCredentialTunnelServiceClient;
use codewire_proto::codewire::v1::HostTunnelKind;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use tonic::metadata::{BinaryMetadataValue, MetadataMap, MetadataValue};
use tonic::transport::{Channel, Endpoint};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::api::host_tunnels::{HostTunnels, TUNNEL_OPEN_SECS, TunnelTarget};

const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Opens one `HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE` tunnel to `target` and wraps
/// it in a gRPC client whose underlying transport aborts at once when `severed`
/// is cancelled.
pub(super) async fn connect_host_tunnel(
    tunnels: Arc<HostTunnels>,
    target: TunnelTarget,
    severed: CancellationToken,
) -> Result<HostCredentialTunnelServiceClient<Channel>, io::Error> {
    let channel = Endpoint::from_static("http://codewire-host-credential-bridge")
        .connect_timeout(Duration::from_secs(TUNNEL_OPEN_SECS + 1))
        .executor(codewire_server_core::span_free::DetachedExecutor)
        .http2_keep_alive_interval(KEEP_ALIVE_INTERVAL)
        .keep_alive_while_idle(true)
        .connect_with_connector(tower::service_fn(move |_| {
            let tunnels = Arc::clone(&tunnels);
            let target = target.clone();
            let severed = severed.clone();
            async move {
                let opened = tokio::select! {
                    biased;
                    () = severed.cancelled() => return Err(severed_error()),
                    opened = tunnels.open_kind(
                        &target,
                        HostTunnelKind::HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE,
                    ) => opened.map_err(io::Error::other)?,
                };
                if !opened.daemon_capability.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "credential-bridge tunnel carried an unexpected daemon capability",
                    ));
                }
                Ok::<_, io::Error>(TokioIo::new(SeverableDuplex {
                    stream: opened.stream,
                    severed: Box::pin(severed.cancelled_owned()),
                }))
            }
        }))
        .await
        .map_err(io::Error::other)?;

    Ok(HostCredentialTunnelServiceClient::new(channel)
        .max_decoding_message_size(CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES))
}

/// Strictly parses `x-codewire-credential-bridge-intercepted` from the host
/// tunnel's `CredentialBridge` response metadata. Missing, repeated, or
/// non-boolean values fail closed (`None`).
pub(super) fn tunnel_interception(metadata: &MetadataMap) -> Option<bool> {
    let mut values = metadata
        .get_all(codewire_daemon_proto::CREDENTIAL_BRIDGE_INTERCEPTED_HEADER)
        .iter();
    match (values.next(), values.next()) {
        (Some(value), None) => match value.to_str().ok()? {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Builds the gRPC metadata for `CredentialBrokerService.CredentialBridge` for
/// a host-placed environment: the sensitive `CredentialRelay` bearer, the five
/// host target + VM runtime headers, and the interception state.
pub(super) fn host_broker_metadata(
    relay_token: &str,
    environment_id: Uuid,
    host_id: Uuid,
    operation_generation: u64,
    local_environment_id: Uuid,
    host_boot_generation: u64,
    interception: bool,
) -> Option<MetadataMap> {
    let mut metadata = base_host_metadata(
        relay_token,
        environment_id,
        host_id,
        operation_generation,
        local_environment_id,
        host_boot_generation,
    )?;
    metadata.insert(
        codewire_daemon_proto::CREDENTIAL_BRIDGE_INTERCEPTED_HEADER,
        MetadataValue::from_static(if interception { "true" } else { "false" }),
    );
    Some(metadata)
}

/// Builds the gRPC metadata for `CredentialBrokerService.FrontDoorBridge` for
/// an admitted host-placed epoch, attaching the sensitive epoch handle.
pub(super) fn host_front_door_metadata(
    relay_token: &str,
    environment_id: Uuid,
    host_id: Uuid,
    operation_generation: u64,
    local_environment_id: Uuid,
    host_boot_generation: u64,
    mut epoch_handle: BinaryMetadataValue,
) -> Option<MetadataMap> {
    let mut metadata = base_host_metadata(
        relay_token,
        environment_id,
        host_id,
        operation_generation,
        local_environment_id,
        host_boot_generation,
    )?;
    epoch_handle.set_sensitive(true);
    metadata.insert_bin(
        codewire_daemon_proto::CREDENTIAL_BRIDGE_EPOCH_HANDLE_HEADER,
        epoch_handle,
    );
    Some(metadata)
}

fn base_host_metadata(
    relay_token: &str,
    environment_id: Uuid,
    host_id: Uuid,
    operation_generation: u64,
    local_environment_id: Uuid,
    host_boot_generation: u64,
) -> Option<MetadataMap> {
    if relay_token.is_empty()
        || environment_id.is_nil()
        || host_id.is_nil()
        || operation_generation == 0
        || i64::try_from(operation_generation).is_err()
        || local_environment_id.is_nil()
        || host_boot_generation == 0
        || i64::try_from(host_boot_generation).is_err()
    {
        return None;
    }
    let authorization = Zeroizing::new(format!("Bearer {relay_token}"));
    let mut relay_value = MetadataValue::try_from(authorization.as_str()).ok()?;
    relay_value.set_sensitive(true);
    let env_value = MetadataValue::try_from(environment_id.to_string()).ok()?;
    let host_value = MetadataValue::try_from(host_id.to_string()).ok()?;
    let gen_value = MetadataValue::try_from(operation_generation.to_string()).ok()?;
    let vm_env_value = MetadataValue::try_from(local_environment_id.to_string()).ok()?;
    let vm_gen_value = MetadataValue::try_from(host_boot_generation.to_string()).ok()?;

    let mut metadata = MetadataMap::new();
    metadata.insert("authorization", relay_value);
    metadata.insert(
        codewire_daemon_proto::CREDENTIAL_BRIDGE_HOST_ENVIRONMENT_ID_HEADER,
        env_value,
    );
    metadata.insert(
        codewire_daemon_proto::CREDENTIAL_BRIDGE_HOST_ID_HEADER,
        host_value,
    );
    metadata.insert(
        codewire_daemon_proto::CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER,
        gen_value,
    );
    metadata.insert(
        codewire_daemon_proto::CREDENTIAL_BRIDGE_HOST_VM_ENVIRONMENT_ID_HEADER,
        vm_env_value,
    );
    metadata.insert(
        codewire_daemon_proto::CREDENTIAL_BRIDGE_HOST_VM_GENERATION_HEADER,
        vm_gen_value,
    );
    Some(metadata)
}

pub(super) fn severed_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "host credential relay epoch ended",
    )
}

/// An in-memory tunnel stream that fails every I/O operation once `severed` is
/// cancelled, waking and ending tonic's HTTP/2 driver task immediately.
pub(super) struct SeverableDuplex {
    pub(super) stream: DuplexStream,
    pub(super) severed: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl SeverableDuplex {
    fn is_severed(&mut self, context: &mut Context<'_>) -> bool {
        self.severed.as_mut().poll(context).is_ready()
    }
}

impl AsyncRead for SeverableDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.is_severed(context) {
            return Poll::Ready(Err(severed_error()));
        }
        Pin::new(&mut self.stream).poll_read(context, buf)
    }
}

impl AsyncWrite for SeverableDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.is_severed(context) {
            return Poll::Ready(Err(severed_error()));
        }
        Pin::new(&mut self.stream).poll_write(context, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.is_severed(context) {
            return Poll::Ready(Err(severed_error()));
        }
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}
