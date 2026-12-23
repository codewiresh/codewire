//! A guest UDP datagram the worker dropped, recorded as refused (#3997). It
//! travels on the admission session: recording it is a local policy step
//! that never waits on anything upstream, as an admission is.
//!
//! A report is best effort and never delays a TCP admission. It takes the
//! session only when it is idle at that moment and is dropped otherwise, so
//! it never queues for it: a browser's failed QUIC attempts must not hold
//! the session while its TCP fallback needs it. A session handed back goes
//! to a waiting admission first, never to a report.

use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::{Arc, PoisonError};

use rustix::io::{FdFlags, fcntl_setfd};
use rustix::net::{AddressFamily, SocketType};
use tokio::net::UnixStream;
use tokio::time::Instant;

use super::late::LateOperation;
use super::{
    BROKER_IPC_TRANSACTION_TIMEOUT, BrokerIpcBinding, BrokerIpcClient, BrokerIpcError,
    BrokerIpcKey, CheckedOut, FRAME_KIND_RESPONSE, OP_AUTHORIZE_UDP, OP_CONNECT_UDP, OP_REFUSE_UDP,
    PassedSocket, STATUS_OK, SessionPool, decode_empty_response, encode_tcp_request_with_dropped,
    send_connected_descriptor, status_for_broker_error, write_frame,
};
use crate::{
    BrokerAdapterFailure, BrokerClock, BrokerError, DnsResolver, PolicyEgressBroker, TcpConnector,
};

impl BrokerIpcClient {
    /// Admit one opt-in outbound workload UDP destination on the broker's
    /// admission session, carrying any pending dropped UDP refusal count.
    pub async fn authorize_udp(&self, destination: SocketAddr) -> Result<(), BrokerIpcError> {
        if destination.port() == 0 {
            return Err(BrokerIpcError::MalformedFrame);
        }
        let mut state = self.admission.checkout().await?;
        let dropped = self.take_dropped_udp_refusals();
        let request = match encode_tcp_request_with_dropped(OP_AUTHORIZE_UDP, destination, dropped)
        {
            Ok(request) => request,
            Err(error) => {
                self.restore_dropped_udp_refusals(dropped);
                return Err(error);
            }
        };
        let deadline = Instant::now() + BROKER_IPC_TRANSACTION_TIMEOUT;
        let response = match self.count_late(
            state
                .request(&request, deadline, LateOperation::AuthorizeUdp)
                .await,
        ) {
            Ok(response) => response,
            Err(error) => {
                self.restore_dropped_udp_refusals(dropped);
                return Err(error);
            }
        };
        match decode_empty_response(&response, OP_AUTHORIZE_UDP) {
            Ok(()) => Ok(()),
            Err(error) if error.is_valid_remote_result() => Err(error),
            Err(error) => {
                self.restore_dropped_udp_refusals(dropped);
                state.failed = true;
                Err(error)
            }
        }
    }

    /// Open a connected outbound UDP socket on the broker's connect session
    /// and receive its descriptor over `SCM_RIGHTS`.
    ///
    /// The returned descriptor is verified to be a non-blocking, close-on-exec
    /// IPv4/IPv6 `SOCK_DGRAM` socket connected to exactly `destination`.
    pub async fn connect_udp(&self, destination: SocketAddr) -> Result<OwnedFd, BrokerIpcError> {
        if destination.port() == 0 {
            return Err(BrokerIpcError::MalformedFrame);
        }
        let mut state = self.connect.checkout().await?;
        let dropped = self.take_dropped_udp_refusals();
        let request = match encode_tcp_request_with_dropped(OP_CONNECT_UDP, destination, dropped) {
            Ok(request) => request,
            Err(error) => {
                self.restore_dropped_udp_refusals(dropped);
                return Err(error);
            }
        };
        let deadline = Instant::now() + BROKER_IPC_TRANSACTION_TIMEOUT;
        let response = match self.count_late(
            state
                .request(&request, deadline, LateOperation::ConnectUdp)
                .await,
        ) {
            Ok(response) => response,
            Err(error) => {
                self.restore_dropped_udp_refusals(dropped);
                return Err(error);
            }
        };
        match decode_empty_response(&response, OP_CONNECT_UDP) {
            Ok(()) => {}
            Err(error) if error.is_valid_remote_result() => return Err(error),
            Err(error) => {
                self.restore_dropped_udp_refusals(dropped);
                state.failed = true;
                return Err(error);
            }
        }
        // The descriptor is part of this operation, not the next frame. A
        // cancelled receive must never leave it for a subsequent request.
        state.failed = true;
        let descriptor = self.count_late(state.receive_descriptor_by(deadline).await)?;
        state.failed = false;
        match admit_connected_udp_descriptor(descriptor, destination) {
            Ok(descriptor) => Ok(descriptor),
            Err(error) => {
                state.failed = true;
                Err(error)
            }
        }
    }

    /// Has the broker record one dropped guest datagram to `destination`.
    /// `Ok` means it was recorded, or the broker keeps no record; nothing is
    /// ever sent to `destination`. [`BrokerIpcError::SessionBusy`] means the
    /// admission session was not idle, and the report was dropped unsent
    /// (incrementing the client's dropped-report counter so a later request
    /// carries the count into the refusal log).
    pub async fn refuse_udp(&self, destination: SocketAddr) -> Result<(), BrokerIpcError> {
        if destination.port() == 0 {
            return Err(BrokerIpcError::MalformedFrame);
        }
        let Some(mut state) = self.admission.try_checkout() else {
            self.note_dropped_udp_refusal();
            return Err(BrokerIpcError::SessionBusy);
        };
        let dropped = self.take_dropped_udp_refusals();
        let request = match encode_tcp_request_with_dropped(OP_REFUSE_UDP, destination, dropped) {
            Ok(request) => request,
            Err(error) => {
                self.restore_dropped_udp_refusals(dropped);
                return Err(error);
            }
        };
        let deadline = Instant::now() + BROKER_IPC_TRANSACTION_TIMEOUT;
        let response = match self.count_late(
            state
                .request(&request, deadline, LateOperation::RefuseUdp)
                .await,
        ) {
            Ok(response) => response,
            Err(error) => {
                self.restore_dropped_udp_refusals(dropped);
                return Err(error);
            }
        };
        match decode_empty_response(&response, OP_REFUSE_UDP) {
            Ok(()) => Ok(()),
            Err(error) if error.is_valid_remote_result() => Err(error),
            Err(error) => {
                self.restore_dropped_udp_refusals(dropped);
                state.failed = true;
                Err(error)
            }
        }
    }
}

impl SessionPool {
    /// An idle session now, or `None`, without waiting. A permit released
    /// while a request waits goes to that request, so this never takes a
    /// session ahead of one.
    fn try_checkout(self: &Arc<Self>) -> Option<CheckedOut> {
        let permit = Arc::clone(&self.available).try_acquire_owned().ok()?;
        let state = self
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()?;
        Some(CheckedOut {
            pool: Arc::clone(self),
            state: Some(state),
            permit: Some(permit),
        })
    }
}

/// The broker's answer to a recorded datagram.
pub(super) async fn write_refused(
    stream: &mut UnixStream,
    sequence: u64,
    binding: BrokerIpcBinding,
    key: &BrokerIpcKey,
) -> Result<(), BrokerIpcError> {
    let payload = [OP_REFUSE_UDP, STATUS_OK];
    write_frame(
        stream,
        FRAME_KIND_RESPONSE,
        sequence,
        binding,
        key,
        &payload,
    )
    .await
}

/// Handle one `OP_CONNECT_UDP` request on a connect session: re-evaluate
/// policy, open and record the connected UDP socket for live revocation, and
/// pass its descriptor back over `SCM_RIGHTS`.
pub(super) async fn handle_connect_udp<R, C, K>(
    broker: &PolicyEgressBroker<R, C, K>,
    destination: SocketAddr,
    stream: &mut UnixStream,
    sequence: u64,
    binding: BrokerIpcBinding,
    key: &BrokerIpcKey,
) -> Result<(), BrokerIpcError>
where
    R: DnsResolver,
    C: TcpConnector,
    K: BrokerClock,
{
    match connect_udp_and_record(broker, destination).await {
        Ok(socket) => {
            let payload = [OP_CONNECT_UDP, STATUS_OK];
            write_frame(
                stream,
                FRAME_KIND_RESPONSE,
                sequence,
                binding,
                key,
                &payload,
            )
            .await?;
            send_connected_descriptor(stream, socket.as_fd()).await
        }
        Err(error) => {
            let payload = [OP_CONNECT_UDP, status_for_broker_error(&error)];
            write_frame(
                stream,
                FRAME_KIND_RESPONSE,
                sequence,
                binding,
                key,
                &payload,
            )
            .await
        }
    }
}

/// Open an admitted UDP socket and record a duplicate of the descriptor so a
/// later policy or interception update can shut it down immediately. A socket
/// that cannot be recorded is closed instead of passed.
async fn connect_udp_and_record<R, C, K>(
    broker: &PolicyEgressBroker<R, C, K>,
    destination: SocketAddr,
) -> Result<OwnedFd, BrokerError>
where
    R: DnsResolver,
    C: TcpConnector,
    K: BrokerClock,
{
    let connection = broker.connect_udp(destination).await?;
    let revision = connection.intercept_revision();
    let (socket, admission) = connection.into_parts();
    let kept = socket
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| BrokerError::Connector(BrokerAdapterFailure::Unavailable))?;
    broker
        .record_passed_udp_flow(admission, revision, Box::new(PassedSocket(kept)))
        .await?;
    Ok(socket)
}

/// Accept a received descriptor only as an IPv4 or IPv6 UDP socket connected
/// to exactly `expected_peer`.
fn admit_connected_udp_descriptor(
    descriptor: OwnedFd,
    expected_peer: SocketAddr,
) -> Result<OwnedFd, BrokerIpcError> {
    fcntl_setfd(&descriptor, FdFlags::CLOEXEC).map_err(|_| BrokerIpcError::DescriptorInvalid)?;
    if rustix::net::sockopt::socket_type(&descriptor)
        .map_err(|_| BrokerIpcError::DescriptorInvalid)?
        != SocketType::DGRAM
    {
        return Err(BrokerIpcError::DescriptorInvalid);
    }
    let expected_family = match expected_peer {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let actual_family = rustix::net::getsockname(&descriptor)
        .map(|address| address.address_family())
        .map_err(|_| BrokerIpcError::DescriptorInvalid)?;
    if actual_family != expected_family {
        return Err(BrokerIpcError::DescriptorInvalid);
    }
    let connected = StdUdpSocket::from(descriptor);
    connected
        .set_nonblocking(true)
        .map_err(|_| BrokerIpcError::DescriptorInvalid)?;
    if connected
        .peer_addr()
        .map_err(|_| BrokerIpcError::DescriptorInvalid)?
        != expected_peer
    {
        return Err(BrokerIpcError::DescriptorInvalid);
    }
    Ok(OwnedFd::from(connected))
}

#[cfg(test)]
mod tests;
