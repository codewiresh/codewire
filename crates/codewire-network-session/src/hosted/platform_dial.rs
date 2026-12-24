//! Authenticated platform-peer dial channel across the broker-mode guest
//! network-namespace boundary (#8581; `docs/dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md`).
//!
//! In broker-mode `standard` and `confidential` VMs (`codewire.hosted_broker=1`),
//! `eth0` (`192.0.2.6/30`) lives in guest PID 1's private platform network
//! namespace (`/run/codewire/netns/platform`), while the workspace container
//! runs in `/run/codewire/netns/workspace` with only `lo` and `cwegress0`.
//!
//! Guest PID 1 creates one unnamed `AF_UNIX` `SOCK_SEQPACKET` pair and passes
//! the client end exclusively to `cw __hosted-daemon` via `runc --preserve-fds`
//! (marked `FD_CLOEXEC` and `PR_SET_DUMPABLE=0` before the daemon's runtime
//! starts). Each request opens a fresh per-call reply socketpair and sends its
//! peer end via `SCM_RIGHTS` so concurrent dials never head-of-line block.
//! Guest PID 1 connects the socket inside `/run/codewire/netns/platform` and
//! returns the connected descriptor over `SCM_RIGHTS` (`MSG_CMSG_CLOEXEC`),
//! keeping the data plane zero-copy inside the kernel.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::OnceLock;
use std::time::Duration;

use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketFlags, SocketType, recvmsg, sendmsg, socketpair,
    sockopt,
};
use tokio::io::unix::AsyncFd;
use tokio::net::{TcpStream, UdpSocket};

/// Wire protocol version.
const PROTOCOL_VERSION: u8 = 1;
/// Request opcode: verify the platform namespace and `eth0` are healthy.
const OP_PING: u8 = 1;
/// Request opcode: connect an IPv4 TCP socket via `eth0` in the platform netns.
const OP_TCP_CONNECT: u8 = 2;
/// Request opcode: connect an IPv4 UDP socket to port 53 via `eth0` for the
/// egress lockdown self-check DNS probe.
const OP_UDP_CONNECT_DNS: u8 = 3;

/// Reply status: operation succeeded.
const STATUS_OK: u8 = 0;
/// Reply status: operation failed with the attached big-endian `i32` errno.
const STATUS_ERR: u8 = 1;

/// Fixed request frame size: `[version, op, ip0, ip1, ip2, ip3, port_hi, port_lo]`.
const REQUEST_LEN: usize = 8;
/// Fixed reply frame size: `[status, errno_b0, errno_b1, errno_b2, errno_b3]`.
const REPLY_LEN: usize = 5;
/// Timeout for synchronous [`ping`] verification at daemon startup.
const PING_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum concurrent request/reply bound for async dial waits.
const DIAL_REPLY_TIMEOUT: Duration = Duration::from_secs(15);

/// Process-wide inherited control descriptor installed by `cw __hosted-daemon`
/// before starting its Tokio runtime.
static INHERITED_CLIENT: OnceLock<OwnedFd> = OnceLock::new();

/// Decoded request received by guest PID 1's platform-dial relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformDialRequest {
    Ping,
    TcpConnect(SocketAddrV4),
    UdpConnectDns(SocketAddrV4),
}

/// Creates a `(server, client)` unnamed `AF_UNIX` `SOCK_SEQPACKET` pair for
/// the guest platform-dial relay. Both ends start `FD_CLOEXEC`; `server` is
/// non-blocking for async epoll in guest PID 1.
pub fn create_control_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let (server, client) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(io::Error::from)?;
    rustix::io::ioctl_fionbio(&server, true).map_err(io::Error::from)?;
    Ok((server, client))
}

/// Installs the inherited platform-dial control descriptor for this process.
/// Called once by `cw __hosted-daemon` before any thread starts.
pub fn install_inherited_client(fd: OwnedFd) -> io::Result<()> {
    INHERITED_CLIENT.set(fd).map_err(|_| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "platform dial client already installed",
        )
    })
}

/// Whether this process holds an inherited platform-dial control descriptor
/// (true inside isolated broker-mode `standard`/`confidential` Sandbox VMs).
pub fn is_installed() -> bool {
    INHERITED_CLIENT.get().is_some()
}

/// Verifies the platform-dial relay is reachable and `eth0` is present in the
/// platform network namespace.
pub fn ping() -> io::Result<()> {
    let control = inherited_control()?;
    ping_via(control)
}

/// Connects to an IPv4 platform peer over `eth0` via the inherited relay.
pub async fn connect_tcp(peer: SocketAddrV4) -> io::Result<TcpStream> {
    let control = inherited_control()?;
    connect_tcp_via(control, peer).await
}

/// Opens a connected IPv4 UDP socket to `resolver` (port 53 only) over `eth0`
/// via the inherited relay, for the egress lockdown DNS self-check probe.
pub async fn connect_dns_udp(resolver: SocketAddrV4) -> io::Result<UdpSocket> {
    let control = inherited_control()?;
    connect_dns_udp_via(control, resolver).await
}

/// Synchronous ping against an explicit control descriptor (also used in tests).
pub fn ping_via(control: BorrowedFd<'_>) -> io::Result<()> {
    let (reply_local, reply_peer) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(io::Error::from)?;
    sockopt::set_socket_timeout(&reply_local, sockopt::Timeout::Recv, Some(PING_TIMEOUT))
        .map_err(io::Error::from)?;
    send_request(control, PlatformDialRequest::Ping, reply_peer.as_fd())?;
    drop(reply_peer);
    let received = recv_reply(reply_local.as_fd())?;
    if received.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected descriptor in platform-dial ping reply",
        ));
    }
    Ok(())
}

/// Async TCP connect against an explicit control descriptor (also used in tests).
pub async fn connect_tcp_via(control: BorrowedFd<'_>, peer: SocketAddrV4) -> io::Result<TcpStream> {
    let fd = request_fd_async(control, PlatformDialRequest::TcpConnect(peer)).await?;
    rustix::io::ioctl_fionbio(&fd, true).map_err(io::Error::from)?;
    let std_stream = std::net::TcpStream::from(fd);
    TcpStream::from_std(std_stream)
}

/// Async DNS-probe UDP connect against an explicit control descriptor (also used in tests).
pub async fn connect_dns_udp_via(
    control: BorrowedFd<'_>,
    resolver: SocketAddrV4,
) -> io::Result<UdpSocket> {
    if resolver.port() != 53 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "platform-dial UDP probe permits port 53 only",
        ));
    }
    let fd = request_fd_async(control, PlatformDialRequest::UdpConnectDns(resolver)).await?;
    rustix::io::ioctl_fionbio(&fd, true).map_err(io::Error::from)?;
    let std_socket = std::net::UdpSocket::from(fd);
    UdpSocket::from_std(std_socket)
}

/// Receives one `(request, reply_peer)` message from the server side of the
/// control socketpair.
pub fn recv_request(server: BorrowedFd<'_>) -> io::Result<(PlatformDialRequest, OwnedFd)> {
    let mut payload = [0_u8; REQUEST_LEN];
    let mut cmsg_space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut cmsg_space);
    let mut iov = [IoSliceMut::new(&mut payload)];
    let msg = recvmsg(server, &mut iov, &mut ancillary, RecvFlags::CMSG_CLOEXEC)
        .map_err(io::Error::from)?;
    if msg.bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "platform-dial control channel closed",
        ));
    }
    if msg.bytes != REQUEST_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed platform-dial request length",
        ));
    }
    let mut reply_fd = None;
    for item in ancillary.drain() {
        if let RecvAncillaryMessage::ScmRights(mut rights) = item
            && let Some(fd) = rights.next()
        {
            if reply_fd.is_some() || rights.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "platform-dial request carried more than one descriptor",
                ));
            }
            reply_fd = Some(fd);
        }
    }
    let reply_fd = reply_fd.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "platform-dial request missing reply descriptor",
        )
    })?;
    let request = decode_request(&payload)?;
    Ok((request, reply_fd))
}

/// Sends a reply over the per-request `reply_peer` descriptor.
pub fn send_reply(
    reply_peer: BorrowedFd<'_>,
    outcome: Result<Option<BorrowedFd<'_>>, i32>,
) -> io::Result<()> {
    let (status, errno, fd) = match outcome {
        Ok(fd) => (STATUS_OK, 0_i32, fd),
        Err(errno) => (STATUS_ERR, errno, None),
    };
    let mut payload = [0_u8; REPLY_LEN];
    payload[0] = status;
    payload[1..5].copy_from_slice(&errno.to_be_bytes());
    let iov = [IoSlice::new(&payload)];
    let mut cmsg_space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut cmsg_space);
    let fds = fd.map(|f| [f]);
    if let Some(fds) = fds.as_ref()
        && !ancillary.push(SendAncillaryMessage::ScmRights(fds))
    {
        return Err(io::Error::other("failed to attach reply descriptor"));
    }
    let sent =
        sendmsg(reply_peer, &iov, &mut ancillary, SendFlags::NOSIGNAL).map_err(io::Error::from)?;
    if sent != REPLY_LEN {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short write on platform-dial reply",
        ));
    }
    Ok(())
}

fn inherited_control() -> io::Result<BorrowedFd<'static>> {
    INHERITED_CLIENT.get().map(OwnedFd::as_fd).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "platform-dial control channel is not installed",
        )
    })
}

async fn request_fd_async(
    control: BorrowedFd<'_>,
    request: PlatformDialRequest,
) -> io::Result<OwnedFd> {
    let (reply_local, reply_peer) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(io::Error::from)?;
    send_request(control, request, reply_peer.as_fd())?;
    drop(reply_peer);
    #[allow(deprecated)]
    // RUSTSEC-2026-0386: an owned `OwnedFd` is outside `AsyncFd::new`'s unsound case, as for the guest's TUN.
    let async_reply = AsyncFd::new(reply_local)?;
    let received = tokio::time::timeout(DIAL_REPLY_TIMEOUT, async {
        loop {
            let mut guard = async_reply.readable().await?;
            match guard.try_io(|inner| recv_reply(inner.get_ref().as_fd())) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "platform-dial reply timed out"))??;
    received.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "platform-dial reply succeeded without returning a socket descriptor",
        )
    })
}

fn send_request(
    control: BorrowedFd<'_>,
    request: PlatformDialRequest,
    reply_peer: BorrowedFd<'_>,
) -> io::Result<()> {
    let payload = encode_request(request);
    let iov = [IoSlice::new(&payload)];
    let mut cmsg_space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut cmsg_space);
    let fds = [reply_peer];
    if !ancillary.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::Error::other("failed to attach reply socketpair"));
    }
    let sent =
        sendmsg(control, &iov, &mut ancillary, SendFlags::NOSIGNAL).map_err(io::Error::from)?;
    if sent != REQUEST_LEN {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short write on platform-dial request",
        ));
    }
    Ok(())
}

fn recv_reply(reply_local: BorrowedFd<'_>) -> io::Result<Option<OwnedFd>> {
    let mut payload = [0_u8; REPLY_LEN];
    let mut cmsg_space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut cmsg_space);
    let mut iov = [IoSliceMut::new(&mut payload)];
    let msg = recvmsg(
        reply_local,
        &mut iov,
        &mut ancillary,
        RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(io::Error::from)?;
    if msg.bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "platform-dial relay closed before replying",
        ));
    }
    if msg.bytes != REPLY_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed platform-dial reply length",
        ));
    }
    let mut received_fd = None;
    for item in ancillary.drain() {
        if let RecvAncillaryMessage::ScmRights(mut rights) = item
            && let Some(fd) = rights.next()
        {
            if received_fd.is_some() || rights.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "platform-dial reply carried more than one descriptor",
                ));
            }
            received_fd = Some(fd);
        }
    }
    match payload[0] {
        STATUS_OK => Ok(received_fd),
        STATUS_ERR => {
            let errno = i32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
            if errno > 0 {
                Err(io::Error::from_raw_os_error(errno))
            } else {
                Err(io::Error::other("platform-dial relay refused connection"))
            }
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown platform-dial reply status",
        )),
    }
}

fn encode_request(request: PlatformDialRequest) -> [u8; REQUEST_LEN] {
    match request {
        PlatformDialRequest::Ping => [PROTOCOL_VERSION, OP_PING, 0, 0, 0, 0, 0, 0],
        PlatformDialRequest::TcpConnect(addr) => {
            let ip = addr.ip().octets();
            let port = addr.port().to_be_bytes();
            [
                PROTOCOL_VERSION,
                OP_TCP_CONNECT,
                ip[0],
                ip[1],
                ip[2],
                ip[3],
                port[0],
                port[1],
            ]
        }
        PlatformDialRequest::UdpConnectDns(addr) => {
            let ip = addr.ip().octets();
            let port = addr.port().to_be_bytes();
            [
                PROTOCOL_VERSION,
                OP_UDP_CONNECT_DNS,
                ip[0],
                ip[1],
                ip[2],
                ip[3],
                port[0],
                port[1],
            ]
        }
    }
}

fn decode_request(payload: &[u8; REQUEST_LEN]) -> io::Result<PlatformDialRequest> {
    if payload[0] != PROTOCOL_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported platform-dial protocol version",
        ));
    }
    let ip = Ipv4Addr::new(payload[2], payload[3], payload[4], payload[5]);
    let port = u16::from_be_bytes([payload[6], payload[7]]);
    match payload[1] {
        OP_PING => Ok(PlatformDialRequest::Ping),
        OP_TCP_CONNECT => Ok(PlatformDialRequest::TcpConnect(SocketAddrV4::new(ip, port))),
        OP_UDP_CONNECT_DNS => {
            if port != 53 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "platform-dial UDP probe permits port 53 only",
                ));
            }
            Ok(PlatformDialRequest::UdpConnectDns(SocketAddrV4::new(
                ip, port,
            )))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown platform-dial opcode",
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    async fn spawn_test_relay(server: OwnedFd) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            #[allow(deprecated)]
            let async_server = AsyncFd::new(server).expect("register test server fd");
            loop {
                let Ok(mut guard) = async_server.readable().await else {
                    break;
                };
                let accepted = match guard.try_io(|inner| recv_request(inner.get_ref().as_fd())) {
                    Ok(Ok(item)) => item,
                    Ok(Err(_)) => break,
                    Err(_would_block) => continue,
                };
                tokio::spawn(async move {
                    let (req, reply_peer) = accepted;
                    match req {
                        PlatformDialRequest::Ping => {
                            let _ = send_reply(reply_peer.as_fd(), Ok(None));
                        }
                        PlatformDialRequest::TcpConnect(addr) => {
                            match TcpStream::connect(addr).await {
                                Ok(stream) => {
                                    let std_stream = stream.into_std().expect("into_std");
                                    let fd = OwnedFd::from(std_stream);
                                    let _ = send_reply(reply_peer.as_fd(), Ok(Some(fd.as_fd())));
                                }
                                Err(err) => {
                                    let errno = err.raw_os_error().unwrap_or(5);
                                    let _ = send_reply(reply_peer.as_fd(), Err(errno));
                                }
                            }
                        }
                        PlatformDialRequest::UdpConnectDns(addr) => {
                            match UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await {
                                Ok(sock) => match sock.connect(addr).await {
                                    Ok(()) => {
                                        let std_sock = sock.into_std().expect("into_std");
                                        let fd = OwnedFd::from(std_sock);
                                        let _ =
                                            send_reply(reply_peer.as_fd(), Ok(Some(fd.as_fd())));
                                    }
                                    Err(err) => {
                                        let errno = err.raw_os_error().unwrap_or(5);
                                        let _ = send_reply(reply_peer.as_fd(), Err(errno));
                                    }
                                },
                                Err(err) => {
                                    let errno = err.raw_os_error().unwrap_or(5);
                                    let _ = send_reply(reply_peer.as_fd(), Err(errno));
                                }
                            }
                        }
                    }
                });
            }
        })
    }

    #[tokio::test]
    async fn relay_round_trip_passes_connected_tcp_fd_and_preserves_errors() {
        let (server, client) = create_control_pair().expect("create control pair");
        let relay = spawn_test_relay(server).await;

        let ping_client = client.try_clone().expect("clone client fd");
        tokio::task::spawn_blocking(move || ping_via(ping_client.as_fd()))
            .await
            .expect("join ping")
            .expect("ping succeeds");

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind listener");
        let SocketAddr::V4(peer) = listener.local_addr().expect("local addr") else {
            unreachable!("bound IPv4");
        };
        let accept = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept");
            conn.write_all(b"platform-ok").await.expect("write");
        });

        let mut stream = connect_tcp_via(client.as_fd(), peer)
            .await
            .expect("connect via relay");
        let flags = rustix::io::fcntl_getfd(stream.as_fd()).expect("fcntl_getfd");
        assert!(
            flags.contains(rustix::io::FdFlags::CLOEXEC),
            "received platform TCP stream must be FD_CLOEXEC so workload children never inherit it"
        );
        let mut buf = [0_u8; 11];
        stream.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"platform-ok");
        accept.await.expect("accept task");

        // Closed port preserves ECONNREFUSED across the relay.
        let closed_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind ephemeral");
        let SocketAddr::V4(closed_addr) = closed_listener.local_addr().expect("addr") else {
            unreachable!("bound IPv4");
        };
        drop(closed_listener);
        let err = connect_tcp_via(client.as_fd(), closed_addr)
            .await
            .expect_err("closed port must fail");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

        // Non-53 UDP probes are refused client-side and server-side.
        let udp_err = connect_dns_udp_via(
            client.as_fd(),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 31000),
        )
        .await
        .expect_err("non-53 UDP probe must be refused");
        assert_eq!(udp_err.kind(), io::ErrorKind::PermissionDenied);

        relay.abort();
    }
}
