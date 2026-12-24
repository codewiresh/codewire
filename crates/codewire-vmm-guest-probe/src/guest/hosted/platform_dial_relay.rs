//! Guest PID 1's platform-dial relay for broker-mode Sandboxes (#8581;
//! `docs/dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md`, "Broker-mode `standard` and
//! `confidential` VM network-namespace isolation").
//!
//! In broker-mode hosted Sandbox VMs (`codewire.hosted_broker=1`), `eth0`
//! (`192.0.2.6/30`) lives exclusively inside `/run/codewire/netns/platform`,
//! separate from `/run/codewire/netns/workspace` (where `runc`, `dockerd`, and
//! all workload processes run with only `lo` and `cwegress0`).
//!
//! This module spawns one dedicated single-threaded Tokio runtime inside
//! `/run/codewire/netns/platform` and exposes one unnamed `AF_UNIX`
//! `SOCK_SEQPACKET` client descriptor that `runc --preserve-fds` hands
//! exclusively to `cw __hosted-daemon`. Every platform TCP dial (`cw-egress`,
//! binding, coordinator, Mesh, DERP) and lockdown self-check probe returns a
//! connected descriptor over `SCM_RIGHTS` directly from the platform netns.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd as _, AsRawFd, OwnedFd, RawFd};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context as _, Result};
use codewire_network_session::hosted::platform_dial::{
    PlatformDialRequest, create_control_pair, recv_request, send_reply,
};
use codewire_network_session::hosted::pod_interface;
use tokio::io::unix::AsyncFd;
use tokio::sync::Semaphore;

/// Maximum concurrent platform dials in flight from the hosted daemon.
const MAX_CONCURRENT_DIALS: usize = 64;
/// Bound on how long guest PID 1 waits for the relay thread to join the
/// platform network namespace and verify `eth0`.
const START_BOUND: Duration = Duration::from_secs(5);
/// Bound on a single platform TCP dial inside `/run/codewire/netns/platform`.
const DIAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Client end of the control socketpair, held for the guest's whole life so
/// in-place container restarts receive the same authenticated channel.
static CLIENT_FD: OnceLock<OwnedFd> = OnceLock::new();

/// Starts the platform-dial relay thread inside `/run/codewire/netns/platform`
/// and waits until it has joined the namespace and verified `eth0`.
pub(super) fn start() -> Result<()> {
    if CLIENT_FD.get().is_some() {
        return Ok(());
    }
    let (server_fd, client_fd) =
        create_control_pair().context("create platform-dial control socketpair")?;
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
    std::thread::Builder::new()
        .name("codewire-hosted-platform-dial".to_owned())
        .spawn(move || {
            let init = enter_platform_namespace_and_verify();
            if let Err(error) = init {
                // The waiting side reports the failure.
                let _ = ready_tx.send(Err(error));
                return;
            }
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    // As above.
                    let _ = ready_tx.send(Err(error.into()));
                    return;
                }
            };
            // The receiver waits for exactly this one message.
            let _ = ready_tx.send(Ok(()));
            runtime.block_on(serve_control_fd(server_fd));
        })
        .context("spawn hosted platform-dial relay thread")?;
    ready_rx
        .recv_timeout(START_BOUND)
        .context("wait for hosted platform-dial relay startup")??;
    // Set once per boot; a concurrent call returned early above.
    let _ = CLIENT_FD.set(client_fd);
    Ok(())
}

/// Descriptor for `runc --preserve-fds`, when broker mode started the relay.
pub(crate) fn client_fd() -> Option<RawFd> {
    CLIENT_FD.get().map(AsRawFd::as_raw_fd)
}

fn enter_platform_namespace_and_verify() -> Result<()> {
    let namespace = std::fs::File::open(crate::guest::PLATFORM_NETWORK_NAMESPACE_PATH)
        .context("open the platform network namespace")?;
    // SAFETY: setns on this dedicated relay thread alone with an owned nsfs
    // descriptor; this thread runs only the single-threaded relay runtime.
    if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(io::Error::last_os_error()).context("join the platform network namespace");
    }
    drop(pod_interface::tcp_socket().context("verify eth0 in the platform network namespace")?);
    Ok(())
}

async fn serve_control_fd(server_fd: OwnedFd) {
    serve_with(server_fd, handle_platform_request).await;
}

async fn serve_with<H, F>(server_fd: OwnedFd, handler: H)
where
    H: Fn(PlatformDialRequest) -> F + Send + Sync + 'static,
    F: std::future::Future<Output = Result<Option<OwnedFd>, i32>> + Send + 'static,
{
    #[allow(deprecated)]
    // RUSTSEC-2026-0386: an owned `OwnedFd` is outside `AsyncFd::new`'s unsound case, as for the guest's TUN.
    let Ok(async_server) = AsyncFd::new(server_fd) else {
        return;
    };
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_DIALS));
    let handler = Arc::new(handler);
    loop {
        let Ok(mut guard) = async_server.readable().await else {
            break;
        };
        let accepted = match guard.try_io(|inner| recv_request(inner.get_ref().as_fd())) {
            Ok(Ok(item)) => item,
            Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Ok(Err(_)) => {
                // Avoid a tight loop on a transient malformed message.
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
            Err(_would_block) => continue,
        };
        let (request, reply_peer) = accepted;
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            let _ = send_reply(reply_peer.as_fd(), Err(libc::EAGAIN));
            continue;
        };
        let handler = Arc::clone(&handler);
        tokio::spawn(async move {
            let _permit = permit;
            let outcome = handler(request).await;
            let _ = match &outcome {
                Ok(Some(fd)) => send_reply(reply_peer.as_fd(), Ok(Some(fd.as_fd()))),
                Ok(None) => send_reply(reply_peer.as_fd(), Ok(None)),
                Err(errno) => send_reply(reply_peer.as_fd(), Err(*errno)),
            };
        });
    }
}

async fn handle_platform_request(request: PlatformDialRequest) -> Result<Option<OwnedFd>, i32> {
    match request {
        PlatformDialRequest::Ping => pod_interface::tcp_socket().map(|_| None).map_err(io_errno),
        PlatformDialRequest::TcpConnect(addr) => {
            match tokio::time::timeout(DIAL_CONNECT_TIMEOUT, pod_interface::connect_tcp(addr)).await
            {
                Ok(Ok(stream)) => stream
                    .into_std()
                    .map(|s| Some(OwnedFd::from(s)))
                    .map_err(io_errno),
                Ok(Err(error)) => Err(io_errno(error)),
                Err(_elapsed) => Err(libc::ETIMEDOUT),
            }
        }
        PlatformDialRequest::UdpConnectDns(addr) => {
            if addr.port() != 53 {
                return Err(libc::EACCES);
            }
            let socket = pod_interface::bind_udp(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                .await
                .map_err(io_errno)?;
            socket.connect(addr).await.map_err(io_errno)?;
            socket
                .into_std()
                .map(|s| Some(OwnedFd::from(s)))
                .map_err(io_errno)
        }
    }
}

fn io_errno(error: io::Error) -> i32 {
    error.raw_os_error().unwrap_or(libc::EIO)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use codewire_network_session::hosted::platform_dial::{
        connect_dns_udp_via, connect_tcp_via, ping_via,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[tokio::test]
    async fn relay_serves_concurrent_dials_and_maps_errors() {
        let (server_fd, client_fd) = create_control_pair().expect("control pair");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind listener");
        let SocketAddr::V4(peer) = listener.local_addr().expect("addr") else {
            unreachable!("bound IPv4");
        };
        let accept = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept");
            conn.write_all(b"pong").await.expect("write");
        });

        let relay = tokio::spawn(serve_with(server_fd, |req| async move {
            match req {
                PlatformDialRequest::Ping => Ok(None),
                PlatformDialRequest::TcpConnect(addr) => match TcpStream::connect(addr).await {
                    Ok(stream) => stream
                        .into_std()
                        .map(|s| Some(OwnedFd::from(s)))
                        .map_err(io_errno),
                    Err(err) => Err(io_errno(err)),
                },
                PlatformDialRequest::UdpConnectDns(addr) => {
                    if addr.port() != 53 {
                        return Err(libc::EACCES);
                    }
                    Err(libc::ECONNREFUSED)
                }
            }
        }));

        let ping_client = client_fd.try_clone().expect("clone client fd");
        tokio::task::spawn_blocking(move || ping_via(ping_client.as_fd()))
            .await
            .expect("join ping")
            .expect("ping succeeds");
        let mut stream = connect_tcp_via(client_fd.as_fd(), peer)
            .await
            .expect("tcp connect succeeds");
        let mut buf = [0_u8; 4];
        stream.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"pong");
        accept.await.expect("accept task");

        let dns_err = connect_dns_udp_via(
            client_fd.as_fd(),
            SocketAddrV4::new(Ipv4Addr::new(10, 96, 0, 10), 53),
        )
        .await
        .expect_err("refused dns probe maps ECONNREFUSED");
        assert_eq!(dns_err.kind(), io::ErrorKind::ConnectionRefused);

        relay.abort();
    }
}
