//! A hosted daemon's platform connections, which leave by the Pod's own
//! interface rather than the TUN (#4000; `designs/hosted-egress.md`, "What
//! leaves by the Pod interface, and how").
//!
//! The TUN is the guest's default route. A socket bound to the Pod interface
//! with `SO_BINDTODEVICE` is routed by the Pod table instead, through the
//! init container's output-interface rule, and so reaches the in-cluster
//! peers the Pod's NetworkPolicy names: cw-egress, the binding, the public
//! gateway's Service and DERP. Every platform dial goes through here. One that
//! doesn't goes into the TUN, and the broker refuses it as a protected range,
//! so a missed call site fails closed and shows in the refusal log.
//!
//! An unprivileged process may bind a socket to a device once, since Linux
//! 5.7. A refused bind is an error here, never a fallback to an unbound
//! socket.

use std::io;
use std::net::SocketAddrV4;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use super::{HOSTED_POD_INTERFACE, platform_dial};

/// Connect to a platform peer by the Pod's interface, or through the
/// authenticated guest platform-dial relay when `eth0` lives in a separate
/// platform network namespace (#8581).
pub async fn connect_tcp(peer: SocketAddrV4) -> io::Result<TcpStream> {
    if platform_dial::is_installed() {
        return platform_dial::connect_tcp(peer).await;
    }
    connect_tcp_by(peer, HOSTED_POD_INTERFACE).await
}

/// An unconnected TCP socket bound to the Pod's interface, for a caller that
/// sets its own options before it connects.
pub fn tcp_socket() -> io::Result<TcpSocket> {
    tcp_socket_by(HOSTED_POD_INTERFACE)
}

/// Proves the Pod's platform-dial path works: pings the inherited guest
/// platform-dial relay when installed (#8581), or binds a TCP socket to `eth0`
/// when `eth0` is present in this network namespace.
pub fn prove() -> io::Result<()> {
    if platform_dial::is_installed() {
        return platform_dial::ping();
    }
    drop(tcp_socket()?);
    Ok(())
}

/// A UDP socket at `local`, bound to the Pod's interface.
pub async fn bind_udp(local: SocketAddrV4) -> io::Result<UdpSocket> {
    let bind_addr = bind_local_addr(HOSTED_POD_INTERFACE, local);
    let socket = UdpSocket::bind(bind_addr).await?;
    socket
        .bind_device(Some(HOSTED_POD_INTERFACE.as_bytes()))
        .map_err(|error| refused(HOSTED_POD_INTERFACE, error))?;
    Ok(socket)
}

/// [`connect_tcp`] by `interface`: the guest's egress connector dials by
/// loopback in its tests.
pub(crate) async fn connect_tcp_by(peer: SocketAddrV4, interface: &str) -> io::Result<TcpStream> {
    tcp_socket_by(interface)?.connect(peer.into()).await
}

fn tcp_socket_by(interface: &str) -> io::Result<TcpSocket> {
    let socket = TcpSocket::new_v4()?;
    socket
        .bind_device(Some(interface.as_bytes()))
        .map_err(|error| refused(interface, error))?;
    if let Some(local_ip) = interface_ipv4(interface) {
        socket
            .bind(SocketAddrV4::new(local_ip, 0).into())
            .map_err(|error| refused(interface, error))?;
    }
    Ok(socket)
}

fn bind_local_addr(interface: &str, local: SocketAddrV4) -> SocketAddrV4 {
    if local.ip().is_unspecified()
        && let Some(local_ip) = interface_ipv4(interface)
    {
        return SocketAddrV4::new(local_ip, local.port());
    }
    local
}

#[cfg(feature = "hosted-routing")]
fn interface_ipv4(interface: &str) -> Option<std::net::Ipv4Addr> {
    super::routing::interface_ipv4(interface).ok().flatten()
}

#[cfg(not(feature = "hosted-routing"))]
fn interface_ipv4(_interface: &str) -> Option<std::net::Ipv4Addr> {
    None
}

fn refused(interface: &str, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("bind a platform connection to the Pod interface {interface}: {error}"),
    )
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn a_connection_bound_to_an_interface_reaches_a_peer_on_it() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let std::net::SocketAddr::V4(peer) = listener.local_addr().unwrap() else {
            unreachable!("an IPv4 listener has an IPv4 address");
        };
        let accept = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"ok").await.unwrap();
        });
        let mut stream = connect_tcp_by(peer, "lo").await.unwrap();
        let mut reply = [0_u8; 2];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
        accept.await.unwrap();
        assert_eq!(
            tcp_socket_by("lo").unwrap().device().unwrap().as_deref(),
            Some(&b"lo"[..])
        );
    }

    #[tokio::test]
    async fn an_interface_the_kernel_refuses_is_an_error_never_an_unbound_socket() {
        let error = tcp_socket_by("cwnosuch0").unwrap_err();
        assert!(
            error.to_string().contains("Pod interface cwnosuch0"),
            "{error}"
        );
    }
}
