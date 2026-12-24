//! Peer-UID verification for accepted loopback TCP connections.
//!
//! On Linux, queries `NETLINK_SOCK_DIAG` (`SOCK_DIAG_BY_FAMILY`, `IPPROTO_TCP`)
//! for the exact client 4-tuple `(peer -> local)` and checks `idiag_uid`
//! against the expected workload UID. Lookup errors fail closed.

#[cfg(target_os = "linux")]
use std::io;
use std::net::SocketAddr;

use tokio::net::TcpStream;

#[cfg(target_os = "linux")]
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

/// Returns the calling process's effective UID.
#[cfg(target_os = "linux")]
pub(crate) fn current_euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Returns the calling process's effective UID.
#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn current_euid() -> u32 {
    // SAFETY: `geteuid` takes no pointers and cannot fail.
    unsafe { libc::geteuid() }
}

/// Checks whether the accepted loopback TCP connection `stream` belongs to
/// `allowed_uid` in the current network namespace.
///
/// Fails closed on any address or `NETLINK_SOCK_DIAG` lookup error.
pub(crate) fn is_authorized_tcp_peer(
    stream: &TcpStream,
    peer: SocketAddr,
    allowed_uid: u32,
) -> bool {
    if !peer.ip().is_loopback() {
        return false;
    }
    let Ok(local) = stream.local_addr() else {
        return false;
    };
    is_authorized_pair(local, peer, allowed_uid)
}

#[cfg(target_os = "linux")]
fn is_authorized_pair(local: SocketAddr, peer: SocketAddr, allowed_uid: u32) -> bool {
    match tcp_peer_uid(local, peer) {
        Ok(uid) if uid == allowed_uid => true,
        Ok(uid) => {
            tracing::warn!(
                peer = %peer,
                local = %local,
                peer_uid = uid,
                allowed_uid,
                "rejected loopback TCP peer with unauthorized UID"
            );
            false
        }
        Err(error) => {
            tracing::warn!(
                peer = %peer,
                local = %local,
                allowed_uid,
                error = %error,
                "rejected loopback TCP peer: sock_diag UID lookup failed"
            );
            false
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn is_authorized_pair(_local: SocketAddr, peer: SocketAddr, _allowed_uid: u32) -> bool {
    peer.ip().is_loopback()
}

/// Checks whether `(local, peer)` belongs to `allowed_uid`, querying through
/// `diag_socket` (which may belong to another network namespace, such as the
/// workload netns in `Runc` mode). Falls back to `/proc/self/net/tcp{,6}` only
/// when `NETLINK_SOCK_DIAG` is unavailable (`ENOENT`/`EPROTONOSUPPORT`/`EOPNOTSUPP`).
#[cfg(target_os = "linux")]
pub(crate) fn is_authorized_tcp_peer_in_netns(
    diag_socket: Option<BorrowedFd<'_>>,
    stream: &TcpStream,
    peer: SocketAddr,
    allowed_uid: u32,
) -> bool {
    if !peer.ip().is_loopback() {
        return false;
    }
    let Ok(local) = stream.local_addr() else {
        return false;
    };
    let lookup = match diag_socket {
        Some(fd) => match tcp_peer_uid_with_fd(fd, local, peer) {
            Ok(uid) => Ok(uid),
            Err(error) if is_sock_diag_unavailable(&error) => tcp_peer_uid_from_proc(local, peer),
            Err(error) => Err(error),
        },
        None => tcp_peer_uid_from_proc(local, peer),
    };
    match lookup {
        Ok(uid) if uid == allowed_uid => true,
        Ok(uid) => {
            tracing::warn!(
                peer = %peer,
                local = %local,
                peer_uid = uid,
                allowed_uid,
                "rejected loopback TCP peer with unauthorized UID"
            );
            false
        }
        Err(error) => {
            tracing::warn!(
                peer = %peer,
                local = %local,
                allowed_uid,
                error = %error,
                "rejected loopback TCP peer: peer UID lookup failed"
            );
            false
        }
    }
}

/// Returns whether a `NETLINK_SOCK_DIAG` error indicates `tcp_diag` is
/// unavailable in this kernel/container so the fail-closed `/proc/self/net/tcp{,6}`
/// exact 4-tuple fallback may be used.
#[cfg(target_os = "linux")]
pub(crate) fn is_sock_diag_unavailable(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOENT | libc::EPROTONOSUPPORT | libc::EOPNOTSUPP)
    )
}

/// Opens a `NETLINK_SOCK_DIAG` datagram socket in the current network
/// namespace.
#[cfg(target_os = "linux")]
pub(crate) fn open_sock_diag() -> io::Result<OwnedFd> {
    // SAFETY: `socket` takes scalar integers and returns a new fd or -1.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `socket` and is exclusively owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Queries Linux `NETLINK_SOCK_DIAG` in the current network namespace for the
/// UID owning the client TCP socket connected from `peer` to `local`, falling
/// back to `/proc/self/net/tcp{,6}` exact 4-tuple lookup when `tcp_diag` is
/// unavailable (`ENOENT`, `EPROTONOSUPPORT`, or `EOPNOTSUPP`).
#[cfg(target_os = "linux")]
pub(crate) fn tcp_peer_uid(local: SocketAddr, peer: SocketAddr) -> io::Result<u32> {
    match open_sock_diag().and_then(|diag| tcp_peer_uid_with_fd(diag.as_fd(), local, peer)) {
        Ok(uid) => Ok(uid),
        Err(error) if is_sock_diag_unavailable(&error) => tcp_peer_uid_from_proc(local, peer),
        Err(error) => Err(error),
    }
}

/// Fail-closed fallback that resolves the owning UID of the client TCP socket
/// `(peer -> local)` from `/proc/self/net/tcp` (IPv4) or `/proc/self/net/tcp6`
/// (IPv6). Returns `NotFound` when no exact 4-tuple match exists.
#[cfg(target_os = "linux")]
pub(crate) fn tcp_peer_uid_from_proc(local: SocketAddr, peer: SocketAddr) -> io::Result<u32> {
    let path = match (local, peer) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) => "/proc/self/net/tcp",
        (SocketAddr::V6(_), SocketAddr::V6(_)) => "/proc/self/net/tcp6",
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mismatched socket address families",
            ));
        }
    };
    let table = std::fs::read_to_string(path)?;
    parse_proc_net_tcp_uid(&table, local, peer).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "client loopback socket not found in /proc/self/net/tcp",
        )
    })
}

#[cfg(target_os = "linux")]
fn format_proc_net_addr(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => {
            format!(
                "{:08X}:{:04X}",
                u32::from_ne_bytes(v4.ip().octets()),
                v4.port()
            )
        }
        SocketAddr::V6(v6) => {
            let octets = v6.ip().octets();
            let mut hex = String::with_capacity(37);
            for chunk in octets.as_chunks::<4>().0 {
                let word = u32::from_ne_bytes(*chunk);
                use std::fmt::Write as _;
                let _ = write!(hex, "{word:08X}");
            }
            use std::fmt::Write as _;
            let _ = write!(hex, ":{:04X}", v6.port());
            hex
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_net_tcp_uid(table: &str, local: SocketAddr, peer: SocketAddr) -> Option<u32> {
    // Client socket has local_address = peer, rem_address = local.
    let expected_client = format_proc_net_addr(peer);
    let expected_server = format_proc_net_addr(local);
    for line in table.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let Some(_sl) = fields.next() else {
            continue;
        };
        let (Some(local_field), Some(rem_field)) = (fields.next(), fields.next()) else {
            continue;
        };
        if !local_field.eq_ignore_ascii_case(&expected_client)
            || !rem_field.eq_ignore_ascii_case(&expected_server)
        {
            continue;
        }
        // Skip st, tx_queue:rx_queue, tr:tm->when, retrnsmt to reach uid (column 7).
        let Some(uid_field) = fields.nth(4) else {
            continue;
        };
        return uid_field.parse::<u32>().ok();
    }
    None
}

/// Queries Linux `NETLINK_SOCK_DIAG` on `diag_fd` for the UID owning the
/// client TCP socket connected from `peer` to `local`.
#[cfg(target_os = "linux")]
pub(crate) fn tcp_peer_uid_with_fd(
    diag_fd: BorrowedFd<'_>,
    local: SocketAddr,
    peer: SocketAddr,
) -> io::Result<u32> {
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const NLMSG_HEADER_LEN: usize = 16;
    const INET_DIAG_REQ_V2_LEN: usize = 56;
    const INET_DIAG_MSG_MIN_LEN: usize = 72;
    const IDIAG_UID_OFFSET: usize = 64;

    let (family, src_ip, dst_ip) = match (peer, local) {
        (SocketAddr::V4(p), SocketAddr::V4(l)) => {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src[..4].copy_from_slice(&p.ip().octets());
            dst[..4].copy_from_slice(&l.ip().octets());
            (
                u8::try_from(libc::AF_INET).map_err(|_| io::Error::other("AF_INET overflow"))?,
                src,
                dst,
            )
        }
        (SocketAddr::V6(p), SocketAddr::V6(l)) => (
            u8::try_from(libc::AF_INET6).map_err(|_| io::Error::other("AF_INET6 overflow"))?,
            p.ip().octets(),
            l.ip().octets(),
        ),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mismatched socket address families",
            ));
        }
    };

    let mut request = [0u8; NLMSG_HEADER_LEN + INET_DIAG_REQ_V2_LEN];
    let total_len = u32::try_from(request.len()).map_err(|_| io::Error::other("req len"))?;
    let flags = u16::try_from(libc::NLM_F_REQUEST).map_err(|_| io::Error::other("flags"))?;
    let proto = u8::try_from(libc::IPPROTO_TCP).map_err(|_| io::Error::other("proto"))?;

    // nlmsghdr
    request[0..4].copy_from_slice(&total_len.to_ne_bytes());
    request[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    request[6..8].copy_from_slice(&flags.to_ne_bytes());
    request[8..12].copy_from_slice(&1u32.to_ne_bytes());
    request[12..16].copy_from_slice(&0u32.to_ne_bytes());

    // inet_diag_req_v2
    let body = &mut request[NLMSG_HEADER_LEN..];
    body[0] = family;
    body[1] = proto;
    body[2] = 0; // idiag_ext
    body[3] = 0; // pad
    body[4..8].copy_from_slice(&u32::MAX.to_ne_bytes()); // idiag_states
    // inet_diag_sockid (client socket: sport = peer.port, dport = local.port)
    body[8..10].copy_from_slice(&peer.port().to_be_bytes());
    body[10..12].copy_from_slice(&local.port().to_be_bytes());
    body[12..28].copy_from_slice(&src_ip);
    body[28..44].copy_from_slice(&dst_ip);
    body[44..48].copy_from_slice(&0u32.to_ne_bytes()); // idiag_if
    body[48..52].copy_from_slice(&u32::MAX.to_ne_bytes()); // idiag_cookie[0] = INET_DIAG_NOCOOKIE
    body[52..56].copy_from_slice(&u32::MAX.to_ne_bytes()); // idiag_cookie[1] = INET_DIAG_NOCOOKIE

    // SAFETY: `request` is a valid contiguous buffer of `request.len()` bytes
    // and `diag_fd` is a valid open netlink socket descriptor.
    let sent = unsafe {
        libc::send(
            diag_fd.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(sent).ok() != Some(request.len()) {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short write on NETLINK_SOCK_DIAG request",
        ));
    }

    let mut buffer = [0u8; 4096];
    // SAFETY: `buffer` is writable for `buffer.len()` bytes and `diag_fd` is valid.
    let received = unsafe {
        libc::recv(
            diag_fd.as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            0,
        )
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    let received = usize::try_from(received)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative recv length"))?;
    if received < NLMSG_HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated NETLINK_SOCK_DIAG header",
        ));
    }

    let nlmsg_len = usize::try_from(u32::from_ne_bytes(
        buffer[0..4]
            .try_into()
            .map_err(|_| io::Error::other("nlmsg_len slice"))?,
    ))
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "nlmsg_len overflow"))?;
    let nlmsg_type = u16::from_ne_bytes([buffer[4], buffer[5]]);
    if nlmsg_len < NLMSG_HEADER_LEN || nlmsg_len > received {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid NETLINK_SOCK_DIAG message length",
        ));
    }

    let msg_body = &buffer[NLMSG_HEADER_LEN..nlmsg_len];
    let nlmsg_error =
        u16::try_from(libc::NLMSG_ERROR).map_err(|_| io::Error::other("NLMSG_ERROR"))?;
    if nlmsg_type == nlmsg_error {
        if msg_body.len() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated NLMSG_ERROR body",
            ));
        }
        let err = i32::from_ne_bytes(
            msg_body[0..4]
                .try_into()
                .map_err(|_| io::Error::other("nlmsgerr slice"))?,
        );
        let errno = err.checked_neg().unwrap_or(libc::EIO);
        return Err(io::Error::from_raw_os_error(errno));
    }

    if nlmsg_type != SOCK_DIAG_BY_FAMILY || msg_body.len() < INET_DIAG_MSG_MIN_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected NETLINK_SOCK_DIAG reply",
        ));
    }

    let uid = u32::from_ne_bytes(
        msg_body[IDIAG_UID_OFFSET..IDIAG_UID_OFFSET + 4]
            .try_into()
            .map_err(|_| io::Error::other("idiag_uid slice"))?,
    );
    Ok(uid)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[tokio::test]
    async fn sock_diag_identifies_loopback_peer_uid_and_rejects_mismatch() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_task = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server_stream, peer_addr) = listener.accept().await.unwrap();
        let _client_stream = client_task.await.unwrap();

        let my_uid = current_euid();
        let observed = tcp_peer_uid(server_stream.local_addr().unwrap(), peer_addr).unwrap();
        assert_eq!(observed, my_uid);
        assert!(is_authorized_tcp_peer(&server_stream, peer_addr, my_uid));
        assert!(!is_authorized_tcp_peer(
            &server_stream,
            peer_addr,
            my_uid.wrapping_add(1)
        ));

        // Verify the /proc/self/net/tcp exact 4-tuple fallback independently.
        let proc_uid =
            tcp_peer_uid_from_proc(server_stream.local_addr().unwrap(), peer_addr).unwrap();
        assert_eq!(proc_uid, my_uid);

        // Missing entry in /proc/self/net/tcp must fail closed.
        let missing = tcp_peer_uid_from_proc(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 2)),
        );
        assert!(missing.is_err());
    }
}
