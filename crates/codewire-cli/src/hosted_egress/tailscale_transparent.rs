//! Transparent managed Tailscale routing on `cwegress0` (`own-tailnet-transparent`
//! in `docs/journeys/own-tailnet.md`, #5741).
//!
//! When managed `tailscaled` is connected, intercepts:
//! - DNS queries to `192.0.2.1:53` matching the tailnet's cached records or
//!   MagicDNS/split-DNS suffixes, answering them locally via `tailscaled`.
//! - IPv4 TCP packets destined for `100.64.0.0/10` or accepted non-protected
//!   tailnet subnet routes, terminating them in an unprivileged local
//!   [`Netstack`] catch-all listener and forwarding them over `tailscaled`'s
//!   loopback SOCKS5 proxy (`127.0.0.1:1055`).
//!
//! All other traffic (including `tailscaled`'s own control/DERP egress,
//! `169.254.169.254`, UDP, and non-tailnet internet flows) passes untouched to
//! `cw-egress`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use codewire_daemon::tailscale::TailscaleRouteTable;
use codewire_netstack::{
    DnsAnswer, DnsQuestion, DnsRecordType, Netstack, NetstackConfig, NetstackLimits,
    build_ipv4_dns_response, parse_canonical_ipv4_tcp_packet, parse_ipv4_dns_question,
};
use codewire_network_session::guest::LocalPacketBridge;
use codewire_network_session::hosted::{HOSTED_GATEWAY, HOSTED_PREFIX_LEN, HOSTED_TUN_MTU};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, watch};

const DNS_MESSAGE_LIMIT: usize = 1_232;
const DNS_TTL_SECONDS: u32 = 30;
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const SOCKS5_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DNS_IN_FLIGHT: usize = 16;
const MAX_TCP_FLOWS: usize = 64;
const PACKET_QUEUE: usize = 256;

/// Start the transparent managed Tailscale local packet bridge for `cwegress0`.
///
/// When `routes` is inactive (no managed Tailscale connection), `try_intercept`
/// returns `false` immediately and zero packets are diverted.
pub(super) fn spawn_local_bridge(
    routes: watch::Receiver<TailscaleRouteTable>,
) -> io::Result<LocalPacketBridge> {
    let (to_netstack_tx, to_netstack_rx) = mpsc::channel::<Vec<u8>>(PACKET_QUEUE);
    let (to_tun_tx, to_tun_rx) = mpsc::channel::<Vec<u8>>(PACKET_QUEUE);

    let config = NetstackConfig {
        local_ip: IpAddr::V4(HOSTED_GATEWAY),
        prefix_len: HOSTED_PREFIX_LEN,
        mtu: HOSTED_TUN_MTU,
        verify_rx_checksums: true,
        accept_any_ip: true,
        default_gateway: None,
    };
    let netstack = Netstack::with_config_and_limits(
        config,
        NetstackLimits::HOSTED,
        to_netstack_rx,
        to_tun_tx.clone(),
    )?;

    let tcp_budget = Arc::new(Semaphore::new(MAX_TCP_FLOWS));
    let accept_routes = routes.clone();
    tokio::spawn(async move {
        serve_catch_all(netstack, accept_routes, tcp_budget).await;
    });

    let state = Arc::new(BridgeState {
        routes,
        to_netstack_tx,
        to_tun_tx,
        dns_budget: Arc::new(Semaphore::new(MAX_DNS_IN_FLIGHT)),
    });

    let try_state = Arc::clone(&state);
    Ok(LocalPacketBridge::new(
        move |packet| try_state.try_intercept(packet),
        to_tun_rx,
    ))
}

async fn serve_catch_all(
    netstack: Netstack,
    routes: watch::Receiver<TailscaleRouteTable>,
    tcp_budget: Arc<Semaphore>,
) {
    let mut listener = match netstack.bind_catch_all().await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(%error, "tailscale transparent netstack bind_catch_all failed");
            return;
        }
    };

    while let Some(mut guest_stream) = listener.accept().await {
        let destination = guest_stream.local_addr();
        let IpAddr::V4(dst_ip) = destination.ip() else {
            continue;
        };
        let socks5_addr = {
            let table = routes.borrow();
            if !table.matches_ipv4(dst_ip) {
                continue;
            }
            table.socks5_addr
        };
        let Ok(permit) = Arc::clone(&tcp_budget).try_acquire_owned() else {
            tracing::debug!(%destination, "tailscale transparent TCP flow limit reached");
            continue;
        };
        tokio::spawn(async move {
            let _permit = permit;
            let mut upstream = match tokio::time::timeout(
                SOCKS5_CONNECT_TIMEOUT,
                connect_socks5(socks5_addr, destination),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    tracing::debug!(%destination, %error, "tailscale transparent SOCKS5 dial refused");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%destination, "tailscale transparent SOCKS5 dial timed out");
                    return;
                }
            };
            // Bidirectional splice until either peer closes or resets; teardown
            // errors are normal for half-closed TCP flows.
            let _ = tokio::io::copy_bidirectional(&mut guest_stream, &mut upstream).await;
        });
    }
}

struct BridgeState {
    routes: watch::Receiver<TailscaleRouteTable>,
    to_netstack_tx: mpsc::Sender<Vec<u8>>,
    to_tun_tx: mpsc::Sender<Vec<u8>>,
    dns_budget: Arc<Semaphore>,
}

impl BridgeState {
    fn try_intercept(self: &Arc<Self>, packet: &[u8]) -> bool {
        let table = self.routes.borrow();
        if !table.active {
            return false;
        }

        // 1. Check for a tailnet DNS query sent to cwegress0's resolver (192.0.2.1:53).
        if let Ok(question) = parse_ipv4_dns_question(packet, HOSTED_GATEWAY, DNS_MESSAGE_LIMIT) {
            return self.try_handle_dns(&table, question);
        }

        // 2. Check for an IPv4 TCP packet destined for an admitted tailnet IP/subnet.
        let Ok(tcp) = parse_canonical_ipv4_tcp_packet(packet) else {
            return false;
        };
        let IpAddr::V4(dst_ip) = tcp.destination.ip() else {
            return false;
        };
        if !table.matches_ipv4(dst_ip) {
            return false;
        }

        // Drop if the local netstack queue is full; TCP retransmits.
        let _ = self.to_netstack_tx.try_send(packet.to_vec());
        true
    }

    fn try_handle_dns(
        self: &Arc<Self>,
        table: &TailscaleRouteTable,
        question: DnsQuestion,
    ) -> bool {
        if let Some(ips) = table.lookup_cached_dns(&question.name) {
            let answer = match question.record_type {
                DnsRecordType::A => ips
                    .first()
                    .copied()
                    .map_or(DnsAnswer::NameError, DnsAnswer::Ipv4),
                // cwegress0 is IPv4-only; return NODATA for AAAA so dual-stack
                // clients immediately use the A answer without waiting.
                DnsRecordType::Aaaa => DnsAnswer::NoData,
            };
            self.send_dns_reply(&question, answer);
            return true;
        }

        if !table.matches_dns_suffix(&question.name) {
            return false;
        }

        if question.record_type == DnsRecordType::Aaaa {
            self.send_dns_reply(&question, DnsAnswer::NoData);
            return true;
        }

        let Ok(permit) = Arc::clone(&self.dns_budget).try_acquire_owned() else {
            self.send_dns_reply(&question, DnsAnswer::ServerFailure);
            return true;
        };
        let state = Arc::clone(self);
        let socket_path = table.socket_path.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let answer = query_tailscale_dns_a(&socket_path, &question.name).await;
            state.send_dns_reply(&question, answer);
        });
        true
    }

    fn send_dns_reply(&self, question: &DnsQuestion, answer: DnsAnswer) {
        if let Ok(reply) =
            build_ipv4_dns_response(question, answer, DNS_TTL_SECONDS, HOSTED_TUN_MTU)
        {
            // Drop if the TUN reply queue is saturated; the client retries DNS.
            let _ = self.to_tun_tx.try_send(reply);
        }
    }
}

/// Reject empty names, leading `-` (CLI flag injection), and non-DNS bytes
/// before invoking `tailscale dns query`.
fn is_safe_dns_query_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Resolve an A record through managed `tailscaled`'s `tailscale dns query`.
async fn query_tailscale_dns_a(socket_path: &Path, name: &str) -> DnsAnswer {
    if !is_safe_dns_query_name(name) {
        return DnsAnswer::NameError;
    }

    let output = tokio::time::timeout(
        DNS_QUERY_TIMEOUT,
        crate::process::tokio_command("tailscale", &[])
            .arg(format!("--socket={}", socket_path.display()))
            .arg("dns")
            .arg("query")
            .arg("--")
            .arg(name)
            .arg("A")
            .output(),
    )
    .await;

    let Ok(Ok(output)) = output else {
        return DnsAnswer::ServerFailure;
    };
    if !output.status.success() {
        return DnsAnswer::NameError;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    match parse_tailscale_dns_query_a(&stdout) {
        Some(ip) => DnsAnswer::Ipv4(ip),
        None => DnsAnswer::NameError,
    }
}

/// Parse the first IPv4 A record returned by `tailscale dns query <name> A`.
///
/// `tailscale dns query` outputs either `IN A <ip>` or Go `dnsmessage` names
/// (`ClassINET TypeA <ip>`).
fn parse_tailscale_dns_query_a(output: &str) -> Option<Ipv4Addr> {
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 5 {
            let class = fields[fields.len() - 3];
            let record_type = fields[fields.len() - 2];
            let is_in = class.eq_ignore_ascii_case("IN") || class.eq_ignore_ascii_case("ClassINET");
            let is_a =
                record_type.eq_ignore_ascii_case("A") || record_type.eq_ignore_ascii_case("TypeA");
            if is_in
                && is_a
                && let Ok(ip) = fields[fields.len() - 1].parse::<Ipv4Addr>()
                && codewire_daemon::tailscale::Ipv4Cidr::host(ip).is_admitted_tailnet_route()
            {
                return Some(ip);
            }
        }
    }
    None
}

/// Dial `target` through a no-auth RFC 1928 SOCKS5 proxy at `proxy_addr`.
async fn connect_socks5(proxy_addr: SocketAddr, target: SocketAddr) -> io::Result<TcpStream> {
    let SocketAddr::V4(target_v4) = target else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only IPv4 targets are supported over cwegress0",
        ));
    };

    let mut stream = TcpStream::connect(proxy_addr).await?;
    // Greeting: SOCKS5, 1 method, NO AUTHENTICATION REQUIRED (0x00).
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut method_reply = [0_u8; 2];
    stream.read_exact(&mut method_reply).await?;
    if method_reply != [0x05, 0x00] {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("SOCKS5 proxy rejected no-auth method: {method_reply:?}"),
        ));
    }

    // Request: VER=5, CMD=CONNECT(1), RSV=0, ATYP=IPv4(1), DST.ADDR, DST.PORT.
    let mut req = [0_u8; 10];
    req[0] = 0x05;
    req[1] = 0x01;
    req[2] = 0x00;
    req[3] = 0x01;
    req[4..8].copy_from_slice(&target_v4.ip().octets());
    req[8..10].copy_from_slice(&target_v4.port().to_be_bytes());
    stream.write_all(&req).await?;

    let mut head = [0_u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 CONNECT failed with reply code {}", head[1]),
        ));
    }
    // Drain the bound address so the stream starts cleanly at application bytes.
    match head[3] {
        0x01 => {
            let mut buf = [0_u8; 6];
            stream.read_exact(&mut buf).await?;
        }
        0x03 => {
            let mut len = [0_u8; 1];
            stream.read_exact(&mut len).await?;
            let mut buf = vec![0_u8; usize::from(len[0]) + 2];
            stream.read_exact(&mut buf).await?;
        }
        0x04 => {
            let mut buf = [0_u8; 18];
            stream.read_exact(&mut buf).await?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SOCKS5 CONNECT returned unknown address type {other}"),
            ));
        }
    }

    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_tailscale_dns_query_a_output_and_rejects_forbidden_or_non_a_lines() {
        let ok = "Response from 100.100.100.100:\nregistry.example.test.\t600\tIN\tA\t10.47.0.10\n";
        assert_eq!(
            parse_tailscale_dns_query_a(ok),
            Some(Ipv4Addr::new(10, 47, 0, 10))
        );

        let tailscale_1_104 = "\
DNS query for \"registry.example.test\" (A) using internal resolver:\n\
\n\
Response code: RCodeSuccess\n\
\n\
Name                    TTL  Class      Type   Body\n\
----                    ---  -----      ----   ----\n\
registry.example.test.  5    ClassINET  TypeA  10.47.0.10\n";
        assert_eq!(
            parse_tailscale_dns_query_a(tailscale_1_104),
            Some(Ipv4Addr::new(10, 47, 0, 10))
        );

        let forbidden = "meta.example.test.\t60\tClassINET\tTypeA\t169.254.169.254\n";
        assert_eq!(parse_tailscale_dns_query_a(forbidden), None);

        let header_only = "Response from 100.100.100.100\n;; SERVER: 100.64.0.1\n";
        assert_eq!(parse_tailscale_dns_query_a(header_only), None);

        let non_a_record = "example.test.\t60\tIN\tTXT\t10.47.0.10\n";
        assert_eq!(parse_tailscale_dns_query_a(non_a_record), None);
    }

    #[tokio::test]
    async fn rejects_leading_dash_and_unsafe_dns_qnames() {
        assert!(!is_safe_dns_query_name(""));
        assert!(!is_safe_dns_query_name("-v"));
        assert!(!is_safe_dns_query_name(
            "--socket=/tmp/evil.tail.example.test"
        ));
        assert!(!is_safe_dns_query_name("bad name.tail.example.test"));
        assert!(is_safe_dns_query_name("registry-01.tail.example.test"));
        assert!(is_safe_dns_query_name("_tcp.service.tail.example.test"));

        let answer = query_tailscale_dns_a(
            Path::new("/nonexistent/tailscaled.sock"),
            "--flag.tail.example.test",
        )
        .await;
        assert_eq!(answer, DnsAnswer::NameError);
    }

    #[tokio::test]
    async fn socks5_client_connects_and_streams_bidirectional_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let expected_target = SocketAddr::from((Ipv4Addr::new(100, 64, 0, 42), 8443));

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greeting = [0_u8; 3];
            sock.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut req = [0_u8; 10];
            sock.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[0..4], &[0x05, 0x01, 0x00, 0x01]);
            let ip = Ipv4Addr::new(req[4], req[5], req[6], req[7]);
            let port = u16::from_be_bytes([req[8], req[9]]);
            assert_eq!(SocketAddr::from((ip, port)), expected_target);

            // Reply: succeeded, bound 127.0.0.1:1055.
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x1f])
                .await
                .unwrap();

            let mut msg = [0_u8; 4];
            sock.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"ping");
            sock.write_all(b"pong").await.unwrap();
        });

        let mut client = connect_socks5(proxy_addr, expected_target).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut reply = [0_u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        server.await.unwrap();
    }
}
