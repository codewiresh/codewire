use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use codewire_egress_policy::intercept::{InterceptBinding, InterceptSet};
use codewire_egress_policy::lease::{DnsAddress, DnsResolution, LeaseInstant, RefusalReason};
use codewire_egress_policy::{
    CompiledPolicy, EgressProtocol, POLICY_SCHEMA_VERSION, PolicyAction, PolicyDocument,
    PolicyRule, RouteClass,
};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{FdFlags, fcntl_getfd};
use tokio::net::{TcpListener, UnixDatagram, UnixStream};
use uuid::Uuid;

use super::admit_connected_udp_descriptor;
use crate::adapters::SystemUdpConnector;
use crate::ipc::{
    BROKER_IPC_SESSIONS, BrokerIpcBinding, BrokerIpcClient, BrokerIpcError, BrokerIpcKey,
    BrokerIpcSessionClass, BrokerRequest, FRAME_KIND_REQUEST, FRAME_KIND_RESPONSE, OP_CONNECT_UDP,
    STATUS_OK, read_frame, send_connected_descriptor, serve_broker_ipc, write_frame,
};
use crate::{
    BrokerAdapterFailure, BrokerClock, DnsRecordFamily, DnsResolver, DnsResolverOutcome,
    DnsResolverRequest, PolicyEgressBroker, TcpConnector,
};

const TEST_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
const OTHER_TEST_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35));

struct FakeResolver {
    outcomes: Mutex<VecDeque<DnsResolverOutcome>>,
}

impl FakeResolver {
    fn new(outcomes: impl IntoIterator<Item = DnsResolverOutcome>) -> Self {
        Self {
            outcomes: Mutex::new(outcomes.into_iter().collect()),
        }
    }
}

#[async_trait]
impl DnsResolver for FakeResolver {
    async fn resolve(
        &self,
        _request: DnsResolverRequest,
    ) -> Result<DnsResolverOutcome, BrokerAdapterFailure> {
        self.outcomes
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(BrokerAdapterFailure::Unavailable)
    }
}

#[derive(Default)]
struct NoTcpConnector;

#[async_trait]
impl TcpConnector for NoTcpConnector {
    type Stream = tokio::net::TcpStream;

    async fn connect(
        &self,
        _destination: SocketAddr,
    ) -> Result<Self::Stream, BrokerAdapterFailure> {
        Err(BrokerAdapterFailure::Unavailable)
    }
}

#[derive(Default)]
struct FixedClock;

impl BrokerClock for FixedClock {
    fn now(&self) -> LeaseInstant {
        LeaseInstant::from_millis(1_000)
    }
}

fn positive(address: IpAddr, ttl: u32) -> DnsResolverOutcome {
    DnsResolverOutcome::Positive(
        DnsResolution::new(Vec::new(), vec![DnsAddress::new(address, ttl).unwrap()]).unwrap(),
    )
}

fn udp_opt_in_policy() -> CompiledPolicy {
    CompiledPolicy::compile(PolicyDocument {
        version: POLICY_SCHEMA_VERSION,
        default: PolicyAction::Deny,
        platform_peers: Vec::new(),
        rules: vec![
            PolicyRule {
                id: "allow-dns".to_owned(),
                action: PolicyAction::Allow,
                protocols: vec![EgressProtocol::Dns],
                destinations: vec!["stun.example.com".to_owned(), "api.openai.com".to_owned()],
                cidrs: Vec::new(),
                ports: Vec::new(),
                route_classes: vec![RouteClass::General],
            },
            PolicyRule {
                id: "allow-udp".to_owned(),
                action: PolicyAction::Allow,
                protocols: vec![EgressProtocol::Udp],
                destinations: vec!["stun.example.com".to_owned(), "api.openai.com".to_owned()],
                cidrs: Vec::new(),
                ports: vec![443, 3478],
                route_classes: vec![RouteClass::General],
            },
        ],
    })
    .unwrap()
}

fn test_key() -> BrokerIpcKey {
    BrokerIpcKey::from_bytes([0x5a; 32]).unwrap()
}

fn test_binding(policy: &CompiledPolicy) -> BrokerIpcBinding {
    BrokerIpcBinding::new(Uuid::from_u128(1), 1, policy.digest()).unwrap()
}

fn session_pairs() -> (Vec<UnixStream>, Vec<UnixStream>) {
    let mut client = Vec::with_capacity(BROKER_IPC_SESSIONS);
    let mut server = Vec::with_capacity(BROKER_IPC_SESSIONS);
    for _ in 0..BROKER_IPC_SESSIONS {
        let (a, b) = UnixStream::pair().unwrap();
        client.push(a);
        server.push(b);
    }
    (client, server)
}

#[tokio::test]
async fn connect_udp_passes_connected_descriptor_and_revokes_on_policy_and_intercept_updates() {
    let policy = udp_opt_in_policy();
    let binding = test_binding(&policy);
    let fold = Arc::new(crate::refusals::RefusalFold::new());
    let broker = Arc::new(
        PolicyEgressBroker::new(
            policy,
            RouteClass::General,
            Arc::new(FakeResolver::new([
                positive(TEST_V4, 60),
                positive(OTHER_TEST_V4, 60),
            ])),
            Arc::new(NoTcpConnector),
            Arc::new(FixedClock),
        )
        .with_udp_connector(Arc::new(SystemUdpConnector::new()))
        .with_refusal_fold(Arc::clone(&fold)),
    );

    let (client_streams, server_streams) = session_pairs();
    let server = tokio::spawn(serve_broker_ipc(
        server_streams,
        binding,
        test_key(),
        Arc::clone(&broker),
    ));
    let client = BrokerIpcClient::new(client_streams, binding, test_key()).unwrap();

    // Port 0 is rejected client-side without touching the session.
    assert_eq!(
        client
            .connect_udp(SocketAddr::new(TEST_V4, 0))
            .await
            .unwrap_err(),
        BrokerIpcError::MalformedFrame
    );

    client
        .resolve_dns("stun.example.com", DnsRecordFamily::Ipv4)
        .await
        .unwrap();
    client
        .resolve_dns("api.openai.com", DnsRecordFamily::Ipv4)
        .await
        .unwrap();

    // Pending dropped UDP refusals ride along on OP_CONNECT_UDP.
    client.note_dropped_udp_refusal();
    let stun_dest = SocketAddr::new(TEST_V4, 3478);
    let stun_fd = client.connect_udp(stun_dest).await.unwrap();
    assert_eq!(fold.take().dropped, 1);

    // Returned descriptor is CLOEXEC, non-blocking, and connected to stun_dest.
    assert!(fcntl_getfd(&stun_fd).unwrap().contains(FdFlags::CLOEXEC));
    let stun_socket = StdUdpSocket::from(stun_fd);
    assert_eq!(stun_socket.peer_addr().unwrap(), stun_dest);

    let quic_dest = SocketAddr::new(OTHER_TEST_V4, 443);
    let quic_fd = client.connect_udp(quic_dest).await.unwrap();
    assert_eq!(broker.passed_flows().await, 2);

    // Binding interception on api.openai.com:443 immediately shuts down the
    // passed QUIC UDP socket while leaving the STUN UDP socket open.
    let intercept_replacement = broker
        .replace_intercepts(
            InterceptSet::new([InterceptBinding::new("api.openai.com", 443).unwrap()]).unwrap(),
        )
        .await;
    assert_eq!(intercept_replacement.reset_flows().len(), 1);
    assert_eq!(broker.passed_flows().await, 1);

    let mut quic_poll = [PollFd::new(&quic_fd, PollFlags::IN)];
    poll(&mut quic_poll, Some(&Timespec::default())).unwrap();
    assert!(
        quic_poll[0].revents().contains(PollFlags::HUP),
        "revoked UDP socket must be shut down immediately"
    );
    let quic_socket = StdUdpSocket::from(quic_fd);
    assert!(quic_socket.send(b"after-intercept-revoke").is_err());

    // Subsequent connect_udp to intercepted UDP 443 is denied and folded.
    assert_eq!(
        client.connect_udp(quic_dest).await.unwrap_err(),
        BrokerIpcError::Denied
    );
    let batch = fold.take();
    assert_eq!(batch.rows.len(), 1);
    assert_eq!(batch.rows[0].reason, RefusalReason::UdpNotCarried);

    // Protected address is denied without opening a socket.
    assert_eq!(
        client
            .connect_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3478))
            .await
            .unwrap_err(),
        BrokerIpcError::Denied
    );

    // Tightening the policy to `locked` immediately shuts down the STUN socket.
    let policy_replacement = broker.replace_policy(CompiledPolicy::locked()).await;
    assert_eq!(policy_replacement.refused_flows().len(), 1);
    assert_eq!(broker.passed_flows().await, 0);
    assert!(stun_socket.send(b"after-policy-revoke").is_err());

    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("server did not close");
}

#[tokio::test]
async fn connect_udp_fails_closed_without_connector_and_enforces_session_class() {
    let policy = udp_opt_in_policy();
    let binding = test_binding(&policy);
    let broker = Arc::new(PolicyEgressBroker::new(
        policy,
        RouteClass::General,
        Arc::new(FakeResolver::new([positive(TEST_V4, 60)])),
        Arc::new(NoTcpConnector),
        Arc::new(FixedClock),
    ));

    let (client_streams, server_streams) = session_pairs();
    let server = tokio::spawn(serve_broker_ipc(
        server_streams,
        binding,
        test_key(),
        broker,
    ));
    let client = BrokerIpcClient::new(client_streams, binding, test_key()).unwrap();

    client
        .resolve_dns("stun.example.com", DnsRecordFamily::Ipv4)
        .await
        .unwrap();
    assert_eq!(
        client
            .connect_udp(SocketAddr::new(TEST_V4, 3478))
            .await
            .unwrap_err(),
        BrokerIpcError::RemoteUnavailable
    );

    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("server did not close");

    let request = BrokerRequest::ConnectUdp {
        destination: SocketAddr::new(TEST_V4, 3478),
        dropped: 0,
    };
    assert!(BrokerIpcSessionClass::Connect.carries(&request));
    assert!(!BrokerIpcSessionClass::Admission.carries(&request));
    assert!(!BrokerIpcSessionClass::Dns.carries(&request));
}

#[tokio::test]
async fn admit_connected_udp_descriptor_rejects_wrong_type_family_and_peer() {
    let expected = SocketAddr::new(TEST_V4, 3478);

    // Reject a connected TCP stream socket.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let tcp_stream = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
    let tcp_fd = OwnedFd::from(tcp_stream.into_std().unwrap());
    assert_eq!(
        admit_connected_udp_descriptor(tcp_fd, expected).unwrap_err(),
        BrokerIpcError::DescriptorInvalid
    );

    // Reject a Unix datagram socket.
    let (unix_a, _unix_b) = UnixDatagram::pair().unwrap();
    let unix_fd = OwnedFd::from(unix_a.into_std().unwrap());
    assert_eq!(
        admit_connected_udp_descriptor(unix_fd, expected).unwrap_err(),
        BrokerIpcError::DescriptorInvalid
    );

    // Reject an unconnected UDP socket.
    let unconnected = StdUdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    assert_eq!(
        admit_connected_udp_descriptor(OwnedFd::from(unconnected), expected).unwrap_err(),
        BrokerIpcError::DescriptorInvalid
    );

    // Reject a UDP socket connected to a different peer.
    let wrong_peer = StdUdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    wrong_peer
        .connect(SocketAddr::new(OTHER_TEST_V4, 3478))
        .unwrap();
    assert_eq!(
        admit_connected_udp_descriptor(OwnedFd::from(wrong_peer), expected).unwrap_err(),
        BrokerIpcError::DescriptorInvalid
    );

    // Reject an IPv6 UDP socket when IPv4 was requested.
    let v6_socket = StdUdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).unwrap();
    let _ = v6_socket.connect(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3478));
    assert_eq!(
        admit_connected_udp_descriptor(OwnedFd::from(v6_socket), expected).unwrap_err(),
        BrokerIpcError::DescriptorInvalid
    );
}

#[tokio::test(start_paused = true)]
async fn connect_udp_late_answer_drains_descriptor_and_recovers_session() {
    use std::os::fd::AsFd as _;

    let policy = udp_opt_in_policy();
    let binding = test_binding(&policy);
    let key = test_key();
    let (client_streams, mut server_streams) = session_pairs();

    // Locate the first connect session index.
    let connect_index = (0..BROKER_IPC_SESSIONS)
        .find(|&index| BrokerIpcSessionClass::of(index) == Some(BrokerIpcSessionClass::Connect))
        .unwrap();
    let connect_key = key.for_session(connect_index).unwrap();
    let mut server_connect = server_streams.swap_remove(connect_index);
    let destination = SocketAddr::new(TEST_V4, 3478);
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

    let fake_server = tokio::spawn(async move {
        // Read sequence 1 (connect_udp), hold the answer until after the
        // client's transaction deadline so the late-answer drainer handles it.
        let payload = read_frame(
            &mut server_connect,
            FRAME_KIND_REQUEST,
            1,
            binding,
            &connect_key,
        )
        .await
        .unwrap();
        assert_eq!(payload[0], OP_CONNECT_UDP);
        release_rx.await.unwrap();
        write_frame(
            &mut server_connect,
            FRAME_KIND_RESPONSE,
            1,
            binding,
            &connect_key,
            &[OP_CONNECT_UDP, STATUS_OK],
        )
        .await
        .unwrap();
        let socket = StdUdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        socket.connect(destination).unwrap();
        let fd = OwnedFd::from(socket);
        send_connected_descriptor(&server_connect, fd.as_fd())
            .await
            .unwrap();

        // Sequence 2 on the same recovered session succeeds immediately.
        let payload = read_frame(
            &mut server_connect,
            FRAME_KIND_REQUEST,
            2,
            binding,
            &connect_key,
        )
        .await
        .unwrap();
        assert_eq!(payload[0], OP_CONNECT_UDP);
        write_frame(
            &mut server_connect,
            FRAME_KIND_RESPONSE,
            2,
            binding,
            &connect_key,
            &[OP_CONNECT_UDP, STATUS_OK],
        )
        .await
        .unwrap();
        let socket2 = StdUdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        socket2.connect(destination).unwrap();
        let fd2 = OwnedFd::from(socket2);
        send_connected_descriptor(&server_connect, fd2.as_fd())
            .await
            .unwrap();
    });

    let client = BrokerIpcClient::new(client_streams, binding, key).unwrap();
    // Sequence 1 misses its deadline -> Late.
    assert_eq!(
        client.connect_udp(destination).await.unwrap_err(),
        BrokerIpcError::Late
    );

    // Release the late answer + descriptor; the background drainer consumes
    // both and returns the session to the pool.
    release_tx.send(()).unwrap();
    tokio::task::yield_now().await;

    // A follow-up connect_udp on the same session succeeds.
    // (Use only one connect session by closing the others or looping until
    // sequence 2 runs on the recovered session.)
    let mut succeeded = false;
    for _ in 0..BROKER_IPC_SESSIONS {
        if let Ok(fd) = client.connect_udp(destination).await {
            let socket = StdUdpSocket::from(fd);
            assert_eq!(socket.peer_addr().unwrap(), destination);
            succeeded = true;
            break;
        }
    }
    assert!(
        succeeded,
        "recovered connect session should serve sequence 2"
    );
    fake_server.await.unwrap();
}
