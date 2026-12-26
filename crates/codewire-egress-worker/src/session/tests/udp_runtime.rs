//! Runtime tests for bounded opt-in outbound workload UDP (#6844):
//! - fail-closed default when UDP is not opted in,
//! - bidirectional forwarding over broker-authorized flows,
//! - intercepted-host UDP/443 (QUIC) refusal via `PolicyEgressBroker`,
//! - protected-address & worker-side floor enforcement,
//! - immediate teardown on `EstablishedFlow::Udp` policy & intercept revocation,
//! - hard max-session cap & idle-timeout slot reclamation, and
//! - per-flow rate-limit isolation.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use codewire_egress_broker::refusals::RefusalFold;
use codewire_egress_broker::{
    BrokerAdapterFailure, BrokerDnsResponse, DnsRecordFamily, DnsResolver, DnsResolverOutcome,
    DnsResolverRequest, PassedFlow, PolicyEgressBroker, SystemBrokerClock, TcpConnector,
};
use codewire_egress_policy::intercept::{InterceptBinding, InterceptSet};
use codewire_egress_policy::lease::{DnsAddress, DnsResolution, RefusalReason};
use codewire_egress_policy::record::Transport;
use codewire_egress_policy::{
    CompiledPolicy, EgressProtocol, POLICY_SCHEMA_VERSION, PolicyAction, PolicyDocument,
    PolicyRule, RouteClass,
};
use codewire_netstack::parse_canonical_ipv4_udp_datagram;
use tokio::sync::{Notify, mpsc};

use super::*;

const PUBLIC_V4: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const UDP_TEST_HOST: &str = "udp.example.com";
const STUN_PORT: u16 = 3478;
const QUIC_PORT: u16 = 443;

struct StaticResolver {
    address: IpAddr,
}

#[async_trait]
impl DnsResolver for StaticResolver {
    async fn resolve(
        &self,
        request: DnsResolverRequest,
    ) -> Result<DnsResolverOutcome, BrokerAdapterFailure> {
        if request.name() == UDP_TEST_HOST && request.family() == DnsRecordFamily::Ipv4 {
            Ok(DnsResolverOutcome::Positive(
                DnsResolution::new(
                    vec![],
                    vec![DnsAddress::new(self.address, 60).expect("valid dns address")],
                )
                .expect("valid dns resolution"),
            ))
        } else {
            Ok(DnsResolverOutcome::NameError)
        }
    }
}

struct UnusedTcpConnector;

#[async_trait]
impl TcpConnector for UnusedTcpConnector {
    type Stream = DuplexStream;

    async fn connect(
        &self,
        _destination: SocketAddr,
    ) -> Result<Self::Stream, BrokerAdapterFailure> {
        Err(BrokerAdapterFailure::Unavailable)
    }
}

/// In-memory connected UDP flow whose revocation hook (`PassedFlow::end`)
/// immediately wakes any blocked `recv` and rejects all subsequent `send`s.
struct RevocableUdpFlow {
    revoked: Arc<AtomicBool>,
    revoked_notify: Arc<Notify>,
    to_peer: mpsc::Sender<Vec<u8>>,
    from_peer: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
}

struct PeerUdpEndpoint {
    from_guest: mpsc::Receiver<Vec<u8>>,
    to_guest: mpsc::Sender<Vec<u8>>,
}

struct RevocablePassedFlow {
    revoked: Arc<AtomicBool>,
    revoked_notify: Arc<Notify>,
}

impl PassedFlow for RevocablePassedFlow {
    fn finished(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    fn end(&self) {
        self.revoked.store(true, Ordering::Release);
        self.revoked_notify.notify_waiters();
    }
}

impl RevocableUdpFlow {
    fn pair() -> (Arc<Self>, PeerUdpEndpoint, RevocablePassedFlow) {
        let (to_peer, from_guest) = mpsc::channel(64);
        let (to_guest, from_peer) = mpsc::channel(64);
        let revoked = Arc::new(AtomicBool::new(false));
        let revoked_notify = Arc::new(Notify::new());
        let flow = Arc::new(Self {
            revoked: Arc::clone(&revoked),
            revoked_notify: Arc::clone(&revoked_notify),
            to_peer,
            from_peer: tokio::sync::Mutex::new(from_peer),
        });
        let peer = PeerUdpEndpoint {
            from_guest,
            to_guest,
        };
        let passed = RevocablePassedFlow {
            revoked,
            revoked_notify,
        };
        (flow, peer, passed)
    }
}

#[async_trait]
impl UdpDatagramFlow for RevocableUdpFlow {
    async fn send(&self, payload: &[u8]) -> io::Result<usize> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "udp flow revoked",
            ));
        }
        self.to_peer
            .send(payload.to_vec())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "udp peer closed"))?;
        Ok(payload.len())
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut rx = self.from_peer.lock().await;
        if self.revoked.load(Ordering::Acquire) {
            return Ok(0);
        }
        tokio::select! {
            biased;
            _ = self.revoked_notify.notified() => Ok(0),
            datagram = rx.recv() => {
                if self.revoked.load(Ordering::Acquire) {
                    return Ok(0);
                }
                let Some(datagram) = datagram else {
                    return Ok(0);
                };
                if datagram.len() > buf.len() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized datagram"));
                }
                buf[..datagram.len()].copy_from_slice(&datagram);
                Ok(datagram.len())
            }
        }
    }
}

type TestPolicyBroker = PolicyEgressBroker<StaticResolver, UnusedTcpConnector, SystemBrokerClock>;

struct PolicyBackedUdpBroker {
    policy: Arc<TestPolicyBroker>,
    limits: UdpFlowLimits,
    echo_mode: bool,
    connects: AtomicUsize,
    peers: Mutex<HashMap<(u16, SocketAddr), PeerUdpEndpoint>>,
    revoked_flags: Mutex<HashMap<(u16, SocketAddr), Arc<AtomicBool>>>,
}

impl PolicyBackedUdpBroker {
    fn new(policy: Arc<TestPolicyBroker>, limits: UdpFlowLimits, echo_mode: bool) -> Arc<Self> {
        Arc::new(Self {
            policy,
            limits,
            echo_mode,
            connects: AtomicUsize::new(0),
            peers: Mutex::new(HashMap::new()),
            revoked_flags: Mutex::new(HashMap::new()),
        })
    }

    fn take_peer(&self, guest_port: u16, destination: SocketAddr) -> Option<PeerUdpEndpoint> {
        self.peers
            .lock()
            .unwrap()
            .remove(&(guest_port, destination))
    }

    fn is_revoked(&self, guest_port: u16, destination: SocketAddr) -> bool {
        self.revoked_flags
            .lock()
            .unwrap()
            .get(&(guest_port, destination))
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }
}

#[async_trait]
impl EgressBroker for PolicyBackedUdpBroker {
    async fn authorize_tcp(&self, _flow: TcpFlow) -> io::Result<()> {
        Err(denied())
    }

    async fn connect_tcp(&self, _flow: TcpFlow) -> io::Result<BoxedBrokerStream> {
        Err(denied())
    }

    async fn resolve_dns(&self, question: &DnsQuestion) -> io::Result<BrokerDnsAnswer> {
        let family = match question.record_type {
            DnsRecordType::A => DnsRecordFamily::Ipv4,
            DnsRecordType::Aaaa => DnsRecordFamily::Ipv6,
        };
        let response = self
            .policy
            .resolve_dns(&question.name, family)
            .await
            .map_err(|_| denied())?;
        match response {
            BrokerDnsResponse::Positive(resolution) => {
                let Some(first) = resolution.addresses().first().copied() else {
                    return Ok(BrokerDnsAnswer {
                        answer: DnsAnswer::NoData,
                        ttl_seconds: 30,
                    });
                };
                let answer = match first {
                    IpAddr::V4(v4) => DnsAnswer::Ipv4(v4),
                    IpAddr::V6(v6) => DnsAnswer::Ipv6(v6),
                };
                Ok(BrokerDnsAnswer {
                    answer,
                    ttl_seconds: resolution.ttl_seconds(),
                })
            }
            BrokerDnsResponse::NoData(_) => Ok(BrokerDnsAnswer {
                answer: DnsAnswer::NoData,
                ttl_seconds: 30,
            }),
            BrokerDnsResponse::NameError(_) => Ok(BrokerDnsAnswer {
                answer: DnsAnswer::NameError,
                ttl_seconds: 30,
            }),
        }
    }

    fn supports_outbound_udp(&self) -> bool {
        true
    }

    fn udp_flow_limits(&self) -> UdpFlowLimits {
        self.limits
    }

    async fn authorize_udp(&self, flow: UdpFlow) -> io::Result<()> {
        self.policy
            .authorize_udp(flow.destination)
            .await
            .map(|_| ())
            .map_err(|_| denied())
    }

    async fn connect_udp(&self, flow: UdpFlow) -> io::Result<BoxedUdpFlow> {
        let (admission, revision) = self
            .policy
            .authorize_udp(flow.destination)
            .await
            .map_err(|_| denied())?;
        let (udp_flow, mut peer, passed) = RevocableUdpFlow::pair();
        let revoked = Arc::clone(&passed.revoked);
        self.policy
            .record_passed_udp_flow(admission, revision, Box::new(passed))
            .await
            .map_err(|_| denied())?;
        self.connects.fetch_add(1, Ordering::AcqRel);
        let key = (flow.source.port(), flow.destination);
        self.revoked_flags.lock().unwrap().insert(key, revoked);
        if self.echo_mode {
            tokio::spawn(async move {
                while let Some(mut payload) = peer.from_guest.recv().await {
                    payload.reverse();
                    if peer.to_guest.send(payload).await.is_err() {
                        break;
                    }
                }
            });
        } else {
            self.peers.lock().unwrap().insert(key, peer);
        }
        Ok(udp_flow)
    }

    async fn refuse_udp(&self, destination: SocketAddr) -> io::Result<()> {
        self.policy.refuse_udp(destination).await;
        Ok(())
    }
}

fn udp_policy(ports: Vec<u16>) -> CompiledPolicy {
    let mut rules = vec![PolicyRule {
        id: "allow-dns".to_owned(),
        action: PolicyAction::Allow,
        protocols: vec![EgressProtocol::Dns],
        destinations: vec![UDP_TEST_HOST.to_owned()],
        cidrs: Vec::new(),
        ports: Vec::new(),
        route_classes: vec![RouteClass::General],
    }];
    if !ports.is_empty() {
        rules.push(PolicyRule {
            id: "allow-udp".to_owned(),
            action: PolicyAction::Allow,
            protocols: vec![EgressProtocol::Udp],
            destinations: vec![UDP_TEST_HOST.to_owned()],
            cidrs: Vec::new(),
            ports,
            route_classes: vec![RouteClass::General],
        });
    }
    CompiledPolicy::compile(PolicyDocument {
        version: POLICY_SCHEMA_VERSION,
        default: PolicyAction::Deny,
        platform_peers: Vec::new(),
        rules,
    })
    .expect("test policy compiles")
}

async fn build_policy_broker(
    policy: CompiledPolicy,
    intercepts: InterceptSet,
) -> (Arc<TestPolicyBroker>, Arc<RefusalFold>) {
    let refusals = Arc::new(RefusalFold::new());
    let broker = PolicyEgressBroker::new(
        policy,
        RouteClass::General,
        Arc::new(StaticResolver {
            address: IpAddr::V4(PUBLIC_V4),
        }),
        Arc::new(UnusedTcpConnector),
        Arc::new(SystemBrokerClock::new()),
    )
    .with_refusal_fold(Arc::clone(&refusals));
    if !intercepts.is_empty() {
        let _ = broker.replace_intercepts(intercepts).await;
    }
    (Arc::new(broker), refusals)
}

async fn resolve_test_host(guest: &mut DuplexStream, session: &mut NetworkSession) {
    let query = dns_query_packet(WORKER_IP, 53, UDP_TEST_HOST);
    let reply = exchange(guest, session, &query).await;
    assert!(reply.ends_with(&PUBLIC_V4.octets()));
}

#[tokio::test]
async fn fail_closed_default_drops_udp_without_opt_in() {
    // Policy with DNS only (no UDP opt-in): even with an opt-in worker runtime,
    // non-DNS UDP is denied, opens zero flows, and records a refusal.
    let (policy_broker, refusals) =
        build_policy_broker(udp_policy(vec![]), InterceptSet::default()).await;
    let broker = PolicyBackedUdpBroker::new(policy_broker, UdpFlowLimits::default(), true);
    let (mut guest, mut session) = ready_session(Arc::clone(&broker)).await;

    resolve_test_host(&mut guest, &mut session).await;

    let datagram = udp_packet(GUEST_IP, PUBLIC_V4, 41_000, STUN_PORT, b"hello");
    write_guest_packet(&mut guest, &mut session, &datagram)
        .await
        .unwrap();

    // A follow-up DNS query proves the denied UDP datagram got no reply.
    resolve_test_host(&mut guest, &mut session).await;
    assert_eq!(broker.connects.load(Ordering::Acquire), 0);
    let batch = refusals.take();
    assert!(
        batch
            .rows
            .iter()
            .any(|row| row.reason == RefusalReason::UdpNotCarried),
        "expected udp_not_carried refusal row, got {:?}",
        batch.rows
    );
}

#[tokio::test]
async fn opt_in_udp_forwards_bidirectional_datagrams_and_refuses_intercepted_udp_443() {
    let intercepts = InterceptSet::new(vec![
        InterceptBinding::new(UDP_TEST_HOST, QUIC_PORT).unwrap(),
    ])
    .unwrap();
    let (policy_broker, refusals) =
        build_policy_broker(udp_policy(vec![STUN_PORT, QUIC_PORT]), intercepts).await;
    let broker = PolicyBackedUdpBroker::new(policy_broker, UdpFlowLimits::default(), true);
    let (mut guest, mut session) = ready_session(Arc::clone(&broker)).await;

    resolve_test_host(&mut guest, &mut session).await;

    // Allowed UDP 3478 succeeds bidirectionally with valid IPv4/UDP framing.
    let stun_pkt = udp_packet(GUEST_IP, PUBLIC_V4, 42_000, STUN_PORT, b"ping-udp");
    let reply = exchange(&mut guest, &mut session, &stun_pkt).await;
    let parsed = parse_canonical_ipv4_udp_datagram(&reply).expect("valid canonical IPv4/UDP reply");
    assert_eq!(
        parsed.source,
        SocketAddr::new(IpAddr::V4(PUBLIC_V4), STUN_PORT)
    );
    assert_eq!(
        parsed.destination,
        SocketAddr::new(IpAddr::V4(GUEST_IP), 42_000)
    );
    assert_eq!(&reply[28..], b"pdu-gnip");
    assert_eq!(broker.connects.load(Ordering::Acquire), 1);

    // Intercepted-host UDP/443 (QUIC) is refused even though the policy allows
    // UDP port 443, so HTTP/3 falls back to TCP HTTPS.
    let quic_pkt = udp_packet(GUEST_IP, PUBLIC_V4, 42_001, QUIC_PORT, b"quic-init");
    write_guest_packet(&mut guest, &mut session, &quic_pkt)
        .await
        .unwrap();
    // Follow-up on the active STUN flow proves QUIC got no reply.
    let stun_pkt_2 = udp_packet(GUEST_IP, PUBLIC_V4, 42_000, STUN_PORT, b"ok");
    let reply_2 = exchange(&mut guest, &mut session, &stun_pkt_2).await;
    assert_eq!(&reply_2[28..], b"ko");
    assert_eq!(broker.connects.load(Ordering::Acquire), 1);

    let batch = refusals.take();
    assert!(
        batch.rows.iter().any(|row| {
            row.reason == RefusalReason::UdpNotCarried
                && row.transport == Transport::Udp { port: QUIC_PORT }
        }),
        "expected intercepted UDP/443 refusal row, got {:?}",
        batch.rows
    );
}

#[tokio::test]
async fn protected_addresses_and_worker_floor_are_refused_for_udp() {
    /// A misbehaving broker that attempts to authorize every UDP destination.
    /// The worker's unconditional protected-range floor must still block
    /// loopback, link-local/metadata, and the worker gateway IP from ever
    /// reaching `connect_udp`.
    struct OverpermissiveUdpBroker {
        authorized: AtomicUsize,
        connected: AtomicUsize,
    }

    #[async_trait]
    impl EgressBroker for OverpermissiveUdpBroker {
        async fn authorize_tcp(&self, _flow: TcpFlow) -> io::Result<()> {
            Err(denied())
        }

        async fn connect_tcp(&self, _flow: TcpFlow) -> io::Result<BoxedBrokerStream> {
            Err(denied())
        }

        async fn resolve_dns(&self, _question: &DnsQuestion) -> io::Result<BrokerDnsAnswer> {
            Ok(BrokerDnsAnswer {
                answer: DnsAnswer::Ipv4(PUBLIC_V4),
                ttl_seconds: 30,
            })
        }

        fn supports_outbound_udp(&self) -> bool {
            true
        }

        async fn authorize_udp(&self, _flow: UdpFlow) -> io::Result<()> {
            self.authorized.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }

        async fn connect_udp(&self, _flow: UdpFlow) -> io::Result<BoxedUdpFlow> {
            self.connected.fetch_add(1, Ordering::AcqRel);
            panic!("connect_udp must never be called for worker-forbidden UDP destinations");
        }
    }

    let broker = Arc::new(OverpermissiveUdpBroker {
        authorized: AtomicUsize::new(0),
        connected: AtomicUsize::new(0),
    });
    let (mut guest, mut session) = ready_session(Arc::clone(&broker)).await;

    for forbidden in [
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(192, 0, 2, 99),
        WORKER_IP,
    ] {
        let pkt = udp_packet(GUEST_IP, forbidden, 43_000, 3478, b"blocked");
        write_guest_packet(&mut guest, &mut session, &pkt)
            .await
            .unwrap();
    }

    // DNS round-trip synchronizes after all four packets have been dispatched.
    let query = dns_query_packet(WORKER_IP, 53, UDP_TEST_HOST);
    let _ = exchange(&mut guest, &mut session, &query).await;
    assert_eq!(broker.connected.load(Ordering::Acquire), 0);
    // The 3 non-worker forbidden IPs still hit `authorize_udp` for telemetry.
    tokio::time::timeout(HANG_GUARD, async {
        while broker.authorized.load(Ordering::Acquire) < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("authorize_udp recorded forbidden attempts");
}

#[tokio::test]
async fn established_udp_flow_is_torn_down_immediately_on_policy_and_intercept_revocation() {
    let (policy_broker, _refusals) = build_policy_broker(
        udp_policy(vec![STUN_PORT, QUIC_PORT]),
        InterceptSet::default(),
    )
    .await;
    let broker =
        PolicyBackedUdpBroker::new(Arc::clone(&policy_broker), UdpFlowLimits::default(), false);
    let (mut guest, mut session) = ready_session(Arc::clone(&broker)).await;

    resolve_test_host(&mut guest, &mut session).await;

    let stun_dest = SocketAddr::new(IpAddr::V4(PUBLIC_V4), STUN_PORT);
    let quic_dest = SocketAddr::new(IpAddr::V4(PUBLIC_V4), QUIC_PORT);

    // Establish both STUN (3478) and initially-unintercepted QUIC (443) flows.
    write_guest_packet(
        &mut guest,
        &mut session,
        &udp_packet(GUEST_IP, PUBLIC_V4, 44_001, STUN_PORT, b"stun-1"),
    )
    .await
    .unwrap();
    write_guest_packet(
        &mut guest,
        &mut session,
        &udp_packet(GUEST_IP, PUBLIC_V4, 44_002, QUIC_PORT, b"quic-1"),
    )
    .await
    .unwrap();

    let mut stun_peer = tokio::time::timeout(HANG_GUARD, async {
        loop {
            if let Some(peer) = broker.take_peer(44_001, stun_dest) {
                return peer;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("stun peer opened");
    let mut quic_peer = tokio::time::timeout(HANG_GUARD, async {
        loop {
            if let Some(peer) = broker.take_peer(44_002, quic_dest) {
                return peer;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("quic peer opened");

    assert_eq!(stun_peer.from_guest.recv().await.unwrap(), b"stun-1");
    assert_eq!(quic_peer.from_guest.recv().await.unwrap(), b"quic-1");

    // 1. Live interception update binds UDP/443 on `udp.example.com`:
    //    `EstablishedFlow::Udp` immediately revokes the QUIC flow while the
    //    sibling STUN flow stays alive.
    let intercepts = InterceptSet::new(vec![
        InterceptBinding::new(UDP_TEST_HOST, QUIC_PORT).unwrap(),
    ])
    .unwrap();
    let intercept_replacement = policy_broker.replace_intercepts(intercepts).await;
    assert_eq!(intercept_replacement.reset_flows().len(), 1);
    assert!(broker.is_revoked(44_002, quic_dest));
    assert!(!broker.is_revoked(44_001, stun_dest));

    // A late inbound packet on the revoked QUIC peer is dropped; the sibling
    // STUN flow still delivers replies cleanly.
    let _ = quic_peer.to_guest.send(b"late-quic".to_vec()).await;
    stun_peer.to_guest.send(b"stun-ok".to_vec()).await.unwrap();
    let reply = read_guest_packet(&mut guest, &mut session).await.unwrap();
    let parsed = parse_canonical_ipv4_udp_datagram(&reply).unwrap();
    assert_eq!(parsed.source, stun_dest);
    assert_eq!(&reply[28..], b"stun-ok");

    // 2. Live policy tightening removes UDP opt-in altogether:
    //    `EstablishedFlow::Udp` immediately tears down the remaining STUN flow.
    let policy_replacement = policy_broker.replace_policy(udp_policy(vec![])).await;
    assert_eq!(policy_replacement.refused_flows().len(), 1);
    assert!(broker.is_revoked(44_001, stun_dest));

    // Give the worker event loop a moment to process `closed_rx`.
    resolve_test_host(&mut guest, &mut session).await;

    // Subsequent guest datagram on the revoked STUN flow is refused and never
    // reaches the peer.
    let connects_before = broker.connects.load(Ordering::Acquire);
    write_guest_packet(
        &mut guest,
        &mut session,
        &udp_packet(GUEST_IP, PUBLIC_V4, 44_001, STUN_PORT, b"after-revoke"),
    )
    .await
    .unwrap();
    resolve_test_host(&mut guest, &mut session).await;
    assert_eq!(broker.connects.load(Ordering::Acquire), connects_before);
    assert!(stun_peer.from_guest.try_recv().is_err());
}

#[tokio::test]
async fn hard_max_session_cap_and_idle_timeout_reclaim_slots() {
    let limits = UdpFlowLimits {
        max_flows: 2,
        idle_timeout: Duration::from_millis(200),
        ..UdpFlowLimits::default()
    };
    let (policy_broker, _refusals) =
        build_policy_broker(udp_policy(vec![STUN_PORT]), InterceptSet::default()).await;
    let broker = PolicyBackedUdpBroker::new(policy_broker, limits, true);
    let (mut guest, mut session) = ready_session(Arc::clone(&broker)).await;

    resolve_test_host(&mut guest, &mut session).await;

    // Fill the 2-session cap with two distinct guest ports.
    let r1 = exchange(
        &mut guest,
        &mut session,
        &udp_packet(GUEST_IP, PUBLIC_V4, 45_001, STUN_PORT, b"one"),
    )
    .await;
    assert_eq!(&r1[28..], b"eno");
    let r2 = exchange(
        &mut guest,
        &mut session,
        &udp_packet(GUEST_IP, PUBLIC_V4, 45_002, STUN_PORT, b"two"),
    )
    .await;
    assert_eq!(&r2[28..], b"owt");
    assert_eq!(broker.connects.load(Ordering::Acquire), 2);

    // A third distinct flow while both slots are active is dropped at capacity.
    write_guest_packet(
        &mut guest,
        &mut session,
        &udp_packet(GUEST_IP, PUBLIC_V4, 45_003, STUN_PORT, b"three"),
    )
    .await
    .unwrap();
    resolve_test_host(&mut guest, &mut session).await;
    assert_eq!(broker.connects.load(Ordering::Acquire), 2);

    // Wait past the 200ms idle timeout so idle sessions are reclaimed.
    tokio::time::sleep(Duration::from_millis(260)).await;

    let r3 = exchange(
        &mut guest,
        &mut session,
        &udp_packet(GUEST_IP, PUBLIC_V4, 45_003, STUN_PORT, b"three"),
    )
    .await;
    assert_eq!(&r3[28..], b"eerht");
    assert_eq!(broker.connects.load(Ordering::Acquire), 3);
}

#[tokio::test]
async fn per_flow_rate_limits_throttle_noisy_flow_without_starving_peer_flow() {
    let limits = UdpFlowLimits {
        max_flows: 16,
        idle_timeout: Duration::from_secs(60),
        max_packets_per_sec: 100,
        packet_burst: 100,
        max_bytes_per_sec: 100_000,
        byte_burst: 100_000,
        per_flow_max_packets_per_sec: 1,
        per_flow_packet_burst: 2,
        per_flow_max_bytes_per_sec: 100_000,
        per_flow_byte_burst: 100_000,
    };
    let (policy_broker, _refusals) =
        build_policy_broker(udp_policy(vec![STUN_PORT]), InterceptSet::default()).await;
    let broker = PolicyBackedUdpBroker::new(policy_broker, limits, false);
    let (mut guest, mut session) = ready_session(Arc::clone(&broker)).await;

    resolve_test_host(&mut guest, &mut session).await;

    let dest = SocketAddr::new(IpAddr::V4(PUBLIC_V4), STUN_PORT);
    // Open flow A and flow B.
    write_guest_packet(
        &mut guest,
        &mut session,
        &udp_packet(GUEST_IP, PUBLIC_V4, 46_001, STUN_PORT, b"a1"),
    )
    .await
    .unwrap();
    write_guest_packet(
        &mut guest,
        &mut session,
        &udp_packet(GUEST_IP, PUBLIC_V4, 46_002, STUN_PORT, b"b1"),
    )
    .await
    .unwrap();

    let mut peer_a = tokio::time::timeout(HANG_GUARD, async {
        loop {
            if let Some(peer) = broker.take_peer(46_001, dest) {
                return peer;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("peer A opened");
    let mut peer_b = tokio::time::timeout(HANG_GUARD, async {
        loop {
            if let Some(peer) = broker.take_peer(46_002, dest) {
                return peer;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("peer B opened");

    assert_eq!(peer_a.from_guest.recv().await.unwrap(), b"a1");
    assert_eq!(peer_b.from_guest.recv().await.unwrap(), b"b1");

    // Send 4 more rapid datagrams on flow A (only 1 more fits its burst=2).
    for payload in [b"a2", b"a3", b"a4", b"a5"] {
        write_guest_packet(
            &mut guest,
            &mut session,
            &udp_packet(GUEST_IP, PUBLIC_V4, 46_001, STUN_PORT, payload),
        )
        .await
        .unwrap();
    }
    // Send 1 more datagram on flow B; it still has its own burst token.
    write_guest_packet(
        &mut guest,
        &mut session,
        &udp_packet(GUEST_IP, PUBLIC_V4, 46_002, STUN_PORT, b"b2"),
    )
    .await
    .unwrap();

    assert_eq!(peer_a.from_guest.recv().await.unwrap(), b"a2");
    assert_eq!(peer_b.from_guest.recv().await.unwrap(), b"b2");
    // Synchronize via DNS, then confirm excess flow-A datagrams were dropped.
    resolve_test_host(&mut guest, &mut session).await;
    assert!(peer_a.from_guest.try_recv().is_err());
}

#[tokio::test]
async fn hosted_broker_sends_icmp_admin_prohibited_when_authorize_udp_denies() {
    let broker_addrs = SessionAddresses::HOSTED_BROKER;
    let (policy_broker, _refusals) =
        build_policy_broker(udp_policy(vec![]), InterceptSet::default()).await;
    let broker = PolicyBackedUdpBroker::new(policy_broker, UdpFlowLimits::default(), true);
    let (vm_id, generation) = identity();
    let (host_endpoint, mut guest) = duplex(128 * 1024);
    let host_key = NetworkKey::derive(TOKEN, vm_id, generation).unwrap();
    tokio::spawn(run_network_session_with_ingress(
        host_endpoint,
        host_key,
        (vm_id, generation),
        (SessionLimits::LOCAL, broker_addrs),
        Arc::clone(&broker),
        None,
        || Ok(()),
    ));
    let guest_key = NetworkKey::derive(TOKEN, vm_id, generation).unwrap();
    let mut session = authenticate_guest_endpoint(&mut guest, &guest_key, vm_id, generation)
        .await
        .unwrap();

    let denied_pkt = udp_packet(broker_addrs.guest, PUBLIC_V4, 47_000, STUN_PORT, b"nope");
    write_guest_packet(&mut guest, &mut session, &denied_pkt)
        .await
        .unwrap();
    let icmp_reply = read_guest_packet(&mut guest, &mut session).await.unwrap();
    assert_eq!(icmp_reply[9], 1, "expected IPv4 ICMP protocol");
    assert_eq!(&icmp_reply[12..16], &broker_addrs.worker.octets());
    assert_eq!(&icmp_reply[16..20], &broker_addrs.guest.octets());
    assert_eq!(icmp_reply[20], 3, "expected ICMP Destination Unreachable");
    assert_eq!(icmp_reply[21], 13, "expected ICMP Admin Prohibited");
    assert_eq!(&icmp_reply[28..56], &denied_pkt[..28]);
}

#[tokio::test]
async fn hosted_mtu_udp_runtime_caps_payload_to_1472() {
    let runtime = super::super::udp_runtime::UdpSessionRuntime::new(
        SessionAddresses::STANDARD,
        SessionLimits::HOSTED.mtu(),
        UdpFlowLimits::default(),
    );
    assert_eq!(
        runtime.max_payload(),
        super::super::udp_runtime::MAX_UDP_WORKLOAD_PAYLOAD
    );
    assert_eq!(runtime.max_payload(), 1_472);
}

#[tokio::test]
async fn hosted_broker_rate_limits_synthetic_icmp_refusals() {
    let broker_addrs = SessionAddresses::HOSTED_BROKER;
    let (policy_broker, _refusals) =
        build_policy_broker(udp_policy(vec![]), InterceptSet::default()).await;
    let broker = PolicyBackedUdpBroker::new(policy_broker, UdpFlowLimits::default(), true);
    let mut runtime = super::super::udp_runtime::UdpSessionRuntime::new(
        broker_addrs,
        SessionLimits::LOCAL.mtu(),
        UdpFlowLimits::default(),
    );
    let (outbound_tx, mut outbound_rx) = mpsc::channel(128);
    let drops = WorkerDropTotals::default();

    // Trigger more refused opens than DEFAULT_UDP_ICMP_REFUSAL_BURST (20).
    let attempts =
        usize::try_from(super::super::udp_runtime::DEFAULT_UDP_ICMP_REFUSAL_BURST).unwrap() + 10;
    for i in 0..attempts {
        let pkt = udp_packet(
            broker_addrs.guest,
            PUBLIC_V4,
            48_000 + u16::try_from(i).unwrap(),
            STUN_PORT,
            b"flood",
        );
        runtime.handle_guest_packet(&pkt, &broker, &drops);
        while runtime.has_pending_opens() {
            runtime.drive(&outbound_tx, &broker).await.unwrap();
        }
    }

    let mut icmp_count = 0usize;
    while outbound_rx.try_recv().is_ok() {
        icmp_count += 1;
    }
    assert_eq!(
        icmp_count,
        usize::try_from(super::super::udp_runtime::DEFAULT_UDP_ICMP_REFUSAL_BURST).unwrap(),
        "synthetic ICMP refusal replies must be bounded by the per-Sandbox token bucket"
    );
}

#[tokio::test]
async fn long_lived_udp_flow_is_torn_down_when_periodic_readmission_refuses() {
    let (policy_broker, _refusals) =
        build_policy_broker(udp_policy(vec![STUN_PORT]), InterceptSet::default()).await;
    policy_broker
        .resolve_dns(UDP_TEST_HOST, codewire_egress_broker::DnsRecordFamily::Ipv4)
        .await
        .expect("resolve UDP_TEST_HOST");
    let broker = PolicyBackedUdpBroker::new(policy_broker.clone(), UdpFlowLimits::default(), true);
    let mut runtime = super::super::udp_runtime::UdpSessionRuntime::new(
        SessionAddresses::STANDARD,
        SessionLimits::LOCAL.mtu(),
        UdpFlowLimits::default(),
    )
    .with_readmit_interval(Duration::from_millis(10));
    let (outbound_tx, _outbound_rx) = mpsc::channel(32);
    let drops = WorkerDropTotals::default();

    let pkt = udp_packet(GUEST_IP, PUBLIC_V4, 49_001, STUN_PORT, b"hello");
    runtime.handle_guest_packet(&pkt, &broker, &drops);
    while runtime.has_pending_opens() {
        runtime.drive(&outbound_tx, &broker).await.unwrap();
    }
    assert_eq!(runtime.active_session_count(), 1);

    // Replace policy with open (TCP+DNS only) so periodic re-admission denies.
    policy_broker.replace_policy(CompiledPolicy::open()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    runtime.spawn_due_reauthorizations(&broker);
    while runtime.has_pending_opens() {
        runtime.drive(&outbound_tx, &broker).await.unwrap();
    }
    assert_eq!(
        runtime.active_session_count(),
        0,
        "long-lived UDP flow must be torn down when periodic authorize_udp refuses"
    );
}
