//! A session's /30 is the host side's to choose (#5602): a broker-mode
//! standard guest's session takes [`SessionAddresses::HOSTED_BROKER`], and
//! accepts and answers on that pair alone; every other session keeps
//! [`SessionAddresses::STANDARD`].

use super::*;

/// The guest's end of a ready session on `addresses`, served by `broker`.
async fn ready_session_at<B: EgressBroker>(
    broker: Arc<B>,
    addresses: SessionAddresses,
) -> (DuplexStream, NetworkSession) {
    let (vm_id, generation) = identity();
    let (host_endpoint, mut guest_endpoint) = duplex(128 * 1024);
    let host_key = NetworkKey::derive(TOKEN, vm_id, generation).unwrap();
    tokio::spawn(run_network_session_with_ingress(
        host_endpoint,
        host_key,
        (vm_id, generation),
        (SessionLimits::LOCAL, addresses),
        broker,
        None,
        || Ok(()),
    ));
    let guest_key = NetworkKey::derive(TOKEN, vm_id, generation).unwrap();
    let session = authenticate_guest_endpoint(&mut guest_endpoint, &guest_key, vm_id, generation)
        .await
        .unwrap();
    (guest_endpoint, session)
}

fn query(source: Ipv4Addr, server: Ipv4Addr) -> Vec<u8> {
    udp_packet(source, server, 53_000, 53, &dns_query(TEST_DNS_NAME, &[]))
}

fn answering() -> Arc<RecordingBroker> {
    RecordingBroker::new(|| {
        Ok(BrokerDnsAnswer {
            answer: DnsAnswer::Ipv4(TEST_DNS_ANSWER),
            ttl_seconds: 30,
        })
    })
}

/// Sends each of `ignored`, then `answered`, and returns the first reply.
/// The session handles packets in order, so a reply to any ignored packet
/// would come first.
async fn first_reply(addresses: SessionAddresses, ignored: &[Vec<u8>], answered: &[u8]) -> Vec<u8> {
    let broker = answering();
    let (mut guest, mut session) = ready_session_at(Arc::clone(&broker), addresses).await;
    for packet in ignored {
        write_guest_packet(&mut guest, &mut session, packet)
            .await
            .unwrap();
    }
    let reply = exchange(&mut guest, &mut session, answered).await;
    assert_eq!(
        broker.questions.lock().unwrap().len(),
        1,
        "only the answered query reached the broker"
    );
    reply
}

#[test]
fn the_two_pairs_are_neighbouring_slash_30s_never_the_same() {
    assert_eq!(
        SessionAddresses::STANDARD,
        SessionAddresses {
            worker: Ipv4Addr::new(192, 0, 2, 1),
            guest: Ipv4Addr::new(192, 0, 2, 2),
        }
    );
    let broker = SessionAddresses::HOSTED_BROKER;
    assert_eq!(
        (broker.worker, broker.guest),
        (Ipv4Addr::new(192, 0, 2, 5), Ipv4Addr::new(192, 0, 2, 6))
    );
    assert_ne!(u32::from(broker.guest) >> 2, u32::from(GUEST_IP) >> 2);
}

/// On the broker pair, the session answers its guest at the worker's
/// address, spoofed queries from today's guest address get no reply and never
/// reach the broker, and a lookup from the broker guest to today's resolver
/// receives an immediate ICMP Admin Prohibited refusal without reaching the
/// broker (#8109).
#[tokio::test]
async fn a_broker_mode_session_answers_only_its_own_pair() {
    let broker_addrs = SessionAddresses::HOSTED_BROKER;
    let broker = answering();
    let (mut guest, mut session) = ready_session_at(Arc::clone(&broker), broker_addrs).await;
    let wrong_resolver = query(broker_addrs.guest, WORKER_IP);
    for packet in [
        query(GUEST_IP, broker_addrs.worker),
        query(GUEST_IP, WORKER_IP),
        wrong_resolver.clone(),
    ] {
        write_guest_packet(&mut guest, &mut session, &packet)
            .await
            .unwrap();
    }
    let icmp_reply = read_guest_packet(&mut guest, &mut session).await.unwrap();
    assert_eq!(icmp_reply[9], 1, "expected IPv4 ICMP protocol");
    assert_eq!(&icmp_reply[12..16], &broker_addrs.worker.octets());
    assert_eq!(&icmp_reply[16..20], &broker_addrs.guest.octets());
    assert_eq!(icmp_reply[20], 3, "expected ICMP Destination Unreachable");
    assert_eq!(icmp_reply[21], 13, "expected ICMP Admin Prohibited");
    assert_eq!(&icmp_reply[28..56], &wrong_resolver[..28]);

    let answered = query(broker_addrs.guest, broker_addrs.worker);
    let reply = exchange(&mut guest, &mut session, &answered).await;
    assert_eq!(&reply[12..16], &broker_addrs.worker.octets());
    assert_eq!(&reply[16..20], &broker_addrs.guest.octets());
    assert!(reply.ends_with(&TEST_DNS_ANSWER.octets()));
    assert_eq!(
        broker.questions.lock().unwrap().len(),
        1,
        "only the answered query reached the broker"
    );
}

/// Every other session, `cw-egress`'s hosted one's among them
/// (`run_hosted_network_session` names [`SessionAddresses::STANDARD`]),
/// keeps today's pair: the broker pair gets no answer there.
#[tokio::test]
async fn a_standard_session_keeps_todays_pair() {
    let broker = SessionAddresses::HOSTED_BROKER;
    let reply = first_reply(
        SessionAddresses::STANDARD,
        &[
            query(broker.guest, broker.worker),
            query(broker.guest, WORKER_IP),
        ],
        &query(GUEST_IP, WORKER_IP),
    )
    .await;
    assert_eq!(&reply[12..16], &WORKER_IP.octets());
    assert_eq!(&reply[16..20], &GUEST_IP.octets());
}

struct BrokerWithUdpAndDrops {
    refused_udp: Mutex<Vec<SocketAddr>>,
    slow_dns: AtomicUsize,
    release_dns: Semaphore,
    slow_tcp: AtomicUsize,
    release_tcp: Semaphore,
}

impl BrokerWithUdpAndDrops {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            refused_udp: Mutex::new(Vec::new()),
            slow_dns: AtomicUsize::new(0),
            release_dns: Semaphore::new(0),
            slow_tcp: AtomicUsize::new(0),
            release_tcp: Semaphore::new(0),
        })
    }
}

#[async_trait]
impl EgressBroker for BrokerWithUdpAndDrops {
    async fn authorize_tcp(&self, _flow: TcpFlow) -> io::Result<()> {
        self.slow_tcp.fetch_add(1, Ordering::AcqRel);
        self.release_tcp.acquire().await.unwrap().forget();
        Err(denied())
    }

    async fn connect_tcp(&self, _flow: TcpFlow) -> io::Result<BoxedBrokerStream> {
        Err(denied())
    }

    async fn resolve_dns(&self, question: &DnsQuestion) -> io::Result<BrokerDnsAnswer> {
        if question.name == SLOW_DNS_NAME {
            self.slow_dns.fetch_add(1, Ordering::AcqRel);
            self.release_dns.acquire().await.unwrap().forget();
        }
        Ok(BrokerDnsAnswer {
            answer: DnsAnswer::Ipv4(TEST_DNS_ANSWER),
            ttl_seconds: 30,
        })
    }

    async fn refuse_udp(&self, destination: SocketAddr) -> io::Result<()> {
        self.refused_udp.lock().unwrap().push(destination);
        Ok(())
    }
}

async fn ready_session_with_drops<B: EgressBroker>(
    broker: Arc<B>,
    addresses: SessionAddresses,
    drops: Arc<WorkerDropTotals>,
) -> (DuplexStream, NetworkSession) {
    let (vm_id, generation) = identity();
    let (host_endpoint, mut guest_endpoint) = duplex(128 * 1024);
    let host_key = NetworkKey::derive(TOKEN, vm_id, generation).unwrap();
    tokio::spawn(run_network_session_with_drops(
        host_endpoint,
        host_key,
        (vm_id, generation),
        (SessionLimits::LOCAL, addresses),
        broker,
        None,
        None,
        drops,
        || Ok(()),
    ));
    let guest_key = NetworkKey::derive(TOKEN, vm_id, generation).unwrap();
    let session = authenticate_guest_endpoint(&mut guest_endpoint, &guest_key, vm_id, generation)
        .await
        .unwrap();
    (guest_endpoint, session)
}

fn tcp_syn_from(source: Ipv4Addr, source_port: u16, destination: SocketAddrV4) -> Vec<u8> {
    let mut tcp = vec![0_u8; 20];
    tcp[..2].copy_from_slice(&source_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&destination.port().to_be_bytes());
    tcp[4..8].copy_from_slice(&1_u32.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = 0x02;
    tcp[14..16].copy_from_slice(&64_240_u16.to_be_bytes());
    let checksum = transport_checksum(source, *destination.ip(), 6, &tcp);
    tcp[16..18].copy_from_slice(&checksum.to_be_bytes());
    ipv4_packet(source, *destination.ip(), 6, &tcp)
}

#[tokio::test]
async fn hosted_broker_reports_raw_guest_udp_and_counts_spoofed_sources() {
    let addresses = SessionAddresses::HOSTED_BROKER;
    let broker = BrokerWithUdpAndDrops::new();
    let drops = WorkerDropTotals::new();
    let (mut guest, mut session) =
        ready_session_with_drops(Arc::clone(&broker), addresses, Arc::clone(&drops)).await;

    let spoofed_dns = query(GUEST_IP, addresses.worker);
    let spoofed_tcp = tcp_syn_from(
        GUEST_IP,
        40_001,
        SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 443),
    );
    let spoofed_udp = udp_packet(
        GUEST_IP,
        Ipv4Addr::new(198, 51, 100, 11),
        41_000,
        3478,
        b"spoof",
    );
    let guest_udp_dest = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 12), 3478);
    let guest_udp = udp_packet(
        addresses.guest,
        *guest_udp_dest.ip(),
        41_001,
        guest_udp_dest.port(),
        b"raw",
    );

    for packet in [&spoofed_dns, &spoofed_tcp, &spoofed_udp, &guest_udp] {
        write_guest_packet(&mut guest, &mut session, packet)
            .await
            .unwrap();
    }
    // On HOSTED_BROKER, refused guest UDP receives an immediate ICMP
    // Destination Unreachable / Communication Administratively Prohibited
    // (Type 3, Code 13) from the worker so the guest DNS self-check fails
    // closed in <1ms instead of waiting out the 500ms probe timeout (#8109).
    // Spoofed packets receive no reply.
    let icmp_reply = read_guest_packet(&mut guest, &mut session).await.unwrap();
    assert_eq!(icmp_reply[9], 1, "expected IPv4 ICMP protocol");
    assert_eq!(&icmp_reply[12..16], &addresses.worker.octets());
    assert_eq!(&icmp_reply[16..20], &addresses.guest.octets());
    assert_eq!(icmp_reply[20], 3, "expected ICMP Destination Unreachable");
    assert_eq!(icmp_reply[21], 13, "expected ICMP Admin Prohibited");
    assert_eq!(&icmp_reply[28..56], &guest_udp[..28]);

    let sync_reply = exchange(
        &mut guest,
        &mut session,
        &query(addresses.guest, addresses.worker),
    )
    .await;
    assert!(sync_reply.ends_with(&TEST_DNS_ANSWER.octets()));

    tokio::time::timeout(HANG_GUARD, async {
        while broker.refused_udp.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("raw guest UDP on HOSTED_BROKER reached refuse_udp");

    assert_eq!(
        *broker.refused_udp.lock().unwrap(),
        vec![SocketAddr::V4(guest_udp_dest)]
    );
    assert_eq!(
        drops.totals(),
        vec![
            WorkerDropTotal {
                reason: WorkerDropReason::SpoofedSource,
                transport: RefusalTransport::Dns,
                count: 1,
            },
            WorkerDropTotal {
                reason: WorkerDropReason::SpoofedSource,
                transport: RefusalTransport::Tcp,
                count: 1,
            },
            WorkerDropTotal {
                reason: WorkerDropReason::SpoofedSource,
                transport: RefusalTransport::Udp,
                count: 1,
            },
        ]
    );
}

#[tokio::test]
async fn in_flight_dns_and_tcp_dial_limits_are_counted_as_worker_drops() {
    let addresses = SessionAddresses::HOSTED_BROKER;
    let broker = BrokerWithUdpAndDrops::new();
    let drops = WorkerDropTotals::new();
    let (mut guest, mut session) =
        ready_session_with_drops(Arc::clone(&broker), addresses, Arc::clone(&drops)).await;

    let slow_dns = udp_packet(
        addresses.guest,
        addresses.worker,
        53_100,
        53,
        &dns_query(SLOW_DNS_NAME, &[]),
    );
    for _ in 0..MAX_DNS_IN_FLIGHT {
        write_guest_packet(&mut guest, &mut session, &slow_dns)
            .await
            .unwrap();
    }
    tokio::time::timeout(HANG_GUARD, async {
        while broker.slow_dns.load(Ordering::Acquire) < MAX_DNS_IN_FLIGHT {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("32 slow DNS lookups in flight");

    let target = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443);
    for index in 0..MAX_TCP_DIALS_IN_FLIGHT {
        let syn = tcp_syn_from(addresses.guest, 42_000 + index as u16, target);
        write_guest_packet(&mut guest, &mut session, &syn)
            .await
            .unwrap();
    }
    tokio::time::timeout(HANG_GUARD, async {
        while broker.slow_tcp.load(Ordering::Acquire) < MAX_TCP_DIALS_IN_FLIGHT {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("64 slow TCP dials in flight");

    // Retransmitting an in-flight SYN is not counted as a dial-limit drop.
    write_guest_packet(
        &mut guest,
        &mut session,
        &tcp_syn_from(addresses.guest, 42_000, target),
    )
    .await
    .unwrap();
    // Three distinct SYNs past MAX_TCP_DIALS_IN_FLIGHT are counted.
    for extra in 0..3_u16 {
        write_guest_packet(
            &mut guest,
            &mut session,
            &tcp_syn_from(addresses.guest, 43_000 + extra, target),
        )
        .await
        .unwrap();
    }
    // Two DNS queries past MAX_DNS_IN_FLIGHT receive immediate SERVFAIL and are counted.
    for _ in 0..2 {
        let reply = exchange(
            &mut guest,
            &mut session,
            &query(addresses.guest, addresses.worker),
        )
        .await;
        assert_eq!(reply[28 + 3] & 0x0f, 2);
    }

    assert_eq!(
        drops.totals(),
        vec![
            WorkerDropTotal {
                reason: WorkerDropReason::DnsLimit,
                transport: RefusalTransport::Dns,
                count: 2,
            },
            WorkerDropTotal {
                reason: WorkerDropReason::DialLimit,
                transport: RefusalTransport::Tcp,
                count: 3,
            },
        ]
    );
}
