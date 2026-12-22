use std::net::{IpAddr, Ipv4Addr};

use codewire_egress_policy::typed::{AllowRule, AllowTarget, TypedPolicy};

use super::*;

fn policy(target: &str) -> CompiledPolicy {
    TypedPolicy::new([AllowRule::new(AllowTarget::parse(target).unwrap(), [443]).unwrap()])
        .unwrap()
        .compile()
}

fn addresses() -> HostAddressSet {
    HostAddressSet::new([IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))], []).unwrap()
}

#[tokio::test]
async fn frames_round_trip_and_a_wrong_digest_or_unknown_frame_is_refused() {
    let work = policy("github.com");
    let frame = encode_policy_frame(&work).unwrap();
    match read_control_frame(&mut frame.as_slice()).await.unwrap() {
        ControlFrame::ReplacePolicy(read) => assert_eq!(read.digest(), work.digest()),
        other => panic!("not a replacement: {other:?}"),
    }
    let host = encode_frame(&addresses());
    assert!(matches!(
        read_control_frame(&mut host.as_slice()).await.unwrap(),
        ControlFrame::HostAddresses(set) if set == addresses()
    ));
    let ack = encode_policy_ack(work.digest());
    assert_eq!(
        read_policy_ack(&mut ack.as_slice()).await.unwrap(),
        work.digest()
    );
    let flush = encode_refusal_flush_frame();
    assert!(matches!(
        read_control_frame(&mut flush.as_slice()).await.unwrap(),
        ControlFrame::FlushRefusals
    ));
    let flush_ack = encode_refusal_flush_ack();
    assert!(matches!(
        read_broker_frame(&mut flush_ack.as_slice()).await.unwrap(),
        BrokerFrame::RefusalFlushAck
    ));
    assert!(read_policy_ack(&mut flush_ack.as_slice()).await.is_err());
    let mut bad_flush = flush;
    bad_flush[4] = 2;
    assert!(read_control_frame(&mut bad_flush.as_slice()).await.is_err());
    let mut bad_flush_ack = flush_ack;
    bad_flush_ack[4] = 2;
    assert!(
        read_broker_frame(&mut bad_flush_ack.as_slice())
            .await
            .is_err()
    );

    let mut wrong_digest = frame.clone();
    wrong_digest[5] ^= 1;
    assert!(
        read_control_frame(&mut wrong_digest.as_slice())
            .await
            .is_err()
    );
    let mut unknown = frame.clone();
    unknown[..4].copy_from_slice(b"CWXX");
    assert!(read_control_frame(&mut unknown.as_slice()).await.is_err());
    let mut version = frame.clone();
    version[4] = 2;
    assert!(read_control_frame(&mut version.as_slice()).await.is_err());
    let truncated = &frame[..frame.len() - 1];
    assert!(read_control_frame(&mut &truncated[..]).await.is_err());
    let mut oversized = frame[..5 + 32].to_vec();
    oversized.extend_from_slice(&u32::MAX.to_be_bytes());
    assert!(read_control_frame(&mut oversized.as_slice()).await.is_err());
}

#[tokio::test]
async fn interception_frames_round_trip_and_bad_ones_are_refused() {
    use codewire_egress_policy::intercept::{InterceptBinding, InterceptSet, InterceptSuffix};
    let set = InterceptSet::with_suffixes(
        [
            InterceptBinding::new("api.anthropic.com", 443).unwrap(),
            InterceptBinding::new("github.com", 443).unwrap(),
        ],
        [InterceptSuffix::new("chatgpt.com", 443).unwrap()],
    )
    .unwrap();
    let frame = encode_intercept_frame(&set).unwrap();
    assert!(matches!(
        read_control_frame(&mut frame.as_slice()).await.unwrap(),
        ControlFrame::ReplaceIntercepts(read) if read == set
    ));
    let exact = InterceptSet::new([InterceptBinding::new("github.com", 443).unwrap()]).unwrap();
    let exact_frame = encode_intercept_frame(&exact).unwrap();
    assert!(matches!(
        read_control_frame(&mut exact_frame.as_slice()).await.unwrap(),
        ControlFrame::ReplaceIntercepts(read) if read == exact && read.suffixes().is_empty()
    ));
    let empty = encode_intercept_frame(&InterceptSet::default()).unwrap();
    assert!(matches!(
        read_control_frame(&mut empty.as_slice()).await.unwrap(),
        ControlFrame::ReplaceIntercepts(read) if read.is_empty()
    ));

    // Version 1 had no suffixes; the runner and broker are one build.
    for other in [1, 3] {
        let mut version = frame.clone();
        version[4] = other;
        assert!(read_control_frame(&mut version.as_slice()).await.is_err());
    }
    let mut too_many = frame[..5].to_vec();
    too_many.push(33);
    assert!(read_control_frame(&mut too_many.as_slice()).await.is_err());
    let mut too_many_suffixes = exact_frame[..exact_frame.len() - 1].to_vec();
    too_many_suffixes.push(9);
    assert!(
        read_control_frame(&mut too_many_suffixes.as_slice())
            .await
            .is_err()
    );
    let truncated = &frame[..frame.len() - 1];
    assert!(read_control_frame(&mut &truncated[..]).await.is_err());
    // A name the binding would canonicalize differently was not sent by us.
    let mut upper = frame.clone();
    upper[7] = b'A';
    assert!(read_control_frame(&mut upper.as_slice()).await.is_err());
    let mut upper_suffix = frame.clone();
    let at = upper_suffix.len() - 2 - "chatgpt.com".len();
    upper_suffix[at] = b'C';
    assert!(
        read_control_frame(&mut upper_suffix.as_slice())
            .await
            .is_err()
    );
    // A repeated binding is refused, not silently collapsed.
    let binding = &exact_frame[6..exact_frame.len() - 1];
    let mut repeated = exact_frame[..5].to_vec();
    repeated.push(2);
    repeated.extend_from_slice(binding);
    repeated.extend_from_slice(binding);
    repeated.push(0);
    assert!(read_control_frame(&mut repeated.as_slice()).await.is_err());
    // A protected name cannot be bound, nor a one-label suffix.
    let mut protected = frame[..5].to_vec();
    protected.push(1);
    protected.push(9);
    protected.extend_from_slice(b"localhost");
    protected.extend_from_slice(&443_u16.to_be_bytes());
    protected.push(0);
    assert!(read_control_frame(&mut protected.as_slice()).await.is_err());
    let mut top_level = frame[..5].to_vec();
    top_level.push(0);
    top_level.push(1);
    top_level.push(3);
    top_level.extend_from_slice(b"com");
    top_level.extend_from_slice(&443_u16.to_be_bytes());
    assert!(read_control_frame(&mut top_level.as_slice()).await.is_err());
}

#[tokio::test]
async fn the_runner_waits_for_each_acknowledgement_and_carries_host_addresses() {
    let (runner, mut broker) = tokio::io::duplex(1 << 20);
    let (address_updates, address_receiver) = mpsc::channel(4);
    let (replace, replacements) = mpsc::channel(4);
    let served = tokio::spawn(serve_runner_control(
        runner,
        address_receiver,
        replacements,
        POLICY_ACK_TIMEOUT,
        Arc::new(RunnerRefusalLog::new(0)),
    ));

    address_updates.send(addresses()).await.unwrap();
    assert!(matches!(
        read_control_frame(&mut broker).await.unwrap(),
        ControlFrame::HostAddresses(_)
    ));
    let work = policy("github.com");
    let (reply, acknowledged) = oneshot::channel();
    replace
        .send(RunnerControlRequest::ReplacePolicy(
            PolicyReplacementRequest {
                policy: work.clone(),
                reply,
            },
        ))
        .await
        .unwrap();
    let ControlFrame::ReplacePolicy(read) = read_control_frame(&mut broker).await.unwrap() else {
        panic!("not a replacement");
    };
    broker
        .write_all(&encode_policy_ack(read.digest()))
        .await
        .unwrap();
    assert_eq!(acknowledged.await.unwrap(), work.digest());

    // An acknowledgement of another policy ends the channel, and its
    // caller hears nothing.
    let (reply, unanswered) = oneshot::channel();
    replace
        .send(RunnerControlRequest::ReplacePolicy(
            PolicyReplacementRequest {
                policy: policy("pypi.org"),
                reply,
            },
        ))
        .await
        .unwrap();
    read_control_frame(&mut broker).await.unwrap();
    broker
        .write_all(&encode_policy_ack(work.digest()))
        .await
        .unwrap();
    assert!(served.await.unwrap().is_err());
    assert!(unanswered.await.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_late_acknowledgement_ends_the_channel() {
    let (runner, mut broker) = tokio::io::duplex(1 << 20);
    let (_address_updates, address_receiver) = mpsc::channel(1);
    let (replace, replacements) = mpsc::channel(1);
    let served = tokio::spawn(serve_runner_control(
        runner,
        address_receiver,
        replacements,
        POLICY_ACK_TIMEOUT,
        Arc::new(RunnerRefusalLog::new(0)),
    ));
    let (reply, unanswered) = oneshot::channel();
    replace
        .send(RunnerControlRequest::ReplacePolicy(
            PolicyReplacementRequest {
                policy: policy("github.com"),
                reply,
            },
        ))
        .await
        .unwrap();
    read_control_frame(&mut broker).await.unwrap();
    assert_eq!(
        served.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(unanswered.await.is_err());
}

#[tokio::test]
async fn the_channel_closes_when_the_host_address_monitor_stops() {
    let (runner, mut broker) = tokio::io::duplex(64);
    let (address_updates, address_receiver) = mpsc::channel(1);
    let (_replace, replacements) = mpsc::channel(1);
    let served = tokio::spawn(serve_runner_control(
        runner,
        address_receiver,
        replacements,
        POLICY_ACK_TIMEOUT,
        Arc::new(RunnerRefusalLog::new(0)),
    ));
    drop(address_updates);
    served.await.unwrap().unwrap();
    let mut byte = [0_u8; 1];
    assert_eq!(broker.read(&mut byte).await.unwrap(), 0);
}

#[tokio::test]
async fn a_refusal_report_is_filed_in_the_runners_own_log() {
    use codewire_egress_broker::refusals::{RefusalBatch, RefusedRow};
    use codewire_egress_policy::lease::RefusalReason;
    use codewire_egress_policy::record::{Destination, Transport};

    let (runner, mut broker) = tokio::io::duplex(1 << 20);
    let (_address_updates, address_receiver) = mpsc::channel(1);
    let (_replace, replacements) = mpsc::channel(1);
    let log = Arc::new(RunnerRefusalLog::new(0));
    let served = tokio::spawn(serve_runner_control(
        runner,
        address_receiver,
        replacements,
        POLICY_ACK_TIMEOUT,
        Arc::clone(&log),
    ));
    let report = RefusalBatch {
        rows: vec![RefusedRow {
            destination: Destination::checked_name("example.com"),
            address: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            transport: Transport::Tcp { port: 8080 },
            reason: RefusalReason::PortNotAllowed,
            policy_digest: policy("github.com").digest(),
            count: 6,
        }],
        dropped: 0,
    };
    broker
        .write_all(&encode_refusal_frame(&report).unwrap())
        .await
        .unwrap();
    let filed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let snapshot = log.snapshot();
            if !snapshot.records.is_empty() {
                return snapshot;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(filed.records.len(), 1);
    assert_eq!(filed.records[0].count, 6);

    // A malformed report ends the channel; the runner carries on.
    let mut malformed = encode_refusal_frame(&report).unwrap();
    let count_at = malformed.len() - 8;
    malformed[count_at..].copy_from_slice(&0_u64.to_be_bytes());
    broker.write_all(&malformed).await.unwrap();
    assert_eq!(
        served.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(log.snapshot().records[0].count, 6);
}

#[tokio::test]
async fn an_acknowledgement_nobody_asked_for_ends_the_channel() {
    let (runner, mut broker) = tokio::io::duplex(1 << 20);
    let (_address_updates, address_receiver) = mpsc::channel(1);
    let (replace, replacements) = mpsc::channel(1);
    let served = tokio::spawn(serve_runner_control(
        runner,
        address_receiver,
        replacements,
        POLICY_ACK_TIMEOUT,
        Arc::new(RunnerRefusalLog::new(0)),
    ));
    let work = policy("github.com");
    for _ in 0..2 {
        broker
            .write_all(&encode_policy_ack(work.digest()))
            .await
            .unwrap();
    }
    let (reply, unanswered) = oneshot::channel();
    // The channel may already have ended on the second acknowledgement.
    let _ = replace
        .send(RunnerControlRequest::ReplacePolicy(
            PolicyReplacementRequest {
                policy: work,
                reply,
            },
        ))
        .await;
    assert!(served.await.unwrap().is_err());
    assert!(unanswered.await.is_err());
}

#[tokio::test(start_paused = true)]
async fn an_unsolicited_or_late_flush_acknowledgement_ends_the_channel() {
    let (runner, mut broker) = tokio::io::duplex(1 << 20);
    let (_address_updates, address_receiver) = mpsc::channel(1);
    let (requests, request_receiver) = mpsc::channel(4);
    let served = tokio::spawn(serve_runner_control(
        runner,
        address_receiver,
        request_receiver,
        POLICY_ACK_TIMEOUT,
        Arc::new(RunnerRefusalLog::new(0)),
    ));
    broker.write_all(&encode_refusal_flush_ack()).await.unwrap();
    assert_eq!(
        served.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    drop(requests);

    let (runner, mut broker) = tokio::io::duplex(1 << 20);
    let (_address_updates, address_receiver) = mpsc::channel(1);
    let (requests, request_receiver) = mpsc::channel(4);
    let served = tokio::spawn(serve_runner_control(
        runner,
        address_receiver,
        request_receiver,
        POLICY_ACK_TIMEOUT,
        Arc::new(RunnerRefusalLog::new(0)),
    ));
    let (reply, unanswered) = oneshot::channel();
    requests
        .send(RunnerControlRequest::FlushRefusals(reply))
        .await
        .unwrap();
    assert!(matches!(
        read_control_frame(&mut broker).await.unwrap(),
        ControlFrame::FlushRefusals
    ));
    assert_eq!(
        served.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(unanswered.await.is_err());
}

mod end_to_end {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use codewire_egress_broker::refusals::RefusalFold;
    use codewire_egress_broker::{
        BrokerAdapterFailure, BrokerClock, DnsRecordFamily, DnsResolver, DnsResolverOutcome,
        DnsResolverRequest, PolicyEgressBroker, TcpConnector,
    };
    use codewire_egress_policy::lease::{DnsAddress, DnsResolution, LeaseInstant, RefusalReason};
    use codewire_egress_policy::record::{Destination, Transport};
    use codewire_egress_policy::{BuiltinPolicy, CompiledPolicy, RouteClass};
    use tokio::sync::{mpsc, oneshot};

    use super::*;

    const EXAMPLE_COM_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    const METADATA_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

    struct FixedResolver;

    #[async_trait]
    impl DnsResolver for FixedResolver {
        async fn resolve(
            &self,
            _request: DnsResolverRequest,
        ) -> Result<DnsResolverOutcome, BrokerAdapterFailure> {
            Ok(DnsResolverOutcome::Positive(
                DnsResolution::new(vec![], vec![DnsAddress::new(EXAMPLE_COM_IP, 60).unwrap()])
                    .unwrap(),
            ))
        }
    }

    struct UnusedConnector;

    #[async_trait]
    impl TcpConnector for UnusedConnector {
        type Stream = std::net::TcpStream;

        async fn connect(
            &self,
            _destination: SocketAddr,
        ) -> Result<Self::Stream, BrokerAdapterFailure> {
            Err(BrokerAdapterFailure::Unavailable)
        }
    }

    struct FixedClock;

    impl BrokerClock for FixedClock {
        fn now(&self) -> LeaseInstant {
            LeaseInstant::from_millis(1_000)
        }
    }

    async fn flush(requests: &mpsc::Sender<RunnerControlRequest>) {
        let (reply, flushed) = oneshot::channel();
        requests
            .send(RunnerControlRequest::FlushRefusals(reply))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), flushed)
            .await
            .expect("refusal flush timed out")
            .unwrap();
    }

    async fn replace(
        requests: &mpsc::Sender<RunnerControlRequest>,
        log: &RunnerRefusalLog,
        policy: CompiledPolicy,
        name: &str,
        revision: u64,
    ) {
        log.label(policy.digest(), name.to_owned(), revision);
        let expected = policy.digest();
        let (reply, acknowledged) = oneshot::channel();
        requests
            .send(RunnerControlRequest::ReplacePolicy(
                PolicyReplacementRequest { policy, reply },
            ))
            .await
            .unwrap();
        let enforced = tokio::time::timeout(Duration::from_secs(2), acknowledged)
            .await
            .expect("policy replacement timed out")
            .unwrap();
        assert_eq!(enforced, expected);
    }

    /// Reproduces #6205 symptom 1 over real UnixStream sockets: after an initial
    /// DNS refusal triggers the reporter's 1 s cooldown, immediate TCP refusals
    /// are flushed and visible at once when the log is read.
    #[tokio::test]
    async fn tcp_refusals_during_cooldown_are_logged_immediately_on_flush() {
        let initial = policy("example.com");
        let fold = Arc::new(RefusalFold::new());
        let broker = Arc::new(
            PolicyEgressBroker::new(
                initial.clone(),
                RouteClass::General,
                Arc::new(FixedResolver),
                Arc::new(UnusedConnector),
                Arc::new(FixedClock),
            )
            .with_refusal_fold(Arc::clone(&fold)),
        );
        let (runner_stream, broker_stream) = tokio::net::UnixStream::pair().unwrap();
        let (_address_updates, addresses) = mpsc::channel(1);
        let (requests, request_receiver) = mpsc::channel(8);
        let log = Arc::new(RunnerRefusalLog::new(1_000));
        log.label(initial.digest(), "walk-log".to_owned(), 1);

        let broker_task = tokio::spawn({
            let broker = Arc::clone(&broker);
            let fold = Arc::clone(&fold);
            async move {
                let (reader, writer) = broker_stream.into_split();
                crate::broker::serve_control_io(reader, writer, &*broker, Some(fold)).await;
            }
        });
        let runner_task = tokio::spawn(serve_runner_control(
            runner_stream,
            addresses,
            request_receiver,
            POLICY_ACK_TIMEOUT,
            Arc::clone(&log),
        ));

        // First refusal pushes immediately and starts the 1 s background pace.
        assert!(
            broker
                .resolve_dns("example.org", DnsRecordFamily::Ipv4)
                .await
                .is_err()
        );
        // Resolve example.com so TCP refusals attribute to its name, then refuse
        // port 8080 six times and the metadata address once right away.
        assert!(
            broker
                .resolve_dns("example.com", DnsRecordFamily::Ipv4)
                .await
                .is_ok()
        );
        for _ in 0..6 {
            assert!(
                broker
                    .authorize_tcp(SocketAddr::new(EXAMPLE_COM_IP, 8080))
                    .await
                    .is_err()
            );
        }
        assert!(
            broker
                .authorize_tcp(SocketAddr::new(METADATA_IP, 80))
                .await
                .is_err()
        );

        let started = tokio::time::Instant::now();
        flush(&requests).await;
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "flush must not wait for the 1 s background report interval"
        );

        let snapshot = log.snapshot();
        assert_eq!(snapshot.dropped, 0);
        assert_eq!(snapshot.refused, 8);
        assert_eq!(snapshot.records.len(), 3);
        let find = |destination: Destination, transport: Transport| {
            snapshot
                .records
                .iter()
                .find(|row| row.destination == destination && row.transport == transport)
                .cloned()
                .unwrap_or_else(|| panic!("missing row for {destination:?} {transport:?}"))
        };
        let dns = find(Destination::Name("example.org".to_owned()), Transport::Dns);
        assert_eq!(dns.count, 1);
        assert_eq!(
            dns.outcome,
            LoggedRefusal::Network(RefusalReason::NameNotAllowed)
        );

        let port = find(
            Destination::Name("example.com".to_owned()),
            Transport::Tcp { port: 8080 },
        );
        assert_eq!(port.count, 6);
        assert_eq!(
            port.outcome,
            LoggedRefusal::Network(RefusalReason::PortNotAllowed)
        );
        assert_eq!(
            (port.policy.name.as_str(), port.policy.revision),
            ("walk-log", 1)
        );

        let protected = find(
            Destination::Address(METADATA_IP),
            Transport::Tcp { port: 80 },
        );
        assert_eq!(protected.count, 1);
        assert_eq!(
            protected.outcome,
            LoggedRefusal::Network(RefusalReason::ProtectedAddress)
        );

        broker_task.abort();
        runner_task.abort();
    }

    /// Reproduces #6205 symptoms 2 and 3 over a tight 4 KiB stream (smaller
    /// than macOS's 8 KiB AF_UNIX buffer): 1,100 distinct refused lookups keep
    /// 1,000 rows with an exact drop count, and post-update refusals under
    /// `locked` and `web` appear at the top immediately with their new labels.
    #[tokio::test]
    async fn overflow_keeps_1000_rows_with_drop_count_and_post_update_refusals_appear_immediately()
    {
        let initial = policy("example.com");
        let fold = Arc::new(RefusalFold::new());
        let broker = Arc::new(
            PolicyEgressBroker::new(
                initial.clone(),
                RouteClass::General,
                Arc::new(FixedResolver),
                Arc::new(UnusedConnector),
                Arc::new(FixedClock),
            )
            .with_refusal_fold(Arc::clone(&fold)),
        );
        // 4 KiB duplex exercises multi-chunk writes for a 1,000-row (~73 KiB) frame.
        let (runner_stream, broker_stream) = tokio::io::duplex(4 * 1024);
        let (_address_updates, addresses) = mpsc::channel(1);
        let (requests, request_receiver) = mpsc::channel(8);
        let log = Arc::new(RunnerRefusalLog::new(1_000));
        log.label(initial.digest(), "walk-log".to_owned(), 1);

        let broker_task = tokio::spawn({
            let broker = Arc::clone(&broker);
            let fold = Arc::clone(&fold);
            async move {
                let (reader, writer) = tokio::io::split(broker_stream);
                crate::broker::serve_control_io(reader, writer, &*broker, Some(fold)).await;
            }
        });
        let runner_task = tokio::spawn(serve_runner_control(
            runner_stream,
            addresses,
            request_receiver,
            POLICY_ACK_TIMEOUT,
            Arc::clone(&log),
        ));

        for index in 0..1_100_u64 {
            assert!(
                broker
                    .resolve_dns(
                        &format!("n{index}.walk-overflow.example"),
                        DnsRecordFamily::Ipv4,
                    )
                    .await
                    .is_err()
            );
        }
        flush(&requests).await;
        let overflow = log.snapshot();
        assert_eq!(overflow.records.len(), 1_000);
        assert_eq!(overflow.dropped, 100);
        assert_eq!(
            overflow.records[0].destination,
            Destination::Name("n1099.walk-overflow.example".to_owned())
        );

        // Policy update to `locked`: a lookup of example.com is refused and
        // surfaces immediately at the top with the `locked` label.
        replace(&requests, &log, CompiledPolicy::locked(), "locked", 0).await;
        assert!(
            broker
                .resolve_dns("example.com", DnsRecordFamily::Ipv4)
                .await
                .is_err()
        );
        flush(&requests).await;
        let under_locked = log.snapshot();
        assert_eq!(under_locked.records.len(), 1_000);
        assert_eq!(under_locked.dropped, 101);
        assert_eq!(
            under_locked.records[0].destination,
            Destination::Name("example.com".to_owned())
        );
        assert_eq!(under_locked.records[0].transport, Transport::Dns);
        assert_eq!(
            under_locked.records[0].outcome,
            LoggedRefusal::Network(RefusalReason::NameNotAllowed)
        );
        assert_eq!(
            (
                under_locked.records[0].policy.name.as_str(),
                under_locked.records[0].policy.revision,
            ),
            ("locked", 0)
        );

        // Policy update to `web`: first record one more refusal under `locked`
        // without flushing, then replace the policy and verify the pre-update
        // refusal was flushed ahead of the policy acknowledgement.
        assert!(
            broker
                .resolve_dns("pre-update.example.com", DnsRecordFamily::Ipv4)
                .await
                .is_err()
        );
        replace(&requests, &log, BuiltinPolicy::Web.compile(), "web", 0).await;
        let pre_update = log.snapshot();
        assert_eq!(
            pre_update.records[0].destination,
            Destination::Name("pre-update.example.com".to_owned())
        );
        assert_eq!(
            (
                pre_update.records[0].policy.name.as_str(),
                pre_update.records[0].policy.revision,
            ),
            ("locked", 0)
        );
        assert!(
            broker
                .resolve_dns("example.com", DnsRecordFamily::Ipv4)
                .await
                .is_ok()
        );
        assert!(
            broker
                .authorize_tcp(SocketAddr::new(EXAMPLE_COM_IP, 8443))
                .await
                .is_err()
        );
        flush(&requests).await;
        let under_web = log.snapshot();
        assert_eq!(under_web.records.len(), 1_000);
        assert_eq!(under_web.dropped, 103);
        assert_eq!(
            under_web.records[0].destination,
            Destination::Name("example.com".to_owned())
        );
        assert_eq!(
            under_web.records[0].transport,
            Transport::Tcp { port: 8443 }
        );
        assert_eq!(
            under_web.records[0].outcome,
            LoggedRefusal::Network(RefusalReason::PortNotAllowed)
        );
        assert_eq!(
            (
                under_web.records[0].policy.name.as_str(),
                under_web.records[0].policy.revision,
            ),
            ("web", 0)
        );

        broker_task.abort();
        runner_task.abort();
    }

    #[tokio::test]
    async fn policy_frame_round_trip_accepts_platform_peers() {
        let peer: std::net::SocketAddrV4 = "10.0.0.10:8092".parse().unwrap();
        let policy = CompiledPolicy::open().with_platform_peer(peer).unwrap();
        let frame = encode_policy_frame(&policy).unwrap();
        let decoded = read_control_frame(&mut frame.as_slice()).await.unwrap();
        match decoded {
            ControlFrame::ReplacePolicy(loaded) => {
                assert_eq!(loaded.digest(), policy.digest());
                assert_eq!(loaded.platform_peers(), &[peer]);
            }
            _ => panic!("expected ReplacePolicy frame"),
        }
    }

    /// End-to-end proof for #6253: flooding UDP refusal reports while the
    /// broker's admission IPC session is held busy increments the worker's
    /// per-run counter and propagates over the existing broker IPC channel
    /// into the local refusal log's `dropped` count.
    #[tokio::test]
    async fn udp_refusal_flood_against_busy_admission_session_reaches_refusal_log_dropped() {
        use codewire_egress_broker::ipc::{
            BROKER_IPC_SESSIONS, BrokerIpcBinding, BrokerIpcClient, BrokerIpcError, BrokerIpcKey,
            serve_broker_ipc,
        };
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::sync::Notify;

        let initial = policy("example.com");
        let fold = Arc::new(RefusalFold::new());
        let broker = Arc::new(
            PolicyEgressBroker::new(
                initial.clone(),
                RouteClass::General,
                Arc::new(FixedResolver),
                Arc::new(UnusedConnector),
                Arc::new(FixedClock),
            )
            .with_refusal_fold(Arc::clone(&fold)),
        );
        // Resolve example.com so authorize_tcp(EXAMPLE_COM_IP:443) succeeds.
        assert!(
            broker
                .resolve_dns("example.com", DnsRecordFamily::Ipv4)
                .await
                .is_ok()
        );

        let (runner_stream, broker_control_stream) = tokio::net::UnixStream::pair().unwrap();
        let (_address_updates, addresses) = mpsc::channel(1);
        let (requests, request_receiver) = mpsc::channel(8);
        let log = Arc::new(RunnerRefusalLog::new(1_000));
        log.label(initial.digest(), "walk-log".to_owned(), 1);

        let control_task = tokio::spawn({
            let broker = Arc::clone(&broker);
            let fold = Arc::clone(&fold);
            async move {
                let (reader, writer) = broker_control_stream.into_split();
                crate::broker::serve_control_io(reader, writer, &*broker, Some(fold)).await;
            }
        });
        let runner_task = tokio::spawn(serve_runner_control(
            runner_stream,
            addresses,
            request_receiver,
            POLICY_ACK_TIMEOUT,
            Arc::clone(&log),
        ));

        // Relay session 0 (the single admission session) through a gate so a
        // real in-flight `authorize_tcp` holds the admission session busy
        // while we flood `refuse_udp` reports against it.
        let (client_adm, relay_client_adm) = tokio::net::UnixStream::pair().unwrap();
        let (relay_server_adm, server_adm) = tokio::net::UnixStream::pair().unwrap();
        let saw_admission_request = Arc::new(Notify::new());
        let release_admission = Arc::new(Notify::new());
        let relay_task = tokio::spawn({
            let saw_admission_request = Arc::clone(&saw_admission_request);
            let release_admission = Arc::clone(&release_admission);
            async move {
                let (mut c_rd, mut c_wr) = relay_client_adm.into_split();
                let (mut s_rd, mut s_wr) = relay_server_adm.into_split();
                let c_to_s = tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let mut held_once = false;
                    while let Ok(n) = c_rd.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if !held_once {
                            held_once = true;
                            saw_admission_request.notify_one();
                            release_admission.notified().await;
                        }
                        if s_wr.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
                let s_to_c = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut s_rd, &mut c_wr).await;
                });
                let _ = tokio::join!(c_to_s, s_to_c);
            }
        });

        let mut client_streams = Vec::with_capacity(BROKER_IPC_SESSIONS);
        let mut server_streams = Vec::with_capacity(BROKER_IPC_SESSIONS);
        client_streams.push(client_adm);
        server_streams.push(server_adm);
        for _ in 1..BROKER_IPC_SESSIONS {
            let (c, s) = tokio::net::UnixStream::pair().unwrap();
            client_streams.push(c);
            server_streams.push(s);
        }

        let binding =
            BrokerIpcBinding::new(uuid::Uuid::from_u128(0x6253), 1, initial.digest()).unwrap();
        let server_key = BrokerIpcKey::from_bytes([0x5a; 32]).unwrap();
        let client_key = BrokerIpcKey::from_bytes([0x5a; 32]).unwrap();
        let ipc_server = tokio::spawn(serve_broker_ipc(
            server_streams,
            binding,
            server_key,
            Arc::clone(&broker),
        ));
        let client = Arc::new(BrokerIpcClient::new(client_streams, binding, client_key).unwrap());

        // Hold the admission session busy with a real TCP admission request.
        let held_admission = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                client
                    .authorize_tcp(SocketAddr::new(EXAMPLE_COM_IP, 443))
                    .await
            }
        });
        saw_admission_request.notified().await;

        // Flood 25 UDP refusal reports while the admission session is busy,
        // plus 4 worker queue-overflow drops.
        for port in 0..25_u16 {
            assert_eq!(
                client
                    .refuse_udp(SocketAddr::new(EXAMPLE_COM_IP, 20_000 + port))
                    .await,
                Err(BrokerIpcError::SessionBusy)
            );
        }
        for _ in 0..4 {
            client.note_dropped_udp_refusal();
        }
        assert_eq!(client.dropped_udp_refusals(), 29);

        // Release the held admission and let it complete.
        release_admission.notify_one();
        assert_eq!(held_admission.await.unwrap(), Ok(()));

        // The next request over the existing IPC channel carries the 29
        // dropped reports into the broker's fold and on to the refusal log.
        client
            .refuse_udp(SocketAddr::new(EXAMPLE_COM_IP, 3478))
            .await
            .unwrap();
        flush(&requests).await;
        let snapshot = log.snapshot();
        assert_eq!(snapshot.dropped, 29);
        assert_eq!(snapshot.refused, 1);
        assert_eq!(snapshot.records.len(), 1);
        assert_eq!(snapshot.records[0].transport, Transport::Udp { port: 3478 });

        // Quiet traffic afterwards does not double-count.
        assert_eq!(
            client
                .authorize_tcp(SocketAddr::new(EXAMPLE_COM_IP, 443))
                .await,
            Ok(())
        );
        flush(&requests).await;
        assert_eq!(log.snapshot().dropped, 29);

        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(2), ipc_server).await;
        relay_task.abort();
        control_task.abort();
        runner_task.abort();
    }
}
