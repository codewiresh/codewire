use std::sync::atomic::{AtomicUsize, Ordering};

use codewire_network_session::NETWORK_PROTOCOL_VERSION;
use codewire_network_session::hosted::hello::{
    ACCEPTED_VERSIONS, ANSWER_MAGIC_LEN, Answer, VERSION_ANSWER, answer_tail_len, decode_answer,
};
use zeroize::Zeroizing;

use super::*;
use crate::reporter::Reports;

const POD: Uuid = Uuid::from_u128(0x0b8f_6a52_0f6c_4a59_9f43_1b1f_0c3a_9e01);
const POD_B: Uuid = Uuid::from_u128(0x1c9f_7b63_107d_5b6a_af54_2c20_1d4b_af02);
const TOKEN: &str = "guest-egress-token-0123456789abcdef";
const TOKEN_ROTATED: &str = "guest-egress-token-rotated-01234567";
const TOKEN_B: &str = "guest-egress-token-sibling-vm-b-0123";

/// Orchestration as the tests need it: admits or refuses every stream, and
/// answers each watch from a script.
struct Fake {
    refuse: bool,
    admits: AtomicUsize,
    watches: AtomicUsize,
    /// How each watch call ends, in order; past the end it never does.
    watch_ends: Mutex<Vec<Result<(), CallError>>>,
    /// Whether each watch call delivers an assignment before it ends, in
    /// order; past the end it does.
    watch_delivers: Mutex<Vec<bool>>,
}

impl Fake {
    fn admitting() -> Arc<Self> {
        Arc::new(Self {
            refuse: false,
            admits: AtomicUsize::new(0),
            watches: AtomicUsize::new(0),
            watch_ends: Mutex::new(Vec::new()),
            watch_delivers: Mutex::new(Vec::new()),
        })
    }
}

impl Admits for Fake {
    fn admit(
        &self,
        guest_token: &str,
        _peer: IpAddr,
        purpose: StreamPurpose,
    ) -> impl Future<Output = Result<Admitted, CallError>> + Send {
        self.admits.fetch_add(1, Ordering::SeqCst);
        let admitted_pod = match guest_token {
            TOKEN | TOKEN_ROTATED => Some((POD, "workspace")),
            TOKEN_B => Some((POD_B, "workspace-b")),
            _ => None,
        };
        let answer = if self.refuse {
            Err(CallError::Refused)
        } else if let Some((pod_uid, pod_name)) = admitted_pod {
            let assignment = match purpose {
                StreamPurpose::Workload => Ok(Assignment::Unbound {
                    platform: Vec::new(),
                }),
                StreamPurpose::ImagePull => Ok(Assignment::ImagePull {
                    policy: Box::new(crate::orchestration::AssignedPolicy {
                        reference: codewire_egress_policy::IMAGE_PULL_POLICY_REFERENCE.into(),
                        revision: 0,
                        policy: codewire_egress_policy::CompiledPolicy::image_pull_https(),
                    }),
                    platform: Vec::new(),
                }),
            };
            Ok(Admitted {
                trust: codewire_network_session::EgressTrust::None,
                pod_uid: pod_uid.to_string(),
                pod_name: pod_name.into(),
                assignment,
            })
        } else {
            Err(CallError::Refused)
        };
        std::future::ready(answer)
    }

    fn watch(
        &self,
        _pod_uid: &str,
        _pod_name: &str,
        _purpose: StreamPurpose,
        mut on_change: impl FnMut(Result<Assignment, AssignmentError>) + Send,
    ) -> impl Future<Output = Result<(), CallError>> + Send {
        self.watches.fetch_add(1, Ordering::SeqCst);
        let end = {
            let mut ends = self.watch_ends.lock().unwrap();
            (!ends.is_empty()).then(|| ends.remove(0))
        };
        let delivers = {
            let mut delivers = self.watch_delivers.lock().unwrap();
            delivers.is_empty() || delivers.remove(0)
        };
        if delivers {
            on_change(Err(AssignmentError::Missing));
        }
        async move {
            match end {
                Some(end) => end,
                None => std::future::pending().await,
            }
        }
    }
}

struct Silent;

impl Reports for Silent {
    fn enforcement(
        &self,
        _pod_uid: &str,
        _pod_name: &str,
        _enforcement: &crate::orchestration::Enforcement,
    ) -> impl Future<Output = Result<(), CallError>> + Send {
        std::future::ready(Ok(()))
    }

    fn records(
        &self,
        _pod_uid: &str,
        _pod_name: &str,
        _records: Vec<codewire_proto::codewire::internal::v1::EgressRecord>,
        _dropped: u64,
    ) -> impl Future<Output = Result<(), CallError>> + Send {
        std::future::ready(Ok(()))
    }
}

struct Running {
    address: SocketAddr,
    admitted: mpsc::Receiver<AdmittedStream>,
    stop: CancellationToken,
    serving: tokio::task::JoinHandle<()>,
}

async fn running(fake: &Arc<Fake>) -> Running {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (reporter, _task) = Reporter::start(Arc::new(Silent));
    let (sender, admitted) = mpsc::channel(4);
    let stop = CancellationToken::new();
    let serving = tokio::spawn(serve(
        listener,
        Arc::clone(fake),
        reporter,
        sender,
        stop.clone(),
    ));
    Running {
        address,
        admitted,
        stop,
        serving,
    }
}

/// The stream ended with no answer: closed, or reset because cw-egress
/// closed it with the guest's bytes still unread.
async fn closed_without_answer(guest: &mut TcpStream) -> bool {
    let mut byte = [0_u8; 1];
    match guest.read(&mut byte).await {
        Ok(read) => read == 0,
        Err(error) => error.kind() == std::io::ErrorKind::ConnectionReset,
    }
}

fn guest_hello(token: &str) -> Vec<u8> {
    GuestHello {
        purpose: StreamPurpose::Workload,
        version: NETWORK_PROTOCOL_VERSION,
        token: Zeroizing::new(token.to_owned()),
        nonce: [7; NONCE_LEN],
    }
    .encode()
    .unwrap()
}

#[tokio::test]
async fn an_admitted_stream_reaches_the_supervisor_keyed_as_the_guest_keys_it() {
    let fake = Fake::admitting();
    let mut running = running(&fake).await;
    let mut guest = TcpStream::connect(running.address).await.unwrap();
    guest.write_all(&guest_hello(TOKEN)).await.unwrap();
    let Answer::Admitted { nonce: node_nonce } = read_answer(&mut guest).await else {
        panic!("the stream was not admitted");
    };
    let guest_key = stream_key(&StreamKeyInput {
        token: TOKEN,
        guest_nonce: &[7; NONCE_LEN],
        node_nonce: &node_nonce,
        pod_uid: POD,
    })
    .unwrap();
    let stream = running.admitted.recv().await.unwrap();
    assert_eq!(stream.pod_uid, POD);
    assert_eq!(stream.pod_name, "workspace");
    assert_eq!(stream.peer.ip(), guest.local_addr().unwrap().ip());
    assert!(matches!(stream.assignment, Assignment::Unbound { .. }));
    stream
        .key
        .with_bytes(|host| guest_key.with_bytes(|guest| assert_eq!(host, guest)));
    running.stop.cancel();
}

#[tokio::test]
async fn a_refused_stream_is_closed_with_no_answer() {
    let fake = Arc::new(Fake {
        refuse: true,
        ..Arc::try_unwrap(Fake::admitting()).ok().unwrap()
    });
    let mut running = running(&fake).await;
    let mut guest = TcpStream::connect(running.address).await.unwrap();
    guest.write_all(&guest_hello(TOKEN)).await.unwrap();
    assert!(closed_without_answer(&mut guest).await);
    assert_eq!(fake.admits.load(Ordering::SeqCst), 1);
    assert!(running.admitted.try_recv().is_err());
    running.stop.cancel();
}

async fn read_answer(guest: &mut TcpStream) -> Answer {
    let mut magic = [0_u8; ANSWER_MAGIC_LEN];
    guest.read_exact(&mut magic).await.unwrap();
    let mut tail = vec![0_u8; answer_tail_len(&magic).unwrap()];
    guest.read_exact(&mut tail).await.unwrap();
    decode_answer(&magic, &tail).unwrap()
}

/// A hello for `version`, its token and nonce replaced by bytes that are no
/// hello at all.
fn version_then_garbage(version: u16) -> Vec<u8> {
    let mut bytes = b"CWEGRS01".to_vec();
    bytes.extend_from_slice(&version.to_le_bytes());
    bytes.extend_from_slice(&[0xff; 64]);
    bytes
}

#[tokio::test]
async fn an_unaccepted_session_version_gets_exactly_the_version_answer_whatever_follows() {
    let fake = Fake::admitting();
    let running = running(&fake).await;
    let above = ACCEPTED_VERSIONS.end() + 1;
    let below = ACCEPTED_VERSIONS.start() - 1;
    for version in [above, below, u16::MAX] {
        let mut guest = TcpStream::connect(running.address).await.unwrap();
        guest
            .write_all(&version_then_garbage(version))
            .await
            .unwrap();
        let mut answer = Vec::new();
        // The answer, then the close.
        let _ = guest.read_to_end(&mut answer).await;
        assert_eq!(answer, VERSION_ANSWER, "version {version}");
    }
    assert_eq!(fake.admits.load(Ordering::SeqCst), 0);
    running.stop.cancel();
}

#[tokio::test]
async fn a_skewed_daemon_loop_against_cw_egress_fails_closed_drains_tun_and_paces_slowly() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;
    use std::time::{Duration, Instant};

    use codewire_network_session::guest::GuestSession;
    use codewire_network_session::guest::hosted::{
        EgressConnector, EgressEvents, HostedEgressConfig, RoundEnd, VersionRefused, run,
    };
    use codewire_network_session::{EgressTrust, SelfCheck};
    use tokio::io::unix::AsyncFd;

    #[derive(Debug)]
    enum SkewError {
        Version(VersionRefused),
        Other(String),
    }

    impl std::fmt::Display for SkewError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Version(v) => write!(
                    f,
                    "cw-egress accepts {}..={}, daemon speaks {}",
                    v.lowest, v.highest, v.spoken
                ),
                Self::Other(msg) => f.write_str(msg),
            }
        }
    }

    impl std::error::Error for SkewError {}

    struct SkewedConnector {
        address: SocketAddr,
        spoken: u16,
    }

    impl EgressConnector for SkewedConnector {
        type Stream = TcpStream;
        type Error = SkewError;

        fn version_refused(error: &Self::Error) -> Option<VersionRefused> {
            match error {
                SkewError::Version(refused) => Some(*refused),
                SkewError::Other(_) => None,
            }
        }

        async fn connect(&self) -> Result<GuestSession<TcpStream>, SkewError> {
            let mut stream = TcpStream::connect(self.address)
                .await
                .map_err(|e| SkewError::Other(e.to_string()))?;
            let hello = GuestHello {
                purpose: StreamPurpose::Workload,
                version: self.spoken,
                token: Zeroizing::new(TOKEN.to_owned()),
                nonce: [7; NONCE_LEN],
            }
            .encode()
            .map_err(|e| SkewError::Other(e.to_string()))?;
            stream
                .write_all(&hello)
                .await
                .map_err(|e| SkewError::Other(e.to_string()))?;
            let mut magic = [0_u8; ANSWER_MAGIC_LEN];
            stream
                .read_exact(&mut magic)
                .await
                .map_err(|e| SkewError::Other(e.to_string()))?;
            let tail_len = answer_tail_len(&magic).map_err(|e| SkewError::Other(e.to_string()))?;
            let mut tail = vec![0_u8; tail_len];
            stream
                .read_exact(&mut tail)
                .await
                .map_err(|e| SkewError::Other(e.to_string()))?;
            match decode_answer(&magic, &tail).map_err(|e| SkewError::Other(e.to_string()))? {
                Answer::VersionRefused { lowest, highest } => {
                    Err(SkewError::Version(VersionRefused {
                        lowest,
                        highest,
                        spoken: self.spoken,
                    }))
                }
                Answer::Admitted { .. } => Err(SkewError::Other(
                    "skewed version was unexpectedly admitted".into(),
                )),
            }
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum LoopEvent {
        Trust,
        Ready,
        VersionRefused(VersionRefused),
        Other(String),
    }

    struct Recorder(mpsc::UnboundedSender<(LoopEvent, Instant)>);

    impl EgressEvents for Recorder {
        fn egress_trust(&mut self, _trust: &EgressTrust) {
            let _ = self.0.send((LoopEvent::Trust, Instant::now()));
        }
        fn ready(&mut self) {
            let _ = self.0.send((LoopEvent::Ready, Instant::now()));
        }
        fn round_ended(&mut self, end: &RoundEnd) {
            let event = match end {
                RoundEnd::VersionRefused(refused) => LoopEvent::VersionRefused(*refused),
                other => LoopEvent::Other(format!("{other:?}")),
            };
            let _ = self.0.send((event, Instant::now()));
        }
    }

    let fake = Fake::admitting();
    let running = running(&fake).await;
    let below = ACCEPTED_VERSIONS.start() - 1;
    let above = ACCEPTED_VERSIONS.end() + 1;
    let slow = Duration::from_millis(120);

    for spoken in [below, above] {
        let (tun_sock, peer) = UnixDatagram::pair().unwrap();
        tun_sock.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        #[allow(deprecated)]
        let tun = Arc::new(AsyncFd::new(OwnedFd::from(tun_sock)).unwrap());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let config = HostedEgressConfig {
            mtu: 1_500,
            self_check_bound: Duration::from_millis(200),
            first_backoff: Duration::from_millis(15),
            max_backoff: Duration::from_millis(30),
            steady_after: Duration::from_millis(100),
            unhealed_backoff: slow,
            unhealed_max_backoff: slow * 2,
        };
        let connector = SkewedConnector {
            address: running.address,
            spoken,
        };
        let task = tokio::spawn(async move {
            let mut recorder = Recorder(tx);
            run(
                &config,
                &connector,
                || async { SelfCheck::Passed },
                tun,
                &mut recorder,
            )
            .await;
        });

        let expected = LoopEvent::VersionRefused(VersionRefused {
            lowest: *ACCEPTED_VERSIONS.start(),
            highest: *ACCEPTED_VERSIONS.end(),
            spoken,
        });

        let (ev1, t1) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev1, expected);

        // Packets written to the TUN while skewed are drained so the guest
        // fails closed and never queues them.
        peer.send(&[0x45; 60]).unwrap();

        let (ev2, t2) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev2, expected);
        assert!(
            t2 - t1 >= slow,
            "version {spoken} should pace at unhealed_backoff ({slow:?}), got {:?}",
            t2 - t1
        );

        let (ev3, t3) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev3, expected);
        assert!(
            t3 - t2 >= slow * 2,
            "version {spoken} should double to unhealed_max_backoff ({:?}), got {:?}",
            slow * 2,
            t3 - t2
        );

        task.abort();
    }

    assert_eq!(
        fake.admits.load(Ordering::SeqCst),
        0,
        "skewed streams must never reach orchestration admission"
    );
    running.stop.cancel();
}

#[tokio::test]
async fn an_accepted_version_with_a_bad_token_gets_the_same_silent_close_as_any_refusal() {
    let fake = Fake::admitting();
    let running = running(&fake).await;
    let mut wrong_token = TcpStream::connect(running.address).await.unwrap();
    wrong_token
        .write_all(&guest_hello("not-the-token-0123456789"))
        .await
        .unwrap();
    assert!(closed_without_answer(&mut wrong_token).await);
    let mut garbage = TcpStream::connect(running.address).await.unwrap();
    garbage
        .write_all(&version_then_garbage(NETWORK_PROTOCOL_VERSION))
        .await
        .unwrap();
    assert!(closed_without_answer(&mut garbage).await);
    running.stop.cancel();
}

#[tokio::test]
async fn a_stream_that_is_not_an_egress_hello_never_reaches_orchestration() {
    let fake = Fake::admitting();
    let running = running(&fake).await;
    let mut guest = TcpStream::connect(running.address).await.unwrap();
    guest.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    assert!(closed_without_answer(&mut guest).await);
    assert_eq!(fake.admits.load(Ordering::SeqCst), 0);
    running.stop.cancel();
}

#[tokio::test]
async fn starts_past_the_limit_are_refused_before_orchestration_is_asked() {
    let fake = Fake::admitting();
    let running = running(&fake).await;
    for _ in 0..crate::replacement::STARTS_PER_WINDOW + 3 {
        let mut guest = TcpStream::connect(running.address).await.unwrap();
        // A wrong token is refused by orchestration, so once the peer's
        // unauthenticated failure budget is spent, orchestration is no longer
        // asked.
        guest
            .write_all(&guest_hello("not-the-token-0123456789"))
            .await
            .unwrap();
        assert!(closed_without_answer(&mut guest).await);
    }
    assert_eq!(
        fake.admits.load(Ordering::SeqCst),
        crate::replacement::STARTS_PER_WINDOW
    );
    running.stop.cancel();
}

#[tokio::test]
async fn per_vm_start_limit_isolates_sibling_vms_sharing_one_peer_ip() {
    let fake = Fake::admitting();
    let mut running = running(&fake).await;
    let limit = crate::replacement::STARTS_PER_WINDOW;

    // VM A exhausts its per-VM start window from 127.0.0.1.
    for _ in 0..limit {
        let mut guest = TcpStream::connect(running.address).await.unwrap();
        guest.write_all(&guest_hello(TOKEN)).await.unwrap();
        let Answer::Admitted { .. } = read_answer(&mut guest).await else {
            panic!("expected VM A stream within window to be admitted");
        };
        let stream = running.admitted.recv().await.unwrap();
        assert_eq!(stream.pod_uid, POD);
    }
    assert_eq!(fake.admits.load(Ordering::SeqCst), limit);

    // VM A's next start with the same token is rejected before orchestration.
    let mut extra_a = TcpStream::connect(running.address).await.unwrap();
    extra_a.write_all(&guest_hello(TOKEN)).await.unwrap();
    assert!(closed_without_answer(&mut extra_a).await);
    assert_eq!(
        fake.admits.load(Ordering::SeqCst),
        limit,
        "already-limited VM retry must not call orchestration"
    );

    // Even with a rotated token for the same VM identity, VM A is still
    // limited after authentication.
    let mut rotated_a = TcpStream::connect(running.address).await.unwrap();
    rotated_a
        .write_all(&guest_hello(TOKEN_ROTATED))
        .await
        .unwrap();
    assert!(closed_without_answer(&mut rotated_a).await);
    assert_eq!(fake.admits.load(Ordering::SeqCst), limit + 1);

    // Sibling VM B connecting from the exact same peer IP (127.0.0.1) still
    // has its full independent start budget.
    for _ in 0..limit {
        let mut guest_b = TcpStream::connect(running.address).await.unwrap();
        guest_b.write_all(&guest_hello(TOKEN_B)).await.unwrap();
        let Answer::Admitted { .. } = read_answer(&mut guest_b).await else {
            panic!("expected sibling VM B stream to be admitted independently");
        };
        let stream = running.admitted.recv().await.unwrap();
        assert_eq!(stream.pod_uid, POD_B);
    }
    assert_eq!(fake.admits.load(Ordering::SeqCst), limit * 2 + 1);

    // VM B's own over-limit retry is rejected before orchestration.
    let mut extra_b = TcpStream::connect(running.address).await.unwrap();
    extra_b.write_all(&guest_hello(TOKEN_B)).await.unwrap();
    assert!(closed_without_answer(&mut extra_b).await);
    assert_eq!(fake.admits.load(Ordering::SeqCst), limit * 2 + 1);

    running.stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn a_lost_watch_is_opened_again_and_a_watch_orchestration_ends_closes_the_channel() {
    let fake = Fake::admitting();
    *fake.watch_ends.lock().unwrap() = vec![Err(CallError::Unavailable("down".into())), Ok(())];
    let (changes, mut receiver) = watch::channel(Ok(Assignment::Unbound {
        platform: Vec::new(),
    }));
    let following = tokio::spawn(follow_assignment(
        Arc::clone(&fake),
        POD.to_string(),
        "workspace".into(),
        StreamPurpose::Workload,
        changes,
    ));
    following.await.unwrap();
    // Opened once, lost, opened again after the backoff, then ended.
    assert_eq!(fake.watches.load(Ordering::SeqCst), 2);
    // The watch's last change arrived, and the ended Pod closed the channel.
    assert!(receiver.borrow_and_update().is_err());
    assert!(receiver.changed().await.is_err());
}

/// Follows a watch scripted to end as `ends`, delivering as `delivers`,
/// and returns the number of watches opened and the time spent waiting.
async fn follow(ends: Vec<Result<(), CallError>>, delivers: Vec<bool>) -> (usize, Duration) {
    let fake = Fake::admitting();
    *fake.watch_ends.lock().unwrap() = ends;
    *fake.watch_delivers.lock().unwrap() = delivers;
    let (changes, _receiver) = watch::channel(Ok(Assignment::Unbound {
        platform: Vec::new(),
    }));
    let started = tokio::time::Instant::now();
    tokio::time::timeout(
        Duration::from_secs(600),
        follow_assignment(
            Arc::clone(&fake),
            POD.to_string(),
            "workspace".into(),
            StreamPurpose::Workload,
            changes,
        ),
    )
    .await
    .unwrap();
    (fake.watches.load(Ordering::SeqCst), started.elapsed())
}

#[tokio::test(start_paused = true)]
async fn a_watch_that_delivered_and_reached_its_lifetime_is_opened_again_at_once() {
    let (watches, waited) = follow(vec![Err(CallError::Expired), Ok(())], Vec::new()).await;
    assert_eq!(watches, 2);
    assert_eq!(waited, Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn the_backoff_starts_over_after_a_watch_that_delivered() {
    let lost = || Err(CallError::Unavailable("down".into()));
    let (watches, waited) = follow(vec![lost(), lost(), lost(), Ok(())], Vec::new()).await;
    assert_eq!(watches, 4);
    assert_eq!(waited, 3 * WATCH_RETRY_MIN);
}

#[tokio::test(start_paused = true)]
async fn a_watch_that_never_delivered_backs_off_even_at_its_deadline() {
    let (watches, waited) = follow(
        vec![Err(CallError::Expired), Err(CallError::Expired), Ok(())],
        vec![false, false],
    )
    .await;
    assert_eq!(watches, 3);
    // 1 s, then 2 s: nothing was delivered, so neither is a lifetime.
    assert_eq!(waited, 3 * WATCH_RETRY_MIN);
}

#[tokio::test]
async fn stopping_admission_closes_the_supervisors_channel() {
    let fake = Fake::admitting();
    let mut running = running(&fake).await;
    running.stop.cancel();
    running.serving.await.unwrap();
    assert!(running.admitted.recv().await.is_none());
}

#[tokio::test]
async fn image_pull_hello_admits_with_image_pull_assignment() {
    let fake = Fake::admitting();
    let mut running = running(&fake).await;
    let mut guest = TcpStream::connect(running.address).await.unwrap();
    let hello = GuestHello {
        purpose: StreamPurpose::ImagePull,
        version: NETWORK_PROTOCOL_VERSION,
        token: Zeroizing::new(TOKEN.to_owned()),
        nonce: [11; NONCE_LEN],
    }
    .encode()
    .unwrap();
    guest.write_all(&hello).await.unwrap();
    let Answer::Admitted { .. } = read_answer(&mut guest).await else {
        panic!("expected image-pull stream to be admitted");
    };
    let stream = running.admitted.recv().await.unwrap();
    assert!(matches!(stream.assignment, Assignment::ImagePull { .. }));
    running.stop.cancel();
}
