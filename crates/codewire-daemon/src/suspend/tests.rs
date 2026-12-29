use std::cell::Cell;
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Ok,
    /// `ok`, and the VM pauses before the daemon runs again, as the Pod's
    /// runtime pauses it straight after the answer.
    OkPausedAtOnce,
    No,
    Fails,
}

/// A platform that records what the suspend asked of it.
struct FakePlatform {
    calls: Mutex<Vec<&'static str>>,
    answer: Answer,
}

impl FakePlatform {
    fn new(answer: Answer) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::default(),
            answer,
        })
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }

    fn note(&self, call: &'static str) {
        self.calls.lock().unwrap().push(call);
    }
}

impl SuspendPlatform for FakePlatform {
    fn hold(&self) {
        self.note("hold");
    }

    fn release(&self) {
        self.note("release");
    }

    fn ask_pause(&self) -> Pending<'_, io::Result<bool>> {
        self.note("ask");
        let answer = self.answer;
        Box::pin(async move {
            match answer {
                Answer::Ok => Ok(true),
                Answer::OkPausedAtOnce => {
                    pause_for(Duration::from_secs(60));
                    Ok(true)
                }
                Answer::No => Ok(false),
                Answer::Fails => Err(io::Error::other("the runtime is gone")),
            }
        })
    }

    fn report_wake(&self) -> Pending<'_, ()> {
        self.note("report");
        Box::pin(async {})
    }
}

thread_local! {
    /// How far the fake wall clock is ahead of the test's paused clock: a
    /// pause moves it on while the test's clock stands still.
    static WALL_AHEAD: Cell<Duration> = const { Cell::new(Duration::ZERO) };
    static ORIGIN: Cell<Option<tokio::time::Instant>> = const { Cell::new(None) };
}

fn fake_wall_clock() -> SystemTime {
    let now = tokio::time::Instant::now();
    let origin = ORIGIN.with(|origin| match origin.get() {
        Some(origin) => origin,
        None => {
            origin.set(Some(now));
            now
        }
    });
    UNIX_EPOCH + Duration::from_secs(1_764_000_000) + (now - origin) + WALL_AHEAD.with(Cell::get)
}

fn pause_for(duration: Duration) {
    WALL_AHEAD.with(|ahead| ahead.set(ahead.get() + duration));
}

/// A cgroups file placing this process at `path` in the freezer's hierarchy.
fn own_cgroups(path: &str) -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        file.path(),
        format!("2:cpuset,cpu,memory,devices,freezer,pids:{path}\n"),
    )
    .unwrap();
    file
}

fn suspend(platform: &Arc<FakePlatform>, cgroups: &tempfile::NamedTempFile) -> Suspend {
    Suspend::new(platform.clone())
        .with_own_cgroups(cgroups.path())
        .with_wall_clock(fake_wall_clock)
}

/// Lets the suspend's task run for `duration` of the paused clock.
async fn run_for(duration: Duration) {
    tokio::time::sleep(duration).await;
}

#[tokio::test(start_paused = true)]
async fn it_holds_answers_then_asks_and_a_wall_clock_gap_releases_and_reports_the_wake() {
    let platform = FakePlatform::new(Answer::Ok);
    let cgroups = own_cgroups("/workload/workspace");
    let bridge = CredentialBridge::new(None);
    let suspend = suspend(&platform, &cgroups);

    assert!(suspend.begin(&bridge).await.unwrap());
    // Held before the answer; the pause is asked for only after it.
    assert_eq!(platform.calls(), ["hold"]);
    assert!(bridge.owner_for_test().epoch_token().is_none());
    run_for(ANSWER_LEAD + Duration::from_millis(10)).await;
    assert_eq!(platform.calls(), ["hold", "ask"]);

    // Ticks without a gap: still waiting for the pause.
    run_for(SUSPEND_TICK * 3).await;
    assert_eq!(platform.calls(), ["hold", "ask"]);
    // The VM was paused for a minute: the next tick sees the gap.
    pause_for(Duration::from_secs(60));
    run_for(SUSPEND_TICK + Duration::from_millis(10)).await;
    assert_eq!(platform.calls(), ["hold", "ask", "release", "report"]);
    assert!(bridge.owner_for_test().epoch_token().is_some());
}

#[tokio::test(start_paused = true)]
async fn a_pause_straight_after_the_answer_is_seen_at_the_first_tick_after_the_resume() {
    let platform = FakePlatform::new(Answer::OkPausedAtOnce);
    let cgroups = own_cgroups("/workload/workspace");
    let bridge = CredentialBridge::new(None);
    let suspend = suspend(&platform, &cgroups);

    assert!(suspend.begin(&bridge).await.unwrap());
    // The waking connection waits on the release, so it comes at once, not
    // after the quiet ticks.
    run_for(ANSWER_LEAD + SUSPEND_TICK + Duration::from_millis(10)).await;
    assert_eq!(platform.calls(), ["hold", "ask", "release", "report"]);
    assert!(bridge.owner_for_test().epoch_token().is_some());
}

#[tokio::test(start_paused = true)]
async fn thirty_ticks_without_a_gap_release_and_report_the_wake_too() {
    let platform = FakePlatform::new(Answer::Ok);
    let cgroups = own_cgroups("/workload/workspace");
    let bridge = CredentialBridge::new(None);
    let suspend = suspend(&platform, &cgroups);

    assert!(suspend.begin(&bridge).await.unwrap());
    run_for(ANSWER_LEAD + SUSPEND_TICK * (QUIET_TICKS - 1)).await;
    assert_eq!(platform.calls(), ["hold", "ask"]);
    run_for(SUSPEND_TICK * 2).await;
    assert_eq!(platform.calls(), ["hold", "ask", "release", "report"]);
}

#[tokio::test(start_paused = true)]
async fn a_refused_or_failed_pause_releases_at_once_and_reports_nothing() {
    for answer in [Answer::No, Answer::Fails] {
        let platform = FakePlatform::new(answer);
        let cgroups = own_cgroups("/workload/workspace");
        let bridge = CredentialBridge::new(None);
        let suspend = suspend(&platform, &cgroups);

        assert!(suspend.begin(&bridge).await.unwrap());
        run_for(ANSWER_LEAD + Duration::from_millis(10)).await;
        assert_eq!(platform.calls(), ["hold", "ask", "release"], "{answer:?}");
        assert!(bridge.owner_for_test().epoch_token().is_some());
    }
}

#[tokio::test(start_paused = true)]
async fn a_suspend_under_way_answers_not_accepted_and_one_after_it_is_accepted() {
    let platform = FakePlatform::new(Answer::No);
    let cgroups = own_cgroups("/workload/workspace");
    let bridge = CredentialBridge::new(None);
    let suspend = suspend(&platform, &cgroups);

    assert!(suspend.begin(&bridge).await.unwrap());
    assert!(!suspend.begin(&bridge).await.unwrap());
    assert_eq!(platform.calls(), ["hold"]);
    run_for(ANSWER_LEAD + Duration::from_millis(10)).await;
    assert!(suspend.begin(&bridge).await.unwrap());
}

#[tokio::test]
async fn a_daemon_outside_the_frozen_workload_is_refused_and_holds_nothing() {
    let platform = FakePlatform::new(Answer::Ok);
    let bridge = CredentialBridge::new(None);
    for path in ["/", "/kubepods/burstable/pod", "/workloads", "/codewire"] {
        let cgroups = own_cgroups(path);
        let error = suspend(&platform, &cgroups)
            .begin(&bridge)
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition, "{path}");
    }
    let missing = Suspend::new(platform.clone())
        .with_own_cgroups(Path::new("/nonexistent/cgroup"))
        .begin(&bridge)
        .await
        .unwrap_err();
    assert_eq!(missing.code(), tonic::Code::FailedPrecondition);
    assert!(platform.calls().is_empty());
    assert!(bridge.owner_for_test().epoch_token().is_some());
}

#[test]
fn only_the_freezers_hierarchy_at_or_under_workload_counts() {
    let read = |contents: &str| {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), contents).unwrap();
        in_frozen_workload(file.path())
    };
    assert!(read("2:cpuset,freezer:/workload/workspace\n"));
    assert!(read("2:freezer:/workload\n"));
    assert!(read(
        "1:name=systemd:/\n2:memory,freezer:/workload/docker/abc\n"
    ));
    // Another hierarchy's path, or the freezer's outside it, doesn't.
    assert!(!read("1:memory:/workload/workspace\n2:freezer:/\n"));
    assert!(!read("0::/workload/workspace\n"));
    assert!(!read("2:freezer:/workloads/x\n"));
    assert!(!read(""));
}

#[cfg(unix)]
#[test]
fn virtualized_freezer_root_queries_sleep_relay_and_fails_closed() {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let cgroups_root = own_cgroups("/");
    let cgroups_outside = own_cgroups("/kubepods/burstable/pod");
    let cgroups_v2_only = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(cgroups_v2_only.path(), "0::/init.scope\n").unwrap();

    // Missing relay socket fails closed.
    let missing = dir.path().join("missing.sock");
    assert!(!in_frozen_workload_with_relay(
        cgroups_root.path(),
        &missing
    ));

    // Helper serving one response and asserting the exact `check-frozen\n` wire frame.
    let serve_once = |sock: &Path, reply: &'static [u8]| {
        let listener = UnixListener::bind(sock).unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut got = [0_u8; 13];
            stream.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"check-frozen\n");
            stream.write_all(reply).unwrap();
            stream.flush().unwrap();
        })
    };

    // Relay answers `ok\n` -> accepted for virtualized `freezer:/`.
    let ok_sock = dir.path().join("ok.sock");
    let handle = serve_once(&ok_sock, b"ok\n");
    assert!(in_frozen_workload_with_relay(cgroups_root.path(), &ok_sock));
    handle.join().unwrap();

    // Relay answers `no\n` -> refused.
    let no_sock = dir.path().join("no.sock");
    let handle = serve_once(&no_sock, b"no\n");
    assert!(!in_frozen_workload_with_relay(
        cgroups_root.path(),
        &no_sock
    ));
    handle.join().unwrap();

    // Non-root freezer paths and cgroup-v2-only files never even consult the relay.
    let never_sock = dir.path().join("never.sock");
    let _listener = UnixListener::bind(&never_sock).unwrap();
    assert!(!in_frozen_workload_with_relay(
        cgroups_outside.path(),
        &never_sock
    ));
    assert!(!in_frozen_workload_with_relay(
        cgroups_v2_only.path(),
        &never_sock
    ));
}

const TOKEN: &str = "suspend-test-daemon-token";

fn suspend_request(
    token: Option<&str>,
) -> tonic::Request<codewire_daemon_proto::daemon::v1::SuspendRequest> {
    let mut request = tonic::Request::new(codewire_daemon_proto::daemon::v1::SuspendRequest {
        capture_memory: false,
    });
    if let Some(token) = token {
        request.metadata_mut().insert(
            codewire_daemon_proto::DAEMON_AUTH_TOKEN_HEADER,
            token.parse().unwrap(),
        );
    }
    request
}

fn service(root: &Path) -> crate::service::DaemonServiceImpl {
    crate::service::DaemonServiceImpl::new(crate::Config {
        listen_addr: "unused:0".into(),
        workspace_root: root.to_path_buf(),
        home_root: root.to_path_buf(),
        mount_roots: Vec::new(),
        file_roots: Vec::new(),
        auth_token: crate::DaemonAuthToken::new(TOKEN).unwrap(),
        process_execution: crate::execution::ProcessExecution::Native,
        credential_bridge: None,
        managed_credential_clients: Default::default(),
        host: None,
        launch_projection: None,
        session_working_dir: None,
        sandbox_server_url: None,
        cache_env: Vec::new(),
        interception: None,
    })
}

#[tokio::test(start_paused = true)]
async fn the_rpc_needs_the_daemon_credential_and_a_daemon_without_a_suspend_says_unimplemented() {
    use codewire_daemon_proto::daemon::v1::daemon_service_server::DaemonService as _;

    let temp = tempfile::tempdir().unwrap();
    let unimplemented = service(temp.path())
        .suspend(suspend_request(Some(TOKEN)))
        .await
        .unwrap_err();
    assert_eq!(unimplemented.code(), tonic::Code::Unimplemented);

    let platform = FakePlatform::new(Answer::No);
    let cgroups = own_cgroups("/workload/workspace");
    let daemon = service(temp.path()).with_suspend_for_test(suspend(&platform, &cgroups));
    for token in [None, Some("wrong-daemon-token")] {
        let error = daemon.suspend(suspend_request(token)).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unauthenticated);
    }
    assert!(platform.calls().is_empty());
    let answer = daemon
        .suspend(suspend_request(Some(TOKEN)))
        .await
        .unwrap()
        .into_inner();
    assert!(answer.accepted);
    let again = daemon
        .suspend(suspend_request(Some(TOKEN)))
        .await
        .unwrap()
        .into_inner();
    assert!(!again.accepted);
    assert_eq!(platform.calls(), ["hold"]);
}

fn health_request(
    token: Option<&str>,
) -> tonic::Request<codewire_daemon_proto::daemon::v1::GetHealthRequest> {
    let mut request = tonic::Request::new(codewire_daemon_proto::daemon::v1::GetHealthRequest {});
    if let Some(token) = token {
        request.metadata_mut().insert(
            codewire_daemon_proto::DAEMON_AUTH_TOKEN_HEADER,
            token.parse().unwrap(),
        );
    }
    request
}

#[tokio::test(start_paused = true)]
async fn note_awake_during_answer_lead_cancels_pause_and_reports_wake_at_once() {
    let platform = FakePlatform::new(Answer::Ok);
    let cgroups = own_cgroups("/workload/workspace");
    let bridge = CredentialBridge::new(None);
    let suspend = suspend(&platform, &cgroups);

    assert!(suspend.begin(&bridge).await.unwrap());
    assert_eq!(platform.calls(), ["hold"]);

    // Resume arrives before ANSWER_LEAD elapses.
    run_for(ANSWER_LEAD / 2).await;
    suspend.note_awake();
    run_for(Duration::from_millis(10)).await;

    // Never asked the runtime to pause, released immediately, and reported the
    // wake so orchestration clears `suspended_at` without waiting 30 s.
    assert_eq!(platform.calls(), ["hold", "release", "report"]);
    assert!(bridge.owner_for_test().epoch_token().is_some());
    // A follow-up suspend is accepted immediately.
    assert!(suspend.begin(&bridge).await.unwrap());
}

#[tokio::test(start_paused = true)]
async fn note_awake_after_short_pause_exits_wait_for_wake_without_quiet_ticks() {
    let platform = FakePlatform::new(Answer::Ok);
    let cgroups = own_cgroups("/workload/workspace");
    let bridge = CredentialBridge::new(None);
    let suspend = suspend(&platform, &cgroups);

    assert!(suspend.begin(&bridge).await.unwrap());
    // Pause accepted after ANSWER_LEAD; simulate a short (< WAKE_GAP) resume.
    run_for(ANSWER_LEAD + Duration::from_millis(50)).await;
    assert_eq!(platform.calls(), ["hold", "ask"]);
    pause_for(Duration::from_millis(500));

    // Authenticated traffic arrives: exits wait_for_wake at once instead of
    // spinning through all 30 QUIET_TICKS.
    suspend.note_awake();
    run_for(Duration::from_millis(10)).await;
    assert_eq!(platform.calls(), ["hold", "ask", "release", "report"]);
    assert!(bridge.owner_for_test().epoch_token().is_some());
}

#[tokio::test(start_paused = true)]
async fn authenticated_get_health_wakes_in_flight_suspend_while_unauthenticated_does_not() {
    use codewire_daemon_proto::daemon::v1::daemon_service_server::DaemonService as _;

    let temp = tempfile::tempdir().unwrap();
    let platform = FakePlatform::new(Answer::Ok);
    let cgroups = own_cgroups("/workload/workspace");
    let daemon = service(temp.path()).with_suspend_for_test(suspend(&platform, &cgroups));

    assert!(
        daemon
            .suspend(suspend_request(Some(TOKEN)))
            .await
            .unwrap()
            .into_inner()
            .accepted
    );
    assert_eq!(platform.calls(), ["hold"]);

    // Unauthenticated health probe must not cancel the suspend.
    let err = daemon
        .get_health(health_request(Some("wrong-token")))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
    run_for(ANSWER_LEAD / 2).await;
    assert_eq!(platform.calls(), ["hold"]);

    // Authenticated health probe wakes/cancels immediately.
    daemon
        .get_health(health_request(Some(TOKEN)))
        .await
        .unwrap();
    run_for(Duration::from_millis(10)).await;
    assert_eq!(platform.calls(), ["hold", "release", "report"]);

    // Rapid Suspend -> Resume -> Suspend -> Resume completes cleanly back-to-back.
    for _ in 0..3 {
        assert!(
            daemon
                .suspend(suspend_request(Some(TOKEN)))
                .await
                .unwrap()
                .into_inner()
                .accepted
        );
        run_for(Duration::from_millis(50)).await;
        daemon
            .get_health(health_request(Some(TOKEN)))
            .await
            .unwrap();
        run_for(Duration::from_millis(10)).await;
    }
}

struct SnapshotFakeSuspend {
    calls: Mutex<Vec<&'static str>>,
    snapshot_answer: Answer,
    fallback_answer: Answer,
    trigger_restore_on_pause: Option<Arc<AtomicBool>>,
}

impl SnapshotFakeSuspend {
    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }
}

impl SuspendPlatform for SnapshotFakeSuspend {
    fn hold(&self) {
        self.calls.lock().unwrap().push("hold");
    }

    fn release(&self) {
        self.calls.lock().unwrap().push("release");
    }

    fn ask_pause(&self) -> Pending<'_, io::Result<bool>> {
        self.calls.lock().unwrap().push("ask-pause");
        let answer = self.fallback_answer;
        Box::pin(async move {
            match answer {
                Answer::Ok | Answer::OkPausedAtOnce => Ok(true),
                Answer::No => Ok(false),
                Answer::Fails => Err(io::Error::other("plain suspend failed")),
            }
        })
    }

    fn ask_snapshot_pause(&self) -> Pending<'_, io::Result<bool>> {
        self.calls.lock().unwrap().push("ask-snapshot");
        let answer = self.snapshot_answer;
        let trigger = self.trigger_restore_on_pause.clone();
        Box::pin(async move {
            if let Some(flag) = trigger {
                // Simulate guest PID 1 writing newer RestoreSettings before
                // thawing `/workload` inside a restored snapshot fork Pod.
                flag.store(true, Ordering::SeqCst);
            }
            match answer {
                Answer::Ok | Answer::OkPausedAtOnce => Ok(true),
                Answer::No => Ok(false),
                Answer::Fails => Err(io::Error::other("snapshot pause unsupported")),
            }
        })
    }

    fn report_wake(&self) -> Pending<'_, ()> {
        self.calls.lock().unwrap().push("report-wake");
        Box::pin(async {})
    }
}

#[derive(Clone, Debug)]
enum FakeRestoreCheck {
    None,
    Pending,
    Error(&'static str),
}

struct SnapshotFakeHibernate {
    restore_check: Arc<Mutex<FakeRestoreCheck>>,
    calls: Mutex<Vec<&'static str>>,
    rebind_result: Result<(String, uuid::Uuid), &'static str>,
}

impl crate::hibernate::HibernatePlatform for SnapshotFakeHibernate {
    fn hold_for_hibernate(&self) {
        self.calls.lock().unwrap().push("hib-hold");
    }

    fn release_on_refusal(&self) {
        self.calls.lock().unwrap().push("hib-release-refusal");
    }

    fn ask_hibernate(&self) -> crate::hibernate::Pending<'_, io::Result<bool>> {
        Box::pin(async { Ok(true) })
    }

    fn wait_for_restore_and_rebind(
        &self,
    ) -> crate::hibernate::Pending<'_, Result<crate::hibernate::ReboundIdentity, String>> {
        self.calls.lock().unwrap().push("rebind");
        let result = self.rebind_result.clone();
        Box::pin(async move {
            let (new_token, env_id) = result.map_err(str::to_owned)?;
            let token = crate::DaemonAuthToken::new(&new_token).unwrap();
            Ok(crate::hibernate::ReboundIdentity {
                daemon_credential: token,
                environment_id: env_id,
                operation_generation: 1,
                projection: None,
                defaults: None,
            })
        })
    }

    fn on_rebind_serving(&self) -> crate::hibernate::Pending<'_, ()> {
        self.calls.lock().unwrap().push("rebind-ok");
        Box::pin(async {})
    }

    fn check_pending_restore(&self) -> Result<crate::hibernate::PendingRestore, String> {
        match *self.restore_check.lock().unwrap() {
            FakeRestoreCheck::None => Ok(crate::hibernate::PendingRestore::None),
            FakeRestoreCheck::Pending => Ok(crate::hibernate::PendingRestore::Pending),
            FakeRestoreCheck::Error(msg) => Err(msg.to_owned()),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn capture_memory_suspend_triggers_fork_rebind_and_rotates_daemon_credential_without_report_wake()
 {
    use codewire_daemon_proto::daemon::v1::daemon_service_server::DaemonService as _;

    let temp = tempfile::tempdir().unwrap();
    let restore_check = Arc::new(Mutex::new(FakeRestoreCheck::None));
    let pending_restore = Arc::new(AtomicBool::new(false));
    let suspend_platform = Arc::new(SnapshotFakeSuspend {
        calls: Mutex::new(Vec::new()),
        snapshot_answer: Answer::Ok,
        fallback_answer: Answer::Ok,
        trigger_restore_on_pause: Some(Arc::clone(&pending_restore)),
    });
    let fork_env_id = uuid::Uuid::new_v4();
    let fork_token = "fork-rebound-daemon-token";
    let hibernate_platform = Arc::new(SnapshotFakeHibernate {
        restore_check: Arc::clone(&restore_check),
        calls: Mutex::new(Vec::new()),
        rebind_result: Ok((fork_token.to_owned(), fork_env_id)),
    });
    // Use a wrapper that maps the legacy AtomicBool trigger onto FakeRestoreCheck::Pending.
    struct TriggeringHibernate {
        flag: Arc<AtomicBool>,
        inner: Arc<SnapshotFakeHibernate>,
    }
    impl crate::hibernate::HibernatePlatform for TriggeringHibernate {
        fn hold_for_hibernate(&self) {
            self.inner.hold_for_hibernate();
        }
        fn release_on_refusal(&self) {
            self.inner.release_on_refusal();
        }
        fn ask_hibernate(&self) -> crate::hibernate::Pending<'_, io::Result<bool>> {
            self.inner.ask_hibernate()
        }
        fn wait_for_restore_and_rebind(
            &self,
        ) -> crate::hibernate::Pending<'_, Result<crate::hibernate::ReboundIdentity, String>>
        {
            self.inner.wait_for_restore_and_rebind()
        }
        fn on_rebind_serving(&self) -> crate::hibernate::Pending<'_, ()> {
            self.inner.on_rebind_serving()
        }
        fn check_pending_restore(&self) -> Result<crate::hibernate::PendingRestore, String> {
            if self.flag.load(Ordering::SeqCst) {
                Ok(crate::hibernate::PendingRestore::Pending)
            } else {
                self.inner.check_pending_restore()
            }
        }
    }
    let cgroups = own_cgroups("/workload/workspace");
    let daemon = service(temp.path())
        .with_suspend_for_test(
            Suspend::new(Arc::clone(&suspend_platform) as Arc<dyn SuspendPlatform>)
                .with_own_cgroups(cgroups.path()),
        )
        .with_hibernate_for_test(
            crate::hibernate::Hibernate::new(Arc::new(TriggeringHibernate {
                flag: pending_restore,
                inner: Arc::clone(&hibernate_platform),
            }))
            .with_own_cgroups(cgroups.path()),
        );

    let mut req = tonic::Request::new(codewire_daemon_proto::daemon::v1::SuspendRequest {
        capture_memory: true,
    });
    req.metadata_mut().insert(
        codewire_daemon_proto::DAEMON_AUTH_TOKEN_HEADER,
        TOKEN.parse().unwrap(),
    );
    assert!(daemon.suspend(req).await.unwrap().into_inner().accepted);

    run_for(ANSWER_LEAD + Duration::from_millis(50)).await;

    // Must NOT release source's platform quiet or call source's report_wake!
    assert_eq!(suspend_platform.calls(), ["hold", "ask-snapshot"]);
    assert_eq!(
        hibernate_platform.calls.lock().unwrap().as_slice(),
        ["hib-hold", "rebind", "rebind-ok"]
    );
    // Source Pod's credential is rejected; fork Pod's credential is accepted.
    assert_eq!(
        daemon
            .get_health(health_request(Some(TOKEN)))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    daemon
        .get_health(health_request(Some(fork_token)))
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn suspend_wake_fails_closed_on_restore_check_error() {
    use codewire_daemon_proto::daemon::v1::daemon_service_server::DaemonService as _;

    let temp = tempfile::tempdir().unwrap();
    let suspend_platform = Arc::new(SnapshotFakeSuspend {
        calls: Mutex::new(Vec::new()),
        snapshot_answer: Answer::Ok,
        fallback_answer: Answer::Ok,
        trigger_restore_on_pause: None,
    });
    let hibernate_platform = Arc::new(SnapshotFakeHibernate {
        restore_check: Arc::new(Mutex::new(FakeRestoreCheck::Error(
            "parse restore settings file: invalid JSON",
        ))),
        calls: Mutex::new(Vec::new()),
        rebind_result: Ok(("unused-token".to_owned(), uuid::Uuid::new_v4())),
    });
    let cgroups = own_cgroups("/workload/workspace");
    let daemon = service(temp.path())
        .with_suspend_for_test(
            Suspend::new(Arc::clone(&suspend_platform) as Arc<dyn SuspendPlatform>)
                .with_own_cgroups(cgroups.path()),
        )
        .with_hibernate_for_test(
            crate::hibernate::Hibernate::new(
                Arc::clone(&hibernate_platform) as Arc<dyn crate::hibernate::HibernatePlatform>
            )
            .with_own_cgroups(cgroups.path()),
        );

    let mut req = tonic::Request::new(codewire_daemon_proto::daemon::v1::SuspendRequest {
        capture_memory: true,
    });
    req.metadata_mut().insert(
        codewire_daemon_proto::DAEMON_AUTH_TOKEN_HEADER,
        TOKEN.parse().unwrap(),
    );
    assert!(daemon.suspend(req).await.unwrap().into_inner().accepted);

    run_for(ANSWER_LEAD + Duration::from_millis(50)).await;

    // Must fail closed: never release PlatformQuiet, never call report_wake,
    // hold hibernate, and wipe the source daemon credential.
    assert_eq!(suspend_platform.calls(), ["hold", "ask-snapshot"]);
    assert_eq!(
        hibernate_platform.calls.lock().unwrap().as_slice(),
        ["hib-hold"]
    );
    // While closed after begin_hosted_rebind, the daemon refuses all RPCs with Unavailable.
    assert_eq!(
        daemon
            .get_health(health_request(Some(TOKEN)))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
}

#[tokio::test(start_paused = true)]
async fn suspend_wake_leaves_daemon_closed_when_snapshot_rebind_fails() {
    use codewire_daemon_proto::daemon::v1::daemon_service_server::DaemonService as _;

    let temp = tempfile::tempdir().unwrap();
    let suspend_platform = Arc::new(SnapshotFakeSuspend {
        calls: Mutex::new(Vec::new()),
        snapshot_answer: Answer::Ok,
        fallback_answer: Answer::Ok,
        trigger_restore_on_pause: None,
    });
    let hibernate_platform = Arc::new(SnapshotFakeHibernate {
        restore_check: Arc::new(Mutex::new(FakeRestoreCheck::Pending)),
        calls: Mutex::new(Vec::new()),
        rebind_result: Err("bind workspace refused"),
    });
    let cgroups = own_cgroups("/workload/workspace");
    let daemon = service(temp.path())
        .with_suspend_for_test(
            Suspend::new(Arc::clone(&suspend_platform) as Arc<dyn SuspendPlatform>)
                .with_own_cgroups(cgroups.path()),
        )
        .with_hibernate_for_test(
            crate::hibernate::Hibernate::new(
                Arc::clone(&hibernate_platform) as Arc<dyn crate::hibernate::HibernatePlatform>
            )
            .with_own_cgroups(cgroups.path()),
        );

    let mut req = tonic::Request::new(codewire_daemon_proto::daemon::v1::SuspendRequest {
        capture_memory: true,
    });
    req.metadata_mut().insert(
        codewire_daemon_proto::DAEMON_AUTH_TOKEN_HEADER,
        TOKEN.parse().unwrap(),
    );
    assert!(daemon.suspend(req).await.unwrap().into_inner().accepted);

    run_for(ANSWER_LEAD + Duration::from_millis(50)).await;

    // Must remain closed without calling release, report_wake, or rebind-ok.
    assert_eq!(suspend_platform.calls(), ["hold", "ask-snapshot"]);
    assert_eq!(
        hibernate_platform.calls.lock().unwrap().as_slice(),
        ["hib-hold", "rebind"]
    );
    assert_eq!(
        daemon
            .get_health(health_request(Some(TOKEN)))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
}

#[tokio::test(start_paused = true)]
async fn request_pause_does_not_call_ask_pause_when_restore_is_pending_or_errored() {
    use codewire_daemon_proto::daemon::v1::daemon_service_server::DaemonService as _;

    for check in [
        FakeRestoreCheck::Pending,
        FakeRestoreCheck::Error("corrupt restore settings"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let suspend_platform = Arc::new(SnapshotFakeSuspend {
            calls: Mutex::new(Vec::new()),
            snapshot_answer: Answer::Fails,
            fallback_answer: Answer::Ok,
            trigger_restore_on_pause: None,
        });
        let fork_token = "fork-after-snapshot-eof-token";
        let hibernate_platform = Arc::new(SnapshotFakeHibernate {
            restore_check: Arc::new(Mutex::new(check.clone())),
            calls: Mutex::new(Vec::new()),
            rebind_result: Ok((fork_token.to_owned(), uuid::Uuid::new_v4())),
        });
        let cgroups = own_cgroups("/workload/workspace");
        let daemon = service(temp.path())
            .with_suspend_for_test(
                Suspend::new(Arc::clone(&suspend_platform) as Arc<dyn SuspendPlatform>)
                    .with_own_cgroups(cgroups.path()),
            )
            .with_hibernate_for_test(
                crate::hibernate::Hibernate::new(
                    Arc::clone(&hibernate_platform) as Arc<dyn crate::hibernate::HibernatePlatform>
                )
                .with_own_cgroups(cgroups.path()),
            );

        let mut req = tonic::Request::new(codewire_daemon_proto::daemon::v1::SuspendRequest {
            capture_memory: true,
        });
        req.metadata_mut().insert(
            codewire_daemon_proto::DAEMON_AUTH_TOKEN_HEADER,
            TOKEN.parse().unwrap(),
        );
        assert!(daemon.suspend(req).await.unwrap().into_inner().accepted);

        run_for(ANSWER_LEAD + Duration::from_millis(50)).await;

        // Must NOT fall back to plain ask_pause when a restore is pending or errored.
        assert_eq!(suspend_platform.calls(), ["hold", "ask-snapshot"]);
        match check {
            FakeRestoreCheck::Pending => {
                assert_eq!(
                    hibernate_platform.calls.lock().unwrap().as_slice(),
                    ["hib-hold", "rebind", "rebind-ok"]
                );
            }
            FakeRestoreCheck::Error(_) => {
                assert_eq!(
                    hibernate_platform.calls.lock().unwrap().as_slice(),
                    ["hib-hold"]
                );
            }
            FakeRestoreCheck::None => unreachable!(),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn capture_memory_suspend_falls_back_to_plain_suspend_when_runtime_declines_snapshot() {
    use codewire_daemon_proto::daemon::v1::daemon_service_server::DaemonService as _;

    let temp = tempfile::tempdir().unwrap();
    let suspend_platform = Arc::new(SnapshotFakeSuspend {
        calls: Mutex::new(Vec::new()),
        snapshot_answer: Answer::Fails,
        fallback_answer: Answer::Ok,
        trigger_restore_on_pause: None,
    });
    let cgroups = own_cgroups("/workload/workspace");
    let daemon = service(temp.path()).with_suspend_for_test(
        Suspend::new(Arc::clone(&suspend_platform) as Arc<dyn SuspendPlatform>)
            .with_own_cgroups(cgroups.path()),
    );

    let mut req = tonic::Request::new(codewire_daemon_proto::daemon::v1::SuspendRequest {
        capture_memory: true,
    });
    req.metadata_mut().insert(
        codewire_daemon_proto::DAEMON_AUTH_TOKEN_HEADER,
        TOKEN.parse().unwrap(),
    );
    assert!(daemon.suspend(req).await.unwrap().into_inner().accepted);

    run_for(ANSWER_LEAD + Duration::from_millis(50)).await;
    assert_eq!(
        suspend_platform.calls(),
        ["hold", "ask-snapshot", "ask-pause"]
    );
}

#[tokio::test(start_paused = true)]
async fn note_awake_during_in_flight_refused_ask_pause_still_reports_wake() {
    struct DelayedRefusalPlatform {
        calls: Mutex<Vec<&'static str>>,
        ask_started: tokio::sync::Notify,
        release_ask: tokio::sync::Notify,
    }

    impl SuspendPlatform for DelayedRefusalPlatform {
        fn hold(&self) {
            self.calls.lock().unwrap().push("hold");
        }

        fn release(&self) {
            self.calls.lock().unwrap().push("release");
        }

        fn ask_pause(&self) -> Pending<'_, io::Result<bool>> {
            self.calls.lock().unwrap().push("ask");
            self.ask_started.notify_one();
            Box::pin(async move {
                self.release_ask.notified().await;
                Ok(false)
            })
        }

        fn report_wake(&self) -> Pending<'_, ()> {
            self.calls.lock().unwrap().push("report");
            Box::pin(async {})
        }
    }

    let platform = Arc::new(DelayedRefusalPlatform {
        calls: Mutex::default(),
        ask_started: tokio::sync::Notify::new(),
        release_ask: tokio::sync::Notify::new(),
    });
    let cgroups = own_cgroups("/workload/workspace");
    let bridge = CredentialBridge::new(None);
    let suspend = Suspend::new(Arc::clone(&platform) as Arc<dyn SuspendPlatform>)
        .with_own_cgroups(cgroups.path())
        .with_wall_clock(fake_wall_clock);

    assert!(suspend.begin(&bridge).await.unwrap());
    run_for(ANSWER_LEAD + Duration::from_millis(5)).await;
    assert_eq!(*platform.calls.lock().unwrap(), ["hold", "ask"]);

    // Resume arrives while ask_pause is in flight and pod-runtime refuses the
    // stale suspend request; daemon must still release and report wake.
    suspend.note_awake();
    platform.release_ask.notify_one();
    run_for(Duration::from_millis(10)).await;

    assert_eq!(
        *platform.calls.lock().unwrap(),
        ["hold", "ask", "release", "report"]
    );
    assert!(bridge.owner_for_test().epoch_token().is_some());
}

#[tokio::test]
async fn credential_bridge_during_answer_lead_does_not_cancel_suspend() {
    use codewire_daemon_proto::codewire::bridge::v1 as bridge_v1;
    use codewire_daemon_proto::daemon::v1::daemon_service_client::DaemonServiceClient;
    use codewire_daemon_proto::daemon::v1::daemon_service_server::DaemonServiceServer;
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;

    let temp = tempfile::tempdir().unwrap();
    let platform = FakePlatform::new(Answer::Ok);
    let cgroups = own_cgroups("/workload/workspace");
    let daemon = service(temp.path()).with_suspend_for_test(suspend(&platform, &cgroups));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(DaemonServiceServer::new(daemon))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
    });

    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = DaemonServiceClient::new(channel);

    assert!(
        client
            .suspend(suspend_request(Some(TOKEN)))
            .await
            .unwrap()
            .into_inner()
            .accepted
    );
    assert_eq!(platform.calls(), ["hold"]);

    // Mid-ANSWER_LEAD, a peer replica's credential_relay attempts to open a
    // CredentialBridge stream. It must be refused cleanly without cancelling
    // the in-flight suspend.
    tokio::time::sleep(ANSWER_LEAD / 3).await;
    let (_tx, rx) = tokio::sync::mpsc::channel::<bridge_v1::CredentialBridgeHostMessage>(1);
    let mut bridge_req = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(rx));
    bridge_req.metadata_mut().insert(
        codewire_daemon_proto::DAEMON_AUTH_TOKEN_HEADER,
        TOKEN.parse().unwrap(),
    );
    let err = client.credential_bridge(bridge_req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);

    // After ANSWER_LEAD elapses, the suspend proceeds to ask_pause instead of
    // cancelling and reporting wake.
    tokio::time::sleep(ANSWER_LEAD + Duration::from_millis(50)).await;
    assert_eq!(platform.calls(), ["hold", "ask"]);

    server.abort();
}

#[tokio::test(start_paused = true)]
async fn capture_memory_suspend_uses_shorter_snapshot_answer_lead() {
    use codewire_daemon_proto::daemon::v1::daemon_service_server::DaemonService as _;

    let temp = tempfile::tempdir().unwrap();
    let suspend_platform = Arc::new(SnapshotFakeSuspend {
        calls: Mutex::new(Vec::new()),
        snapshot_answer: Answer::Ok,
        fallback_answer: Answer::Ok,
        trigger_restore_on_pause: None,
    });
    let cgroups = own_cgroups("/workload/workspace");
    let daemon = service(temp.path()).with_suspend_for_test(
        Suspend::new(Arc::clone(&suspend_platform) as Arc<dyn SuspendPlatform>)
            .with_own_cgroups(cgroups.path()),
    );

    let mut req = tonic::Request::new(codewire_daemon_proto::daemon::v1::SuspendRequest {
        capture_memory: true,
    });
    req.metadata_mut().insert(
        codewire_daemon_proto::DAEMON_AUTH_TOKEN_HEADER,
        TOKEN.parse().unwrap(),
    );
    assert!(daemon.suspend(req).await.unwrap().into_inner().accepted);

    // Fires right after SNAPSHOT_ANSWER_LEAD (10ms), well before plain ANSWER_LEAD (100ms).
    run_for(SNAPSHOT_ANSWER_LEAD + Duration::from_millis(5)).await;
    assert_eq!(suspend_platform.calls(), ["hold", "ask-snapshot"]);
}
