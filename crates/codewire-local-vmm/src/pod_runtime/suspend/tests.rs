use std::sync::Mutex;

use codewire_vmm_guest_probe::hosted_control::HOSTED_API_PROXY_VSOCK_PORT;
use codewire_vmm_guest_probe::vsock_auth::{VsockRelayPreface, write_preface};
use uuid::Uuid;

use super::*;

fn test_suspend_preface() -> VsockRelayPreface {
    VsockRelayPreface::derive(
        &"s".repeat(64),
        Uuid::from_u128(7784),
        7,
        HOSTED_SUSPEND_VSOCK_PORT,
    )
    .expect("derive test suspend preface")
}

/// Every await in these tests is bounded by this.
const BOUND: Duration = Duration::from_secs(30);

/// A VM that records what was asked of it, in order.
#[derive(Clone, Default)]
struct FakeVm {
    calls: Arc<Mutex<Vec<String>>>,
    snapshot_sync_flags: Arc<Mutex<Vec<bool>>>,
    fail_freeze: bool,
    fail_snapshot: bool,
    snapshot_entered: Option<Arc<tokio::sync::Notify>>,
    snapshot_release: Option<Arc<tokio::sync::Notify>>,
    on_clear_snapshot: Option<Arc<dyn Fn() + Send + Sync>>,
    snapshot_hashes: Option<(String, String, u64)>,
}

impl FakeVm {
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn note(&self, call: String) {
        self.calls.lock().unwrap().push(call);
    }
}

impl PausableVm for FakeVm {
    async fn freeze_and_pause(&self, _: Uuid) -> Result<(), PodRuntimeError> {
        if self.fail_freeze {
            return Err(PodRuntimeError::GuestFailed("the freeze failed".to_owned()));
        }
        self.note("pause".to_owned());
        Ok(())
    }

    async fn capture_snapshot_while_paused(
        &self,
        operation: Uuid,
    ) -> Result<RestoreBoot, PodRuntimeError> {
        self.note("snapshot".to_owned());
        if let Some(entered) = self.snapshot_entered.as_ref() {
            entered.notify_one();
        }
        if let Some(release) = self.snapshot_release.as_ref() {
            release.notified().await;
        }
        if self.fail_snapshot {
            return Err(PodRuntimeError::GuestFailed(
                "vm.snapshot failed".to_owned(),
            ));
        }
        let (config_sha256, state_sha256, memory_bytes) = self
            .snapshot_hashes
            .clone()
            .unwrap_or_else(|| ("a".repeat(64), "b".repeat(64), 8192));
        Ok(RestoreBoot {
            checkpoint_id: operation,
            source_environment_id: super::super::POD_VM_ID,
            config_sha256,
            state_sha256,
            memory_bytes,
            setup_disk_bytes: None,
            vmm_sha256: "c".repeat(64),
            source_generation: 7,
            skill_snapshot_sha256: None,
            environment_projection_sha256: None,
            managed_credential_clients: Default::default(),
            docker: false,
            unified_disk: false,
            cw_runtime_catalog_generation: None,
            daemon_vsock_port: 7777,
            intercept: false,
            image_disk: Some(crate::runner::CheckpointImageDisk {
                image_disk_id: "1".repeat(64),
                build_id: "2".repeat(32),
            }),
            bound_secrets: Default::default(),
            state_identity: None,
            state_bytes: None,
            sealed_verified: false,
        })
    }

    async fn capture_snapshot_while_paused_with_sync(
        &self,
        operation: Uuid,
        sync_files: bool,
    ) -> Result<RestoreBoot, PodRuntimeError> {
        self.snapshot_sync_flags.lock().unwrap().push(sync_files);
        self.capture_snapshot_while_paused(operation).await
    }

    fn clear_snapshot_files(&self) {
        if let Some(hook) = self.on_clear_snapshot.as_ref() {
            hook();
        }
        self.note("clear-snapshot".to_owned());
    }

    async fn resume(&self) -> Result<(), PodRuntimeError> {
        self.note("resume".to_owned());
        Ok(())
    }

    async fn thaw(&self, _: Uuid) -> Result<(), PodRuntimeError> {
        self.note("thaw".to_owned());
        Ok(())
    }

    async fn deliver_tokens(&self, tokens: &HostedTokens) -> Result<(), PodRuntimeError> {
        self.note(format!("deliver {}", tokens.binding));
        Ok(())
    }
}

type Current = Arc<Mutex<HostedTokens>>;
type Records = Arc<Mutex<Vec<Record>>>;

/// A fresh fake VM, kubelet tokens reading "first", and no records.
fn parts() -> (FakeVm, Current, Records) {
    (
        FakeVm::default(),
        Arc::new(Mutex::new(tokens("first"))),
        Arc::default(),
    )
}

fn tokens(binding: &str) -> HostedTokens {
    HostedTokens {
        binding: binding.to_owned(),
        credential: None,
        egress: None,
        inline_binding: None,
        target_state_disk_bytes: None,
    }
}

/// A suspender over `vm` whose kubelet tokens read as `current`, and whose
/// records land in `records`.
fn suspender(vm: &FakeVm, current: &Current, records: &Records) -> Suspender<FakeVm> {
    let current = Arc::clone(current);
    let records = Arc::clone(records);
    Suspender::new(
        vm.clone(),
        7,
        tokens("first"),
        Box::new(move || Ok(current.lock().unwrap().clone())),
        Box::new(move |record| records.lock().unwrap().push(*record)),
    )
}

/// Sends `request` as guest PID 1's authenticated relay would and returns the
/// host's answer.
async fn ask(suspender: &Suspender<FakeVm>, request: &[u8]) -> Vec<u8> {
    let preface = test_suspend_preface();
    let (mut guest, host) = tokio::io::duplex(128);
    write_preface(&mut guest, &preface).await.unwrap();
    guest.write_all(request).await.unwrap();
    let answered = tokio::time::timeout(BOUND, answer(host, suspender, &preface));
    let (result, reply) = tokio::join!(answered, async {
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(BOUND, guest.read_to_end(&mut reply)).await;
        reply
    });
    result.expect("the answer hung").unwrap();
    reply
}

fn events(records: &Records) -> Vec<(PauseEvent, u64, u64)> {
    records
        .lock()
        .unwrap()
        .iter()
        .filter_map(|record| match record {
            Record::Pause(record) => Some((record.event, record.generation, record.sequence)),
            Record::State(_) => None,
        })
        .collect()
}

/// The state records written, as (sequence, paused).
fn states(records: &Records) -> Vec<(u64, bool)> {
    records
        .lock()
        .unwrap()
        .iter()
        .filter_map(|record| match record {
            Record::State(state) => Some((state.sequence, state.paused)),
            Record::Pause(_) => None,
        })
        .collect()
}

#[tokio::test]
async fn a_guests_request_is_answered_then_the_vm_freezes_and_pauses() {
    let (vm, current, records) = parts();
    let suspender = suspender(&vm, &current, &records);
    assert_eq!(ask(&suspender, HOSTED_SUSPEND_REQUEST).await, b"ok\n");
    assert_eq!(vm.calls(), ["pause"]);
    assert!(suspender.is_paused().await);
    assert_eq!(events(&records), [(PauseEvent::Paused, 7, 1)]);
}

#[tokio::test]
async fn a_request_while_paused_is_refused_and_nothing_the_guest_sends_resumes() {
    let (vm, current, records) = parts();
    let suspender = suspender(&vm, &current, &records);
    assert_eq!(ask(&suspender, HOSTED_SUSPEND_REQUEST).await, b"ok\n");
    assert_eq!(ask(&suspender, HOSTED_SUSPEND_REQUEST).await, b"no\n");
    // Anything else on the guest's port is closed unanswered and does nothing.
    for other in [&b"resume\n\n"[..], b"suspend", b"SUSPEND\n", b""] {
        assert_eq!(ask(&suspender, other).await, b"");
    }
    assert_eq!(vm.calls(), ["pause"]);
    assert!(suspender.is_paused().await);
    assert_eq!(events(&records), [(PauseEvent::Paused, 7, 1)]);
}

#[tokio::test]
async fn a_freeze_that_fails_leaves_the_vm_running_and_records_nothing() {
    let vm = FakeVm {
        fail_freeze: true,
        ..FakeVm::default()
    };
    let (_, current, records) = parts();
    let suspender = suspender(&vm, &current, &records);
    let (_guest, host) = tokio::io::duplex(64);
    let paused = tokio::time::timeout(BOUND, suspender.suspend(|_| async {}))
        .await
        .unwrap();
    assert!(paused.is_err());
    drop(host);
    assert!(!suspender.is_paused().await);
    assert!(events(&records).is_empty());
}

/// Renewals while paused are held; a wake resumes the vCPUs, delivers them
/// while the workload is still frozen, then thaws it.
#[tokio::test]
async fn a_wake_delivers_tokens_renewed_while_paused_before_the_thaw() {
    let (vm, current, records) = parts();
    let suspender = suspender(&vm, &current, &records);
    assert_eq!(ask(&suspender, HOSTED_SUSPEND_REQUEST).await, b"ok\n");
    *current.lock().unwrap() = tokens("renewed");
    tokio::time::timeout(BOUND, suspender.refresh())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(vm.calls(), ["pause"], "a renewal reached a paused guest");
    let woke = tokio::time::timeout(BOUND, suspender.wake())
        .await
        .unwrap()
        .unwrap();
    assert!(woke);
    assert_eq!(vm.calls(), ["pause", "resume", "deliver renewed", "thaw"]);
    assert_eq!(
        events(&records),
        [(PauseEvent::Paused, 7, 1), (PauseEvent::Resumed, 7, 2)]
    );
    // Delivered once: the next tick finds nothing new.
    tokio::time::timeout(BOUND, suspender.refresh())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(vm.calls().len(), 4);
}

#[tokio::test]
async fn a_wake_of_a_running_vm_does_nothing_and_a_running_vm_gets_renewals_at_once() {
    let (vm, current, records) = parts();
    let suspender = suspender(&vm, &current, &records);
    let woke = tokio::time::timeout(BOUND, suspender.wake())
        .await
        .unwrap()
        .unwrap();
    assert!(!woke);
    *current.lock().unwrap() = tokens("renewed");
    tokio::time::timeout(BOUND, suspender.refresh())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(vm.calls(), ["deliver renewed"]);
    assert!(events(&records).is_empty());
}

/// A stop of a paused VM (SIGTERM, or idle stop) wakes it first, so the
/// guest shuts down cleanly; the stop runs after the thaw.
#[tokio::test]
async fn a_stop_wakes_a_paused_vm_before_it_stops() {
    let (vm, current, records) = parts();
    let suspender = suspender(&vm, &current, &records);
    assert_eq!(ask(&suspender, HOSTED_SUSPEND_REQUEST).await, b"ok\n");
    let stopped = tokio::time::timeout(
        BOUND,
        stop_awake(&suspender, async {
            vm.note("stop".to_owned());
            "stopped"
        }),
    )
    .await
    .unwrap();
    assert_eq!(stopped, "stopped");
    assert_eq!(vm.calls(), ["pause", "resume", "thaw", "stop"]);
    assert_eq!(
        events(&records),
        [(PauseEvent::Paused, 7, 1), (PauseEvent::Resumed, 7, 2)]
    );
}

/// A pause and a wake never interleave: a wake that arrives while a request
/// is being answered waits for the pause, then resumes.
#[tokio::test]
async fn a_wake_during_a_pause_waits_for_it_then_resumes() {
    let (vm, current, records) = parts();
    let suspender = Arc::new(suspender(&vm, &current, &records));
    let (answering, answered) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let pausing = {
        let suspender = Arc::clone(&suspender);
        tokio::spawn(async move {
            suspender
                .suspend(|_| async move {
                    answering.send(()).unwrap();
                    released.await.unwrap();
                })
                .await
        })
    };
    tokio::time::timeout(BOUND, answered)
        .await
        .unwrap()
        .unwrap();
    let waking = {
        let suspender = Arc::clone(&suspender);
        tokio::spawn(async move { suspender.wake().await })
    };
    release.send(()).unwrap();
    assert!(
        tokio::time::timeout(BOUND, pausing)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    );
    assert!(
        tokio::time::timeout(BOUND, waking)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    );
    assert_eq!(vm.calls(), ["pause", "resume", "thaw"]);
}

#[test]
fn a_record_is_one_marked_line_no_guest_line_can_start_with() {
    let record = PauseRecord {
        event: PauseEvent::Resumed,
        generation: 3,
        sequence: 2,
        at_unix_ms: 1_764_000_000_000,
    };
    assert_eq!(
        record.line(),
        "standard runtime: vm-pause-record {\"event\":\"resumed\",\"generation\":3,\"sequence\":2,\"at_unix_ms\":1764000000000}"
    );
    // Every line of guest output starts with the guest log's prefix.
    assert!(!RECORD_MARKER.starts_with(super::super::guest_log::PREFIX));
    assert!(!record.line().contains('\n'));

    let state = StateRecord {
        generation: 3,
        sequence: 2,
        paused: false,
        since_unix_ms: 1_764_000_000_000,
    };
    assert_eq!(
        Record::State(state).line(),
        "standard runtime: vm-pause-state {\"generation\":3,\"sequence\":2,\"state\":\"running\",\"since_unix_ms\":1764000000000}"
    );
    let paused = StateRecord {
        paused: true,
        ..state
    };
    assert!(paused.line().contains("\"state\":\"paused\""));
    assert!(!STATE_MARKER.starts_with(super::super::guest_log::PREFIX));
    assert!(!paused.line().contains('\n'));
}

#[tokio::test(start_paused = true)]
async fn the_state_is_written_at_each_pause_and_resume_and_every_interval_paused_or_not() {
    let (vm, current, records) = parts();
    let suspender = suspender(&vm, &current, &records);
    // The first tick writes the boot's state: no record yet, running.
    suspender.write_state_when_due().await;
    suspender.write_state_when_due().await;
    assert_eq!(states(&records), [(0, false)]);
    let Some(Record::State(first)) = records.lock().unwrap().first().copied() else {
        panic!("no state record");
    };
    assert_eq!((first.generation, first.sequence), (7, 0));

    tokio::time::advance(STATE_RECORD_INTERVAL).await;
    suspender.write_state_when_due().await;
    assert_eq!(states(&records), [(0, false), (0, false)]);

    // A pause writes its record, then the state it leaves.
    assert_eq!(ask(&suspender, HOSTED_SUSPEND_REQUEST).await, b"ok\n");
    let pause = records.lock().unwrap()[2..].to_vec();
    let [Record::Pause(paused), Record::State(state)] = &pause[..] else {
        panic!("a pause writes its record then the state: {pause:?}");
    };
    assert_eq!((state.sequence, state.paused), (1, true));
    assert_eq!(state.since_unix_ms, paused.at_unix_ms);

    // Paused, the state is still written every interval, and only then.
    tokio::time::advance(STATE_RECORD_INTERVAL - Duration::from_millis(1)).await;
    suspender.write_state_when_due().await;
    assert_eq!(states(&records).len(), 3);
    tokio::time::advance(Duration::from_millis(1)).await;
    suspender.write_state_when_due().await;
    assert_eq!(
        states(&records),
        [(0, false), (0, false), (1, true), (1, true)]
    );

    assert!(suspender.wake().await.unwrap());
    assert_eq!(
        states(&records),
        [(0, false), (0, false), (1, true), (1, true), (2, false)]
    );
    assert_eq!(
        events(&records),
        [(PauseEvent::Paused, 7, 1), (PauseEvent::Resumed, 7, 2)]
    );
}

#[tokio::test]
async fn requests_are_answered_at_most_once_a_second() {
    let directory = tempfile::tempdir().unwrap();
    let vsock_socket = directory.path().join("vsock");
    let (vm, current, records) = parts();
    let suspender = Arc::new(suspender(&vm, &current, &records));
    let preface = test_suspend_preface();
    let listening = listen(
        &vsock_socket,
        Arc::clone(&suspender),
        Arc::new(HibernateControl::normal()),
        None,
        preface.clone(),
    )
    .unwrap();
    let path = super::super::guest_log::host_socket(&vsock_socket, HOSTED_SUSPEND_VSOCK_PORT);

    let mut answered = Vec::new();
    for _ in 0..3 {
        let preface = preface.clone();
        let asked = async {
            let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
            write_preface(&mut stream, &preface).await.unwrap();
            stream.write_all(HOSTED_SUSPEND_REQUEST).await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            reply
        };
        let reply = tokio::time::timeout(BOUND, asked)
            .await
            .expect("the request hung");
        answered.push((reply, std::time::Instant::now()));
    }
    listening.abort();

    let replies: Vec<&[u8]> = answered.iter().map(|(reply, _)| &reply[..]).collect();
    assert_eq!(replies, [&b"ok\n"[..], b"no\n", b"no\n"]);
    // Measured at the guest's end, so allow for scheduling; unpaced, the
    // three answers come within milliseconds.
    for pair in answered.windows(2) {
        let gap = pair[1].1 - pair[0].1;
        assert!(
            gap >= ANSWER_INTERVAL - Duration::from_millis(100),
            "answered {gap:?} after the last"
        );
    }
    assert_eq!(vm.calls(), ["pause"]);
}

/// The guest's end of the VM's hybrid vsock socket: answers each CONNECT,
/// notes the join in `vm`'s calls, then echoes.
async fn fake_guest_ingress(listener: tokio::net::UnixListener, vm: FakeVm) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let vm = vm.clone();
        tokio::spawn(async move {
            let mut line = Vec::new();
            loop {
                let mut byte = [0_u8; 1];
                if stream.read_exact(&mut byte).await.is_err() {
                    return;
                }
                if byte[0] == b'\n' {
                    break;
                }
                line.push(byte[0]);
            }
            vm.note(format!("join {}", String::from_utf8_lossy(&line)));
            stream.write_all(b"OK 1\n").await.unwrap();
            let (mut read, mut write) = stream.split();
            let _ = tokio::io::copy(&mut read, &mut write).await;
        });
    }
}

/// A connection on either published port wakes a paused VM, and reaches the
/// guest only after the thaw; its bytes then flow both ways.
#[tokio::test]
async fn a_connection_on_a_published_port_wakes_the_vm_before_it_reaches_the_guest() {
    for (_, ingress) in super::super::hosted::PUBLISHED_PORTS {
        let (vm, current, records) = parts();
        let suspender = Arc::new(suspender(&vm, &current, &records));
        assert_eq!(ask(&suspender, HOSTED_SUSPEND_REQUEST).await, b"ok\n");

        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("vsock.sock");
        let ingress_listener = tokio::net::UnixListener::bind(&socket).unwrap();
        // The runner admits only a socket of its own user's, mode 0600.
        std::fs::set_permissions(&socket, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let guest = tokio::spawn(fake_guest_ingress(ingress_listener, vm.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let serving = tokio::spawn(super::super::hosted::serve_published(
            listener,
            socket,
            ingress,
            Arc::clone(&suspender),
            None,
        ));

        let mut client = tokio::time::timeout(BOUND, tokio::net::TcpStream::connect(address))
            .await
            .unwrap()
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut echoed = [0_u8; 4];
        tokio::time::timeout(BOUND, client.read_exact(&mut echoed))
            .await
            .expect("the connection never reached the guest")
            .unwrap();
        assert_eq!(&echoed, b"ping");
        assert_eq!(
            vm.calls(),
            [
                "pause".to_owned(),
                "resume".to_owned(),
                "thaw".to_owned(),
                format!("join CONNECT {ingress}")
            ]
        );
        assert!(!suspender.is_paused().await);
        serving.abort();
        guest.abort();
    }
}

async fn ask_with_hibernate(
    suspender: &Suspender<FakeVm>,
    hibernate: &HibernateControl,
    bound_notify: Option<&tokio::sync::Notify>,
    request: &[u8],
) -> Vec<u8> {
    let preface = test_suspend_preface();
    let (mut guest, host) = tokio::io::duplex(128);
    write_preface(&mut guest, &preface).await.unwrap();
    guest.write_all(request).await.unwrap();
    let answered = tokio::time::timeout(
        BOUND,
        answer_with_hibernate(host, suspender, hibernate, bound_notify, &preface),
    );
    let (result, reply) = tokio::join!(answered, async {
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(BOUND, guest.read_to_end(&mut reply)).await;
        reply
    });
    result.expect("the answer hung").unwrap();
    reply
}

/// cw-security (#6647, #6652): on vsock 7784, `rebind-ok\n` is refused on a
/// normal boot, accepted once on a restoring boot (never re-armable), and
/// `suspend\n` is refused once `hibernate\n` is armed.
#[tokio::test]
async fn vsock_7784_enforces_hibernate_and_one_shot_rebind_ok() {
    let (vm, current, records) = parts();
    let suspender = suspender(&vm, &current, &records);

    // Normal boot: rebind-ok is refused; hibernate arms once and blocks suspend.
    let normal = HibernateControl::normal();
    assert_eq!(
        ask_with_hibernate(&suspender, &normal, None, HOSTED_REBIND_COMPLETE_REQUEST).await,
        b"no\n"
    );
    assert_eq!(
        ask_with_hibernate(&suspender, &normal, None, HOSTED_HIBERNATE_REQUEST).await,
        b"ok\n"
    );
    assert!(normal.is_armed());
    assert_eq!(
        ask_with_hibernate(&suspender, &normal, None, HOSTED_HIBERNATE_REQUEST).await,
        b"no\n"
    );
    assert_eq!(
        ask_with_hibernate(&suspender, &normal, None, HOSTED_SUSPEND_REQUEST).await,
        b"no\n"
    );
    assert!(vm.calls().is_empty());

    // Restoring boot: hibernate refused before rebind-ok; rebind-ok accepted once only.
    let restoring = HibernateControl::awaiting_rebind();
    let rebind_notify = tokio::sync::Notify::new();
    assert_eq!(
        ask_with_hibernate(
            &suspender,
            &restoring,
            Some(&rebind_notify),
            HOSTED_HIBERNATE_REQUEST
        )
        .await,
        b"no\n"
    );
    assert_eq!(
        ask_with_hibernate(
            &suspender,
            &restoring,
            Some(&rebind_notify),
            HOSTED_REBIND_COMPLETE_REQUEST
        )
        .await,
        b"ok\n"
    );
    assert!(restoring.is_rebound());
    tokio::time::timeout(BOUND, rebind_notify.notified())
        .await
        .expect("rebind-ok must also notify bound_notify");
    assert_eq!(
        ask_with_hibernate(
            &suspender,
            &restoring,
            Some(&rebind_notify),
            HOSTED_REBIND_COMPLETE_REQUEST
        )
        .await,
        b"no\n"
    );
}

#[tokio::test]
async fn vsock_7784_bound_request_notifies_host_tailnet_including_stored_permit_before_wait() {
    const HANG_GUARD: Duration = Duration::from_secs(30);
    let directory = tempfile::tempdir().unwrap();
    let vsock_socket = directory.path().join("vsock");
    let (vm, current, records) = parts();
    let suspender = Arc::new(suspender(&vm, &current, &records));
    let hibernate = Arc::new(HibernateControl::normal());
    let bound_notify = Arc::new(tokio::sync::Notify::new());
    let preface = test_suspend_preface();
    let listening = listen(
        &vsock_socket,
        Arc::clone(&suspender),
        Arc::clone(&hibernate),
        Some(Arc::clone(&bound_notify)),
        preface.clone(),
    )
    .unwrap();
    let path = super::super::guest_log::host_socket(&vsock_socket, HOSTED_SUSPEND_VSOCK_PORT);

    // 1. Send `bound\n` over `suspend::listen` BEFORE any consumer polls
    // `bound_notify.notified().await` (matching a cold boot where the guest
    // finishes `BindWorkspace` before `HostTailnetGuard::spawn` runs).
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    write_preface(&mut stream, &preface).await.unwrap();
    stream.write_all(HOSTED_BOUND_REQUEST).await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(HANG_GUARD, stream.read_to_end(&mut reply))
        .await
        .expect("bound request hung")
        .unwrap();
    assert_eq!(reply, b"ok\n");
    assert!(vm.calls().is_empty());
    assert!(!suspender.is_paused().await);
    assert!(!hibernate.is_armed());

    // The stored permit in `Notify` resolves `notified().await` immediately.
    tokio::time::timeout(HANG_GUARD, bound_notify.notified())
        .await
        .expect("stored permit from bound\\n did not wake notified()");

    // 2. A subsequent `bound\n` wakes an actively waiting `notified()` task.
    let waiter = tokio::spawn({
        let bound_notify = Arc::clone(&bound_notify);
        async move {
            bound_notify.notified().await;
        }
    });
    tokio::task::yield_now().await;
    let mut stream_2 = tokio::net::UnixStream::connect(&path).await.unwrap();
    write_preface(&mut stream_2, &preface).await.unwrap();
    stream_2.write_all(HOSTED_BOUND_REQUEST).await.unwrap();
    let mut reply_2 = Vec::new();
    tokio::time::timeout(HANG_GUARD, stream_2.read_to_end(&mut reply_2))
        .await
        .expect("second bound request hung")
        .unwrap();
    assert_eq!(reply_2, b"ok\n");
    tokio::time::timeout(HANG_GUARD, waiter)
        .await
        .expect("active waiter did not wake on bound\\n")
        .unwrap();

    listening.abort();

    // Without host-terminated tailnet (`bound_notify = None`), `bound\n`
    // replies `no\n` cleanly.
    assert_eq!(
        ask_with_hibernate(&suspender, &hibernate, None, HOSTED_BOUND_REQUEST).await,
        b"no\n"
    );
}

/// #6790: orchestration knocks port `7777` to wake a paused warm-pool VM before
/// the guest daemon calls `BindWorkspace`. That knock must wake the VM without
/// notifying `bound_notify`, so `pod-runtime` does not race the guest on
/// orchestration's single per-Pod binding slot; port `2222` (dialed only after
/// the guest records its host key) still notifies `bound_notify` as fallback.
#[tokio::test]
async fn daemon_port_7777_wake_knock_wakes_vm_without_notifying_host_tailnet_while_ssh_port_notifies()
 {
    let (vm, current, records) = parts();
    let suspender = Arc::new(suspender(&vm, &current, &records));
    assert_eq!(ask(&suspender, HOSTED_SUSPEND_REQUEST).await, b"ok\n");

    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("vsock.sock");
    let ingress_listener = tokio::net::UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let guest = tokio::spawn(fake_guest_ingress(ingress_listener, vm.clone()));

    let bound_notify = Arc::new(tokio::sync::Notify::new());
    let daemon_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daemon_addr = daemon_listener.local_addr().unwrap();
    let daemon_serving = tokio::spawn(super::super::hosted::serve_published(
        daemon_listener,
        socket.clone(),
        codewire_vmm_guest_probe::hosted_control::HOSTED_DAEMON_INGRESS_VSOCK_PORT,
        Arc::clone(&suspender),
        super::super::hosted::bound_notify_for_published_port(7_777, Some(&bound_notify)),
    ));

    let mut wake_client = tokio::time::timeout(BOUND, tokio::net::TcpStream::connect(daemon_addr))
        .await
        .unwrap()
        .unwrap();
    wake_client.write_all(b"wake").await.unwrap();
    let mut echoed = [0_u8; 4];
    tokio::time::timeout(BOUND, wake_client.read_exact(&mut echoed))
        .await
        .expect("wake knock did not wake paused VM")
        .unwrap();
    assert_eq!(&echoed, b"wake");
    assert!(!suspender.is_paused().await);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), bound_notify.notified())
            .await
            .is_err(),
        "port 7777 wake knock must not notify host tailnet before the guest binds"
    );

    let ssh_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_addr = ssh_listener.local_addr().unwrap();
    let ssh_serving = tokio::spawn(super::super::hosted::serve_published(
        ssh_listener,
        socket,
        codewire_vmm_guest_probe::hosted_control::HOSTED_SSH_INGRESS_VSOCK_PORT,
        Arc::clone(&suspender),
        super::super::hosted::bound_notify_for_published_port(
            codewire_daemon_proto::WORKSPACE_SSH_PORT,
            Some(&bound_notify),
        ),
    ));

    let _ssh_client = tokio::time::timeout(BOUND, tokio::net::TcpStream::connect(ssh_addr))
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(BOUND, bound_notify.notified())
        .await
        .expect("port 2222 ingress must notify host tailnet");

    daemon_serving.abort();
    ssh_serving.abort();
    guest.abort();
}

/// Regression for #6920: an inbound connection accepted before `cw suspend`
/// (such as `PreviewUpstream`'s pooled `ForwardTcp` HTTP/1.1 stream) must wake
/// the suspended VM when new inbound bytes arrive, without requiring a fresh
/// TCP `accept()`.
#[tokio::test]
async fn inbound_bytes_on_an_already_open_published_connection_wake_a_suspended_vm() {
    let (vm, current, records) = parts();
    let suspender = Arc::new(suspender(&vm, &current, &records));

    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("vsock.sock");
    let ingress_listener = tokio::net::UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let guest = tokio::spawn(fake_guest_ingress(ingress_listener, vm.clone()));

    let daemon_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daemon_addr = daemon_listener.local_addr().unwrap();
    let daemon_serving = tokio::spawn(super::super::hosted::serve_published(
        daemon_listener,
        socket,
        codewire_vmm_guest_probe::hosted_control::HOSTED_DAEMON_INGRESS_VSOCK_PORT,
        Arc::clone(&suspender),
        None,
    ));

    // Open one connection while running and exchange bytes so it sits inside
    // `join_until_idle_waking`.
    let mut pooled = tokio::time::timeout(BOUND, tokio::net::TcpStream::connect(daemon_addr))
        .await
        .unwrap()
        .unwrap();
    pooled.write_all(b"ping").await.unwrap();
    let mut echoed = [0_u8; 4];
    tokio::time::timeout(BOUND, pooled.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"ping");

    // Suspend the VM while `pooled` stays open.
    assert_eq!(ask(&suspender, HOSTED_SUSPEND_REQUEST).await, b"ok\n");
    assert!(suspender.is_paused().await);

    // Sending more bytes on the exact same already-open connection must wake
    // the VM before forwarding to the guest.
    pooled.write_all(b"wake").await.unwrap();
    tokio::time::timeout(BOUND, pooled.read_exact(&mut echoed))
        .await
        .expect("inbound bytes on pooled connection did not wake suspended VM")
        .unwrap();
    assert_eq!(&echoed, b"wake");
    assert!(!suspender.is_paused().await);
    assert_eq!(
        vm.calls(),
        [
            format!(
                "join CONNECT {}",
                codewire_vmm_guest_probe::hosted_control::HOSTED_DAEMON_INGRESS_VSOCK_PORT
            ),
            "pause".to_owned(),
            "resume".to_owned(),
            "thaw".to_owned(),
        ]
    );

    daemon_serving.abort();
    guest.abort();
}

fn snapshot_settings(digest: Option<&str>) -> PodSettings {
    PodSettings {
        vcpus: 2,
        memory_mib: 1024,
        state_disk_bytes: 20 * 1024 * 1024 * 1024,
        root_disk_bytes: super::super::DEFAULT_ROOT_DISK_BYTES,
        docker_disk_bytes: None,
        workspace_image: format!("registry.example/workspace@sha256:{}", "a".repeat(64)),
        image_source: super::super::PodImageSource::ImageDisk {
            image_disk_id: "1".repeat(64),
            build_id: "2".repeat(32),
        },
        platform_peers: Vec::new(),
        udp_peers: Vec::new(),
        vm_state: super::super::VmState::Existing,
        egress_mode: super::super::EgressMode::Broker,
        workspace_init: codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit::Image,
        restore_generation: None,
        runtime_image_digest: digest.map(str::to_owned),
        oci_pull_only: false,
        workspace_block_device: None,
        migration_generation: None,
        migration_listen_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
        migration_peer_cert_sha256: None,
    }
}

#[tokio::test]
async fn snapshot_request_captures_record_while_paused_and_cleans_up_on_wake() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    std::fs::create_dir(&engine).unwrap();
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o700)).unwrap();

    let (vm, current, records) = parts();
    let lines: Arc<Mutex<Vec<String>>> = Arc::default();
    let emit_lines = Arc::clone(&lines);
    let digest = format!("sha256:{}", "d".repeat(64));
    let suspender =
        suspender(&vm, &current, &records).with_snapshot_capture(SnapshotCaptureContext {
            engine_root: engine.clone(),
            run_directory: engine.clone(),
            settings: snapshot_settings(Some(&digest)),
            image_disk_id: "1".repeat(64),
            build_id: "2".repeat(32),
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: digest,
            local_persistent_checkpoint_store: false,
            emit_line: Box::new(move |line| emit_lines.lock().unwrap().push(line.to_owned())),
        });

    assert_eq!(
        ask(&suspender, HOSTED_SNAPSHOT_PAUSE_REQUEST).await,
        b"ok\n"
    );
    assert!(suspender.is_paused().await);
    assert!(
        engine
            .join(snapshot_checkpoint::SNAPSHOT_CHECKPOINT_DIR_NAME)
            .join("record.json")
            .is_file()
    );
    assert!(
        engine
            .join(snapshot_checkpoint::SNAPSHOT_CHECKPOINT_DIR_NAME)
            .join("generation")
            .is_file()
    );
    let emitted = lines.lock().unwrap().clone();
    assert_eq!(emitted.len(), 1);
    assert!(
        emitted[0].starts_with(snapshot_checkpoint::SNAPSHOT_RECORD_MARKER),
        "{}",
        emitted[0]
    );
    assert!(
        emitted[0].contains("\"event\":\"captured\""),
        "{}",
        emitted[0]
    );

    // Waking resumes the VM immediately and deletes temporary snapshot
    // checkpoint artifacts in the background so thin-LVM blocks are reclaimed.
    assert!(suspender.wake().await.unwrap());
    assert!(!suspender.is_paused().await);
    tokio::time::timeout(BOUND, suspender.wait_for_snapshot_cleanup())
        .await
        .expect("background snapshot cleanup timed out");
    assert!(
        !engine
            .join(snapshot_checkpoint::SNAPSHOT_CHECKPOINT_DIR_NAME)
            .exists()
    );
    assert_eq!(
        vm.calls(),
        ["pause", "snapshot", "resume", "thaw", "clear-snapshot"]
    );
}

#[tokio::test]
async fn snapshot_capture_failure_leaves_vm_paused_and_emits_failure_record() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    std::fs::create_dir(&engine).unwrap();
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o700)).unwrap();

    let (mut vm, current, records) = parts();
    vm.fail_snapshot = true;
    let lines: Arc<Mutex<Vec<String>>> = Arc::default();
    let emit_lines = Arc::clone(&lines);
    let digest = format!("sha256:{}", "d".repeat(64));
    let suspender =
        suspender(&vm, &current, &records).with_snapshot_capture(SnapshotCaptureContext {
            engine_root: engine.clone(),
            run_directory: engine.clone(),
            settings: snapshot_settings(Some(&digest)),
            image_disk_id: "1".repeat(64),
            build_id: "2".repeat(32),
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: digest,
            local_persistent_checkpoint_store: false,
            emit_line: Box::new(move |line| emit_lines.lock().unwrap().push(line.to_owned())),
        });

    assert_eq!(
        ask(&suspender, HOSTED_SNAPSHOT_PAUSE_REQUEST).await,
        b"ok\n"
    );
    assert!(
        suspender.is_paused().await,
        "VM must stay paused for disk-only fallback when vm.snapshot fails"
    );
    assert!(
        !engine
            .join(snapshot_checkpoint::SNAPSHOT_CHECKPOINT_DIR_NAME)
            .exists()
    );
    let emitted = lines.lock().unwrap().clone();
    assert_eq!(emitted.len(), 1);
    assert!(
        emitted[0].contains("\"event\":\"capture-failed\""),
        "{}",
        emitted[0]
    );

    // Waking after a failed/timed-out capture retries `clear-snapshot` after
    // `resume` so any late Cloud Hypervisor staging writes are reclaimed.
    assert!(suspender.wake().await.unwrap());
    tokio::time::timeout(BOUND, suspender.wait_for_snapshot_cleanup())
        .await
        .expect("background snapshot cleanup timed out");
    assert_eq!(
        vm.calls(),
        [
            "pause",
            "snapshot",
            "clear-snapshot",
            "resume",
            "thaw",
            "clear-snapshot"
        ]
    );
}

#[tokio::test]
async fn snapshot_request_is_refused_when_hibernate_is_armed_or_digest_missing() {
    let (vm, current, records) = parts();
    let suspender = suspender(&vm, &current, &records);
    // Without snapshot capture context, `snapshot\n` is refused cleanly.
    assert_eq!(
        ask(&suspender, HOSTED_SNAPSHOT_PAUSE_REQUEST).await,
        b"no\n"
    );
    assert!(!suspender.is_paused().await);

    // When hibernate is armed, `snapshot\n` is refused even with a valid context.
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    std::fs::create_dir(&engine).unwrap();
    let digest = format!("sha256:{}", "d".repeat(64));
    let suspender = suspender.with_snapshot_capture(SnapshotCaptureContext {
        engine_root: engine,
        run_directory: dir.path().to_path_buf(),
        settings: snapshot_settings(Some(&digest)),
        image_disk_id: "1".repeat(64),
        build_id: "2".repeat(32),
        vmm_sha256: "c".repeat(64),
        runtime_image_digest: digest,
        local_persistent_checkpoint_store: false,
        emit_line: Box::new(|_| {}),
    });
    let armed = HibernateControl::normal();
    assert!(armed.arm());
    assert_eq!(
        ask_with_hibernate(&suspender, &armed, None, HOSTED_SNAPSHOT_PAUSE_REQUEST).await,
        b"no\n"
    );
    assert!(!suspender.is_paused().await);
}

#[tokio::test]
async fn wake_returns_before_slow_snapshot_cleanup_and_next_snapshot_waits_for_cleanup() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    std::fs::create_dir(&engine).unwrap();
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o700)).unwrap();

    let started = Arc::new(tokio::sync::Notify::new());
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let clear_calls = Arc::new(AtomicUsize::new(0));

    let (mut vm, current, records) = parts();
    vm.on_clear_snapshot = Some(Arc::new({
        let started = Arc::clone(&started);
        let release_rx = Arc::clone(&release_rx);
        let clear_calls = Arc::clone(&clear_calls);
        move || {
            if clear_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                started.notify_one();
                let _ = release_rx.lock().unwrap().recv();
            }
        }
    }));

    let digest = format!("sha256:{}", "d".repeat(64));
    let suspender = Arc::new(suspender(&vm, &current, &records).with_snapshot_capture(
        SnapshotCaptureContext {
            engine_root: engine.clone(),
            run_directory: engine.clone(),
            settings: snapshot_settings(Some(&digest)),
            image_disk_id: "1".repeat(64),
            build_id: "2".repeat(32),
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: digest,
            local_persistent_checkpoint_store: false,
            emit_line: Box::new(|_| {}),
        },
    ));

    assert_eq!(
        ask(&suspender, HOSTED_SNAPSHOT_PAUSE_REQUEST).await,
        b"ok\n"
    );
    assert!(
        engine
            .join(snapshot_checkpoint::SNAPSHOT_CHECKPOINT_DIR_NAME)
            .join("record.json")
            .is_file()
    );

    // `wake()` must return immediately even while background snapshot cleanup
    // is blocked on a slow disk unlink.
    let woke = tokio::time::timeout(BOUND, suspender.wake())
        .await
        .expect("wake() blocked on slow snapshot cleanup")
        .unwrap();
    assert!(woke);
    assert!(!suspender.is_paused().await);
    tokio::time::timeout(BOUND, started.notified())
        .await
        .expect("background snapshot cleanup did not start");
    assert_eq!(vm.calls(), ["pause", "snapshot", "resume", "thaw"]);

    // A rapid back-to-back snapshot request accepts promptly and waits for the
    // prior background cleanup before pausing and capturing new files.
    let second_snapshot = {
        let suspender = Arc::clone(&suspender);
        tokio::spawn(async move { ask(&suspender, HOSTED_SNAPSHOT_PAUSE_REQUEST).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        vm.calls(),
        ["pause", "snapshot", "resume", "thaw"],
        "second snapshot must wait for in-flight cleanup before pausing"
    );

    release_tx.send(()).unwrap();
    let reply = tokio::time::timeout(BOUND, second_snapshot)
        .await
        .expect("second snapshot hung after cleanup completed")
        .unwrap();
    assert_eq!(reply, b"ok\n");
    assert!(
        engine
            .join(snapshot_checkpoint::SNAPSHOT_CHECKPOINT_DIR_NAME)
            .join("record.json")
            .is_file(),
        "second snapshot's record must stay intact after waiting on prior cleanup"
    );
    assert_eq!(
        vm.calls(),
        [
            "pause",
            "snapshot",
            "resume",
            "thaw",
            "clear-snapshot",
            "pause",
            "snapshot"
        ]
    );

    assert!(suspender.wake().await.unwrap());
    tokio::time::timeout(BOUND, suspender.wait_for_snapshot_cleanup())
        .await
        .expect("second background cleanup timed out");
    assert!(
        !engine
            .join(snapshot_checkpoint::SNAPSHOT_CHECKPOINT_DIR_NAME)
            .exists()
    );
}

#[tokio::test]
async fn snapshot_cleanup_panic_preserves_retry_on_next_wake() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    std::fs::create_dir(&engine).unwrap();
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o700)).unwrap();

    let attempts = Arc::new(AtomicUsize::new(0));
    let (mut vm, current, records) = parts();
    vm.on_clear_snapshot = Some(Arc::new({
        let attempts = Arc::clone(&attempts);
        move || {
            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                panic!("simulated cleanup failure");
            }
        }
    }));

    let digest = format!("sha256:{}", "d".repeat(64));
    let suspender =
        suspender(&vm, &current, &records).with_snapshot_capture(SnapshotCaptureContext {
            engine_root: engine,
            run_directory: dir.path().to_path_buf(),
            settings: snapshot_settings(Some(&digest)),
            image_disk_id: "1".repeat(64),
            build_id: "2".repeat(32),
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: digest,
            local_persistent_checkpoint_store: false,
            emit_line: Box::new(|_| {}),
        });

    assert_eq!(
        ask(&suspender, HOSTED_SNAPSHOT_PAUSE_REQUEST).await,
        b"ok\n"
    );
    assert!(suspender.wake().await.unwrap());
    tokio::time::timeout(BOUND, suspender.wait_for_snapshot_cleanup())
        .await
        .expect("panicking cleanup join timed out");
    assert_eq!(attempts.load(Ordering::SeqCst), 1);

    // Because the first cleanup panicked, a subsequent pause + wake retries
    // cleanup cleanly without poisoning the suspender state.
    assert_eq!(ask(&suspender, HOSTED_SUSPEND_REQUEST).await, b"ok\n");
    assert!(suspender.wake().await.unwrap());
    tokio::time::timeout(BOUND, suspender.wait_for_snapshot_cleanup())
        .await
        .expect("retry cleanup timed out");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        vm.calls(),
        [
            "pause",
            "snapshot",
            "resume",
            "thaw",
            "pause",
            "resume",
            "thaw",
            "clear-snapshot"
        ]
    );
}

#[tokio::test]
async fn inbound_wake_during_active_snapshot_freeze_does_not_prematurely_resume_vm() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    std::fs::create_dir(&engine).unwrap();
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o700)).unwrap();

    let snapshot_entered = Arc::new(tokio::sync::Notify::new());
    let snapshot_release = Arc::new(tokio::sync::Notify::new());
    let (mut vm, current, records) = parts();
    vm.snapshot_entered = Some(Arc::clone(&snapshot_entered));
    vm.snapshot_release = Some(Arc::clone(&snapshot_release));

    let digest = format!("sha256:{}", "d".repeat(64));
    let suspender = Arc::new(suspender(&vm, &current, &records).with_snapshot_capture(
        SnapshotCaptureContext {
            engine_root: engine.clone(),
            run_directory: engine.clone(),
            settings: snapshot_settings(Some(&digest)),
            image_disk_id: "1".repeat(64),
            build_id: "2".repeat(32),
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: digest,
            local_persistent_checkpoint_store: false,
            emit_line: Box::new(|_| {}),
        },
    ));

    let socket = dir.path().join("vsock.sock");
    let ingress_listener = tokio::net::UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    let guest = tokio::spawn(fake_guest_ingress(ingress_listener, vm.clone()));

    let daemon_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daemon_addr = daemon_listener.local_addr().unwrap();
    let daemon_serving = tokio::spawn(super::super::hosted::serve_published(
        daemon_listener,
        socket,
        codewire_vmm_guest_probe::hosted_control::HOSTED_DAEMON_INGRESS_VSOCK_PORT,
        Arc::clone(&suspender),
        None,
    ));

    // Start live snapshot freeze; wait until `capture_snapshot_while_paused` is
    // actively running while holding `state.lock()`.
    let snapshotting = {
        let suspender = Arc::clone(&suspender);
        tokio::spawn(async move { ask(&suspender, HOSTED_SNAPSHOT_PAUSE_REQUEST).await })
    };
    tokio::time::timeout(BOUND, snapshot_entered.notified())
        .await
        .expect("snapshot capture never started");

    // 1. Direct inbound wake arriving during capture refuses immediately
    // without queuing behind `state.lock()`.
    let direct_outcome = tokio::time::timeout(BOUND, suspender.wake_inbound())
        .await
        .expect("wake_inbound blocked behind snapshot capture")
        .unwrap();
    assert_eq!(direct_outcome, WakeOutcome::DeferredForSnapshotFreeze);

    // 2. An unrelated inbound TCP connection arriving on a published port
    // during capture is closed cleanly without queuing to resume the VM.
    let mut probe = tokio::time::timeout(BOUND, tokio::net::TcpStream::connect(daemon_addr))
        .await
        .unwrap()
        .unwrap();
    let mut probe_buf = [0_u8; 4];
    let probe_read = tokio::time::timeout(BOUND, probe.read(&mut probe_buf))
        .await
        .expect("inbound probe hung while snapshot freeze was active");
    assert!(
        matches!(probe_read, Ok(0) | Err(_)),
        "probe during snapshot freeze must not reach guest: {probe_read:?}"
    );

    // Release capture and let `suspend_and_snapshot` emit `vm-pause-record paused`.
    snapshot_release.notify_one();
    assert_eq!(
        tokio::time::timeout(BOUND, snapshotting)
            .await
            .expect("snapshot capture hung")
            .unwrap(),
        b"ok\n"
    );

    // The VM must stay paused with its snapshot artifacts intact (no 2 ms
    // post-pause resume from the earlier inbound wakes).
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(suspender.is_paused().await);
    assert_eq!(vm.calls(), ["pause", "snapshot"]);
    assert_eq!(events(&records), [(PauseEvent::Paused, 7, 1)]);
    assert!(
        engine
            .join(snapshot_checkpoint::SNAPSHOT_CHECKPOINT_DIR_NAME)
            .join("record.json")
            .is_file()
    );

    // 3. A fresh connection arriving AFTER `vm-pause-record paused` (matching
    // orchestration's post-VolumeSnapshot `wake_vm`) resumes cleanly.
    let mut post_snapshot =
        tokio::time::timeout(BOUND, tokio::net::TcpStream::connect(daemon_addr))
            .await
            .unwrap()
            .unwrap();
    post_snapshot.write_all(b"wake").await.unwrap();
    let mut echoed = [0_u8; 4];
    tokio::time::timeout(BOUND, post_snapshot.read_exact(&mut echoed))
        .await
        .expect("post-snapshot wake did not reach guest")
        .unwrap();
    assert_eq!(&echoed, b"wake");
    assert!(!suspender.is_paused().await);
    tokio::time::timeout(BOUND, suspender.wait_for_snapshot_cleanup())
        .await
        .expect("background snapshot cleanup timed out");
    assert_eq!(
        events(&records),
        [(PauseEvent::Paused, 7, 1), (PauseEvent::Resumed, 7, 2)]
    );

    daemon_serving.abort();
    guest.abort();
}

#[tokio::test]
async fn pre_snapshot_open_stream_bytes_do_not_wake_snapshot_freeze_while_idle_sleep_still_wakes() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    std::fs::create_dir(&engine).unwrap();
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o700)).unwrap();

    let (vm, current, records) = parts();
    let digest = format!("sha256:{}", "d".repeat(64));
    let suspender = Arc::new(suspender(&vm, &current, &records).with_snapshot_capture(
        SnapshotCaptureContext {
            engine_root: engine.clone(),
            run_directory: engine.clone(),
            settings: snapshot_settings(Some(&digest)),
            image_disk_id: "1".repeat(64),
            build_id: "2".repeat(32),
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: digest,
            local_persistent_checkpoint_store: false,
            emit_line: Box::new(|_| {}),
        },
    ));

    let socket = dir.path().join("vsock.sock");
    let ingress_listener = tokio::net::UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    let guest = tokio::spawn(fake_guest_ingress(ingress_listener, vm.clone()));

    let daemon_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daemon_addr = daemon_listener.local_addr().unwrap();
    let daemon_serving = tokio::spawn(super::super::hosted::serve_published(
        daemon_listener,
        socket,
        codewire_vmm_guest_probe::hosted_control::HOSTED_DAEMON_INGRESS_VSOCK_PORT,
        Arc::clone(&suspender),
        None,
    ));

    // Open a stream BEFORE the snapshot freeze (e.g. the Suspend RPC TCP
    // connection or a pooled PreviewUpstream stream).
    let mut stale = tokio::time::timeout(BOUND, tokio::net::TcpStream::connect(daemon_addr))
        .await
        .unwrap()
        .unwrap();
    stale.write_all(b"ping").await.unwrap();
    let mut echoed = [0_u8; 4];
    tokio::time::timeout(BOUND, stale.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"ping");

    // Complete a live snapshot freeze while `stale` stays open.
    assert_eq!(
        ask(&suspender, HOSTED_SNAPSHOT_PAUSE_REQUEST).await,
        b"ok\n"
    );
    assert!(suspender.is_paused().await);

    // Late bytes on the pre-snapshot stream (e.g. HTTP/2 GOAWAY or TLS
    // close_notify) must close the stale stream without resuming the VM.
    let _ = stale.write_all(b"late").await;
    let mut late_buf = [0_u8; 4];
    let late_read = tokio::time::timeout(BOUND, stale.read(&mut late_buf))
        .await
        .expect("stale pre-snapshot stream hung");
    assert!(
        matches!(late_read, Ok(0) | Err(_)),
        "stale pre-snapshot stream must not wake snapshot-frozen VM: {late_read:?}"
    );
    assert!(
        suspender.is_paused().await,
        "VM must remain paused during live snapshot freeze"
    );
    assert_eq!(events(&records), [(PauseEvent::Paused, 7, 1)]);
    assert!(
        engine
            .join(snapshot_checkpoint::SNAPSHOT_CHECKPOINT_DIR_NAME)
            .join("record.json")
            .is_file()
    );

    // Explicit post-snapshot wake resumes cleanly.
    assert!(suspender.wake().await.unwrap());
    tokio::time::timeout(BOUND, suspender.wait_for_snapshot_cleanup())
        .await
        .expect("snapshot cleanup timed out");

    // Normal idle sleep (`suspend\n`) still wakes on inbound bytes over an
    // already-open stream identically to before.
    let mut pooled = tokio::time::timeout(BOUND, tokio::net::TcpStream::connect(daemon_addr))
        .await
        .unwrap()
        .unwrap();
    pooled.write_all(b"ping").await.unwrap();
    tokio::time::timeout(BOUND, pooled.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ask(&suspender, HOSTED_SUSPEND_REQUEST).await, b"ok\n");
    assert!(suspender.is_paused().await);

    pooled.write_all(b"wake").await.unwrap();
    tokio::time::timeout(BOUND, pooled.read_exact(&mut echoed))
        .await
        .expect("idle-sleep pooled stream did not wake VM")
        .unwrap();
    assert_eq!(&echoed, b"wake");
    assert!(!suspender.is_paused().await);

    daemon_serving.abort();
    guest.abort();
}

#[tokio::test]
async fn inbound_wake_during_idle_suspend_still_waits_and_resumes() {
    let (vm, current, records) = parts();
    let suspender = Arc::new(suspender(&vm, &current, &records));
    let (answering, answered) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let pausing = {
        let suspender = Arc::clone(&suspender);
        tokio::spawn(async move {
            suspender
                .suspend(|_| async move {
                    answering.send(()).unwrap();
                    released.await.unwrap();
                })
                .await
        })
    };
    tokio::time::timeout(BOUND, answered)
        .await
        .unwrap()
        .unwrap();
    let waking = {
        let suspender = Arc::clone(&suspender);
        tokio::spawn(async move { suspender.wake_inbound().await })
    };
    release.send(()).unwrap();
    assert!(
        tokio::time::timeout(BOUND, pausing)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    );
    assert_eq!(
        tokio::time::timeout(BOUND, waking)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        WakeOutcome::Woke { snapshot_epoch: 0 }
    );
    assert_eq!(vm.calls(), ["pause", "resume", "thaw"]);
}

#[tokio::test]
async fn stop_awake_during_active_snapshot_freeze_waits_and_resumes_cleanly() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    std::fs::create_dir(&engine).unwrap();
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o700)).unwrap();

    let snapshot_entered = Arc::new(tokio::sync::Notify::new());
    let snapshot_release = Arc::new(tokio::sync::Notify::new());
    let (mut vm, current, records) = parts();
    vm.snapshot_entered = Some(Arc::clone(&snapshot_entered));
    vm.snapshot_release = Some(Arc::clone(&snapshot_release));

    let digest = format!("sha256:{}", "d".repeat(64));
    let suspender = Arc::new(suspender(&vm, &current, &records).with_snapshot_capture(
        SnapshotCaptureContext {
            engine_root: engine,
            run_directory: dir.path().to_path_buf(),
            settings: snapshot_settings(Some(&digest)),
            image_disk_id: "1".repeat(64),
            build_id: "2".repeat(32),
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: digest,
            local_persistent_checkpoint_store: false,
            emit_line: Box::new(|_| {}),
        },
    ));

    let snapshotting = {
        let suspender = Arc::clone(&suspender);
        tokio::spawn(async move { ask(&suspender, HOSTED_SNAPSHOT_PAUSE_REQUEST).await })
    };
    tokio::time::timeout(BOUND, snapshot_entered.notified())
        .await
        .expect("snapshot capture never started");

    // Pod SIGTERM (`stop_awake`) waits for the snapshot critical section, then
    // wakes the VM and runs stop cleanly.
    let stopping = {
        let suspender = Arc::clone(&suspender);
        let vm = vm.clone();
        tokio::spawn(async move {
            stop_awake(&suspender, async move {
                vm.note("stop".to_owned());
                "stopped"
            })
            .await
        })
    };
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(vm.calls(), ["pause", "snapshot"]);

    snapshot_release.notify_one();
    assert_eq!(
        tokio::time::timeout(BOUND, snapshotting)
            .await
            .unwrap()
            .unwrap(),
        b"ok\n"
    );
    assert_eq!(
        tokio::time::timeout(BOUND, stopping)
            .await
            .unwrap()
            .unwrap(),
        "stopped"
    );
    assert_eq!(
        vm.calls(),
        [
            "pause",
            "snapshot",
            "resume",
            "thaw",
            "stop",
            "clear-snapshot"
        ]
    );
}

#[tokio::test]
async fn first_bound_notification_does_not_stall_immediate_suspend_behind_answer_interval() {
    let directory = tempfile::tempdir().unwrap();
    let vsock_socket = directory.path().join("vsock");
    let (vm, current, records) = parts();
    let suspender = Arc::new(suspender(&vm, &current, &records));
    let bound_notify = Arc::new(tokio::sync::Notify::new());
    let preface = test_suspend_preface();
    let listening = listen(
        &vsock_socket,
        Arc::clone(&suspender),
        Arc::new(HibernateControl::normal()),
        Some(Arc::clone(&bound_notify)),
        preface.clone(),
    )
    .unwrap();
    let path = super::super::guest_log::host_socket(&vsock_socket, HOSTED_SUSPEND_VSOCK_PORT);

    let mut bound_stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    write_preface(&mut bound_stream, &preface).await.unwrap();
    bound_stream.write_all(HOSTED_BOUND_REQUEST).await.unwrap();
    let mut bound_reply = Vec::new();
    tokio::time::timeout(BOUND, bound_stream.read_to_end(&mut bound_reply))
        .await
        .expect("bound request hung")
        .unwrap();
    assert_eq!(bound_reply, b"ok\n");

    let started = std::time::Instant::now();
    let mut suspend_stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    write_preface(&mut suspend_stream, &preface).await.unwrap();
    suspend_stream
        .write_all(HOSTED_SUSPEND_REQUEST)
        .await
        .unwrap();
    let mut suspend_reply = Vec::new();
    tokio::time::timeout(BOUND, suspend_stream.read_to_end(&mut suspend_reply))
        .await
        .expect("suspend request hung")
        .unwrap();
    let elapsed = started.elapsed();
    listening.abort();

    assert_eq!(suspend_reply, b"ok\n");
    assert!(
        elapsed < ANSWER_INTERVAL / 2,
        "suspend after first bound\\n stalled for {elapsed:?}"
    );
    assert!(suspender.is_paused().await);
    assert_eq!(vm.calls(), ["pause"]);
}

#[tokio::test]
async fn inbound_wake_after_suspend_accept_cancels_stale_pause() {
    let (vm, current, records) = parts();
    let suspender = suspender(&vm, &current, &records);

    let seq_at_accept = suspender.inbound_wake_seq();
    // Simulate an immediate Resume (`GetHealth`) arriving after `suspend\n` was
    // accepted but before `Suspender::suspend` acquires the state lock.
    assert_eq!(
        suspender.wake_inbound().await.unwrap(),
        WakeOutcome::AlreadyRunning { snapshot_epoch: 0 }
    );

    let mut answered = None;
    let paused = suspender
        .suspend_unless_woken_since(seq_at_accept, |accepted| {
            answered = Some(accepted);
            async {}
        })
        .await
        .unwrap();
    assert_eq!(answered, Some(false));
    assert!(!paused);
    assert!(!suspender.is_paused().await);
    assert!(vm.calls().is_empty());

    // Without an intervening wake, the next suspend pauses durably as normal.
    let fresh_seq = suspender.inbound_wake_seq();
    let mut answered = None;
    let paused = suspender
        .suspend_unless_woken_since(fresh_seq, |accepted| {
            answered = Some(accepted);
            async {}
        })
        .await
        .unwrap();
    assert_eq!(answered, Some(true));
    assert!(paused);
    assert!(suspender.is_paused().await);
    assert_eq!(vm.calls(), ["pause"]);
    assert!(matches!(
        records.lock().unwrap().first(),
        Some(Record::Pause(PauseRecord {
            event: PauseEvent::Paused,
            ..
        }))
    ));
}

#[tokio::test]
async fn raw_block_snapshot_capture_uploads_ram_blob_and_fails_closed_without_grant() {
    use std::os::unix::fs::PermissionsExt as _;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    let server = MockServer::start().await;
    let uploaded = Arc::new(Mutex::new(Vec::<u8>::new()));
    let uploaded_put = Arc::clone(&uploaded);
    Mock::given(method("PUT"))
        .and(path("/snap-put"))
        .respond_with(move |req: &Request| {
            *uploaded_put.lock().unwrap() = req.body.clone();
            ResponseTemplate::new(200)
        })
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    let run_dir = dir.path().join("run");
    std::fs::create_dir(&engine).unwrap();
    std::fs::create_dir(&run_dir).unwrap();
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o700)).unwrap();
    let block_dev = dir.path().join("codewire-workspace.blk");
    std::fs::write(&block_dev, b"raw-block-disk").unwrap();

    let ckpt_snap = super::super::hibernate::vm_checkpoints_dir(&engine)
        .join(crate::state::CHECKPOINT_SNAPSHOT);
    std::fs::create_dir_all(&ckpt_snap).unwrap();
    std::fs::set_permissions(
        super::super::hibernate::vm_checkpoints_dir(&engine),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::set_permissions(&ckpt_snap, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_bytes = b"{\"vcpus\":2}";
    let state_bytes = b"{\"state\":\"ok\"}";
    let mem_bytes = vec![0x42_u8; 4096];
    std::fs::write(ckpt_snap.join("config.json"), cfg_bytes).unwrap();
    std::fs::write(ckpt_snap.join("state.json"), state_bytes).unwrap();
    std::fs::write(ckpt_snap.join("memory-ranges"), &mem_bytes).unwrap();
    for name in ["config.json", "state.json", "memory-ranges"] {
        std::fs::set_permissions(ckpt_snap.join(name), std::fs::Permissions::from_mode(0o400))
            .unwrap();
    }

    let config_sha =
        super::super::hibernate::sha256_regular_file(&ckpt_snap.join("config.json")).unwrap();
    let state_sha =
        super::super::hibernate::sha256_regular_file(&ckpt_snap.join("state.json")).unwrap();

    let (mut vm, current, records) = parts();
    vm.snapshot_hashes = Some((config_sha, state_sha, mem_bytes.len() as u64));

    let mut settings = snapshot_settings(Some(&format!("sha256:{}", "d".repeat(64))));
    settings.workspace_block_device = Some(block_dev);

    // 1. With one-shot upload grant -> uploads encrypted RAM blob, consumes grant,
    //    and emits `captured` with `verified_clean: true`.
    let grant_path = run_dir.join(super::super::ram_blob::RAM_BLOB_SNAPSHOT_UPLOAD_GRANT_FILE_NAME);
    let dek_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    std::fs::write(
        &grant_path,
        serde_json::json!({
            "presigned_put_url": format!("{}/snap-put?X-Amz-Signature=ok", server.uri()),
            "dek_b64": dek_b64,
            "wrapped_dek": "vault:v1:raw-snap-dek",
            "org_id": "org-1",
            "env_id": "env-1",
            "checkpoint_id": uuid::Uuid::new_v4(),
            "operation_generation": 1,
        })
        .to_string(),
    )
    .unwrap();

    let emitted = Arc::new(Mutex::new(Vec::<String>::new()));
    let emitted_sink = Arc::clone(&emitted);
    let digest = settings.runtime_image_digest.clone().unwrap();
    let suspender =
        suspender(&vm, &current, &records).with_snapshot_capture(SnapshotCaptureContext {
            engine_root: engine.clone(),
            run_directory: run_dir.clone(),
            settings: settings.clone(),
            image_disk_id: "1".repeat(64),
            build_id: "2".repeat(32),
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: digest.clone(),
            local_persistent_checkpoint_store: false,
            emit_line: Box::new(move |line| emitted_sink.lock().unwrap().push(line.to_owned())),
        });

    assert_eq!(
        ask(&suspender, HOSTED_SNAPSHOT_PAUSE_REQUEST).await,
        b"ok\n"
    );
    assert!(
        !grant_path.exists(),
        "one-shot upload grant must be consumed"
    );
    assert!(
        !uploaded.lock().unwrap().is_empty(),
        "encrypted RAM blob must be uploaded to presigned PUT URL"
    );
    let lines = emitted.lock().unwrap().clone();
    assert_eq!(lines.len(), 1);
    assert!(
        lines[0].contains("\"event\":\"captured\"") && lines[0].contains("\"verified_clean\":true"),
        "expected verified captured line, got: {}",
        lines[0]
    );

    // 2. Without upload grant -> fails closed with `ram-blob-upload-grant-missing`
    //    and cleans up snapshot artifacts.
    assert!(suspender.wake().await.unwrap());
    suspender.wait_for_snapshot_cleanup().await;
    std::fs::create_dir_all(&ckpt_snap).unwrap();
    std::fs::set_permissions(&ckpt_snap, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(ckpt_snap.join("config.json"), cfg_bytes).unwrap();
    std::fs::write(ckpt_snap.join("state.json"), state_bytes).unwrap();
    std::fs::write(ckpt_snap.join("memory-ranges"), &mem_bytes).unwrap();
    for name in ["config.json", "state.json", "memory-ranges"] {
        std::fs::set_permissions(ckpt_snap.join(name), std::fs::Permissions::from_mode(0o400))
            .unwrap();
    }
    assert_eq!(
        ask(&suspender, HOSTED_SNAPSHOT_PAUSE_REQUEST).await,
        b"ok\n"
    );
    let lines = emitted.lock().unwrap().clone();
    assert_eq!(lines.len(), 2);
    assert!(
        lines[1].contains("\"event\":\"capture-failed\"")
            && lines[1].contains("ram-blob-upload-grant-missing"),
        "expected fail-closed capture-failed line, got: {}",
        lines[1]
    );
}

#[tokio::test]
async fn metal_v2_local_persistent_block_device_keeps_live_checkpoint_without_r2_grant() {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir().unwrap();
    let engine = temp.path().join("engine");
    let run_dir = temp.path().join("run");
    std::fs::create_dir_all(&engine).unwrap();
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o700)).unwrap();

    let block_dev = temp.path().join("cw-vm-metal-1");
    std::fs::write(&block_dev, b"dm-thin-block-backing").unwrap();

    let ckpt_dir = super::super::hibernate::vm_checkpoints_dir(&engine);
    let ckpt_snap = ckpt_dir.join(crate::state::CHECKPOINT_SNAPSHOT);
    std::fs::create_dir_all(&ckpt_snap).unwrap();
    std::fs::set_permissions(&ckpt_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&ckpt_snap, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_bytes = br#"{"cpus":{"boot_vcpus":2}}"#;
    let state_bytes = br#"{"vm":"paused"}"#;
    let mem_bytes = vec![0x5a_u8; 4096];
    std::fs::write(ckpt_snap.join("config.json"), cfg_bytes).unwrap();
    std::fs::write(ckpt_snap.join("state.json"), state_bytes).unwrap();
    std::fs::write(ckpt_snap.join("memory-ranges"), &mem_bytes).unwrap();
    for name in ["config.json", "state.json", "memory-ranges"] {
        std::fs::set_permissions(ckpt_snap.join(name), std::fs::Permissions::from_mode(0o400))
            .unwrap();
    }

    let config_sha =
        super::super::hibernate::sha256_regular_file(&ckpt_snap.join("config.json")).unwrap();
    let state_sha =
        super::super::hibernate::sha256_regular_file(&ckpt_snap.join("state.json")).unwrap();

    let (mut vm, current, records) = parts();
    vm.snapshot_hashes = Some((config_sha, state_sha, mem_bytes.len() as u64));

    let mut settings = snapshot_settings(Some(&format!("sha256:{}", "d".repeat(64))));
    settings.workspace_block_device = Some(block_dev);
    let digest = settings.runtime_image_digest.clone().unwrap();

    let emitted = Arc::new(Mutex::new(Vec::<String>::new()));
    let emitted_sink = Arc::clone(&emitted);
    let suspender =
        suspender(&vm, &current, &records).with_snapshot_capture(SnapshotCaptureContext {
            engine_root: engine.clone(),
            run_directory: run_dir,
            settings,
            image_disk_id: "1".repeat(64),
            build_id: "2".repeat(32),
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: digest,
            local_persistent_checkpoint_store: true,
            emit_line: Box::new(move |line| emitted_sink.lock().unwrap().push(line.to_owned())),
        });

    assert_eq!(
        ask(&suspender, HOSTED_SNAPSHOT_PAUSE_REQUEST).await,
        b"ok\n"
    );
    let lines = emitted.lock().unwrap().clone();
    assert_eq!(lines.len(), 1);
    assert!(
        lines[0].contains("\"event\":\"captured\"") && lines[0].contains("\"verified_clean\":true"),
        "expected verified local metal-v2 captured line, got: {}",
        lines[0]
    );
    assert!(ckpt_snap.join("memory-ranges").is_file());
    assert!(
        engine
            .join("snapshot-checkpoint")
            .join("record.json")
            .is_file()
    );
    assert!(
        engine
            .join("snapshot-checkpoint")
            .join("generation")
            .is_file()
    );
    assert_eq!(
        *vm.snapshot_sync_flags.lock().unwrap(),
        vec![false],
        "local_persistent_checkpoint_store = true must skip redundant staging fsyncs"
    );
}

#[tokio::test]
async fn csi_snapshot_keeps_staging_sync_enabled_while_local_store_skips_it() {
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("engine");
    let run_dir = dir.path().join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    let disks = engine
        .join("vms")
        .join(super::super::POD_VM_ID.to_string())
        .join("disks");
    let ckpt_snap = engine
        .join("vms")
        .join(super::super::POD_VM_ID.to_string())
        .join("checkpoints")
        .join("snapshot");
    std::fs::create_dir_all(&disks).unwrap();
    std::fs::create_dir_all(&ckpt_snap).unwrap();
    std::fs::write(disks.join("state.raw"), b"state").unwrap();
    std::fs::write(ckpt_snap.join("config.json"), b"{\"v\":1}").unwrap();
    std::fs::write(ckpt_snap.join("state.json"), b"{\"s\":1}").unwrap();
    let mem_bytes = vec![0u8; 4096];
    std::fs::write(ckpt_snap.join("memory-ranges"), &mem_bytes).unwrap();
    let config_sha =
        super::super::hibernate::sha256_regular_file(&ckpt_snap.join("config.json")).unwrap();
    let state_sha =
        super::super::hibernate::sha256_regular_file(&ckpt_snap.join("state.json")).unwrap();

    let (mut vm, current, records) = parts();
    vm.snapshot_hashes = Some((config_sha, state_sha, mem_bytes.len() as u64));
    let settings = snapshot_settings(Some(&format!("sha256:{}", "e".repeat(64))));
    let digest = settings.runtime_image_digest.clone().unwrap();
    let emitted = Arc::new(Mutex::new(Vec::<String>::new()));
    let emitted_sink = Arc::clone(&emitted);
    let suspender =
        suspender(&vm, &current, &records).with_snapshot_capture(SnapshotCaptureContext {
            engine_root: engine,
            run_directory: run_dir,
            settings,
            image_disk_id: "1".repeat(64),
            build_id: "2".repeat(32),
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: digest,
            local_persistent_checkpoint_store: false,
            emit_line: Box::new(move |line| emitted_sink.lock().unwrap().push(line.to_owned())),
        });

    assert_eq!(
        ask(&suspender, HOSTED_SNAPSHOT_PAUSE_REQUEST).await,
        b"ok\n"
    );
    assert_eq!(
        *vm.snapshot_sync_flags.lock().unwrap(),
        vec![true],
        "K8s CSI snapshot (local_persistent_checkpoint_store = false) must keep staging fsyncs enabled"
    );
}

#[tokio::test]
async fn vsock_7784_rejects_unauthorized_direct_connections_and_accepts_authenticated_relay() {
    let directory = tempfile::tempdir().unwrap();
    let vsock_socket = directory.path().join("vsock");
    let (vm, current, records) = parts();
    let suspender = Arc::new(suspender(&vm, &current, &records));
    let hibernate = Arc::new(HibernateControl::normal());
    let expected = test_suspend_preface();
    let wrong_token = VsockRelayPreface::derive(
        &"x".repeat(64),
        Uuid::from_u128(7784),
        7,
        HOSTED_SUSPEND_VSOCK_PORT,
    )
    .unwrap();
    let wrong_port = VsockRelayPreface::derive(
        &"s".repeat(64),
        Uuid::from_u128(7784),
        7,
        HOSTED_API_PROXY_VSOCK_PORT,
    )
    .unwrap();
    let wrong_gen = VsockRelayPreface::derive(
        &"s".repeat(64),
        Uuid::from_u128(7784),
        8,
        HOSTED_SUSPEND_VSOCK_PORT,
    )
    .unwrap();

    // 1. Direct unauthenticated connection sending `suspend\n` or `hibernate\n`
    //    without a capability preface is rejected unanswered with zero side effects.
    for raw_command in [
        HOSTED_SUSPEND_REQUEST.as_slice(),
        HOSTED_HIBERNATE_REQUEST.as_slice(),
    ] {
        let (mut guest, host) = tokio::io::duplex(128);
        guest.write_all(raw_command).await.unwrap();
        guest.shutdown().await.unwrap();
        let (res, reply) = tokio::join!(
            tokio::time::timeout(
                BOUND,
                answer_with_hibernate(host, &suspender, &hibernate, None, &expected),
            ),
            async {
                let mut reply = Vec::new();
                let _ = tokio::time::timeout(BOUND, guest.read_to_end(&mut reply)).await;
                reply
            }
        );
        res.expect("unauthenticated answer hung").unwrap();
        assert!(
            reply.is_empty(),
            "unauthenticated direct dial must get no reply"
        );
    }

    // 2. Connections carrying wrong token, wrong port, or wrong boot generation
    //    preface are rejected unanswered.
    for bad in [&wrong_token, &wrong_port, &wrong_gen] {
        let (mut guest, host) = tokio::io::duplex(128);
        write_preface(&mut guest, bad).await.unwrap();
        guest.write_all(HOSTED_SUSPEND_REQUEST).await.unwrap();
        guest.shutdown().await.unwrap();
        let (res, reply) = tokio::join!(
            tokio::time::timeout(
                BOUND,
                answer_with_hibernate(host, &suspender, &hibernate, None, &expected),
            ),
            async {
                let mut reply = Vec::new();
                let _ = tokio::time::timeout(BOUND, guest.read_to_end(&mut reply)).await;
                reply
            }
        );
        res.expect("wrong-preface answer hung").unwrap();
        assert!(reply.is_empty(), "wrong preface must get no reply");
    }
    assert!(vm.calls().is_empty());
    assert!(!suspender.is_paused().await);
    assert!(!hibernate.is_armed());

    // 3. Authorized relay connection on `<vsock_socket>_7784` with the valid
    //    per-boot preface succeeds.
    let listening = listen(
        &vsock_socket,
        Arc::clone(&suspender),
        Arc::clone(&hibernate),
        None,
        expected.clone(),
    )
    .unwrap();
    let path = super::super::guest_log::host_socket(&vsock_socket, HOSTED_SUSPEND_VSOCK_PORT);
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    write_preface(&mut stream, &expected).await.unwrap();
    stream.write_all(HOSTED_SUSPEND_REQUEST).await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(BOUND, stream.read_to_end(&mut reply))
        .await
        .expect("authorized suspend hung")
        .unwrap();
    listening.abort();

    assert_eq!(reply, b"ok\n");
    assert!(suspender.is_paused().await);
    assert_eq!(vm.calls(), ["pause"]);
}

#[tokio::test]
async fn prebound_suspend_listener_accepts_queued_rebind_ok_and_rejects_bad_preface() {
    let (vm, current, records) = parts();
    let suspender = Arc::new(suspender(&vm, &current, &records));
    let hibernate = Arc::new(HibernateControl::awaiting_rebind());

    let dir = tempfile::tempdir().unwrap();
    let vsock_socket = dir.path().join("vsock.sock");
    let expected = VsockRelayPreface::derive(
        &"a".repeat(64),
        Uuid::from_u128(1),
        1,
        HOSTED_SUSPEND_VSOCK_PORT,
    )
    .unwrap();
    let bad_preface = VsockRelayPreface::derive(
        &"b".repeat(64),
        Uuid::from_u128(1),
        1,
        HOSTED_SUSPEND_VSOCK_PORT,
    )
    .unwrap();

    // Pre-bind `<vsock_socket>_7784` BEFORE spawning `listen_with_listener`.
    let (listener, sock_path) = bind_listener(&vsock_socket).unwrap();

    // Queue a bad-preface connection followed by a valid `rebind-ok\n`
    // connection before the accept loop has started (simulating a guest that
    // finishes inline rebind while `start_hosted_restored` is still returning).
    let mut bad_stream = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    write_preface(&mut bad_stream, &bad_preface).await.unwrap();
    bad_stream
        .write_all(HOSTED_REBIND_COMPLETE_REQUEST)
        .await
        .unwrap();

    let mut good_stream = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    write_preface(&mut good_stream, &expected).await.unwrap();
    good_stream
        .write_all(HOSTED_REBIND_COMPLETE_REQUEST)
        .await
        .unwrap();

    // Now attach the listener and prove the bad preface is rejected while the
    // valid queued `rebind-ok\n` succeeds immediately on attempt #1.
    let task = listen_with_listener(
        listener,
        Arc::clone(&suspender),
        Arc::clone(&hibernate),
        None,
        expected,
    );

    let mut bad_reply = Vec::new();
    let _ = tokio::time::timeout(BOUND, bad_stream.read_to_end(&mut bad_reply))
        .await
        .expect("bad-preface queued connection hung");
    assert!(bad_reply.is_empty(), "bad preface must be rejected");

    let mut good_reply = Vec::new();
    tokio::time::timeout(BOUND, good_stream.read_to_end(&mut good_reply))
        .await
        .expect("queued valid rebind-ok hung")
        .unwrap();
    assert_eq!(good_reply, b"ok\n");
    assert!(hibernate.is_rebound());

    task.abort();
}

#[tokio::test]
async fn universal_warm_pool_hotplugged_live_checkpoint_admits_resized_restore_and_rejects_mismatch()
 {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir().unwrap();
    let engine = temp.path().join("engine");
    let run_dir = temp.path().join("run");
    std::fs::create_dir_all(&engine).unwrap();
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o700)).unwrap();

    let block_dev = temp.path().join("cw-vm-universal-1");
    std::fs::write(&block_dev, b"dm-thin-block-backing").unwrap();

    let ckpt_dir = super::super::hibernate::vm_checkpoints_dir(&engine);
    let ckpt_snap = ckpt_dir.join(crate::state::CHECKPOINT_SNAPSHOT);
    std::fs::create_dir_all(&ckpt_snap).unwrap();
    std::fs::set_permissions(&ckpt_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&ckpt_snap, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_bytes = br#"{"cpus":{"boot_vcpus":2,"max_vcpus":32},"memory":{"size":1073741824,"hotplug_method":"VirtioMem","hotplug_size":33285996544,"hotplugged_size":7516192768}}"#;
    let state_bytes = br#"{"vm":"paused"}"#;
    let mem_bytes = vec![0x5a_u8; 4096];
    std::fs::write(ckpt_snap.join("config.json"), cfg_bytes).unwrap();
    std::fs::write(ckpt_snap.join("state.json"), state_bytes).unwrap();
    std::fs::write(ckpt_snap.join("memory-ranges"), &mem_bytes).unwrap();
    for name in ["config.json", "state.json", "memory-ranges"] {
        std::fs::set_permissions(ckpt_snap.join(name), std::fs::Permissions::from_mode(0o400))
            .unwrap();
    }

    let config_sha =
        super::super::hibernate::sha256_regular_file(&ckpt_snap.join("config.json")).unwrap();
    let state_sha =
        super::super::hibernate::sha256_regular_file(&ckpt_snap.join("state.json")).unwrap();

    let (mut vm, current, records) = parts();
    vm.snapshot_hashes = Some((config_sha, state_sha, mem_bytes.len() as u64));

    // Start at the universal warm-pool base shape (1 vCPU / 1024 MiB), then
    // apply an in-place hotplug resize to 2 vCPU / 8192 MiB (#9041, #9057).
    let digest = format!("sha256:{}", "d".repeat(64));
    let mut base_settings = snapshot_settings(Some(&digest));
    base_settings.vcpus = 1;
    base_settings.memory_mib = 1024;
    base_settings.workspace_block_device = Some(block_dev.clone());

    let image_disk_id = "1".repeat(64);
    let build_id = "2".repeat(32);
    let vmm_sha256 = "c".repeat(64);

    let emitted = Arc::new(Mutex::new(Vec::<String>::new()));
    let emitted_sink = Arc::clone(&emitted);
    let suspender =
        suspender(&vm, &current, &records).with_snapshot_capture(SnapshotCaptureContext {
            engine_root: engine.clone(),
            run_directory: run_dir,
            settings: base_settings.clone(),
            image_disk_id: image_disk_id.clone(),
            build_id: build_id.clone(),
            vmm_sha256: vmm_sha256.clone(),
            runtime_image_digest: digest.clone(),
            local_persistent_checkpoint_store: true,
            emit_line: Box::new(move |line| emitted_sink.lock().unwrap().push(line.to_owned())),
        });
    suspender.update_live_resources(2, 8192);

    assert_eq!(
        ask(&suspender, HOSTED_SNAPSHOT_PAUSE_REQUEST).await,
        b"ok\n"
    );

    // Restoring at the resized shape (2 vCPU / 8192 MiB) must succeed without
    // VmConfigMismatch.
    let mut resized_settings = base_settings.clone();
    resized_settings.vcpus = 2;
    resized_settings.memory_mib = 8192;
    let admitted = snapshot_checkpoint::admit_pending_restore_with_state_bytes(
        &engine,
        &resized_settings,
        snapshot_checkpoint::RestoreAdmission {
            image_disk_id: &image_disk_id,
            build_id: &build_id,
            root_generation: "root-gen",
            expected_generation: 7,
            current_vmm_sha256: &vmm_sha256,
        },
    )
    .expect("resized 2c/8192M restore should be admitted");
    assert_eq!(admitted.record.vcpus, 2);
    assert_eq!(admitted.record.memory_mib, 8192);

    // Re-arm the one-shot generation guard and move checkpoint back to prove a
    // genuinely mismatched restore shape (stale 1c/1024M) still fails closed.
    std::fs::rename(
        ckpt_dir.join(crate::state::CHECKPOINT_IN),
        ckpt_dir.join(crate::state::CHECKPOINT_SNAPSHOT),
    )
    .unwrap();
    std::fs::write(
        engine
            .join(snapshot_checkpoint::SNAPSHOT_CHECKPOINT_DIR_NAME)
            .join("generation"),
        b"7\n",
    )
    .unwrap();
    let err = snapshot_checkpoint::admit_pending_restore_with_state_bytes(
        &engine,
        &base_settings,
        snapshot_checkpoint::RestoreAdmission {
            image_disk_id: &image_disk_id,
            build_id: &build_id,
            root_generation: "root-gen",
            expected_generation: 7,
            current_vmm_sha256: &vmm_sha256,
        },
    )
    .err()
    .expect("mismatched 1c/1024M restore must still fail closed");
    assert_eq!(
        err.1,
        super::super::hibernate::FallbackReason::VmConfigMismatch
    );
}
