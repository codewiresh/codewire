use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::process::Command;

use super::*;

fn spawn_sleep_child(secs: &str) -> tokio::process::Child {
    Command::new("sleep")
        .arg(secs)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn sleep child")
}

fn spawn_exit_child(code: &str) -> tokio::process::Child {
    Command::new("sh")
        .arg("-c")
        .arg(format!("exit {code}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn exit child")
}

fn spawn_parked_vm(
    root: &Path,
    seq: u64,
    supervisor: tokio::process::Child,
    launcher: tokio::process::Child,
) -> ParkedPullVm {
    let engine_root = root.join(format!("p{seq}"));
    fs::create_dir_all(&engine_root).expect("create test engine_root");
    // Seed a dummy vsock/tmp file inside engine_root to verify zero leftover
    // files after teardown.
    fs::write(engine_root.join("vsock.sock"), b"dummy").expect("write dummy vsock");
    let pid = supervisor.id().unwrap_or(0);
    let mut child = SupervisorChild::from_test_children(supervisor, launcher);
    let stdout = child.stdout.take().expect("test supervisor stdout");
    ParkedPullVm {
        child,
        stdout: BufReader::new(stdout),
        uid: 20_000 + u32::try_from(seq).unwrap_or(0),
        gid: 20_000 + u32::try_from(seq).unwrap_or(0),
        seq,
        engine_root,
        helper_cgroup: None,
        pid,
    }
}

#[test]
fn warm_pull_vm_defaults_enabled_and_honors_opt_out() {
    assert!(parse_warm_pull_vm_enabled(None));
    assert!(parse_warm_pull_vm_enabled(Some("")));
    assert!(parse_warm_pull_vm_enabled(Some("1")));
    assert!(parse_warm_pull_vm_enabled(Some("true")));
    assert!(!parse_warm_pull_vm_enabled(Some("0")));
    assert!(!parse_warm_pull_vm_enabled(Some("false")));
    assert!(!parse_warm_pull_vm_enabled(Some("NO")));
    assert!(!parse_warm_pull_vm_enabled(Some("off")));
}

#[test]
fn erofs_layers_flag_defaults_enabled_and_honors_opt_out() {
    assert!(parse_erofs_layers_enabled(None));
    assert!(parse_erofs_layers_enabled(Some("1")));
    assert!(!parse_erofs_layers_enabled(Some("0")));
    assert!(!parse_erofs_layers_enabled(Some("false")));
}

#[test]
fn promote_staged_erofs_layers_seals_and_moves_valid_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let staged_out = dir.path().join("out");
    let staged_layers = staged_out.join("erofs-layers");
    let shared_cache = dir.path().join("erofs-layer-cache");
    fs::create_dir_all(&staged_layers).unwrap();

    let digest = "a".repeat(64);
    let blob_path = staged_layers.join(format!("{digest}.erofs"));
    fs::write(&blob_path, vec![0x42_u8; 4096]).unwrap();

    let promoted = promote_staged_erofs_layers(&staged_out, &shared_cache, None).unwrap();
    assert_eq!(promoted, 1);
    assert!(!staged_layers.exists());
    let final_blob = shared_cache.join(format!("{digest}.erofs"));
    assert!(final_blob.is_file());
    assert_eq!(
        fs::metadata(&final_blob).unwrap().permissions().mode() & 0o777,
        0o444
    );
}

#[test]
fn promote_staged_erofs_layers_concurrent_same_digest_promotes_once_without_corruption() {
    use std::os::unix::fs::MetadataExt as _;
    use std::sync::Barrier;

    let dir = tempfile::tempdir().unwrap();
    let shared_cache = dir.path().join("erofs-layer-cache");
    let digest = "b".repeat(64);
    let workers = 6usize;
    let barrier = Arc::new(Barrier::new(workers));

    let mut handles = Vec::with_capacity(workers);
    for idx in 0..workers {
        let staged_out = dir.path().join(format!("out-{idx}"));
        let staged_layers = staged_out.join("erofs-layers");
        fs::create_dir_all(&staged_layers).unwrap();
        let fill = u8::try_from(idx + 1).unwrap_or(1);
        fs::write(
            staged_layers.join(format!("{digest}.erofs")),
            vec![fill; 4096],
        )
        .unwrap();

        let shared_cache = shared_cache.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            promote_staged_erofs_layers(&staged_out, &shared_cache, None).unwrap()
        }));
    }

    let promoted_counts: Vec<usize> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        promoted_counts.iter().sum::<usize>(),
        1,
        "exactly one concurrent pull must promote a shared digest"
    );

    let final_blob = shared_cache.join(format!("{digest}.erofs"));
    let meta = fs::metadata(&final_blob).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o444);
    assert_eq!(meta.nlink(), 1);
    let bytes = fs::read(&final_blob).unwrap();
    assert_eq!(bytes.len(), 4096);
    assert!(
        bytes.iter().all(|&b| b == bytes[0] && b >= 1),
        "promoted .erofs blob must be completely intact from one atomic winner"
    );
}

#[tokio::test]
async fn empty_and_disabled_warm_pull_state_falls_back_to_cold_and_rejects_installs() {
    let dir = tempfile::tempdir().unwrap();

    let enabled = WarmPullVmState::new(true);
    assert!(enabled.is_enabled());
    assert!(!enabled.has_parked());
    assert!(matches!(enabled.claim_healthy(), WarmPullClaim::Empty));

    let disabled = WarmPullVmState::new(false);
    assert!(!disabled.is_enabled());
    assert!(!disabled.has_parked());
    assert!(matches!(disabled.claim_healthy(), WarmPullClaim::Empty));

    // A disabled pool refuses to park any VM and returns it immediately for teardown.
    let vm = spawn_parked_vm(
        dir.path(),
        1,
        spawn_sleep_child("30"),
        spawn_sleep_child("30"),
    );
    let engine_root = vm.engine_root.clone();
    let rejected = disabled
        .install_parked(vm)
        .expect("disabled pool must reject install and return VM for teardown");
    assert!(!disabled.has_parked());
    stop_parked_pull_vm_sync(rejected, Duration::from_secs(2)).await;
    assert!(!engine_root.exists());
}

#[tokio::test]
async fn warm_claim_enforces_single_use_and_displaces_duplicate_installs() {
    let dir = tempfile::tempdir().unwrap();
    let state = WarmPullVmState::new(true);

    let vm1 = spawn_parked_vm(
        dir.path(),
        1,
        spawn_sleep_child("30"),
        spawn_sleep_child("30"),
    );
    let vm1_root = vm1.engine_root.clone();
    assert!(state.install_parked(vm1).is_none());
    assert!(state.has_parked());

    // Installing a second VM displaces the first (depth 1) and returns it for teardown.
    let vm2 = spawn_parked_vm(
        dir.path(),
        2,
        spawn_sleep_child("30"),
        spawn_sleep_child("30"),
    );
    let vm2_pid = vm2.pid;
    let vm2_root = vm2.engine_root.clone();
    let displaced = state
        .install_parked(vm2)
        .expect("second install must displace first parked VM");
    assert_eq!(displaced.seq, 1);
    stop_parked_pull_vm_sync(displaced, Duration::from_secs(2)).await;
    assert!(!vm1_root.exists());

    // First claim consumes vm2 by value.
    let claimed = match state.claim_healthy() {
        WarmPullClaim::Ready(vm) => vm,
        _ => panic!("expected Ready claim for live parked VM"),
    };
    assert_eq!(claimed.seq, 2);
    assert_eq!(claimed.pid, vm2_pid);
    assert!(!state.has_parked());

    // Immediate second claim sees an empty slot (strictly single-use; never reused).
    assert!(matches!(state.claim_healthy(), WarmPullClaim::Empty));

    stop_parked_pull_vm_sync(claimed, Duration::from_secs(2)).await;
    assert!(!vm2_root.exists());
}

#[tokio::test]
async fn warm_claim_triggers_async_replenishment_in_background() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let state = Arc::new(WarmPullVmState::new(true));
    let next_seq = Arc::new(AtomicU64::new(1));

    let loop_state = Arc::clone(&state);
    let loop_seq = Arc::clone(&next_seq);
    let loop_root = root.clone();
    let handle = tokio::spawn(async move {
        while !loop_state.is_shutting_down() {
            if !loop_state.has_parked() {
                let seq = loop_seq.fetch_add(1, Ordering::Relaxed);
                let vm = spawn_parked_vm(
                    &loop_root,
                    seq,
                    spawn_sleep_child("30"),
                    spawn_sleep_child("30"),
                );
                if let Some(displaced) = loop_state.install_parked(vm) {
                    stop_parked_pull_vm_sync(displaced, Duration::from_secs(2)).await;
                }
            }
            if loop_state.is_shutting_down() {
                break;
            }
            loop_state.wait_for_refill_signal().await;
        }
    });
    state.set_refill_task(handle);

    // Wait for initial parked VM (#1).
    let first = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let WarmPullClaim::Ready(vm) = state.claim_healthy() {
                return vm;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("initial warm pull VM must boot asynchronously");
    assert_eq!(first.seq, 1);

    // Claiming #1 immediately signals async replenishment of #2 without blocking.
    let second = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let WarmPullClaim::Ready(vm) = state.claim_healthy() {
                return vm;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("replacement warm pull VM must replenish asynchronously after claim");
    assert_eq!(second.seq, 2);
    assert_ne!(first.pid, second.pid);

    stop_parked_pull_vm_sync(first, Duration::from_secs(2)).await;
    stop_parked_pull_vm_sync(second, Duration::from_secs(2)).await;
    state.shutdown_and_drain(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn unhealthy_parked_standby_is_detected_cleaned_up_and_falls_back_to_cold() {
    let dir = tempfile::tempdir().unwrap();
    let state = WarmPullVmState::new(true);

    // Case 1: supervisor exits while parked.
    let dead_sup = spawn_exit_child("1");
    let live_launcher = spawn_sleep_child("30");
    let vm1 = spawn_parked_vm(dir.path(), 10, dead_sup, live_launcher);
    let vm1_root = vm1.engine_root.clone();
    assert!(state.install_parked(vm1).is_none());

    // Wait briefly so the short-lived supervisor actually exits before claim.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let stale1 = match state.claim_healthy() {
        WarmPullClaim::Unhealthy(vm) => vm,
        _ => panic!("expected Unhealthy claim when supervisor exited while parked"),
    };
    stop_parked_pull_vm_sync(stale1, Duration::from_secs(2)).await;
    assert!(!vm1_root.exists());

    // Case 2: companion netns launcher exits while supervisor is still alive.
    let live_sup = spawn_sleep_child("30");
    let dead_launcher = spawn_exit_child("1");
    let vm2 = spawn_parked_vm(dir.path(), 11, live_sup, dead_launcher);
    let vm2_root = vm2.engine_root.clone();
    assert!(state.install_parked(vm2).is_none());

    tokio::time::sleep(Duration::from_millis(100)).await;

    let stale2 = match state.claim_healthy() {
        WarmPullClaim::Unhealthy(vm) => vm,
        _ => panic!("expected Unhealthy claim when netns launcher exited while parked"),
    };
    stop_parked_pull_vm_sync(stale2, Duration::from_secs(2)).await;
    assert!(!vm2_root.exists());
}

#[tokio::test]
async fn activation_exchange_distinguishes_unhealthy_warm_standby_from_real_pull_errors() {
    // 1. Warm standby exits immediately without replying (EOF) -> StandbyUnhealthy (triggers cold fallback).
    let eof_sup = spawn_exit_child("0");
    let eof_launcher = spawn_sleep_child("30");
    let mut eof_child = SupervisorChild::from_test_children(eof_sup, eof_launcher);
    let eof_reader = BufReader::new(eof_child.stdout.take().unwrap());
    let err = exchange_pull_supervisor_command(
        eof_child,
        Some(eof_reader),
        "{\"spec\":{}}\n",
        true,
        Duration::from_secs(2),
    )
    .await
    .expect_err("EOF on warm standby must return StandbyUnhealthy");
    assert!(
        matches!(err, PullExchangeError::StandbyUnhealthy(_)),
        "expected StandbyUnhealthy, got {err:?}"
    );

    // 2. Same EOF on a cold pull -> Fatal (do not loop).
    let cold_sup = spawn_exit_child("1");
    let cold_launcher = spawn_sleep_child("30");
    let cold_child = SupervisorChild::from_test_children(cold_sup, cold_launcher);
    let err = exchange_pull_supervisor_command(
        cold_child,
        None,
        "{\"command\":\"pull\"}\n",
        false,
        Duration::from_secs(2),
    )
    .await
    .expect_err("EOF on cold pull must return Fatal");
    assert!(
        matches!(err, PullExchangeError::Fatal(_)),
        "expected Fatal, got {err:?}"
    );

    // 3. Healthy warm standby receives activation line and returns a JSON reply -> Ok(reply).
    let ok_sup = Command::new("sh")
        .arg("-c")
        .arg("read -r _line; printf '%s\\n' '{\"status\":\"pulled\",\"build_id\":\"b1\",\"image_reference\":\"alpine:latest\"}'")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn echo supervisor");
    let ok_launcher = spawn_sleep_child("30");
    let mut ok_child = SupervisorChild::from_test_children(ok_sup, ok_launcher);
    let ok_reader = BufReader::new(ok_child.stdout.take().unwrap());
    let reply = exchange_pull_supervisor_command(
        ok_child,
        Some(ok_reader),
        "{\"spec\":{}}\n",
        true,
        Duration::from_secs(2),
    )
    .await
    .expect("healthy warm standby must return reply");
    assert!(reply.contains("\"pulled\""));
}

#[tokio::test]
async fn clean_worker_shutdown_stops_refiller_tears_down_parked_vm_and_blocks_late_installs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let state = Arc::new(WarmPullVmState::new(true));

    let loop_state = Arc::clone(&state);
    let loop_root = root.clone();
    let handle = tokio::spawn(async move {
        let mut seq = 100_u64;
        while !loop_state.is_shutting_down() {
            if !loop_state.has_parked() {
                let vm = spawn_parked_vm(
                    &loop_root,
                    seq,
                    spawn_sleep_child("30"),
                    spawn_sleep_child("30"),
                );
                seq += 1;
                if let Some(displaced) = loop_state.install_parked(vm) {
                    stop_parked_pull_vm_sync(displaced, Duration::from_secs(2)).await;
                }
            }
            if loop_state.is_shutting_down() {
                break;
            }
            loop_state.wait_for_refill_signal().await;
        }
    });
    state.set_refill_task(handle);

    // Wait until the refiller has parked a live VM.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !state.has_parked() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("refiller must park a warm VM before shutdown");

    let parked_engine_root = root.join("p100");
    assert!(parked_engine_root.exists());

    // Graceful shutdown must drain the parked VM, exit the refiller, and remove engine_root.
    tokio::time::timeout(
        Duration::from_secs(5),
        state.shutdown_and_drain(Duration::from_secs(2)),
    )
    .await
    .expect("shutdown_and_drain must finish promptly without hanging");

    assert!(state.is_shutting_down());
    assert!(!state.has_parked());
    assert!(
        !parked_engine_root.exists(),
        "shutdown must remove parked VM engine_root with zero leftover files"
    );

    // Any late in-flight install after shutdown is rejected and returned for teardown.
    let late_vm = spawn_parked_vm(
        dir.path(),
        999,
        spawn_sleep_child("30"),
        spawn_sleep_child("30"),
    );
    let late_root = late_vm.engine_root.clone();
    let rejected = state
        .install_parked(late_vm)
        .expect("shutting-down pool must reject late install");
    stop_parked_pull_vm_sync(rejected, Duration::from_secs(2)).await;
    assert!(!late_root.exists());
}
