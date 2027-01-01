#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

//! End-to-end PR CI contract tests for Zero-Downtime Upgrade Pillar 2 (#8109):
//! - `cw-holder-init` PID 1 supervisor + orphan zombie reaping + FDSTORE
//! - Live PID 2 `cw-metal-holder` hot-swap with zero child process deaths
//! - FDSTORE `holder.sock` + `vsock_api` listener continuity (zero dropped connections)
//! - Fail-closed Ed25519 + SHA-256 signature verification (tampered sig/binary/key/path)
//! - Automatic rollback on pre-`READY` non-zero exit and post-`READY` crash within window

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest as _, Sha256};

use codewire_metal_holder::client::linux::HolderClient;
use codewire_metal_holder::error::HolderError;
use codewire_metal_holder::hotswap::{hex_encode, release_signing_message};
use codewire_metal_holder::procfs::{
    is_proc_alive_with_start_ticks, read_proc_state_and_start_ticks,
};
use codewire_metal_holder::protocol::{
    ErrorCode, FdDescriptor, HotUpgradeRequest, ProcessSpec, SpawnVmRequest, VmRole,
};

fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
    unsafe { libc::geteuid() }
}

struct InitHarness {
    _tmp: tempfile::TempDir,
    sock_path: PathBuf,
    cache_dir: PathBuf,
    work_dir: PathBuf,
    signing_key: SigningKey,
    child: Child,
}

impl InitHarness {
    fn start(ready_timeout_ms: u64, rollback_window_ms: u64) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sock_path = tmp.path().join("holder.sock");
        let cache_dir = tmp.path().join("runtime-cache");
        let work_dir = tmp.path().join("vm-work");
        fs::create_dir_all(&cache_dir).expect("mkdir runtime-cache");
        fs::create_dir_all(&work_dir).expect("mkdir vm-work");

        let signing_key = SigningKey::from_bytes(&[0x5a_u8; 32]);
        let pubkey_path = tmp.path().join("holder-release.pub");
        fs::write(
            &pubkey_path,
            hex_encode(signing_key.verifying_key().as_bytes()),
        )
        .expect("write pubkey");

        let mut child = Command::new(env!("CARGO_BIN_EXE_cw-holder-init"))
            .arg("--holder-bin")
            .arg(env!("CARGO_BIN_EXE_cw-metal-holder"))
            .arg("--socket")
            .arg(&sock_path)
            .arg("--release-pubkey-file")
            .arg(&pubkey_path)
            .arg("--runtime-cache-dir")
            .arg(&cache_dir)
            .arg("--ready-timeout-ms")
            .arg(ready_timeout_ms.to_string())
            .arg("--rollback-window-ms")
            .arg(rollback_window_ms.to_string())
            .arg("--")
            .arg("--required-uid")
            .arg(current_euid().to_string())
            .arg("--allow-any-selinux")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn cw-holder-init");

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(mut client) = HolderClient::connect(&sock_path)
                && client.ping().is_ok()
            {
                return Self {
                    _tmp: tmp,
                    sock_path,
                    cache_dir,
                    work_dir,
                    signing_key,
                    child,
                };
            }
            thread::sleep(Duration::from_millis(10));
        }
        // Best-effort cleanup before panicking if startup timed out.
        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "cw-holder-init did not become ready on {}",
            sock_path.display()
        );
    }

    /// Stage a candidate binary derived from `source_bin` (optionally appending
    /// harmless ELF overlay tag bytes to produce a distinct SHA-256) and sign it
    /// with `key` into `<runtime-cache>/<sha256>/cw-metal-holder{,.sig}`.
    fn stage_signed_candidate(
        &self,
        source_bin: &Path,
        overlay_tag: &[u8],
        key: &SigningKey,
    ) -> (String, PathBuf, String) {
        let mut bytes = fs::read(source_bin).expect("read source binary");
        bytes.extend_from_slice(overlay_tag);
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&Sha256::digest(&bytes));
        let sha_hex = hex_encode(&digest);

        let bundle_dir = self.cache_dir.join(&sha_hex);
        fs::create_dir_all(&bundle_dir).expect("mkdir candidate bundle");
        let candidate_path = bundle_dir.join("cw-metal-holder");
        fs::write(&candidate_path, &bytes).expect("write candidate binary");
        fs::set_permissions(&candidate_path, fs::Permissions::from_mode(0o555))
            .expect("chmod candidate binary");

        let sig = key.sign(&release_signing_message(&digest)).to_bytes();
        let sig_hex = hex_encode(&sig);
        fs::write(bundle_dir.join("cw-metal-holder.sig"), &sig_hex).expect("write .sig");

        (sha_hex, candidate_path, sig_hex)
    }

    fn connect(&self) -> HolderClient {
        HolderClient::connect(&self.sock_path).expect("connect holder.sock")
    }
}

impl Drop for InitHarness {
    fn drop(&mut self) {
        let pid = self.child.id();
        if let Ok(raw) = libc::pid_t::try_from(pid) {
            // SAFETY: gracefully terminate the test supervisor subprocess.
            unsafe {
                libc::kill(raw, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn live_hotswap_preserves_vm_children_fdstore_and_reaps_zombies() {
    let harness = InitHarness::start(5_000, 10_000);
    let mut client = harness.connect();
    let health_v1 = client.ping().expect("ping v1");
    let pid_v1 = health_v1.holder_pid;
    assert!(health_v1.ready);
    assert_eq!(health_v1.live_vms, 0);

    // Spawn a VM with supervisor + companion launcher + stdio + stdin pipe + vsock_api listener.
    let vsock_api_path = harness.work_dir.join("vsock.sock_7785");
    let spawned = client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-hotswap-1".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec![
                    "-c".to_owned(),
                    "echo boot-line; while IFS= read -r line; do echo \"echo:$line\"; done"
                        .to_owned(),
                ],
                env: vec![],
                working_dir: harness.work_dir.clone(),
                uid: None,
                gid: None,
            },
            launcher: Some(ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: vec![],
                working_dir: harness.work_dir.clone(),
                uid: None,
                gid: None,
            }),
            cgroup_limits: None,
            direct_udp_port: Some(61099),
            vsock_api_socket_path: Some(vsock_api_path.clone()),
            capture_stdio: true,
            pipe_stdin: true,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some("1".repeat(64)),
            image_disk_build_id: Some("img-v1".to_owned()),
        })
        .expect("spawn_vm");

    let sup_pid = spawned.supervisor_pid;
    let sup_ticks = spawned.supervisor_start_ticks;
    let launch_pid = spawned.launcher_pid.expect("launcher pid");
    let launch_ticks = spawned.launcher_start_ticks.expect("launcher start_ticks");

    // Queue a pending connection on the holder-owned vsock_api listener BEFORE hot-swap
    // to prove FDSTORE preserves per-VM listener sockets across PID 2 replacement.
    let mut pre_swap_vsock_client =
        UnixStream::connect(&vsock_api_path).expect("connect vsock_api before hot-swap");
    pre_swap_vsock_client
        .write_all(b"across-swap")
        .expect("write vsock payload");

    // Stage and sign candidate v2 (distinct SHA-256 via harmless ELF overlay bytes).
    let (sha_v2, path_v2, _sig_v2) = harness.stage_signed_candidate(
        Path::new(env!("CARGO_BIN_EXE_cw-metal-holder")),
        b"\0cw-hotswap-v2",
        &harness.signing_key,
    );

    let upgrade = client
        .hot_upgrade(HotUpgradeRequest {
            binary_sha256: sha_v2.clone(),
            candidate_path: path_v2,
            signature_hex: None,
        })
        .expect("hot_upgrade v1 -> v2");

    assert!(upgrade.upgraded);
    assert_eq!(upgrade.old_pid, pid_v1);
    assert_ne!(upgrade.new_pid, pid_v1);
    assert_eq!(upgrade.binary_sha256, sha_v2);

    // Wait for old PID 2 to drain and be reaped by cw-holder-init (no zombie!).
    let drain_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < drain_deadline {
        if read_proc_state_and_start_ticks(pid_v1).is_err() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        read_proc_state_and_start_ticks(pid_v1).is_err(),
        "old PID 2 ({pid_v1}) must exit and be reaped by cw-holder-init"
    );

    // ZERO child process deaths: both supervisor and launcher still alive with exact start_ticks.
    assert!(
        is_proc_alive_with_start_ticks(sup_pid, sup_ticks),
        "VM supervisor {sup_pid} must survive PID 2 hot-swap"
    );
    assert!(
        is_proc_alive_with_start_ticks(launch_pid, launch_ticks),
        "VM launcher {launch_pid} must survive PID 2 hot-swap"
    );

    // Connect to new PID 2 over the exact same holder.sock listener.
    let mut client_v2 = harness.connect();
    let health_v2 = client_v2.ping().expect("ping v2");
    assert_eq!(health_v2.holder_pid, upgrade.new_pid);
    assert_eq!(health_v2.live_vms, 1);
    assert!(health_v2.ready);

    // Inventory matches exact pre-swap VM metadata.
    let inv = client_v2.adopt_inventory().expect("adopt_inventory on v2");
    assert_eq!(inv.vms.len(), 1);
    let entry = &inv.vms[0];
    assert_eq!(entry.vm_id, "vm-hotswap-1");
    assert_eq!(entry.holder_vm_token, spawned.holder_vm_token);
    assert_eq!(entry.supervisor_pid, sup_pid);
    assert_eq!(entry.supervisor_start_ticks, sup_ticks);
    assert_eq!(entry.launcher_pid, Some(launch_pid));
    assert_eq!(entry.launcher_start_ticks, Some(launch_ticks));
    assert!(entry.has_vsock_api_fd);
    assert!(entry.has_log_fds);

    // ReattachFds from new PID 2 returns working stdin/stdout/vsock_api FDs from FDSTORE!
    let (meta, fds) = client_v2
        .reattach_fds("vm-hotswap-1")
        .expect("reattach_fds on v2");
    assert_eq!(meta.fds.len(), fds.len());
    let mut stdin_fd = None;
    let mut stdout_fd = None;
    let mut vsock_fd = None;
    for (kind, fd) in meta.fds.into_iter().zip(fds) {
        match kind {
            FdDescriptor::SupervisorStdin => stdin_fd = Some(fd),
            FdDescriptor::SupervisorStdout => stdout_fd = Some(fd),
            FdDescriptor::VsockApiListener => vsock_fd = Some(fd),
            FdDescriptor::SupervisorStderr => {}
        }
    }

    // Prove vsock_api listener FD continuity: accept the pre-swap connection!
    let vsock_listener = UnixListener::from(vsock_fd.expect("restored vsock_api listener"));
    let (mut accepted, _) = vsock_listener
        .accept()
        .expect("accept pre-swap vsock connection on restored FD");
    let mut vsock_buf = [0_u8; 11];
    accepted
        .read_exact(&mut vsock_buf)
        .expect("read pre-swap vsock payload");
    assert_eq!(&vsock_buf, b"across-swap");

    // Prove live stdin/stdout pipes still talk to the surviving supervisor process!
    let mut stdin_file = fs::File::from(stdin_fd.expect("restored stdin"));
    let mut stdout_file = fs::File::from(stdout_fd.expect("restored stdout"));
    writeln!(stdin_file, "ping-after-swap").expect("write stdin after swap");
    let mut buf = [0_u8; 128];
    let mut collected = String::new();
    let io_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < io_deadline && !collected.contains("echo:ping-after-swap") {
        let n = stdout_file.read(&mut buf).expect("read stdout");
        if n == 0 {
            break;
        }
        collected.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(
        collected.contains("echo:ping-after-swap"),
        "expected supervisor to echo stdin after hot-swap, got: {collected:?}"
    );

    // Tear down adopted VM via new PID 2 and prove cw-holder-init reaps the reparented children!
    let td = client_v2
        .teardown_vm("vm-hotswap-1", Some(1_000))
        .expect("teardown adopted vm on v2");
    assert_eq!(td.vm_id, "vm-hotswap-1");

    let reap_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < reap_deadline {
        if read_proc_state_and_start_ticks(sup_pid).is_err()
            && read_proc_state_and_start_ticks(launch_pid).is_err()
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        read_proc_state_and_start_ticks(sup_pid).is_err(),
        "reparented supervisor {sup_pid} must be reaped (no zombie)"
    );
    assert!(
        read_proc_state_and_start_ticks(launch_pid).is_err(),
        "reparented launcher {launch_pid} must be reaped (no zombie)"
    );
}

#[test]
fn fdstore_listener_continuity_has_zero_dropped_connections_across_consecutive_hotswaps() {
    let harness = InitHarness::start(5_000, 10_000);
    let sock_path = harness.sock_path.clone();

    let stop = Arc::new(AtomicBool::new(false));
    let connect_ok = Arc::new(AtomicUsize::new(0));
    let connect_err = Arc::new(AtomicUsize::new(0));
    let ping_ok = Arc::new(AtomicUsize::new(0));

    let stop_bg = Arc::clone(&stop);
    let connect_ok_bg = Arc::clone(&connect_ok);
    let connect_err_bg = Arc::clone(&connect_err);
    let ping_ok_bg = Arc::clone(&ping_ok);

    // Continuously hammer holder.sock with fresh UnixStream connections across
    // two back-to-back PID 2 hot-swaps. Because PID 1 owns the listening FD in
    // FDSTORE, zero connect() calls may ever fail.
    let hammer = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match HolderClient::connect(&sock_path) {
                Ok(mut c) => {
                    connect_ok_bg.fetch_add(1, Ordering::Relaxed);
                    if c.ping().is_ok() {
                        ping_ok_bg.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(_) => {
                    connect_err_bg.fetch_add(1, Ordering::Relaxed);
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
    });

    // Wait until background traffic is flowing.
    let warmup = Instant::now() + Duration::from_secs(2);
    while connect_ok.load(Ordering::Relaxed) < 10 && Instant::now() < warmup {
        thread::sleep(Duration::from_millis(5));
    }

    let (sha_v2, path_v2, _) = harness.stage_signed_candidate(
        Path::new(env!("CARGO_BIN_EXE_cw-metal-holder")),
        b"\0cw-continuity-v2",
        &harness.signing_key,
    );
    let (sha_v3, path_v3, _) = harness.stage_signed_candidate(
        Path::new(env!("CARGO_BIN_EXE_cw-metal-holder")),
        b"\0cw-continuity-v3",
        &harness.signing_key,
    );

    let mut c1 = harness.connect();
    let up2 = c1
        .hot_upgrade(HotUpgradeRequest {
            binary_sha256: sha_v2,
            candidate_path: path_v2,
            signature_hex: None,
        })
        .expect("hot_upgrade v1 -> v2");
    assert!(up2.upgraded);

    thread::sleep(Duration::from_millis(20));

    let mut c2 = harness.connect();
    let up3 = c2
        .hot_upgrade(HotUpgradeRequest {
            binary_sha256: sha_v3,
            candidate_path: path_v3,
            signature_hex: None,
        })
        .expect("hot_upgrade v2 -> v3");
    assert!(up3.upgraded);
    assert_ne!(up2.new_pid, up3.new_pid);

    thread::sleep(Duration::from_millis(30));
    stop.store(true, Ordering::Relaxed);
    hammer.join().expect("join hammer thread");

    assert_eq!(
        connect_err.load(Ordering::Relaxed),
        0,
        "FDSTORE holder.sock must experience zero dropped connections during hot-swaps"
    );
    assert!(
        connect_ok.load(Ordering::Relaxed) >= 20 && ping_ok.load(Ordering::Relaxed) >= 15,
        "expected sustained traffic across hot-swaps (connect_ok={}, ping_ok={})",
        connect_ok.load(Ordering::Relaxed),
        ping_ok.load(Ordering::Relaxed)
    );
}

#[test]
fn invalid_or_tampered_signatures_are_rejected_fail_closed() {
    let harness = InitHarness::start(5_000, 10_000);
    let mut client = harness.connect();
    let initial_pid = client.ping().expect("ping").holder_pid;

    // Spawn a live VM to prove rejected upgrades never disturb running VMs.
    let spawned = client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-sig-guard".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: vec![],
                working_dir: harness.work_dir.clone(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
        })
        .expect("spawn_vm");

    // Case 1: Tampered Ed25519 signature (flip 1 bit).
    let (sha_valid, path_valid, sig_hex) = harness.stage_signed_candidate(
        Path::new(env!("CARGO_BIN_EXE_cw-metal-holder")),
        b"\0cw-sig-tamper-case",
        &harness.signing_key,
    );
    let mut tampered_sig = sig_hex.clone().into_bytes();
    tampered_sig[0] = if tampered_sig[0] == b'0' { b'1' } else { b'0' };
    let tampered_sig = String::from_utf8(tampered_sig).unwrap();

    let err = client
        .hot_upgrade(HotUpgradeRequest {
            binary_sha256: sha_valid.clone(),
            candidate_path: path_valid.clone(),
            signature_hex: Some(tampered_sig),
        })
        .expect_err("tampered signature must be rejected fail-closed");
    assert!(
        matches!(
            err,
            HolderError::Remote {
                code: ErrorCode::SignatureRejected,
                ..
            }
        ),
        "expected SignatureRejected, got {err:?}"
    );

    // Case 2: Valid signature from an untrusted signing key.
    let rogue_key = SigningKey::from_bytes(&[0x99_u8; 32]);
    let (sha_rogue, path_rogue, _) = harness.stage_signed_candidate(
        Path::new(env!("CARGO_BIN_EXE_cw-metal-holder")),
        b"\0cw-rogue-key-case",
        &rogue_key,
    );
    let err = client
        .hot_upgrade(HotUpgradeRequest {
            binary_sha256: sha_rogue,
            candidate_path: path_rogue,
            signature_hex: None,
        })
        .expect_err("untrusted key signature must be rejected fail-closed");
    assert!(
        matches!(
            err,
            HolderError::Remote {
                code: ErrorCode::SignatureRejected,
                ..
            }
        ),
        "expected SignatureRejected for rogue key, got {err:?}"
    );

    // Case 3: Tampered binary bytes after signing (SHA-256 mismatch).
    fs::set_permissions(&path_valid, fs::Permissions::from_mode(0o644)).expect("chmod writable");
    let mut corrupted = fs::read(&path_valid).expect("read candidate");
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xff;
    fs::write(&path_valid, &corrupted).expect("write tampered binary");
    fs::set_permissions(&path_valid, fs::Permissions::from_mode(0o555)).expect("chmod 0555");

    let err = client
        .hot_upgrade(HotUpgradeRequest {
            binary_sha256: sha_valid,
            candidate_path: path_valid,
            signature_hex: Some(sig_hex),
        })
        .expect_err("tampered binary must be rejected fail-closed");
    assert!(
        matches!(
            err,
            HolderError::Remote {
                code: ErrorCode::SignatureRejected,
                ..
            }
        ),
        "expected SignatureRejected for tampered binary, got {err:?}"
    );

    // Case 4: Path traversal outside runtime-cache/<sha256>/.
    let err = client
        .hot_upgrade(HotUpgradeRequest {
            binary_sha256: "a".repeat(64),
            candidate_path: harness.cache_dir.join("../escape"),
            signature_hex: Some("0".repeat(128)),
        })
        .expect_err("path traversal must be rejected");
    assert!(matches!(
        err,
        HolderError::Remote {
            code: ErrorCode::InvalidRequest,
            ..
        }
    ));

    // PID 2 and live VM must be 100% undisturbed.
    let health = client.ping().expect("ping after rejections");
    assert_eq!(health.holder_pid, initial_pid);
    assert_eq!(health.live_vms, 1);
    assert!(is_proc_alive_with_start_ticks(
        spawned.supervisor_pid,
        spawned.supervisor_start_ticks
    ));

    client
        .teardown_vm("vm-sig-guard", Some(1_000))
        .expect("cleanup vm-sig-guard");
}

#[test]
fn automatic_rollback_when_new_pid2_exits_nonzero_before_ready_and_on_post_ready_crash() {
    let harness = InitHarness::start(2_000, 10_000);
    let mut client = harness.connect();
    let pid_v1 = client.ping().expect("ping v1").holder_pid;

    let spawned = client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-rollback-1".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: vec![],
                working_dir: harness.work_dir.clone(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: true,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
        })
        .expect("spawn_vm");

    // Part A: Signed candidate exits non-zero immediately before READY (/bin/false).
    let false_bin = fs::canonicalize("/bin/false").expect("canonicalize /bin/false");
    let (sha_bad, path_bad, _) =
        harness.stage_signed_candidate(&false_bin, b"", &harness.signing_key);

    let err = client
        .hot_upgrade(HotUpgradeRequest {
            binary_sha256: sha_bad,
            candidate_path: path_bad,
            signature_hex: None,
        })
        .expect_err("candidate exiting non-zero before READY must roll back");
    assert!(
        matches!(
            err,
            HolderError::Remote {
                code: ErrorCode::UpgradeRolledBack,
                ..
            }
        ),
        "expected UpgradeRolledBack, got {err:?}"
    );

    // Previous known-good PID 2 continues serving immediately with zero VM deaths!
    let health_after_pre_ready_rb = client.ping().expect("ping after pre-READY rollback");
    assert_eq!(health_after_pre_ready_rb.holder_pid, pid_v1);
    assert_eq!(health_after_pre_ready_rb.live_vms, 1);
    assert!(is_proc_alive_with_start_ticks(
        spawned.supervisor_pid,
        spawned.supervisor_start_ticks
    ));

    // Part B: Successful hot-swap to v2, followed by sudden crash of v2 within
    // rollback_window -> cw-holder-init automatically rolls back to v1 and
    // restores FDSTORE + VM registry with zero VM deaths!
    let (sha_v2, path_v2, _) = harness.stage_signed_candidate(
        Path::new(env!("CARGO_BIN_EXE_cw-metal-holder")),
        b"\0cw-post-ready-crash-v2",
        &harness.signing_key,
    );
    let up = client
        .hot_upgrade(HotUpgradeRequest {
            binary_sha256: sha_v2,
            candidate_path: path_v2,
            signature_hex: None,
        })
        .expect("hot_upgrade v1 -> v2");
    let pid_v2 = up.new_pid;
    assert_ne!(pid_v2, pid_v1);

    // Crash the newly upgraded PID 2 with SIGKILL inside rollback_window.
    let raw_v2 = libc::pid_t::try_from(pid_v2).expect("pid_t");
    // SAFETY: simulate an unexpected crash of newly upgraded PID 2.
    unsafe {
        libc::kill(raw_v2, libc::SIGKILL);
    }

    // Wait for cw-holder-init to detect the crash and roll back to a fresh PID 2.
    let rb_deadline = Instant::now() + Duration::from_secs(5);
    let mut rolled_back_pid = None;
    while Instant::now() < rb_deadline {
        if let Ok(mut c) = HolderClient::connect(&harness.sock_path)
            && let Ok(h) = c.ping()
            && h.holder_pid != pid_v2
        {
            rolled_back_pid = Some(h);
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    let health_rb =
        rolled_back_pid.expect("cw-holder-init must automatically roll back after v2 crash");
    assert!(health_rb.ready);
    assert_eq!(health_rb.live_vms, 1);
    assert!(
        is_proc_alive_with_start_ticks(spawned.supervisor_pid, spawned.supervisor_start_ticks),
        "live VM must survive post-READY PID 2 crash and automatic rollback"
    );

    let mut client_rb = harness.connect();
    let inv = client_rb
        .adopt_inventory()
        .expect("adopt_inventory after rollback");
    assert_eq!(inv.vms.len(), 1);
    assert_eq!(inv.vms[0].vm_id, "vm-rollback-1");
    assert!(inv.vms[0].has_log_fds);

    client_rb
        .teardown_vm("vm-rollback-1", Some(1_000))
        .expect("cleanup vm-rollback-1");
}
