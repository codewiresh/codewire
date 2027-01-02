use std::fs;
use std::path::PathBuf;
use std::process::Command;

use super::*;
use crate::init_protocol::{HolderStateSnapshot, PersistedVmRecord};
use crate::peer_auth::PeerAuthPolicy;
use crate::procfs::read_proc_start_ticks;
use crate::protocol::VmRole;

#[test]
fn verify_and_kill_orphaned_launcher_rejects_mismatched_ticks_and_cgroup() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_cg = tmp.path().join("vm-toctou");
    fs::create_dir_all(&fake_cg).expect("mkdir fake_cg");

    let mut child = Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("spawn /bin/sleep");
    let pid = child.id();
    let ticks = read_proc_start_ticks(pid).expect("read start_ticks");

    // Case 1: start_ticks == 0 must fail closed and never signal.
    assert!(!verify_and_kill_orphaned_launcher(pid, 0, None));
    assert!(
        procfs::is_proc_alive_with_start_ticks(pid, ticks),
        "child must stay alive when start_ticks is 0"
    );

    // Case 2: mismatched start_ticks (simulated PID reuse) must fail closed.
    assert!(!verify_and_kill_orphaned_launcher(
        pid,
        ticks.wrapping_add(1),
        None
    ));
    assert!(
        procfs::is_proc_alive_with_start_ticks(pid, ticks),
        "child must stay alive on start_ticks mismatch"
    );

    // Case 3: cgroup.procs does not contain pid -> fail closed.
    fs::write(fake_cg.join("cgroup.procs"), "999999\n").expect("write unrelated cgroup.procs");
    assert!(!verify_and_kill_orphaned_launcher(
        pid,
        ticks,
        Some(&fake_cg)
    ));
    assert!(
        procfs::is_proc_alive_with_start_ticks(pid, ticks),
        "child must stay alive when absent from expected cgroup.procs"
    );

    // Case 4: matching start_ticks AND cgroup membership -> SIGKILL succeeds.
    fs::write(fake_cg.join("cgroup.procs"), format!("{pid}\n")).expect("write matching pid");
    assert!(verify_and_kill_orphaned_launcher(
        pid,
        ticks,
        Some(&fake_cg)
    ));
    let status = child.wait().expect("reap killed child");
    assert!(!status.success(), "verified launcher must be killed");
}

#[test]
fn restore_snapshot_rejects_unsupported_version() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("holder.sock");
    let mut server = HolderServer::bind(HolderConfig {
        socket_path: sock_path,
        cgroup_root: None,
        peer_auth: PeerAuthPolicy {
            required_uid: None,
            required_selinux_context: None,
        },
    })
    .expect("bind holder server");

    let bad_snap = HolderStateSnapshot {
        version: STATE_SNAPSHOT_VERSION + 1,
        next_vm_seq: 1,
        vms: vec![PersistedVmRecord {
            vm_id: "vm-bad-ver".to_owned(),
            holder_vm_token: "tok".to_owned(),
            role: VmRole::Workload,
            uid: None,
            gid: None,
            supervisor_pid: 1,
            supervisor_start_ticks: 1,
            launcher_pid: None,
            launcher_start_ticks: None,
            cgroup_path: None,
            direct_udp_port: None,
            vsock_api_socket_path: Some(PathBuf::from("/tmp/x")),
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
            tearing_down: false,
        }],
    };
    let err = server
        .restore_snapshot(bad_snap, HashMap::new())
        .expect_err("restore_snapshot must reject unsupported snapshot version");
    assert!(
        matches!(err, HolderError::Protocol(_)),
        "expected HolderError::Protocol, got {err:?}"
    );
}

#[test]
fn swap_committed_breaks_out_of_epoll_batch_with_zero_post_swap_rpcs() {
    use std::os::unix::net::UnixStream;
    use std::thread;

    use ed25519_dalek::{Signer as _, SigningKey};
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    use sha2::{Digest as _, Sha256};

    use crate::hotswap::{hex_encode, release_signing_message};
    use crate::init_protocol::{HolderToInit, InitToHolder, linux as ip_linux};
    use crate::protocol::{HolderRequest, HotUpgradeRequest, ProcessSpec, SpawnVmRequest};
    use crate::wire::linux as wire_linux;

    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_path = tmp.path().join("holder.sock");
    let cache_dir = tmp.path().join("runtime-cache");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&cache_dir).expect("mkdir cache");
    fs::create_dir_all(&work_dir).expect("mkdir work");

    let signing_key = SigningKey::from_bytes(&[0x33_u8; 32]);
    let pubkey_path = tmp.path().join("pubkey");
    fs::write(
        &pubkey_path,
        hex_encode(signing_key.verifying_key().as_bytes()),
    )
    .expect("write pubkey");

    // Stage a valid signed candidate file.
    let cand_bytes = b"\x7fELF-mock-candidate-for-batch-test";
    let mut digest = [0_u8; 32];
    digest.copy_from_slice(&Sha256::digest(cand_bytes));
    let sha_hex = hex_encode(&digest);
    let bundle = cache_dir.join(&sha_hex);
    fs::create_dir_all(&bundle).expect("mkdir bundle");
    let cand_path = bundle.join("cw-metal-holder");
    fs::write(&cand_path, cand_bytes).expect("write candidate");
    let sig_hex = hex_encode(
        &signing_key
            .sign(&release_signing_message(&digest))
            .to_bytes(),
    );

    let listener = ip_linux::bind_holder_listener(&sock_path).expect("bind listener");
    let state_fd = ip_linux::create_state_memfd().expect("state memfd");
    let (init_ctrl, holder_ctrl) = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("socketpair");

    // Mock PID 1 thread: send RestoreComplete, await Ready, then await
    // BeginHotSwap (capturing the atomic snapshot memfd) and reply SwapCommitted.
    let init_thread = thread::spawn(move || {
        ip_linux::send_to_holder(init_ctrl.as_fd(), &InitToHolder::RestoreComplete, &[])
            .expect("send RestoreComplete");
        let ready = ip_linux::recv_from_holder(init_ctrl.as_fd()).expect("recv Ready");
        assert!(matches!(ready, Some((HolderToInit::Ready { .. }, _))));

        loop {
            let Some((msg, fds)) =
                ip_linux::recv_from_holder(init_ctrl.as_fd()).expect("recv holder msg")
            else {
                panic!("holder closed control_fd before BeginHotSwap");
            };
            if let HolderToInit::BeginHotSwap { binary_sha256, .. } = msg {
                assert_eq!(
                    fds.len(),
                    2,
                    "BeginHotSwap must deliver candidate + snapshot"
                );
                let snap = ip_linux::validate_sealed_state_snapshot(fds[1].as_fd())
                    .expect("validate BeginHotSwap snapshot")
                    .expect("snapshot must be non-empty");
                ip_linux::send_to_holder(
                    init_ctrl.as_fd(),
                    &InitToHolder::SwapCommitted {
                        new_pid: 999_999,
                        binary_sha256,
                        cutover_ms: 1,
                    },
                    &[],
                )
                .expect("send SwapCommitted");
                return snap;
            }
        }
    });

    let mut server = HolderServer::bind_inherited(
        HolderConfig {
            socket_path: sock_path.clone(),
            cgroup_root: None,
            peer_auth: PeerAuthPolicy {
                required_uid: None,
                required_selinux_context: None,
            },
        },
        ip_linux::InheritedInitFds {
            listener_fd: OwnedFd::from(listener),
            state_fd,
            control_fd: holder_ctrl,
            init_pid: std::process::id(),
            binary_sha256: "0".repeat(64),
        },
        Some(&pubkey_path),
        Some(cache_dir),
    )
    .expect("bind_inherited");

    // Pre-connect two clients and accept both into `server.clients` BEFORE
    // sending frames so both `HotUpgrade` and `SpawnVm` arrive in the exact
    // same `epoll_wait` batch on the very first iteration of `server.run()`.
    let client_a = UnixStream::connect(&sock_path).expect("connect client_a");
    let client_b = UnixStream::connect(&sock_path).expect("connect client_b");
    server.accept_pending_clients();
    assert_eq!(server.clients.len(), 2);
    let upgrade_req = serde_json::to_vec(&HolderRequest::HotUpgrade(HotUpgradeRequest {
        binary_sha256: sha_hex,
        candidate_path: cand_path,
        signature_hex: Some(sig_hex),
    }))
    .expect("encode HotUpgrade");
    let spawn_req = serde_json::to_vec(&HolderRequest::SpawnVm(Box::new(SpawnVmRequest {
        vm_id: "vm-must-not-split-brain".to_owned(),
        role: VmRole::Workload,
        supervisor: ProcessSpec {
            program: PathBuf::from("/bin/sleep"),
            args: vec!["30".to_owned()],
            env: vec![],
            working_dir: work_dir,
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
    })))
    .expect("encode SpawnVm");

    // Queue both requests before `server.run()` wakes up on the batch.
    wire_linux::send_frame_with_fds(client_a.as_fd(), &upgrade_req, &[]).expect("send upgrade");
    wire_linux::send_frame_with_fds(client_b.as_fd(), &spawn_req, &[]).expect("send spawn");

    server
        .run()
        .expect("server.run exits cleanly on SwapCommitted");
    let committed_snapshot = init_thread.join().expect("join mock init");

    // Invariant: EVERY VM present in outgoing PID 2 at exit MUST already be in
    // `committed_snapshot` (zero RPCs executed on outgoing PID 2 after SwapCommitted).
    let snap_ids: std::collections::HashSet<&str> = committed_snapshot
        .vms
        .iter()
        .map(|v| v.vm_id.as_str())
        .collect();
    for (vm_id, vm) in &mut server.vms {
        assert!(
            snap_ids.contains(vm_id.as_str()),
            "split-brain! outgoing PID 2 executed SpawnVm({vm_id}) after SwapCommitted"
        );
        if let Some(mut ch) = vm.supervisor.child.take() {
            let _ = ch.kill();
            let _ = ch.wait();
        }
    }

    // Verify client_a received HotUpgrade(upgraded=true).
    let (resp_bytes, _) = wire_linux::recv_frame_with_fds(client_a.as_fd())
        .expect("recv client_a")
        .expect("client_a reply");
    let resp: HolderResponse = serde_json::from_slice(&resp_bytes).expect("decode client_a");
    assert!(matches!(resp, HolderResponse::HotUpgrade(r) if r.upgraded));
}

#[test]
fn restore_snapshot_resumes_tearing_down_vm_and_coalesces_teardown_retry_without_not_found() {
    use std::thread;
    use std::time::Duration;

    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

    use crate::client::linux::HolderClient;
    use crate::init_protocol::{HolderToInit, InitToHolder, linux as ip_linux};
    use crate::protocol::{ErrorCode, ProcessSpec, SpawnVmRequest};

    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_path = tmp.path().join("holder.sock");
    let vsock_path = tmp.path().join("vm-td.vsock_7785");
    fs::write(&vsock_path, b"stale-vsock-marker").expect("write marker");

    // Spawn a process that ignores SIGTERM so it stays alive across restore
    // until teardown escalates to SIGKILL.
    let mut victim = Command::new("/bin/sh")
        .args(["-c", "trap '' TERM; while true; do sleep 0.05; done"])
        .spawn()
        .expect("spawn victim");
    let victim_pid = victim.id();
    let victim_ticks = read_proc_start_ticks(victim_pid).expect("read victim ticks");
    // Give /bin/sh a moment to install the SIGTERM trap.
    thread::sleep(Duration::from_millis(80));

    let snapshot = HolderStateSnapshot {
        version: STATE_SNAPSHOT_VERSION,
        next_vm_seq: 5,
        vms: vec![PersistedVmRecord {
            vm_id: "vm-mid-teardown".to_owned(),
            holder_vm_token: "hvm-tok-mid".to_owned(),
            role: VmRole::Workload,
            uid: None,
            gid: None,
            supervisor_pid: victim_pid,
            supervisor_start_ticks: victim_ticks,
            launcher_pid: None,
            launcher_start_ticks: None,
            cgroup_path: None,
            direct_udp_port: None,
            vsock_api_socket_path: Some(vsock_path.clone()),
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
            tearing_down: true,
        }],
    };

    let listener = ip_linux::bind_holder_listener(&sock_path).expect("bind listener");
    let state_fd = ip_linux::create_sealed_state_snapshot_memfd(&snapshot).expect("state memfd");
    let (init_ctrl, holder_ctrl) = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("socketpair");

    let init_thread = thread::spawn(move || {
        ip_linux::send_to_holder(init_ctrl.as_fd(), &InitToHolder::RestoreComplete, &[])
            .expect("send RestoreComplete");
        let mut snapshots = Vec::new();
        while let Ok(Some((msg, fds))) = ip_linux::recv_from_holder(init_ctrl.as_fd()) {
            if let HolderToInit::UpdateStateSnapshot = msg
                && fds.len() == 1
                && let Ok(Some(snap)) = ip_linux::validate_sealed_state_snapshot(fds[0].as_fd())
            {
                snapshots.push(snap);
            }
        }
        snapshots
    });

    let mut server = HolderServer::bind_inherited(
        HolderConfig {
            socket_path: sock_path.clone(),
            cgroup_root: None,
            peer_auth: PeerAuthPolicy {
                required_uid: None,
                required_selinux_context: None,
            },
        },
        ip_linux::InheritedInitFds {
            listener_fd: OwnedFd::from(listener),
            state_fd,
            control_fd: holder_ctrl,
            init_pid: std::process::id(),
            binary_sha256: "0".repeat(64),
        },
        None,
        None,
    )
    .expect("bind_inherited");
    let shutdown = server.shutdown_handle().expect("shutdown handle");
    let server_thread = thread::spawn(move || {
        let _ = server.run();
    });

    let mut client = HolderClient::connect(&sock_path).expect("connect");

    // 1. Tearing-down VM must NOT appear as live in AdoptInventory, while
    //    still being reported with `tearing_down: true` so the worker
    //    quarantines its UID, preserves TC egress, and pins its runtime digest.
    let inv = client.adopt_inventory().expect("adopt_inventory");
    assert!(
        inv.vms.iter().all(|vm| vm.tearing_down),
        "tearing-down VM must not be offered for live adoption"
    );
    assert_eq!(inv.vms.len(), 1);
    assert_eq!(inv.vms[0].vm_id, "vm-mid-teardown");
    assert!(inv.vms[0].tearing_down);

    // 2. VmStatus must report alive=true while teardown is still in flight.
    let status = client.vm_status("vm-mid-teardown").expect("vm_status");
    assert!(
        status.alive,
        "VmStatus must report alive=true while restored teardown is still in flight"
    );

    // 3. Duplicate SpawnVm with the same vm_id must be rejected with AlreadyExists.
    let dup_err = client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-mid-teardown".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/true"),
                args: Vec::new(),
                env: Vec::new(),
                working_dir: tmp.path().to_path_buf(),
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
        .expect_err("SpawnVm must fail with AlreadyExists while teardown is in flight");
    assert!(matches!(
        dup_err,
        HolderError::Remote {
            code: ErrorCode::AlreadyExists,
            ..
        }
    ));

    // 4. Retrying TeardownVm MUST NOT return NotFound; it must coalesce onto
    //    the in-flight teardown, finish killing the victim, remove vsock_path,
    //    and return Ok(TeardownVmResponse).
    let td = client
        .teardown_vm("vm-mid-teardown", Some(150))
        .expect("retried TeardownVm must coalesce instead of returning premature NotFound");
    assert_eq!(td.vm_id, "vm-mid-teardown");
    let _ = victim.wait();
    assert!(
        !procfs::is_proc_alive_with_start_ticks(victim_pid, victim_ticks),
        "victim process must be dead before TeardownVm reply returns"
    );
    assert!(
        !vsock_path.exists(),
        "vsock_api_socket_path must be cleaned up on teardown completion"
    );

    // 5. Only AFTER teardown finishes does a subsequent TeardownVm return NotFound.
    let second_err = client
        .teardown_vm("vm-mid-teardown", Some(0))
        .expect_err("TeardownVm after completed teardown must return NotFound");
    assert!(matches!(
        second_err,
        HolderError::Remote {
            code: ErrorCode::NotFound,
            ..
        }
    ));

    drop(client);
    shutdown.trigger().unwrap();
    server_thread.join().unwrap();
    let snapshots = init_thread.join().expect("join mock init");
    assert!(
        snapshots.last().is_some_and(|s| s.vms.is_empty()),
        "final synced init state snapshot must clear vm-mid-teardown after completion"
    );
}
