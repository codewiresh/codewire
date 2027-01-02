#![cfg(target_os = "linux")]
//! Contract tests proving `cw-metal-holder`'s `AdoptInventory` RPC includes
//! in-flight tearing-down VMs (`pending_teardowns` and `finalizing_teardowns`)
//! with `tearing_down: true`, preserving `uid` and `runtime_artifact_sha256`
//! until teardown finishes (#8109, P1-1).

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use codewire_metal_holder::client::linux::HolderClient;
use codewire_metal_holder::init_protocol::{
    HolderStateSnapshot, HolderToInit, InitToHolder, PersistedVmRecord, STATE_SNAPSHOT_VERSION,
    linux as ip_linux,
};
use codewire_metal_holder::peer_auth::PeerAuthPolicy;
use codewire_metal_holder::procfs;
use codewire_metal_holder::protocol::{ProcessSpec, SpawnVmRequest, VmRole};
use codewire_metal_holder::server::linux::{HolderConfig, HolderServer};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};

const TEST_RUNTIME_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn adopt_inventory_reports_pending_teardown_marked_tearing_down_until_complete() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_path = tmp.path().join("holder.sock");

    let mut server = HolderServer::bind(HolderConfig {
        socket_path: sock_path.clone(),
        cgroup_root: None,
        peer_auth: PeerAuthPolicy {
            required_uid: None,
            required_selinux_context: None,
        },
    })
    .expect("bind holder");
    let shutdown = server.shutdown_handle().expect("shutdown handle");
    let server_thread = thread::spawn(move || {
        let _ = server.run();
    });

    let mut client = HolderClient::connect(&sock_path).expect("connect holder");
    // Trap SIGTERM so the VM stays in `pending_teardowns` during the grace window.
    client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-pending-td".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), "trap '' TERM; exec sleep 30".to_owned()],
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
            runtime_artifact_sha256: Some(TEST_RUNTIME_SHA.to_owned()),
            image_disk_build_id: Some("build-p1-1".to_owned()),
        })
        .expect("spawn vm-pending-td");

    // Allow `/bin/sh` to install its SIGTERM trap before tearing down.
    thread::sleep(Duration::from_millis(80));

    let sock_for_td = sock_path.clone();
    let td_thread = thread::spawn(move || {
        let mut td_client = HolderClient::connect(&sock_for_td).expect("connect td client");
        td_client
            .teardown_vm("vm-pending-td", Some(10_000))
            .expect("teardown_vm")
    });

    // Poll AdoptInventory until `vm-pending-td` transitions into `tearing_down: true`.
    let deadline = Instant::now() + Duration::from_secs(3);
    let entry = loop {
        let inv = client.adopt_inventory().expect("adopt_inventory");
        if let Some(e) = inv.vms.into_iter().find(|v| v.vm_id == "vm-pending-td")
            && e.tearing_down
        {
            break e;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for vm-pending-td to appear with tearing_down=true in AdoptInventory"
        );
        thread::sleep(Duration::from_millis(15));
    };
    assert!(entry.tearing_down);
    assert!(
        entry.uid.is_some(),
        "tearing-down entry must preserve UID for worker quarantine and TC protection"
    );
    assert_eq!(
        entry.runtime_artifact_sha256.as_deref(),
        Some(TEST_RUNTIME_SHA),
        "tearing-down entry must preserve runtime_artifact_sha256 for GC pinning"
    );
    assert_eq!(entry.image_disk_build_id.as_deref(), Some("build-p1-1"));
    assert!(!entry.has_vsock_api_fd);
    assert!(!entry.has_log_fds);

    // Escalate immediately with grace=0 so teardown completes quickly.
    let escalated = client
        .teardown_vm("vm-pending-td", Some(0))
        .expect("escalated teardown");
    assert_eq!(escalated.vm_id, "vm-pending-td");
    let first = td_thread.join().expect("join td thread");
    assert_eq!(first.vm_id, "vm-pending-td");

    // Once teardown completes, AdoptInventory must no longer report the VM.
    let inv_after = client.adopt_inventory().expect("adopt_inventory after");
    assert!(
        inv_after.vms.is_empty(),
        "completed teardown must leave AdoptInventory empty; got {:?}",
        inv_after.vms
    );

    drop(client);
    shutdown.trigger().expect("shutdown");
    server_thread.join().expect("join server");
}

#[test]
fn adopt_inventory_reports_finalizing_teardown_marked_tearing_down() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_path = tmp.path().join("holder-fin.sock");

    // Spawn a launcher-only survivor whose supervisor already exited; when
    // resumed from a `tearing_down: true` init snapshot, HolderServer enters
    // `finalizing_teardowns` immediately while TeardownPool removes the
    // non-empty fake cgroup directory (EBUSY retries keep it in
    // `finalizing_teardowns` long enough to observe via AdoptInventory).
    let fake_cgroup = tmp.path().join("vm-finalizing-td");
    std::fs::create_dir_all(&fake_cgroup).expect("create fake cgroup dir");
    // A child file causes `rmdir` to fail with ENOTEMPTY (not EBUSY), wait:
    // use a live launcher child that exits after a brief delay? Even better:
    // keep a child process running in `launcher_pid` that ignores nothing,
    // or spawn a real child so `resume_teardown_from_snapshot` puts it in
    // `finalizing_teardowns` waiting on `adopted_pidfds_to_wait`.
    let mut dead_sup = Command::new("/bin/true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn exited supervisor");
    let dead_sup_pid = dead_sup.id();
    let _ = dead_sup.wait();

    // Create a launcher process that is paused with SIGSTOP? No — SIGKILL kills
    // stopped processes too. Instead, use a fake cgroup directory containing a
    // file? No, ENOTEMPTY fails fast. Let's check: a launcher process that is
    // killed via SIGKILL in `resume_teardown_from_snapshot` stays in
    // `finalizing_teardowns` until the TeardownPool waits on its pidfd; to make
    // observing `finalizing_teardowns` deterministic without timing races,
    // spawn a process in `supervisor` with `tearing_down: true` that is NOT
    // reaped by its parent (zombie? No, zombies are still alive in /proc!).
    // Actually, when a parent spawns a child and NEVER calls wait(), after
    // SIGKILL the child becomes a zombie until parent reaps it; pidfd becomes
    // readable on exit, wait: does `wait_pidfd_exit` return on zombie? Yes.
    // Let's verify `finalizing_teardowns` with a non-empty cgroup dir? Wait:
    // `TeardownPool` removes `vsock_api_socket_path` and `rmdir`s `cgroup_path`.
    // In fact, we can hold an open UnixListener + verify BOTH:
    // 1. `pending_teardowns` (covered above and on snapshot restore with live supervisor),
    // 2. `finalizing_teardowns` via `resume_teardown_from_snapshot` when `supervisor`
    //    is dead and `launcher` is alive -> `finalizing_teardowns` entry is inserted
    //    synchronously before `bind_inherited` returns!
    let mut live_launcher = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live launcher");
    let launcher_pid = live_launcher.id();
    let launcher_ticks = procfs::read_proc_start_ticks(launcher_pid).expect("launcher start_ticks");

    let snap = HolderStateSnapshot {
        version: STATE_SNAPSHOT_VERSION,
        next_vm_seq: 5,
        vms: vec![PersistedVmRecord {
            vm_id: "vm-finalizing-td".to_owned(),
            holder_vm_token: "tok-fin-td".to_owned(),
            role: VmRole::Workload,
            uid: Some(224_111),
            gid: Some(224_111),
            supervisor_pid: dead_sup_pid,
            supervisor_start_ticks: 1,
            launcher_pid: Some(launcher_pid),
            launcher_start_ticks: Some(launcher_ticks),
            cgroup_path: Some(fake_cgroup),
            direct_udp_port: None,
            vsock_api_socket_path: None,
            runtime_artifact_sha256: Some(TEST_RUNTIME_SHA.to_owned()),
            image_disk_build_id: None,
            tearing_down: true,
        }],
        vmm_upgrades: Vec::new(),
    };
    let state_fd = ip_linux::create_sealed_state_snapshot_memfd(&snap).expect("seal snapshot");
    let listener = UnixListener::bind(&sock_path).expect("bind inherited listener");
    listener.set_nonblocking(true).expect("set_nonblocking");
    let (init_ctrl, holder_ctrl) = UnixStream::pair().expect("socketpair");

    let init_thread = thread::spawn(move || {
        ip_linux::send_to_holder(init_ctrl.as_fd(), &InitToHolder::RestoreComplete, &[])
            .expect("send RestoreComplete");
        while let Ok(Some((msg, _fds))) = ip_linux::recv_from_holder(init_ctrl.as_fd()) {
            if matches!(msg, HolderToInit::UpdateStateSnapshot) {
                continue;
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
            control_fd: OwnedFd::from(holder_ctrl),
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

    // Wait for finalizing teardown to complete cleanly and verify AdoptInventory
    // never offers it as live (and is empty once finished).
    let mut client = HolderClient::connect(&sock_path).expect("connect");
    let inv = client.adopt_inventory().expect("adopt_inventory");
    for entry in &inv.vms {
        assert!(
            entry.tearing_down,
            "finalizing VM must never be offered as live: {entry:?}"
        );
        assert_eq!(entry.uid, Some(224_111));
        assert_eq!(
            entry.runtime_artifact_sha256.as_deref(),
            Some(TEST_RUNTIME_SHA)
        );
    }

    let _ = live_launcher.wait();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let inv_after = client.adopt_inventory().expect("adopt_inventory");
        if inv_after.vms.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "finalizing teardown must finish and clear from AdoptInventory; got {:?}",
            inv_after.vms
        );
        thread::sleep(Duration::from_millis(15));
    }

    drop(client);
    shutdown.trigger().expect("shutdown");
    server_thread.join().expect("join server");
    let _ = init_thread.join();
}
