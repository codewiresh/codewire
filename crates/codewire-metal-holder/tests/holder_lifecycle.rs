#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use codewire_metal_holder::client::linux::HolderClient;
use codewire_metal_holder::error::HolderError;
use codewire_metal_holder::peer_auth::PeerAuthPolicy;
use codewire_metal_holder::procfs::{read_proc_start_ticks, read_proc_state_and_start_ticks};
use codewire_metal_holder::protocol::{
    CgroupLimits, DEFAULT_CPU_PERIOD_US, ErrorCode, FdDescriptor, HolderRequest, PROTOCOL_VERSION,
    ProcessSpec, SpawnVmRequest, TeardownVmRequest, VmRole, VmSignal,
};
use codewire_metal_holder::server::linux::{HolderConfig, HolderServer, ShutdownHandle};
use codewire_metal_holder::wire::linux as wire_linux;

fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
    unsafe { libc::geteuid() }
}

fn spawn_test_server(
    config: HolderConfig,
) -> (
    PathBuf,
    ShutdownHandle,
    thread::JoinHandle<Result<(), HolderError>>,
) {
    let sock_path = config.socket_path.clone();
    let mut server = HolderServer::bind(config).expect("bind holder server");
    let shutdown = server.shutdown_handle().expect("shutdown handle");
    let handle = thread::spawn(move || server.run());
    (sock_path, shutdown, handle)
}

#[test]
fn spawn_survives_client_disconnect_and_reattaches_fds_via_scm_rights() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("holder.sock");
    let cg_root = dir.path().join("cgroup");
    let workdir = dir.path().join("vm-work");
    let vsock_api_path = dir.path().join("vsock.sock_7785");
    fs::create_dir_all(&cg_root).expect("mkdir cg_root");
    fs::create_dir_all(&workdir).expect("mkdir workdir");

    let (sock_path, shutdown, server_thread) = spawn_test_server(HolderConfig {
        socket_path: sock_path,
        cgroup_root: Some(cg_root.clone()),
        peer_auth: PeerAuthPolicy::for_uid(current_euid()),
    });

    // Verify holder.sock permissions are strictly 0600.
    let sock_mode = fs::metadata(&sock_path)
        .expect("sock metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600);

    // Client 1: connect, ping, spawn VM with supervisor + launcher + stdio + vsock listener.
    let mut client1 = HolderClient::connect(&sock_path).expect("client1 connect");
    let health = client1.ping().expect("ping");
    assert_eq!(health.protocol_version, PROTOCOL_VERSION);
    assert_eq!(health.live_vms, 0);
    assert!(health.ready);

    let limits = CgroupLimits {
        cpu_quota_us: 200_000,
        cpu_period_us: DEFAULT_CPU_PERIOD_US,
        memory_max_bytes: 512 * 1024 * 1024,
        memory_high_bytes: None,
        pids_max: 256,
        io_weight: Some(150),
    };

    let spawned = client1
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-survive-1".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec![
                    "-c".to_owned(),
                    "echo ready-stdout; echo ready-stderr >&2; trap '' USR1; sleep 60".to_owned(),
                ],
                env: vec![],
                working_dir: workdir.clone(),
                uid: None,
                gid: None,
            },
            launcher: Some(ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), "trap '' USR1; sleep 60".to_owned()],
                env: vec![],
                working_dir: workdir.clone(),
                uid: None,
                gid: None,
            }),
            cgroup_limits: Some(limits),
            direct_udp_port: Some(61042),
            vsock_api_socket_path: Some(vsock_api_path.clone()),
            capture_stdio: true,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some("deadbeef".to_owned()),
            image_disk_build_id: Some("build-42".to_owned()),
        })
        .expect("spawn_vm");

    assert!(spawned.supervisor_pid > 0);
    assert!(spawned.supervisor_start_ticks > 0);
    let launcher_pid = spawned.launcher_pid.expect("launcher pid");
    let launcher_ticks = spawned.launcher_start_ticks.expect("launcher start ticks");
    assert!(launcher_pid > 0);
    assert!(launcher_ticks > 0);

    // Verify per-VM cgroup v2 control files were created with exact limits.
    let cg_dir = spawned.cgroup_path.clone().expect("cgroup path");
    assert_eq!(cg_dir, cg_root.join("vm-vm-survive-1"));
    assert_eq!(
        fs::read_to_string(cg_dir.join("cpu.max")).expect("cpu.max"),
        "200000 100000\n"
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("memory.max")).expect("memory.max"),
        "536870912\n"
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("pids.max")).expect("pids.max"),
        "256\n"
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("io.weight")).expect("io.weight"),
        "default 150\n"
    );

    // Simulate cw-metal-worker restart: drop client1 completely.
    drop(client1);
    thread::sleep(Duration::from_millis(120));

    // Both children must still be alive with identical start_ticks.
    assert_eq!(
        read_proc_start_ticks(spawned.supervisor_pid).expect("supervisor alive"),
        spawned.supervisor_start_ticks
    );
    assert_eq!(
        read_proc_start_ticks(launcher_pid).expect("launcher alive"),
        launcher_ticks
    );

    // Connect a synthetic guest to vsock.sock_7785 while NO worker is connected:
    // the holder-owned listening FD must accept the connection into the kernel
    // backlog with zero ECONNREFUSED.
    let mut guest_conn =
        UnixStream::connect(&vsock_api_path).expect("guest connect during restart");
    guest_conn
        .write_all(b"guest-hello-across-restart")
        .expect("guest write");

    // Client 2 (new worker incarnation): reconnect, adopt inventory, reattach FDs.
    let mut client2 = HolderClient::connect(&sock_path).expect("client2 connect");
    let inv = client2.adopt_inventory().expect("adopt_inventory");
    assert_eq!(inv.vms.len(), 1);
    let entry = &inv.vms[0];
    assert_eq!(entry.vm_id, "vm-survive-1");
    assert_eq!(entry.holder_vm_token, spawned.holder_vm_token);
    assert_eq!(entry.role, VmRole::Workload);
    assert_eq!(entry.supervisor_pid, spawned.supervisor_pid);
    assert_eq!(entry.supervisor_start_ticks, spawned.supervisor_start_ticks);
    assert_eq!(entry.launcher_pid, Some(launcher_pid));
    assert_eq!(entry.launcher_start_ticks, Some(launcher_ticks));
    assert_eq!(entry.direct_udp_port, Some(61042));
    assert!(entry.has_vsock_api_fd);
    assert!(entry.has_log_fds);
    assert_eq!(entry.runtime_artifact_sha256.as_deref(), Some("deadbeef"));
    assert_eq!(entry.image_disk_build_id.as_deref(), Some("build-42"));

    // Re-attach live stdio pipes and vsock.sock_7785 listener via SCM_RIGHTS.
    let (meta, mut fds) = client2.reattach_fds("vm-survive-1").expect("reattach_fds");
    assert_eq!(meta.holder_vm_token, spawned.holder_vm_token);
    assert_eq!(
        meta.fds,
        vec![
            FdDescriptor::SupervisorStdout,
            FdDescriptor::SupervisorStderr,
            FdDescriptor::VsockApiListener,
        ]
    );
    assert_eq!(fds.len(), 3);

    let vsock_listener = UnixListener::from(fds.pop().unwrap());
    let mut stderr_file = File::from(fds.pop().unwrap());
    let mut stdout_file = File::from(fds.pop().unwrap());

    let mut out_buf = [0_u8; 13];
    stdout_file.read_exact(&mut out_buf).expect("read stdout");
    assert_eq!(&out_buf, b"ready-stdout\n");

    let mut err_buf = [0_u8; 13];
    stderr_file.read_exact(&mut err_buf).expect("read stderr");
    assert_eq!(&err_buf, b"ready-stderr\n");

    let (mut accepted_guest, _) = vsock_listener.accept().expect("accept queued guest conn");
    let mut guest_buf = [0_u8; 26];
    accepted_guest
        .read_exact(&mut guest_buf)
        .expect("read guest payload");
    assert_eq!(&guest_buf, b"guest-hello-across-restart");

    // SignalVm delivers SIGUSR1 to both tracked PIDs.
    let sig_resp = client2
        .signal_vm("vm-survive-1", VmSignal::Usr1)
        .expect("signal_vm");
    assert_eq!(
        sig_resp.signaled_pids,
        vec![spawned.supervisor_pid, launcher_pid]
    );

    // TeardownVm stops and reaps both processes and removes the VM from inventory.
    let td = client2
        .teardown_vm("vm-survive-1", Some(500))
        .expect("teardown_vm");
    assert_eq!(td.vm_id, "vm-survive-1");
    assert!(!vsock_api_path.exists());

    let inv_after = client2.adopt_inventory().expect("adopt after teardown");
    assert!(inv_after.vms.is_empty());

    drop(client2);
    shutdown.trigger().expect("shutdown");
    server_thread
        .join()
        .expect("join server")
        .expect("server clean exit");
}

#[test]
fn peer_auth_rejects_mismatched_uid_and_missing_selinux_context() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Case 1: UID mismatch via SO_PEERCRED.
    let sock_uid = dir.path().join("holder-uid.sock");
    let (sock_uid, shutdown_uid, handle_uid) = spawn_test_server(HolderConfig {
        socket_path: sock_uid,
        cgroup_root: None,
        peer_auth: PeerAuthPolicy::for_uid(current_euid().saturating_add(1)),
    });
    let mut client = HolderClient::connect(&sock_uid).expect("connect");
    assert!(
        client.ping().is_err(),
        "holder must reject peer with mismatched SO_PEERCRED uid"
    );
    drop(client);
    shutdown_uid.trigger().expect("shutdown uid server");
    handle_uid.join().expect("join").expect("clean exit");

    // Case 2: Production policy requires uid==0 + metal_worker_t:s0:c412,c819.
    let sock_prod = dir.path().join("holder-prod.sock");
    let (sock_prod, shutdown_prod, handle_prod) = spawn_test_server(HolderConfig {
        socket_path: sock_prod,
        cgroup_root: None,
        peer_auth: PeerAuthPolicy::production(),
    });
    let mut prod_client = HolderClient::connect(&sock_prod).expect("connect");
    assert!(
        prod_client.ping().is_err(),
        "holder must fail closed when production SO_PEERCRED/SO_PEERSEC policy is not met"
    );
    drop(prod_client);
    shutdown_prod.trigger().expect("shutdown prod server");
    handle_prod.join().expect("join").expect("clean exit");
}

#[test]
fn natural_child_exit_is_reaped_via_pidfd_and_removed_from_inventory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("holder.sock");
    let workdir = dir.path().join("work");
    fs::create_dir_all(&workdir).expect("mkdir");

    let (sock_path, shutdown, server_thread) = spawn_test_server(HolderConfig {
        socket_path: sock_path,
        cgroup_root: None,
        peer_auth: PeerAuthPolicy::for_uid(current_euid()),
    });

    let mut client = HolderClient::connect(&sock_path).expect("connect");
    client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-short-lived".to_owned(),
            role: VmRole::Standby,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), "exit 0".to_owned()],
                env: vec![],
                working_dir: workdir,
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
        .expect("spawn short-lived");

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let inv = client.adopt_inventory().expect("adopt");
        if inv.vms.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "exited child was not reaped from holder inventory within 2s"
        );
        thread::sleep(Duration::from_millis(20));
    }

    drop(client);
    shutdown.trigger().expect("shutdown");
    server_thread.join().expect("join").expect("clean exit");
}

#[test]
fn duplicate_vm_id_and_unknown_vm_return_typed_errors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("holder.sock");
    let workdir = dir.path().join("work");
    fs::create_dir_all(&workdir).expect("mkdir");

    let (sock_path, shutdown, server_thread) = spawn_test_server(HolderConfig {
        socket_path: sock_path,
        cgroup_root: None,
        peer_auth: PeerAuthPolicy::for_uid(current_euid()),
    });

    let mut client = HolderClient::connect(&sock_path).expect("connect");
    let req = SpawnVmRequest {
        vm_id: "vm-dup".to_owned(),
        role: VmRole::Workload,
        supervisor: ProcessSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".to_owned(), "sleep 30".to_owned()],
            env: vec![],
            working_dir: workdir,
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
    };

    client.spawn_vm(req.clone()).expect("first spawn");
    let dup_err = client.spawn_vm(req).unwrap_err();
    assert!(matches!(
        dup_err,
        HolderError::Remote {
            code: ErrorCode::AlreadyExists,
            ..
        }
    ));

    let missing_reattach = client.reattach_fds("vm-does-not-exist").unwrap_err();
    assert!(matches!(
        missing_reattach,
        HolderError::Remote {
            code: ErrorCode::NotFound,
            ..
        }
    ));

    let missing_signal = client
        .signal_vm("vm-does-not-exist", VmSignal::Term)
        .unwrap_err();
    assert!(matches!(
        missing_signal,
        HolderError::Remote {
            code: ErrorCode::NotFound,
            ..
        }
    ));

    let missing_teardown = client.teardown_vm("vm-does-not-exist", None).unwrap_err();
    assert!(matches!(
        missing_teardown,
        HolderError::Remote {
            code: ErrorCode::NotFound,
            ..
        }
    ));

    client.teardown_vm("vm-dup", Some(200)).expect("cleanup");
    drop(client);
    shutdown.trigger().expect("shutdown");
    server_thread.join().expect("join").expect("clean exit");
}

#[test]
fn pdeathsig_kills_spawned_child_when_holder_process_dies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("holder.sock");
    let workdir = dir.path().join("work");
    fs::create_dir_all(&workdir).expect("mkdir");

    let euid = current_euid();
    let mut holder_proc = std::process::Command::new(env!("CARGO_BIN_EXE_cw-metal-holder"))
        .arg("--socket")
        .arg(&sock_path)
        .arg("--required-uid")
        .arg(euid.to_string())
        .arg("--allow-any-selinux")
        .spawn()
        .expect("spawn cw-metal-holder binary");

    let connect_deadline = Instant::now() + Duration::from_secs(2);
    let mut client = loop {
        match HolderClient::connect(&sock_path) {
            Ok(c) => break c,
            Err(err) if Instant::now() < connect_deadline => {
                let _ = err;
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                let _ = holder_proc.kill();
                let _ = holder_proc.wait();
                panic!("failed to connect to cw-metal-holder subprocess: {err}");
            }
        }
    };

    let spawned = client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-pdeathsig".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), "exec sleep 60".to_owned()],
                env: vec![],
                working_dir: workdir,
                uid: Some(euid),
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

    drop(client);
    // Kill the holder process itself: PR_SET_PDEATHSIG(SIGKILL) must terminate
    // the spawned child even after credential setup in pre_exec.
    holder_proc.kill().expect("kill holder");
    let _ = holder_proc.wait();

    let death_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match read_proc_state_and_start_ticks(spawned.supervisor_pid) {
            // In containers where PID 1 does not reap immediately, a SIGKILLed
            // child transitions to zombie ('Z') or dead ('X'/'x') while
            // retaining its original start_ticks in /proc/<pid>/stat.
            Ok((state, ticks))
                if ticks == spawned.supervisor_start_ticks && !matches!(state, 'Z' | 'X' | 'x') =>
            {
                assert!(
                    Instant::now() < death_deadline,
                    "child pid {} (state={state}) survived holder SIGKILL (PR_SET_PDEATHSIG disarmed)",
                    spawned.supervisor_pid
                );
                thread::sleep(Duration::from_millis(20));
            }
            _ => break,
        }
    }
}

#[test]
fn non_blocking_teardown_serves_concurrent_rpcs_during_grace_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("holder.sock");
    let workdir = dir.path().join("work");
    fs::create_dir_all(&workdir).expect("mkdir");

    let (sock_path, shutdown, server_thread) = spawn_test_server(HolderConfig {
        socket_path: sock_path,
        cgroup_root: None,
        peer_auth: PeerAuthPolicy::for_uid(current_euid()),
    });

    let mut client1 = HolderClient::connect(&sock_path).expect("client1 connect");
    let ready_file = dir.path().join("trap-ready");
    let spawned = client1
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-stubborn-teardown".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec![
                    "-c".to_owned(),
                    format!(
                        "trap '' TERM; touch '{}'; while :; do sleep 0.05; done",
                        ready_file.display()
                    ),
                ],
                env: vec![],
                working_dir: workdir,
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
        .expect("spawn stubborn vm");

    let arm_deadline = Instant::now() + Duration::from_secs(2);
    while !ready_file.exists() {
        assert!(
            Instant::now() < arm_deadline,
            "stubborn vm did not arm trap"
        );
        thread::sleep(Duration::from_millis(10));
    }

    // Start a 1.5s graceful teardown on client1 in a background thread.
    let teardown_thread =
        thread::spawn(move || client1.teardown_vm("vm-stubborn-teardown", Some(1_500)));

    // Give client1 a brief moment to enter the grace window, then verify client2
    // is NOT blocked by the single-threaded epoll loop.
    thread::sleep(Duration::from_millis(50));
    let mut client2 = HolderClient::connect(&sock_path).expect("client2 connect");
    let ping_started = Instant::now();
    let health = client2.ping().expect("concurrent ping during teardown");
    let ping_elapsed = ping_started.elapsed();
    assert!(health.ready);
    assert!(
        ping_elapsed < Duration::from_millis(300),
        "epoll loop blocked during TeardownVm grace window: ping took {ping_elapsed:?}"
    );

    let td = teardown_thread
        .join()
        .expect("join teardown thread")
        .expect("teardown_vm result");
    assert_eq!(td.vm_id, "vm-stubborn-teardown");
    assert!(
        !td.exited_cleanly,
        "TERM-ignoring process should escalate to SIGKILL after grace window"
    );
    assert!(
        read_proc_start_ticks(spawned.supervisor_pid).is_err()
            || matches!(
                read_proc_state_and_start_ticks(spawned.supervisor_pid),
                Ok(('Z' | 'X' | 'x', _))
            ),
        "stubborn process must be terminated after SIGKILL escalation"
    );

    drop(client2);
    shutdown.trigger().expect("shutdown");
    server_thread.join().expect("join").expect("clean exit");
}

#[test]
fn pipe_stdin_launcher_socketpair_and_vsock_owner_permissions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("holder.sock");
    let workdir = dir.path().join("work");
    let vsock_api_path = dir.path().join("vsock.sock_7785");
    fs::create_dir_all(&workdir).expect("mkdir");

    let euid = current_euid();
    // SAFETY: `getegid` has no preconditions and cannot fail on Linux.
    let egid = unsafe { libc::getegid() };

    let (sock_path, shutdown, server_thread) = spawn_test_server(HolderConfig {
        socket_path: sock_path,
        cgroup_root: None,
        peer_auth: PeerAuthPolicy::for_uid(euid),
    });

    let mut client = HolderClient::connect(&sock_path).expect("connect");
    let spawned = client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-stdin-pair".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec![
                    "-c".to_owned(),
                    "read line; echo \"got:$line:fd=$CW_TEST_PAIR_FD\"; sleep 30".to_owned(),
                ],
                env: vec![],
                working_dir: workdir.clone(),
                uid: Some(euid),
                gid: Some(egid),
            },
            launcher: Some(ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), "sleep 30".to_owned()],
                env: vec![],
                working_dir: workdir,
                uid: Some(euid),
                gid: Some(egid),
            }),
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: Some(vsock_api_path.clone()),
            capture_stdio: true,
            pipe_stdin: true,
            launcher_fd_env_var: Some("CW_TEST_PAIR_FD".to_owned()),
            // CI containers run as uid 0 without CAP_SYS_ADMIN, so skip CLONE_NEWNET here.
            launcher_isolate_netns: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
        })
        .expect("spawn vm with pipe_stdin + launcher socketpair");
    assert!(spawned.launcher_pid.is_some());

    // Verify vsock.sock_7785 permissions and ownership.
    let meta = fs::metadata(&vsock_api_path).expect("vsock_api metadata");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.uid(), euid);
    assert_eq!(meta.gid(), egid);

    let (reattach_meta, mut fds) = client.reattach_fds("vm-stdin-pair").expect("reattach_fds");
    assert_eq!(
        reattach_meta.fds,
        vec![
            FdDescriptor::SupervisorStdin,
            FdDescriptor::SupervisorStdout,
            FdDescriptor::SupervisorStderr,
            FdDescriptor::VsockApiListener,
        ]
    );
    let _vsock_listener = UnixListener::from(fds.pop().unwrap());
    let _stderr_file = File::from(fds.pop().unwrap());
    let mut stdout_file = File::from(fds.pop().unwrap());
    let mut stdin_file = File::from(fds.pop().unwrap());

    stdin_file
        .write_all(b"hello-holder\n")
        .expect("write stdin");
    stdin_file.flush().expect("flush stdin");

    let mut out = vec![0_u8; 64];
    let n = stdout_file.read(&mut out).expect("read stdout");
    let text = String::from_utf8_lossy(&out[..n]);
    assert!(
        text.starts_with("got:hello-holder:fd="),
        "expected echoed stdin + inherited pair fd, got {text:?}"
    );
    let fd_str = text
        .trim()
        .strip_prefix("got:hello-holder:fd=")
        .expect("strip prefix");
    let fd_num: i32 = fd_str.parse().expect("valid numeric inherited fd");
    assert!(fd_num >= 3, "inherited pair fd must be >= 3, got {fd_num}");

    let _ = client.teardown_vm("vm-stdin-pair", Some(200));
    drop(client);
    shutdown.trigger().expect("shutdown");
    server_thread.join().expect("join").expect("clean exit");
}

#[test]
fn teardown_clamps_unbounded_grace_timeout_without_panicking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("holder.sock");
    let workdir = dir.path().join("work");
    fs::create_dir_all(&workdir).expect("mkdir");

    let (sock_path, shutdown, server_thread) = spawn_test_server(HolderConfig {
        socket_path: sock_path,
        cgroup_root: None,
        peer_auth: PeerAuthPolicy::for_uid(current_euid()),
    });

    let mut client = HolderClient::connect(&sock_path).expect("connect");
    client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-max-grace".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: vec![],
                working_dir: workdir,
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
        .expect("spawn vm");

    // Passing u64::MAX must clamp to MAX_TEARDOWN_GRACE_MS and never panic
    // Instant::now() + grace inside cw-metal-holder.
    let td = client
        .teardown_vm("vm-max-grace", Some(u64::MAX))
        .expect("teardown with u64::MAX grace_timeout_ms");
    assert_eq!(td.vm_id, "vm-max-grace");
    assert!(td.exited_cleanly);
    assert!(client.ping().expect("holder still alive").ready);

    drop(client);
    shutdown.trigger().expect("shutdown");
    server_thread.join().expect("join").expect("clean exit");
}

#[test]
fn bind_vsock_api_listener_refuses_symlink_and_sets_no_new_privs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("holder.sock");
    let workdir = dir.path().join("work");
    fs::create_dir_all(&workdir).expect("mkdir");

    let victim = dir.path().join("victim.txt");
    fs::write(&victim, b"do-not-touch").expect("write victim");
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).expect("chmod victim");
    let symlink_sock = dir.path().join("vsock.sock_7785");
    std::os::unix::fs::symlink(&victim, &symlink_sock).expect("create symlink");

    let euid = current_euid();
    let (sock_path, shutdown, server_thread) = spawn_test_server(HolderConfig {
        socket_path: sock_path,
        cgroup_root: None,
        peer_auth: PeerAuthPolicy::for_uid(euid),
    });

    let mut client = HolderClient::connect(&sock_path).expect("connect");
    let err = client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-symlink-attack".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["5".to_owned()],
                env: vec![],
                working_dir: workdir.clone(),
                uid: Some(euid),
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: Some(symlink_sock),
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
        })
        .unwrap_err();
    assert!(matches!(
        err,
        HolderError::Remote {
            code: ErrorCode::InvalidRequest,
            ..
        }
    ));
    // Victim file must remain completely untouched.
    assert_eq!(fs::read(&victim).expect("read victim"), b"do-not-touch");
    assert_eq!(
        fs::metadata(&victim)
            .expect("victim meta")
            .permissions()
            .mode()
            & 0o777,
        0o644
    );

    // Also verify PR_SET_NO_NEW_PRIVS is armed when uid is set even if gid is omitted.
    client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-nnp".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec![
                    "-c".to_owned(),
                    "grep '^NoNewPrivs:' /proc/self/status; sleep 30".to_owned(),
                ],
                env: vec![],
                working_dir: workdir,
                uid: Some(euid),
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
        .expect("spawn vm-nnp");
    let (_, mut fds) = client.reattach_fds("vm-nnp").expect("reattach vm-nnp");
    let mut stdout_file = File::from(fds.remove(0));
    let mut buf = [0_u8; 32];
    let n = stdout_file.read(&mut buf).expect("read nnp");
    let line = String::from_utf8_lossy(&buf[..n]);
    assert!(
        line.contains("NoNewPrivs:\t1"),
        "expected NoNewPrivs: 1 when uid is set, got {line:?}"
    );
    let _ = client.teardown_vm("vm-nnp", Some(200));

    drop(client);
    shutdown.trigger().expect("shutdown");
    server_thread.join().expect("join").expect("clean exit");
}

#[test]
fn holder_memory_telemetry_rpc_and_vm_oom_isolation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("holder.sock");
    let cgroup_root = dir.path().join("cgroup");
    let workdir = dir.path().join("work");
    fs::create_dir_all(&cgroup_root).expect("mkdir cgroup");
    fs::create_dir_all(&workdir).expect("mkdir work");

    let root_current = 12 * 1024 * 1024 * 1024_u64;
    let root_max = 16 * 1024 * 1024 * 1024_u64;
    fs::write(
        cgroup_root.join("memory.current"),
        format!("{root_current}\n"),
    )
    .expect("write root memory.current");
    fs::write(cgroup_root.join("memory.max"), format!("{root_max}\n"))
        .expect("write root memory.max");
    fs::write(
        cgroup_root.join("memory.pressure"),
        "some avg10=7.50 avg60=2.00 avg300=0.50 total=123\nfull avg10=1.25 avg60=0.50 avg300=0.00 total=45\n",
    )
    .expect("write root memory.pressure");

    let euid = rustix::process::geteuid().as_raw();
    let mut server = HolderServer::bind(HolderConfig {
        socket_path: sock_path.clone(),
        cgroup_root: Some(cgroup_root.clone()),
        peer_auth: PeerAuthPolicy {
            required_uid: Some(euid),
            required_selinux_context: None,
        },
    })
    .expect("bind holder");
    let shutdown = server.shutdown_handle().expect("shutdown handle");
    let server_thread = thread::spawn(move || server.run());

    let mut client = HolderClient::connect(&sock_path).expect("connect holder");

    let limits = CgroupLimits {
        cpu_quota_us: 200_000,
        cpu_period_us: DEFAULT_CPU_PERIOD_US,
        memory_max_bytes: 512 * 1024 * 1024,
        memory_high_bytes: None,
        pids_max: 256,
        io_weight: None,
    };
    let spawned = client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-oom-1".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec![
                    "-c".to_owned(),
                    "cat /proc/self/oom_score_adj; sleep 30".to_owned(),
                ],
                env: vec![],
                working_dir: workdir,
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: Some(limits),
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: true,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
        })
        .expect("spawn vm-oom-1");

    // Verify per-VM cgroup has memory.oom.group=1 and page-aligned memory.high < memory.max.
    let vm_cg = spawned.cgroup_path.expect("cgroup_path");
    assert_eq!(
        fs::read_to_string(vm_cg.join("memory.oom.group")).expect("read memory.oom.group"),
        "1\n"
    );
    assert_eq!(
        fs::read_to_string(vm_cg.join("memory.high")).expect("read memory.high"),
        format!("{}\n", limits.effective_memory_high_bytes())
    );

    // Verify the spawned VM process received oom_score_adj=+500 (strictly above holder's score).
    let (_, mut fds) = client.reattach_fds("vm-oom-1").expect("reattach vm-oom-1");
    let mut stdout_file = File::from(fds.remove(0));
    let mut buf = [0_u8; 32];
    let n = stdout_file.read(&mut buf).expect("read oom_score_adj");
    let child_oom_score: i32 = String::from_utf8_lossy(&buf[..n])
        .trim()
        .parse()
        .expect("parse child oom_score_adj");
    let holder_oom_score: i32 = fs::read_to_string("/proc/self/oom_score_adj")
        .expect("read holder oom_score_adj")
        .trim()
        .parse()
        .expect("parse holder oom_score_adj");
    assert_eq!(child_oom_score, 500);
    assert!(
        holder_oom_score < child_oom_score,
        "holder oom_score_adj ({holder_oom_score}) must be strictly below VM ({child_oom_score})"
    );

    // Populate per-VM memory.current + memory.pressure and verify GetMemoryTelemetry RPC.
    let vm_current = 256 * 1024 * 1024_u64;
    fs::write(vm_cg.join("memory.current"), format!("{vm_current}\n"))
        .expect("write vm memory.current");
    fs::write(
        vm_cg.join("memory.pressure"),
        "some avg10=2.50 avg60=1.00 avg300=0.00 total=50\nfull avg10=0.50 avg60=0.00 avg300=0.00 total=10\n",
    )
    .expect("write vm memory.pressure");

    let telemetry = client.get_memory_telemetry().expect("get_memory_telemetry");
    assert_eq!(telemetry.memory_current_bytes, Some(root_current));
    assert_eq!(telemetry.memory_max_bytes, Some(root_max));
    assert_eq!(telemetry.memory_psi_some_avg10_bps, Some(750));
    assert_eq!(telemetry.memory_psi_full_avg10_bps, Some(125));
    assert_eq!(telemetry.vms.len(), 1);
    assert_eq!(telemetry.vms[0].vm_id, "vm-oom-1");
    assert_eq!(telemetry.vms[0].memory_current_bytes, vm_current);
    assert_eq!(
        telemetry.vms[0].memory_max_bytes,
        Some(limits.memory_max_bytes)
    );
    assert_eq!(
        telemetry.vms[0].memory_high_bytes,
        Some(limits.effective_memory_high_bytes())
    );
    assert_eq!(telemetry.vms[0].memory_psi_some_avg10_bps, Some(250));
    assert_eq!(telemetry.vms[0].memory_psi_full_avg10_bps, Some(50));

    let _ = client.teardown_vm("vm-oom-1", Some(200));
    drop(client);
    shutdown.trigger().expect("shutdown");
    server_thread.join().expect("join").expect("clean exit");
}

#[test]
fn teardown_storm_with_slow_cgroup_drain_does_not_stall_concurrent_rpcs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("holder.sock");
    let cg_root = dir.path().join("cgroup");
    let workdir = dir.path().join("work");
    fs::create_dir_all(&cg_root).expect("mkdir cg_root");
    fs::create_dir_all(&workdir).expect("mkdir workdir");

    let (sock_path, shutdown, server_thread) = spawn_test_server(HolderConfig {
        socket_path: sock_path,
        cgroup_root: Some(cg_root.clone()),
        peer_auth: PeerAuthPolicy::for_uid(current_euid()),
    });

    let mut spawner = HolderClient::connect(&sock_path).expect("spawner connect");
    let limits = CgroupLimits {
        cpu_quota_us: 100_000,
        cpu_period_us: DEFAULT_CPU_PERIOD_US,
        memory_max_bytes: 256 * 1024 * 1024,
        memory_high_bytes: None,
        pids_max: 128,
        io_weight: None,
    };

    // Spawn 12 VMs with synthetic cgroup.procs populated so each
    // kill_and_remove_cgroup exercises the full 500ms drain poll.
    // On a blocking single-threaded epoll loop, 12 * 500ms = 6.0s stall.
    let vm_count = 12_usize;
    let mut vm_ids = Vec::with_capacity(vm_count);
    for idx in 0..vm_count {
        let vm_id = format!("vm-storm-{idx:02}");
        let spawned = spawner
            .spawn_vm(SpawnVmRequest {
                vm_id: vm_id.clone(),
                role: VmRole::Workload,
                supervisor: ProcessSpec {
                    program: PathBuf::from("/bin/sleep"),
                    args: vec!["60".to_owned()],
                    env: vec![],
                    working_dir: workdir.clone(),
                    uid: None,
                    gid: None,
                },
                launcher: None,
                cgroup_limits: Some(limits),
                direct_udp_port: None,
                vsock_api_socket_path: None,
                capture_stdio: false,
                pipe_stdin: false,
                launcher_fd_env_var: None,
                launcher_isolate_netns: false,
                runtime_artifact_sha256: None,
                image_disk_build_id: None,
            })
            .expect("spawn storm vm");
        let cg_dir = spawned.cgroup_path.expect("cgroup path");
        fs::write(cg_dir.join("cgroup.procs"), "99999\n").expect("seed cgroup.procs");
        vm_ids.push(vm_id);
    }
    drop(spawner);

    // Fire all 12 teardowns concurrently with 0ms grace so every VM enters
    // cgroup drain immediately.
    let storm_started = Instant::now();
    let teardown_handles: Vec<_> = vm_ids
        .into_iter()
        .map(|vm_id| {
            let sock = sock_path.clone();
            thread::spawn(move || {
                let mut c = HolderClient::connect(&sock).expect("teardown client connect");
                c.teardown_vm(&vm_id, Some(0)).expect("teardown_vm")
            })
        })
        .collect();

    // Give teardown RPCs a moment to reach the holder, then verify Ping is
    // served promptly by the epoll loop while cgroup drains run off-thread.
    thread::sleep(Duration::from_millis(40));
    let mut ping_client = HolderClient::connect(&sock_path).expect("ping client connect");
    let ping_started = Instant::now();
    let health = ping_client.ping().expect("ping during teardown storm");
    let ping_elapsed = ping_started.elapsed();
    assert!(health.ready);
    assert!(
        ping_elapsed < Duration::from_millis(300),
        "epoll loop stalled during cgroup drain teardown storm: ping took {ping_elapsed:?}"
    );

    for handle in teardown_handles {
        let resp = handle.join().expect("join teardown thread");
        assert!(resp.vm_id.starts_with("vm-storm-"));
    }
    let storm_elapsed = storm_started.elapsed();
    assert!(
        storm_elapsed < Duration::from_millis(3_000),
        "12-VM cgroup drain storm should parallelize off-thread (<3s vs 6s serial), took {storm_elapsed:?}"
    );

    drop(ping_client);
    shutdown.trigger().expect("shutdown");
    server_thread.join().expect("join").expect("clean exit");
}

#[test]
fn teardown_keeps_launcher_alive_until_supervisor_completes_hibernate_on_sigterm() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("holder-hibernate.sock");
    let (sock_path, shutdown, server_thread) = spawn_test_server(HolderConfig {
        socket_path: sock_path,
        cgroup_root: None,
        peer_auth: PeerAuthPolicy::for_uid(current_euid()),
    });

    let sup_ready = dir.path().join("sup.ready");
    let launcher_ready = dir.path().join("launcher.ready");
    let launcher_alive = dir.path().join("launcher.alive");
    let launcher_killed_early = dir.path().join("launcher.killed_early");
    let sup_done = dir.path().join("sup.done");
    let checkpoint = dir.path().join("checkpoint.ok");

    // Launcher simulates `__metal-vmm-launcher` + Cloud Hypervisor:
    // if SIGTERM arrives before supervisor writes `sup.done`, it marks
    // `launcher.killed_early` and removes `launcher.alive`.
    let launcher_script = format!(
        "touch '{ready}' '{alive}'; \
         trap \"if [ ! -f '{sup_done}' ]; then touch '{early}'; fi; rm -f '{alive}'; exit 0\" TERM; \
         while :; do sleep 0.05; done",
        ready = launcher_ready.display(),
        alive = launcher_alive.display(),
        sup_done = sup_done.display(),
        early = launcher_killed_early.display(),
    );

    // Supervisor simulates `__metal-hosted-supervisor` armed for hibernate:
    // on SIGTERM, it takes 250ms to capture a snapshot, verifies `launcher.alive`
    // is still present, writes `checkpoint.ok` and `sup.done`, then exits 0.
    let sup_script = format!(
        "touch '{ready}'; \
         trap \"sleep 0.25; if [ -f '{alive}' ]; then echo hib-ok > '{ckpt}'; fi; touch '{sup_done}'; exit 0\" TERM; \
         while :; do sleep 0.05; done",
        ready = sup_ready.display(),
        alive = launcher_alive.display(),
        ckpt = checkpoint.display(),
        sup_done = sup_done.display(),
    );

    let mut client = HolderClient::connect(&sock_path).expect("connect");
    client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-hibernate-order".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), sup_script],
                env: Vec::new(),
                working_dir: dir.path().to_path_buf(),
                uid: None,
                gid: None,
            },
            launcher: Some(ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), launcher_script],
                env: Vec::new(),
                working_dir: dir.path().to_path_buf(),
                uid: None,
                gid: None,
            }),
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
        .expect("spawn hibernate vm");

    let wait_deadline = Instant::now() + Duration::from_secs(3);
    while (!sup_ready.exists() || !launcher_ready.exists()) && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(sup_ready.exists(), "supervisor did not arm TERM trap");
    assert!(launcher_ready.exists(), "launcher did not arm TERM trap");

    let td = client
        .teardown_vm("vm-hibernate-order", Some(360_000))
        .expect("teardown_vm");
    assert!(
        td.exited_cleanly,
        "supervisor + launcher should exit cleanly"
    );
    assert!(
        !launcher_killed_early.exists(),
        "launcher received SIGTERM before supervisor finished hibernate"
    );
    assert_eq!(
        fs::read_to_string(&checkpoint).unwrap_or_default().trim(),
        "hib-ok",
        "supervisor must observe live launcher throughout SIGTERM hibernate capture"
    );
    assert!(
        !launcher_alive.exists(),
        "launcher must be signaled and reaped once supervisor exits"
    );
    assert!(
        client
            .adopt_inventory()
            .expect("adopt_inventory")
            .vms
            .is_empty()
    );

    drop(client);
    shutdown.trigger().expect("shutdown");
    server_thread.join().expect("join").expect("clean exit");
}

fn current_thread_cpu_time() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid writable `timespec` for `CLOCK_THREAD_CPUTIME_ID`.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut ts) };
    assert_eq!(rc, 0, "clock_gettime(CLOCK_THREAD_CPUTIME_ID) failed");
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u32::try_from(ts.tv_nsec).unwrap_or(0);
    Duration::new(secs, nanos)
}

#[test]
fn client_disconnect_during_pending_teardown_does_not_spin_epoll() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("holder-disconnect-spin.sock");
    let mut server = HolderServer::bind(HolderConfig {
        socket_path: sock_path.clone(),
        cgroup_root: None,
        peer_auth: PeerAuthPolicy::for_uid(current_euid()),
    })
    .expect("bind holder server");
    let shutdown = server.shutdown_handle().expect("shutdown handle");
    let server_thread = thread::spawn(move || {
        let cpu_before = current_thread_cpu_time();
        let res = server.run();
        let cpu_elapsed = current_thread_cpu_time().saturating_sub(cpu_before);
        (res, cpu_elapsed)
    });

    let sup_ready = dir.path().join("sup.ready");
    let sup_done = dir.path().join("sup.done");
    let sup_script = format!(
        "touch '{ready}'; \
         trap \"sleep 0.45; touch '{done}'; exit 0\" TERM; \
         while :; do sleep 0.05; done",
        ready = sup_ready.display(),
        done = sup_done.display(),
    );

    let mut client = HolderClient::connect(&sock_path).expect("connect");
    client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-disconnect-spin".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), sup_script],
                env: Vec::new(),
                working_dir: dir.path().to_path_buf(),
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
        .expect("spawn vm");

    let ready_deadline = Instant::now() + Duration::from_secs(3);
    while !sup_ready.exists() && Instant::now() < ready_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(sup_ready.exists(), "supervisor did not arm TERM trap");

    // Send TeardownVm on a raw client socket and immediately disconnect once
    // the holder parks the VM in PendingTeardown.
    let teardown_stream = UnixStream::connect(&sock_path).expect("connect raw teardown client");
    let req_bytes = serde_json::to_vec(&HolderRequest::TeardownVm(TeardownVmRequest {
        vm_id: "vm-disconnect-spin".to_owned(),
        grace_timeout_ms: Some(10_000),
    }))
    .expect("serialize TeardownVm");
    wire_linux::send_frame_with_fds(teardown_stream.as_fd(), &req_bytes, &[])
        .expect("send TeardownVm frame");

    let park_deadline = Instant::now() + Duration::from_secs(2);
    while !client
        .adopt_inventory()
        .expect("adopt_inventory")
        .vms
        .is_empty()
        && Instant::now() < park_deadline
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        client
            .adopt_inventory()
            .expect("adopt_inventory")
            .vms
            .is_empty(),
        "VM should have moved into PendingTeardown"
    );

    // Drop the parked teardown client while the supervisor is still sleeping
    // inside its 450ms TERM handler.
    drop(teardown_stream);

    // Verify another client still gets prompt Ping replies while teardown runs.
    let health = client.ping().expect("ping while parked teardown runs");
    assert!(health.ready);

    let done_deadline = Instant::now() + Duration::from_secs(3);
    while !sup_done.exists() && Instant::now() < done_deadline {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        sup_done.exists(),
        "supervisor should complete clean teardown even after client disconnect"
    );

    // Also verify a persistent client connection stays usable after a normal
    // TeardownVm unparks and re-registers its fd in epoll.
    client
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-reuse-after-teardown".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["30".to_owned()],
                env: Vec::new(),
                working_dir: dir.path().to_path_buf(),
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
        .expect("spawn second vm");
    let td = client
        .teardown_vm("vm-reuse-after-teardown", Some(2_000))
        .expect("teardown second vm");
    assert_eq!(td.vm_id, "vm-reuse-after-teardown");
    let after_health = client
        .ping()
        .expect("persistent client must remain monitored in epoll after TeardownVm");
    assert!(after_health.ready);

    drop(client);
    shutdown.trigger().expect("shutdown");
    let (run_res, server_cpu) = server_thread.join().expect("join server thread");
    run_res.expect("clean server exit");
    assert!(
        server_cpu < Duration::from_millis(100),
        "HolderServer epoll loop spun during disconnected PendingTeardown (thread CPU time: {server_cpu:?})"
    );
}
