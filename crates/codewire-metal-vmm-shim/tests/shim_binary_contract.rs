#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::{IoSlice, Read as _};
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::Path;
use std::process::{Command, Stdio};

use rustix::net::{
    AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
    sendmsg, socketpair,
};

#[derive(serde::Serialize)]
struct SpawnRequest {
    program: Vec<u8>,
    args: Vec<Vec<u8>>,
    working_dir: Vec<u8>,
    piped_stdio: bool,
}

#[derive(serde::Deserialize)]
enum SpawnReply {
    Ok {
        pid: u32,
    },
    Err {
        #[allow(dead_code)]
        raw_os_error: Option<i32>,
        message: String,
    },
}

fn read_proc_status_field(pid: u32, key: &str) -> String {
    let status =
        fs::read_to_string(format!("/proc/{pid}/status")).expect("read /proc/<pid>/status");
    status
        .lines()
        .find_map(|line| {
            line.strip_prefix(key)
                .map(|rest| rest.trim_start_matches(':').trim().to_owned())
        })
        .unwrap_or_else(|| panic!("missing {key} in /proc/{pid}/status"))
}

fn send_spawn_request(
    client_fd: std::os::fd::BorrowedFd<'_>,
    req: &SpawnRequest,
    child_server: &StdUnixStream,
) {
    let payload = serde_json::to_vec(req).expect("encode SpawnRequest");
    let iov = [IoSlice::new(&payload)];
    let mut cmsg_space = [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut cmsg_space);
    let fds = [child_server.as_fd()];
    assert!(ancillary.push(SendAncillaryMessage::ScmRights(&fds)));
    sendmsg(client_fd, &iov, &mut ancillary, SendFlags::NOSIGNAL).expect("send SpawnRequest");
}

fn read_spawn_reply(child_client: &mut StdUnixStream) -> SpawnReply {
    let mut len_buf = [0_u8; 4];
    child_client.read_exact(&mut len_buf).expect("read len");
    let len = usize::try_from(u32::from_be_bytes(len_buf)).expect("len");
    let mut body = vec![0_u8; len];
    child_client.read_exact(&mut body).expect("read body");
    serde_json::from_slice(&body).expect("decode SpawnReply")
}

#[test]
fn shim_binary_runs_single_threaded_epoll_with_seccomp_and_inherits_filter_to_children() {
    let bin = env!("CARGO_BIN_EXE_cw-metal-vmm-shim");
    let dir = tempfile::tempdir().expect("tempdir");
    let workdir = dir.path().join("vm");
    fs::create_dir(&workdir).expect("mkdir");
    fs::set_permissions(&workdir, fs::Permissions::from_mode(0o700)).expect("chmod 700");

    let (client_fd, server_fd) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("socketpair");
    let server_raw = server_fd.as_raw_fd();

    let mut cmd = Command::new(bin);
    cmd.arg(server_raw.to_string())
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    // SAFETY: `fcntl(F_SETFD, 0)` only clears CLOEXEC on the inherited socketpair
    // descriptor between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(server_raw, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut shim = cmd.spawn().expect("spawn cw-metal-vmm-shim");
    drop(server_fd);
    let shim_pid = shim.id();

    // Spawn a sleeping child through the shim and inspect live `/proc` posture
    // of both the shim and its child while running.
    let (mut child_client, child_server) = StdUnixStream::pair().expect("child pair");
    send_spawn_request(
        client_fd.as_fd(),
        &SpawnRequest {
            program: b"/bin/sleep".to_vec(),
            args: vec![b"30".to_vec()],
            working_dir: workdir.as_os_str().as_bytes().to_vec(),
            piped_stdio: false,
        },
        &child_server,
    );
    drop(child_server);

    let child_pid = match read_spawn_reply(&mut child_client) {
        SpawnReply::Ok { pid } => pid,
        SpawnReply::Err { message, .. } => panic!("spawn child failed: {message}"),
    };

    // Single-threaded epoll invariant: even with an active child, the shim
    // must remain strictly 1 OS thread (no per-child monitor thread).
    assert_eq!(
        read_proc_status_field(shim_pid, "Threads"),
        "1",
        "cw-metal-vmm-shim must stay single-threaded while supervising children"
    );
    assert_eq!(
        read_proc_status_field(shim_pid, "NoNewPrivs"),
        "1",
        "cw-metal-vmm-shim must lock NoNewPrivs=1"
    );
    assert_eq!(
        read_proc_status_field(shim_pid, "Seccomp"),
        "2",
        "cw-metal-vmm-shim must install seccomp filter mode"
    );

    // Child process must inherit both NoNewPrivs=1 and Seccomp=2.
    assert_eq!(
        read_proc_status_field(child_pid, "NoNewPrivs"),
        "1",
        "spawned child must inherit NoNewPrivs=1"
    );
    assert_eq!(
        read_proc_status_field(child_pid, "Seccomp"),
        "2",
        "spawned child must inherit Seccomp=2"
    );

    // Verify dropping the child channel immediately kills and reaps the child
    // while keeping the shim alive for subsequent requests.
    drop(child_client);
    for _ in 0..100 {
        if !Path::new(&format!("/proc/{child_pid}")).exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        !Path::new(&format!("/proc/{child_pid}")).exists(),
        "dropping child channel must kill and reap child {child_pid}"
    );
    assert_eq!(read_proc_status_field(shim_pid, "Threads"), "1");

    // Spawn a second child proving the shim stayed healthy after cleanup.
    let (mut child2_client, child2_server) = StdUnixStream::pair().expect("child2 pair");
    send_spawn_request(
        client_fd.as_fd(),
        &SpawnRequest {
            program: b"/bin/sh".to_vec(),
            args: vec![b"-c".to_vec(), b"exit 0".to_vec()],
            working_dir: workdir.as_os_str().as_bytes().to_vec(),
            piped_stdio: false,
        },
        &child2_server,
    );
    drop(child2_server);
    assert!(matches!(
        read_spawn_reply(&mut child2_client),
        SpawnReply::Ok { pid } if pid > 0
    ));
    let mut exit_buf = [0_u8; 4];
    child2_client
        .read_exact(&mut exit_buf)
        .expect("read child2 exit");
    assert_eq!(
        std::process::ExitStatus::from_raw(i32::from_le_bytes(exit_buf)).code(),
        Some(0)
    );
    drop(child2_client);

    // Closing the control socket must terminate the shim cleanly with code 0.
    drop(client_fd);
    let status = shim.wait().expect("wait shim");
    assert!(
        status.success(),
        "cw-metal-vmm-shim must exit 0 on control EOF, got {status:?}"
    );
}
