use std::io::{IoSlice, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;

use rustix::net::{
    AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
    sendmsg, socketpair,
};

use super::*;

fn send_spawn_request_with_fds(
    client_fd: BorrowedFd<'_>,
    payload: &[u8],
    fds: &[BorrowedFd<'_>],
) -> io::Result<()> {
    let iov = [IoSlice::new(payload)];
    let mut cmsg_space = [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(4))];
    let mut ancillary = SendAncillaryBuffer::new(&mut cmsg_space);
    assert!(ancillary.push(SendAncillaryMessage::ScmRights(fds)));
    sendmsg(client_fd, &iov, &mut ancillary, SendFlags::NOSIGNAL)?;
    Ok(())
}

fn send_spawn_request(
    client_fd: BorrowedFd<'_>,
    payload: &[u8],
    child_server: &StdUnixStream,
) -> io::Result<()> {
    send_spawn_request_with_fds(client_fd, payload, &[child_server.as_fd()])
}

fn read_spawn_reply(child_client: &mut StdUnixStream) -> SpawnReply {
    let mut len_buf = [0_u8; 4];
    child_client.read_exact(&mut len_buf).expect("read len");
    let len = usize::try_from(u32::from_be_bytes(len_buf)).expect("len");
    let mut body = vec![0_u8; len];
    child_client.read_exact(&mut body).expect("read body");
    serde_json::from_slice(&body).expect("decode reply")
}

#[test]
fn validate_private_working_dir_enforces_mode_and_no_symlinks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let private = dir.path().join("private");
    fs::create_dir(&private).expect("mkdir");
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).expect("chmod 700");
    validate_private_working_dir(&private).expect("0700 owned dir must be admitted");

    // Relative path is refused.
    assert!(validate_private_working_dir(Path::new("relative/dir")).is_err());

    // Group/world-accessible mode is refused.
    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).expect("chmod 755");
    assert!(validate_private_working_dir(&private).is_err());
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).expect("chmod 700");

    // Symlink is refused.
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&private, &link).expect("symlink");
    assert!(validate_private_working_dir(&link).is_err());
}

#[test]
fn shim_spawns_and_reaps_child_over_seqpacket_control_channel() {
    let dir = tempfile::tempdir().expect("tempdir");
    let workdir = dir.path().join("vm");
    fs::create_dir(&workdir).expect("mkdir");
    fs::set_permissions(&workdir, fs::Permissions::from_mode(0o700)).expect("chmod");

    let (client_fd, server_fd) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("socketpair");

    let raw_server_fd = std::os::fd::IntoRawFd::into_raw_fd(server_fd);
    let server_thread = std::thread::spawn(move || run_from_fd(raw_server_fd));

    let (mut child_client, child_server) = StdUnixStream::pair().expect("child pair");
    let req = SpawnRequest {
        program: b"/bin/sh".to_vec(),
        args: vec![b"-c".to_vec(), b"exit 0".to_vec()],
        working_dir: workdir.as_os_str().as_bytes().to_vec(),
        piped_stdio: false,
        exec_fd: false,
    };
    let payload = serde_json::to_vec(&req).expect("encode req");
    send_spawn_request(client_fd.as_fd(), &payload, &child_server).expect("send spawn request");
    drop(child_server);

    let reply = read_spawn_reply(&mut child_client);
    assert!(matches!(reply, SpawnReply::Ok { pid } if pid > 0));

    let mut exit_buf = [0_u8; 4];
    child_client
        .read_exact(&mut exit_buf)
        .expect("read exit status");
    assert_eq!(i32::from_le_bytes(exit_buf), 0);

    drop(child_client);
    drop(client_fd);
    server_thread
        .join()
        .expect("join shim thread")
        .expect("shim clean exit");
}

#[test]
fn shim_single_threaded_epoll_handles_concurrent_children_and_kill_command() {
    let dir = tempfile::tempdir().expect("tempdir");
    let workdir = dir.path().join("vm");
    fs::create_dir(&workdir).expect("mkdir");
    fs::set_permissions(&workdir, fs::Permissions::from_mode(0o700)).expect("chmod");

    let (client_fd, server_fd) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("socketpair");

    let raw_server_fd = std::os::fd::IntoRawFd::into_raw_fd(server_fd);
    let server_thread = std::thread::spawn(move || run_from_fd(raw_server_fd));

    // Spawn a long-lived child first.
    let (mut slow_client, slow_server) = StdUnixStream::pair().expect("slow pair");
    let slow_req = SpawnRequest {
        program: b"/bin/sleep".to_vec(),
        args: vec![b"30".to_vec()],
        working_dir: workdir.as_os_str().as_bytes().to_vec(),
        piped_stdio: false,
        exec_fd: false,
    };
    send_spawn_request(
        client_fd.as_fd(),
        &serde_json::to_vec(&slow_req).expect("encode slow"),
        &slow_server,
    )
    .expect("send slow");
    drop(slow_server);
    assert!(matches!(
        read_spawn_reply(&mut slow_client),
        SpawnReply::Ok { pid } if pid > 0
    ));

    // Spawn a second fast child while the first is still running.
    let (mut fast_client, fast_server) = StdUnixStream::pair().expect("fast pair");
    let fast_req = SpawnRequest {
        program: b"/bin/sh".to_vec(),
        args: vec![b"-c".to_vec(), b"exit 7".to_vec()],
        working_dir: workdir.as_os_str().as_bytes().to_vec(),
        piped_stdio: false,
        exec_fd: false,
    };
    send_spawn_request(
        client_fd.as_fd(),
        &serde_json::to_vec(&fast_req).expect("encode fast"),
        &fast_server,
    )
    .expect("send fast");
    drop(fast_server);
    assert!(matches!(
        read_spawn_reply(&mut fast_client),
        SpawnReply::Ok { pid } if pid > 0
    ));

    let mut fast_exit = [0_u8; 4];
    fast_client
        .read_exact(&mut fast_exit)
        .expect("read fast exit");
    let fast_status = std::process::ExitStatus::from_raw(i32::from_le_bytes(fast_exit));
    assert_eq!(fast_status.code(), Some(7));

    // Kill the long-lived child via the `b'K'` control byte and verify SIGKILL.
    slow_client
        .write_all(&[KILL_COMMAND_BYTE])
        .expect("send kill byte");
    let mut slow_exit = [0_u8; 4];
    slow_client
        .read_exact(&mut slow_exit)
        .expect("read slow exit");
    let slow_status = std::process::ExitStatus::from_raw(i32::from_le_bytes(slow_exit));
    assert_eq!(slow_status.signal(), Some(libc::SIGKILL));

    drop(fast_client);
    drop(slow_client);
    drop(client_fd);
    server_thread
        .join()
        .expect("join shim thread")
        .expect("shim clean exit");
}

#[test]
fn shim_kills_live_children_on_control_eof_and_survives_malformed_requests() {
    let dir = tempfile::tempdir().expect("tempdir");
    let workdir = dir.path().join("vm");
    fs::create_dir(&workdir).expect("mkdir");
    fs::set_permissions(&workdir, fs::Permissions::from_mode(0o700)).expect("chmod");

    let (client_fd, server_fd) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("socketpair");

    let raw_server_fd = std::os::fd::IntoRawFd::into_raw_fd(server_fd);
    let server_thread = std::thread::spawn(move || run_from_fd(raw_server_fd));

    // 1. Malformed JSON returns EINVAL without stopping the epoll loop.
    let (mut bad_client, bad_server) = StdUnixStream::pair().expect("bad pair");
    send_spawn_request(client_fd.as_fd(), b"{not-json", &bad_server).expect("send bad");
    drop(bad_server);
    assert!(matches!(
        read_spawn_reply(&mut bad_client),
        SpawnReply::Err {
            raw_os_error: Some(code),
            ..
        } if code == libc::EINVAL
    ));
    drop(bad_client);

    // 2. Missing piped stdio descriptors returns EINVAL without stopping the loop.
    let (mut piped_client, piped_server) = StdUnixStream::pair().expect("piped pair");
    let piped_req = SpawnRequest {
        program: b"/bin/true".to_vec(),
        args: Vec::new(),
        working_dir: workdir.as_os_str().as_bytes().to_vec(),
        piped_stdio: true,
        exec_fd: false,
    };
    send_spawn_request(
        client_fd.as_fd(),
        &serde_json::to_vec(&piped_req).expect("encode piped"),
        &piped_server,
    )
    .expect("send piped");
    drop(piped_server);
    assert!(matches!(
        read_spawn_reply(&mut piped_client),
        SpawnReply::Err {
            raw_os_error: Some(code),
            ..
        } if code == libc::EINVAL
    ));
    drop(piped_client);

    // 3. Subsequent valid long-lived child spawns cleanly and is killed+reaped
    //    when the control socket closes.
    let (mut live_client, live_server) = StdUnixStream::pair().expect("live pair");
    let live_req = SpawnRequest {
        program: b"/bin/sleep".to_vec(),
        args: vec![b"30".to_vec()],
        working_dir: workdir.as_os_str().as_bytes().to_vec(),
        piped_stdio: false,
        exec_fd: false,
    };
    send_spawn_request(
        client_fd.as_fd(),
        &serde_json::to_vec(&live_req).expect("encode live"),
        &live_server,
    )
    .expect("send live");
    drop(live_server);
    let child_pid = match read_spawn_reply(&mut live_client) {
        SpawnReply::Ok { pid } => pid,
        SpawnReply::Err { message, .. } => panic!("unexpected spawn error: {message}"),
    };

    // Closing the control socket must tear down and reap the running child.
    drop(client_fd);
    server_thread
        .join()
        .expect("join shim thread")
        .expect("shim clean exit on control EOF");
    drop(live_client);

    // Child process must no longer exist (not even as a zombie).
    assert!(
        !Path::new(&format!("/proc/{child_pid}")).exists(),
        "child {child_pid} must be killed and reaped when shim exits"
    );
}

#[test]
fn shim_exec_fd_executes_verified_descriptor_without_path_toctou_and_rejects_bad_fds() {
    // Stage executable under an exec-capable directory even if `/tmp` is
    // mounted `noexec` and `TMPDIR` is unset.
    let exe_parent = std::env::current_exe()
        .expect("current_exe")
        .parent()
        .expect("exe parent")
        .to_path_buf();
    let dir = tempfile::Builder::new()
        .prefix("cw-shim-execfd")
        .tempdir_in(&exe_parent)
        .expect("tempdir in exec-capable dir");
    let workdir = dir.path().join("vm");
    fs::create_dir(&workdir).expect("mkdir");
    fs::set_permissions(&workdir, fs::Permissions::from_mode(0o700)).expect("chmod");

    let sh_path = if Path::new("/usr/bin/sh").exists() {
        Path::new("/usr/bin/sh")
    } else {
        Path::new("/bin/sh")
    };
    let staged = workdir.join("verified-vmm-sh");
    fs::copy(sh_path, &staged).expect("copy sh");
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o500)).expect("chmod 0500");
    let verified_file = fs::File::open(&staged).expect("open verified executable");
    // Unlink path BEFORE spawning to prove the shim executes `/proc/self/fd/<fd>`
    // rather than re-opening the path by name (no TOCTOU).
    fs::remove_file(&staged).expect("unlink path before spawn");

    let non_exec = workdir.join("non-exec-file");
    fs::write(&non_exec, b"not executable").expect("write non-exec");
    fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o400)).expect("chmod 0400");
    let non_exec_file = fs::File::open(&non_exec).expect("open non-exec");

    let (client_fd, server_fd) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("socketpair");
    let raw_server_fd = std::os::fd::IntoRawFd::into_raw_fd(server_fd);
    let server_thread = std::thread::spawn(move || run_from_fd(raw_server_fd));

    // 1. Missing executable descriptor when `exec_fd: true` -> EINVAL.
    let (mut missing_client, missing_server) = StdUnixStream::pair().expect("missing pair");
    let missing_req = SpawnRequest {
        program: staged.as_os_str().as_bytes().to_vec(),
        args: vec![b"-c".to_vec(), b"exit 0".to_vec()],
        working_dir: workdir.as_os_str().as_bytes().to_vec(),
        piped_stdio: false,
        exec_fd: true,
    };
    send_spawn_request(
        client_fd.as_fd(),
        &serde_json::to_vec(&missing_req).expect("encode missing"),
        &missing_server,
    )
    .expect("send missing");
    drop(missing_server);
    assert!(matches!(
        read_spawn_reply(&mut missing_client),
        SpawnReply::Err {
            raw_os_error: Some(code),
            ..
        } if code == libc::EINVAL
    ));
    drop(missing_client);

    // 2. Non-executable regular file descriptor -> PermissionDenied.
    let (mut non_exec_client, non_exec_server) = StdUnixStream::pair().expect("non-exec pair");
    send_spawn_request_with_fds(
        client_fd.as_fd(),
        &serde_json::to_vec(&missing_req).expect("encode non-exec"),
        &[non_exec_server.as_fd(), non_exec_file.as_fd()],
    )
    .expect("send non-exec");
    drop(non_exec_server);
    assert!(matches!(
        read_spawn_reply(&mut non_exec_client),
        SpawnReply::Err { ref message, .. } if message.contains("non-executable")
    ));
    drop(non_exec_client);
    drop(non_exec_file);

    // 3. Verified open executable descriptor runs even after path unlink,
    //    preserving argv[0] (`$0 == staged`) and piped stdout.
    let (mut ok_client, ok_server) = StdUnixStream::pair().expect("ok pair");
    let (mut out_r, out_w) = os_pipe_cloexec_for_test();
    let (_err_r, err_w) = os_pipe_cloexec_for_test();
    let ok_req = SpawnRequest {
        program: staged.as_os_str().as_bytes().to_vec(),
        args: vec![b"-c".to_vec(), b"printf '%s' \"$0\"".to_vec()],
        working_dir: workdir.as_os_str().as_bytes().to_vec(),
        piped_stdio: true,
        exec_fd: true,
    };
    send_spawn_request_with_fds(
        client_fd.as_fd(),
        &serde_json::to_vec(&ok_req).expect("encode ok"),
        &[
            ok_server.as_fd(),
            out_w.as_fd(),
            err_w.as_fd(),
            verified_file.as_fd(),
        ],
    )
    .expect("send ok");
    drop(ok_server);
    drop(out_w);
    drop(err_w);
    drop(verified_file);

    match read_spawn_reply(&mut ok_client) {
        SpawnReply::Ok { pid } => assert!(pid > 0),
        SpawnReply::Err {
            raw_os_error,
            message,
        } => panic!("expected SpawnReply::Ok for exec_fd, got Err({raw_os_error:?}): {message}"),
    }
    let mut out = String::new();
    out_r.read_to_string(&mut out).expect("read stdout");
    assert_eq!(out, staged.to_string_lossy());
    let mut exit_buf = [0_u8; 4];
    ok_client.read_exact(&mut exit_buf).expect("read exit");
    assert_eq!(i32::from_le_bytes(exit_buf), 0);

    drop(ok_client);
    drop(client_fd);
    server_thread
        .join()
        .expect("join shim thread")
        .expect("shim clean exit");
}

fn os_pipe_cloexec_for_test() -> (fs::File, fs::File) {
    let mut fds = [0_i32; 2];
    // SAFETY: `fds` is a valid 2-element output array for `pipe2`.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: `pipe2` returned two newly opened owned descriptors.
    unsafe { (fs::File::from_raw_fd(fds[0]), fs::File::from_raw_fd(fds[1])) }
}
