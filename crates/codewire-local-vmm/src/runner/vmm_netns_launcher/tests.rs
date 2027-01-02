use std::error::Error as _;
use std::fs;
use std::os::fd::IntoRawFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::time::Duration;

use tokio::io::AsyncReadExt as _;

use super::{
    VmmNetnsLauncherClient, create_vmm_netns_launcher_socketpair, run_vmm_netns_launcher_from_fd,
};
use crate::cloud_hypervisor::CommandSpec;
use crate::host::process::LiveProcess;
use crate::runner::{RunnerError, spawn_cloud_hypervisor, spawn_cloud_hypervisor_piped};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

fn sleep_bin() -> &'static str {
    if Path::new("/usr/bin/sleep").exists() {
        "/usr/bin/sleep"
    } else {
        "/bin/sleep"
    }
}

fn sh_bin() -> &'static str {
    if Path::new("/usr/bin/sh").exists() {
        "/usr/bin/sh"
    } else {
        "/bin/sh"
    }
}

fn spawn_test_launcher() -> (VmmNetnsLauncherClient, std::thread::JoinHandle<()>) {
    let (client_fd, server_fd) =
        create_vmm_netns_launcher_socketpair().expect("create launcher socketpair");
    let raw_server_fd = server_fd.into_raw_fd();
    let handle = std::thread::Builder::new()
        .name("test-vmm-launcher".to_owned())
        .spawn(move || {
            let _ = run_vmm_netns_launcher_from_fd(raw_server_fd);
        })
        .expect("spawn test launcher thread");
    (VmmNetnsLauncherClient::from_owned_fd(client_fd), handle)
}

#[tokio::test]
async fn delegated_vmm_launcher_spawns_captures_pipes_kills_reaps_and_supports_reuse() {
    let private = tempfile::tempdir().expect("tempdir");
    fs::set_permissions(private.path(), fs::Permissions::from_mode(0o700)).expect("chmod 0700");

    let (client, server_handle) = spawn_test_launcher();

    // 1. Spawn a long-lived child with `isolate_netns = true` through the
    //    delegated launcher (no `unshare` in the child), verify
    //    `LiveProcess::capture_child`, `try_wait`, `start_kill`, and `wait`.
    let sleep_cmd = CommandSpec::for_test_with_arguments(sleep_bin().into(), vec!["30".into()]);
    let mut child = spawn_cloud_hypervisor(&sleep_cmd, private.path(), true, Some(&client))
        .expect("delegated spawn must succeed");
    let pid = child.id().expect("delegated child pid");
    let captured = LiveProcess::capture_child(pid, Path::new(sleep_bin()))
        .expect("LiveProcess::capture_child must succeed on delegated child");
    assert!(
        child.try_wait().expect("try_wait running").is_none(),
        "running delegated child must not report exited"
    );

    child.start_kill().expect("start_kill delegated child");
    let status = tokio::time::timeout(TEST_TIMEOUT, child.wait())
        .await
        .expect("wait timed out")
        .expect("wait delegated child");
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    assert_eq!(child.id(), None, "reaped child id must become None");
    assert_eq!(
        child.try_wait().expect("repeated try_wait"),
        Some(status),
        "repeated try_wait must return cached exit status"
    );
    drop(captured);

    // 2. Reuse the same launcher client for a piped child (as used by
    //    confidential SEV-SNP boot diagnostics) and verify stdout, stderr,
    //    and non-zero exit code round-trip intact.
    let piped_cmd = CommandSpec::for_test_with_arguments(
        sh_bin().into(),
        vec![
            "-c".into(),
            "printf 'out-line\\n'; printf 'err-line\\n' >&2; exit 7".into(),
        ],
    );
    let mut piped = spawn_cloud_hypervisor_piped(&piped_cmd, private.path(), true, Some(&client))
        .expect("delegated piped spawn must succeed");
    let mut stdout = piped.take_stdout().expect("piped stdout");
    let mut stderr = piped.take_stderr().expect("piped stderr");

    let mut out_bytes = String::new();
    let mut err_bytes = String::new();
    tokio::time::timeout(TEST_TIMEOUT, stdout.read_to_string(&mut out_bytes))
        .await
        .expect("stdout read timed out")
        .expect("read stdout");
    tokio::time::timeout(TEST_TIMEOUT, stderr.read_to_string(&mut err_bytes))
        .await
        .expect("stderr read timed out")
        .expect("read stderr");
    let piped_status = tokio::time::timeout(TEST_TIMEOUT, piped.wait())
        .await
        .expect("piped wait timed out")
        .expect("wait piped child");
    assert_eq!(out_bytes, "out-line\n");
    assert_eq!(err_bytes, "err-line\n");
    assert_eq!(piped_status.code(), Some(7));

    // 3. Dropping a running delegated child must kill and reap it immediately.
    let orphan_guard_cmd =
        CommandSpec::for_test_with_arguments(sleep_bin().into(), vec!["30".into()]);
    let orphan = spawn_cloud_hypervisor(&orphan_guard_cmd, private.path(), true, Some(&client))
        .expect("spawn orphan-guard child");
    let orphan_pid = orphan.id().expect("orphan pid");
    let orphan_process = LiveProcess::capture_child(orphan_pid, Path::new(sleep_bin()))
        .expect("capture orphan-guard child");
    drop(orphan);
    assert!(
        orphan_process
            .wait_exited(Duration::from_secs(3))
            .await
            .expect("wait orphan exit"),
        "dropping DelegatedVmmChild must SIGKILL and reap its VMM process"
    );

    // 4. Dropping the client closes the launcher control socket and lets the
    //    launcher loop exit cleanly.
    drop(client);
    server_handle
        .join()
        .expect("launcher server thread must exit cleanly on EOF");
}

#[tokio::test]
async fn spawn_error_preserves_underlying_os_error_in_direct_and_delegated_paths() {
    let private = tempfile::tempdir().expect("tempdir");
    fs::set_permissions(private.path(), fs::Permissions::from_mode(0o700)).expect("chmod 0700");

    let missing_cmd = CommandSpec::for_test_with_arguments(
        "/nonexistent/codewire-missing-cloud-hypervisor".into(),
        Vec::new(),
    );

    // Direct spawn path.
    let direct_err = spawn_cloud_hypervisor(&missing_cmd, private.path(), false, None)
        .expect_err("missing binary must fail direct spawn");
    assert!(matches!(direct_err, RunnerError::Spawn(_)));
    assert!(
        direct_err.source().is_some(),
        "RunnerError::Spawn must expose underlying io::Error as source"
    );
    let direct_msg = direct_err.to_string();
    assert!(
        direct_msg.contains("Cloud Hypervisor process spawn failed:")
            && (direct_msg.contains("No such file") || direct_msg.contains("os error 2")),
        "direct spawn error must include underlying OS error, got: {direct_msg}"
    );

    // Delegated pre-isolated launcher path.
    let (client, server_handle) = spawn_test_launcher();
    let delegated_err = spawn_cloud_hypervisor(&missing_cmd, private.path(), true, Some(&client))
        .expect_err("missing binary must fail delegated spawn");
    assert!(matches!(delegated_err, RunnerError::Spawn(_)));
    assert!(
        delegated_err.source().is_some(),
        "delegated RunnerError::Spawn must expose underlying io::Error as source"
    );
    let delegated_msg = delegated_err.to_string();
    assert!(
        delegated_msg.contains("Cloud Hypervisor process spawn failed:")
            && (delegated_msg.contains("No such file") || delegated_msg.contains("os error 2")),
        "delegated spawn error must include underlying OS error, got: {delegated_msg}"
    );

    drop(client);
    server_handle
        .join()
        .expect("launcher server thread must exit cleanly");
}

#[tokio::test]
async fn delegated_launcher_kills_running_child_when_supervisor_control_socket_closes() {
    let private = tempfile::tempdir().expect("tempdir");
    fs::set_permissions(private.path(), fs::Permissions::from_mode(0o700)).expect("chmod 0700");

    let (client, server_handle) = spawn_test_launcher();
    let sleep_cmd = CommandSpec::for_test_with_arguments(sleep_bin().into(), vec!["30".into()]);
    let child = spawn_cloud_hypervisor(&sleep_cmd, private.path(), true, Some(&client))
        .expect("spawn delegated child");
    let pid = child.id().expect("delegated child pid");
    let process =
        LiveProcess::capture_child(pid, Path::new(sleep_bin())).expect("capture delegated child");

    // Simulate supervisor exit closing the main launcher control socket while
    // `child` is still held: the launcher shutdown pipe must kill and reap the
    // running VMM child and allow the launcher server loop to exit cleanly.
    drop(client);
    assert!(
        process
            .wait_exited(Duration::from_secs(3))
            .await
            .expect("wait child exit on control close"),
        "closing launcher control socket must SIGKILL and reap active VMM children"
    );
    server_handle
        .join()
        .expect("launcher server thread must exit cleanly after reaping active children");
    drop(child);
}

#[tokio::test]
async fn delegated_launcher_executes_verified_program_fd_without_path_toctou() {
    use std::os::fd::AsFd as _;

    let private = tempfile::tempdir().expect("tempdir");
    fs::set_permissions(private.path(), fs::Permissions::from_mode(0o700)).expect("chmod 0700");

    // Copy `/bin/sh` into a temporary file, open its FD, and unlink the path
    // BEFORE asking the launcher to spawn it. Succeeding proves the launcher
    // executed the verified open descriptor rather than re-opening the path.
    let staged = private.path().join("verified-sh");
    fs::copy(sh_bin(), &staged).expect("copy sh");
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o500)).expect("chmod 0500");
    let verified_file = fs::File::open(&staged).expect("open verified executable");
    fs::remove_file(&staged).expect("unlink path after opening verified fd");

    let (client, server_handle) = spawn_test_launcher();
    let cmd = CommandSpec::for_test_with_arguments(
        staged.clone(),
        vec!["-c".into(), "printf '%s' \"$0\"".into()],
    );
    let mut child = client
        .spawn_with_program_fd(&cmd, private.path(), true, Some(verified_file.as_fd()))
        .expect("delegated spawn via verified program_fd must succeed after path unlink");
    drop(verified_file);

    let mut stdout = child.take_stdout().expect("piped stdout");
    let mut out = String::new();
    tokio::time::timeout(TEST_TIMEOUT, stdout.read_to_string(&mut out))
        .await
        .expect("stdout read timed out")
        .expect("read stdout");
    let status = tokio::time::timeout(TEST_TIMEOUT, child.wait())
        .await
        .expect("wait timed out")
        .expect("wait child");
    assert!(status.success(), "child status: {status:?}");
    assert_eq!(
        out,
        staged.to_string_lossy(),
        "argv[0] must preserve the verified program path"
    );

    drop(client);
    server_handle
        .join()
        .expect("launcher server thread must exit cleanly");
}
